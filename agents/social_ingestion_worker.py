import yaml
import logging
import json
import time
import hashlib
import random
import urllib.parse
import redis
import feedparser
from datetime import datetime
from pathlib import Path

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger("social-ingestion-worker")

# Configuration
REDIS_HOST = 'localhost'
REDIS_PORT = 6379
STREAM_KEY_RAW = 'stream:osint:raw'

def get_redis_client():
    """Create and return a Redis client."""
    try:
        client = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)
        client.ping()
        logger.info("✅ Connected to Redis successfully.")
        return client
    except Exception as e:
        logger.error(f"❌ Failed to connect to Redis: {e}")
        return None

def generate_id(url: str, title: str) -> str:
    """Generate a unique deterministic ID for a post."""
    text_sig = (url or "") + (title or "")
    return hashlib.sha1(text_sig.encode("utf-8")).hexdigest()

class SocialScraperAgent:
    """Agent responsible for scraping Social Media via dynamic keyword discovery."""
    
    def __init__(self, redis_client, sources_path="config/sources.yaml", keywords_path="config/keywords.yaml"):
        self.redis_client = redis_client
        self.sources_path = Path(sources_path)
        self.keywords_path = Path(keywords_path)
        self.sources = []
        self.scout_keywords = []
        self.load_configs()
    
    def load_configs(self):
        """Load source configuration and keywords for scouting."""
        try:
            # 1. Load Sources
            if self.sources_path.exists():
                with open(self.sources_path, 'r', encoding='utf-8') as f:
                    config = yaml.safe_load(f)
                
                # We start with static social feeds if any
                self.sources = []
                sources_cfg = config.get("sources", {})
                
                for source_type in ["reddit", "twitter"]:
                    cfg = sources_cfg.get(source_type, {})
                    if cfg.get("enabled", True):
                        self.sources.append({
                            "name": source_type,
                            "urls": cfg.get("feeds", [])
                        })
            
            # 2. Load Scouting Keywords
            if self.keywords_path.exists():
                with open(self.keywords_path, 'r', encoding='utf-8') as f:
                    keyword_data = yaml.safe_load(f)
                
                # Extract high-priority keywords from categories
                categories = keyword_data.get("categories", {})
                # Prioritize security-related categories
                priority_cats = ["terrorism", "military", "weapons", "critical_infrastructure", "extremist_ideology"]
                
                for cat in priority_cats:
                    subcats = categories.get(cat, {})
                    if isinstance(subcats, dict):
                        for subcat, kws in subcats.items():
                            if isinstance(kws, list):
                                self.scout_keywords.extend(kws)
                    elif isinstance(subcats, list):
                        self.scout_keywords.extend(subcats)
                
                logger.info(f"✅ Loaded {len(self.scout_keywords)} keywords for discovery.")
                
        except Exception as e:
            logger.error(f"❌ Error loading configurations: {e}")

    def generate_discovery_urls(self):
        """Generate dynamic search URLs based on keywords (Google News RSS bridge)."""
        discovery_sources = []
        
        if not self.scout_keywords:
            return discovery_sources

        # Pick a random sample of keywords per cycle to scan
        sample_size = 10
        sampled_kws = random.sample(self.scout_keywords, min(len(self.scout_keywords), sample_size))
        
        # Target: Twitter/X via Google News
        twitter_keywords = sampled_kws[:5]
        q = urllib.parse.quote(f'site:twitter.com India {" OR ".join(twitter_keywords)}')
        discovery_sources.append({
            "name": "twitter_scout",
            "urls": [f"https://news.google.com/rss/search?q={q}&hl=en-IN&gl=IN&ceid=IN:en"]
        })

        # Target: General Regional Threats
        threat_keywords = sampled_kws[5:]
        q_threat = urllib.parse.quote(f'India {" OR ".join(threat_keywords)} security OR threat')
        discovery_sources.append({
            "name": "regional_scout",
            "urls": [f"https://news.google.com/rss/search?q={q_threat}&hl=en-IN&gl=IN&ceid=IN:en"]
        })

        return discovery_sources
    
    def fetch_and_produce(self):
        """Fetch social feeds and add to Redis Stream."""
        total_produced = 0
        
        # Combine static sources and dynamic scouts
        active_sources = self.sources + self.generate_discovery_urls()
        
        for source in active_sources:
            source_name = source["name"]
            for url in source["urls"]:
                try:
                    logger.info(f"🔍 Scraping {source_name.capitalize()}: {url}")
                    # Reddit RSS often requires a User-Agent to avoid 429
                    feed = feedparser.parse(url, agent='Mozilla/5.0 (Windows NT 10.0; Win64; x64) OSINT-India/1.0')
                    
                    if feed.bozo:
                        logger.warning(f"⚠️ Feed parsing issue for {url}: {feed.bozo_exception}")

                    for entry in feed.entries[:15]: # Limit per cycle
                        # 1. Parse Data
                        title = entry.get('title', 'No Title')
                        link = entry.get('link', '')
                        content = entry.get('summary', '') or entry.get('description', '')
                        
                        # Clean up title for Reddit (it often includes subreddit prefix)
                        if source_name == "reddit" and " /r/" in title:
                            title = title.split(" /r/")[0]

                        payload = {
                            "id": generate_id(link, title),
                            "source": source_name,
                            "source_url": url,
                            "title": title,
                            "text": content,
                            "url": link,
                            "published_at": entry.get('published', datetime.now().isoformat()),
                            "ingested_at": datetime.now().isoformat(),
                            "metadata": json.dumps({
                                "author": entry.get('author', 'anonymous'),
                                "tags": [t.term for t in entry.get('tags', [])] if 'tags' in entry else []
                            })
                        }
                        
                        # 2. Push to Redis Stream
                        if self.redis_client:
                            self.redis_client.xadd(STREAM_KEY_RAW, payload, maxlen=1000)
                            total_produced += 1
                            
                except Exception as e:
                    logger.error(f"⚠️ Error processing {source_name} feed {url}: {e}")
                
                # Small sleep to be polite to servers
                time.sleep(1)
                
        logger.info(f"🚀 Social Cycle complete. Pushed {total_produced} events to Redis stream '{STREAM_KEY_RAW}'.")

def main():
    logger.info("🤖 Starting Social Ingestion Worker (Isolated Mode)...")
    
    redis_client = None
    while not redis_client:
        redis_client = get_redis_client()
        if not redis_client:
            logger.warning("Waiting for Redis (5s)...")
            time.sleep(5)
            
    scraper_agent = SocialScraperAgent(redis_client)
    
    try:
        while True:
            # Reload static configs every cycle
            scraper_agent.load_configs()
            
            scraper_agent.fetch_and_produce()
            logger.info("💤 Sleeping for 300 seconds (5 mins) to avoid rate limits...")
            time.sleep(300)
    except KeyboardInterrupt:
        logger.info("🛑 Social Ingestion Worker stopped.")

if __name__ == "__main__":
    main()
