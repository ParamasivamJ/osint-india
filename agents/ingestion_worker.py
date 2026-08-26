import yaml
import logging
import json
import time
import hashlib
import redis
import feedparser
from datetime import datetime, timezone
from dateutil.parser import parse as dateparse
from pathlib import Path

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger("ingestion-worker")

# Configuration
REDIS_HOST = 'localhost'
REDIS_PORT = 6379
STREAM_KEY_RAW = 'stream:osint:raw'
MAX_AGE_HOURS = 48  # Skip RSS entries older than this many hours

def get_redis_client():
    """Create and return a Redis client."""
    try:
        client = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)
        # Ping to check connection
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

class RSSScraperAgent:
    """Agent responsible for scraping RSS feeds and pushing raw data to Redis Streams."""
    
    def __init__(self, redis_client, config_path="config/sources.yaml"):
        self.redis_client = redis_client
        self.config_path = Path(config_path)
        self.feeds = []
        self.load_config()
    
    def load_config(self):
        """Load feeds from configuration file."""
        try:
            if not self.config_path.exists():
                logger.error(f"❌ Configuration file not found: {self.config_path}")
                return

            with open(self.config_path, 'r', encoding='utf-8') as f:
                config = yaml.safe_load(f)
            
            rss_config = config.get("sources", {}).get("rss", {})
            if rss_config.get("enabled", True):
                self.feeds = rss_config.get("feeds", [])
                logger.info(f"✅ Loaded {len(self.feeds)} feeds from {self.config_path}")
            else:
                self.feeds = []
                logger.warning("⚠️ RSS sources are disabled in config")
        except Exception as e:
            logger.error(f"❌ Error loading configuration: {e}")
    
    def fetch_and_produce(self):
        """Fetch feeds and add to Redis Stream."""
        total_produced = 0
        
        for url in self.feeds:
            try:
                logger.info(f"🔍 Scraping: {url}")
                feed = feedparser.parse(url)
                
                for entry in feed.entries[:10]: # Limit to 10 latest per cycle
                    # Date freshness check — skip entries older than MAX_AGE_HOURS
                    published_str = entry.get('published', '')
                    try:
                        pub_date = dateparse(published_str)
                        if pub_date.tzinfo is None:
                            pub_date = pub_date.replace(tzinfo=timezone.utc)
                        age_hours = (datetime.now(timezone.utc) - pub_date).total_seconds() / 3600
                        if age_hours > MAX_AGE_HOURS:
                            logger.debug(f"⏭️ Skipping stale entry ({age_hours:.0f}h old): {entry.get('title', '')[:50]}")
                            continue
                    except Exception:
                        pass  # If date parsing fails, keep the entry (benefit of the doubt)

                    # 1. Parse Data
                    payload = {
                        "id": generate_id(entry.get('link', ''), entry.get('title', '')),
                        "source": "rss",
                        "source_url": url,
                        "title": entry.get('title', ''),
                        "text": entry.get('summary', '') or entry.get('description', ''),
                        "url": entry.get('link', ''),
                        "published_at": published_str or str(datetime.now()),
                        "ingested_at": datetime.now().isoformat(),
                        "metadata": json.dumps({"tags": [t.term for t in entry.get('tags', [])]}) # Redis streams store strings
                    }
                    
                    # 2. Push to Redis Stream
                    if self.redis_client:
                        # Redis XADD: Adds entry to a stream
                        # MAXLEN ~1000 to prevent infinite growth
                        self.redis_client.xadd(STREAM_KEY_RAW, payload, maxlen=1000)
                        total_produced += 1
                        
            except Exception as e:
                logger.error(f"⚠️ Error processing feed {url}: {e}")
                
        logger.info(f"🚀 Cycle complete. Pushed {total_produced} events to Redis stream '{STREAM_KEY_RAW}'.")

def main():
    logger.info("🤖 Starting Ingestion Worker (Agent - Redis Edition)...")
    
    # Wait for Redis to be ready
    redis_client = None
    while not redis_client:
        redis_client = get_redis_client()
        if not redis_client:
            logger.warning("Waiting for Redis (5s)...")
            time.sleep(5)
            
    scraper_agent = RSSScraperAgent(redis_client)
    
    # Main Loop
    try:
        while True:
            # Reload config every cycle to pick up changes
            scraper_agent.load_config()
            scraper_agent.fetch_and_produce()
            logger.info("💤 Sleeping for 60 seconds...")
            time.sleep(60)
    except KeyboardInterrupt:
        logger.info("🛑 Ingestion Worker stopped.")

if __name__ == "__main__":
    main()
