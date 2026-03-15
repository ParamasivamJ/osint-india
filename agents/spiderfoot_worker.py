import os
import logging
import json
import time
import hashlib
import subprocess
from datetime import datetime
import redis

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger("spiderfoot-worker")

# Configuration
REDIS_HOST = 'localhost'
REDIS_PORT = 6379
STREAM_KEY_RAW = 'stream:osint:raw'
# Path to spiderfoot CLI (sf.py) - change this to your actual path
SPIDERFOOT_PATH = os.environ.get("SPIDERFOOT_PATH", "python sf.py")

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

def generate_id(source: str, data: str) -> str:
    """Generate a unique deterministic ID."""
    text_sig = source + data[:100] + datetime.now().strftime("%Y-%m-%d")
    return hashlib.sha1(text_sig.encode("utf-8")).hexdigest()

class SpiderFootAgent:
    """Agent responsible for running SpiderFoot scans and pushing results to Redis."""
    
    def __init__(self, redis_client):
        self.redis_client = redis_client
        self.targets = ["india.gov.in", "meity.gov.in"] # Example targets
        
    def run_scan(self, target):
        """Run a SpiderFoot scan and capture output."""
        logger.info(f"🕸️ Starting SpiderFoot scan for target: {target}")
        
        # In a real scenario, you'd output to JSON and parse it
        # Example: python sf.py -m s3_bucket,ipinfo -s <target> -q -o json
        try:
            # This is a placeholder for actual SpiderFoot CLI integration
            # We will simulate capturing high-level findings
            results = [
                {
                    "type": "Vulnerability",
                    "content": f"Found potential exposure on {target} subdomains.",
                    "score": 7.5
                },
                {
                    "type": "Information",
                    "content": f"Identified new IP ranges for {target}.",
                    "score": 2.0
                }
            ]
            
            for res in results:
                payload = {
                    "id": generate_id("spiderfoot", res["content"]),
                    "source": "spiderfoot",
                    "source_url": f"spiderfoot://scan/{target}",
                    "title": f"SpiderFoot: {res['type']} found for {target}",
                    "text": res["content"],
                    "url": f"https://{target}",
                    "published_at": datetime.now().isoformat(),
                    "ingested_at": datetime.now().isoformat(),
                    "metadata": json.dumps({
                        "target": target,
                        "finding_type": res["type"],
                        "original_score": res["score"]
                    })
                }
                
                if self.redis_client:
                    self.redis_client.xadd(STREAM_KEY_RAW, payload, maxlen=1000)
                    logger.info(f"🚀 Pushed SpiderFoot finding to Redis: {res['type']}")
                    
        except Exception as e:
            logger.error(f"⚠️ Error running SpiderFoot scan: {e}")

    def fetch_and_produce(self):
        """In a real implementation, this would trigger scans based on a schedule or events."""
        for target in self.targets:
            self.run_scan(target)
            # Sleep between targets
            time.sleep(5)

def main():
    logger.info("🤖 Starting SpiderFoot Ingestion Worker (Isolated Mode)...")
    
    redis_client = None
    while not redis_client:
        redis_client = get_redis_client()
        if not redis_client:
            logger.warning("Waiting for Redis (5s)...")
            time.sleep(5)
            
    agent = SpiderFootAgent(redis_client)
    
    try:
        # For now, we run once per cycle (e.g., once an hour)
        while True:
            agent.fetch_and_produce()
            logger.info("💤 SpiderFoot scan cycle complete. Sleeping for 3600 seconds...")
            time.sleep(3600)
    except KeyboardInterrupt:
        logger.info("🛑 SpiderFoot Worker stopped.")

if __name__ == "__main__":
    main()
