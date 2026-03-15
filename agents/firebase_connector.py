import os
import logging
import json
import time
from typing import Dict, Any

import firebase_admin
from firebase_admin import credentials, firestore
import redis

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger("firebase-connector")

# Configuration
REDIS_HOST = 'localhost'
REDIS_PORT = 6379
STREAM_KEY_ANALYZED = 'stream:osint:analyzed'
CONSUMER_GROUP = 'group:firebase-sync'
CONSUMER_NAME = f"worker-fb-{os.getpid()}"

# Firebase Config
FIREBASE_CRED_PATH = r"C:\Users\Hp\Desktop\osint-india\config\firebase_credentials.json"
COLLECTION_NAME = 'threat_events'

class FirebaseConnectorAgent:
    def __init__(self):
        # 1. Initialize Firebase
        if not os.path.exists(FIREBASE_CRED_PATH):
            logger.error(f"❌ Firebase credentials not found at {FIREBASE_CRED_PATH}")
            logger.warning("Agent will run in DRY RUN mode (printing only).")
            self.db = None
        else:
            try:
                cred = credentials.Certificate(FIREBASE_CRED_PATH)
                firebase_admin.initialize_app(cred)
                self.db = firestore.client()
                logger.info("✅ Connected to Firebase Firestore.")
            except Exception as e:
                logger.error(f"❌ Failed to initialize Firebase: {e}")
                self.db = None
        
        # 2. Connect to Redis
        self.redis_client = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)
        
        # Initialize Consumer Group
        try:
            self.redis_client.xgroup_create(STREAM_KEY_ANALYZED, CONSUMER_GROUP, id='0', mkstream=True)
            logger.info(f"✅ Created Consumer Group: {CONSUMER_GROUP}")
        except redis.exceptions.ResponseError as e:
            if "BUSYGROUP" in str(e):
                logger.info(f"ℹ️ Consumer Group {CONSUMER_GROUP} already exists.")
            else:
                logger.error(f"❌ Redis Group Error: {e}")

    def push_to_firebase(self, event: Dict[str, Any]):
        """Push high-score events to Firestore."""
        if not self.db:
            logger.info(f"[DRY RUN] Would push event: {event.get('title')} (Score: {event.get('threat_score')})")
            return

        try:
            self.db.collection(COLLECTION_NAME).add({
                **event,
                "synced_at": firestore.SERVER_TIMESTAMP
            })
            logger.info(f"🔥 Pushed to Firebase: {event.get('title')}")
        except Exception as e:
            logger.error(f"❌ Failed to push to Firebase: {e}")

    def run(self):
        logger.info(f"🚀 Firebase Connector Agent Listening on {STREAM_KEY_ANALYZED}...")
        
        while True:
            try:
                # Read from Consumer Group
                entries = self.redis_client.xreadgroup(
                    CONSUMER_GROUP, CONSUMER_NAME, {STREAM_KEY_ANALYZED: '>'}, count=1, block=2000
                )
                
                if not entries:
                    continue

                for stream, messages in entries:
                    for message_id, data in messages:
                        try:
                            # Parse Event
                            # Data coming from Processing Worker is dict (possibly with JSON strings for complex fields)
                            event = data
                            
                            # Normalize threat_score to float
                            threat_score = float(event.get('threat_score', 0))
                            
                            # Filter: Only push relevant threats
                            if threat_score >= 5.0:
                                logger.info(f"⚡ High Threat Detected ({threat_score}). Syncing...")
                                self.push_to_firebase(event)
                            else:
                                logger.debug(f"Skipping low threat ({threat_score})")
                            
                            # ACK
                            self.redis_client.xack(STREAM_KEY_ANALYZED, CONSUMER_GROUP, message_id)
                            
                        except Exception as e:
                            logger.error(f"❌ Error processing event {message_id}: {e}")
                            self.redis_client.xack(STREAM_KEY_ANALYZED, CONSUMER_GROUP, message_id)

            except Exception as e:
                logger.warning(f"⚠️ Redis Loop Error: {e}. Sleeping 5s...")
                time.sleep(5)

if __name__ == "__main__":
    time.sleep(5)
    agent = FirebaseConnectorAgent()
    agent.run()
