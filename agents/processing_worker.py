import os
import logging
import json
import time
import sys
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Any
from pymongo import MongoClient
import redis
import concurrent.futures

# Add project root to path for imports
ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
# Silence verbose HTTP library logging
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)

logger = logging.getLogger("processor-worker")

# Configuration
REDIS_HOST = 'localhost'
REDIS_PORT = 6379
MONGO_URI = 'mongodb://localhost:27017/'

STREAM_KEY_RAW = 'stream:osint:raw'
STREAM_KEY_ANALYZED = 'stream:osint:analyzed'
CONSUMER_GROUP = 'group:ai-processor-v2'
CONSUMER_NAME = "ai-worker-primary" # Static name to allow recovery of pending messages on restart

# AI Service Flags
VECTOR_SEARCH_ENABLED = False
LLM_ENABLED = False

# Import AI services
try:
    from agents.services.vector_service import get_vector_service
    VECTOR_SEARCH_ENABLED = True
except ImportError as e:
    logger.warning(f"Vector search service not available: {e}")

try:
    from agents.services.llm_service import get_llm_service
    LLM_ENABLED = True
except ImportError as e:
    logger.warning(f"LLM service not available: {e}")


# Import Unified Processor for cascading analysis
try:
    from orchestrator.processor import UnifiedProcessor
    HAS_UNIFIED_PROCESSOR = True
except Exception as e:
    HAS_UNIFIED_PROCESSOR = False
    logger.error(f"❌ Could not import UnifiedProcessor: {e}")
    import traceback
    logger.error(traceback.format_exc())

class AIProcessorAgent:
    def __init__(self):
        # 1. Connect to Redis
        self.redis_client = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)
        
        # Initialize Consumer Group
        try:
            self.redis_client.xgroup_create(STREAM_KEY_RAW, CONSUMER_GROUP, id='0', mkstream=True)
            logger.info(f"✅ Created Consumer Group: {CONSUMER_GROUP}")
        except redis.exceptions.ResponseError as e:
            if "BUSYGROUP" in str(e):
                logger.info(f"ℹ️ Consumer Group {CONSUMER_GROUP} already exists.")
            else:
                logger.error(f"❌ Redis Group Error: {e}")

        # 2. Initialize Unified Processor (handles AI and Mongo)
        self.processor = None
        if HAS_UNIFIED_PROCESSOR:
            try:
                self.processor = UnifiedProcessor(
                    use_cascading=True, 
                    enable_xai=True
                )
                logger.info("✅ Unified Processor initialized (Cascading mode)")
            except Exception as e:
                logger.error(f"Failed to initialize UnifiedProcessor: {e}")

        # 3. Optional: Vector Search service for RAG indexing
        self.vector_service = None
        if VECTOR_SEARCH_ENABLED:
            try:
                from agents.services.vector_service import get_vector_service
                self.vector_service = get_vector_service()
                logger.info("✅ Vector Search service (indexing only) enabled")
            except Exception as e:
                logger.warning(f"Vector search service init failed: {e}")
        
        # 4. Thread Pool for Parallel Processing
        self.executor = concurrent.futures.ThreadPoolExecutor(max_workers=3)
        
        logger.info("✅ AI Processor Agent Initialized (Redis Streams + Unified Cascade)")

    def is_duplicate(self, event_id: str) -> bool:
        """Check if event_id exists in Redis cache (Dedup)."""
        if not event_id: return False
        if self.redis_client.exists(f"seen:{event_id}"):
            return True
        self.redis_client.setex(f"seen:{event_id}", 86400, "1") # Expire in 24h
        return False

    def analyze_event(self, raw_event: Dict[str, Any]) -> Dict[str, Any]:
        """AI-powered threat analysis using Unified Processor (Cascading)."""
        source = raw_event.get("source", "unknown")
        
        if self.processor:
            # Use the cascading orchestrator
            return self.processor.process_single_document(raw_event, source)
        else:
            # Fallback to local heuristics if processor is unavailable
            analysis = self._heuristic_fallback(raw_event.get("title", ""), raw_event.get("text", ""))
            return {
                **raw_event,
                **analysis,
                "processed_at": datetime.now().isoformat(),
                "created_at": raw_event.get("published_at", datetime.now().isoformat()),
                "processor_version": "v2-fallback",
                "rag_context_used": False
            }
    
    def _heuristic_fallback(self, title: str, text: str) -> Dict[str, Any]:
        """Simple heuristic analysis as fallback."""
        full_text = f"{title} {text}".lower()
        score = 0.0
        threat_type = "none"
        
        if any(kw in full_text for kw in ["attack", "blast", "terror", "bomb"]):
            score = 8.5
            threat_type = "terrorism"
        elif any(kw in full_text for kw in ["hack", "breach", "cyber"]):
            score = 7.0
            threat_type = "cyber"
        elif any(kw in full_text for kw in ["protest", "riot"]):
            score = 6.0
            threat_type = "civil_unrest"
        
        return {"threat_score": score, "threat_type": threat_type, "analysis_method": "heuristic"}

    def _process_single_message(self, message_id: str, data: Dict[str, Any]):
        """Process a single message and ACK it on success."""
        try:
            # 1. Parse Event
            raw_event = data
            event_id = raw_event.get("id")
            
            # Deduplication
            if self.is_duplicate(event_id):
                logger.debug(f"♻️ Skipping duplicate: {event_id}")
                self.redis_client.xack(STREAM_KEY_RAW, CONSUMER_GROUP, message_id)
                return

            # Process (Cascading AI)
            logger.info(f"⚡ Analyzing: {raw_event.get('title', 'No Title')[:50]}...")
            analyzed_event = self.analyze_event(raw_event)
            
            # Storage
            # Note: self.processor already saved to MongoDB
            
            # b. Redis Stream (Output)
            # Redis XADD does not support booleans. Convert complex types to JSON, bools to str.
            redis_payload = {}
            for k, v in analyzed_event.items():
                if isinstance(v, (list, dict)):
                    redis_payload[k] = json.dumps(v)
                elif isinstance(v, bool):
                    redis_payload[k] = str(v)
                else:
                    redis_payload[k] = v
                    
            self.redis_client.xadd(STREAM_KEY_ANALYZED, redis_payload, maxlen=1000)
            
            # c. Vector Index
            if self.vector_service and analyzed_event['threat_score'] >= 3.0:
                self.vector_service.index_event(analyzed_event)
            
            logger.info(f"✅ Processed & Saved: Score {analyzed_event['threat_score']}")
            
            # ACKNOWLEDGE Message
            self.redis_client.xack(STREAM_KEY_RAW, CONSUMER_GROUP, message_id)
            
        except Exception as e:
            logger.error(f"❌ Error processing message {message_id}: {e}")
            # ACK to prevent infinite loops on malformed data
            self.redis_client.xack(STREAM_KEY_RAW, CONSUMER_GROUP, message_id)

    def run(self):
        logger.info(f"🧠 AI Processor Agent Listening on {STREAM_KEY_RAW} (Parallel Mode)...")
        
        # --- RECOVERY PHASE ---
        try:
            pending_entries = self.redis_client.xreadgroup(
                CONSUMER_GROUP, CONSUMER_NAME, {STREAM_KEY_RAW: '0'}, count=50, block=None
            )
            
            if pending_entries:
                for stream, messages in pending_entries:
                    count = len(messages)
                    if count > 0:
                        logger.info(f"🔄 RECOVERING {count} pending messages from previous session...")
                        futures = []
                        for message_id, data in messages:
                            future = self.executor.submit(self._process_single_message, message_id, data)
                            futures.append(future)
                        concurrent.futures.wait(futures)
                        logger.info("✅ Recovery complete.")
            else:
                logger.info("✅ No pending messages to recover.")
                
        except Exception as e:
            logger.error(f"⚠️ Recovery phase warning: {e}")

        # --- MAIN LOOP ---
        logger.info("👂 Waiting for new events...")
        last_heartbeat = time.time()
        
        while True:
            try:
                # Heartbeat
                if time.time() - last_heartbeat > 30:
                    logger.info("💓 Processor is alive - waiting for feed data...")
                    last_heartbeat = time.time()

                # Read New Messages
                entries = self.redis_client.xreadgroup(
                    CONSUMER_GROUP, CONSUMER_NAME, {STREAM_KEY_RAW: '>'}, count=5, block=2000
                )
                
                if not entries:
                    continue 
                
                for stream, messages in entries:
                    logger.info(f"📥 Received batch of {len(messages)} events")
                    futures = []
                    for message_id, data in messages:
                        future = self.executor.submit(self._process_single_message, message_id, data)
                        futures.append(future)
                    
                    # Process batch results
                    for future in concurrent.futures.as_completed(futures):
                        try:
                            future.result() 
                        except Exception as exc:
                            logger.error(f"❌ Thread exception: {exc}")

            except Exception as e:
                logger.warning(f"⚠️ Redis Loop Error: {e}. Sleeping 5s...")
                time.sleep(5)

if __name__ == "__main__":
    # Wait for Redis
    time.sleep(5) 
    agent = AIProcessorAgent()
    agent.run()
