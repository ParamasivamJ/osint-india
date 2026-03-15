from typing import List, Dict, Any
from pymongo import UpdateOne
import logging

class MongoDBConnector:
    def __init__(self, connection_string: str = "mongodb://localhost:27017/", db_name: str = "osint_india"):
        self.connection_string = connection_string
        self.db_name = db_name
        self.client = None
        self.db = None
        self.collection = None
        self.logger = logging.getLogger("mongo")
        self._connect()

    def _connect(self):
        """Establish connection to MongoDB"""
        try:
            from pymongo import MongoClient
            self.client = MongoClient(self.connection_string)
            self.db = self.client[self.db_name]
            self.collection = self.db['threat_alerts']
            self.logger.info("MongoDB connection established successfully")
            
            # Create indexes for better performance
            self.collection.create_index("id", unique=True)
            self.collection.create_index("source")
            self.collection.create_index("created_at")
            self.collection.create_index("threat_score")
            self.collection.create_index("is_threat")
            self.logger.info("MongoDB indexes created successfully")
            
        except Exception as e:
            self.logger.error(f"Failed to connect to MongoDB: {e}")
            raise

    def batch_save_events(self, events: List[Dict[str, Any]]):
        """Save multiple events to MongoDB with proper batch operation format."""
        if not events:
            self.logger.debug("No events to save in batch")
            return
        
        try:
            # Convert events to proper update operations
            operations = []
            saved_count = 0
            error_count = 0
            
            for event in events:
                # Ensure we have required fields and valid data
                if 'id' not in event:
                    self.logger.warning("Event missing 'id' field, skipping")
                    error_count += 1
                    continue
                
                # Clean the event data - remove any MongoDB operators that might cause issues
                cleaned_event = self._clean_event_data(event)
                
                # Create proper update operation
                operation = UpdateOne(
                    {'id': event['id']},  # Filter by unique ID
                    {'$set': cleaned_event},  # Update with cleaned data
                    upsert=True  # Insert if not exists
                )
                operations.append(operation)
                saved_count += 1
            
            if operations:
                # Execute bulk write operation
                result = self.collection.bulk_write(operations, ordered=False)
                self.logger.info(
                    f"Batch save successful: {len(operations)} events, "
                    f"inserted: {result.upserted_count}, "
                    f"matched: {result.matched_count}, "
                    f"modified: {result.modified_count}"
                )
                
                # Log summary
                if error_count > 0:
                    self.logger.warning(f"Batch save: {error_count} events skipped due to errors")
                    
            else:
                self.logger.warning("No valid operations to execute in batch save")
            
        except Exception as e:
            self.logger.error(f"Error in batch save: {e}")
            # Fallback: save individually with detailed error reporting
            self._fallback_individual_save(events)

    def _clean_event_data(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Clean event data to prevent MongoDB errors."""
        cleaned = event.copy()
        
        # Remove any MongoDB operators that might be in the data
        prohibited_keys = ['$set', '$unset', '$inc', '$push', '$pull', '$addToSet']
        for key in prohibited_keys:
            if key in cleaned:
                del cleaned[key]
        
        # Ensure datetime objects are properly handled
        datetime_fields = ['created_at', 'processed_at', 'published_at']
        for field in datetime_fields:
            if field in cleaned and hasattr(cleaned[field], 'isoformat'):
                # MongoDB can handle datetime objects directly
                # But we ensure it's in the proper format if needed
                pass
        
        # Remove any None values that might cause issues
        cleaned = {k: v for k, v in cleaned.items() if v is not None}
        
        return cleaned

    def _fallback_individual_save(self, events: List[Dict[str, Any]]):
        """Fallback to individual saves when batch operation fails."""
        self.logger.info("Falling back to individual event saves")
        
        success_count = 0
        error_count = 0
        
        for event in events:
            try:
                self.save_event(event)
                success_count += 1
            except Exception as e:
                self.logger.error(f"Failed to save individual event {event.get('id', 'unknown')}: {e}")
                error_count += 1
        
        self.logger.info(f"Fallback save completed: {success_count} successful, {error_count} failed")

    def save_event(self, event: Dict[str, Any]) -> bool:
        """Save a single event to MongoDB."""
        try:
            if 'id' not in event:
                self.logger.error("Event missing 'id' field, cannot save")
                return False
            
            # Clean the event data
            cleaned_event = self._clean_event_data(event)
            
            result = self.collection.update_one(
                {'id': event['id']},
                {'$set': cleaned_event},
                upsert=True
            )
            
            if result.upserted_id:
                self.logger.debug(f"Inserted new event: {event['id']}")
            else:
                self.logger.debug(f"Updated existing event: {event['id']}")
                
            return True
            
        except Exception as e:
            self.logger.error(f"Error saving single event {event.get('id', 'unknown')}: {e}")
            return False

    def get_historical_data(self, hours: int = 24, source: str = None) -> List[Dict[str, Any]]:
        """Get historical data for context analysis."""
        try:
            from datetime import datetime, timedelta
            
            # Calculate time threshold
            time_threshold = datetime.now() - timedelta(hours=hours)
            
            # Build query
            # FIX: Use processed_at as created_at might be missing in older records
            query = {'processed_at': {'$gte': time_threshold.isoformat()}} 
            if source:
                query['source'] = source
            
            # Get data sorted by date (newest first)
            # FIX: Sort by processed_at (ISO) because created_at might be an unsortable RSS string
            cursor = self.collection.find(query).sort('processed_at', -1).limit(1000)
            historical_data = list(cursor)
            
            # Remove MongoDB _id field from results
            for doc in historical_data:
                doc.pop('_id', None)
            
            self.logger.debug(f"Retrieved {len(historical_data)} historical documents")
            return historical_data
            
        except Exception as e:
            self.logger.error(f"Error getting historical data: {e}")
            return []
    def get_xai_statistics(self, hours: int = 24) -> Dict[str, Any]:
        """Get statistics about XAI explanations in the database."""
        try:
            from datetime import datetime, timedelta
            
            # Calculate time threshold
            time_threshold = datetime.now() - timedelta(hours=hours)
            
            # Total documents
            total_count = self.collection.count_documents({
                'created_at': {'$gte': time_threshold.isoformat() if hasattr(time_threshold, 'isoformat') else time_threshold}
            })
            
            # Documents with XAI explanations
            xai_count = self.collection.count_documents({
                'created_at': {'$gte': time_threshold.isoformat() if hasattr(time_threshold, 'isoformat') else time_threshold},
                'xai_explanation': {'$exists': True, '$ne': None}
            })
            
            # High threat documents with XAI
            high_threat_xai_count = self.collection.count_documents({
                'created_at': {'$gte': time_threshold.isoformat() if hasattr(time_threshold, 'isoformat') else time_threshold},
                'threat_score': {'$gte': 4.0},
                'xai_explanation': {'$exists': True, '$ne': None}
            })
            
            return {
                'total_documents': total_count,
                'xai_documents': xai_count,
                'high_threat_xai_documents': high_threat_xai_count,
                'xai_coverage': xai_count / total_count if total_count > 0 else 0,
                'high_threat_xai_coverage': high_threat_xai_count / total_count if total_count > 0 else 0
            }
            
        except Exception as e:
            self.logger.error(f"Error getting XAI statistics: {e}")
            return {}





    def close_connection(self):
        """Close MongoDB connection."""
        if self.client:
            self.client.close()
            self.logger.info("MongoDB connection closed")

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close_connection()

