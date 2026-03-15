# orchestrator/processor.py
from typing import List, Dict, Any, Optional
import logging
from concurrent.futures import ThreadPoolExecutor, TimeoutError
import threading
from datetime import datetime

# Import both orchestrators for flexibility
from agents.filter.threat_analysis_orchestrator import get_cascading_orchestrator
from storage.mongodb_connector import MongoDBConnector
from config.processing_config import ProcessingConfig

logger = logging.getLogger(__name__)

class UnifiedProcessor:
    """
    Main processing orchestrator for all data sources.
    Now uses cascading analysis for optimal performance.
    """
    
    def __init__(self, use_cascading: bool = True, use_gpu: bool = False, enable_xai: bool = True):
        """
        Initialize processor with choice of analysis strategy.
        
        Args:
            use_cascading: Use optimized cascading analysis (recommended)
            use_gpu: Enable GPU acceleration for heavy components
            enable_xai: Enable Explainable AI explanations
        """
        self.config = ProcessingConfig()
        self.db = MongoDBConnector()  # MongoDB connector
        self.use_cascading = use_cascading
        self.enable_xai = enable_xai
        
        # Choose orchestrator based on configuration
        if use_cascading:
            self.orchestrator = get_cascading_orchestrator(use_gpu=use_gpu, enable_xai=enable_xai)
            logger.info(f"Initialized UnifiedProcessor with CascadingThreatOrchestrator (XAI: {enable_xai})")
        else:
            # Legacy orchestrator doesn't support XAI
            from agents.filter.threat_analysis_orchestrator import ThreatAnalysisOrchestrator
            self.orchestrator = ThreatAnalysisOrchestrator(use_gpu=use_gpu)
            logger.info("Initialized UnifiedProcessor with Legacy ThreatAnalysisOrchestrator")
            
        self._lock = threading.Lock()
        self._performance_stats = {
            "documents_processed": 0,
            "processing_times": [],
            "threats_detected": 0,
            "processing_levels": {},
            "xai_explanations_generated": 0
        }
        
    def process_documents(self, documents: List[Dict[str, Any]], 
                         source: str,
                         batch_size: Optional[int] = None,
                         max_workers: Optional[int] = None) -> List[Dict[str, Any]]:
        """
        Process multiple documents with optimized batch processing.
        
        Args:
            documents: List of documents to process
            source: Data source identifier
            batch_size: Override default batch size
            max_workers: Override default worker count
            
        Returns:
            List of processed documents with threat analysis
        """
        if not documents:
            logger.info("No documents to process")
            return []
        
        # Use configured batch size if not provided
        if batch_size is None:
            batch_size = self.config.get_batch_size()
            
        if max_workers is None:
            max_workers = self.config.get_max_workers()
        
        logger.info(f"Processing {len(documents)} documents from {source} in batches of {batch_size} (XAI: {self.enable_xai})")
        
        # Get historical data once for all batches
        historical_data = self._get_historical_data(source)
        
        results = []
        total_batches = (len(documents) + batch_size - 1) // batch_size
        
        for batch_num, i in enumerate(range(0, len(documents), batch_size), 1):
            batch = documents[i:i + batch_size]
            batch_id = f"{i}-{min(i+batch_size, len(documents))}"
            
            logger.debug(f"Processing batch {batch_num}/{total_batches} ({len(batch)} documents)")
            
            try:
                start_time = datetime.now()
                
                # Process batch with timeout
                batch_results = self._process_batch_with_timeout(
                    batch, historical_data, max_workers
                )
                
                processing_time = (datetime.now() - start_time).total_seconds()
                
                # Update performance stats
                self._update_performance_stats(batch_results, processing_time)
                
                results.extend(batch_results)
                
                # Save results to DB
                self._save_batch_to_db(batch_results, source)
                
                # Log XAI statistics for this batch
                xai_count = sum(1 for r in batch_results if r.get("xai_explanation") is not None)
                logger.info(f"Batch {batch_num}/{total_batches} completed in {processing_time:.2f}s - "
                           f"Threats: {sum(1 for r in batch_results if r.get('is_threat', False))}, "
                           f"XAI Explanations: {xai_count}")
                
            except TimeoutError:
                logger.warning(f"Batch {batch_num} ({batch_id}) timed out")
                error_results = self._create_error_results(batch, "timeout")
                results.extend(error_results)
                
            except Exception as e:
                logger.error(f"Error processing batch {batch_num} ({batch_id}): {e}")
                error_results = self._create_error_results(batch, str(e))
                results.extend(error_results)
        
        total_xai = sum(1 for r in results if r.get("xai_explanation") is not None)
        logger.info(f"Completed processing {len(documents)} documents. "
                   f"Total threats detected: {self._performance_stats['threats_detected']}, "
                   f"XAI explanations generated: {total_xai}")
        
        return results

    def process_single_document(self, document: Dict[str, Any], 
                               source: str,
                               use_full_analysis: bool = False) -> Dict[str, Any]:
        """
        Process a single document with optional full analysis.
        
        Args:
            document: Single document to process
            source: Data source identifier
            use_full_analysis: Force full analysis (bypass cascading)
            
        Returns:
            Processed document with threat analysis
        """
        logger.debug(f"Processing single document from {source}: {document.get('title', 'No title')[:50]}...")
        
        # Use MongoDB connector for historical data
        historical_data = self._get_historical_data(source)
        
        start_time = datetime.now()
        
        try:
            result = self.orchestrator.analyze_document(document, historical_data)
            
            processing_time = (datetime.now() - start_time).total_seconds()
            
            # Update performance stats
            self._performance_stats["documents_processed"] += 1
            self._performance_stats["processing_times"].append(processing_time)
            if result.get("is_threat"):
                self._performance_stats["threats_detected"] += 1
            if result.get("xai_explanation"):
                self._performance_stats["xai_explanations_generated"] += 1
                
            processing_level = result.get("processing_level", "unknown")
            self._performance_stats["processing_levels"][processing_level] = \
                self._performance_stats["processing_levels"].get(processing_level, 0) + 1
            
            # Save to DB
            self._save_single_to_db(result, source)
            
            xai_status = "with XAI" if result.get("xai_explanation") else "without XAI"
            logger.debug(f"Single document processed in {processing_time:.2f}s - "
                        f"Threat: {result.get('is_threat')}, Score: {result.get('threat_score')}, {xai_status}")
            
            return result
            
        except Exception as e:
            logger.error(f"Error processing single document: {e}")
            error_result = self._create_error_result(document, str(e))
            self._save_single_to_db(error_result, source)
            return error_result

    def _process_batch_with_timeout(self, 
                                   batch: List[Dict[str, Any]], 
                                   historical_data: List[Dict[str, Any]],
                                   max_workers: int) -> List[Dict[str, Any]]:
        """Process batch with configurable timeout."""
        timeout = self.config.get_timeout()
        
        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(
                self.orchestrator.batch_analyze_documents, 
                batch, 
                max_workers=max_workers,
                historical_data=historical_data
            )
            return future.result(timeout=timeout)

    def _get_historical_data(self, source: str) -> List[Dict[str, Any]]:
        """Get historical data for context analysis using MongoDB connector."""
        try:
            # Use the MongoDB connector's method to get historical data
            hours = getattr(self.config, 'HISTORICAL_DATA_HOURS', 24)  # Default to 24 hours
            historical_data = self.db.get_historical_data(hours=hours, source=source)
            logger.debug(f"Retrieved {len(historical_data)} historical documents from {source}")
            return historical_data
        except Exception as e:
            logger.warning(f"Failed to get historical data from MongoDB: {e}")
            return []  # Return empty list if there's an error

    def _save_batch_to_db(self, batch_results: List[Dict[str, Any]], source: str):
        """Save batch results to database with error handling."""
        try:
            # Filter out error documents before saving
            valid_results = [
                r for r in batch_results 
                if not r.get("processing_error") or r.get("threat_score", 0) > 0
            ]
            
            if valid_results:
                # Use MongoDB connector's batch save method
                self.db.batch_save_events(valid_results)
                logger.debug(f"Saved {len(valid_results)} documents to database")
                
        except Exception as e:
            logger.error(f"Failed to save batch to database: {e}")
            # Mark documents with DB error but don't fail the entire batch
            for result in batch_results:
                result["db_save_error"] = str(e)

    def _save_single_to_db(self, result: Dict[str, Any], source: str):
        """Save single result to database using MongoDB connector."""
        try:
            if not result.get("processing_error") or result.get("threat_score", 0) > 0:
                # Use MongoDB connector's save method
                self.db.save_event(result)
        except Exception as e:
            logger.error(f"Failed to save single document to database: {e}")
            result["db_save_error"] = str(e)

    def _create_error_results(self, documents: List[Dict[str, Any]], error: str) -> List[Dict[str, Any]]:
        """Create error results for failed batch processing."""
        return [self._create_error_result(doc, error) for doc in documents]

    def _create_error_result(self, document: Dict[str, Any], error: str) -> Dict[str, Any]:
        """Create error result for single document."""
        return {
            **document,
            "processing_error": error,
            "threat_score": 0.0,
            "is_threat": False,
            "processed_at": datetime.now().isoformat(),
            "processing_level": "error"
        }

    def _update_performance_stats(self, batch_results: List[Dict[str, Any]], processing_time: float):
        """Update performance statistics."""
        self._performance_stats["documents_processed"] += len(batch_results)
        self._performance_stats["processing_times"].append(processing_time)
        
        threats_in_batch = sum(1 for r in batch_results if r.get("is_threat", False))
        self._performance_stats["threats_detected"] += threats_in_batch
        
        xai_in_batch = sum(1 for r in batch_results if r.get("xai_explanation") is not None)
        self._performance_stats["xai_explanations_generated"] += xai_in_batch
        
        # Track processing levels
        for result in batch_results:
            level = result.get("processing_level", "unknown")
            self._performance_stats["processing_levels"][level] = \
                self._performance_stats["processing_levels"].get(level, 0) + 1

    def get_performance_stats(self) -> Dict[str, Any]:
        """Get comprehensive performance statistics."""
        processing_times = self._performance_stats["processing_times"]
        avg_time = sum(processing_times) / len(processing_times) if processing_times else 0
        
        stats = {
            "documents_processed": self._performance_stats["documents_processed"],
            "threats_detected": self._performance_stats["threats_detected"],
            "xai_explanations_generated": self._performance_stats.get("xai_explanations_generated", 0),
            "threat_ratio": (
                self._performance_stats["threats_detected"] / 
                max(1, self._performance_stats["documents_processed"])
            ),
            "xai_coverage": (
                self._performance_stats.get("xai_explanations_generated", 0) / 
                max(1, self._performance_stats["documents_processed"])
            ),
            "average_processing_time": round(avg_time, 3),
            "processing_levels": self._performance_stats["processing_levels"],
            "orchestrator_type": "cascading" if self.use_cascading else "legacy",
            "xai_enabled": self.enable_xai,
        }
        
        # Add performance improvement if method exists
        if hasattr(self, '_calculate_performance_improvement'):
            stats["performance_improvement"] = self._calculate_performance_improvement()
        else:
            stats["performance_improvement"] = 0.0
            
        return stats

    def _calculate_performance_improvement(self) -> Optional[float]:
        """Calculate performance improvement from cascading analysis."""
        if not self._performance_stats["processing_levels"]:
            return None
            
        total_docs = self._performance_stats["documents_processed"]
        if total_docs == 0:
            return None
            
        # Estimate time savings based on processing levels
        level_weights = {
            "keyword_only": 0.1,      # 10% of full processing time
            "context_filtered": 0.15,  # 15% of full processing time  
            "nlp_enhanced": 0.4,      # 40% of full processing time
            "full_ai": 1.0,           # 100% of full processing time
            "forced_full": 1.0,       # 100% of full processing time
            "error": 0.05             # 5% of full processing time
        }
        
        # Calculate weighted average processing load
        weighted_load = 0
        for level, count in self._performance_stats["processing_levels"].items():
            weight = level_weights.get(level, 0.5)  # Default 50% for unknown levels
            weighted_load += (count / total_docs) * weight
            
        # Improvement = 1 - current_load (since legacy was 1.0 for all)
        improvement = (1.0 - weighted_load) * 100
        return round(improvement, 1)

    def update_orchestrator_thresholds(self, 
                                     stage1_exit: Optional[float] = None,
                                     stage2_exit: Optional[float] = None,
                                     stage3_exit: Optional[float] = None,
                                     final_threat: Optional[float] = None):
        """
        Update cascading analysis thresholds dynamically.
        Only works when using cascading orchestrator.
        """
        if not self.use_cascading:
            logger.warning("Threshold updates only available with cascading orchestrator")
            return
            
        if hasattr(self.orchestrator, 'update_thresholds'):
            self.orchestrator.update_thresholds(
                stage1_exit=stage1_exit,
                stage2_exit=stage2_exit, 
                stage3_exit=stage3_exit,
                final_threat=final_threat
            )
            logger.info("Updated orchestrator thresholds")
        else:
            logger.warning("Current orchestrator doesn't support threshold updates")

    def switch_orchestrator(self, use_cascading: bool, use_gpu: bool = False, enable_xai: bool = True):
        """
        Switch between cascading and legacy orchestrators at runtime.
        
        Args:
            use_cascading: Use cascading analysis if True, legacy if False
            use_gpu: Enable GPU acceleration
            enable_xai: Enable Explainable AI explanations
        """
        with self._lock:
            self.use_cascading = use_cascading
            self.enable_xai = enable_xai
            if use_cascading:
                self.orchestrator = get_cascading_orchestrator(use_gpu=use_gpu, enable_xai=enable_xai)
            else:
                from agents.filter.threat_analysis_orchestrator import ThreatAnalysisOrchestrator
                self.orchestrator = ThreatAnalysisOrchestrator(use_gpu=use_gpu)
                
            logger.info(f"Switched to {'cascading' if use_cascading else 'legacy'} orchestrator (XAI: {enable_xai})")

    def cleanup(self):
        """Cleanup resources and log final stats."""
        stats = self.get_performance_stats()
        logger.info(f"UnifiedProcessor shutdown - Final stats: {stats}")


# Factory function for easy creation
def create_processor(use_cascading: bool = True, use_gpu: bool = False, enable_xai: bool = True) -> UnifiedProcessor:
    """Create a new UnifiedProcessor with specified configuration."""
    return UnifiedProcessor(use_cascading=use_cascading, use_gpu=use_gpu, enable_xai=enable_xai)