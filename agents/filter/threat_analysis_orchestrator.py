# agents/filter/threat_analysis_orchestrator.py
import logging
from typing import Dict, List, Any, Optional
from datetime import datetime
import threading
from functools import lru_cache

from .content_rules import ThreatLexicon  
from .contextFilter import ContextFilter  
from .advanced_nlp import AdvancedNLPProcessor
from .ai_threat_scorer import AIThreatScorer
from .context_analyzer import ContextAnalyzer
from .xai_explainer import XAIThreatExplainer
from shared.utils.geocoder import geocode_location, extract_geo_from_text
logger = logging.getLogger(__name__)

class ProcessingConfig:
    """Configuration for cascading analysis thresholds"""
    # Stage exit thresholds
    STAGE1_KEYWORD_EXIT = 1.5    # Exit after keywords if score < 1.5 (60% of documents)
    STAGE2_CONTEXT_EXIT = 3.0    # Exit after context if score < 3.0 (80% total eliminated)
    STAGE3_NLP_EXIT = 5.0        # Exit after NLP if score < 5.0 (90% total eliminated)
    FINAL_THREAT_THRESHOLD = 6.0 # Minimum for "is_threat": True
    NOISE_FLOOR = 0.5            # Below this = tagged as noise for dashboard hiding
    
    # Performance settings
    LAZY_LOAD_HEAVY_COMPONENTS = True
    BATCH_SIZE_FOR_PARALLEL = 10
    MAX_WORKERS = 8

class CascadingThreatOrchestrator:
    """
    Optimized orchestrator with cascading analysis and early termination.
    Eliminates 80-90% of unnecessary processing for non-threat documents.
    """
    
    def __init__(self, use_gpu: bool = False,enable_xai: bool = True):
        """Initialize with lazy loading for heavy components."""
        self.config = ProcessingConfig()
        self.use_gpu = use_gpu
        self.enable_xai = enable_xai
        
        # Always load lightweight components
        self.lexicon = ThreatLexicon()
        self.context_filter = ContextFilter()
        
        # Lazy load heavy components
        self._nlp_processor = None
        self._ai_scorer = None  
        self._context_analyzer = None
        self._xai_explainer = None
        self._lock = threading.Lock()
    @property
    def xai_explainer(self):
        """Lazy load XAI explainer only when needed and enabled"""
        if self._xai_explainer is None and self.enable_xai:
            with self._lock:
                if self._xai_explainer is None and self.enable_xai:
                    self._xai_explainer = XAIThreatExplainer()
                    logger.info("Lazy loaded XAIThreatExplainer")
        return self._xai_explainer
        
    @property
    def nlp_processor(self):
        """Lazy load NLP processor only when needed"""
        if self._nlp_processor is None:
            with self._lock:
                if self._nlp_processor is None:
                    self._nlp_processor = AdvancedNLPProcessor(use_gpu=self.use_gpu)
                    logger.info("Lazy loaded AdvancedNLPProcessor")
        return self._nlp_processor
    
    @property
    def ai_scorer(self):
        """Lazy load AI scorer only when needed"""
        if self._ai_scorer is None:
            with self._lock:
                if self._ai_scorer is None:
                    self._ai_scorer = AIThreatScorer()
                    self._ai_scorer.set_nlp_processor(self.nlp_processor)
                    logger.info("Lazy loaded AIThreatScorer")
        return self._ai_scorer
    
    @property
    def context_analyzer(self):
        """Lazy load context analyzer only when needed"""
        if self._context_analyzer is None:
            with self._lock:
                if self._context_analyzer is None:
                    self._context_analyzer = ContextAnalyzer()
                    logger.info("Lazy loaded ContextAnalyzer")
        return self._context_analyzer

    def analyze_document(self, document: Dict[str, Any], 
                        historical_data: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        """
        Analyze document with cascading early termination and XAI explanations.
        """
        try:
            text = self._extract_text(document)
            if not text:
                return self._finalize_document(document, 0.0, False, "no_text")
            
            # STAGE 1: Ultra-fast keyword analysis (handles ~60% of documents)
            keyword_result = self.lexicon.score_text(text)
            current_score = keyword_result["threat_score"]
            # print(f"DEBUG: Stage 1 Score: {current_score} for {document.get('title')}")
            
            if current_score < self.config.STAGE1_KEYWORD_EXIT:
                # print(f"DEBUG: Exiting at Stage 1 for {document.get('title')}")
                return self._finalize_document(
                    document, current_score, False, "keyword_only", 
                    keyword_result, None, None, None
                )
            
            # STAGE 2: Context filtering (handles ~30% more - 90% total eliminated)
            temp_doc = {**document, **keyword_result}
            temp_doc = self.context_filter.apply_context_filter(temp_doc)
            current_score = temp_doc["threat_score"]
            
            if current_score < self.config.STAGE2_CONTEXT_EXIT:
                return self._finalize_document(
                    temp_doc, current_score, False, "context_filtered",
                    keyword_result, None, None, None
                )
            
            # STAGE 3: NLP processing (handles ~8% - 92% total eliminated)
            nlp_results = self.nlp_processor.process_text(text)
            nlp_threat_score = nlp_results.get("threat_confidence", 0) * 10
            
            # Weighted combination: 60% keyword, 40% NLP
            combined_score = (current_score * 0.6) + (nlp_threat_score * 0.4)
            
            if combined_score < self.config.STAGE3_NLP_EXIT:
                return self._finalize_document(
                    temp_doc, combined_score, combined_score >= self.config.FINAL_THREAT_THRESHOLD, 
                    "nlp_enhanced", keyword_result, nlp_results, None, None
                )
            
            # STAGE 4: Heavy AI analysis (Groq LLM) (only ~5-8% reach here)
            try:
                from agents.services.llm_service import get_llm_service
                llm_service = get_llm_service()
                
                # Call LLM for final scoring and rich XAI
                llm_result = llm_service.analyze_threat(
                    title=document.get("title", ""),
                    text=text,
                    context=historical_data # RAG context
                )
                
                final_score = llm_result.get("threat_score", combined_score)
                # Combine LLM score with previous findings
                final_score = (final_score * 0.8) + (combined_score * 0.2)
                
                # Finalize document with all analysis
                final_doc = self._finalize_document(
                    temp_doc, final_score, final_score >= self.config.FINAL_THREAT_THRESHOLD,
                    "full_ai", keyword_result, nlp_results, llm_result, None
                )
                
                # Use XAI from LLM if available, otherwise fallback
                if self.enable_xai:
                    final_doc["xai_explanation"] = llm_result.get("xai_explanation")
                    
                return final_doc
                
            except Exception as llm_error:
                logger.error(f"LLM stage failed, falling back to basic AI scorer: {llm_error}")
                ai_result = self.ai_scorer.calculate_ai_threat_score(text, combined_score)
                final_score = ai_result["final_score"]
                
                # Finalize document with fallback analysis
                final_doc = self._finalize_document(
                    temp_doc, final_score, final_score >= self.config.FINAL_THREAT_THRESHOLD,
                    "full_ai_fallback", keyword_result, nlp_results, ai_result, None
                )
                return final_doc
            
        except Exception as e:
            logger.error(f"Error analyzing document: {e}")
            error_doc = {
                **document,
                "processing_error": str(e),
                "threat_score": 0.0,
                "is_threat": False,
                "processing_level": "error"
            }
            # Generate basic XAI explanation even for errors if enabled
            if self.enable_xai:
                xai_explanation = self.xai_explainer.generate_threat_explanation(
                    error_doc, 0.0, "error"
                )
                error_doc["xai_explanation"] = xai_explanation
            return error_doc

    def _finalize_document(self, document: Dict[str, Any], threat_score: float, 
                          is_threat: bool, processing_level: str,
                          keyword_analysis: Optional[Dict] = None,
                          nlp_analysis: Optional[Dict] = None, 
                          ai_analysis: Optional[Dict] = None,
                          context_analysis: Optional[Dict] = None) -> Dict[str, Any]:
        """Finalize document with all analysis results."""
        final_doc = {
            **document,
            "threat_score": round(threat_score, 2),
            "is_threat": is_threat,
            "is_noise": threat_score < self.config.NOISE_FLOOR,
            "processing_level": processing_level,
            "processed_at": datetime.now().isoformat()
        }
        
        # Only include analyses that were actually performed
        if keyword_analysis:
            final_doc.update({
                "matched_keywords": keyword_analysis["matched_keywords"],
                "categories": keyword_analysis["categories"],
                "keyword_analysis": keyword_analysis
            })
        
        if nlp_analysis:
            final_doc["nlp_analysis"] = nlp_analysis
            # Enhance categories with NLP results
            if "categories" in final_doc:
                final_doc["categories"] = self._enhance_categories(
                    final_doc["categories"],
                    nlp_analysis.get("threat_classification", {})
                )
        
        if ai_analysis:
            final_doc["ai_analysis"] = ai_analysis
            
        if context_analysis:
            final_doc["context_analysis"] = context_analysis
        
        # Generate XAI explanation for any document that scored above noise floor
        # Previously only Stage 4 got XAI — now Stage 2+ items also get fallback explanations
        if self.enable_xai and threat_score >= self.config.NOISE_FLOOR:
            if "xai_explanation" not in final_doc or final_doc.get("xai_explanation") is None:
                try:
                    xai_explanation = self.xai_explainer.generate_threat_explanation(
                        final_doc, threat_score, processing_level
                    )
                    final_doc["xai_explanation"] = xai_explanation
                except Exception as e:
                    logger.warning(f"XAI generation failed for {processing_level} doc: {e}")

        # Auto-populate geo_hint from text if missing
        if not final_doc.get("geo_hint"):
            text = self._extract_text(final_doc)
            geo_result = extract_geo_from_text(text)
            if geo_result:
                final_doc["geo_hint"] = geo_result
            
        return final_doc

    def batch_analyze_documents(self, documents: List[Dict[str, Any]], 
                               max_workers: int = None,
                               historical_data: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
        """
        Analyze multiple documents with optimized parallel processing.
        Uses intelligent batching to avoid overhead for small batches.
        """
        if max_workers is None:
            max_workers = self.config.MAX_WORKERS
            
        # For small batches, use sequential processing to avoid threading overhead
        if len(documents) <= self.config.BATCH_SIZE_FOR_PARALLEL:
            return [self.analyze_document(doc, historical_data) for doc in documents]
        
        # For larger batches, use parallel processing
        import concurrent.futures
        
        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            # Submit all tasks
            future_to_doc = {
                executor.submit(self.analyze_document, doc, historical_data): doc 
                for doc in documents
            }
            
            # Collect results as they complete
            for future in concurrent.futures.as_completed(future_to_doc):
                try:
                    results.append(future.result())
                except Exception as e:
                    doc = future_to_doc[future]
                    logger.error(f"Failed to process document: {e}")
                    results.append({
                        **doc,
                        "processing_error": str(e),
                        "threat_score": 0.0,
                        "is_threat": False,
                        "processing_level": "error"
                    })
        
        return results

    #@lru_cache(maxsize=1000)
    def _extract_text(self, document: Dict[str, Any]) -> str:
        """Extract text content from various field names with caching."""
        text_fields = ["text", "content", "title", "description", "summary", "message"]
        text_parts = []
        
        for field in text_fields:
            if field in document and document[field]:
                text_parts.append(str(document[field]))
        
        return " ".join(text_parts).strip()
    
    def _enhance_categories(self, existing_categories: List[str], 
                           threat_classification: Dict[str, float]) -> List[str]:
        """Enhance categories with NLP results."""
        categories = set(existing_categories)
        
        # Add high-confidence threat classifications from NLP
        for category, score in threat_classification.items():
            if score > 0.6:
                categories.add(category)
                
        return list(categories)
    
    def update_thresholds(self, 
                         stage1_exit: float = None,
                         stage2_exit: float = None, 
                         stage3_exit: float = None,
                         final_threat: float = None):
        """Dynamically update processing thresholds."""
        if stage1_exit is not None:
            self.config.STAGE1_KEYWORD_EXIT = stage1_exit
        if stage2_exit is not None:
            self.config.STAGE2_CONTEXT_EXIT = stage2_exit
        if stage3_exit is not None:
            self.config.STAGE3_NLP_EXIT = stage3_exit
        if final_threat is not None:
            self.config.FINAL_THREAT_THRESHOLD = final_threat
            
        logger.info(f"Updated thresholds: {self.config.STAGE1_KEYWORD_EXIT}, "
                   f"{self.config.STAGE2_CONTEXT_EXIT}, {self.config.STAGE3_NLP_EXIT}, "
                   f"{self.config.FINAL_THREAT_THRESHOLD}")

    def get_performance_stats(self) -> Dict[str, Any]:
        """Get performance statistics and component status."""
        return {
            "lazy_loaded_components": {
                "nlp_processor": self._nlp_processor is not None,
                "ai_scorer": self._ai_scorer is not None,
                "context_analyzer": self._context_analyzer is not None
            },
            "thresholds": {
                "stage1_keyword_exit": self.config.STAGE1_KEYWORD_EXIT,
                "stage2_context_exit": self.config.STAGE2_CONTEXT_EXIT,
                "stage3_nlp_exit": self.config.STAGE3_NLP_EXIT,
                "final_threat_threshold": self.config.FINAL_THREAT_THRESHOLD
            },
            "performance_settings": {
                "lazy_load_enabled": self.config.LAZY_LOAD_HEAVY_COMPONENTS,
                "batch_size_parallel": self.config.BATCH_SIZE_FOR_PARALLEL,
                "max_workers": self.config.MAX_WORKERS
            }
        }


# Global instances for both orchestrators

_cascading_orchestrator_instance = None
_orchestrator_lock = threading.Lock()

# Update the global instance function in agents/filter/threat_analysis_orchestrator.py
def get_cascading_orchestrator(use_gpu: bool = False, enable_xai: bool = True) -> CascadingThreatOrchestrator:
    """Get or create the optimized cascading orchestrator instance."""
    global _cascading_orchestrator_instance
    if _cascading_orchestrator_instance is None:
        with _orchestrator_lock:
            if _cascading_orchestrator_instance is None:
                _cascading_orchestrator_instance = CascadingThreatOrchestrator(
                    use_gpu=use_gpu, 
                    enable_xai=enable_xai
                )
    return _cascading_orchestrator_instance

# Keep original ThreatAnalysisOrchestrator for backward compatibility
class ThreatAnalysisOrchestrator:
    """Legacy orchestrator - always uses full processing for all documents."""
    
    def __init__(self, use_gpu: bool = False):
        self.lexicon = ThreatLexicon()
        self.context_filter = ContextFilter()
        self.nlp_processor = AdvancedNLPProcessor(use_gpu=use_gpu)
        self.ai_scorer = AIThreatScorer()
        self.ai_scorer.set_nlp_processor(self.nlp_processor)
        self.context_analyzer = ContextAnalyzer()
        self._lock = threading.Lock()
        
    def analyze_document(self, document: Dict[str, Any], 
                        historical_data: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        """Analyze a single document with full processing (no early termination)."""
        try:
            text = self._extract_text(document)
            if not text:
                return {**document, "threat_score": 0.0, "is_threat": False, "processing_error": "No text content"}
            
            # Step 1: Basic keyword analysis
            keyword_result = self.lexicon.score_text(text)
            document.update({
                "threat_score": keyword_result["threat_score"],
                "is_threat": keyword_result["is_threat"],
                "matched_keywords": keyword_result["matched_keywords"],
                "categories": keyword_result["categories"],
                "keyword_analysis": keyword_result
            })
            
            # Step 2: Context filtering
            document = self.context_filter.apply_context_filter(document)
            
            # Step 3: Advanced NLP processing
            nlp_results = self.nlp_processor.process_text(text)
            document["nlp_analysis"] = nlp_results
            
            # Update categories with NLP results
            document["categories"] = self._enhance_categories(
                document.get("categories", []),
                nlp_results.get("threat_classification", {})
            )
            
            # Step 4: AI scoring
            ai_result = self.ai_scorer.calculate_ai_threat_score(
                text, document["threat_score"]
            )
            document["ai_analysis"] = ai_result
            
            # Update threat score with AI analysis
            document["threat_score"] = ai_result["final_score"]
            document["is_threat"] = document["threat_score"] >= 5.0
            
            # Step 5: Context analysis with historical data
            if historical_data:
                context_result = self.context_analyzer.analyze_context(document, historical_data)
                document["context_analysis"] = context_result
                document["threat_score"] *= context_result.get("context_multiplier", 1.0)
                document["is_threat"] = document["threat_score"] >= 5.0
            
            # Add metadata
            document["processed_at"] = datetime.now().isoformat()
            document["processing_level"] = "full"
            
            return document
            
        except Exception as e:
            logger.error(f"Error analyzing document: {e}")
            return {
                **document,
                "processing_error": str(e),
                "threat_score": 0.0,
                "is_threat": False
            }
    
    def batch_analyze_documents(self, documents: List[Dict[str, Any]], 
                               max_workers: int = 4,
                               historical_data: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
        """Analyze multiple documents efficiently."""
        results = []
        import concurrent.futures
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_doc = {
                executor.submit(self.analyze_document, doc, historical_data): doc 
                for doc in documents
            }
            
            for future in concurrent.futures.as_completed(future_to_doc):
                try:
                    results.append(future.result())
                except Exception as e:
                    doc = future_to_doc[future]
                    results.append({
                        **doc,
                        "processing_error": str(e),
                        "threat_score": 0.0,
                        "is_threat": False
                    })
        
        return results
    
    def _extract_text(self, document: Dict[str, Any]) -> str:
        """Extract text content from various field names."""
        text_fields = ["text", "content", "title", "description", "summary", "message"]
        text_parts = []
        
        for field in text_fields:
            if field in document and document[field]:
                text_parts.append(str(document[field]))
        
        return " ".join(text_parts).strip()
    
    def _enhance_categories(self, existing_categories: List[str], 
                           threat_classification: Dict[str, float]) -> List[str]:
        """Enhance categories with NLP results."""
        categories = set(existing_categories)
        for category, score in threat_classification.items():
            if score > 0.6:
                categories.add(category)
        return list(categories)