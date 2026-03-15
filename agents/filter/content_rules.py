import yaml
import re
from pathlib import Path
from typing import Dict, List, Any, Set, Union, Tuple
from functools import lru_cache
from concurrent.futures import ThreadPoolExecutor, as_completed
import string
import logging
from unidecode import unidecode
import threading

# Set up logging
logger = logging.getLogger(__name__)

class ThreatLexicon:
    def __init__(self, config_path: str = "config/keywords.yaml"):
        self.config_path = Path(config_path)
        self.keywords_dict: Dict[str, Any] = {}
        self.exclusion_terms: List[str] = []
        self.compiled_exclusion_patterns: List[re.Pattern] = []
        self.category_weights: Dict[str, float] = {}
        self.category_caps: Dict[str, float] = {}
        self.keyword_patterns: Dict[str, re.Pattern] = {}
        self._load_keywords()
        self._compile_patterns()

    def _load_keywords(self) -> None:
        """Load and parse the YAML keywords file with error handling."""
        if not self.config_path.exists():
            raise FileNotFoundError(f"Threat lexicon config not found at {self.config_path}")
        
        try:
            with open(self.config_path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
            
            self.keywords_dict = data.get("categories", {})
            self.exclusion_terms = data.get("exclusion_terms", [])
            
            # Define optimized category weights and caps
            self.category_weights = {
                "terrorism": 3.0,
                "civil_unrest": 1.5,
                "military": 2.0,
                "weapons": 2.5,
                "critical_infrastructure": 3.0,
                "political_violence": 2.8,
                "organized_crime": 2.0,
                "transportation": 2.0,
                "disaster_emergency": 1.8,
                "extremist_ideology": 1.8,
                "emerging_threats": 2.2,
                "cyber": 2.5,
            }
            
            # Conservative caps to prevent category dominance
            self.category_caps = {
                "terrorism": 12.0,
                "civil_unrest": 6.0,
                "military": 8.0,
                "weapons": 10.0,
                "critical_infrastructure": 12.0,
                "political_violence": 11.2,
                "organized_crime": 8.0,
                "transportation": 8.0,
                "disaster_emergency": 7.2,
                "extremist_ideology": 7.2,
                "emerging_threats": 8.8,
                "cyber": 10.0,
            }
            
        except yaml.YAMLError as e:
            raise ValueError(f"Invalid YAML format in {self.config_path}: {e}")

    def _compile_patterns(self) -> None:
        """Pre-compile all patterns for maximum performance with better Unicode handling."""
        # Compile exclusion patterns
        self.compiled_exclusion_patterns = [
            re.compile(rf"(?<!\w){re.escape(term)}(?!\w)", re.IGNORECASE | re.UNICODE)
            for term in self.exclusion_terms
        ]
        
        # Pre-compile all keyword patterns with robust Unicode word boundaries
        self.keyword_patterns = {}
        for category, subcategories in self.keywords_dict.items():
            if isinstance(subcategories, dict):
                for subcat, keywords in subcategories.items():
                    if isinstance(keywords, list):
                        for kw in keywords:
                            if kw not in self.keyword_patterns:
                                # Use Unicode-aware word boundaries and preserve hyphens/apostrophes
                                pattern_str = rf"(?<!\w){re.escape(kw)}(?!\w)"
                                self.keyword_patterns[kw] = re.compile(pattern_str, re.IGNORECASE | re.UNICODE)
            elif isinstance(subcategories, list):
                for kw in subcategories:
                    if kw not in self.keyword_patterns:
                        pattern_str = rf"(?<!\w){re.escape(kw)}(?!\w)"
                        self.keyword_patterns[kw] = re.compile(pattern_str, re.IGNORECASE | re.UNICODE)

    def _normalize_text(self, text: str) -> str:
        """
        Normalize text for consistent matching while preserving important punctuation.
        Only removes punctuation that doesn't affect keyword matching.
        """
        if not text:
            return ""
        
        # Convert to lowercase and handle Unicode characters
        text_lower = text.lower()
        
        # Use unidecode for better Unicode handling (optional, install with pip install unidecode)
        try:
            text_lower = unidecode(text_lower)
        except ImportError:
            # Fallback if unidecode is not available
            pass
        
        # Remove only punctuation that breaks word boundaries, but keep hyphens and apostrophes
        # This preserves keywords like "IED-blast" or "don't"
        punctuation_to_remove = string.punctuation.replace('-', '').replace("'", "")
        translator = str.maketrans('', '', punctuation_to_remove)
        
        return text_lower.translate(translator)

    @lru_cache(maxsize=4096)
    def _is_excluded(self, normalized_text: str) -> bool:
        """
        Check if text contains any exclusion term using pre-compiled patterns.
        Thread-safe LRU cache for frequently seen texts.
        """
        if not normalized_text or not self.compiled_exclusion_patterns:
            return False
            
        return any(pattern.search(normalized_text) for pattern in self.compiled_exclusion_patterns)

    def _contains_keyword(self, normalized_text: str, keyword: str) -> bool:
        """Check if keyword exists in normalized text with optimized pattern matching."""
        if keyword not in self.keyword_patterns:
            # Fallback with Unicode-aware pattern
            pattern = re.compile(rf"(?<!\w){re.escape(keyword)}(?!\w)", re.IGNORECASE | re.UNICODE)
            return pattern.search(normalized_text) is not None
        return self.keyword_patterns[keyword].search(normalized_text) is not None

    def score_text(self, text: str) -> Dict[str, Any]:
        """
        Analyze text against lexicon with optimized matching.
        Returns threat score, matches, and categories.
        """
        if not text:
            return {
                "threat_score": 0.0,
                "matched_keywords": {},
                "categories": [],
                "is_threat": False,
                "category_scores": {},
            }

        # Normalize once and reuse
        normalized_text = self._normalize_text(text)
        
        if self._is_excluded(normalized_text):
            return {
                "threat_score": 0.0,
                "matched_keywords": {},
                "categories": [],
                "is_threat": False,
                "category_scores": {},
            }

        found_keywords: Dict[str, List[str]] = {}
        threat_score = 0.0
        category_scores: Dict[str, float] = {}

        for category, subcategories in self.keywords_dict.items():
            if category not in self.category_weights:
                continue
                
            weight = self.category_weights[category]
            cap = self.category_caps.get(category, float('inf'))
            category_score = 0.0

            keywords_to_check = []
            
            # Flatten all keywords for this category
            if isinstance(subcategories, dict):
                for subcat, keywords in subcategories.items():
                    if isinstance(keywords, list):
                        keywords_to_check.extend(keywords)
            elif isinstance(subcategories, list):
                keywords_to_check.extend(subcategories)

            # Check all keywords for this category
            for kw in keywords_to_check:
                if self._contains_keyword(normalized_text, kw):
                    found_keywords.setdefault(category, []).append(kw)
                    category_score += weight
                    # Early exit if we hit the cap
                    if category_score >= cap:
                        category_score = cap
                        break

            category_scores[category] = category_score
            threat_score += category_score

        # Adaptive threshold based on text characteristics
        is_threat = threat_score >= self._calculate_dynamic_threshold(text, threat_score)

        return {
            "threat_score": round(threat_score, 2),
            "matched_keywords": found_keywords,
            "categories": list(found_keywords.keys()),
            "is_threat": is_threat,
            "category_scores": category_scores,
        }

    def _calculate_dynamic_threshold(self, text: str, score: float) -> float:
        """
        Adaptive thresholding based on text length, keyword density, and severity.
        Designed to balance sensitivity (catching real threats) with precision 
        (reducing false positives). Values should be calibrated with real-world data.
        """

        word_count = max(1, len(text.split()))  # avoid divide by zero
        base_threshold = 3.0

        # --- 1. Text length adjustments ---
        if word_count <= 5:
            # Very short headlines (e.g., "Bomb blast Delhi") → lower threshold
            base_threshold -= 0.8
        elif word_count <= 15:
            # Short snippets → moderate threshold
            base_threshold -= 0.5
        elif word_count > 50:
            # Very long reports → raise threshold (requires stronger signals)
            base_threshold += 0.5

        # --- 2. Keyword density adjustment ---
        keyword_density = score / word_count
        if keyword_density > 0.25:  
            # Dense keywords → lower threshold
            base_threshold -= 0.5
        elif keyword_density < 0.05:  
            # Sparse mentions → raise threshold
            base_threshold += 0.3

        # --- 3. Severity adjustment ---
        if score >= 5.0:
            # If score already very high, don’t require much threshold
            base_threshold -= 0.7
        elif score <= 1.0:
            # Low scores need higher threshold (avoid noise)
            base_threshold += 0.5

        # --- 4. Clamp range ---
        threshold = max(1.5, min(base_threshold, 5.0))

        return threshold

    def batch_score_texts(self, texts: List[str], max_workers: int = 4) -> List[Dict[str, Any]]:
        """Score multiple texts efficiently with parallel processing and proper error handling."""
        if len(texts) < 20:  # Threshold for parallel processing overhead
            results = []
            for text in texts:
                try:
                    results.append(self.score_text(text))
                except Exception as e:
                    logger.warning(f"Failed to score text: {e}")
                    results.append({
                        "threat_score": 0.0,
                        "matched_keywords": {},
                        "categories": [],
                        "is_threat": False,
                        "category_scores": {},
                        "error": str(e)
                    })
            return results
        
        # Use parallel processing for larger batches
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(self.score_text, text): i for i, text in enumerate(texts)}
            results = [None] * len(texts)
            
            for future in as_completed(futures):
                idx = futures[future]
                try:
                    results[idx] = future.result()
                except Exception as e:
                    logger.warning(f"Failed to score text at index {idx}: {e}")
                    results[idx] = {
                        "threat_score": 0.0,
                        "matched_keywords": {},
                        "categories": [],
                        "is_threat": False,
                        "category_scores": {},
                        "error": str(e)
                    }
            
            # Ensure all positions are filled
            for i, result in enumerate(results):
                if result is None:
                    results[i] = {
                        "threat_score": 0.0,
                        "matched_keywords": {},
                        "categories": [],
                        "is_threat": False,
                        "category_scores": {},
                        "error": "Processing failed"
                    }
            
            return results

# Global lexicon instance with lazy loading and thread safety
_threat_lexicon_instance = None
_lexicon_lock = threading.Lock()

def get_threat_lexicon() -> ThreatLexicon:
    """Get or create the global threat lexicon instance with thread-safe initialization."""
    global _threat_lexicon_instance
    if _threat_lexicon_instance is None:
        with _lexicon_lock:
            if _threat_lexicon_instance is None:
                _threat_lexicon_instance = ThreatLexicon()
    return _threat_lexicon_instance

def analyze_threat(text: str) -> Dict[str, Any]:
    """Analyze text for threat content using the threat lexicon."""
    lexicon = get_threat_lexicon()
    return lexicon.score_text(text)

def batch_analyze_posts(posts: List[Union[Dict[str, Any]]], 
                       max_workers: int = 4) -> List[Dict[str, Any]]:
    """Analyze multiple posts efficiently with parallel processing and comprehensive error handling."""
    lexicon = get_threat_lexicon()
    
    # Extract texts first for batch processing with error handling
    texts = []
    valid_indices = []
    
    for i, post in enumerate(posts):
        try:
            title = str(post.get('title', ''))
            text_content = str(post.get('text', '') or post.get('content', '') or 
                              post.get('description', '') or post.get('summary', ''))
            texts.append(f"{title} {text_content}".strip())
            valid_indices.append(i)
        except Exception as e:
            logger.warning(f"Failed to extract text from post at index {i}: {e}")
            # Keep placeholder to maintain index alignment
            texts.append("")
            valid_indices.append(i)
    
    # Score all texts in batch with proper error handling
    scored_texts = lexicon.batch_score_texts(texts, max_workers)
    
    # Combine results with original posts
    results = []
    for i, (post, text_result) in enumerate(zip(posts, scored_texts)):
        try:
            results.append({
                **post,
                "threat_score": text_result["threat_score"],
                "matched_keywords": text_result["matched_keywords"],
                "categories": text_result["categories"],
                "is_threat": text_result["is_threat"],
                "category_scores": text_result.get("category_scores", {}),
                "processing_error": text_result.get("error"),
            })
        except Exception as e:
            logger.error(f"Failed to combine results for post at index {i}: {e}")
            # Fallback to original post with error flag
            results.append({**post, "processing_error": str(e), "threat_score": 0.0, "is_threat": False})
    
    return results