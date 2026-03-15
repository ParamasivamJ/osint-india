# agents/filter/advanced_nlp.py
import re
import spacy
from transformers import pipeline, AutoModelForSequenceClassification, AutoTokenizer
import numpy as np
from typing import Dict, List, Any, Tuple
import torch
import logging
from pathlib import Path
from transformers import logging
logging.set_verbosity_error()

logger = logging.get_logger(__name__)

class AdvancedNLPProcessor:
    def __init__(self, use_gpu: bool = False):
        # Check if GPU is available and requested
        self.device = 0 if torch.cuda.is_available() and use_gpu else -1
        
        # Load models with CPU optimization
        try:
            self.nlp = spacy.load("en_core_web_sm", disable=["parser", "textcat"])
            logger.info("Loaded spaCy model successfully")
        except:
            # Fallback: download if not available
            try:
                import subprocess
                subprocess.run(["python", "-m", "spacy", "download", "en_core_web_sm"])
                self.nlp = spacy.load("en_core_web_sm", disable=["parser", "textcat"])
            except:
                logger.warning("Could not load spaCy model, using simple tokenization")
                self.nlp = None
        
        # Use smaller, faster models for CPU
        try:
            # Faster sentiment analysis
            self.sentiment_analyzer = pipeline(
                "sentiment-analysis", 
                model="distilbert-base-uncased-finetuned-sst-2-english",
                device=self.device,
                truncation=True,
                max_length=256
            )
            
            # Lighter emotion analysis
            self.emotion_analyzer = pipeline(
                "text-classification", 
                model="bhadresh-savani/distilbert-base-uncased-emotion",
                device=self.device,
                truncation=True,
                max_length=256
            )
            
            # Smaller zero-shot model
            self.zero_shot_classifier = pipeline(
                "zero-shot-classification",
                model="typeform/distilbert-base-uncased-mnli",
                device=self.device,
                truncation=True,
                max_length=256
            )
            
            # Efficient NER
            self.ner = pipeline(
                "ner", 
                model="dbmdz/bert-large-cased-finetuned-conll03-english",
                aggregation_strategy="simple",
                device=self.device
            )
            
            # Fast text embedding
            self.embedder = pipeline(
                "feature-extraction", 
                model="sentence-transformers/all-MiniLM-L6-v2",
                device=self.device,
                truncation=True,
                max_length=256
            )
            
            logger.info("All transformer models loaded successfully")
            
        except Exception as e:
            logger.error(f"Error loading transformer models: {e}")
            # Fallback to basic functionality
            self.sentiment_analyzer = None
            self.emotion_analyzer = None
            self.zero_shot_classifier = None
            self.ner = None
            self.embedder = None
        
        # Threat-related categories for zero-shot classification
        self.threat_categories = [
            "terrorism", "violence", "cyber attack", "civil unrest", 
            "natural disaster", "political instability", "public health emergency"
        ]

    def process_text(self, text: str) -> Dict[str, Any]:
        """Comprehensive NLP analysis of text optimized for CPU"""
        if not text or len(text.strip()) < 10:
            return {}
        
        results = {
            "entities": self.extract_entities(text),
            "sentiment": self.analyze_sentiment(text),
            "emotions": self.analyze_emotions(text),
            "threat_classification": self.classify_threats(text),
            "embedding": self.get_text_embedding(text),
            "linguistic_features": self.extract_linguistic_features(text)
        }
        
        return results

    def extract_entities(self, text: str) -> List[Dict[str, Any]]:
        """Extract named entities with fallback to spaCy"""
        entities = []
        
        try:
            # Try transformer NER first
            if self.ner:
                ner_results = self.ner(text[:512])
                for entity in ner_results:
                    entities.append({
                        "text": entity["word"],
                        "label": entity["entity_group"],
                        "score": float(entity["score"])
                    })
            
            # Fallback to spaCy if transformer fails or for additional entities
            if self.nlp:
                doc = self.nlp(text[:1000])  # Limit length for spaCy
                for ent in doc.ents:
                    entities.append({
                        "text": ent.text,
                        "label": ent.label_,
                        "start": ent.start_char,
                        "end": ent.end_char
                    })
                    
        except Exception as e:
            logger.warning(f"Error in entity extraction: {e}")
            
        return entities

    def analyze_sentiment(self, text: str) -> Dict[str, Any]:
        """Sentiment analysis with fallback"""
        if not self.sentiment_analyzer:
            return {"label": "NEUTRAL", "score": 0.5}
        
        try:
            result = self.sentiment_analyzer(text[:256])[0]
            return {
                "label": result["label"],
                "score": float(result["score"])
            }
        except Exception as e:
            logger.warning(f"Sentiment analysis failed: {e}")
            return {"label": "NEUTRAL", "score": 0.5}

    def analyze_emotions(self, text: str) -> Dict[str, float]:
        """Emotion analysis with fallback"""
        if not self.emotion_analyzer:
            return {"neutral": 1.0}
        
        try:
            emotions = self.emotion_analyzer(text[:256])[0]
            return {emotions["label"].lower(): float(emotions["score"])}
        except Exception as e:
            logger.warning(f"Emotion analysis failed: {e}")
            return {"neutral": 1.0}

    def classify_threats(self, text: str) -> Dict[str, float]:
        """Zero-shot classification with fallback"""
        if not self.zero_shot_classifier:
            return {}
        
        try:
            result = self.zero_shot_classifier(
                text[:256],
                candidate_labels=self.threat_categories,
                multi_label=True
            )
            return {label: float(score) for label, score in zip(result["labels"], result["scores"])}
        except Exception as e:
            logger.warning(f"Zero-shot classification failed: {e}")
            return {}

    def get_text_embedding(self, text: str) -> List[float]:
        """Get semantic embedding with fallback"""
        if not self.embedder:
            return [0.0] * 384  # Default dimension
        
        try:
            embedding = self.embedder(text[:256])[0][0]
            return [float(x) for x in embedding]
        except Exception as e:
            logger.warning(f"Embedding failed: {e}")
            return [0.0] * 384

    def extract_linguistic_features(self, text: str) -> Dict[str, Any]:
        """Extract various linguistic features"""
        if self.nlp:
            try:
                doc = self.nlp(text[:1000])
                return {
                    "readability_score": self.calculate_readability(text),
                    "toxicity_level": self.estimate_toxicity(text),
                    "urgency_indicators": self.detect_urgency_indicators(text),
                    "propaganda_techniques": self.detect_propaganda_techniques(text),
                    "word_count": len(text.split()),
                    "sentence_count": len(list(doc.sents)),
                    "avg_word_length": np.mean([len(token.text) for token in doc if not token.is_punct]) if doc else 0
                }
            except:
                pass
        
        # Fallback without spaCy
        return {
            "readability_score": self.calculate_readability(text),
            "toxicity_level": self.estimate_toxicity(text),
            "urgency_indicators": self.detect_urgency_indicators(text),
            "propaganda_techniques": self.detect_propaganda_techniques(text),
            "word_count": len(text.split()),
            "sentence_count": len(re.findall(r'[.!?]+', text)),
            "avg_word_length": np.mean([len(word) for word in text.split()]) if text.split() else 0
        }

    def calculate_readability(self, text: str) -> float:
        """Calculate text readability score"""
        words = text.split()
        if len(words) < 5:
            return 1.0
            
        long_words = sum(1 for word in words if len(word) > 6)
        return 1.0 - (long_words / len(words))

    def estimate_toxicity(self, text: str) -> float:
        """Estimate toxicity level based on keyword matching"""
        toxic_keywords = ["hate", "kill", "destroy", "attack", "violent", "harm", "death"]
        words = text.lower().split()
        toxic_count = sum(1 for word in words if word in toxic_keywords)
        return min(toxic_count / len(words) * 5, 1.0) if words else 0.0

    def detect_urgency_indicators(self, text: str) -> List[str]:
        """Detect linguistic markers of urgency"""
        urgency_indicators = []
        urgency_patterns = {
            "immediate_action": r"\b(urgent|immediately|asap|right away|emergency)\b",
            "time_sensitivity": r"\b(deadline|hours?|minutes?|today|tomorrow)\b",
            "importance_markers": r"\b(critical|crucial|vital|essential|important)\b"
        }
        
        for indicator, pattern in urgency_patterns.items():
            if re.search(pattern, text, re.IGNORECASE):
                urgency_indicators.append(indicator)
                
        return urgency_indicators

    def detect_propaganda_techniques(self, text: str) -> List[str]:
        """Detect common propaganda techniques"""
        techniques = []
        propaganda_patterns = {
            "loaded_language": r"\b(traitor|enemy|evil|scum|vermin)\b",
            "appeal_to_fear": r"\b(danger|threat|fear|panic|catastrophe)\b",
            "bandwagon": r"\b(everyone|all people|the world|nobody)\b"
        }
        
        for technique, pattern in propaganda_patterns.items():
            if re.search(pattern, text, re.IGNORECASE):
                techniques.append(technique)
                
        return techniques