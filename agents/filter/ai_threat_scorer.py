# agents/filter/ai_threat_scorer.py
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
import joblib
from datetime import datetime
from typing import Dict, List, Any
from transformers.utils import logging
logging.set_verbosity_error()

logger = logging.get_logger(__name__)

class AIThreatScorer:
    def __init__(self, model_path: str = None):
        self.nlp_processor = None  # Will be set externally
        self.scaler = StandardScaler()
        
        # Load or initialize ML model
        if model_path:
            try:
                self.model = joblib.load(model_path)
                self.is_trained = True
                logger.info(f"Loaded trained model from {model_path}")
            except:
                self.model = RandomForestClassifier(n_estimators=50, random_state=42, max_depth=10)
                self.is_trained = False
        else:
            self.model = RandomForestClassifier(n_estimators=50, random_state=42, max_depth=10)
            self.is_trained = False
            
        # Feature importance weights
        self.feature_weights = {
            "keyword_score": 0.3,
            "sentiment_score": 0.15,
            "emotion_anger": 0.1,
            "threat_classification": 0.25,
            "urgency_indicators": 0.1,
            "toxicity_level": 0.1
        }

    def set_nlp_processor(self, nlp_processor):
        """Set the NLP processor externally to avoid circular imports"""
        self.nlp_processor = nlp_processor

    def extract_ai_features(self, text: str, keyword_score: float = 0.0) -> Dict[str, Any]:
        """Extract comprehensive features for threat assessment"""
        if not self.nlp_processor:
            return self._extract_basic_features(text, keyword_score)
        
        try:
            nlp_results = self.nlp_processor.process_text(text)
            
            features = {
                "keyword_score": keyword_score,
                "sentiment_score": self._normalize_sentiment(nlp_results.get("sentiment", {})),
                "emotion_anger": nlp_results.get("emotions", {}).get("anger", 0.0),
                "emotion_fear": nlp_results.get("emotions", {}).get("fear", 0.0),
                "threat_classification": max(nlp_results.get("threat_classification", {}).values(), default=0.0),
                "urgency_indicators": len(nlp_results.get("linguistic_features", {}).get("urgency_indicators", [])),
                "toxicity_level": nlp_results.get("linguistic_features", {}).get("toxicity_level", 0.0),
                "readability_score": nlp_results.get("linguistic_features", {}).get("readability_score", 0.5),
                "propaganda_count": len(nlp_results.get("linguistic_features", {}).get("propaganda_techniques", [])),
                "entity_count": len(nlp_results.get("entities", [])),
                "timestamp_hour": datetime.now().hour / 24.0,
                "is_weekend": 1.0 if datetime.now().weekday() >= 5 else 0.0
            }
            
            return features
            
        except Exception as e:
            logger.warning(f"AI feature extraction failed: {e}")
            return self._extract_basic_features(text, keyword_score)
    
    def _extract_basic_features(self, text: str, keyword_score: float) -> Dict[str, Any]:
        """Fallback feature extraction without NLP"""
        words = text.split()
        return {
            "keyword_score": keyword_score,
            "sentiment_score": 0.0,
            "emotion_anger": 0.0,
            "emotion_fear": 0.0,
            "threat_classification": 0.0,
            "urgency_indicators": len(self._detect_urgency_basic(text)),
            "toxicity_level": self._estimate_toxicity_basic(text),
            "readability_score": 0.5,
            "propaganda_count": 0,
            "entity_count": 0,
            "timestamp_hour": datetime.now().hour / 24.0,
            "is_weekend": 1.0 if datetime.now().weekday() >= 5 else 0.0
        }
    
    def _detect_urgency_basic(self, text: str) -> List[str]:
        """Basic urgency detection without NLP"""
        urgency_indicators = []
        urgency_words = ["urgent", "immediately", "asap", "emergency", "deadline", "now"]
        
        for word in urgency_words:
            if word in text.lower():
                urgency_indicators.append(word)
                
        return urgency_indicators
    
    def _estimate_toxicity_basic(self, text: str) -> float:
        """Basic toxicity estimation without NLP"""
        toxic_words = ["hate", "kill", "destroy", "attack", "violent", "harm", "death"]
        words = text.lower().split()
        toxic_count = sum(1 for word in words if word in toxic_words)
        return min(toxic_count / len(words) * 5, 1.0) if words else 0.0

    def _normalize_sentiment(self, sentiment: Dict[str, Any]) -> float:
        """Convert sentiment to normalized score"""
        if sentiment.get("label") == "POSITIVE":
            return sentiment.get("score", 0.0)
        elif sentiment.get("label") == "NEGATIVE":
            return -sentiment.get("score", 0.0)
        else:
            return 0.0

    def calculate_ai_threat_score(self, text: str, keyword_score: float = 0.0) -> Dict[str, Any]:
        """Calculate enhanced threat score using multiple AI models"""
        features = self.extract_ai_features(text, keyword_score)

        # Rule-based scoring (fallback if model not trained)
        if not self.is_trained:
            ai_score = self._rule_based_scoring(features)
        else:
            try:
                feature_vector = np.array([list(features.values())])
                scaled_features = self.scaler.transform(feature_vector)
                ai_score = float(self.model.predict_proba(scaled_features)[0][1] * 10)
            except Exception as e:
                logger.warning(f"ML scoring failed: {e}")
                ai_score = self._rule_based_scoring(features)

        # Make sure obvious threats are not underrated
        combined_score = (ai_score * 0.7) + (keyword_score * 0.3)

        return {
            "final_score": min(combined_score, 10.0),
            "ai_score": ai_score,
            "keyword_score": keyword_score,
            "features": features,
            "explanation": self._generate_explanation(features, combined_score)
        }
    
    def _rule_based_scoring(self, features: Dict[str, Any]) -> float:
        """Rule-based scoring as fallback"""
        score = 0.0

        # Weighted features
        for feature_name, value in features.items():
            if feature_name in self.feature_weights:
                score += value * self.feature_weights[feature_name]

        # Non-linear boosts
        if features["threat_classification"] > 0.7:
            score *= 1.5
        if features["urgency_indicators"] > 2:
            score *= 1.3
        if features["toxicity_level"] > 0.5:
            score *= 1.2

        # Smarter keyword handling:
        # - Strong boost only if other threat indicators exist
        if features["keyword_score"] >= 2.0:
            if (features["toxicity_level"] > 0.2 or 
                features["urgency_indicators"] > 0 or 
                features["emotion_anger"] > 0.3 or 
                features["emotion_fear"] > 0.3):
                score = max(score, features["keyword_score"] * 2.5)
            else:
                # Mild contribution if context is benign
                score += features["keyword_score"] * 0.5

        return min(score * 3, 10.0)



    def _generate_explanation(self, features: Dict[str, Any], score: float) -> str:
        """Generate human-readable explanation for the threat score"""
        explanations = []
        
        if features["keyword_score"] > 2.0:
            explanations.append("High keyword threat indicators")
        if features["threat_classification"] > 0.7:
            explanations.append("AI detected high probability of threat content")
        if features["urgency_indicators"] > 1:
            explanations.append("Urgency indicators detected")
        if features["toxicity_level"] > 0.4:
            explanations.append("Toxic language detected")
        if features["emotion_anger"] > 0.6:
            explanations.append("High anger emotion detected")
        if features["emotion_fear"] > 0.6:
            explanations.append("High fear emotion detected")
            
        if not explanations:
            explanations.append("No significant threat indicators detected")
            
        return f"Score: {score:.2f}. Reasons: {', '.join(explanations)}"

    def train_model(self, training_data: List[Dict[str, Any]], labels: List[int]):
        """Train the ML model on labeled data"""
        try:
            features = []
            for item in training_data:
                feat = self.extract_ai_features(item["text"], item.get("keyword_score", 0.0))
                features.append(list(feat.values()))
                
            X = np.array(features)
            y = np.array(labels)
            
            # Scale features
            X_scaled = self.scaler.fit_transform(X)
            
            # Train model
            self.model.fit(X_scaled, y)
            self.is_trained = True
            
            logger.info(f"Model trained successfully with {len(training_data)} samples")
            return self.model.score(X_scaled, y)
            
        except Exception as e:
            logger.error(f"Model training failed: {e}")
            return 0.0