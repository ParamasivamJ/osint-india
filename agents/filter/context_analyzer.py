# agents/filter/context_analyzer.py
from typing import Dict, List, Any
import numpy as np
from datetime import datetime, timedelta
import logging
import re

logger = logging.getLogger(__name__)

class ContextAnalyzer:
    def __init__(self):
        self.location_context = {}
        self.temporal_patterns = {}
        self.entity_network = {}
        
    def analyze_context(self, event: Dict[str, Any], historical_events: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Analyze contextual factors for threat assessment"""
        try:
            context_factors = {
                "location_risk": self.assess_location_risk(event),
                "temporal_pattern": self.analyze_temporal_patterns(event, historical_events),
                "entity_connections": self.find_entity_connections(event, historical_events),
                "source_reliability": self.assess_source_reliability(event),
                "corroboration_score": self.calculate_corroboration(event, historical_events),
                "novelty_score": self.assess_novelty(event, historical_events)
            }
            
            # Calculate overall context score
            context_score = self._calculate_context_score(context_factors)
            
            return {
                "context_score": context_score,
                "factors": context_factors,
                "context_multiplier": self._calculate_multiplier(context_score)
            }
            
        except Exception as e:
            logger.warning(f"Context analysis failed: {e}")
            return {
                "context_score": 0.5,
                "factors": {},
                "context_multiplier": 1.0
            }
    
    def assess_location_risk(self, event: Dict[str, Any]) -> float:
        """Assess risk based on location context"""
        location = event.get("geo_hint") or event.get("location") or ""
        if not location:
            return 0.5
            
        # Check if location is known high-risk area
        high_risk_locations = ["border", "government", "airport", "station", "market", "embassy"]
        if any(risk_loc in location.lower() for risk_loc in high_risk_locations):
            return 0.8
            
        return 0.5
    
    def analyze_temporal_patterns(self, event: Dict[str, Any], historical_events: List[Dict[str, Any]]) -> float:
        """Analyze temporal patterns for anomaly detection"""
        event_time = event.get("created_at")
        if not event_time:
            return 0.3
            
        if isinstance(event_time, str):
            try:
                event_time = datetime.fromisoformat(event_time.replace('Z', '+00:00'))
            except:
                event_time = datetime.now()
        
        hour = event_time.hour
        
        # Check if event occurs at unusual time
        if 0 <= hour <= 5:  # Late night/early morning
            return 0.7
            
        # Check for temporal clustering (limited to recent events for performance)
        recent_events = [e for e in historical_events[:100]  # Limit to 100 events
                        if self._get_time_difference(e.get("created_at"), event_time) < 3600]
        
        if len(recent_events) > 3:
            return 0.6
            
        return 0.3
    
    def _get_time_difference(self, time1, time2) -> float:
        """Calculate time difference in seconds"""
        try:
            if isinstance(time1, str):
                time1 = datetime.fromisoformat(time1.replace('Z', '+00:00'))
            if isinstance(time2, str):
                time2 = datetime.fromisoformat(time2.replace('Z', '+00:00'))
                
            return abs((time1 - time2).total_seconds())
        except:
            return float('inf')
    
    def find_entity_connections(self, event: Dict[str, Any], historical_events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Find connections between entities across events"""
        connections = []
        current_entities = event.get("entities", [])
        
        # Limit historical events for performance
        for historical_event in historical_events[:50]:
            historical_entities = historical_event.get("entities", [])
            
            for current_entity in current_entities:
                for historical_entity in historical_entities:
                    if (current_entity["text"] == historical_entity["text"] and 
                        current_entity["label"] == historical_entity["label"]):
                        connections.append({
                            "entity": current_entity["text"],
                            "type": current_entity["label"],
                            "previous_occurrence": historical_event.get("created_at"),
                            "previous_score": historical_event.get("threat_score", 0)
                        })
        
        return connections
    
    def assess_source_reliability(self, event: Dict[str, Any]) -> float:
        """Assess reliability of information source"""
        source = event.get("source", "").lower()
        
        source_reliability = {
            "official": 0.9,  # Government sources
            "verified": 0.8,   # Verified accounts
            "news": 0.7,       # News organizations
            "social": 0.4,     # Social media
            "unknown": 0.3,    # Unknown sources
            "anonymous": 0.2   # Anonymous sources
        }
        
        for key, reliability in source_reliability.items():
            if key in source:
                return reliability
                
        return 0.5
    
    def calculate_corroboration(self, event: Dict[str, Any], historical_events: List[Dict[str, Any]]) -> float:
        """Calculate corroboration score from multiple sources"""
        event_text = event.get("text", "").lower()
        similar_events = []
        
        # Simple text similarity for performance
        for historical_event in historical_events[:50]:
            historical_text = historical_event.get("text", "").lower()
            
            # Quick similarity check
            common_words = set(event_text.split()[:10]) & set(historical_text.split()[:10])
            if len(common_words) >= 2:
                similar_events.append(historical_event)
        
        return min(len(similar_events) / 3.0, 1.0)
    
    def assess_novelty(self, event: Dict[str, Any], historical_events: List[Dict[str, Any]]) -> float:
        """Assess how novel/unprecedented this event is"""
        event_text = event.get("text", "").lower()
        
        # Check if similar events have occurred recently
        for historical_event in historical_events[:30]:
            historical_text = historical_event.get("text", "").lower()
            
            if self._text_similarity(event_text[:100], historical_text[:100]) > 0.6:
                return 0.3  # Not novel
                
        return 0.8  # Novel event
    
    def _text_similarity(self, text1: str, text2: str) -> float:
        """Calculate simple text similarity"""
        words1 = set(text1.split())
        words2 = set(text2.split())
        
        if not words1 or not words2:
            return 0.0
            
        intersection = words1 & words2
        union = words1 | words2
        
        return len(intersection) / len(union) if union else 0.0
    
    def _calculate_context_score(self, factors: Dict[str, float]) -> float:
        """Calculate overall context score from factors"""
        weights = {
            "location_risk": 0.2,
            "temporal_pattern": 0.15,
            "source_reliability": 0.25,
            "corroboration_score": 0.2,
            "novelty_score": 0.2
        }
        
        score = 0.0
        for factor, value in factors.items():
            if factor in weights:
                score += value * weights[factor]
                
        return min(score, 1.0)
    
    def _calculate_multiplier(self, context_score: float) -> float:
        """Calculate threat score multiplier based on context"""
        return 0.5 + context_score  # Ranges from 0.5 to 1.5