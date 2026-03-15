# agents/filter/xai_explainer.py
import os
import random
import logging
from typing import Dict, Any, List, Optional
from datetime import datetime
from dotenv import load_dotenv
from openai import OpenAI

logger = logging.getLogger(__name__)

class XAIThreatExplainer:
    """
    Explainable AI component using Groq LLM for threat explanation generation.
    Switched from OpenRouter/Mistral to Groq/Llama for higher quality and diversity.
    """
    
    def __init__(self, model: str = "llama-3.3-70b-versatile"):
        load_dotenv()
        self.model = model
        
        # Try Groq first, then OpenRouter as fallback
        self.api_key = os.getenv("GROQ_API_KEY")
        self.api_base = "https://api.groq.com/openai/v1"
        
        if not self.api_key:
            # Fallback to OpenRouter
            self.api_key = os.getenv("OPENROUTER_API_KEY")
            self.api_base = "https://openrouter.ai/api/v1"
            if self.api_key:
                self.model = "meta-llama/llama-3.1-8b-instant:free"
                logger.info("Using OpenRouter fallback (GROQ_API_KEY not found)")
        
        if not self.api_key:
            logger.warning("No API key found (GROQ_API_KEY or OPENROUTER_API_KEY). Using template fallback.")
            self.client = None
        else:
            self.client = OpenAI(
                base_url=self.api_base,
                api_key=self.api_key,
            )
            logger.info(f"XAI Explainer initialized: model={self.model}, api={self.api_base}")
    
    def generate_threat_explanation(self, 
                                  document: Dict[str, Any],
                                  threat_score: float,
                                  processing_level: str) -> Dict[str, Any]:
        """Generate human-readable explanation for threat classification."""
        try:
            components = self._extract_explanation_components(document, threat_score)
            
            # Generate LLM explanation with document context
            title = (document.get("title") or "")[:120]
            text_snippet = (document.get("text") or "")[:200]
            llm_explanation = self._generate_llm_explanation(components, threat_score, title, text_snippet)
            
            # Fallback to template if LLM fails
            if not llm_explanation:
                llm_explanation = self._generate_template_explanation(components, threat_score, title)
                model_used = "fallback_template"
            else:
                model_used = self.model
            
            explanation = {
                "threat_score": threat_score,
                "threat_level": self._classify_threat_level(threat_score),
                "explanation_components": components,
                "llm_explanation": llm_explanation,
                "llm_model_used": model_used,
                "processing_stages_used": processing_level,
                "confidence_factors": self._calculate_confidence_factors(components),
                "generated_at": datetime.now().isoformat(),
                "explanation_version": "2.0"
            }
            
            return explanation
            
        except Exception as e:
            logger.error(f"Error generating XAI explanation: {e}")
            return self._generate_fallback_explanation(threat_score, str(e), document.get("title", ""))
    
    def _generate_llm_explanation(self, components: Dict[str, Any], 
                                threat_score: float,
                                title: str = "",
                                text_snippet: str = "") -> Optional[str]:
        """Generate explanation using Groq/OpenRouter LLM."""
        if not self.client:
            return None
        
        try:
            prompt = self._build_llm_prompt(components, threat_score, title, text_snippet)
            
            completion = self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {
                        "role": "system",
                        "content": (
                            "You are an OSINT threat intelligence analyst for India's security. "
                            "Provide a concise 2-3 sentence analysis explaining why this specific event "
                            "is classified at this threat level. Reference the actual event, location, "
                            "and actors involved. Do NOT use generic templates. Be factual and specific."
                        )
                    },
                    {
                        "role": "user",
                        "content": prompt
                    }
                ],
                max_tokens=300,
                temperature=0.4,
            )
            
            explanation = completion.choices[0].message.content.strip()
            
            if explanation and len(explanation) > 20:
                logger.debug(f"LLM explanation generated ({len(explanation)} chars)")
                return explanation
            else:
                logger.warning("LLM returned empty or too-short explanation")
                return None
                
        except Exception as e:
            logger.error(f"LLM API call failed: {e}")
            return None
    
    def _build_llm_prompt(self, components: Dict[str, Any], threat_score: float,
                         title: str = "", text_snippet: str = "") -> str:
        """Build a context-rich prompt for the LLM."""
        
        keyword_info = components.get("keyword_analysis", {})
        sentiment_info = components.get("sentiment_analysis", {})
        geo_info = components.get("geographical_factors", {})
        
        parts = [
            f"EVENT HEADLINE: {title}" if title else "",
            f"EVENT CONTENT: {text_snippet}" if text_snippet else "",
            "",
            "ANALYSIS DATA:",
            f"  Threat Score: {threat_score:.1f}/10",
            f"  Threat Level: {self._classify_threat_level(threat_score).upper()}",
        ]
        
        # Keywords
        keywords = keyword_info.get("matched_keywords", [])
        if keywords:
            parts.append(f"  Matched Threat Keywords: {', '.join(keywords[:8])}")
            cats = keyword_info.get("categories", [])
            if cats:
                parts.append(f"  Keyword Categories: {', '.join(cats[:4])}")
        
        # Sentiment
        sentiment = sentiment_info.get("sentiment", "unknown")
        sentiment_score = sentiment_info.get("sentiment_score", 0)
        if sentiment != "unknown":
            parts.append(f"  Sentiment: {sentiment} (score: {sentiment_score:+.2f})")
        
        # Location
        location = geo_info.get("primary_location", "unknown")
        if location != "unknown":
            parts.append(f"  Location: {location}")
            if geo_info.get("risk_zone"):
                parts.append("  Note: Location is in a known conflict/risk zone")
        
        parts.extend([
            "",
            "Provide a specific analysis of THIS event. Reference the actual headline content.",
            "Explain why this threat level was assigned. Do not be generic.",
        ])
        
        return "\n".join(p for p in parts if p is not None)
    
    def _extract_explanation_components(self, document: Dict[str, Any], 
                                      threat_score: float) -> Dict[str, Any]:
        """Extract key components for explanation — handles multiple DB field formats."""
        components = {
            "keyword_analysis": {},
            "sentiment_analysis": {},
            "entity_analysis": {},
            "context_factors": {},
            "temporal_factors": {},
            "geographical_factors": {}
        }
        
        # === KEYWORD ANALYSIS ===
        # Source 1: document["keyword_analysis"] (processing pipeline output)
        keywords_list = []
        categories = []
        keyword_score = 0
        
        if "keyword_analysis" in document:
            kw_analysis = document["keyword_analysis"]
            raw_keywords = kw_analysis.get("matched_keywords", [])
            
            if isinstance(raw_keywords, dict):
                for cat, cat_kws in raw_keywords.items():
                    if isinstance(cat_kws, list):
                        keywords_list.extend(cat_kws)
                        if cat_kws:
                            categories.append(cat)
            elif isinstance(raw_keywords, list):
                keywords_list = raw_keywords
            
            categories = categories or kw_analysis.get("categories", [])
            keyword_score = kw_analysis.get("threat_score", 0)
        
        # Source 2: document["matched_keywords"] (top-level field)
        if not keywords_list and "matched_keywords" in document:
            mk = document["matched_keywords"]
            if isinstance(mk, dict):
                for cat, cat_kws in mk.items():
                    if isinstance(cat_kws, list) and cat_kws:
                        keywords_list.extend(cat_kws)
                        categories.append(cat)
        
        # Source 3: document["key_indicators"] (heuristic results)
        if not keywords_list and "key_indicators" in document:
            ki = document["key_indicators"]
            if isinstance(ki, list):
                keywords_list = ki
        
        keywords_list = list(set(keywords_list))  # Deduplicate
        components["keyword_analysis"] = {
            "matched_keywords": keywords_list,
            "keyword_count": len(keywords_list),
            "categories": list(set(categories)),
            "keyword_score": keyword_score
        }
        
        # === SENTIMENT ANALYSIS ===
        sentiment = "unknown"
        sentiment_score = 0
        
        if "nlp_analysis" in document:
            nlp = document["nlp_analysis"]
            if isinstance(nlp, dict):
                sent_data = nlp.get("sentiment", {})
                if isinstance(sent_data, dict):
                    sentiment = sent_data.get("label", "unknown")
                    sentiment_score = sent_data.get("score", 0)
                
                # Entities
                entities = nlp.get("entities", [])
                components["entity_analysis"] = {
                    "entity_count": len(entities) if isinstance(entities, list) else 0,
                    "locations": [e for e in (entities if isinstance(entities, list) else [])
                                 if isinstance(e, dict) and e.get("type") == "GPE"]
                }
        
        # If no NLP sentiment, infer from threat score
        if sentiment == "unknown" and threat_score >= 5.0:
            sentiment = "NEGATIVE"
            sentiment_score = -(threat_score / 10.0)
        elif sentiment == "unknown" and threat_score < 2.0:
            sentiment = "neutral"
            sentiment_score = 0
        
        components["sentiment_analysis"] = {
            "sentiment": sentiment,
            "sentiment_score": sentiment_score,
            "emotional_intensity": abs(sentiment_score)
        }
        
        # === CONTEXT FACTORS ===
        if "context_analysis" in document:
            context = document["context_analysis"]
            if isinstance(context, dict):
                components["context_factors"] = {
                    "historical_context_score": context.get("historical_relevance", 0),
                    "cluster_engagement": context.get("cluster_engagement", 0),
                    "source_credibility": context.get("source_credibility", 0.5)
                }
        
        # === GEOGRAPHICAL ===
        components["geographical_factors"] = self._extract_geographical_factors(document)
        
        # === TEMPORAL ===
        components["temporal_factors"] = self._extract_temporal_factors(document)
        
        return components
    
    def _generate_template_explanation(self, components: Dict[str, Any], 
                                     threat_score: float,
                                     title: str = "") -> str:
        """Generate varied fallback explanation using templates + event context."""
        threat_level = self._classify_threat_level(threat_score)
        
        kw = components.get("keyword_analysis", {})
        keywords = kw.get("matched_keywords", [])
        keyword_str = ", ".join(keywords[:4]) if keywords else "general security terms"
        kw_count = kw.get("keyword_count", 0)
        
        sent = components.get("sentiment_analysis", {})
        sentiment = sent.get("sentiment", "unknown")
        
        geo = components.get("geographical_factors", {})
        location = geo.get("primary_location", "undetermined region")
        
        title_ref = f'"{title[:60]}"' if title else "this event"
        
        templates = {
            "high": [
                f"HIGH THREAT — {title_ref} contains {kw_count} critical threat indicators ({keyword_str}). "
                f"The {sentiment} sentiment and location context ({location}) suggest an elevated and specific risk "
                f"requiring immediate attention from security analysts.",
                
                f"CRITICAL RISK — Analysis of {title_ref} reveals strong threat signals across {kw_count} indicators "
                f"including {keyword_str}. Geographic factors ({location}) and negative emotional intensity "
                f"indicate a coordinated or escalating threat situation.",
            ],
            "medium": [
                f"MODERATE THREAT — {title_ref} flagged with {kw_count} concerning indicators ({keyword_str}). "
                f"Sentiment is {sentiment}. Location: {location}. "
                f"This event warrants monitoring for potential escalation but does not indicate an imminent threat.",
                
                f"ELEVATED MONITORING — {title_ref} shows risk indicators including {keyword_str}. "
                f"The {sentiment} tone and context in {location} suggest this may be part of a developing situation. "
                f"Recommend tracking for pattern changes.",
            ],
            "low": [
                f"LOW THREAT — {title_ref} shows minimal risk indicators. "
                f"{kw_count} low-severity terms detected with {sentiment} sentiment. "
                f"Routine monitoring sufficient. No immediate action required.",
                
                f"BASELINE — {title_ref} in {location} does not exhibit significant threat characteristics. "
                f"Standard monitoring protocols apply.",
            ]
        }
        
        level_templates = templates.get(threat_level, templates["low"])
        return random.choice(level_templates)
    
    def _extract_geographical_factors(self, document: Dict[str, Any]) -> Dict[str, Any]:
        """Extract geographical context for explanation."""
        geo_factors = {
            "primary_location": "unknown",
            "risk_zone": False,
            "india_relevant": False,
            "coordinates": None
        }
        
        # Extract from document fields
        location_fields = ["location", "geo", "coordinates", "place", "country", "region"]
        for field in location_fields:
            if field in document and document[field]:
                geo_factors["primary_location"] = str(document[field])
                break
        
        # Extract from NLP entities
        if "nlp_analysis" in document:
            nlp = document["nlp_analysis"]
            if isinstance(nlp, dict):
                entities = nlp.get("entities", [])
                if isinstance(entities, list):
                    locations = [e for e in entities if isinstance(e, dict) and e.get("type") == "GPE"]
                    if locations:
                        geo_factors["primary_location"] = locations[0].get("text", "unknown")
        
        # Extract location from text if still unknown
        if geo_factors["primary_location"] == "unknown":
            text = ((document.get("title") or "") + " " + (document.get("text") or "")).lower()
            india_locations = [
                "delhi", "mumbai", "chennai", "bangalore", "kolkata", "hyderabad",
                "kashmir", "punjab", "chhattisgarh", "jharkhand", "assam", "manipur",
                "jammu", "ladakh", "bihar", "rajasthan", "kerala", "tamil nadu",
                "gujarat", "maharashtra", "uttar pradesh", "madhya pradesh",
                "west bengal", "odisha", "nagaland", "mizoram", "tripura", "meghalaya",
                "goa", "sikkim", "arunachal", "himachal", "haryana", "uttarakhand",
                "telangana", "andhra pradesh", "bastar", "bijapur", "dantewada",
            ]
            for loc in india_locations:
                if loc in text:
                    geo_factors["primary_location"] = loc.title()
                    geo_factors["india_relevant"] = True
                    break
        
        # Risk zone detection
        high_risk_locations = [
            "kashmir", "jammu", "ladakh", "bastar", "chhattisgarh", "jharkhand",
            "manipur", "nagaland", "assam", "border", "loc", "line of control",
            "pakistan", "afghanistan", "syria", "ukraine", "gaza", "yemen",
        ]
        loc_lower = geo_factors["primary_location"].lower()
        geo_factors["risk_zone"] = any(term in loc_lower for term in high_risk_locations)
        
        # India relevance check
        india_terms = {"india", "indian", "naxal", "maoist", "crpf", "bsf", "nsg",
                       "nia", "raw", "lashkar", "hizbul", "jaish", "bjp", "congress"}
        text = ((document.get("title") or "") + " " + (document.get("text") or "")).lower()
        if any(t in text for t in india_terms):
            geo_factors["india_relevant"] = True
        
        return geo_factors
    
    def _extract_temporal_factors(self, document: Dict[str, Any]) -> Dict[str, Any]:
        """Extract temporal context for explanation."""
        temporal_factors = {
            "time_sensitivity": "normal",
            "peak_activity": False,
            "recency_score": 0.5
        }
        
        for date_field in ["published_at", "created_at", "ingested_at"]:
            if date_field in document and document[date_field]:
                try:
                    from dateutil.parser import parse as dateparse
                    pub_time = dateparse(str(document[date_field]))
                    now = datetime.now(pub_time.tzinfo) if pub_time.tzinfo else datetime.now()
                    hours_diff = (now - pub_time).total_seconds() / 3600
                    
                    if hours_diff < 1:
                        temporal_factors["time_sensitivity"] = "very_high"
                    elif hours_diff < 6:
                        temporal_factors["time_sensitivity"] = "high"
                    elif hours_diff < 24:
                        temporal_factors["time_sensitivity"] = "medium"
                    
                    temporal_factors["recency_score"] = max(0, 1 - (hours_diff / 168))
                    break
                except Exception:
                    pass
        
        return temporal_factors
    
    def _classify_threat_level(self, threat_score: float) -> str:
        if threat_score >= 7.0:
            return "high"
        elif threat_score >= 4.0:
            return "medium"
        else:
            return "low"
    
    def _calculate_confidence_factors(self, components: Dict[str, Any]) -> Dict[str, float]:
        """Calculate confidence scores for different explanation components."""
        confidence = {
            "keyword_confidence": min(1.0, components["keyword_analysis"].get("keyword_count", 0) / 10),
            "sentiment_confidence": components["sentiment_analysis"].get("emotional_intensity", 0),
            "context_confidence": components.get("context_factors", {}).get("historical_context_score", 0),
            "temporal_confidence": components.get("temporal_factors", {}).get("recency_score", 0),
            "geographical_confidence": 0.7 if components["geographical_factors"].get("risk_zone") else 0.3
        }
        
        weights = {
            "keyword_confidence": 0.3,
            "sentiment_confidence": 0.2,
            "context_confidence": 0.25,
            "temporal_confidence": 0.15,
            "geographical_confidence": 0.1
        }
        
        overall = sum(confidence[f] * weights[f] for f in confidence)
        confidence["overall_confidence"] = overall
        return confidence
    
    def _generate_fallback_explanation(self, threat_score: float, error: str, title: str = "") -> Dict[str, Any]:
        """Generate fallback explanation when analysis fails."""
        threat_level = self._classify_threat_level(threat_score)
        title_ref = f' for "{title[:50]}"' if title else ""
        
        return {
            "threat_score": threat_score,
            "threat_level": threat_level,
            "explanation_components": {},
            "llm_explanation": f"Threat score: {threat_score:.1f}{title_ref}. Detailed analysis unavailable ({error}).",
            "llm_model_used": "fallback_error",
            "processing_stages_used": "error",
            "confidence_factors": {"overall_confidence": 0.1},
            "generated_at": datetime.now().isoformat(),
            "explanation_version": "2.0"
        }