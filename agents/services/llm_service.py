# agents/services/llm_service.py
"""
LLM Service for Stage 4 threat analysis using Groq (Llama 3.3 70B).
This module provides the missing `get_llm_service()` factory that the
CascadingThreatOrchestrator imports at Stage 4 for high-scoring events.
"""

import os
import json
import logging
from typing import Dict, Any, Optional, List
from dotenv import load_dotenv

logger = logging.getLogger(__name__)
load_dotenv()


class LLMService:
    """
    Groq-powered LLM service for deep threat analysis.
    Falls back gracefully when no API key is configured.
    """

    def __init__(self, model: str = "llama-3.3-70b-versatile"):
        self.model = model
        self.client = None

        # Try Groq first
        api_key = os.getenv("GROQ_API_KEY")
        api_base = "https://api.groq.com/openai/v1"

        # Fallback to OpenRouter
        if not api_key:
            api_key = os.getenv("OPENROUTER_API_KEY")
            api_base = "https://openrouter.ai/api/v1"
            self.model = "meta-llama/llama-3.1-8b-instant:free"
            if api_key:
                logger.info("LLMService: Using OpenRouter fallback")

        if not api_key:
            logger.warning(
                "LLMService: No LLM API key found (GROQ_API_KEY or OPENROUTER_API_KEY). "
                "Stage 4 analysis will fall back to heuristic scoring."
            )
            return

        try:
            from openai import OpenAI
            self.client = OpenAI(base_url=api_base, api_key=api_key)
            logger.info(f"LLMService initialized: model={self.model}")
        except Exception as e:
            logger.error(f"Failed to create LLM client: {e}")

    def analyze_threat(
        self,
        title: str,
        text: str,
        context: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """
        Deep threat analysis using LLM.

        Returns:
            Dict with threat_score (float), threat_type (str),
            xai_explanation (str), and analysis_method ('llm').
        """
        if not self.client:
            raise RuntimeError("LLM client not available — no API key configured")

        # Build context summary from historical data
        context_summary = ""
        if context and isinstance(context, list):
            recent = context[:5]
            snippets = [
                f"- [{c.get('threat_score', 0):.1f}] {c.get('title', '')[:60]}"
                for c in recent
                if isinstance(c, dict)
            ]
            if snippets:
                context_summary = "\n\nRECENT RELATED EVENTS:\n" + "\n".join(snippets)

        prompt = (
            f"Analyze this OSINT event for India-specific security threats.\n\n"
            f"HEADLINE: {title[:200]}\n"
            f"CONTENT: {text[:500]}\n"
            f"{context_summary}\n\n"
            f"Respond in strict JSON format:\n"
            f'{{"threat_score": <0-10 float>, '
            f'"threat_type": "<terrorism|cyber|civil_unrest|border|disaster|crime|none>", '
            f'"xai_explanation": "<2-3 sentence specific analysis>", '
            f'"key_indicators": ["<indicator1>", "<indicator2>"]}}'
        )

        try:
            completion = self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {
                        "role": "system",
                        "content": (
                            "You are an OSINT threat intelligence analyst specializing in "
                            "India's national security. Score events 0-10: 0=irrelevant, "
                            "3=general news, 5=security concern, 7=active threat, "
                            "9-10=critical emergency. Always respond in valid JSON."
                        ),
                    },
                    {"role": "user", "content": prompt},
                ],
                max_tokens=400,
                temperature=0.3,
            )

            raw = completion.choices[0].message.content.strip()

            # Parse JSON from response (handle markdown code blocks)
            if raw.startswith("```"):
                raw = raw.split("\n", 1)[1].rsplit("```", 1)[0].strip()

            result = json.loads(raw)
            result["analysis_method"] = "llm"
            result["llm_model_used"] = self.model

            # Ensure required fields
            result.setdefault("threat_score", 0.0)
            result.setdefault("threat_type", "none")
            result.setdefault("xai_explanation", "")
            result.setdefault("key_indicators", [])

            logger.debug(
                f"LLM analysis: score={result['threat_score']}, type={result['threat_type']}"
            )
            return result

        except json.JSONDecodeError as e:
            logger.error(f"LLM returned invalid JSON: {e}")
            raise
        except Exception as e:
            logger.error(f"LLM API call failed: {e}")
            raise


# Singleton instance
_llm_service_instance = None


def get_llm_service() -> LLMService:
    """Factory function — returns a singleton LLMService instance."""
    global _llm_service_instance
    if _llm_service_instance is None:
        _llm_service_instance = LLMService()
    return _llm_service_instance
