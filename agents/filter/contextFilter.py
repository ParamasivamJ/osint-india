import re
from typing import Dict, List, Any, Pattern
from functools import lru_cache

class ContextFilter:
    """
    Advanced filter to downgrade items where threat keywords appear
    in metaphorical, political, or non-imminent contexts.
    Optimized for performance with pre-compiled patterns and LRU caching.
    """

    # Pre-compiled regex patterns for non-threat contexts
    NON_THREAT_PATTERNS: List[Pattern] = [
        re.compile(pattern, re.IGNORECASE) for pattern in [
            # Metaphorical and rhetorical contexts
            r"\b(hint|hint(s|ing)?|expos[ée]|metaphor|figure of speech|rhetoric|allegory|symbolic)\b",
            r"\b(speech|address|statement|said|says|told|according to|comment|remark|announcement)\b",
            
            # Legal and judicial contexts
            r"\b(court|judge|judgment|petition|PIL|lawsuit|legal|ruling|verdict|hearing|case|supreme court|high court)\b",
            
            # Policy and governance
            r"\b(policy|debate|discussion|meeting|agreement|deal|talks|negotiation|diplomacy|treaty|accord)\b",
            
            # Reports, studies, and education
            r"\b(report|study|analysis|findings|data|research|survey|education|school|college|university|institute)\b",
            
            # Political processes
            r"\b(election|campaign|rally|political|party|BJP|Congress|TMC|AAP|SP|BSP|MP|MLA|vote|voting|ballot)\b",
            
            # Economic and financial contexts
            r"\b(\d+%|\d+ percent|percentage|price|tariff|tax|economy|economic|GDP|budget|market|stock|investment)\b",
            
            # Media and entertainment
            r"\b(article|column|editorial|op-ed|news|media|press|coverage|headline|broadcast|podcast|interview)\b",
            r"\b(movie|film|cinema|documentary|series|show|netflix|youtube|video|game|gaming|sports|music|song)\b",
            
            # Routine activities and exercises
            r"\b(exercise|drill|practice|training|routine|patrol|ceremony|parade|celebration|festival|event)\b",
            
            # Historical and educational contexts
            r"\b(history|historical|documentary|book|novel|fiction|story|tale|myth|legend|biography|autobiography)\b",
            
            # General non-threat contexts
            r"\b(review|blog|tutorial|guide|manual|handbook|textbook|curriculum|syllabus|academic|scholarly)\b"
        ]
    ]

    # Keyword-specific context rules with improved patterns
    KEYWORD_CONTEXT_RULES: Dict[str, List[Pattern]] = {
        'bomb': [re.compile(rf"\b{pattern}\b", re.IGNORECASE) for pattern in [
            r'expose', r'hint', r'metaphor', r'figure of speech', r'rhetoric', r'speech', r'allegory'
        ]],
        'army': [re.compile(rf"\b{pattern}\b", re.IGNORECASE) for pattern in [
            r'stage', r'politics', r'rally', r'dismantle', r'political', r'event', r'ceremony'
        ]],
        'protest': [re.compile(rf"\b{pattern}\b", re.IGNORECASE) for pattern in [
            r'halted', r'stopped', r'permission', r'authorized', r'peaceful', r'non.?violent', r'legal'
        ]],
        'attack': [re.compile(rf"\b{pattern}\b", re.IGNORECASE) for pattern in [
            r'verbal', r'political', r'rhetorical', r'metaphorical', r'cyber', r'character'
        ]],
        'firing': [re.compile(rf"\b{pattern}\b", re.IGNORECASE) for pattern in [
            r'employee', r'staff', r'job', r'position', r'manager', r'executive', r'coach'
        ]],
        'blast': [re.compile(rf"\b{pattern}\b", re.IGNORECASE) for pattern in [
            r'past', r'historical', r'accident', r'investigation', r'report', r'study'
        ]]
    }

    # Common false positive phrases
    FALSE_POSITIVE_PHRASES: List[Pattern] = [
        re.compile(pattern, re.IGNORECASE) for pattern in [
            r'hydrogen bomb.*(hint|expose|metaphor)',
            r'army.*(dismantle.*stage|political.*rally)',
            r'march.*(halted|stopped|permission|police)',
            r'bomb.*(expose|hint|metaphor|figure of speech)',
            r'attack.*(verbal|political|rhetorical|metaphorical)',
            r'firing.*(employee|job|staff|position)',
            r'blast from the past',
            r'blast.*(accident|investigation|report)'
        ]
    ]

    @lru_cache(maxsize=128)
    def is_likely_false_positive(self, text: str, matched_keywords_str: str) -> bool:
        """
        Returns True if the text is likely a false positive (non-threat context).
        Uses LRU caching for performance with frequently seen texts.
        """
        if not text or not matched_keywords_str:
            return False

        text_lower = text.lower()
        matched_keywords = matched_keywords_str.split('|') if matched_keywords_str else []

        # 1. Check pre-compiled non-threat patterns
        for pattern in self.NON_THREAT_PATTERNS:
            if pattern.search(text_lower):
                return True

        # 2. Check false positive phrases
        for pattern in self.FALSE_POSITIVE_PHRASES:
            if pattern.search(text_lower):
                return True

        # 3. Check keyword-specific context rules
        for keyword in matched_keywords:
            if keyword in self.KEYWORD_CONTEXT_RULES:
                for pattern in self.KEYWORD_CONTEXT_RULES[keyword]:
                    if pattern.search(text_lower):
                        return True

        return False

    def apply_context_filter(self, document: Dict[str, Any]) -> Dict[str, Any]:
        """
        Applies contextual filtering and adjusts threat score.
        Handles various document structures and data types.
        """
        try:
            # Extract text from various possible fields
            title = str(document.get('title', '') or '')
            text_content = str(document.get('text', '') or document.get('content', '') or document.get('description', '') or '')
            full_text = f"{title} {text_content}".strip()

            if not full_text:
                return document

            # Handle different keyword_matches formats
            keyword_matches = document.get('matched_keywords', {})
            if isinstance(keyword_matches, dict):
                # Convert dict to string for caching
                matched_keywords_str = '|'.join(keyword_matches.keys())
            elif isinstance(keyword_matches, list):
                matched_keywords_str = '|'.join(keyword_matches)
            else:
                matched_keywords_str = ''

            # Apply context filter
            if self.is_likely_false_positive(full_text, matched_keywords_str):
                # Reduce score and mark as filtered
                original_score = float(document.get('threat_score', 0))
                document['threat_score'] = max(0.0, original_score - 2.0)
                
                # Handle tags list
                tags = document.get('tags', [])
                if isinstance(tags, list):
                    tags.append('filtered:non_threat_context')
                    document['tags'] = tags
                else:
                    document['tags'] = ['filtered:non_threat_context']
                
                if document['threat_score'] < 1.0:
                    document['is_threat'] = False

                document['filter_reason'] = 'non_threat_context'
                
                # Preserve original score for analysis
                document['original_threat_score'] = original_score
                

        except (KeyError, ValueError, TypeError) as e:
            # Graceful error handling for malformed documents
            document.setdefault('tags', []).append(f'filter_error:{type(e).__name__}')
            document['processing_error'] = str(e)

        return document

    def batch_apply_filter(self, documents: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Apply context filter to a batch of documents for better performance.
        """
        return [self.apply_context_filter(doc) for doc in documents]


# Utility function for easy integration
def apply_context_filter(document: Dict[str, Any]) -> Dict[str, Any]:
    """
    Convenience function to apply context filtering to a single document.
    """
    filter_instance = ContextFilter()
    return filter_instance.apply_context_filter(document)