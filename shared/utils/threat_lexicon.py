import yaml
from typing import Dict, List, Set
from pathlib import Path

class ThreatLexicon:
    def __init__(self, config_path: str = "config/keywords.yaml"):
        self.config_path = Path(config_path)
        self.keywords_dict = self._load_keywords()
        # Pre-compile a flat set of all keywords for quick existence checking
        self.all_keywords = set()
        for category, subcategories in self.keywords_dict.items():
            if isinstance(subcategories, dict):
                for subcat, words in subcategories.items():
                    self.all_keywords.update(words)
            else:
                # Handle flat lists if any
                self.all_keywords.update(subcategories)

    def _load_keywords(self) -> Dict:
        """Load and parse the YAML keywords file."""
        if not self.config_path.exists():
            raise FileNotFoundError(f"Threat lexicon config not found at {self.config_path}")
        with open(self.config_path, 'r', encoding='utf-8') as file:
            data = yaml.safe_load(file)
        return data.get('categories', {}) # Assuming the new structure with 'categories' root

    def get_keywords_for_category(self, category: str, subcategory: str = None) -> List[str]:
        """Get keywords for a specific category and optional subcategory."""
        cat_data = self.keywords_dict.get(category, {})
        if subcategory and isinstance(cat_data, dict):
            return cat_data.get(subcategory, [])
        return cat_data if isinstance(cat_data, list) else []

    def score_text(self, text: str) -> dict:
        """
        Analyze a text string and return a threat score and matched keywords.
        This is a basic implementation. Can be enhanced with ML models later.
        """
        text_lower = text.lower()
        found_keywords = {}
        threat_score = 0.0

        # Define severity weights for each category
        # This is crucial! Adjust these weights based on perceived danger.
        category_weights = {
            "terrorism": 10.0,
            "violence": 9.0,
            "military": 8.0,
            "critical_infrastructure": 9.5,
            "cyber_threat": 8.5,
            "political_violence": 9.0,
            "weapons": 8.0,
            "civil_unrest": 7.5,
            "organized_crime": 7.0,
            # ... add all your categories
        }

        # Iterate through all categories and keywords
        for category, subcategories in self.keywords_dict.items():
            cat_weight = category_weights.get(category, 1.0) # Default weight if not specified
            if isinstance(subcategories, dict):
                for subcat, keywords in subcategories.items():
                    for keyword in keywords:
                        if keyword in text_lower:
                            # Add the found keyword and its category
                            if category not in found_keywords:
                                found_keywords[category] = []
                            found_keywords[category].append(keyword)
                            # Simple scoring: add the category weight for each match
                            threat_score += cat_weight
            else:
                # Handle flat list categories (like 'exclusion_terms')
                for keyword in subcategories:
                    if keyword in text_lower:
                        # For exclusion terms, we might want to penalize or nullify the score later
                        pass

        return {
            "threat_score": threat_score,
            "matched_keywords": found_keywords,
            "categories": list(found_keywords.keys()) # List of threat categories present
        }

# Create a global instance for easy import
threat_lexicon = ThreatLexicon()