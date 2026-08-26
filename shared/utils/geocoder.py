import re
from typing import Optional, Tuple

# Mapping of major Indian cities/regions to coordinates
INDIA_GEO_MAPPING = {
    # Northern India
    "delhi": (28.6139, 77.2090),
    "new delhi": (28.6139, 77.2090),
    "srinagar": (34.0837, 74.7973),
    "jammu": (32.7266, 74.8570),
    "kashmir": (34.1700, 74.3300),
    "leh": (34.1526, 77.5771),
    "ladakh": (34.1526, 77.5771),
    "chandigarh": (30.7333, 76.7794),
    "amritsar": (31.6340, 74.8723),
    "shimla": (31.1048, 77.1734),
    "lucknow": (26.8467, 80.9462),
    "kanpur": (26.4499, 80.3319),
    "varanasi": (25.3176, 82.9739),
    "patna": (25.5941, 85.1376),
    "jaipur": (26.9124, 75.7873),
    "agra": (27.1767, 78.0081),
    
    # Southern India
    "bangalore": (12.9716, 77.5946),
    "bengaluru": (12.9716, 77.5946),
    "chennai": (13.0827, 80.2707),
    "hyderabad": (17.3850, 78.4867),
    "thiruvananthapuram": (8.5241, 76.9366),
    "kochi": (9.9312, 76.2673),
    "mysore": (12.2958, 76.6394),
    "coimbatore": (11.0168, 76.9558),
    "vizag": (17.6868, 83.2185),
    "visakhapatnam": (17.6868, 83.2185),
    
    # Western India
    "mumbai": (19.0760, 72.8777),
    "pune": (18.5204, 73.8567),
    "ahmedabad": (23.0225, 72.5714),
    "surat": (21.1702, 72.8311),
    "goa": (15.2993, 74.1240),
    "panaji": (15.4909, 73.8278),
    "nagpur": (21.1458, 79.0882),
    "nashik": (19.9975, 73.7898),
    
    # Eastern India
    "kolkata": (22.5726, 88.3639),
    "bhubaneswar": (20.2961, 85.8245),
    "guwahati": (26.1445, 91.7362),
    "shillong": (25.5788, 91.8933),
    "ranchi": (23.3441, 85.3096),
    "imphal": (24.8170, 93.9368),
    
    # Central India
    "bhopal": (23.2599, 77.4126),
    "indore": (22.7196, 75.8577),
    "raipur": (21.2514, 81.6296),
    
    # Border / Sensitive Areas Often in OSINT
    "kulgam": (33.6496, 75.0161),
    "shopian": (33.7224, 74.8329),
    "anantnag": (33.7311, 75.1487),
    "pulwama": (33.8727, 74.8988),
    "baramulla": (34.2045, 74.3418),
    "kupwara": (34.5262, 74.2546),
    "poonch": (33.7686, 74.0924),
    "rajouri": (33.3768, 74.3146),
    "uri": (34.0885, 74.0416),
    "gurdaspur": (32.0419, 75.4053),
}

def geocode_location(location_name: str) -> Optional[str]:
    """
    Takes a location name and returns 'lat,lon' string if found in mapping.
    Uses fuzzy/partial matching for robustness.
    """
    if not location_name:
        return None
        
    location_lower = location_name.lower().strip()
    
    # 1. Exact match
    if location_lower in INDIA_GEO_MAPPING:
        lat, lon = INDIA_GEO_MAPPING[location_lower]
        return f"{lat},{lon}"
        
    # 2. Key-in-string match (e.g., 'Srinagar, J&K')
    for key, coords in INDIA_GEO_MAPPING.items():
        if key in location_lower:
            lat, lon = coords
            return f"{lat},{lon}"
            
    return None

def extract_geo_from_text(text: str) -> Optional[str]:
    """
    Extracts first matching location from text and returns 'lat,lon'.
    """
    if not text:
        return None
        
    # Prefer longer names first to avoid 'Jammu' matching 'Jammu & Kashmir' prematurely
    sorted_keys = sorted(INDIA_GEO_MAPPING.keys(), key=len, reverse=True)
    
    text_lower = text.lower()
    for key in sorted_keys:
        # Use substring match with word-boundary verification
        idx = text_lower.find(key)
        if idx != -1:
            # Verify it's a word boundary (not part of a larger word)
            before_ok = (idx == 0) or not text_lower[idx - 1].isalpha()
            after_idx = idx + len(key)
            after_ok = (after_idx >= len(text_lower)) or not text_lower[after_idx].isalpha()
            if before_ok and after_ok:
                lat, lon = INDIA_GEO_MAPPING[key]
                return f"{lat},{lon}"
            
    return None
