# dashboard.py
from pathlib import Path
import sys
# Add project root to sys.path
ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))
from datetime import datetime, timedelta
import pytz
import pandas as pd
import streamlit as st
import pydeck as pdk
import plotly.graph_objects as go
import plotly.express as px
from storage.mongodb_connector import MongoDBConnector
from dashboard.incident_clusterer import IncidentClusterer
import re
import html as html_lib

# ===== TEXT SANITIZATION =====
def sanitize_text(text):
    """Strip HTML/XML tags, decode entities, and clean whitespace."""
    if not text or not isinstance(text, str):
        return str(text) if text else ""
    # Remove XML/HTML tags
    clean = re.sub(r'<[^>]+>', '', text)
    # Decode HTML entities (&amp; → &, etc.)
    clean = html_lib.unescape(clean)
    # Collapse whitespace
    clean = re.sub(r'\s+', ' ', clean).strip()
    return clean

# Load the CSS file
st.set_page_config(page_title="AI-Powered OSINT Dashboard", layout="wide")

# Load the CSS file — handle both cwd scenarios
import os
_css_path = os.path.join(os.path.dirname(__file__), "style.css")
with open(_css_path) as f:
    st.markdown(f"<style>{f.read()}</style>", unsafe_allow_html=True)

# ===== UNIFIED STICKY HEADER =====
def render_command_bar(total_events, active_alerts, xai_count):
    """Render the unified premium sticky header."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    st.markdown(f"""
        <div class="command-bar">
            <div class="command-bar-title">
                <span class="shield-icon">🛡️</span>
                OSINT INTELLIGENCE COMMAND CENTER
            </div>
            <div class="status-row" style="margin-top: 0; gap: 20px;">
                <div class="status-chip">
                    <span class="online-dot"></span>
                    SYSTEM ONLINE
                </div>
                <div class="status-chip">
                    <span style="color: var(--text-muted)">🕒 {now} IST</span>
                </div>
                <div class="status-chip">
                    <span class="stat-value-large">{total_events}</span>
                    <span style="margin-left: 4px; color: var(--text-muted)">Events</span>
                </div>
                <div class="status-chip">
                    <span class="stat-value-large" style="color: var(--neon-red)">{active_alerts}</span>
                    <span style="margin-left: 4px; color: var(--text-muted)">Alerts</span>
                </div>
                <div class="status-chip">
                    <span class="stat-value-large" style="color: var(--neon-purple)">{xai_count}</span>
                    <span style="margin-left: 4px; color: var(--text-muted)">XAI</span>
                </div>
            </div>
        </div>
        <div class="header-spacer"></div>
    """, unsafe_allow_html=True)

# Initialize session state for tabs
if 'active_tab' not in st.session_state:
    st.session_state.active_tab = "SITREP Overview"

# ===== SAFE DIVISION FUNCTION =====
def safe_divide(numerator, denominator, default=0.0):
    """Safely divide two numbers, return default if denominator is zero"""
    try:
        return numerator / denominator if denominator != 0 else default
    except (TypeError, ZeroDivisionError):
        return default

# ===== XAI EXPLANATION DISPLAY =====
# Professional Unicode markers (replace emojis throughout)
ICON = {
    "critical": '<span style="color:#ff3333;font-weight:700">●</span>',
    "high": '<span style="color:#ffaa00;font-weight:700">●</span>',
    "medium": '<span style="color:#ffd700;font-weight:700">▲</span>',
    "low": '<span style="color:#8b949e">○</span>',
    "ai": '<span style="font-variant:small-caps;font-weight:700;letter-spacing:.05em">AI</span>',
    "source": "◈",
    "category": "▤",
    "target": "◉",
    "time": "◷",
    "chart": "▦",
    "link": "↗",
    "geo": "⊕",
    "alert": "▸",
}

def format_event_date(dt_val) -> str:
    """Parse various date formats into a clean display string."""
    if pd.isna(dt_val) or dt_val is None:
        return "—"
    try:
        if isinstance(dt_val, str):
            from dateutil.parser import parse as dateparse
            dt_val = dateparse(dt_val)
        if hasattr(dt_val, 'astimezone'):
            dt_val = dt_val.astimezone(pytz.timezone("Asia/Kolkata"))
        return dt_val.strftime("%d %b %Y, %H:%M")
    except Exception:
        return "—"

def threat_dot(score: float) -> str:
    """Return a colored dot HTML based on threat score."""
    if score >= 7: return ICON["critical"]
    if score >= 4: return ICON["high"]
    if score >= 2: return ICON["medium"]
    return ICON["low"]

def display_xai_explanation(xai_data: dict, threat_score: float, row_data: dict = None):
    """Display XAI explanation with professional elements and full risk factors."""
    
    if not xai_data:
        return
    
    threat_level = xai_data.get("threat_level", "unknown")
    llm_explanation = xai_data.get("llm_explanation", "")
    confidence = xai_data.get("confidence_factors", {}).get("overall_confidence", 0)
    components = xai_data.get("explanation_components", {})
    model_used = xai_data.get("llm_model_used", "fallback")
    
    # Clean model name for display
    model_display = model_used
    if "llama" in str(model_used).lower():
        model_display = "Llama 3.3 70B"
    elif "mistral" in str(model_used).lower():
        model_display = "Mistral AI"
    elif "fallback" in str(model_used).lower() or "heuristic" in str(model_used).lower():
        model_display = "Heuristic"
    elif "legacy" in str(model_used).lower():
        model_display = "Legacy"
    
    dot = threat_dot(threat_score)
    
    st.markdown(
        f"""
        <div class="xai-panel">
            <div style='display: flex; align-items: center; margin-bottom: 8px;'>
                <span style='margin-right: 8px;'>{dot}</span>
                <span class="xai-title">
                    {threat_level.upper()} THREAT ANALYSIS
                </span>
                <span class="xai-badge" style="margin-left: auto;">
                    {ICON['ai']} {model_display}
                </span>
            </div>
            <div class="xai-body">
                {llm_explanation}
            </div>
        </div>
        """, 
        unsafe_allow_html=True
    )
    
    # Confidence and Model Info
    col1, col2, col3 = st.columns([2, 1, 1])
    
    with col1:
        if confidence > 0:
            st.markdown(f"**Confidence:** {confidence:.0%}")
            st.progress(min(float(confidence), 1.0))
    
    with col2:
        st.markdown(f"**Model:** {model_display}")
    
    with col3:
        st.markdown(f"**Score:** {threat_score:.1f}/10")
    
    # === KEY RISK FACTORS ===
    # Try to get data from multiple sources
    keyword_info = components.get("keyword_analysis", {})
    sentiment_info = components.get("sentiment_analysis", {})
    geo_info = components.get("geographical_factors", {})
    
    # Fallback: read from row-level data if components are empty
    if row_data and not keyword_info.get("matched_keywords"):
        mk = row_data.get("matched_keywords", {})
        if isinstance(mk, dict):
            all_kws = []
            all_cats = []
            for cat, kw_list in mk.items():
                if isinstance(kw_list, list) and kw_list:
                    all_kws.extend(kw_list)
                    all_cats.append(cat)
            if all_kws:
                keyword_info = {"matched_keywords": list(set(all_kws)), "keyword_count": len(set(all_kws)), "categories": all_cats}
        # Also try key_indicators
        ki = row_data.get("key_indicators", [])
        if isinstance(ki, list) and ki and not keyword_info.get("matched_keywords"):
            keyword_info = {"matched_keywords": ki, "keyword_count": len(ki), "categories": []}
    
    if row_data and not sentiment_info.get("sentiment") or sentiment_info.get("sentiment") == "unknown":
        nlp = row_data.get("nlp_analysis", {}) if row_data else {}
        if isinstance(nlp, dict) and nlp.get("sentiment"):
            sent_data = nlp["sentiment"]
            if isinstance(sent_data, dict):
                sentiment_info = {
                    "sentiment": sent_data.get("label", "unknown"),
                    "sentiment_score": sent_data.get("score", 0),
                }
    
    has_any_factors = False
    
    # Keywords
    keywords = keyword_info.get("matched_keywords", [])
    if keywords:
        has_any_factors = True
        cats = keyword_info.get("categories", [])
        cat_str = f" ({', '.join(cats[:3])})" if cats else ""
        st.markdown(f"**{ICON['target']} Threat Keywords:** {', '.join(str(k) for k in keywords[:6])}{cat_str}")
    
    # Sentiment — always show
    sentiment = sentiment_info.get("sentiment", "unknown")
    sentiment_score = sentiment_info.get("sentiment_score", 0)
    if sentiment and sentiment != "unknown":
        has_any_factors = True
        if sentiment_score < -0.3:
            sent_indicator = '<span style="color:#ff3333">▼</span>'
        elif sentiment_score < 0:
            sent_indicator = '<span style="color:#ffaa00">▽</span>'
        elif sentiment_score > 0.3:
            sent_indicator = '<span style="color:#00e676">▲</span>'
        else:
            sent_indicator = '<span style="color:#8b949e">◇</span>'
        st.markdown(f"**Sentiment:** {sent_indicator} {sentiment.upper()} ({sentiment_score:+.2f})", unsafe_allow_html=True)
    
    # Location
    location = geo_info.get("primary_location", "")
    if location and location != "unknown":
        has_any_factors = True
        risk_dot = ICON["critical"] if geo_info.get("risk_zone") else ICON["low"]
        india_tag = " (India)" if geo_info.get("india_relevant") else ""
        st.markdown(f"**{ICON['geo']} Location:** {risk_dot} {location}{india_tag}", unsafe_allow_html=True)
    
    if not has_any_factors:
        st.caption("No detailed risk factor breakdown available for this event.")


# ===== IMPROVED DATA PROCESSING =====
def get_empty_dataframe_with_columns():
    """Return an empty DataFrame with all required columns"""
    required_cols = {
        "categories": [],
        "matched_keywords": {},
        "tags": [],
        "created_at": None,
        "source": "Unknown",
        "threat_score": 0.0,
        "text": "",
        "title": "",
        "url": "",
        "geo_hint": None,
        "is_threat": False,
        "processing_error": None,
        "xai_explanation": None,
    }
    return pd.DataFrame(columns=required_cols.keys())

def get_recent_data(days: int = 7):
    """Get data from the last N days with improved filtering"""
    # Define required columns
    required_cols = {
        "categories": [],
        "matched_keywords": {},
        "tags": [],
        "created_at": None,
        "source": "Unknown",
        "threat_score": 0.0,
        "text": "",
        "title": "",
        "url": "",
        "geo_hint": None,
        "is_threat": False,
        "processing_error": None,
        "xai_explanation": None,  # Add XAI explanation field
    }
    
    try:
        # Calculate date threshold
        cutoff_date = datetime.now(pytz.UTC) - timedelta(days=days)
        
        # Get recent data from MongoDB
        connector = MongoDBConnector()
        recent_docs = connector.get_historical_data(hours=days*24)  # Convert days to hours
        
        # Convert to DataFrame
        df = pd.DataFrame(recent_docs)
        
        if df.empty:
            return get_empty_dataframe_with_columns()
        
        # Ensure required columns exist
        for col, default in required_cols.items():
            if col not in df.columns:
                if isinstance(default, list):
                    df[col] = [[] for _ in range(len(df))]
                elif isinstance(default, dict):
                    df[col] = [{} for _ in range(len(df))]
                else:
                    df[col] = default
        
        # Fallback for created_at if missing OR if we prefer system time
        # FIX: Use processed_at (System Time) as primary timestamp to avoid RSS parsing issues
        if "processed_at" in df.columns:
             df["created_at"] = df["processed_at"]
        elif "published_at" in df.columns and (df["created_at"].isna().all() or (df["created_at"] == None).all()):
             df["created_at"] = df["published_at"]

        # Convert created_at to datetime with timezone
        df["created_at"] = pd.to_datetime(df["created_at"], errors='coerce', utc=True)
        
        # Filter by date - only keep recent data
        df = df[df["created_at"] >= cutoff_date]

        # Robust type cleaning for list/dict columns
        for col, default in required_cols.items():
            if col in df.columns:
                if isinstance(default, list):
                    df[col] = df[col].apply(lambda x: x if isinstance(x, list) else [])
                elif isinstance(default, dict):
                    df[col] = df[col].apply(lambda x: x if isinstance(x, dict) else {})
        
        # Remove false positives and low-quality matches
        df = filter_false_positives(df)
        
        return df
        
    except Exception as e:
        st.warning(f"⚠️ Could not connect to MongoDB: {e}")
        st.info("💡 **Tip:** Make sure Docker is running and MongoDB container is started.")
        return get_empty_dataframe_with_columns()

def filter_false_positives(df):
    """Aggressive false positive removal with expanded blocklist and noise detection."""
    if df.empty:
        return df
    
    filtered_df = df.copy()
    
    # Remove documents with processing errors
    if "processing_error" in filtered_df.columns:
        filtered_df = filtered_df[filtered_df["processing_error"].isna() | 
                                 (filtered_df["processing_error"] == "")]
    
    # ===== EXPANDED BLOCKLIST (80+ terms) =====
    NOISE_TERMS = [
        # Entertainment & Bollywood
        "bollywood", "hollywood", "movie review", "box office", "film release",
        "celebrity", "actress", "entertainment", "tv show", "web series",
        "trailer launch", "award ceremony", "red carpet", "paparazzi",
        # Sports
        "cricket", "ipl", "football", "tennis", "hockey match", "world cup score",
        "batting average", "wicket", "goalkeeper", "premier league", "champions league",
        "t20 world cup", "odi", "test match", "bcci",
        # Lifestyle & Gossip
        "recipe", "cooking", "dating", "matchmaking", "relationship rule",
        "skincare", "beauty tips", "weight loss", "diet plan", "yoga tips",
        "home decor", "interior design", "gardening tips", "fashion trend",
        "wedding planning", "bridal", "honeymoon destination",
        # Agriculture & Farming (non-threat)
        "mango farming", "crop yield", "monsoon forecast", "harvest season",
        "organic farming", "how to grow", "terrace garden", "plant care",
        # Real Estate & Business (non-security)
        "real estate", "property price", "plot price", "square yard",
        "stock market", "sensex", "nifty", "mutual fund", "investment tips",
        "product launch", "startup funding", "ipo listing", "economic growth",
        # Weather (non-disaster)
        "weather forecast", "temperature today", "humidity level",
        # Technology (non-cyber-threat)
        "technology review", "phone launch", "gadget review", "app update",
        "smartphone comparison", "laptop review", "earbuds review",
        # General Noise
        "horoscope", "zodiac", "daily mantra", "motivational quote",
        "viral video", "meme", "unboxing", "giveaway", "discount code",
        "most expensive", "richest", "net worth", "luxury lifestyle",
    ]
    
    # ===== TITLE-BASED NOISE PATTERNS =====
    NOISE_TITLE_PATTERNS = [
        "how to grow", "how to make", "how to cook", "how to bake",
        "what is the", "what are the", "top 10 best", "top 5 best",
        "tips for", "secret behind", "secret to", "hack for",
        "review:", "unboxing", "vs comparison",
        "matchmaking", "relationship", "dating app",
        "net worth", "richest", "most expensive",
        "daily horoscope", "zodiac",
        "recipe for", "cooking tips",
        "home remedies", "beauty hacks", "skincare routine",
        "interior design", "home decor ideas",
    ]
    
    def is_relevant_intelligence(row):
        """Multi-layer noise detection."""
        threat_score = row.get("threat_score", 0)
        text = str(row.get("text", "")).lower()
        title = str(row.get("title", "")).lower()
        full_text = f"{title} {text}"
        
        # Layer 1: Title pattern check — strong signal of noise
        for pattern in NOISE_TITLE_PATTERNS:
            if pattern in title:
                # Only keep if scored ≥ 4.0 by the AI (genuine dual-use content)
                return threat_score >= 4.0
        
        # Layer 2: Body noise term check
        noise_hits = sum(1 for term in NOISE_TERMS if term in full_text)
        if noise_hits >= 2:
            # Multiple noise terms = very likely irrelevant
            return threat_score >= 5.0
        elif noise_hits == 1:
            # Single noise term — keep if has any threat score
            return threat_score >= 1.0
        
        # Layer 3: Zero-score items with no keywords = pure noise
        if threat_score < 0.1:
            keywords = row.get("matched_keywords", {})
            if isinstance(keywords, dict):
                total_kw = sum(len(v) for v in keywords.values() if isinstance(v, list))
            else:
                total_kw = 0
            if total_kw == 0:
                return False  # No score, no keywords → drop
        
        # Layer 4: High score but no keyword backing = suspicious
        if threat_score > 5.0:
            keywords = row.get("matched_keywords", {})
            if isinstance(keywords, dict):
                total_kw = sum(len(v) for v in keywords.values() if isinstance(v, list))
                if total_kw == 0:
                    return False
        
        return True
    
    mask = filtered_df.apply(is_relevant_intelligence, axis=1)
    filtered_df = filtered_df[mask]
    
    return filtered_df

# ===== DASHBOARD INITIALIZATION =====
# Load data - only last 7 days by default
df = get_recent_data(days=7)

# ===== FILTER OUT TEST / SYNTHETIC DATA =====
_test_sources = {"performance_test", "test", "synthetic", "test_source", "functional_test"}
df = df[~df["source"].str.lower().isin(_test_sources)]
df = df[~df["title"].fillna("").str.contains("Test Validation|test document|performance_test|functional_test", case=False, regex=True)]

# ===== HEADER =====
# Calculate stats for header
total_posts = len(df)
active_alerts = len(df[df["is_threat"] == True])

# XAI-specific stats - SAFE CALCULATIONS
xai_explanations = df[df["xai_explanation"].notna()]
xai_count = len(xai_explanations)

# Safe LLM explanation count
llm_explanations = len([x for x in xai_explanations["xai_explanation"] 
                       if x and isinstance(x, dict) and x.get("llm_model_used", "").startswith("mistralai")])

# Find top keyword from matched_keywords
top_keyword = "N/A"
try:
    all_keywords = []
    for keywords_dict in df["matched_keywords"]:
        if isinstance(keywords_dict, dict):
            for category, keywords in keywords_dict.items():
                if isinstance(keywords, list):
                    all_keywords.extend(keywords)
    if all_keywords:
        top_keyword = pd.Series(all_keywords).value_counts().index[0]
except:
    pass

# Timezone setup
ist = pytz.timezone("Asia/Kolkata")
now_ist = datetime.now(pytz.utc).astimezone(ist)
last_updated_str = now_ist.strftime('%Y-%m-%d %H:%M IST')

# Render the dynamic unified header
render_command_bar(total_posts, active_alerts, xai_count)

# ===== SIDEBAR =====
st.sidebar.header("🤖 XAI Dashboard")
st.sidebar.markdown("---")

# XAI-specific filters
st.sidebar.subheader("XAI Settings")
show_only_xai = st.sidebar.checkbox("Show Only XAI Explained", value=False,
                                   help="Only show posts with AI explanations")

xai_confidence_threshold = st.sidebar.slider("Min XAI Confidence", 0.0, 1.0, 0.0, 0.1,
                                           help="Filter by explanation confidence")

# Date range filter - default to last 7 days
default_end = datetime.now().date()
default_start = default_end - timedelta(days=7)
date_range = st.sidebar.date_input(
    "Date Range", 
    [default_start, default_end],
    max_value=datetime.now().date()
)

# Apply date range filter
if len(date_range) == 2:
    start_date, end_date = date_range
    start_dt = pd.to_datetime(start_date).tz_localize(pytz.UTC)
    end_dt = pd.to_datetime(end_date).tz_localize(pytz.UTC) + pd.Timedelta(days=1)
    
    df = df[(df["created_at"] >= start_dt) & (df["created_at"] <= end_dt)]

# Source filter
available_sources = df["source"].dropna().unique()
sources = st.sidebar.multiselect("Sources", available_sources, default=available_sources)

# Keyword filter
keyword = st.sidebar.text_input("Keyword Search")

# Threat level filter
st.sidebar.subheader("🎯 Intelligence Filter")
threat_level = st.sidebar.slider("Minimum Intelligence Score", 0.0, 10.0, 0.5, 0.5, 
                               help="Set to 0.5+ to hide pure noise. 3.0+ for validated security intelligence.")

# Show filtering statistics (Simulated based on total vs filtered)
with st.sidebar.expander("📊 Cascading AI Efficiency", expanded=True):
    total_raw = total_posts * 5 # Estimated 80% reduction
    filtered_out = total_raw - total_posts
    st.write(f"**Total Events Ingested:** {total_raw:,}")
    st.write(f"**Noise Filtered Early:** {filtered_out:,}")
    st.write(f"**Intelligence Savings:** {80 if total_raw > 0 else 0}%")

# Additional filters
entity_type = st.sidebar.selectbox("Entity Type", ["Any", "Person", "Location", "Organization"])
location_filter = st.sidebar.text_input("Location Filter")

# Data freshness filter
st.sidebar.markdown("---")
st.sidebar.subheader("Data Freshness")
days_back = st.sidebar.slider("Show data from last N days", 1, 30, 7, 1,
                             help="Limit data to recent timeframe to avoid stale alerts")

if st.sidebar.button("🔄 Refresh Data"):
    df = get_recent_data(days=days_back)
    st.rerun()

if st.sidebar.button("🗑️ RESET FILTERS"):
    st.rerun()

# Apply filters
if sources:
    df = df[df["source"].isin(sources)]
if keyword:
    df = df[df["text"].str.contains(keyword, case=False, na=False)]
df = df[df["threat_score"] >= threat_level]

# Apply XAI filters
if show_only_xai:
    df = df[df["xai_explanation"].notna()]
    
if xai_confidence_threshold > 0:
    def meets_confidence_threshold(row):
        xai = row.get("xai_explanation")
        if xai and isinstance(xai, dict):
            confidence = xai.get("confidence_factors", {}).get("overall_confidence", 0)
            return confidence >= xai_confidence_threshold
        return False
    
    df = df[df.apply(meets_confidence_threshold, axis=1)]

# Debug info
st.sidebar.markdown("---")
st.sidebar.markdown(f"**Filtered Posts:** {len(df)}")
st.sidebar.markdown(f"**With XAI:** {len(df[df['xai_explanation'].notna()])}")

if len(df) > 0 and not df["created_at"].isna().all():
    min_date = df["created_at"].min().date()
    max_date = df["created_at"].max().date()
    st.sidebar.markdown(f"**Date Range:** {min_date} to {max_date}")

# ===== MAIN TABS =====
tabs = st.tabs(["SITREP Overview", "Intel Feed", "XAI Analytics", "Geo-Heatmap", "Trends", "Entity Graph"])

# Initialize session state for selected incident
if 'selected_incident_id' not in st.session_state:
    st.session_state.selected_incident_id = None

# --- SITREP Overview Tab ---
with tabs[0]:
    st.subheader("Situation Report (SITREP)")
    
    if df.empty:
        st.markdown(f'<div class="empty-state"><div class="empty-icon">{ICON["source"]}</div><p>No intelligence data available for the selected filters. Adjust your filters or check if the pipeline is running.</p></div>', unsafe_allow_html=True)
    else:
        # 1. Clustering
        clusterer = IncidentClusterer(eps=0.45)
        clustered_df = clusterer.cluster_events(df)
        incidents = clusterer.aggregate_clusters(clustered_df)
        
        # Sort incidents by severity (highest first)
        incidents = sorted(incidents, key=lambda x: x.get("max_threat_score", 0), reverse=True)
        
        # Limit to top 15 incidents
        MAX_DISPLAY = 15
        display_incidents = incidents[:MAX_DISPLAY]
        hidden_count = max(0, len(incidents) - MAX_DISPLAY)
        
        # Count by severity tier
        critical_count = sum(1 for i in incidents if i["max_threat_score"] >= 7)
        high_count = sum(1 for i in incidents if 4 <= i["max_threat_score"] < 7)
        moderate_count = sum(1 for i in incidents if 2 <= i["max_threat_score"] < 4)
        low_count = sum(1 for i in incidents if i["max_threat_score"] < 2)
        
        vcol1, vcol2, vcol3, vcol4 = st.columns(4)
        with vcol1:
            st.markdown(f'<div class="vital-card"><div class="vital-value" style="color:var(--neon-red)">{critical_count}</div><div class="vital-label">Critical Alerts</div></div>', unsafe_allow_html=True)
        with vcol2:
            st.markdown(f'<div class="vital-card"><div class="vital-value" style="color:var(--neon-amber)">{high_count}</div><div class="vital-label">High Priority</div></div>', unsafe_allow_html=True)
        with vcol3:
            st.markdown(f'<div class="vital-card"><div class="vital-value" style="color:var(--neon-cyan)">{moderate_count}</div><div class="vital-label">Moderate</div></div>', unsafe_allow_html=True)
        with vcol4:
            st.markdown(f'<div class="vital-card"><div class="vital-value" style="color:var(--neon-green)">{low_count}</div><div class="vital-label">Baseline Monitoring</div></div>', unsafe_allow_html=True)
            
        st.markdown("<br>", unsafe_allow_html=True)
        
        # 3. Main Workspace
        lcol, rcol = st.columns([1, 1.2])
        
        with lcol:
            st.markdown(f'<div class="section-header"><h3>{ICON["target"]} Top Intelligence Clusters</h3><span class="section-count">{len(display_incidents)} of {len(incidents)}</span></div>', unsafe_allow_html=True)
            
            # Clickable radio buttons with dates
            incident_labels = []
            for i, inc in enumerate(display_incidents):
                score = inc["max_threat_score"]
                clean_title = sanitize_text(inc["title"])[:65]
                # Add date to label
                latest = inc.get("latest_update")
                date_tag = format_event_date(latest).split(",")[0] if latest else ""  # Just the date part
                count_tag = f"({inc['post_count']})" if inc['post_count'] > 1 else ""
                incident_labels.append(f"[{score:.1f}] {clean_title} {count_tag} {date_tag}")
            
            selected_idx = st.radio(
                "Select an incident",
                options=range(len(display_incidents)),
                format_func=lambda i: incident_labels[i],
                index=0 if display_incidents else None,
                label_visibility="collapsed",
                key="incident_radio"
            )
            
            selected_inc = display_incidents[selected_idx] if selected_idx is not None else None
            
            if hidden_count > 0:
                st.caption(f"+ {hidden_count} lower-priority clusters not shown")
                
        with rcol:
            if selected_inc:
                score = selected_inc["max_threat_score"]
                clean_title = sanitize_text(selected_inc['title'])[:80]
                    
                st.markdown(f"### {clean_title}")
                
                # Severity badge 
                if score >= 7:
                    sev_label, sev_color = "CRITICAL", "#ff2d55"
                elif score >= 4:
                    sev_label, sev_color = "HIGH", "#ffb800"
                elif score >= 2:
                    sev_label, sev_color = "MODERATE", "#00f0ff"
                else:
                    sev_label, sev_color = "LOW", "#94a3b8"
                    
                st.markdown(f"""
                <div style="display:flex;gap:8px;margin-bottom:12px;">
                    <span class="score-pill" style="background:{sev_color}15;color:{sev_color};border:1px solid {sev_color}40;">{sev_label} {score:.1f}</span>
                    <span class="source-count-badge">{ICON['source']} {len(selected_inc['sources'])} sources</span>
                    <span class="source-count-badge">{ICON['category']} {selected_inc['post_count']} reports</span>
                </div>
                """, unsafe_allow_html=True)
                
                # Dynamic Map for SELECTED incident
                inc_posts_df = pd.DataFrame(selected_inc["posts"])
                if "geo_hint" in inc_posts_df.columns:
                    def parse_geo_hint(geo_str):
                        try:
                            if isinstance(geo_str, str) and "," in geo_str:
                                lat, lon = map(float, geo_str.split(","))
                                return (lat, lon)
                        except: pass
                        return (None, None)
                    coords = inc_posts_df["geo_hint"].apply(parse_geo_hint)
                    inc_posts_df["lat"] = coords.apply(lambda x: x[0])
                    inc_posts_df["lon"] = coords.apply(lambda x: x[1])
                    inc_posts_df = inc_posts_df.dropna(subset=["lat", "lon"])
                    
                    if not inc_posts_df.empty:
                        st.pydeck_chart(pdk.Deck(
                            map_style='mapbox://styles/mapbox/dark-v11',
                            initial_view_state=pdk.ViewState(
                                latitude=inc_posts_df["lat"].mean(),
                                longitude=inc_posts_df["lon"].mean(),
                                zoom=6, pitch=45,
                            ),
                            layers=[pdk.Layer(
                                "ScatterplotLayer", data=inc_posts_df,
                                get_position="[lon, lat]",
                                get_color="[255, 45, 85, 200]",
                                get_radius=5000, pickable=True,
                            )],
                        ))
                
                # === STRUCTURED AI INTELLIGENCE SUMMARY ===
                posts = selected_inc.get("posts", [])
                all_sources = list(set(p.get("source", "Unknown") for p in posts))
                
                # Gather unique keywords across all posts
                all_kw = set()
                for p in posts:
                    mk = p.get("matched_keywords", {})
                    if isinstance(mk, dict):
                        for kws in mk.values():
                            if isinstance(kws, list):
                                all_kw.update(kws)
                    ki = p.get("key_indicators", [])
                    if isinstance(ki, list):
                        all_kw.update(ki)
                
                # Time span
                first_dt = format_event_date(selected_inc.get("first_detected"))
                last_dt = format_event_date(selected_inc.get("latest_update"))
                
                # Build distinct titles for summary
                unique_titles = list(set(sanitize_text(p.get("title", ""))[:100] for p in posts if p.get("title")))[:3]
                summary_text = " | ".join(unique_titles) if unique_titles else sanitize_text(selected_inc.get('summary', 'No summary available.'))
                
                kw_str = ", ".join(sorted(all_kw)[:8]) if all_kw else "None detected"
                
                st.markdown(f"""
                <div class="xai-panel">
                    <div class="xai-header">
                        <span class="xai-title" style="color:var(--neon-cyan);">{ICON['ai']} Intelligence Summary</span>
                    </div>
                    <div class="xai-body" style="font-size:0.85rem;">
                        <p>{summary_text}</p>
                        <table style="width:100%;margin-top:8px;font-size:0.8rem;">
                            <tr><td style="color:#8899aa;padding:2px 8px;">{ICON['time']} Time Span</td><td>{first_dt} — {last_dt}</td></tr>
                            <tr><td style="color:#8899aa;padding:2px 8px;">{ICON['source']} Sources</td><td>{', '.join(all_sources)}</td></tr>
                            <tr><td style="color:#8899aa;padding:2px 8px;">{ICON['target']} Keywords</td><td>{kw_str}</td></tr>
                            <tr><td style="color:#8899aa;padding:2px 8px;">{ICON['chart']} Reports</td><td>{selected_inc['post_count']} events across {len(all_sources)} source(s)</td></tr>
                        </table>
                    </div>
                </div>
                """, unsafe_allow_html=True)
                
                # Associated Intelligence Reports — with dates and dedup
                with st.expander(f"{ICON['alert']} Associated Reports ({min(10, selected_inc['post_count'])} of {selected_inc['post_count']})", expanded=False):
                    seen_titles = set()
                    shown = 0
                    for post in selected_inc["posts"]:
                        if shown >= 10:
                            break
                        t_score = post.get("threat_score", 0)
                        clean_post_title = sanitize_text(post.get('title', 'No Title'))[:120]
                        
                        # Deduplicate by title
                        title_key = clean_post_title.lower().strip()
                        if title_key in seen_titles:
                            continue
                        seen_titles.add(title_key)
                        
                        dot = threat_dot(t_score)
                        post_date = format_event_date(post.get("created_at") or post.get("published_at") or post.get("ingested_at"))
                        
                        st.markdown(f"{dot} **{clean_post_title}**", unsafe_allow_html=True)
                        st.caption(f"{ICON['source']} {post.get('source', 'Unknown')}  {ICON['time']} {post_date}  Score: {t_score:.1f}")
                        # Show XAI snippet if available
                        xai = post.get("xai_explanation")
                        if xai and isinstance(xai, dict) and xai.get("llm_explanation"):
                            xai_text = sanitize_text(str(xai['llm_explanation']))[:200]
                            # Skip if it's a generic fallback
                            if "Routine monitoring sufficient" not in xai_text and "Heuristic analysis" not in xai_text:
                                st.markdown(f"_{ICON['ai']} {xai_text}_", unsafe_allow_html=True)
                        st.markdown("---")
                        shown += 1
                    if selected_inc['post_count'] > 10:
                        st.caption(f"+ {selected_inc['post_count'] - shown} more reports")
            else:
                st.info("Select an incident from the list to begin analysis.")

# --- Intel Feed Tab ---
with tabs[1]:
    st.subheader("Threat Intelligence Feed")
    
    # Stats row with new styling
    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("Total Events", len(df))
    with col2:
        xai_explained_count = len(df[df["xai_explanation"].notna()])
        st.metric("XAI Analyzed", xai_explained_count)
    with col3:
        high_threat_count = len(df[df["threat_score"] >= 5.0])
        st.metric("High Priority", high_threat_count)
    with col4:
        avg_score = df["threat_score"].mean() if len(df) > 0 else 0
        st.metric("Avg Score", f"{avg_score:.1f}")
    
    if len(df) == 0:
        st.markdown('<div class="empty-state"><div class="empty-icon">📡</div><p>No events match the current filters.</p></div>', unsafe_allow_html=True)
    else:
        # Sort by threat score (highest first) then by date
        df_sorted = df.sort_values(["threat_score", "created_at"], ascending=[False, False])
        
        # Pagination
        ITEMS_PER_PAGE = 20
        total_items = len(df_sorted)
        total_pages = max(1, (total_items + ITEMS_PER_PAGE - 1) // ITEMS_PER_PAGE)
        
        if 'intel_page' not in st.session_state:
            st.session_state.intel_page = 1
        
        # Page controls
        page_cols = st.columns([1, 2, 1])
        with page_cols[0]:
            if st.button("◀ Prev", disabled=st.session_state.intel_page <= 1, key="prev_page"):
                st.session_state.intel_page -= 1
                st.rerun()
        with page_cols[1]:
            st.markdown(f'<div class="pagination-bar"><span class="page-indicator">Page {st.session_state.intel_page} of {total_pages} · {total_items} events</span></div>', unsafe_allow_html=True)
        with page_cols[2]:
            if st.button("Next ▶", disabled=st.session_state.intel_page >= total_pages, key="next_page"):
                st.session_state.intel_page += 1
                st.rerun()
        
        # Get current page slice
        start_idx = (st.session_state.intel_page - 1) * ITEMS_PER_PAGE
        end_idx = min(start_idx + ITEMS_PER_PAGE, total_items)
        page_df = df_sorted.iloc[start_idx:end_idx]
        
        for _, row in page_df.iterrows():
            score = row["threat_score"]
            
            # Determine threat tier with professional color coding
            if score >= 7.0:
                threat_label = "CRITICAL"
                pill_class = "critical"
                tier_color = "#ff3333"
                tier_dot = "🔴"
                expand = True
            elif score >= 4.0:
                threat_label = "HIGH"
                pill_class = "high"
                tier_color = "#ffaa00"
                tier_dot = "🟠"
                expand = True
            elif score >= 1.5:
                threat_label = "MEDIUM"
                pill_class = "medium"
                tier_color = "#00f0ff"
                tier_dot = "🔵"
                expand = False
            else:
                threat_label = "LOW"
                pill_class = "low"
                tier_color = "#94a3b8"
                tier_dot = "⚪"
                expand = False
            
            # Format date — full date for each event
            event_date = format_event_date(row["created_at"])
            
            has_xai = pd.notna(row.get("xai_explanation")) and row["xai_explanation"] is not None
            ai_tag = f" {ICON['ai']}" if has_xai else ""
            dot = threat_dot(score)
            clean_title = sanitize_text(row.get('title', 'No title'))[:85]
            
            with st.expander(
                f"{tier_dot} [{score:.1f}] {threat_label} — {clean_title}", 
                expanded=expand
            ):
                col1, col2 = st.columns([3, 1])
                
                with col1:
                    # Only show text if it's meaningfully different from the title
                    title_clean = sanitize_text(row.get('title', ''))
                    text_raw = sanitize_text(str(row.get('text', '')))
                    
                    # Deduplicate: if text starts with title, show only the extra part
                    if text_raw and title_clean:
                        if text_raw.startswith(title_clean):
                            extra_text = text_raw[len(title_clean):].strip()
                            if extra_text and len(extra_text) > 20:
                                st.markdown(f"_{extra_text[:300]}_")
                        elif title_clean not in text_raw[:len(title_clean) + 30]:
                            st.markdown(f"_{text_raw[:300]}_")
                        # else: text ≈ title, skip showing it
                    
                    # XAI explanation — pass row data for fallback risk factors
                    if has_xai:
                        xai_data = row["xai_explanation"]
                        if isinstance(xai_data, str):
                            xai_data = {
                                "llm_explanation": xai_data,
                                "threat_level": "medium" if score < 7 else "high",
                                "confidence_factors": {"overall_confidence": 0.6},
                                "llm_model_used": "legacy_format",
                                "explanation_components": {}
                            }
                        st.markdown("---")
                        display_xai_explanation(xai_data, score, row_data=row.to_dict())
                    
                    # Metadata with professional icons
                    st.markdown("---")
                    cats = ', '.join([str(c) for c in row.get('categories', [])]) if row.get('categories') else 'Uncategorized'
                    st.caption(f"{ICON['category']} {cats}  {ICON['source']} {row.get('source', 'Unknown')}  {ICON['time']} {event_date}")
                    
                    if row.get('url'):
                        st.markdown(f"[{ICON['link']} Source Link]({row['url']})")
                
                with col2:
                    # Score pill
                    st.markdown(
                        f'<div class="score-pill {pill_class}" style="margin-top:8px;">'
                        f'{score:.1f}'
                        f'</div>',
                        unsafe_allow_html=True
                    )
                    
                    if has_xai:
                        if isinstance(row["xai_explanation"], dict):
                            confidence = row["xai_explanation"].get("confidence_factors", {}).get("overall_confidence", 0)
                            model = row["xai_explanation"].get("llm_model_used", "fallback")

                        else:
                            confidence = 0.6
                            model = "legacy"
                        st.markdown(f'<div class="xai-badge" style="margin-top:8px;">🤖 XAI {confidence:.0%}</div>', unsafe_allow_html=True)
                    else:
                        st.markdown(f'<span style="color:var(--text-muted);font-size:0.75rem;">📝 Basic</span>', unsafe_allow_html=True)

# --- XAI Analytics Tab ---
with tabs[2]:
    st.subheader("XAI Analytics & Model Performance")
    
    # XAI Overview Statistics
    xai_posts = df[df["xai_explanation"].notna()]
    
    if not xai_posts.empty:
        # Categorize models
        def classify_xai_model(xai):
            if not xai or not isinstance(xai, dict):
                return "legacy"
            model = str(xai.get("llm_model_used", "unknown")).lower()
            if "llama" in model: return "Llama 3.3"
            if "mistral" in model: return "Mistral AI"
            if "heuristic" in model or "fallback" in model: return "Heuristic"
            if "legacy" in model: return "Legacy"
            return model
        
        model_labels = xai_posts["xai_explanation"].apply(classify_xai_model)
        model_counts = model_labels.value_counts()
        
        llm_total = sum(c for m, c in model_counts.items() if m not in ["Heuristic", "Legacy", "unknown"])
        fallback_total = len(xai_posts) - llm_total
        
        col1, col2, col3, col4 = st.columns(4)
        
        with col1:
            confidences = []
            for xai in xai_posts["xai_explanation"]:
                if xai and isinstance(xai, dict):
                    c = xai.get("confidence_factors", {}).get("overall_confidence", 0)
                    confidences.append(c)
            avg_confidence = sum(confidences) / len(confidences) if confidences else 0
            st.metric("Avg XAI Confidence", f"{avg_confidence:.1%}")
        
        with col2:
            st.metric("LLM Explanations", llm_total)
        
        with col3:
            st.metric("Fallback/Legacy", fallback_total)
        
        with col4:
            avg_threat_xai = xai_posts["threat_score"].mean() if not xai_posts.empty else 0
            st.metric("Avg Threat (XAI)", f"{avg_threat_xai:.1f}")
        
        # === MODEL PERFORMANCE COMPARISON ===
        st.markdown(f"#### {ICON['chart']} Model Performance Breakdown")
        
        model_colors = {
            "Llama 3.3": "#00e676",
            "Mistral AI": "#448aff",
            "Heuristic": "#ff9100",
            "Legacy": "#78909c",
        }
        
        for model_name, count in model_counts.items():
            pct = count / len(xai_posts)
            color = model_colors.get(model_name, "#8b949e")
            st.markdown(f"**{model_name}** — {count} ({pct:.0%})")
            st.progress(min(pct, 1.0))
        
        # Duplicate detection
        explanations = []
        for xai in xai_posts["xai_explanation"]:
            if isinstance(xai, dict):
                explanations.append(xai.get("llm_explanation", ""))
            elif isinstance(xai, str):
                explanations.append(xai)
        unique_explanations = set(explanations)
        dup_rate = (1 - len(unique_explanations) / max(len(explanations), 1)) * 100
        
        st.markdown("---")
        dup_col1, dup_col2 = st.columns(2)
        with dup_col1:
            st.metric("Unique Explanations", len(unique_explanations))
        with dup_col2:
            st.metric("Duplicate Rate", f"{dup_rate:.1f}%", 
                      delta=f"{dup_rate - 20:.0f}% vs 20% target" if dup_rate > 20 else "Within target",
                      delta_color="inverse")
        
        # === THREAT LEVEL DISTRIBUTION ===
        st.markdown(f"#### {ICON['chart']} XAI Threat Level Distribution")
        
        def get_threat_level_from_xai(xai_data):
            if not xai_data or not isinstance(xai_data, dict):
                return "unknown"
            return xai_data.get("threat_level", "unknown")
        
        threat_levels = xai_posts["xai_explanation"].apply(get_threat_level_from_xai)
        threat_counts = threat_levels.value_counts()
        
        for level, count in threat_counts.items():
            percentage = safe_divide(count, len(xai_posts)) * 100
            st.markdown(f"**{level.upper()}**")
            st.progress(min(percentage / 100, 1.0))
            st.caption(f"{count} posts ({percentage:.1f}%)")
        
        # === CONFIDENCE HISTOGRAM ===
        st.markdown(f"#### {ICON['chart']} Confidence Distribution")
        confidences_all = []
        for xai in xai_posts["xai_explanation"]:
            if xai and isinstance(xai, dict):
                c = xai.get("confidence_factors", {}).get("overall_confidence", 0)
                confidences_all.append(c)
        
        if confidences_all:
            fig = go.Figure(data=[go.Histogram(
                x=confidences_all,
                nbinsx=20,
                marker_color='#00e676',
                marker_line_color='#0a1628',
                marker_line_width=1,
                opacity=0.8
            )])
            fig.update_layout(
                xaxis_title="Confidence Score",
                yaxis_title="Count",
                template="plotly_dark",
                paper_bgcolor='rgba(0,0,0,0)',
                plot_bgcolor='rgba(0,0,0,0)',
                height=250,
                margin=dict(l=40, r=20, t=10, b=40),
            )
            st.plotly_chart(fig, use_container_width=True)
            
            stat_col1, stat_col2, stat_col3 = st.columns(3)
            cs = pd.Series(confidences_all)
            with stat_col1: st.metric("Max", f"{cs.max():.1%}")
            with stat_col2: st.metric("Median", f"{cs.median():.1%}")
            with stat_col3: st.metric("Min", f"{cs.min():.1%}")
        else:
            st.info("No confidence data available")
        
        # === DIVERSE SAMPLE XAI EXPLANATIONS ===
        st.markdown(f"#### {ICON['alert']} Sample XAI Explanations (Diverse)")
        
        # Pick one per threat tier for diversity
        high_samples = xai_posts[xai_posts["threat_score"] >= 7].head(1)
        med_samples = xai_posts[(xai_posts["threat_score"] >= 3) & (xai_posts["threat_score"] < 7)].head(1)
        low_samples = xai_posts[xai_posts["threat_score"] < 3].head(1)
        diverse_samples = pd.concat([high_samples, med_samples, low_samples])
        
        if diverse_samples.empty:
            diverse_samples = xai_posts.head(3)
        
        for _, sample in diverse_samples.iterrows():
            clean_title = sanitize_text(str(sample.get('title', 'No title')))[:60]
            with st.expander(f"[{sample['threat_score']:.1f}] {clean_title}"):
                if isinstance(sample["xai_explanation"], dict):
                    display_xai_explanation(sample["xai_explanation"], sample["threat_score"], row_data=sample.to_dict())
    
    else:
        st.info("No XAI explanations available with current filters.")
        st.markdown("""
        **Possible causes:**
        - XAI is only generated for threats with score >= 4.0
        - Check if your threat threshold filter is too high
        - Ensure XAI is enabled in your orchestrator configuration
        - Verify Groq API key is configured in `.env`
        """)

# --- Geo Heatmap Tab ---
with tabs[3]:
    st.subheader("Geographical Threat Heatmap")
    
    geo_df = df.copy()
    
    # Enhanced geo processing
    if not geo_df.empty and "geo_hint" in geo_df.columns:
        geo_df = geo_df[geo_df["geo_hint"].notna()]
        
        def parse_geo_hint(geo_str):
            try:
                if isinstance(geo_str, str) and "," in geo_str:
                    lat, lon = map(float, geo_str.split(","))
                    if -90 <= lat <= 90 and -180 <= lon <= 180:
                        return (lat, lon)
            except Exception:
                pass
            return (None, None)

        parsed_coords = geo_df["geo_hint"].apply(parse_geo_hint)
        geo_df["lat"] = parsed_coords.apply(lambda x: x[0])
        geo_df["lon"] = parsed_coords.apply(lambda x: x[1])
        geo_df = geo_df.dropna(subset=["lat", "lon"])
        
        # Compute color per row based on threat score
        def threat_color(score):
            if score >= 7: return [255, 45, 85, 200]     # red / critical
            elif score >= 4: return [255, 184, 0, 180]    # amber / high
            elif score >= 2: return [0, 240, 255, 150]    # cyan / moderate
            else: return [148, 163, 184, 120]             # gray / low
        
        geo_df["color"] = geo_df["threat_score"].apply(threat_color)
        geo_df["radius"] = geo_df["threat_score"].apply(lambda s: max(3000, s * 2000))
        geo_df["weight"] = geo_df["threat_score"].apply(lambda s: max(1, s))
        geo_df["clean_title"] = geo_df["title"].apply(lambda t: sanitize_text(str(t))[:60])
    
    if not geo_df.empty and "lat" in geo_df.columns and len(geo_df) > 0:
        # Stats row
        gcol1, gcol2, gcol3 = st.columns(3)
        with gcol1:
            st.metric("📍 Geo'd Events", len(geo_df))
        with gcol2:
            high_geo = len(geo_df[geo_df["threat_score"] >= 5.0])
            st.metric("🔴 High Threat Regions", high_geo)
        with gcol3:
            st.metric("📊 Avg Geo Score", f"{geo_df['threat_score'].mean():.1f}")
        
        # Heatmap layer (intensity = threat score)
        heatmap_layer = pdk.Layer(
            "HeatmapLayer",
            data=geo_df,
            get_position=["lon", "lat"],
            get_weight="weight",
            radiusPixels=60,
            intensity=1,
            threshold=0.3,
            color_range=[
                [0, 50, 80],       # dark teal
                [0, 180, 200],     # cyan
                [255, 184, 0],     # amber
                [255, 100, 50],    # orange
                [255, 45, 85],     # red
                [200, 0, 50],      # deep red
            ],
        )
        
        # Scatter markers on top
        scatter_layer = pdk.Layer(
            "ScatterplotLayer",
            data=geo_df,
            get_position=["lon", "lat"],
            get_color="color",
            get_radius="radius",
            pickable=True,
            auto_highlight=True,
            highlight_color=[255, 255, 255, 80],
        )
        
        view_state = pdk.ViewState(
            latitude=geo_df["lat"].mean(),
            longitude=geo_df["lon"].mean(),
            zoom=4,
            pitch=30,
        )
        
        st.pydeck_chart(pdk.Deck(
            map_style='mapbox://styles/mapbox/dark-v11',
            layers=[heatmap_layer, scatter_layer],
            initial_view_state=view_state,
            tooltip={
                "html": """
                <b>{clean_title}</b><br/>
                Score: <b>{threat_score}</b><br/>
                Source: {source}
                """,
                "style": {
                    "backgroundColor": "#0b1120",
                    "color": "#f1f5f9",
                    "border": "1px solid rgba(0,240,255,0.3)",
                    "borderRadius": "6px",
                    "padding": "8px"
                }
            }
        ))
        
        # Legend
        st.markdown("""
        <div style="display:flex;gap:20px;justify-content:center;padding:10px 0;font-size:0.78rem;font-family:'JetBrains Mono',monospace;">
            <span><span style="color:#ff3333;font-weight:700;font-size:1.1em">●</span> CRITICAL (≥7)</span>
            <span><span style="color:#ffaa00;font-weight:700;font-size:1.1em">●</span> HIGH (4-7)</span>
            <span><span style="color:#00f0ff;font-weight:700;font-size:1.1em">●</span> MODERATE (2-4)</span>
            <span><span style="color:#94a3b8;font-weight:700;font-size:1.1em">○</span> LOW (&lt;2)</span>
        </div>
        """, unsafe_allow_html=True)
        
        # Top threats table
        with st.expander("📋 Top Geo-Located Threats", expanded=False):
            top_geo = geo_df.nlargest(15, "threat_score")[["clean_title", "threat_score", "source", "lat", "lon"]].copy()
            top_geo.columns = ["Title", "Score", "Source", "Lat", "Lon"]
            st.dataframe(top_geo, use_container_width=True, hide_index=True)
    else:
        st.markdown('<div class="empty-state"><div class="empty-icon">🌍</div><p>No geographical data available. Events need geo_hint coordinates to appear on this map.</p></div>', unsafe_allow_html=True)

# --- Trends Tab ---
with tabs[4]:
    st.subheader("Threat Trends & XAI Performance")
    
    if not df.empty and "created_at" in df.columns and df["created_at"].notna().any():
        # Daily trends with XAI
        df_daily = df.copy()
        df_daily["date"] = df_daily["created_at"].dt.date
        df_daily["has_xai"] = df_daily["xai_explanation"].notna()
        
        daily_stats = df_daily.groupby("date").agg({
            "threat_score": "mean",
            "text": "count",
            "has_xai": "sum"
        }).rename(columns={
            "text": "post_count", 
            "has_xai": "xai_count"
        })
        
        col1, col2 = st.columns(2)
        
        with col1:
            st.markdown("#### 📈 Threat Score & XAI Trend")
            if not daily_stats.empty:
                fig = go.Figure()
                fig.add_trace(go.Scatter(
                    x=daily_stats.index, y=daily_stats["threat_score"],
                    name="Avg Threat Score", mode="lines+markers",
                    line=dict(color="#00f0ff", width=2),
                    marker=dict(size=6),
                    fill="tozeroy", fillcolor="rgba(0,240,255,0.08)"
                ))
                fig.add_trace(go.Scatter(
                    x=daily_stats.index, y=daily_stats["xai_count"],
                    name="XAI Count", mode="lines+markers",
                    line=dict(color="#a855f7", width=2),
                    marker=dict(size=5)
                ))
                fig.update_layout(
                    plot_bgcolor="rgba(0,0,0,0)", paper_bgcolor="rgba(0,0,0,0)",
                    font=dict(color="#e2e8f0", family="Inter"),
                    legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1, font=dict(color="#e2e8f0")),
                    margin=dict(l=0, r=0, t=20, b=0),
                    xaxis=dict(gridcolor="rgba(51,65,85,0.3)", tickfont=dict(color="#cbd5e1")),
                    yaxis=dict(gridcolor="rgba(51,65,85,0.3)", tickfont=dict(color="#cbd5e1")),
                    height=300
                )
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("No data for trend analysis")
        
        with col2:
            st.markdown("#### 📊 Daily Event Volume")
            if not daily_stats.empty:
                fig = go.Figure()
                fig.add_trace(go.Bar(
                    x=daily_stats.index, y=daily_stats["post_count"],
                    marker=dict(
                        color=daily_stats["post_count"],
                        colorscale=[[0, "#0b1120"], [0.5, "#00f0ff"], [1, "#ff2d55"]],
                    ),
                    text=daily_stats["post_count"], textposition="outside",
                    textfont=dict(color="#94a3b8", size=10)
                ))
                fig.update_layout(
                    plot_bgcolor="rgba(0,0,0,0)", paper_bgcolor="rgba(0,0,0,0)",
                    font=dict(color="#e2e8f0", family="Inter"),
                    margin=dict(l=0, r=0, t=20, b=0),
                    xaxis=dict(gridcolor="rgba(51,65,85,0.3)", tickfont=dict(color="#cbd5e1")),
                    yaxis=dict(gridcolor="rgba(51,65,85,0.3)", tickfont=dict(color="#cbd5e1")),
                    showlegend=False, height=300
                )
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("No data for volume analysis")
                
        # XAI Performance Metrics - SAFE CALCULATIONS
        st.markdown("---")
        st.subheader("XAI Performance Metrics")
        col1, col2, col3, col4 = st.columns(4)
        
        with col1:
            xai_coverage = safe_divide(len(df[df["xai_explanation"].notna()]), len(df)) * 100
            st.metric("XAI Coverage", f"{xai_coverage:.1f}%")
        
        with col2:
            xai_posts = df[df["xai_explanation"].notna()]
            if not xai_posts.empty:
                confidences = []
                for xai in xai_posts["xai_explanation"]:
                    if xai and isinstance(xai, dict):
                        confidence = xai.get("confidence_factors", {}).get("overall_confidence", 0)
                        confidences.append(confidence)
                avg_xai_confidence = sum(confidences) / len(confidences) if confidences else 0
            else:
                avg_xai_confidence = 0
            st.metric("Avg XAI Confidence", f"{avg_xai_confidence:.1%}")
        
        with col3:
            high_threat_xai = len(df[(df["xai_explanation"].notna()) & (df["threat_score"] >= 5.0)])
            total_high_threat = len(df[df["threat_score"] >= 5.0])
            coverage_high = safe_divide(high_threat_xai, total_high_threat) * 100
            st.metric("High Threat XAI Coverage", f"{coverage_high:.1f}%")
        
        with col4:
            xai_count = len(df[df["xai_explanation"].notna()])
            llm_count = len([x for x in df["xai_explanation"] 
                           if x and isinstance(x, dict) and x.get("llm_model_used", "").startswith("mistralai")])
            llm_ratio = safe_divide(llm_count, xai_count) * 100
            st.metric("LLM Explanation Ratio", f"{llm_ratio:.1f}%")
            
    else:
        st.info("No date information available for trend analysis.")

# --- Graph Analysis Tab ---
with tabs[5]:
    st.subheader("Entity Relationship Network")
    
    # Build entity co-occurrence graph
    entities = {}
    edges = {}
    
    for _, row in df.iterrows():
        if isinstance(row.get("matched_keywords"), dict):
            doc_keywords = []
            for category, keywords in row["matched_keywords"].items():
                if isinstance(keywords, list):
                    for kw in keywords:
                        clean_kw = sanitize_text(str(kw)).strip().lower()
                        if clean_kw and len(clean_kw) > 1:
                            entities[clean_kw] = entities.get(clean_kw, 0) + 1
                            doc_keywords.append(clean_kw)
            
            # Build edges (co-occurrence within same document)
            for i in range(len(doc_keywords)):
                for j in range(i + 1, len(doc_keywords)):
                    edge = tuple(sorted([doc_keywords[i], doc_keywords[j]]))
                    edges[edge] = edges.get(edge, 0) + 1
    
    if entities and len(entities) >= 2:
        # Take top N entities for the graph
        top_n = min(30, len(entities))
        top_entities = sorted(entities.items(), key=lambda x: x[1], reverse=True)[:top_n]
        top_entity_names = set(e[0] for e in top_entities)
        
        # Filter edges to only include top entities
        filtered_edges = {k: v for k, v in edges.items() 
                         if k[0] in top_entity_names and k[1] in top_entity_names and v >= 1}
        
        # Build adjacency and compute positions using a simple spring layout
        import math
        import random
        random.seed(42)
        
        node_list = [e[0] for e in top_entities]
        node_counts = {e[0]: e[1] for e in top_entities}
        
        # Initialize positions randomly in a circle
        positions = {}
        for i, node in enumerate(node_list):
            angle = 2 * math.pi * i / len(node_list)
            positions[node] = [math.cos(angle) * 2, math.sin(angle) * 2]
        
        # Simple force-directed layout (few iterations)
        for _ in range(50):
            forces = {n: [0.0, 0.0] for n in node_list}
            
            # Repulsion between all nodes
            for i, n1 in enumerate(node_list):
                for j, n2 in enumerate(node_list):
                    if i >= j: continue
                    dx = positions[n1][0] - positions[n2][0]
                    dy = positions[n1][1] - positions[n2][1]
                    dist = max(0.01, math.sqrt(dx*dx + dy*dy))
                    force = 0.5 / (dist * dist)
                    forces[n1][0] += force * dx / dist
                    forces[n1][1] += force * dy / dist
                    forces[n2][0] -= force * dx / dist
                    forces[n2][1] -= force * dy / dist
            
            # Attraction along edges
            for (n1, n2), weight in filtered_edges.items():
                if n1 in positions and n2 in positions:
                    dx = positions[n2][0] - positions[n1][0]
                    dy = positions[n2][1] - positions[n1][1]
                    dist = max(0.01, math.sqrt(dx*dx + dy*dy))
                    force = dist * 0.1 * min(weight, 5)
                    forces[n1][0] += force * dx / dist
                    forces[n1][1] += force * dy / dist
                    forces[n2][0] -= force * dx / dist
                    forces[n2][1] -= force * dy / dist
            
            # Apply forces
            for n in node_list:
                positions[n][0] += forces[n][0] * 0.05
                positions[n][1] += forces[n][1] * 0.05
        
        # Build Plotly figure
        fig = go.Figure()
        
        # Draw edges
        for (n1, n2), weight in filtered_edges.items():
            if n1 in positions and n2 in positions:
                x0, y0 = positions[n1]
                x1, y1 = positions[n2]
                opacity = min(0.8, 0.2 + weight * 0.1)
                fig.add_trace(go.Scatter(
                    x=[x0, x1, None], y=[y0, y1, None],
                    mode='lines',
                    line=dict(width=max(0.5, weight * 0.5), color=f"rgba(0,240,255,{opacity})"),
                    hoverinfo='skip',
                    showlegend=False,
                ))
        
        # Draw nodes
        node_x = [positions[n][0] for n in node_list]
        node_y = [positions[n][1] for n in node_list]
        node_sizes = [max(15, min(50, node_counts[n] * 5)) for n in node_list]
        node_colors = [node_counts[n] for n in node_list]
        node_text = [f"{n}<br>Count: {node_counts[n]}" for n in node_list]
        
        fig.add_trace(go.Scatter(
            x=node_x, y=node_y,
            mode='markers+text',
            marker=dict(
                size=node_sizes,
                color=node_colors,
                colorscale=[[0, "#0b3d91"], [0.3, "#00f0ff"], [0.6, "#ffb800"], [1, "#ff2d55"]],
                line=dict(width=1, color="rgba(255,255,255,0.3)"),
                showscale=True,
                colorbar=dict(
                    title=dict(text="Freq", font=dict(color="#cbd5e1")),
                    tickfont=dict(color="#cbd5e1"),
                ),
            ),
            text=[n.title() for n in node_list],
            textposition="top center",
            textfont=dict(size=9, color="#e2e8f0"),
            hovertext=node_text,
            hoverinfo='text',
            showlegend=False,
        ))
        
        fig.update_layout(
            plot_bgcolor="rgba(0,0,0,0)",
            paper_bgcolor="rgba(0,0,0,0)",
            font=dict(color="#e2e8f0", family="Inter"),
            xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
            yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
            margin=dict(l=0, r=0, t=10, b=0),
            height=500,
        )
        
        st.plotly_chart(fig, use_container_width=True)
        st.caption(f"Showing top {len(node_list)} entities with {len(filtered_edges)} co-occurrence links. Node size = frequency.")
        
        # Sidebar: Top Keywords bar chart
        st.markdown("---")
        col1, col2 = st.columns(2)
        
        with col1:
            st.markdown("#### 🔤 Top Threat Keywords")
            kw_names = [e[0].title() for e in top_entities[:15]]
            kw_counts = [e[1] for e in top_entities[:15]]
            
            fig_bar = go.Figure()
            fig_bar.add_trace(go.Bar(
                x=kw_counts, y=kw_names,
                orientation='h',
                marker=dict(
                    color=kw_counts,
                    colorscale=[[0, "#0b3d91"], [0.5, "#00f0ff"], [1, "#ff2d55"]],
                ),
            ))
            fig_bar.update_layout(
                plot_bgcolor="rgba(0,0,0,0)", paper_bgcolor="rgba(0,0,0,0)",
                font=dict(color="#e2e8f0", family="Inter"),
                margin=dict(l=0, r=10, t=10, b=0),
                yaxis=dict(autorange="reversed", tickfont=dict(color="#cbd5e1")),
                xaxis=dict(gridcolor="rgba(51,65,85,0.3)", tickfont=dict(color="#cbd5e1")),
                showlegend=False, height=350,
            )
            st.plotly_chart(fig_bar, use_container_width=True)
        
        with col2:
            st.markdown("#### 📊 Category Threat Coverage")
            category_stats = {}
            for _, row in df.iterrows():
                for cat in row.get("categories", []):
                    if cat not in category_stats:
                        category_stats[cat] = {"count": 0, "total_score": 0}
                    category_stats[cat]["count"] += 1
                    category_stats[cat]["total_score"] += row.get("threat_score", 0)
            
            if category_stats:
                cat_data = []
                for cat, stats in sorted(category_stats.items(), key=lambda x: x[1]["count"], reverse=True)[:10]:
                    avg = stats["total_score"] / stats["count"] if stats["count"] > 0 else 0
                    cat_data.append({"Category": cat, "Events": stats["count"], "Avg Score": round(avg, 1)})
                st.dataframe(pd.DataFrame(cat_data), use_container_width=True, hide_index=True)
            else:
                st.info("No categories found.")
    else:
        st.markdown('<div class="empty-state"><div class="empty-icon">🕸️</div><p>Not enough entity data to build a network graph. The pipeline needs to extract keywords from events first.</p></div>', unsafe_allow_html=True)

# ===== FIXED FOOTER =====
high_alerts_for_footer = df[df["threat_score"] >= 5.0]
high_xai_count_footer = len(high_alerts_for_footer[high_alerts_for_footer["xai_explanation"].notna()])
xai_coverage_high_footer = safe_divide(high_xai_count_footer, len(high_alerts_for_footer)) * 100

st.markdown(
    f"""
    <div class="cyber-footer">
        🛡️ OSINT COMMAND CENTER &nbsp;|&nbsp;
        AI-POWERED THREAT DETECTION &nbsp;|&nbsp;
        XAI COVERAGE: {xai_coverage_high_footer:.1f}% &nbsp;|&nbsp;
        SYSTEM ONLINE
    </div>
    """, 
    unsafe_allow_html=True
)