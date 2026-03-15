"""
OSINT Intelligence Dashboard
Professional intelligence analysis interface with military-grade styling
"""

import streamlit as st
import pandas as pd
import plotly.graph_objects as go
import plotly.express as px
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
import numpy as np
import time

class OSINTIntelligenceDashboard:
    """Professional OSINT Intelligence Dashboard with military-grade styling"""
    
    def __init__(self):
        self.colors = {
            'primary': '#1a1a1a',      # Deep black
            'secondary': '#2d3748',    # Dark gray
            'accent': '#00ff41',       # Terminal green
            'warning': '#ffaa00',       # Amber warning
            'danger': '#ff3333',       # Red alert
            'info': '#00aaff',         # Blue info
            'text': '#e2e8f0',         # Light gray text
            'muted': '#718096',        # Muted text
            'border': '#4a5568',       # Border color
            'threat_critical': '#dc2626',
            'threat_high': '#ea580c',
            'threat_medium': '#ca8a04',
            'threat_low': '#16a34a'
        }
        
        self.threat_levels = {
            'CRITICAL': {'color': '#dc2626', 'icon': '🚨', 'priority': 1},
            'HIGH': {'color': '#ea580c', 'icon': '⚠️', 'priority': 2},
            'MEDIUM': {'color': '#ca8a04', 'icon': '⚡', 'priority': 3},
            'LOW': {'color': '#16a34a', 'icon': 'ℹ️', 'priority': 4}
        }
        
        self.intelligence_categories = [
            'Geopolitical', 'Cyber Threats', 'Military', 'Terrorism', 
            'Economic', 'Social Unrest', 'Natural Disasters', 'Health Security'
        ]
    
    def set_military_theme(self):
        """Apply military/intelligence agency styling"""
        st.set_page_config(
            page_title="OSINT INTELLIGENCE ANALYSIS PLATFORM",
            page_icon="🔍",
            layout="wide",
            initial_sidebar_state="expanded"
        )
        
        military_css = f"""
        <style>
        /* Military-grade styling */
        .stApp {{
            background: linear-gradient(135deg, {self.colors['primary']} 0%, {self.colors['secondary']} 100%);
            color: {self.colors['text']};
        }}
        
        .intelligence-header {{
            background: linear-gradient(90deg, {self.colors['primary']} 0%, {self.colors['secondary']} 100%);
            border: 1px solid {self.colors['accent']};
            border-radius: 0;
            padding: 20px;
            margin-bottom: 20px;
            box-shadow: 0 0 20px rgba(0, 255, 65, 0.3);
        }}
        
        .threat-card {{
            background: rgba(45, 55, 72, 0.8);
            border: 1px solid {self.colors['border']};
            border-radius: 4px;
            padding: 16px;
            margin: 8px 0;
            transition: all 0.3s ease;
            position: relative;
            overflow: hidden;
        }}
        
        .threat-card:hover {{
            border-color: {self.colors['accent']};
            box-shadow: 0 0 15px rgba(0, 255, 65, 0.2);
            transform: translateY(-2px);
        }}
        
        .critical-alert {{
            background: linear-gradient(45deg, #dc2626, #ef4444);
            border: 2px solid #ff3333;
            animation: pulse 2s infinite;
        }}
        
        .high-alert {{
            background: linear-gradient(45deg, #ea580c, #f97316);
            border: 2px solid #ffaa00;
        }}
        
        .metric-box {{
            background: rgba(26, 26, 26, 0.9);
            border: 1px solid {self.colors['accent']};
            border-radius: 0;
            padding: 20px;
            text-align: center;
            font-family: 'Courier New', monospace;
        }}
        
        .metric-value {{
            color: {self.colors['accent']};
            font-size: 2.5em;
            font-weight: bold;
            text-shadow: 0 0 10px rgba(0, 255, 65, 0.5);
        }}
        
        .intelligence-badge {{
            background: {self.colors['accent']};
            color: {self.colors['primary']};
            padding: 4px 8px;
            border-radius: 0;
            font-weight: bold;
            font-size: 0.8em;
            text-transform: uppercase;
            letter-spacing: 1px;
        }}
        
        @keyframes pulse {{
            0% {{ opacity: 1; }}
            50% {{ opacity: 0.7; }}
            100% {{ opacity: 1; }}
        }}
        
        .terminal-text {{
            font-family: 'Courier New', monospace;
            color: {self.colors['accent']};
            text-shadow: 0 0 5px rgba(0, 255, 65, 0.8);
        }}
        
        .classified-banner {{
            background: {self.colors['danger']};
            color: white;
            text-align: center;
            padding: 8px;
            font-weight: bold;
            text-transform: uppercase;
            letter-spacing: 2px;
            position: fixed;
            top: 0;
            left: 0;
            right: 0;
            z-index: 1000;
        }}
        </style>
        """
        st.markdown(military_css, unsafe_allow_html=True)
    
    def intelligence_header(self):
        """Create professional intelligence agency header"""
        current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")
        
        header_html = f"""
        <div class="intelligence-header">
            <div style="display: flex; justify-content: space-between; align-items: center;">
                <div>
                    <h1 style="margin: 0; color: {self.colors['accent']}; font-size: 24px; font-weight: bold; text-transform: uppercase; letter-spacing: 2px;">
                        🔍 OSINT Intelligence Analysis Platform
                    </h1>
                    <p style="margin: 8px 0 0 0; color: {self.colors['muted']}; font-size: 14px;">
                        Classified Intelligence Briefing System
                    </p>
                </div>
                <div style="text-align: right;">
                    <div style="color: {self.colors['accent']}; font-family: 'Courier New', monospace; font-size: 16px;">
                        {current_time}
                    </div>
                    <div style="color: {self.colors['warning']}; font-size: 12px; margin-top: 4px;">
                        ⚡ LIVE INTELLIGENCE FEED
                    </div>
                </div>
            </div>
        </div>
        """
        st.markdown(header_html, unsafe_allow_html=True)
    
    def threat_assessment_panel(self, threat_data: Dict[str, Any]):
        """Create comprehensive threat assessment panel"""
        threat_level = threat_data.get('threat_level', 'LOW')
        threat_info = self.threat_levels.get(threat_level, self.threat_levels['LOW'])
        
        col1, col2, col3 = st.columns([1, 2, 1])
        
        with col1:
            st.markdown(f"""
            <div class="metric-box">
                <div style="font-size: 12px; color: {self.colors['muted']}; margin-bottom: 8px;">THREAT LEVEL</div>
                <div style="color: {threat_info['color']}; font-size: 3em;">{threat_info['icon']}</div>
                <div style="color: {threat_info['color']}; font-weight: bold; font-size: 1.2em;">
                    {threat_level}
                </div>
            </div>
            """, unsafe_allow_html=True)
        
        with col2:
            st.markdown(f"""
            <div style="background: rgba(26, 26, 26, 0.8); border: 1px solid {self.colors['border']}; padding: 20px;">
                <h3 style="color: {self.colors['accent']}; margin: 0 0 16px 0; text-transform: uppercase;">
                    Threat Assessment
                </h3>
                <div style="color: {self.colors['text']}; line-height: 1.6;">
                    {threat_data.get('assessment', 'No assessment available')}
                </div>
            </div>
            """, unsafe_allow_html=True)
        
        with col3:
            confidence = threat_data.get('confidence', 0)
            st.markdown(f"""
            <div class="metric-box">
                <div style="font-size: 12px; color: {self.colors['muted']}; margin-bottom: 8px;">CONFIDENCE</div>
                <div class="metric-value">{confidence}%</div>
                <div style="font-size: 10px; color: {self.colors['muted']}; margin-top: 8px;">
                    Reliability Score
                </div>
            </div>
            """, unsafe_allow_html=True)
    
    def intelligence_feed_card(self, intel_item: Dict[str, Any]):
        """Create intelligence feed item card"""
        threat_level = intel_item.get('threat_level', 'LOW')
        threat_info = self.threat_levels.get(threat_level, self.threat_levels['LOW'])
        
        card_class = "threat-card"
        if threat_level == 'CRITICAL':
            card_class += " critical-alert"
        elif threat_level == 'HIGH':
            card_class += " high-alert"
        
        timestamp = intel_item.get('timestamp', datetime.now())
        source = intel_item.get('source', 'Unknown')
        title = intel_item.get('title', 'Untitled Intelligence')
        summary = intel_item.get('summary', 'No summary available')
        location = intel_item.get('location', 'Unknown Location')
        
        card_html = f"""
        <div class="{card_class}">
            <div style="display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 12px;">
                <div style="display: flex; align-items: center;">
                    <span style="color: {threat_info['color']}; font-size: 20px; margin-right: 8px;">
                        {threat_info['icon']}
                    </span>
                    <span class="intelligence-badge">{threat_level}</span>
                </div>
                <div style="text-align: right;">
                    <div style="color: {self.colors['accent']}; font-family: 'Courier New', monospace; font-size: 12px;">
                        {timestamp.strftime('%H:%M:%S')}
                    </div>
                    <div style="color: {self.colors['muted']}; font-size: 10px;">
                        {source}
                    </div>
                </div>
            </div>
            
            <h4 style="color: {self.colors['text']}; margin: 0 0 8px 0; font-size: 16px;">
                {title}
            </h4>
            
            <div style="color: {self.colors['muted']}; font-size: 12px; margin-bottom: 8px;">
                📍 {location}
            </div>
            
            <p style="color: {self.colors['text']}; font-size: 14px; line-height: 1.5; margin: 0;">
                {summary[:200]}...
            </p>
        </div>
        """
        st.markdown(card_html, unsafe_allow_html=True)
    
    def situational_awareness_panel(self, situational_data: Dict[str, Any]):
        """Create situational awareness dashboard panel"""
        st.markdown(f"""
        <div style="
            background: rgba(26, 26, 26, 0.9);
            border: 1px solid {self.colors['accent']};
            border-radius: 0;
            padding: 24px;
            margin: 16px 0;
        ">
            <h3 style="color: {self.colors['accent']}; margin: 0 0 20px 0; text-transform: uppercase; letter-spacing: 1px;">
                🎯 Situational Awareness
            </h3>
        </div>
        """, unsafe_allow_html=True)
        
        col1, col2, col3, col4 = st.columns(4)
        
        metrics = [
            {"label": "Active Threats", "value": situational_data.get('active_threats', 0), "icon": "🎯"},
            {"label": "Intel Sources", "value": situational_data.get('intel_sources', 0), "icon": "📡"},
            {"label": "Geographic Coverage", "value": f"{situational_data.get('geo_coverage', 0)}%", "icon": "🌍"},
            {"label": "Confidence Level", "value": f"{situational_data.get('confidence_level', 0)}%", "icon": "✅"}
        ]
        
        for i, metric in enumerate(metrics):
            with [col1, col2, col3, col4][i]:
                st.markdown(f"""
                <div class="metric-box">
                    <div style="font-size: 24px; margin-bottom: 8px;">{metric['icon']}</div>
                    <div class="metric-value">{metric['value']}</div>
                    <div style="font-size: 10px; color: {self.colors['muted']}; text-transform: uppercase;">
                        {metric['label']}
                    </div>
                </div>
                """, unsafe_allow_html=True)
    
    def intelligence_summary_report(self, report_data: Dict[str, Any]):
        """Generate intelligence summary report"""
        st.markdown(f"""
        <div style="
            background: rgba(26, 26, 26, 0.9);
            border: 1px solid {self.colors['border']};
            border-radius: 0;
            padding: 24px;
            margin: 16px 0;
        ">
            <h3 style="color: {self.colors['accent']}; margin: 0 0 20px 0; text-transform: uppercase;">
                📋 Intelligence Summary
            </h3>
            
            <div style="color: {self.colors['text']}; line-height: 1.6;">
                {report_data.get('executive_summary', 'No intelligence summary available.')}
            </div>
            
            <div style="margin-top: 20px; padding-top: 20px; border-top: 1px solid {self.colors['border']};">
                <div style="display: flex; justify-content: space-between; font-size: 12px; color: {self.colors['muted']};">
                    <span>Classification: {report_data.get('classification', 'UNCLASSIFIED')}</span>
                    <span>Distribution: {report_data.get('distribution', 'Internal Use Only')}</span>
                </div>
            </div>
        </div>
        """, unsafe_allow_html=True)
    
    def render_dashboard(self, intelligence_data: Dict[str, Any]):
        """Render the complete intelligence dashboard"""
        self.set_military_theme()
        self.intelligence_header()
        
        # Create tabs for different intelligence sections
        tab1, tab2, tab3, tab4 = st.tabs([
            "🎯 THREAT ASSESSMENT", 
            "📡 INTELLIGENCE FEED", 
            "🌍 GEOGRAPHIC ANALYSIS",
            "📊 INTELLIGENCE SUMMARY"
        ])
        
        with tab1:
            st.markdown(f"""
            <div style="color: {self.colors['accent']}; font-size: 18px; margin-bottom: 20px; text-transform: uppercase;">
                Real-Time Threat Assessment
            </div>
            """, unsafe_allow_html=True)
            
            if 'threat_assessment' in intelligence_data:
                self.threat_assessment_panel(intelligence_data['threat_assessment'])
            else:
                st.info("No active threat assessments available")
        
        with tab2:
            st.markdown(f"""
            <div style="color: {self.colors['accent']}; font-size: 18px; margin-bottom: 20px; text-transform: uppercase;">
                Live Intelligence Feed
            </div>
            """, unsafe_allow_html=True)
            
            if 'intelligence_feed' in intelligence_data:
                for intel_item in intelligence_data['intelligence_feed'][:10]:
                    self.intelligence_feed_card(intel_item)
            else:
                st.info("No intelligence items in feed")
        
        with tab3:
            st.markdown(f"""
            <div style="color: {self.colors['accent']}; font-size: 18px; margin-bottom: 20px; text-transform: uppercase;">
                Geographic Threat Analysis
            </div>
            """, unsafe_allow_html=True)
            
            if 'situational_awareness' in intelligence_data:
                self.situational_awareness_panel(intelligence_data['situational_awareness'])
            else:
                st.info("No geographic analysis available")
        
        with tab4:
            st.markdown(f"""
            <div style="color: {self.colors['accent']}; font-size: 18px; margin-bottom: 20px; text-transform: uppercase;">
                Intelligence Summary Report
            </div>
            """, unsafe_allow_html=True)
            
            if 'summary_report' in intelligence_data:
                self.intelligence_summary_report(intelligence_data['summary_report'])
            else:
                st.info("No intelligence summary available")

# Example usage function
def create_osint_dashboard():
    """Create and display the OSINT intelligence dashboard"""
    dashboard = OSINTIntelligenceDashboard()
    
    # Sample intelligence data
    sample_data = {
        'threat_assessment': {
            'threat_level': 'HIGH',
            'assessment': 'Multiple indicators suggest increased cyber threat activity targeting critical infrastructure. APT groups have been observed conducting reconnaissance operations against government networks.',
            'confidence': 85
        },
        'intelligence_feed': [
            {
                'threat_level': 'CRITICAL',
                'timestamp': datetime.now(),
                'source': 'Cyber Command',
                'title': 'APT Group Conducts Infrastructure Scanning',
                'summary': 'Advanced persistent threat group observed conducting systematic scanning of critical infrastructure networks. Indicators suggest preparation for coordinated cyber attack campaign.',
                'location': 'Multiple Global Locations'
            },
            {
                'threat_level': 'HIGH',
                'timestamp': datetime.now() - timedelta(minutes=15),
                'source': 'NSA/CSS',
                'title': 'Anomalous Network Traffic Detected',
                'summary': 'Unusual network patterns detected across multiple government agencies. Potential indicators of ongoing cyber espionage campaign.',
                'location': 'Washington D.C., USA'
            }
        ],
        'situational_awareness': {
            'active_threats': 12,
            'intel_sources': 47,
            'geo_coverage': 73,
            'confidence_level': 78
        },
        'summary_report': {
            'executive_summary': 'The current threat landscape indicates elevated risk levels across multiple domains. Cyber threats remain the primary concern with APT groups conducting active operations. Geopolitical tensions have increased information gathering activities.',
            'classification': 'CONFIDENTIAL',
            'distribution': 'Need-to-Know Basis'
        }
    }
    
    dashboard.render_dashboard(sample_data)

if __name__ == "__main__":
    create_osint_dashboard()