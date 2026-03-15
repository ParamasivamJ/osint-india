# dashboard/enhanced_ui.py
"""
Enhanced UI Components for Streamlit Dashboard
Modern, responsive components with improved UX
"""

import streamlit as st
import pandas as pd
from datetime import datetime
import plotly.graph_objects as go
import plotly.express as px
from typing import Dict, List, Optional, Any
import time

class DashboardComponents:
    """Reusable UI components for the OSINT dashboard"""
    
    def __init__(self):
        self.colors = {
            'critical': '#dc2626',
            'high': '#ea580c', 
            'medium': '#ca8a04',
            'low': '#16a34a',
            'info': '#3b82f6',
            'background': '#0f172a',
            'surface': '#1e293b',
            'text': '#f8fafc'
        }
    
    def threat_score_badge(self, score: float, size: str = "medium") -> str:
        """Generate threat score badge HTML"""
        if score >= 7.0:
            level, color = "CRITICAL", self.colors['critical']
        elif score >= 4.0:
            level, color = "HIGH", self.colors['high']
        elif score >= 2.0:
            level, color = "MEDIUM", self.colors['medium']
        else:
            level, color = "LOW", self.colors['low']
        
        sizes = {
            "small": "font-size: 12px; padding: 2px 6px;",
            "medium": "font-size: 14px; padding: 4px 8px;",
            "large": "font-size: 16px; padding: 6px 12px;"
        }
        
        return f"""
        <span style="background-color: {color}20; color: {color}; 
              border: 1px solid {color}40; border-radius: 12px;
              {sizes.get(size, sizes['medium'])}
              font-weight: 600; display: inline-block;">
            {level} {score:.1f}
        </span>
        """
    
    def metric_card(self, title: str, value: str, subtitle: str = "", 
                   color: str = "info", icon: str = "📊") -> None:
        """Create a metric card with icon and styling"""
        card_html = f"""
        <div style="
            background: linear-gradient(135deg, {self.colors['surface']} 0%, {self.colors['background']} 100%);
            border-radius: 12px;
            padding: 20px;
            border: 1px solid #334155;
            box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);
            margin-bottom: 16px;
        ">
            <div style="display: flex; align-items: center; margin-bottom: 8px;">
                <span style="font-size: 24px; margin-right: 12px;">{icon}</span>
                <h3 style="margin: 0; color: {self.colors['text']}; font-size: 14px; font-weight: 500;">
                    {title}
                </h3>
            </div>
            <div style="font-size: 32px; font-weight: 700; color: {self.colors[color]}; margin-bottom: 4px;">
                {value}
            </div>
            <div style="font-size: 12px; color: #94a3b8;">
                {subtitle}
            </div>
        </div>
        """
        st.markdown(card_html, unsafe_allow_html=True)
    
    def threat_timeline_chart(self, df: pd.DataFrame) -> go.Figure:
        """Create an interactive threat timeline chart"""
        if df.empty:
            return go.Figure()
        
        # Group by date and threat level
        df['date'] = pd.to_datetime(df['created_at']).dt.date
        threat_by_date = df.groupby(['date', 'threat_level']).size().reset_index(name='count')
        
        fig = go.Figure()
        
        threat_levels = ['low', 'medium', 'high', 'critical']
        colors = [self.colors['low'], self.colors['medium'], self.colors['high'], self.colors['critical']]
        
        for level, color in zip(threat_levels, colors):
            level_data = threat_by_date[threat_by_date['threat_level'] == level]
            if not level_data.empty:
                fig.add_trace(go.Scatter(
                    x=level_data['date'],
                    y=level_data['count'],
                    mode='lines+markers',
                    name=level.capitalize(),
                    line=dict(color=color, width=3),
                    marker=dict(size=8, color=color),
                    hovertemplate=f'<b>{level.capitalize()} Threats</b><br>' +
                                'Date: %{x}<br>' +
                                'Count: %{y}<br>' +
                                '<extra></extra>'
                ))
        
        fig.update_layout(
            title="Threat Activity Timeline",
            xaxis_title="Date",
            yaxis_title="Number of Threats",
            template="plotly_dark",
            height=400,
            showlegend=True,
            legend=dict(
                orientation="h",
                yanchor="bottom",
                y=1.02,
                xanchor="right",
                x=1
            )
        )
        
        return fig
    
    def threat_heatmap(self, df: pd.DataFrame) -> go.Figure:
        """Create a geographic threat heatmap"""
        if df.empty or 'latitude' not in df.columns or 'longitude' not in df.columns:
            return go.Figure()
        
        fig = go.Figure(go.Densitymapbox(
            lat=df['latitude'],
            lon=df['longitude'],
            z=df['threat_score'],
            radius=20,
            colorscale=[
                [0, self.colors['low']],
                [0.3, self.colors['medium']], 
                [0.6, self.colors['high']],
                [1, self.colors['critical']]
            ],
            zmin=0,
            zmax=10,
            hovertemplate='<b>Threat Score: %{z:.1f}</b><br>' +
                         'Lat: %{lat}<br>' +
                         'Lon: %{lon}<br>' +
                         '<extra></extra>'
        ))
        
        fig.update_layout(
            mapbox_style="carto-darkmatter",
            mapbox_center_lat=20.5937,
            mapbox_center_lon=78.9629,
            mapbox_zoom=4,
            title="Geographic Threat Distribution",
            height=500,
            template="plotly_dark"
        )
        
        return fig
    
    def incident_card(self, incident: Dict[str, Any], selected: bool = False) -> str:
        """Create an enhanced incident card"""
        score = incident.get('max_threat_score', 0)
        title = incident.get('title', 'Unknown Incident')
        sources = incident.get('sources', [])
        post_count = incident.get('post_count', 0)
        
        # Determine threat level and styling
        if score >= 7.0:
            level, color, icon = "CRITICAL", self.colors['critical'], "🔴"
        elif score >= 4.0:
            level, color, icon = "HIGH", self.colors['high'], "🟠"
        elif score >= 2.0:
            level, color, icon = "MEDIUM", self.colors['medium'], "🟡"
        else:
            level, color, icon = "LOW", self.colors['low'], "🟢"
        
        border_style = f"3px solid {color}" if selected else f"1px solid {color}40"
        background_style = f"background: linear-gradient(135deg, {color}15, transparent)" if selected else ""
        
        card_html = f"""
        <div style="
            border-left: {border_style};
            {background_style};
            padding: 16px;
            margin: 8px 0;
            border-radius: 8px;
            cursor: pointer;
            transition: all 0.3s ease;
            position: relative;
        " onmouseover="this.style.transform='translateX(4px)'" 
           onmouseout="this.style.transform='translateX(0)'">
            
            <div style="display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 8px;">
                <div style="display: flex; align-items: center;">
                    <span style="font-size: 20px; margin-right: 8px;">{icon}</span>
                    <span style="
                        background: {color}20; 
                        color: {color}; 
                        padding: 2px 8px; 
                        border-radius: 12px; 
                        font-size: 12px; 
                        font-weight: 600;
                    ">
                        {level}
                    </span>
                </div>
                <div style="color: {color}; font-weight: 700; font-size: 18px;">
                    {score:.1f}
                </div>
            </div>
            
            <div style="font-weight: 600; color: {self.colors['text']}; margin-bottom: 8px; line-height: 1.4;">
                {title[:100]}{'...' if len(title) > 100 else ''}
            </div>
            
            <div style="display: flex; justify-content: space-between; align-items: center; font-size: 12px; color: #94a3b8;">
                <div>
                    📡 {len(sources)} sources • 📄 {post_count} reports
                </div>
                <div style="display: flex; align-items: center;">
                    <span style="width: 8px; height: 8px; background: {color}; border-radius: 50%; margin-right: 4px;"></span>
                    Active
                </div>
            </div>
        </div>
        """
        
        return card_html
    
    def loading_spinner(self, text: str = "Loading intelligence data...") -> None:
        """Enhanced loading spinner"""
        spinner_html = f"""
        <div style="text-align: center; padding: 40px;">
            <div style="
                display: inline-block;
                width: 40px;
                height: 40px;
                border: 4px solid {self.colors['surface']};
                border-top: 4px solid {self.colors['info']};
                border-radius: 50%;
                animation: spin 1s linear infinite;
                margin-bottom: 16px;
            "></div>
            <div style="color: {self.colors['text']}; font-size: 14px;">
                {text}
            </div>
        </div>
        <style>
            @keyframes spin {{
                0% {{ transform: rotate(0deg); }}
                100% {{ transform: rotate(360deg); }}
            }}
        </style>
        """
        st.markdown(spinner_html, unsafe_allow_html=True)
    
    def empty_state(self, title: str = "No data available", 
                   message: str = "Adjust your filters or check if the pipeline is running",
                   icon: str = "📡") -> None:
        """Enhanced empty state component"""
        empty_html = f"""
        <div style="
            text-align: center;
            padding: 60px 20px;
            background: linear-gradient(135deg, {self.colors['surface']} 0%, {self.colors['background']} 100%);
            border-radius: 16px;
            border: 2px dashed #334155;
            margin: 20px 0;
        ">
            <div style="font-size: 48px; margin-bottom: 16px; opacity: 0.6;">
                {icon}
            </div>
            <div style="font-size: 18px; font-weight: 600; color: {self.colors['text']}; margin-bottom: 8px;">
                {title}
            </div>
            <div style="font-size: 14px; color: #94a3b8; max-width: 400px; margin: 0 auto;">
                {message}
            </div>
        </div>
        """
        st.markdown(empty_html, unsafe_allow_html=True)
    
    def xai_explanation_panel(self, explanation_data: Dict[str, Any]) -> None:
        """Enhanced XAI explanation panel"""
        if not explanation_data:
            return
        
        threat_score = explanation_data.get('threat_score', 0)
        threat_level = explanation_data.get('threat_level', 'unknown')
        llm_explanation = explanation_data.get('llm_explanation', '')
        confidence = explanation_data.get('confidence_factors', {}).get('overall_confidence', 0)
        components = explanation_data.get('explanation_components', {})
        
        # Determine color based on threat level
        color_map = {
            'high': self.colors['critical'],
            'medium': self.colors['high'], 
            'low': self.colors['low'],
            'unknown': '#6b7280'
        }
        color = color_map.get(threat_level, '#6b7280')
        
        panel_html = f"""
        <div style="
            border-left: 4px solid {color};
            background: linear-gradient(90deg, {color}10, transparent);
            padding: 20px;
            margin: 16px 0;
            border-radius: 0 12px 12px 0;
        ">
            <div style="display: flex; align-items: center; margin-bottom: 12px;">
                <span style="font-size: 24px; margin-right: 8px;">🤖</span>
                <h4 style="margin: 0; color: {color}; text-transform: uppercase; font-size: 16px;">
                    AI Threat Analysis
                </h4>
                <span style="margin-left: auto; background: {color}20; color: {color}; 
                            padding: 4px 8px; border-radius: 12px; font-size: 12px;">
                    {threat_level.upper()}
                </span>
            </div>
            
            <div style="background: {self.colors['surface']}; padding: 16px; border-radius: 8px; margin: 12px 0;">
                <p style="margin: 0; color: {self.colors['text']}; line-height: 1.6;">
                    {llm_explanation}
                </p>
            </div>
            
            <div style="display: flex; justify-content: space-between; align-items: center;">
                <div>
                    <span style="color: {self.colors['text']}; font-size: 14px; margin-right: 16px;">
                        <strong>Confidence:</strong> {confidence:.0%}
                    </span>
                    <span style="color: {self.colors['text']}; font-size: 14px;">
                        <strong>Score:</strong> {threat_score:.1f}/10
                    </span>
                </div>
                <div style="font-size: 12px; color: #94a3b8;">
                    Powered by AI
                </div>
            </div>
        </div>
        """
        
        st.markdown(panel_html, unsafe_allow_html=True)

class RealTimeUpdater:
    """Real-time data update utilities"""
    
    def __init__(self, refresh_interval: int = 30):
        self.refresh_interval = refresh_interval
        self.last_update = time.time()
    
    def should_refresh(self) -> bool:
        """Check if data should be refreshed"""
        current_time = time.time()
        if current_time - self.last_update >= self.refresh_interval:
            self.last_update = current_time
            return True
        return False
    
    def auto_refresh_toggle(self) -> bool:
        """Add auto-refresh toggle to sidebar"""
        return st.sidebar.checkbox("🔄 Auto-refresh", value=True, 
                                 help=f"Automatically refresh data every {self.refresh_interval} seconds")

class ResponsiveLayout:
    """Responsive layout utilities"""
    
    @staticmethod
    def mobile_optimized_columns(spec: List[int]) -> List[st.delta_generator.DeltaGenerator]:
        """Create responsive columns that adapt to screen size"""
        # On mobile, stack everything in single column
        if st.session_state.get('mobile_view', False):
            return [st.container() for _ in spec]
        
        # On desktop, use specified column layout
        return st.columns(spec)
    
    @staticmethod
    def collapsible_section(title: str, default_expanded: bool = True) -> bool:
        """Create a collapsible section that works well on mobile"""
        return st.expander(title, expanded=default_expanded)
    
    @staticmethod
    def adaptive_metrics(cols: int, metrics_data: List[Dict[str, Any]]) -> None:
        """Display metrics in adaptive columns"""
        columns = st.columns(min(cols, len(metrics_data)))
        
        for i, metric in enumerate(metrics_data):
            with columns[i % len(columns)]:
                st.metric(
                    label=metric.get('label', ''),
                    value=metric.get('value', ''),
                    delta=metric.get('delta', None),
                    help=metric.get('help', '')
                )

# Initialize enhanced components
dashboard_components = DashboardComponents()
real_time_updater = RealTimeUpdater()
responsive_layout = ResponsiveLayout()