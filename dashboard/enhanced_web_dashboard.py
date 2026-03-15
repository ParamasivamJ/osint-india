# dashboard/enhanced_web_dashboard.py
"""
Enhanced Web Dashboard Components
Modern React-style components with improved UX
"""

import streamlit as st
import pandas as pd
import plotly.graph_objects as go
import plotly.express as px
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
import json

class WebDashboardComponents:
    """Enhanced web dashboard components"""
    
    def __init__(self):
        self.colors = {
            'primary': '#3b82f6',
            'secondary': '#8b5cf6',
            'success': '#10b981',
            'warning': '#f59e0b',
            'danger': '#ef4444',
            'dark': '#1f2937',
            'light': '#f9fafb'
        }
        
        self.threat_colors = {
            'critical': '#dc2626',
            'high': '#ea580c',
            'medium': '#ca8a04',
            'low': '#16a34a'
        }
    
    def create_modern_header(self, title: str = "OSINT Intelligence Dashboard", 
                           subtitle: str = "Real-time threat detection and analysis") -> None:
        """Create a modern dashboard header"""
        header_html = f"""
        <div style="
            background: linear-gradient(135deg, {self.colors['dark']} 0%, #374151 100%);
            color: white;
            padding: 24px;
            border-radius: 12px;
            margin-bottom: 24px;
            box-shadow: 0 10px 25px rgba(0, 0, 0, 0.1);
        ">
            <div style="display: flex; justify-content: space-between; align-items: center;">
                <div>
                    <h1 style="margin: 0; font-size: 28px; font-weight: 700;">{title}</h1>
                    <p style="margin: 8px 0 0 0; opacity: 0.8; font-size: 16px;">{subtitle}</p>
                </div>
                <div style="text-align: right;">
                    <div style="font-size: 14px; opacity: 0.7;">Last Updated</div>
                    <div style="font-size: 18px; font-weight: 600;">{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</div>
                </div>
            </div>
        </div>
        """
        st.markdown(header_html, unsafe_allow_html=True)
    
    def create_kpi_cards(self, metrics: List[Dict[str, Any]]) -> None:
        """Create modern KPI cards with animations"""
        cols = st.columns(len(metrics))
        
        for i, metric in enumerate(metrics):
            with cols[i]:
                value = metric.get('value', 0)
                label = metric.get('label', '')
                change = metric.get('change', 0)
                icon = metric.get('icon', '📊')
                color = metric.get('color', self.colors['primary'])
                
                change_html = ""
                if change != 0:
                    change_icon = "↗️" if change > 0 else "↘️"
                    change_color = "#10b981" if change > 0 else "#ef4444"
                    change_html = f"""
                    <div style="display: flex; align-items: center; font-size: 14px; color: {change_color}; margin-top: 4px;">
                        <span style="margin-right: 4px;">{change_icon}</span>
                        <span>{abs(change):.1f}%</span>
                    </div>
                    """
                
                card_html = f"""
                <div style="
                    background: white;
                    border-radius: 12px;
                    padding: 24px;
                    box-shadow: 0 4px 6px rgba(0, 0, 0, 0.05);
                    border: 1px solid #e5e7eb;
                    transition: transform 0.2s ease, box-shadow 0.2s ease;
                    position: relative;
                    overflow: hidden;
                " onmouseover="this.style.transform='translateY(-2px)'; this.style.boxShadow='0 8px 25px rgba(0, 0, 0, 0.1)'" 
                   onmouseout="this.style.transform='translateY(0)'; this.style.boxShadow='0 4px 6px rgba(0, 0, 0, 0.05)'">
                    
                    <div style="
                        position: absolute;
                        top: 0;
                        left: 0;
                        right: 0;
                        height: 4px;
                        background: linear-gradient(90deg, {color}, {color}80);
                    "></div>
                    
                    <div style="display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 16px;">
                        <div>
                            <div style="font-size: 14px; color: #6b7280; margin-bottom: 4px;">{label}</div>
                            <div style="font-size: 32px; font-weight: 700; color: {color};">{value}</div>
                        </div>
                        <div style="font-size: 32px; opacity: 0.8;">{icon}</div>
                    </div>
                    
                    {change_html}
                </div>
                """
                
                st.markdown(card_html, unsafe_allow_html=True)
    
    def create_threat_timeline(self, df: pd.DataFrame) -> go.Figure:
        """Create an interactive threat timeline"""
        if df.empty:
            return go.Figure()
        
        # Prepare data
        df['date'] = pd.to_datetime(df['created_at']).dt.date
        df['threat_level'] = df['threat_score'].apply(self._categorize_threat_level)
        
        # Group by date and threat level
        timeline_data = df.groupby(['date', 'threat_level']).size().reset_index(name='count')
        
        fig = go.Figure()
        
        threat_levels = ['critical', 'high', 'medium', 'low']
        colors = [self.threat_colors[level] for level in threat_levels]
        
        for level, color in zip(threat_levels, colors):
            level_data = timeline_data[timeline_data['threat_level'] == level]
            if not level_data.empty:
                fig.add_trace(go.Scatter(
                    x=level_data['date'],
                    y=level_data['count'],
                    mode='lines+markers',
                    name=level.capitalize(),
                    line=dict(color=color, width=3),
                    marker=dict(size=8, color=color),
                    hovertemplate=f'<b>{level.capitalize()} Threats</b><br>' +
                                'Date: %{{x}}<br>' +
                                'Count: %{{y}}<br>' +
                                '<extra></extra>'
                ))
        
        fig.update_layout(
            title="Threat Activity Timeline",
            xaxis_title="Date",
            yaxis_title="Number of Threats",
            template="plotly_white",
            height=400,
            showlegend=True,
            legend=dict(
                orientation="h",
                yanchor="bottom",
                y=1.02,
                xanchor="right",
                x=1
            ),
            hovermode='x unified'
        )
        
        return fig
    
    def create_geographic_heatmap(self, df: pd.DataFrame) -> go.Figure:
        """Create a geographic threat heatmap"""
        if df.empty or 'latitude' not in df.columns or 'longitude' not in df.columns:
            return go.Figure()
        
        fig = go.Figure(go.Densitymapbox(
            lat=df['latitude'],
            lon=df['longitude'],
            z=df['threat_score'],
            radius=25,
            colorscale=[
                [0, self.threat_colors['low']],
                [0.3, self.threat_colors['medium']],
                [0.6, self.threat_colors['high']], 
                [1, self.threat_colors['critical']]
            ],
            zmin=0,
            zmax=10,
            hovertemplate='<b>Threat Score: %{z:.1f}</b><br>' +
                         'Location: (%{lat}, %{lon})<br>' +
                         '<extra></extra>'
        ))
        
        fig.update_layout(
            mapbox_style="carto-positron",
            mapbox_center_lat=20.5937,
            mapbox_center_lon=78.9629,
            mapbox_zoom=4,
            title="Geographic Threat Distribution",
            height=500,
            template="plotly_white"
        )
        
        return fig
    
    def create_threat_distribution_chart(self, df: pd.DataFrame) -> go.Figure:
        """Create a threat distribution pie chart"""
        if df.empty:
            return go.Figure()
        
        df['threat_level'] = df['threat_score'].apply(self._categorize_threat_level)
        threat_counts = df['threat_level'].value_counts()
        
        fig = go.Figure(data=[go.Pie(
            labels=threat_counts.index,
            values=threat_counts.values,
            hole=0.4,
            marker_colors=[self.threat_colors[level] for level in threat_counts.index],
            textinfo='label+percent',
            hovertemplate='<b>%{label}</b><br>' +
                         'Count: %{value}<br>' +
                         'Percentage: %{percent}<br>' +
                         '<extra></extra>'
        )])
        
        fig.update_layout(
            title="Threat Level Distribution",
            height=400,
            template="plotly_white",
            showlegend=False
        )
        
        return fig
    
    def create_incident_table(self, df: pd.DataFrame, max_rows: int = 10) -> None:
        """Create an enhanced incident table"""
        if df.empty:
            self.create_empty_state("No incidents found", "Try adjusting your filters")
            return
        
        # Prepare data for display
        display_df = df.head(max_rows).copy()
        display_df['threat_level'] = display_df['threat_score'].apply(self._categorize_threat_level)
        display_df['threat_badge'] = display_df.apply(self._create_threat_badge, axis=1)
        
        # Create table HTML
        table_html = """
        <div style="
            background: white;
            border-radius: 12px;
            overflow: hidden;
            box-shadow: 0 4px 6px rgba(0, 0, 0, 0.05);
            border: 1px solid #e5e7eb;
        ">
            <table style="width: 100%; border-collapse: collapse;">
                <thead style="background: #f9fafb;">
                    <tr>
                        <th style="padding: 16px; text-align: left; font-weight: 600; color: #374151;">Threat Level</th>
                        <th style="padding: 16px; text-align: left; font-weight: 600; color: #374151;">Title</th>
                        <th style="padding: 16px; text-align: left; font-weight: 600; color: #374151;">Source</th>
                        <th style="padding: 16px; text-align: left; font-weight: 600; color: #374151;">Time</th>
                        <th style="padding: 16px; text-align: left; font-weight: 600; color: #374151;">Score</th>
                    </tr>
                </thead>
                <tbody>
        """
        
        for _, row in display_df.iterrows():
            time_ago = self._get_time_ago(row.get('created_at', datetime.now()))
            
            table_html += f"""
            <tr style="border-top: 1px solid #e5e7eb;">
                <td style="padding: 16px;">{row['threat_badge']}</td>
                <td style="padding: 16px; font-weight: 500;">{row.get('title', 'No title')[:50]}...</td>
                <td style="padding: 16px; color: #6b7281;">{row.get('source', 'Unknown')}</td>
                <td style="padding: 16px; color: #6b7281;">{time_ago}</td>
                <td style="padding: 16px; font-weight: 600; color: {self.threat_colors.get(row['threat_level'], '#6b7281')};">
                    {row.get('threat_score', 0):.1f}
                </td>
            </tr>
            """
        
        table_html += """
                </tbody>
            </table>
        </div>
        """
        
        st.markdown(table_html, unsafe_allow_html=True)
    
    def create_empty_state(self, title: str = "No data available", 
                          message: str = "Try adjusting your filters or check back later",
                          icon: str = "📊") -> None:
        """Create an enhanced empty state"""
        empty_html = f"""
        <div style="
            text-align: center;
            padding: 60px 20px;
            background: white;
            border-radius: 16px;
            border: 2px dashed #d1d5db;
            margin: 20px 0;
        ">
            <div style="font-size: 64px; margin-bottom: 16px; opacity: 0.4;">{icon}</div>
            <div style="font-size: 20px; font-weight: 600; color: #374151; margin-bottom: 8px;">{title}</div>
            <div style="font-size: 14px; color: #6b7281; max-width: 400px; margin: 0 auto;">{message}</div>
        </div>
        """
        st.markdown(empty_html, unsafe_allow_html=True)
    
    def create_filter_panel(self, df: pd.DataFrame) -> Dict[str, Any]:
        """Create an enhanced filter panel"""
        filters = {}
        
        with st.expander("🔍 Advanced Filters", expanded=False):
            col1, col2, col3 = st.columns(3)
            
            with col1:
                # Date range filter
                if not df.empty and 'created_at' in df.columns:
                    min_date = df['created_at'].min().date()
                    max_date = df['created_at'].max().date()
                    date_range = st.date_input(
                        "Date Range",
                        value=[min_date, max_date],
                        min_value=min_date,
                        max_value=max_date,
                        key="date_range"
                    )
                    filters['date_range'] = date_range
            
            with col2:
                # Threat level filter
                threat_levels = st.multiselect(
                    "Threat Levels",
                    options=['critical', 'high', 'medium', 'low'],
                    default=['critical', 'high', 'medium', 'low'],
                    key="threat_levels"
                )
                filters['threat_levels'] = threat_levels
            
            with col3:
                # Source filter
                if not df.empty and 'source' in df.columns:
                    sources = st.multiselect(
                        "Sources",
                        options=df['source'].unique().tolist(),
                        default=df['source'].unique().tolist(),
                        key="sources"
                    )
                    filters['sources'] = sources
        
        return filters
    
    def _categorize_threat_level(self, score: float) -> str:
        """Categorize threat score into levels"""
        if score >= 7.0:
            return 'critical'
        elif score >= 4.0:
            return 'high'
        elif score >= 2.0:
            return 'medium'
        else:
            return 'low'
    
    def _create_threat_badge(self, row: pd.Series) -> str:
        """Create threat badge HTML"""
        threat_level = row['threat_level']
        color = self.threat_colors.get(threat_level, '#6b7281')
        
        return f"""
        <span style="
            background-color: {color}20;
            color: {color};
            padding: 4px 8px;
            border-radius: 12px;
            font-size: 12px;
            font-weight: 600;
            text-transform: uppercase;
        ">
            {threat_level}
        </span>
        """
    
    def _get_time_ago(self, timestamp: Any) -> str:
        """Convert timestamp to "time ago" format"""
        try:
            if isinstance(timestamp, str):
                timestamp = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
            elif isinstance(timestamp, pd.Timestamp):
                timestamp = timestamp.to_pydatetime()
            
            now = datetime.now(timestamp.tzinfo if hasattr(timestamp, 'tzinfo') else None)
            diff = now - timestamp
            
            if diff.days > 0:
                return f"{diff.days}d ago"
            elif diff.seconds > 3600:
                return f"{diff.seconds // 3600}h ago"
            elif diff.seconds > 60:
                return f"{diff.seconds // 60}m ago"
            else:
                return "Just now"
        except:
            return "Unknown"

# Usage example function
def create_enhanced_dashboard(df: pd.DataFrame) -> None:
    """Create an enhanced dashboard using the new components"""
    components = WebDashboardComponents()
    
    # Header
    components.create_modern_header()
    
    # KPI Cards
    if not df.empty:
        metrics = [
            {
                'label': 'Total Threats',
                'value': len(df[df['is_threat'] == True]),
                'change': 12.5,
                'icon': '🚨',
                'color': components.colors['danger']
            },
            {
                'label': 'Critical Threats',
                'value': len(df[df['threat_score'] >= 7.0]),
                'change': -2.3,
                'icon': '🔴',
                'color': components.threat_colors['critical']
            },
            {
                'label': 'High Threats',
                'value': len(df[(df['threat_score'] >= 4.0) & (df['threat_score'] < 7.0)]),
                'change': 8.7,
                'icon': '🟠',
                'color': components.threat_colors['high']
            }
        ]
        components.create_kpi_cards(metrics)
    
    # Charts
    col1, col2 = st.columns(2)
    
    with col1:
        if not df.empty:
            fig_timeline = components.create_threat_timeline(df)
            st.plotly_chart(fig_timeline, use_container_width=True)
        else:
            components.create_empty_state("No timeline data", "Threat data will appear here")
    
    with col2:
        if not df.empty:
            fig_distribution = components.create_threat_distribution_chart(df)
            st.plotly_chart(fig_distribution, use_container_width=True)
        else:
            components.create_empty_state("No distribution data", "Threat distribution will appear here")
    
    # Geographic heatmap
    if not df.empty and 'latitude' in df.columns and 'longitude' in df.columns:
        fig_map = components.create_geographic_heatmap(df)
        st.plotly_chart(fig_map, use_container_width=True)
    
    # Incident table
    st.subheader("Recent Incidents")
    components.create_incident_table(df, max_rows=10)
    
    # Filter panel
    filters = components.create_filter_panel(df)
    
    return filters