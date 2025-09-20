"""
VibeSec AI Log Assistant - Main Dashboard

A Streamlit-based dashboard for security log monitoring and analysis.
"""

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime, timedelta
from typing import Dict, List
import os
import sys

# Import our custom modules
from log_parser import LogParser
from detection import SecurityDetector
from ai_helper import AIHelper

# Page configuration
st.set_page_config(
    page_title="VibeSec AI Log Assistant",
    page_icon="🔒",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS for better styling
st.markdown("""
<style>
    .main-header {
        font-size: 2.5rem;
        font-weight: bold;
        color: #1f77b4;
        text-align: center;
        margin-bottom: 2rem;
    }
    .metric-card {
        background-color: #f0f2f6;
        padding: 1rem;
        border-radius: 0.5rem;
        border-left: 4px solid #1f77b4;
    }
    .alert-high {
        background-color: #ffebee;
        border-left: 4px solid #f44336;
        padding: 0.5rem;
        margin: 0.5rem 0;
        border-radius: 0.25rem;
    }
    .alert-medium {
        background-color: #fff3e0;
        border-left: 4px solid #ff9800;
        padding: 0.5rem;
        margin: 0.5rem 0;
        border-radius: 0.25rem;
    }
    .alert-low {
        background-color: #e8f5e8;
        border-left: 4px solid #4caf50;
        padding: 0.5rem;
        margin: 0.5rem 0;
        border-radius: 0.25rem;
    }
</style>
""", unsafe_allow_html=True)

# Initialize session state
if 'logs_loaded' not in st.session_state:
    st.session_state.logs_loaded = False
if 'logs_df' not in st.session_state:
    st.session_state.logs_df = pd.DataFrame()
if 'alerts' not in st.session_state:
    st.session_state.alerts = []
if 'detector' not in st.session_state:
    st.session_state.detector = SecurityDetector()
if 'ai_helper' not in st.session_state:
    st.session_state.ai_helper = AIHelper()
if 'banned_ips' not in st.session_state:
    st.session_state.banned_ips = set()
if 'ai_insights' not in st.session_state:
    st.session_state.ai_insights = None

def load_logs(file_path: str) -> pd.DataFrame:
    """Load and parse logs from file."""
    parser = LogParser()
    df = parser.load_logs(file_path)
    return df

def run_detection(df: pd.DataFrame) -> list:
    """Run security detection on logs."""
    detector = SecurityDetector()
    alerts = detector.get_all_alerts(df)
    return alerts

def display_metrics(df: pd.DataFrame, alerts: list):
    """Display key metrics."""
    if df.empty:
        st.warning("No log data available. Please load a log file.")
        return
    
    # Calculate metrics
    total_logs = len(df)
    unique_ips = df['ip_address'].nunique()
    failed_logins = len(df[df['status'] == 'failed'])
    success_logins = len(df[df['status'] == 'success'])
    total_alerts = len(alerts)
    
    # Display metrics in columns
    col1, col2, col3, col4, col5 = st.columns(5)
    
    with col1:
        st.metric("Total Logs", total_logs)
    
    with col2:
        st.metric("Unique IPs", unique_ips)
    
    with col3:
        st.metric("Failed Logins", failed_logins)
    
    with col4:
        st.metric("Success Logins", success_logins)
    
    with col5:
        st.metric("Security Alerts", total_alerts)

def display_login_timeline(df: pd.DataFrame):
    """Display login attempts timeline chart."""
    if df.empty:
        return
    
    # Prepare data for timeline
    timeline_data = df.copy()
    timeline_data['hour'] = timeline_data['timestamp'].dt.floor('H')
    
    # Count attempts by hour and status
    hourly_counts = timeline_data.groupby(['hour', 'status']).size().reset_index(name='count')
    
    # Create line chart
    fig = px.line(
        hourly_counts, 
        x='hour', 
        y='count', 
        color='status',
        title='Login Attempts Over Time',
        labels={'hour': 'Time', 'count': 'Number of Attempts'}
    )
    
    fig.update_layout(
        xaxis_title="Time",
        yaxis_title="Number of Attempts",
        hovermode='x unified'
    )
    
    st.plotly_chart(fig, use_container_width=True)

def display_ip_activity(df: pd.DataFrame):
    """Display IP activity chart."""
    if df.empty:
        return
    
    # Count attempts by IP
    ip_counts = df['ip_address'].value_counts().head(10)
    
    if ip_counts.empty:
        return
    
    # Create bar chart
    fig = px.bar(
        x=ip_counts.index,
        y=ip_counts.values,
        title='Top 10 Most Active IP Addresses',
        labels={'x': 'IP Address', 'y': 'Number of Attempts'}
    )
    
    fig.update_layout(
        xaxis_title="IP Address",
        yaxis_title="Number of Attempts"
    )
    
    st.plotly_chart(fig, use_container_width=True)

def display_recent_events(df: pd.DataFrame):
    """Display recent events table."""
    if df.empty:
        return
    
    # Show recent events
    recent_events = df.tail(20).copy()
    recent_events['timestamp'] = recent_events['timestamp'].dt.strftime('%Y-%m-%d %H:%M:%S')
    
    # Select columns to display
    display_columns = ['timestamp', 'ip_address', 'status', 'message']
    recent_events_display = recent_events[display_columns]
    
    st.subheader("Recent Events")
    st.dataframe(recent_events_display, use_container_width=True)

def display_alerts(alerts: list):
    """Display security alerts."""
    if not alerts:
        st.info("No security alerts detected.")
        return
    
    st.subheader("Security Alerts")
    
    # Group alerts by severity
    high_alerts = [a for a in alerts if a.get('severity') == 'high']
    medium_alerts = [a for a in alerts if a.get('severity') == 'medium']
    low_alerts = [a for a in alerts if a.get('severity') == 'low']
    
    # Display high severity alerts
    if high_alerts:
        st.markdown("### 🔴 High Severity Alerts")
        for alert in high_alerts[:5]:  # Show first 5
            with st.expander(f"🚨 {alert.get('alert_type', 'Unknown')} - {alert.get('ip_address', 'Unknown IP')}"):
                col1, col2 = st.columns(2)
                
                with col1:
                    st.write(f"**Timestamp:** {alert.get('timestamp', 'Unknown')}")
                    st.write(f"**IP Address:** {alert.get('ip_address', 'Unknown')}")
                    st.write(f"**Severity:** {alert.get('severity', 'Unknown')}")
                    st.write(f"**Count:** {alert.get('count', 'N/A')}")
                
                with col2:
                    st.write(f"**Description:** {alert.get('description', 'No description')}")
                    if 'affected_users' in alert and alert['affected_users']:
                        users = [str(u) for u in alert['affected_users'] if pd.notna(u)]
                        if users:
                            st.write(f"**Affected Users:** {', '.join(users)}")

                
                # AI Recommendation
                display_ai_recommendation(alert)
    
    # Display medium severity alerts
    if medium_alerts:
        st.markdown("### 🟡 Medium Severity Alerts")
        for alert in medium_alerts[:3]:  # Show first 3
            with st.expander(f"⚠️ {alert.get('alert_type', 'Unknown')} - {alert.get('ip_address', 'Unknown IP')}"):
                st.write(f"**Timestamp:** {alert.get('timestamp', 'Unknown')}")
                st.write(f"**IP Address:** {alert.get('ip_address', 'Unknown')}")
                st.write(f"**Description:** {alert.get('description', 'No description')}")
                
                # AI Recommendation
                display_ai_recommendation(alert)
    
    # Display low severity alerts
    if low_alerts:
        st.markdown("### 🟢 Low Severity Alerts")
        for alert in low_alerts[:2]:  # Show first 2
            with st.expander(f"ℹ️ {alert.get('alert_type', 'Unknown')} - {alert.get('ip_address', 'Unknown IP')}"):
                st.write(f"**Timestamp:** {alert.get('timestamp', 'Unknown')}")
                st.write(f"**IP Address:** {alert.get('ip_address', 'Unknown')}")
                st.write(f"**Description:** {alert.get('description', 'No description')}")

def display_search_filter(df: pd.DataFrame):
    """Display search and filter functionality."""
    st.subheader("Search & Filter Logs")
    
    col1, col2 = st.columns(2)
    
    with col1:
        # Status filter
        status_options = ['All'] + df['status'].unique().tolist()
        selected_status = st.selectbox("Filter by Status", status_options)
        
        # IP filter
        ip_options = ['All'] + df['ip_address'].dropna().unique().tolist()
        selected_ip = st.selectbox("Filter by IP Address", ip_options)
    
    with col2:
        # Search term
        search_term = st.text_input("Search in Messages", placeholder="e.g., 'failed password', 'invalid user'")
        
        # Time range
        if not df.empty:
            min_time = df['timestamp'].min()
            max_time = df['timestamp'].max()
            
            # Convert pandas timestamps to datetime for slider compatibility
            min_dt = min_time.to_pydatetime() if hasattr(min_time, 'to_pydatetime') else min_time
            max_dt = max_time.to_pydatetime() if hasattr(max_time, 'to_pydatetime') else max_time
            
            # Use datetime slider with proper formatting
            time_range = st.slider(
                "Time Range",
                min_value=min_dt,
                max_value=max_dt,
                value=(min_dt, max_dt),
                format="YYYY-MM-DD HH:mm"
            )
    
    # Apply filters
    filtered_df = df.copy()
    
    if selected_status != 'All':
        filtered_df = filtered_df[filtered_df['status'] == selected_status]
    
    if selected_ip != 'All':
        filtered_df = filtered_df[filtered_df['ip_address'] == selected_ip]
    
    if search_term:
        filtered_df = filtered_df[filtered_df['message'].str.contains(search_term, case=False, na=False)]
    
    if not df.empty:
        filtered_df = filtered_df[
            (filtered_df['timestamp'] >= time_range[0]) &
            (filtered_df['timestamp'] <= time_range[1])
        ]
    
    # Display filtered results
    if not filtered_df.empty:
        st.write(f"Found {len(filtered_df)} matching entries:")
        
        # Show filtered data
        display_columns = ['timestamp', 'ip_address', 'status', 'message']
        filtered_display = filtered_df[display_columns].copy()
        filtered_display['timestamp'] = filtered_display['timestamp'].dt.strftime('%Y-%m-%d %H:%M:%S')
        
        st.dataframe(filtered_display, use_container_width=True)
    else:
        st.info("No entries match the selected filters.")

def display_ai_recommendation(alert: Dict):
    """Display AI recommendation for an alert with ban IP functionality."""
    ip_address = alert.get('ip_address', 'unknown')
    alert_type = alert.get('alert_type', 'unknown')
    timestamp = str(alert.get('timestamp', 'unknown'))
    is_banned = ip_address in st.session_state.banned_ips
    
    # Create unique key for this alert using hash of all alert data
    alert_data_str = f"{alert_type}_{ip_address}_{timestamp}_{alert.get('severity', 'unknown')}_{alert.get('count', '0')}"
    unique_key = str(hash(alert_data_str))[-10:]  # Use last 10 chars of hash
    
    # Get AI recommendation
    recommendation_data = st.session_state.ai_helper.generate_recommendation(alert)
    recommendation = recommendation_data.get('recommendation', 'No recommendation available')
    source = recommendation_data.get('source', 'unknown')
    
    # Create recommendation card
    if source == 'gemini':
        card_color = "#e8f5e8"  # Green for AI
        icon = "🤖"
        source_text = "AI Powered"
    else:
        card_color = "#fff3e0"  # Orange for fallback
        icon = "🔧"
        source_text = "Fallback"
    
    st.markdown(f"""
    <div style="background-color: {card_color}; padding: 1rem; border-radius: 0.5rem; margin: 0.5rem 0; border-left: 4px solid #4caf50;">
        <h4 style="margin: 0 0 0.5rem 0; color: #2e7d32;">{icon} AI Recommendation ({source_text})</h4>
        <p style="margin: 0; color: #1b5e20;">{recommendation}</p>
    </div>
    """, unsafe_allow_html=True)
    
    # Ban IP button for high severity alerts
    if alert.get('severity') == 'high' and ip_address != 'unknown':
        col1, col2 = st.columns([3, 1])
        
        with col1:
            if is_banned:
                st.success(f"✅ IP {ip_address} is banned")
            else:
                st.info(f"IP {ip_address} is not banned")
        
        with col2:
            if not is_banned:
                if st.button(f"🚫 Ban IP", key=f"ban_{unique_key}", help="Simulate banning this IP"):
                    st.session_state.banned_ips.add(ip_address)
                    st.success(f"IP {ip_address} has been banned!")
                    st.rerun()
            else:
                if st.button(f"✅ Unban IP", key=f"unban_{unique_key}", help="Remove IP from ban list"):
                    st.session_state.banned_ips.discard(ip_address)
                    st.info(f"IP {ip_address} has been unbanned!")
                    st.rerun()

def display_ai_security_assistant(df: pd.DataFrame, alerts: List[Dict]):
    """Display AI Security Assistant section."""
    st.markdown("---")
    st.markdown("## 🤖 AI Security Assistant")
    
    # Get AI insights
    if st.session_state.ai_insights is None or st.button("🔄 Refresh AI Analysis"):
        with st.spinner("Analyzing security data with AI..."):
            st.session_state.ai_insights = st.session_state.ai_helper.get_security_insights(df, alerts)
    
    insights = st.session_state.ai_insights
    
    if insights:
        # Risk Score Card
        risk_score = insights.get('risk_score', 0)
        risk_level = insights.get('risk_level', 'unknown')
        source = insights.get('source', 'unknown')
        
        # Color coding for risk level
        risk_colors = {
            'critical': '#f44336',
            'high': '#ff9800', 
            'medium': '#ffc107',
            'low': '#4caf50',
            'minimal': '#8bc34a'
        }
        
        risk_color = risk_colors.get(risk_level, '#9e9e9e')
        
        col1, col2, col3 = st.columns(3)
        
        with col1:
            st.markdown(f"""
            <div style="background-color: #f5f5f5; padding: 1rem; border-radius: 0.5rem; text-align: center; border-left: 4px solid {risk_color};">
                <h3 style="margin: 0; color: {risk_color};">{risk_score}/100</h3>
                <p style="margin: 0; color: #666;">Risk Score</p>
                <small style="color: #888;">{risk_level.title()} Risk</small>
            </div>
            """, unsafe_allow_html=True)
        
        with col2:
            st.markdown(f"""
            <div style="background-color: #f5f5f5; padding: 1rem; border-radius: 0.5rem; text-align: center; border-left: 4px solid #2196f3;">
                <h3 style="margin: 0; color: #2196f3;">{insights.get('unique_ips', 0)}</h3>
                <p style="margin: 0; color: #666;">Unique IPs</p>
                <small style="color: #888;">Monitored</small>
            </div>
            """, unsafe_allow_html=True)
        
        with col3:
            st.markdown(f"""
            <div style="background-color: #f5f5f5; padding: 1rem; border-radius: 0.5rem; text-align: center; border-left: 4px solid #9c27b0;">
                <h3 style="margin: 0; color: #9c27b0;">{len(st.session_state.banned_ips)}</h3>
                <p style="margin: 0; color: #666;">Banned IPs</p>
                <small style="color: #888;">Active Blocks</small>
            </div>
            """, unsafe_allow_html=True)
        
        # AI Insights
        ai_insights = insights.get('insights', [])
        if ai_insights:
            st.markdown("### 🔍 AI Security Insights")
            for insight in ai_insights:
                st.markdown(f"• {insight}")
        
        # Banned IPs List
        if st.session_state.banned_ips:
            st.markdown("### 🚫 Currently Banned IPs")
            banned_list = list(st.session_state.banned_ips)
            for ip in banned_list:
                col1, col2 = st.columns([3, 1])
                with col1:
                    st.code(ip)
                with col2:
                    if st.button("Unban", key=f"unban_list_{ip}"):
                        st.session_state.banned_ips.discard(ip)
                        st.rerun()
        
        # Generate Incident Report
        if st.button("📄 Generate AI Incident Report"):
            with st.spinner("Generating incident report..."):
                report = st.session_state.ai_helper.generate_incident_report(alerts)
                st.markdown("### 📋 AI-Generated Incident Report")
                st.markdown(report)

def main():
    """Main application function."""
    # Header
    st.markdown('<h1 class="main-header">🔒 VibeSec AI Log Assistant</h1>', unsafe_allow_html=True)
    st.markdown("---")
    
    # Sidebar
    st.sidebar.title("Configuration")
    
    # File upload/selection
    st.sidebar.subheader("Log File")
    
    # Check if sample log exists
    sample_log_path = "sample_logs/auth.log"
    if os.path.exists(sample_log_path):
        if st.sidebar.button("Load Sample Log"):
            with st.spinner("Loading sample logs..."):
                df = load_logs(sample_log_path)
                alerts = run_detection(df)
                
                st.session_state.logs_df = df
                st.session_state.alerts = alerts
                st.session_state.logs_loaded = True
                
                st.sidebar.success(f"Loaded {len(df)} log entries")
    
    # File upload
    uploaded_file = st.sidebar.file_uploader(
        "Upload Log File",
        type=['log', 'txt', 'json'],
        help="Upload auth.log or JSON log file"
    )
    
    if uploaded_file is not None:
        with st.spinner("Processing uploaded file..."):
            # Save uploaded file temporarily
            temp_path = f"temp_{uploaded_file.name}"
            with open(temp_path, "wb") as f:
                f.write(uploaded_file.getbuffer())
            
            # Load and process
            df = load_logs(temp_path)
            alerts = run_detection(df)
            
            st.session_state.logs_df = df
            st.session_state.alerts = alerts
            st.session_state.logs_loaded = True
            
            # Clean up temp file
            os.remove(temp_path)
            
            st.sidebar.success(f"Loaded {len(df)} log entries")
    
    # Refresh button
    if st.sidebar.button("Refresh Analysis"):
        if st.session_state.logs_loaded and not st.session_state.logs_df.empty:
            with st.spinner("Refreshing analysis..."):
                alerts = run_detection(st.session_state.logs_df)
                st.session_state.alerts = alerts
                st.sidebar.success("Analysis refreshed")
    
    # Main content
    if st.session_state.logs_loaded and not st.session_state.logs_df.empty:
        df = st.session_state.logs_df
        alerts = st.session_state.alerts
        
        # Display metrics
        display_metrics(df, alerts)
        
        st.markdown("---")
        
        # Charts section
        col1, col2 = st.columns(2)
        
        with col1:
            display_login_timeline(df)
        
        with col2:
            display_ip_activity(df)
        
        st.markdown("---")
        
        # Alerts section
        display_alerts(alerts)
        
        st.markdown("---")
        
        # Recent events
        display_recent_events(df)
        
        st.markdown("---")
        
        # Search and filter
        display_search_filter(df)
        
        # AI Security Assistant section
        display_ai_security_assistant(df, alerts)
    
    else:
        # Welcome screen
        st.markdown("""
        ## Welcome to VibeSec AI Log Assistant 🔒
        
        This is a lightweight prototype of a DevSecOps AI Assistant for security log monitoring and analysis.
        
        ### Features:
        - **Log Ingestion**: Read from auth.log or JSON log files
        - **Rule-based Detection**: Detect brute force attacks, invalid users, etc.
        - **Anomaly Detection**: Use Isolation Forest to flag unusual patterns
        - **Automated Alerting**: Generate alerts with severity levels
        - **AI Recommendations**: Placeholder for future Gemini integration
        - **Interactive Dashboard**: Real-time monitoring and analysis
        
        ### Getting Started:
        1. **Load Sample Data**: Click "Load Sample Log" in the sidebar to test with sample data
        2. **Upload Your Logs**: Use the file uploader to analyze your own log files
        3. **Explore**: Use the search and filter features to investigate security events
        
        ### Sample Data:
        The sample log contains various security events including:
        - Successful and failed login attempts
        - Brute force attacks from multiple IPs
        - Invalid user enumeration attempts
        - Suspicious activity patterns
        
        Start by loading the sample log to see the system in action!
        """)
        
        # Show sample log preview
        if os.path.exists(sample_log_path):
            st.subheader("Sample Log Preview")
            with open(sample_log_path, 'r') as f:
                sample_lines = f.readlines()[:10]  # Show first 10 lines
            
            sample_text = ''.join(sample_lines)
            st.code(sample_text, language='text')

if __name__ == "__main__":
    main()
