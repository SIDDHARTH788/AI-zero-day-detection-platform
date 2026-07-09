# frontend_ui/app.py
import streamlit as st
import requests
import pandas as pd

# 1. Setup the Page UI
st.set_page_config(page_title="Zero-Day Threat Dashboard", layout="wide")
st.title("🛡️ Zero-Day Threat Command Center")
st.markdown("Live security metrics and behavioral anomalies detected by the AI Engine.")

# 2. Fetch Data from the FastAPI Backend
API_URL = "http://127.0.0.1:5000/api/alerts"

try:
    response = requests.get(API_URL)
    alerts_data = response.json()
except Exception as e:
    st.error(f"❌ Could not connect to the Backend API. Is it running? Error: {e}")
    alerts_data = []

# 3. Visualize the Data
if alerts_data:
    # Convert JSON data into a clean Pandas DataFrame (like an Excel table)
    df = pd.DataFrame(alerts_data)
    
    # Calculate top-level management metrics
    total_alerts = len(df)
    avg_risk = df['risk_score'].mean()
    
    # Display big metric blocks
    col1, col2 = st.columns(2)
    col1.metric(label="Total Threats Detected", value=total_alerts)
    col2.metric(label="Average Risk Score", value=f"{avg_risk:.1f}%")
    
    st.divider()
    
    # Display the live data feed table
    # Display the live data feed table
    st.subheader("🔴 Live Threat Feed")
    
    # Reorder columns to make it look like a real security dashboard
    df = df[['timestamp', 'risk_score', 'source_ip', 'threat_type', 'explanation']]
    
    # Use Streamlit's data editor for a beautiful, interactive table
    st.dataframe(
        df.style.map(lambda x: 'background-color: #ff4b4b; color: white' if x > 85 else '', subset=['risk_score']),
        use_container_width=True,
        hide_index=True
    )
    
    # Display a visual chart of risk scores
    st.subheader("📊 Risk Score Timeline")
    st.line_chart(df.set_index('timestamp')['risk_score'])