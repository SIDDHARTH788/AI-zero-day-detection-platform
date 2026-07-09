# backend_api/main.py
from fastapi import FastAPI
from pydantic import BaseModel
from pymongo import MongoClient
import os
from dotenv import load_dotenv
import uvicorn
from datetime import datetime
import requests # <-- NEW IMPORT

load_dotenv()

app = FastAPI(title="Zero-Day Detection API")

MONGO_URI = os.getenv("MONGO_URI")
# --- NEW: Load Telegram Secrets ---
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")

client = MongoClient(MONGO_URI)
db = client["zeroday_db"]
alerts_collection = db["alerts"]

class ThreatAlert(BaseModel):
    source_ip: str
    destination_ip: str
    packet_size: int
    risk_score: int
    threat_type: str
    explanation: str = "No explanation provided"
    timestamp: str = None

@app.get("/api/health")
def health_check():
    return {"status": "healthy", "message": "Python Security Command Center is active."}

# --- NEW: Telegram Notification Logic ---
def send_telegram_alert(alert_data: dict):
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        print("⚠️ Telegram credentials missing. Skipping push notification.")
        return

    # Format a clean, highly readable message using Markdown
    message = (
        f"🚨 *CRITICAL THREAT DETECTED* 🚨\n\n"
        f"🔴 *Risk Score:* {alert_data['risk_score']}%\n"
        f"🎯 *Target IP:* {alert_data['destination_ip']}\n"
        f"🕵️ *Attacker IP:* {alert_data['source_ip']}\n\n"
        f"🧠 *AI Diagnostics:*\n{alert_data['explanation']}"
    )

    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    payload = {
        "chat_id": TELEGRAM_CHAT_ID,
        "text": message,
        "parse_mode": "Markdown"
    }
    
    # Send the request silently in the background
    try:
        requests.post(url, json=payload)
    except Exception as e:
        print(f"Failed to send Telegram alert: {e}")

@app.post("/api/alerts")
def save_alert(alert: ThreatAlert):
    if not alert.timestamp:
        alert.timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    alert_dict = alert.dict()
    
    try:
        alerts_collection.insert_one(alert_dict)
        alert_dict.pop("_id", None) 
        
        # --- NEW: Trigger Push Notification for High-Risk Events ---
        if alert_dict["risk_score"] > 85:
            send_telegram_alert(alert_dict)
            
        return {"status": "success", "message": "Alert saved!", "data": alert_dict}
    except Exception as e:
        return {"status": "error", "message": str(e)}

@app.get("/api/alerts")
def get_alerts():
    alerts = list(alerts_collection.find({}, {"_id": 0}).sort("timestamp", -1))
    return alerts

if __name__ == "__main__":
    uvicorn.run("main:app", host="127.0.0.1", port=5000, reload=True)