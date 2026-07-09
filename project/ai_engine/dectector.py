# ai_engine/detector.py
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
import joblib
import requests
import time
import os
import math

BACKEND_URL = "http://127.0.0.1:5000/api/alerts"
MODEL_FILE = "zero_day_model.pkl"

# Features matching modern Network Intrusion Datasets (CICIDS2017 style)
FEATURE_COLUMNS = ['dest_port', 'flow_duration', 'total_fwd_packets', 'bwd_packet_len_mean']

def train_and_save_model():
    print("📋 Step 1: Generating standard baseline network logs (Simulating normal data)...")
    
    # Simulating 500 records of safe, standard web traffic (HTTP/HTTPS ports 80/443, low duration, low packet volume)
    normal_records = []
    for _ in range(500):
        dest_port = np.random.choice([80, 443])
        flow_duration = np.random.normal(5000, 1000) # 5ms average connection
        total_fwd_packets = np.random.randint(2, 10)
        bwd_packet_len_mean = np.random.normal(150, 30) # ~150 bytes average packet size
        normal_records.append([dest_port, flow_duration, total_fwd_packets, bwd_packet_len_mean])
        
    df_train = pd.DataFrame(normal_records, columns=FEATURE_COLUMNS)
    
    print("🧠 Step 2: Training the Isolation Forest model...")
    model = IsolationForest(contamination=0.01, random_state=42)
    model.fit(df_train)
    
    # Save the trained model to disk
    joblib.dump(model, MODEL_FILE)
    print(f"💾 Success: Model permanently saved to disk as '{MODEL_FILE}'.\n")
    return model

def live_network_scanner(model):
    print("📡 Step 3: Initializing Live Network Scanner loop... Press CTRL+C to stop.")
    
    # Normal IPs to simulate traffic from
    target_ips = ["10.0.0.4", "10.0.0.5", "10.0.0.12"]
    
    counter = 0
    while True:
        counter += 1
        time.sleep(2) # Scan every 2 seconds
        
        # 90% of the time, generate safe traffic. 10% of the time, execute a Zero-Day attack
        is_attack = np.random.rand() < 0.15
        
        if is_attack:
            # Zero-Day Threat: Targeted attack on an unusual database port (e.g., 27017 or 3306), 
            # massive flow duration, and gigantic packet payload sizing
            source_ip = "185.220.101.5"  # Simulated malicious external node
            dest_port = 3306 
            flow_duration = 950000.0  # Exceptionally long session
            total_fwd_packets = 450
            bwd_packet_len_mean = 8500.0 # Buffer overflow/data exfiltration size
            threat_name = "Zero-Day Data Exfiltration Exploit"
        else:
            # Clean safe traffic
            source_ip = f"192.168.1.{np.random.randint(10, 250)}"
            dest_port = np.random.choice([80, 443])
            flow_duration = float(np.random.normal(5000, 1000))
            total_fwd_packets = int(np.random.randint(2, 10))
            bwd_packet_len_mean = float(np.random.normal(150, 30))
            threat_name = "Normal"

        # Package data for prediction
        current_packet = pd.DataFrame([[dest_port, flow_duration, total_fwd_packets, bwd_packet_len_mean]], columns=FEATURE_COLUMNS)
        
        # Predict anomaly using our saved brain
        prediction = model.predict(current_packet)[0]
        decision_score = model.decision_function(current_packet)[0]
        
        # --- NEW MATH: The Sigmoid Transformation ---
        # This forces the raw score into a perfect 0 to 100% curve.
        # The '10' is the steepness of the curve.
        risk_score = int(100 / (1 + math.exp(10 * decision_score)))
        
        if prediction == -1:
            decision_score = model.decision_function(current_packet)[0]
            risk_score = max(0, min(100, int((1 - (decision_score + 0.5)) * 100)))
            
            # --- NEW: Explainable AI Logic ---
            # The AI looks at the raw numbers and generates a human-readable reason
            reason = f"Anomalous traffic on Port {dest_port}. "
            if bwd_packet_len_mean > 500:
                reason += f"Highly unusual packet size detected ({int(bwd_packet_len_mean)} bytes). "
            if flow_duration > 10000:
                reason += f"Connection duration abnormal. Possible data exfiltration."
            
            print(f"⚠️ [EVENT #{counter}] 🚨 DETECTED ANOMALY from {source_ip}! Risk: {risk_score}%")
            
            # Add the explanation to the payload sent to the backend
            alert_payload = {
                "source_ip": source_ip,
                "destination_ip": np.random.choice(target_ips),
                "packet_size": int(bwd_packet_len_mean),
                "risk_score": risk_score,
                "threat_type": threat_name,
                "explanation": reason  # <-- NEW FIELD
            }
            try:
                requests.post(BACKEND_URL, json=alert_payload)
            except Exception:
                print("❌ Failed to push alert. Is FastAPI server offline?")

if __name__ == "__main__":
    # Check if a model file already exists; if not, train a new one
    if not os.path.exists(MODEL_FILE):
        ai_model = train_and_save_model()
    else:
        print(f"🧠 Existing brain detected! Loading model from '{MODEL_FILE}' instantly...")
        ai_model = joblib.load(MODEL_FILE)
        
    live_network_scanner(ai_model)