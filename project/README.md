🛡️ AI-Powered Zero-Day Threat Detection Platform

📖 Overview

This project is a full-stack, real-time cybersecurity SIEM (Security Information and Event Management) platform. It uses Machine Learning to detect Zero-Day network anomalies that bypass traditional signature-based firewalls, provides Explainable AI (XAI) diagnostics, and alerts administrators in real-time.

✨ Key Features

Unsupervised Machine Learning: Utilizes an Isolation Forest algorithm to establish network baselines and detect zero-day anomalies without needing labeled attack data.

Explainable AI (XAI): Dynamically generates human-readable diagnostics explaining why a packet was flagged (e.g., unusual payload size, anomalous port activity).

Real-Time Data Pipeline: Continuous live-network scanning simulation with instant HTTP POST transmission to a backend server.

Live Analytics Dashboard: A Streamlit-based web UI displaying threat feeds, risk score timelines, and top-level security metrics.

Automated Push Notifications: Integrates with the Telegram API to send instant push notifications to mobile devices when risk scores exceed critical thresholds.

🛠️ Technology Stack

Artificial Intelligence: Python, Scikit-Learn, Pandas, NumPy

Backend API: FastAPI, Uvicorn, Pydantic

Database: MongoDB, PyMongo

Frontend UI: Streamlit

Integrations: Telegram Bot API

⚙️ How to Run the Platform

This system operates on a decoupled microservice architecture. You will need three terminal windows to run the full pipeline.

1. Start the Backend API (Terminal 1)

cd backend_api
python main.py


2. Launch the Dashboard (Terminal 2)

cd frontend_ui
streamlit run app.py


3. Initialize the AI Scanner (Terminal 3)

cd ai_engine
python detector.py


🧠 Risk Scoring Mathematics

The system transforms raw AI anomaly decision scores into a normalized 0-100% risk probability utilizing a Sigmoid Activation Function: Risk = 100 / (1 + exp(10 * raw_score)). This provides high-fidelity differentiation between safe traffic, suspicious behavior, and critical exploits.