# Cyber-AI: Evolving Network Attack Pattern Learning & Proactive Threat Neutralization System

Cyber-AI is an intelligent cyber defense platform powered by a two-agent AI architecture. Instead of relying on static, outdated signatures, this system continuously learns from network traffic, predicts future attack patterns, and automatically neutralizes threats before they affect your network.

## 🚀 Key Features

*   **Sentinel Bot (Learning & Prediction):** Analyzes network flows to learn attack behaviors ("Threat DNA") and predicts the probability and evolution of future attacks.
*   **Guardian Bot (Autonomous Defense):** Automatically evaluates the threat severity score and executes the appropriate countermeasure (Block, Alert, Monitor).
*   **Continuous Online Learning:** Retrains its model in real-time as new network flows are ingested, eliminating the need for manual rule updates.
*   **Attack Evolution Prediction:** Predicts how current anomalous behavior will escalate (e.g., forecasting a DDoS attack from early port scanning behavior).
*   **Real-Time Dashboard:** Monitor active threats, live packet captures, threat severity gauges, and automated defense actions.

## 🧠 How It Works

1.  **Packet Capture & Feature Extraction:** Sniffs network traffic and extracts key metrics (duration, packet count, bytes, etc.).
2.  **Predict & Score:** The Sentinel bot classifies the flow and assigns a confidence probability.
3.  **Automated Response:** If the threat score exceeds safety thresholds, the Guardian bot autonomously blocks the malicious IP.
4.  **Feedback Loop:** Data is continuously fed back into the `network_dataset.csv` database to adapt the model to new threat variants.

## 🛠️ Technology Stack

*   **Backend & Dashboard:** Python, Flask, Flask-SocketIO
*   **Machine Learning:** Scikit-Learn, River (Online Learning)
*   **Packet Capture:** Scapy, PyShark
*   **Database:** SQLite, CSV-based continuous datasets

## ⚙️ Setup & Installation

1.  Clone this repository.
2.  Install the required dependencies:
    ```bash
    pip install -r requirements.txt
    ```
3.  *(Windows Users Only)* Install **Npcap** (ensure you check "Install Npcap in WinPcap API-compatible Mode") to enable live packet capture.
4.  Run the application:
    ```bash
    python app.py
    ```
5.  Access the live dashboard at `http://127.0.0.1:5000`

---
*This project introduces adaptive AI and multi-agent collaboration to move beyond traditional Reactive Intrusion Detection into the realm of Proactive Cyber Defense.*
