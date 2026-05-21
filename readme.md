# SOC Detector: Next-Gen Real-Time DDoS Detection System

![Dashboard Attack](./image_readme/dashboard_attack.png)

## Overview
**SOC Detector** is a high-performance, professional DDoS detection and mitigation platform. It combines a **1D-CNN (Convolutional Neural Network)** with an **Adaptive Rule Engine** to identify and neutralize network threats in real-time. Built with a monolithic architecture for stability and speed, it provides a comprehensive SOC (Security Operations Center) experience.

## Key Features
- **Real-Time Traffic Visualization**: Dynamic charts showing Flows, Packets per Second (PPS), and Bandwidth (BPS).
- **Hybrid Detection**:
  - **Machine Learning**: 1D-CNN model trained on CICDDoS2019 dataset.
  - **Rule-Based**: Heuristic filtering for high-volume and burst patterns.
- **SOC Monitor**: A specialized vertical feed for real-time alert triage and threat intelligence.
- **Active Mitigation**: Manual and automatic IP blocking using system-level firewall rules via SSH/Local commands.
- **Traffic Logs**: Searchable history of all captured flows with export functionality.
- **Adaptive Configuration**: Dynamic adjustment of detection thresholds and whitelists.

## Tech Stack
- **Backend**: Python 3, Flask, Gevent (for high-concurrency WebSockets).
- **Frontend**: React 18, Vite, TailwindCSS, Recharts, Lucide Icons.
- **AI/ML**: TensorFlow, Pandas, Scikit-learn.
- **Network**: Scapy (Packet Sniffing & Feature Extraction).

## Installation & Setup

### Prerequisites
- Python 3.9+
- Node.js & npm
- Root/Sudo privileges (for packet sniffing)

### Step 1: Clone the Repository
```bash
git clone https://github.com/Yairoo04/ddos_detection_ATM_NC.git
cd CodeDDoS_ATM_NC
```

### Step 2: Virtual Environment & Dependencies
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### Step 3: Frontend Setup
The backend is configured to auto-build the frontend on startup. However, you can manually prepare it:
```bash
npm install
npm run build
```

## Running the Application
To start the entire system (Sniffer + ML Engine + API + Web Server):
```bash
sudo ./venv/bin/python3 app/app.py
```
*Note: Sudo is required to allow Scapy to listen on the network interface.*

Access the dashboard at: `http://localhost:5000`

## Screenshots

### Dashboard (Normal Status)
![Dashboard Normal](./image_readme/dashboard_normal.png)

### SOC Monitor (Attack Active)
![Monitor Attack](./image_readme/monitor_attack.png)

### Advanced Settings
![Settings Interface](./image_readme/setting.png)

### Real-Time Pipeline Logs
![Terminal Analysis](./image_readme/terminal_attack.png)

---
**Developed for Research & Network Security Analysis.**
