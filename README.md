link-https://sage-fudge-807445.netlify.app/
# 🚀 Zero-Gravity Zero-Trust Threat Dashboard

**A 3D threat intelligence dashboard where suspicious network nodes repel each other and clean nodes cluster, simulating "anti-gravity" for security analysis.**

![Demo](https://via.placeholder.com/800x400?text=3D+Force+Graph+in+Action)

## ✨ Features
- Real-time 3D force-directed graph (Three.js)
- Threats (high threat score) → strong negative charge → repel each other & fly away from trusted zones
- Clean nodes → positive charge → cluster together
- Integrates with **AbuseIPDB** & **VirusTotal** APIs (or mock data for demo)
- Displays failed logins, anomaly flags on hover
- Zero-trust visual metaphor: never trust, always verify

## 🛠 Tech Stack
- **Backend**: Python Flask, requests, Flask-CORS
- **Frontend**: Three.js + 3d-force-graph library
- **APIs**: AbuseIPDB, VirusTotal (optional)
- **Deployment**: GitHub, Vercel/Heroku (optional)

## 📦 Setup

### 1. Clone & Install
```bash
git clone https://github.com/yourusername/zero-gravity-dashboard.git
cd zero-gravity-dashboard/backend
pip install -r requirements.txt
