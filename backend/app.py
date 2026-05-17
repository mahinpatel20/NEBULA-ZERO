from flask import Flask, jsonify, request
from flask_cors import CORS
import requests
import os
import random
import time
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
CORS(app)
ABUSEIPDB_KEY  = "90d329eeb0ba83d5c11e0eabe236559ac06ac1ebee9b273b58ae0254099205d9248feb6b0fa5b071"
VIRUSTOTAL_KEY = "c2bfca5bfb336effabe8ae642f44cbba0dd46de1258ac5bd48cfaa4f3c35967a"

def generate_mock_nodes(count=30):
    node_types = ["server", "client", "gateway", "unknown"]
    threat_weights = ["clean"] * 6 + ["suspicious"] * 3 + ["malicious"] * 1
    countries = ["US", "CN", "RU", "IN", "DE", "BR", "NG", "FR", "JP", "KR"]
    nodes = []
    for i in range(count):
        threat = random.choice(threat_weights)
        nodes.append({
            "id": f"node_{i}",
            "ip": f"{random.randint(1,255)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(0,255)}",
            "type": random.choice(node_types),
            "threat": threat,
            "score": (
                random.randint(70, 100) if threat == "malicious"
                else random.randint(30, 69) if threat == "suspicious"
                else random.randint(0, 25)
            ),
            "failed_logins": random.randint(50, 500) if threat != "clean" else random.randint(0, 5),
            "traffic_mb": round(random.uniform(0.1, 500.0), 2),
            "country": random.choice(countries),
            "timestamp": time.time() - random.randint(0, 3600)
        })
    return nodes

def generate_mock_links(nodes):
    links = []
    ids = [n["id"] for n in nodes]
    for _ in range(45):
        src = random.choice(ids)
        tgt = random.choice(ids)
        if src != tgt:
            links.append({
                "source": src,
                "target": tgt,
                "packets": random.randint(1, 9999),
                "anomaly": random.random() < 0.18
            })
    return links

def check_abuseipdb(ip: str):
    if not ABUSEIPDB_KEY:
        return None
    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=5
        )
        data = resp.json().get("data", {})
        return {
            "score": data.get("abuseConfidenceScore", 0),
            "country": data.get("countryCode", "??"),
            "totalReports": data.get("totalReports", 0),
            "isTor": data.get("isTor", False),
            "isPublic": data.get("isPublic", True)
        }
    except Exception as e:
        print(f"AbuseIPDB error: {e}")
        return None

def check_virustotal(ip: str):
    if not VIRUSTOTAL_KEY:
        return None
    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers={"x-apikey": VIRUSTOTAL_KEY},
            timeout=5
        )
        attrs = resp.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        return {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "reputation": attrs.get("reputation", 0),
            "country": attrs.get("country", "??")
        }
    except Exception as e:
        print(f"VirusTotal error: {e}")
        return None

@app.route("/api/graph")
def get_graph():
    nodes = generate_mock_nodes()
    links = generate_mock_links(nodes)
    return jsonify({"nodes": nodes, "links": links})

@app.route("/api/check-ip", methods=["POST"])
def check_ip():
    ip = request.json.get("ip", "").strip()
    if not ip:
        return jsonify({"error": "No IP provided"}), 400
    abuse = check_abuseipdb(ip)
    vt = check_virustotal(ip)
    if abuse or vt:
        return jsonify({"abuseipdb": abuse, "virustotal": vt})
    return jsonify({
        "abuseipdb": {
            "score": random.randint(0, 100),
            "country": "??",
            "totalReports": random.randint(0, 50)
        },
        "virustotal": None
    })

@app.route("/api/stats")
def get_stats():
    return jsonify({
        "total_threats": random.randint(10, 80),
        "blocked_ips": random.randint(5, 300),
        "failed_logins_24h": random.randint(100, 5000),
        "anomalies_detected": random.randint(1, 30),
        "network_health": random.randint(55, 99)
    })

@app.route("/api/health")
def health_check():
    return jsonify({"status": "ok", "timestamp": time.time()})

if __name__ == "__main__":
    app.run(debug=True, port=5000)