import requests
import redis
import hashlib
from kafka import KafkaProducer
import json
import time
import os
from dotenv import load_dotenv
import uuid
from datetime import datetime, timezone
import random


load_dotenv()

ABUSE_API_KEY = os.getenv("ABUSEIPDB_API_KEY")
OTX_API_KEY   = os.getenv("OTX_API_KEY")

redis_client = redis.Redis(
    host=os.getenv("REDIS_HOST", "localhost"),
    port=int(os.getenv("REDIS_PORT", 6379)),
    decode_responses=True,
)
TENANTS = [
    "tenant1",
    "tenant2",
    "tenant3"
]
producer = KafkaProducer(
    bootstrap_servers=os.getenv("KAFKA_BOOTSTRAP", "localhost:9092"),
    value_serializer=lambda v: json.dumps(v).encode("utf-8"),
)

current_interval = 30

ATTACK_PORT_MAP = {
    "brute_force":          22,
    "port_scan":            None,
    "web_exploit":          80,
    "malware_distribution": None,
    "c2_callback":          443,
    "credential_stuffing":  443,
}

ATTACK_TYPES = ["brute_force", "port_scan", "web_exploit", "malware_distribution"]

def get_abuseipdb_reports():
    cache_key   = "cache:abuseipdb:results"
    cached_data = redis_client.get(cache_key)
    if cached_data:
        print("Using cached results for AbuseIPDB.")
        return json.loads(cached_data)

    if not ABUSE_API_KEY:
        print("[WARN] ABUSEIPDB_API_KEY not set.")
        return []

    url     = "https://api.abuseipdb.com/api/v2/blacklist"
    headers = {"Accept": "application/json", "Key": ABUSE_API_KEY}

    try:
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 200:
            data = response.json().get("data", [])
            redis_client.setex(cache_key, 3600, json.dumps(data))
            return data
        elif response.status_code == 429:
            print("AbuseIPDB Rate Limited (429).")
            return "RATE_LIMITED"
        else:
            print(f"AbuseIPDB API error: {response.status_code}.")
    except Exception as e:
        print(f"AbuseIPDB Connection Error: {e}.")

    return []

def get_otx_reports():
    if not OTX_API_KEY or "YOUR_OTX" in OTX_API_KEY:
        return []

    cache_key   = "cache:otx:results"
    cached_data = redis_client.get(cache_key)
    if cached_data:
        print("Using cached results for AlienVault OTX.")
        return json.loads(cached_data)

    url     = "https://otx.alienvault.com/api/v1/pulses/subscribed"
    headers = {"X-OTX-API-KEY": OTX_API_KEY}

    try:
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 200:
            pulses  = response.json().get("results", [])
            threats = []
            for pulse in pulses[:5]:
                for indicator in pulse.get("indicators", []):
                    if indicator.get("type") == "IPv4":
                        threats.append({
                            "ipAddress":            indicator["indicator"],
                            "abuseConfidenceScore": 100,
                            "description":          pulse.get("name"),
                        })
                        if len(threats) >= 10:
                            break
                if len(threats) >= 10:
                    break

            redis_client.setex(cache_key, 3600, json.dumps(threats))
            return threats
        elif response.status_code == 429:
            print("OTX Rate Limited.")
            return "RATE_LIMITED"
    except Exception as e:
        print(f"OTX Connection Error: {e}")

    return []


FALLBACK_IPS = [
    {"ipAddress": "185.220.101.10", "abuseConfidenceScore": 100},
    {"ipAddress": "45.147.230.15",  "abuseConfidenceScore": 95},
    {"ipAddress": "103.145.254.102","abuseConfidenceScore": 88},
    {"ipAddress": "193.188.22.115", "abuseConfidenceScore": 75},
]


while True:
    print(f"--- Fetching threat data (Interval: {current_interval}s) ---")

    reports = get_abuseipdb_reports()

    if reports == "RATE_LIMITED":
        print("AbuseIPDB is limited. Failing over to AlienVault OTX...")
        reports = get_otx_reports()
        if reports == "RATE_LIMITED" or not reports:
            current_interval = min(current_interval * 2, 3600)
            print(f"All sources limited. Backing off to {current_interval}s interval.")
        else:
            current_interval = 30

    if not reports or reports == "RATE_LIMITED":
        print("All real sources failed/limited. Using fallback simulation data.")
        reports = FALLBACK_IPS

    for i, item in enumerate(reports[:10]):
        confidence      = item["abuseConfidenceScore"] / 100.0
        attack_category = ATTACK_TYPES[i % len(ATTACK_TYPES)]
        port_hint       = ATTACK_PORT_MAP.get(attack_category)
        tenant_id       = random.choice(TENANTS)

        threat = {
            "id":           str(uuid.uuid4()),
            "tenant_id":    tenant_id,
            "source":       "abuseipdb",
            "ioc_type":     "ip",
            "ioc_value":    item["ipAddress"],
            "confidence":   confidence,
            "severity":     "high" if confidence > 0.5 else "medium",
            "tags":         [attack_category],
            "port":         port_hint,                          # ← new field
            "received_at":  datetime.now(timezone.utc).isoformat(),
        }

        if threat["confidence"] > 0.5:
            fingerprint_string = f"{threat['source']}:{threat['ioc_type']}:{threat['ioc_value']}"
            fingerprint        = hashlib.sha256(fingerprint_string.encode()).hexdigest()
            redis_key          = f"threat:{fingerprint}"

            if redis_client.exists(redis_key):

                continue

            redis_client.setex(redis_key, 86400, "1")
            producer.send("intel.normalized", threat)
            print(f"Normalized Threat Sent: {threat['ioc_value']} ({threat['confidence']}) port={port_hint}")

    time.sleep(current_interval)
