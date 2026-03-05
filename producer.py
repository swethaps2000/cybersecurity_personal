import requests
import redis
import hashlib
from kafka import KafkaProducer
import json
import time
import os
from dotenv import load_dotenv

# 1. Setup
load_dotenv() # Load variables from .env
ABUSE_API_KEY = os.getenv("ABUSEIPDB_API_KEY")
OTX_API_KEY = os.getenv("OTX_API_KEY")

# Initialize Redis client
redis_client = redis.Redis(host='localhost', port=6379, decode_responses=True)

producer = KafkaProducer(
    bootstrap_servers='localhost:9092',
    value_serializer=lambda v: json.dumps(v).encode('utf-8')
)

# Current sleep interval (in seconds)
current_interval = 30 

def get_abuseipdb_reports():
    """Fetches recently reported malicious IPs from AbuseIPDB with caching."""
    cache_key = "cache:abuseipdb:results"
    
    # Check if we have a fresh cache (1 hour)
    cached_data = redis_client.get(cache_key)
    if cached_data:
        print("Using cached results for AbuseIPDB.")
        return json.loads(cached_data)

    if not ABUSE_API_KEY:
        return []

    url = 'https://api.abuseipdb.com/api/v2/blacklist'
    headers = {'Accept': 'application/json', 'Key': ABUSE_API_KEY}
    
    try:
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 200:
            data = response.json().get('data', [])
            # Cache the successful response for 1 hour
            redis_client.setex(cache_key, 3600, json.dumps(data))
            return data
        elif response.status_code == 429:
            print(f"AbuseIPDB Rate Limited (429).")
            return "RATE_LIMITED"
        else:
            print(f"AbuseIPDB API Note: {response.status_code}.")
    except Exception as e:
        print(f"AbuseIPDB Connection Error: {e}.")
    
    return []

def get_otx_reports():
    """Fetches threat pulses from AlienVault OTX."""
    if not OTX_API_KEY or "YOUR_OTX" in OTX_API_KEY:
        return []

    cache_key = "cache:otx:results"
    cached_data = redis_client.get(cache_key)
    if cached_data:
        print("Using cached results for AlienVault OTX.")
        return json.loads(cached_data)

    # Fetch subscribed pulses (active threats)
    url = 'https://otx.alienvault.com/api/v1/pulses/subscribed'
    headers = {'X-OTX-API-KEY': OTX_API_KEY}
    
    try:
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 200:
            pulses = response.json().get('results', [])
            # Format OTX pulses to match our internal threat structure
            threats = []
            for pulse in pulses[:5]: # Take top 5 pulses
                for indicator in pulse.get('indicators', []):
                    if indicator.get('type') == 'IPv4':
                        threats.append({
                            'ipAddress': indicator['indicator'],
                            'abuseConfidenceScore': 100, # OTX pulses are high confidence
                            'description': pulse.get('name')
                        })
                        if len(threats) >= 10: break
                if len(threats) >= 10: break
            
            redis_client.setex(cache_key, 3600, json.dumps(threats))
            return threats
        elif response.status_code == 429:
            print("OTX Rate Limited.")
            return "RATE_LIMITED"
    except Exception as e:
        print(f"OTX Connection Error: {e}")
    
    return []

# 2. Main Loop
while True:
    print(f"--- Fetching threat data (Interval: {current_interval}s) ---")
    
    # Try AbuseIPDB
    reports = get_abuseipdb_reports()
    
    # Fallover Logic
    if reports == "RATE_LIMITED":
        print("AbuseIPDB is limited. Failing over to AlienVault OTX...")
        reports = get_otx_reports()
        # Double the interval if everything is failing
        if reports == "RATE_LIMITED" or not reports:
            current_interval = min(current_interval * 2, 3600) # Cap at 1 hour
        # Reset interval if primary is working
        current_interval = 30

    # Fallback to simulation data if both real sources fail
    if not reports or reports == "RATE_LIMITED":
        print("All real sources failed/limited. Using fallback simulation data.")
        reports = [
            {"ipAddress": "185.220.101.10", "abuseConfidenceScore": 100},
            {"ipAddress": "45.147.230.15", "abuseConfidenceScore": 95},
            {"ipAddress": "103.145.254.102", "abuseConfidenceScore": 88},
            {"ipAddress": "193.188.22.115", "abuseConfidenceScore": 75}
        ]
    
    attack_types = ["brute_force", "port_scan", "web_exploit", "malware_distribution"]
    
    for i, item in enumerate(reports[:10]):
        confidence = item['abuseConfidenceScore'] / 100.0
        attack_category = attack_types[i % len(attack_types)]
        threat = {
            "source" : "multi-feed",
            "type" : "ip",
            "value" : item['ipAddress'],
            "attack_category": attack_category,
            "confidence" : confidence,
            "severity" : "high" if confidence > 0.5 else "medium",
            "timestamp" : time.time(),
            "iocs" : [item['ipAddress']],
            "ttps": [],
            "cves": []
        }
        
        if threat["confidence"] > 0.5:
            fingerprint_string = f"{threat['source']}:{threat['type']}:{threat['value']}"
            fingerprint = hashlib.sha256(fingerprint_string.encode()).hexdigest()
            redis_key = f"threat:{fingerprint}"
            
            if redis_client.exists(redis_key):
                # print(f"Duplicate threat ignored: {threat['value']}")
                pass
            else:
                redis_client.setex(redis_key, 86400, "1")
                producer.send("intel.normalized", threat)
                print(f"Normalized Threat Sent: {threat['value']} ({threat['confidence']})")
    
    time.sleep(current_interval)
