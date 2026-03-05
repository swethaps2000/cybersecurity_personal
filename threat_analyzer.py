import os
import json
import time
from kafka import KafkaConsumer, KafkaProducer
from ai_engine import profile_attacker, analyze_threat_intel

###############################################################################
# THREAT ANALYZER
# Stage 1: GeoIP, TTP, CVE Enrichment + AI Threat Analysis
###############################################################################

consumer = KafkaConsumer(
    "intel.normalized",
    bootstrap_servers="localhost:9092",
    value_deserializer=lambda m: json.loads(m.decode('utf-8')),
    group_id="threat-analyzer-group",
    auto_offset_reset='earliest'
)

producer = KafkaProducer(
    bootstrap_servers="localhost:9092",
    value_serializer=lambda v: json.dumps(v).encode('utf-8')
)

print("🔍 Threat Analyzer started. Waiting for normalized intel...")

for message in consumer:
    threat = message.value
    ip = threat.get("value")
    attack_category = threat.get("attack_category", "unknown")
    confidence = threat.get("confidence", 0.0)
    
    print(f"\n[AEGIS] 🔍 Threat detected: {ip} ({attack_category}, confidence: {confidence})")
    
    # 1. GeoIP & AI Risk Profiling
    attacker_profile = profile_attacker(ip)
    geo = attacker_profile.get("geo", {})
    simulated_region = attacker_profile.get("simulated_region", "local")
    
    flag = "🇺🇸" if "us" in geo.get("country", "").lower() else \
           "🇷🇺" if "russia" in geo.get("country", "").lower() else \
           "🇨🇳" if "china" in geo.get("country", "").lower() else \
           "🇪🇺" if geo.get("country") != "Unknown" else "🌍"
           
    print(f"[AEGIS] {flag} GeoIP: {geo.get('country')} | {geo.get('city')} | {geo.get('asn')} | {geo.get('isp')}")

    # 2. TTP & CVE Mapping (Rule-based for POC)
    ttps = []
    cves = []
    if attack_category == "brute_force":
        ttps = [{"id": "T1110", "name": "Brute Force", "tactic": "Credential Access"}]
        cves = ["CVE-2023-38408"] # Example SSH CVE
    elif attack_category == "web_exploit":
        ttps = [{"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"}]
        cves = ["CVE-2021-44228"] # Example Log4Shell
    elif attack_category == "port_scan":
        ttps = [{"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery"}]
    else:
        ttps = [{"id": "T1105", "name": "Ingress Tool Transfer", "tactic": "Command and Control"}]
        
    # 3. Risk Scoring
    severity_weight = 1.0 if threat.get("severity") == "high" else 0.6
    risk_score = round(min(confidence * severity_weight * 1.5, 1.0), 2)
    
    intel_profile = {
        "ip": ip,
        "geo": geo,
        "ttps": ttps,
        "cves": cves,
        "risk_score": risk_score
    }
    
    # 4. AI Threat Analysis
    print(f"[AEGIS] 🧠 Sending profile to Gemini AI for deep analysis...")
    analysis = analyze_threat_intel(intel_profile)
    
    # 5. Output structured intelligence
    threat_analyzed = {
        "ip": ip,
        "geo": geo,
        "ttps": ttps,
        "cves": cves,
        "risk_score": risk_score,
        "attack_phase": analysis.get("attack_phase", "Unknown"),
        "target_service": analysis.get("target_service", "Unknown"),
        "ai_summary": analysis.get("ai_summary", "Analysis pending"),
        "deploy_recommendation": analysis.get("deploy_recommendation", {})
    }
    
    # Publish to next stage
    producer.send("threat.analyzed", threat_analyzed)
    
    # Print the rich console output
    print("═" * 60)
    print("                 AEGIS THREAT ANALYSIS")
    print("═" * 60)
    print(f"  IOC:      {ip}")
    print(f"  Country:  {geo.get('country')} {flag} | {geo.get('city')} | {geo.get('isp')}")
    print(f"  ISP:      {geo.get('asn')}")
    print("─" * 60)
    print(f"  TTPs:     {', '.join([t['id'] + ' - ' + t['name'] for t in ttps])}")
    print(f"  CVEs:     {', '.join(cves) if cves else 'None identified'}")
    print(f"  Risk:     {risk_score} / 1.0 ({'HIGH' if risk_score > 0.7 else 'MEDIUM'})")
    print(f"  Phase:    {threat_analyzed['attack_phase']}")
    print(f"  Target:   {threat_analyzed['target_service']}")
    print("─" * 60)
    print(f"  AI:  \"{threat_analyzed['ai_summary']}\"")
    print("═" * 60)
    
    time.sleep(5) # Throttle to avoid Gemini rate limits
