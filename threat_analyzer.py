import os
import json
import time
from kafka import KafkaConsumer, KafkaProducer
from ai_engine import profile_attacker, analyze_threat_intel

FLAG_MAP = {
    "united states":  "🇺🇸",
    "russia":         "🇷🇺",
    "china":          "🇨🇳",
    "germany":        "🇩🇪",
    "france":         "🇫🇷",
    "netherlands":    "🇳🇱",
    "united kingdom": "🇬🇧",
    "lithuania":      "🇱🇹",
    "latvia":         "🇱🇻",
    "estonia":        "🇪🇪",
    "singapore":      "🇸🇬",
    "hong kong":      "🇭🇰",
    "turkey":         "🇹🇷",
    "australia":      "🇦🇺",
    "brazil":         "🇧🇷",
    "india":          "🇮🇳",
    "japan":          "🇯🇵",
    "south korea":    "🇰🇷",
    "ukraine":        "🇺🇦",
    "romania":        "🇷🇴",
    "poland":         "🇵🇱",
    "bulgaria":       "🇧🇬",
    "iran":           "🇮🇷",
    "vietnam":        "🇻🇳",
    "indonesia":      "🇮🇩",
    "pakistan":       "🇵🇰",
    "bangladesh":     "🇧🇩",
}

ATTACK_META = {
    "brute_force": {
        "ttps": [{"id": "T1110", "name": "Brute Force", "tactic": "Credential Access"}],
        "cves": ["CVE-2023-38408"],
        "port": 22,
    },
    "web_exploit": {
        "ttps": [{"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"}],
        "cves": ["CVE-2021-44228", "CVE-2022-22965"],
        "port": 80,
    },
    "port_scan": {
        "ttps": [{"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery"}],
        "cves": [],
        "port": None,
    },
    "malware_distribution": {
        "ttps": [{"id": "T1105", "name": "Ingress Tool Transfer", "tactic": "Command and Control"}],
        "cves": [],
        "port": None,
    },
    "c2_callback": {
        "ttps": [{"id": "T1071", "name": "Application Layer Protocol", "tactic": "Command and Control"}],
        "cves": [],
        "port": 443,
    },
    "credential_stuffing": {
        "ttps": [{"id": "T1110.004", "name": "Credential Stuffing", "tactic": "Credential Access"}],
        "cves": [],
        "port": 443,
    },
}


_last_gemini_call: float = 0.0
GEMINI_MIN_INTERVAL = 7.0


def get_flag(country: str) -> str:
    lower = country.lower()
    for key, emoji in FLAG_MAP.items():
        if key in lower:
            return emoji
    return "*"


def gemini_throttle():
    """Blocks until at least GEMINI_MIN_INTERVAL seconds have passed since last call."""
    global _last_gemini_call
    elapsed = time.time() - _last_gemini_call
    if elapsed < GEMINI_MIN_INTERVAL:
        wait = GEMINI_MIN_INTERVAL - elapsed
        print(f"[AEGIS] Gemini throttle: sleeping {wait:.1f}s to stay within rate limit...")
        time.sleep(wait)
    _last_gemini_call = time.time()


consumer = KafkaConsumer(
    "intel.normalized",
    bootstrap_servers=os.getenv("KAFKA_BOOTSTRAP", "localhost:9092"),
    value_deserializer=lambda m: json.loads(m.decode("utf-8")),
    group_id="threat-analyzer-group",
    auto_offset_reset="earliest",
)

producer = KafkaProducer(
    bootstrap_servers=os.getenv("KAFKA_BOOTSTRAP", "localhost:9092"),
    value_serializer=lambda v: json.dumps(v).encode("utf-8"),
)

print("Threat Analyzer started. Waiting for normalized intel...")
print("[MULTI-TENANT] Accepting threats from any tenant_id in the payload.")

for message in consumer:
    threat = message.value
    tenant_id = threat.get("tenant_id")
    if not tenant_id:
        print(f"[WARN] Received threat with no tenant_id — dropping. Payload: {threat}")
        continue

    ip              = threat.get("ioc_value")
    attack_category = (threat.get("tags") or ["unknown"])[0]
    confidence      = threat.get("confidence", 0.0)

    print(f"\n[AEGIS][{tenant_id}] Threat detected: {ip} ({attack_category}, confidence: {confidence})")

    attacker_profile = profile_attacker(ip)
    geo              = attacker_profile.get("geo", {})
    simulated_region = attacker_profile.get("simulated_region", "us-east-1")
    region_reason    = attacker_profile.get("region_reason", "default")

    flag = get_flag(geo.get("country", ""))
    print(f"[AEGIS][{tenant_id}] {flag} GeoIP: {geo.get('country')} | {geo.get('city')} | {geo.get('asn')} | {geo.get('isp')}")

    meta = ATTACK_META.get(attack_category, {
        "ttps": [{"id": "T1078", "name": "Valid Accounts", "tactic": "Defense Evasion"}],
        "cves": [],
        "port": None,
    })
    ttps = meta["ttps"]
    cves = meta["cves"]
    port = meta["port"]

    severity_weight = 1.0 if threat.get("severity") == "high" else 0.6
    risk_score      = round(confidence * severity_weight, 2)

    intel_profile = {
        "id":            threat.get("id"),
        "tenant_id":     tenant_id,       # ← scoped per tenant
        "ip":            ip,
        "source":        threat.get("source"),
        "geo":           geo,
        "region_reason": region_reason,
        "tags":          threat.get("tags"),
        "ttps":          ttps,
        "cves":          cves,
        "risk_score":    risk_score,
    }

    print(f"[AEGIS][{tenant_id}] Sending profile to Gemini AI for deep analysis...")
    gemini_throttle()
    analysis = analyze_threat_intel(intel_profile)

    threat_analyzed = {
        "tenant_id":             tenant_id,
        "ip":                    ip,
        "geo":                   geo,
        "ttps":                  ttps,
        "cves":                  cves,
        "risk_score":            risk_score,
        "attack_category":       attack_category,
        "port":                  port,
        "source":                threat.get("source"),
        "attack_phase":          analysis.get("attack_phase", "Unknown"),
        "target_service":        analysis.get("target_service", "Unknown"),
        "ai_summary":            analysis.get("ai_summary", "Analysis pending"),
        "deploy_recommendation": analysis.get("deploy_recommendation", {
            "type":        "ssh",
            "region":      simulated_region,
            "ttl_minutes": 30,
        }),
    }

    producer.send("threat.analyzed", threat_analyzed)

    print("═" * 60)
    print(f"           AEGIS THREAT ANALYSIS [{tenant_id}]")
    print("═" * 60)
    print(f"  Tenant:   {tenant_id}")
    print(f"  IOC:      {ip}")
    print(f"  Country:  {geo.get('country')} {flag} | {geo.get('city')} | {geo.get('isp')}")
    print(f"  ISP:      {geo.get('asn')}")
    print("─" * 60)
    print(f"  TTPs:     {', '.join(t['id'] + ' - ' + t['name'] for t in ttps)}")
    print(f"  CVEs:     {', '.join(cves) if cves else 'None identified'}")
    print(f"  Port:     {port if port else 'N/A'}")
    print(f"  Risk:     {risk_score} / 1.0 ({'HIGH' if risk_score > 0.7 else 'MEDIUM'})")
    print(f"  Phase:    {threat_analyzed['attack_phase']}")
    print(f"  Target:   {threat_analyzed['target_service']}")
    print("─" * 60)
    print(f"  AI:  \"{threat_analyzed['ai_summary']}\"")
    print("═" * 60)