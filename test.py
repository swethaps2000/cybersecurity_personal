from ai_engine import analyze_threat

threat = {
    "value": "8.139.6.156",
    "attack_category": "brute_force",
    "confidence": 1.0,
    "severity": "high"
}

decision = analyze_threat(threat)

print(decision)