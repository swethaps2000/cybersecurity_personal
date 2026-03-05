from kafka import KafkaConsumer, KafkaProducer
import json
import os
import time
from ai_engine import analyze_threat

consumer = KafkaConsumer(
    "intel.normalized",
    bootstrap_servers="localhost:9092",
    value_deserializer=lambda m: json.loads(m.decode('utf-8')),
    group_id="decision-group-v5",
    auto_offset_reset='earliest'
)

producer = KafkaProducer(
    bootstrap_servers="localhost:9092",
    value_serializer=lambda v: json.dumps(v).encode('utf-8')
)

print("AI Decision Engine started. Listening for normalized threats...")

# RPM Throttling (respecting Gemini Free Tier limits)
THROTTLE_DELAY = 5  # Seconds between AI calls
CONFIDENCE_THRESHOLD = 0.7  # Fallback threshold

for message in consumer:
    threat = message.value
    print(f"\n--- New Threat Received for AI Analysis: {threat.get('value')} ---")

    # Get AI recommendation
    ai_decision = analyze_threat(threat)
    
    deploy = False
    honeypot_type = "ssh"
    reason = "No recommendation"

    if ai_decision and ai_decision.get("deploy"):
        deploy = True
        honeypot_type = ai_decision.get("honeypot_type", "ssh")
        reason = ai_decision.get("reason", "AI recommended deployment")
        print(f"AI Decision: DEPLOY {honeypot_type}. Reason: {reason}")
    elif ai_decision and "AI analysis failed" in ai_decision.get("reason", ""):
        # RULE FALLBACK: If AI fails (e.g. rate limit), check confidence
        confidence = threat.get("confidence", 0.0)
        if confidence >= CONFIDENCE_THRESHOLD:
            deploy = True
            honeypot_type = "ssh" # Default fallback
            reason = f"Rule Fallback (AI failed). Confidence {confidence} >= {CONFIDENCE_THRESHOLD}"
            print(f"Decision: {reason}")
    
    if deploy:
        ip = threat.get("value") or threat.get("ip")
        deployment = {
            "honeypot_type": honeypot_type,
            "region": "local",
            "target_ip": ip,
            "threat_type": threat.get("attack_category") or "unknown",
            "confidence": threat.get("confidence", 0.0),
            "ai_reason": reason
        }
        producer.send("decision.instruction", deployment)
        print(f"Decision: ACTION TAKEN - Deploying {honeypot_type} for {ip}.")
        print(f"Reason: {reason}")
    else:
        print(f"Decision: IGNORED - {ai_decision.get('reason') if ai_decision else 'No decision'}")

    # Throttle to stay under Gemini RPM limits
    print(f"Throttling for {THROTTLE_DELAY}s...")
    time.sleep(THROTTLE_DELAY)