from kafka import KafkaConsumer, KafkaProducer
import json
import time

consumer = KafkaConsumer(
    "threat.analyzed",
    bootstrap_servers="localhost:9092",
    value_deserializer=lambda m: json.loads(m.decode('utf-8')),
    group_id="decision-group-v6",
    auto_offset_reset='earliest'
)

producer = KafkaProducer(
    bootstrap_servers="localhost:9092",
    value_serializer=lambda v: json.dumps(v).encode('utf-8')
)

print("AI Decision Engine started. Listening for analyzed threats...")

for message in consumer:
    intel = message.value
    ip = intel.get("ip")
    geo = intel.get("geo", {})
    risk_score = intel.get("risk_score", 0.0)
    recommendation = intel.get("deploy_recommendation", {})
    
    deploy = risk_score > 0.6
    allowed_types = ["ssh", "web"]
    honeypot_type = recommendation.get("type", "ssh")
    if honeypot_type not in allowed_types:
        honeypot_type = "ssh"
    region = recommendation.get("region", "local")
    ttl = recommendation.get("ttl_minutes", 60)
    
    print("\n" + "═" * 60)
    print("                 AI DECISION ENGINE")
    print("═" * 60)
    print(f"  Target IP: {ip}")
    print(f"  AI Eval:   {intel.get('ai_summary')}")
    print(f"  Decision:  {'DEPLOY' if deploy else 'IGNORE'} - Risk Score {risk_score}")
    
    if deploy:
        deployment = {
            "honeypot_type": honeypot_type,
            "region": region,
            "target_ip": ip,
            "threat_type": intel.get("attack_phase", "unknown"),
            "confidence": risk_score,
            "ttl_minutes": ttl,
            "ai_reason": intel.get("ai_summary", "High risk intel profile")
        }
        producer.send("decision.instruction", deployment)
        print("─" * 60)
        print(f"  ACTION: Deploying {honeypot_type.upper()} Honeypot")
        print(f"  Region: {region} (simulated)")
        print(f"  TTL:    {ttl} minutes")
    print("═" * 60 + "\n")
