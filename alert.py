from kafka import KafkaConsumer
import json

consumer = KafkaConsumer(
    "threat.analysis",
    bootstrap_servers="localhost:9092",
    value_deserializer=lambda m: json.loads(m.decode('utf-8')),
    group_id="alert-group-v2",
    auto_offset_reset='earliest'
)

print("🚨 Alert Manager started. Listening for AI session analysis...")

for message in consumer:
    analysis = message.value
    
    severity = analysis.get("alert_severity", "low").upper()
    session_id = analysis.get("session_id", "unknown")
    src_ip = analysis.get("src_ip", "unknown")
    phase = analysis.get("phase", "unknown")
    intent = analysis.get("intent", "unknown")
    
    print("\n" + "🔴" * 30)
    print("                 SECURITY ALERT")
    print("🔴" * 30)
    print(f"  Severity: {severity}")
    print(f"  IP:       {src_ip}")
    print(f"  Session:  {session_id}")
    print(f"  Phase:    {phase}")
    print(f"  Intent:   {intent}")
    print("🔴" * 30 + "\n")