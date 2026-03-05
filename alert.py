from kafka import KafkaConsumer
import json

consumer = KafkaConsumer(
    "session.event",
    bootstrap_servers="localhost:9092",
    value_deserializer=lambda m: json.loads(m.decode('utf-8')),
    group_id="alert-group",
    auto_offset_reset='earliest'
)

print("Alert Manager started. Listening for session events...")

for message in consumer:
    event = message.value
    print("Session event received:", event)

    threat_type = event.get("threat_type", "unknown")
    confidence = event.get("confidence", 0.0)
    
    # Determine alert details dynamically
    alert_map = {
        "brute_force": ("CRITICAL", "Unauthorized access attempt (SSH Brute Force)"),
        "port_scan": ("MEDIUM", "Network reconnaissance detected (Port Scan)"),
        "web_exploit": ("HIGH", "Web application attack attempt (SQL Injection)"),
        "malware_distribution": ("CRITICAL", "Malicious payload download (Malware Distribution)")
    }
    
    severity, reason = alert_map.get(threat_type, ("LOW", f"Suspicious activity: {threat_type}"))
    
    # Escalate severity based on confidence
    if confidence > 0.9 and severity != "CRITICAL":
        severity = "HIGH"

    alert = {
        "severity": severity,
        "reason": reason,
        "source_ip": event["ip"],
        "confidence_score": confidence
    }

    print("ALERT GENERATED:", alert)