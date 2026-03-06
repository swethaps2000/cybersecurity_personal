import json
import time
from collections import defaultdict
from kafka import KafkaConsumer, KafkaProducer
from ai_engine import analyze_session
consumer = KafkaConsumer(
    "session.event",
    bootstrap_servers="localhost:9092",
    value_deserializer=lambda m: json.loads(m.decode('utf-8')),
    group_id="session-analyzer-group",
    auto_offset_reset='earliest'
)

producer = KafkaProducer(
    bootstrap_servers="localhost:9092",
    value_serializer=lambda v: json.dumps(v).encode('utf-8')
)

print("Session Analyzer started. Waiting for honeypot events...")
sessions = defaultdict(list)
last_analyzed = defaultdict(float)

ANALYSIS_COOLDOWN = 30

for message in consumer:
    event = message.value
    session_id = (
    event.get("session")
    or event.get("ip")
    or event.get("src_ip")
    or "unknown_session"
)

    sessions[session_id].append(event)
    
    current_time = time.time()
    if event.get("eventid") == "cowrie.session.closed" or \
       (current_time - last_analyzed[session_id] > ANALYSIS_COOLDOWN and len(sessions[session_id]) > 3):
        
        last_analyzed[session_id] = current_time
        session_events = sessions[session_id]
        src_ip = event.get("ip") or event.get("src_ip") or "Unknown"
        
        print(f"\n[AEGIS] Analyzing session {session_id} ({len(session_events)} events) via Gemini AI...")
        analysis = analyze_session(session_events)
        session_analyzed = {
            "session_id": session_id,
            "src_ip": src_ip,
            "event_count": len(session_events),
            "phase": analysis.get("phase", "Unknown"),
            "sophistication": analysis.get("sophistication", "Unknown"),
            "intent": analysis.get("intent", "Unknown"),
            "commands_summary": analysis.get("commands_summary", "None"),
            "recommendation": analysis.get("recommendation", "OBSERVE"),
            "alert_severity": analysis.get("alert_severity", "low")
        }
    
        producer.send("threat.analysis", session_analyzed)
        print("═" * 60)
        print("SESSION AI ANALYSIS")
        print("═" * 60)
        print(f"  Session:   {session_id}")
        print(f"  IP:        {src_ip}")
        print("─" * 60)
        print(f"  Phase:     {session_analyzed['phase']}")
        print(f"  Skill Lvl: {session_analyzed['sophistication']}")
        print(f"  Intent:    {session_analyzed['intent']}")
        print(f"  Commands:  {session_analyzed['commands_summary']}")
        print("─" * 60)
        print(f"  Action:    {session_analyzed['recommendation']}")
        print(f"  Alert Lvl: {session_analyzed['alert_severity'].upper()}")
        print("═" * 60)
    
        if event.get("eventid") == "cowrie.session.closed" or session_analyzed['recommendation'] == 'TERMINATE':
            if session_id in sessions:
                del sessions[session_id]
                
    time.sleep(0.1)
