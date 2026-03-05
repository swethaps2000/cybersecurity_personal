from kafka import KafkaConsumer, KafkaProducer
import json
import time
import os
import threading

# 1. Setup
consumer = KafkaConsumer(
    "decision.instruction",
    bootstrap_servers="localhost:9092",
    value_deserializer=lambda m: json.loads(m.decode('utf-8')),
    group_id="honeypot-group-cowrie-v2",
    auto_offset_reset='latest'
)

producer = KafkaProducer(
    bootstrap_servers="localhost:9092",
    value_serializer=lambda v: json.dumps(v).encode('utf-8')
)

LOG_FILE = "cowrie_logs/cowrie.json"

INTERESTED_EVENTS = [
    "cowrie.session.connect",
    "cowrie.login.success",
    "cowrie.login.failed",
    "cowrie.command.input",
    "cowrie.session.closed"
]

def process_event(event):
    """Parses a Cowrie event dict and sends it to Kafka."""
    event_id = event.get("eventid")
    if event_id in INTERESTED_EVENTS:
        session_event = {
            "ip": event.get("src_ip"),
            "timestamp": event.get("timestamp"),
            "event_type": event_id,
            "input": event.get("input") or event.get("username") or "connection",
            "session": event.get("session"),
            "is_real": True
        }
        producer.send("session.event", session_event)
        print(f"[Cowrie] Event Sent: {event_id} from {session_event['ip']}")

def tail_cowrie_logs():
    """Reads existing lines first, then tails the cowrie.json for new events."""
    print(f"Monitoring Cowrie logs at {LOG_FILE}...")

    # Ensure file exists
    if not os.path.exists(LOG_FILE):
        os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
        open(LOG_FILE, 'a').close()

    with open(LOG_FILE, "r") as f:
        # --- Process existing lines first ---
        print("[Cowrie] Scanning existing log entries...")
        for line in f:
            line = line.strip()
            if not line or line == ".":
                continue
            try:
                event = json.loads(line)
                process_event(event)
            except Exception as e:
                pass  # skip malformed lines silently

        print("[Cowrie] Caught up with existing logs. Waiting for new events...")

        # --- Now tail for new lines ---
        while True:
            line = f.readline()
            if not line:
                time.sleep(1)
                continue
            line = line.strip()
            if not line or line == ".":
                continue
            try:
                event = json.loads(line)
                process_event(event)
            except Exception as e:
                print(f"Error parsing log line: {e}")

# Start log tailing in a separate thread
log_thread = threading.Thread(target=tail_cowrie_logs, daemon=True)
log_thread.start()

print("Honeypot Manager started. Waiting for AI instructions...")

for message in consumer:
    instruction = message.value
    target_ip = instruction.get("target_ip")
    hp_type = instruction.get("honeypot_type")

    print(f"\n--- AI Instruction Received: Deploy {hp_type} for {target_ip} ---")
    print(f"Aegis status: Cowrie is active and monitoring traffic.")

    # Send acknowledgment
    ack = {
        "status": "active",
        "target_ip": target_ip,
        "honeypot_type": hp_type,
        "timestamp": time.time()
    }
    producer.send("honeypot.status", ack)