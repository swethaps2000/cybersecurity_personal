from kafka import KafkaConsumer, KafkaProducer
import json
import time
import os
import threading

# 1. Setup
consumer = KafkaConsumer(
    "decision.instruction",
    "threat.analysis",
    bootstrap_servers="localhost:9092",
    value_deserializer=lambda m: json.loads(m.decode('utf-8')),
    group_id="dynamic-honeypot-manager",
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
def cowrie_running():
    try:
        result = subprocess.run(
            ["docker", "ps", "--filter", "name=cowrie", "--format", "{{.Names}}"],
            capture_output=True,
            text=True
        )
        return "cowrie" in result.stdout
    except:
        return False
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
        # print(f"[Cowrie] Event Sent: {event_id} from {session_event['ip']}")

import subprocess

def tail_cowrie_logs():
    """Streams cowrie.json directly from the container to bypass Windows volume sync issues."""
    print("Monitoring Cowrie logs via docker exec...")
    
    python_script = """
import time
import os

LOG_FILE = '/cowrie/cowrie-git/var/log/cowrie/cowrie.json'
while not os.path.exists(LOG_FILE):
    time.sleep(1)

f = open(LOG_FILE, 'r')
f.seek(0, 2) # Start at end
while True:
    line = f.readline()
    if not line:
        time.sleep(0.5)
        continue
    print(line.strip(), flush=True)
"""
    
    while True:
        try:
            # Check if cowrie is running
            result = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", "cowrie"], 
                                    capture_output=True, text=True)
            if "true" not in result.stdout.strip().lower():
                time.sleep(2)
                continue
                
            print("[AEGIS] Attached to Cowrie log stream...")
            process = subprocess.Popen(
                ["docker", "exec", "-i", "cowrie", "python3", "-c", python_script],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True
            )
            
            for line in iter(process.stdout.readline, ""):
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                    process_event(event)
                except Exception as e:
                    pass
            
            # If we exit the loop, container stopped
            process.wait()
            print("[AEGIS] Detached from Cowrie log stream (Container stopped)")
            time.sleep(2)
            
        except Exception as e:
            time.sleep(2)

# Start log tailing in a separate thread
log_thread = threading.Thread(target=tail_cowrie_logs, daemon=True)
log_thread.start()

print("Dynamic Honeypot Manager started. Waiting for instructions...")

import subprocess

for message in consumer:
    topic = message.topic
    
    if topic == "decision.instruction":
        instruction = message.value
        target_ip = instruction.get("target_ip")
        hp_type = instruction.get("honeypot_type")
        region = instruction.get("region", "local")
        
        print(f"\n[AEGIS] INSTRUCTION: Deploying {hp_type.upper()} honeypot")
        print(f"[AEGIS] Simulating Region: {region}")
        print("[AEGIS] Starting Cowrie container...")
        
        try:
            if cowrie_running():
                print("[AEGIS] Cowrie already running")
            else:
                subprocess.run(["docker-compose", "up", "-d", "cowrie"], check=True)
                print("[AEGIS] Cowrie honeypot started")
        except Exception as e:
            print(f"[AEGIS] Failed to start Cowrie: {e}")
            
    elif topic == "threat.analysis":
        analysis = message.value
        if analysis.get("recommendation") == "TERMINATE":
            session_id = analysis.get("session_id")
            print(f"\n[AEGIS] TRIGGER: AI recommended TERMINATE for session {session_id}")
            print("[AEGIS] Stopping Cowrie container...")
            try:
                subprocess.run(["docker-compose", "stop", "cowrie"], check=True)
                print("[AEGIS] Cowrie honeypot terminated successfully")
            except Exception as e:
                print(f"[AEGIS] Failed to stop Cowrie: {e}")