import threading
import time
import sys
import kafka_mock

# Monkeypatch kafka to use our mock implementation
sys.modules['kafka'] = kafka_mock

def run_script(name):
    print(f"--- Starting {name} ---")
    try:
        if name == "alert":
            import alert
        elif name == "honeypot":
            import honeypot
        elif name == "decision":
            import decision
        elif name == "producer":
            import producer
    except Exception as e:
        print(f"Error in {name}: {e}")

if __name__ == "__main__":
    print("Starting Aegis POC in Mock Mode (No Docker required)...")
    
    # Order matters slightly for clear logs, but they are all async
    scripts = ["alert", "honeypot", "decision", "producer"]
    threads = []

    for s in scripts:
        t = threading.Thread(target=run_script, args=(s,), daemon=True)
        threads.append(t)
        t.start()
        time.sleep(1) # Stagger start for better log readability

    print("\nPOC is running. Press Ctrl+C to stop.\n")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping POC...")
