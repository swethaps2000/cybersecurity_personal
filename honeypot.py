import json
import time
import os
import threading
import subprocess
from kafka import KafkaConsumer, KafkaProducer


def deploy_local_docker(instruction: dict):
    """Starts the appropriate local Docker honeypot container."""
    hp_type = instruction.get("honeypot_type", "ssh")
    compose_service = "cowrie" if hp_type in ("ssh", "telnet") else "glastopf"

    print(f"[AEGIS] Starting Docker container: {compose_service}")
    try:
        if _container_running(compose_service):
            print(f"[AEGIS] {compose_service} already running – reusing.")
        else:
            subprocess.run(
                ["docker-compose", "up", "-d", compose_service],
                check=True,
            )
            print(f"[AEGIS] {compose_service} honeypot started.")
    except Exception as e:
        print(f"[AEGIS] Failed to start {compose_service}: {e}")


def deploy_aws(instruction: dict):
    """
    AWS deployment stub.
    Wire up boto3 here to launch an EC2 instance or ECS task.

    Example (boto3):
        import boto3
        ecs = boto3.client("ecs", region_name=instruction["region"])
        ecs.run_task(
            cluster="aegis-honeypots",
            taskDefinition=f"aegis-{instruction['honeypot_type']}",
            launchType="FARGATE",
            ...
        )
    """
    print(f"[AEGIS][AWS] Would deploy {instruction['honeypot_type']} "
          f"in {instruction['region']} (stub – wire boto3 here)")


def deploy_azure(instruction: dict):
    """
    Azure deployment stub.
    Wire up azure-mgmt-containerinstance here.
    """
    print(f"[AEGIS][Azure] Would deploy {instruction['honeypot_type']} "
          f"in {instruction['region']} (stub – wire azure SDK here)")


def deploy_gcp(instruction: dict):
    """
    GCP deployment stub.
    Wire up google-cloud-run or google-cloud-compute here.
    """
    print(f"[AEGIS][GCP] Would deploy {instruction['honeypot_type']} "
          f"in {instruction['region']} (stub – wire GCP SDK here)")


PROVIDER_DISPATCH = {
    "docker": deploy_local_docker,
    "aws":    deploy_aws,
    "azure":  deploy_azure,
    "gcp":    deploy_gcp,
}


def _container_running(name: str) -> bool:
    try:
        result = subprocess.run(
            ["docker", "ps", "--filter", f"name={name}", "--format", "{{.Names}}"],
            capture_output=True,
            text=True,
        )
        return name in result.stdout
    except Exception:
        return False


def _stop_container(name: str):
    try:
        subprocess.run(["docker-compose", "stop", name], check=True)
        print(f"[AEGIS] {name} stopped.")
    except Exception as e:
        print(f"[AEGIS] Failed to stop {name}: {e}")


_COWRIE_PYTHON_SCRIPT = """
import time, os
LOG = '/cowrie/cowrie-git/var/log/cowrie/cowrie.json'
while not os.path.exists(LOG):
    time.sleep(1)
f = open(LOG)
f.seek(0, 2)
while True:
    line = f.readline()
    if not line:
        time.sleep(0.5)
        continue
    print(line.strip(), flush=True)
"""

INTERESTED_EVENTS = {
    "cowrie.session.connect",
    "cowrie.login.success",
    "cowrie.login.failed",
    "cowrie.command.input",
    "cowrie.session.closed",
}


def _process_cowrie_event(event: dict, kafka_producer: KafkaProducer):
    if event.get("eventid") not in INTERESTED_EVENTS:
        return
    session_event = {
        "ip":         event.get("src_ip"),
        "timestamp":  event.get("timestamp"),
        "event_type": event.get("eventid"),
        "input":      event.get("input") or event.get("username") or "connection",
        "session":    event.get("session"),
        "is_real":    True,
    }
    kafka_producer.send("session.event", session_event)


def tail_cowrie_logs(kafka_producer: KafkaProducer):
    print("[AEGIS] Cowrie log monitor thread started.")
    while True:
        try:
            result = subprocess.run(
                ["docker", "inspect", "-f", "{{.State.Running}}", "cowrie"],
                capture_output=True, text=True,
            )
            if "true" not in result.stdout.strip().lower():
                time.sleep(2)
                continue

            print("[AEGIS] Attached to Cowrie log stream...")
            process = subprocess.Popen(
                ["docker", "exec", "-i", "cowrie", "python3", "-c", _COWRIE_PYTHON_SCRIPT],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True,
            )

            for line in iter(process.stdout.readline, ""):
                line = line.strip()
                if not line:
                    continue
                try:
                    _process_cowrie_event(json.loads(line), kafka_producer)
                except Exception:
                    pass

            process.wait()
            print("[AEGIS] Detached from Cowrie log stream (container stopped).")
            time.sleep(2)

        except Exception as e:
            print(f"[AEGIS] Log tailer error: {e}")
            time.sleep(2)


consumer = KafkaConsumer(
    "decision.deployment_instruction",   # ← aligned with renamed topic
    "threat.analysis",
    bootstrap_servers=os.getenv("KAFKA_BOOTSTRAP", "localhost:9092"),
    value_deserializer=lambda m: json.loads(m.decode("utf-8")),
    group_id="dynamic-honeypot-manager",
    auto_offset_reset="latest",
)

kafka_producer = KafkaProducer(
    bootstrap_servers=os.getenv("KAFKA_BOOTSTRAP", "localhost:9092"),
    value_serializer=lambda v: json.dumps(v).encode("utf-8"),
)


log_thread = threading.Thread(
    target=tail_cowrie_logs, args=(kafka_producer,), daemon=True
)
log_thread.start()

print("Dynamic Honeypot Manager started. Waiting for instructions...")

for message in consumer:
    topic = message.topic

    # ── Deployment instruction ───────────────────────────────────────────────
    if topic == "decision.deployment_instruction":
        instruction     = message.value
        tenant_id       = instruction.get("tenant_id", "default")
        target_ip       = instruction.get("target_ip")
        hp_type         = instruction.get("honeypot_type")
        region          = instruction.get("region", "local")
        cloud_provider  = instruction.get("cloud_provider", "docker")
        rationale       = instruction.get("rationale", "")
        instruction_id  = instruction.get("instruction_id", "?")

        print(f"\n[AEGIS] Instruction {instruction_id}")
        print(f"[AEGIS] Tenant={tenant_id} | Target={target_ip} | Honeypot={hp_type}")
        print(f"[AEGIS] Provider={cloud_provider} | Region={region}")
        print(f"[AEGIS] Rationale: {rationale}")

        deploy_fn = PROVIDER_DISPATCH.get(cloud_provider, deploy_local_docker)
        deploy_fn(instruction)

    # ── Session analysis (terminate signal) ─────────────────────────────────
    elif topic == "threat.analysis":
        analysis    = message.value
        session_id  = analysis.get("session_id")
        action      = analysis.get("recommendation", "OBSERVE")

        if action == "TERMINATE":
            print(f"\n[AEGIS] AI recommended TERMINATE for session {session_id}")
            _stop_container("cowrie")