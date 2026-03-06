import json
import uuid
import time
import os
import redis
from kafka import KafkaConsumer, KafkaProducer
from dotenv import load_dotenv

load_dotenv()

redis_client = redis.Redis(
    host=os.getenv("REDIS_HOST", "localhost"),
    port=int(os.getenv("REDIS_PORT", 6379)),
    decode_responses=True
)

REGION_PROVIDER_MAP = {
    "local":          "docker",
    "us-east-1":      "aws",
    "us-west-2":      "aws",
    "eu-central-1":   "aws",
    "eu-west-1":      "aws",
    "ap-southeast-1": "aws",
    "ap-northeast-1": "aws",
    "eastus":         "azure",
    "westeurope":     "azure",
    "us-central1":    "gcp",
    "europe-west1":   "gcp",
}

POLICY = {
    "allowed_regions":          list(REGION_PROVIDER_MAP.keys()),
    "max_instances_per_tenant": 3,       # per-tenant, not global
    "quota_ttl_seconds":        3600,
    "ttl_min_minutes":          15,
    "ttl_max_minutes":          240,
}

_GEO_FALLBACK_MAP = [
    ("india",          "ap-southeast-1"),
    ("japan",          "ap-northeast-1"),
    ("south korea",    "ap-northeast-1"),
    ("china",          "ap-southeast-1"),
    ("hong kong",      "ap-southeast-1"),
    ("singapore",      "ap-southeast-1"),
    ("vietnam",        "ap-southeast-1"),
    ("indonesia",      "ap-southeast-1"),
    ("australia",      "ap-southeast-1"),
    ("germany",        "eu-central-1"),
    ("france",         "eu-west-1"),
    ("netherlands",    "eu-west-1"),
    ("united kingdom", "eu-west-1"),
    ("sweden",         "eu-west-1"),
    ("lithuania",      "eu-central-1"),
    ("latvia",         "eu-central-1"),
    ("estonia",        "eu-central-1"),
    ("poland",         "eu-central-1"),
    ("romania",        "eu-central-1"),
    ("bulgaria",       "eu-central-1"),
    ("turkey",         "eu-central-1"),
    ("ukraine",        "eu-central-1"),
    ("russia",         "eu-central-1"),
    ("united states",  "us-east-1"),
    ("canada",         "us-east-1"),
    ("brazil",         "us-east-1"),
    ("iran",           "eu-central-1"),
    ("pakistan",       "ap-southeast-1"),
    ("bangladesh",     "ap-southeast-1"),
]


def _geo_fallback_region(geo: dict) -> str:
    country = geo.get("country", "").lower()
    for fragment, region in _GEO_FALLBACK_MAP:
        if fragment in country:
            return region
    return "us-east-1"


def _resolve_region(ai_region: str, geo: dict) -> tuple:
    if ai_region in POLICY["allowed_regions"]:
        return ai_region, False
    fallback = _geo_fallback_region(geo)
    print(f"[REGION] AI suggested '{ai_region}' not in allow-list → geo fallback '{fallback}'")
    return fallback, True


def _clamp_ttl(ttl: int) -> int:
    clamped = max(POLICY["ttl_min_minutes"], min(ttl, POLICY["ttl_max_minutes"]))
    if clamped != ttl:
        print(f"[TTL] Clamped ttl_minutes {ttl} → {clamped}")
    return clamped

CATEGORY_MAP = {
    "brute_force":          "ssh",
    "port_scan":            "ssh",
    "web_exploit":          "web",
    "malware_distribution": "web",
    "c2_callback":          "web",
    "credential_stuffing":  "ssh",
}

PORT_MAP = {
    22:    "ssh",
    2222:  "ssh",
    23:    "ssh",
    3389:  "ssh",
    80:    "web",
    443:   "web",
    8080:  "web",
    8443:  "web",
    3306:  "database",
    5432:  "database",
    27017: "database",
}


def route_attack(intel: dict):
    port = intel.get("port")
    if port and port in PORT_MAP:
        return PORT_MAP[port]

    attack_category = intel.get("attack_category", "").lower()
    if attack_category in CATEGORY_MAP:
        return CATEGORY_MAP[attack_category]

    target = intel.get("target_service", "").lower()
    if "ssh" in target:
        return "ssh"
    if any(w in target for w in ("web", "http", "https")):
        return "web"
    if any(w in target for w in ("db", "database", "sql", "mongo")):
        return "database"

    phase = intel.get("attack_phase", "").lower()
    if "brute force" in phase or "initial access" in phase:
        return "ssh"
    if "exploit public-facing" in phase:
        return "web"
    if "network service discovery" in phase:
        return "ssh"

    return None


def build_rationale(intel: dict, honeypot_type: str, region: str, provider: str) -> str:
    attack = intel.get("attack_category", "unknown")
    phase  = intel.get("attack_phase", "unknown")
    risk   = intel.get("risk_score", 0)
    source = intel.get("source", "unknown")
    cves   = ", ".join(intel.get("cves", [])) or "none"
    ttps   = ", ".join(t.get("id", "") for t in intel.get("ttps", [])) or "none"
    return (
        f"Matched rule: '{attack}' detected during '{phase}' phase. "
        f"Selected honeypot_type='{honeypot_type}' on {provider} region='{region}'. "
        f"Risk score={risk}/1.0. TTPs={ttps}. CVEs={cves}. "
        f"Intel source='{source}'."
    )


def check_policy(tenant_id: str, region: str) -> tuple:
    """
    MULTI-TENANT: quota is tracked per tenant_id in Redis.
    tenant_A:  aegis:instances:tenant_A  (independent counter)
    tenant_B:  aegis:instances:tenant_B  (independent counter)
    One tenant being at 3/3 does NOT affect any other tenant.
    """
    if region not in POLICY["allowed_regions"]:
        msg = f"Region '{region}' not in allow-list"
        print(f"[POLICY BLOCK][{tenant_id}] {msg}")
        return False, msg

    redis_key = f"aegis:instances:{tenant_id}"   # ← tenant-scoped key
    current   = int(redis_client.get(redis_key) or 0)
    max_inst  = POLICY["max_instances_per_tenant"]

    if current >= max_inst:
        msg = f"Tenant '{tenant_id}' exceeded max instances ({current}/{max_inst})"
        print(f"[POLICY BLOCK][{tenant_id}] {msg}")
        return False, msg

    pipe = redis_client.pipeline()
    pipe.incr(redis_key)
    pipe.expire(redis_key, POLICY["quota_ttl_seconds"])
    pipe.execute()

    return True, "ok"

consumer = KafkaConsumer(
    "threat.analyzed",
    bootstrap_servers=os.getenv("KAFKA_BOOTSTRAP", "localhost:9092"),
    value_deserializer=lambda m: json.loads(m.decode("utf-8")),
    group_id="decision-engine",
    auto_offset_reset="earliest",
)

producer = KafkaProducer(
    bootstrap_servers=os.getenv("KAFKA_BOOTSTRAP", "localhost:9092"),
    value_serializer=lambda v: json.dumps(v).encode("utf-8"),
)

DEPLOYMENT_TOPIC = "decision.deployment_instruction"

print("**Decision Engine started. Listening for analyzed threats...")
print("[MULTI-TENANT] Each tenant has its own independent instance quota.")

for message in consumer:
    intel = message.value
    tenant_id = intel.get("tenant_id")
    if not tenant_id:
        print(f"[WARN] Message missing tenant_id — dropping. ip={intel.get('ip')}")
        continue

    ip         = intel.get("ip")
    risk_score = intel.get("risk_score", 0.0)

    recommendation = intel.get("deploy_recommendation", {})
    ai_region      = recommendation.get("region", "local")
    raw_ttl        = int(recommendation.get("ttl_minutes", 60))

    region, region_overridden = _resolve_region(ai_region, intel.get("geo", {}))
    ttl = _clamp_ttl(raw_ttl)

    honeypot_type = route_attack(intel)
    deploy        = honeypot_type is not None and risk_score > 0.6

    print("\n" + "=" * 60)
    print(f"      AEGIS AI DECISION ENGINE [{tenant_id}]")
    print("=" * 60)
    print(f"Tenant:      {tenant_id}")
    print(f"Target IP:   {ip}")
    print(f"Risk Score:  {risk_score}")
    print(f"Attack:      {intel.get('attack_phase')}")
    print(f"Router:      {honeypot_type}")
    print(f"[ROUTER] attack_category={intel.get('attack_category')}")
    print(f"[ROUTER] attack_phase={intel.get('attack_phase')}")
    print(f"[ROUTER] honeypot_selected={honeypot_type}")
    print(f"[REGION] ai_suggested={ai_region} → resolved={region}{' (geo-fallback)' if region_overridden else ''}")
    print(f"[TTL]    raw={raw_ttl} → clamped={ttl} min")
    print(f"[POLICY] allowed_regions={POLICY['allowed_regions']}")

    if not deploy:
        print("Decision:    IGNORE (low risk or unroutable)")
        print("=" * 60)
        continue

    allowed, policy_reason = check_policy(tenant_id, region)
    if not allowed:
        print(f"Decision:    BLOCKED BY POLICY — {policy_reason}")
        print("=" * 60)
        continue

    cloud_provider = REGION_PROVIDER_MAP.get(region, "docker")
    rationale      = build_rationale(intel, honeypot_type, region, cloud_provider)
    instruction_id = str(uuid.uuid4())

    instruction = {
        "instruction_id":   instruction_id,
        "tenant_id":        tenant_id,
        "honeypot_type":    honeypot_type,
        "cloud_provider":   cloud_provider,
        "region":           region,
        "interaction_level":"low",
        "target_ip":        ip,
        "confidence":       risk_score,
        "ttl_minutes":      ttl,
        "rationale":        rationale,
        "attack_category":  intel.get("attack_category"),
        "attack_phase":     intel.get("attack_phase"),
        "cves":             intel.get("cves", []),
        "ttps":             [t.get("id") for t in intel.get("ttps", [])],
        "geo":              intel.get("geo", {}),
        "created_at":       time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }

    producer.send(DEPLOYMENT_TOPIC, instruction)

    print("Decision:    DEPLOY")
    print(f"Honeypot:    {honeypot_type}")
    print(f"Provider:    {cloud_provider}")
    print(f"Region:      {region}")
    print(f"TTL:         {ttl} min")
    print(f"Instruction: {instruction_id}")
    print(f"Rationale:   {rationale}")
    print("=" * 60)

    time.sleep(1)