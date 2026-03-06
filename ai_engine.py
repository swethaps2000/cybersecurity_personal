import os
import json
import traceback
import time
import requests
from google import genai
from dotenv import load_dotenv

load_dotenv()

client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))
_GEMINI_MODEL = "gemini-2.5-flash-lite"

GEO_REGION_MAP = [
    ("india",          "ap-southeast-1", "Closest AWS region (South Asia → Singapore)"),
    ("japan",          "ap-northeast-1", "Closest AWS region (Japan → Tokyo)"),
    ("south korea",    "ap-northeast-2", "Closest AWS region (Korea → Seoul)"),
    ("china",          "ap-east-1",      "Closest AWS region (China → Hong Kong)"),
    ("hong kong",      "ap-east-1",      "Closest AWS region (HK → Hong Kong)"),
    ("singapore",      "ap-southeast-1", "Closest AWS region (Singapore)"),
    ("vietnam",        "ap-southeast-1", "Closest AWS region (SEA → Singapore)"),
    ("indonesia",      "ap-southeast-1", "Closest AWS region (SEA → Singapore)"),
    ("australia",      "ap-southeast-2", "Closest AWS region (Australia → Sydney)"),
    ("germany",        "eu-central-1",   "Closest AWS region (Central EU → Frankfurt)"),
    ("france",         "eu-west-3",      "Closest AWS region (France → Paris)"),
    ("netherlands",    "eu-west-1",      "Closest AWS region (NL → Ireland)"),
    ("united kingdom", "eu-west-2",      "Closest AWS region (UK → London)"),
    ("ireland",        "eu-west-1",      "Closest AWS region (Ireland)"),
    ("sweden",         "eu-north-1",     "Closest AWS region (Nordics → Stockholm)"),
    ("lithuania",      "eu-central-1",   "Closest AWS region (Baltics → Frankfurt)"),
    ("latvia",         "eu-central-1",   "Closest AWS region (Baltics → Frankfurt)"),
    ("estonia",        "eu-central-1",   "Closest AWS region (Baltics → Frankfurt)"),
    ("poland",         "eu-central-1",   "Closest AWS region (Eastern EU → Frankfurt)"),
    ("romania",        "eu-central-1",   "Closest AWS region (Eastern EU → Frankfurt)"),
    ("bulgaria",       "eu-central-1",   "Closest AWS region (Eastern EU → Frankfurt)"),
    ("turkey",         "eu-central-1",   "Closest AWS region (Turkey → Frankfurt)"),
    ("ukraine",        "eu-central-1",   "Closest AWS region (Ukraine → Frankfurt)"),
    ("russia",         "eu-central-1",   "Closest AWS region (Russia → Frankfurt)"),
    ("united states",  "us-east-1",      "Attacker located in US"),
    ("canada",         "us-east-1",      "Closest AWS region (Canada → N. Virginia)"),
    ("brazil",         "sa-east-1",      "Closest AWS region (Brazil → São Paulo)"),
    ("iran",           "me-south-1",     "Closest AWS region (Middle East → Bahrain)"),
    ("pakistan",       "ap-south-1",     "Closest AWS region (Pakistan → Mumbai)"),
    ("bangladesh",     "ap-south-1",     "Closest AWS region (Bangladesh → Mumbai)"),
]


def _geo_to_region(country: str) -> tuple[str, str]:
    """Returns (aws_region, reason) for a given country string."""
    lower = country.lower()
    for fragment, region, reason in GEO_REGION_MAP:
        if fragment in lower:
            return region, reason
    return "us-east-1", "Default region fallback"


def profile_attacker(ip: str, current_threat=None) -> dict:
    """
    Fetches GeoIP data for an IP and maps it to the nearest AWS region.
    """
    geo_data = {
        "country": "Unknown",
        "city":    "Unknown",
        "isp":     "Unknown",
        "asn":     "Unknown",
    }

    try:
        response = requests.get(f"http://ip-api.com/json/{ip}", timeout=5)
        if response.status_code == 200:
            data = response.json()
            if data.get("status") == "success":
                geo_data["country"] = data.get("country", "Unknown")
                geo_data["city"]    = data.get("city", "Unknown")
                geo_data["isp"]     = data.get("isp", "Unknown")
                geo_data["asn"]     = data.get("as", "Unknown")
    except Exception as e:
        print(f"[GEOIP] Lookup failed for {ip}: {e}")

    region, reason = _geo_to_region(geo_data["country"])

    return {
        "geo":              geo_data,
        "simulated_region": region,
        "region_reason":    reason,
    }

def _call_gemini(prompt: str, max_retries: int = 3, base_delay: float = 10.0) -> str | None:
    """
    Calls Gemini with exponential back-off on 429.
    Returns the raw text response or None on exhaustion.
    """
    delay = base_delay
    for attempt in range(max_retries):
        try:
            response = client.models.generate_content(
                model=_GEMINI_MODEL,
                contents=prompt,
            )
            return response.text.strip()
        except Exception as e:
            err = str(e).lower()
            if "429" in err or "quota" in err or "resource_exhausted" in err:
                if attempt < max_retries - 1:
                    print(f"Gemini Rate Limited (429). Retrying in {delay:.0f}s... "
                          f"(Attempt {attempt + 1}/{max_retries})")
                    time.sleep(delay)
                    delay *= 2
                else:
                    print(f"Gemini Rate Limited (429) - Using Rule-Based Fallback for Threat Intel")
                    return None
            else:
                print(f"Gemini error (non-rate-limit): {e}")
                traceback.print_exc()
                return None
    return None


def _parse_json_response(text: str) -> dict | None:
    """Strips markdown fences and parses JSON. Returns None on failure."""
    if not text:
        return None
    text = text.strip()
    for fence in ("```json", "```"):
        if text.startswith(fence):
            text = text[len(fence):]
    if text.endswith("```"):
        text = text[:-3]
    text = text.strip()
    if not text or "{" not in text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        print(f"JSON parse error: {e}")
        return None


def analyze_threat(threat: dict) -> dict:
    """
    Quick honeypot deploy/no-deploy decision for a raw threat event.
    """
    prompt = f"""
You are a cybersecurity threat analysis assistant.

Analyze the following threat intelligence event and decide whether a honeypot should be deployed.

Threat Data:
IP: {threat.get("value")}
Attack Type: {threat.get("attack_category")}
Confidence: {threat.get("confidence")}
Severity: {threat.get("severity")}

Return ONLY JSON in this format:
{{
  "deploy": true/false,
  "honeypot_type": "ssh/web/database",
  "reason": "short explanation"
}}
"""
    text   = _call_gemini(prompt)
    result = _parse_json_response(text) if text else None

    if result:
        return result

    confidence = threat.get("confidence", 0)
    hp_type    = "ssh" if threat.get("attack_category") == "brute_force" else "web"
    return {
        "deploy":         confidence > 0.5,
        "honeypot_type":  hp_type,
        "reason":         f"Rule Fallback: confidence={confidence}.",
    }


def analyze_threat_intel(intel_profile: dict) -> dict:
    """
    Deep analysis of an enriched threat profile.
    Returns attack phase, target service, AI summary, and deployment recommendation.
    """
    prompt = f"""
You are a senior security researcher. Analyze this enriched threat profile and provide a structured intelligence summary.

Threat Profile:
IP: {intel_profile.get('ip')}
Geo: {json.dumps(intel_profile.get('geo'))}
TTPs: {json.dumps(intel_profile.get('ttps'))}
CVEs: {json.dumps(intel_profile.get('cves'))}
Risk Score: {intel_profile.get('risk_score')}

Return ONLY JSON in this format:
{{
  "attack_phase": "Initial Access / Execution / Persistence / ...",
  "target_service": "SSH / Web / Database / ...",
  "ai_summary": "1-2 sentence executive summary",
  "deploy_recommendation": {{
    "type": "ssh or web or database",
    "region": "suggested-aws-region-slug",
    "ttl_minutes": 60
  }}
}}
"""
    text   = _call_gemini(prompt)
    result = _parse_json_response(text) if text else None

    if result:
        return result

    risk     = intel_profile.get("risk_score", 0)
    ttps     = intel_profile.get("ttps", [])
    is_brute = any("Brute Force" in t.get("name", "") for t in ttps)
    is_web   = any("Exploit" in t.get("name", "") for t in ttps)
    region   = intel_profile.get("geo", {}).get("simulated_region", "local")

    hp_type  = "ssh" if is_brute else ("web" if is_web or risk > 0.5 else None)

    return {
        "attack_phase":    "Initial Access" if is_brute else "Unknown",
        "target_service":  "SSH" if is_brute else ("Web" if is_web else "Unknown"),
        "ai_summary":      f"Rule Fallback: Risk={risk}. Matched {'SSH brute-force' if is_brute else 'web exploit' if is_web else 'generic threat'}.",
        "deploy_recommendation": {
            "type":        hp_type,
            "region":      region,
            "ttl_minutes": 30,
        },
    }


def analyze_session(session_events: list) -> dict:
    """
    Analyses a sequence of Cowrie honeypot events to determine
    attacker sophistication and intent.
    """
    if not session_events:
        return {"recommendation": "OBSERVE", "summary": "No events"}

    events_summary = []
    for e in session_events:
        eid = e.get("eventid") or e.get("event_type", "")
        if eid == "cowrie.login.failed":
            events_summary.append(f"Failed login: {e.get('username')}/{e.get('password')}")
        elif eid == "cowrie.login.success":
            events_summary.append(f"Successful login: {e.get('username')}/{e.get('password')}")
        elif eid == "cowrie.command.input":
            events_summary.append(f"Command: {e.get('input')}")

    events_summary = events_summary[-50:]

    prompt = f"""
Analyze this Cowrie honeypot session and provide an attacker profile.

Events:
{chr(10).join(events_summary)}

Return ONLY JSON in this format:
{{
  "phase": "recon / exploitation / post-exploitation",
  "sophistication": "low/medium/high",
  "intent": "short description",
  "commands_summary": "summary of commands used",
  "recommendation": "TERMINATE / OBSERVE",
  "alert_severity": "low/medium/high/critical"
}}
"""
    text   = _call_gemini(prompt)
    result = _parse_json_response(text) if text else None

    if result:
        return result
    cmds     = " ".join(events_summary).lower()
    intent   = "Unknown"
    phase    = "recon"
    skill    = "low"
    action   = "OBSERVE"
    severity = "low"

    if any(w in cmds for w in ("wget", "curl", "tftp", "fetch")):
        intent   = "Attempting to download external payload"
        phase    = "delivery"
        severity = "high"
        action   = "TERMINATE"
    elif any(w in cmds for w in ("whoami", "uname", "cat /etc/passwd", "id", "hostname")):
        intent   = "System discovery and credential harvesting"
        phase    = "discovery"
        severity = "medium"
    elif "failed login" in cmds:
        intent   = "Credential Brute Force"
        severity = "medium"

    return {
        "phase":            phase,
        "sophistication":   skill,
        "intent":           f"Rule Fallback: {intent}",
        "commands_summary": "Extracted from raw logs",
        "recommendation":   action,
        "alert_severity":   severity,
    }