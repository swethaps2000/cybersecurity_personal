import os
import json
import traceback
import time
from google import genai
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Initialize Gemini client
client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))

def analyze_threat(threat):
    """
    Sends threat intelligence data to Gemini and returns
    a deployment recommendation.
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

    max_retries = 3
    retry_delay = 10

    for attempt in range(max_retries):
        try:
            # Use gemini-2.0-flash which is confirmed available
            response = client.models.generate_content(
                model="gemini-2.5-flash-lite",
                contents=prompt
            )

            text = response.text.strip()

            # Remove markdown if Gemini returns ```json
            if text.startswith("```json"):
                text = text[7:]
            if text.startswith("```"):
                text = text[3:]
            if text.endswith("```"):
                text = text[:-3]

            text = text.strip()

            # Convert response to JSON
            decision = json.loads(text)
            return decision

        except Exception as e:
            err_str = str(e).lower()
            if "429" in err_str or "quota" in err_str:
                print(f"Gemini Rate Limited (429). Retrying in {retry_delay}s... (Attempt {attempt+1}/{max_retries})")
                time.sleep(retry_delay)
                retry_delay *= 2
                continue
            
            print("AI decision error details:")
            traceback.print_exc()

            return {
                "deploy": False,
                "honeypot_type": None,
                "reason": f"AI analysis failed: {str(e)}"
            }
    
    return {
        "deploy": False,
        "honeypot_type": None,
        "reason": "AI analysis timed out after retries"
    }

def profile_attacker(ip, current_threat=None):
    """
    Looks up GeoIP info for an IP and performs AI risk assessment.
    Returns: dict with geo info, risk score, and suggested region.
    """
    import requests
    geo_data = {
        "country": "Unknown",
        "city": "Unknown",
        "isp": "Unknown",
        "asn": "Unknown"
    }
    
    try:
        # Use ip-api.com (free, no key required)
        response = requests.get(f"http://ip-api.com/json/{ip}", timeout=5)
        if response.status_code == 200:
            data = response.json()
            if data.get("status") == "success":
                geo_data["country"] = data.get("country", "Unknown")
                geo_data["city"] = data.get("city", "Unknown")
                geo_data["isp"] = data.get("isp", "Unknown")
                geo_data["asn"] = data.get("as", "Unknown")
    except Exception as e:
        print(f"GeoIP lookup failed: {e}")

    # Map country to simulated region
    country = geo_data.get("country", "").lower()
    simulated_region = "local"
    if "united states" in country or "us" == country:
        simulated_region = "us-east-1"
    elif "russia" in country or "ukraine" in country or "poland" in country:
        simulated_region = "eu-central-1"
    elif "china" in country or "japan" in country or "india" in country:
        simulated_region = "ap-southeast-1"
    elif "uk" in country or "germany" in country or "france" in country:
        simulated_region = "eu-west-1"
        
    return {
        "geo": geo_data,
        "simulated_region": simulated_region
    }

def analyze_threat_intel(intel_profile):
    """
    Analyzes enriched threat intelligence to determine attack nature and risk.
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
"attack_phase": "Initial Access / Execution / ...",
"target_service": "SSH / Web / ...",
"ai_summary": "1-2 sentence executive summary",
"deploy_recommendation": {{
    "type": "ssh or web only",
    "region": "suggested-cloud-region",
    "ttl_minutes": 60
  }}
}}
"""
    try:
        response = client.models.generate_content(
            model="gemini-2.5-flash-lite",
            contents=prompt
        )
        text = response.text.strip()

        if text.startswith("```json"):
            text = text[7:]
        if text.startswith("```"):
            text = text[3:]
        if text.endswith("```"):
            text = text[:-3]

        text = text.strip()

        # Validate response before parsing
        if not text:
            raise ValueError("Gemini returned empty response")

        if "{" not in text:
            raise ValueError("Gemini response not JSON")

        decision = json.loads(text)

        return decision
    except Exception as e:
        err_str = str(e).lower()
        if "429" in err_str or "quota" in err_str:
            print(f"Gemini Rate Limited (429) - Using Rule-Based Fallback for Threat Intel")
            # Fallback logic based on the profile
            risk = intel_profile.get('risk_score', 0)
            ttps = intel_profile.get('ttps', [])
            is_brute = any("Brute Force" in t.get("name", "") for t in ttps)
            
            return {
                "attack_phase": "Initial Access" if is_brute else "Unknown",
                "target_service": "SSH" if is_brute else "Unknown",
                "ai_summary": f"Rule Fallback: High risk ({risk}) matched to SSH honeypot deployment.",
                "deploy_recommendation": {
                    "type": "ssh" if is_brute else ("web" if risk > 0.5 else None),
                    "region": intel_profile.get("geo", {}).get("simulated_region", "local"),
                    "ttl_minutes": 30
                }
            }
            
        print(f"Error in analyze_threat_intel: {e}")
        return {
            "attack_phase": "Unknown",
            "target_service": "SSH",
            "ai_summary": f"AI Analysis failed: {str(e)}",
            "deploy_recommendation": {"type": "ssh", "region": "local", "ttl_minutes": 30}
        }

def analyze_session(session_events):
    """
    Analyzes a sequence of Cowrie honeypot events to determine
    attacker sophistication and intent.
    """
    if not session_events:
        return {"recommendation": "OBSERVE", "summary": "No events"}
        
    events_summary = []
    for e in session_events:
        eventid = e.get("eventid")
        if eventid == "cowrie.login.failed":
            events_summary.append(f"Failed login: {e.get('username')}/{e.get('password')}")
        elif eventid == "cowrie.login.success":
            events_summary.append(f"Successful login: {e.get('username')}/{e.get('password')}")
        elif eventid == "cowrie.command.input":
            events_summary.append(f"Command: {e.get('input')}")
    
    # Take latest 50 events to avoid token limits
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
    try:
        response = client.models.generate_content(
            model="gemini-2.5-flash-lite",
            contents=prompt
        )
        text = response.text.strip().replace("```json", "").replace("```", "").strip()
        return json.loads(text)
    except Exception as e:
        err_str = str(e).lower()
        if "429" in err_str or "quota" in err_str:
            print(f"Gemini Rate Limited (429) - Using Rule-Based Fallback for Session Analysis")
            
            # Simple rule-based fallback based on what they typed
            commands = " ".join(events_summary).lower()
            intent = "Unknown"
            phase = "recon"
            skill = "low"
            action = "OBSERVE"
            severity = "low"
            
            if "wget" in commands or "curl" in commands:
                intent = "Attempting to download external payload"
                phase = "delivery"
                severity = "high"
                action = "TERMINATE"
            elif "whoami" in commands or "uname" in commands or "cat /etc/passwd" in commands:
                intent = "System discovery and credential harvesting"
                phase = "discovery"
                severity = "medium"
            elif "failed login" in commands:
                intent = "Credential Brute Force"
                severity = "medium"
            
            return {
                "phase": phase,
                "sophistication": skill,
                "intent": f"Rule Fallback: {intent}",
                "commands_summary": "Extracted from raw logs",
                "recommendation": action,
                "alert_severity": severity
            }
            
        print(f"Error in analyze_session: {e}")
        return {
            "phase": "Unknown",
            "sophistication": "Unknown",
            "recommendation": "OBSERVE",
            "alert_severity": "low",
            "intent": "Error: " + str(e),
            "commands_summary": ""
        }
