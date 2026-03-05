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