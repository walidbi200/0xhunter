import json
import logging
import re
from typing import Dict, Any

log = logging.getLogger("0xhunter.confidence_scorer")

LOW_HANGING_KEYWORDS = [
    "disclosure", "exposed", "default credential", "version disclosure",
    "actuator", "admin panel", "open redirect", "directory listing",
    "backup file", "robots.txt", "debug", "stack trace", "error message",
    "internal ip", "config", "swagger", "api-docs", "graphql introspect",
]

def score_finding(finding, client=None, model: str = None):
    text_lower = ""
    if isinstance(finding, dict):
        text_lower = json.dumps(finding).lower()
    else:
        text_lower = str(finding).lower()
        
    for keyword in LOW_HANGING_KEYWORDS:
        if keyword in text_lower:
            log.info(f"Low-hanging fruit keyword '{keyword}' detected — fast-path score")
            # Return dict if string passed (for verify script compatibility), float otherwise (for orchestration)
            if isinstance(finding, str):
                return {
                    "confidence_score": 0.45,
                    "reasoning": f"Low-hanging fruit keyword '{keyword}' detected — fast-path score",
                    "bypass_reason": "keyword_match",
                }
            return 0.45

    if client is None:
        try:
            from brain import LLMClient
            client = LLMClient()
        except ImportError:
            log.warning("Could not import LLMClient, returning flat score of 0.6")
            return 0.6

    if model is None:
        model = client.DEFAULT_MODELS.get(client.provider) or "qwen2.5-coder:32b"

    finding_str = json.dumps(finding, indent=2)

    system_prompt = """You are a bug bounty triage specialist.
Your job is to assess the raw output of a scanning tool or agent and determine the probability (0.0 to 1.0) that the finding is a genuine, exploitable vulnerability, rather than a false positive.

CRITERIA FOR HIGH CONFIDENCE (>0.8):
- Specific vulnerability with clear impact (e.g., SQLi, RCE, IDOR, XSS).
- The evidence contains a definitive response body match or specific behavior (e.g. sleep time, payload echo), not just a 200/403 status code.
- Reliable tool source (e.g., a specific custom nuclei template with a high-quality tag is better than a generic port scan).

CRITERIA FOR LOW CONFIDENCE (<0.5):
- Finding is based solely on HTTP status codes or missing headers.
- Information disclosure without impact (e.g. typical 404 pages or standard error logs).
- "Possible XSS" where the payload did not clearly execute/echo in a vulnerable context.
- WAF ban messages misinterpreted as findings.

Output STRICTLY a JSON object with this exact schema:
{
  "reasoning": "Brief 1 sentence explanation of why.",
  "confidence_score": 0.0 to 1.0 float value
}
Do NOT output anything other than JSON.
"""

    user_prompt = f"""Review the following finding:

{finding_str}

Evaluate the confidence score based on the criteria."""

    try:
        response = client.chat(model, system_prompt, user_prompt, max_tokens=200)
        
        # Extract JSON using regex in case the model wraps it with markdown
        match = re.search(r'\{.*\}', response.replace('\n', ' '), re.DOTALL)
        if not match:
            log.warning("No JSON found in scorer response, falling back to 0.5. Response: %s", response[:100])
            return 0.5
            
        result = json.loads(match.group(0))
        score = float(result.get("confidence_score", 0.5))
        
        # Clamp to bounds
        score = max(0.0, min(1.0, score))
        log.info(f"Confidence score evaluated: {score} - {result.get('reasoning')}")
        
        if isinstance(finding, str):
            return {"confidence_score": score, "reasoning": result.get("reasoning", "")}
        return score

    except Exception as e:
        log.warning("Exception during confidence scoring, falling back to 0.5: %s", e)
        if isinstance(finding, str):
            return {"confidence_score": 0.5, "reasoning": f"Exception: {e}"}
        return 0.5
