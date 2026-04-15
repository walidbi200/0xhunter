import json
import logging
import re
import os
from pathlib import Path
from typing import Optional, List

log = logging.getLogger("0xhunter.waf_detect")

WAF_SIGNATURES = {
    "cloudflare": ["cf-ray", "cloudflare", "__cfduid", "cf-cache-status", "cf-mitigated", "cf-request-id"],
    "akamai": ["akamai", "x-akamai-transformed", "akamaighost", "akamai-grn", "x-akamai-request-id"],
    "aws_waf": ["x-amzn-requestid", "x-amz-cf-id", "awselb", "x-amzn-trace-id"],
    "imperva": ["incap_ses_", "visid_incap_", "x-cdn: imperva", "x-iinfo", "incap_"],
    "modsecurity": ["mod_security", "noyb"],
    "f5_bigip": ["bigip", "f5", "big-ip", "x-cnection"],
    "fastly": ["fastly", "x-fastly"],
    "sucuri": ["x-sucuri", "sucuri/cloudproxy"],
}

WAF_BLOCK_STATUS = {403, 406, 429, 503}

def detect_waf(response_headers: dict, response_body: str) -> Optional[str]:
    """Identify WAF vendor from response fingerprint."""
    # Convert headers to a flat lowercase string for easy grepping
    headers_str = json.dumps(response_headers).lower()
    body_str = response_body.lower()
    
    for waf_type, signatures in WAF_SIGNATURES.items():
        for sig in signatures:
            sig_lower = sig.lower()
            if sig_lower in headers_str or sig_lower in body_str:
                return waf_type
    return None

def is_waf_blocked(status_code: int, response_headers: dict, response_body: str) -> tuple[bool, Optional[str]]:
    """Determine if a request was blocked by a WAF and identify it."""
    waf = detect_waf(response_headers, response_body)
    
    # Heuristic for blocking
    is_blocked = False
    
    if status_code in WAF_BLOCK_STATUS:
        is_blocked = True
    
    if waf and is_blocked:
        return True, waf
    
    # Special checks for HTML body blocks
    body_lower = response_body.lower()
    if "attention required! | cloudflare" in body_lower or "please enable cookies" in body_lower:
        return True, "cloudflare"
    if "request blocked" in body_lower and "incapsula" in body_lower:
        return True, "imperva"
        
    return False, waf

def get_bypass_strategy(waf_type: str, vuln_class: str) -> List[str]:
    """Return evasion payloads specific to this WAF + vuln class combo.
    Calls learn_from_payloads mechanism via payload_learner if available.
    """
    try:
        from tools import payload_learner
        payloads = payload_learner.fetch_payloads(vuln_class, waf=waf_type)
        if payloads:
            # Return top 5 bypass payloads
            return payloads[:5]
    except Exception as e:
        log.warning(f"Could not load bypass payloads via payload_learner: {e}")
    
    # Fallback dummy logic if local DB isn't available
    fallback = []
    vuln = vuln_class.lower()
    if vuln == "xss":
        fallback = ["<svg/onload=alert(1)>", "<img src=x onerror=prompt()>", "javascript:alert(1)//"]
    elif vuln == "sqli":
        fallback = ["' OR 1=1--", "UNION SELECT NULL--", "/*!50000UNION*/ /*!50000SELECT*/ NULL"]
    elif vuln == "ssrf":
        fallback = ["http://127.0.0.1", "http://0.0.0.0", "http://[::]"]
    
    return fallback
