import logging
import urllib.request
import urllib.parse
import json

log = logging.getLogger("0xhunter.websocket")

class WebSocketHunter:
    """Test WebSocket endpoints for CSWSH (Cross-Site WebSocket Hijacking) 
    and general authentication/authorization bypasses during handshake.
    """
    def __init__(self, cookies: str = "", extra_headers: dict = None):
        self.cookies = cookies
        self.extra_headers = extra_headers or {}
        
    def _attempt_handshake(self, endpoint: str, override_headers: dict = None) -> dict:
        """Attempt to initiate a WebSocket upgrade handshake using HTTP."""
        # Clean protocol to http/https for the handshake
        if endpoint.startswith("ws://"):
            endpoint = "http://" + endpoint[5:]
        elif endpoint.startswith("wss://"):
            endpoint = "https://" + endpoint[6:]
            
        headers = {
            "Connection": "Upgrade",
            "Upgrade": "websocket",
            "Sec-WebSocket-Version": "13",
            "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
            "User-Agent": "0xHunter WebSocket Probe"
        }
        
        # Merge default headers
        if self.cookies:
            headers["Cookie"] = self.cookies
        for k, v in self.extra_headers.items():
            headers[k] = v
            
        # Apply overrides
        if override_headers:
            for k, v in override_headers.items():
                if v is None:
                    headers.pop(k, None)
                else:
                    headers[k] = v
                    
        try:
            req = urllib.request.Request(endpoint, method="GET")
            for k, v in headers.items():
                req.add_header(k, v)
                
            # Use a custom opener to catch 101 status since urlopen might complain
            class ErrorCatchingProcessor(urllib.request.HTTPErrorProcessor):
                def http_response(self, request, response):
                    return response
                def https_response(self, request, response):
                    return response
            
            opener = urllib.request.build_opener(ErrorCatchingProcessor())
            with opener.open(req, timeout=10) as resp:
                status = resp.status
                return {"status": status, "headers": dict(resp.headers)}
                
        except Exception as e:
            if hasattr(e, 'code'):
                return {"status": e.code, "headers": {}}
            return {"status": 0, "error": str(e)}

    def test_cswsh(self, endpoint: str) -> dict:
        """Test for Cross-Site WebSocket Hijacking (CSWSH) by spoofing the Origin."""
        evil_origin = "https://evil-attacker.com"
        res = self._attempt_handshake(endpoint, override_headers={"Origin": evil_origin})
        
        out = {
            "status": res.get("status", 0),
            "vulnerable": False,
            "note": "CSWSH not detected."
        }
        
        if res.get("status") == 101:
            out["vulnerable"] = True
            out["note"] = f"Server accepted handshake (101) with arbitrary Origin: {evil_origin}. This indicates potential CSWSH vulnerability."
        elif res.get("status") in [403, 400]:
            out["note"] = f"Server rejected arbitrary Origin (HTTP {res.get('status')}). Good."
            
        return out

    def test_unauth_access(self, endpoint: str) -> dict:
        """Test if the WebSocket allows connection without cookies or auth headers."""
        if not self.cookies and 'Authorization' not in self.extra_headers:
            return {"status": 0, "vulnerable": False, "note": "No credentials provided in context to test unauth bypass."}
            
        # Strip cookies and auth headers
        strip_headers = {
            "Cookie": None,
            "Authorization": None
        }
        res = self._attempt_handshake(endpoint, override_headers=strip_headers)
        
        out = {
            "status": res.get("status", 0),
            "vulnerable": False,
            "note": "Unauthenticated handshake check."
        }
        
        if res.get("status") == 101:
            out["vulnerable"] = True
            out["note"] = "Server accepted handshake (101) without authentication headers. Check if socket allows unauth commands."
        else:
            out["note"] = f"Server rejected unauthenticated handshake (HTTP {res.get('status')})."
            
        return out

    def run_full_scan(self, endpoint: str) -> str:
        out = [f"## WebSocket Scan Report for {endpoint}"]
        
        # 1. Baseline connection test
        out.append("\n### 1. Baseline Handshake")
        base = self._attempt_handshake(endpoint)
        out.append(f"- Status: HTTP {base.get('status', 'Error')}")
        if base.get("status") != 101:
            out.append("- Initial connection failed or rejected. Further tests may be inaccurate.")
            
        # 2. CSWSH test
        out.append("\n### 2. Cross-Site WebSocket Hijacking (CSWSH)")
        cswsh = self.test_cswsh(endpoint)
        out.append(f"- Status: HTTP {cswsh['status']}")
        out.append(f"- Vulnerable: {cswsh['vulnerable']}")
        out.append(f"- Details: {cswsh['note']}")
        
        # 3. Unauthenticated access test
        out.append("\n### 3. Unauthenticated Access")
        unauth = self.test_unauth_access(endpoint)
        out.append(f"- Status: HTTP {unauth['status']}")
        out.append(f"- Vulnerable: {unauth['vulnerable']}")
        out.append(f"- Details: {unauth['note']}")

        return "\n".join(out)
