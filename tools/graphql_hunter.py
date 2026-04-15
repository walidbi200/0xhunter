import logging
import urllib.request
import urllib.parse
import json

log = logging.getLogger("0xhunter.graphql")

class GraphQLHunter:
    """GraphQL specific attack module.
    
    Tests for generic GraphQL attacks: Schema Introspection, Aliasing/Batching Rate Limits,
    and Field Suggestion enumeration.
    """
    
    def __init__(self, cookies: str = "", extra_headers: dict = None):
        self.cookies = cookies
        self.extra_headers = extra_headers or {}
        
    def _send_query(self, endpoint: str, query: str, variables: dict = None) -> dict:
        """Send a standard POST request with a GraphQL payload."""
        try:
            req = urllib.request.Request(endpoint, method='POST')
            req.add_header('User-Agent', '0xHunter GraphQL Probe')
            req.add_header('Content-Type', 'application/json')
            if self.cookies:
                req.add_header('Cookie', self.cookies)
            for k, v in self.extra_headers.items():
                req.add_header(k, v)
                
            payload = {"query": query}
            if variables:
                payload["variables"] = variables
                
            body = json.dumps(payload)
            req.data = body.encode('utf-8')
            
            with urllib.request.urlopen(req, timeout=15) as resp:
                status = resp.status
                out = {"status": status}
                raw = resp.read(100000).decode('utf-8', errors='replace')
                try:
                    out["json"] = json.loads(raw)
                    out["raw"] = raw[:2000]
                except json.JSONDecodeError:
                    out["raw"] = raw[:2000]
                return out
        except urllib.error.HTTPError as e:
            try:
                raw = e.read().decode('utf-8', errors='replace')
                return {"status": e.code, "raw": raw[:2000], "json": json.loads(raw) if "{" in raw else None}
            except Exception:
                return {"status": e.code, "raw": str(e)}
        except Exception as e:
            return {"status": 0, "error": str(e)}

    def introspection_scan(self, endpoint: str) -> dict:
        """Attempt to dump the GraphQL schema."""
        query = '''
        query IntrospectionQuery {
          __schema {
            queryType { name }
            mutationType { name }
            subscriptionType { name }
            types {
              ...FullType
            }
            directives {
              name
              locations
            }
          }
        }
        fragment FullType on __Type {
          kind
          name
          description
          fields(includeDeprecated: true) {
            name
            description
            isDeprecated
            deprecationReason
          }
          inputFields {
            name
            description
          }
          interfaces {
            name
          }
          enumValues(includeDeprecated: true) {
            name
            description
            isDeprecated
            deprecationReason
          }
          possibleTypes {
            name
          }
        }
        '''
        res = self._send_query(endpoint, query)
        out = {"status": res["status"], "success": False, "schema": None}
        if res.get("json") and "data" in res["json"] and "__schema" in res["json"]["data"]:
            out["success"] = True
            schema = res["json"]["data"]["__schema"]
            
            types = schema.get("types", [])
            query_fields = []
            mutation_fields = []
            
            # Simple summarizer
            for t in types:
                if t.get("name") == "Query" and t.get("fields"):
                    query_fields = [f["name"] for f in t["fields"]]
                elif t.get("name") == "Mutation" and t.get("fields"):
                    mutation_fields = [f["name"] for f in t["fields"]]
            
            out["summary"] = f"Introspection SUCCESS! Queries: {len(query_fields)}, Mutations: {len(mutation_fields)}"
            out["queries"] = query_fields
            out["mutations"] = mutation_fields
            out["raw_schema_snapshot"] = res["raw"][:1000]
        else:
            out["summary"] = "Introspection disabled or failed."
            out["raw"] = res.get("raw", "")[:200]
        return out

    def batch_attack(self, endpoint: str) -> dict:
        """Test array-based batching for OTP/rate limit bypass."""
        # A common test is to submit an array of queries instead of a single object
        payload = [
            {"query": "query { __typename }"},
            {"query": "query { __typename }"},
            {"query": "query { __typename }"}
        ]
        try:
            req = urllib.request.Request(endpoint, method='POST')
            req.add_header('User-Agent', '0xHunter GraphQL Probe')
            req.add_header('Content-Type', 'application/json')
            if self.cookies:
                req.add_header('Cookie', self.cookies)
            for k, v in self.extra_headers.items():
                req.add_header(k, v)
                
            body = json.dumps(payload)
            req.data = body.encode('utf-8')
            
            with urllib.request.urlopen(req, timeout=15) as resp:
                status = resp.status
                raw = resp.read().decode('utf-8', errors='replace')
                if "[" in raw and "data" in raw:
                    return {"status": status, "vulnerable": True, "note": "Endpoint accepts JSON array batching (can be used for rate limit bypass)."}
                return {"status": status, "vulnerable": False, "note": "Endpoint did not return batched results."}
        except Exception as e:
            return {"status": 0, "vulnerable": False, "note": f"Request failed: {e}"}

    def field_suggestion_enum(self, endpoint: str) -> dict:
        """Use field suggestion errors to enumerate hidden GraphQL fields.
        GraphQL servers often say 'Did you mean "email"?' if you query 'emailAddress'.
        """
        # Testing a non-existent field to provoke a suggestion error
        query = 'query { admin }'
        res = self._send_query(endpoint, query)
        if res.get("json") and "errors" in res["json"]:
            errors = res["json"]["errors"]
            for err in errors:
                msg = err.get("message", "")
                if "Did you mean" in msg:
                    return {
                        "status": res["status"],
                        "vulnerable": True,
                        "suggestion": msg,
                        "note": "Field suggestion/leakage is active (Clairvoyance technique)."
                    }
        return {"status": res.get("status", 0), "vulnerable": False, "note": "No suggestion leakage detected."}

    def run_full_scan(self, endpoint: str) -> str:
        out = [f"## GraphQL Deep Scan Report for {endpoint}"]
        
        # 1. Introspection
        out.append("\n### 1. Schema Introspection")
        intro = self.introspection_scan(endpoint)
        out.append(f"- Status: HTTP {intro['status']}")
        out.append(f"- Finding: {intro['summary']}")
        if intro.get("queries"):
            out.append(f"- Discovered Queries (Top 10): {', '.join(intro['queries'][:10])}")
        if intro.get("mutations"):
            out.append(f"- Discovered Mutations (Top 10): {', '.join(intro['mutations'][:10])}")
        if not intro["success"]:
            out.append(f"- Raw Output Snippet: {intro.get('raw', '')}")
            
        # 2. Batching
        out.append("\n### 2. Array-based Batching")
        batch = self.batch_attack(endpoint)
        out.append(f"- Status: HTTP {batch['status']}")
        out.append(f"- Vulnerable: {batch['vulnerable']}")
        out.append(f"- Note: {batch['note']}")
        
        # 3. Field Suggestion / Clairvoyance
        out.append("\n### 3. Field Suggestion Enumeration")
        cvo = self.field_suggestion_enum(endpoint)
        out.append(f"- Status: HTTP {cvo['status']}")
        out.append(f"- Vulnerable: {cvo['vulnerable']}")
        out.append(f"- Note: {cvo['note']}")
        if cvo['vulnerable']:
            out.append(f"- Example Leak: {cvo.get('suggestion')}")

        return "\n".join(out)
