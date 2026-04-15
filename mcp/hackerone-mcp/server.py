#!/usr/bin/env python3
"""
HackerOne MCP Server — public endpoints only (no auth required).

Provides three tools:
  - search_disclosed_reports: Search Hacktivity for disclosed reports
  - get_program_stats: Bounty ranges, response times, resolved counts
  - get_program_policy: Safe harbor, response SLA, excluded vuln classes

This is a lightweight wrapper around HackerOne's public GraphQL API.
Authenticated endpoints (submit_report, private scope) are deferred.

Usage (standalone test):
    python3 mcp/hackerone-mcp/server.py search "ssrf" --limit 5
    python3 mcp/hackerone-mcp/server.py stats "example-corp"
    python3 mcp/hackerone-mcp/server.py policy "example-corp"

MCP integration:
    Add to .claude/settings.json mcpServers — see config.json.
"""

import base64
import json
import os
import ssl
import sys
import urllib.request
import urllib.error
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path


# ── Load .env ──────────────────────────────────────────────────────────────
def _load_dotenv() -> None:
    env_path = Path(__file__).resolve().parent.parent.parent / ".env"
    if env_path.exists():
        for line in env_path.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, _, v = line.partition("=")
            os.environ.setdefault(k.strip(), v.strip())


_load_dotenv()

# ── Auth ────────────────────────────────────────────────────────────────────
_H1_USERNAME = (
    os.environ.get("H1_API_USERNAME", "")
    or os.environ.get("H1_RESEARCH_HANDLE", "")
).strip().lower()
_H1_TOKEN = os.environ.get("H1_API_TOKEN", "").strip()


def _auth_header() -> str | None:
    """Return Basic auth header value if credentials are configured."""
    if _H1_USERNAME and _H1_TOKEN:
        creds = base64.b64encode(f"{_H1_USERNAME}:{_H1_TOKEN}".encode()).decode()
        return f"Basic {creds}"
    return None


# ─── SSL context ─────────────────────────────────────────────────────────────
_SSL_CTX = ssl.create_default_context()
try:
    import certifi
    _SSL_CTX = ssl.create_default_context(cafile=certifi.where())
except ImportError:
    _SSL_CTX.check_hostname = False
    _SSL_CTX.verify_mode = ssl.CERT_NONE

H1_GRAPHQL = "https://hackerone.com/graphql"
H1_API_BASE = "https://api.hackerone.com/v1"
DEFAULT_TIMEOUT = 15


class HackerOneAPIError(Exception):
    """Raised on API failures (rate limit, timeout, bad response)."""
    def __init__(self, message, status_code=None):
        super().__init__(message)
        self.status_code = status_code


def _graphql_request(query: str, timeout: int = DEFAULT_TIMEOUT) -> dict:
    """Execute a GraphQL request against HackerOne's public API."""
    payload = json.dumps({"query": query}).encode("utf-8")
    headers = {k: v for k, v in {
        "Content-Type": "application/json",
        "User-Agent": "claude-bug-bounty/2.1",
        "Authorization": _auth_header(),
    }.items() if v is not None}

    def _send(req_headers: dict[str, str]) -> dict:
        req = urllib.request.Request(
            H1_GRAPHQL,
            data=payload,
            headers=req_headers,
        )
        with urllib.request.urlopen(req, timeout=timeout, context=_SSL_CTX) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            data = json.loads(body)
            if "errors" in data:
                raise HackerOneAPIError(
                    f"GraphQL errors: {data['errors']}",
                    status_code=200,
                )
            return data

    try:
        return _send(headers)
    except urllib.error.HTTPError as e:
        if e.code == 401 and "Authorization" in headers:
            public_headers = dict(headers)
            public_headers.pop("Authorization", None)
            try:
                return _send(public_headers)
            except urllib.error.HTTPError as retry_e:
                raise HackerOneAPIError(
                    f"HTTP {retry_e.code}: {retry_e.reason}",
                    status_code=retry_e.code,
                )
        raise HackerOneAPIError(
            f"HTTP {e.code}: {e.reason}",
            status_code=e.code,
        )
    except urllib.error.URLError as e:
        raise HackerOneAPIError(f"Network error: {e.reason}")
    except json.JSONDecodeError as e:
        raise HackerOneAPIError(f"Invalid JSON response: {e}")


def _api_request(path: str, params: dict[str, str | int] | None = None,
                 timeout: int = DEFAULT_TIMEOUT) -> dict:
    """Execute an authenticated HackerOne REST API request."""
    url = f"{H1_API_BASE}{path}"
    if params:
        query = urllib.parse.urlencode({k: v for k, v in params.items() if v not in (None, "")})
        if query:
            url = f"{url}?{query}"

    req = urllib.request.Request(
        url,
        headers={k: v for k, v in {
            "Accept": "application/json",
            "User-Agent": "claude-bug-bounty/2.1",
            "Authorization": _auth_header(),
        }.items() if v is not None},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_SSL_CTX) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return json.loads(body)
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        raise HackerOneAPIError(
            f"HTTP {e.code}: {e.reason}{' :: ' + body[:200] if body else ''}",
            status_code=e.code,
        )
    except urllib.error.URLError as e:
        raise HackerOneAPIError(f"Network error: {e.reason}")
    except json.JSONDecodeError as e:
        raise HackerOneAPIError(f"Invalid JSON response: {e}")


def _resolve_program(program: str) -> dict | None:
    """Resolve a HackerOne program handle to its API object."""
    target = (program or "").strip().lower()
    if not target:
        return None

    data = _api_request("/hackers/programs", params={"page[size]": 100})
    for item in data.get("data", []):
        attrs = item.get("attributes") or {}
        handle = (attrs.get("handle") or "").strip().lower()
        if handle == target or str(item.get("id", "")).strip() == program.strip():
            return item
    return None


# ─── Tool: search_disclosed_reports ──────────────────────────────────────────

def search_disclosed_reports(
    keyword: str = "",
    program: str = "",
    limit: int = 10,
) -> list[dict]:
    """Search HackerOne Hacktivity for disclosed reports.

    Args:
        keyword: Search term (vuln type, tech, etc.)
        program: HackerOne program handle (e.g. "shopify")
        limit: Max results (1-25)

    Returns:
        List of disclosed report summaries.
    """
    limit = max(1, min(100, limit))
    safe_keyword = keyword.replace('"', '\\"')
    safe_program = program.replace('"', '\\"')
    program_clause = f', team_handle: "{safe_program}"' if safe_program else ""
    query = f"""{{
      hacktivity_items(
        first: {limit},
        where: {{
          disclosed_at: {{ _is_null: false }}
          report: {{ title: {{ _icontains: "{safe_keyword}" }} }}
        }}{program_clause}
      ) {{
        nodes {{
          report {{
            title
            severity_rating
            disclosed_at
            url
            substate
          }}
          team {{
            handle
            name
          }}
        }}
      }}
    }}"""

    try:
        data = _graphql_request(query)
        nodes = ((data.get("data") or {}).get("hacktivity_items") or {}).get("nodes", [])
        results = []
        for node in nodes:
            report = node.get("report")
            team = node.get("team") or {}
            if not report:
                continue
            results.append({
                "title": report.get("title", ""),
                "severity": (report.get("severity_rating") or "unknown").upper(),
                "disclosed_at": (report.get("disclosed_at") or "")[:10],
                "url": report.get("url", ""),
                "state": report.get("substate", ""),
                "program": team.get("handle", ""),
                "program_name": team.get("name", ""),
            })
        return results
    except HackerOneAPIError:
        terms = []
        if keyword:
            terms.append(keyword)
        if program:
            terms.append(f"team:{program}")
        terms.append("disclosed:true")

        data = _api_request(
            "/hackers/hacktivity",
            params={
                "queryString": " AND ".join(terms),
                "page[size]": limit,
            },
        )
        nodes = data.get("data", [])

        results = []
        for node in nodes:
            attrs = node.get("attributes") or {}
            relationships = node.get("relationships") or {}
            report_data = ((relationships.get("report") or {}).get("data") or {})
            program_data = ((relationships.get("program") or {}).get("data") or {})
            report_attrs = report_data.get("attributes") or {}
            program_attrs = program_data.get("attributes") or {}
            if not report_attrs and not attrs:
                continue
            results.append({
                "title": report_attrs.get("title", attrs.get("title", "")),
                "severity": (attrs.get("severity_rating") or "unknown").upper(),
                "disclosed_at": (attrs.get("disclosed_at") or "")[:10],
                "url": attrs.get("url", ""),
                "state": attrs.get("substate", ""),
                "program": program_attrs.get("handle", ""),
                "program_name": program_attrs.get("name", ""),
            })

        return results


# ─── Tool: get_program_stats ────────────────────────────────────────────────

def get_program_stats(program: str) -> dict:
    """Get public statistics for a HackerOne program.

    Args:
        program: HackerOne program handle (e.g. "shopify")

    Returns:
        Dict with bounty info, response times, resolved counts.
    """
    safe_program = program.replace('"', '\\"')
    query = f"""{{
      team(handle: "{safe_program}") {{
        name
        handle
        url
        offers_bounties
        default_currency
        base_bounty
        resolved_report_count
        average_time_to_bounty_awarded
        average_time_to_first_program_response
        launched_at
        state
      }}
    }}"""
    try:
        data = _graphql_request(query)
        team = ((data.get("data") or {}).get("team") or {})
        if not team:
            return {"error": f"Program '{program}' not found", "program": program}
        return {
            "program": team.get("handle", ""),
            "name": team.get("name", ""),
            "url": team.get("url", ""),
            "offers_bounties": team.get("offers_bounties", False),
            "currency": team.get("default_currency", "USD"),
            "base_bounty": team.get("base_bounty"),
            "resolved_reports": team.get("resolved_report_count"),
            "avg_days_to_bounty": team.get("average_time_to_bounty_awarded"),
            "avg_days_to_first_response": team.get("average_time_to_first_program_response"),
            "launched_at": (team.get("launched_at") or "")[:10],
            "state": team.get("state", ""),
        }
    except HackerOneAPIError:
        team = _resolve_program(program)
        attrs = (team or {}).get("attributes") or {}
        if not attrs:
            return {"error": f"Program '{program}' not found", "program": program}

        return {
            "program": attrs.get("handle", ""),
            "name": attrs.get("name", ""),
            "url": attrs.get("url", ""),
            "offers_bounties": attrs.get("offers_bounties", False),
            "currency": attrs.get("currency", "USD"),
            "base_bounty": attrs.get("base_bounty"),
            "resolved_reports": attrs.get("number_of_reports_for_user"),
            "avg_days_to_bounty": None,
            "avg_days_to_first_response": None,
            "launched_at": (attrs.get("started_accepting_at") or "")[:10],
            "state": attrs.get("state", ""),
        }


# ─── Tool: get_program_policy ────────────────────────────────────────────────

def get_program_policy(program: str) -> dict:
    """Get the public policy for a HackerOne program.

    Args:
        program: HackerOne program handle (e.g. "shopify")

    Returns:
        Dict with safe harbor status, response SLAs, excluded vuln classes.
    """
    safe_program = program.replace('"', '\\"')
    query = f"""{{
      team(handle: "{safe_program}") {{
        name
        handle
        policy
        offers_bounties
        structured_scopes {{
          nodes {{
            asset_type
            asset_identifier
            eligible_for_bounty
            eligible_for_submission
            instruction
          }}
        }}
      }}
    }}"""
    try:
        data = _graphql_request(query)
        team = ((data.get("data") or {}).get("team") or {})
        if not team:
            return {"error": f"Program '{program}' not found", "program": program}
        scope_nodes = (team.get("structured_scopes") or {}).get("nodes", [])
        scopes = []
        for s in scope_nodes:
            scopes.append({
                "type": s.get("asset_type", ""),
                "identifier": s.get("asset_identifier", ""),
                "bounty_eligible": s.get("eligible_for_bounty", False),
                "submission_eligible": s.get("eligible_for_submission", True),
                "instruction": s.get("instruction", ""),
            })
        return {
            "program": team.get("handle", ""),
            "name": team.get("name", ""),
            "offers_bounties": team.get("offers_bounties", False),
            "policy_text": team.get("policy", ""),
            "scopes": scopes,
        }
    except HackerOneAPIError:
        team = _resolve_program(program)
        attrs = (team or {}).get("attributes") or {}
        if not attrs:
            return {"error": f"Program '{program}' not found", "program": program}

        scopes = []
        program_handle = (attrs.get("handle") or program).strip()
        scopes_data = _api_request(
            f"/hackers/programs/{urllib.parse.quote(program_handle)}/structured_scopes",
            params={"page[size]": 100},
        )
        scope_nodes = scopes_data.get("data", [])
        for s in scope_nodes:
            sattrs = s.get("attributes") or {}
            scopes.append({
                "type": sattrs.get("asset_type", ""),
                "identifier": sattrs.get("asset_identifier", ""),
                "bounty_eligible": sattrs.get("eligible_for_bounty", False),
                "submission_eligible": sattrs.get("eligible_for_submission", True),
                "instruction": sattrs.get("instruction", ""),
            })

        return {
            "program": attrs.get("handle", ""),
            "name": attrs.get("name", ""),
            "offers_bounties": attrs.get("offers_bounties", False),
            "policy_text": attrs.get("policy", ""),
            "scopes": scopes,
        }


def check_auth() -> dict:
    """Check whether credentials are configured and working."""
    if not _H1_USERNAME or not _H1_TOKEN:
        return {
            "authenticated": False,
            "reason": "H1_API_USERNAME or H1_API_TOKEN not set in .env",
        }
    try:
        _api_request("/hackers/me/reports", params={"page[size]": 1})
        username = _H1_USERNAME
        return {
            "authenticated": True,
            "username": username,
            "reason": "OK",
        }
    except HackerOneAPIError as e:
        return {"authenticated": False, "reason": str(e)}


def duplicate_check(
    vuln_class: str,
    program: str,
    keyword: str = "",
) -> dict:
    """
    Check if a finding likely duplicates an existing disclosed report
    on the same program.
    """
    search_term = f"{vuln_class} {keyword}".strip()
    try:
        matches = search_disclosed_reports(
            keyword=search_term,
            program=program,
            limit=5,
        )
    except HackerOneAPIError:
        try:
            matches = search_disclosed_reports(keyword=search_term, limit=5)
        except HackerOneAPIError:
            matches = []

    likely_dup = len(matches) > 0

    if not matches:
        recommendation = "SUBMIT"
    elif len(matches) >= 3:
        recommendation = "LIKELY_DUP"
    else:
        recommendation = "INVESTIGATE"

    return {
        "likely_duplicate": likely_dup,
        "matches": matches,
        "recommendation": recommendation,
        "search_term": search_term,
        "program": program,
        "note": (
            "These are DISCLOSED reports only. Non-disclosed duplicates "
            "are not visible via the public API."
        ),
    }


# ─── CLI interface ───────────────────────────────────────────────────────────

def main():
    if len(sys.argv) < 2:
        print("Usage:")
        print("  python3 server.py auth")
        print("  python3 server.py search <keyword> [--program <handle>] [--limit N]")
        print("  python3 server.py stats <program>")
        print("  python3 server.py policy <program>")
        print("  python3 server.py dupcheck <vuln_class> <program> [keyword]")
        sys.exit(1)

    cmd = sys.argv[1]

    try:
        if cmd == "auth":
            result = check_auth()
            print(json.dumps(result, indent=2))

        elif cmd == "search":
            keyword = sys.argv[2] if len(sys.argv) > 2 else ""
            program = ""
            limit = 10
            i = 3
            while i < len(sys.argv):
                if sys.argv[i] == "--program" and i + 1 < len(sys.argv):
                    program = sys.argv[i + 1]
                    i += 2
                elif sys.argv[i] == "--limit" and i + 1 < len(sys.argv):
                    limit = int(sys.argv[i + 1])
                    i += 2
                else:
                    i += 1
            results = search_disclosed_reports(keyword=keyword, program=program, limit=limit)
            print(json.dumps(results, indent=2))

        elif cmd == "stats":
            program = sys.argv[2] if len(sys.argv) > 2 else ""
            if not program:
                print("Error: program handle required")
                sys.exit(1)
            result = get_program_stats(program)
            print(json.dumps(result, indent=2))

        elif cmd == "policy":
            program = sys.argv[2] if len(sys.argv) > 2 else ""
            if not program:
                print("Error: program handle required")
                sys.exit(1)
            result = get_program_policy(program)
            print(json.dumps(result, indent=2))

        elif cmd == "dupcheck":
            if len(sys.argv) < 4:
                print("Usage: server.py dupcheck <vuln_class> <program> [keyword]")
                sys.exit(1)
            vuln_class = sys.argv[2]
            program = sys.argv[3]
            keyword = sys.argv[4] if len(sys.argv) > 4 else ""
            result = duplicate_check(vuln_class, program, keyword)
            print(json.dumps(result, indent=2))

        else:
            print(f"Unknown command: {cmd}")
            sys.exit(1)

    except HackerOneAPIError as e:
        print(json.dumps({"error": str(e), "status_code": e.status_code}))
        sys.exit(1)


if __name__ == "__main__":
    main()
