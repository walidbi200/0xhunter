#!/usr/bin/env python3
"""
sync_hackerone.py — Download and index HackerOne reports for agent learning.

Downloads the reddelexc/hackerone-reports dataset (data.csv) and converts it
into a searchable JSONL database that the agent can query at runtime via the
search_hackerone_reports tool.

Usage:
    python3 scripts/sync_hackerone.py           # download + build DB
    python3 scripts/sync_hackerone.py --force    # force re-download
    python3 scripts/sync_hackerone.py --stats    # show DB stats only

Output: hunt-memory/hackerone_db.jsonl
"""

from __future__ import annotations

import csv
import io
import json
import os
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from collections import Counter

# ── Config ─────────────────────────────────────────────────────────────────────

CSV_URL = "https://raw.githubusercontent.com/reddelexc/hackerone-reports/master/data.csv"
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DB_PATH = PROJECT_ROOT / "hunt-memory" / "hackerone_db.jsonl"


def _load_dotenv() -> None:
    env_path = PROJECT_ROOT / ".env"
    if env_path.exists():
        for line in env_path.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            os.environ.setdefault(key.strip(), value.strip())


_load_dotenv()

# ── Vuln-type normalization mapping ────────────────────────────────────────────
# Maps raw HackerOne vuln_type strings to canonical vuln_class values
# used by the agent's PatternDB and search system.

VULN_TYPE_MAP: dict[str, str] = {
    # SQL Injection
    "sql injection": "sqli",
    # XSS variants
    "cross-site scripting (xss) - reflected": "xss",
    "cross-site scripting (xss) - stored": "xss",
    "cross-site scripting (xss) - dom": "xss",
    "cross-site scripting (xss) - generic": "xss",
    "improper neutralization of script-related html tags in a web page (basic xss)": "xss",
    # SSRF
    "server-side request forgery (ssrf)": "ssrf",
    # IDOR
    "insecure direct object reference (idor)": "idor",
    # RCE / Code injection
    "code injection": "rce",
    "os command injection": "rce",
    "command injection - generic": "rce",
    "execution with unnecessary privileges": "rce",
    "deserialization of untrusted data": "rce",
    # Path traversal
    "path traversal": "path_traversal",
    "relative path traversal": "path_traversal",
    "path traversal: '.../...//": "path_traversal",
    # Access control
    "improper access control - generic": "access_control",
    "improper authorization": "access_control",
    "privilege escalation": "access_control",
    # Information disclosure
    "information disclosure": "info_disclosure",
    "information exposure through sent data": "info_disclosure",
    "information exposure through debug information": "info_disclosure",
    "information exposure through directory listing": "info_disclosure",
    "information exposure through an error message": "info_disclosure",
    "cleartext storage of sensitive information": "info_disclosure",
    "insecure storage of sensitive information": "info_disclosure",
    "file and directory information exposure": "info_disclosure",
    # Authentication
    "authentication bypass": "auth_bypass",
    "authentication bypass using an alternate path or channel": "auth_bypass",
    "improper authentication - generic": "auth_bypass",
    # Business logic
    "business logic errors": "business_logic",
    # Open redirect
    "open redirect": "open_redirect",
    # CSRF
    "cross-site request forgery (csrf)": "csrf",
    # CRLF / HTTP smuggling
    "crlf injection": "crlf_injection",
    "http request smuggling": "http_smuggling",
    "http response splitting": "http_smuggling",
    # Memory safety
    "use after free": "memory_safety",
    "heap overflow": "memory_safety",
    "stack overflow": "memory_safety",
    "classic buffer overflow": "memory_safety",
    "buffer over-read": "memory_safety",
    "out-of-bounds read": "memory_safety",
    "double free": "memory_safety",
    "memory corruption - generic": "memory_safety",
    "integer overflow": "memory_safety",
    "integer overflow to buffer overflow": "memory_safety",
    "off-by-one error": "memory_safety",
    # Crypto
    "cryptographic issues - generic": "crypto",
    "use of a broken or risky cryptographic algorithm": "crypto",
    "improper certificate validation": "crypto",
    "inadequate encryption strength": "crypto",
    "missing required cryptographic step": "crypto",
    # DoS
    "uncontrolled resource consumption": "dos",
    "allocation of resources without limits or throttling": "dos",
    "reachable assertion": "dos",
    # Misconfiguration
    "misconfiguration": "misconfiguration",
    "violation of secure design principles": "misconfiguration",
    # UI redressing
    "ui redressing (clickjacking)": "clickjacking",
    # XXE
    "xml external entities (xxe)": "xxe",
    # Race condition
    "concurrent execution using shared resource with improper synchronization ('race condition')": "race_condition",
    "time-of-check time-of-use (toctou) race condition": "race_condition",
}


def normalize_vuln_type(raw: str) -> str:
    """Normalize a raw HackerOne vuln_type to canonical vuln_class."""
    if not raw or not raw.strip():
        return "other"
    raw_l = raw.strip().lower()
    # Exact match first
    if raw_l in VULN_TYPE_MAP:
        return VULN_TYPE_MAP[raw_l]
    # Partial match
    for key, val in VULN_TYPE_MAP.items():
        if key in raw_l or raw_l in key:
            return val
    # Fallback: slugify
    return raw_l.replace(" ", "_").replace("-", "_")[:40]


def download_csv() -> str:
    """Download data.csv from GitHub and return as string."""
    print(f"[sync] Downloading from {CSV_URL} ...", flush=True)
    req = urllib.request.Request(CSV_URL, headers={"User-Agent": "claude-bug-bounty-agent/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = resp.read().decode("utf-8", errors="replace")
    print(f"[sync] Downloaded {len(data)} bytes", flush=True)
    return data


def parse_and_build(csv_text: str) -> list[dict]:
    """Parse CSV and build normalized entries."""
    reader = csv.DictReader(io.StringIO(csv_text))
    entries = []
    for row in reader:
        try:
            program = (row.get("program") or "").strip()
            title = (row.get("title") or "").strip()
            link = (row.get("link") or "").strip()
            upvotes = int(row.get("upvotes") or 0)
            bounty = float(row.get("bounty") or 0)
            vuln_type = (row.get("vuln_type") or "").strip()
            vuln_class = normalize_vuln_type(vuln_type)

            if not title or not link:
                continue

            entries.append({
                "program": program,
                "title": title,
                "link": link,
                "upvotes": upvotes,
                "bounty": bounty,
                "vuln_type": vuln_type,
                "vuln_class": vuln_class,
            })
        except Exception:
            continue

    return entries


def write_db(entries: list[dict]) -> None:
    """Write entries to JSONL database."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(DB_PATH, "w", encoding="utf-8") as f:
        for entry in entries:
            f.write(json.dumps(entry, separators=(",", ":")) + "\n")
    print(f"[sync] Wrote {len(entries)} entries to {DB_PATH}", flush=True)


def sync_live_hacktivity(
    vuln_classes: list[str] | None = None,
    limit_per_class: int = 25,
) -> int:
    """
    Fetch fresh disclosed reports from HackerOne Hacktivity API
    and merge them into the local DB, deduplicating by report URL.
    """
    import base64
    import urllib.error

    username = (
        os.environ.get("H1_API_USERNAME", "")
        or os.environ.get("H1_RESEARCH_HANDLE", "")
    ).strip().lower()
    token = os.environ.get("H1_API_TOKEN", "").strip()

    if not username or not token:
        print("[sync] H1_API_TOKEN not set — skipping live Hacktivity sync")
        return 0

    auth = base64.b64encode(f"{username}:{token}".encode()).decode()
    headers = {
        "Accept": "application/json",
        "Authorization": f"Basic {auth}",
        "User-Agent": "claude-bug-bounty-agent/1.0",
    }

    if vuln_classes is None:
        vuln_classes = [
            "ssrf", "idor", "xss", "sql injection", "rce",
            "authentication bypass", "open redirect", "xxe",
            "race condition", "business logic", "graphql",
        ]

    existing_urls: set[str] = set()
    if DB_PATH.exists():
        with open(DB_PATH, "r", encoding="utf-8") as f:
            for line in f:
                try:
                    entry = json.loads(line)
                    if entry.get("link"):
                        existing_urls.add(entry["link"])
                except Exception:
                    pass

    new_entries = []
    H1_HACKTIVITY = "https://api.hackerone.com/v1/hackers/hacktivity"
    auth_failed = False

    for vc in vuln_classes:
        if auth_failed:
            break
        query = urllib.parse.urlencode({
            "queryString": f"{vc} AND disclosed:true",
            "page[size]": limit_per_class,
        })
        req = urllib.request.Request(f"{H1_HACKTIVITY}?{query}", headers=headers)

        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read())
        except urllib.error.HTTPError as e:
            print(f"[sync] Hacktivity fetch failed for '{vc}': {e}")
            if e.code == 401:
                auth_failed = True
            continue
        except Exception as e:
            print(f"[sync] Hacktivity fetch failed for '{vc}': {e}")
            continue

        nodes = data.get("data", [])

        for node in nodes:
            attrs = node.get("attributes") or {}
            relationships = node.get("relationships") or {}
            report = ((relationships.get("report") or {}).get("data") or {}).get("attributes") or {}
            team = ((relationships.get("program") or {}).get("data") or {}).get("attributes") or {}
            if not attrs:
                continue

            url = attrs.get("url", "")
            link = url.replace("https://hackerone.com/", "")

            if link in existing_urls:
                continue

            raw_type = vc
            vuln_class_norm = VULN_TYPE_MAP.get(
                raw_type.lower(),
                raw_type.lower().replace(" ", "_"),
            )

            entry = {
                "program": team.get("handle", ""),
                "title": report.get("title", attrs.get("title", "")),
                "link": link,
                "upvotes": attrs.get("upvoted_by_count", 0) or 0,
                "bounty": float(attrs.get("total_awarded_amount") or 0),
                "vuln_type": raw_type,
                "vuln_class": vuln_class_norm,
                "source": "hacktivity_live",
                "disclosed": (attrs.get("disclosed_at") or "")[:10],
                "severity": (attrs.get("severity_rating") or "").upper(),
            }
            new_entries.append(entry)
            existing_urls.add(link)

        print(f"[sync] '{vc}': {len([e for e in new_entries if e.get('vuln_type') == vc])} new")

    if new_entries:
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        with open(DB_PATH, "a", encoding="utf-8") as f:
            for entry in new_entries:
                f.write(json.dumps(entry) + "\n")
        print(f"[sync] Added {len(new_entries)} fresh reports to {DB_PATH}")

    return len(new_entries)


def print_stats() -> None:
    """Print statistics about the current DB."""
    if not DB_PATH.exists():
        print("[sync] DB not found. Run without --stats to build it.")
        return

    entries = []
    with open(DB_PATH, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    pass

    print(f"\n{'='*60}")
    print(f"HackerOne Reports Knowledge Base")
    print(f"{'='*60}")
    print(f"Total reports:    {len(entries)}")
    print(f"DB file:          {DB_PATH}")
    print(f"DB size:          {DB_PATH.stat().st_size / 1024:.0f} KB")

    # Top vuln classes
    vc_counter = Counter(e.get("vuln_class", "other") for e in entries)
    print(f"\nTop 15 vulnerability classes:")
    for vc, count in vc_counter.most_common(15):
        print(f"  {vc:30s}  {count:5d}")

    # Top programs by bounty
    prog_bounty: dict[str, float] = {}
    for e in entries:
        prog = e.get("program", "?")
        prog_bounty[prog] = prog_bounty.get(prog, 0) + e.get("bounty", 0)
    print(f"\nTop 10 programs by total bounty:")
    for prog, total in sorted(prog_bounty.items(), key=lambda x: x[1], reverse=True)[:10]:
        print(f"  {prog:30s}  ${total:,.0f}")

    # Top reports by upvotes
    top_upvoted = sorted(entries, key=lambda e: e.get("upvotes", 0), reverse=True)[:10]
    print(f"\nTop 10 most upvoted reports:")
    for e in top_upvoted:
        print(f"  [{e.get('upvotes', 0):4d}↑] {e.get('title', '?')[:60]}  ({e.get('program', '?')})")

    print(f"{'='*60}\n")


def main() -> None:
    import argparse
    parser = argparse.ArgumentParser(description="Sync HackerOne reports knowledge base")
    parser.add_argument("--force", action="store_true", help="Force re-download even if DB exists")
    parser.add_argument("--stats", action="store_true", help="Show DB stats only")
    parser.add_argument("--live-only", action="store_true",
                        help="Skip CSV download, only sync live Hacktivity")
    args = parser.parse_args()

    if args.stats:
        print_stats()
        return

    if args.live_only:
        added = sync_live_hacktivity()
        print(f"[sync] Done: {added} new entries")
        return

    if DB_PATH.exists() and not args.force:
        print(f"[sync] DB already exists at {DB_PATH}")
        print(f"[sync] Reusing existing CSV-derived DB and running live sync.")
        added = sync_live_hacktivity()
        if added:
            print(f"[sync] Live sync added {added} new entries from Hacktivity")
        print_stats()
        return

    csv_text = download_csv()
    entries = parse_and_build(csv_text)

    if not entries:
        print("[sync] ERROR: No entries parsed from CSV. Check the URL or format.")
        sys.exit(1)

    write_db(entries)
    added = sync_live_hacktivity()
    if added:
        print(f"[sync] Live sync added {added} new entries from Hacktivity")
    print_stats()
    print("[sync] Done! Agent can now use search_hackerone_reports tool.")


if __name__ == "__main__":
    main()
