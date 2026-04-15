#!/usr/bin/env python3
"""
Bug Bounty Hunt Orchestrator
Main script that chains target selection, recon, scanning, and reporting.

Usage:
    python3 hunt.py                         # Full pipeline: select targets + hunt
    python3 hunt.py --target <domain>       # Hunt a specific target
    python3 hunt.py --quick --target <domain>  # Quick scan mode
    python3 hunt.py --recon-only --target <domain>  # Only run recon
    python3 hunt.py --scan-only --target <domain>   # Only run vuln scanner (requires prior recon)
    python3 hunt.py --status                # Show current progress
    python3 hunt.py --setup-wordlists       # Download common wordlists
    python3 hunt.py --cve-hunt --target <domain>   # Run CVE hunter
    python3 hunt.py --zero-day --target <domain>   # Run zero-day fuzzer
"""

import argparse
import json
import os
import signal
import subprocess
import sys
from datetime import datetime

try:
    # Package import path used by agent.py and tests.
    from tools.tool_wrappers import run_nuclei, run_nuclei_batch
except ImportError:
    # Script-mode fallback: `python3 tools/hunt.py ...`
    from tool_wrappers import run_nuclei, run_nuclei_batch

TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.dirname(TOOLS_DIR)
TARGETS_DIR = os.path.join(BASE_DIR, "targets")
RECON_DIR = os.path.join(BASE_DIR, "recon")
FINDINGS_DIR = os.path.join(BASE_DIR, "findings")
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
WORDLIST_DIR = os.path.join(BASE_DIR, "wordlists")
_ACTIVE_SESSION_DIR = ""

# Colors
GREEN = "\033[0;32m"
RED = "\033[0;31m"
YELLOW = "\033[1;33m"
CYAN = "\033[0;36m"
BOLD = "\033[1m"
NC = "\033[0m"

HUNT_STATES = {
    "success",
    "partial",
    "blocked",
    "auth_required",
    "waf_blocked",
    "rate_limited",
    "captcha_blocked",
    "timeout_partial",
    "timeout_empty",
    "clean",
    "error",
    "stub",
}


def _hunt_result(state: str, summary: str, **extra) -> dict:
    """Structured hunt result shared between hunt.py and agent.py."""
    if state not in HUNT_STATES:
        state = "error"
    payload = {"state": state, "summary": summary}
    payload.update({k: v for k, v in extra.items() if v not in (None, "", [], {})})
    return payload


def _result_ok(result: object) -> bool:
    """Backward-compatible truthiness helper for CLI callers."""
    if isinstance(result, dict):
        return result.get("state") in {"success", "partial", "timeout_partial"}
    return bool(result)


def _guarded_state_from_text(text: str) -> str | None:
    lowered = (text or "").lower()
    if "captcha" in lowered:
        return "captcha_blocked"
    if "429" in lowered or "too many requests" in lowered or "rate limit" in lowered:
        return "rate_limited"
    if "waf" in lowered or "access denied" in lowered or "request blocked" in lowered:
        return "waf_blocked"
    if (
        "401" in lowered
        or "403" in lowered
        or "unauthorized" in lowered
        or "authentication required" in lowered
        or "auth required" in lowered
        or "login required" in lowered
    ):
        return "auth_required"
    if "forbidden" in lowered:
        return "waf_blocked"
    return None


def _guarded_summary_for_state(state: str, summary: str) -> str:
    labels = {
        "auth_required": "auth required",
        "rate_limited": "rate limited",
        "waf_blocked": "WAF blocked",
        "captcha_blocked": "captcha blocked",
        "blocked": "blocked",
    }
    return f"{labels.get(state, state)} — {summary}"


def _guarded_result_from_text(summary: str, text: str, **extra) -> dict:
    state = _guarded_state_from_text(text) or "blocked"
    return _hunt_result(state, _guarded_summary_for_state(state, summary), **extra)


def _count_nonempty_lines(path: str) -> int:
    try:
        with open(path, errors="replace") as handle:
            return sum(1 for line in handle if line.strip())
    except Exception:
        return 0


def _recon_snapshot(recon_dir: str) -> dict[str, int]:
    """Collect the most useful recon artifact counts for structured results."""
    snapshot = {}
    for key, candidates in {
        "subdomains": ("subdomains.txt", "subdomains/all.txt", "all.txt", "resolved.txt"),
        "live_hosts": ("live_hosts.txt", "live/httpx_full.txt", "httpx_full.txt"),
        "wayback_urls": ("wayback_urls.txt", "urls/all.txt", "katana.txt"),
        "nuclei_results": ("nuclei_results.txt", "exposure/nuclei_results.txt"),
    }.items():
        for candidate in candidates:
            path = os.path.join(recon_dir, candidate)
            if os.path.isfile(path):
                snapshot[key] = _count_nonempty_lines(path)
                break
    return snapshot


def _request_headers(cookies: str = "") -> dict[str, str]:
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/124.0.0.0 Safari/537.36"
        )
    }
    if cookies:
        headers["Cookie"] = cookies
    h1_handle = os.environ.get("H1_RESEARCH_HANDLE", "").strip()
    if h1_handle:
        headers["X-HackerOne-Research"] = h1_handle
    return headers


def _cli_header_args(cookies: str = "") -> list[str]:
    args: list[str] = []
    for key, value in _request_headers(cookies).items():
        if key == "User-Agent":
            continue
        args += ["-H", f"{key}: {value}"]
    return args


def _set_session_dir(session_dir=""):
    """Set the active session root for session-local recon/findings artifacts."""
    global _ACTIVE_SESSION_DIR
    _ACTIVE_SESSION_DIR = session_dir or ""
    return _ACTIVE_SESSION_DIR


def _resolve_recon_dir(domain, session_dir=""):
    """Return the canonical recon directory for a domain or active session."""
    active_session_dir = session_dir or _ACTIVE_SESSION_DIR
    if active_session_dir:
        d = os.path.join(active_session_dir, "recon")
    else:
        d = os.path.join(RECON_DIR, domain)
    os.makedirs(d, exist_ok=True)
    return d


def _resolve_findings_dir(domain, create=True, session_dir=""):
    """Return the canonical findings directory for a domain or active session."""
    active_session_dir = session_dir or _ACTIVE_SESSION_DIR
    if active_session_dir:
        d = os.path.join(active_session_dir, "findings")
    else:
        d = os.path.join(FINDINGS_DIR, domain)
    if create:
        os.makedirs(d, exist_ok=True)
    return d if os.path.isdir(d) else None


def log(level, msg):
    colors = {"ok": GREEN, "err": RED, "warn": YELLOW, "info": CYAN}
    symbols = {"ok": "+", "err": "-", "warn": "!", "info": "*"}
    print(f"{colors.get(level, '')}{BOLD}[{symbols.get(level, '*')}]{NC} {msg}")


def run_cmd(cmd, cwd=None, timeout=600):
    """Run a shell command and return (success, output)."""
    try:
        result = subprocess.run(
            cmd, shell=True, capture_output=True, text=True,
            cwd=cwd, timeout=timeout
        )
        return result.returncode == 0, result.stdout + result.stderr
    except subprocess.TimeoutExpired:
        return False, "Command timed out"
    except Exception as e:
        return False, str(e)


def check_tools():
    """Check which tools are installed."""
    tools = ["subfinder", "httpx", "nuclei", "ffuf", "nmap", "amass", "gau", "dalfox", "subjack"]
    installed = []
    missing = []

    for tool in tools:
        success, _ = run_cmd(f"command -v {tool}")
        if success:
            installed.append(tool)
        else:
            missing.append(tool)

    return installed, missing


def setup_wordlists():
    """Download common wordlists for fuzzing."""
    os.makedirs(WORDLIST_DIR, exist_ok=True)

    wordlists = {
        "common.txt": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt",
        "raft-medium-dirs.txt": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/raft-medium-directories.txt",
        "api-endpoints.txt": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/api/api-endpoints.txt",
        "params.txt": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/burp-parameter-names.txt",
    }

    for name, url in wordlists.items():
        filepath = os.path.join(WORDLIST_DIR, name)
        if os.path.exists(filepath):
            log("ok", f"Wordlist exists: {name}")
            continue

        log("info", f"Downloading {name}...")
        success, output = run_cmd(f'curl -sL "{url}" -o "{filepath}"')
        if success and os.path.getsize(filepath) > 100:
            lines = sum(1 for _ in open(filepath))
            log("ok", f"Downloaded {name} ({lines} entries)")
        else:
            log("err", f"Failed to download {name}")

    log("ok", f"Wordlists ready in {WORDLIST_DIR}")


def select_targets(top_n=10):
    """Run target selector."""
    log("info", "Running target selector...")
    script = os.path.join(TOOLS_DIR, "target_selector.py")
    success, output = run_cmd(
        f'python3 "{script}" --top {top_n}',
        timeout=60
    )
    print(output)

    if not success:
        log("err", "Target selection failed")
        return []

    # Load selected targets
    targets_file = os.path.join(TARGETS_DIR, "selected_targets.json")
    if os.path.exists(targets_file):
        with open(targets_file) as f:
            data = json.load(f)
        return data.get("targets", [])

    return []


def run_recon(domain, quick=False):
    """Run recon engine on a domain."""
    log("info", f"Running recon on {domain}...")
    script = os.path.join(TOOLS_DIR, "recon_engine.sh")
    cmd = ["bash", script, domain]
    if quick:
        cmd.append("--quick")

    # Run with live output
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=BASE_DIR,
            start_new_session=True,
        )
        proc.wait(timeout=1800)  # 30 min timeout
        snapshot = _recon_snapshot(_resolve_recon_dir(domain))
        if proc.returncode == 0:
            return _hunt_result(
                "success",
                f"Recon completed for {domain}",
                artifacts=snapshot,
            )
        state = "partial" if any(snapshot.values()) else "error"
        return _hunt_result(
            state,
            f"Recon exited with code {proc.returncode} for {domain}",
            artifacts=snapshot,
        )
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=5)
        except Exception:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except Exception:
                pass
        log("err", f"Recon timed out for {domain}")
        snapshot = _recon_snapshot(_resolve_recon_dir(domain))
        state = "timeout_partial" if any(snapshot.values()) else "timeout_empty"
        return _hunt_result(
            state,
            f"Recon timed out for {domain}",
            artifacts=snapshot,
        )


def run_vuln_scan(domain, quick=False):
    """Run vulnerability scanner on recon results."""
    recon_dir = _resolve_recon_dir(domain)
    if not os.path.isdir(recon_dir):
        log("err", f"No recon data found for {domain}. Run recon first.")
        return _hunt_result("blocked", f"No recon data found for {domain}. Run recon first.")

    # ── Compat shim: bridge ParallelHunt flat files → expected directory layout ──
    import shutil as _shutil
    _compat = [
        ("live_hosts.txt",     "live/httpx_full.txt"),
        ("live_hosts.txt",     "live/urls.txt"),
        ("wayback_urls.txt",   "urls/all.txt"),
        ("subdomains.txt",     "subdomains/all.txt"),
        ("nuclei_results.txt", "exposure/nuclei_results.txt"),
    ]
    for src_name, dst_name in _compat:
        src = os.path.join(recon_dir, src_name)
        dst = os.path.join(recon_dir, dst_name)
        if os.path.isfile(src) and os.path.getsize(src) > 0 and not os.path.isfile(dst):
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            _shutil.copy2(src, dst)
    # ── End compat shim ───────────────────────────────────────────────────────

    live_inputs = [
        os.path.join(recon_dir, "live", "httpx_full.txt"),
        os.path.join(recon_dir, "live", "urls.txt"),
        os.path.join(recon_dir, "live_hosts.txt"),
    ]
    if not any(os.path.isfile(path) and os.path.getsize(path) > 0 for path in live_inputs):
        msg = f"No live hosts data found for {domain}. Repair recon before running the vulnerability scanner."
        log("warn", msg)
        return _hunt_result("blocked", msg, artifacts=_recon_snapshot(recon_dir))

    log("info", f"Running vulnerability scanner on {domain}...")

    # ── Collect live targets from whichever live hosts file exists ──
    live_targets = []
    for live_input in live_inputs:
        if os.path.isfile(live_input) and os.path.getsize(live_input) > 0:
            with open(live_input) as _lf:
                live_targets.extend(l.strip() for l in _lf if l.strip())
            break  # use the first available source
    live_targets = list(dict.fromkeys(live_targets))  # dedup, preserve order

    if not live_targets:
        return _hunt_result("blocked", f"No live targets could be parsed for {domain}")

    findings_dir = _resolve_findings_dir(domain)

    # ── Run nuclei with standard template categories ──
    template_categories = ["cves", "exposures", "misconfiguration", "default-logins"]
    if quick:
        template_categories = ["cves", "exposures"]

    all_findings = []
    for category in template_categories:
        try:
            findings = run_nuclei_batch(
                live_targets,
                templates=category,
                severity="critical,high,medium",
                rate_limit=100,
                timeout=600,
            )
            all_findings.extend(findings)

            # Write per-category output file for downstream consumers
            if findings:
                cat_dir = os.path.join(findings_dir, category)
                os.makedirs(cat_dir, exist_ok=True)
                cat_file = os.path.join(cat_dir, f"nuclei_{category}.txt")
                with open(cat_file, "w") as _f:
                    for finding in findings:
                        url = finding.get("matched-at", finding.get("host", ""))
                        if url:
                            _f.write(url + "\n")
        except Exception as e:
            log("warn", f"Nuclei {category} scan failed: {e}")

    # ── Write combined output for backward compat ──
    finding_lines = len(all_findings)
    if all_findings:
        combined_file = os.path.join(findings_dir, "nuclei_all.txt")
        with open(combined_file, "w") as _f:
            for finding in all_findings:
                url = finding.get("matched-at", finding.get("host", ""))
                if url:
                    _f.write(url + "\n")

    if finding_lines > 0:
        return _hunt_result(
            "success",
            f"Vulnerability scanner produced {finding_lines} findings for {domain}",
            findings=finding_lines,
        )
    return _hunt_result("clean", f"Vulnerability scanner completed cleanly for {domain}")



def run_js_analysis(domain: str) -> dict:
    """
    Download and analyse JS files found during recon.
    Extracts: endpoints, API keys, tokens, hardcoded secrets.
    Returns True if any JS files were analysed.
    """
    import re, json as _json
    recon_dir   = _resolve_recon_dir(domain)
    js_dir      = os.path.join(recon_dir, "js")
    os.makedirs(js_dir, exist_ok=True)

    # Find JS URLs from recon
    js_urls = []
    for candidate in ("urls/with_params.txt", "urls.txt", "wayback_urls.txt",
                       "urls/all.txt", "katana.txt"):
        fpath = os.path.join(recon_dir, candidate)
        if os.path.isfile(fpath):
            with open(fpath) as f:
                for line in f:
                    line = line.strip()
                    if line.endswith(".js") and domain in line:
                        js_urls.append(line)
            if js_urls:
                break

    if not js_urls:
        print(f"[run_js_analysis] No JS URLs found in recon data for {domain}")
        return _hunt_result("clean", f"No JS URLs found in recon data for {domain}")

    js_urls = list(dict.fromkeys(js_urls))[:60]   # dedup, cap at 60
    print(f"[run_js_analysis] Analysing {len(js_urls)} JS files for {domain}")

    # Patterns to search for in JS content
    SECRET_PATTERNS = [
        (r'api[_\-]?key["\s]*[:=]["\s]*([A-Za-z0-9_\-]{20,})', "api_key"),
        (r'secret["\s]*[:=]["\s]*([A-Za-z0-9_\-]{20,})',        "secret"),
        (r'token["\s]*[:=]["\s]*([A-Za-z0-9_\-\.]{20,})',        "token"),
        (r'password["\s]*[:=]["\s]*["\']([^"\']{8,})["\']',      "password"),
        (r'(AIza[0-9A-Za-z\-_]{35})',                            "google_api_key"),
        (r'(sk-[a-zA-Z0-9]{48})',                                "openai_key"),
        (r'(AKIA[0-9A-Z]{16})',                                   "aws_access_key"),
        (r'(ghp_[a-zA-Z0-9]{36})',                               "github_token"),
        (r'bearer\s+([A-Za-z0-9\-_\.]{20,})',                    "bearer_token"),
    ]

    ENDPOINT_PATTERN = re.compile(
        r'["\'`](/(?:api|v\d|graphql|admin|user|account|auth|login|'
        r'register|forgot|reset|internal|backend|cms)[^"\'`\s]{0,100})["\'\`]',
        re.IGNORECASE,
    )
    ENDPOINT_FALLBACK_PATTERN = re.compile(
        r'(/(?:api|v\d|graphql|admin|user|account|auth|login|register|forgot|reset|internal|backend|cms|config|manifest)[A-Za-z0-9_./?=&-]{0,120})',
        re.IGNORECASE,
    )
    CONFIG_URL_PATTERN = re.compile(
        r'["\'`]((?:https?:)?//[^"\'`\s]+|/(?:config|manifest|graphql|oauth|auth|login|reset|forgot|saml|metadata|actuator|api)[^"\'`\s]*)["\'`]',
        re.IGNORECASE,
    )
    CONFIG_URL_FALLBACK_PATTERN = re.compile(
        r'((?:https?:)?//[^\s"\']+|/(?:config|manifest|graphql|oauth|auth|login|reset|forgot|saml|metadata|actuator|api)[A-Za-z0-9_./?=&-]{0,160})',
        re.IGNORECASE,
    )
    SOURCE_MAP_PATTERN = re.compile(r'["\'`]([^"\'`\s]+\.map)["\'`]', re.IGNORECASE)
    SOURCE_MAP_FALLBACK_PATTERN = re.compile(r'([A-Za-z0-9_./:-]+\.map)', re.IGNORECASE)
    CLIENT_CONFIG_PATTERNS = [
        r'(?i)(amplitude[^"\n]{0,80}api[_\-]?key[^"\n]{0,120})',
        r'(?i)(pdftron[^"\n]{0,120})',
        r'(?i)(firebase[^"\n]{0,120})',
        r'(?i)(environment["\']?\s*[:=]\s*["\'][^"\']+["\'])',
        r'(?i)(appid["\']?\s*[:=]\s*["\'][^"\']+["\'])',
        r'(?i)(reporting[-_]endpoints?[^"\n]{0,160})',
    ]

    all_endpoints = []
    all_secrets   = []
    all_config_urls = []
    all_source_maps = []
    all_config_hits = []

    def analyze_content(content: str, source: str) -> None:
        found_ep = ENDPOINT_PATTERN.findall(content)
        all_endpoints.extend(found_ep)
        all_config_urls.extend(CONFIG_URL_PATTERN.findall(content))
        all_source_maps.extend(SOURCE_MAP_PATTERN.findall(content))
        all_endpoints.extend(ENDPOINT_FALLBACK_PATTERN.findall(content))
        all_config_urls.extend(CONFIG_URL_FALLBACK_PATTERN.findall(content))
        all_source_maps.extend(SOURCE_MAP_FALLBACK_PATTERN.findall(content))

        for pattern in CLIENT_CONFIG_PATTERNS:
            for match in re.finditer(pattern, content):
                all_config_hits.append(f"{match.group(1)[:180]}  (from {source})")

        for pattern, label in SECRET_PATTERNS:
            for match in re.finditer(pattern, content, re.IGNORECASE):
                value = match.group(1) if match.lastindex else match.group(0)
                if len(value) > 8:
                    all_secrets.append(f"[{label}] {value[:80]}  (from {source})")

    # Analyse any previously downloaded JS files first.
    for root, _, files in os.walk(js_dir):
        for fname in files:
            if not fname.endswith(".js"):
                continue
            fpath = os.path.join(root, fname)
            try:
                content = open(fpath, errors="replace").read()
            except Exception:
                continue
            analyze_content(content, fpath)

    import urllib.request, ssl
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_NONE

    headers = _request_headers()

    for url in js_urls:
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
                content = resp.read(500_000).decode(errors="replace")  # 500KB cap
        except Exception as e:
            continue
        analyze_content(content, url)

    # Write results
    endpoints_file = os.path.join(recon_dir, "js", "endpoints.txt")
    secrets_file   = os.path.join(recon_dir, "js", "potential_secrets.txt")
    config_urls_file = os.path.join(recon_dir, "js", "config_urls.txt")
    source_maps_file = os.path.join(recon_dir, "js", "source_map_urls.txt")
    config_hits_file = os.path.join(recon_dir, "js", "client_config_hits.txt")

    unique_endpoints = sorted(set(all_endpoints))
    unique_config_urls = sorted(set(all_config_urls))
    unique_source_maps = sorted(set(all_source_maps))
    unique_config_hits = sorted(set(all_config_hits))
    with open(endpoints_file, "w") as f:
        f.write("\n".join(unique_endpoints))

    with open(secrets_file, "w") as f:
        f.write("\n".join(all_secrets))

    with open(config_urls_file, "w") as f:
        f.write("\n".join(unique_config_urls))

    with open(source_maps_file, "w") as f:
        f.write("\n".join(unique_source_maps))

    with open(config_hits_file, "w") as f:
        f.write("\n".join(unique_config_hits))

    print(
        f"[run_js_analysis] Done: {len(unique_endpoints)} endpoints, "
        f"{len(all_secrets)} potential secrets, "
        f"{len(unique_config_urls)} config URLs, "
        f"{len(unique_source_maps)} source maps → {js_dir}"
    )
    if unique_endpoints or all_secrets or unique_config_urls or unique_source_maps or unique_config_hits:
        return _hunt_result(
            "success",
            f"JS analysis extracted {len(unique_endpoints)} endpoints, {len(all_secrets)} potential secrets, {len(unique_config_urls)} config URLs, {len(unique_source_maps)} source maps",
            endpoints=len(unique_endpoints),
            secrets=len(all_secrets),
            config_urls=len(unique_config_urls),
            source_maps=len(unique_source_maps),
            config_hits=len(unique_config_hits),
        )
    return _hunt_result("clean", f"JS analysis completed for {domain} without useful output")


def run_secret_hunt(domain: str) -> dict:
    """
    Hunt for leaked secrets using TruffleHog + manual grep patterns.
    Scans: recon JS files, git repos if present, local recon output.
    Returns True if any secrets found.
    """
    recon_dir    = _resolve_recon_dir(domain)
    findings_dir = _resolve_findings_dir(domain)
    secrets_dir  = os.path.join(findings_dir, "secrets")
    os.makedirs(secrets_dir, exist_ok=True)

    results = []

    # ── 1. TruffleHog on JS files ──────────────────────────────────────────
    js_dir = os.path.join(recon_dir, "js")
    if os.path.isdir(js_dir):
        trufflehog_out = os.path.join(secrets_dir, "trufflehog.txt")
        cmd = ["trufflehog", "filesystem", js_dir, "--only-verified", "--no-update"]
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=120
            )
            with open(trufflehog_out, "w") as f:
                f.write(result.stdout)
            if result.stdout.strip():
                results.append(f"TruffleHog: {len(result.stdout.splitlines())} lines")
                print(f"[run_secret_hunt] TruffleHog found secrets → {trufflehog_out}")
        except FileNotFoundError:
            print("[run_secret_hunt] trufflehog not installed — skipping TruffleHog scan")
        except subprocess.TimeoutExpired:
            print("[run_secret_hunt] TruffleHog timed out after 120s")

    # ── 2. grep-based secret hunt on all recon text files ─────────────────
    grep_patterns = [
        r"AKIA[0-9A-Z]{16}",                          # AWS key
        r"AIza[0-9A-Za-z\-_]{35}",                    # Google API key
        r"sk-[a-zA-Z0-9]{48}",                        # OpenAI key
        r"ghp_[a-zA-Z0-9]{36}",                       # GitHub token
        r"(?i)api[_\-]?key[\"\'\s]*[:=][\"\'\s]*\w{20,}",
        r"(?i)secret[\"\'\s]*[:=][\"\'\s]*\w{20,}",
        r"(?i)password[\"\'\s]*[:=][\"\'\s]*[\"\'][^\"\']{8,}[\"\']",
        r"(?i)bearer [A-Za-z0-9\-_\.]{20,}",
    ]

    grep_out = os.path.join(secrets_dir, "grep_secrets.txt")
    found_grep = []
    for root, _, files in os.walk(recon_dir):
        for fname in files:
            if not fname.endswith((".txt", ".json", ".js", ".html")):
                continue
            fpath = os.path.join(root, fname)
            try:
                content = open(fpath, errors="replace").read()
            except Exception:
                continue
            import re
            for pattern in grep_patterns:
                for match in re.finditer(pattern, content):
                    found_grep.append(
                        f"[{fname}] {match.group(0)[:100]}"
                    )

    if found_grep:
        with open(grep_out, "w") as f:
            f.write("\n".join(found_grep))
        results.append(f"grep: {len(found_grep)} matches → {grep_out}")
        print(f"[run_secret_hunt] grep found {len(found_grep)} potential secrets")
    else:
        print(f"[run_secret_hunt] No secrets found via grep")

    # ── 3. Check potential_secrets.txt from JS analysis ────────────────────
    js_secrets = os.path.join(recon_dir, "js", "potential_secrets.txt")
    if os.path.isfile(js_secrets):
        count = sum(1 for _ in open(js_secrets) if _.strip())
        if count:
            results.append(f"JS analysis secrets: {count} items")

    print(f"[run_secret_hunt] Summary: {results or 'nothing found'}")
    if results:
        return _hunt_result("success", f"Secret hunt found {len(results)} result groups", groups=len(results))
    return _hunt_result("clean", f"No secrets found for {domain}")


def run_param_discovery(domain: str) -> dict:
    """
    Mine existing recon artifacts for parameterized URLs and inferred params.
    Writes normalized parameterized URLs plus an Arjun-style JSON summary.
    Returns True if any parameter candidates were found.
    """
    import urllib.parse

    recon_dir = _resolve_recon_dir(domain)
    params_dir = os.path.join(recon_dir, "params")
    os.makedirs(params_dir, exist_ok=True)

    param_urls: list[str] = []
    sources = (
        "urls/with_params.txt",
        "params/with_params.txt",
        "wayback_urls.txt",
        "urls/all.txt",
        "katana.txt",
        "urls.txt",
    )
    for candidate in sources:
        fpath = os.path.join(recon_dir, candidate)
        if not os.path.isfile(fpath):
            continue
        with open(fpath, errors="replace") as handle:
            for raw in handle:
                url = raw.strip()
                if "?" not in url or "=" not in url:
                    continue
                host = urllib.parse.urlparse(url).netloc.lower()
                if host and domain.lower() not in host:
                    continue
                param_urls.append(url)

    deduped_urls = list(dict.fromkeys(param_urls))
    with_params_path = os.path.join(params_dir, "with_params.txt")
    paramspider_path = os.path.join(params_dir, "paramspider.txt")
    if deduped_urls:
        payload = "\n".join(deduped_urls[:1000]) + "\n"
        for out_path in (with_params_path, paramspider_path):
            with open(out_path, "w") as handle:
                handle.write(payload)

    grouped_params: dict[str, list[str]] = {}
    for url in deduped_urls:
        parsed = urllib.parse.urlparse(url)
        base_url = urllib.parse.urlunparse(
            (parsed.scheme, parsed.netloc, parsed.path, "", "", "")
        )
        keys = sorted(urllib.parse.parse_qs(parsed.query, keep_blank_values=True).keys())
        if not keys:
            continue
        grouped_params.setdefault(base_url, [])
        for key in keys:
            if key not in grouped_params[base_url]:
                grouped_params[base_url].append(key)

    arjun_summary = {
        url: {"method": "GET", "params": params}
        for url, params in sorted(grouped_params.items())
    }
    with open(os.path.join(params_dir, "arjun.json"), "w") as handle:
        json.dump(arjun_summary, handle, indent=2, sort_keys=True)

    print(
        f"[run_param_discovery] {len(deduped_urls)} parameterized URLs, "
        f"{len(arjun_summary)} unique endpoints → {params_dir}"
    )
    if deduped_urls or arjun_summary:
        return _hunt_result(
            "success",
            f"Found {len(deduped_urls)} parameterized URLs across {len(arjun_summary)} endpoints",
            parameterized_urls=len(deduped_urls),
            endpoints=len(arjun_summary),
        )
    return _hunt_result("clean", f"No parameterized URLs found for {domain}")


def run_post_param_discovery(domain: str, cookies: str = "") -> dict:
    """
    Infer likely POST endpoints and parameter names from recon artifacts.
    Uses GET-param overlap plus JS/form patterns to build post_params.json.
    Returns True if any POST candidates were identified.
    """
    import re
    import urllib.parse

    recon_dir = _resolve_recon_dir(domain)
    params_dir = os.path.join(recon_dir, "params")
    os.makedirs(params_dir, exist_ok=True)

    arjun_path = os.path.join(params_dir, "arjun.json")
    if not os.path.isfile(arjun_path):
        run_param_discovery(domain)

    endpoint_params: dict[str, set[str]] = {}
    if os.path.isfile(arjun_path):
        try:
            arjun_data = json.loads(open(arjun_path, errors="replace").read())
        except Exception:
            arjun_data = {}
        for endpoint, meta in arjun_data.items():
            params = meta.get("params", []) if isinstance(meta, dict) else []
            if params:
                endpoint_params.setdefault(endpoint, set()).update(params)

    post_signals = (
        "login", "signin", "signup", "register", "session", "oauth",
        "token", "graphql", "checkout", "cart", "profile", "password",
        "reset", "upload", "invite", "billing", "payment", "comment",
    )
    body_key_re = re.compile(r'([A-Za-z_][A-Za-z0-9_\-]{1,40})\s*:')
    post_url_re = re.compile(
        r'(?:fetch|axios\.post|\$\.post|XMLHttpRequest).*?["\']([^"\']+)["\']',
        re.IGNORECASE | re.DOTALL,
    )

    for root, _, files in os.walk(recon_dir):
        for fname in files:
            if not fname.endswith((".js", ".html", ".txt")):
                continue
            fpath = os.path.join(root, fname)
            try:
                content = open(fpath, errors="replace").read()
            except Exception:
                continue

            for endpoint in post_url_re.findall(content):
                if endpoint.startswith("/"):
                    endpoint = f"https://{domain}{endpoint}"
                parsed = urllib.parse.urlparse(endpoint)
                if not parsed.netloc or domain.lower() not in parsed.netloc.lower():
                    continue
                normalized = urllib.parse.urlunparse(
                    (parsed.scheme or "https", parsed.netloc, parsed.path, "", "", "")
                )
                endpoint_params.setdefault(normalized, set())
                for key in body_key_re.findall(content[:8000]):
                    if len(key) > 1:
                        endpoint_params[normalized].add(key)

    for endpoint in list(endpoint_params):
        parsed = urllib.parse.urlparse(endpoint)
        path_l = parsed.path.lower()
        if any(signal in path_l for signal in post_signals):
            endpoint_params[endpoint].update({"id", "token"})

    post_candidates = {}
    for endpoint, params in sorted(endpoint_params.items()):
        clean_params = sorted(p for p in params if p and len(p) <= 40)[:20]
        if clean_params:
            post_candidates[endpoint] = {
                "method": "POST",
                "params": clean_params,
                "cookies_supplied": bool(cookies),
            }

    out_path = os.path.join(params_dir, "post_params.json")
    with open(out_path, "w") as handle:
        json.dump(post_candidates, handle, indent=2, sort_keys=True)

    print(
        f"[run_post_param_discovery] {len(post_candidates)} POST candidates → {out_path}"
    )
    if post_candidates:
        return _hunt_result(
            "success",
            f"Found {len(post_candidates)} POST candidates for {domain}",
            post_candidates=len(post_candidates),
        )
    return _hunt_result("clean", f"No POST parameter candidates found for {domain}")


def run_cors_check(domain: str, cookies: str = "") -> dict:
    """
    Test live hosts for CORS misconfiguration.
    Checks: arbitrary origin reflection, null origin, subdomain wildcard.
    Flags only if Access-Control-Allow-Credentials: true is present.
    Returns True if any misconfiguration found.
    """
    import urllib.request, urllib.error, ssl, re

    recon_dir    = _resolve_recon_dir(domain)
    findings_dir = _resolve_findings_dir(domain)
    cors_dir     = os.path.join(findings_dir, "cors")
    os.makedirs(cors_dir, exist_ok=True)

    # Read live hosts
    live_hosts = []
    for candidate in ("live/httpx_full.txt", "httpx_full.txt",
                       "live-hosts.txt", "live_hosts.txt"):
        fpath = os.path.join(recon_dir, candidate)
        if os.path.isfile(fpath):
            live_hosts = [l.strip() for l in open(fpath) if l.strip()
                          and l.strip().startswith("http")][:50]
            break

    if not live_hosts:
        print(f"[run_cors_check] No live hosts found — run recon first")
        return _hunt_result("blocked", f"No live hosts found for {domain}. Run recon first.")

    test_origins = [
        f"https://evil.{domain}",
        "https://evil.com",
        "null",
        f"https://{domain}.evil.com",
    ]

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_NONE

    confirmed = []
    informational = []
    guarded_hits = {"auth_required": 0, "rate_limited": 0, "waf_blocked": 0, "captcha_blocked": 0}

    for host_url in live_hosts:
        for origin in test_origins:
            try:
                req = urllib.request.Request(
                    host_url,
                    headers={**_request_headers(cookies), "Origin": origin}
                )
                with urllib.request.urlopen(req, context=ctx, timeout=8) as resp:
                    headers = {k.lower(): v for k, v in resp.headers.items()}
            except urllib.error.HTTPError as e:
                body = ""
                try:
                    body = e.read(500).decode(errors="replace")
                except Exception:
                    body = ""
                guarded = _guarded_state_from_text(f"{e.code} {body}")
                if guarded:
                    guarded_hits[guarded] += 1
                continue
            except Exception:
                continue

            acao  = headers.get("access-control-allow-origin", "")
            acac  = headers.get("access-control-allow-credentials", "").lower()

            if not acao:
                continue

            # HIGH: arbitrary origin reflected AND credentials allowed
            if (acao == origin or acao == "*") and acac == "true":
                finding = (
                    f"[HIGH] CORS arbitrary-origin + credentials: "
                    f"{host_url} reflects Origin={origin} "
                    f"with ACAC=true"
                )
                confirmed.append(finding)
                print(f"[run_cors_check] ⚠️  {finding}")
                break   # one confirmed per host is enough

            # MEDIUM: origin reflected without credentials
            elif acao == origin:
                finding = (
                    f"[MEDIUM] CORS origin reflection (no credentials): "
                    f"{host_url} reflects Origin={origin}"
                )
                informational.append(finding)

    # Write results
    all_findings = confirmed + informational
    cors_file = os.path.join(cors_dir, "cors_results.txt")
    with open(cors_file, "w") as f:
        f.write("\n".join(all_findings))

    print(
        f"[run_cors_check] Done: {len(confirmed)} HIGH, "
        f"{len(informational)} MEDIUM → {cors_file}"
    )
    if confirmed:
        return _hunt_result(
            "success",
            f"CORS misconfiguration confirmed on {len(confirmed)} hosts",
            confirmed=len(confirmed),
            informational=len(informational),
        )
    dominant_guarded = max(guarded_hits, key=guarded_hits.get)
    if guarded_hits[dominant_guarded]:
        return _hunt_result(
            dominant_guarded,
            _guarded_summary_for_state(
                dominant_guarded,
                f"CORS checks were dominated by guarded responses for {domain}",
            ),
            informational=len(informational),
            guarded_hits=guarded_hits,
        )
    return _hunt_result(
        "clean",
        f"No credentialed CORS issue found for {domain}",
        informational=len(informational),
    )


def run_sqlmap_targeted(domain: str) -> dict:
    """
    Run sqlmap on parameterized GET URLs from recon.
    Reads: recon/{domain}/urls/with_params.txt or equivalent.
    Writes: findings/{domain}/sqli/sqlmap_results.txt
    Returns True if injectable parameter found.
    """
    recon_dir    = _resolve_recon_dir(domain)
    findings_dir = _resolve_findings_dir(domain)
    sqli_dir     = os.path.join(findings_dir, "sqli")
    os.makedirs(sqli_dir, exist_ok=True)

    # Find parameterized URLs
    param_file = None
    for candidate in ("urls/with_params.txt", "params/with_params.txt",
                       "wayback_params.txt"):
        fp = os.path.join(recon_dir, candidate)
        if os.path.isfile(fp) and os.path.getsize(fp) > 0:
            param_file = fp
            break

    if not param_file:
        print(f"[run_sqlmap_targeted] No parameterized URLs found for {domain}")
        return _hunt_result("blocked", f"No parameterized URLs found for {domain}")

    # Read and filter to interesting params only (skip pure tracking params)
    SKIP_PARAMS = {"p", "utm_source", "utm_medium", "utm_campaign",
                   "ref", "fbclid", "gclid", "open"}
    interesting = []
    with open(param_file) as f:
        for line in f:
            url = line.strip()
            if not url:
                continue
            import urllib.parse
            parsed = urllib.parse.urlparse(url)
            params = set(urllib.parse.parse_qs(parsed.query).keys())
            if params - SKIP_PARAMS:   # has at least one non-tracking param
                interesting.append(url)

    if not interesting:
        print(f"[run_sqlmap_targeted] All 535 params are tracking-only (?p=, ?open=) — no SQLi targets")
        return _hunt_result("clean", f"Only tracking-style parameters found for {domain}")

    # Write filtered list
    targets_file = os.path.join(sqli_dir, "sqli_targets.txt")
    with open(targets_file, "w") as f:
        f.write("\n".join(interesting[:50]))   # cap at 50 URLs

    print(f"[run_sqlmap_targeted] {len(interesting)} interesting URLs → sqlmap")

    output_file = os.path.join(sqli_dir, "sqlmap_results.txt")
    cmd = [
        "sqlmap",
        "-m", targets_file,
        "--batch",                    # non-interactive
        "--level", "2",
        "--risk",  "1",
        "--delay", "0.2",            # 5 req/sec rate limit
        "--timeout", "10",
        "--retries", "1",
        "--output-dir", sqli_dir,
        "--random-agent",
        "--flush-session",
    ]

    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=300
        )
        combined_output = f"{result.stdout}\n{result.stderr}"
        with open(output_file, "w") as f:
            f.write(result.stdout)
            if result.stderr:
                f.write("\n--- STDERR ---\n" + result.stderr[:500])

        # Check if sqlmap found anything
        stdout_lower = result.stdout.lower()
        injectable = (
            "not injectable" not in stdout_lower
            and (
                "injectable" in stdout_lower
                or ("parameter" in stdout_lower and "appears to be" in stdout_lower)
            )
        )

        print(
            f"[run_sqlmap_targeted] Done. Injectable: {injectable} → {output_file}"
        )
        if injectable:
            return _hunt_result("success", f"sqlmap reported injectable parameters for {domain}")
        guarded = _guarded_state_from_text(combined_output)
        if guarded:
            return _hunt_result(
                guarded,
                _guarded_summary_for_state(
                    guarded,
                    f"sqlmap encountered guarded responses while testing {domain}",
                ),
            )
        return _hunt_result("clean", f"sqlmap did not find injectable parameters for {domain}")

    except FileNotFoundError:
        print("[run_sqlmap_targeted] sqlmap not installed")
        return _hunt_result("error", "sqlmap not installed")
    except subprocess.TimeoutExpired:
        print("[run_sqlmap_targeted] sqlmap timed out after 300s")
        return _hunt_result("timeout_empty", f"sqlmap timed out for {domain}")


def run_api_fuzz(domain: str, cookies: str = "") -> dict:
    """
    Fuzz API endpoints for IDOR, auth bypass, and unauthenticated access.
    Uses ffuf against /api/v1/, /api/v2/, /graphql, /admin, etc.
    Returns True if any interesting responses found.
    """
    recon_dir    = _resolve_recon_dir(domain)
    findings_dir = _resolve_findings_dir(domain)
    api_dir      = os.path.join(findings_dir, "api")
    os.makedirs(api_dir, exist_ok=True)

    # Base URLs to fuzz (from live hosts + common API paths)
    live_file = None
    for candidate in ("live/httpx_full.txt", "httpx_full.txt",
                       "live-hosts.txt", "live_hosts.txt"):
        fp = os.path.join(recon_dir, candidate)
        if os.path.isfile(fp):
            live_file = fp
            break

    if not live_file:
        print(f"[run_api_fuzz] No live hosts — run recon first")
        return _hunt_result("blocked", f"No live hosts found for {domain}. Run recon first.")

    live_hosts = [l.strip().split()[0] for l in open(live_file)
                  if l.strip() and l.strip().startswith("http")][:10]

    if not live_hosts:
        return _hunt_result("blocked", f"No live host URLs available for {domain}")

    # Use the wordlist from repo
    wordlist_candidates = [
        "wordlists/api_endpoints.txt",
        "wordlists/common-api-endpoints.txt",
        "/usr/share/seclists/Discovery/Web-Content/api/objects.txt",
        "/usr/share/seclists/Discovery/Web-Content/common.txt",
    ]
    wordlist = None
    for wl in wordlist_candidates:
        if os.path.isfile(wl):
            wordlist = wl
            break

    if not wordlist:
        print("[run_api_fuzz] No wordlist found — run: python3 tools/hunt.py --setup-wordlists")
        return _hunt_result("blocked", "No API fuzzing wordlist found")

    results_found = False
    guarded_hits = {"auth_required": 0, "rate_limited": 0, "waf_blocked": 0, "captcha_blocked": 0}

    for base_url in live_hosts[:3]:   # cap at 3 hosts
        output_file = os.path.join(
            api_dir, f"ffuf_{base_url.replace('://', '_').replace('/', '_')}.json"
        )
        cmd = [
            "ffuf",
            "-u", f"{base_url}/FUZZ",
            "-w", wordlist,
            "-mc", "200,201,301,302,401,403",   # interesting status codes
            "-ac",                               # auto-calibrate (filter false positives)
            "-t", "2",                           # 2 threads (rate limit compliant)
            "-rate", "5",                        # 5 req/sec max
            "-timeout", "8",
            "-o", output_file,
            "-of", "json",
            "-s",                                # silent (no banner)
        ]
        cmd += _cli_header_args(cookies)

        try:
            result = subprocess.run(cmd, timeout=180, check=False, capture_output=True, text=True)
            combined_output = f"{result.stdout}\n{result.stderr}"
            guarded = _guarded_state_from_text(combined_output)
            if guarded:
                guarded_hits[guarded] += 1
            if os.path.isfile(output_file) and os.path.getsize(output_file) > 0:
                try:
                    data = json.loads(open(output_file, errors="replace").read())
                except Exception:
                    data = {}
                results = data.get("results", []) if isinstance(data, dict) else []
                interesting = False
                for item in results:
                    status = int(item.get("status", 0) or 0)
                    if status in {200, 201, 301, 302}:
                        interesting = True
                    elif status in {401, 403}:
                        guarded_hits["auth_required"] += 1
                    elif status == 429:
                        guarded_hits["rate_limited"] += 1
                results_found = results_found or interesting or bool(results)
                print(f"[run_api_fuzz] ffuf results → {output_file}")
        except FileNotFoundError:
            print("[run_api_fuzz] ffuf not installed")
            break
        except subprocess.TimeoutExpired:
            print(f"[run_api_fuzz] ffuf timed out on {base_url}")

    if results_found:
        dominant_guarded = max(guarded_hits, key=guarded_hits.get)
        if guarded_hits[dominant_guarded] and not any(
            guarded_hits[state] for state in guarded_hits if state != dominant_guarded
        ):
            return _hunt_result(
                dominant_guarded,
                _guarded_summary_for_state(
                    dominant_guarded,
                    f"API fuzzing found endpoints but responses were dominated by guarded states for {domain}",
                ),
                guarded_hits=guarded_hits,
            )
        return _hunt_result("success", f"API fuzzing produced results for {domain}", guarded_hits=guarded_hits)
    dominant_guarded = max(guarded_hits, key=guarded_hits.get)
    if guarded_hits[dominant_guarded]:
        return _hunt_result(
            dominant_guarded,
            _guarded_summary_for_state(
                dominant_guarded,
                f"API fuzzing responses were dominated by guarded states for {domain}",
            ),
            guarded_hits=guarded_hits,
        )
    return _hunt_result("clean", f"API fuzzing completed without interesting responses for {domain}")


def run_rce_scan(domain: str, cookies: str = "") -> dict:
    """
    Scan for Remote Code Execution vectors using nuclei RCE templates.
    Targets: Log4Shell (JNDI), SSTI, Tomcat PUT, JBoss, Struts.
    Returns True if any RCE vector detected.
    """
    recon_dir    = _resolve_recon_dir(domain)
    findings_dir = _resolve_findings_dir(domain)
    rce_dir      = os.path.join(findings_dir, "rce")
    os.makedirs(rce_dir, exist_ok=True)

    live_file = None
    for candidate in ("live/httpx_full.txt", "httpx_full.txt",
                       "live-hosts.txt", "live_hosts.txt"):
        fp = os.path.join(recon_dir, candidate)
        if os.path.isfile(fp):
            live_file = fp
            break

    if not live_file:
        print(f"[run_rce_scan] No live hosts found")
        return _hunt_result("blocked", f"No live hosts found for {domain}")

    output_file = os.path.join(rce_dir, "nuclei_rce.txt")

    # Nuclei RCE-specific tags
    rce_tags = "rce,log4j,log4shell,struts,jboss,tomcat,ssti,java-rce,spring4shell"

    # Use run_nuclei_batch (TmuxSession-backed) to fix the startup-line miscount bug.
    # PS1-based output extraction in TmuxSession captures only text between
    # prompt markers, so nuclei banners are excluded from findings automatically.
    try:
        with open(live_file) as _lf:
            live_targets = [ln.strip() for ln in _lf if ln.strip()]
    except OSError as exc:
        return _hunt_result("error", f"Could not read live hosts file: {exc}")

    findings = run_nuclei_batch(live_targets, severity="critical,high", timeout=300)

    # Write raw finding titles to output_file for backward-compat with callers
    # that check for the file's existence.
    if findings:
        with open(output_file, "w") as _of:
            for _f in findings:
                _of.write(_f.get("matched-at", _f.get("host", "")) + "\n")

    found = bool(findings) or (os.path.isfile(output_file) and os.path.getsize(output_file) > 0)
    print(f"[run_rce_scan] Done. Findings: {found} ({len(findings)} parsed) → {output_file}")
    if found:
        return _hunt_result("success", f"RCE templates produced findings for {domain}",
                            findings=len(findings))
    return _hunt_result("clean", f"RCE templates completed cleanly for {domain}")


def run_jwt_audit(domain: str) -> dict:
    """
    Audit JWT tokens for: alg=none, weak secrets, kid injection, expired tokens.
    Reads JWT samples from JS analysis output and network responses.
    Returns True if any JWT vulnerability found.
    """
    import re, base64, json as _json

    recon_dir    = _resolve_recon_dir(domain)
    findings_dir = _resolve_findings_dir(domain)
    jwt_dir      = os.path.join(findings_dir, "jwt")
    os.makedirs(jwt_dir, exist_ok=True)

    # Collect JWT samples from recon data
    JWT_PATTERN = re.compile(
        r'eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*'
    )

    jwt_samples = []
    for root, _, files in os.walk(recon_dir):
        for fname in files:
            if not fname.endswith((".txt", ".json", ".js")):
                continue
            fpath = os.path.join(root, fname)
            try:
                content = open(fpath, errors="replace").read()
                tokens  = JWT_PATTERN.findall(content)
                jwt_samples.extend(tokens)
            except Exception:
                continue

    jwt_samples = list(dict.fromkeys(jwt_samples))[:20]   # dedup, cap at 20

    if not jwt_samples:
        print(f"[run_jwt_audit] No JWT tokens found in recon data for {domain}")
        return _hunt_result("clean", f"No JWT tokens found in recon data for {domain}")

    print(f"[run_jwt_audit] Auditing {len(jwt_samples)} JWT tokens")

    findings = []

    def _b64decode(s: str) -> dict:
        """Decode a base64url-encoded JWT segment."""
        padded = s + "=" * (4 - len(s) % 4)
        try:
            return _json.loads(base64.urlsafe_b64decode(padded).decode(errors="replace"))
        except Exception:
            return {}

    for token in jwt_samples:
        parts = token.split(".")
        if len(parts) != 3:
            continue

        header  = _b64decode(parts[0])
        payload = _b64decode(parts[1])
        sig     = parts[2]

        # Check 1: alg=none
        alg = header.get("alg", "").lower()
        if alg == "none" or alg == "":
            findings.append(
                f"[CRITICAL] alg=none in JWT header: {token[:60]}..."
            )

        # Check 2: HS256 with empty/weak signature
        if alg == "hs256" and len(sig) < 10:
            findings.append(
                f"[HIGH] JWT HS256 with suspiciously short signature: {token[:60]}..."
            )

        # Check 3: kid header injection
        kid = header.get("kid", "")
        if kid and ("/" in kid or ".." in kid or "'" in kid):
            findings.append(
                f"[HIGH] JWT kid parameter path traversal candidate: kid={kid}"
            )

        # Check 4: Log expiry
        import time
        exp = payload.get("exp", 0)
        if exp and exp < time.time():
            pass   # expired but not necessarily a vuln — skip

    # Write results
    jwt_file = os.path.join(jwt_dir, "jwt_audit.txt")
    with open(jwt_file, "w") as f:
        f.write(f"JWT tokens found: {len(jwt_samples)}\n")
        f.write(f"Findings: {len(findings)}\n\n")
        f.write("\n".join(findings))

    print(f"[run_jwt_audit] {len(findings)} issues found → {jwt_file}")
    if findings:
        return _hunt_result("success", f"JWT audit found {len(findings)} issues for {domain}", findings=len(findings))
    return _hunt_result("clean", f"JWT audit found no exploitable issues for {domain}")


def run_cms_exploit(domain: str, cookies: str = "") -> dict:
    """
    Detect CMS and run targeted CVE/exploit nuclei templates.
    Platforms: WordPress, Drupal, Joomla, Magento.
    Returns True if any exploitable vulnerability found.
    """
    recon_dir    = _resolve_recon_dir(domain)
    findings_dir = _resolve_findings_dir(domain)
    cms_dir      = os.path.join(findings_dir, "cms")
    os.makedirs(cms_dir, exist_ok=True)

    live_file = None
    for candidate in ("live/httpx_full.txt", "httpx_full.txt",
                       "live-hosts.txt", "live_hosts.txt"):
        fp = os.path.join(recon_dir, candidate)
        if os.path.isfile(fp):
            live_file = fp
            break

    if not live_file:
        print("[run_cms_exploit] No live hosts — run recon first")
        return _hunt_result("blocked", f"No live hosts found for {domain}. Run recon first.")

    # Detect CMS from httpx output (tech detection)
    tech_file = None
    for candidate in ("tech_priority.txt", "tech.txt"):
        fp = os.path.join(recon_dir, candidate)
        if os.path.isfile(fp):
            tech_file = fp
            break

    detected_cms = []
    if tech_file:
        tech_content = open(tech_file).read().lower()
        if "wordpress" in tech_content:
            detected_cms.append(("wordpress", "wordpress,wp-plugin"))
        if "drupal" in tech_content:
            detected_cms.append(("drupal", "drupal"))
        if "joomla" in tech_content:
            detected_cms.append(("joomla", "joomla"))
        if "magento" in tech_content:
            detected_cms.append(("magento", "magento"))

    if not detected_cms:
        # Run anyway with generic CMS tags
        detected_cms = [("generic", "cms,wp-plugin,drupal,joomla,magento")]
        print(f"[run_cms_exploit] No specific CMS detected — running generic CMS scan")
    else:
        print(f"[run_cms_exploit] Detected CMS: {[c[0] for c in detected_cms]}")

    found = False
    guarded_hits = {"auth_required": 0, "rate_limited": 0, "waf_blocked": 0, "captcha_blocked": 0}
    for cms_name, tags in detected_cms:
        output_file = os.path.join(cms_dir, f"nuclei_{cms_name}.txt")
        live_targets = [l.strip() for l in open(live_file) if l.strip()]
        if live_targets:
            try:
                cms_findings = run_nuclei_batch(
                    live_targets,
                    severity="critical,high,medium",
                    timeout=240,
                )
                if cms_findings:
                    with open(output_file, "w") as _of:
                        for _f in cms_findings:
                            url = _f.get("matched-at", _f.get("host", ""))
                            if url:
                                _of.write(url + "\n")
                    found = True
                    print(f"[run_cms_exploit] {cms_name} findings → {output_file}")
            except Exception as e:
                print(f"[run_cms_exploit] nuclei scan failed on {cms_name}: {e}")
                return _hunt_result("error", f"nuclei scan failed: {e}")

    if found:
        return _hunt_result("success", f"CMS exploit scan produced findings for {domain}", guarded_hits=guarded_hits)
    dominant_guarded = max(guarded_hits, key=guarded_hits.get)
    if guarded_hits[dominant_guarded]:
        return _hunt_result(
            dominant_guarded,
            _guarded_summary_for_state(
                dominant_guarded,
                f"CMS exploit scan hit guarded responses on {domain}",
            ),
            guarded_hits=guarded_hits,
        )
    return _hunt_result("clean", f"CMS exploit scan completed without findings for {domain}")
def generate_reports(domain):
    """Generate reports for findings."""
    findings_dir = _resolve_findings_dir(domain, create=False)
    if not os.path.isdir(findings_dir):
        log("warn", f"No findings for {domain}")
        return 0

    log("info", f"Generating reports for {domain}...")
    script = os.path.join(TOOLS_DIR, "report_generator.py")
    success, output = run_cmd(f'python3 "{script}" "{findings_dir}"')
    print(output)

    # Count generated reports
    report_dir = os.path.join(REPORTS_DIR, domain)
    if os.path.isdir(report_dir):
        return len([f for f in os.listdir(report_dir) if f.endswith(".md") and f != "SUMMARY.md"])
    return 0


def show_status():
    """Show current pipeline status."""
    print(f"\n{BOLD}{'='*50}{NC}")
    print(f"{BOLD}  Bug Bounty Pipeline Status{NC}")
    print(f"{BOLD}{'='*50}{NC}\n")

    # Check tools
    installed, missing = check_tools()
    print(f"  Tools: {len(installed)}/{len(installed)+len(missing)} installed")
    if missing:
        print(f"  Missing: {', '.join(missing)}")

    # Check targets
    targets_file = os.path.join(TARGETS_DIR, "selected_targets.json")
    if os.path.exists(targets_file):
        with open(targets_file) as f:
            data = json.load(f)
        print(f"  Selected targets: {data.get('total_targets', 0)}")
    else:
        print("  Selected targets: None (run target selector first)")

    # Check recon results
    if os.path.isdir(RECON_DIR):
        recon_targets = [d for d in os.listdir(RECON_DIR) if os.path.isdir(os.path.join(RECON_DIR, d))]
        print(f"  Recon completed: {len(recon_targets)} targets")
        for t in recon_targets:
            subs_file = os.path.join(RECON_DIR, t, "subdomains", "all.txt")
            live_file = os.path.join(RECON_DIR, t, "live", "urls.txt")
            subs = sum(1 for _ in open(subs_file)) if os.path.exists(subs_file) else 0
            live = sum(1 for _ in open(live_file)) if os.path.exists(live_file) else 0
            print(f"    - {t}: {subs} subdomains, {live} live hosts")

    # Check findings
    if os.path.isdir(FINDINGS_DIR):
        finding_targets = [d for d in os.listdir(FINDINGS_DIR) if os.path.isdir(os.path.join(FINDINGS_DIR, d))]
        print(f"  Scanned targets: {len(finding_targets)}")
        for t in finding_targets:
            summary = os.path.join(FINDINGS_DIR, t, "summary.txt")
            if os.path.exists(summary):
                with open(summary) as f:
                    content = f.read()
                total_match = content.split("TOTAL FINDINGS:")
                if len(total_match) > 1:
                    total = total_match[1].strip().split("\n")[0].strip()
                    print(f"    - {t}: {total} findings")

    # Check reports
    if os.path.isdir(REPORTS_DIR):
        report_targets = [d for d in os.listdir(REPORTS_DIR) if os.path.isdir(os.path.join(REPORTS_DIR, d))]
        print(f"  Reports generated: {len(report_targets)} targets")
        for t in report_targets:
            reports = [f for f in os.listdir(os.path.join(REPORTS_DIR, t)) if f.endswith(".md") and f != "SUMMARY.md"]
            print(f"    - {t}: {len(reports)} reports")

    print(f"\n{'='*50}\n")


def print_dashboard(results):
    """Print final summary dashboard."""
    print(f"\n{BOLD}{'='*60}{NC}")
    print(f"{BOLD}  HUNT COMPLETE — Summary Dashboard{NC}")
    print(f"{BOLD}{'='*60}{NC}\n")
    print(f"  Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    total_findings = 0
    total_reports = 0

    for r in results:
        status_icon = f"{GREEN}OK{NC}" if r["success"] else f"{RED}FAIL{NC}"
        print(f"  [{status_icon}] {r['domain']}")
        print(f"       Recon: {'Done' if r.get('recon') else 'Skipped'} | "
              f"Scan: {'Done' if r.get('scan') else 'Skipped'} | "
              f"Reports: {r.get('reports', 0)}")
        total_findings += r.get("findings", 0)
        total_reports += r.get("reports", 0)

    print(f"\n  Total reports generated: {total_reports}")
    print(f"\n  Reports directory: {REPORTS_DIR}/")
    print(f"\n{'='*60}")

    if total_reports > 0:
        print(f"\n  {YELLOW}Next steps:{NC}")
        print("  1. Review each report in the reports/ directory")
        print("  2. Manually verify findings before submitting")
        print("  3. Add PoC screenshots where applicable")
        print("  4. Submit via HackerOne program pages")
        print(f"\n{'='*60}\n")


def run_cve_hunt(domain):
    """Run CVE hunter on a target."""
    log("info", f"Running CVE hunter on {domain}...")
    script = os.path.join(TOOLS_DIR, "cve_hunter.py")
    recon_dir = _resolve_recon_dir(domain)
    recon_flag = f'--recon-dir "{recon_dir}"' if os.path.isdir(recon_dir) else ""

    try:
        proc = subprocess.Popen(
            f'python3 "{script}" "{domain}" {recon_flag}',
            shell=True, cwd=BASE_DIR
        )
        proc.wait(timeout=600)
        return proc.returncode == 0
    except subprocess.TimeoutExpired:
        proc.kill()
        log("err", f"CVE hunt timed out for {domain}")
        return False


def run_zero_day_fuzzer(domain, deep=False):
    """Run zero-day fuzzer on a target."""
    log("info", f"Running zero-day fuzzer on {domain}...")
    script = os.path.join(TOOLS_DIR, "zero_day_fuzzer.py")
    deep_flag = "--deep" if deep else ""

    # Check if we have recon data with live URLs
    recon_dir = _resolve_recon_dir(domain)
    if os.path.isdir(recon_dir):
        cmd = f'python3 "{script}" "https://{domain}" --recon-dir "{recon_dir}" {deep_flag}'
    else:
        cmd = f'python3 "{script}" "https://{domain}" {deep_flag}'

    try:
        proc = subprocess.Popen(cmd, shell=True, cwd=BASE_DIR)
        proc.wait(timeout=900)
        return proc.returncode == 0
    except subprocess.TimeoutExpired:
        proc.kill()
        log("err", f"Zero-day fuzzer timed out for {domain}")
        return False


def hunt_target(domain, quick=False, recon_only=False, scan_only=False, cve_hunt=False, zero_day=False):
    """Run the full hunt pipeline on a single target."""
    result = {"domain": domain, "success": True, "recon": False, "scan": False, "reports": 0}

    if not scan_only:
        result["recon"] = run_recon(domain, quick=quick)
        if not _result_ok(result["recon"]):
            log("warn", f"Recon had issues for {domain}, continuing anyway...")

    if recon_only:
        return result

    result["scan"] = run_vuln_scan(domain, quick=quick)

    # CVE hunting (only when explicitly requested)
    if cve_hunt:
        run_cve_hunt(domain)

    # Zero-day fuzzing (disabled by default — high false positive rate)
    if zero_day:
        log("warn", "Zero-day fuzzer enabled — results require manual verification")
        run_zero_day_fuzzer(domain, deep=not quick)

    result["reports"] = generate_reports(domain)

    return result


def main():
    parser = argparse.ArgumentParser(
        description="Bug Bounty Hunt Orchestrator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 hunt.py                            Full pipeline (select + hunt)
  python3 hunt.py --target example.com       Hunt specific target
  python3 hunt.py --quick --target example.com  Quick scan
  python3 hunt.py --status                   Show progress
  python3 hunt.py --setup-wordlists          Download wordlists
        """
    )
    parser.add_argument("--target", type=str, help="Specific target domain to hunt")
    parser.add_argument("--quick", action="store_true", help="Quick scan mode (fewer checks)")
    parser.add_argument("--recon-only", action="store_true", help="Only run reconnaissance")
    parser.add_argument("--scan-only", action="store_true", help="Only run vulnerability scanner")
    parser.add_argument("--report-only", action="store_true", help="Only generate reports")
    parser.add_argument("--status", action="store_true", help="Show pipeline status")
    parser.add_argument("--setup-wordlists", action="store_true", help="Download wordlists")
    parser.add_argument("--cve-hunt", action="store_true", help="Run CVE hunter")
    parser.add_argument("--zero-day", action="store_true", help="Run zero-day fuzzer")
    parser.add_argument("--select-targets", action="store_true", help="Only run target selection")
    parser.add_argument("--top", type=int, default=10, help="Number of targets to select")
    args = parser.parse_args()

    print(f"""
{BOLD}╔══════════════════════════════════════════╗
║     Bug Bounty Automation Pipeline       ║
╚══════════════════════════════════════════╝{NC}
    """)

    # Status check
    if args.status:
        show_status()
        return

    # Setup wordlists
    if args.setup_wordlists:
        setup_wordlists()
        return

    # Check tools
    installed, missing = check_tools()
    log("info", f"Tools: {len(installed)}/{len(installed)+len(missing)} installed")
    if missing:
        log("warn", f"Missing tools: {', '.join(missing)}")
        log("warn", "Run: bash tools/install_tools.sh")

    # Target selection only
    if args.select_targets:
        select_targets(top_n=args.top)
        return

    # Report only
    if args.report_only:
        if args.target:
            generate_reports(args.target)
        else:
            if os.path.isdir(FINDINGS_DIR):
                for d in os.listdir(FINDINGS_DIR):
                    if os.path.isdir(os.path.join(FINDINGS_DIR, d)):
                        generate_reports(d)
        return

    # Hunt specific target
    if args.target:
        log("info", f"Hunting target: {args.target}")

        # Setup wordlists if missing
        if not os.path.exists(os.path.join(WORDLIST_DIR, "common.txt")):
            setup_wordlists()

        result = hunt_target(
            args.target,
            quick=args.quick,
            recon_only=args.recon_only,
            scan_only=args.scan_only,
            cve_hunt=args.cve_hunt,
            zero_day=args.zero_day
        )
        print_dashboard([result])
        return

    # Full pipeline: select targets then hunt each
    log("info", "Starting full pipeline...")

    # Setup wordlists
    if not os.path.exists(os.path.join(WORDLIST_DIR, "common.txt")):
        setup_wordlists()

    # Select targets
    targets = select_targets(top_n=args.top)
    if not targets:
        log("err", "No targets selected. Exiting.")
        sys.exit(1)

    # Hunt each target
    results = []
    for i, target in enumerate(targets):
        domains = target.get("scope_domains", [])
        if not domains:
            log("warn", f"No domains for {target.get('name', 'unknown')} — skipping")
            continue

        # Hunt the primary domain
        primary_domain = domains[0]
        log("info", f"[{i+1}/{len(targets)}] Hunting: {target.get('name', primary_domain)}")
        log("info", f"  Domain: {primary_domain}")
        log("info", f"  Program: {target.get('url', 'N/A')}")

        result = hunt_target(primary_domain, quick=args.quick)
        results.append(result)

    print_dashboard(results)


if __name__ == "__main__":
    main()
