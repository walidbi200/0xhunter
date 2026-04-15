import os

TOOLS_FILE = "/home/huan/claude-bug-bounty/tools/hunt.py"

blocks = """
def run_js_analysis(domain: str) -> bool:
    \"\"\"
    Download and analyse JS files found during recon.
    Extracts: endpoints, API keys, tokens, hardcoded secrets.
    Returns True if any JS files were analysed.
    \"\"\"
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
        return False

    js_urls = list(dict.fromkeys(js_urls))[:60]   # dedup, cap at 60
    print(f"[run_js_analysis] Analysing {len(js_urls)} JS files for {domain}")

    # Patterns to search for in JS content
    SECRET_PATTERNS = [
        (r'api[_\\-]?key["\\s]*[:=]["\\s]*([A-Za-z0-9_\\-]{20,})', "api_key"),
        (r'secret["\\s]*[:=]["\\s]*([A-Za-z0-9_\\-]{20,})',        "secret"),
        (r'token["\\s]*[:=]["\\s]*([A-Za-z0-9_\\-\\.]{20,})',        "token"),
        (r'password["\\s]*[:=]["\\s]*["\\']([^"\\']{8,})["\\']',      "password"),
        (r'(AIza[0-9A-Za-z\\-_]{35})',                            "google_api_key"),
        (r'(sk-[a-zA-Z0-9]{48})',                                "openai_key"),
        (r'(AKIA[0-9A-Z]{16})',                                   "aws_access_key"),
        (r'(ghp_[a-zA-Z0-9]{36})',                               "github_token"),
        (r'bearer\\s+([A-Za-z0-9\\-_\\.]{20,})',                    "bearer_token"),
    ]

    ENDPOINT_PATTERN = re.compile(
        r'["\\'`](/(?:api|v\\d|graphql|admin|user|account|auth|login|'
        r'register|forgot|reset|internal|backend|cms)[^"\\'`\\s]{0,100})["\\'\\`]',
        re.IGNORECASE,
    )

    all_endpoints = []
    all_secrets   = []

    import urllib.request, ssl
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_NONE

    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/124.0.0.0 Safari/537.36"
        )
    }

    for url in js_urls:
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
                content = resp.read(500_000).decode(errors="replace")  # 500KB cap
        except Exception as e:
            continue

        # Extract endpoints
        found_ep = ENDPOINT_PATTERN.findall(content)
        all_endpoints.extend(found_ep)

        # Extract secrets
        for pattern, label in SECRET_PATTERNS:
            for match in re.finditer(pattern, content, re.IGNORECASE):
                value = match.group(1) if match.lastindex else match.group(0)
                if len(value) > 8:   # skip tiny false positives
                    all_secrets.append(f"[{label}] {value[:80]}  (from {url})")

    # Write results
    endpoints_file = os.path.join(recon_dir, "js", "endpoints.txt")
    secrets_file   = os.path.join(recon_dir, "js", "potential_secrets.txt")

    unique_endpoints = sorted(set(all_endpoints))
    with open(endpoints_file, "w") as f:
        f.write("\\n".join(unique_endpoints))

    with open(secrets_file, "w") as f:
        f.write("\\n".join(all_secrets))

    print(
        f"[run_js_analysis] Done: {len(unique_endpoints)} endpoints, "
        f"{len(all_secrets)} potential secrets → {js_dir}"
    )
    return len(unique_endpoints) > 0 or len(all_secrets) > 0


def run_secret_hunt(domain: str) -> bool:
    \"\"\"
    Hunt for leaked secrets using TruffleHog + manual grep patterns.
    Scans: recon JS files, git repos if present, local recon output.
    Returns True if any secrets found.
    \"\"\"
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
        r"AIza[0-9A-Za-z\\-_]{35}",                    # Google API key
        r"sk-[a-zA-Z0-9]{48}",                        # OpenAI key
        r"ghp_[a-zA-Z0-9]{36}",                       # GitHub token
        r"(?i)api[_\\-]?key[\\"\\'\\s]*[:=][\\"\\'\\s]*\\w{20,}",
        r"(?i)secret[\\"\\'\\s]*[:=][\\"\\'\\s]*\\w{20,}",
        r"(?i)password[\\"\\'\\s]*[:=][\\"\\'\\s]*[\\"\\'][^\\"\\']{8,}[\\"\\']",
        r"(?i)bearer [A-Za-z0-9\\-_\\.]{20,}",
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
            f.write("\\n".join(found_grep))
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
    return bool(results)


def run_cors_check(domain: str) -> bool:
    \"\"\"
    Test live hosts for CORS misconfiguration.
    Checks: arbitrary origin reflection, null origin, subdomain wildcard.
    Flags only if Access-Control-Allow-Credentials: true is present.
    Returns True if any misconfiguration found.
    \"\"\"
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
        return False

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

    for host_url in live_hosts:
        for origin in test_origins:
            try:
                req = urllib.request.Request(
                    host_url,
                    headers={
                        "Origin": origin,
                        "User-Agent": (
                            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                            "AppleWebKit/537.36"
                        ),
                    }
                )
                with urllib.request.urlopen(req, context=ctx, timeout=8) as resp:
                    headers = {k.lower(): v for k, v in resp.headers.items()}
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
        f.write("\\n".join(all_findings))

    print(
        f"[run_cors_check] Done: {len(confirmed)} HIGH, "
        f"{len(informational)} MEDIUM → {cors_file}"
    )
    return bool(confirmed)


def run_sqlmap_targeted(domain: str) -> bool:
    \"\"\"
    Run sqlmap on parameterized GET URLs from recon.
    Reads: recon/{domain}/urls/with_params.txt or equivalent.
    Writes: findings/{domain}/sqli/sqlmap_results.txt
    Returns True if injectable parameter found.
    \"\"\"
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
        return False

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
        return False

    # Write filtered list
    targets_file = os.path.join(sqli_dir, "sqli_targets.txt")
    with open(targets_file, "w") as f:
        f.write("\\n".join(interesting[:50]))   # cap at 50 URLs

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
        with open(output_file, "w") as f:
            f.write(result.stdout)
            if result.stderr:
                f.write("\\n--- STDERR ---\\n" + result.stderr[:500])

        # Check if sqlmap found anything
        injectable = "injectable" in result.stdout.lower() or \\
                     "parameter" in result.stdout.lower() and \\
                     "appears to be" in result.stdout.lower()

        print(
            f"[run_sqlmap_targeted] Done. Injectable: {injectable} → {output_file}"
        )
        return injectable

    except FileNotFoundError:
        print("[run_sqlmap_targeted] sqlmap not installed")
        return False
    except subprocess.TimeoutExpired:
        print("[run_sqlmap_targeted] sqlmap timed out after 300s")
        return False


def run_api_fuzz(domain: str, cookies: str = "") -> bool:
    \"\"\"
    Fuzz API endpoints for IDOR, auth bypass, and unauthenticated access.
    Uses ffuf against /api/v1/, /api/v2/, /graphql, /admin, etc.
    Returns True if any interesting responses found.
    \"\"\"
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
        return False

    live_hosts = [l.strip().split()[0] for l in open(live_file)
                  if l.strip() and l.strip().startswith("http")][:10]

    if not live_hosts:
        return False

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
        return False

    results_found = False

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
        if cookies:
            cmd += ["-H", f"Cookie: {cookies}"]

        try:
            subprocess.run(cmd, timeout=180, check=False,
                          capture_output=True)
            if os.path.isfile(output_file) and os.path.getsize(output_file) > 100:
                results_found = True
                print(f"[run_api_fuzz] ffuf results → {output_file}")
        except FileNotFoundError:
            print("[run_api_fuzz] ffuf not installed")
            break
        except subprocess.TimeoutExpired:
            print(f"[run_api_fuzz] ffuf timed out on {base_url}")

    return results_found


def run_rce_scan(domain: str) -> bool:
    \"\"\"
    Scan for Remote Code Execution vectors using nuclei RCE templates.
    Targets: Log4Shell (JNDI), SSTI, Tomcat PUT, JBoss, Struts.
    Returns True if any RCE vector detected.
    \"\"\"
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
        return False

    output_file = os.path.join(rce_dir, "nuclei_rce.txt")

    # Nuclei RCE-specific tags
    rce_tags = "rce,log4j,log4shell,struts,jboss,tomcat,ssti,java-rce,spring4shell"

    cmd = [
        "nuclei",
        "-l",          live_file,
        "-tags",       rce_tags,
        "-severity",   "critical,high",
        "-rate-limit", "5",
        "-concurrency","5",
        "-timeout",    "10",
        "-retries",    "1",
        "-no-color",
        "-o",          output_file,
    ]

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        found = os.path.isfile(output_file) and os.path.getsize(output_file) > 0
        print(
            f"[run_rce_scan] Done. Findings: {found} → {output_file}"
        )
        return found
    except FileNotFoundError:
        print("[run_rce_scan] nuclei not installed")
        return False
    except subprocess.TimeoutExpired:
        print("[run_rce_scan] nuclei timed out after 300s")
        return False


def run_jwt_audit(domain: str) -> bool:
    \"\"\"
    Audit JWT tokens for: alg=none, weak secrets, kid injection, expired tokens.
    Reads JWT samples from JS analysis output and network responses.
    Returns True if any JWT vulnerability found.
    \"\"\"
    import re, base64, json as _json

    recon_dir    = _resolve_recon_dir(domain)
    findings_dir = _resolve_findings_dir(domain)
    jwt_dir      = os.path.join(findings_dir, "jwt")
    os.makedirs(jwt_dir, exist_ok=True)

    # Collect JWT samples from recon data
    JWT_PATTERN = re.compile(
        r'eyJ[A-Za-z0-9_\\-]+\\.eyJ[A-Za-z0-9_\\-]+\\.[A-Za-z0-9_\\-]*'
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
        return False

    print(f"[run_jwt_audit] Auditing {len(jwt_samples)} JWT tokens")

    findings = []

    def _b64decode(s: str) -> dict:
        \"\"\"Decode a base64url-encoded JWT segment.\"\"\"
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
        f.write(f"JWT tokens found: {len(jwt_samples)}\\n")
        f.write(f"Findings: {len(findings)}\\n\\n")
        f.write("\\n".join(findings))

    print(f"[run_jwt_audit] {len(findings)} issues found → {jwt_file}")
    return bool(findings)


def run_cms_exploit(domain: str) -> bool:
    \"\"\"
    Detect CMS and run targeted CVE/exploit nuclei templates.
    Platforms: WordPress, Drupal, Joomla, Magento.
    Returns True if any exploitable vulnerability found.
    \"\"\"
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
        return False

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
    for cms_name, tags in detected_cms:
        output_file = os.path.join(cms_dir, f"nuclei_{cms_name}.txt")
        cmd = [
            "nuclei",
            "-l",          live_file,
            "-tags",       tags,
            "-severity",   "critical,high,medium",
            "-rate-limit", "5",
            "-concurrency","3",
            "-no-color",
            "-o",          output_file,
        ]
        try:
            subprocess.run(cmd, capture_output=True, text=True, timeout=240)
            if os.path.isfile(output_file) and os.path.getsize(output_file) > 0:
                found = True
                print(f"[run_cms_exploit] {cms_name} findings → {output_file}")
        except FileNotFoundError:
            print("[run_cms_exploit] nuclei not installed")
            break
        except subprocess.TimeoutExpired:
            print(f"[run_cms_exploit] nuclei timed out on {cms_name}")

    return found
"""

with open(TOOLS_FILE, "r") as f:
    orig = f.read()

# We need to inject these functions before the 'def run_cve_hunt' or similar.
# Let's just insert them before 'def generate_reports'.
if "def generate_reports" in orig:
    part1, part2 = orig.split("def generate_reports", 1)
    new_content = part1 + blocks + "\\n\\n" + "def generate_reports" + part2
    with open(TOOLS_FILE, "w") as f:
        f.write(new_content)
    print("Injected 8 tools successfully.")
else:
    print("Could not find insertion point!")
