#!/usr/bin/env python3
"""
payload_learner.py — Dynamic payload fetching from local PayloadsAllTheThings clone.

Gives the agent WAF-bypass and evasion payloads when:
  1. Nuclei/scanners return zero findings (WAF may be blocking generic patterns)
  2. A tool returns 403/429 (WAF block detected)
  3. Agent explicitly requests payloads for a vuln class before fuzzing

How payloads are sourced — LOCAL ONLY, no API calls:
  ~/tools/PayloadsAllTheThings is cloned once at install time.
  At hunt time, this module reads markdown files from disk in <40ms.
  This avoids GitHub API rate limits (60 req/hour unauthenticated).

Design mirrors h1_learner.py for consistency:
  - PayloadLearner.is_available() — checks if clone exists
  - PayloadLearner.setup()         — clones if missing (--depth=1 = fast)
  - PayloadLearner.get_payloads()  — reads + extracts payloads from markdown
  - PayloadLearner.get_context()   — formatted context block for agent memory

Setup (one-time, done by install_tools.sh):
    git clone --depth=1 https://github.com/swisskyrepo/PayloadsAllTheThings ~/tools/PayloadsAllTheThings

CLI usage:
    python3 tools/payload_learner.py --setup
    python3 tools/payload_learner.py --vuln XSS
    python3 tools/payload_learner.py --vuln SSRF --waf cloudflare
    python3 tools/payload_learner.py --list
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple

# ── Paths ─────────────────────────────────────────────────────────────────────
PATT_DIR    = Path.home() / "tools" / "PayloadsAllTheThings"
PATT_REPO   = "https://github.com/swisskyrepo/PayloadsAllTheThings.git"

# Fallback: also check the path referenced in the existing docs
_ALT_DIR    = Path(__file__).resolve().parent.parent / "knowledge_base" / "PayloadsAllTheThings"


# ── Vulnerability class → PayloadsAllTheThings directory mapping ──────────────
# Paths relative to the PATT_DIR root.
# Source: PayloadsAllTheThings README (verified structure as of 2025-04)
VULN_CLASS_MAP: dict[str, str] = {
    # Core injection classes
    "XSS":              "XSS Injection",
    "STORED_XSS":       "XSS Injection",
    "REFLECTED_XSS":    "XSS Injection",
    "DOM_XSS":          "XSS Injection",
    "SQLI":             "SQL Injection",
    "SQL":              "SQL Injection",
    "SQLI_BYPASS":      "SQL Injection",
    "NOSQL":            "NoSQL Injection",
    "NOSQLI":           "NoSQL Injection",
    "SSTI":             "Server Side Template Injection",
    "TEMPLATE":         "Server Side Template Injection",
    "SSRF":             "Server Side Request Forgery",
    "LFI":              "File Inclusion",
    "RFI":              "File Inclusion",
    "FILE_INCLUSION":   "File Inclusion",
    "PATH_TRAVERSAL":   "Directory Traversal",
    "TRAVERSAL":        "Directory Traversal",
    "DIRECTORY":        "Directory Traversal",
    "XXE":              "XXE Injection",
    "XXEI":             "XXE Injection",
    "IDOR":             "Insecure Direct Object References",
    "CMD":              "Command Injection",
    "RCE":              "Command Injection",
    "COMMAND":          "Command Injection",
    "OS_INJECTION":     "Command Injection",
    "LDAP":             "LDAP Injection",
    "XPATH":            "XPATH Injection",
    "UPLOAD":           "Upload Insecure Files",
    "FILE_UPLOAD":      "Upload Insecure Files",
    "OPEN_REDIRECT":    "Open Redirect",
    "REDIRECT":         "Open Redirect",

    # Auth / access control
    "CORS":             "CORS Misconfiguration",
    "JWT":              "JSON Web Token",
    "OAUTH":            "OAuth",
    "CSRF":             "Cross-Site Request Forgery",
    "TAKEOVER":         "Account Takeover",
    "ATO":              "Account Takeover",
    "SUBDOMAIN":        "Subdomain Takeover",

    # Network / protocol
    "CRLF":             "CRLF Injection",
    "HTTP_SPLITTING":   "CRLF Injection",
    "SMUGGLING":        "HTTP Request Smuggling",
    "REQUEST_SMUGGLING":"HTTP Request Smuggling",
    "CACHE":            "Web Cache Deception",
    "WEB_CACHE":        "Web Cache Deception",
    "WEBSOCKET":        "Web Sockets",
    "WS":               "Web Sockets",

    # Infrastructure
    "GRAPHQL":          "GraphQL Injection",
    "GRAPHQLI":         "GraphQL Injection",
    "DESERIALIZATION":  "Insecure Deserialization",
    "DESERIAL":         "Insecure Deserialization",
    "PROTOTYPE":        "Prototype Pollution",
    "PROTOTYPE_POLLUTION": "Prototype Pollution",
    "RACE":             "Race Condition",
    "RACE_CONDITION":   "Race Condition",
    "CLICKJACKING":     "Clickjacking",

    # Cloud / infra
    "AWS":              "AWS Amazon Bucket S3",
    "S3":               "AWS Amazon Bucket S3",
    "GCP":              "Google Cloud Platform",
    "GOOGLE_CLOUD":     "Google Cloud Platform",
    "AZURE":            "Microsoft Azure",

    # Prompt injection (AI targets)
    "PROMPT_INJECTION": "Prompt Injection",
    "PROMPT":           "Prompt Injection",
    "LLM":              "Prompt Injection",
    "AI":               "Prompt Injection",

    # Other
    "LDAP_INJECTION":   "LDAP Injection",
    "HEADER":           "HTTP Response Splitting",
    "CSV":              "CSV Injection",
    "FORMULA":          "CSV Injection",
    "EXIF":             "EXIF Injection",
    "SAML":             "SAML",
    "INSECURE_SOURCE":  "Insecure Source Code Management",
    "GIT":              "Insecure Source Code Management",
    "SVN":              "Insecure Source Code Management",
}

# WAF vendor → bypass-specific file patterns to look for inside each vuln dir
# When a WAF is detected, get_payloads() prioritises files matching these patterns
WAF_BYPASS_HINTS: dict[str, list[str]] = {
    "cloudflare":  ["bypass", "waf-bypass", "cloudflare", "obfusc", "encoding"],
    "modsecurity": ["bypass", "waf", "modsec", "obfusc"],
    "akamai":      ["bypass", "waf", "akamai", "obfusc"],
    "aws_waf":     ["bypass", "waf", "aws", "encoding"],
    "imperva":     ["bypass", "waf", "incapsula", "obfusc"],
    "generic":     ["bypass", "waf", "obfusc", "encoding"],
}


class _PayloadFile(NamedTuple):
    path: Path
    priority: int   # higher = shown first


class PayloadLearner:
    """
    Reads payload and bypass lists from a local PayloadsAllTheThings clone.

    Instead of hitting the GitHub API at scan time (rate-limited),
    the repo is cloned once at setup time and read from disk.
    """

    def __init__(self, payloads_dir: str | Path | None = None):
        # Resolve path: explicit → ~/tools/PayloadsAllTheThings → alt dir
        if payloads_dir:
            self.payloads_dir = Path(payloads_dir)
        elif PATT_DIR.exists():
            self.payloads_dir = PATT_DIR
        elif _ALT_DIR.exists():
            self.payloads_dir = _ALT_DIR
        else:
            self.payloads_dir = PATT_DIR   # target for setup()

    # ── Availability ──────────────────────────────────────────────────────────

    def is_available(self) -> bool:
        """True if the PayloadsAllTheThings clone exists and looks valid."""
        return (
            self.payloads_dir.exists()
            and (self.payloads_dir / "README.md").exists()
        )

    def setup(self) -> bool:
        """Clone PayloadsAllTheThings with --depth=1 (fast, ~65MB)."""
        if self.is_available():
            print(f"[PayloadLearner] Already at {self.payloads_dir}")
            return True

        self.payloads_dir.parent.mkdir(parents=True, exist_ok=True)
        print(f"[PayloadLearner] Cloning {PATT_REPO} → {self.payloads_dir}")

        try:
            result = subprocess.run(
                ["git", "clone", "--depth=1", PATT_REPO, str(self.payloads_dir)],
                capture_output=True, text=True, timeout=180,
            )
            if result.returncode != 0:
                print(f"[PayloadLearner] Clone failed: {result.stderr[:300]}")
                return False
            print("[PayloadLearner] Clone complete")
            return True
        except Exception as e:
            print(f"[PayloadLearner] Clone error: {e}")
            return False

    def update(self) -> bool:
        """Pull latest changes."""
        if not self.is_available():
            return self.setup()
        try:
            result = subprocess.run(
                ["git", "-C", str(self.payloads_dir), "pull", "--ff-only"],
                capture_output=True, text=True, timeout=60,
            )
            return result.returncode == 0
        except Exception:
            return False

    # ── Directory resolution ──────────────────────────────────────────────────

    def _resolve_vuln_dir(self, vuln_class: str) -> Path | None:
        """Find the PayloadsAllTheThings subdirectory for a vuln class."""
        key = vuln_class.upper().replace("-", "_").replace(" ", "_")
        dir_name = VULN_CLASS_MAP.get(key)

        if not dir_name:
            # Fuzzy match: partial key match
            for k, v in VULN_CLASS_MAP.items():
                if key in k or k in key:
                    dir_name = v
                    break

        if not dir_name:
            return None

        candidate = self.payloads_dir / dir_name
        if candidate.is_dir():
            return candidate

        # Case-insensitive fallback
        for d in self.payloads_dir.iterdir():
            if d.is_dir() and d.name.lower() == dir_name.lower():
                return d

        return None

    # ── File ranking ──────────────────────────────────────────────────────────

    def _rank_files(self, vuln_dir: Path, waf: str | None = None) -> list[_PayloadFile]:
        """
        Return markdown files from the vuln dir, ranked by relevance.

        Priority system:
          10  — README.md (main payload list for this vuln class)
          8   — Files matching WAF bypass hints for the detected WAF
          6   — Files with 'bypass', 'waf', 'obfusc', 'encoding' in name
          4   — Other .md files
          2   — .txt payload lists
        """
        files: list[_PayloadFile] = []
        waf_hints = WAF_BYPASS_HINTS.get((waf or "").lower(), [])
        if waf and not waf_hints:
            waf_hints = WAF_BYPASS_HINTS["generic"]

        for f in vuln_dir.rglob("*"):
            if not f.is_file():
                continue
            if f.suffix not in (".md", ".txt"):
                continue

            name_lower = f.name.lower()
            priority = 2  # default: any text file

            if f.name.lower() == "readme.md":
                priority = 10
            elif waf_hints and any(hint in name_lower for hint in waf_hints):
                priority = 8
            elif any(w in name_lower for w in ("bypass", "waf", "obfusc", "encod")):
                priority = 6
            elif f.suffix == ".md":
                priority = 4

            files.append(_PayloadFile(f, priority))

        return sorted(files, key=lambda x: x.priority, reverse=True)

    # ── Payload extraction ────────────────────────────────────────────────────

    def _extract_payloads(self, content: str, max_payloads: int = 40) -> list[str]:
        """
        Extract individual payloads from a PayloadsAllTheThings markdown file.

        Files use mixed formats:
          - Code blocks: ```\\n payload \\n```
          - Inline code: `payload`
          - Table cells: | payload |
          - Plain text lists:  - payload
        """
        payloads: list[str] = []

        # 1. Code blocks (highest fidelity)
        code_blocks = re.findall(r"```(?:[a-z]*\n)?(.*?)```", content, re.DOTALL)
        for block in code_blocks:
            for line in block.strip().splitlines():
                line = line.strip()
                if line and not line.startswith("#") and len(line) < 300:
                    payloads.append(line)

        # 2. Inline code `payload`
        inline = re.findall(r"`([^`\n]{3,200})`", content)
        for item in inline:
            item = item.strip()
            if item and item not in payloads:
                payloads.append(item)

        # 3. Markdown list items starting with - or *
        list_items = re.findall(r"^[ \t]*[-*]\s+(.+)$", content, re.MULTILINE)
        for item in list_items:
            item = item.strip()
            # Skip list items that look like headings/descriptions (no special chars)
            if item and any(c in item for c in ("<", "'", '"', "%", "{", "(", "\\", ";")):
                if item not in payloads:
                    payloads.append(item)

        # Deduplicate while preserving order, cap at max
        seen: set[str] = set()
        result: list[str] = []
        for p in payloads:
            if p not in seen:
                seen.add(p)
                result.append(p)
            if len(result) >= max_payloads:
                break

        return result

    # ── Public API ────────────────────────────────────────────────────────────

    def get_payloads(
        self,
        vuln_class: str,
        waf: str | None = None,
        max_payloads: int = 40,
        max_chars: int = 5000,
    ) -> dict:
        """
        Get payloads for a vuln class, optionally filtered for a specific WAF.

        Returns a dict:
          {
            "vuln_class": str,
            "waf": str | None,
            "source_dir": str,
            "files_read": list[str],
            "payload_count": int,
            "payloads": list[str],
          }
        """
        if not self.is_available():
            return {
                "vuln_class": vuln_class,
                "error": (
                    f"PayloadsAllTheThings not installed. "
                    f"Run: python3 tools/payload_learner.py --setup"
                ),
                "payloads": [],
            }

        vuln_dir = self._resolve_vuln_dir(vuln_class)
        if vuln_dir is None:
            available = sorted(set(VULN_CLASS_MAP.keys()))[:25]
            return {
                "vuln_class": vuln_class,
                "error": f"Unknown vuln class '{vuln_class}'. Available: {', '.join(available)}",
                "payloads": [],
            }

        ranked = self._rank_files(vuln_dir, waf=waf)
        if not ranked:
            return {
                "vuln_class": vuln_class,
                "error": f"No payload files found in {vuln_dir}",
                "payloads": [],
            }

        all_payloads: list[str] = []
        files_read: list[str] = []
        total_chars = 0

        for pf in ranked:
            if len(all_payloads) >= max_payloads:
                break
            try:
                content = pf.path.read_text(errors="replace")
                if total_chars + len(content) > max_chars * 2:
                    content = content[: max_chars * 2 - total_chars]
                total_chars += len(content)

                new_payloads = self._extract_payloads(content, max_payloads - len(all_payloads))
                all_payloads.extend(new_payloads)
                files_read.append(pf.path.name)
            except Exception:
                continue

        return {
            "vuln_class": vuln_class,
            "waf": waf,
            "source_dir": str(vuln_dir),
            "files_read": files_read,
            "payload_count": len(all_payloads),
            "payloads": all_payloads[:max_payloads],
        }

    def get_context(
        self,
        vuln_class: str,
        waf: str | None = None,
        max_payloads: int = 30,
        max_chars: int = 4000,
    ) -> str:
        """
        Return a formatted context block for injection into agent working memory.

        Format mirrors h1_learner.get_context() so the agent handles both the same way.
        """
        result = self.get_payloads(vuln_class, waf=waf, max_payloads=max_payloads, max_chars=max_chars)

        if result.get("error"):
            return f"[PayloadLearner] {result['error']}"

        lines = [
            f"# {vuln_class.upper()} Payloads" + (f" (WAF bypass: {waf})" if waf else ""),
            f"Source: PayloadsAllTheThings · Files: {', '.join(result['files_read'][:3])}",
            f"Total payloads extracted: {result['payload_count']}",
            "",
        ]

        if waf:
            lines.append(
                f"⚠ WAF detected ({waf}). These payloads prioritise encoding/obfuscation bypass techniques."
            )
            lines.append("")

        lines.append("## Ready-to-use payloads:")
        lines.append("```")
        for p in result["payloads"][:max_payloads]:
            lines.append(p)
        lines.append("```")

        lines.append("")
        lines.append(
            "## How to use these:\n"
            f"1. Pick 3-5 payloads that match the observed tech stack\n"
            f"2. Test them via run_curl_test with the target's parameter/endpoint\n"
            f"3. Observe differences in response length, status code, error messages\n"
            f"4. If all return identical responses, pivot to a different vuln class"
        )

        text = "\n".join(lines)
        if len(text) > max_chars:
            text = text[:max_chars] + f"\n...[truncated to {max_chars} chars]"
        return text

    def list_available(self) -> list[str]:
        """List all supported vuln class keys."""
        return sorted(VULN_CLASS_MAP.keys())


# ── CLI ───────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import argparse

    GREEN  = "\033[0;32m"
    YELLOW = "\033[1;33m"
    RED    = "\033[0;31m"
    BOLD   = "\033[1m"
    NC     = "\033[0m"

    parser = argparse.ArgumentParser(
        description="PayloadsAllTheThings loader for 0xHunter",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 tools/payload_learner.py --setup
  python3 tools/payload_learner.py --vuln XSS
  python3 tools/payload_learner.py --vuln SSRF --waf cloudflare
  python3 tools/payload_learner.py --vuln SQLI --waf modsecurity
  python3 tools/payload_learner.py --list
        """,
    )
    parser.add_argument("--setup",  action="store_true", help="Clone PayloadsAllTheThings")
    parser.add_argument("--update", action="store_true", help="Update (git pull)")
    parser.add_argument("--vuln",   type=str, default="",  help="Vuln class (XSS, SSRF, SQLI, ...)")
    parser.add_argument("--waf",    type=str, default="",  help="WAF vendor (cloudflare, modsecurity, ...)")
    parser.add_argument("--list",   action="store_true",   help="List all supported vuln classes")
    parser.add_argument("--raw",    action="store_true",   help="Show raw payload list (no context wrapper)")
    args = parser.parse_args()

    learner = PayloadLearner()

    if args.setup:
        ok = learner.setup()
        sys.exit(0 if ok else 1)

    if args.update:
        ok = learner.update()
        print(f"Update {'OK' if ok else 'FAILED'}")
        sys.exit(0 if ok else 1)

    if args.list:
        print(f"\n{BOLD}Supported vuln classes:{NC}")
        for k in learner.list_available():
            print(f"  {k:<25} → {VULN_CLASS_MAP[k]}")
        sys.exit(0)

    if not args.vuln:
        parser.print_help()
        sys.exit(1)

    if not learner.is_available():
        print(f"{YELLOW}[!] PayloadsAllTheThings not installed. Run: python3 tools/payload_learner.py --setup{NC}")
        sys.exit(1)

    if args.raw:
        result = learner.get_payloads(args.vuln, waf=args.waf or None)
        if result.get("error"):
            print(f"{RED}[-] {result['error']}{NC}")
            sys.exit(1)
        print(f"\n{GREEN}[{args.vuln}] {result['payload_count']} payloads:{NC}\n")
        for p in result["payloads"]:
            print(f"  {p}")
    else:
        ctx = learner.get_context(args.vuln, waf=args.waf or None)
        print(ctx)
