#!/usr/bin/env python3
"""
h1_learner.py — Feed top HackerOne disclosed reports to the agent as context.

Usage:
    from h1_learner import H1Learner
    learner = H1Learner()
    context = learner.get_context("SSRF")
    context = learner.get_context("IDOR")
    context = learner.get_context("XSS")

    # Or from CLI:
    python3 tools/h1_learner.py --vuln SSRF
    python3 tools/h1_learner.py --setup
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

H1_REPORTS_DIR = Path(__file__).resolve().parent.parent / "data" / "hackerone-reports"
H1_REPO_URL    = "https://github.com/reddelexc/hackerone-reports.git"

VULN_CLASS_MAP = {
    "SSRF":            "TOPSSRF.md",
    "IDOR":            "TOPIDOR.md",
    "XSS":             "TOPXSS.md",
    "SQLi":            "TOPSQLI.md",
    "SQL":             "TOPSQLI.md",
    "RCE":             "TOPRCE.md",
    "RACE":            "TOPRACECONDITION.md",
    "RACE_CONDITION":  "TOPRACECONDITION.md",
    "OAUTH":           "TOPOAUTH.md",
    "OPENID":          "TOPOPENID.md",
    "REDIRECT":        "TOPOPENREDIRECT.md",
    "OPEN_REDIRECT":   "TOPOPENREDIRECT.md",
    "TAKEOVER":        "TOPSUBDOMAINTAKEOVER.md",
    "SUBDOMAIN":       "TOPSUBDOMAINTAKEOVER.md",
    "XXE":             "TOPXXE.md",
    "CSRF":            "TOPCSRF.md",
    "SSTI":            "TOPSSTI.md",
    "UPLOAD":          "TOPUPLOAD.md",
    "FILE_UPLOAD":     "TOPUPLOAD.md",
    "SMUGGLING":       "TOPREQUESTSMUGGLING.md",
    "HTTP_SMUGGLING":  "TOPREQUESTSMUGGLING.md",
    "CACHE":           "TOPWEBCACHE.md",
    "GRAPHQL":         "TOPGRAPHQL.md",
    "API":             "TOPAPI.md",
    "REST":            "TOPAPI.md",
    "DISCLOSURE":      "TOPINFODISCLOSURE.md",
    "INFO":            "TOPINFODISCLOSURE.md",
    "AUTH":            "TOPAUTH.md",
    "AUTHN":           "TOPAUTH.md",
    "AUTHZ":           "TOPAUTHORIZATION.md",
    "AUTHORIZATION":   "TOPAUTHORIZATION.md",
    "ATO":             "TOPACCOUNTTAKEOVER.md",
    "ACCOUNT_TAKEOVER":"TOPACCOUNTTAKEOVER.md",
    "MFA":             "TOPMFA.md",
    "2FA":             "TOPMFA.md",
    "BUSINESS_LOGIC":  "TOPBUSINESSLOGIC.md",
    "LOGIC":           "TOPBUSINESSLOGIC.md",
    "MOBILE":          "TOPMOBILE.md",
    "FILE_READ":       "TOPFILEREADING.md",
    "LFI":             "TOPFILEREADING.md",
    "CLICKJACKING":    "TOPCLICKJACKING.md",
    "DOS":             "TOPDOS.md",
    "TOP100":          "tops_100/TOP100UPVOTED.md",
    "TOP_PAID":        "tops_100/TOP100PAID.md",
}


class H1Learner:

    def __init__(self, reports_dir: str | Path | None = None):
        self.reports_dir = Path(reports_dir or H1_REPORTS_DIR)

    def is_available(self) -> bool:
        return (self.reports_dir / "tops_by_bug_type").exists()

    def setup(self) -> bool:
        if self.is_available():
            print(f"[H1Learner] Already available at {self.reports_dir}")
            return True

        self.reports_dir.parent.mkdir(parents=True, exist_ok=True)
        print(f"[H1Learner] Cloning {H1_REPO_URL} → {self.reports_dir}")

        try:
            result = subprocess.run(
                ["git", "clone", "--depth=1", H1_REPO_URL, str(self.reports_dir)],
                capture_output=True, text=True, timeout=120,
            )
            if result.returncode != 0:
                print(f"[H1Learner] Clone failed: {result.stderr[:300]}")
                return False
            print(f"[H1Learner] Clone OK")
            return True
        except Exception as e:
            print(f"[H1Learner] Clone error: {e}")
            return False

    def update(self) -> bool:
        if not self.is_available():
            return self.setup()
        try:
            result = subprocess.run(
                ["git", "-C", str(self.reports_dir), "pull", "--ff-only"],
                capture_output=True, text=True, timeout=60,
            )
            return result.returncode == 0
        except Exception:
            return False

    def get_context(self, vuln_class: str, max_chars: int = 6000) -> str:
        if not self.is_available():
            return (
                f"[H1Learner] HackerOne reports not available. "
                f"Run: python3 tools/h1_learner.py --setup"
            )

        key = vuln_class.upper().replace("-", "_").replace(" ", "_")
        filename = VULN_CLASS_MAP.get(key)

        if not filename:
            for k, v in VULN_CLASS_MAP.items():
                if key in k or k in key:
                    filename = v
                    break

        if not filename:
            available = ", ".join(sorted(set(VULN_CLASS_MAP.keys()))[:20])
            return (
                f"[H1Learner] Unknown vuln class '{vuln_class}'. "
                f"Available: {available}..."
            )

        if "/" in filename:
            filepath = self.reports_dir / filename
        else:
            filepath = self.reports_dir / "tops_by_bug_type" / filename

        if not filepath.exists():
            return f"[H1Learner] File not found: {filepath}"

        content = filepath.read_text(errors="replace")
        if len(content) > max_chars:
            content = content[:max_chars] + f"\n\n...[truncated to {max_chars} chars]"

        return (
            f"# Top HackerOne {vuln_class} Reports (Prior Art)\n\n"
            f"Source: {H1_REPO_URL}\n\n"
            f"{content}"
        )

    def get_multi_context(self, vuln_classes: list[str], max_chars_each: int = 3000) -> str:
        parts = []
        for vc in vuln_classes:
            ctx = self.get_context(vc, max_chars=max_chars_each)
            if ctx:
                parts.append(ctx)
        return "\n\n---\n\n".join(parts)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="HackerOne Reports Learner")
    parser.add_argument("--setup",  action="store_true", help="Clone the h1 reports repo")
    parser.add_argument("--update", action="store_true", help="Update (git pull) the repo")
    parser.add_argument("--vuln",   type=str, default="",
                        help="Vuln class to show (SSRF, IDOR, XSS, etc.)")
    parser.add_argument("--list",   action="store_true", help="List all available vuln classes")
    args = parser.parse_args()

    learner = H1Learner()

    if args.setup:
        ok = learner.setup()
        sys.exit(0 if ok else 1)

    if args.update:
        ok = learner.update()
        print(f"Update {'OK' if ok else 'FAILED'}")
        sys.exit(0 if ok else 1)

    if args.list:
        print("Available vuln classes:")
        for k in sorted(VULN_CLASS_MAP.keys()):
            print(f"  {k} → {VULN_CLASS_MAP[k]}")
        sys.exit(0)

    if args.vuln:
        ctx = learner.get_context(args.vuln)
        print(ctx)
        sys.exit(0)

    parser.print_help()
