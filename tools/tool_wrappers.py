"""Upgraded tool wrappers using TmuxSession.

DROP-IN replacements for:
  tools/nuclei.py  — fixes startup-line miscount, adds proper JSON parsing
  tools/sqlmap.py  — fixes interactive prompt crashes
  tools/naabu.py   — NEW tool integration

All tools use TmuxSession instead of subprocess.run().
The PS1-based output extraction naturally excludes startup banners.

USAGE (in agent.py or tools/hunt.py):

  # Nuclei
  from tool_wrappers import run_nuclei
  findings = run_nuclei("https://example.com", severity="critical,high,medium")

  # sqlmap
  from tool_wrappers import run_sqlmap
  result = run_sqlmap("https://example.com/page?id=1")

  # Naabu (new)
  from tool_wrappers import run_naabu
  ports = run_naabu("example.com")
"""

import json
import logging
import re
from pathlib import Path

try:
    # Package import path used when imported as tools.tool_wrappers.
    from tools.tmux_session import TmuxSession
except ImportError:
    # Script-mode fallback: `python3 tools/tool_wrappers.py`
    from tmux_session import TmuxSession

log = logging.getLogger("0xhunter.tools")


# ------------------------------------------------------------------
# Nuclei wrapper — fixes the startup-line miscount bug
# ------------------------------------------------------------------

def run_nuclei(target: str,
               templates: str = "",
               severity: str = "critical,high,medium",
               rate_limit: int = 150,
               timeout: int = 300,
               output_file: str = "") -> list[dict]:
    """Run nuclei against a target and return parsed findings.

    THE BUG FIX:
      Old code: subprocess.run() captured all stdout including startup banners
               like "[INF] nuclei-engine v3.x loaded" and "[INF] 847 templates"
               These were being counted as findings.
      New code: TmuxSession.execute_and_parse_jsonl() extracts output between
               PS1 markers, which naturally excludes startup banners printed
               before the command was sent.

    Args:
        target: URL or domain to scan
        templates: Nuclei template path or tag (e.g., "cves,exposures")
        severity: Comma-separated severity levels
        rate_limit: Requests per second
        timeout: Seconds to wait for completion
        output_file: If set, also write raw output here

    Returns:
        List of parsed nuclei finding objects (template-id, severity, matched-at, etc.)
    """
    session = TmuxSession(f"nuclei-{_safe_name(target)}")

    try:
        # Build command — always use -jsonl for clean per-finding JSON lines
        # -silent suppresses startup banners from stdout (belt and suspenders)
        cmd = (
            f"nuclei -u {target} "
            f"-jsonl -silent "
            f"-severity {severity} "
            f"-rl {rate_limit} "
            f"-timeout 10"
        )
        if templates:
            cmd += f" -t {templates}"
        if output_file:
            cmd += f" -o {output_file}"

        log.info("Running nuclei on %s (severity: %s)", target, severity)

        # execute_and_parse_jsonl: runs command, extracts valid JSON lines,
        # discards anything that isn't a JSON object with "template-id"
        findings = session.execute_and_parse_jsonl(
            cmd,
            timeout=timeout,
            required_key="template-id",
        )

        log.info("Nuclei found %d findings on %s", len(findings), target)
        return findings

    finally:
        session.teardown()


def run_nuclei_batch(targets: list[str],
                     severity: str = "critical,high,medium",
                     rate_limit: int = 100,
                     timeout: int = 600,
                     templates: str = "") -> list[dict]:
    """Run nuclei against multiple targets using a target list file.

    More efficient than calling run_nuclei() per target when you have
    many subdomains from recon.
    """
    if not targets:
        return []

    # Write target list to a unique temp file (avoids race if two scans run in parallel)
    import tempfile as _tempfile
    import os as _os
    tmp_fd, tmp_targets = _tempfile.mkstemp(prefix="0xh_nuclei_", suffix=".txt")
    _os.close(tmp_fd)
    Path(tmp_targets).write_text("\n".join(targets))

    session = TmuxSession("nuclei-batch")

    try:
        cmd = (
            f"nuclei -l {tmp_targets} "
            f"-jsonl -silent "
            f"-severity {severity} "
            f"-rl {rate_limit}"
        )
        if templates:
            cmd += f" -t {templates}"

        log.info("Running nuclei batch scan on %d targets", len(targets))

        findings = session.execute_and_parse_jsonl(
            cmd, timeout=timeout, required_key="template-id"
        )

        log.info("Nuclei batch found %d total findings", len(findings))
        return findings

    finally:
        session.teardown()
        Path(tmp_targets).unlink(missing_ok=True)


# ------------------------------------------------------------------
# sqlmap wrapper — handles interactive prompts
# ------------------------------------------------------------------

# Patterns that indicate sqlmap is waiting for user input
SQLMAP_INTERACTIVE_PATTERNS = [
    re.compile(r"\[Y/n(/q)?\]", re.I),
    re.compile(r"\[\d+\]\s*$"),
    re.compile(r"do you want to\s+\w+", re.I),
    re.compile(r"please enter\s+", re.I),
]


def run_sqlmap(url: str,
               extra_args: str = "",
               timeout: int = 600,
               auto_answer: str = "Y") -> dict:
    """Run sqlmap with automatic interactive prompt handling.

    Old behavior: subprocess.run() would hang or crash when sqlmap
                  presented [Y/n] prompts mid-scan.
    New behavior: TmuxSession detects when sqlmap is waiting for input
                  (stall detection) and auto-responds.

    Args:
        url: Target URL with parameter (e.g., "https://example.com/page?id=1")
        extra_args: Additional sqlmap arguments
        timeout: Total timeout in seconds
        auto_answer: Default response to yes/no prompts ("Y" or "N")

    Returns:
        {
            "status": "complete" | "timeout" | "error",
            "output": str,
            "injections_found": bool,
            "dbms": str,
        }
    """
    session = TmuxSession("sqlmap")

    try:
        # --batch auto-answers all prompts — fastest path
        # If you want manual control, remove --batch and handle interactively
        cmd = (
            f"sqlmap -u '{url}' "
            f"--batch "            # auto-answer all prompts
            f"--random-agent "
            f"--level=2 "
            f"--risk=2 "
            f"--timeout=30 "
        )
        if extra_args:
            cmd += f" {extra_args}"

        log.info("Running sqlmap on %s", url)

        result = session.execute(cmd, timeout=timeout)

        # Handle any remaining interactive prompts (even with --batch,
        # some versions of sqlmap still prompt in edge cases)
        max_interactions = 15
        interaction_count = 0
        while result["status"] == "interactive" and interaction_count < max_interactions:
            output = result["output"]
            log.debug("sqlmap interactive prompt: %s", output[-200:])

            # Detect prompt type and respond
            responded = False
            for pattern in SQLMAP_INTERACTIVE_PATTERNS:
                if pattern.search(output):
                    result = session.execute(auto_answer, is_input=True, timeout=120)
                    responded = True
                    break

            if not responded:
                result = session.execute("", is_input=True, timeout=60)

            interaction_count += 1

        output = result.get("output", "")
        return {
            "status": result["status"],
            "output": output,
            "injections_found": _sqlmap_found_injection(output),
            "dbms": _sqlmap_extract_dbms(output),
        }

    finally:
        session.teardown()


def _sqlmap_found_injection(output: str) -> bool:
    """Check if sqlmap output indicates successful injection."""
    indicators = [
        "sqlmap identified the following injection point",
        "Parameter:",
        "Type: ",
        "injectable",
    ]
    return any(ind.lower() in output.lower() for ind in indicators)


def _sqlmap_extract_dbms(output: str) -> str:
    """Extract detected DBMS from sqlmap output."""
    m = re.search(r"back-end DBMS:\s+(.+)", output, re.I)
    return m.group(1).strip() if m else ""


# ------------------------------------------------------------------
# naabu wrapper — NEW tool integration
# ------------------------------------------------------------------

def run_naabu(target: str,
              ports: str = "top-100",
              rate_limit: int = 1000,
              timeout: int = 120) -> list[dict]:
    """Run naabu port scanner and return open port list.

    NEW TOOL — not in current 0xHunter.
    Install: go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest

    Returns list of dicts:
        [{"ip": "1.2.3.4", "port": 443, "protocol": "tcp"}, ...]
    """
    session = TmuxSession(f"naabu-{_safe_name(target)}")

    try:
        cmd = (
            f"naabu -host {target} "
            f"-p {ports} "
            f"-rate {rate_limit} "
            f"-json "
            f"-silent "
            f"-exclude-ports 22"  # skip SSH by default
        )

        log.info("Running naabu port scan on %s", target)

        ports_found = session.execute_and_parse_jsonl(
            cmd, timeout=timeout, required_key="port"
        )

        log.info("Naabu found %d open ports on %s", len(ports_found), target)
        return ports_found

    finally:
        session.teardown()


# ------------------------------------------------------------------
# CVEMap wrapper — NEW tool integration
# ------------------------------------------------------------------

def run_cvemap(product: str,
               version: str = "",
               timeout: int = 60) -> list[dict]:
    """Look up CVEs for a product using cvemap.

    NEW TOOL — not in current 0xHunter.
    Install: go install github.com/projectdiscovery/cvemap/cmd/cvemap@latest

    Args:
        product: Product name (e.g., "nginx", "apache")
        version: Optional version string (e.g., "1.18.0")

    Returns:
        List of CVE objects with id, cvss, epss, severity, description
    """
    session = TmuxSession("cvemap")

    try:
        cmd = f"cvemap -product {product} -json -silent"
        if version:
            cmd += f" -version {version}"

        log.info("Running cvemap lookup for %s %s", product, version)

        cves = session.execute_and_parse_jsonl(
            cmd, timeout=timeout, required_key="cve_id"
        )

        # Filter to exploitable or high-severity only
        high_value = [
            c for c in cves
            if c.get("cvss_score", 0) >= 7.0
            or c.get("is_kev", False)
            or c.get("epss_score", 0) > 0.3
        ]

        log.info(
            "cvemap found %d CVEs for %s (%d high-value)",
            len(cves), product, len(high_value)
        )
        return high_value

    finally:
        session.teardown()


# ------------------------------------------------------------------
# Scope-checking wrapper (inject before any tool call)
# ------------------------------------------------------------------

class ScopeGuard:
    """Injects a scope check before every tool execution.

    Ported from Decepticon's RoE enforcement pattern:
    scope check fires before EVERY tool call, not just at session start.

    WIRE-IN:
        guard = ScopeGuard(in_scope=["*.example.com", "api.example.com"],
                           out_of_scope=["admin.example.com"])

        # Before any tool call:
        guard.check("https://api.example.com/endpoint")  # passes
        guard.check("https://admin.example.com/secret")  # raises PermissionError
    """

    def __init__(self, in_scope: list[str], out_of_scope: list[str]):
        self.in_scope = [s.lower() for s in in_scope]
        self.out_of_scope = [s.lower() for s in out_of_scope]

    def check(self, target: str) -> bool:
        """Verify target is in scope before executing any tool.

        Raises PermissionError if out of scope — never proceeds silently.
        """
        target_lower = target.lower()
        # Strip protocol for domain matching
        domain = target_lower.split("://", 1)[-1].split("/")[0].split(":")[0]

        # Hard block out-of-scope first
        for oos in self.out_of_scope:
            oos_domain = oos.lstrip("*.")
            if domain == oos_domain or domain.endswith("." + oos_domain):
                raise PermissionError(
                    f"RoE violation: {target} is out of scope (matched '{oos}')"
                )

        # Must match at least one in-scope entry
        for scope in self.in_scope:
            scope_domain = scope.lstrip("*.")
            if domain == scope_domain or domain.endswith("." + scope_domain):
                return True

        raise PermissionError(
            f"RoE violation: {target} is not in scope. "
            f"In-scope: {self.in_scope}"
        )


# ------------------------------------------------------------------
# Utilities
# ------------------------------------------------------------------

def _safe_name(target: str) -> str:
    """Make a target string safe to use as a tmux session name."""
    # tmux session names can't contain dots or colons
    name = re.sub(r"[^\w-]", "-", target.split("://")[-1])
    return name[:30]
