"""Finding normalization engine for 0xHunter.

DROP-IN EXTENSION for tools/recon_adapter.py.
The existing path-resolution helpers (resolve_recon_files, get_live_hosts,
get_subdomains) are UNCHANGED. This file adds the canonical Finding model
and per-tool parsers below them.

WHY THIS EXISTS:
  The current recon_adapter.py is only a path shim — it returns raw file
  paths and raw text lines. brain.py and report_generator.py each do their
  own ad-hoc parsing, producing inconsistent severity names, no dedup, and
  no CVE enrichment. This layer sits between tool output and everything
  downstream, producing one consistent NormalizedFinding per result.

PORTED FROM:
  XPFarm finding.go (canonical schema)
  XPFarm pipeline.go (normalization flow)
  XPFarm dedupe.go (SHA-256 fingerprint)
  XPFarm enrichers/ (CVSS/EPSS/KEV)

USAGE:
  from tools.recon_adapter_upgrade import load_normalized_findings, NormalizedFinding

  findings = load_normalized_findings(target_dir="recon/example.com")
  for f in findings:
      print(f.severity, f.title, f.epss, f.kev)
"""

import hashlib
import json
import logging
import os
import re
import time
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterator

log = logging.getLogger("0xhunter.normalization")


# ------------------------------------------------------------------
# Canonical Finding Model
# (XPFarm finding.go — unified schema for all tool output)
# ------------------------------------------------------------------

@dataclass(slots=True)
class NormalizedFinding:
    """One normalized finding from any tool.

    All downstream consumers (brain.py, report_generator.py,
    pattern_db.py) should work from this model, not raw text.
    """
    source: str         # "nuclei" | "sqlmap" | "naabu" | "httpx"
    kind: str           # "vuln" | "port" | "exposure" | "info"
    target: str         # base target (domain or IP)
    location: str       # specific URL or endpoint where found
    title: str          # human-readable finding title
    severity: str       # "critical" | "high" | "medium" | "low" | "info"
    evidence: str       # key evidence string (URL, parameter, response snippet)
    raw_text: str       # original line/blob from the tool
    cve_id: str = ""
    cwe_id: str = ""
    cvss: float | None = None
    epss: float | None = None    # 0.0-1.0 exploitation probability
    kev: bool = False            # in CISA Known Exploited Vulnerabilities
    tags: tuple[str, ...] = field(default_factory=tuple)
    fingerprint: str = ""        # SHA-256 dedup key

    def to_dict(self) -> dict:
        return asdict(self)

    @property
    def is_high_priority(self) -> bool:
        """True if this finding deserves immediate attention."""
        return (
            self.kev
            or (self.epss is not None and self.epss > 0.5)
            or self.severity in ("critical", "high")
        )


# ------------------------------------------------------------------
# Severity normalization
# ------------------------------------------------------------------

_SEVERITY_MAP = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "med": "medium",
    "low": "low",
    "info": "info",
    "informational": "info",
    "unknown": "info",
    "": "info",
}


def normalize_severity(raw: str) -> str:
    return _SEVERITY_MAP.get((raw or "").strip().lower(), "info")


# ------------------------------------------------------------------
# SHA-256 fingerprinting (XPFarm dedupe.go)
# ------------------------------------------------------------------

def fingerprint_finding(f: NormalizedFinding) -> str:
    """Deterministic fingerprint for deduplication.

    Same tool + same vuln + same location = same fingerprint,
    even across different scan sessions. INSERT OR IGNORE on this key.
    """
    basis = "|".join([
        f.source.lower(),
        f.kind.lower(),
        f.target.lower(),
        f.location.lower(),
        f.title.lower(),
        f.cve_id.lower(),
        f.evidence[:200].strip().lower(),
    ])
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()


# ------------------------------------------------------------------
# Tool-specific parsers
# ------------------------------------------------------------------

# Nuclei text-mode line pattern:
# [template-id] [protocol] [severity] https://target.com [tag1,tag2]
_NUCLEI_TEXT_RE = re.compile(
    r"^\[(?P<template>[^\]]+)\]\s+"
    r"\[(?P<protocol>[^\]]+)\]\s+"
    r"\[(?P<severity>[^\]]+)\]\s+"
    r"(?P<target>\S+)"
    r"(?:\s+\[(?P<extra>[^\]]*)\])?$"
)


def parse_nuclei_line(line: str) -> NormalizedFinding | None:
    """Parse one line from nuclei text or JSONL output.

    Handles both:
      - Text mode: [template] [protocol] [severity] url [tags]
      - JSONL mode: {"template-id": ..., "info": {...}, "matched-at": ...}

    Returns None for banner/warning lines ([INF], [WRN], [DBG], [ERR]).
    """
    raw = line.strip()
    if not raw:
        return None

    # Skip banner lines
    if raw.startswith(("[WRN]", "[INF]", "[DBG]", "[ERR]", "[FTL]")):
        return None

    # Try JSONL first
    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
            if "template-id" not in obj:
                return None
            return _nuclei_from_json(obj)
        except json.JSONDecodeError:
            pass

    # Try text format
    m = _NUCLEI_TEXT_RE.match(raw)
    if not m:
        return None

    template_id = m.group("template").strip()
    severity = normalize_severity(m.group("severity"))
    target_url = m.group("target").strip()
    extra = (m.group("extra") or "").strip()

    cve_id = template_id if re.match(r"CVE-\d{4}-\d+", template_id, re.I) else ""
    title = template_id.replace("-", " ").title()

    f = NormalizedFinding(
        source="nuclei",
        kind="vuln",
        target=_extract_domain(target_url),
        location=target_url,
        title=title,
        severity=severity,
        evidence=extra or target_url,
        raw_text=raw,
        cve_id=cve_id,
        tags=(template_id, m.group("protocol").strip()),
    )
    f.fingerprint = fingerprint_finding(f)
    return f


def _nuclei_from_json(obj: dict) -> NormalizedFinding:
    """Parse a nuclei JSONL object into NormalizedFinding."""
    info = obj.get("info", {})
    classification = info.get("classification", {})

    template_id = obj.get("template-id", "")
    severity = normalize_severity(info.get("severity", ""))
    matched_at = obj.get("matched-at", obj.get("host", ""))
    cve_ids = classification.get("cve-id", [])
    cve_id = cve_ids[0] if cve_ids else ""

    f = NormalizedFinding(
        source="nuclei",
        kind="vuln",
        target=_extract_domain(matched_at),
        location=matched_at,
        title=info.get("name", template_id),
        severity=severity,
        evidence=obj.get("extracted-results", matched_at) if isinstance(
            obj.get("extracted-results"), str
        ) else matched_at,
        raw_text=json.dumps(obj),
        cve_id=cve_id,
        cwe_id=classification.get("cwe-id", [""])[0] if classification.get("cwe-id") else "",
        tags=tuple([template_id] + info.get("tags", [])),
    )
    f.fingerprint = fingerprint_finding(f)
    return f


def parse_naabu_line(line: str, target: str = "") -> NormalizedFinding | None:
    """Parse one line from naabu JSON output.

    naabu -json emits: {"ip": "1.2.3.4", "port": 443, "protocol": "tcp"}
    """
    raw = line.strip()
    if not raw or not raw.startswith("{"):
        return None
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError:
        return None

    port = obj.get("port")
    if port is None:
        return None

    ip = obj.get("ip", target)
    proto = obj.get("protocol", "tcp")
    location = f"{ip}:{port}"

    f = NormalizedFinding(
        source="naabu",
        kind="port",
        target=target or ip,
        location=location,
        title=f"Open port {port}/{proto}",
        severity="info",
        evidence=location,
        raw_text=raw,
        tags=(proto,),
    )
    f.fingerprint = fingerprint_finding(f)
    return f


def parse_sqlmap_output(text: str, target: str = "") -> list[NormalizedFinding]:
    """Extract findings from a sqlmap run output blob.

    sqlmap doesn't emit JSON by default — parse key result lines.
    """
    findings = []

    # Look for injection point confirmation
    param_re = re.compile(
        r"Parameter:\s+(?P<param>\S+)\s+\((?P<method>[^)]+)\).*?"
        r"Type:\s+(?P<type>[^\n]+)",
        re.DOTALL
    )
    for m in param_re.finditer(text):
        param = m.group("param")
        inj_type = m.group("type").strip()
        location = target or "unknown"

        f = NormalizedFinding(
            source="sqlmap",
            kind="vuln",
            target=_extract_domain(location),
            location=location,
            title=f"SQL Injection ({inj_type})",
            severity="high",
            evidence=f"Parameter: {param}, Type: {inj_type}",
            raw_text=text[:500],
            cwe_id="CWE-89",
            tags=("sql-injection", inj_type.lower().replace(" ", "-")),
        )
        f.fingerprint = fingerprint_finding(f)
        findings.append(f)

    return findings


# ------------------------------------------------------------------
# CVE enrichment (EPSS + KEV)
# XPFarm enrichers: cvss.go, epss.go, kev.go
# ------------------------------------------------------------------

# Module-level KEV cache — loaded once per process
_kev_cache: set[str] | None = None
_kev_cache_time: float = 0
_KEV_TTL = 86400  # 24 hours


def _get_kev_ids() -> set[str]:
    """Load CISA KEV catalog, cached for 24 hours."""
    global _kev_cache, _kev_cache_time
    now = time.time()
    if _kev_cache is not None and now - _kev_cache_time < _KEV_TTL:
        return _kev_cache

    try:
        url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        with urllib.request.urlopen(url, timeout=10) as r:
            data = json.loads(r.read())
        _kev_cache = {v["cveID"] for v in data.get("vulnerabilities", [])}
        _kev_cache_time = now
        log.debug("KEV catalog loaded: %d entries", len(_kev_cache))
    except Exception as e:
        log.warning("KEV fetch failed: %s", e)
        _kev_cache = _kev_cache or set()

    return _kev_cache


def enrich_cve(finding: NormalizedFinding) -> NormalizedFinding:
    """Enrich a finding with EPSS score and KEV status.

    Free APIs — no key required:
      EPSS: api.first.org
      KEV:  cisa.gov

    Modifies finding in place, returns it for chaining.
    """
    if not finding.cve_id:
        return finding

    # EPSS score
    try:
        url = f"https://api.first.org/data/v1/epss?cve={finding.cve_id}"
        with urllib.request.urlopen(url, timeout=5) as r:
            data = json.loads(r.read())
        entries = data.get("data", [])
        if entries:
            finding.epss = float(entries[0].get("epss", 0))
    except Exception as e:
        log.debug("EPSS fetch failed for %s: %s", finding.cve_id, e)

    # KEV status
    finding.kev = finding.cve_id in _get_kev_ids()

    return finding


# ------------------------------------------------------------------
# File loaders
# ------------------------------------------------------------------

def load_nuclei_findings(path: str | Path) -> list[NormalizedFinding]:
    """Load and parse all nuclei findings from a file."""
    findings = []
    seen: set[str] = set()

    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return findings

    for line in text.splitlines():
        f = parse_nuclei_line(line)
        if f and f.fingerprint not in seen:
            seen.add(f.fingerprint)
            enrich_cve(f)
            findings.append(f)

    return findings


def load_normalized_findings(target_dir: str | Path,
                              enrich: bool = True) -> list[NormalizedFinding]:
    """Load, parse, deduplicate, and optionally enrich all findings
    from a target's recon output directory.

    Scans for:
      - *.txt / *.jsonl files matching nuclei patterns
      - sqlmap.txt / sqlmap_output.txt
      - naabu.json / ports.json

    Args:
        target_dir: Path to the target's recon directory
        enrich: If True, call EPSS/KEV enrichment for CVE findings

    Returns:
        Deduplicated list of NormalizedFinding, sorted by severity
    """
    target_dir = Path(target_dir)
    findings: list[NormalizedFinding] = []
    seen: set[str] = set()

    SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

    def _add(f: NormalizedFinding | None):
        if f and f.fingerprint not in seen:
            seen.add(f.fingerprint)
            if enrich and f.cve_id:
                enrich_cve(f)
            findings.append(f)

    if not target_dir.exists():
        return findings

    for fp in target_dir.rglob("*"):
        if not fp.is_file():
            continue
        name = fp.name.lower()

        # Nuclei output files
        if "nuclei" in name and fp.suffix in (".txt", ".jsonl", ".json", ""):
            for f in load_nuclei_findings(fp):
                _add(f)

        # naabu port scan
        elif "naabu" in name or "ports" in name:
            try:
                for line in fp.read_text(errors="replace").splitlines():
                    _add(parse_naabu_line(line))
            except OSError:
                pass

        # sqlmap output
        elif "sqlmap" in name:
            try:
                text = fp.read_text(errors="replace")
                for f in parse_sqlmap_output(text):
                    _add(f)
            except OSError:
                pass

    findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 4))
    return findings


# ------------------------------------------------------------------
# Utility
# ------------------------------------------------------------------

def _extract_domain(url: str) -> str:
    """Extract the domain/IP from a URL."""
    url = url.strip()
    if "://" in url:
        url = url.split("://", 1)[1]
    return url.split("/")[0].split(":")[0]
