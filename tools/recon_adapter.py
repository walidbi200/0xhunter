#!/usr/bin/env python3
"""
recon_adapter.py — Normalizes recon output regardless of format.

recon_engine.sh writes:  recon/{target}/live/httpx_full.txt
recon-agent expects:     recon/{target}/live-hosts.txt

This adapter reads either format and returns canonical Path objects.
Import this instead of hardcoding paths in brain.py or agent.py.
"""
from pathlib import Path


def resolve_recon_files(recon_dir: str) -> dict:
    """
    Returns dict of canonical file paths for a recon directory.
    Works with both nested (recon_engine.sh) and flat (legacy) formats.
    Returns None for files that don't exist in either location.
    """
    d = Path(recon_dir)

    def first_existing(*candidates):
        for c in candidates:
            p = d / c
            if p.exists() and p.stat().st_size > 0:
                return p
        return None

    return {
        "subdomains":    first_existing("all.txt", "subdomains.txt", "resolved.txt"),
        "live_hosts":    first_existing("live/httpx_full.txt", "httpx_full.txt", "live-hosts.txt"),
        "urls":          first_existing("urls/with_params.txt", "urls.txt", "params/with_params.txt"),
        "urls_all":      first_existing("urls/all.txt", "katana.txt"),
        "tech":          first_existing("tech_priority.txt", "tech.txt"),
        "ports":         first_existing("ports/naabu.txt", "nmap_scan.txt"),
        "js_files":      first_existing("js/files.txt", "js_files.txt"),
        "secrets":       first_existing("secrets/trufflehog.txt", "secrets.txt"),
    }


def get_live_hosts(recon_dir: str) -> list[str]:
    """Return list of live host URLs from recon output."""
    files = resolve_recon_files(recon_dir)
    path = files.get("live_hosts")
    if not path:
        return []
    return [l.strip() for l in path.read_text().splitlines() if l.strip()]


def get_subdomains(recon_dir: str) -> list[str]:
    """Return list of discovered subdomains."""
    files = resolve_recon_files(recon_dir)
    path = files.get("subdomains")
    if not path:
        return []
    return [l.strip() for l in path.read_text().splitlines() if l.strip()]


# --- Normalized finding model (appended — do not modify code above) ---
try:
    # Package import path used by agent.py and tests.
    from tools.recon_adapter_upgrade import (
        NormalizedFinding,
        load_normalized_findings,
        enrich_cve,
    )
except ImportError:
    # Script-mode fallback: `python3 tools/recon_adapter.py`
    from recon_adapter_upgrade import (
        NormalizedFinding,
        load_normalized_findings,
        enrich_cve,
    )


def get_normalized_findings(target_dir: str) -> list:
    """Return enriched normalized findings for a recon target directory."""
    return load_normalized_findings(target_dir, enrich=True)
