"""
Technology pivot dispatcher.
When quick_wins identifies a technology, this module
automatically selects and runs the appropriate exploit module.

Add new tech → module mappings here as new modules are built.
"""

import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# Map technology signals (from quick_wins evidence strings) to
# exploit module class and method
TECH_PIVOT_MAP = {
    # IPS4 / Invision Power Suite
    "invision": ("tools.ips4_hunter", "IPS4Hunter", "run_full_scan"),
    "ips4": ("tools.ips4_hunter", "IPS4Hunter", "run_full_scan"),
    "applications/core/interface": ("tools.ips4_hunter", "IPS4Hunter", "run_full_scan"),

    # WordPress — uses existing nuclei templates
    "wp-content": ("nuclei_wp", None, None),  # handled by nuclei
    "wp-login": ("nuclei_wp", None, None),
    "wordpress": ("nuclei_wp", None, None),

    # Placeholder for future modules
    # "drupal": ("tools.drupal_hunter", "DrupalHunter", "run_full_scan"),
    # "jira": ("tools.jira_hunter", "JiraHunter", "run_full_scan"),
    # "confluence": ("tools.confluence_hunter", "ConfluenceHunter", "run_full_scan"),
    # "grafana": ("tools.grafana_hunter", "GrafanaHunter", "run_full_scan"),
    # "jenkins": ("tools.jenkins_hunter", "JenkinsHunter", "run_full_scan"),
}


def get_pivot_for_finding(finding_text: str) -> dict | None:
    """
    Given a finding text (from quick_wins or recon),
    return the appropriate exploit module to run next.

    Returns:
        {
            "module": "tools.ips4_hunter",
            "class": "IPS4Hunter",
            "method": "run_full_scan",
            "tech": "ips4",
        }
        or None if no pivot available
    """
    text_lower = finding_text.lower()
    for signal, (module, cls, method) in TECH_PIVOT_MAP.items():
        if signal.lower() in text_lower:
            return {
                "module": module,
                "class": cls,
                "method": method,
                "tech": signal,
            }
    return None


def run_pivot(target: str, finding_text: str,
              session_headers: dict = None) -> str:
    """
    Automatically pivot from a technology fingerprint to
    targeted exploitation.

    Args:
        target: The target URL/domain
        finding_text: The finding text from quick_wins
        session_headers: Optional session cookies/headers

    Returns:
        Formatted exploit scan results or message if no pivot available
    """
    pivot = get_pivot_for_finding(finding_text)

    if not pivot:
        return (
            f"No specific exploit module for detected technology. "
            f"Run run_vuln_scan with technology-specific templates."
        )

    if pivot["module"] == "nuclei_wp":
        return (
            "WordPress detected. "
            "Call: run_vuln_scan with templates='wordpress' "
            "AND run_quick_wins_scan with check_types=['default_creds', 'sensitive_files']"
        )

    try:
        import importlib
        mod = importlib.import_module(pivot["module"])
        cls = getattr(mod, pivot["class"])
        instance = cls(target, session_headers or {})
        method = getattr(instance, pivot["method"])
        return method()
    except Exception as e:
        return f"Pivot to {pivot['module']} failed: {e}"
