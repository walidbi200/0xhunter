#!/usr/bin/env python3
"""Verify all tools declared in agent.py are real implementations in hunt.py."""

import inspect
import sys

sys.path.insert(0, ".")

from agent import _h


h = _h()

ALL_HUNT_TOOLS = [
    "run_recon",
    "run_vuln_scan",
    "run_js_analysis",
    "run_secret_hunt",
    "run_param_discovery",
    "run_post_param_discovery",
    "run_api_fuzz",
    "run_cors_check",
    "run_cms_exploit",
    "run_rce_scan",
    "run_sqlmap_targeted",
    "run_jwt_audit",
]


results = {}
for name in ALL_HUNT_TOOLS:
    fn = getattr(h, name, None)
    if fn is None:
        results[name] = "MISSING"
        continue
    src = inspect.getsource(fn)
    if "STUB_NOT_IMPLEMENTED" in src or (len(src) < 200 and "return False" in src):
        results[name] = f"STUB ({len(src)} chars)"
    else:
        results[name] = f"REAL ({len(src)} chars)"


all_real = all("REAL" in value for value in results.values())
for name, status in results.items():
    icon = "✅" if "REAL" in status else "❌"
    print(f"{icon} {name}: {status}")

print()
print("ALL TOOLS REAL" if all_real else "SOME TOOLS NEED FIXING")
sys.exit(0 if all_real else 1)
