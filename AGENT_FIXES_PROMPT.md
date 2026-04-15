# Agent Fix Prompt
# Paste this entire prompt into your Claude Code session to apply all fixes.
# Run from your repo root: ~/bug-hunting/claude-bug-bounty/

---

You are working on the claude-bug-bounty agent codebase located in the current directory.
Apply the following fixes IN ORDER. For each fix, show me the exact lines you changed.

---

## FIX 1 — BASE_DIR path resolution bug in tools/hunt.py (BLOCKING)

In `tools/hunt.py`, find the line:
```python
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
```

Change it to:
```python
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
```

Then verify that TOOLS_DIR, RECON_DIR, and FINDINGS_DIR still resolve correctly
relative to the repo root. Print what each path resolves to after the fix.

This is a blocking bug — all recon and findings output is going to the wrong
directory without this fix.

---

## FIX 2 — Credential security: add .env file with session cookie support

1. Check if `.env` exists in the repo root. If not, create it with this template:

```
# OpenRouter
OPENROUTER_API_KEY=

# Telegram (run: python3 telegram_notify.py --setup)
TELEGRAM_BOT_TOKEN=
TELEGRAM_CHAT_ID=
TELEGRAM_MIN_SEVERITY=HIGH

# Target session cookies — fill before authenticated hunt
# Never pass cookies on the CLI — use this file only
EURID_SESSION_COOKIE=
VIENNA_SESSION_COOKIE=

# LLM provider override (openrouter | ollama | claude | openai)
# BRAIN_PROVIDER=openrouter
```

2. Check if `.env` is in `.gitignore`. If not, add it:
```
echo ".env" >> .gitignore
echo "hunt-memory/" >> .gitignore
echo "targets/" >> .gitignore
echo "findings/" >> .gitignore
echo "recon/" >> .gitignore
```

3. In `agent.py`, find the `--cookie` argument handling. Add a fallback that
reads from the environment if no CLI cookie is provided:

Find this (around line 1821):
```python
result = run_agent_hunt(
    args.target,
    ...
    cookies=args.cookie,
```

Change to:
```python
# Read cookie from env if not passed on CLI (more secure)
cookie = args.cookie or os.environ.get("TARGET_SESSION_COOKIE", "")
result = run_agent_hunt(
    args.target,
    ...
    cookies=cookie,
```

---

## FIX 3 — Add recon format adapter (prevents silent data loss)

Create a new file `tools/recon_adapter.py` with this content:

```python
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
```

Then in `brain.py`, find the `analyze_recon` method where it reads recon files
directly. Replace hardcoded path lookups with imports from `recon_adapter`:

Add at the top of brain.py imports:
```python
try:
    from tools.recon_adapter import resolve_recon_files, get_live_hosts, get_subdomains
    _ADAPTER_OK = True
except ImportError:
    _ADAPTER_OK = False
```

---

## FIX 4 — LangGraph provider mismatch warning

In `agent.py`, find the LangGraph execution block (around line 1697):
```python
if use_langgraph and _LANGGRAPH_OK:
```

Add an OpenRouter guard immediately inside it:
```python
if use_langgraph and _LANGGRAPH_OK:
    # LangGraph requires Ollama — warn if only OpenRouter is configured
    if not _OLLAMA_OK and os.environ.get("OPENROUTER_API_KEY"):
        print(
            f"{YELLOW}[Agent] Warning: LangGraph backend requires Ollama, "
            f"but only OpenRouter is configured. "
            f"Falling back to built-in ReAct loop with OpenRouter.{NC}",
            flush=True
        )
        use_langgraph = False
```

---

## FIX 5 — EURid rate limit cap in config

Check if `config.json` exists. If it does, update `ffuf_threads` to 2 for
safe rate-limited targets. If only `config.example.json` exists, create
`config.json` from it with these values:

```json
{
  "chaos_api_key": "",
  "h1_api_token": "",
  "output_dir": "./findings",
  "recon_dir": "./recon",
  "reports_dir": "./reports",
  "nuclei_severity": ["critical", "high"],
  "katana_depth": 2,
  "ffuf_threads": 2,
  "interactsh_server": "oast.pro",
  "rate_limit_per_sec": 5,
  "notes": "ffuf_threads=2 and rate_limit=5 for EURid compliance. Increase for other targets."
}
```

In `tools/hunt.py`, find where ffuf is called and add `-rate {config.rate_limit_per_sec}`
to the ffuf command. Do the same for nuclei calls: add `-rate-limit 5`.

---

## FIX 6 — Telegram integration

Copy `telegram_notify.py` to the repo root (it's already written — see the
separate file). Then apply these 4 edits to `agent.py`:

**Edit A** — Add import block after the memory imports (~line 60):
```python
try:
    from telegram_notify import (
        notify_finding, notify_session_start,
        notify_session_end, notify_agent_blocked,
    )
    _TELEGRAM_OK = True
except ImportError:
    _TELEGRAM_OK = False
    def notify_finding(*a, **kw): pass
    def notify_session_start(*a, **kw): pass
    def notify_session_end(*a, **kw): pass
    def notify_agent_blocked(*a, **kw): pass
```

**Edit B** — In `_classify_obs()`, after `self.memory.add_finding(...)`:
```python
summary = ln.strip()[:300]
self.memory.add_finding(tool, sev, summary)
if _TELEGRAM_OK:
    notify_finding(
        target=self.domain,
        tool=tool,
        severity=sev,
        summary=summary,
        session_id=getattr(self.memory, "session_id", ""),
    )
```

**Edit C** — In `run_agent_hunt()`, after the session_id/recon_dir print:
```python
if _TELEGRAM_OK:
    notify_session_start(domain, session_id, time_budget_hours)
```

**Edit D** — In `run_agent_hunt()`, after `result = agent.run()`:
```python
if _TELEGRAM_OK:
    notify_session_end(
        target=domain,
        session_id=session_id,
        steps=result.get("steps", 0),
        findings=result.get("findings", 0),
        verdict=result.get("verdict", ""),
    )
```

---

## VERIFY ALL FIXES

After applying all fixes, run this verification:

```bash
# Fix 1: BASE_DIR
python3 -c "
import os, sys
sys.path.insert(0, 'tools')
import hunt
print('BASE_DIR:', hunt.BASE_DIR)
print('RECON_DIR:', hunt.RECON_DIR)
print('FINDINGS_DIR:', hunt.FINDINGS_DIR)
"

# Fix 3: Adapter
python3 -c "from tools.recon_adapter import resolve_recon_files; print('Adapter OK')"

# Fix 6: Telegram test
python3 telegram_notify.py --test

# Full import check
python3 -c "import agent; print('agent.py imports OK')"
python3 -c "import brain; print('brain.py imports OK')"
```

All checks should pass without errors. Report what each prints.
