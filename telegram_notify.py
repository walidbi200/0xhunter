#!/usr/bin/env python3
"""
telegram_notify.py — Telegram notification layer for claude-bug-bounty agent.

Drop this file in your repo root (same folder as agent.py and brain.py).

Setup (2 minutes):
  1. Message @BotFather on Telegram → /newbot → copy the token
  2. Message your bot once, then run:
       python3 telegram_notify.py --setup
     It will print your chat_id automatically.
  3. Add to .env:
       TELEGRAM_BOT_TOKEN=123456:ABCdef...
       TELEGRAM_CHAT_ID=987654321

Test it:
  python3 telegram_notify.py --test

How it integrates with agent.py:
  The TelegramNotifier is a drop-in hook — agent.py's _classify_obs()
  already detects CRITICAL/HIGH/MEDIUM findings. This module just needs
  to be called from that point.

  In agent.py, find _classify_obs() and add ONE line:
      self.memory.add_finding(tool, sev, ln.strip()[:300])
      notify_finding(self.domain, tool, sev, ln.strip()[:300])  # ← ADD THIS
  
  That's the entire integration.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.request
import urllib.parse
import urllib.error
from datetime import datetime
from pathlib import Path


# ── Load .env automatically (mirrors brain.py pattern) ────────────────────────
def _load_dotenv() -> None:
    env_path = Path(__file__).resolve().parent / ".env"
    if env_path.exists():
        for line in env_path.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                key, _, value = line.partition("=")
                os.environ.setdefault(key.strip(), value.strip())

_load_dotenv()


# ── Config ─────────────────────────────────────────────────────────────────────
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID   = os.environ.get("TELEGRAM_CHAT_ID", "")
TELEGRAM_API_BASE  = "https://api.telegram.org/bot"

# Severity → emoji mapping
SEV_EMOJI = {
    "CRITICAL": "🚨",
    "HIGH":     "🔴",
    "MEDIUM":   "🟡",
    "LOW":      "🟢",
    "INFO":     "ℹ️",
}

# Only notify at these severities by default (saves noise)
# Override via TELEGRAM_MIN_SEVERITY env var: CRITICAL | HIGH | MEDIUM | LOW
_MIN_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
_MIN_SEV   = os.environ.get("TELEGRAM_MIN_SEVERITY", "HIGH").upper()
NOTIFY_SEVERITIES = set(_MIN_ORDER[:_MIN_ORDER.index(_MIN_SEV) + 1])


# ── Core send function ─────────────────────────────────────────────────────────

def _send_telegram(text: str, token: str = "", chat_id: str = "") -> bool:
    """
    Send a plain text message to Telegram.
    Returns True on success, False on failure (never raises).
    Uses only stdlib urllib — no requests dependency.
    """
    token   = token   or TELEGRAM_BOT_TOKEN
    chat_id = chat_id or TELEGRAM_CHAT_ID

    if not token or not chat_id:
        return False  # silently skip if not configured

    url  = f"{TELEGRAM_API_BASE}{token}/sendMessage"
    data = urllib.parse.urlencode({
        "chat_id":    chat_id,
        "text":       text,
        "parse_mode": "HTML",
    }).encode()

    try:
        req = urllib.request.Request(url, data=data, method="POST")
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status == 200
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")[:200]
        print(f"[Telegram] HTTP {e.code}: {body}", file=sys.stderr)
        return False
    except Exception as e:
        print(f"[Telegram] Send failed: {e}", file=sys.stderr)
        return False


# ── Public API ─────────────────────────────────────────────────────────────────

def notify_finding(
    target: str,
    tool: str,
    severity: str,
    summary: str,
    session_id: str = "",
) -> bool:
    """
    Send a finding notification. Called from agent.py _classify_obs().

    Args:
        target:     Domain being hunted (e.g. eurid.eu)
        tool:       Tool that found it (e.g. run_vuln_scan)
        severity:   CRITICAL | HIGH | MEDIUM | LOW
        summary:    One-line finding description
        session_id: Optional session ID for traceability

    Returns True if message was sent.
    """
    if severity.upper() not in NOTIFY_SEVERITIES:
        return False  # below threshold, skip

    emoji    = SEV_EMOJI.get(severity.upper(), "⚠️")
    ts       = datetime.now().strftime("%H:%M:%S")
    sess_str = f"\n🔑 <b>Session:</b> <code>{session_id}</code>" if session_id else ""

    text = (
        f"{emoji} <b>[{severity}] Bug Bounty Finding</b>\n"
        f"🎯 <b>Target:</b> <code>{target}</code>\n"
        f"🔧 <b>Tool:</b> <code>{tool}</code>\n"
        f"📋 <b>Finding:</b> {_escape_html(summary)}"
        f"{sess_str}\n"
        f"🕐 <b>Time:</b> {ts}"
    )

    ok = _send_telegram(text)
    if ok:
        print(f"[Telegram] ✅ Notified: [{severity}] {summary[:60]}", flush=True)
    return ok


def notify_session_start(target: str, session_id: str, time_budget_hours: float) -> bool:
    """Send a message when a hunt session begins."""
    text = (
        f"🏁 <b>Hunt Started</b>\n"
        f"🎯 <b>Target:</b> <code>{target}</code>\n"
        f"🔑 <b>Session:</b> <code>{session_id}</code>\n"
        f"⏱ <b>Budget:</b> {time_budget_hours}h\n"
        f"🕐 <b>Time:</b> {datetime.now().strftime('%H:%M:%S')}"
    )
    return _send_telegram(text)


def notify_session_end(
    target: str,
    session_id: str,
    steps: int,
    findings: int,
    verdict: str = "",
) -> bool:
    """Send a summary when a hunt session finishes."""
    emoji = "🏆" if findings > 0 else "😴"
    text = (
        f"{emoji} <b>Hunt Complete</b>\n"
        f"🎯 <b>Target:</b> <code>{target}</code>\n"
        f"🔑 <b>Session:</b> <code>{session_id}</code>\n"
        f"📊 <b>Steps:</b> {steps} | <b>Findings:</b> {findings}\n"
    )
    if verdict:
        text += f"📝 <b>Verdict:</b> {_escape_html(verdict[:200])}\n"
    text += f"🕐 <b>Finished:</b> {datetime.now().strftime('%H:%M:%S')}"
    return _send_telegram(text)


def notify_agent_blocked(
    target: str,
    reason: str,
    session_id: str = "",
) -> bool:
    """Alert when the agent is blocked (WAF ban, rate limit, circuit breaker)."""
    sess_str = f" | Session: <code>{session_id}</code>" if session_id else ""
    text = (
        f"⛔ <b>Agent Blocked</b>\n"
        f"🎯 <b>Target:</b> <code>{target}</code>{sess_str}\n"
        f"❌ <b>Reason:</b> {_escape_html(reason)}\n"
        f"🕐 {datetime.now().strftime('%H:%M:%S')}"
    )
    return _send_telegram(text)


def notify_report_ready(
    target: str,
    report_path: str,
    vuln_class: str,
    severity: str,
) -> bool:
    """Alert when a submission-ready report has been written."""
    emoji = SEV_EMOJI.get(severity.upper(), "📄")
    text = (
        f"{emoji} <b>Report Ready to Submit</b>\n"
        f"🎯 <b>Target:</b> <code>{target}</code>\n"
        f"🐛 <b>Vuln:</b> {_escape_html(vuln_class)}\n"
        f"📁 <b>File:</b> <code>{report_path}</code>\n"
        f"🕐 {datetime.now().strftime('%H:%M:%S')}"
    )
    return _send_telegram(text)


# ── HTML escape ────────────────────────────────────────────────────────────────

def _escape_html(text: str) -> str:
    """Escape special HTML characters for Telegram HTML mode."""
    return (
        text
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


# ── Setup helper ───────────────────────────────────────────────────────────────

def _get_chat_id(token: str) -> str:
    """Poll getUpdates to find your chat_id after you've messaged the bot."""
    url = f"{TELEGRAM_API_BASE}{token}/getUpdates"
    try:
        with urllib.request.urlopen(url, timeout=10) as resp:
            data = json.loads(resp.read())
            updates = data.get("result", [])
            if not updates:
                return ""
            return str(updates[-1]["message"]["chat"]["id"])
    except Exception as e:
        print(f"[Telegram] getUpdates failed: {e}", file=sys.stderr)
        return ""


def setup_wizard() -> None:
    """Interactive setup — finds your chat_id and writes .env entries."""
    print("\n=== Telegram Notifier Setup ===\n")

    token = input("Paste your Bot Token (from @BotFather): ").strip()
    if not token:
        print("❌ No token provided.")
        return

    print("\n→ Now send ANY message to your bot on Telegram, then press Enter here...")
    input("   (Press Enter after messaging the bot)")

    chat_id = _get_chat_id(token)
    if not chat_id:
        print("❌ Could not find chat_id. Make sure you sent a message to the bot first.")
        return

    print(f"\n✅ Found your chat_id: {chat_id}")

    # Test send
    test_ok = _send_telegram(
        "✅ <b>Claude Bug Bounty Agent</b> — Telegram notifications are working!",
        token=token,
        chat_id=chat_id,
    )

    if test_ok:
        print("✅ Test message sent successfully!")
    else:
        print("❌ Test message failed. Check the token and try again.")
        return

    # Write to .env
    env_path = Path(__file__).resolve().parent / ".env"
    existing = env_path.read_text() if env_path.exists() else ""

    additions = []
    if "TELEGRAM_BOT_TOKEN" not in existing:
        additions.append(f"TELEGRAM_BOT_TOKEN={token}")
    if "TELEGRAM_CHAT_ID" not in existing:
        additions.append(f"TELEGRAM_CHAT_ID={chat_id}")
    if "TELEGRAM_MIN_SEVERITY" not in existing:
        additions.append("TELEGRAM_MIN_SEVERITY=HIGH")

    if additions:
        with open(env_path, "a") as f:
            f.write("\n# Telegram notifications\n")
            for line in additions:
                f.write(line + "\n")
        print(f"\n✅ Written to {env_path}")
    else:
        print("\n✅ .env already has Telegram config.")

    print("\nDone! You will receive notifications for HIGH and CRITICAL findings.")
    print("To also get MEDIUM findings, set TELEGRAM_MIN_SEVERITY=MEDIUM in .env\n")


# ── CLI ────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Telegram notifier for claude-bug-bounty")
    parser.add_argument("--setup", action="store_true", help="Run interactive setup wizard")
    parser.add_argument("--test",  action="store_true", help="Send a test notification")
    parser.add_argument("--msg",   type=str, default="",  help="Send a custom message")
    args = parser.parse_args()

    if args.setup:
        setup_wizard()

    elif args.test:
        _load_dotenv()
        print(f"Token:   {'SET' if TELEGRAM_BOT_TOKEN else 'NOT SET'}")
        print(f"Chat ID: {'SET' if TELEGRAM_CHAT_ID else 'NOT SET'}")
        ok = notify_finding(
            target="eurid.eu",
            tool="run_vuln_scan",
            severity="HIGH",
            summary="[TEST] Exposed admin panel at https://admin.eurid.eu/manager — default credentials accepted",
            session_id="test_session",
        )
        print(f"Test result: {'✅ Sent' if ok else '❌ Failed — check your .env'}")

    elif args.msg:
        _load_dotenv()
        ok = _send_telegram(args.msg)
        print(f"{'✅ Sent' if ok else '❌ Failed'}")

    else:
        parser.print_help()
