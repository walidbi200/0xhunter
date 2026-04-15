"""TMux-based persistent tool execution for 0xHunter.

Replaces every subprocess.run() call in tools/*.py.

WHY THIS EXISTS:
  subprocess.run() is one-shot and synchronous — it breaks on any tool
  that presents interactive prompts (sqlmap [Y/n], nuclei confirm, etc.).
  It also mixes stdout startup banners with actual findings, which is the
  root cause of the nuclei startup-line miscount bug.

HOW IT FIXES THE NUCLEI BUG:
  Decepticon's docker_sandbox.py uses PS1 marker injection to define
  exact output boundaries. This port adopts the same approach:
    - A custom PROMPT_COMMAND injects [0xH:$?:$PWD] as the shell PS1
    - Output is captured between the PREVIOUS PS1 marker and the NEW one
    - Startup banners print before the command is echoed, so they are
      outside the capture window by definition
  No special nuclei-specific filtering needed.

PORTED FROM:
  Decepticon docker_sandbox.py TmuxSessionManager (lines 76-318, 492-550)
  Adapted: Docker exec layer removed — runs natively in WSL tmux.
  Added: JSON-line extraction helper for nuclei/naabu output.
"""

import json
import logging
import re
import subprocess
import time

log = logging.getLogger("0xhunter.tmux")

# PS1 pattern injected into the shell: [0xH:<exit_code>:<cwd>]
PS1_PATTERN = re.compile(r"\[0xH:(\d+):(.+?)\]")

POLL_INTERVAL = 0.5        # seconds between pane captures
STALL_SECONDS = 15.0       # seconds without output change = interactive wait
MAX_OUTPUT_CHARS = 30_000  # truncate at this many chars (head+tail preserved)
SIZE_WATCHDOG = 5_000_000  # kill command if pane exceeds this

ANSI_ESCAPE = re.compile(
    r"\x1b\[[0-9;]*[a-zA-Z]"
    r"|\x1b\][^\x07]*\x07"
    r"|\x1b[()][AB012]"
)

# Track which sessions have had PS1 injected
_initialized: set[str] = set()


class TmuxSession:
    """Manages one named tmux session for persistent tool execution.

    Usage:
        sess = TmuxSession("nuclei-target")
        result = sess.execute("nuclei -u https://example.com -jsonl -silent")
        print(result["status"])   # "complete" | "interactive" | "timeout"
        print(result["output"])   # cleaned tool output, no startup banners
        sess.teardown()

    For interactive tools (sqlmap):
        result = sess.execute("sqlmap -u 'https://example.com/page?id=1' --batch")
        while result["status"] == "interactive":
            result = sess.execute("Y", is_input=True)
    """

    def __init__(self, session_name: str = "main"):
        self.session = session_name

    # ------------------------------------------------------------------
    # Internal tmux plumbing
    # ------------------------------------------------------------------

    def _tmux(self, args: list[str], timeout: int = 10) -> str:
        result = subprocess.run(
            ["tmux"] + args,
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
        if result.returncode != 0:
            msg = result.stderr or result.stdout
            if "no server running" in msg or "server exited" in msg:
                log.warning("tmux server died — clearing session cache")
                _initialized.clear()
            raise RuntimeError(msg.strip())
        return result.stdout

    def _send(self, text: str, enter: bool = True):
        """Send literal keystrokes to the pane."""
        self._tmux(["send-keys", "-t", self.session, "-l", text])
        if enter:
            self._tmux(["send-keys", "-t", self.session, "Enter"])

    def _capture(self) -> str:
        """Capture the full pane content including scrollback."""
        return self._tmux([
            "capture-pane", "-J", "-p", "-S", "-", "-E", "-", "-t", self.session
        ])

    def _clear(self):
        """Clear screen and scrollback to establish a clean baseline."""
        self._tmux(["send-keys", "-t", self.session, "C-l"])
        time.sleep(0.1)
        self._tmux(["clear-history", "-t", self.session])

    # ------------------------------------------------------------------
    # Session lifecycle
    # ------------------------------------------------------------------

    def initialize(self):
        """Create the session if needed and inject the PS1 marker.

        The PS1 injection is the key mechanism that fixes the nuclei bug.
        Once PS1 is set, every command completion produces a new marker,
        and we extract only the text between markers — startup banners
        from previous commands are excluded.
        """
        global _initialized
        if self.session in _initialized:
            return

        # Check if session already exists
        try:
            self._tmux(["has-session", "-t", self.session], timeout=5)
        except RuntimeError:
            # Create it
            try:
                self._tmux(["new-session", "-d", "-s", self.session])
            except RuntimeError as e:
                if "duplicate session" not in str(e):
                    raise
            time.sleep(0.3)

        # Inject PS1 marker — this is what makes output extraction reliable
        ps1_cmd = (
            "export PROMPT_COMMAND='export PS1=\"[0xH:$?:$PWD] \"'; "
            "export PS2=''; clear"
        )
        self._send(ps1_cmd)
        time.sleep(0.5)
        self._clear()
        time.sleep(0.2)

        _initialized.add(self.session)
        log.debug("Session '%s' initialized with PS1 marker", self.session)

    def teardown(self):
        """Kill the session cleanly."""
        try:
            self._tmux(["kill-session", "-t", self.session])
        except RuntimeError:
            pass
        _initialized.discard(self.session)

    # ------------------------------------------------------------------
    # Command execution
    # ------------------------------------------------------------------

    def execute(self, command: str, timeout: int = 120,
                is_input: bool = False) -> dict:
        """Execute a command and wait for completion.

        Returns:
            {
                "status": "complete" | "interactive" | "timeout" |
                          "size_limit" | "error",
                "output": str,          # cleaned output, no ANSI, no banners
                "exit_code": int,       # only when status == "complete"
                "cwd": str,             # only when status == "complete"
            }

        When status == "interactive", the tool is waiting for input.
        Call execute(response, is_input=True) to continue.
        """
        if not is_input:
            try:
                self.initialize()
            except RuntimeError as e:
                return {"status": "error", "output": str(e), "exit_code": -1}

        # Capture baseline before sending command
        try:
            baseline = self._capture()
        except RuntimeError as e:
            if "no server running" in str(e) or "session not found" in str(e):
                _initialized.discard(self.session)
                try:
                    self.initialize()
                    baseline = self._capture()
                except RuntimeError as e2:
                    return {"status": "error", "output": f"Session recovery failed: {e2}", "exit_code": -1}
            else:
                return {"status": "error", "output": str(e), "exit_code": -1}

        initial_ps1_count = len(PS1_PATTERN.findall(baseline))

        # Send the command
        if command:
            if is_input and command in ("C-c", "C-z", "C-d"):
                self._tmux(["send-keys", "-t", self.session, command])
            else:
                self._send(command, enter=True)

        start = time.time()
        prev_screen = baseline
        last_change = start

        while time.time() - start < timeout:
            time.sleep(POLL_INTERVAL)

            try:
                screen = self._capture()
            except RuntimeError as e:
                if "no server running" in str(e):
                    _initialized.discard(self.session)
                    return {"status": "error",
                            "output": f"Session destroyed mid-command: {e}",
                            "exit_code": -1}
                continue

            current_ps1_count = len(PS1_PATTERN.findall(screen))

            # New PS1 marker appeared — command is done
            if current_ps1_count > initial_ps1_count:
                output, exit_code, cwd = _extract_output(
                    screen, command, initial_ps1_count
                )
                self._clear()
                return {
                    "status": "complete",
                    "output": _strip_ansi(_truncate(output)).strip(),
                    "exit_code": exit_code,
                    "cwd": cwd,
                }

            # Size watchdog — kill runaway output
            if len(screen) > SIZE_WATCHDOG:
                try:
                    self._tmux(["send-keys", "-t", self.session, "C-c"])
                except RuntimeError:
                    pass
                return {
                    "status": "size_limit",
                    "output": _truncate(_extract_interactive(screen, baseline)).strip(),
                    "exit_code": -1,
                }

            # Stall detection — screen stopped changing but no PS1 appeared
            # This means the tool is waiting for input (sqlmap [Y/n], etc.)
            if screen != prev_screen:
                last_change = time.time()
                prev_screen = screen
            elif screen != baseline and time.time() - last_change >= STALL_SECONDS:
                return {
                    "status": "interactive",
                    "output": _strip_ansi(
                        _truncate(_extract_interactive(screen, baseline))
                    ).strip(),
                    "exit_code": -1,
                }

        # Timeout
        try:
            final = self._capture()
        except RuntimeError:
            final = ""
        return {
            "status": "timeout",
            "output": "\n".join(final.strip().split("\n")[-20:]),
            "exit_code": -1,
        }

    def execute_and_parse_jsonl(self, command: str, timeout: int = 300,
                                 required_key: str = "template-id") -> list[dict]:
        """Run a command and extract only valid JSON lines from output.

        Useful for nuclei (-jsonl), naabu (-json), etc.
        Non-JSON lines (startup banners, warnings) are silently discarded.

        Args:
            command: The command to run
            timeout: Seconds to wait
            required_key: Only accept JSON objects that contain this key.
                          Use "template-id" for nuclei, "port" for naabu.

        Returns:
            List of parsed JSON objects (findings/results only)
        """
        result = self.execute(command, timeout=timeout)

        findings = []
        if result["status"] in ("complete", "size_limit"):
            for line in result["output"].split("\n"):
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    if not required_key or required_key in obj:
                        findings.append(obj)
                except json.JSONDecodeError:
                    pass  # Skip banners, warnings, status lines

        elif result["status"] == "interactive":
            # Tool waiting for input — send C-c and return empty
            log.warning(
                "Tool went interactive unexpectedly. Output: %s",
                result["output"][:200]
            )
            self.execute("C-c", is_input=True)

        return findings


# ------------------------------------------------------------------
# Output extraction helpers (ported from Decepticon docker_sandbox.py)
# ------------------------------------------------------------------

def _extract_output(screen: str, command: str,
                    initial_count: int) -> tuple[str, int, str]:
    """Extract command output between PS1 markers.

    This is why the nuclei startup miscount is fixed:
    Only text BETWEEN the last two PS1 markers is captured.
    Startup banners appear before the command is sent, so they
    are in an earlier PS1 region and excluded.
    """
    matches = list(PS1_PATTERN.finditer(screen))
    if not matches:
        return screen, -1, ""

    last = matches[-1]
    exit_code = int(last.group(1))
    cwd = last.group(2)

    if len(matches) >= 2:
        raw = screen[matches[-2].end():last.start()]
    else:
        raw = screen[:last.start()]

    lines = raw.strip().split("\n")
    # Strip the echoed command line (first line usually echoes the command)
    if lines and command and lines[0].strip().endswith(command.strip()[-40:]):
        lines = lines[1:]

    return "\n".join(lines).strip(), exit_code, cwd


def _extract_interactive(screen: str, baseline: str) -> str:
    """Extract new content from an interactive program's output."""
    matches = list(PS1_PATTERN.finditer(baseline))
    if matches:
        new_content = screen[matches[-1].end():].strip()
        return new_content if new_content else screen.strip()

    baseline_lines = set(baseline.strip().split("\n"))
    return "\n".join(
        ln for ln in screen.strip().split("\n")
        if ln not in baseline_lines
    ) or screen.strip()


def _truncate(text: str) -> str:
    """Truncate long output preserving head and tail."""
    if len(text) <= MAX_OUTPUT_CHARS:
        return text
    head = int(MAX_OUTPUT_CHARS * 0.6)
    tail = MAX_OUTPUT_CHARS - head
    mid = text[head:-tail]
    return (
        f"{text[:head]}\n\n"
        f"[... {mid.count(chr(10))} lines / {len(mid)} chars truncated ...]\n\n"
        f"{text[-tail:]}"
    )


def _strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences from terminal output."""
    return ANSI_ESCAPE.sub("", text)
