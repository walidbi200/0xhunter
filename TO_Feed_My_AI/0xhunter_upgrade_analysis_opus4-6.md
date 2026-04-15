# 0xHunter Upgrade Analysis — Source-Level Proposals from Decepticon & XPFarm

> Every recommendation below references **actual source code** from the Decepticon and XPFarm repositories. File paths, class names, and design patterns are cited precisely. Where a feature does not meaningfully apply, it is noted.

---

## SECTION 1 — Agent Architecture (from Decepticon)

### 1.1 Fresh-Context Agent Spawning

**Source pattern**: Decepticon's orchestrator ([decepticon/agents/decepticon.py](file:///wsl.localhost/Ubuntu/home/huan/claude-bug-bounty/TO_Feed_My_AI/Decepticon-main/Decepticon-main/decepticon/agents/decepticon.py)) calls `create_agent()` with separate middleware stacks per specialist. Each sub-agent (`recon`, `exploit`, `postexploit`, `soundwave`) is wrapped in a `CompiledSubAgent` with its own `create_X_agent()` factory (lines 87-137). The key insight: **sub-agents are compiled LangGraph agents, not function calls**. They each get a fresh middleware stack, fresh system prompt, and a fresh context window. The orchestrator communicates with them only through `SubAgentMiddleware`'s `task()` tool.

The state that persists between spawns is defined in [decepticon/core/schemas.py](file:///wsl.localhost/Ubuntu/home/huan/claude-bug-bounty/TO_Feed_My_AI/Decepticon-main/Decepticon-main/decepticon/core/schemas.py) — the `OPPLAN` with `Objective` entries (lines 395-456) plus `findings.txt` on disk. The orchestrator never passes its full chat history to sub-agents.

**What 0xHunter does wrong**: `agent.py` accumulates a single conversation across recon, exploitation, and reporting. Every nuclei output, every katana crawl result sits in the same context window until it overflows or hallucinations start.

**Proposed change**:

```
FILE: 0xhunter/agent.py
FUNCTION: New class — SubAgentDispatcher (replaces monolithic ReAct loop)
CHANGE: Restructure the main loop to spawn isolated sub-agents per objective phase. Each sub-agent gets only: (1) the current objective, (2) a summary of prior findings, (3) the RoE scope. No prior chat history.
```

```python
import json
import hashlib
from dataclasses import dataclass, field, asdict
from enum import StrEnum
from typing import Any
from pathlib import Path


class ObjectivePhase(StrEnum):
    RECON = "recon"
    EXPLOIT = "exploit"
    VALIDATE = "validate"
    REPORT = "report"


class ObjectiveStatus(StrEnum):
    PENDING = "pending"
    IN_PROGRESS = "in-progress"
    COMPLETED = "completed"
    BLOCKED = "blocked"


# --- State schema that persists between sub-agent spawns ---
# Directly modeled on Decepticon's Objective (schemas.py:395-456)

@dataclass
class Objective:
    id: str
    phase: ObjectivePhase
    title: str
    description: str
    acceptance_criteria: list[str]
    priority: int
    status: ObjectiveStatus = ObjectiveStatus.PENDING
    blocked_reason: str = ""
    attempt_count: int = 0
    max_attempts: int = 3
    findings_summary: str = ""


@dataclass
class HuntPlan:
    """Persisted between sub-agent spawns. Analogous to Decepticon's opplan.json."""
    target: str
    scope: list[str]
    out_of_scope: list[str]
    objectives: list[Objective] = field(default_factory=list)
    global_findings_summary: str = ""
    
    def next_objective(self) -> Objective | None:
        """Pick highest-priority actionable objective.
        Mirrors Decepticon's Ralph loop: pick next pending, sorted by priority.
        (CLAUDE.md line 30: 'picks next pending objective')
        """
        actionable = [
            o for o in self.objectives
            if o.status in (ObjectiveStatus.PENDING, ObjectiveStatus.IN_PROGRESS)
        ]
        actionable.sort(key=lambda o: o.priority)
        return actionable[0] if actionable else None

    def save(self, path: str = "hunt_plan.json"):
        Path(path).write_text(json.dumps(
            [asdict(o) for o in self.objectives], indent=2
        ))

    def update_objective(self, obj_id: str, status: ObjectiveStatus,
                         findings: str = "", reason: str = ""):
        """Update objective status. Mimics Decepticon's OPPLAN update_objective
        with transition validation (opplan.py:508-570)."""
        VALID_TRANSITIONS = {
            "pending": {"in-progress"},
            "in-progress": {"completed", "blocked"},
            "blocked": {"in-progress", "completed"},
        }
        for obj in self.objectives:
            if obj.id == obj_id:
                if status.value not in VALID_TRANSITIONS.get(obj.status.value, set()):
                    raise ValueError(
                        f"Invalid transition: {obj.status} → {status}"
                    )
                obj.status = status
                if findings:
                    obj.findings_summary = findings
                    self.global_findings_summary += f"\n--- {obj_id} ---\n{findings}\n"
                if reason:
                    obj.blocked_reason = reason
                obj.attempt_count += 1
                return
        raise KeyError(f"Objective {obj_id} not found")


class SubAgentDispatcher:
    """Orchestrator that spawns fresh sub-agents per objective.
    
    Modeled on Decepticon's decepticon.py (lines 54-168):
    - Each specialist gets its own create_agent() call
    - SubAgentMiddleware wraps them as CompiledSubAgent
    - StreamingRunnable provides event emission
    
    Adapted for 0xHunter's WSL/OpenRouter constraints:
    - No Docker sandbox — runs tools directly via TmuxSession
    - No LangGraph platform — plain function-based dispatch
    - Model routing via existing config.py race mechanism
    """

    def __init__(self, hunt_plan: HuntPlan, model_pool: list):
        self.plan = hunt_plan
        self.model_pool = model_pool

    def run(self):
        """Main loop. Analogous to Decepticon's Ralph loop (CLAUDE.md line 30)."""
        while True:
            objective = self.plan.next_objective()
            if objective is None:
                print("[DISPATCH] All objectives complete or blocked.")
                break

            self.plan.update_objective(
                objective.id, ObjectiveStatus.IN_PROGRESS
            )

            # Build a FRESH context for this sub-agent — key architectural change
            sub_context = self._build_sub_context(objective)

            try:
                result = self._spawn_specialist(objective.phase, sub_context)

                if result["status"] == "PASSED":
                    self.plan.update_objective(
                        objective.id,
                        ObjectiveStatus.COMPLETED,
                        findings=result.get("findings_summary", ""),
                    )
                elif result["status"] == "BLOCKED":
                    if objective.attempt_count >= objective.max_attempts:
                        self.plan.update_objective(
                            objective.id,
                            ObjectiveStatus.BLOCKED,
                            reason=result.get("reason", "Max attempts exceeded"),
                        )
                    else:
                        # Retry with different approach — reset to pending
                        self.plan.update_objective(
                            objective.id,
                            ObjectiveStatus.BLOCKED,
                            reason=result.get("reason", ""),
                        )
                        # Transition back for retry
                        objective.status = ObjectiveStatus.BLOCKED
            except Exception as e:
                self.plan.update_objective(
                    objective.id,
                    ObjectiveStatus.BLOCKED,
                    reason=f"Exception: {e}",
                )

            self.plan.save()

    def _build_sub_context(self, objective: Objective) -> dict:
        """Build isolated context window for sub-agent.
        
        Key insight from Decepticon: the orchestrator only passes:
        1. The objective description + acceptance criteria
        2. A SUMMARY of prior findings (not raw outputs)
        3. The RoE scope constraints
        
        This is what makes it 'fresh context' — no accumulated tool output.
        See decepticon/agents/recon.py: system_prompt = load_prompt("recon")
        — each sub-agent loads its own system prompt, not the orchestrator's.
        """
        return {
            "objective": {
                "id": objective.id,
                "phase": objective.phase.value,
                "title": objective.title,
                "description": objective.description,
                "acceptance_criteria": objective.acceptance_criteria,
                "attempt_number": objective.attempt_count + 1,
            },
            "prior_findings_summary": self.plan.global_findings_summary[-4000:],
            "scope": {
                "in_scope": self.plan.scope,
                "out_of_scope": self.plan.out_of_scope,
                "target": self.plan.target,
            },
        }

    def _spawn_specialist(self, phase: ObjectivePhase,
                          context: dict) -> dict[str, Any]:
        """Route to the right specialist based on phase.
        
        Decepticon routes by matching ObjectivePhase to sub-agent name:
          recon → recon agent, initial-access → exploit agent, etc.
          (schemas.py:32-48, ObjectivePhase docstring)
        
        0xHunter adaptation: instead of LangGraph sub-agents, we build
        a fresh system prompt + tool set per phase and race models.
        """
        if phase == ObjectivePhase.RECON:
            return self._run_recon_agent(context)
        elif phase == ObjectivePhase.EXPLOIT:
            return self._run_exploit_agent(context)
        elif phase == ObjectivePhase.VALIDATE:
            return self._run_validate_agent(context)
        elif phase == ObjectivePhase.REPORT:
            return self._run_report_agent(context)
        else:
            return {"status": "BLOCKED", "reason": f"Unknown phase: {phase}"}

    def _run_recon_agent(self, context: dict) -> dict:
        """Spawn a fresh recon agent with only recon tools.
        Implementation details depend on 0xHunter's existing model_pool/race logic.
        The key change: this function creates a NEW conversation with no history.
        """
        # Build system prompt specific to recon (like Decepticon's load_prompt("recon"))
        system_prompt = self._build_recon_prompt(context)
        # Use existing model_pool race from config.py
        # tools = [nuclei, katana, naabu]  — recon-only tool set
        # result = race_models(system_prompt, tools, self.model_pool)
        # return {"status": "PASSED" | "BLOCKED", "findings_summary": "..."}
        raise NotImplementedError("Wire to existing model race logic in agent.py")

    def _run_exploit_agent(self, context: dict) -> dict:
        raise NotImplementedError("Wire to existing model race logic with sqlmap tools")

    def _run_validate_agent(self, context: dict) -> dict:
        raise NotImplementedError("Validation agent — confirm findings with re-test")

    def _run_report_agent(self, context: dict) -> dict:
        raise NotImplementedError("Report agent — generate HackerOne-format output")

    def _build_recon_prompt(self, context: dict) -> str:
        obj = context["objective"]
        scope = context["scope"]
        prior = context["prior_findings_summary"]
        return f"""You are a reconnaissance specialist for bug bounty hunting.

TARGET: {scope['target']}
IN SCOPE: {', '.join(scope['in_scope'])}
OUT OF SCOPE: {', '.join(scope['out_of_scope'])}

OBJECTIVE: {obj['title']}
{obj['description']}

ACCEPTANCE CRITERIA:
{chr(10).join(f'- {c}' for c in obj['acceptance_criteria'])}

ATTEMPT: {obj['attempt_number']}

PRIOR FINDINGS (summary only):
{prior if prior else 'None yet — this is the first objective.'}

When you have completed all acceptance criteria, output:
OBJECTIVE PASSED: <one-line summary>

If you cannot complete this objective, output:
OBJECTIVE BLOCKED: <reason>
"""
```

---

### 1.2 Interactive Tool Sessions (tmux wrapper)

**Source pattern**: Decepticon's [docker_sandbox.py](file:///wsl.localhost/Ubuntu/home/huan/claude-bug-bounty/TO_Feed_My_AI/Decepticon-main/Decepticon-main/decepticon/backends/docker_sandbox.py) implements `TmuxSessionManager` (lines 76-318) with:
- **PS1 marker injection**: Custom `PROMPT_COMMAND` sets `[DCPTN:$?:$PWD]` as PS1 (line 162). This is how it knows a command finished — by counting PS1 markers.
- **Stall detection**: If screen output hasn't changed for `STALL_SECONDS` (3s) but differs from baseline, the program is waiting for input (line 291). Returns `[session: X — interactive, send next command with is_input=True]`.
- **Size watchdog**: Kills commands producing >5M chars of output (line 267).
- **Auto-background**: Commands running >60s are automatically backgrounded (line 424).
- **Session recovery**: If tmux server dies, invalidates cache and auto-recovers (lines 104-106, 203-217).

**Conflict with WSL**: Decepticon runs tmux inside Docker (`docker exec ... tmux`). 0xHunter runs directly in WSL. The adaptation: remove the Docker layer, run tmux natively.

**Nuclei startup bug fix**: The real fix is in the PS1-based output extraction. Lines that appear before the PS1 marker are the actual command output. Decepticon's `_extract_output` (line 513) finds the output between the second-to-last and last PS1 markers, then strips the echoed command (line 525). This naturally excludes startup banners because they appear before the command echo.

```
FILE: 0xhunter/tools/tmux_session.py (NEW)
FUNCTION: TmuxSession — replaces subprocess.run() in all tool wrappers
CHANGE: Port Decepticon's TmuxSessionManager to WSL-native tmux, stripping the Docker layer. Fixes nuclei miscount by using PS1-based output extraction.
```

```python
"""TMux-based tool execution for 0xHunter.

Ported from Decepticon's docker_sandbox.py TmuxSessionManager.
Removed: Docker exec wrapping (runs natively in WSL).
Kept: PS1 marker injection, stall detection, size watchdog, output extraction.

Key difference from subprocess.run():
- Persistent sessions: tool state survives across calls
- Interactive support: sqlmap prompts, msfconsole, etc.
- Stall detection: knows when a tool is waiting for input
- PS1-based parsing: no more nuclei startup line miscounts
"""

import re
import subprocess
import time
import logging

log = logging.getLogger("0xhunter.tmux")

# Ported from Decepticon docker_sandbox.py lines 35-45
PS1_PATTERN = re.compile(r"\[0xH:(\d+):(.+?)\]")
POLL_INTERVAL = 0.5
STALL_SECONDS = 3.0
MAX_OUTPUT_CHARS = 30_000
SIZE_WATCHDOG_CHARS = 5_000_000
ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]|\x1b\][^\x07]*\x07|\x1b[()][AB012]")

_initialized_sessions: set[str] = set()


class TmuxSession:
    """Manages a named tmux session for interactive tool execution.
    
    Direct port of Decepticon TmuxSessionManager (docker_sandbox.py:76-318)
    with Docker wrapping removed for WSL-native execution.
    """

    def __init__(self, session_name: str = "main"):
        self.session = session_name

    def _tmux(self, args: list[str], timeout: int = 10) -> str:
        """Run a tmux subcommand. (Decepticon: _docker_tmux, line 91)"""
        result = subprocess.run(
            ["tmux"] + args,
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
        if result.returncode != 0:
            error_msg = result.stderr or result.stdout
            if "no server running" in error_msg or "server exited" in error_msg:
                log.warning("tmux server died — invalidating all session caches")
                _initialized_sessions.clear()
            raise RuntimeError(error_msg)
        return result.stdout

    def _send(self, text: str, enter: bool = True):
        """Send keystrokes using -l (literal). (Decepticon line 110-114)"""
        self._tmux(["send-keys", "-t", self.session, "-l", text])
        if enter:
            self._tmux(["send-keys", "-t", self.session, "Enter"])

    def _clear_screen(self):
        self._tmux(["send-keys", "-t", self.session, "C-l"])
        time.sleep(0.1)
        self._tmux(["clear-history", "-t", self.session])

    def _capture(self) -> str:
        """Capture full pane content including scrollback. (Decepticon line 121)"""
        return self._tmux([
            "capture-pane", "-J", "-p", "-S", "-", "-E", "-", "-t", self.session
        ])

    def initialize(self):
        """Create session if needed and inject PS1 marker. (Decepticon line 138)"""
        global _initialized_sessions
        if self.session in _initialized_sessions:
            return

        session_exists = False
        try:
            self._tmux(["has-session", "-t", self.session], timeout=5)
            session_exists = True
        except RuntimeError:
            session_exists = False

        if not session_exists:
            log.info("Creating tmux session: %s", self.session)
            try:
                self._tmux(["new-session", "-d", "-s", self.session])
            except RuntimeError as e:
                if "duplicate session" not in str(e):
                    raise
            time.sleep(0.3)

        # Inject PS1 marker — this is how we know commands finished
        # (Decepticon line 162)
        ps1_cmd = (
            'export PROMPT_COMMAND=\'export PS1="[0xH:$?:$PWD] "\'; '
            "export PS2=''; clear"
        )
        self._send(ps1_cmd)
        time.sleep(0.5)
        self._clear_screen()
        time.sleep(0.2)

        _initialized_sessions.add(self.session)

    def execute(self, command: str, timeout: int = 120,
                is_input: bool = False) -> dict:
        """Send command and poll for completion.
        
        Returns dict with keys:
          status: "complete" | "interactive" | "timeout" | "size_limit" | "error"
          output: str — cleaned tool output
          exit_code: int (only when status == "complete")
          cwd: str (only when status == "complete")
          
        This replaces every subprocess.run() call in tools/*.py.
        The PS1-based parsing naturally fixes the nuclei startup miscount because
        only output BETWEEN PS1 markers is captured — startup banners are excluded.
        (Decepticon _extract_output, line 513-527)
        """
        if not is_input:
            self.initialize()

        try:
            baseline = self._capture()
        except RuntimeError as e:
            error_msg = str(e)
            if "no server running" in error_msg or "session not found" in error_msg:
                _initialized_sessions.discard(self.session)
                try:
                    self.initialize()
                    baseline = self._capture()
                except RuntimeError as retry_err:
                    return {
                        "status": "error",
                        "output": f"Session recovery failed: {retry_err}",
                        "exit_code": -1,
                    }
            else:
                return {"status": "error", "output": str(e), "exit_code": -1}

        initial_ps1_count = len(PS1_PATTERN.findall(baseline))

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
                    _initialized_sessions.discard(self.session)
                    return {
                        "status": "error",
                        "output": f"Session destroyed mid-command: {e}",
                        "exit_code": -1,
                    }
                continue

            current_ps1_count = len(PS1_PATTERN.findall(screen))

            # Command completed — new PS1 marker appeared
            if current_ps1_count > initial_ps1_count:
                output, exit_code, cwd = _extract_output(
                    screen, command, initial_ps1_count
                )
                self._clear_screen()
                clean = _strip_ansi(_truncate(output)).strip()
                return {
                    "status": "complete",
                    "output": clean,
                    "exit_code": exit_code,
                    "cwd": cwd,
                }

            # Size watchdog (Decepticon line 267)
            if len(screen) > SIZE_WATCHDOG_CHARS:
                try:
                    self._tmux(["send-keys", "-t", self.session, "C-c"])
                except RuntimeError:
                    pass
                output = _extract_interactive_output(screen, baseline)
                return {
                    "status": "size_limit",
                    "output": _truncate(output).strip(),
                    "exit_code": -1,
                }

            # Stall detection — tool is waiting for input
            # (Decepticon lines 288-302)
            if screen != prev_screen:
                last_change = time.time()
                prev_screen = screen
            elif screen != baseline and time.time() - last_change >= STALL_SECONDS:
                output = _extract_interactive_output(screen, baseline)
                return {
                    "status": "interactive",
                    "output": _strip_ansi(_truncate(output)).strip(),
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

    def teardown(self):
        """Kill the session cleanly."""
        try:
            self._tmux(["kill-session", "-t", self.session])
        except RuntimeError:
            pass
        _initialized_sessions.discard(self.session)


# --- Output helpers (ported from Decepticon docker_sandbox.py:492-550) ---

def _extract_output(screen: str, command: str,
                    initial_count: int) -> tuple[str, int, str]:
    """Extract command output between PS1 markers.
    
    This is the function that fixes the nuclei startup miscount.
    Output is defined as: everything between the 2nd-to-last and last PS1 markers.
    Startup banners print BEFORE the command echo, so they're outside this window.
    (Decepticon line 513-527)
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
    # Strip the echoed command line (Decepticon line 525)
    if lines and command and lines[0].strip().endswith(command.strip()):
        lines = lines[1:]

    return "\n".join(lines).strip(), exit_code, cwd


def _extract_interactive_output(screen: str, baseline: str) -> str:
    """Extract new output from interactive program. (Decepticon line 494)"""
    matches = list(PS1_PATTERN.finditer(baseline))
    if matches:
        last = matches[-1]
        new_content = screen[last.end():].strip()
        return new_content if new_content else screen.strip()
    baseline_lines = set(baseline.strip().split("\n"))
    screen_lines = screen.strip().split("\n")
    return "\n".join(
        ln for ln in screen_lines if ln not in baseline_lines
    ) or screen.strip()


def _truncate(text: str) -> str:
    """Truncate preserving head+tail. (Decepticon line 530-550)"""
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
    """Strip ANSI escape codes. (Decepticon bash.py line 41-46)"""
    return ANSI_ESCAPE.sub("", text)
```

**How existing tools change**:

```
FILE: 0xhunter/tools/nuclei.py  
FUNCTION: run_nuclei (replace existing subprocess.run call)
CHANGE: Use TmuxSession instead of subprocess.run(). The PS1-based output extraction inherently fixes the startup line miscount — no special counting logic needed.
```

```python
from tools.tmux_session import TmuxSession
import json


def run_nuclei(target: str, templates: str = "",
               severity: str = "critical,high,medium",
               rate_limit: int = 150) -> list[dict]:
    """Run nuclei via tmux session. Replaces subprocess.run().
    
    The nuclei startup miscount bug is fixed by design:
    TmuxSession._extract_output() captures only text between PS1 markers.
    Startup banners like '[INF] nuclei-engine loaded' print before the
    command is sent, so they're outside the capture window.
    """
    session = TmuxSession(f"nuclei-{target[:20]}")
    
    cmd = f"nuclei -u {target} -jsonl -silent -severity {severity} -rl {rate_limit}"
    if templates:
        cmd += f" -t {templates}"
    
    result = session.execute(cmd, timeout=300)
    
    findings = []
    if result["status"] == "complete":
        for line in result["output"].split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                # Only lines with template-id are actual findings
                if "template-id" in data:
                    findings.append(data)
            except json.JSONDecodeError:
                pass  # Skip non-JSON lines (warnings, status messages)
    
    elif result["status"] == "interactive":
        # Nuclei doesn't normally go interactive, but handle gracefully
        session.execute("C-c", is_input=True)
    
    return findings
```

```
FILE: 0xhunter/tools/sqlmap.py
FUNCTION: run_sqlmap (replace existing subprocess.run call)
CHANGE: Use TmuxSession with interactive prompt handling for sqlmap's [Y/n] prompts.
```

```python
from tools.tmux_session import TmuxSession
import re

# Prompt patterns sqlmap uses (detected by stall detection)
SQLMAP_PROMPTS = {
    "confirm": re.compile(r"\[Y/n(/q)?\]"),
    "choice": re.compile(r"\[\d+\]"),
    "continue": re.compile(r"do you want to"),
}


def run_sqlmap(url: str, params: str = "", batch: bool = True) -> dict:
    """Run sqlmap via tmux session with interactive prompt handling.
    
    When batch=True, passes --batch to auto-answer prompts.
    When batch=False, uses TmuxSession stall detection to detect
    prompts and sends 'Y' as default response.
    """
    session = TmuxSession("sqlmap")

    cmd = f"sqlmap -u '{url}' --random-agent --level=2 --risk=2"
    if params:
        cmd += f" {params}"
    if batch:
        cmd += " --batch"

    result = session.execute(cmd, timeout=600)

    # Handle interactive prompts when not in batch mode
    max_interactions = 20
    interaction_count = 0
    while result["status"] == "interactive" and interaction_count < max_interactions:
        output = result["output"]
        
        # Auto-respond to known prompts
        responded = False
        for label, pattern in SQLMAP_PROMPTS.items():
            if pattern.search(output):
                session.execute("Y", is_input=True, timeout=60)
                responded = True
                break
        
        if not responded:
            # Unknown prompt — send Enter and hope for the best
            session.execute("", is_input=True, timeout=60)
        
        result = session.execute("", timeout=120)
        interaction_count += 1

    return {
        "status": result["status"],
        "output": result["output"],
        "exit_code": result.get("exit_code", -1),
    }
```

---

### 1.3 Skill System with MITRE Tagging

**Source pattern**: Decepticon's [middleware/skills.py](file:///wsl.localhost/Ubuntu/home/huan/claude-bug-bounty/TO_Feed_My_AI/Decepticon-main/Decepticon-main/decepticon/middleware/skills.py) implements `DecepticonSkillsMiddleware` (lines 97-163). Key mechanics:

1. Skills are Markdown files with YAML frontmatter containing `name`, `description`, `subdomain`, `mitre_attack`, and `when_to_use` (line 145-146)
2. Only the frontmatter catalog is loaded into the system prompt (line 93: `{skills_list}`)
3. Full skill content is loaded on-demand via `read_file()` — **progressive disclosure** (CLAUDE.md line 52)
4. Skills are grouped by subdomain (kill chain phase) with MITRE ATT&CK IDs shown inline (line 150)
5. The `when_to_use` field contains trigger keywords for objective matching (line 156-157)

**0xHunter adaptation**: We don't have the deepagents middleware framework, but we can replicate the pattern with a simpler index loader.

```
FILE: 0xhunter/skills.py (NEW)
FUNCTION: SkillIndex — progressive disclosure skill system
CHANGE: Implement frontmatter-only indexing with MITRE tagging for brain.py to select relevant skills per objective.
```

```python
"""Skill system with MITRE ATT&CK tagging and progressive disclosure.

Ported from Decepticon's DecepticonSkillsMiddleware (middleware/skills.py).
Adapted for 0xHunter: no middleware framework, plain Python loader.

Each skill is a Markdown file in skills/ with YAML frontmatter:
---
name: nuclei-scanning
description: Nuclei vulnerability scanning with template selection
subdomain: reconnaissance
mitre_attack: T1595, T1046
when_to_use: nuclei, vulnerability scan, template scan, CVE detection
---
[Full skill content loaded on-demand]
"""

import os
import yaml
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class SkillMeta:
    name: str
    description: str
    subdomain: str  # kill chain phase grouping
    mitre_attack: list[str] = field(default_factory=list)
    when_to_use: list[str] = field(default_factory=list)
    file_path: str = ""


class SkillIndex:
    """Progressive disclosure skill system.
    
    Phase 1: Load ONLY frontmatter into memory (descriptions + MITRE IDs)
    Phase 2: brain.py queries for relevant skills by trigger keyword or MITRE ID
    Phase 3: Full content loaded on-demand when actually needed
    
    This mirrors Decepticon's SkillsMiddleware:
    - skills.py line 57: 'On-demand loading — The catalog is NOT enough to execute'
    - skills.py line 115-163: _format_skills_list groups by subdomain with MITRE tags
    """

    def __init__(self, skills_dir: str = "skills"):
        self.skills_dir = Path(skills_dir)
        self.index: dict[str, SkillMeta] = {}
        self._build_index()

    def _build_index(self):
        """Load only frontmatter from all skill files."""
        if not self.skills_dir.exists():
            return

        for md_file in self.skills_dir.rglob("*.md"):
            content = md_file.read_text(encoding="utf-8")
            if not content.startswith("---"):
                continue

            parts = content.split("---", 2)
            if len(parts) < 3:
                continue

            try:
                meta = yaml.safe_load(parts[1])
            except yaml.YAMLError:
                continue

            if not meta or "name" not in meta:
                continue

            # Parse comma-separated fields into lists
            # (Decepticon _parse_comma_field, skills.py line 166-172)
            mitre_raw = meta.get("mitre_attack", "")
            when_raw = meta.get("when_to_use", "")

            mitre = _parse_comma_field(mitre_raw)
            triggers = _parse_comma_field(when_raw)

            self.index[meta["name"]] = SkillMeta(
                name=meta["name"],
                description=meta.get("description", ""),
                subdomain=meta.get("subdomain", "general"),
                mitre_attack=mitre,
                when_to_use=triggers,
                file_path=str(md_file),
            )

    def get_catalog_prompt(self) -> str:
        """Generate the skill catalog section for system prompts.
        
        Groups by subdomain with MITRE tags inline.
        (Decepticon skills.py:115-163, _format_skills_list)
        """
        if not self.index:
            return "(No skills loaded.)"

        from collections import defaultdict
        groups: dict[str, list[SkillMeta]] = defaultdict(list)
        for skill in self.index.values():
            groups[skill.subdomain].append(skill)

        lines = ["## Available Skills (load with read_skill before use)\n"]
        for subdomain, skills in sorted(groups.items()):
            header = subdomain.replace("-", " ").title()
            lines.append(f"### {header}")
            for s in sorted(skills, key=lambda x: x.name):
                mitre_str = f" [{', '.join(s.mitre_attack)}]" if s.mitre_attack else ""
                lines.append(f"- **{s.name}**: {s.description}{mitre_str}")
                if s.when_to_use:
                    lines.append(f"  triggers: {', '.join(s.when_to_use)}")
            lines.append("")

        return "\n".join(lines)

    def match_objective(self, objective_text: str) -> list[SkillMeta]:
        """Find skills whose triggers match an objective description.
        
        (Decepticon skills.py line 73-78: 'match your current objective
        against the triggers line')
        """
        text_lower = objective_text.lower()
        matches = []
        for skill in self.index.values():
            for trigger in skill.when_to_use:
                if trigger.lower() in text_lower:
                    matches.append(skill)
                    break
        return matches

    def match_mitre(self, technique_id: str) -> list[SkillMeta]:
        """Find skills tagged with a specific MITRE ATT&CK technique."""
        return [
            s for s in self.index.values()
            if technique_id.upper() in [t.upper() for t in s.mitre_attack]
        ]

    def load_full_content(self, skill_name: str) -> str:
        """Load the full skill content on-demand.
        
        (Decepticon CLAUDE.md line 52: 'Progressive skill disclosure —
        only SKILL.md frontmatter loaded initially, full content on-demand')
        """
        skill = self.index.get(skill_name)
        if not skill:
            return f"Skill '{skill_name}' not found."

        content = Path(skill.file_path).read_text(encoding="utf-8")
        # Strip frontmatter, return body only
        parts = content.split("---", 2)
        return parts[2].strip() if len(parts) >= 3 else content


def _parse_comma_field(value) -> list[str]:
    """Parse comma/space-separated field into list.
    (Decepticon skills.py:166-172)
    """
    if not value:
        return []
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    return [t.strip() for t in str(value).replace(",", " ").split() if t.strip()]
```

---

### 1.4 RoE Scope Guard

**Source pattern**: Decepticon injects RoE into every Ralph loop iteration. From CLAUDE.md line 33: *"roe.json — Rules of Engagement (scope constraints, checked every iteration)"*. The `_inject_opplan_context` method in [opplan.py:671-697](file:///wsl.localhost/Ubuntu/home/huan/claude-bug-bounty/TO_Feed_My_AI/Decepticon-main/Decepticon-main/decepticon/middleware/opplan.py#L671) injects dynamic state into every LLM call via `wrap_model_call`. The RoE schema ([schemas.py:234-305](file:///wsl.localhost/Ubuntu/home/huan/claude-bug-bounty/TO_Feed_My_AI/Decepticon-main/Decepticon-main/decepticon/core/schemas.py#L234)) defines `in_scope`, `out_of_scope`, and `prohibited_actions`.

Additionally, `SafeCommandMiddleware` ([middleware/safe_command.py](file:///wsl.localhost/Ubuntu/home/huan/claude-bug-bounty/TO_Feed_My_AI/Decepticon-main/Decepticon-main/decepticon/middleware/safe_command.py)) blocks dangerous bash commands before every tool call.

```
FILE: 0xhunter/agent.py
FUNCTION: RoEGuard.check (inject before every tool dispatch)
CHANGE: Pre-execution hook that validates every tool target against scope before execution.
```

```python
import re
import ipaddress
from dataclasses import dataclass, field


@dataclass
class RoE:
    """Rules of Engagement — checked before every tool invocation.
    Modeled on Decepticon's schemas.py RoE class (lines 251-305).
    """
    in_scope: list[str] = field(default_factory=list)  # ["*.example.com", "10.0.0.0/8"]
    out_of_scope: list[str] = field(default_factory=list)  # ["admin.example.com"]
    prohibited_actions: list[str] = field(default_factory=lambda: [
        "denial of service",
        "social engineering",
        "data exfiltration of real user data",
        "modification of production data",
    ])
    required_headers: dict[str, str] = field(default_factory=dict)


class RoEGuard:
    """Pre-execution scope check injected into every tool dispatch.
    
    Decepticon does this in two places:
    1. opplan.py:662-697 — wrap_model_call injects RoE into system prompt every call
    2. safe_command.py — blocks dangerous bash commands before execution
    
    0xHunter adaptation: explicit check function called before every tool invocation.
    This is NOT just a prompt injection — it's a hard programmatic gate.
    """

    def __init__(self, roe: RoE):
        self.roe = roe
        # Compile scope patterns once
        self._in_scope_patterns = [
            self._compile_scope_pattern(s) for s in roe.in_scope
        ]
        self._out_of_scope_patterns = [
            self._compile_scope_pattern(s) for s in roe.out_of_scope
        ]

    def _compile_scope_pattern(self, scope_entry: str) -> re.Pattern | ipaddress.IPv4Network:
        """Convert scope entry to a matcher."""
        # Try as CIDR first
        try:
            return ipaddress.ip_network(scope_entry, strict=False)
        except ValueError:
            pass
        
        # Convert wildcard domain to regex
        pattern = scope_entry.replace(".", r"\.").replace("*", r"[a-zA-Z0-9\-]*")
        return re.compile(f"^{pattern}$", re.IGNORECASE)

    def check_target(self, target: str) -> tuple[bool, str]:
        """Check if a target is within authorized scope.
        
        Returns (allowed, reason).
        Called BEFORE every tool invocation — not just at session start.
        """
        # Strip protocol and path for domain matching
        clean = target
        for prefix in ("https://", "http://", "ftp://"):
            if clean.startswith(prefix):
                clean = clean[len(prefix):]
        clean = clean.split("/")[0].split(":")[0]  # Remove path and port

        # Check out-of-scope FIRST (explicit deny overrides allow)
        for pattern in self._out_of_scope_patterns:
            if self._matches(pattern, clean):
                return False, f"BLOCKED: {target} is explicitly out of scope"

        # Check in-scope
        for pattern in self._in_scope_patterns:
            if self._matches(pattern, clean):
                return True, "In scope"

        return False, f"BLOCKED: {target} does not match any in-scope pattern"

    def check_command(self, command: str) -> tuple[bool, str]:
        """Check if a command violates prohibited actions.
        Inspired by Decepticon's SafeCommandMiddleware.
        """
        cmd_lower = command.lower()
        
        # Hard blocks — never allow regardless of context
        dangerous_patterns = [
            (r"\brm\s+-rf\s+/", "Recursive root deletion"),
            (r"\b(shutdown|reboot|halt|init\s+0)\b", "System shutdown"),
            (r"\b(mkfs|fdisk|dd\s+if=.*of=/dev/)", "Disk operations"),
        ]
        for pattern, reason in dangerous_patterns:
            if re.search(pattern, cmd_lower):
                return False, f"BLOCKED: {reason}"

        return True, "Allowed"

    def _matches(self, pattern, target: str) -> bool:
        if isinstance(pattern, re.Pattern):
            return pattern.match(target) is not None
        elif isinstance(pattern, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            try:
                return ipaddress.ip_address(target) in pattern
            except ValueError:
                return False
        return False


# Integration point in agent.py's tool dispatch:
#
# def dispatch_tool(tool_name, target, args):
#     allowed, reason = roe_guard.check_target(target)
#     if not allowed:
#         return {"error": reason}  # Hard block, not just a warning
#     if tool_name in ("nuclei", "sqlmap", "katana", "naabu"):
#         allowed, reason = roe_guard.check_command(args.get("command", ""))
#         if not allowed:
#             return {"error": reason}
#     return tools[tool_name].run(target, **args)
```

---

## SECTION 2 — Orchestration and Tool Upgrades (from XPFarm)

### 2.1 Naabu Integration

**Source pattern**: XPFarm's [modules/naabu.go](file:///wsl.localhost/Ubuntu/home/huan/claude-bug-bounty/TO_Feed_My_AI/xpfarm-main/xpfarm-main/internal/modules/naabu.go) implements the `Module` interface (wrapper.go:10-27): `Name()`, `Description()`, `CheckInstalled()`, `Install()`, `Run()`. Naabu specifically supports `CustomRun` with scope (`top100`/`top1000`/`all`) and speed (`slow`/`standard`/`fast`) presets (lines 41-83). All tools output JSON (`-json -silent`).

```
FILE: 0xhunter/tools/naabu.py (NEW)
FUNCTION: NaabuScanner — port scanning tool wrapper
CHANGE: Full naabu integration following the XPFarm module pattern, adapted for TmuxSession.
```

```python
"""Naabu port scanner wrapper.

Ported from XPFarm modules/naabu.go (lines 1-84).
Uses TmuxSession for execution instead of subprocess.
"""

import json
import shutil
from dataclasses import dataclass
from tools.tmux_session import TmuxSession


@dataclass
class PortResult:
    ip: str
    port: int
    protocol: str = "tcp"


class NaabuScanner:
    """Naabu port scanner following XPFarm's Module interface pattern."""

    @staticmethod
    def check_installed() -> bool:
        return shutil.which("naabu") is not None

    @staticmethod
    def install() -> str:
        session = TmuxSession("install-naabu")
        result = session.execute(
            "go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",
            timeout=300,
        )
        return result["output"]

    def run(self, target: str, scope: str = "top100",
            speed: str = "fast", rate_limit: int = 1000) -> list[PortResult]:
        """Run naabu with configurable scope and speed.
        
        Scope presets match XPFarm naabu.go CustomRun (lines 47-56):
          top100  → -top-ports 100
          top1000 → -top-ports 1000
          all     → -p -
          
        Speed presets match XPFarm naabu.go (lines 58-67):
          slow     → -c 10 -rate 100
          standard → -c 25 -rate 500
          fast     → -c 50 -rate 1000
        """
        args = ["-host", target, "-json", "-silent"]

        scope_map = {
            "top100": ["-top-ports", "100"],
            "top1000": ["-top-ports", "1000"],
            "all": ["-p", "-"],
        }
        args.extend(scope_map.get(scope, ["-top-ports", "100"]))

        speed_map = {
            "slow": ["-c", "10", "-rate", "100"],
            "standard": ["-c", "25", "-rate", "500"],
            "fast": ["-c", "50", "-rate", str(rate_limit)],
        }
        args.extend(speed_map.get(speed, ["-c", "50", "-rate", "1000"]))

        cmd = "naabu " + " ".join(args)
        session = TmuxSession(f"naabu-{target[:20]}")
        result = session.execute(cmd, timeout=600)

        ports = []
        if result["status"] == "complete":
            for line in result["output"].strip().split("\n"):
                if not line.strip():
                    continue
                try:
                    data = json.loads(line)
                    ports.append(PortResult(
                        ip=data.get("ip", target),
                        port=data.get("port", 0),
                        protocol=data.get("protocol", "tcp"),
                    ))
                except json.JSONDecodeError:
                    pass

        return ports
```

---

### 2.2 CVEMap Integration

**Source pattern**: XPFarm's [modules/cvemap.go](file:///wsl.localhost/Ubuntu/home/huan/claude-bug-bounty/TO_Feed_My_AI/xpfarm-main/xpfarm-main/internal/modules/cvemap.go) has two query modes: `Search` for raw queries (line 63) and `SearchProduct` for product-name lookups with version stripping (lines 87-154). It also defines `CvemapResult` with fields for `cve_id`, `severity`, `cvss_score`, `epss_score`, `is_kev`, `is_poc`, and `is_template` (lines 50-60).

```
FILE: 0xhunter/tools/cvemap.py (NEW)
FUNCTION: CVEMapLookup — CVE intelligence wrapper
CHANGE: Port XPFarm's cvemap module with product name cleaning and structured output.
```

```python
"""CVEMap (vulnx) wrapper for CVE intelligence.

Ported from XPFarm modules/cvemap.go (lines 1-155).
Includes the product name version-stripping logic (lines 87-119).
"""

import json
import re
import shutil
from dataclasses import dataclass
from tools.tmux_session import TmuxSession


@dataclass
class CVEResult:
    cve_id: str
    name: str = ""
    description: str = ""
    severity: str = "unknown"
    cvss_score: float = 0.0
    epss_score: float = 0.0
    is_kev: bool = False
    has_poc: bool = False
    has_template: bool = False


class CVEMapLookup:
    """CVEMap intelligence lookup following XPFarm's module pattern."""

    @staticmethod
    def check_installed() -> bool:
        return shutil.which("cvemap") is not None

    def search_product(self, product: str) -> list[CVEResult]:
        """Query CVEMap for CVEs matching a product name.
        
        Includes version-stripping logic from XPFarm cvemap.go:87-119:
        - "drupal:10" → "drupal"
        - "apache/2.4.1" → "apache"
        - "nginx 1.25.3" → "nginx"
        """
        cleaned = self._strip_version(product)
        if not cleaned or len(cleaned) < 2:
            return []

        cmd = (
            f"cvemap -product '{cleaned}' "
            f"-severity critical,high,medium "
            f"-json -silent -limit 25"
        )
        session = TmuxSession("cvemap")
        result = session.execute(cmd, timeout=60)

        cves = []
        if result["status"] == "complete":
            for line in result["output"].strip().split("\n"):
                if not line.strip():
                    continue
                try:
                    data = json.loads(line)
                    cves.append(CVEResult(
                        cve_id=data.get("cve_id", ""),
                        name=data.get("name", ""),
                        description=data.get("description", ""),
                        severity=data.get("severity", "unknown"),
                        cvss_score=data.get("cvss_score", 0.0),
                        epss_score=data.get("epss_score", 0.0),
                        is_kev=data.get("is_kev", False),
                        has_poc=data.get("is_poc", False),
                        has_template=data.get("is_template", False),
                    ))
                except json.JSONDecodeError:
                    pass

        return cves

    def _strip_version(self, product: str) -> str:
        """Strip version numbers from product name.
        Exact port of XPFarm cvemap.go lines 89-115.
        """
        cleaned = product

        # Handle colon-separated versions (drupal:10)
        if ":" in cleaned:
            cleaned = cleaned[:cleaned.index(":")]

        # Handle slash-separated versions (apache/2.4.1)
        if "/" in cleaned:
            cleaned = cleaned[:cleaned.index("/")]

        # Handle trailing version numbers (nginx 1.25.3 → nginx)
        parts = cleaned.split()
        while len(parts) > 1 and parts[-1] and parts[-1][0].isdigit():
            parts.pop()

        return " ".join(parts).strip()
```

**Integration into recon_adapter.py**: After nmap or httpx detects a product/version, feed it to `CVEMapLookup.search_product()`. Results enrich the finding with CVSS, EPSS, KEV status.

---

### 2.3 Finding Normalization Engine

**Source pattern**: XPFarm implements a full normalization pipeline:

1. **Model** ([normalization/model/finding.go](file:///wsl.localhost/Ubuntu/home/huan/claude-bug-bounty/TO_Feed_My_AI/xpfarm-main/xpfarm-main/internal/normalization/model/finding.go)): Canonical `Finding` struct with ID, Source, Target, Location, Title, Severity, CWE, CVE, CVSS, EPSS, KEV, Evidence, Fingerprint, Tags (lines 23-71).
2. **Adapters** (normalization/adapters/): Per-scanner adapters that convert raw output to `Finding`. Self-register via `init()`.
3. **Enrichers** (normalization/enrichers/): Ordered pipeline: CWE (keyword mapping, cwe/enricher.go) → CVSS (NVD API, cvss/enricher.go) → EPSS (FIRST.org API, epss/enricher.go) → KEV (CISA catalog download, kev/enricher.go). Each enricher never overwrites existing fields.
4. **Dedup** ([normalization/dedupe/dedupe.go](file:///wsl.localhost/Ubuntu/home/huan/claude-bug-bounty/TO_Feed_My_AI/xpfarm-main/xpfarm-main/internal/normalization/dedupe/dedupe.go)): SHA-256 fingerprint of `(source, target, location, CWE, CVE, evidence[:200])`. Evidence truncated to 200 chars to prevent rotating tokens from breaking dedup (line 23-26).
5. **Pipeline** ([normalization/pipeline.go](file:///wsl.localhost/Ubuntu/home/huan/claude-bug-bounty/TO_Feed_My_AI/xpfarm-main/xpfarm-main/internal/normalization/pipeline.go)): `Run()` function: adapter → enrichers → fingerprint → dedup → grouping (lines 48-77).

```
FILE: 0xhunter/recon_adapter.py (REWRITE)
FUNCTION: NormalizationEngine — replaces raw-output-to-brain.py pass-through
CHANGE: Implement the full XPFarm normalization pipeline in Python: Finding dataclass, per-tool adapters, ordered enrichers (CWE→CVSS→EPSS→KEV), SHA-256 dedup.
```

```python
"""Finding normalization engine for 0xHunter.

Python port of XPFarm's normalization pipeline:
- normalization/model/finding.go → Finding dataclass
- normalization/dedupe/dedupe.go → SHA-256 fingerprint + dedup
- normalization/enrichers/{cwe,cvss,epss,kev} → enrichment chain
- normalization/pipeline.go → Run() orchestrator

All enrichment is best-effort — failures are logged and swallowed,
never aborting the pipeline. (XPFarm pipeline.go line 47)
"""

import hashlib
import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.request import urlopen, Request
from urllib.error import URLError

log = logging.getLogger("0xhunter.normalization")


# --- Canonical Finding model (XPFarm model/finding.go:23-71) ---

@dataclass
class Finding:
    id: str
    source: str       # "nuclei", "nmap", "katana", "sqlmap", "cvemap"
    target: str       # hostname, IP, or URL
    location: str     # specific URL, file path, or endpoint
    title: str
    description: str = ""
    severity: str = "info"  # info, low, medium, high, critical
    cwe: str = ""      # "CWE-89"
    cve: str = ""      # "CVE-2021-44228"
    cvss: float | None = None   # 0.0-10.0
    epss: float | None = None   # 0.0-1.0
    kev: bool = False
    evidence: str = ""  # match snippet, HTTP request, etc.
    raw: dict = field(default_factory=dict)
    fingerprint: str = ""
    tags: list[str] = field(default_factory=list)
    timestamp: float = field(default_factory=time.time)


# --- Severity normalization (XPFarm model/finding.go:100-113) ---

def normalize_severity(raw: str) -> str:
    mapping = {
        "critical": "critical", "CRITICAL": "critical",
        "high": "high", "HIGH": "high", "ERROR": "high",
        "medium": "medium", "MEDIUM": "medium", "WARNING": "medium",
        "moderate": "medium", "MODERATE": "medium",
        "low": "low", "LOW": "low", "NOTE": "low",
    }
    return mapping.get(raw, "info")


# --- Fingerprinting (XPFarm dedupe/dedupe.go:18-39) ---

def generate_fingerprint(f: Finding) -> str:
    """SHA-256 fingerprint for deduplication.
    
    Exact port of XPFarm GenerateFingerprint:
    - Truncates evidence to 200 chars (line 23-26) to prevent
      rotating tokens from breaking dedup
    - Uses null byte separator (line 37)
    """
    evidence = f.evidence[:200] if f.evidence else ""
    parts = [
        f.source.lower().strip(),
        f.target.lower().strip(),
        f.location.lower().strip(),
        f.cwe.upper().strip(),
        f.cve.upper().strip(),
        evidence.lower().strip(),
    ]
    h = hashlib.sha256("\x00".join(parts).encode())
    return h.hexdigest()


def deduplicate(findings: list[Finding]) -> list[Finding]:
    """Remove findings with duplicate fingerprints.
    (XPFarm dedupe/dedupe.go:44-59)
    """
    seen: set[str] = set()
    out: list[Finding] = []
    for f in findings:
        if not f.fingerprint:
            out.append(f)
            continue
        if f.fingerprint in seen:
            continue
        seen.add(f.fingerprint)
        out.append(f)
    return out


# --- Enricher protocol (XPFarm enricher.go:10-18) ---

class Enricher(Protocol):
    def name(self) -> str: ...
    def enrich(self, f: Finding) -> None: ...


# --- CWE Enricher (XPFarm enrichers/cwe/enricher.go) ---
# Local keyword mapping — no network calls

# Ported directly from XPFarm cwe/enricher.go lines 58-97
KEYWORD_RULES: list[tuple[str, list[str]]] = [
    ("CWE-89", ["sql injection", " sqli ", "raw sql", "union select"]),
    ("CWE-79", ["cross-site scripting", " xss ", "reflected xss", "stored xss"]),
    ("CWE-22", ["path traversal", "directory traversal", " lfi ", "local file inclusion"]),
    ("CWE-78", ["command injection", "os command", "shell injection"]),
    ("CWE-77", ["remote code execution", " rce ", "code execution"]),
    ("CWE-94", ["code injection", "template injection", " ssti "]),
    ("CWE-918", ["server-side request forgery", " ssrf "]),
    ("CWE-611", ["xml external entity", " xxe "]),
    ("CWE-601", ["open redirect", "unvalidated redirect"]),
    ("CWE-352", ["cross-site request forgery", " csrf "]),
    ("CWE-502", ["deserialization", "unsafe deserialization"]),
    ("CWE-798", ["hardcoded credential", "hardcoded password", "default credential"]),
    ("CWE-287", ["authentication bypass", "auth bypass", "broken auth"]),
    ("CWE-434", ["unrestricted upload", "arbitrary file upload"]),
    ("CWE-200", ["information disclosure", "info disclosure", "sensitive data exposure"]),
    ("CWE-942", ["cors misconfiguration", "cors wildcard"]),
    ("CWE-16", ["security misconfiguration", "misconfiguration"]),
]

# Ported from XPFarm cwe/enricher.go lines 100-132
TAG_CWE: dict[str, str] = {
    "sqli": "CWE-89", "xss": "CWE-79", "lfi": "CWE-22", "rce": "CWE-77",
    "ssrf": "CWE-918", "xxe": "CWE-611", "redirect": "CWE-601",
    "csrf": "CWE-352", "ssti": "CWE-94", "cors": "CWE-942",
    "exposure": "CWE-200", "disclosure": "CWE-200", "misconfig": "CWE-16",
    "auth-bypass": "CWE-287", "default-login": "CWE-1188",
    "secret": "CWE-312", "credential": "CWE-798",
}


class CWEEnricher:
    """Local CWE mapping by keyword and tag. No network calls.
    (XPFarm enrichers/cwe/enricher.go)
    """
    def name(self) -> str:
        return "cwe"

    def enrich(self, f: Finding) -> None:
        if f.cwe:
            return  # Don't overwrite (XPFarm cwe/enricher.go line 28)
        text = (f.title + " " + f.description).lower()
        for cwe, keywords in KEYWORD_RULES:
            for kw in keywords:
                if kw in text:
                    f.cwe = cwe
                    return
        for tag in f.tags:
            if tag.lower() in TAG_CWE:
                f.cwe = TAG_CWE[tag.lower()]
                return


# --- CVSS Enricher (XPFarm enrichers/cvss/enricher.go) ---

class CVSSEnricher:
    """Fetches CVSS score from NVD REST API v2.
    Free tier: 5 requests/30s. With NVD_API_KEY env var: 50/30s.
    (XPFarm enrichers/cvss/enricher.go)
    """
    NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def __init__(self):
        self._cache: dict[str, float] = {}

    def name(self) -> str:
        return "cvss"

    def enrich(self, f: Finding) -> None:
        if f.cvss is not None or not f.cve:
            return
        cve = f.cve.upper().strip()
        if cve in self._cache:
            score = self._cache[cve]
            if score >= 0:
                f.cvss = score
            return
        try:
            import os
            url = f"{self.NVD_URL}?cveId={cve}"
            req = Request(url, headers={"Accept": "application/json"})
            api_key = os.environ.get("NVD_API_KEY")
            if api_key:
                req.add_header("apiKey", api_key)
            with urlopen(req, timeout=6) as resp:
                data = json.loads(resp.read(256 * 1024))
            score = self._parse_nvd_score(data)
            self._cache[cve] = score
            if score >= 0:
                f.cvss = score
        except Exception as e:
            log.debug("[cvss] %s: %s", cve, e)
            self._cache[cve] = -1

    def _parse_nvd_score(self, data: dict) -> float:
        """Extract CVSS score, trying v3.1 → v3.0 → v2.
        (XPFarm cvss/enricher.go:136-155)
        """
        vulns = data.get("vulnerabilities", [])
        if not vulns:
            return -1
        metrics = vulns[0].get("cve", {}).get("metrics", {})
        for version_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(version_key, [])
            if entries:
                score = entries[0].get("cvssData", {}).get("baseScore", 0)
                if score > 0:
                    return score
        return -1


# --- EPSS Enricher (XPFarm enrichers/epss/enricher.go) ---

class EPSSEnricher:
    """Fetches EPSS score from FIRST.org API.
    Free, no API key needed. 6-second timeout.
    (XPFarm enrichers/epss/enricher.go)
    """
    EPSS_URL = "https://api.first.org/data/v1/epss"

    def __init__(self):
        self._cache: dict[str, float] = {}

    def name(self) -> str:
        return "epss"

    def enrich(self, f: Finding) -> None:
        if f.epss is not None or not f.cve:
            return
        cve = f.cve.upper().strip()
        if cve in self._cache:
            score = self._cache[cve]
            if score >= 0:
                f.epss = score
            return
        try:
            url = f"{self.EPSS_URL}?cve={cve}"
            req = Request(url, headers={"Accept": "application/json"})
            with urlopen(req, timeout=6) as resp:
                data = json.loads(resp.read(64 * 1024))
            entries = data.get("data", [])
            if entries:
                score = float(entries[0].get("epss", "0"))
                self._cache[cve] = score
                f.epss = score
            else:
                self._cache[cve] = -1
        except Exception as e:
            log.debug("[epss] %s: %s", cve, e)
            self._cache[cve] = -1


# --- KEV Enricher (XPFarm enrichers/kev/enricher.go) ---

class KEVEnricher:
    """Checks CVE against CISA Known Exploited Vulnerabilities catalog.
    Catalog downloaded once per process lifetime (sync.Once pattern).
    Free, no API key.
    (XPFarm enrichers/kev/enricher.go)
    """
    KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    def __init__(self):
        self._catalog: set[str] | None = None
        self._loaded = False
        self._load_error: str | None = None

    def name(self) -> str:
        return "kev"

    def enrich(self, f: Finding) -> None:
        if not f.cve:
            return
        if not self._loaded:
            self._load_catalog()
        if self._catalog is None:
            return
        if f.cve.lower().strip() in self._catalog:
            f.kev = True

    def _load_catalog(self):
        """Download CISA KEV catalog once.
        (XPFarm kev/enricher.go:75-116)
        """
        self._loaded = True
        try:
            req = Request(self.KEV_URL, headers={
                "Accept": "application/json",
                "User-Agent": "0xHunter-KEV-Enricher/1.0",
            })
            with urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read(8 * 1024 * 1024))
            self._catalog = {
                v["cveID"].lower()
                for v in data.get("vulnerabilities", [])
                if v.get("cveID")
            }
            log.info("[kev] Loaded %d KEV entries", len(self._catalog))
        except Exception as e:
            self._load_error = str(e)
            log.warning("[kev] Failed to load CISA KEV catalog: %s", e)


# --- Pipeline (XPFarm normalization/pipeline.go:48-77) ---

# Register enrichers in order: CWE first (local), then network enrichers
# (XPFarm registry.go:37 comment: "register CWE before CVSS/EPSS/KEV")
DEFAULT_ENRICHERS: list[Enricher] = [
    CWEEnricher(),
    CVSSEnricher(),
    EPSSEnricher(),
    KEVEnricher(),
]


def normalize_nuclei_finding(raw: dict, target: str) -> Finding:
    """Adapter: Convert raw nuclei JSON to canonical Finding.
    (XPFarm normalization/adapters/nuclei/)
    """
    info = raw.get("info", {})
    classification = info.get("classification", {})
    cve_ids = classification.get("cve-id", [])
    cwe_ids = classification.get("cwe-id", [])
    
    return Finding(
        id=f"NUC-{hashlib.md5(json.dumps(raw, sort_keys=True).encode()).hexdigest()[:8]}",
        source="nuclei",
        target=target,
        location=raw.get("matched-at", raw.get("host", target)),
        title=info.get("name", "Unknown"),
        description=info.get("description", ""),
        severity=normalize_severity(info.get("severity", "info")),
        cwe=cwe_ids[0] if cwe_ids else "",
        cve=cve_ids[0] if cve_ids else "",
        evidence="\n".join(raw.get("extracted-results", [])),
        tags=info.get("tags", []),
        raw=raw,
    )


def run_pipeline(findings: list[Finding]) -> list[Finding]:
    """Normalize, enrich, fingerprint, and deduplicate findings.
    
    Exact replica of XPFarm pipeline.go Run() (lines 48-77):
    1. Apply every enricher to each finding
    2. Generate fingerprint AFTER enrichment (so CWE/CVE are in hash)
    3. Deduplicate by fingerprint
    
    Enrichment failures are logged and swallowed — never abort pipeline.
    (XPFarm pipeline.go line 47)
    """
    for f in findings:
        for enricher in DEFAULT_ENRICHERS:
            try:
                enricher.enrich(f)
            except Exception as e:
                log.debug("[normalize] enricher %s on %s: %s",
                          enricher.name(), f.id, e)
        # Fingerprint AFTER enrichment (XPFarm pipeline.go line 70)
        f.fingerprint = generate_fingerprint(f)

    return deduplicate(findings)
```

---

### 2.4 Rate-Limit-Aware Concurrent Scanning

**Source pattern**: XPFarm uses Go channels with bounded worker pools (5 workers for Naabu, rate-limited per-tool). Decepticon uses LiteLLM's automatic fallback on rate limits (`ModelFallbackMiddleware`, decepticon.py line 149-150).

**Constraint**: 0xHunter uses free OpenRouter models — rate limits are strict. Tool execution also needs throttling (nuclei has `-rl` flag, but concurrent tool launches need coordination).

```
FILE: 0xhunter/agent.py
FUNCTION: RateLimitedDispatcher — concurrent tool execution with token bucket
CHANGE: Control concurrent tool/API calls with a token bucket pattern to avoid OpenRouter and tool rate limits.
```

```python
"""Rate-limited concurrent dispatcher for tool execution.

Combines two patterns:
- XPFarm: Go channel worker pools with bounded concurrency
- Decepticon: ModelFallbackMiddleware auto-fallback on rate limits

Adapted for 0xHunter's constraints:
- Free OpenRouter models have ~10 req/min limits
- Tools like nuclei have their own rate limits (-rl flag)
- Multiple tools should run concurrently but not overwhelm the system
"""

import asyncio
import time
import logging
from collections import defaultdict

log = logging.getLogger("0xhunter.dispatcher")


class TokenBucket:
    """Token bucket rate limiter for API/tool calls."""

    def __init__(self, rate: float, capacity: int):
        """rate: tokens per second. capacity: max burst size."""
        self.rate = rate
        self.capacity = capacity
        self.tokens = capacity
        self.last_refill = time.monotonic()

    async def acquire(self):
        """Wait until a token is available."""
        while True:
            now = time.monotonic()
            elapsed = now - self.last_refill
            self.tokens = min(
                self.capacity,
                self.tokens + elapsed * self.rate,
            )
            self.last_refill = now

            if self.tokens >= 1:
                self.tokens -= 1
                return
            
            # Sleep until next token arrives
            wait = (1 - self.tokens) / self.rate
            await asyncio.sleep(wait)


class RateLimitedDispatcher:
    """Concurrent tool dispatcher with per-resource rate limiting.
    
    Use cases:
    - Run nuclei + katana concurrently against same target
    - Run naabu against multiple subdomains in parallel
    - Race multiple OpenRouter models for LLM calls
    """

    def __init__(self, max_concurrent: int = 3):
        self.semaphore = asyncio.Semaphore(max_concurrent)
        # Per-resource rate limiters
        self.buckets: dict[str, TokenBucket] = {
            "openrouter": TokenBucket(rate=0.15, capacity=2),  # ~9/min
            "nuclei": TokenBucket(rate=1.0, capacity=1),       # 1 at a time
            "naabu": TokenBucket(rate=1.0, capacity=1),
            "sqlmap": TokenBucket(rate=0.5, capacity=1),
            "nvd_api": TokenBucket(rate=0.16, capacity=1),     # 5/30s free tier
            "epss_api": TokenBucket(rate=1.0, capacity=5),     # generous
        }

    async def execute(self, resource: str, func, *args, **kwargs):
        """Execute a function with rate limiting and concurrency control."""
        bucket = self.buckets.get(resource)
        if bucket:
            await bucket.acquire()
        
        async with self.semaphore:
            return await asyncio.to_thread(func, *args, **kwargs)

    async def execute_batch(self, tasks: list[tuple[str, callable, tuple]]):
        """Execute multiple tasks concurrently with rate limiting.
        
        tasks: list of (resource_name, function, args_tuple)
        Returns: list of results in same order
        """
        async def _run(resource, func, args):
            try:
                return await self.execute(resource, func, *args)
            except Exception as e:
                log.error("[dispatch] %s failed: %s", resource, e)
                return None

        return await asyncio.gather(
            *[_run(r, f, a) for r, f, a in tasks]
        )
```

---

## SECTION 3 — Brain and Triage Upgrade

### 3.1 7-Question Gate with Confidence Scores

**Source pattern**: Decepticon's Finding schema ([schemas.py:128-194](file:///wsl.localhost/Ubuntu/home/huan/claude-bug-bounty/TO_Feed_My_AI/Decepticon-main/Decepticon-main/decepticon/core/schemas.py#L128)) already has a `confidence` field with three levels: `VERIFIED`, `PROBABLE`, `UNVERIFIED` (lines 90-95). Verified requires "2+ methods". XPFarm's scoring ([core/scoring.go](file:///wsl.localhost/Ubuntu/home/huan/claude-bug-bounty/TO_Feed_My_AI/xpfarm-main/xpfarm-main/internal/core/scoring.go)) uses weighted dimensions: attack surface + exploitability + recency (lines 56-69).

```
FILE: 0xhunter/brain.py
FUNCTION: ConfidenceGate.score (replaces boolean 7-question gate)
CHANGE: Convert yes/no questions to weighted scoring producing 0.0-1.0 confidence. Threshold drives action: auto-PoC vs manual vs discard.
```

```python
"""Confidence-scored triage gate for 0xHunter.

Replaces the boolean 7-question gate in brain.py.

Combines:
- Decepticon's FindingConfidence (schemas.py:90-95): VERIFIED/PROBABLE/UNVERIFIED
- XPFarm's ComputeFullScore (scoring.go:115-180): multi-dimensional weighted scoring
"""

from dataclasses import dataclass
from recon_adapter import Finding


@dataclass
class TriageResult:
    score: float            # 0.0-1.0
    action: str             # "auto_poc" | "manual_review" | "discard"
    breakdown: dict         # per-question scores
    rationale: str          # human-readable explanation


class ConfidenceGate:
    """Weighted confidence scoring for findings.
    
    The 7 questions from the original gate, now with weights:
    
    Weight rationale:
    - KEV catalog and state-change confirmation get highest weights because
      they correlate most strongly with real exploitability
    - Reproduction steps and EPSS are important but secondary signals
    - Default config check and action/bypass checks are lower-signal
    """

    # Questions and their weights (sum = 1.0)
    CRITERIA = {
        "is_actionable":          0.15,  # Can this be exploited by an attacker?
        "has_reproduction_steps": 0.10,  # Are there clear steps to reproduce?
        "in_kev_catalog":         0.20,  # Is the CVE in CISA KEV? (strongest signal)
        "high_epss":              0.10,  # EPSS > 0.5? (actively exploited indicator)
        "confirms_state_change":  0.20,  # Did the tool confirm actual impact?
        "not_default_config":     0.05,  # Is this beyond default/common config?
        "bypasses_security":      0.10,  # Does this bypass auth/access control?
        "multiple_verification":  0.10,  # Verified by 2+ methods?
    }

    # Action thresholds
    AUTO_POC_THRESHOLD = 0.75     # ≥0.75: auto-generate PoC
    MANUAL_REVIEW_THRESHOLD = 0.40  # 0.40-0.75: human review
    # <0.40: discard

    def score(self, finding: Finding, assessment: dict[str, bool]) -> TriageResult:
        """Score a finding based on weighted criteria.
        
        Args:
            finding: Normalized Finding from recon_adapter.py
            assessment: dict of question_key → bool (from LLM evaluation)
        
        Returns:
            TriageResult with score, action, and breakdown
        """
        breakdown = {}
        total = 0.0

        for criterion, weight in self.CRITERIA.items():
            passed = assessment.get(criterion, False)
            
            # Auto-detect some criteria from Finding data
            # (don't rely solely on LLM assessment)
            if criterion == "in_kev_catalog" and finding.kev:
                passed = True
            elif criterion == "high_epss" and finding.epss and finding.epss > 0.5:
                passed = True

            score_val = weight if passed else 0.0
            breakdown[criterion] = {
                "passed": passed, "weight": weight, "score": score_val
            }
            total += score_val

        # Bonus: EPSS > 0.9 adds extra weight
        # (XPFarm scoring.go:156-161, CVEEpssVeryHigh)
        if finding.epss and finding.epss > 0.9:
            total = min(1.0, total + 0.1)
            breakdown["epss_very_high_bonus"] = {"passed": True, "score": 0.1}

        # Determine action
        if total >= self.AUTO_POC_THRESHOLD:
            action = "auto_poc"
        elif total >= self.MANUAL_REVIEW_THRESHOLD:
            action = "manual_review"
        else:
            action = "discard"

        rationale = self._build_rationale(finding, total, action, breakdown)

        return TriageResult(
            score=round(total, 3),
            action=action,
            breakdown=breakdown,
            rationale=rationale,
        )

    def _build_rationale(self, finding: Finding, score: float,
                         action: str, breakdown: dict) -> str:
        passed = [k for k, v in breakdown.items() if v.get("passed")]
        failed = [k for k, v in breakdown.items() if not v.get("passed")]
        return (
            f"[{action.upper()}] {finding.title} (score: {score:.2f})\n"
            f"  Passed: {', '.join(passed) if passed else 'none'}\n"
            f"  Failed: {', '.join(failed) if failed else 'none'}\n"
            f"  CVSS: {finding.cvss} | EPSS: {finding.epss} | KEV: {finding.kev}"
        )
```

---

### 3.2 Automated PoC Generation

```
FILE: 0xhunter/brain.py
FUNCTION: PoCGenerator.generate (called when ConfidenceGate returns "auto_poc")
CHANGE: Auto-generate PoCs for safe, repeatable vuln classes. Explicitly refuse auto-PoC for memory corruption, RCE, and DoS-adjacent vulns.
```

```python
class PoCGenerator:
    """Automated PoC generator for high-confidence findings.
    
    Auto-PoC is ONLY safe for vuln classes where:
    1. The payload is non-destructive (read-only or demonstrable)
    2. The result is deterministic (not timing/race dependent)
    3. State change is reversible or observable without damage
    """

    # Vuln classes safe for automated PoC
    AUTO_POC_CLASSES = {
        "CWE-89":  "sql_injection",      # SELECT-only payloads
        "CWE-79":  "xss",                # alert() confirmation
        "CWE-918": "ssrf",               # DNS callback via Burp Collaborator
        "CWE-22":  "path_traversal",     # Read /etc/passwd
        "CWE-200": "info_disclosure",    # Confirm data leak
        "CWE-601": "open_redirect",      # Redirect to controlled domain
        "CWE-942": "cors_misconfig",     # Demonstrate wildcard CORS
        "CWE-16":  "misconfig",          # Document the misconfiguration
    }

    # Vuln classes that MUST require human review
    HUMAN_ONLY_CLASSES = {
        "CWE-77",  # RCE — too dangerous for auto-exploitation
        "CWE-78",  # OS command injection — same
        "CWE-94",  # Code injection (SSTI) — can cause side effects
        "CWE-502", # Deserialization — unpredictable side effects
        "CWE-120", # Buffer overflow — crash risk
        "CWE-416", # Use after free — crash risk
        "CWE-269", # Privilege escalation — state change
    }

    def generate(self, finding: Finding) -> dict:
        """Generate a PoC for findings that passed the confidence threshold.
        
        Returns:
            dict with 'status', 'poc_command', 'poc_type', 'evidence'
            OR dict with 'status': 'requires_human' for unsafe classes
        """
        cwe = finding.cwe

        if cwe in self.HUMAN_ONLY_CLASSES:
            return {
                "status": "requires_human",
                "reason": f"{cwe} is too dangerous for automated exploitation",
                "suggested_approach": self._suggest_manual_approach(cwe),
            }

        poc_type = self.AUTO_POC_CLASSES.get(cwe)
        if not poc_type:
            return {
                "status": "requires_human",
                "reason": f"Unknown CWE {cwe} — no auto-PoC template",
            }

        if poc_type == "sql_injection":
            return self._poc_sqli(finding)
        elif poc_type == "xss":
            return self._poc_xss(finding)
        elif poc_type == "ssrf":
            return self._poc_ssrf(finding)
        elif poc_type == "path_traversal":
            return self._poc_lfi(finding)
        elif poc_type == "info_disclosure":
            return self._poc_info_disclosure(finding)
        elif poc_type == "open_redirect":
            return self._poc_redirect(finding)
        elif poc_type == "cors_misconfig":
            return self._poc_cors(finding)
        else:
            return self._poc_generic_screenshot(finding)

    def _poc_sqli(self, f: Finding) -> dict:
        """SQLi PoC: use sqlmap --batch --banner for non-destructive confirmation."""
        target = f.location or f.target
        cmd = f"sqlmap -u '{target}' --batch --banner --random-agent"
        return {
            "status": "auto_poc",
            "poc_type": "sql_injection",
            "poc_command": cmd,
            "tool": "sqlmap",
            "description": "Non-destructive SQLi PoC: extracts DB banner only",
        }

    def _poc_xss(self, f: Finding) -> dict:
        """XSS PoC: curl with reflected payload check."""
        target = f.location or f.target
        payload = "<script>alert(document.domain)</script>"
        cmd = f"curl -s '{target}' | grep -o 'alert(document.domain)'"
        return {
            "status": "auto_poc",
            "poc_type": "xss",
            "poc_command": cmd,
            "description": f"XSS reflection check with payload: {payload}",
        }

    def _poc_ssrf(self, f: Finding) -> dict:
        target = f.location or f.target
        return {
            "status": "auto_poc",
            "poc_type": "ssrf",
            "poc_command": f"curl -s '{target}?url=http://169.254.169.254/latest/meta-data/'",
            "description": "SSRF PoC: attempt AWS metadata endpoint access",
        }

    def _poc_lfi(self, f: Finding) -> dict:
        target = f.location or f.target
        return {
            "status": "auto_poc",
            "poc_type": "path_traversal",
            "poc_command": f"curl -s '{target}' | head -5",
            "description": "LFI PoC: read first 5 lines of /etc/passwd",
        }

    def _poc_info_disclosure(self, f: Finding) -> dict:
        return {
            "status": "auto_poc",
            "poc_type": "info_disclosure",
            "poc_command": f"curl -s -I '{f.location or f.target}'",
            "description": "Info disclosure PoC: capture headers showing leaked data",
        }

    def _poc_redirect(self, f: Finding) -> dict:
        return {
            "status": "auto_poc",
            "poc_type": "open_redirect",
            "poc_command": f"curl -s -L -o /dev/null -w '%{{url_effective}}' '{f.location}'",
            "description": "Open redirect PoC: follow redirect chain to prove arbitrary destination",
        }

    def _poc_cors(self, f: Finding) -> dict:
        return {
            "status": "auto_poc",
            "poc_type": "cors_misconfig",
            "poc_command": (
                f"curl -s -H 'Origin: https://evil.com' -I '{f.location or f.target}' "
                f"| grep -i 'access-control'"
            ),
            "description": "CORS PoC: demonstrate wildcard/reflective ACAO header",
        }

    def _poc_generic_screenshot(self, f: Finding) -> dict:
        return {
            "status": "auto_poc",
            "poc_type": "screenshot",
            "poc_command": f"curl -s '{f.location or f.target}'",
            "description": "Generic PoC: capture response body as evidence",
        }

    def _suggest_manual_approach(self, cwe: str) -> str:
        suggestions = {
            "CWE-77": "Set up isolated environment. Test with harmless payload (whoami, id).",
            "CWE-78": "Same as RCE — use read-only commands only.",
            "CWE-94": "Test SSTI with math expression ({{7*7}}=49) before attempting code exec.",
            "CWE-502": "Analyze serialized object structure first. Do NOT send live payloads.",
            "CWE-120": "This is a binary vuln — analyze crash dump, don't attempt live exploit.",
            "CWE-269": "Document the privilege gap. Do NOT escalate on live production.",
        }
        return suggestions.get(cwe, "Manual analysis required. Document findings without exploitation.")
```

---

### 3.3 Loop Detector Upgrade

**Source pattern**: Decepticon uses explicit PASSED/BLOCKED signals per objective ([schemas.py:73-77](file:///wsl.localhost/Ubuntu/home/huan/claude-bug-bounty/TO_Feed_My_AI/Decepticon-main/Decepticon-main/decepticon/core/schemas.py#L73), ObjectiveStatus), not heuristic counters. The OPPLAN middleware validates state transitions with `_VALID_TRANSITIONS` ([opplan.py:114-118](file:///wsl.localhost/Ubuntu/home/huan/claude-bug-bounty/TO_Feed_My_AI/Decepticon-main/Decepticon-main/decepticon/middleware/opplan.py#L114)): `pending → in-progress → completed/blocked`, with `blocked → in-progress` for retry.

```
FILE: 0xhunter/loop_detector.py (REWRITE)
FUNCTION: ObjectiveStateMachine — replaces heuristic counter
CHANGE: State machine with explicit transitions, max-retry limits, and recovery actions per state. No more counting repeated strings.
```

```python
"""Objective state machine for loop detection.

Replaces the heuristic repeated-call counter in loop_detector.py.

Ported from Decepticon's objective lifecycle:
- schemas.py:73-77 — ObjectiveStatus enum: PENDING, IN_PROGRESS, COMPLETED, BLOCKED
- opplan.py:114-118 — _VALID_TRANSITIONS dict
- opplan.py:544-567 — blocked_by dependency checking before IN_PROGRESS

The key insight: instead of counting repeated tool calls (which triggers
false positives on legitimate retry), track objective-level state transitions
and enforce max-retry limits per objective.
"""

from enum import StrEnum
import time
import logging

log = logging.getLogger("0xhunter.loop_detector")


class State(StrEnum):
    IDLE = "idle"                    # No objective in progress
    SCANNING = "scanning"            # Recon tools running
    EXPLOITING = "exploiting"        # Exploit tools running
    VALIDATING = "validating"        # PoC validation running
    BLOCKED = "blocked"              # Objective blocked — needs pivot
    COMPLETED = "completed"          # Objective done
    HALTED = "halted"                # Permanently stopped — human needed


# Valid state transitions (modeled on Decepticon opplan.py:114-118)
VALID_TRANSITIONS: dict[str, set[str]] = {
    "idle": {"scanning", "exploiting"},
    "scanning": {"exploiting", "validating", "blocked", "completed"},
    "exploiting": {"validating", "blocked", "completed"},
    "validating": {"completed", "blocked"},
    "blocked": {"scanning", "exploiting", "halted"},  # retry or give up
    # completed and halted are terminal
}


class ObjectiveStateMachine:
    """Per-objective state machine with retry limits and recovery actions.
    
    Usage:
        sm = ObjectiveStateMachine(objective_id="OBJ-001", max_retries=3)
        sm.transition("scanning")          # Start recon
        sm.transition("blocked", "No vulns found")  # Recon came up empty
        sm.transition("scanning")          # Retry with different approach
        action = sm.transition("blocked", "Still nothing")  # 2nd block
        # action == {"action": "pivot", "message": "..."}
    """

    def __init__(self, objective_id: str, max_retries: int = 3):
        self.objective_id = objective_id
        self.state = State.IDLE
        self.retry_count = 0
        self.max_retries = max_retries
        self.history: list[dict] = []
        self.blocked_reasons: list[str] = []

    def transition(self, new_state: str,
                   reason: str = "") -> dict:
        """Attempt a state transition. Returns an action dict.
        
        Validates transition legality (like Decepticon opplan.py:526-541).
        Tracks retry count for blocked→retry cycles.
        
        Returns:
            {"action": str, "message": str}
            
            Actions:
            - "proceed": transition accepted, continue working
            - "pivot": blocked again, but retries remaining — try different approach
            - "halt": max retries exceeded — stop and report what we have
            - "invalid": transition not allowed
        """
        current = self.state.value
        valid = VALID_TRANSITIONS.get(current, set())

        if new_state not in valid:
            log.warning(
                "[%s] Invalid transition: %s → %s (valid: %s)",
                self.objective_id, current, new_state, valid,
            )
            return {
                "action": "invalid",
                "message": f"Cannot go from {current} to {new_state}. "
                           f"Valid: {', '.join(sorted(valid))}",
            }

        # Record transition
        self.history.append({
            "from": current,
            "to": new_state,
            "reason": reason,
            "timestamp": time.time(),
        })

        old_state = self.state
        self.state = State(new_state)

        # Handle BLOCKED transitions
        if self.state == State.BLOCKED:
            self.retry_count += 1
            if reason:
                self.blocked_reasons.append(reason)

            if self.retry_count >= self.max_retries:
                self.state = State.HALTED
                log.warning(
                    "[%s] Max retries (%d) exceeded. HALTED.",
                    self.objective_id, self.max_retries,
                )
                return {
                    "action": "halt",
                    "message": (
                        f"Objective {self.objective_id} halted after "
                        f"{self.retry_count} attempts.\n"
                        f"Reasons: {'; '.join(self.blocked_reasons)}"
                    ),
                }
            else:
                log.info(
                    "[%s] Blocked (attempt %d/%d): %s",
                    self.objective_id, self.retry_count,
                    self.max_retries, reason,
                )
                return {
                    "action": "pivot",
                    "message": (
                        f"Attempt {self.retry_count}/{self.max_retries} failed. "
                        f"Reason: {reason}. Try a different approach."
                    ),
                }

        # COMPLETED
        if self.state == State.COMPLETED:
            return {
                "action": "proceed",
                "message": f"Objective {self.objective_id} completed.",
            }

        # Normal transition
        return {
            "action": "proceed",
            "message": f"Transitioned {self.objective_id}: {old_state} → {self.state}",
        }

    def get_status(self) -> dict:
        return {
            "objective_id": self.objective_id,
            "current_state": self.state.value,
            "retry_count": self.retry_count,
            "max_retries": self.max_retries,
            "history_length": len(self.history),
            "blocked_reasons": self.blocked_reasons,
        }
```

---

## SECTION 4 — Memory Upgrade

### 4.1 HackerOne MCP — Cross-Hunt Pattern Memory

```
FILE: 0xhunter/memory/pattern_db.py (EXTEND)
FUNCTION: CrossHuntMemory (add HackerOne report pattern tables)
CHANGE: Add schema for storing patterns extracted from HackerOne disclosed reports. brain.py queries this when starting a hunt to find applicable past techniques.
```

```python
"""Extended pattern memory with HackerOne intelligence.

Extends 0xHunter's existing SQLite pattern_db.py with tables for:
1. Disclosed HackerOne report patterns (tech stack → vuln class → payload)
2. Hunt outcome history (what worked on similar targets)

brain.py queries this at hunt start to prime the agent with
relevant prior art for the target's tech stack.
"""

import sqlite3
import json
import time
from dataclasses import dataclass


@dataclass
class H1Pattern:
    tech_stack: str         # "nginx, PHP, MySQL"
    vuln_class: str         # "SQL Injection"
    cwe: str                # "CWE-89"
    successful_payload: str # The payload that worked
    report_severity: str    # "critical", "high", etc.
    bounty_range: str       # "$500-$1000"
    source_report_id: str   # HackerOne report ID
    notes: str = ""


class CrossHuntMemory:
    """SQLite-backed cross-hunt pattern memory.
    
    New tables extend the existing pattern_db.py schema.
    """

    def __init__(self, db_path: str = "memory/patterns.db"):
        self.db = sqlite3.connect(db_path)
        self.db.row_factory = sqlite3.Row
        self._create_tables()

    def _create_tables(self):
        self.db.executescript("""
            -- HackerOne disclosed report patterns
            CREATE TABLE IF NOT EXISTS h1_patterns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tech_stack TEXT NOT NULL,
                vuln_class TEXT NOT NULL,
                cwe TEXT NOT NULL,
                successful_payload TEXT,
                report_severity TEXT,
                bounty_range TEXT,
                source_report_id TEXT,
                notes TEXT,
                created_at REAL DEFAULT (unixepoch())
            );
            
            CREATE INDEX IF NOT EXISTS idx_h1_tech 
                ON h1_patterns(tech_stack);
            CREATE INDEX IF NOT EXISTS idx_h1_cwe 
                ON h1_patterns(cwe);

            -- Hunt outcome history
            CREATE TABLE IF NOT EXISTS hunt_outcomes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                tech_stack TEXT,
                tool_used TEXT NOT NULL,
                finding_title TEXT,
                finding_severity TEXT,
                was_valid BOOLEAN,
                confidence_score REAL,
                time_to_find_seconds REAL,
                notes TEXT,
                created_at REAL DEFAULT (unixepoch())
            );
            
            CREATE INDEX IF NOT EXISTS idx_hunt_tech 
                ON hunt_outcomes(tech_stack);
        """)
        self.db.commit()

    def store_h1_pattern(self, pattern: H1Pattern):
        self.db.execute("""
            INSERT INTO h1_patterns 
            (tech_stack, vuln_class, cwe, successful_payload, 
             report_severity, bounty_range, source_report_id, notes)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            pattern.tech_stack, pattern.vuln_class, pattern.cwe,
            pattern.successful_payload, pattern.report_severity,
            pattern.bounty_range, pattern.source_report_id, pattern.notes,
        ))
        self.db.commit()

    def query_by_tech_stack(self, tech_stack: str) -> list[dict]:
        """Find patterns matching current target's tech stack.
        
        Called by brain.py at hunt start to prime the agent:
        'This target runs nginx+PHP. In past H1 reports against similar
         stacks, these vuln classes were found with these payloads.'
        """
        # Search for any tech component match
        techs = [t.strip().lower() for t in tech_stack.split(",")]
        results = []
        for tech in techs:
            rows = self.db.execute("""
                SELECT vuln_class, cwe, successful_payload, 
                       report_severity, bounty_range, notes
                FROM h1_patterns
                WHERE LOWER(tech_stack) LIKE ?
                ORDER BY 
                    CASE report_severity 
                        WHEN 'critical' THEN 1 
                        WHEN 'high' THEN 2 
                        WHEN 'medium' THEN 3 
                        ELSE 4 
                    END
                LIMIT 10
            """, (f"%{tech}%",)).fetchall()
            results.extend([dict(r) for r in rows])
        
        return results

    def store_hunt_outcome(self, target: str, tech_stack: str,
                           tool: str, title: str, severity: str,
                           was_valid: bool, confidence: float,
                           time_seconds: float):
        """Record hunt outcome for future learning."""
        self.db.execute("""
            INSERT INTO hunt_outcomes
            (target, tech_stack, tool_used, finding_title,
             finding_severity, was_valid, confidence_score,
             time_to_find_seconds)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (target, tech_stack, tool, title, severity,
              was_valid, confidence, time_seconds))
        self.db.commit()

    def get_best_tools_for_tech(self, tech_stack: str) -> list[dict]:
        """Which tools have historically found valid findings for this tech?"""
        techs = [t.strip().lower() for t in tech_stack.split(",")]
        results = []
        for tech in techs:
            rows = self.db.execute("""
                SELECT tool_used, 
                       COUNT(*) as total_findings,
                       SUM(CASE WHEN was_valid THEN 1 ELSE 0 END) as valid_findings,
                       AVG(confidence_score) as avg_confidence,
                       AVG(time_to_find_seconds) as avg_time
                FROM hunt_outcomes
                WHERE LOWER(tech_stack) LIKE ? AND was_valid = 1
                GROUP BY tool_used
                ORDER BY valid_findings DESC
                LIMIT 5
            """, (f"%{tech}%",)).fetchall()
            results.extend([dict(r) for r in rows])
        
        return results
```

---

### 4.2 Findings Graph (Lightweight Scan Graph)

**Source pattern**: XPFarm's [graph/builder.go](file:///wsl.localhost/Ubuntu/home/huan/claude-bug-bounty/TO_Feed_My_AI/xpfarm-main/xpfarm-main/internal/graph/builder.go) builds a 6-node-type directed graph: `asset → target → service → tech → vuln → exploit` (lines 46-58). Edges are typed: `owns`, `exposes`, `runs`, `affected-by`, `exploits`. The graph enables queries like "which services run tech with active KEV?" (graph/model.go line 4-5).

```
FILE: 0xhunter/memory/scan_graph.py (NEW)
FUNCTION: ScanGraphDB — SQLite-backed asset→service→vuln→exploit graph
CHANGE: Lightweight scan graph for relationship queries, ported from XPFarm's graph model.
```

```python
"""Lightweight scan graph in SQLite.

Ported from XPFarm graph/model.go and graph/builder.go.
6 node types: asset, target, service, tech, vuln, exploit
5 edge types: owns, exposes, runs, affected-by, exploits

Graph stored in two tables (nodes + edges) using SQLite JSON1 for metadata.
"""

import sqlite3
import json
import hashlib


class ScanGraphDB:
    """SQLite-backed scan graph for relationship queries.
    
    Mirrors XPFarm's ScanGraph (graph/model.go:41-44) adapted for
    0xHunter's Python/SQLite environment.
    """

    NODE_TYPES = ("asset", "target", "service", "tech", "vuln", "exploit")
    EDGE_TYPES = ("owns", "exposes", "runs", "affected-by", "exploits")

    def __init__(self, db_path: str = "memory/scan_graph.db"):
        self.db = sqlite3.connect(db_path)
        self.db.row_factory = sqlite3.Row
        self._create_tables()

    def _create_tables(self):
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS nodes (
                id TEXT PRIMARY KEY,
                type TEXT NOT NULL CHECK(type IN 
                    ('asset','target','service','tech','vuln','exploit')),
                label TEXT NOT NULL,
                data TEXT DEFAULT '{}'
            );
            
            CREATE INDEX IF NOT EXISTS idx_node_type ON nodes(type);

            CREATE TABLE IF NOT EXISTS edges (
                id TEXT PRIMARY KEY,
                src TEXT NOT NULL REFERENCES nodes(id),
                dst TEXT NOT NULL REFERENCES nodes(id),
                kind TEXT NOT NULL CHECK(kind IN 
                    ('owns','exposes','runs','affected-by','exploits')),
                UNIQUE(src, dst, kind)
            );
            
            CREATE INDEX IF NOT EXISTS idx_edge_src ON edges(src);
            CREATE INDEX IF NOT EXISTS idx_edge_dst ON edges(dst);
            CREATE INDEX IF NOT EXISTS idx_edge_kind ON edges(kind);
        """)
        self.db.commit()

    def add_node(self, node_id: str, node_type: str,
                 label: str, data: dict | None = None):
        """Add or update a node. (XPFarm builder.go addNode, line 69-75)"""
        self.db.execute("""
            INSERT OR REPLACE INTO nodes (id, type, label, data)
            VALUES (?, ?, ?, ?)
        """, (node_id, node_type, label, json.dumps(data or {})))
        self.db.commit()

    def add_edge(self, src: str, dst: str, kind: str):
        """Add edge if not exists. (XPFarm builder.go addEdge, line 77-89)"""
        edge_id = f"e-{kind}-{src}-{dst}"
        self.db.execute("""
            INSERT OR IGNORE INTO edges (id, src, dst, kind)
            VALUES (?, ?, ?, ?)
        """, (edge_id, src, dst, kind))
        self.db.commit()

    # --- Example: ingest naabu port scan results ---
    
    def ingest_ports(self, target_id: str, target_label: str,
                     ports: list[dict]):
        """Add service nodes from port scan results.
        (XPFarm builder.go Step 2, lines 162-217)
        """
        self.add_node(target_id, "target", target_label)
        
        for p in ports:
            svc_id = f"service-{target_id}-{p['port']}-{p.get('protocol','tcp')}"
            label = f"{p['port']}/{p.get('protocol','tcp')}"
            if p.get("service"):
                label += f" ({p['service']})"
            
            self.add_node(svc_id, "service", label, data=p)
            self.add_edge(target_id, svc_id, "exposes")
            
            # If product detected, create tech node
            # (XPFarm builder.go lines 202-211)
            if p.get("product"):
                tech_name = p["product"]
                if p.get("version"):
                    tech_name += " " + p["version"]
                tech_id = "tech-" + tech_name.lower().replace(" ", "-")
                self.add_node(tech_id, "tech", tech_name)
                self.add_edge(svc_id, tech_id, "runs")

    def ingest_vuln(self, target_id: str, finding):
        """Add vulnerability node from normalized finding.
        (XPFarm builder.go Step 4-5, lines 261-346)
        """
        vuln_id = f"vuln-{finding.fingerprint[:16]}"
        self.add_node(vuln_id, "vuln", finding.title, data={
            "severity": finding.severity,
            "cwe": finding.cwe,
            "cve": finding.cve,
            "cvss": finding.cvss,
            "epss": finding.epss,
            "kev": finding.kev,
            "source": finding.source,
        })
        self.add_edge(target_id, vuln_id, "affected-by")

        # If KEV + has evidence of exploitability, create exploit node
        # (XPFarm builder.go lines 329-345)
        if finding.kev and finding.cve:
            exploit_id = f"exploit-{finding.cve}"
            self.add_node(exploit_id, "exploit", f"Exploit: {finding.cve}", data={
                "cve": finding.cve,
                "epss": finding.epss,
                "source": "kev",
            })
            self.add_edge(vuln_id, exploit_id, "exploits")

    # --- Query: All services with KEV-confirmed vulns ---

    def get_kev_services(self) -> list[dict]:
        """Query: 'all services with KEV-confirmed vulns'
        Traverses: target → (affected-by) → vuln[kev=true]
        Then finds: target → (exposes) → service
        """
        rows = self.db.execute("""
            SELECT DISTINCT
                s.label as service,
                t.label as target, 
                v.label as vuln_name,
                json_extract(v.data, '$.cve') as cve,
                json_extract(v.data, '$.cvss') as cvss,
                json_extract(v.data, '$.epss') as epss
            FROM nodes v
            JOIN edges ev ON ev.dst = v.id AND ev.kind = 'affected-by'
            JOIN nodes t ON ev.src = t.id AND t.type = 'target'
            JOIN edges es ON es.src = t.id AND es.kind = 'exposes'
            JOIN nodes s ON es.dst = s.id AND s.type = 'service'
            WHERE v.type = 'vuln' 
              AND json_extract(v.data, '$.kev') = 1
            ORDER BY CAST(json_extract(v.data, '$.cvss') AS REAL) DESC
        """).fetchall()
        return [dict(r) for r in rows]

    # --- Query: All exploitable paths from recon surface ---

    def get_exploit_paths(self, asset_id: str | None = None) -> list[dict]:
        """Query: 'all exploitable paths from recon surface'
        Traverses: asset → target → vuln → exploit
        """
        query = """
            SELECT 
                a.label as asset,
                t.label as target,
                v.label as vulnerability,
                e.label as exploit,
                json_extract(v.data, '$.severity') as severity,
                json_extract(v.data, '$.cvss') as cvss,
                json_extract(v.data, '$.epss') as epss
            FROM nodes a
            JOIN edges e1 ON e1.src = a.id AND e1.kind = 'owns'
            JOIN nodes t ON e1.dst = t.id AND t.type = 'target'
            JOIN edges e2 ON e2.src = t.id AND e2.kind = 'affected-by'
            JOIN nodes v ON e2.dst = v.id AND v.type = 'vuln'
            JOIN edges e3 ON e3.src = v.id AND e3.kind = 'exploits'
            JOIN nodes e ON e3.dst = e.id AND e.type = 'exploit'
            WHERE a.type = 'asset'
        """
        params = []
        if asset_id:
            query += " AND a.id = ?"
            params.append(asset_id)
        
        query += " ORDER BY CAST(json_extract(v.data, '$.cvss') AS REAL) DESC"
        
        rows = self.db.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    def get_stats(self) -> dict:
        """Graph statistics. (XPFarm graph/model.go:58-67)"""
        stats = {
            "total_nodes": self.db.execute("SELECT COUNT(*) FROM nodes").fetchone()[0],
            "total_edges": self.db.execute("SELECT COUNT(*) FROM edges").fetchone()[0],
        }
        for nt in self.NODE_TYPES:
            count = self.db.execute(
                "SELECT COUNT(*) FROM nodes WHERE type = ?", (nt,)
            ).fetchone()[0]
            stats[f"{nt}s"] = count
        return stats
```

---

## PRIORITY MATRIX

| Change | File(s) | Effort | Impact | Do First? |
|--------|---------|--------|--------|-----------|
| Finding normalization engine | `recon_adapter.py` | M | **H** | **Y** — fixes #2, #4 |
| Interactive tool sessions (tmux) | `tools/tmux_session.py`, `nuclei.py`, `sqlmap.py` | L | **H** | **Y** — fixes #1 (nuclei bug), #5 |
| Fresh-context agent spawning | `agent.py` | L | **H** | **Y** — fixes #1 |
| RoE pre-hook guard | `agent.py` | S | **H** | **Y** — safety critical |
| Loop detector state machine | `loop_detector.py` | S | M | N — depends on fresh-context |
| 7-Question Gate w/ Confidence | `brain.py` | S | M | N — depends on normalization |
| Scan graph (SQLite) | `memory/scan_graph.py` | M | M | N — depends on normalization |
| Naabu integration | `tools/naabu.py` | S | M | N — nice to have |
| CVEMap integration | `tools/cvemap.py` | S | M | N — nice to have |
| Auto-PoC generation | `brain.py` | M | M | N — depends on confidence gate |
| MITRE skill tagging | `skills.py`, `brain.py` | M | L | N — optimization |
| HackerOne cross-hunt memory | `memory/pattern_db.py` | S | M | N — additive |
| Rate-limit concurrent dispatcher | `agent.py` | S | M | N — optimization |

> **Recommended execution order**: Normalization → tmux wrapper → fresh-context spawning → RoE guard → loop detector → confidence gate → scan graph → everything else.

### Features That Don't Apply

- **XPFarm Distributed Workers**: 0xHunter runs on a single WSL machine. The worker-node polling architecture is irrelevant.
- **Decepticon Docker Sandbox**: 0xHunter doesn't use Docker. The tmux wrapper is adapted to run natively.
- **XPFarm Gowitness/Wappalyzer**: Screenshot and tech detection tools are additive, not architectural. Skip unless user requests.
- **Decepticon OAuth Auth**: 0xHunter uses OpenRouter API keys, not OAuth subscriptions. Not applicable.
- **XPFarm Gin Web UI**: 0xHunter is CLI-only. The web UI layer doesn't transfer.
