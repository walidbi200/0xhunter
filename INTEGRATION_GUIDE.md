# 0xHunter Upgrade — Integration Guide

Synthesized from 4 AI analyses (Gemini 2.5 Pro, Claude Opus 4.6, Claude, Codex).
Every file in this package maps to a specific gap identified in the real codebase.

---

## Files in this package

```
tools/tmux_session.py          # Replaces subprocess.run() across all tools
tools/recon_adapter_upgrade.py # Normalized Finding model + parsers + EPSS/KEV
tools/tool_wrappers.py         # nuclei, sqlmap, naabu, cvemap, ScopeGuard
orchestration.py               # SubAgentDispatcher + HuntPlan (fresh-context loop)
brain_upgrade.py               # LoopDetector state machine + TriageGate scorer
memory/findings_db.py          # FindingsDB + ScanGraphDB + CrossHuntMemory
skills.py                      # SkillIndex with MITRE tagging + lazy loading
```

---

## Step 1 — Fix the nuclei miscount bug (30 minutes)

**Codex Priority 5, all analyses agree: this is the highest-ROI fix.**

In `tools/hunt.py`, find every `subprocess.run()` call that invokes nuclei.
Replace with:

```python
# BEFORE (in tools/hunt.py around line 291):
result = subprocess.run(
    ["nuclei", "-u", target, ...],
    capture_output=True, text=True
)
output = result.stdout
# BUG: output includes startup banners like "[INF] nuclei-engine v3.x loaded"
# These were being counted as findings

# AFTER:
from tools.tool_wrappers import run_nuclei
findings = run_nuclei(target, severity="critical,high,medium")
# Returns: list of dicts, each a real finding with "template-id"
# No startup banners. No miscount.
```

The fix works because `TmuxSession.execute_and_parse_jsonl()` extracts only
text between PS1 markers, which excludes banners printed before the command runs.

---

## Step 2 — Add normalized findings (2-3 hours)

**Codex Priority 2: "recon_adapter.py is only a path shim."**

At the bottom of your existing `tools/recon_adapter.py`, add:

```python
# Append to tools/recon_adapter.py (don't change existing functions)

from tools.recon_adapter_upgrade import (
    NormalizedFinding,
    load_normalized_findings,
    normalize_severity,
    enrich_cve,
)

# New public function — use this everywhere instead of raw file reads:
def get_normalized_findings(target_dir: str) -> list[NormalizedFinding]:
    """Load, parse, dedup, and enrich all findings from a target's recon dir."""
    return load_normalized_findings(target_dir, enrich=True)
```

In `brain.py` around line 1615 (where it reads raw recon output), replace:

```python
# BEFORE:
raw_findings = open(findings_file).readlines()
# ... ad-hoc parsing ...

# AFTER:
from tools.recon_adapter import get_normalized_findings
findings = get_normalized_findings(f"recon/{target}")
# Each finding has: .severity, .title, .cve_id, .epss, .kev, .fingerprint
# Deduped, enriched, consistent severity naming across all tools
```

---

## Step 3 — Add SQLite finding storage (1-2 hours)

**XPFarm pattern: dedup by fingerprint, track lifecycle status.**

Create `memory/` directory if it doesn't exist, then:

```python
# In agent.py __init__ or wherever memory is initialized:
from memory.findings_db import FindingsDB, ScanGraphDB, CrossHuntMemory

self.findings_db = FindingsDB("memory/findings.db")
self.scan_graph = ScanGraphDB("memory/scan_graph.db")
self.cross_hunt = CrossHuntMemory("memory/cross_hunt.db")
```

After every normalized finding from recon:

```python
# In agent.py wherever findings are processed (around line 1816 per Codex):
for finding in findings:
    is_new = self.findings_db.save(finding)
    if is_new:
        self.scan_graph.ingest_finding(finding)

# Get high-priority findings for triage:
priority = self.findings_db.get_high_priority(target=self.target)
# Returns KEV findings, EPSS > 0.5, critical/high severity
```

---

## Step 4 — Wire the LoopDetector state machine (1 hour)

**Codex Priority 4: "LoopDetector uses sliding-window heuristics."**

The current `LoopDetector` is embedded in `agent.py` around line 4151.
Add the state machine alongside it:

```python
# In agent.py, add alongside existing LoopDetector:
from brain_upgrade import LoopDetector as StateMachineDetector

# Initialize per hunt:
self.loop_sm = StateMachineDetector(max_attempts=3)

# After each tool execution or objective attempt:
signal = "PASSED" if result and len(result) > 0 else "BLOCKED"
action = self.loop_sm.signal(
    objective_id=current_objective,
    signal=signal,
    reason="no findings returned" if signal == "BLOCKED" else "",
)

if action["action"] == "halt":
    log.warning("Objective halted: %s", action["message"])
    break  # move to next objective instead of spinning
elif action["action"] == "pivot":
    log.info("Pivoting: %s", action["message"])
    # Try a different tool or approach for same objective
```

---

## Step 5 — Add confidence scoring to brain.py triage (1-2 hours)

**Codex Priority 3: "triage_finding() returns (VERDICT, text) only."**

In `brain.py` around line 1854 where `triage_finding()` is defined:

```python
# Add alongside existing triage logic:
from brain_upgrade import TriageGate

triage_gate = TriageGate()

def triage_finding_scored(self, finding, agent_assessment: dict) -> tuple:
    """New: returns (score, routing, breakdown) instead of (VERDICT, text).

    agent_assessment is the agent's boolean answers to the 7 questions.
    Get this by asking the agent to respond to triage_gate.format_questions_prompt(finding).

    routing values:
      "auto_validate"  — attempt reproduction, queue for submission
      "human_review"   — queue for manual check
      "discard"        — skip this finding
    """
    result = triage_gate.evaluate(finding, agent_assessment)
    return result.score, result.routing, result.breakdown
```

For the agent to answer the 7 questions, add to the brain.py triage prompt:

```python
questions_prompt = triage_gate.format_questions_prompt(finding)
# Include this in the next agent call
# Parse the JSON response back into agent_assessment dict
```

---

## Step 6 — Replace the monolithic agent loop (half a day)

**All 4 analyses agree: this is the highest-impact architectural change.**

This requires the most work because you need to wire the `SubAgentDispatcher`
to your existing model race logic. The key is: each specialist gets a fresh
conversation with no prior chat history.

```python
# In agent.py, create a subclass:
from orchestration import SubAgentDispatcher, HuntPlan, build_default_objectives

class HunterDispatcher(SubAgentDispatcher):

    def _run_recon_agent(self, context: dict) -> dict:
        # Build fresh system prompt from context (no prior messages)
        system_prompt = self.build_phase_prompt("recon", context)

        # Use your EXISTING model race logic, but with fresh messages:
        fresh_messages = [{"role": "system", "content": system_prompt}]

        # Wire to your existing model_pool / OpenRouter race:
        response = self._race_models(fresh_messages, tools=RECON_TOOLS)

        # Parse the PASSED/BLOCKED signal from response
        if "OBJECTIVE PASSED:" in response:
            summary = response.split("OBJECTIVE PASSED:", 1)[1].strip()
            return {"status": "PASSED", "findings_summary": summary}
        else:
            reason = response.split("OBJECTIVE BLOCKED:", 1)[-1].strip()
            return {"status": "BLOCKED", "reason": reason}

    def _run_exploit_agent(self, context: dict) -> dict:
        # Same pattern, different system prompt + tool set
        system_prompt = self.build_phase_prompt("exploit", context)
        fresh_messages = [{"role": "system", "content": system_prompt}]
        response = self._race_models(fresh_messages, tools=EXPLOIT_TOOLS)
        # ... parse response ...

    def _race_models(self, messages, tools):
        # Your existing OpenRouter race logic here
        # (copy from current agent.py race implementation)
        pass


# Replace your main hunt loop:
plan = HuntPlan(
    target=target,
    scope=in_scope_domains,
    out_of_scope=out_of_scope_domains,
    objectives=build_default_objectives(target),
)
dispatcher = HunterDispatcher(plan, model_pool=self.model_pool)
dispatcher.run()
```

---

## Step 7 — Wire the skill system (2 hours)

**Codex Priority 10: skills exist on disk but are never loaded at runtime.**

```python
# In agent.py or brain.py __init__:
from skills import SkillIndex, create_starter_skills

# Create starter skills if they don't exist yet:
create_starter_skills()

# Initialize the index:
self.skills = SkillIndex("skills/")

# Add to system prompts (compact — ~200 tokens):
system_prompt += "\n\n" + self.skills.get_catalog_prompt()

# Add a tool the agent can call:
def load_skill(name: str) -> str:
    return self.skills.load_skill(name)

# Register load_skill as a tool in your ToolDispatcher
# The agent will call it when it needs full skill content
```

---

## Step 8 — Add naabu port scanning (30 minutes)

**Install first:**
```bash
go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
```

**Wire in:**
```python
# In your recon phase (tools/hunt.py or recon agent):
from tools.tool_wrappers import run_naabu

ports = run_naabu(target, ports="top-1000", rate_limit=500)
# Returns: [{"ip": "...", "port": 443, "protocol": "tcp"}, ...]

# Ingest into scan graph:
self.scan_graph.ingest_ports(target, ports)

# After scanning, query for interesting ports:
kev_services = self.scan_graph.get_kev_services()
# Returns services that have KEV-confirmed vulnerabilities
```

---

## Step 9 — Wire CrossHuntMemory to HackerOne MCP (1 hour)

```python
# When you get H1 disclosed reports via your existing MCP integration,
# store the patterns:
from memory.findings_db import CrossHuntMemory
cross_hunt = CrossHuntMemory()

cross_hunt.store_h1_pattern(
    tech_stack="nginx, PHP 8.1, MySQL",
    vuln_class="SQL Injection",
    cwe="CWE-89",
    payload_hint="id=1' OR '1'='1",
    severity="high",
    report_id="H1-123456",
)

# At hunt start, inject prior art into the recon agent context:
tech_stack = detect_tech_stack(target)  # from your existing tech detection
prior_art = cross_hunt.format_prior_art_prompt(tech_stack)
system_prompt += "\n\n" + prior_art
# Agent now knows: "On this tech stack, H1 reports showed SQLi 3 times before"
```

---

## Priority order (all 4 AIs agree)

| Step | Change | Effort | Impact | Do first? |
|------|--------|--------|--------|-----------|
| 1 | Fix nuclei miscount (tmux wrapper) | S | H | YES |
| 2 | Normalized Finding model | M | H | YES |
| 3 | SQLite findings storage | S | H | YES |
| 4 | Loop detector state machine | S | M | YES |
| 5 | Confidence scoring triage gate | S | M | Next |
| 6 | Fresh-context orchestration | L | H | Next |
| 7 | Skill system wire-in | S | M | Next |
| 8 | Naabu integration | S | M | Later |
| 9 | CrossHunt H1 memory | S | M | Later |

Steps 1-4 are independent of each other — do them in any order.
Steps 5-7 build on the normalized findings from Step 2.
Step 6 is the biggest change — save it for when Steps 1-5 are stable.

---

## Verification tests

After each step, verify with:

```bash
# Step 1 — nuclei fix:
# Run a scan and confirm finding count matches nuclei's own summary line
python3 -c "
from tools.tool_wrappers import run_nuclei
findings = run_nuclei('https://example.com', severity='info,low,medium,high,critical')
print(f'Findings: {len(findings)}')
for f in findings[:3]:
    print(f['template-id'], f['matched-at'])
"

# Step 2 — normalization:
python3 -c "
from tools.recon_adapter_upgrade import load_normalized_findings
findings = load_normalized_findings('recon/your-target')
for f in findings[:5]:
    print(f.severity, f.title, 'KEV:', f.kev, 'EPSS:', f.epss)
"

# Step 3 — SQLite storage:
python3 -c "
from memory.findings_db import FindingsDB
db = FindingsDB()
stats = db.get_stats()
print(stats)
priority = db.get_high_priority()
print(f'High priority findings: {len(priority)}')
"

# Step 6 — orchestration (dry run):
python3 -c "
from orchestration import HuntPlan, build_default_objectives
plan = HuntPlan('example.com', ['example.com'], [])
plan.objectives = build_default_objectives('example.com')
obj = plan.next_objective()
print('First objective:', obj.title, '| phase:', obj.phase)
"
```
