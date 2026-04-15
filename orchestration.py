"""Fresh-context orchestration layer for 0xHunter.

REPLACES the monolithic ReAct loop in agent.py.

THE PROBLEM THIS SOLVES:
  The current agent.py accumulates a single conversation across recon,
  exploitation, and reporting. Every nuclei output, every katana crawl
  result sits in the same context window until it overflows. Reasoning
  degrades as the window fills. Hallucinations increase.

THE FIX (from Decepticon decepticon.py + opplan.py):
  The orchestrator owns state in a HuntPlan (persisted to hunt_plan.json).
  Each phase (recon, exploit, validate, report) gets a fresh sub-agent with:
    1. Only the current objective description
    2. A SUMMARY of prior findings (not raw tool dumps)
    3. The RoE scope constraints
  No prior chat history is passed. The agent reasons cleanly.

WIRE-IN:
  In agent.py, find your main run loop and replace it with:

      from orchestration import SubAgentDispatcher, HuntPlan, Objective, ObjectivePhase

      plan = HuntPlan(
          target=target,
          scope=in_scope_list,
          out_of_scope=out_of_scope_list,
          objectives=build_objectives(target)  # see helper below
      )
      dispatcher = SubAgentDispatcher(plan, model_pool=self.model_pool)
      dispatcher.run()
"""

import json
import logging
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

log = logging.getLogger("0xhunter.orchestrator")


# ------------------------------------------------------------------
# State schema
# (Modeled on Decepticon schemas.py Objective, lines 395-456)
# ------------------------------------------------------------------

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


# Valid state machine transitions
# (Decepticon opplan.py update_objective, lines 508-570)
_VALID_TRANSITIONS: dict[str, set[str]] = {
    "pending":     {"in-progress"},
    "in-progress": {"completed", "blocked"},
    "blocked":     {"in-progress", "completed"},
    "completed":   set(),  # terminal
}


@dataclass
class Objective:
    id: str
    phase: ObjectivePhase
    title: str
    description: str
    acceptance_criteria: list[str]
    priority: int = 5                          # lower = higher priority
    status: ObjectiveStatus = ObjectiveStatus.PENDING
    blocked_reason: str = ""
    attempt_count: int = 0
    max_attempts: int = 3
    findings_summary: str = ""


@dataclass
class HuntPlan:
    """Persistent state that survives sub-agent spawns.

    Analogous to Decepticon's opplan.json — the orchestrator writes this
    to disk after every objective transition so a crash can be resumed.
    """
    target: str
    scope: list[str]
    out_of_scope: list[str]
    objectives: list[Objective] = field(default_factory=list)
    global_findings_summary: str = ""
    plan_path: str = "hunt_plan.json"

    def next_objective(self) -> Objective | None:
        """Return the highest-priority actionable objective.

        Mirrors Decepticon's Ralph loop selection (CLAUDE.md line 30).
        """
        actionable = [
            o for o in self.objectives
            if o.status in (ObjectiveStatus.PENDING, ObjectiveStatus.IN_PROGRESS)
        ]
        return min(actionable, key=lambda o: o.priority) if actionable else None

    def update_objective(self, obj_id: str, status: ObjectiveStatus,
                         findings: str = "", reason: str = ""):
        """Transition an objective with validation.

        Raises ValueError on invalid transitions — prevents the agent
        from accidentally marking a pending objective as completed
        without going through in-progress.
        """
        for obj in self.objectives:
            if obj.id != obj_id:
                continue
            allowed = _VALID_TRANSITIONS.get(obj.status.value, set())
            if status.value not in allowed:
                raise ValueError(
                    f"Invalid transition for {obj_id}: "
                    f"{obj.status} → {status}. Allowed: {allowed}"
                )
            obj.status = status
            obj.attempt_count += 1
            if findings:
                obj.findings_summary = findings
                self.global_findings_summary += f"\n--- {obj_id} ---\n{findings}\n"
            if reason:
                obj.blocked_reason = reason
            return
        raise KeyError(f"Objective '{obj_id}' not found in plan")

    def save(self):
        """Persist the plan to disk for crash recovery."""
        data = {
            "target": self.target,
            "scope": self.scope,
            "out_of_scope": self.out_of_scope,
            "objectives": [asdict(o) for o in self.objectives],
            "global_findings_summary": self.global_findings_summary,
        }
        Path(self.plan_path).write_text(json.dumps(data, indent=2))

    @classmethod
    def load(cls, path: str) -> "HuntPlan":
        """Load a saved plan from disk (for resume)."""
        data = json.loads(Path(path).read_text())
        objectives = [Objective(**o) for o in data.get("objectives", [])]
        return cls(
            target=data["target"],
            scope=data["scope"],
            out_of_scope=data["out_of_scope"],
            objectives=objectives,
            global_findings_summary=data.get("global_findings_summary", ""),
            plan_path=path,
        )

    def all_done(self) -> bool:
        return all(
            o.status in (ObjectiveStatus.COMPLETED, ObjectiveStatus.BLOCKED)
            for o in self.objectives
        )


# ------------------------------------------------------------------
# Orchestrator
# (Modeled on Decepticon decepticon.py SubAgentMiddleware, lines 54-168)
# ------------------------------------------------------------------

class SubAgentDispatcher:
    """Orchestrator that spawns fresh sub-agents per objective phase.

    Each sub-agent gets a clean context containing only:
      - The objective description + acceptance criteria
      - A rolling summary of prior findings (not raw tool output)
      - The RoE scope constraints

    The orchestrator never passes its own chat history to sub-agents.
    This is the key architectural change from the monolithic agent.

    WIRING:
        This class is intentionally decoupled from your model_pool and
        tool dispatch. Implement _run_*_agent methods to wire to your
        existing ReAct loop with a fresh conversation each time.

    MINIMAL WIRE-IN (replace your main loop):

        dispatcher = SubAgentDispatcher(plan, model_pool)

        # Override _run_recon_agent to call your existing agent:
        def _run_recon_agent(self, ctx):
            fresh_messages = [{"role": "system", "content": build_prompt(ctx)}]
            # Call your existing model race with fresh_messages
            # Return {"status": "PASSED"|"BLOCKED", "findings_summary": "..."}

        dispatcher.run()
    """

    def __init__(self, hunt_plan: HuntPlan, model_pool: list | None = None):
        self.plan = hunt_plan
        self.model_pool = model_pool or []

    def _call_model(self, prompt: str, history: list, model_pool: list = None, model_role: str = "general") -> str:
        """Call LLM with automated model selection and retry logic."""
        try:
            from brain import LLMClient
            client = LLMClient()
        except ImportError:
            log.error("LLMClient not available")
            return ""

        pool = model_pool or self.model_pool
        model = pool[0] if pool else (client.DEFAULT_MODELS.get(client.provider) or "qwen2.5:32b")
        
        # history is ignored for fresh context as per orchestration design
        return client.chat(model, prompt, "")

    def run(self):
        """Main orchestration loop.

        Runs until all objectives are completed or blocked.
        Saves plan state to disk after every transition.
        """
        log.info("Starting hunt: %s", self.plan.target)

        while not self.plan.all_done():
            objective = self.plan.next_objective()
            if objective is None:
                break

            log.info(
                "[%s] Running objective: %s (attempt %d/%d)",
                objective.phase.upper(),
                objective.title,
                objective.attempt_count + 1,
                objective.max_attempts,
            )

            try:
                self.plan.update_objective(
                    objective.id, ObjectiveStatus.IN_PROGRESS
                )
            except ValueError as e:
                log.error("State transition error: %s", e)
                continue

            # Build FRESH context for this sub-agent (no chat history)
            context = self._build_context(objective)

            if objective.phase == ObjectivePhase.VALIDATE:
                try:
                    import sys
                    from pathlib import Path
                    tools_path = str(Path(__file__).resolve().parent)
                    if tools_path not in sys.path:
                        sys.path.insert(0, tools_path)
                    from tools import confidence_scorer
                    
                    score = confidence_scorer.score_finding(
                        {"prior_findings_summary": context["prior_findings_summary"]}
                    )
                    log.info(f"[%s] Pre-validation confidence score: %.2f", objective.id, score)
                    
                    if score < 0.35:
                        reason = f"Confidence too low ({score:.2f}) to spend validation time."
                        log.info("[BLOCKED FINAL] %s — %s", objective.title, reason)
                        self.plan.update_objective(
                            objective.id,
                            ObjectiveStatus.BLOCKED,
                            reason=reason
                        )
                        self.plan.save()
                        continue
                except Exception as e:
                    log.warning("Failed to run confidence scorer: %s", e)

            try:
                result = self._dispatch(objective.phase, context)
            except Exception as e:
                log.exception("Sub-agent raised exception for %s", objective.id)
                result = {"status": "BLOCKED", "reason": f"Exception: {e}"}

            # Process result and transition objective state
            if result.get("status") == "PASSED":
                try:
                    self.plan.update_objective(
                        objective.id,
                        ObjectiveStatus.COMPLETED,
                        findings=result.get("findings_summary", ""),
                    )
                    log.info("[PASSED] %s", objective.title)
                except ValueError as e:
                    log.error("Transition error after PASSED: %s", e)

            elif result.get("status") == "BLOCKED":
                reason = result.get("reason", "")
                objective.attempt_count += 1

                if objective.attempt_count >= objective.max_attempts:
                    # Terminal — mark blocked permanently
                    for obj in self.plan.objectives:
                        if obj.id == objective.id:
                            obj.status = ObjectiveStatus.BLOCKED
                            obj.blocked_reason = reason
                    log.warning(
                        "[BLOCKED FINAL] %s after %d attempts — %s",
                        objective.title, objective.attempt_count, reason
                    )
                else:
                    # Re-queue: reset to PENDING so next_objective() picks it up
                    for obj in self.plan.objectives:
                        if obj.id == objective.id:
                            obj.status = ObjectiveStatus.PENDING
                            obj.blocked_reason = reason
                    log.info(
                        "[BLOCKED RETRY %d/%d] %s — %s",
                        objective.attempt_count, objective.max_attempts,
                        objective.title, reason
                    )

            else:
                # Unknown status — treat as blocked
                try:
                    self.plan.update_objective(
                        objective.id,
                        ObjectiveStatus.BLOCKED,
                        reason=f"Unknown result status: {result.get('status')}",
                    )
                except ValueError:
                    pass

            self.plan.save()

        # Log final status
        completed = sum(1 for o in self.plan.objectives if o.status == ObjectiveStatus.COMPLETED)
        blocked = sum(1 for o in self.plan.objectives if o.status == ObjectiveStatus.BLOCKED)
        log.info(
            "Hunt complete: %s — %d completed, %d blocked",
            self.plan.target, completed, blocked
        )

    def _build_context(self, objective: Objective) -> dict:
        """Build the isolated context for a sub-agent spawn.

        KEY INSIGHT from Decepticon:
          Only pass a SUMMARY of prior findings, not raw tool output.
          This keeps the sub-agent's context window clean and focused.
          The summary is at most 4000 chars — enough for context,
          not enough to pollute reasoning.
        """
        return {
            "objective": {
                "id": objective.id,
                "phase": objective.phase.value,
                "title": objective.title,
                "description": objective.description,
                "acceptance_criteria": objective.acceptance_criteria,
                "attempt_number": objective.attempt_count + 1,
                "max_attempts": objective.max_attempts,
            },
            "prior_findings_summary": self.plan.global_findings_summary[-4000:],
            "scope": {
                "target": self.plan.target,
                "in_scope": self.plan.scope,
                "out_of_scope": self.plan.out_of_scope,
            },
        }

    def _dispatch(self, phase: ObjectivePhase, context: dict) -> dict[str, Any]:
        """Route to the right specialist based on phase."""
        dispatch_map = {
            ObjectivePhase.RECON:    self._run_recon_agent,
            ObjectivePhase.EXPLOIT:  self._run_exploit_agent,
            ObjectivePhase.VALIDATE: self._run_validate_agent,
            ObjectivePhase.REPORT:   self._run_report_agent,
        }
        handler = dispatch_map.get(phase)
        if not handler:
            return {"status": "BLOCKED", "reason": f"Unknown phase: {phase}"}
        return handler(context)

    # ------------------------------------------------------------------
    # Specialist implementations — override these in your agent.py subclass
    # ------------------------------------------------------------------

    def _run_recon_agent(self, context: dict) -> dict:
        """Recon specialist. Wire to your existing recon logic.

        OVERRIDE THIS. Example:
            system_prompt = self._build_prompt("recon", context)
            messages = [{"role": "system", "content": system_prompt}]
            response = race_models(messages, tools=RECON_TOOLS, pool=self.model_pool)
            ...parse response for OBJECTIVE PASSED/BLOCKED...
            return {"status": "PASSED", "findings_summary": summary}
        """
        raise NotImplementedError(
            "Override _run_recon_agent to wire to your model race logic. "
            "Key: start with fresh messages = [{'role': 'system', 'content': prompt}], "
            "no prior chat history."
        )

    def _run_exploit_agent(self, context: dict) -> dict:
        raise NotImplementedError("Override _run_exploit_agent")

    def _run_validate_agent(self, context: dict) -> dict:
        """
        Real HTTP validation — not LLM scoring.
        Step 1: Extract endpoint from findings summary via LLM
        Step 2: Make actual HTTP request to reproduce
        Step 3: Check response matches expected evidence
        """
        findings_summary = context.get("prior_findings_summary", "")
        scope = context.get("scope", {})
        target = scope.get("target", "")

        if not findings_summary or not target:
            return {"status": "BLOCKED", "reason": "No findings to validate"}

        # Step 1: LLM extracts structured reproduction data
        system = self.build_phase_prompt("validate", context)
        system += """
Extract from the findings summary and return ONLY valid JSON:
{
  "endpoint": "full URL to test",
  "method": "GET or POST",
  "headers": {"Header-Name": "value"},
  "params": "query string if any",
  "evidence_pattern": "string that should appear in response if vuln exists",
  "vuln_class": "type of vulnerability"
}
If no specific endpoint can be extracted, return {"endpoint": "none"}
"""
        try:
            resp = self._call_model(system, [], model_role="validate")
            import json, re
            json_match = re.search(r'\{.*\}', resp, re.DOTALL)
            if not json_match:
                return {"status": "BLOCKED", "reason": "Could not parse endpoint from findings"}
            repro_data = json.loads(json_match.group(0))
        except Exception as e:
            return {"status": "BLOCKED", "reason": f"LLM extraction failed: {e}"}

        endpoint = repro_data.get("endpoint", "none")
        if endpoint == "none" or not endpoint.startswith("http"):
            return {"status": "BLOCKED", "reason": "No reproducible endpoint found"}

        # Step 2: Real HTTP request
        import subprocess, shlex
        headers = repro_data.get("headers", {})
        header_flags = " ".join(f'-H "{k}: {v}"' for k, v in headers.items())
        # Always inject X-HackerOne-Research if set in env
        import os
        h1_user = os.getenv("H1_USERNAME", "")
        if h1_user:
            header_flags += f' -H "X-HackerOne-Research: {h1_user}"'

        method = repro_data.get("method", "GET").upper()
        url = shlex.quote(endpoint)
        cmd = f"curl -sk --max-time 15 -X {method} {header_flags} {url}"

        try:
            result = subprocess.run(
                cmd, shell=True, capture_output=True, text=True, timeout=20
            )
            response_body = result.stdout + result.stderr
        except Exception as e:
            return {"status": "BLOCKED", "reason": f"HTTP request failed: {e}"}

        # Step 3: Check evidence
        evidence = repro_data.get("evidence_pattern", "")
        if evidence and evidence.lower() in response_body.lower():
            return {
                "status": "PASSED",
                "findings_summary": (
                    f"Validated: {repro_data.get('vuln_class', 'vulnerability')} "
                    f"at {endpoint} — evidence confirmed: '{evidence[:100]}'"
                ),
            }
        elif not evidence:
            # No specific evidence — pass with low confidence
            return {
                "status": "PASSED",
                "findings_summary": f"Endpoint responded at {endpoint} — manual review needed",
            }
        else:
            return {
                "status": "BLOCKED",
                "reason": f"Evidence '{evidence[:60]}' not found in response. False positive.",
            }

    def _run_report_agent(self, context: dict) -> dict:
        raise NotImplementedError("Override _run_report_agent")

    # ------------------------------------------------------------------
    # Prompt builders
    # ------------------------------------------------------------------

    def build_phase_prompt(self, phase: str, context: dict) -> str:
        """Build a clean system prompt for a specialist.

        Each phase gets a different role definition and tool set.
        No accumulated chat history — clean reasoning every time.
        """
        obj = context["objective"]
        scope = context["scope"]
        prior = context["prior_findings_summary"]

        role_descriptions = {
            "recon": "You are a reconnaissance specialist for bug bounty hunting. "
                     "Your goal is to map the attack surface: subdomains, ports, "
                     "technologies, and exposed endpoints.",
            "exploit": "You are a vulnerability validation specialist for bug bounty hunting. "
                       "You have been given a specific finding to investigate further. "
                       "Focus only on this finding — do not expand scope.",
            "validate": "You are a finding validation specialist. "
                        "Your job is to confirm whether a reported finding is "
                        "a genuine, reproducible vulnerability with real impact.",
            "report": "You are a bug bounty report writer. "
                      "Write a clear, evidence-based vulnerability report "
                      "that meets HackerOne or Bugcrowd submission standards.",
        }

        role = role_descriptions.get(phase, "You are a security specialist.")

        return f"""{role}

TARGET: {scope['target']}
IN SCOPE: {', '.join(scope['in_scope'])}
OUT OF SCOPE: {', '.join(scope['out_of_scope'])}

CURRENT OBJECTIVE: {obj['title']}
{obj['description']}

ACCEPTANCE CRITERIA:
{chr(10).join(f'  - {c}' for c in obj['acceptance_criteria'])}

ATTEMPT: {obj['attempt_number']} of {obj['max_attempts']}

PRIOR FINDINGS (summary):
{prior if prior else '  None yet — this is the first objective.'}

---
SCOPE ENFORCEMENT: Before executing any tool, verify the target is in scope.
If the target is not in scope, output: OBJECTIVE BLOCKED: out of scope

When all acceptance criteria are met, output:
OBJECTIVE PASSED: <one-sentence summary of findings>

If you cannot complete the objective (tool failure, no findings, blocked):
OBJECTIVE BLOCKED: <specific reason>
"""


# ------------------------------------------------------------------
# Helper: build default objectives for a new hunt
# ------------------------------------------------------------------

def build_default_objectives(target: str) -> list[Objective]:
    """Generate a standard bug bounty hunt plan for a target.

    Returns objectives in priority order: recon first, then exploit,
    then validate findings, then report.

    Customize this for specific program scopes.
    """
    return [
        Objective(
            id="recon-surface",
            phase=ObjectivePhase.RECON,
            title="Map attack surface",
            description=(
                f"Enumerate the attack surface of {target}. "
                "Discover subdomains, open ports, web technologies, "
                "and exposed endpoints."
            ),
            acceptance_criteria=[
                "Subdomain list collected",
                "Open ports identified on live hosts",
                "Web technologies fingerprinted",
                "Nuclei scan completed on live hosts",
            ],
            priority=1,
        ),
        Objective(
            id="vuln-scan",
            phase=ObjectivePhase.RECON,
            title="Automated vulnerability scan",
            description=(
                f"Run nuclei against all discovered live hosts of {target} "
                "with severity medium and above."
            ),
            acceptance_criteria=[
                "Nuclei scan completed with -severity medium,high,critical",
                "Findings saved to normalized format",
                "CVE findings enriched with EPSS/KEV data",
            ],
            priority=2,
        ),
        Objective(
            id="validate-findings",
            phase=ObjectivePhase.VALIDATE,
            title="Validate high-confidence findings",
            description=(
                "Review the normalized findings from recon. "
                "For each finding with severity high or critical, "
                "attempt to reproduce it manually to confirm it is "
                "a genuine vulnerability and not a false positive."
            ),
            acceptance_criteria=[
                "Each high/critical finding reviewed",
                "Reproducibility confirmed or denied for each",
                "False positives removed from finding list",
            ],
            priority=3,
        ),
        Objective(
            id="report-generation",
            phase=ObjectivePhase.REPORT,
            title="Generate vulnerability reports",
            description=(
                "For each validated finding, generate a submission-ready "
                "vulnerability report in HackerOne format."
            ),
            acceptance_criteria=[
                "One report per validated finding",
                "Each report includes: title, severity, CVSS, steps to reproduce, impact, remediation",
                "Reports saved to reports/ directory",
            ],
            priority=4,
        ),
    ]
