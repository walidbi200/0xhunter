"""Upgraded loop detector and triage confidence gate for 0xHunter.

TWO COMPONENTS:

1. LoopDetector — state machine replacing the heuristic repetition counter
   Current: counts repeated tool calls, resets if threshold exceeded
   Upgraded: explicit PENDING/IN_PROGRESS/BLOCKED/HALTED states with
             transition rules and per-state recovery actions
   Ported from: Decepticon opplan.py objective lifecycle + PASSED/BLOCKED signals

2. TriageGate — 7-question confidence scorer replacing the binary verdict
   Current: (VERDICT, text) tuple from brain.py triage_finding()
   Upgraded: weighted 0.0-1.0 confidence score with threshold-based routing
   Ported from: XPFarm's finding prioritization + Gemini analysis Section 3.1

WIRE-IN:

  In agent.py (LoopDetector):
    from brain_upgrade import LoopDetector, AgentState
    detector = LoopDetector()
    # After every tool call:
    signal = "PASSED" if findings else "BLOCKED"
    action = detector.signal(objective_id, signal, reason="no findings")
    if action["action"] == "halt":
        break  # abandon this objective

  In brain.py (TriageGate):
    from brain_upgrade import TriageGate
    gate = TriageGate()
    score, routing = gate.evaluate(finding, agent_answers)
    if routing == "auto_validate":
        # attempt reproduction
    elif routing == "human_review":
        # queue for manual check
    elif routing == "discard":
        # skip this finding
"""

import logging
import time
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

log = logging.getLogger("0xhunter.brain")


# ------------------------------------------------------------------
# 1. Loop Detector — state machine
# (Modeled on Decepticon opplan.py objective lifecycle)
# ------------------------------------------------------------------

class AgentState(StrEnum):
    IDLE       = "idle"
    RUNNING    = "running"
    BLOCKED    = "blocked"
    PIVOTING   = "pivoting"   # trying alternative approach
    HALTED     = "halted"     # exceeded max attempts, give up


# Valid transitions
_TRANSITIONS: dict[str, set[str]] = {
    "idle":     {"running"},
    "running":  {"idle", "blocked"},
    "blocked":  {"pivoting", "halted"},
    "pivoting": {"running", "halted"},
    "halted":   set(),  # terminal
}

# Recovery actions per state
_RECOVERY_ACTIONS: dict[str, str] = {
    "blocked":  "pivot",    # try different tool or approach
    "pivoting": "escalate", # ask human or use heavier tool
    "halted":   "halt",     # give up on this objective
}


@dataclass
class ObjectiveTracker:
    objective_id: str
    state: AgentState = AgentState.IDLE
    attempt_count: int = 0
    max_attempts: int = 3
    block_reasons: list[str] = field(default_factory=list)
    last_signal: str = ""
    last_updated: float = field(default_factory=time.time)


class LoopDetector:
    """State machine loop detector.

    Replaces the sliding-window heuristic in the current loop_detector.py
    with explicit state transitions and per-state recovery instructions.

    The key improvement: instead of "I've seen this tool call 3 times,
    reset everything," we now say "this objective is BLOCKED, try a
    different approach (pivot), and if that fails too, HALT cleanly."
    """

    def __init__(self, max_attempts: int = 3):
        self.max_attempts = max_attempts
        self._objectives: dict[str, ObjectiveTracker] = {}

    def _get_or_create(self, objective_id: str) -> ObjectiveTracker:
        if objective_id not in self._objectives:
            self._objectives[objective_id] = ObjectiveTracker(
                objective_id=objective_id,
                max_attempts=self.max_attempts,
            )
        return self._objectives[objective_id]

    def signal(self, objective_id: str, signal: str,
               reason: str = "") -> dict[str, Any]:
        """Process a PASSED or BLOCKED signal for an objective.

        Args:
            objective_id: The objective being tracked
            signal: "PASSED" or "BLOCKED"
            reason: Why it was blocked (for logging/pivot decisions)

        Returns:
            {
                "action": "proceed" | "pivot" | "escalate" | "halt",
                "state": current state name,
                "message": human-readable description,
                "attempt": current attempt number,
            }
        """
        tracker = self._get_or_create(objective_id)

        if signal == "PASSED":
            tracker.state = AgentState.IDLE
            tracker.attempt_count = 0
            tracker.last_signal = "PASSED"
            tracker.last_updated = time.time()
            return {
                "action": "proceed",
                "state": tracker.state.value,
                "message": f"Objective {objective_id} completed successfully.",
                "attempt": tracker.attempt_count,
            }

        elif signal == "BLOCKED":
            tracker.attempt_count += 1
            tracker.last_signal = "BLOCKED"
            tracker.last_updated = time.time()
            if reason:
                tracker.block_reasons.append(reason)

            if tracker.attempt_count >= tracker.max_attempts:
                tracker.state = AgentState.HALTED
                return {
                    "action": "halt",
                    "state": tracker.state.value,
                    "message": (
                        f"Objective {objective_id} halted after "
                        f"{tracker.attempt_count} attempts. "
                        f"Reasons: {'; '.join(tracker.block_reasons[-3:])}"
                    ),
                    "attempt": tracker.attempt_count,
                }
            else:
                tracker.state = AgentState.BLOCKED
                recovery = _RECOVERY_ACTIONS.get(tracker.state.value, "pivot")
                return {
                    "action": recovery,
                    "state": tracker.state.value,
                    "message": (
                        f"Objective {objective_id} blocked "
                        f"(attempt {tracker.attempt_count}/{tracker.max_attempts}). "
                        f"Reason: {reason}. Action: {recovery}."
                    ),
                    "attempt": tracker.attempt_count,
                }

        else:
            log.warning("Unknown signal '%s' for objective '%s'", signal, objective_id)
            return {
                "action": "pivot",
                "state": tracker.state.value,
                "message": f"Unknown signal '{signal}' — defaulting to pivot.",
                "attempt": tracker.attempt_count,
            }

    def is_halted(self, objective_id: str) -> bool:
        tracker = self._objectives.get(objective_id)
        return tracker is not None and tracker.state == AgentState.HALTED

    def get_status(self, objective_id: str) -> dict:
        tracker = self._objectives.get(objective_id)
        if not tracker:
            return {"state": "unknown", "attempts": 0}
        return {
            "state": tracker.state.value,
            "attempts": tracker.attempt_count,
            "max_attempts": tracker.max_attempts,
            "block_reasons": tracker.block_reasons,
        }


# ------------------------------------------------------------------
# 2. Triage Gate — weighted confidence scoring
# (Gemini analysis Section 3.1 + XPFarm's typed data flow)
# ------------------------------------------------------------------

# Routing thresholds
THRESHOLD_AUTO_VALIDATE = 0.80   # reproduce and submit
THRESHOLD_HUMAN_REVIEW  = 0.45   # queue for manual check
# Below THRESHOLD_HUMAN_REVIEW → discard


@dataclass
class TriageResult:
    score: float
    routing: str       # "auto_validate" | "human_review" | "discard"
    breakdown: dict[str, float]  # which criteria contributed
    reasoning: str


class TriageGate:
    """Weighted 7-question confidence gate.

    Replaces the binary (VERDICT, text) tuple from brain.py triage_finding().

    Each question has a weight (0.0-1.0). The agent answers each question
    as a boolean. Weighted sum becomes the confidence score.

    Routing:
      >= 0.80: auto_validate — attempt reproduction, queue for submission
      >= 0.45: human_review  — queue for manual check, don't auto-submit
      <  0.45: discard       — false positive or not worth pursuing

    WIRE-IN:
      In brain.py triage_finding(), replace return statement with:

        gate = TriageGate()
        answers = {
            "is_actionable":         bool,   # can we actually test this?
            "has_repro_steps":        bool,   # do we have steps to reproduce?
            "in_kev":                 bool,   # from finding.kev
            "high_epss":              bool,   # finding.epss > 0.5
            "confirms_state_change":  bool,   # did we observe real impact?
            "not_default_config":     bool,   # is this specific to the target?
            "bypasses_auth_or_scope": bool,   # does it cross a trust boundary?
        }
        result = gate.evaluate(finding, answers)
        return result.score, result.routing, result.breakdown
    """

    # The 7 questions and their weights
    # Total weight = 1.0 when all criteria are met
    CRITERIA: dict[str, float] = {
        "is_actionable":          0.15,  # Can we actually test this endpoint?
        "has_repro_steps":        0.15,  # Do we have clear reproduction steps?
        "confirms_state_change":  0.20,  # Did we observe real server-side impact?
        "bypasses_auth_or_scope": 0.20,  # Does it cross a trust boundary?
        "in_kev":                 0.15,  # Is the CVE in CISA KEV catalog?
        "high_epss":              0.10,  # Is EPSS exploitation probability > 0.5?
        "not_default_config":     0.05,  # Is this specific to target, not generic?
    }

    def evaluate(self, finding, agent_answers: dict[str, bool]) -> TriageResult:
        """Score a finding based on the agent's boolean answers.

        Args:
            finding: NormalizedFinding (used for automatic checks)
            agent_answers: Dict of criterion_name → bool from the agent

        Returns:
            TriageResult with score, routing decision, and breakdown
        """
        breakdown: dict[str, float] = {}
        score = 0.0

        # Auto-populate KEV and EPSS answers from the finding itself
        # (don't rely on the agent to remember to check these)
        auto_answers = dict(agent_answers)
        if hasattr(finding, "kev"):
            auto_answers["in_kev"] = bool(finding.kev)
        if hasattr(finding, "epss") and finding.epss is not None:
            auto_answers["high_epss"] = finding.epss > 0.5

        for criterion, weight in self.CRITERIA.items():
            answered = bool(auto_answers.get(criterion, False))
            contribution = weight if answered else 0.0
            breakdown[criterion] = contribution
            score += contribution

        # Severity bonus — critical findings get a small boost
        if hasattr(finding, "severity"):
            if finding.severity == "critical":
                score = min(1.0, score + 0.05)
            elif finding.severity == "high":
                score = min(1.0, score + 0.02)

        score = round(score, 3)

        if score >= THRESHOLD_AUTO_VALIDATE:
            routing = "auto_validate"
        elif score >= THRESHOLD_HUMAN_REVIEW:
            routing = "human_review"
        else:
            routing = "discard"

        # Build reasoning string
        met = [k for k, v in breakdown.items() if v > 0]
        missed = [k for k, v in breakdown.items() if v == 0]
        reasoning = (
            f"Score: {score:.3f} → {routing.upper()}. "
            f"Met: {', '.join(met) or 'none'}. "
            f"Missed: {', '.join(missed) or 'none'}."
        )

        log.debug(
            "Triage: %s — score=%.3f routing=%s",
            getattr(finding, "title", "unknown"), score, routing
        )

        return TriageResult(
            score=score,
            routing=routing,
            breakdown=breakdown,
            reasoning=reasoning,
        )

    def format_questions_prompt(self, finding) -> str:
        """Generate the prompt block asking the agent to answer the 7 questions.

        Include this in brain.py's triage prompt so the agent knows
        exactly what to answer.
        """
        title = getattr(finding, "title", "unknown")
        location = getattr(finding, "location", "unknown")
        severity = getattr(finding, "severity", "info")

        return f"""You are triaging a potential vulnerability finding.

Finding: {title}
Location: {location}
Severity: {severity}

Answer each of the following questions with YES or NO.
Be conservative — only answer YES if you are confident based on evidence.

TRIAGE QUESTIONS:
1. is_actionable: Can we actually test this endpoint right now?
2. has_repro_steps: Do we have clear, specific steps to reproduce this?
3. confirms_state_change: Did we observe actual server-side impact (not just a scan match)?
4. bypasses_auth_or_scope: Does this cross a trust boundary (auth bypass, IDOR, privilege escalation)?
5. in_kev: Is this CVE in the CISA Known Exploited Vulnerabilities catalog? (auto-checked)
6. high_epss: Does this CVE have EPSS > 0.5? (auto-checked)
7. not_default_config: Is this vulnerability specific to this target, not a generic default scan match?

Respond ONLY with a JSON object:
{{"is_actionable": true/false, "has_repro_steps": true/false,
  "confirms_state_change": true/false, "bypasses_auth_or_scope": true/false,
  "not_default_config": true/false}}

(in_kev and high_epss are checked automatically from CVE data)
"""
