---
name: task-master-ai
description: Use when starting a new bug bounty target, planning an overnight hunt, resuming a stale session, coordinating multiple agents, or deciding what to do next after getting stuck. Project-manager skill that turns a vague hunting goal into dependency-aware tasks, rotation rules, stop conditions, and structured handoffs between Recon, Research, Hunter, Validator, and Report stages.
---

# Task Master AI: Project Manager for Hunts

This skill is the planning layer for bug bounty work. It does not hunt by itself. It turns a target and a time budget into an execution plan that other agents can follow without drifting.

## Use This Skill For

- New target kickoff
- Overnight / long-session planning
- Resuming a half-finished hunt
- Multi-agent coordination
- "What should I do next?"
- Re-scoping after repeated no-signal actions

## Core Rule

Do not output a generic checklist. Output a target-aware task graph with:

1. A single session goal
2. 2-4 ranked hypotheses
3. Tasks with prerequisites
4. Rotation conditions
5. A handoff format the next agent can consume directly

## Planning Flow

### 1. Define the Session Goal

Pick one primary goal:

- IDOR / access control break
- Auth bypass / ATO
- SSRF / internal reachability
- Business logic / money movement
- File upload / stored execution
- GraphQL / API data exposure
- Admin / internal tool exposure

Bad goal:

`find any bug`

Good goal:

`test booking and account APIs for IDOR and state-transition flaws`

### 2. Classify the Target

Classify the hunt before assigning tasks:

- `single-host`
- `authenticated`
- `api-first`
- `multi-host public program`
- `mobile-backed`
- `admin-heavy`

### 3. Build a Dependency-Aware Backlog

Every task must include:

- `id`
- `owner`
- `goal`
- `prerequisites`
- `success signal`
- `rotation trigger`

Use these owners:

- `researcher`
- `recon-agent`
- `hunter`
- `validator`
- `report-writer`

### 4. Enforce Anti-Loop Controls

Every plan must include all three:

- `visited ledger`
  - never repeat the same tool + same args + same route unless new evidence appeared
- `progress score`
  - if 3 consecutive actions produce no new route, param, signal, or diff, rotate
- `goal anchor`
  - reject actions that do not help prove the current session goal

### 5. Add Rotation Logic

Use these defaults unless the target clearly justifies otherwise:

- 5 minutes on a dead host -> rotate
- 20 minutes on one hypothesis with no new signal -> rotate
- 3 no-progress actions in a row -> rotate
- repeated blocked tool choice -> force alternate path

### 6. Require Structured Handoffs

Do not hand off raw notes. Produce compact structured output.

## Output Format

```markdown
# Hunt Plan

## Session Goal
- <one line>

## Target Profile
- mode: <single-host|authenticated|api-first|multi-host public program|...>
- constraints: <scope, auth, rate limits, notable rules>

## Ranked Hypotheses
1. <highest-value hypothesis>
2. <second hypothesis>
3. <optional third>

## Task Graph
- [T1] owner=<agent> goal=<goal> prereq=<none or ids> success=<signal> rotate=<condition>
- [T2] owner=<agent> goal=<goal> prereq=<ids> success=<signal> rotate=<condition>

## Kill Criteria
- <when to abandon the hypothesis>

## Next Best Action
- <single concrete step>
```

## Handoff JSON

```json
{
  "session_goal": "",
  "target_profile": "",
  "ranked_hypotheses": [],
  "tasks": [
    {
      "id": "T1",
      "owner": "researcher",
      "goal": "",
      "prerequisites": [],
      "success_signal": "",
      "rotation_trigger": ""
    }
  ],
  "next_best_action": "",
  "kill_criteria": []
}
```

## Planning Heuristics

- For `authenticated` targets, put authenticated route mapping before broad scanners.
- For `single-host` targets, probe exact flows and routes before subdomain-heavy recon.
- For `api-first` targets, prioritize endpoint discovery, params, auth model, and object references.
- For large public programs, split by sub-surface instead of trying to hunt everything at once.
- If HackerOne prior art exists, turn it into hypotheses, not filler context.

## What Not To Do

- Do not output 20 equal-priority tasks.
- Do not schedule scanners before prerequisites exist.
- Do not keep `run_recon` as the next action after recon is already complete.
- Do not allow intel gathering to consume the whole budget.
- Do not send the hunter forward without a success signal and a rotation trigger.
