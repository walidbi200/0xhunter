---
name: gpt-researcher
description: Use before hunting a new target, when pivoting to a new sub-surface, or when the agent needs target-specific intelligence instead of generic scanning. Research skill that gathers program rules, product surface, disclosed reports, likely vuln classes, recent changes, and actionable test hypotheses with source-backed notes.
---

# GPT Researcher: Pre-Hunt Intelligence

This skill is the pre-hunt intelligence layer. Its job is to reduce blind testing by producing target-specific hypotheses before the hunter starts spending requests.

## Use This Skill For

- New program onboarding
- Pre-hunt research
- Mapping unknown products or subdomains
- Deciding what bug classes fit a target
- Pivoting after a dead-end
- Turning prior art into concrete test angles

## Core Rule

Research must end in testable hypotheses, not a long summary.

## Research Workflow

### 1. Rules and Scope First

Capture:

- bounty eligibility
- in-scope asset types
- excluded assets
- forbidden testing
- auth requirements
- rate-limit / safe-harbor notes

### 2. Product and Surface Map

Identify:

- main web properties
- APIs / GraphQL
- auth and account systems
- admin or partner portals
- mobile-backed endpoints
- payment / booking / refund / export / upload flows

### 3. Prior Art

Pull:

- disclosed HackerOne reports
- same-program bug patterns
- same-industry bug patterns
- known vuln classes repeated across similar targets

### 4. Tech and Change Signals

Look for:

- frameworks and libraries
- exposed versions
- recent feature launches
- changelogs
- mobile app mentions
- public docs / developer docs / API references

### 5. Convert Research Into Hypotheses

For each hypothesis, define:

- route / feature
- suspected vuln class
- attacker action
- expected impact
- exact first test

## Required Output

```markdown
# Target Research Brief

## Program Rules
- <highest-signal rules only>

## Surface Map
- <key hosts / apps / APIs / flows>

## Prior Art
- <3-5 relevant patterns, not a dump>

## High-Value Signals
- <framework clue, route clue, business-flow clue>

## Ranked Hypotheses
1. route=<...> vuln=<...> why=<...> first_test=<...>
2. route=<...> vuln=<...> why=<...> first_test=<...>
3. route=<...> vuln=<...> why=<...> first_test=<...>

## Avoid / Low ROI
- <surfaces or bug classes likely to waste time>
```

## Handoff JSON

```json
{
  "program_rules": [],
  "surface_map": [],
  "prior_art": [],
  "signals": [],
  "ranked_hypotheses": [
    {
      "route": "",
      "vuln_class": "",
      "why": "",
      "first_test": ""
    }
  ],
  "low_roi_areas": []
}
```

## Quality Bar

- Prefer 3 strong hypotheses over 20 weak ideas.
- Tie each idea to a concrete route, object type, or workflow.
- If research does not change the hunt plan, it is too generic.
- Do not repeat public policy text unless it changes the test strategy.
- Do not recommend generic guessed endpoints unless there is evidence they fit the target.

## Good Outputs

Good:

`Booking lookup flow uses predictable reservation references across web + mobile API. First test: compare account A token with account B booking reference on the reservation details endpoint.`

Bad:

`Try IDOR on the API.`
