# 🕵️ Claude Bug Bounty Agent — User Manual

## Table of Contents

1. [How the Agent Works](#how-the-agent-works)
2. [Two Ways to Use It](#two-ways-to-use-it)
3. [Terminal Commands Reference](#terminal-commands-reference)
4. [Workflows & Strategies](#workflows--strategies)
5. [Your 3 AI Models Explained](#your-3-ai-models-explained)
6. [Memory System](#memory-system)
7. [Output Files & Reports](#output-files--reports)
8. [Troubleshooting](#troubleshooting)

---

## How the Agent Works

The agent has **two main programs**:

| Program | What it does | When to use |
|---------|-------------|-------------|
| `brain.py` | AI analysis (triage, recon analysis, reports) | When you already have scan data and want AI to analyze it |
| `agent.py` | **Full autonomous agent** (runs tools + AI in a loop) | When you want hands-off automated hunting |

Think of it like this:
- `brain.py` = the **brain** (thinks, analyzes, writes reports)
- `agent.py` = the **body + brain** (runs tools, makes decisions, hunts autonomously)

---

## Two Ways to Use It

### Option A: Terminal Only (Recommended for beginners)

You run commands directly in your WSL terminal. This is what you've been doing in our tests.

```bash
# Start a full hunt
python3 agent.py --target example.com --time 2 --max-steps 20

# Skip recon if you already ran it before
python3 agent.py --target example.com --skip-recon --max-steps 15

# Quick test run
python3 agent.py --target example.com --quick --max-steps 10
```

**Pros:** Simple, one command, fully autonomous.
**Cons:** You wait while it runs (can take 30 min to hours).

---

### Option B: Terminal + Brain (Advanced)

Use `brain.py` to manually run specific analysis phases. This gives you more control.

```bash
# Step 1: Run recon only
python3 tools/hunt.py example.com

# Step 2: Ask the AI to analyze recon data
python3 brain.py --phase recon --recon-dir targets/example.com/sessions/latest/recon

# Step 3: Run vuln scan only
python3 tools/hunt.py example.com --scan

# Step 4: Ask the AI to triage a finding
python3 brain.py --phase triage --finding "nuclei found XSS on https://target.com/search?q=<script>"

# Step 5: Generate a report
python3 brain.py --phase report --report-dir findings/example.com
```

**Pros:** Full control, faster for targeted analysis, cheaper on API calls.
**Cons:** More commands to remember, not autonomous.

---

### Option C: Both Together (Pro technique)

Run the autonomous agent AND inject guidance while it's running.

**Terminal 1 — Start the agent:**
```bash
python3 agent.py --target example.com --time 4 --max-steps 30
```

**Terminal 2 — Watch what it's doing:**
```bash
tail -f targets/example.com/sessions/*/agent_trace.jsonl
```

**Terminal 2 — Send it guidance mid-run:**
```bash
# Tell the agent to focus on something specific
echo 'Focus on the /api/v2/ endpoints, they look vulnerable to IDOR' > targets/example.com/sessions/SESSIONID/agent_bump.txt
```

The agent will read your message on its next step and adjust its strategy.

---

## Terminal Commands Reference

### `agent.py` — The Autonomous Agent

```
python3 agent.py --target TARGET [OPTIONS]
```

#### Required:
| Flag | Description |
|------|-------------|
| `--target example.com` | The domain to hunt |

#### Optional Flags:
| Flag | Default | Description |
|------|---------|-------------|
| `--time 2` | `2.0` | Time budget in hours |
| `--max-steps 20` | `20` | Max AI decision cycles |
| `--skip-recon` | off | Skip recon, use existing data |
| `--quick` | off | Skip recon + cap time at 1.5h |
| `--scope-lock` | off | Only scan exact domain (no subdomains) |
| `--max-urls 100` | `100` | Max URLs to collect in recon |
| `--cookie "SESS=abc"` | none | Session cookie for authenticated scanning |
| `--model MODEL` | auto | Override the AI model |
| `--resume SESSION_ID` | none | Resume a previous session |
| `--langgraph` | off | Use LangGraph backend (if installed) |
| `--list-models` | — | Show available models |

#### Examples:

```bash
# Basic hunt (2 hours, 20 steps)
python3 agent.py --target target.com

# Quick reconnaissance check
python3 agent.py --target target.com --quick --max-steps 5

# Long deep hunt (4 hours, 50 steps)
python3 agent.py --target target.com --time 4 --max-steps 50

# Authenticated scanning (with session cookie)
python3 agent.py --target target.com --cookie "session=abc123; token=xyz"

# Resume a previous hunt
python3 agent.py --target target.com --resume 20260403_083216

# Strict scope (only target.com, no subdomains)
python3 agent.py --target target.com --scope-lock

# Skip recon (you already have data from a previous run)
python3 agent.py --target target.com --skip-recon --time 2 --max-steps 20
```

---

### `brain.py` — The AI Brain (Manual Analysis)

```
python3 brain.py --phase PHASE [OPTIONS]
```

#### Phases:

| Phase | What it does | Model used |
|-------|-------------|------------|
| `--phase triage` | Evaluate if a finding is worth reporting | Step 3.5 Flash ⚡ |
| `--phase recon` | Analyze recon data, create attack plan | Nemotron 3 Super 🧠 |
| `--phase scan` | Interpret vulnerability scan results | Nemotron 3 Super 🧠 |
| `--phase chain` | Build exploit chains from findings | Nemotron 3 Super 🧠 |
| `--phase report` | Write a professional bug report | Qwen3 Coder 🏆 |

#### Examples:

```bash
# Triage a finding (is it worth reporting?)
python3 brain.py --phase triage --finding "nuclei found open redirect on https://target.com/redirect?url=evil.com"

# Analyze recon data
python3 brain.py --phase recon --recon-dir targets/target.com/sessions/latest/recon

# Interpret scan results
python3 brain.py --phase scan --findings-dir findings/target.com
```

---

### `tools/hunt.py` — The Recon & Scan Engine

```
python3 tools/hunt.py TARGET [OPTIONS]
```

```bash
# Full recon (subdomains, ports, URLs, JS)
python3 tools/hunt.py target.com

# Quick recon (faster, fewer checks)
python3 tools/hunt.py target.com --quick

# Vulnerability scan only
python3 tools/hunt.py target.com --scan

# Install required wordlists
python3 tools/hunt.py --setup-wordlists
```

---

### Injecting Guidance (Bump)

While the agent is running, you can send it messages:

```bash
# Using the --bump flag
python3 agent.py --bump /path/to/session_dir "Focus on IDOR in the /api/users endpoint"

# Or write directly to the bump file
echo 'Check for SQL injection on the login form' > targets/target.com/sessions/SESSIONID/agent_bump.txt
```

---

## Workflows & Strategies

### 🟢 Workflow 1: Quick Assessment (30 min)

For a fast initial check on a new target:

```bash
python3 agent.py --target target.com --quick --max-steps 10
```

What happens:
1. Skips recon (uses existing data if available)
2. Reads recon summary
3. Runs vuln scan
4. Runs JS analysis
5. Runs secret hunt
6. Reports findings

---

### 🟡 Workflow 2: Standard Hunt (2-4 hours)

Full autonomous hunt:

```bash
# Step 1: Setup wordlists (only needed once)
python3 tools/hunt.py --setup-wordlists

# Step 2: Full hunt
python3 agent.py --target target.com --time 4 --max-steps 30
```

What happens:
1. Full recon (subdomains, ports, URLs, JS files)
2. AI analyzes attack surface
3. Vuln scans (XSS, SQLi, SSRF, CORS, etc.)
4. Secret hunting (API keys, tokens)
5. CMS exploit checks
6. RCE scanning
7. Report generation

---

### 🔴 Workflow 3: Deep Dive (Manual + Agent)

When you find something interesting and want to go deeper:

```bash
# Step 1: Run recon
python3 tools/hunt.py target.com

# Step 2: Let AI analyze the attack surface
python3 brain.py --phase recon --recon-dir recon/target.com

# Step 3: Read the AI's plan (saved to recon/target.com/brain/)
cat targets/target.com/sessions/latest/recon/brain/01_recon_analysis.md

# Step 4: Run agent with your own focus
python3 agent.py --target target.com --skip-recon --time 2 --max-steps 20

# Step 5: Meanwhile, inject guidance based on what you see
echo 'The /api/v2/users endpoint returns user data without auth. Test IDOR.' > targets/target.com/sessions/SESSIONID/agent_bump.txt

# Step 6: Triage any findings
python3 brain.py --phase triage --finding "IDOR: /api/v2/users/123 returns other users' data without authentication"

# Step 7: Generate a report
python3 brain.py --phase report --report-dir findings/target.com
```

---

## Your 3 AI Models Explained

Your agent uses **3 free models** via OpenRouter, each specialized for different tasks:

```
┌─────────────────────────────────────────────────────────┐
│                 MODEL ROUTING                            │
├──────────────┬──────────────────────┬────────────────────┤
│    TIER      │      MODEL           │   USED FOR         │
├──────────────┼──────────────────────┼────────────────────┤
│ ⚡ Fast      │ Step 3.5 Flash       │ Quick decisions:   │
│              │                      │ • Triage findings  │
│              │                      │ • Next action pick │
│              │                      │ • Scope checks     │
├──────────────┼──────────────────────┼────────────────────┤
│ 🧠 Balanced  │ Nemotron 3 Super     │ Analysis:          │
│              │ (120B)               │ • Recon analysis   │
│              │                      │ • Scan interpret   │
│              │                      │ • Chain building   │
│              │                      │ • ReAct agent loop │
├──────────────┼──────────────────────┼────────────────────┤
│ 🏆 Quality   │ Qwen3 Coder          │ Writing:           │
│              │ (480B)               │ • Report writing   │
│              │                      │ • Exploit code     │
│              │                      │ • Scan planning    │
└──────────────┴──────────────────────┴────────────────────┘
```

All models are **free** (`:free` tier). Your **$10 credit** unlocks higher rate limits (~1000 requests/day) without spending money.

---

## Memory System

The agent remembers what it learns across sessions:

| File | Location | What it stores |
|------|----------|---------------|
| **Hunt Journal** | `hunt-memory/journal.jsonl` | Every tool run, every finding |
| **Pattern DB** | `hunt-memory/patterns.jsonl` | CRITICAL/HIGH findings for cross-target learning |
| **Audit Log** | `hunt-memory/audit.jsonl` | HTTP requests made (compliance trail) |
| **Session File** | `targets/TARGET/sessions/ID/agent_session.json` | Current hunt state, working memory |

The agent uses this memory to:
- Avoid repeating the same scans
- Learn patterns across different targets
- Provide a compliance/audit trail

---

## Output Files & Reports

After a hunt, you'll find these files:

```
targets/
└── example.com/
    └── sessions/
        └── 20260403_083216/          ← session folder
            ├── recon/                 ← all recon data
            │   ├── httpx_full.txt     ← live hosts
            │   ├── nmap_scan.txt      ← port scan
            │   ├── urls/              ← discovered URLs
            │   └── brain/             ← AI analysis
            │       └── 01_recon_analysis.md
            ├── agent_session.json     ← hunt state
            ├── agent_trace.jsonl      ← step-by-step log
            └── agent_bump.txt         ← guidance injection

recon/
└── example.com/                      ← shared recon data
    ├── live/httpx_full.txt
    ├── all.txt
    └── urls/with_params.txt

findings/
└── example.com/                      ← vulnerability findings
    ├── nuclei_xss.txt
    ├── idor_candidates.txt
    ├── api_sequential_ids.txt
    └── ...

hunt-memory/                          ← persistent memory
    ├── journal.jsonl
    ├── patterns.jsonl
    └── audit.jsonl
```

---

## Troubleshooting

### "Rate limited (429)"
**Normal for free models.** The agent retries automatically (waits 2s → 4s → 8s). With your $10 credit, this should be rare (~1000 req/day allowed).

### "No LLM provider available"
Check your `.env` file exists and has the key:
```bash
cat .env
# Should show: OPENROUTER_API_KEY=sk-or-v1-...
```

### Agent stuck / running forever
1. Press `Ctrl+C` to stop
2. Re-run with `--skip-recon` to skip the slow part:
```bash
python3 agent.py --target target.com --skip-recon --max-steps 10
```

### "No wordlist found"
Install wordlists for directory fuzzing:
```bash
python3 tools/hunt.py --setup-wordlists
```

### Model outputs "analysis" instead of tool calls
Already fixed — the parser now handles all JSON key formats. If you see wasted steps, the last-resort parser will scan the text for any known tool name.

### Want to see what the agent is doing in real-time
Open a second terminal:
```bash
tail -f targets/TARGET/sessions/*/agent_trace.jsonl | python3 -m json.tool
```

---

## Quick Reference Card

```bash
# ─── FAST ────────────────────────────────
python3 agent.py --target TARGET --quick --max-steps 10

# ─── NORMAL ──────────────────────────────
python3 agent.py --target TARGET --time 2 --max-steps 20

# ─── DEEP ────────────────────────────────
python3 agent.py --target TARGET --time 4 --max-steps 50

# ─── SKIP RECON ──────────────────────────
python3 agent.py --target TARGET --skip-recon --max-steps 15

# ─── TRIAGE A FINDING ────────────────────
python3 brain.py --phase triage --finding "DESCRIPTION"

# ─── ANALYZE RECON ───────────────────────
python3 brain.py --phase recon --recon-dir recon/TARGET

# ─── INJECT GUIDANCE ─────────────────────
echo 'YOUR MESSAGE' > targets/TARGET/sessions/ID/agent_bump.txt

# ─── WATCH LIVE ──────────────────────────
tail -f targets/TARGET/sessions/*/agent_trace.jsonl
```

---

*Manual generated for claude-bug-bounty with OpenRouter integration.*
*Models: Step 3.5 Flash · Nemotron 3 Super · Qwen3 Coder 480B*
