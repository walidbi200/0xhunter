"""Skill system with MITRE ATT&CK tagging and progressive disclosure.

NEW FILE — replaces loading all SKILL.md content into every agent prompt.

THE PROBLEM:
  Codex analysis (Priority 10): "The repo has a skills/ directory, but the
  live runtime files do not reference it. No runtime indexing or lazy-loading."
  Your skills exist on disk but the agent never actually uses them.

THE FIX (from Decepticon middleware/skills.py):
  1. Index only YAML frontmatter at startup (~200 tokens for the full catalog)
  2. Each skill file has: name, description, subdomain, mitre_attack, when_to_use
  3. brain.py calls get_catalog_prompt() to inject a compact skill list
  4. Agent calls load_skill(name) on-demand when it actually needs a skill
  This cuts average context by ~60% compared to loading everything upfront.

SKILL FILE FORMAT (create these in your skills/ directory):
  ---
  name: nuclei-cve-scan
  description: Nuclei template-based CVE and exposure scanning
  subdomain: reconnaissance
  mitre_attack: T1595.002, T1046
  when_to_use: nuclei, cve scan, vulnerability scan, template, exposure
  ---

  [Full skill content here — methodology, commands, tips, bypass techniques]
  This section is only loaded when the agent explicitly needs it.

WIRE-IN:
  In brain.py or agent.py:

    from skills import SkillIndex
    skills = SkillIndex("skills/")

    # Add to system prompt (compact — only ~200 tokens):
    system_prompt += skills.get_catalog_prompt()

    # Agent uses this tool call to load a full skill:
    def read_skill(name: str) -> str:
        return skills.load_skill(name)
"""

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

log = logging.getLogger("0xhunter.skills")

# Try PyYAML, fall back to basic parser
try:
    import yaml
    _HAS_YAML = True
except ImportError:
    _HAS_YAML = False
    log.warning("PyYAML not installed — using basic frontmatter parser")


@dataclass
class SkillMeta:
    name: str
    description: str
    subdomain: str
    mitre_attack: list[str] = field(default_factory=list)
    when_to_use: list[str] = field(default_factory=list)
    file_path: str = ""


class SkillIndex:
    """Progressive disclosure skill system.

    Phase 1 (always): Load only frontmatter into memory.
                      The full catalog costs ~200 tokens.
    Phase 2 (on demand): Agent calls load_skill(name).
                         Full content loaded only when needed.

    Ported from Decepticon DecepticonSkillsMiddleware (skills.py:97-163).
    """

    def __init__(self, skills_dir: str = "skills"):
        self.skills_dir = Path(skills_dir)
        self.index: dict[str, SkillMeta] = {}
        self._build_index()
        log.info("Skill index built: %d skills", len(self.index))

    def _build_index(self):
        if not self.skills_dir.exists():
            log.warning("Skills directory not found: %s", self.skills_dir)
            return

        for md_file in sorted(self.skills_dir.rglob("*.md")):
            try:
                content = md_file.read_text(encoding="utf-8")
            except OSError:
                continue

            meta = _parse_frontmatter(content)
            if not meta or "name" not in meta:
                continue

            self.index[meta["name"]] = SkillMeta(
                name=meta["name"],
                description=meta.get("description", ""),
                subdomain=meta.get("subdomain", "general"),
                mitre_attack=_parse_list_field(meta.get("mitre_attack", "")),
                when_to_use=_parse_list_field(meta.get("when_to_use", "")),
                file_path=str(md_file),
            )

    def get_catalog_prompt(self) -> str:
        """Generate compact skill catalog for system prompts.

        Groups skills by subdomain (kill chain phase).
        Shows name, description, and MITRE tags inline.
        Full content loaded on-demand via load_skill(name).

        Ported from Decepticon skills.py _format_skills_list (lines 115-163).
        """
        if not self.index:
            return ""

        from collections import defaultdict
        groups: dict[str, list[SkillMeta]] = defaultdict(list)
        for skill in self.index.values():
            groups[skill.subdomain].append(skill)

        lines = [
            "## Available Skills",
            "Call load_skill(name) to get full content for a skill.",
            "",
        ]

        subdomain_order = [
            "reconnaissance", "web-exploitation", "authentication",
            "injection", "api-testing", "report-writing", "general"
        ]

        # Ordered subdomains first, then any others alphabetically
        ordered = [s for s in subdomain_order if s in groups]
        ordered += sorted(s for s in groups if s not in subdomain_order)

        for subdomain in ordered:
            skills = groups[subdomain]
            header = subdomain.replace("-", " ").title()
            lines.append(f"### {header}")

            for s in sorted(skills, key=lambda x: x.name):
                mitre_str = ""
                if s.mitre_attack:
                    mitre_str = f" [{', '.join(s.mitre_attack[:3])}]"
                lines.append(f"- **{s.name}**: {s.description}{mitre_str}")

            lines.append("")

        return "\n".join(lines)

    def load_skill(self, skill_name: str) -> str:
        """Load full skill content on-demand.

        This is the function the agent calls when it actually needs
        to use a skill — not at startup.

        Returns the skill body (everything after the frontmatter).
        """
        skill = self.index.get(skill_name)
        if not skill:
            # Try fuzzy match
            matches = [
                k for k in self.index
                if skill_name.lower() in k.lower()
            ]
            if matches:
                skill = self.index[matches[0]]
                log.debug("Fuzzy skill match: '%s' → '%s'", skill_name, skill.name)
            else:
                return f"Skill '{skill_name}' not found. Available: {list(self.index.keys())}"

        try:
            content = Path(skill.file_path).read_text(encoding="utf-8")
        except OSError as e:
            return f"Error reading skill '{skill_name}': {e}"

        # Return only the body (strip frontmatter)
        parts = content.split("---", 2)
        body = parts[2].strip() if len(parts) >= 3 else content
        return f"# Skill: {skill.name}\n\n{body}"

    def match_for_objective(self, objective_text: str) -> list[SkillMeta]:
        """Find skills whose trigger keywords match an objective description."""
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
        tid = technique_id.upper()
        return [
            s for s in self.index.values()
            if tid in [t.upper() for t in s.mitre_attack]
        ]

    def suggest_for_prompt(self, objective_text: str) -> str:
        """Return a compact suggestion block for the agent prompt.

        Only shows skills relevant to the current objective —
        not the full catalog. Keeps the prompt lean.
        """
        matches = self.match_for_objective(objective_text)
        if not matches:
            return ""

        lines = ["**Relevant skills for this objective:**"]
        for s in matches[:5]:  # cap at 5 suggestions
            lines.append(f"  - {s.name}: {s.description}")
        lines.append("Call load_skill(name) to load full content.")
        return "\n".join(lines)


# ------------------------------------------------------------------
# Frontmatter parsing
# ------------------------------------------------------------------

def _parse_frontmatter(content: str) -> dict | None:
    """Parse YAML frontmatter from a markdown file."""
    if not content.startswith("---"):
        return None

    parts = content.split("---", 2)
    if len(parts) < 3:
        return None

    frontmatter_text = parts[1].strip()

    if _HAS_YAML:
        try:
            return yaml.safe_load(frontmatter_text) or {}
        except Exception:
            pass

    # Basic fallback parser (no PyYAML)
    meta: dict = {}
    for line in frontmatter_text.splitlines():
        if ":" in line:
            key, _, value = line.partition(":")
            meta[key.strip()] = value.strip()
    return meta


def _parse_list_field(value) -> list[str]:
    """Parse comma-separated string or list into list of strings."""
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    if isinstance(value, str):
        return [v.strip() for v in value.replace(";", ",").split(",") if v.strip()]
    return []


# ------------------------------------------------------------------
# Starter skill templates — create these in your skills/ directory
# ------------------------------------------------------------------

STARTER_SKILLS = {
    "skills/recon-nuclei.md": """\
---
name: recon-nuclei
description: Nuclei CVE and exposure scanning with template selection
subdomain: reconnaissance
mitre_attack: T1595.002, T1046
when_to_use: nuclei, cve scan, vulnerability scan, template, exposure, technology
---

## Nuclei Scanning

Run nuclei with severity filtering and JSON output:

```bash
nuclei -u TARGET -jsonl -silent -severity critical,high,medium -rl 150
```

For batch scanning after subdomain enumeration:
```bash
nuclei -l subdomains.txt -jsonl -silent -severity critical,high,medium -rl 100
```

**Template selection by category:**
- CVEs only: `-t cves/`
- Exposures: `-t exposures/`
- Misconfigs: `-t misconfiguration/`
- Default logins: `-t default-logins/`

**Key flags:**
- `-jsonl` — one JSON object per finding (required for clean parsing)
- `-silent` — suppress startup banners from stdout
- `-rl 150` — rate limit (requests/second)
- `-timeout 10` — per-request timeout

**Output fields to watch:**
- `template-id` — the template that fired
- `matched-at` — the exact URL/endpoint
- `info.severity` — critical/high/medium/low/info
- `info.classification.cve-id` — CVE ID if applicable
""",

    "skills/web-vuln-ssrf.md": """\
---
name: web-vuln-ssrf
description: Server-Side Request Forgery detection and exploitation
subdomain: web-exploitation
mitre_attack: T1071.001, T1090
when_to_use: ssrf, server side request, internal, metadata, cloud, aws, gcp, azure
---

## SSRF Testing Methodology

### 1. Identify SSRF entry points
Parameters that accept URLs or IPs:
- `url=`, `redirect=`, `next=`, `target=`, `dest=`
- `image=`, `src=`, `href=`, `link=`
- Webhooks, PDF generators, preview endpoints

### 2. Cloud metadata probes
```
# AWS IMDSv1
http://169.254.169.254/latest/meta-data/
http://169.254.169.254/latest/meta-data/iam/security-credentials/

# GCP
http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token
# Header required: Metadata-Flavor: Google

# Azure IMDS
http://169.254.169.254/metadata/instance?api-version=2021-02-01
# Header required: Metadata: true
```

### 3. IP encoding bypasses
```
http://2130706433      # decimal 127.0.0.1
http://0177.0.0.1      # octal
http://0x7f.0x0.0x0.0x1  # hex
http://127.1           # short form
http://[::1]           # IPv6 loopback
```

### 4. Chaining with open redirect
If there's an open redirect at allowed-domain.com:
```
http://allowed-domain.com/redirect?to=http://169.254.169.254/
```

### Submission criteria
- DNS-only SSRF: NOT submittable alone (always rejected)
- SSRF + internal service access: Medium
- SSRF + cloud metadata + credentials: Critical
""",

    "skills/web-vuln-idor.md": """\
---
name: web-vuln-idor
description: IDOR and broken object-level authorization testing
subdomain: web-exploitation
mitre_attack: T1078.003, T1530
when_to_use: idor, authorization, object, privilege, horizontal, vertical, bola
---

## IDOR Testing Methodology

### 1. Map object references
During recon, collect all endpoints with:
- Numeric IDs: `/api/user/123`, `/orders/456`
- UUIDs: `/profile/a1b2c3d4-...`
- Hashed IDs: `/document/abc123def456`

### 2. Test horizontal access (same privilege, different user)
```
User A token + User B's object ID → should return 403, often returns 200
GET /api/invoices/1001 (yours) → GET /api/invoices/1002 (another user)
```

### 3. Test vertical access (lower privilege → higher privilege data)
```
Regular user token → admin endpoint
GET /api/admin/users (should 403)
```

### 4. Parameter manipulation
```
# Add user_id parameter
GET /api/orders → GET /api/orders?user_id=456

# Old API version (auth often weaker)
GET /v2/users/123 (blocked) → GET /v1/users/123 (accessible)

# HTTP method swap
PUT /api/user/123 (blocked) → POST /api/user/123 (accessible)
```

### 5. GraphQL IDOR
```json
{"query": "{ user(id: 456) { email, phone, address } }"}
```

### Submission criteria
Requires PROOF of cross-user data access — screenshots of different user's data.
IDOR on non-sensitive fields (username, public info) = Low at best.
IDOR on PII, financial data, credentials = High/Critical.
""",

    "skills/report-hackerone.md": """\
---
name: report-hackerone
description: HackerOne-format vulnerability report writing
subdomain: report-writing
mitre_attack:
when_to_use: report, hackerone, h1, submission, write up, writeup, template
---

## HackerOne Report Template

### Title format
`[Component] Vulnerability Type via Attack Vector`
Example: `[API] IDOR via /api/users/{id} allows reading arbitrary user profiles`

### Required sections

**Severity**: Critical / High / Medium / Low / Informational
Use CVSS 3.1 to justify. Include the vector string.

**Summary**
One paragraph. What is the vulnerability, where is it, what can an attacker do?
No jargon. Assume the reader is a developer, not a security researcher.

**Steps to Reproduce**
Numbered list. Copy-paste ready.
1. Log in as user A at https://target.com
2. Navigate to /dashboard
3. Send the following request: [request]
4. Observe: [response showing the vulnerability]

**Impact**
What can an attacker do with this? Be specific:
- "An attacker can read any user's private messages"
- "An attacker can modify any user's billing address"
NOT: "This could lead to data exposure"

**Proof of Concept**
Include:
- Raw HTTP request (Burp format)
- Response showing the vulnerability
- Screenshot if applicable

**Remediation**
Brief suggestion. One or two sentences.

### Common rejection reasons
- No reproduction steps
- Self-XSS (affects only own account)
- Missing security headers (almost never accepted)
- CVSS score mismatch with described impact
- "Could be chained with X" without proving the chain

### CVSS quick reference
- 9.0-10.0: Critical (RCE, auth bypass, full data exfil)
- 7.0-8.9:  High (significant data exposure, priv esc)
- 4.0-6.9:  Medium (limited impact, requires interaction)
- 0.1-3.9:  Low (minimal impact, info disclosure)
""",
}


def create_starter_skills(base_dir: str = "."):
    """Create starter skill files in the skills/ directory.

    Call this once to bootstrap your skills library:
        from skills import create_starter_skills
        create_starter_skills()
    """
    for rel_path, content in STARTER_SKILLS.items():
        full_path = Path(base_dir) / rel_path
        full_path.parent.mkdir(parents=True, exist_ok=True)
        if not full_path.exists():
            full_path.write_text(content)
            log.info("Created starter skill: %s", full_path)
        else:
            log.debug("Skill already exists, skipping: %s", full_path)
