"""Upgraded memory layer for 0xHunter.

Three components, all in one file for easy drop-in:

1. FindingsDB — SQLite-backed finding store with dedup and EPSS/KEV fields
   Replaces: ad-hoc JSONL finding storage scattered across agent.py
   Ported from: XPFarm storage/store.go + finding.go

2. ScanGraphDB — Asset→Service→Vuln→Exploit relationship graph
   New capability: query "all services with KEV-confirmed vulns"
   Ported from: XPFarm graph/model.go + graph/builder.go

3. CrossHuntMemory — HackerOne pattern memory across targets
   New capability: "I saw SQLi on PHP+nginx stacks 3 times before"
   Ported from: pattern_db.py extension (Claude analysis, Section 4.1)

WIRE-IN for memory/pattern_db.py:
  Add at the bottom of your existing pattern_db.py:

    from memory.findings_db import FindingsDB, ScanGraphDB, CrossHuntMemory
    findings_db = FindingsDB()
    scan_graph = ScanGraphDB()
    cross_hunt = CrossHuntMemory()

  Call findings_db.save(f) after every normalized finding from recon_adapter.
  Call scan_graph.ingest_finding(f) to build the relationship graph.
  Call cross_hunt.query_by_tech("nginx,php") at hunt start for prior art.
"""

import json
import logging
import sqlite3
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any

log = logging.getLogger("0xhunter.memory")


def _connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


# ------------------------------------------------------------------
# 1. FindingsDB
# ------------------------------------------------------------------

class FindingsDB:
    """SQLite-backed normalized finding store.

    Replaces scattered JSONL finding files with a queryable store.
    Dedup is by SHA-256 fingerprint — same finding from repeated scans
    produces the same fingerprint and is silently ignored (INSERT OR IGNORE).

    Schema tracks full finding lifecycle:
      new → validated → submitted → paid/n/a/dup
    """

    def __init__(self, db_path: str = "memory/findings.db"):
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self.db = _connect(db_path)
        self._create_tables()

    def _create_tables(self):
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS findings (
                fingerprint  TEXT PRIMARY KEY,
                source       TEXT NOT NULL,
                kind         TEXT NOT NULL,
                target       TEXT NOT NULL,
                location     TEXT NOT NULL,
                title        TEXT NOT NULL,
                severity     TEXT NOT NULL DEFAULT 'info',
                evidence     TEXT,
                raw_text     TEXT,
                cve_id       TEXT DEFAULT '',
                cwe_id       TEXT DEFAULT '',
                cvss         REAL,
                epss         REAL,
                kev          INTEGER DEFAULT 0,
                tags         TEXT DEFAULT '[]',
                status       TEXT DEFAULT 'new',
                created_at   REAL DEFAULT (unixepoch()),
                updated_at   REAL DEFAULT (unixepoch())
            );

            CREATE INDEX IF NOT EXISTS idx_f_target   ON findings(target);
            CREATE INDEX IF NOT EXISTS idx_f_severity ON findings(severity);
            CREATE INDEX IF NOT EXISTS idx_f_status   ON findings(status);
            CREATE INDEX IF NOT EXISTS idx_f_kev      ON findings(kev);
            CREATE INDEX IF NOT EXISTS idx_f_cve      ON findings(cve_id);
        """)
        self.db.commit()

    def save(self, finding) -> bool:
        """Save a NormalizedFinding. Returns True if new, False if duplicate."""
        try:
            self.db.execute("""
                INSERT OR IGNORE INTO findings
                (fingerprint, source, kind, target, location, title,
                 severity, evidence, raw_text, cve_id, cwe_id,
                 cvss, epss, kev, tags)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                finding.fingerprint,
                finding.source,
                finding.kind,
                finding.target,
                finding.location,
                finding.title,
                finding.severity,
                finding.evidence,
                finding.raw_text[:2000] if finding.raw_text else "",
                finding.cve_id,
                finding.cwe_id,
                finding.cvss,
                finding.epss,
                1 if finding.kev else 0,
                json.dumps(list(finding.tags)),
            ))
            was_new = self.db.execute(
                "SELECT changes()"
            ).fetchone()[0] > 0
            self.db.commit()
            return was_new
        except sqlite3.Error as e:
            log.error("FindingsDB.save failed: %s", e)
            return False

    def update_status(self, fingerprint: str, status: str,
                      notes: str = ""):
        """Update finding lifecycle status.

        Valid statuses: new, validated, submitted, paid, n/a, dup, wont-fix
        """
        self.db.execute("""
            UPDATE findings
            SET status = ?, updated_at = ?
            WHERE fingerprint = ?
        """, (status, time.time(), fingerprint))
        self.db.commit()

    def get_high_priority(self, target: str | None = None) -> list[dict]:
        """Return findings that are KEV, high EPSS, or critical/high severity."""
        query = """
            SELECT * FROM findings
            WHERE (kev = 1 OR epss > 0.5 OR severity IN ('critical', 'high'))
              AND status = 'new'
        """
        params: list[Any] = []
        if target:
            query += " AND target = ?"
            params.append(target)
        query += " ORDER BY kev DESC, epss DESC, severity ASC"

        return [dict(r) for r in self.db.execute(query, params).fetchall()]

    def get_by_target(self, target: str) -> list[dict]:
        rows = self.db.execute(
            "SELECT * FROM findings WHERE target = ? ORDER BY severity ASC",
            (target,)
        ).fetchall()
        return [dict(r) for r in rows]

    def get_stats(self) -> dict:
        """Summary stats for reporting."""
        stats: dict[str, Any] = {}
        for sev in ("critical", "high", "medium", "low", "info"):
            stats[sev] = self.db.execute(
                "SELECT COUNT(*) FROM findings WHERE severity = ?", (sev,)
            ).fetchone()[0]
        stats["kev_count"] = self.db.execute(
            "SELECT COUNT(*) FROM findings WHERE kev = 1"
        ).fetchone()[0]
        stats["total"] = self.db.execute(
            "SELECT COUNT(*) FROM findings"
        ).fetchone()[0]
        return stats


# ------------------------------------------------------------------
# 2. ScanGraphDB
# ------------------------------------------------------------------

class ScanGraphDB:
    """SQLite-backed asset → service → vuln → exploit relationship graph.

    Enables queries like:
      "All services with KEV-confirmed vulnerabilities"
      "All exploitable paths from this asset"

    Ported from XPFarm graph/model.go (6 node types, 5 edge types)
    and graph/builder.go (materialization from scan results).
    """

    NODE_TYPES = ("asset", "target", "service", "tech", "vuln", "exploit")
    EDGE_TYPES = ("owns", "exposes", "runs", "affected-by", "exploits")

    def __init__(self, db_path: str = "memory/scan_graph.db"):
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self.db = _connect(db_path)
        self._create_tables()

    def _create_tables(self):
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS nodes (
                id    TEXT PRIMARY KEY,
                type  TEXT NOT NULL,
                label TEXT NOT NULL,
                data  TEXT DEFAULT '{}'
            );

            CREATE INDEX IF NOT EXISTS idx_n_type ON nodes(type);

            CREATE TABLE IF NOT EXISTS edges (
                id   TEXT PRIMARY KEY,
                src  TEXT NOT NULL REFERENCES nodes(id),
                dst  TEXT NOT NULL REFERENCES nodes(id),
                kind TEXT NOT NULL,
                UNIQUE(src, dst, kind)
            );

            CREATE INDEX IF NOT EXISTS idx_e_src  ON edges(src);
            CREATE INDEX IF NOT EXISTS idx_e_dst  ON edges(dst);
            CREATE INDEX IF NOT EXISTS idx_e_kind ON edges(kind);
        """)
        self.db.commit()

    def add_node(self, node_id: str, node_type: str,
                 label: str, data: dict | None = None):
        """Upsert a node. (XPFarm builder.go addNode, line 69)"""
        self.db.execute("""
            INSERT OR REPLACE INTO nodes (id, type, label, data)
            VALUES (?, ?, ?, ?)
        """, (node_id, node_type, label, json.dumps(data or {})))
        self.db.commit()

    def add_edge(self, src: str, dst: str, kind: str):
        """Add edge if not exists. (XPFarm builder.go addEdge, line 77)"""
        edge_id = f"e-{kind}-{src[:20]}-{dst[:20]}"
        self.db.execute("""
            INSERT OR IGNORE INTO edges (id, src, dst, kind)
            VALUES (?, ?, ?, ?)
        """, (edge_id, src, dst, kind))
        self.db.commit()

    def ingest_finding(self, finding):
        """Add vulnerability node from a NormalizedFinding.

        Creates:
          target node → (affected-by) → vuln node
          If KEV + CVE: vuln → (exploits) → exploit node
        """
        target_id = f"target-{finding.target}"
        self.add_node(target_id, "target", finding.target)

        vuln_id = f"vuln-{finding.fingerprint[:16]}"
        self.add_node(vuln_id, "vuln", finding.title, data={
            "severity": finding.severity,
            "cve": finding.cve_id,
            "cwe": finding.cwe_id,
            "cvss": finding.cvss,
            "epss": finding.epss,
            "kev": finding.kev,
            "source": finding.source,
            "location": finding.location,
        })
        self.add_edge(target_id, vuln_id, "affected-by")

        # Create exploit node for KEV-confirmed findings
        if finding.kev and finding.cve_id:
            exploit_id = f"exploit-{finding.cve_id}"
            self.add_node(exploit_id, "exploit", f"Exploit: {finding.cve_id}", data={
                "cve": finding.cve_id,
                "epss": finding.epss,
                "source": "kev",
            })
            self.add_edge(vuln_id, exploit_id, "exploits")

    def ingest_ports(self, target: str, ports: list[dict]):
        """Add service nodes from port scan results."""
        target_id = f"target-{target}"
        self.add_node(target_id, "target", target)

        for p in ports:
            port = p.get("port")
            proto = p.get("protocol", "tcp")
            if not port:
                continue
            svc_id = f"service-{target}-{port}-{proto}"
            label = f"{port}/{proto}"
            self.add_node(svc_id, "service", label, data=p)
            self.add_edge(target_id, svc_id, "exposes")

            if p.get("product"):
                tech = p["product"]
                if p.get("version"):
                    tech += " " + p["version"]
                tech_id = "tech-" + tech.lower().replace(" ", "-")[:40]
                self.add_node(tech_id, "tech", tech)
                self.add_edge(svc_id, tech_id, "runs")

    def get_kev_services(self) -> list[dict]:
        """Query: All services with KEV-confirmed vulnerabilities.

        Traversal: target → exposes → service
                   target → affected-by → vuln[kev=1]
        """
        rows = self.db.execute("""
            SELECT DISTINCT
                s.label AS service,
                t.label AS target,
                v.label AS vuln_name,
                json_extract(v.data, '$.cve')  AS cve,
                json_extract(v.data, '$.cvss') AS cvss,
                json_extract(v.data, '$.epss') AS epss
            FROM nodes v
            JOIN edges ev ON ev.dst = v.id AND ev.kind = 'affected-by'
            JOIN nodes t  ON ev.src = t.id AND t.type = 'target'
            JOIN edges es ON es.src = t.id AND es.kind = 'exposes'
            JOIN nodes s  ON es.dst = s.id AND s.type = 'service'
            WHERE v.type = 'vuln'
              AND json_extract(v.data, '$.kev') = 1
            ORDER BY CAST(json_extract(v.data, '$.cvss') AS REAL) DESC
        """).fetchall()
        return [dict(r) for r in rows]

    def get_exploit_paths(self, asset_id: str | None = None) -> list[dict]:
        """Query: All exploitable paths from the recon surface.

        Traversal: target → affected-by → vuln → exploits → exploit
        """
        query = """
            SELECT
                t.label AS target,
                v.label AS vulnerability,
                e.label AS exploit,
                json_extract(v.data, '$.severity') AS severity,
                json_extract(v.data, '$.cvss')     AS cvss,
                json_extract(v.data, '$.epss')     AS epss
            FROM nodes t
            JOIN edges e1 ON e1.src = t.id AND e1.kind = 'affected-by'
            JOIN nodes v  ON e1.dst = v.id AND v.type = 'vuln'
            JOIN edges e2 ON e2.src = v.id AND e2.kind = 'exploits'
            JOIN nodes e  ON e2.dst = e.id AND e.type = 'exploit'
            WHERE t.type = 'target'
        """
        params: list[Any] = []
        if asset_id:
            query += " AND t.id = ?"
            params.append(asset_id)
        query += " ORDER BY CAST(json_extract(v.data, '$.cvss') AS REAL) DESC"

        return [dict(r) for r in self.db.execute(query, params).fetchall()]

    def get_stats(self) -> dict:
        stats: dict[str, Any] = {}
        for nt in self.NODE_TYPES:
            stats[f"{nt}s"] = self.db.execute(
                "SELECT COUNT(*) FROM nodes WHERE type = ?", (nt,)
            ).fetchone()[0]
        stats["edges"] = self.db.execute("SELECT COUNT(*) FROM edges").fetchone()[0]
        return stats


# ------------------------------------------------------------------
# 3. CrossHuntMemory
# ------------------------------------------------------------------

class CrossHuntMemory:
    """Cross-hunt pattern memory: what worked on similar tech stacks before.

    Two stores:
      h1_patterns: patterns extracted from HackerOne disclosed reports
                   (fed via your existing HackerOne MCP integration)
      hunt_outcomes: what your agent found on previous targets

    brain.py calls query_by_tech_stack() at hunt start to prime the agent
    with relevant prior art for the target's tech stack.
    """

    def __init__(self, db_path: str = "memory/cross_hunt.db"):
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self.db = _connect(db_path)
        self._create_tables()

    def _create_tables(self):
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS h1_patterns (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                tech_stack       TEXT NOT NULL,
                vuln_class       TEXT NOT NULL,
                cwe              TEXT DEFAULT '',
                payload_hint     TEXT DEFAULT '',
                report_severity  TEXT DEFAULT 'medium',
                bounty_range     TEXT DEFAULT '',
                source_report_id TEXT DEFAULT '',
                notes            TEXT DEFAULT '',
                created_at       REAL DEFAULT (unixepoch())
            );

            CREATE INDEX IF NOT EXISTS idx_h1_tech ON h1_patterns(tech_stack);
            CREATE INDEX IF NOT EXISTS idx_h1_cwe  ON h1_patterns(cwe);

            CREATE TABLE IF NOT EXISTS hunt_outcomes (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                target           TEXT NOT NULL,
                tech_stack       TEXT DEFAULT '',
                tool_used        TEXT NOT NULL,
                finding_title    TEXT DEFAULT '',
                finding_severity TEXT DEFAULT 'info',
                was_valid        INTEGER DEFAULT 0,
                confidence       REAL DEFAULT 0.0,
                seconds_to_find  REAL DEFAULT 0.0,
                notes            TEXT DEFAULT '',
                created_at       REAL DEFAULT (unixepoch())
            );

            CREATE INDEX IF NOT EXISTS idx_ho_tech ON hunt_outcomes(tech_stack);
        """)
        self.db.commit()

    # ------------------------------------------------------------------
    # H1 pattern storage (feed via HackerOne MCP)
    # ------------------------------------------------------------------

    def store_h1_pattern(self, tech_stack: str, vuln_class: str,
                         cwe: str = "", payload_hint: str = "",
                         severity: str = "medium", bounty_range: str = "",
                         report_id: str = "", notes: str = ""):
        """Store a pattern extracted from a HackerOne disclosed report."""
        self.db.execute("""
            INSERT INTO h1_patterns
            (tech_stack, vuln_class, cwe, payload_hint,
             report_severity, bounty_range, source_report_id, notes)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (tech_stack, vuln_class, cwe, payload_hint,
              severity, bounty_range, report_id, notes))
        self.db.commit()

    def query_by_tech_stack(self, tech_stack: str,
                             limit: int = 10) -> list[dict]:
        """Find H1 patterns matching the current target's tech stack.

        Called by brain.py at hunt start:
          tech = detect_tech_stack(target)  # e.g., "nginx, PHP 8.1, MySQL"
          patterns = cross_hunt.query_by_tech_stack(tech)
          # Returns: [{"vuln_class": "SQL Injection", "payload_hint": "...", ...}]

        The returned patterns are injected into the recon agent's context as
        'prior art' — "This tech stack has been associated with these vulns in
        HackerOne reports."
        """
        techs = [t.strip().lower() for t in tech_stack.split(",") if t.strip()]
        results = []
        seen_ids = set()

        for tech in techs:
            rows = self.db.execute("""
                SELECT vuln_class, cwe, payload_hint, report_severity,
                       bounty_range, notes, source_report_id
                FROM h1_patterns
                WHERE LOWER(tech_stack) LIKE ?
                ORDER BY
                    CASE report_severity
                        WHEN 'critical' THEN 1
                        WHEN 'high'     THEN 2
                        WHEN 'medium'   THEN 3
                        ELSE 4
                    END
                LIMIT ?
            """, (f"%{tech}%", limit)).fetchall()

            for row in rows:
                row_dict = dict(row)
                key = (row_dict["vuln_class"], row_dict["cwe"])
                if key not in seen_ids:
                    seen_ids.add(key)
                    results.append(row_dict)

        return results[:limit]

    # ------------------------------------------------------------------
    # Hunt outcome tracking
    # ------------------------------------------------------------------

    def record_outcome(self, target: str, tech_stack: str,
                       tool: str, title: str, severity: str,
                       was_valid: bool, confidence: float,
                       seconds: float = 0.0, notes: str = ""):
        """Record what happened in a hunt for future learning."""
        self.db.execute("""
            INSERT INTO hunt_outcomes
            (target, tech_stack, tool_used, finding_title,
             finding_severity, was_valid, confidence, seconds_to_find, notes)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (target, tech_stack, tool, title, severity,
              1 if was_valid else 0, confidence, seconds, notes))
        self.db.commit()

    def get_best_tools_for_tech(self, tech_stack: str) -> list[dict]:
        """Which tools have historically found valid findings for this tech?

        Returns tools ranked by valid finding rate, so the agent can
        prioritize the most effective tools for the current target.
        """
        techs = [t.strip().lower() for t in tech_stack.split(",") if t.strip()]
        results = []

        for tech in techs:
            rows = self.db.execute("""
                SELECT
                    tool_used,
                    COUNT(*) AS total,
                    SUM(CASE WHEN was_valid = 1 THEN 1 ELSE 0 END) AS valid,
                    AVG(confidence) AS avg_confidence,
                    AVG(seconds_to_find) AS avg_seconds
                FROM hunt_outcomes
                WHERE LOWER(tech_stack) LIKE ?
                GROUP BY tool_used
                ORDER BY valid DESC
                LIMIT 5
            """, (f"%{tech}%",)).fetchall()
            results.extend([dict(r) for r in rows])

        return results

    def auto_extract_patterns(self, result: dict, target: str, tech_stack: str, tool: str, was_valid: bool = True):
        """Automatically extract patterns from a validation result and record the outcome."""
        vuln_type = result.get("vuln_type", "Unknown")
        severity = result.get("cvss_score", 0.0)
        # Severity string
        if severity >= 9.0: sev_str = "critical"
        elif severity >= 7.0: sev_str = "high"
        elif severity >= 4.0: sev_str = "medium"
        elif severity > 0: sev_str = "low"
        else: sev_str = "info"
        
        self.record_outcome(
            target=target,
            tech_stack=tech_stack,
            tool=tool,
            title=f"{vuln_type} on {result.get('endpoint', 'unknown')}",
            severity=sev_str,
            was_valid=was_valid,
            confidence=1.0 if was_valid else 0.0,
            notes=result.get("impact", "")
        )
        
    def format_prior_art_prompt(self, tech_stack: str) -> str:
        """Format prior art as a prompt section for brain.py.

        Returns a compact text block suitable for injection into
        the recon agent's context at hunt start.
        """
        patterns = self.query_by_tech_stack(tech_stack)
        tools = self.get_best_tools_for_tech(tech_stack)

        if not patterns and not tools:
            return ""

        lines = ["## Prior Art for This Tech Stack\n"]

        if patterns:
            lines.append("**Historical vulnerability patterns (from HackerOne reports):**")
            for p in patterns[:5]:
                line = f"  - {p['vuln_class']}"
                if p.get("cwe"):
                    line += f" ({p['cwe']})"
                if p.get("report_severity"):
                    line += f" — {p['report_severity']}"
                if p.get("payload_hint"):
                    line += f" — hint: {p['payload_hint']}"
                lines.append(line)
            lines.append("")

        if tools:
            lines.append("**Most effective tools on similar targets:**")
            for t in tools[:3]:
                lines.append(
                    f"  - {t['tool_used']}: "
                    f"{t.get('valid', 0)}/{t.get('total', 0)} valid findings, "
                    f"avg confidence {float(t.get('avg_confidence') or 0):.2f}"
                )

        return "\n".join(lines)
