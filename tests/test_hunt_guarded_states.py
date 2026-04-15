import json
from pathlib import Path
from urllib.error import HTTPError

import urllib.request

from agent import HuntMemory, ToolDispatcher
import hunt


def test_run_api_fuzz_returns_auth_required_for_guarded_results(tmp_path, monkeypatch):
    recon_dir = tmp_path / "recon"
    findings_dir = tmp_path / "findings"
    recon_dir.mkdir()
    findings_dir.mkdir()
    live_file = recon_dir / "live_hosts.txt"
    live_file.write_text("https://api.example.com\n", encoding="utf-8")

    orig_isfile = hunt.os.path.isfile

    def fake_isfile(path):
        if path in {
            str(live_file),
            "wordlists/api_endpoints.txt",
        }:
            return True
        return orig_isfile(path)

    def fake_run(cmd, timeout=None, check=None, capture_output=None, text=None):
        output_file = Path(cmd[cmd.index("-o") + 1])
        output_file.parent.mkdir(parents=True, exist_ok=True)
        output_file.write_text(
            json.dumps({"results": [{"status": 401, "url": "https://api.example.com/auth/me"}]}),
            encoding="utf-8",
        )
        return hunt.subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(hunt, "_resolve_recon_dir", lambda domain: str(recon_dir))
    monkeypatch.setattr(hunt, "_resolve_findings_dir", lambda domain, create=True: str(findings_dir))
    monkeypatch.setattr(hunt.os.path, "isfile", fake_isfile)
    monkeypatch.setattr(hunt.subprocess, "run", fake_run)

    result = hunt.run_api_fuzz("example.com")

    assert result["state"] == "auth_required"
    assert "auth required" in result["summary"].lower()


def test_run_cors_check_returns_rate_limited_when_responses_are_429(tmp_path, monkeypatch):
    recon_dir = tmp_path / "recon"
    findings_dir = tmp_path / "findings"
    recon_dir.mkdir()
    findings_dir.mkdir()
    live_file = recon_dir / "live_hosts.txt"
    live_file.write_text("https://portal.example.com\n", encoding="utf-8")

    monkeypatch.setattr(hunt, "_resolve_recon_dir", lambda domain: str(recon_dir))
    monkeypatch.setattr(hunt, "_resolve_findings_dir", lambda domain, create=True: str(findings_dir))

    def fake_urlopen(req, context=None, timeout=None):
        raise HTTPError(
            req.full_url,
            429,
            "Too Many Requests",
            hdrs={},
            fp=None,
        )

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

    result = hunt.run_cors_check("example.com")

    assert result["state"] == "rate_limited"
    assert "rate limited" in result["summary"].lower()


def test_run_sqlmap_targeted_returns_waf_blocked_from_output(tmp_path, monkeypatch):
    recon_dir = tmp_path / "recon"
    findings_dir = tmp_path / "findings"
    recon_dir.mkdir()
    findings_dir.mkdir()
    urls_dir = recon_dir / "urls"
    urls_dir.mkdir()
    (urls_dir / "with_params.txt").write_text(
        "https://app.example.com/search?q=test&id=1\n",
        encoding="utf-8",
    )

    def fake_run(cmd, capture_output=None, text=None, timeout=None):
        return hunt.subprocess.CompletedProcess(
            cmd,
            0,
            "all tested parameters appear to be not injectable",
            "403 forbidden by waf",
        )

    monkeypatch.setattr(hunt, "_resolve_recon_dir", lambda domain: str(recon_dir))
    monkeypatch.setattr(hunt, "_resolve_findings_dir", lambda domain, create=True: str(findings_dir))
    monkeypatch.setattr(hunt.subprocess, "run", fake_run)

    result = hunt.run_sqlmap_targeted("example.com")

    assert result["state"] == "waf_blocked"
    assert "waf blocked" in result["summary"].lower()


def test_agent_summary_preserves_rich_guarded_state(tmp_path):
    session_file = tmp_path / "agent_session.json"
    memory = HuntMemory(str(session_file))
    dispatcher = ToolDispatcher("example.com", memory, session_dir=str(tmp_path))

    summary = dispatcher._summarize_findings(
        "example.com",
        "run_api_fuzz",
        {"state": "auth_required", "summary": "auth required — API fuzzing responses were dominated by guarded states"},
    )

    assert "guarded surface — auth required" in summary.lower()
