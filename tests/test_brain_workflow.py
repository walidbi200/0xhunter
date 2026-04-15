import tempfile
from pathlib import Path

from brain import Brain


def _make_brain_stub():
    brain = object.__new__(Brain)
    brain.enabled = True
    brain.target_context = ""
    brain.current_target = ""
    brain.current_tech_stack = []
    brain.current_auth_type = "unknown"
    brain.current_profile = "generic"
    brain.current_target_vertical = "generic"
    brain.current_business_objects = []
    brain.current_framework_signals = []
    brain.current_guarded_classes = []
    brain.current_historical_win_pattern = []
    brain.session_goal = ""
    brain._visited_ledger = {}
    brain._progress_scores = []
    brain._rotation_clock = 0.0
    brain.model = "test-model"
    brain.router = None
    brain._llm = type("LLM", (), {"provider": "openrouter"})()
    brain.client = None
    return brain


def test_brain_target_context_is_injected_into_user_prompt():
    brain = _make_brain_stub()
    brain.set_target(
        target="trip.com",
        tech_stack=["Spring Boot", "GraphQL"],
        auth_type="authenticated or mixed-auth surface",
        profile="api-heavy target",
        session_goal="focus on api-specific bugs",
        target_vertical="travel",
        business_objects=["bookingId", "travelerId"],
        framework_signals=["Spring Boot / telemetry"],
        guarded_classes=["auth_required"],
        historical_win_pattern=["information_disclosure", "telemetry_endpoint"],
    )
    prompt = brain._compose_user_prompt("Test this endpoint.")
    assert "CURRENT TARGET: trip.com" in prompt
    assert "TECH STACK: Spring Boot, GraphQL" in prompt
    assert "TARGET VERTICAL: travel" in prompt
    assert "BUSINESS OBJECTS: bookingId, travelerId" in prompt
    assert "FRAMEWORK SIGNALS: Spring Boot / telemetry" in prompt
    assert "GUARDED CLASSES: auth_required" in prompt
    assert "HISTORICAL WINS: information_disclosure, telemetry_endpoint" in prompt
    assert prompt.endswith("Test this endpoint.")


def test_brain_derives_target_parity_for_trip_target():
    brain = _make_brain_stub()
    parity = brain._derive_target_parity(
        "trip.com",
        "Reporting-Endpoints: default=https://crash.trip.com/mcd_crash_server/spring/web/collect?cid=unknown",
        '{"bookingId":"1","travelerId":"2"}',
        "401 auth required",
    )
    assert parity["target_vertical"] == "travel"
    assert "bookingId" in parity["business_objects"]
    assert "travelerId" in parity["business_objects"]
    assert "Spring Boot / telemetry" in parity["framework_signals"]
    assert "auth_required" in parity["guarded_classes"]
    assert "telemetry_endpoint" in parity["historical_win_pattern"]


def test_brain_loop_helpers_detect_repeats_and_stagnation():
    brain = _make_brain_stub()
    assert brain.should_skip("curl", "curl https://example.com") is False
    assert brain.should_skip("curl", "curl https://example.com") is True
    assert brain.record_progress(False) is False
    assert brain.record_progress(False) is False
    assert brain.record_progress(False) is True


def test_execute_allowlisted_command_supports_safe_pipes():
    brain = _make_brain_stub()
    brain.ensure_tool = lambda tool_name: True
    rc, stdout, stderr = brain._execute_allowlisted_command(
        "python3 --version | python3 --version",
        {"python3"},
        timeout=10,
    )
    assert rc == 0
    assert "Python" in stdout
    assert stderr in ("", stderr)


def test_post_recon_hook_extracts_custom_test_scripts():
    brain = _make_brain_stub()
    brain.analyze_recon = lambda recon_dir: "Recon says GraphQL and /api/v1/bookings exist."
    brain._read_file_sample = lambda path, max_bytes=12000: "https://trip.com [200] [GraphQL,Spring Boot]"
    brain._stream = lambda prompt, label, max_tokens=0, task=None: (
        "# Custom Plan\n\n"
        "## Target 1\n"
        "FILE: custom_test_1.py\n"
        "```python\n"
        "import json\n"
        "print(json.dumps({'target': 'trip.com'}))\n"
        "```\n"
    )

    with tempfile.TemporaryDirectory() as td:
        recon_dir = Path(td) / "recon"
        recon_dir.mkdir(parents=True, exist_ok=True)
        result = brain.post_recon_hook(str(recon_dir))
        dossier = recon_dir / "brain" / "scan_plan.md"
        script = recon_dir / "brain" / "custom_tests" / "custom_test_1.py"
        launcher = recon_dir / "brain" / "scan_plan.sh"

        assert "FILE: custom_test_1.py" in result
        assert dossier.exists()
        assert script.exists()
        assert launcher.exists()
        assert 'python3 "custom_test_1.py"' in launcher.read_text()
