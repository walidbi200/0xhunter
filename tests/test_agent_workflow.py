import tempfile
import time
from pathlib import Path

from agent import (
    ReActAgent,
    RecoveryController,
    LoopDetector,
    infer_target_profile,
    infer_target_vertical,
    build_business_objects,
    seed_historical_win_patterns,
    _cleanup_empty_session,
    HuntMemory,
    _append_utility_score,
    ToolDispatcher,
)
from tools.parallel_runner import ParallelHunt, Task, TaskQueue


def test_infer_target_profile_authenticated_storefront():
    profile = infer_target_profile(
        "0rmj0r-zb.myshopify.com",
        scope_lock=False,
        cookies="session=abc",
    )
    assert profile["mode"] == "authenticated-single-host"
    assert profile["authenticated"] is True
    assert profile["single_host"] is True
    assert "run_curl_test" in profile["preferred_tools"]


def test_parallel_hunt_build_task_graph_single_host_auth():
    profile = {"authenticated": True, "single_host": True, "api_first": False}
    hunt = ParallelHunt("0rmj0r-zb.myshopify.com", recon_dir=tempfile.mkdtemp(), target_profile=profile)
    tasks = {task.name: task for task in hunt.build_task_graph()}
    assert tasks["httpx"].depends_on == []
    assert tasks["nuclei"].depends_on == ["httpx"]


def test_parallel_hunt_build_task_graph_public_target():
    profile = {"authenticated": False, "single_host": False, "api_first": False}
    hunt = ParallelHunt("gitlab.com", recon_dir=tempfile.mkdtemp(), target_profile=profile)
    tasks = {task.name: task for task in hunt.build_task_graph()}
    assert tasks["httpx"].depends_on == ["subfinder"]


def test_infer_target_vertical_travel():
    assert infer_target_vertical("trip.com") == "travel"


def test_build_business_objects_prefers_vertical_objects():
    objects = build_business_objects("travel", '{"bookingId":"1","travelerId":"2"}')
    assert "bookingId" in objects
    assert "travelerId" in objects
    assert "orderId" in objects


def test_seed_historical_win_patterns_for_travel():
    patterns = seed_historical_win_patterns("travel")
    assert "information_disclosure" in patterns
    assert "telemetry_endpoint" in patterns
    assert "booking_logic" in patterns


def test_taskqueue_cascade_failure_skips_downstream_recursively():
    queue = TaskQueue([
        Task("subfinder", lambda: False),
        Task("httpx", lambda: True, depends_on=["subfinder"]),
        Task("nuclei", lambda: True, depends_on=["httpx"]),
    ])
    queue.cascade_failure("subfinder")
    details = queue.details()
    assert details["httpx"]["status"] == "skipped"
    assert details["nuclei"]["status"] == "skipped"


def test_parse_react_text_rejects_required_arg_tools_without_args():
    agent = object.__new__(ReActAgent)
    assert agent._parse_react_text('{"tool":"learn_from_h1","arguments":{}}') is None
    assert agent._parse_react_text("Action: learn_from_h1\nAction Input: {}") is None
    assert agent._parse_react_text("learn_from_h1()") is None
    assert agent._parse_react_text("Action: run_recon") == ("run_recon", {})


def test_cleanup_empty_session_removes_artifact_free_session():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        memory.save()
        with open(f"{td}/agent_trace.jsonl", "w", encoding="utf-8") as handle:
            handle.write('{"event":"tracer_init"}\n')
        with open(f"{td}/agent_bump.txt", "w", encoding="utf-8") as handle:
            handle.write("")
        assert _cleanup_empty_session(td, memory) is True


def test_utility_score_formatting_is_appended_once():
    text = _append_utility_score("run_recon: SUCCESS", 9)
    assert text.endswith("⭐ Utility Score: 9/20")
    assert _append_utility_score(text, 9).count("⭐ Utility Score: 9/20") == 1


def test_working_memory_and_findings_summary_include_utility_scores():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        memory.append_working_memory("Interesting parameterized URLs found", utility_score=12)
        memory.add_finding("run_api_fuzz", "MEDIUM", "Possible IDOR on booking endpoint", utility_score=14)

        assert "⭐ Utility Score: 12/20" in memory.working_memory
        assert "⭐ Utility Score: 14/20" in memory.findings_summary()


def test_header_signal_annotation_extracts_actionable_leads():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        recon_dir = f"{td}/recon"
        from pathlib import Path
        Path(recon_dir).mkdir(parents=True, exist_ok=True)
        Path(f"{recon_dir}/subdomains.txt").write_text("www.trip.com\ntrip.com\n")

        dispatcher = ToolDispatcher("trip.com", memory, session_dir=td)
        signals = dispatcher._annotate_header_signals(
            "https://www.trip.com",
            {
                "Reporting-Endpoints": 'default="https://crash.trip.com/mcd_crash_server/spring/web/collect?cid=unknown&vid=unknown&page=unknown"',
                "x-trip-app-name": "online-home",
                "rootmessageid": "100014416-abc",
            },
            "",
        )

        assert "⚠ NEW SUBDOMAIN: crash.trip.com" in signals
        assert "Internal endpoint in header 'Reporting-Endpoints'" in signals
        assert "crash/telemetry endpoint exposed" in signals
        assert "internal app metadata" in signals
        extracted = dispatcher._extract_header_signals(
            "https://www.trip.com",
            {
                "Reporting-Endpoints": 'default="https://crash.trip.com/mcd_crash_server/spring/web/collect?cid=unknown&vid=unknown&page=unknown"',
            },
            "",
        )
        for signal in extracted:
            dispatcher._queue_signal_probe(signal)
        assert memory.peek_next_probe() is not None
        assert memory.peek_next_probe()["tool"] == "run_curl_test"
        assert "crash.trip.com" in memory.peek_next_probe()["args"]["url"]


def test_enumeration_engine_detects_status_differences():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        dispatcher = ToolDispatcher("trip.com", memory, session_dir=td)

        first = dispatcher._analyze_enumeration_response(
            url="https://www.trip.com/api/bookings/1",
            method="GET",
            status=404,
            headers={"Content-Type": "application/json"},
            body='{"message":"not found"}',
            elapsed_ms=180,
        )
        second = dispatcher._analyze_enumeration_response(
            url="https://www.trip.com/api/bookings/2",
            method="GET",
            status=200,
            headers={"Content-Type": "application/json"},
            body='{"bookingId":"2","status":"open"}',
            elapsed_ms=140,
        )

        assert first == []
        assert any("Status difference" in line for line in second)
        assert any(item["kind"] == "status-difference" for item in memory.enum_findings)
        assert "status difference" in memory.enum_summary().lower()


def test_enumeration_engine_detects_boolean_differences():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        dispatcher = ToolDispatcher("example.gov", memory, session_dir=td)

        dispatcher._analyze_enumeration_response(
            url="https://example.gov/Account/EmailExists?email=a@example.com",
            method="GET",
            status=200,
            headers={"Content-Type": "application/json"},
            body="true",
            elapsed_ms=90,
        )
        notes = dispatcher._analyze_enumeration_response(
            url="https://example.gov/Account/EmailExists?email=b@example.com",
            method="GET",
            status=200,
            headers={"Content-Type": "application/json"},
            body="false",
            elapsed_ms=95,
        )

        assert any("Boolean/content difference" in line for line in notes)
        assert any(item["kind"] == "boolean-difference" for item in memory.enum_findings)


def test_enumeration_engine_tracks_rate_limit_windows():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        dispatcher = ToolDispatcher("example.gov", memory, session_dir=td)

        dispatcher._analyze_enumeration_response(
            url="https://example.gov/Account/EmailExists?email=a@example.com",
            method="GET",
            status=200,
            headers={"Content-Type": "application/json"},
            body="false",
            elapsed_ms=100,
        )
        notes = dispatcher._analyze_enumeration_response(
            url="https://example.gov/Account/EmailExists?email=b@example.com",
            method="GET",
            status=429,
            headers={"Content-Type": "application/json"},
            body="Too Many Requests",
            elapsed_ms=130,
        )

        assert any("Rate-limit window detected" in line for line in notes)
        assert any(item["kind"] == "rate-limit-window" for item in memory.enum_findings)


def test_learn_from_h1_appends_target_specific_bridge(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        dispatcher = ToolDispatcher("trip.com", memory, session_dir=td)
        memory.add_observation(
            "run_curl_test",
            "\n".join(
                [
                    "curl_test → GET https://www.trip.com",
                    "Response Headers:",
                    "  Reporting-Endpoints: default=\"https://crash.trip.com/mcd_crash_server/spring/web/collect?cid=unknown&vid=unknown&page=unknown\"",
                    "  x-trip-app-name: online-home",
                    "  x-trip-app-version: 13.225.0",
                    "  x-trip-app-idc: SGP-ALI",
                ]
            ),
        )

        class FakeLearner:
            def is_available(self):
                return True

            def setup(self):
                return None

            def get_context(self, vuln_class):
                return f"{vuln_class} prior art context"

        monkeypatch.setattr("tools.h1_learner.H1Learner", FakeLearner)

        result = dispatcher.dispatch("learn_from_h1", {"vuln_class": "IDOR"})

        assert "[TargetBridge] Generated IDOR hypothesis bridge for trip.com" in result
        assert "## Target Bridge: IDOR on trip.com" in memory.working_memory
        assert "Booking IDs and reservation references" in memory.working_memory
        assert "https://crash.trip.com/mcd_crash_server/spring/web/collect" in memory.working_memory
        assert '"cid":"test","vid":"123","page":"test"' in memory.working_memory
        queued = memory.peek_next_probe()
        assert queued is not None
        assert queued["args"]["method"] == "POST"
        assert queued["args"]["headers"]["Content-Type"] == "application/json"


def test_react_agent_consumes_queued_probe_before_summary_reread():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        memory.queue_probe(
            "run_curl_test",
            {"url": "https://crash.trip.com/", "note": "queued"},
            reason="Probe extracted crash endpoint",
            source_tool="run_curl_test",
            priority=16,
        )

        agent = object.__new__(ReActAgent)
        agent.memory = memory
        consumed = agent._consume_queued_probe("read_recon_summary")

        assert consumed is not None
        tool, args, note = consumed
        assert tool == "run_curl_test"
        assert args["url"] == "https://crash.trip.com/"
        assert "instead of 'read_recon_summary'" in note
        assert memory.peek_next_probe() is None


def test_guarded_surface_marks_auth_required():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        dispatcher = ToolDispatcher("trip.com", memory, session_dir=td)
        dispatcher._update_guarded_surface("run_api_fuzz", "401 Unauthorized from API gateway")
        assert "run_api_fuzz:auth_required" in memory.guarded_classes
        assert memory.auth_state == "auth-required-blocked"


def test_target_bridge_uses_business_objects(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        dispatcher = ToolDispatcher("trip.com", memory, session_dir=td)
        memory.extend_business_objects(["bookingId", "travelerId", "orderId"])
        memory.add_observation(
            "run_curl_test",
            "x-trip-app-name: online-home\nReporting-Endpoints: default=\"https://crash.trip.com/mcd_crash_server/spring/web/collect?cid=unknown\"",
        )

        class FakeLearner:
            def is_available(self):
                return True

            def setup(self):
                return None

            def get_context(self, vuln_class):
                return f"{vuln_class} prior art context"

        monkeypatch.setattr("tools.h1_learner.H1Learner", FakeLearner)
        dispatcher.dispatch("learn_from_h1", {"vuln_class": "IDOR"})

        assert "Prioritize these target-derived business objects first:" in memory.working_memory
        assert "- bookingId" in memory.working_memory


def test_framework_playbook_detects_spring_boot_and_queues_probe():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        dispatcher = ToolDispatcher("trip.com", memory, session_dir=td)

        notes = dispatcher._apply_framework_playbooks(
            "https://www.trip.com",
            'Reporting-Endpoints: default="https://crash.trip.com/mcd_crash_server/spring/web/collect?cid=1"',
            "x-readtime: 65",
        )

        assert any("Spring Boot" in note for note in notes)
        queued = memory.peek_next_probe()
        assert queued is not None
        assert queued["tool"] == "run_curl_test"
        assert "/actuator/health" in queued["args"]["url"] or "/actuator/mappings" in queued["args"]["url"]
        assert any(item.get("framework") == "spring_boot" for item in memory.framework_signals)


def test_framework_playbook_detects_nextcloud_and_queues_status_probe():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        dispatcher = ToolDispatcher("cloud.wien.gv.at", memory, session_dir=td)

        notes = dispatcher._apply_framework_playbooks(
            "https://cloud.wien.gv.at",
            "Nextcloud 32.0.3.2",
            "/ocs/v1.php/cloud/capabilities",
        )

        assert any("Nextcloud" in note for note in notes)
        queued_urls = [entry["args"]["url"] for entry in memory.signal_to_probe_queue]
        assert "https://cloud.wien.gv.at/status.php" in queued_urls
        assert any(item.get("framework") == "nextcloud" for item in memory.framework_signals)


def test_framework_playbook_detects_saml_and_queues_metadata_probe():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        dispatcher = ToolDispatcher("example.gov", memory, session_dir=td)

        notes = dispatcher._apply_framework_playbooks(
            "https://example.gov",
            "entityID=https://example.gov/saml/metadata",
            "AssertionConsumerService",
        )

        assert any("SAML / SSO" in note for note in notes)
        queued_urls = [entry["args"]["url"] for entry in memory.signal_to_probe_queue]
        assert "https://example.gov/saml/metadata" in queued_urls


def test_framework_playbook_detects_graphql_and_queues_introspection_probe():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        dispatcher = ToolDispatcher("api.example.com", memory, session_dir=td)

        notes = dispatcher._apply_framework_playbooks(
            "https://api.example.com",
            "GraphQL playground enabled",
            "/graphql",
        )

        assert any("GraphQL" in note for note in notes)
        queued = memory.peek_next_probe()
        assert queued is not None
        assert queued["tool"] == "run_curl_test"
        assert queued["args"]["method"] == "POST"
        assert queued["args"]["url"] == "https://api.example.com/graphql"
        assert "__schema" in queued["args"]["body"]


def test_framework_playbook_detects_ftapi_and_queues_config_probe():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        dispatcher = ToolDispatcher("secumails.gesundheitsverbund.at", memory, session_dir=td)

        notes = dispatcher._apply_framework_playbooks(
            "https://secumails.gesundheitsverbund.at",
            "ftapi.pip.config.environment=development",
            "impersonation.enabled: true",
        )

        assert any("FTAPI" in note for note in notes)
        queued_urls = [entry["args"].get("url", "") for entry in memory.signal_to_probe_queue]
        assert "https://secumails.gesundheitsverbund.at/api/rest/v1/config" in queued_urls
        assert "https://secumails.gesundheitsverbund.at/api/rest/v1/impersonate" in queued_urls


def test_vertical_playbook_for_travel_queues_business_flow_probes():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        dispatcher = ToolDispatcher("trip.com", memory, session_dir=td)

        notes = dispatcher._apply_vertical_playbooks(
            "https://www.trip.com",
            "https://www.trip.com/api/bookings/123",
            '{"bookingId":"123","travelerId":"456"}',
        )

        assert any("travel" in note.lower() for note in notes)
        queued_tools = [entry["tool"] for entry in memory.signal_to_probe_queue]
        queued_urls = [entry["args"].get("url", "") for entry in memory.signal_to_probe_queue if isinstance(entry.get("args"), dict)]
        assert "run_post_param_discovery" in queued_tools
        assert "https://www.trip.com/api/bookings/123" in queued_urls


def test_vertical_playbook_for_fintech_queues_jwt_and_object_probe():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        dispatcher = ToolDispatcher("wallet.fintech.example", memory, session_dir=td)

        notes = dispatcher._apply_vertical_playbooks(
            "https://wallet.fintech.example",
            "https://wallet.fintech.example/api/wallets/abc123",
            '{"walletId":"abc123","paymentId":"pay_1"}',
        )

        assert any("fintech" in note.lower() for note in notes)
        queued_tools = [entry["tool"] for entry in memory.signal_to_probe_queue]
        queued_urls = [entry["args"].get("url", "") for entry in memory.signal_to_probe_queue if isinstance(entry.get("args"), dict)]
        assert "run_jwt_audit" in queued_tools
        assert "run_post_param_discovery" in queued_tools
        assert "https://wallet.fintech.example/api/wallets/abc123" in queued_urls


def test_business_logic_playbook_for_travel_queues_api_and_flow_probe():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        dispatcher = ToolDispatcher("trip.com", memory, session_dir=td)

        notes = dispatcher._apply_business_logic_playbooks(
            "https://www.trip.com",
            "https://www.trip.com/api/bookings/123",
            "https://www.trip.com/payment/checkout",
            '{"bookingId":"123","paymentId":"pay_1"}',
        )

        assert any("BUSINESS LOGIC PLAYBOOK" in note for note in notes)
        queued_tools = [entry["tool"] for entry in memory.signal_to_probe_queue]
        queued_urls = [entry["args"].get("url", "") for entry in memory.signal_to_probe_queue if isinstance(entry.get("args"), dict)]
        assert "run_post_param_discovery" in queued_tools
        assert "run_api_fuzz" in queued_tools
        assert "https://www.trip.com/api/bookings/123" in queued_urls or "https://www.trip.com/payment/checkout" in queued_urls


def test_race_playbook_for_ecommerce_queues_replay_probe():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        dispatcher = ToolDispatcher("shop.example.com", memory, session_dir=td)
        dispatcher.target_vertical = "ecommerce"
        memory.set_target_vertical("ecommerce")

        notes = dispatcher._apply_business_logic_playbooks(
            "https://shop.example.com",
            "https://shop.example.com/cart/redeem-coupon",
            "https://shop.example.com/checkout",
            '{"couponId":"SPRING","cartId":"c1"}',
        )

        assert any("RACE PLAYBOOK" in note for note in notes)
        replay_candidates = [
            entry for entry in memory.signal_to_probe_queue
            if entry["tool"] == "run_curl_test" and "Race playbook" in entry["args"].get("note", "")
        ]
        assert replay_candidates
        assert "replay it concurrently" in replay_candidates[0]["args"]["note"]


def test_business_logic_bridge_uses_vertical_workflow_hypotheses():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        dispatcher = ToolDispatcher("trip.com", memory, session_dir=td)
        memory.extend_business_objects(["bookingId", "paymentId", "reservationRef"])

        bridge = dispatcher._build_target_prior_art_bridge("business_logic")

        assert "Travel business-logic bridge:" in bridge
        assert "Compare booking, reservation, and itinerary state transitions" in bridge
        assert "- bookingId" in bridge


def test_source_mining_phase_queues_config_and_endpoint_probes():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        recon_js_dir = Path(td) / "recon" / "js"
        recon_js_dir.mkdir(parents=True, exist_ok=True)
        (recon_js_dir / "endpoints.txt").write_text("/api/bookings\n/graphql\n", encoding="utf-8")
        (recon_js_dir / "config_urls.txt").write_text("https://crash.trip.com/mcd_crash_server/spring/web/collect?cid=1\n", encoding="utf-8")
        (recon_js_dir / "source_map_urls.txt").write_text("/static/app.js.map\n", encoding="utf-8")
        (recon_js_dir / "client_config_hits.txt").write_text("Amplitude apiKey: test-key-12345678901234567890\n", encoding="utf-8")
        (recon_js_dir / "potential_secrets.txt").write_text("[api_key] test-key-12345678901234567890  (from https://www.trip.com/app.js)\n", encoding="utf-8")

        dispatcher = ToolDispatcher("trip.com", memory, session_dir=td)
        notes = dispatcher._mine_source_phase("trip.com", "run_js_analysis")

        assert any("Source/JS/Config Mining:" in line for line in notes)
        queued_urls = [entry["args"].get("url", "") for entry in memory.signal_to_probe_queue if isinstance(entry.get("args"), dict)]
        assert "https://trip.com/api/bookings" in queued_urls
        assert "https://trip.com/graphql" in queued_urls
        assert "https://crash.trip.com/mcd_crash_server/spring/web/collect?cid=1" in queued_urls
        assert "https://trip.com/static/app.js.map" in queued_urls
        assert "source endpoint" in memory.source_summary()


def test_source_mining_skips_out_of_scope_config_probe_queueing():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        recon_js_dir = Path(td) / "recon" / "js"
        recon_js_dir.mkdir(parents=True, exist_ok=True)
        (recon_js_dir / "config_urls.txt").write_text(
            "http://www.devpro.it/javascript_id_92.html\n"
            "http://livedocs.macromedia.com/flash/test.html\n",
            encoding="utf-8",
        )

        dispatcher = ToolDispatcher("fileshare.thorntontomasetti.com", memory, session_dir=td)
        dispatcher._mine_source_phase("fileshare.thorntontomasetti.com", "run_js_analysis")

        assert memory.signal_to_probe_queue == []
        assert memory.confirmed_signal_log == []


def test_weighted_replacement_prefers_framework_probe_over_intel_loop():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        dispatcher = ToolDispatcher("trip.com", memory, session_dir=td)
        memory.framework_signals.append({
            "framework": "spring_boot",
            "label": "Spring Boot / telemetry",
            "evidence": "spring",
            "priority": 14,
        })

        agent = object.__new__(ReActAgent)
        agent.domain = "trip.com"
        agent.memory = memory

        replacement = agent._weighted_replacement("search_hackerone_reports", {"keyword": "idor"})
        assert replacement is not None
        tool, args, reason = replacement
        assert tool == "run_curl_test"
        assert args["url"] == "https://trip.com"
        assert "Framework/disclosure path" in reason


def test_weighted_replacement_does_not_override_vuln_scan_to_curl_without_framework_signal():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        ToolDispatcher("fileshare.thorntontomasetti.com", memory, session_dir=td)
        memory.bump_success_pattern("information_disclosure", 5)
        memory.bump_success_pattern("client_config_leak", 2)

        agent = object.__new__(ReActAgent)
        agent.domain = "fileshare.thorntontomasetti.com"
        agent.memory = memory

        replacement = agent._weighted_replacement("run_vuln_scan", {})
        assert replacement is None or replacement[0] != "run_curl_test"


def test_dynamic_success_patterns_learn_from_signal_rich_observation():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        dispatcher = ToolDispatcher("trip.com", memory, session_dir=td)

        dispatcher._record_dynamic_success_patterns(
            "run_curl_test",
            "\n".join(
                [
                    "Framework Playbooks:",
                    "⚠ PLAYBOOK: Spring Boot / telemetry detected from 'reporting-endpoints'",
                    "Extracted Signals:",
                    "⚠ NEW SUBDOMAIN: crash.trip.com (not in recon list — probe this)",
                    "⚠ SIGNAL: crash/telemetry endpoint exposed → reporting-endpoints",
                ]
            ),
        )

        assert memory.dynamic_success_patterns["information_disclosure"] >= 2
        assert memory.dynamic_success_patterns["framework_specific_probe"] >= 2
        assert memory.dynamic_success_patterns["telemetry_endpoint"] >= 2


def test_weighted_replacement_can_use_dynamic_success_memory():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        ToolDispatcher("trip.com", memory, session_dir=td)
        memory.bump_success_pattern("information_disclosure", 4)
        memory.bump_success_pattern("framework_specific_probe", 3)

        agent = object.__new__(ReActAgent)
        agent.domain = "trip.com"
        agent.memory = memory

        replacement = agent._weighted_replacement("search_hackerone_reports", {"keyword": "idor"})
        assert replacement is not None
        tool, args, reason = replacement
        assert tool == "run_curl_test"
        assert args["url"] == "https://trip.com"
        assert "Learned disclosure patterns" in reason


def test_report_gate_blocks_unvalidated_report_candidate():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        dispatcher = ToolDispatcher("trip.com", memory, session_dir=td)
        memory.add_finding("run_api_fuzz", "MEDIUM", "Possible IDOR on booking endpoint", utility_score=9)

        gate = dispatcher._format_report_gate("Possible IDOR worth reporting")

        assert "No report-ready candidates yet" in gate
        assert "no concrete probe" in gate or "weak evidence chain" in gate
        assert "blocked:" in memory.report_gate_summary()


def test_report_gate_accepts_validated_candidate_and_updates_memory():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        dispatcher = ToolDispatcher("trip.com", memory, session_dir=td)
        memory.add_observation(
            "run_curl_test",
            "curl_test → GET https://www.trip.com/api/bookings/123\nStatus: 200\ninformation disclosure: exposed booking metadata for another user",
            utility_score=14,
        )
        memory.completed_steps.append("run_curl_test")
        memory.add_finding(
            "run_curl_test",
            "MEDIUM",
            "information disclosure: exposed booking metadata for another user",
            utility_score=14,
        )

        gate = dispatcher._format_report_gate("Validated booking metadata disclosure")

        assert "Validated 1 report candidate" in gate
        assert "run_curl_test" in gate
        assert "validated 1 candidate" in memory.report_gate_summary()
        assert memory.dynamic_success_patterns["information_disclosure"] >= 2


def test_run_curl_test_skips_identical_response_even_if_note_changes(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        dispatcher = ToolDispatcher("example.com", memory, session_dir=td)

        class FakeResponse:
            def __init__(self):
                self.status = 200
                self.headers = {
                    "Server": "nginx",
                    "Content-Type": "text/html",
                }

            def read(self, _n):
                return b"<html>ok</html>"

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

        class FakeOpener:
            def open(self, req, timeout=15):
                return FakeResponse()

        monkeypatch.setattr("agent.urllib.request.HTTPSHandler", lambda context=None: object())
        monkeypatch.setattr("agent.urllib.request.build_opener", lambda *args, **kwargs: FakeOpener())

        first = dispatcher.dispatch("run_curl_test", {"url": "https://example.com", "note": "first"})
        second = dispatcher.dispatch("run_curl_test", {"url": "https://example.com", "note": "second"})

        assert "Status: 200" in first
        assert "SKIPPED (identical response)" in second


def test_weighted_replacement_does_not_recurl_same_host_from_learned_pattern():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        ToolDispatcher("fileshare.thorntontomasetti.com", memory, session_dir=td)
        memory.bump_success_pattern("information_disclosure", 5)
        memory.add_observation(
            "run_curl_test",
            "curl_test → GET https://fileshare.thorntontomasetti.com\nStatus: 200\nServer: nginx",
            utility_score=8,
        )

        agent = object.__new__(ReActAgent)
        agent.domain = "fileshare.thorntontomasetti.com"
        agent.memory = memory

        replacement = agent._weighted_replacement("read_recon_summary", {})
        assert replacement is None or replacement[0] != "run_curl_test"


def test_recovery_controller_stops_returning_curl_after_repeated_curl_fallbacks():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        memory.add_observation(
            "run_curl_test",
            "curl_test → GET https://fileshare.thorntontomasetti.com\nNote: Auto-recovery pivot after repeated recon/scan loop",
            utility_score=8,
        )
        memory.add_observation(
            "run_curl_test",
            "curl_test → GET https://fileshare.thorntontomasetti.com\nNote: Auto-recovery pivot after repeated run_post_param_discovery loop",
            utility_score=8,
        )
        controller = RecoveryController(
            "fileshare.thorntontomasetti.com",
            {"single_host": True, "authenticated": False, "api_first": False},
            memory,
        )

        fallback = controller.fallback_action("read_recon_summary")
        assert fallback is not None
        assert fallback[0] == "run_js_analysis"


def test_text_fallback_does_not_double_count_tool_steps():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)

        class FakeDispatcher:
            def __init__(self, mem):
                self.memory = mem
                self.target_profile = infer_target_profile("example.com")

            def dispatch(self, name, args):
                self.memory.step_count += 1
                return f"{name} ok"

        class FakeLLM:
            def chat(self, model, system, user_msg, max_tokens=1024, temperature=0.1):
                return "Action: run_recon"

        agent = object.__new__(ReActAgent)
        agent.domain = "example.com"
        agent.memory = memory
        agent.dispatcher = FakeDispatcher(memory)
        agent.max_steps = 10
        agent.time_start = time.time()
        agent.time_budget_secs = 600
        agent.done = False
        agent.verdict = ""
        agent.target_profile = infer_target_profile("example.com")
        agent.recovery = RecoveryController(agent.domain, agent.target_profile, memory)
        agent.loop_detector = LoopDetector()
        agent.tracer = None
        agent.bump_file = ""
        agent._use_openrouter = True
        agent._llm_client = FakeLLM()
        agent.model = "fake"

        obs = agent.step()

        assert obs == "run_recon ok"
        assert memory.step_count == 1


def test_source_mining_redacts_out_of_scope_urls_from_llm_visible_notes():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        recon_js_dir = Path(td) / "recon" / "js"
        recon_js_dir.mkdir(parents=True, exist_ok=True)
        (recon_js_dir / "config_urls.txt").write_text("http://www.devpro.it/upload_progress/\n", encoding="utf-8")

        dispatcher = ToolDispatcher("fileshare.thorntontomasetti.com", memory, session_dir=td)
        notes = dispatcher._mine_source_phase("fileshare.thorntontomasetti.com", "run_js_analysis")
        rendered = "\n".join(notes)

        assert "[OOS-REDACTED:www.devpro.it]" in rendered
        assert "http://www.devpro.it/upload_progress/" not in rendered
        assert "[OOS-REDACTED:www.devpro.it]" in memory.working_memory
        assert "http://www.devpro.it/upload_progress/" not in memory.source_summary()


def test_run_curl_test_cache_ignores_volatile_headers(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        dispatcher = ToolDispatcher("example.com", memory, session_dir=td)
        responses = iter([
            {
                "Date": "Tue, 08 Apr 2026 21:00:00 GMT",
                "rootmessageid": "abc-1",
                "Server": "nginx",
                "Content-Type": "text/html",
            },
            {
                "Date": "Tue, 08 Apr 2026 21:00:05 GMT",
                "rootmessageid": "abc-2",
                "Server": "nginx",
                "Content-Type": "text/html",
            },
        ])

        class FakeResponse:
            def __init__(self, headers):
                self.status = 200
                self.headers = headers

            def read(self, _n):
                return b"<html>ok</html>"

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

        class FakeOpener:
            def open(self, req, timeout=15):
                return FakeResponse(next(responses))

        monkeypatch.setattr("agent.urllib.request.HTTPSHandler", lambda context=None: object())
        monkeypatch.setattr("agent.urllib.request.build_opener", lambda *args, **kwargs: FakeOpener())

        first = dispatcher.dispatch("run_curl_test", {"url": "https://example.com", "note": "first"})
        second = dispatcher.dispatch("run_curl_test", {"url": "https://example.com", "note": "second"})

        assert "Status: 200" in first
        assert "SKIPPED (identical response)" in second


def test_weighted_replacement_skips_candidate_marked_empty():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        ToolDispatcher("fileshare.thorntontomasetti.com", memory, session_dir=td)
        memory.guarded_classes.append("run_recon:waf_blocked")
        memory.extend_business_objects(["profileId"])
        memory.tool_results["run_post_param_discovery"] = "empty"

        agent = object.__new__(ReActAgent)
        agent.domain = "fileshare.thorntontomasetti.com"
        agent.memory = memory

        replacement = agent._weighted_replacement("read_recon_summary", {})
        assert replacement is None or replacement[0] != "run_post_param_discovery"


def test_no_progress_controller_concludes_after_repeated_empty_results():
    with tempfile.TemporaryDirectory() as td:
        session_file = f"{td}/agent_session.json"
        memory = HuntMemory(session_file)
        for tool, text in (
            ("run_post_param_discovery", "run_post_param_discovery: CLEAN\n0 POST candidates"),
            ("run_js_analysis", "run_js_analysis: CLEAN\n0 endpoints\n0 potential secrets"),
            ("run_curl_test", "SCOPE VIOLATION: www.devpro.it is out of scope. Request blocked."),
            ("run_curl_test", "run_curl_test SKIPPED (identical response): https://example.com"),
        ):
            memory.add_observation(tool, text)

        agent = object.__new__(ReActAgent)
        agent.memory = memory
        agent.done = False
        agent.verdict = ""
        agent.tracer = None
        agent.time_start = time.time()

        final_obs = agent._maybe_conclude_no_progress("run_js_analysis: CLEAN\n0 endpoints")

        assert agent.done is True
        assert "No-progress threshold reached" in final_obs
        assert "No actionable surface found" in agent.verdict
        assert "4+ consecutive empty/blocked results" in memory.working_memory
