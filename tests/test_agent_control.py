from network_monitor.agent_control import (
    AgentSessionContext,
    AgentRequestGuard,
    CandidateSelectionController,
    ProcessSnapshot,
    TargetCandidate,
    filter_deferred_agent_commands,
    rank_monitoring_interpretations,
    filter_current_session_update_commands,
    parse_monitoring_options_patch,
)


def test_controller_lists_name_matches_and_auto_selects_best_after_deadline():
    controller = CandidateSelectionController(timeout_sec=10.0)
    candidates = controller.begin(
        "三角洲行动",
        [
            ProcessSnapshot(10, "DeltaForceLauncher.exe", 0.0, 0),
            ProcessSnapshot(20, "DeltaForceClient.exe", 5_000_000.0, 3),
        ],
        now=100.0,
    )

    assert [item.pid for item in candidates] == [20, 10]
    assert controller.resolve(now=109.9) is None
    assert controller.resolve(now=110.0).pid == 20


def test_controller_never_selects_when_query_has_no_match():
    controller = CandidateSelectionController(timeout_sec=10.0)
    candidates = controller.begin(
        "三角洲行动",
        [ProcessSnapshot(99, "notepad.exe", 10_000_000.0, 4)],
        now=1.0,
    )

    assert candidates == []
    assert controller.resolve(now=20.0) is None


def test_explicit_candidate_selection_wins_before_deadline():
    controller = CandidateSelectionController(timeout_sec=10.0)
    controller.begin(
        "delta",
        [
            ProcessSnapshot(1, "DeltaForceClient.exe", 3_000_000.0, 2),
            ProcessSnapshot(2, "DeltaForceClient-Win64.exe", 1_000_000.0, 1),
        ],
        now=1.0,
    )

    assert controller.select(pid=2).pid == 2
    assert controller.resolve(now=20.0) is None


def test_controller_normalizes_delta_force_spacing_and_executable_suffix():
    controller = CandidateSelectionController()

    candidates = controller.begin(
        "Delta Force",
        [ProcessSnapshot(7, "DeltaForceClient.exe", 1_000_000.0, 2)],
        now=0.0,
    )

    assert [item.pid for item in candidates] == [7]


def test_request_guard_auto_selects_highest_scored_target_and_releases_its_commands_only():
    guard = AgentRequestGuard(timeout_sec=10.0)
    request_id = guard.begin(now=100.0)
    guard.defer_command(request_id, "start_monitoring", {})
    guard.set_candidates(
        request_id,
        [
            TargetCandidate("lan", "192.168.1.2", "普通设备", 50.0),
            TargetCandidate("lan", "192.168.1.1", "路由器", 100.0),
        ],
        now=100.0,
    )

    assert guard.resolve(now=109.9) is None
    selected = guard.resolve(now=110.0)

    assert selected is not None
    assert selected.identifier == "192.168.1.1"
    assert guard.release_commands(request_id) == [("start_monitoring", {})]


def test_request_guard_cancellation_discards_only_active_request_commands():
    guard = AgentRequestGuard()
    first = guard.begin(now=1.0)
    guard.defer_command(first, "start_monitoring", {})
    guard.cancel(first)

    second = guard.begin(now=2.0)
    guard.defer_command(second, "stop_monitoring", {})
    guard.set_candidates(second, [TargetCandidate("node", "网易游戏", "网易游戏", 90.0)], now=2.0)
    assert guard.resolve(now=12.0) is not None

    assert guard.release_commands(first) == []
    assert guard.release_commands(second) == [("stop_monitoring", {})]


def test_request_guard_rejects_concurrent_request_until_active_request_is_finished():
    guard = AgentRequestGuard()

    assert guard.begin(now=1.0) == 1
    assert guard.begin(now=2.0) is None

    guard.cancel(1)
    assert guard.begin(now=3.0) == 2


def test_selected_candidate_is_the_only_allowed_target_switch():
    commands = [
        ("select_process", {"pid": 999}),
        ("configure_monitoring", {"duration_minutes": 30}),
        ("start_monitoring", {}),
    ]

    assert filter_deferred_agent_commands(commands) == [
        ("configure_monitoring", {"duration_minutes": 30}),
        ("start_monitoring", {}),
    ]


def test_request_guard_keeps_request_open_after_candidate_lookup_until_candidates_arrive():
    guard = AgentRequestGuard()
    request_id = guard.begin(now=1.0)

    assert guard.expect_candidates(request_id)
    assert guard.awaiting_candidates
    assert guard.is_active(request_id)

    guard.set_candidates(request_id, [TargetCandidate("custom", "baidu.com", "baidu.com", 100.0)], now=2.0)
    assert not guard.awaiting_candidates
    assert guard.pending


def test_request_guard_reports_deferred_commands_for_targetless_execution_plan():
    guard = AgentRequestGuard()
    request_id = guard.begin(now=1.0)
    guard.defer_command(request_id, "pause_monitoring", {})

    assert guard.has_deferred_commands(request_id)


def test_ambiguous_service_name_prefers_builtin_node_but_keeps_process_meaning_visible():
    candidates = rank_monitoring_interpretations(
        "网易游戏",
        builtin_nodes=[{"name": "网易游戏", "host": "game.163.com", "category": "国内-游戏"}],
        process_count=0,
    )

    assert [candidate.kind for candidate in candidates] == ["node", "process_lookup"]
    assert candidates[0].score > candidates[1].score
    assert "game.163.com" in candidates[0].label


def test_process_interpretation_keeps_deferred_plan_until_process_candidate_is_selected():
    guard = AgentRequestGuard()
    request_id = guard.begin(now=1.0)
    guard.defer_command(request_id, "start_monitoring", {})
    guard.set_candidates(
        request_id,
        [TargetCandidate("process_lookup", "网易游戏", "本机网易游戏进程", 70.0)],
        now=1.0,
    )

    interpretation = guard.resolve(now=11.0)
    assert interpretation is not None
    assert guard.has_deferred_commands(request_id)

    guard.expect_candidates(request_id)
    guard.set_candidates(
        request_id,
        [TargetCandidate("process", "42", "网易游戏客户端 PID 42", 90.0)],
        now=11.0,
    )
    assert guard.resolve(now=21.0) is not None
    assert guard.release_commands(request_id) == [("start_monitoring", {})]


def test_session_context_defaults_to_manual_stop_and_no_ai_report_after_target_selection():
    context = AgentSessionContext()

    context.select_target(TargetCandidate("node", "QQ 游戏", "QQ 游戏网络节点", 100.0))

    assert context.target_label == "QQ 游戏网络节点"
    assert context.duration_minutes is None
    assert context.enable_ai_report is False


def test_session_context_updates_monitoring_options_without_losing_current_target():
    context = AgentSessionContext()
    context.select_target(TargetCandidate("node", "QQ 游戏", "QQ 游戏网络节点", 100.0))

    context.update_monitoring_options(duration_minutes=5, enable_ai_report=True)

    assert context.target_identifier == "QQ 游戏"
    assert context.duration_minutes == 5
    assert context.enable_ai_report is True


def test_current_session_update_allows_only_explicit_configuration_commands():
    commands = [
        ("configure_monitoring", {"duration_minutes": 5, "enable_ai_report": True}),
        ("start_monitoring", {}),
        ("select_builtin_node", {"name": "QQ 游戏"}),
    ]

    assert filter_current_session_update_commands(commands) == [
        ("configure_monitoring", {"duration_minutes": 5, "enable_ai_report": True})
    ]


def test_parse_monitoring_options_patch_reads_minutes_and_report_request():
    assert parse_monitoring_options_patch("5min，需要报表") == {
        "duration_minutes": 5,
        "enable_ai_report": True,
    }


def test_parse_monitoring_options_patch_does_not_invent_missing_values():
    assert parse_monitoring_options_patch("需要报表") == {"enable_ai_report": True}
    assert parse_monitoring_options_patch("QQ游戏") == {}
