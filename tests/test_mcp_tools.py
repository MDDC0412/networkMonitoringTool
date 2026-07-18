import pytest

from network_monitor.mcp_tools import (
    MCPToolRegistry,
    ToolValidationError,
    build_monitoring_registry,
)


class Context:
    def current(self):
        return {"status": "ok"}

    def choose(self, endpoint: str):
        return {"selected": endpoint}


def test_registry_exposes_openai_compatible_tool_schema():
    registry = MCPToolRegistry()
    registry.register(
        "get_current_metrics",
        "读取当前指标",
        properties={},
        handler=Context().current,
    )

    schemas = registry.schemas()

    assert schemas == [
        {
            "type": "function",
            "function": {
                "name": "get_current_metrics",
                "description": "读取当前指标",
                "parameters": {"type": "object", "properties": {}, "additionalProperties": False},
            },
        }
    ]


def test_registry_rejects_unknown_tool_and_extra_arguments():
    registry = MCPToolRegistry()
    registry.register(
        "select_endpoint",
        "选择端点",
        properties={"endpoint": {"type": "string"}},
        required=["endpoint"],
        handler=Context().choose,
    )

    with pytest.raises(ToolValidationError):
        registry.call("missing", {})
    with pytest.raises(ToolValidationError):
        registry.call("select_endpoint", {"endpoint": "1.2.3.4", "shell": "whoami"})

    assert registry.call("select_endpoint", {"endpoint": "1.2.3.4"}) == {"selected": "1.2.3.4"}


def test_monitoring_registry_reads_snapshot_and_queues_control_commands():
    commands = []
    registry = build_monitoring_registry(
        snapshot_provider=lambda: {"metrics": {"application_status": "FLOW_STALL"}},
        command_submitter=lambda name, arguments: commands.append((name, arguments)),
        endpoint_probe=lambda endpoint: {"endpoint": endpoint, "latency_ms": 42.0},
    )

    assert registry.call("get_current_metrics", {}) == {"application_status": "FLOW_STALL"}
    assert registry.call("start_monitoring", {}) == {"queued": True}
    assert registry.call("probe_endpoint", {"endpoint": "203.0.113.9"}) == {
        "endpoint": "203.0.113.9",
        "latency_ms": 42.0,
    }
    assert commands == [("start_monitoring", {})]


def test_monitoring_registry_supports_candidate_query_and_monitor_configuration():
    commands = []
    registry = build_monitoring_registry(
        snapshot_provider=lambda: {},
        command_submitter=lambda name, arguments: commands.append((name, arguments)),
        process_candidate_finder=lambda query: [{"pid": 20, "name": "DeltaForceClient.exe", "score": 150}],
    )

    assert registry.call("find_process_candidates", {"query": "三角洲行动"})[0]["pid"] == 20
    assert registry.call(
        "configure_monitoring",
        {"duration_minutes": 30, "enable_ai_report": True},
    ) == {"queued": True}
    assert commands == [
        (
            "configure_monitoring",
            {"duration_minutes": 30, "enable_ai_report": True},
        )
    ]


def test_monitoring_registry_exposes_verified_target_discovery_tools():
    registry = build_monitoring_registry(
        snapshot_provider=lambda: {},
        command_submitter=lambda _name, _arguments: None,
        builtin_node_finder=lambda query: [{"name": "网易游戏", "host": "game.163.com", "score": 95}],
        hostname_resolver=lambda hostname: {"hostname": hostname, "ips": ["203.0.113.8"]},
        gateway_provider=lambda: {"ip": "192.168.1.1"},
        lan_candidate_finder=lambda query: [{"ip": "192.168.1.1", "type": "网关", "score": 100}],
    )

    assert registry.call("list_builtin_nodes", {"query": "网易游戏"})[0]["host"] == "game.163.com"
    assert registry.call("resolve_hostname", {"hostname": "baidu.com"}) == {
        "hostname": "baidu.com",
        "ips": ["203.0.113.8"],
    }
    assert registry.call("get_default_gateway", {}) == {"ip": "192.168.1.1"}
    assert registry.call("find_lan_candidates", {"query": "路由器"})[0]["ip"] == "192.168.1.1"


def test_mutating_tool_command_keeps_agent_request_id_for_ui_guard():
    commands = []
    registry = build_monitoring_registry(
        snapshot_provider=lambda: {},
        command_submitter=lambda name, arguments: commands.append((name, arguments)),
        request_id_provider=lambda: 12,
    )

    assert registry.call("start_monitoring", {}) == {"queued": True}
    assert commands == [("start_monitoring", {"agent_request_id": 12})]


def test_registry_exposes_interpretation_candidates_before_monitoring_ambiguous_name():
    registry = build_monitoring_registry(
        snapshot_provider=lambda: {},
        command_submitter=lambda _name, _arguments: None,
        interpretation_finder=lambda query: [
            {
                "kind": "node",
                "identifier": "网易游戏",
                "label": "网易游戏网络节点 (game.163.com)",
                "score": 100.0,
                "reason": "内置游戏节点",
            },
            {
                "kind": "process_lookup",
                "identifier": query,
                "label": "本机网易游戏进程",
                "score": 30.0,
                "reason": "当前未发现匹配进程",
            },
        ],
    )

    assert registry.call("find_monitoring_interpretations", {"query": "网易游戏"})[0]["kind"] == "node"


def test_monitoring_configuration_does_not_require_unspecified_duration_or_report():
    commands = []
    registry = build_monitoring_registry(
        snapshot_provider=lambda: {},
        command_submitter=lambda name, arguments: commands.append((name, arguments)),
    )

    assert registry.call("configure_monitoring", {}) == {"queued": True}
    assert commands == [("configure_monitoring", {})]
