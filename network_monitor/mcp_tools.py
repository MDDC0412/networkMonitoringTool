"""应用内部的 MCP 风格工具注册表。

该模块只负责工具 schema、参数校验和白名单分发，不执行任意系统命令。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable


class ToolValidationError(ValueError):
    """工具名称或参数不符合白名单定义。"""


@dataclass(frozen=True, slots=True)
class ToolSpec:
    name: str
    description: str
    properties: dict[str, dict[str, Any]]
    required: tuple[str, ...]
    handler: Callable[..., Any]
    read_only: bool


class MCPToolRegistry:
    """把本地监控能力暴露为可供 OpenAI tool calling 使用的工具。"""

    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}

    def register(
        self,
        name: str,
        description: str,
        *,
        properties: dict[str, dict[str, Any]],
        handler: Callable[..., Any],
        required: list[str] | tuple[str, ...] | None = None,
        read_only: bool = True,
    ) -> None:
        normalized_name = name.strip()
        if not normalized_name or normalized_name in self._tools:
            raise ValueError("tool name must be unique and non-empty")
        required_names = tuple(required or ())
        unknown_required = set(required_names) - set(properties)
        if unknown_required:
            raise ValueError(f"required properties are undefined: {sorted(unknown_required)}")
        self._tools[normalized_name] = ToolSpec(
            name=normalized_name,
            description=description.strip(),
            properties=dict(properties),
            required=required_names,
            handler=handler,
            read_only=bool(read_only),
        )

    def schemas(self) -> list[dict[str, Any]]:
        """返回 OpenAI Chat Completions 的 ``tools`` schema。"""
        schemas: list[dict[str, Any]] = []
        for spec in self._tools.values():
            parameters: dict[str, Any] = {
                "type": "object",
                "properties": spec.properties,
                "additionalProperties": False,
            }
            if spec.required:
                parameters["required"] = list(spec.required)
            schemas.append(
                {
                    "type": "function",
                    "function": {
                        "name": spec.name,
                        "description": spec.description,
                        "parameters": parameters,
                    },
                }
            )
        return schemas

    def call(self, name: str, arguments: dict[str, Any]) -> Any:
        """校验并执行一个已注册工具。"""
        spec = self._tools.get(name)
        if spec is None:
            raise ToolValidationError(f"unknown tool: {name}")
        if not isinstance(arguments, dict):
            raise ToolValidationError("tool arguments must be an object")

        missing = [field for field in spec.required if field not in arguments]
        if missing:
            raise ToolValidationError(f"missing required arguments: {missing}")

        unknown = set(arguments) - set(spec.properties)
        if unknown:
            raise ToolValidationError(f"unknown arguments: {sorted(unknown)}")

        for key, value in arguments.items():
            expected_type = spec.properties[key].get("type")
            if expected_type == "string" and not isinstance(value, str):
                raise ToolValidationError(f"argument {key} must be a string")
            if expected_type == "integer" and (isinstance(value, bool) or not isinstance(value, int)):
                raise ToolValidationError(f"argument {key} must be an integer")
            if expected_type == "number" and (isinstance(value, bool) or not isinstance(value, (int, float))):
                raise ToolValidationError(f"argument {key} must be a number")
            if expected_type == "boolean" and not isinstance(value, bool):
                raise ToolValidationError(f"argument {key} must be a boolean")

        return spec.handler(**arguments)

    def has(self, name: str) -> bool:
        return name in self._tools


def build_monitoring_registry(
    *,
    snapshot_provider: Callable[[], dict[str, Any]],
    command_submitter: Callable[[str, dict[str, Any]], None],
    endpoint_probe: Callable[[str], dict[str, Any]] | None = None,
    process_candidate_finder: Callable[[str], list[dict[str, Any]]] | None = None,
    builtin_node_finder: Callable[[str], list[dict[str, Any]]] | None = None,
    hostname_resolver: Callable[[str], dict[str, Any]] | None = None,
    gateway_provider: Callable[[], dict[str, Any]] | None = None,
    lan_candidate_finder: Callable[[str], list[dict[str, Any]]] | None = None,
    interpretation_finder: Callable[[str], list[dict[str, Any]]] | None = None,
    request_id_provider: Callable[[], int | None] | None = None,
) -> MCPToolRegistry:
    """构建供内部 AI 使用的监控工具白名单。"""
    registry = MCPToolRegistry()

    def snapshot_section(name: str, fallback: Any) -> Any:
        snapshot = snapshot_provider()
        return snapshot.get(name, fallback) if isinstance(snapshot, dict) else fallback

    registry.register(
        "get_current_metrics",
        "读取当前监听目标、路径延迟、应用流状态和置信度。",
        properties={},
        handler=lambda: snapshot_section("metrics", {}),
    )
    registry.register(
        "get_capture_health",
        "读取抓包引擎的运行状态和归因计数。",
        properties={},
        handler=lambda: snapshot_section("capture_health", {}),
    )
    registry.register(
        "list_active_endpoints",
        "读取当前活动远端端点及其流量、包间隔和分类结果。",
        properties={"pid": {"type": "integer"}},
        handler=lambda pid=None: [
            item for item in snapshot_section("endpoints", []) if pid is None or item.get("pid") == pid
        ],
    )
    registry.register(
        "get_application_health",
        "读取当前应用流健康状态。",
        properties={},
        handler=lambda: snapshot_section("application_health", {}),
    )
    registry.register(
        "list_lan_devices",
        "读取已发现的局域网设备。",
        properties={},
        handler=lambda: snapshot_section("lan_devices", []),
    )
    if endpoint_probe is not None:
        registry.register(
            "probe_endpoint",
            "探测一个候选端点的 ICMP 路径延迟和丢包，仅用于端点比较。",
            properties={"endpoint": {"type": "string"}},
            required=["endpoint"],
            handler=lambda endpoint: endpoint_probe(endpoint),
        )
    if process_candidate_finder is not None:
        registry.register(
            "find_process_candidates",
            "按用户给出的游戏或应用名称查找候选进程；多候选时必须由应用展示选择列表。",
            properties={"query": {"type": "string"}},
            required=["query"],
            handler=lambda query: process_candidate_finder(query),
        )

    if builtin_node_finder is not None:
        registry.register(
            "list_builtin_nodes",
            "按用户名称或类别查询内置常用服务节点；返回的节点才能作为监听候选。",
            properties={"query": {"type": "string"}},
            required=["query"],
            handler=lambda query: builtin_node_finder(query),
        )
    if hostname_resolver is not None:
        registry.register(
            "resolve_hostname",
            "解析并验证一个候选域名，只有返回 IP 的结果才能作为域名监听目标。",
            properties={"hostname": {"type": "string"}},
            required=["hostname"],
            handler=lambda hostname: hostname_resolver(hostname),
        )
    if gateway_provider is not None:
        registry.register(
            "get_default_gateway",
            "读取本机当前网络的默认 IPv4 网关，用于识别路由器候选。",
            properties={},
            handler=gateway_provider,
        )
    if lan_candidate_finder is not None:
        registry.register(
            "find_lan_candidates",
            "从本机已发现的局域网设备和默认网关中查找路由器或设备候选。",
            properties={"query": {"type": "string"}},
            required=["query"],
            handler=lambda query: lan_candidate_finder(query),
        )
    if interpretation_finder is not None:
        registry.register(
            "find_monitoring_interpretations",
            "当用户目标可能是本机进程、内置节点或其他监听对象时，返回可解释的含义候选；先选择含义，再执行后续监听。",
            properties={"query": {"type": "string"}},
            required=["query"],
            handler=lambda query: interpretation_finder(query),
        )

    def queue_command(name: str, arguments: dict[str, Any]) -> dict[str, bool]:
        payload = dict(arguments)
        request_id = request_id_provider() if request_id_provider is not None else None
        if request_id is not None:
            payload["agent_request_id"] = request_id
        command_submitter(name, payload)
        return {"queued": True}

    for name, description in (
        ("start_monitoring", "开始当前目标的监听。"),
        ("pause_monitoring", "暂停正在进行的监听。"),
        ("resume_monitoring", "恢复已暂停的监听。"),
        ("stop_monitoring", "停止监听并生成会话结果。"),
        ("scan_lan", "重新扫描局域网设备。"),
    ):
        registry.register(
            name,
            description,
            properties={},
            handler=lambda tool_name=name: queue_command(tool_name, {}),
            read_only=False,
        )

    registry.register(
        "select_process",
        "选择指定 PID 作为当前监听目标。",
        properties={"pid": {"type": "integer"}},
        required=["pid"],
        handler=lambda pid: queue_command("select_process", {"pid": pid}),
        read_only=False,
    )
    registry.register(
        "configure_monitoring",
        "仅设置用户明确指定的定时监听时长和结束后 AI 分析报表选项；未提及的字段不得填写。",
        properties={
            "duration_minutes": {"type": "integer"},
            "enable_ai_report": {"type": "boolean"},
        },
        handler=lambda duration_minutes=None, enable_ai_report=None: queue_command(
            "configure_monitoring",
            {
                **({"duration_minutes": duration_minutes} if duration_minutes is not None else {}),
                **({"enable_ai_report": enable_ai_report} if enable_ai_report is not None else {}),
            },
        ),
        read_only=False,
    )
    registry.register(
        "select_endpoint",
        "为指定进程手动锁定一个远端 IP。",
        properties={"pid": {"type": "integer"}, "endpoint": {"type": "string"}},
        required=["pid", "endpoint"],
        handler=lambda pid, endpoint: queue_command(
            "select_endpoint", {"pid": pid, "endpoint": endpoint}
        ),
        read_only=False,
    )
    registry.register(
        "select_builtin_node",
        "将已查询到的内置节点设为当前监听目标。",
        properties={"name": {"type": "string"}},
        required=["name"],
        handler=lambda name: queue_command("select_builtin_node", {"name": name}),
        read_only=False,
    )
    registry.register(
        "select_custom_target",
        "将已通过 DNS 解析验证的域名或 IP 设为当前监听目标。",
        properties={"target": {"type": "string"}},
        required=["target"],
        handler=lambda target: queue_command("select_custom_target", {"target": target}),
        read_only=False,
    )
    registry.register(
        "select_lan_device",
        "将已发现的局域网设备 IP 设为当前监听目标。",
        properties={"ip": {"type": "string"}},
        required=["ip"],
        handler=lambda ip: queue_command("select_lan_device", {"ip": ip}),
        read_only=False,
    )
    return registry
