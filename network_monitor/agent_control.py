"""受限 Agent 的进程候选选择状态机。"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any


@dataclass(frozen=True, slots=True)
class ProcessSnapshot:
    pid: int
    name: str
    total_bps: float
    active_endpoint_count: int


@dataclass(frozen=True, slots=True)
class ProcessCandidate:
    pid: int
    name: str
    total_bps: float
    active_endpoint_count: int
    score: float


@dataclass(frozen=True, slots=True)
class TargetCandidate:
    """一个可由 Agent 选择的应用内监听目标。"""

    kind: str
    identifier: str
    label: str
    score: float
    reason: str = ""


@dataclass(slots=True)
class AgentSessionContext:
    """跨多条自然语言消息保留当前 Agent 监听任务的明确状态。"""

    target_kind: str = ""
    target_identifier: str = ""
    target_label: str = ""
    duration_minutes: int | None = None
    enable_ai_report: bool = False

    def select_target(self, candidate: TargetCandidate) -> None:
        self.target_kind = candidate.kind
        self.target_identifier = candidate.identifier
        self.target_label = candidate.label
        self.duration_minutes = None
        self.enable_ai_report = False

    def update_monitoring_options(
        self,
        *,
        duration_minutes: int | None = None,
        enable_ai_report: bool | None = None,
    ) -> None:
        if duration_minutes is not None:
            self.duration_minutes = max(int(duration_minutes), 1)
        if enable_ai_report is not None:
            self.enable_ai_report = bool(enable_ai_report)

    @property
    def has_target(self) -> bool:
        return bool(self.target_kind and self.target_identifier)


class AgentRequestGuard:
    """隔离单次 Agent 请求的候选倒计时与延后命令。"""

    def __init__(self, timeout_sec: float = 10.0) -> None:
        self._timeout_sec = max(float(timeout_sec), 1.0)
        self._next_request_id = 1
        self._active_request_id: int | None = None
        self._candidates: list[TargetCandidate] = []
        self._deadline: float | None = None
        self._awaiting_candidates = False
        self._deferred_commands: dict[int, list[tuple[str, dict[str, Any]]]] = {}

    @property
    def active_request_id(self) -> int | None:
        return self._active_request_id

    @property
    def pending(self) -> bool:
        return self._deadline is not None and bool(self._candidates)

    @property
    def awaiting_candidates(self) -> bool:
        return self._awaiting_candidates

    def begin(self, *, now: float) -> int | None:
        """开始请求；旧请求未完成时拒绝覆盖其候选和命令。"""
        if self._active_request_id is not None:
            return None
        request_id = self._next_request_id
        self._next_request_id += 1
        self._active_request_id = request_id
        self._candidates = []
        self._deadline = None
        self._awaiting_candidates = False
        self._deferred_commands[request_id] = []
        return request_id

    def is_active(self, request_id: int) -> bool:
        return request_id == self._active_request_id

    def expect_candidates(self, request_id: int) -> bool:
        if request_id != self._active_request_id:
            return False
        self._awaiting_candidates = True
        return True

    def defer_command(self, request_id: int, name: str, arguments: dict[str, Any]) -> bool:
        if request_id != self._active_request_id:
            return False
        self._deferred_commands.setdefault(request_id, []).append((name, dict(arguments)))
        return True

    def has_deferred_commands(self, request_id: int) -> bool:
        return request_id == self._active_request_id and bool(self._deferred_commands.get(request_id))

    def set_candidates(
        self,
        request_id: int,
        candidates: list[TargetCandidate],
        *,
        now: float,
    ) -> list[TargetCandidate]:
        if request_id != self._active_request_id:
            return []
        self._awaiting_candidates = False
        self._candidates = sorted(candidates, key=lambda item: item.score, reverse=True)
        self._deadline = float(now) + self._timeout_sec if self._candidates else None
        if not self._candidates:
            self._finish(request_id, discard_commands=True)
        return list(self._candidates)

    def select(self, request_id: int, identifier: str) -> TargetCandidate | None:
        if request_id != self._active_request_id:
            return None
        selected = next((item for item in self._candidates if item.identifier == identifier), None)
        if selected is not None:
            self._candidates = []
            self._deadline = None
        return selected

    def resolve(self, *, now: float) -> TargetCandidate | None:
        if self._deadline is None or float(now) < self._deadline or not self._candidates:
            return None
        selected = self._candidates[0]
        self._candidates = []
        self._deadline = None
        return selected

    def release_commands(self, request_id: int) -> list[tuple[str, dict[str, Any]]]:
        if request_id != self._active_request_id:
            return []
        commands = self._deferred_commands.pop(request_id, [])
        self._finish(request_id, discard_commands=False)
        return commands

    def cancel(self, request_id: int) -> None:
        if request_id == self._active_request_id:
            self._finish(request_id, discard_commands=True)

    def remaining_seconds(self, *, now: float) -> int:
        if self._deadline is None:
            return 0
        return max(int(self._deadline - float(now) + 0.999), 0)

    def _finish(self, request_id: int, *, discard_commands: bool) -> None:
        if discard_commands:
            self._deferred_commands.pop(request_id, None)
        self._candidates = []
        self._deadline = None
        self._awaiting_candidates = False
        self._active_request_id = None


def filter_deferred_agent_commands(
    commands: list[tuple[str, dict[str, Any]]],
) -> list[tuple[str, dict[str, Any]]]:
    """移除模型原始目标切换命令，防止其覆盖已展示的候选选择。"""
    target_commands = {
        "select_process",
        "select_endpoint",
        "select_builtin_node",
        "select_custom_target",
        "select_lan_device",
    }
    return [(name, arguments) for name, arguments in commands if name not in target_commands]


def filter_current_session_update_commands(
    commands: list[tuple[str, dict[str, Any]]],
) -> list[tuple[str, dict[str, Any]]]:
    """补充当前会话时，只允许更新明确的配置字段。"""
    return [(name, arguments) for name, arguments in commands if name == "configure_monitoring"]


def parse_monitoring_options_patch(text: str) -> dict[str, Any]:
    """从补充语句中提取明确的时长和报告偏好，不制造缺失字段。"""
    normalized = text.casefold()
    patch: dict[str, Any] = {}
    minute_match = re.search(r"(\d+)\s*(?:min|mins|minute|minutes|分钟)", normalized)
    if minute_match:
        patch["duration_minutes"] = max(int(minute_match.group(1)), 1)
    hour_match = re.search(r"(\d+)\s*(?:h|hour|hours|小时)", normalized)
    if hour_match:
        patch["duration_minutes"] = max(int(hour_match.group(1)), 1) * 60

    no_report_terms = ("不要报告", "不需要报告", "无需报告", "不生成报告")
    yes_report_terms = ("需要报告", "要报告", "生成报告", "需要报表", "要报表", "生成报表")
    if any(term in normalized for term in no_report_terms):
        patch["enable_ai_report"] = False
    elif any(term in normalized for term in yes_report_terms):
        patch["enable_ai_report"] = True
    return patch


def rank_monitoring_interpretations(
    query: str,
    *,
    builtin_nodes: list[dict[str, Any]],
    process_count: int,
) -> list[TargetCandidate]:
    """为泛称目标保留节点与本机进程两种含义，避免关键词强制路由。"""
    normalized = re.sub(r"\s+", "", query.casefold())
    candidates: list[TargetCandidate] = []
    for node in builtin_nodes:
        name = str(node.get("name") or "").strip()
        host = str(node.get("host") or "").strip()
        category = str(node.get("category") or "").strip()
        if not name or not host:
            continue
        node_name = re.sub(r"\s+", "", name.casefold())
        score = 100.0 if normalized and normalized in node_name else 80.0
        candidates.append(
            TargetCandidate(
                kind="node",
                identifier=name,
                label=f"{name} 网络节点 ({host})",
                score=score,
                reason=category or "内置服务节点",
            )
        )

    candidates.append(
        TargetCandidate(
            kind="process_lookup",
            identifier=query,
            label=f"本机 {query} 进程",
            score=70.0 if process_count else 30.0,
            reason="当前有匹配进程" if process_count else "当前未发现匹配进程",
        )
    )
    return sorted(candidates, key=lambda item: item.score, reverse=True)


class CandidateSelectionController:
    """维护候选列表和一次性 10 秒自动选择。"""

    _ALIASES = {
        "三角洲行动": ("deltaforce", "delta force", "deltaforceclient"),
        "三角洲": ("deltaforce", "delta force", "deltaforceclient"),
        "deltaforce": ("deltaforce", "deltaforceclient"),
        "delta force": ("deltaforce", "deltaforceclient"),
    }

    def __init__(self, timeout_sec: float = 10.0) -> None:
        self._timeout_sec = max(float(timeout_sec), 1.0)
        self._candidates: list[ProcessCandidate] = []
        self._deadline: float | None = None

    def begin(
        self,
        query: str,
        snapshots: list[ProcessSnapshot],
        *,
        now: float,
    ) -> list[ProcessCandidate]:
        normalized_query = self._normalize_name(query)
        aliases = self._ALIASES.get(normalized_query, ())
        candidates: list[ProcessCandidate] = []
        for item in snapshots:
            normalized_name = self._normalize_name(item.name)
            name_matched = bool(normalized_query and normalized_query in normalized_name)
            alias_matched = any(alias in normalized_name for alias in aliases)
            if not name_matched and not alias_matched:
                continue

            name_score = 100.0 if name_matched or alias_matched else 0.0
            traffic_score = min(max(item.total_bps, 0.0) / 1_000_000.0, 20.0) * 4.0
            endpoint_score = min(max(item.active_endpoint_count, 0), 8) * 8.0
            candidates.append(
                ProcessCandidate(
                    pid=item.pid,
                    name=item.name,
                    total_bps=max(item.total_bps, 0.0),
                    active_endpoint_count=max(item.active_endpoint_count, 0),
                    score=name_score + traffic_score + endpoint_score,
                )
            )

        return self.begin_ranked(candidates, now=now)

    def begin_ranked(self, candidates: list[ProcessCandidate], *, now: float) -> list[ProcessCandidate]:
        """使用已经计算好的候选列表开始一次确认倒计时。"""
        self._candidates = sorted(candidates, key=lambda item: item.score, reverse=True)
        self._deadline = float(now) + self._timeout_sec if self._candidates else None
        return list(self._candidates)

    def select(self, pid: int) -> ProcessCandidate | None:
        selected = next((item for item in self._candidates if item.pid == pid), None)
        if selected is not None:
            self._candidates = []
            self._deadline = None
        return selected

    def resolve(self, *, now: float) -> ProcessCandidate | None:
        if self._deadline is None or float(now) < self._deadline or not self._candidates:
            return None
        selected = self._candidates[0]
        self._candidates = []
        self._deadline = None
        return selected

    def remaining_seconds(self, *, now: float) -> int:
        if self._deadline is None:
            return 0
        return max(int(self._deadline - float(now) + 0.999), 0)

    @property
    def pending(self) -> bool:
        return self._deadline is not None and bool(self._candidates)

    def cancel(self) -> None:
        self._candidates = []
        self._deadline = None

    @staticmethod
    def _normalize_name(value: str) -> str:
        normalized = value.strip().casefold()
        normalized = normalized.removesuffix(".exe")
        return re.sub(r"[\s_.-]+", "", normalized)
