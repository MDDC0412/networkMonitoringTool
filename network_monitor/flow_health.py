"""进程网络端点的轻量滚动遥测与健康评估。"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from threading import Lock


@dataclass(frozen=True, slots=True)
class EndpointKey:
    """一个进程到远端端点的唯一键。"""

    pid: int
    protocol: int
    remote_ip: str
    remote_port: int


@dataclass(frozen=True, slots=True)
class _PacketEvent:
    timestamp: float
    direction: str
    payload_bytes: int


@dataclass(frozen=True, slots=True)
class EndpointTelemetry:
    """端点在滚动窗口内的聚合快照。"""

    packet_count: int
    up_bytes: int
    down_bytes: int
    first_seen: float
    last_seen: float
    last_packet_gap_sec: float
    max_packet_gap_sec: float
    up_packet_count: int = 0
    down_packet_count: int = 0
    last_up_seen: float = 0.0
    last_down_seen: float = 0.0


@dataclass(frozen=True, slots=True)
class ApplicationHealth:
    """应用流健康状态，与路径 RTT 分离。"""

    status: str
    path_rtt_ms: float | None
    stall_ms: int
    confidence: str
    reason: str


@dataclass(frozen=True, slots=True)
class EndpointAssessment:
    """端点角色和候选分数。"""

    key: EndpointKey
    role: str
    score: float
    confidence: str
    reasons: tuple[str, ...]


class EndpointTelemetryStore:
    """线程安全的固定窗口端点遥测存储。"""

    def __init__(self, window_size: int = 120, stale_after_sec: float = 180.0) -> None:
        self._window_size = max(int(window_size), 2)
        self._stale_after_sec = max(float(stale_after_sec), 1.0)
        self._events: dict[EndpointKey, deque[_PacketEvent]] = {}
        self._lock = Lock()

    def record_packet(
        self,
        key: EndpointKey,
        *,
        timestamp: float,
        direction: str,
        payload_bytes: int,
    ) -> None:
        """写入一个包事件；方向仅接受 ``up`` 或 ``down``。"""
        normalized_direction = direction.strip().lower()
        if normalized_direction not in {"up", "down"}:
            raise ValueError("direction must be 'up' or 'down'")

        event = _PacketEvent(
            timestamp=float(timestamp),
            direction=normalized_direction,
            payload_bytes=max(int(payload_bytes), 0),
        )
        with self._lock:
            events = self._events.setdefault(key, deque(maxlen=self._window_size))
            events.append(event)

    def snapshot(self, *, now: float) -> dict[EndpointKey, EndpointTelemetry]:
        """返回当前端点快照，并清理长期未活动端点。"""
        current_time = float(now)
        result: dict[EndpointKey, EndpointTelemetry] = {}
        with self._lock:
            stale_keys: list[EndpointKey] = []
            for key, events in self._events.items():
                if not events or current_time - events[-1].timestamp > self._stale_after_sec:
                    stale_keys.append(key)
                    continue

                previous_timestamp: float | None = None
                max_gap = 0.0
                up_bytes = 0
                down_bytes = 0
                up_packet_count = 0
                down_packet_count = 0
                last_up_seen = 0.0
                last_down_seen = 0.0
                for event in events:
                    if previous_timestamp is not None:
                        max_gap = max(max_gap, max(event.timestamp - previous_timestamp, 0.0))
                    previous_timestamp = event.timestamp
                    if event.direction == "up":
                        up_bytes += event.payload_bytes
                        up_packet_count += 1
                        last_up_seen = event.timestamp
                    else:
                        down_bytes += event.payload_bytes
                        down_packet_count += 1
                        last_down_seen = event.timestamp

                last_gap = 0.0
                if len(events) >= 2:
                    last_gap = max(events[-1].timestamp - events[-2].timestamp, 0.0)

                result[key] = EndpointTelemetry(
                    packet_count=len(events),
                    up_bytes=up_bytes,
                    down_bytes=down_bytes,
                    first_seen=events[0].timestamp,
                    last_seen=events[-1].timestamp,
                    last_packet_gap_sec=last_gap,
                    max_packet_gap_sec=max_gap,
                    up_packet_count=up_packet_count,
                    down_packet_count=down_packet_count,
                    last_up_seen=last_up_seen,
                    last_down_seen=last_down_seen,
                )

            for key in stale_keys:
                self._events.pop(key, None)

        return result

    def clear(self) -> None:
        """清空所有端点事件。"""
        with self._lock:
            self._events.clear()


def evaluate_application_health(
    telemetry: EndpointTelemetry,
    *,
    now: float,
    path_rtt_ms: float | None,
    stall_threshold_sec: float = 2.0,
) -> ApplicationHealth:
    """根据数据面下行空窗和路径 RTT 生成应用流状态。"""
    if telemetry.down_packet_count <= 0:
        return ApplicationHealth(
            status="NO_DOWNSTREAM",
            path_rtt_ms=path_rtt_ms,
            stall_ms=0,
            confidence="low",
            reason="尚未观察到下行数据包",
        )

    stall_sec = max(float(now) - telemetry.last_down_seen, 0.0)
    if stall_sec >= max(float(stall_threshold_sec), 0.1):
        return ApplicationHealth(
            status="FLOW_STALL",
            path_rtt_ms=path_rtt_ms,
            stall_ms=int(stall_sec * 1000),
            confidence="high" if telemetry.up_packet_count > 0 else "medium",
            reason="存在上行活动但数据面持续无下行响应",
        )

    if path_rtt_ms is not None and path_rtt_ms >= 180.0:
        return ApplicationHealth(
            status="PATH_DEGRADED",
            path_rtt_ms=path_rtt_ms,
            stall_ms=0,
            confidence="medium",
            reason="路径 RTT 高于网络质量阈值",
        )

    return ApplicationHealth(
        status="HEALTHY",
        path_rtt_ms=path_rtt_ms,
        stall_ms=0,
        confidence="medium",
        reason="数据面持续有下行响应",
    )


def chart_latency_value(latency_ms: float | None, *, previous_value: float = 0.0) -> float:
    """把延迟转换为图表值；不可用样本使用 0 并由事件标记解释。"""
    del previous_value
    return 0.0 if latency_ms is None else max(float(latency_ms), 0.0)


class EndpointRanker:
    """根据端点行为选择最可能的数据面服务器。"""

    def __init__(self, switch_wins: int = 3) -> None:
        self._switch_wins = max(int(switch_wins), 1)
        self._candidate_by_pid: dict[int, tuple[EndpointKey, int]] = {}

    def assess(
        self,
        key: EndpointKey,
        telemetry: EndpointTelemetry,
        *,
        now: float,
    ) -> EndpointAssessment:
        duration = max(telemetry.last_seen - telemetry.first_seen, 1.0)
        avg_bps = (telemetry.up_bytes + telemetry.down_bytes) * 8.0 / duration
        age_sec = max(float(now) - telemetry.last_seen, 0.0)
        reasons: list[str] = []

        score = min(avg_bps / 500_000.0, 12.0) * 0.9
        score += min(telemetry.packet_count, 120) * 0.22
        score += max(0.0, 30.0 - age_sec) * 0.12

        is_bidirectional = telemetry.up_bytes > 0 and telemetry.down_bytes > 0
        if is_bidirectional:
            score += 1.5
            reasons.append("双向持续流量")

        if is_bidirectional and telemetry.packet_count >= 10:
            role = "data"
            score += 3.0
            if avg_bps >= 500_000:
                reasons.append("高吞吐数据面特征")
            else:
                reasons.append("高频双向实时流特征")
        elif telemetry.packet_count < 5 and avg_bps < 5_000:
            role = "control"
            score -= 1.0
            reasons.append("低频低吞吐控制面特征")
        else:
            role = "unknown"
            reasons.append("流量特征不足以分类")

        if telemetry.max_packet_gap_sec >= 1.0:
            reasons.append("存在明显包间隔空窗")

        confidence = "high" if telemetry.packet_count >= 10 else "low"
        return EndpointAssessment(
            key=key,
            role=role,
            score=score,
            confidence=confidence,
            reasons=tuple(reasons),
        )

    def rank(
        self,
        snapshot: dict[EndpointKey, EndpointTelemetry],
        *,
        now: float,
    ) -> list[EndpointAssessment]:
        assessments = [
            self.assess(key, telemetry, now=now)
            for key, telemetry in snapshot.items()
        ]
        return sorted(assessments, key=lambda item: item.score, reverse=True)

    def choose(
        self,
        snapshot: dict[EndpointKey, EndpointTelemetry],
        *,
        now: float,
        current: EndpointKey | None = None,
    ) -> EndpointKey | None:
        ranked = self.rank(snapshot, now=now)
        if not ranked:
            return None

        best = ranked[0]
        if current is None or current not in snapshot:
            self._candidate_by_pid.pop(best.key.pid, None)
            return best.key
        if best.key == current:
            self._candidate_by_pid.pop(current.pid, None)
            return current

        current_assessment = next(item for item in ranked if item.key == current)
        current_telemetry = snapshot[current]
        current_stale = now - current_telemetry.last_seen > 15.0
        if current_stale and best.score > 0.15:
            self._candidate_by_pid.pop(current.pid, None)
            return best.key

        candidate, wins = self._candidate_by_pid.get(current.pid, (best.key, 0))
        if candidate == best.key and best.score > current_assessment.score * 1.18 + 0.25:
            wins += 1
        else:
            candidate, wins = best.key, 1

        if wins >= self._switch_wins:
            self._candidate_by_pid.pop(current.pid, None)
            return best.key

        self._candidate_by_pid[current.pid] = (candidate, wins)
        return current
