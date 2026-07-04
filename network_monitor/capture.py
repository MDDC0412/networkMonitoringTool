from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from threading import Event, Lock, Thread
import re
import subprocess
import time
from typing import Dict, Tuple, Optional


@dataclass
class ByteCounter:
    """字节累计计数器（非速率）。"""

    # 上行累计字节数（本机 -> 远端）
    up: int = 0
    # 下行累计字节数（远端 -> 本机）
    down: int = 0


@dataclass
class RTTSample:
    """单个RTT采样点。"""
    rtt_ms: float
    timestamp: float
    protocol: str  # 'TCP' or 'UDP'


@dataclass
class RTTStats:
    """RTT统计信息。"""
    # 最近N个RTT采样的滚动窗口
    samples: deque = field(default_factory=lambda: deque(maxlen=50))
    # 当前平均RTT（毫秒）
    avg_rtt_ms: float = 0.0
    # 最小RTT
    min_rtt_ms: float = 0.0
    # 最大RTT
    max_rtt_ms: float = 0.0
    # 标准差
    stddev_ms: float = 0.0
    # 样本数量
    sample_count: int = 0
    
    def add_sample(self, rtt_ms: float, timestamp: float, protocol: str) -> None:
        """添加RTT样本并重新计算统计值。"""
        self.samples.append(RTTSample(rtt_ms, timestamp, protocol))
        self.sample_count += 1
        
        if len(self.samples) > 0:
            values = [s.rtt_ms for s in self.samples]
            self.avg_rtt_ms = sum(values) / len(values)
            self.min_rtt_ms = min(values)
            self.max_rtt_ms = max(values)
            
            if len(values) > 1:
                mean = self.avg_rtt_ms
                variance = sum((x - mean) ** 2 for x in values) / len(values)
                self.stddev_ms = variance ** 0.5


@dataclass
class PendingACK:
    """等待ACK的包信息。"""
    seq_num: int
    timestamp: float
    size: int


@dataclass
class RateCounter:
    """速率计数器（单位：bit/s）。"""

    up_bps: float = 0.0
    down_bps: float = 0.0


@dataclass
class SampleSnapshot:
    """一次采样快照，供 UI 每秒读取并渲染。"""

    dt: float
    pid_rates: Dict[int, RateCounter]
    remote_rates: Dict[str, RateCounter]
    pid_remote_rates: Dict[int, Dict[str, RateCounter]]
    # 新增：应用层 RTT 统计（按 (pid, remote_ip) 维度）
    rtt_stats: Optional[Dict[tuple, RTTStats]] = None


@dataclass
class CaptureHealth:
    """采集引擎健康状态快照。"""

    running: bool
    packet_errors: int
    last_packet_error: str
    packets_seen: int
    packets_mapped: int
    supports_flow: bool


# 连接精确键：协议 + 本地地址端口 + 远端地址端口
ConnKey = Tuple[int, str, int, str, int]
# 连接宽松键：协议 + 本地端口 + 远端地址端口
ConnLooseKey = Tuple[int, int, str, int]
# 端口键：协议 + 本地端口（用于 UDP 无远端的兜底归因）
ConnPortKey = Tuple[int, int]


BRACKET_ENDPOINT_RE = re.compile(r"^\[(.+)\]:(\d+|\*)$")


class WinDivertCaptureEngine:
    """WinDivert 采集引擎。

    兼容两种归因模式：
    1) 如果 pydivert 支持 FLOW 层：优先用 FLOW 直接做 PID 归因；
    2) 如果 pydivert 不支持 FLOW（如 2.1.0 常见环境）：
       使用 netstat 周期快照构建连接->PID 映射，再与 NETWORK 包流关联。
    """

    def __init__(self) -> None:
        self._lock = Lock()
        self._running = Event()
        self._threads: list[Thread] = []

        # 连接归因映射
        self._conn_to_pid: dict[ConnKey, int] = {}
        self._conn_to_pid_loose: dict[ConnLooseKey, int] = {}
        self._local_port_to_pid: dict[ConnPortKey, int] = {}
        self._conn_seen_at: dict[ConnKey, float] = {}

        # 原始累计字节计数
        self._pid_counters: dict[int, ByteCounter] = defaultdict(ByteCounter)
        self._remote_counters: dict[str, ByteCounter] = defaultdict(ByteCounter)
        self._pid_remote_counters: dict[int, dict[str, ByteCounter]] = defaultdict(
            lambda: defaultdict(ByteCounter)
        )
        self._pid_last_seen: dict[int, float] = {}
        self._remote_last_seen: dict[str, float] = {}
        self._pid_remote_last_seen: dict[int, dict[str, float]] = defaultdict(dict)

        # 上一采样点累计值
        self._prev_pid: dict[int, tuple[int, int]] = {}
        self._prev_remote: dict[str, tuple[int, int]] = {}
        self._prev_pid_remote: dict[int, dict[str, tuple[int, int]]] = {}
        self._last_sample_time = time.monotonic()

        self._pydivert = None
        self._supports_flow = False
        self._use_sniff_flag = False
        self._last_on_demand_refresh = 0.0

        # 调试计数（用于诊断环境兼容问题）
        self._debug_packets_seen = 0
        self._debug_packets_mapped = 0
        self._debug_packet_errors = 0
        self._debug_last_packet_error = ""

        # 专注模式状态
        self._focused_mode = False
        self._focused_pid: int | None = None
        self._focused_ip: str = ""
        
        # RTT 追踪：按 (pid, remote_ip) 维度统计应用层 RTT
        # TCP: 通过 SYN->SYN-ACK 和 Data->ACK 计算 RTT
        # UDP: 通过请求 - 响应时间差估算（需要应用层协议识别）
        self._tcp_pending_acks: dict[int, dict[int, PendingACK]] = defaultdict(dict)  # pid -> seq -> PendingACK
        self._rtt_stats: dict[Tuple[int, str], RTTStats] = {}  # (pid, remote_ip) -> RTTStats

    def enter_focused_mode(self, pid: int | None, ip: str) -> None:
        """进入专注模式，只追踪特定PID和IP的数据包。"""
        with self._lock:
            self._focused_mode = True
            self._focused_pid = pid
            self._focused_ip = ip
            
            # 清理非目标的统计数据
            self._cleanup_non_target_data()
        print(f"[采集引擎] 进入专注模式 | PID: {pid} | IP: {ip}")

    def exit_focused_mode(self) -> None:
        """退出专注模式，恢复正常监控。"""
        with self._lock:
            self._focused_mode = False
            self._focused_pid = None
            self._focused_ip = ""
        print("[采集引擎] 退出专注模式")

    def _cleanup_non_target_data(self) -> None:
        """清理非目标的数据，释放内存。"""
        target_pid = self._focused_pid
        target_ip = self._focused_ip
        
        # 清理PID计数器（只保留目标PID）
        if target_pid is not None:
            keys_to_remove = [pid for pid in list(self._pid_counters.keys()) if pid != target_pid]
            for pid in keys_to_remove:
                self._pid_counters.pop(pid, None)
                self._pid_last_seen.pop(pid, None)
                self._prev_pid.pop(pid, None)
        
        # 清理远端IP计数器（只保留目标IP）
        if target_ip:
            keys_to_remove = [ip for ip in list(self._remote_counters.keys()) if ip != target_ip]
            for ip in keys_to_remove:
                self._remote_counters.pop(ip, None)
                self._remote_last_seen.pop(ip, None)
                self._prev_remote.pop(ip, None)
        
        # 清理PID-远端映射
        if target_pid is not None:
            keys_to_remove = [pid for pid in list(self._pid_remote_counters.keys()) if pid != target_pid]
            for pid in keys_to_remove:
                self._pid_remote_counters.pop(pid, None)
                self._pid_remote_last_seen.pop(pid, None)
                self._prev_pid_remote.pop(pid, None)
        elif target_ip:
            # 保留目标PID，但清理该PID下的非目标远端IP
            for pid, remote_map in list(self._pid_remote_counters.items()):
                remote_keys = [ip for ip in list(remote_map.keys()) if ip != target_ip]
                for ip in remote_keys:
                    remote_map.pop(ip, None)
                if pid in self._pid_remote_last_seen:
                    for ip in remote_keys:
                        self._pid_remote_last_seen[pid].pop(ip, None)
                if pid in self._prev_pid_remote:
                    for ip in remote_keys:
                        self._prev_pid_remote[pid].pop(ip, None)

    def start(self) -> None:
        """启动采集线程。"""
        if self._running.is_set():
            return

        try:
            import pydivert  # type: ignore
        except Exception as exc:  # pragma: no cover
            raise RuntimeError(
                "pydivert is not installed. Please run: pip install pydivert"
            ) from exc

        self._pydivert = pydivert
        self._supports_flow = bool(hasattr(pydivert.Layer, "FLOW"))
        self._use_sniff_flag = bool(hasattr(pydivert, "Flag") and hasattr(pydivert.Flag, "SNIFF"))

        # 每次启动前重置调试计数
        self._debug_packets_seen = 0
        self._debug_packets_mapped = 0
        self._debug_packet_errors = 0
        self._debug_last_packet_error = ""

        self._running.set()

        threads: list[Thread] = []

        # 包采集线程始终启动
        threads.append(Thread(target=self._run_packet, name="packet-capture", daemon=True))

        # 归因线程：有 FLOW 用 FLOW，无 FLOW 用 netstat 映射刷新
        if self._supports_flow:
            threads.append(Thread(target=self._run_flow, name="flow-capture", daemon=True))
        else:
            threads.append(Thread(target=self._run_conn_refresh, name="conn-refresh", daemon=True))

        threads.append(Thread(target=self._run_cleanup, name="conn-cleanup", daemon=True))
        self._threads = threads

        for thread in self._threads:
            thread.start()

    def stop(self) -> None:
        """停止采集线程。"""
        self._running.clear()

    def _run_flow(self) -> None:
        """FLOW 归因线程（仅在支持 FLOW 的 pydivert 环境使用）。"""
        pydivert = self._pydivert
        if pydivert is None or not self._supports_flow:
            return

        layer_flow = getattr(pydivert.Layer, "FLOW", None)
        if layer_flow is None:
            return

        try:
            flow_flags = pydivert.Flag.SNIFF if self._use_sniff_flag else pydivert.Flag.DEFAULT
            handle = pydivert.WinDivert("true", layer=layer_flow, flags=flow_flags)
            with handle:
                for flow in handle:
                    if not self._running.is_set():
                        break

                    key = self._conn_key_from_flow(flow)
                    if key is None:
                        continue

                    loose_key = self._to_loose_key(key)
                    port_key = (key[0], key[2])
                    pid = int(getattr(flow, "process_id", 0) or 0)
                    if pid <= 0:
                        continue

                    event_str = str(getattr(flow, "event", "")).upper()
                    is_deleted = any(
                        token in event_str
                        for token in ("DELETE", "DELETED", "CLOSE", "CLOSED", "REMOVE")
                    )

                    with self._lock:
                        if is_deleted:
                            self._conn_to_pid.pop(key, None)
                            self._conn_to_pid_loose.pop(loose_key, None)
                            self._conn_seen_at.pop(key, None)
                        else:
                            self._conn_to_pid[key] = pid
                            self._conn_to_pid_loose[loose_key] = pid
                            self._local_port_to_pid[port_key] = pid
                            self._conn_seen_at[key] = time.monotonic()
        except Exception:
            # FLOW 线程异常时不停止整个引擎，避免影响 NETWORK 采样
            return

    def _run_conn_refresh(self) -> None:
        """连接归因刷新线程（无 FLOW 环境下使用）。"""
        while self._running.is_set():
            self._refresh_conn_maps_now()
            time.sleep(0.5)

    def _run_packet(self) -> None:
        """NETWORK 逐包线程：按连接映射归因到 PID 并累计字节。"""
        pydivert = self._pydivert
        if pydivert is None:
            return

        try:
            # 兼容性考虑：某些 WinDivert 版本在 NETWORK 层不支持 loopback 过滤关键字
            packet_filter = "(ip or ipv6) and (tcp or udp)"
            flags = pydivert.Flag.SNIFF if self._use_sniff_flag else pydivert.Flag.DEFAULT
            handle = pydivert.WinDivert(packet_filter, layer=pydivert.Layer.NETWORK, flags=flags)

            with handle:
                for packet in handle:
                    if not self._running.is_set():
                        break

                    protocol = self._extract_protocol(getattr(packet, "protocol", 0))
                    if protocol not in (6, 17):
                        if not self._use_sniff_flag:
                            handle.send(packet)
                        continue

                    is_outbound = bool(getattr(packet, "is_outbound", False))
                    if is_outbound:
                        local_addr = self._normalize_ip(str(getattr(packet, "src_addr", "")))
                        local_port = int(getattr(packet, "src_port", 0) or 0)
                        remote_addr = self._normalize_ip(str(getattr(packet, "dst_addr", "")))
                        remote_port = int(getattr(packet, "dst_port", 0) or 0)
                    else:
                        local_addr = self._normalize_ip(str(getattr(packet, "dst_addr", "")))
                        local_port = int(getattr(packet, "dst_port", 0) or 0)
                        remote_addr = self._normalize_ip(str(getattr(packet, "src_addr", "")))
                        remote_port = int(getattr(packet, "src_port", 0) or 0)

                    payload_len = len(getattr(packet, "raw", b""))
                    if (
                        payload_len <= 0
                        or not local_addr
                        or not remote_addr
                        or local_port <= 0
                    ):
                        if not self._use_sniff_flag:
                            handle.send(packet)
                        continue

                    self._debug_packets_seen += 1

                    key: ConnKey = (
                        protocol,
                        local_addr,
                        local_port,
                        remote_addr,
                        remote_port,
                    )
                    loose_key: ConnLooseKey = (
                        protocol,
                        local_port,
                        remote_addr,
                        remote_port,
                    )
                    port_key: ConnPortKey = (protocol, local_port)

                    with self._lock:
                        pid = self._conn_to_pid.get(key)
                        if pid is None:
                            pid = self._conn_to_pid_loose.get(loose_key)
                        if pid is None:
                            pid = self._local_port_to_pid.get(port_key)

                    # 无 FLOW 环境下，如果首轮未命中，尝试一次按需刷新连接映射再匹配
                    if pid is None and not self._supports_flow:
                        now = time.monotonic()
                        if now - self._last_on_demand_refresh >= 0.5:
                            self._last_on_demand_refresh = now
                            self._refresh_conn_maps_now()
                            with self._lock:
                                pid = self._conn_to_pid.get(key)
                                if pid is None:
                                    pid = self._conn_to_pid_loose.get(loose_key)
                                if pid is None:
                                    pid = self._local_port_to_pid.get(port_key)

                    if pid is not None and pid > 0:
                        # 专注模式过滤：只处理目标PID和IP的数据包
                        if self._focused_mode:
                            if self._focused_pid is not None and pid != self._focused_pid:
                                if not self._use_sniff_flag:
                                    handle.send(packet)
                                continue
                            if self._focused_ip and remote_addr != self._focused_ip:
                                if not self._use_sniff_flag:
                                    handle.send(packet)
                                continue
                        
                        self._debug_packets_mapped += 1
                        with self._lock:
                            pid_counter = self._pid_counters[pid]
                            remote_counter = self._remote_counters[remote_addr]
                            pid_remote_counter = self._pid_remote_counters[pid][remote_addr]
                            now_ts = time.monotonic()
                            self._pid_last_seen[pid] = now_ts
                            self._remote_last_seen[remote_addr] = now_ts
                            self._pid_remote_last_seen[pid][remote_addr] = now_ts

                            if is_outbound:
                                pid_counter.up += payload_len
                                remote_counter.up += payload_len
                                pid_remote_counter.up += payload_len
                            else:
                                pid_counter.down += payload_len
                                remote_counter.down += payload_len
                                pid_remote_counter.down += payload_len

                            self._conn_seen_at[key] = now_ts

                    if not self._use_sniff_flag:
                        handle.send(packet)
        except Exception as exc:
            # packet 线程失败时结束运行，避免 UI 一直显示旧数据
            self._debug_packet_errors += 1
            self._debug_last_packet_error = repr(exc)
            self._running.clear()

    def _run_cleanup(self) -> None:
        """清理线程：删除长期未更新连接映射。"""
        while self._running.is_set():
            # 专注模式下延长清理间隔
            sleep_interval = 60 if self._focused_mode else 15
            time.sleep(sleep_interval)
            
            now = time.monotonic()
            # 专注模式下延长过期时间
            expire_seconds = 1200 if self._focused_mode else 600
            expire_before = now - expire_seconds

            with self._lock:
                # 专注模式下跳过大部分清理，只清理连接映射
                if self._focused_mode:
                    stale = [key for key, ts in self._conn_seen_at.items() if ts < expire_before]
                    for key in stale:
                        self._conn_seen_at.pop(key, None)
                        self._conn_to_pid.pop(key, None)
                        self._conn_to_pid_loose.pop(self._to_loose_key(key), None)
                    continue
                
                stale = [key for key, ts in self._conn_seen_at.items() if ts < expire_before]
                for key in stale:
                    self._conn_seen_at.pop(key, None)
                    self._conn_to_pid.pop(key, None)
                    self._conn_to_pid_loose.pop(self._to_loose_key(key), None)

                # 清理长时间无流量的 PID/远端计数，避免长期运行内存增长
                stale_pid = [pid for pid, ts in self._pid_last_seen.items() if ts < expire_before]
                for pid in stale_pid:
                    self._pid_last_seen.pop(pid, None)
                    self._pid_counters.pop(pid, None)
                    self._prev_pid.pop(pid, None)
                    self._pid_remote_counters.pop(pid, None)
                    self._prev_pid_remote.pop(pid, None)
                    self._pid_remote_last_seen.pop(pid, None)

                stale_remote = [remote for remote, ts in self._remote_last_seen.items() if ts < expire_before]
                for remote in stale_remote:
                    self._remote_last_seen.pop(remote, None)
                    self._remote_counters.pop(remote, None)
                    self._prev_remote.pop(remote, None)

                for pid, remote_seen in list(self._pid_remote_last_seen.items()):
                    stale_remote_for_pid = [r for r, ts in remote_seen.items() if ts < expire_before]
                    for remote in stale_remote_for_pid:
                        remote_seen.pop(remote, None)
                        if pid in self._pid_remote_counters:
                            self._pid_remote_counters[pid].pop(remote, None)
                        if pid in self._prev_pid_remote:
                            self._prev_pid_remote[pid].pop(remote, None)
                    if not remote_seen:
                        self._pid_remote_last_seen.pop(pid, None)
                        
                        # 清理 RTT 统计数据
                        stale_rtt_keys = [k for k in list(self._rtt_stats.keys()) if k[0] == pid]
                        for key in stale_rtt_keys:
                            self._rtt_stats.pop(key, None)

    def _update_rtt_tracking(
        self,
        packet: object,
        protocol: int,
        pid: int,
        remote_addr: str,
        is_outbound: bool,
        timestamp: float
    ) -> None:
        """更新 TCP/UDP RTT 追踪。
        
        TCP RTT 计算方法：
        1. SYN -> SYN-ACK: 握手 RTT
        2. Data -> ACK: 数据传输 RTT
        
        UDP RTT 计算方法：
        1. 请求包 -> 响应包：基于时间窗口的估算 RTT
        """
        with self._lock:
            rtt_key = (pid, remote_addr)
            
            if protocol == 6:  # TCP
                self._update_tcp_rtt(packet, pid, remote_addr, is_outbound, timestamp, rtt_key)
            elif protocol == 17:  # UDP
                self._update_udp_rtt(pid, remote_addr, is_outbound, timestamp, rtt_key)
    
    def _update_tcp_rtt(
        self,
        packet: object,
        pid: int,
        remote_addr: str,
        is_outbound: bool,
        timestamp: float,
        rtt_key: tuple
    ) -> None:
        """TCP RTT 追踪：SYN->SYN-ACK 和 Data->ACK。"""
        # 获取 TCP 标志位
        tcp_flags = getattr(packet, 'tcp_flags', 0)
        seq_num = getattr(packet, 'tcp_seq', 0)
        ack_num = getattr(packet, 'tcp_ack', 0)
        
        # TCP SYN (客户端发起连接)
        if is_outbound and (tcp_flags & 0x02):  # SYN flag
            self._tcp_pending_acks[pid][seq_num] = PendingACK(
                seq_num=seq_num,
                timestamp=timestamp,
                size=0
            )
            # 清理旧的 pending ACKs（防止内存泄漏）
            cutoff = timestamp - 30.0  # 30 秒超时
            self._tcp_pending_acks[pid] = {
                k: v for k, v in self._tcp_pending_acks[pid].items()
                if v.timestamp > cutoff
            }
        
        # TCP SYN-ACK (服务器响应)
        elif not is_outbound and (tcp_flags & 0x12) == 0x12:  # SYN+ACK flags
            # 查找对应的 SYN 包
            if pid in self._tcp_pending_acks:
                # ACK number - 1 = original SYN sequence number
                expected_syn_seq = ack_num - 1
                if expected_syn_seq in self._tcp_pending_acks[pid]:
                    syn_packet = self._tcp_pending_acks[pid].pop(expected_syn_seq)
                    rtt_ms = (timestamp - syn_packet.timestamp) * 1000.0
                    if rtt_key not in self._rtt_stats:
                        self._rtt_stats[rtt_key] = RTTStats()
                    self._rtt_stats[rtt_key].add_sample(rtt_ms, timestamp, 'TCP')
        
        # TCP Data -> ACK (数据传输)
        elif not is_outbound and (tcp_flags & 0x10):  # ACK flag
            # 尝试匹配之前发送的数据包
            if pid in self._tcp_pending_acks:
                # 查找最近的未确认数据包
                min_rtt = float('inf')
                matched_seq = None
                for seq, pending in list(self._tcp_pending_acks[pid].items()):
                    if pending.size > 0:  # 有数据的包
                        rtt_ms = (timestamp - pending.timestamp) * 1000.0
                        if 0 < rtt_ms < min_rtt and rtt_ms < 5000:  # 5 秒内
                            min_rtt = rtt_ms
                            matched_seq = seq
                
                if matched_seq is not None:
                    pending = self._tcp_pending_acks[pid].pop(matched_seq)
                    rtt_ms = (timestamp - pending.timestamp) * 1000.0
                    if rtt_key not in self._rtt_stats:
                        self._rtt_stats[rtt_key] = RTTStats()
                    self._rtt_stats[rtt_key].add_sample(rtt_ms, timestamp, 'TCP')
        
        # TCP 出站数据包（记录用于后续 ACK 匹配）
        elif is_outbound:
            payload_len = len(getattr(packet, 'raw', b''))
            if payload_len > 0:
                self._tcp_pending_acks[pid][seq_num] = PendingACK(
                    seq_num=seq_num,
                    timestamp=timestamp,
                    size=payload_len
                )
                # 限制 pending 队列大小
                if len(self._tcp_pending_acks[pid]) > 1000:
                    # 保留最近的 500 个
                    items = sorted(
                        self._tcp_pending_acks[pid].items(),
                        key=lambda x: x[1].timestamp,
                        reverse=True
                    )[:500]
                    self._tcp_pending_acks[pid] = dict(items)
    
    def _update_udp_rtt(
        self,
        pid: int,
        remote_addr: str,
        is_outbound: bool,
        timestamp: float,
        rtt_key: tuple
    ) -> None:
        """UDP RTT 追踪：基于请求 - 响应时间窗口的估算。
        
        由于 UDP 无连接，我们使用简化的方法：
        - 记录出站包时间戳
        - 当收到入站包时，计算最近出站包的时间差作为 RTT 估算
        """
        # 简单的 UDP RTT 估算：使用滑动窗口
        if not hasattr(self, '_udp_pending'):
            self._udp_pending: dict[int, deque] = defaultdict(lambda: deque(maxlen=100))
        
        if is_outbound:
            # 记录出站包
            self._udp_pending[pid].append(('out', timestamp))
        else:
            # 收到入站包，查找最近的出站包
            if pid in self._udp_pending:
                for i, (direction, out_ts) in enumerate(self._udp_pending[pid]):
                    if direction == 'out':
                        rtt_ms = (timestamp - out_ts) * 1000.0
                        if 0 < rtt_ms < 5000:  # 5 秒内认为是有效响应
                            if rtt_key not in self._rtt_stats:
                                self._rtt_stats[rtt_key] = RTTStats()
                            self._rtt_stats[rtt_key].add_sample(rtt_ms, timestamp, 'UDP')
                            # 移除已匹配的出站包
                            self._udp_pending[pid].remove((direction, out_ts))
                            break
    
    def get_rtt_stats(self, pid: int, remote_addr: str) -> RTTStats | None:
        """获取指定 PID 和远端 IP 的 RTT 统计信息。"""
        with self._lock:
            return self._rtt_stats.get((pid, remote_addr))
    
    def get_all_rtt_stats(self) -> dict[tuple, RTTStats]:
        """获取所有 RTT 统计信息快照。"""
        with self._lock:
            return dict(self._rtt_stats)

    def sample(self) -> SampleSnapshot:
        """生成一次采样快照（累计值差分 -> bit/s）。"""
        now = time.monotonic()
        with self._lock:
            dt = max(now - self._last_sample_time, 0.001)
            self._last_sample_time = now

            pid_now = {pid: (c.up, c.down) for pid, c in self._pid_counters.items()}
            remote_now = {remote: (c.up, c.down) for remote, c in self._remote_counters.items()}

            pid_remote_now: dict[int, dict[str, tuple[int, int]]] = {}
            for pid, remote_map in self._pid_remote_counters.items():
                pid_remote_now[pid] = {
                    remote: (c.up, c.down) for remote, c in remote_map.items()
                }

            pid_rates = self._diff_rates(pid_now, self._prev_pid, dt)
            remote_rates = self._diff_rates(remote_now, self._prev_remote, dt)

            pid_remote_rates: dict[int, dict[str, RateCounter]] = {}
            for pid, remote_map in pid_remote_now.items():
                prev_remote_map = self._prev_pid_remote.get(pid, {})
                pid_remote_rates[pid] = self._diff_rates(remote_map, prev_remote_map, dt)

            self._prev_pid = pid_now
            self._prev_remote = remote_now
            self._prev_pid_remote = pid_remote_now
            
            # 获取 RTT 统计快照
            rtt_stats_snapshot = dict(self._rtt_stats) if self._rtt_stats else None

        return SampleSnapshot(
            dt=dt,
            pid_rates=pid_rates,
            remote_rates=remote_rates,
            pid_remote_rates=pid_remote_rates,
            rtt_stats=rtt_stats_snapshot,
        )

    def health_snapshot(self) -> CaptureHealth:
        """返回采集引擎健康状态。"""
        return CaptureHealth(
            running=self._running.is_set(),
            packet_errors=self._debug_packet_errors,
            last_packet_error=self._debug_last_packet_error,
            packets_seen=self._debug_packets_seen,
            packets_mapped=self._debug_packets_mapped,
            supports_flow=self._supports_flow,
        )

    @staticmethod
    def _diff_rates(current: dict, previous: dict, dt: float) -> dict:
        """把累计字节字典转成速率字典。"""
        result: dict = {}
        for key, (up_now, down_now) in current.items():
            up_prev, down_prev = previous.get(key, (up_now, down_now))
            up_delta = max(up_now - up_prev, 0)
            down_delta = max(down_now - down_prev, 0)
            result[key] = RateCounter(
                up_bps=(up_delta * 8.0) / dt,
                down_bps=(down_delta * 8.0) / dt,
            )
        return result

    def _collect_connections_from_netstat(
        self,
    ) -> tuple[dict[ConnKey, int], dict[ConnLooseKey, int], dict[ConnPortKey, int]]:
        """从 netstat 获取连接 -> PID 映射。"""
        exact: dict[ConnKey, int] = {}
        loose: dict[ConnLooseKey, int] = {}
        port_map: dict[ConnPortKey, int] = {}

        for command in (("netstat", "-ano", "-p", "tcp"), ("netstat", "-ano", "-p", "udp")):
            try:
                completed = subprocess.run(
                    list(command),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="ignore",
                    timeout=3.5,
                )
            except Exception:
                continue

            if completed.returncode != 0:
                continue

            for line in (completed.stdout or "").splitlines():
                item = self._parse_netstat_line(line)
                if item is None:
                    continue

                protocol, local_addr, local_port, remote_addr, remote_port, pid = item
                key: ConnKey = (protocol, local_addr, local_port, remote_addr, remote_port)
                loose_key: ConnLooseKey = (protocol, local_port, remote_addr, remote_port)
                port_key: ConnPortKey = (protocol, local_port)

                exact[key] = pid
                loose[loose_key] = pid
                port_map[port_key] = pid

        return exact, loose, port_map

    def _refresh_conn_maps_now(self) -> None:
        """立即刷新一次连接映射。"""
        exact, loose, port_map = self._collect_connections_from_netstat()
        now = time.monotonic()
        with self._lock:
            self._conn_to_pid = exact
            self._conn_to_pid_loose = loose
            self._local_port_to_pid = port_map
            self._conn_seen_at = {key: now for key in exact}

    def _parse_netstat_line(self, line: str) -> tuple[int, str, int, str, int, int] | None:
        """解析 netstat 单行，提取连接关键字段。"""
        text = line.strip()
        if not text:
            return None

        parts = text.split()
        if not parts:
            return None

        proto_text = parts[0].upper()
        if proto_text == "TCP":
            if len(parts) < 5:
                return None
            local_ep, remote_ep, pid_text = parts[1], parts[2], parts[4]
            protocol = 6
        elif proto_text == "UDP":
            if len(parts) < 4:
                return None
            local_ep, remote_ep, pid_text = parts[1], parts[2], parts[3]
            protocol = 17
        else:
            return None

        try:
            pid = int(pid_text)
        except Exception:
            return None
        if pid <= 0:
            return None

        local = self._parse_endpoint(local_ep)
        remote = self._parse_endpoint(remote_ep)
        if local is None or remote is None:
            return None

        local_addr, local_port = local
        remote_addr, remote_port = remote
        if not local_addr or local_port <= 0:
            return None

        return (protocol, local_addr, local_port, remote_addr, remote_port, pid)

    @staticmethod
    def _parse_endpoint(endpoint: str) -> tuple[str, int] | None:
        """解析 netstat 端点（支持 IPv4/IPv6/*:*）。"""
        ep = endpoint.strip()
        if not ep:
            return None

        if ep in ("*", "*:*", "[::]:*", "[::0]:*"):
            return ("*", 0)

        match = BRACKET_ENDPOINT_RE.match(ep)
        if match:
            addr = WinDivertCaptureEngine._normalize_ip(match.group(1))
            port = WinDivertCaptureEngine._parse_port(match.group(2))
            if addr:
                return (addr, port)
            return None

        if ":" in ep:
            addr_part, port_part = ep.rsplit(":", 1)
            addr = WinDivertCaptureEngine._normalize_ip(addr_part)
            port = WinDivertCaptureEngine._parse_port(port_part)
            if addr:
                return (addr, port)

        return None

    @staticmethod
    def _parse_port(port_text: str) -> int:
        if port_text == "*":
            return 0
        try:
            return int(port_text)
        except Exception:
            return 0

    @staticmethod
    def _normalize_ip(ip: str) -> str:
        """规范化 IP 字符串，去除 IPv6 zone id。"""
        text = (ip or "").strip()
        if not text:
            return ""
        if "%" in text:
            text = text.split("%", 1)[0]
        if text.startswith("[") and text.endswith("]"):
            text = text[1:-1]
        return text

    @staticmethod
    def _to_loose_key(key: ConnKey) -> ConnLooseKey:
        protocol, _local_addr, local_port, remote_addr, remote_port = key
        return (protocol, local_port, remote_addr, remote_port)

    @staticmethod
    def _conn_key_from_flow(flow: object) -> ConnKey | None:
        """从 FLOW 事件提取连接精确键。"""
        protocol = WinDivertCaptureEngine._extract_protocol(getattr(flow, "protocol", 0))
        local_addr = WinDivertCaptureEngine._normalize_ip(str(getattr(flow, "local_addr", "")))
        remote_addr = WinDivertCaptureEngine._normalize_ip(str(getattr(flow, "remote_addr", "")))
        local_port = int(getattr(flow, "local_port", 0) or 0)
        remote_port = int(getattr(flow, "remote_port", 0) or 0)

        if protocol not in (6, 17):
            return None
        if not local_addr or not remote_addr:
            return None
        if local_port <= 0 or remote_port <= 0:
            return None

        return (protocol, local_addr, local_port, remote_addr, remote_port)

    @staticmethod
    def _extract_protocol(raw_value: object) -> int:
        """兼容 pydivert 不同版本返回的 protocol 字段类型。"""
        value = raw_value
        if isinstance(value, (tuple, list)):
            if not value:
                return 0
            value = value[0]
        try:
            return int(value)  # type: ignore[arg-type]
        except Exception:
            return 0
