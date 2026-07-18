from __future__ import annotations

from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from threading import Event, Lock, Thread
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import time
from typing import Iterable
from urllib import request


# 解析 Windows ping 输出中“丢包率”字段（兼容中英文）
PING_LOSS_RE = re.compile(r"\((\d+)%")
# 解析 ping 输出中“延迟 ms”字段（兼容中英文）
PING_LATENCY_RE = re.compile(r"(?:time|time<|time=|time<|\u65f6\u95f4=|\u65f6\u95f4<)\s*<?\s*(\d+)\s*ms", re.IGNORECASE)
# 通用兜底：匹配任意形如 xx ms 的字段
MS_VALUE_RE = re.compile(r"(\d+)\s*ms", re.IGNORECASE)


@dataclass
class TargetQuality:
    """单次目标探测结果。"""

    # 延迟（毫秒），探测失败时为 None
    latency_ms: float | None
    # 丢包率（百分比）
    loss_pct: float
    # 本次探测是否成功
    success: bool


@dataclass
class NodeDefinition:
    """内置节点定义。"""

    name: str
    category: str
    host: str


@dataclass
class NodeStatus:
    """节点实时状态。"""

    latency_ms: float | None = None
    loss_pct: float = 100.0
    down_mbps: float = 0.0
    up_mbps: float = 0.0
    ip: str = ""
    location: str = "未知"
    updated_at: float = 0.0
    ok: bool = False


@dataclass
class ProbeDiagnostics:
    """目标探测线程诊断信息。"""

    target: str
    last_update: float
    running: bool
    thread_alive: bool


DEFAULT_NODES: list[NodeDefinition] = [
    NodeDefinition(name="QQ 游戏", category="国内-游戏", host="game.qq.com"),
    NodeDefinition(name="英雄联盟", category="国内-游戏", host="lol.qq.com"),
    NodeDefinition(name="DNF", category="国内-游戏", host="dnf.qq.com"),
    NodeDefinition(name="网易游戏", category="国内-游戏", host="game.163.com"),
    NodeDefinition(name="梦幻西游", category="国内-游戏", host="xyq.163.com"),
    NodeDefinition(name="哔哩哔哩", category="国内-视频", host="www.bilibili.com"),
    NodeDefinition(name="腾讯视频", category="国内-视频", host="v.qq.com"),
    NodeDefinition(name="爱奇艺", category="国内-视频", host="www.iqiyi.com"),
    NodeDefinition(name="网易云音乐", category="国内-视频", host="music.163.com"),
    NodeDefinition(name="抖音", category="国内-娱乐", host="www.douyin.com"),
    NodeDefinition(name="微博", category="国内-娱乐", host="weibo.com"),
    NodeDefinition(name="虎牙直播", category="国内-娱乐", host="www.huya.com"),
    NodeDefinition(name="网易邮箱", category="国内-娱乐", host="mail.163.com"),
    NodeDefinition(name="Steam", category="国际-游戏", host="store.steampowered.com"),
    NodeDefinition(name="Epic Games", category="国际-游戏", host="www.epicgames.com"),
    NodeDefinition(name="YouTube", category="国际-视频", host="www.youtube.com"),
    NodeDefinition(name="Netflix", category="国际-视频", host="www.netflix.com"),
    NodeDefinition(name="Twitch", category="国际-娱乐", host="www.twitch.tv"),
    NodeDefinition(name="Discord", category="国际-娱乐", host="discord.com"),
]


def pick_preferred_ip(ips: set[str]) -> str:
    """从 IP 集合中优先选择 IPv4，其次 IPv6。"""
    if not ips:
        return ""

    ipv4 = sorted(ip for ip in ips if "." in ip)
    if ipv4:
        return ipv4[0]

    return sorted(ips)[0]


def lookup_ip_location(ip: str, timeout: float = 2.5) -> str:
    """查询 IP 所在地（尽量到市级）。

    说明：
    - 优先使用 ipapi.co（HTTPS）；
    - 失败时再尝试 ipwho.is（HTTPS）；
    - 任何异常都返回“未知”，不阻塞主流程。
    """
    if not ip:
        return "未知"

    # 内网地址直接给出本地标签，避免无意义外网查询
    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_loopback:
            return "本机回环地址"
        if ip_obj.is_private:
            return "局域网内网地址"
        if ip_obj.is_multicast:
            return "多播地址"
    except Exception:
        pass

    # 第一数据源：ipapi.co
    try:
        url = f"https://ipapi.co/{ip}/json/"
        with request.urlopen(url, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
        data = json.loads(raw)
        city = str(data.get("city") or "").strip()
        region = str(data.get("region") or "").strip()
        country = str(data.get("country_name") or "").strip()
        text = " ".join(part for part in (country, region, city) if part)
        if text:
            return text
    except Exception:
        pass

    # 第二数据源：ipwho.is
    try:
        url = f"https://ipwho.is/{ip}"
        with request.urlopen(url, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
        data = json.loads(raw)
        if bool(data.get("success", True)):
            city = str(data.get("city") or "").strip()
            region = str(data.get("region") or "").strip()
            country = str(data.get("country") or "").strip()
            text = " ".join(part for part in (country, region, city) if part)
            if text:
                return text
    except Exception:
        pass

    # 第三数据源：RIR RDAP（通常在受限网络下更容易访问）
    rdap_sources = (
        f"https://rdap.apnic.net/ip/{ip}",
        f"https://rdap.arin.net/registry/ip/{ip}",
        f"https://rdap.db.ripe.net/ip/{ip}",
    )
    for url in rdap_sources:
        try:
            req = request.Request(url, headers={"User-Agent": "NetMonitor/1.0"})
            with request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="ignore")
            data = json.loads(raw)

            text = _extract_rdap_location_text(data)
            if text:
                return text
        except Exception:
            continue

    return "未知"


def _extract_rdap_location_text(data: dict) -> str:
    """从 RDAP 响应中提取可读地理文本。"""
    country = str(data.get("country") or "").strip()
    network_name = str(data.get("name") or "").strip()

    # 尝试从 entities 的 vcard 地址里提取城市/州/国家
    city = ""
    region = ""
    country_from_adr = ""
    org = ""

    entities = data.get("entities")
    if isinstance(entities, list):
        for entity in entities:
            if not isinstance(entity, dict):
                continue
            vcard = entity.get("vcardArray")
            if not isinstance(vcard, list) or len(vcard) < 2:
                continue
            fields = vcard[1]
            if not isinstance(fields, list):
                continue

            for item in fields:
                if not isinstance(item, list) or len(item) < 4:
                    continue
                key = str(item[0]).lower()
                if key == "fn" and not org:
                    org = str(item[3] or "").strip()
                if key == "adr":
                    meta = item[1] if isinstance(item[1], dict) else {}
                    label = str(meta.get("label") or "").strip()
                    if not label:
                        continue
                    # 部分 RDAP 响应会把换行写成字面量 "\\n"
                    label = label.replace("\\n", "\n")
                    lines = [seg.strip() for seg in label.splitlines() if seg.strip()]
                    if not lines:
                        continue

                    if not country_from_adr:
                        country_from_adr = lines[-1]

                    # 去掉末尾国家后，按“州/省 + 城市”做启发式提取
                    remain = lines[:-1]
                    filtered: list[str] = []
                    for seg in remain:
                        lower = seg.lower()
                        # 排除纯邮编/门牌类行
                        if any(ch.isdigit() for ch in seg) and len(seg) <= 8:
                            continue
                        if any(token in lower for token in ("street", "st", "road", "rd", "ave", "avenue")):
                            continue
                        filtered.append(seg)

                    if filtered and not region:
                        region = _clean_location_segment(filtered[-1])
                    if len(filtered) >= 2 and not city:
                        city = _clean_location_segment(filtered[-2])

            if city or region or country_from_adr:
                break

    parts = [part for part in (country_from_adr or country, region, city) if part]
    text = " ".join(parts).strip()
    if text and (org or network_name):
        provider = org or network_name
        return f"{text} ({provider})"
    if text:
        return text
    if org:
        return org
    if network_name:
        return network_name
    return ""


def _clean_location_segment(text: str) -> str:
    """清洗 RDAP 地址片段，尽量保留可读的城市/州信息。"""
    s = (text or "").strip()
    if not s:
        return ""

    # 去除 PO Box 及其后续内容
    s = re.sub(r"\bP\.?\s*O\.?\s*Box\b.*$", "", s, flags=re.IGNORECASE).strip()
    # 去除明显邮编数字
    s = re.sub(r"\b\d{4,6}\b", "", s).strip()
    # 折叠多余空白与标点
    s = re.sub(r"\s{2,}", " ", s)
    s = s.strip(" ,;-")
    return s


def resolve_host_ips(host: str) -> set[str]:
    """把域名解析为 IP 集合（A/AAAA）。"""
    resolved: set[str] = set()
    try:
        infos = socket.getaddrinfo(host, None)
        for info in infos:
            # getaddrinfo 返回的地址槽位类型在静态分析中可能被推断为 str|int，统一转字符串
            ip = str(info[4][0])
            if ip:
                resolved.add(ip)
    except Exception:
        return set()
    return resolved


def ping_once(host: str, timeout_ms: int = 900) -> TargetQuality:
    """执行一次 ping 并解析延迟/丢包。

    说明：
    - 使用系统 ping 命令，兼容 Windows 网络栈行为；
    - 只发 1 个包，适用于 1 秒级实时刷新；
    - 丢包率在单次场景下通常是 0 或 100，滚动窗口统计更有意义。
    """
    command = ["ping", "-n", "1", "-w", str(timeout_ms), host]
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=max(2, timeout_ms / 1000 + 2),
        )
    except Exception:
        return TargetQuality(latency_ms=None, loss_pct=100.0, success=False)

    output = (completed.stdout or "") + "\n" + (completed.stderr or "")

    # 优先从输出文本提取系统给出的丢包率
    loss_match = PING_LOSS_RE.search(output)
    if loss_match:
        loss_pct = float(loss_match.group(1))
    else:
        # 如果未匹配到字段，按返回码做兜底判断
        loss_pct = 0.0 if completed.returncode == 0 else 100.0

    latency_ms: float | None = None
    latency_match = PING_LATENCY_RE.search(output)
    if latency_match:
        latency_ms = float(latency_match.group(1))
    else:
        # 再做一层兜底提取，避免不同本地化文案造成解析失败
        generic_ms = MS_VALUE_RE.findall(output)
        if generic_ms:
            latency_ms = float(generic_ms[-1])

    success = completed.returncode == 0 and latency_ms is not None and loss_pct < 100.0
    return TargetQuality(latency_ms=latency_ms, loss_pct=loss_pct, success=success)


def probe_https_throughput(host: str, timeout: float = 3.0) -> tuple[float, float]:
    """对目标 host 做小流量 HTTPS 上下行探测。

    注意：
    - 这是“真实网络收发”的小样本测速，不是满载压测；
    - 用于 UI 的实时质量判断，能兼顾准确性与资源开销。
    """
    down_mbps = 0.0
    up_mbps = 0.0
    context = ssl.create_default_context()

    try:
        # 下载探测：建立 TLS 后发 GET 请求，限定约 1 秒读取窗口
        with socket.create_connection((host, 443), timeout=timeout) as raw_sock:
            raw_sock.settimeout(timeout)
            with context.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                request = (
                    f"GET / HTTP/1.1\r\n"
                    f"Host: {host}\r\n"
                    "User-Agent: NetMonitor/1.0\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii", errors="ignore")

                tls_sock.sendall(request)
                total = 0
                start = time.perf_counter()
                while True:
                    if time.perf_counter() - start > 1.0:
                        break
                    chunk = tls_sock.recv(16384)
                    if not chunk:
                        break
                    total += len(chunk)
                elapsed = max(time.perf_counter() - start, 1e-3)
                down_mbps = (total * 8.0) / elapsed / 1_000_000
    except Exception:
        # 探测失败保持 0 值，不抛异常阻断主流程
        down_mbps = 0.0

    # 上传探测：发送固定 payload，并根据发送耗时估算上行 Mbps
    payload = os.urandom(256 * 1024)
    try:
        with socket.create_connection((host, 443), timeout=timeout) as raw_sock:
            raw_sock.settimeout(timeout)
            with context.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                headers = (
                    f"POST / HTTP/1.1\r\n"
                    f"Host: {host}\r\n"
                    "User-Agent: NetMonitor/1.0\r\n"
                    "Connection: close\r\n"
                    "Content-Type: application/octet-stream\r\n"
                    f"Content-Length: {len(payload)}\r\n\r\n"
                ).encode("ascii", errors="ignore")

                start = time.perf_counter()
                tls_sock.sendall(headers)
                tls_sock.sendall(payload)
                elapsed = max(time.perf_counter() - start, 1e-3)
                up_mbps = (len(payload) * 8.0) / elapsed / 1_000_000

                try:
                    # 非关键流程：尝试读取少量响应，避免连接悬挂
                    tls_sock.recv(1024)
                except Exception:
                    pass
    except Exception:
        up_mbps = 0.0

    return down_mbps, up_mbps


class TargetPingMonitor:
    """目标延迟/丢包监控器（后台线程，每秒探测）。"""

    def __init__(self, interval_sec: float = 1.0, loss_window: int = 20) -> None:
        self._interval = interval_sec
        # 丢包率使用滚动窗口统计，避免单次抖动导致 UI 误判
        self._loss_window = max(3, loss_window)
        self._target = ""

        self._loss_series: deque[int] = deque(maxlen=self._loss_window)
        self._latest_latency_ms: float | None = None
        self._latest_loss_pct: float = 0.0
        self._last_update = 0.0

        self._lock = Lock()
        self._running = Event()
        self._thread: Thread | None = None

    def start(self) -> None:
        """启动后台探测线程。"""
        if self._running.is_set():
            return
        self._running.set()
        self._thread = Thread(target=self._run, name="target-ping", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """停止后台探测线程。"""
        self._running.clear()

    def set_target(self, target: str) -> None:
        """更新探测目标。

        当目标变化时，清空旧窗口，避免上一目标数据污染当前展示。
        """
        with self._lock:
            normalized = (target or "").strip()
            if normalized != self._target:
                self._target = normalized
                self._loss_series.clear()
                self._latest_latency_ms = None
                self._latest_loss_pct = 0.0
                self._last_update = 0.0

    def get_latest(self) -> tuple[float | None, float]:
        """返回最新延迟与滚动丢包率。"""
        with self._lock:
            return self._latest_latency_ms, self._latest_loss_pct

    def get_diagnostics(self) -> ProbeDiagnostics:
        """返回探测线程诊断信息。"""
        with self._lock:
            target = self._target
            last_update = self._last_update

        thread_alive = bool(self._thread and self._thread.is_alive())
        return ProbeDiagnostics(
            target=target,
            last_update=last_update,
            running=self._running.is_set(),
            thread_alive=thread_alive,
        )

    def _apply_probe_result(self, target: str, result: TargetQuality, *, now: float) -> bool:
        """仅当探测目标仍有效时写入结果，避免目标切换竞态。"""
        with self._lock:
            if not target or self._target != target:
                return False

            if result.success:
                self._latest_latency_ms = result.latency_ms
                self._loss_series.append(0)
            else:
                self._latest_latency_ms = None
                self._loss_series.append(1)

            loss_ratio = sum(self._loss_series) / max(1, len(self._loss_series))
            self._latest_loss_pct = loss_ratio * 100.0
            self._last_update = float(now)
            return True

    def _run(self) -> None:
        """探测主循环。"""
        while self._running.is_set():
            with self._lock:
                target = self._target

            if not target:
                time.sleep(self._interval)
                continue

            result = ping_once(target)
            self._apply_probe_result(target, result, now=time.time())

            time.sleep(self._interval)


class NodeProbeManager:
    """节点批量探测管理器。

    采用线程池并发探测多个节点，降低整体刷新周期。
    """

    def __init__(
        self,
        nodes: Iterable[NodeDefinition] | None = None,
        interval_sec: float = 5.0,
        workers: int = 4,
    ) -> None:
        self.nodes = list(nodes or DEFAULT_NODES)
        self.interval_sec = max(2.0, interval_sec)
        self.workers = max(1, workers)

        self._status: dict[str, NodeStatus] = {node.name: NodeStatus() for node in self.nodes}
        self._lock = Lock()
        self._running = Event()
        self._thread: Thread | None = None

        # 缓存域名解析结果与 IP 地理位置，降低重复查询开销
        self._host_ip_cache: dict[str, tuple[str, float]] = {}
        self._ip_location_cache: dict[str, str] = {}

    def start(self) -> None:
        """启动节点探测线程。"""
        if self._running.is_set():
            return
        self._running.set()
        self._thread = Thread(target=self._run, name="node-probe", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """停止节点探测线程。"""
        self._running.clear()

    def snapshot(self) -> dict[str, NodeStatus]:
        """返回节点状态快照（深拷贝值对象）。"""
        with self._lock:
            return {k: NodeStatus(**vars(v)) for k, v in self._status.items()}

    def _run(self) -> None:
        """探测主循环：并发测所有节点，再按刷新周期等待。"""
        while self._running.is_set():
            start = time.perf_counter()
            with ThreadPoolExecutor(max_workers=self.workers) as pool:
                futures = {
                    pool.submit(self._probe_node, node): node for node in self.nodes
                }
                for future in as_completed(futures):
                    node = futures[future]
                    status = NodeStatus(ok=False, updated_at=time.time())
                    try:
                        status = future.result(timeout=8)
                    except Exception:
                        # 单节点失败不影响其它节点
                        status = NodeStatus(ok=False, updated_at=time.time())

                    with self._lock:
                        self._status[node.name] = status

            elapsed = time.perf_counter() - start
            # 保证周期稳定：探测耗时越长，等待越短
            wait_time = max(self.interval_sec - elapsed, 0.2)
            time.sleep(wait_time)

    def _probe_node(self, node: NodeDefinition) -> NodeStatus:
        """单节点探测：先测延迟丢包，再测上下行小流量吞吐，并补全 IP 与归属地。"""
        quality = ping_once(node.host, timeout_ms=1200)
        down, up = probe_https_throughput(node.host, timeout=3.0)

        ip = self._resolve_node_ip(node.host)
        location = self._resolve_ip_location(ip)

        return NodeStatus(
            latency_ms=quality.latency_ms,
            loss_pct=quality.loss_pct,
            down_mbps=down,
            up_mbps=up,
            ip=ip,
            location=location,
            updated_at=time.time(),
            ok=quality.success or down > 0 or up > 0,
        )

    def _resolve_node_ip(self, host: str) -> str:
        """解析节点域名到 IP，缓存 60 秒。"""
        now = time.time()
        cached = self._host_ip_cache.get(host)
        if cached and now - cached[1] < 60:
            return cached[0]

        ips = resolve_host_ips(host)
        ip = pick_preferred_ip(ips)
        self._host_ip_cache[host] = (ip, now)
        return ip

    def _resolve_ip_location(self, ip: str) -> str:
        """根据 IP 获取地理位置，并做长期缓存。"""
        if not ip:
            return "未知"
        cached = self._ip_location_cache.get(ip)
        if cached:
            return cached
        location = lookup_ip_location(ip)
        self._ip_location_cache[ip] = location
        return location
