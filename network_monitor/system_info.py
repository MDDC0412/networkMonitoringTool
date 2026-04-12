from __future__ import annotations

import csv
from concurrent.futures import ThreadPoolExecutor
from io import StringIO
import ipaddress
import re
import subprocess
import time


def list_processes() -> list[tuple[int, str]]:
    """通过系统 tasklist 命令获取进程列表。

    返回值：
    - 列表元素为 (pid, process_name)
    - 结果已按进程名 + pid 排序，便于 UI 稳定显示
    """
    command = ["tasklist", "/FO", "CSV", "/NH"]
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=6,
        )
    except Exception:
        return []

    if completed.returncode != 0 or not completed.stdout.strip():
        return []

    reader = csv.reader(StringIO(completed.stdout))
    processes: list[tuple[int, str]] = []
    for row in reader:
        if len(row) < 2:
            continue
        name = row[0].strip()
        pid_text = row[1].replace(",", "").strip()
        try:
            pid = int(pid_text)
        except Exception:
            continue
        if pid > 0:
            processes.append((pid, name))

    return sorted(processes, key=lambda item: (item[1].lower(), item[0]))


ARP_LINE_RE = re.compile(
    r"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\w+)\s*$"
)


def list_lan_devices(force_discover: bool = False) -> list[tuple[str, str, str]]:
    """从 ARP 表读取当前局域网设备列表。

    返回值：
    - 列表元素为 (ip, mac, type)
    - 仅保留私网 IPv4 且非多播/广播地址
    """
    devices: dict[str, tuple[str, str, str]] = {}

    for item in _list_lan_from_arp():
        devices[item[0]] = item

    for item in _list_lan_from_powershell():
        devices[item[0]] = item

    if not devices and force_discover:
        _warmup_lan_neighbors()
        # warmup 后重查一次
        for item in _list_lan_from_arp():
            devices[item[0]] = item
        for item in _list_lan_from_powershell():
            devices[item[0]] = item

    local_ips = set(_list_local_private_ipv4s())
    gateways = set(_list_default_gateways())

    normalized: list[tuple[str, str, str]] = []
    for ip, mac, state in devices.values():
        device_type = _classify_device_type(ip=ip, state=state, local_ips=local_ips, gateways=gateways)
        normalized.append((ip, mac, device_type))

    # 若仍为空但能识别到网关，则至少展示网关信息
    if not normalized and gateways:
        for gw in sorted(gateways, key=lambda item: tuple(int(part) for part in item.split("."))):
            normalized.append((gw, "--", "网关/路由器"))

    return sorted(normalized, key=lambda item: tuple(int(part) for part in item[0].split(".")))


def _list_lan_from_arp() -> list[tuple[str, str, str]]:
    """解析 `arp -a` 输出。"""
    try:
        completed = subprocess.run(
            ["arp", "-a"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=6,
        )
    except Exception:
        return []

    if completed.returncode != 0:
        return []

    devices: dict[str, tuple[str, str, str]] = {}
    for line in (completed.stdout or "").splitlines():
        match = ARP_LINE_RE.match(line)
        if not match:
            continue

        ip = match.group(1)
        mac = match.group(2).lower()
        entry_type = match.group(3).lower()

        if not _is_private_unicast_ipv4(ip):
            continue

        # 过滤全 F 广播 MAC
        if mac == "ff-ff-ff-ff-ff-ff":
            continue

        devices[ip] = (ip, mac, entry_type)

    return list(devices.values())


def _list_lan_from_powershell() -> list[tuple[str, str, str]]:
    """解析 PowerShell 邻居表（Get-NetNeighbor）。"""
    command = (
        "Get-NetNeighbor -AddressFamily IPv4 | "
        "Select-Object IPAddress,LinkLayerAddress,State | ConvertTo-Csv -NoTypeInformation"
    )
    try:
        completed = subprocess.run(
            ["powershell", "-NoProfile", "-Command", command],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=8,
        )
    except Exception:
        return []

    if completed.returncode != 0 or not completed.stdout.strip():
        return []

    reader = csv.DictReader(StringIO(completed.stdout))
    devices: dict[str, tuple[str, str, str]] = {}
    for row in reader:
        ip = str(row.get("IPAddress") or "").strip()
        mac = str(row.get("LinkLayerAddress") or "").strip().lower()
        state = str(row.get("State") or "").strip().lower()

        if not ip or not _is_private_unicast_ipv4(ip):
            continue
        if not mac or mac in ("ff-ff-ff-ff-ff-ff", "00-00-00-00-00-00"):
            continue

        devices[ip] = (ip, mac, state or "unknown")

    return list(devices.values())


def _warmup_lan_neighbors() -> None:
    """主动探测部分网段，尽量填充邻居表。"""
    local_ips = _list_local_private_ipv4s()
    if not local_ips:
        return

    candidates: set[str] = set()
    for ip in local_ips:
        parts = ip.split(".")
        if len(parts) != 4:
            continue
        base = ".".join(parts[:3])
        try:
            last = int(parts[3])
        except Exception:
            last = 1

        # 常见路由地址 + 前 32 个地址 + 本机附近地址
        candidates.add(f"{base}.1")
        candidates.add(f"{base}.254")
        for idx in range(1, 33):
            candidates.add(f"{base}.{idx}")
        for idx in range(max(1, last - 16), min(254, last + 16) + 1):
            candidates.add(f"{base}.{idx}")

    # 排除本机 IP
    for ip in local_ips:
        candidates.discard(ip)

    targets = sorted(candidates)
    if len(targets) > 96:
        targets = targets[:96]

    def _ping(ip: str) -> None:
        try:
            subprocess.run(
                ["ping", "-n", "1", "-w", "120", ip],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="ignore",
                timeout=1.2,
            )
        except Exception:
            pass

    with ThreadPoolExecutor(max_workers=32) as pool:
        for ip in targets:
            pool.submit(_ping, ip)

    # 等邻居表更新
    time.sleep(0.2)


def _list_local_private_ipv4s() -> list[str]:
    """从 ipconfig 输出中提取本机私网 IPv4。"""
    try:
        completed = subprocess.run(
            ["ipconfig"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=6,
        )
    except Exception:
        return []

    if completed.returncode != 0:
        return []

    ip_re = re.compile(r"(\d+\.\d+\.\d+\.\d+)")
    result: list[str] = []
    for line in (completed.stdout or "").splitlines():
        if "IPv4" not in line:
            continue
        match = ip_re.search(line)
        if not match:
            continue
        ip = match.group(1)
        if _is_private_unicast_ipv4(ip):
            result.append(ip)

    # 去重且保持顺序
    seen: set[str] = set()
    ordered: list[str] = []
    for ip in result:
        if ip in seen:
            continue
        seen.add(ip)
        ordered.append(ip)
    return ordered


def _list_default_gateways() -> list[str]:
    """从路由表提取默认网关 IPv4。"""
    # 优先用 route print，格式稳定且不受系统语言影响
    try:
        completed = subprocess.run(
            ["route", "print", "-4"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=6,
        )
    except Exception:
        completed = None

    gateways: list[str] = []
    if completed and completed.returncode == 0 and completed.stdout:
        route_re = re.compile(
            r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+\d+\.\d+\.\d+\.\d+\s+\d+\s*$"
        )
        for line in completed.stdout.splitlines():
            match = route_re.match(line)
            if not match:
                continue
            gateway = match.group(1)
            if _is_private_unicast_ipv4(gateway):
                gateways.append(gateway)

    if gateways:
        seen: set[str] = set()
        ordered: list[str] = []
        for ip in gateways:
            if ip in seen:
                continue
            seen.add(ip)
            ordered.append(ip)
        return ordered

    # 兜底：某些精简环境下 route 不可用时再尝试 ipconfig
    try:
        completed = subprocess.run(
            ["ipconfig"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=6,
        )
    except Exception:
        return []

    if completed.returncode != 0:
        return []

    gateways: list[str] = []
    ip_re = re.compile(r"(\d+\.\d+\.\d+\.\d+)")
    for line in (completed.stdout or "").splitlines():
        text = line.strip().lower()
        if "default gateway" not in text and "默认网关" not in line:
            continue

        for ip in ip_re.findall(line):
            if _is_private_unicast_ipv4(ip):
                gateways.append(ip)

    seen: set[str] = set()
    ordered: list[str] = []
    for ip in gateways:
        if ip in seen:
            continue
        seen.add(ip)
        ordered.append(ip)
    return ordered


def _classify_device_type(ip: str, state: str, local_ips: set[str], gateways: set[str]) -> str:
    """根据 IP 与邻居状态推断设备类型。"""
    state_text = (state or "").strip().lower()
    if ip in local_ips:
        return "本机"
    if ip in gateways:
        return "网关/路由器"
    if state_text in ("dynamic", "stale", "reachable", "delay", "probe"):
        return "终端设备"
    if state_text in ("permanent", "static"):
        return "静态设备"
    return "未知设备"


def _is_private_unicast_ipv4(ip: str) -> bool:
    """判断是否私网单播 IPv4。"""
    try:
        addr = ipaddress.IPv4Address(ip)
    except Exception:
        return False

    if not addr.is_private:
        return False
    if addr.is_multicast or addr.is_unspecified or addr.is_loopback:
        return False

    return True


def format_rate_mbps(bits_per_sec: float) -> str:
    """把 bit/s 格式化为 Mbps 字符串。"""
    mbps = max(bits_per_sec, 0.0) / 1_000_000
    return f"{mbps:.2f} Mbps"


def quality_text(latency_ms: float | None, loss_pct: float) -> str:
    """根据延迟和丢包率给出简单质量分级。"""
    if latency_ms is None:
        return "不可用"
    if loss_pct >= 20 or latency_ms > 180:
        return "差"
    if loss_pct >= 8 or latency_ms > 100:
        return "一般"
    if loss_pct >= 3 or latency_ms > 60:
        return "良好"
    return "优秀"
