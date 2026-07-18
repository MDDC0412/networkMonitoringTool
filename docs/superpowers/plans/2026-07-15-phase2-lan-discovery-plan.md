# 阶段二：局域网完整发现实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** 基于真实网卡 CIDR 扫描并合并局域网设备，消除当前缓存依赖、/24 假设和 96 地址限制。

**Architecture:** `system_info.py` 新增网卡配置解析、CIDR 主机枚举和批量探测；现有 ARP/PowerShell 解析保留为结果补充层。

**Tech Stack:** Python 3.11、标准库 `ipaddress`、`csv`、`subprocess`、`ThreadPoolExecutor`、pytest。

---

### Task 1: 网卡 CIDR 解析

**Files:**
- Modify: `network_monitor/system_info.py`
- Create: `tests/test_lan_subnets.py`

- [ ] 写测试：给定 IPv4 和 PrefixLength，正确生成网段；过滤回环、多播和非私网地址。
- [ ] 运行测试确认失败。
- [ ] 实现 PowerShell JSON/CSV 解析和 `ipaddress.ip_network` 封装。
- [ ] 运行测试确认通过。

### Task 2: 完整主机枚举

**Files:**
- Modify: `network_monitor/system_info.py`
- Create: `tests/test_lan_host_enumeration.py`

- [ ] 写测试：排除网络地址、广播地址、本机和重复主机；验证大网段按 256 地址分批。
- [ ] 运行测试确认失败。
- [ ] 实现确定性主机枚举和批次生成。
- [ ] 运行测试确认通过。

### Task 3: 主动探测和结果合并

**Files:**
- Modify: `network_monitor/system_info.py`
- Create: `tests/test_lan_merge.py`

- [ ] 写测试：ARP、PowerShell、Ping 三类结果按 IP 合并，缺少 MAC 但 Ping 成功的设备仍保留。
- [ ] 运行测试确认失败。
- [ ] 实现固定大小线程池、300ms 单地址超时、批次总超时和结果合并。
- [ ] 运行测试确认通过。

### Task 4: UI 扫描状态

**Files:**
- Modify: `network_monitor/ui.py`

- [ ] 写 UI 无头逻辑测试，验证每次强制刷新都会调用主动发现。
- [ ] 实现扫描中、已完成、部分超时状态，不改变现有监听目标选择逻辑。
- [ ] 运行测试确认通过。

### Task 5: 文档和验证

- [ ] 更新 README 的局域网发现说明。
- [ ] 运行 `pytest -q`、`python -m compileall -q app.py network_monitor`。
- [ ] 在多网卡和非 `/24` Windows 网络上手工检查设备数量和网关识别。
