# 阶段一：游戏网络流智能监测实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** 用多端点流遥测和应用流健康指标替代单目标 ICMP Ping 作为游戏网络判断依据。

**Architecture:** 新增纯数据模块保存端点窗口和健康评估；`capture.py` 只产生数据快照，`ui.py` 读取评估结果并显示。保留现有 WinDivert 归因和 Tkinter。

**Tech Stack:** Python 3.11、标准库 `dataclasses`/`threading`/`statistics`、pydivert、pytest。

---

### Task 1: 建立端点评估数据模型

**Files:**
- Create: `network_monitor/flow_health.py`
- Create: `tests/test_flow_health.py`

- [ ] 写测试：验证端点窗口计算包间隔、最大空窗、上下行速率和过期端点清理。
- [ ] 运行 `pytest tests/test_flow_health.py -q`，确认因模块不存在而失败。
- [ ] 实现 `EndpointKey`、`EndpointSample`、`EndpointTelemetry`、`ApplicationHealth` 和固定窗口聚合器。
- [ ] 重新运行测试，确认通过。

### Task 2: 对端点进行确定性评分

**Files:**
- Modify: `network_monitor/flow_health.py`
- Create: `tests/test_endpoint_ranking.py`

- [ ] 写测试：双向持续高流量端点应高于短暂控制端点；候选变化需满足连续领先次数。
- [ ] 运行测试确认失败。
- [ ] 实现端点角色评分、置信度和带防抖的选择器。
- [ ] 运行测试确认通过。

### Task 3: 将抓包数据接入端点遥测

**Files:**
- Modify: `network_monitor/capture.py`
- Modify: `network_monitor/flow_health.py`
- Create: `tests/test_capture_endpoint_snapshot.py`

- [ ] 写测试：构造 TCP/UDP 包元数据，验证按 PID、IP、端口、协议写入端点快照。
- [ ] 运行测试确认失败。
- [ ] 在 `_run_packet` 的归因成功路径更新端点遥测；在 `sample()` 返回端点快照的只读副本。
- [ ] 运行测试确认通过，并保持原有速率字段兼容。

### Task 4: 修复目标探测切换和断流图表掩盖

**Files:**
- Modify: `network_monitor/probe.py`
- Modify: `network_monitor/ui.py`
- Create: `tests/test_application_health.py`

- [ ] 写测试：目标变化不清空其他端点窗口；无下行包超过阈值时返回 `FLOW_STALL`；不可用样本不能复用上一延迟作为当前健康值。
- [ ] 运行测试确认失败。
- [ ] 接入多端点评估结果；将 UI 指标拆为路径 RTT、应用流状态和置信度；图表断线样本使用明确的断线标记。
- [ ] 运行测试确认通过。

### Task 5: 报表和 README 更新

**Files:**
- Modify: `network_monitor/ui.py`
- Modify: `README.md`

- [ ] 写报表测试，验证新增应用流状态、端点和置信度字段。
- [ ] 实现报表追加区块并更新文档中的延迟语义。
- [ ] 运行测试和 UTF-8 乱码检测。

### Task 6: 阶段一验证

- [ ] 运行 `pytest -q`。
- [ ] 运行 `python -m compileall -q app.py network_monitor`。
- [ ] 在 Windows + WinDivert 环境运行手工诊断：启动游戏、确认多个远端、模拟端点失活，检查 UI 不再只显示单一 Ping。
