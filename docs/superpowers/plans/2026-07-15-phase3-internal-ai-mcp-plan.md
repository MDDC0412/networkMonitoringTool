# 阶段三：内部 MCP 与 OpenAI 兼容 AI 实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** 在应用内部通过用户配置的 OpenAI 兼容地址、Key 和模型调用白名单监控工具，实现 AI 自主分析和控制。

**Architecture:** `mcp_tools.py` 提供本地工具注册与参数校验；`ai_orchestrator.py` 在后台线程执行 OpenAI `tools/tool_calls` 循环；UI 通过线程安全命令队列与工具层交互。

**Tech Stack:** Python 3.11 标准库 `json`/`threading`/`queue`/`urllib`，现有 OpenAI 兼容 HTTP API，pytest。

---

### Task 1: 工具注册和参数校验

**Files:**
- Create: `network_monitor/mcp_tools.py`
- Create: `tests/test_mcp_tools.py`

- [ ] 写测试：工具 schema 可序列化；未知工具、缺失参数和额外危险参数被拒绝。
- [ ] 运行测试确认失败。
- [ ] 实现只读工具和受控写工具注册表，禁止 Shell/进程注入。
- [ ] 运行测试确认通过。

### Task 2: OpenAI 工具调用循环

**Files:**
- Create: `network_monitor/ai_orchestrator.py`
- Create: `tests/test_ai_orchestrator.py`

- [ ] 写测试：模拟两轮 `tool_calls` 后返回最终文本；超过 6 轮时安全停止；HTTP 错误返回结构化失败。
- [ ] 运行测试确认失败。
- [ ] 实现复用 `AIConfig` 的后台 Agent 循环和超时取消。
- [ ] 运行测试确认通过。

### Task 3: 将监控快照接入工具层

**Files:**
- Modify: `network_monitor/ui.py`
- Modify: `network_monitor/mcp_tools.py`
- Create: `tests/test_mcp_snapshot_tools.py`

- [ ] 写测试：工具读取当前指标、端点评估、健康事件；写工具只能通过命令队列提交。
- [ ] 运行测试确认失败。
- [ ] 接入 UI/监控控制器，不让工具线程直接访问 Tk 控件。
- [ ] 运行测试确认通过。

### Task 4: AI 配置和报告集成

**Files:**
- Modify: `network_monitor/ui.py`
- Modify: `network_monitor/ai_analyzer.py`
- Modify: `README.md`

- [ ] 写测试：禁用 AI 时不发请求；启用工具调用时报告包含端点、置信度和理由；普通文本接口安全降级。
- [ ] 运行测试确认失败。
- [ ] 在后台生成 AI 诊断，避免阻塞 Tkinter；保留现有 Base URL、Key、Model 配置。
- [ ] 运行测试确认通过并更新文档。

### Task 5: 阶段三验证

- [ ] 运行 `pytest -q`。
- [ ] 运行 `python -m compileall -q app.py network_monitor`。
- [ ] 使用本地 OpenAI 兼容端点进行一次工具调用回放，确认 API 失败不会影响实时监控。
