# 阶段三：内部 MCP 工具层与 OpenAI 兼容 AI 设计

## 目标

让应用内部的 AI 使用用户配置的 OpenAI 兼容 Base URL、API Key 和模型，自主调用本地监控工具；不依赖 Claude Desktop、Cursor 或其他第三方 AI 应用。

## 架构

```text
监控服务快照
  -> MCPToolRegistry（本地白名单工具）
  -> AIOrchestrator（工具调用循环）
  -> OpenAI 兼容 /chat/completions
```

MCP 在本项目中作为内部工具协议和边界层使用。由于大多数 OpenAI 兼容服务接收的是 `tools/tool_calls` 而非原生 MCP 连接，应用内适配器负责把本地工具定义转换为 Chat Completions 工具调用格式。

## 只读工具

- `get_current_metrics`
- `get_capture_health`
- `list_process_flows`
- `list_active_endpoints`
- `get_endpoint_assessments`
- `get_application_health`
- `list_lan_devices`
- `get_network_events`

## 受控写工具

- `select_process`
- `select_endpoint`
- `start_monitoring`
- `pause_monitoring`
- `resume_monitoring`
- `stop_monitoring`
- `scan_lan`
- `generate_report`

工具不允许执行任意 Shell，也不直接操作 Tkinter 控件。写操作必须经过线程安全命令队列。

## AI 调用循环

1. 发送当前快照和工具 schema。
2. 接收模型 `tool_calls`。
3. 验证工具名称和 JSON 参数。
4. 执行本地工具并返回结构化结果。
5. 重复最多 6 轮，超出则返回当前最佳判断。
6. 输出结构化诊断：目标端点、路径 RTT、应用流状态、置信度、理由和建议。

AI 调用在后台线程执行，有超时、取消和错误回退；不会阻塞 Tkinter 主循环或每秒采样。

## 配置和兼容性

复用 `ai_config.json` 和现有 `AIConfig`。对支持工具调用的 OpenAI 兼容服务使用 `tools`；对不支持工具调用的服务，明确降级为普通文本分析，不允许模型输出未经校验的系统命令。

## 验收标准

1. 用户只配置 Base URL、Key 和模型即可启用内部 AI。
2. AI 能读取多个端点指标并给出目标选择和置信度。
3. 工具调用参数非法时被拒绝，不会执行任意命令。
4. API 超时或失败时，监控和 UI 继续运行。
5. 单元测试覆盖工具 schema、参数校验、调用轮次和错误回退。
