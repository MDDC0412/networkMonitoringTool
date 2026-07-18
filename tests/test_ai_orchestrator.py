from network_monitor.ai_analyzer import AIConfig
from network_monitor.ai_orchestrator import OpenAICompatibleToolAgent, should_schedule_auto_diagnosis
from network_monitor.mcp_tools import MCPToolRegistry


def _registry() -> MCPToolRegistry:
    registry = MCPToolRegistry()
    registry.register(
        "get_current_metrics",
        "读取当前网络指标",
        properties={},
        handler=lambda: {"latency_ms": 35, "application_status": "HEALTHY"},
    )
    return registry


def test_agent_executes_tool_call_then_returns_final_diagnosis():
    responses = iter(
        [
            {
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "call-1",
                                    "type": "function",
                                    "function": {"name": "get_current_metrics", "arguments": "{}"},
                                }
                            ],
                        }
                    }
                ]
            },
            {"choices": [{"message": {"role": "assistant", "content": "当前游戏流正常。"}}]},
        ]
    )

    def request_fn(_config, _messages, _tools):
        return next(responses)

    agent = OpenAICompatibleToolAgent(AIConfig(model="test"), _registry(), request_fn=request_fn)
    result = agent.run("分析当前游戏网络")

    assert result.text == "当前游戏流正常。"
    assert result.tool_rounds == 1
    assert result.error == ""


def test_agent_stops_after_tool_call_limit():
    def request_fn(_config, _messages, _tools):
        return {
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call-loop",
                                "type": "function",
                                "function": {"name": "get_current_metrics", "arguments": "{}"},
                            }
                        ],
                    }
                }
            ]
        }

    agent = OpenAICompatibleToolAgent(
        AIConfig(model="test"),
        _registry(),
        request_fn=request_fn,
        max_tool_rounds=2,
    )
    result = agent.run("分析当前游戏网络")

    assert result.tool_rounds == 2
    assert result.error == "tool call limit reached"


def test_auto_diagnosis_runs_on_status_change_or_after_minimum_interval():
    assert should_schedule_auto_diagnosis(
        enabled=True,
        auto_manage=True,
        monitoring=True,
        running=False,
        now=40.0,
        last_run_at=20.0,
        status="FLOW_STALL",
        last_status="HEALTHY",
        min_interval_sec=30.0,
    )
    assert not should_schedule_auto_diagnosis(
        enabled=True,
        auto_manage=True,
        monitoring=True,
        running=False,
        now=25.0,
        last_run_at=20.0,
        status="HEALTHY",
        last_status="HEALTHY",
        min_interval_sec=30.0,
    )


def test_agent_emits_lifecycle_and_text_events_for_non_stream_response():
    events = []

    def request_fn(_config, _messages, _tools):
        return {"choices": [{"message": {"role": "assistant", "content": "已完成"}}]}

    result = OpenAICompatibleToolAgent(AIConfig(model="test"), _registry(), request_fn=request_fn).run(
        "开始分析",
        event_callback=lambda name, payload: events.append((name, payload)),
    )

    assert result.text == "已完成"
    assert events == [
        ("request_started", {"message": "正在等待模型响应"}),
        ("text_delta", {"text": "已完成"}),
        ("completed", {"text": "已完成"}),
    ]


def test_agent_assembles_streamed_text_and_fragmented_tool_call_arguments():
    registry = MCPToolRegistry()
    registry.register(
        "get_current_metrics",
        "读取指标",
        properties={"scope": {"type": "string"}},
        required=["scope"],
        handler=lambda scope: {"scope": scope},
    )
    events = []
    stream_rounds = iter(
        [
            [
                {"choices": [{"delta": {"content": "正在读取"}}]},
                {
                    "choices": [
                        {
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "id": "call-1",
                                        "type": "function",
                                        "function": {"name": "get_current_metrics", "arguments": '{"sc'},
                                    }
                                ]
                            }
                        }
                    ]
                },
                {
                    "choices": [
                        {
                            "delta": {
                                "tool_calls": [
                                    {"index": 0, "function": {"arguments": 'ope":"now"}'}}
                                ]
                            }
                        }
                    ]
                },
                {"choices": [{"delta": {}, "finish_reason": "tool_calls"}]},
            ],
            [
                {"choices": [{"delta": {"content": "完成"}}]},
                {"choices": [{"delta": {}, "finish_reason": "stop"}]},
            ],
        ]
    )

    result = OpenAICompatibleToolAgent(
        AIConfig(model="test"),
        registry,
        stream_request_fn=lambda _config, _messages, _tools: next(stream_rounds),
    ).run("分析", event_callback=lambda name, payload: events.append((name, payload)))

    assert result.text == "正在读取完成"
    assert [event for event, _payload in events if event == "text_delta"] == ["text_delta", "text_delta"]
    assert ("tool_started", {"name": "get_current_metrics"}) in events


def test_agent_accepts_non_stream_message_from_streaming_compatibility_fallback():
    events = []
    fallback_chunk = {
        "choices": [{"message": {"role": "assistant", "content": "兼容服务的完整响应"}}]
    }

    result = OpenAICompatibleToolAgent(
        AIConfig(model="test"),
        _registry(),
        stream_request_fn=lambda _config, _messages, _tools: [fallback_chunk],
    ).run("分析", event_callback=lambda name, payload: events.append((name, payload)))

    assert result.text == "兼容服务的完整响应"
    assert ("text_delta", {"text": "兼容服务的完整响应"}) in events


def test_stream_parser_accepts_plain_json_line_from_compatibility_server():
    parsed = list(
        OpenAICompatibleToolAgent._parse_stream_lines(
            ['{"choices":[{"message":{"role":"assistant","content":"普通 JSON"}}]}\n'.encode("utf-8")]
        )
    )

    assert parsed[0]["choices"][0]["message"]["content"] == "普通 JSON"
