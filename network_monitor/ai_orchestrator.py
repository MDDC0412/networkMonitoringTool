"""基于 OpenAI 兼容 tool calling 的内部 AI 编排器。"""

from __future__ import annotations

import json
import ssl
from dataclasses import dataclass
from typing import Any, Callable, Iterable
from urllib import request

from .ai_analyzer import AIConfig
from .mcp_tools import MCPToolRegistry, ToolValidationError


ChatRequest = Callable[[AIConfig, list[dict[str, Any]], list[dict[str, Any]]], dict[str, Any]]
StreamRequest = Callable[[AIConfig, list[dict[str, Any]], list[dict[str, Any]]], Iterable[dict[str, Any]]]
AgentEventCallback = Callable[[str, dict[str, Any]], None]


def should_schedule_auto_diagnosis(
    *,
    enabled: bool,
    auto_manage: bool,
    monitoring: bool,
    running: bool,
    now: float,
    last_run_at: float,
    status: str,
    last_status: str,
    min_interval_sec: float = 30.0,
) -> bool:
    """判断是否应由 AI 自动重新评估端点和应用流状态。"""
    if not enabled or not auto_manage or not monitoring or running:
        return False
    if status != last_status:
        return True
    return float(now) - float(last_run_at) >= max(float(min_interval_sec), 1.0)


@dataclass(frozen=True, slots=True)
class AgentResult:
    text: str
    tool_rounds: int
    error: str = ""


class OpenAICompatibleToolAgent:
    """在受限轮次内执行 OpenAI Chat Completions 工具调用。"""

    def __init__(
        self,
        config: AIConfig,
        registry: MCPToolRegistry,
        *,
        request_fn: ChatRequest | None = None,
        stream_request_fn: StreamRequest | None = None,
        max_tool_rounds: int = 6,
    ) -> None:
        self._config = config
        self._registry = registry
        self._request_fn = request_fn or self._request_chat_completion
        self._stream_request_fn = stream_request_fn
        self._max_tool_rounds = max(int(max_tool_rounds), 1)

    def run(self, prompt: str, *, event_callback: AgentEventCallback | None = None) -> AgentResult:
        """运行一次工具调用循环，返回最终诊断文本或结构化错误。"""
        messages: list[dict[str, Any]] = [{"role": "user", "content": prompt}]
        tools = self._registry.schemas()
        self._emit(event_callback, "request_started", {"message": "正在等待模型响应"})
        streamed_text = ""

        for round_index in range(self._max_tool_rounds + 1):
            try:
                if self._stream_request_fn is not None:
                    message, delta_text = self._collect_stream_response(
                        self._stream_request_fn(self._config, messages, tools),
                        event_callback,
                    )
                    streamed_text += delta_text
                else:
                    response = self._request_fn(self._config, messages, tools)
                    message = self._extract_message(response)
            except Exception as exc:
                self._emit(event_callback, "error", {"message": f"request failed: {exc}"})
                return AgentResult("", round_index, f"request failed: {exc}")

            tool_calls = message.get("tool_calls")
            if not isinstance(tool_calls, list) or not tool_calls:
                content = message.get("content")
                text = streamed_text or str(content or "").strip()
                if text and not streamed_text:
                    self._emit(event_callback, "text_delta", {"text": text})
                self._emit(event_callback, "completed", {"text": text})
                return AgentResult(text, round_index)

            if round_index >= self._max_tool_rounds:
                self._emit(event_callback, "error", {"message": "tool call limit reached"})
                return AgentResult("", round_index, "tool call limit reached")

            messages.append(message)
            for tool_call in tool_calls:
                tool_name = self._tool_name(tool_call)
                self._emit(event_callback, "tool_started", {"name": tool_name})
                tool_message = self._execute_tool_call(tool_call)
                messages.append(tool_message)
                self._emit(event_callback, "tool_completed", {"name": tool_name, "result": tool_message["content"]})

        self._emit(event_callback, "error", {"message": "tool call limit reached"})
        return AgentResult("", self._max_tool_rounds, "tool call limit reached")

    @staticmethod
    def _collect_stream_response(
        chunks: Iterable[dict[str, Any]],
        event_callback: AgentEventCallback | None,
    ) -> tuple[dict[str, Any], str]:
        """将 OpenAI SSE 增量聚合为一条 assistant 消息。"""
        content_parts: list[str] = []
        tool_parts: dict[int, dict[str, Any]] = {}
        for chunk in chunks:
            choices = chunk.get("choices") if isinstance(chunk, dict) else None
            if not isinstance(choices, list) or not choices:
                continue
            choice = choices[0] if isinstance(choices[0], dict) else {}
            full_message = choice.get("message") if isinstance(choice, dict) else None
            if isinstance(full_message, dict):
                content = full_message.get("content")
                if isinstance(content, str) and content:
                    content_parts.append(content)
                    OpenAICompatibleToolAgent._emit(event_callback, "text_delta", {"text": content})
                raw_calls = full_message.get("tool_calls")
                if isinstance(raw_calls, list):
                    return {"role": "assistant", "content": "".join(content_parts) or None, "tool_calls": raw_calls}, "".join(content_parts)
                return {"role": "assistant", "content": "".join(content_parts) or None}, "".join(content_parts)
            delta = choice.get("delta") if isinstance(choice, dict) else None
            if not isinstance(delta, dict):
                continue
            content = delta.get("content")
            if isinstance(content, str) and content:
                content_parts.append(content)
                OpenAICompatibleToolAgent._emit(event_callback, "text_delta", {"text": content})
            raw_calls = delta.get("tool_calls")
            if not isinstance(raw_calls, list):
                continue
            for raw_call in raw_calls:
                if not isinstance(raw_call, dict):
                    continue
                index = int(raw_call.get("index", 0))
                target = tool_parts.setdefault(
                    index,
                    {"id": "", "type": "function", "function": {"name": "", "arguments": ""}},
                )
                if raw_call.get("id"):
                    target["id"] = str(raw_call["id"])
                function = raw_call.get("function")
                if isinstance(function, dict):
                    if function.get("name"):
                        target["function"]["name"] = str(function["name"])
                    arguments = function.get("arguments")
                    if isinstance(arguments, str):
                        target["function"]["arguments"] += arguments

        message: dict[str, Any] = {"role": "assistant", "content": "".join(content_parts) or None}
        if tool_parts:
            message["tool_calls"] = [tool_parts[index] for index in sorted(tool_parts)]
        return message, "".join(content_parts)

    @staticmethod
    def _emit(callback: AgentEventCallback | None, name: str, payload: dict[str, Any]) -> None:
        if callback is not None:
            callback(name, payload)

    @staticmethod
    def _tool_name(tool_call: Any) -> str:
        if isinstance(tool_call, dict):
            function = tool_call.get("function")
            if isinstance(function, dict):
                return str(function.get("name") or "未知工具")
        return "未知工具"

    @staticmethod
    def _extract_message(response: dict[str, Any]) -> dict[str, Any]:
        choices = response.get("choices")
        if not isinstance(choices, list) or not choices:
            raise ValueError("chat completion response does not contain choices")
        message = choices[0].get("message")
        if not isinstance(message, dict):
            raise ValueError("chat completion choice does not contain a message")
        return message

    def _execute_tool_call(self, tool_call: Any) -> dict[str, str]:
        if not isinstance(tool_call, dict):
            return self._tool_message("", {"ok": False, "error": "invalid tool call"})

        call_id = str(tool_call.get("id") or "")
        function = tool_call.get("function")
        if not isinstance(function, dict):
            return self._tool_message(call_id, {"ok": False, "error": "missing function"})

        name = str(function.get("name") or "")
        raw_arguments = function.get("arguments") or "{}"
        try:
            arguments = json.loads(raw_arguments) if isinstance(raw_arguments, str) else raw_arguments
            result = self._registry.call(name, arguments)
            return self._tool_message(call_id, {"ok": True, "result": result})
        except (json.JSONDecodeError, ToolValidationError, TypeError, ValueError) as exc:
            return self._tool_message(call_id, {"ok": False, "error": str(exc)})
        except Exception as exc:
            return self._tool_message(call_id, {"ok": False, "error": f"tool execution failed: {exc}"})

    @staticmethod
    def _tool_message(call_id: str, payload: dict[str, Any]) -> dict[str, str]:
        return {
            "role": "tool",
            "tool_call_id": call_id,
            "content": json.dumps(payload, ensure_ascii=False, default=str),
        }

    @staticmethod
    def _request_chat_completion(
        config: AIConfig,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if not config.api_key:
            raise ValueError("API Key is not configured")

        payload = {
            "model": config.model,
            "messages": messages,
            "tools": tools,
            "tool_choice": "auto",
            "temperature": config.temperature,
            "max_tokens": max(1, min(config.max_tokens, 8192)),
        }
        data = json.dumps(payload).encode("utf-8")
        url = config.base_url.rstrip("/") + "/chat/completions"
        req = request.Request(
            url,
            data=data,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {config.api_key}",
                "User-Agent": "NetworkMonitor/1.0",
            },
            method="POST",
        )
        context = ssl.create_default_context()
        with request.urlopen(req, context=context, timeout=config.timeout) as response:
            raw = response.read().decode("utf-8", errors="ignore")
        result = json.loads(raw)
        if not isinstance(result, dict):
            raise ValueError("chat completion response must be an object")
        return result

    @staticmethod
    def _request_streaming_chat_completion(
        config: AIConfig,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> Iterable[dict[str, Any]]:
        """调用 OpenAI 兼容 SSE 接口，逐条返回已解析的 data 事件。"""
        if not config.api_key:
            raise ValueError("API Key is not configured")
        payload = {
            "model": config.model,
            "messages": messages,
            "tools": tools,
            "tool_choice": "auto",
            "temperature": config.temperature,
            "max_tokens": max(1, min(config.max_tokens, 8192)),
            "stream": True,
        }
        data = json.dumps(payload).encode("utf-8")
        url = config.base_url.rstrip("/") + "/chat/completions"
        req = request.Request(
            url,
            data=data,
            headers={
                "Content-Type": "application/json",
                "Accept": "text/event-stream",
                "Authorization": f"Bearer {config.api_key}",
                "User-Agent": "NetworkMonitor/1.0",
            },
            method="POST",
        )
        context = ssl.create_default_context()
        with request.urlopen(req, context=context, timeout=config.timeout) as response:
            yield from OpenAICompatibleToolAgent._parse_stream_lines(response)

    @staticmethod
    def _parse_stream_lines(lines: Iterable[bytes]) -> Iterable[dict[str, Any]]:
        """解析 SSE 行，并兼容忽略 stream 参数后返回的普通 JSON。"""
        for raw_line in lines:
            line = raw_line.decode("utf-8", errors="ignore").strip()
            if not line:
                continue
            payload_text = line[5:].strip() if line.startswith("data:") else line
            if payload_text == "[DONE]":
                break
            try:
                parsed = json.loads(payload_text)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                yield parsed
