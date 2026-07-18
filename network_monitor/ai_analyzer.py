"""AI 智能分析模块：基于大语言模型生成网络诊断报告。

功能：
- 支持 OpenAI 兼容 API（OpenAI、通义千问、DeepSeek、本地部署等）
- 自动构建报表上下文（统计指标、波动事件、强度分布等）
- 生成专业的网络质量评估与诊断建议
- 详细的错误日志记录，方便排查问题
"""

from __future__ import annotations

import json
import logging
import ssl
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib import request, error


# 配置日志
logger = logging.getLogger(__name__)
logger.setLevel(logging.DEBUG)

# 文件处理器（保存详细错误日志）
log_dir = Path("logs")
log_dir.mkdir(exist_ok=True)
log_file = log_dir / "ai_analyzer.log"

file_handler = logging.FileHandler(log_file, encoding="utf-8")
file_handler.setLevel(logging.DEBUG)
file_formatter = logging.Formatter(
    "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
file_handler.setFormatter(file_formatter)
logger.addHandler(file_handler)

# 控制台处理器（显示关键错误）
console_handler = logging.StreamHandler()
console_handler.setLevel(logging.ERROR)
console_formatter = logging.Formatter("[AI 错误] %(message)s")
console_handler.setFormatter(console_formatter)
logger.addHandler(console_handler)


@dataclass
class AIConfig:
    """AI 分析配置。"""

    api_key: str = ""
    base_url: str = "https://api.openai.com/v1"
    model: str = "gpt-4o-mini"
    enabled: bool = False
    auto_manage: bool = False
    timeout: float = 30.0
    temperature: float = 0.3
    max_tokens: int = 2000  # 默认 2000，最大 8192（DeepSeek 限制）


@dataclass
class ReportContext:
    """报表上下文数据（用于构建 AI 分析提示词）。"""

    target_name: str = ""
    target_ip: str = ""
    target_location: str = ""
    sample_count: int = 0
    duration_seconds: int = 0

    avg_up_mbps: float = 0.0
    peak_up_mbps: float = 0.0
    avg_down_mbps: float = 0.0
    peak_down_mbps: float = 0.0
    avg_latency_ms: float = 0.0
    avg_loss_pct: float = 0.0
    avg_strength_level: float = 0.0

    high_latency_frame_pct: float = 0.0
    high_latency_last_start: str = "-"
    high_latency_last_duration_sec: int = 0
    disconnect_last_start: str = "-"
    disconnect_last_duration_sec: int = 0
    loss_peak_pct: float = 0.0
    loss_last_start: str = "-"
    loss_last_duration_sec: int = 0
    unavailable_cause: str = "-"
    reconnect_count: int = 0
    reconnect_last_duration_sec: int = 0
    reconnect_max_duration_sec: int = 0

    strength_distribution: dict[int, int] = field(default_factory=dict)

    time_series_summary: list[dict[str, Any]] = field(default_factory=list)


def build_analysis_prompt(ctx: ReportContext) -> list[dict[str, str]]:
    """构建 AI 分析提示词（系统提示 + 用户数据）。"""
    system_prompt = """你是一位专业的网络诊断工程师，擅长根据实时监控数据评估网络质量并给出可操作的优化建议。

请根据用户提供的监听报表数据，输出一段结构化的分析报告，要求：
1. **网络质量总结**：用 2-3 句话概括本次监听的整体网络状况
2. **关键指标评估**：对上行、下行、延迟、丢包四项分别给出评价（优秀/良好/一般/较差）
3. **网络波动分析**：分析高延迟、断网、丢包等事件的影响程度和可能原因
4. **诊断建议**：根据数据特征给出 3-5 条具体的排查方向或优化建议（如"建议检查路由器固件版本"、"可尝试更换 DNS 服务器"等）
5. **风险评估**：如果存在持续性问题，评估对用户体验的影响程度（高/中/低）

注意：
- 请基于数据客观分析，避免空洞的套话
- 建议要具体可操作，不要泛泛而谈
- 如果数据很好，可以肯定用户的网络状况
- 如果数据异常，尝试推断可能的根因（本地网络、运营商、目标服务器等）"""

    # 构建用户数据文本
    strength_text = "、".join(
        f"{level}格（极弱）：{ctx.strength_distribution.get(level, 0)}秒"
        for level in range(1, 6)
    )

    user_data = f"""【监听目标】
- 目标名称：{ctx.target_name or "未指定"}
- 目标 IP：{ctx.target_ip or "-"}
- 目标归属地：{ctx.target_location or "未知"}
- 采样点数：{ctx.sample_count}
- 有效时长：{ctx.duration_seconds} 秒

【核心指标】
- 平均上行：{ctx.avg_up_mbps:.2f} Mbps（峰值：{ctx.peak_up_mbps:.2f} Mbps）
- 平均下行：{ctx.avg_down_mbps:.2f} Mbps（峰值：{ctx.peak_down_mbps:.2f} Mbps）
- 平均延迟：{ctx.avg_latency_ms:.2f} ms
- 平均丢包：{ctx.avg_loss_pct:.2f}%
- 平均网络强度：{ctx.avg_strength_level:.2f}/5

【网络波动】
- 高延迟帧占比：{ctx.high_latency_frame_pct:.2f}%
- 高延迟最近发生：{ctx.high_latency_last_start}，持续 {ctx.high_latency_last_duration_sec} 秒
- 断网最近发生：{ctx.disconnect_last_start}，持续 {ctx.disconnect_last_duration_sec} 秒
- 丢包峰值：{ctx.loss_peak_pct:.1f}%
- 丢包最近发生：{ctx.loss_last_start}，持续 {ctx.loss_last_duration_sec} 秒
- 不可用原因：{ctx.unavailable_cause}
- 网络重连次数：{ctx.reconnect_count}
- 最近重连时长：{ctx.reconnect_last_duration_sec} 秒
- 最长重连时长：{ctx.reconnect_max_duration_sec} 秒

【网络强度分布】
{strength_text}

请根据以上数据进行分析并给出报告。"""

    # 合并为单条用户消息，避免部分API不支持system角色
    return [
        {"role": "user", "content": system_prompt + "\n\n---\n\n" + user_data},
    ]


def call_ai_api(config: AIConfig, messages: list[dict[str, str]]) -> str:
    """调用大模型 API 获取分析结果。

    使用 OpenAI 兼容 API 格式，支持多种模型（OpenAI、通义千问、DeepSeek、本地部署等）。

    Returns:
        AI 返回的分析文本，如果失败则返回详细错误信息
    """
    if not config.api_key:
        error_msg = "[AI 分析] 未配置 API Key，请在设置中填写"
        logger.warning("API Key 未配置")
        return error_msg

    url = config.base_url.rstrip("/") + "/chat/completions"
    
    # 限制 max_tokens 在有效范围内（DeepSeek: 1-8192）
    max_tokens = max(1, min(config.max_tokens, 8192))
    
    logger.info(f"调用 API: URL={url}, Model={config.model}")
    logger.debug(f"请求参数: timeout={config.timeout}, temperature={config.temperature}, max_tokens={max_tokens}")

    payload = {
        "model": config.model,
        "messages": messages,
        "temperature": config.temperature,
        "max_tokens": max_tokens,
    }

    data = json.dumps(payload).encode("utf-8")
    logger.debug(f"请求体大小: {len(data) / 1024:.2f} KB")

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

    try:
        logger.debug("开始发送 HTTP 请求...")
        context = ssl.create_default_context()
        with request.urlopen(req, context=context, timeout=config.timeout) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")

        logger.debug(f"HTTP 响应状态码: {resp.status}")
        logger.debug(f"响应体大小: {len(raw) / 1024:.2f} KB")

        result = json.loads(raw)
        logger.debug(f"JSON 解析成功，响应结构: {list(result.keys())}")

        # 检查是否有错误信息
        if "error" in result:
            error_info = result["error"]
            error_msg = error_info.get("message", "未知错误")
            error_type = error_info.get("type", "unknown")
            error_code = error_info.get("code", "unknown")
            logger.error(f"API 返回错误: type={error_type}, code={error_code}, message={error_msg}")
            return f"[AI 分析] API 错误：{error_msg}\n\n详细信息：\n- 错误类型：{error_type}\n- 错误代码：{error_code}\n- 请求 URL：{url}\n- 使用模型：{config.model}"

        # 解析响应
        choices = result.get("choices", [])
        if not choices:
            logger.warning("API 返回空 choices 数组")
            return f"[AI 分析] API 返回空响应\n\n可能原因：\n1. 模型不支持该请求\n2. 输入格式有问题\n3. 服务临时故障\n\n请求信息：\n- URL: {url}\n- 模型: {config.model}"

        content = choices[0].get("message", {}).get("content", "")
        if not content:
            logger.warning("API 返回的 message.content 为空")
            return f"[AI 分析] API 返回空内容\n\n可能原因：\n1. 模型生成失败\n2. 触发了安全过滤\n3. 响应被截断\n\n请求信息：\n- URL: {url}\n- 模型: {config.model}"

        logger.info("AI 分析成功，返回内容长度: {len(content)} 字符")
        return content.strip()

    except error.HTTPError as e:
        error_body = ""
        try:
            error_body = e.read().decode("utf-8", errors="ignore")
            logger.debug(f"HTTP 错误响应体: {error_body[:500]}")
        except Exception as read_err:
            logger.debug(f"读取错误响应体失败: {read_err}")

        logger.error(f"HTTP 错误: 状态码={e.code}, URL={url}")

        if e.code == 400:
            return f"[AI 分析] 请求参数错误 (HTTP 400)\n\n可能原因：\n1. 模型名称不正确：{config.model}\n2. 消息格式不正确\n3. 参数超出限制\n\n详细错误：{e.reason}\n请求 URL：{url}"
        elif e.code == 401:
            return f"[AI 分析] 认证失败 (HTTP 401)\n\n原因：API Key 无效或已过期\n\n请检查：\n1. API Key 是否正确\n2. API Key 是否已过期或被禁用\n3. Base URL 是否正确\n\n请求 URL：{url}"
        elif e.code == 403:
            return f"[AI 分析] 权限不足 (HTTP 403)\n\n可能原因：\n1. API Key 权限不足\n2. 账户余额不足\n3. IP 被限制\n\n请求 URL：{url}"
        elif e.code == 404:
            return f"[AI 分析] 模型不存在 (HTTP 404)\n\n原因：{config.model} 模型不存在或不可用\n\n请检查：\n1. 模型名称是否正确\n2. 该模型是否支持\n3. 服务是否正常\n\n请求 URL：{url}"
        elif e.code == 429:
            return f"[AI 分析] 请求频率过高 (HTTP 429)\n\n原因：超出 API 限制\n\n建议：\n1. 稍后重试\n2. 升级 API 套餐\n3. 降低使用频率\n\n请求 URL：{url}"
        elif e.code == 500:
            return f"[AI 分析] 服务器内部错误 (HTTP 500)\n\n原因：AI 服务故障\n\n建议：\n1. 稍后重试\n2. 检查服务商状态\n\n请求 URL：{url}"
        elif e.code == 503:
            return f"[AI 分析] 服务不可用 (HTTP 503)\n\n原因：AI 服务维护或过载\n\n建议：\n1. 稍后重试\n2. 检查服务商状态页\n\n请求 URL：{url}"
        else:
            error_detail = error_body[:200] if error_body else "无详细错误信息"
            return f"[AI 分析] HTTP {e.code} 错误\n\n原因：{e.reason}\n\n详细信息：\n{error_detail}\n\n请求信息：\n- URL: {url}\n- 模型: {config.model}"

    except error.URLError as e:
        reason = str(e.reason)
        logger.error(f"URL 错误: {reason}, URL={url}")

        if "Connection refused" in reason or "Connect call failed" in reason:
            return f"[AI 分析] 连接失败\n\n无法连接到: {config.base_url}\n\n可能原因：\n1. 网络连接异常\n2. Base URL 配置错误\n3. 防火墙阻止连接\n4. 代理服务未配置\n\n请检查：\n- 网络是否正常\n- Base URL 是否正确\n- 是否需要代理访问\n\n详细错误：{reason}"
        elif "timed out" in reason:
            return f"[AI 分析] 请求超时\n\n连接超时（{config.timeout} 秒）\n\n可能原因：\n1. 网络速度慢\n2. 服务器响应慢\n3. 网络不稳定\n\n建议：\n1. 增加超时时间（当前：{config.timeout} 秒）\n2. 检查网络连接\n3. 稍后重试\n\n详细错误：{reason}"
        else:
            return f"[AI 分析] 网络错误\n\n详细错误：{reason}\n\n请求 URL：{url}\n\n可能原因：\n1. 网络连接异常\n2. DNS 解析失败\n3. 防火墙阻止"

    except json.JSONDecodeError as e:
        logger.error(f"JSON 解析失败: {e}")
        return f"[AI 分析] 响应格式错误\n\n原因：API 返回的不是有效的 JSON 格式\n\n可能原因：\n1. Base URL 不正确\n2. API 服务异常\n3. 返回了 HTML 错误页\n\n请求 URL：{url}\n解析错误：{e}"

    except Exception as e:
        logger.error(f"未知错误: {repr(e)}", exc_info=True)
        return f"[AI 分析] 未知错误\n\n错误信息：{repr(e)}\n\n请检查：\n1. 网络连接是否正常\n2. API 配置是否正确\n3. 查看详细日志: logs/ai_analyzer.log\n\n请求信息：\n- URL: {url}\n- 模型: {config.model}"


def analyze_report(config: AIConfig, ctx: ReportContext) -> str:
    """入口函数：根据报表上下文调用 AI 分析。

    Args:
        config: AI 配置（API Key、模型等）
        ctx: 报表上下文数据

    Returns:
        AI 生成的分析报告文本
    """
    if not config.enabled:
        return ""

    messages = build_analysis_prompt(ctx)
    return call_ai_api(config, messages)
