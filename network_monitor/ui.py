from __future__ import annotations

from collections import deque
import ctypes
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from queue import Empty, Queue
import socket
from threading import Lock, Thread
import time
import tkinter as tk
from tkinter import messagebox, ttk

from .ai_analyzer import AIConfig, ReportContext, analyze_report
from .agent_control import (
    AgentRequestGuard,
    AgentSessionContext,
    CandidateSelectionController,
    ProcessCandidate,
    ProcessSnapshot,
    TargetCandidate,
    filter_deferred_agent_commands,
    filter_current_session_update_commands,
    parse_monitoring_options_patch,
    rank_monitoring_interpretations,
)
from .ai_orchestrator import OpenAICompatibleToolAgent, should_schedule_auto_diagnosis
from .capture import CaptureHealth, RateCounter, SampleSnapshot, WinDivertCaptureEngine
from .charts import RealtimeChart
from .flow_health import (
    ApplicationHealth,
    EndpointKey,
    EndpointRanker,
    EndpointTelemetry,
    chart_latency_value,
    evaluate_application_health,
)
from .mcp_tools import build_monitoring_registry
from .probe import (
    DEFAULT_NODES,
    NodeDefinition,
    NodeProbeManager,
    NodeStatus,
    ProbeDiagnostics,
    TargetPingMonitor,
    lookup_ip_location,
    ping_once,
    pick_preferred_ip,
    resolve_host_ips,
)
from .system_info import format_rate_mbps, get_default_gateway, list_lan_devices, list_processes, quality_text


@dataclass
class CurrentMetrics:
    """当前目标的一帧指标，用于 UI 渲染与会话记录。"""

    target_text: str
    up_bps: float
    down_bps: float
    latency_ms: float | None
    loss_pct: float
    ip: str
    location: str
    probe_target: str
    application_status: str = "UNKNOWN"
    application_stall_ms: int = 0
    application_confidence: str = "low"
    application_reason: str = ""


class NetworkMonitorApp(tk.Tk):
    """网络监听工具主窗口。"""

    def __init__(self) -> None:
        super().__init__()
        self.title("网络监听工具")
        self.geometry("1520x920")
        self.minsize(1320, 820)

        self._setup_style()

        # 核心后台服务：抓包采集、目标 ping、节点批量探测
        self.capture = WinDivertCaptureEngine()
        self.target_probe = TargetPingMonitor(interval_sec=1.0)
        self.node_probe = NodeProbeManager(DEFAULT_NODES, interval_sec=6.0, workers=6)

        # 监听目标模式：process / custom / node
        self.mode_var = tk.StringVar(value="process")
        self._active_source = "process"

        # 查询与输入状态
        self.search_var = tk.StringVar(value="")
        self.custom_target_var = tk.StringVar(value="")
        # 已应用的自定义目标（点击“应用”后才生效）
        self.applied_custom_target = ""

        # 定时监听参数
        self.enable_timer_var = tk.BooleanVar(value=False)
        self.duration_value_var = tk.StringVar(value="30")
        self.duration_unit_var = tk.StringVar(value="分钟")
        # 延迟去抖开关（仅影响折线图，不影响右侧实时数值）
        self.dejitter_var = tk.BooleanVar(value=True)
        # 主服务器优先监听开关（进程模式）
        self.primary_server_first_var = tk.BooleanVar(value=False)

        # 防黑屏/防休眠开关（开启后保持系统与显示器唤醒）
        self.prevent_sleep_var = tk.BooleanVar(value=False)

        # 专注模式开关（降低内存占用，只监控选定目标）
        self.focused_mode_enabled_var = tk.BooleanVar(value=True)

        # AI 分析配置
        self.ai_config = AIConfig()
        self._load_ai_config()

        # 会话状态：idle / running / paused
        self.monitor_state = "idle"
        self.monitor_status_var = tk.StringVar(value="状态：未开始")
        self.timer_var = tk.StringVar(value="剩余：--:--")
        self.focused_mode_var = tk.StringVar(value="")  # 专注模式状态显示

        # 进程与节点选择状态
        self.processes: list[tuple[int, str]] = []
        self.process_by_pid: dict[int, str] = {}
        self.selected_pid: int | None = None
        self.selected_node_name: str | None = None
        self.lan_devices: list[tuple[str, str, str]] = []
        self.selected_lan_ip: str = ""
        self.selected_lan_mac: str = ""
        self.selected_lan_type: str = ""
        self._lan_discovery_attempted = False
        self._lan_discovery_in_progress = False
        self._lan_discovery_result_queue: Queue[list[tuple[str, str, str]]] = Queue()
        self._process_manual_remote: dict[int, str] = {}
        self._updating_process_tree = False
        self._updating_lan_tree = False

        # 自定义域名解析缓存
        self._resolved_ips: set[str] = set()
        self._last_resolve_target = ""
        self._last_resolve_at = 0.0

        # IP 地理位置缓存，避免重复查接口
        self._ip_location_cache: dict[str, str] = {}
        self._pending_location_queries: set[str] = set()
        self._location_lock = Lock()

        # 进程远端列表延迟缓存（异步探测，避免阻塞 UI）
        self._remote_latency_cache: dict[str, tuple[float | None, float]] = {}
        self._pending_remote_latency_queries: set[str] = set()
        self._remote_latency_lock = Lock()

        # 采样与刷新状态
        self._last_snapshot = SampleSnapshot(dt=1.0, pid_rates={}, remote_rates={}, pid_remote_rates={})
        self._last_process_refresh = 0.0
        self._last_lan_refresh = 0.0
        self._last_node_snapshot: dict[str, NodeStatus] = {}
        self._last_process_render_at = 0.0
        self._last_node_render_at = 0.0
        self._last_process_remote_render_at = 0.0
        self._process_render_interval_sec = 3.0
        self._node_render_interval_sec = 3.0
        self._process_remote_render_interval_sec = 2.0
        self._remote_location_prefetch_limit = 2
        self._remote_latency_prefetch_limit = 1

        # 当前展示指标缓存（暂停时保持不变）
        self._last_metrics = CurrentMetrics(
            target_text="未选择",
            up_bps=0.0,
            down_bps=0.0,
            latency_ms=None,
            loss_pct=0.0,
            ip="",
            location="未知",
            probe_target="",
        )

        # 内部 MCP/AI：后台线程只读取快照，控制操作回到 Tk 主线程执行。
        self._mcp_snapshot_lock = Lock()
        self._mcp_snapshot: dict[str, object] = {}
        self._mcp_command_queue: Queue[tuple[str, dict[str, object]]] = Queue()
        self._mcp_registry = build_monitoring_registry(
            snapshot_provider=self._read_mcp_snapshot,
            command_submitter=self._queue_mcp_command,
            endpoint_probe=self._probe_mcp_endpoint,
            process_candidate_finder=self._find_agent_process_candidates,
            builtin_node_finder=self._find_agent_builtin_nodes,
            hostname_resolver=self._resolve_agent_hostname,
            gateway_provider=self._get_agent_default_gateway,
            lan_candidate_finder=self._find_agent_lan_candidates,
            interpretation_finder=self._find_agent_monitoring_interpretations,
            request_id_provider=lambda: self._active_agent_request_id,
        )
        self._ai_diagnosis_running = False
        self._ai_result_queue: Queue[tuple[str, str, bool]] = Queue()
        self._agent_chat_result_queue: Queue[tuple[str, dict[str, object]]] = Queue()
        self._last_ai_diagnosis_at = 0.0
        self._last_ai_application_status = ""
        self._last_ai_diagnosis_text = ""
        self._agent_candidate_controller = CandidateSelectionController(timeout_sec=10.0)
        self._agent_request_guard = AgentRequestGuard(timeout_sec=10.0)
        self._agent_session = AgentSessionContext()
        self._session_ai_report_enabled = False
        self._active_agent_request_id: int | None = None
        self._agent_target_candidates: list[TargetCandidate] = []
        self._deferred_agent_commands: list[tuple[str, dict[str, object]]] = []
        self._agent_request_in_progress = False
        self._agent_confirmation_required = False
        self._agent_candidate_requested = False
        self._agent_window: tk.Toplevel | None = None
        self._agent_transcript: tk.Text | None = None
        self._agent_input: ttk.Entry | None = None
        self._agent_candidate_frame: ttk.Frame | None = None
        self._agent_countdown_var = tk.StringVar(value="")

        # 会话统计数据
        self._session_records: deque[dict[str, str | float | int | None]] = deque(maxlen=1800)
        self._session_total_seconds = 0
        self._session_active_seconds = 0
        self._session_sample_count = 0
        self._session_sum_up_mbps = 0.0
        self._session_sum_down_mbps = 0.0
        self._session_sum_loss_pct = 0.0
        self._session_sum_latency_ms = 0.0
        self._session_latency_count = 0
        self._session_peak_up_mbps = 0.0
        self._session_peak_down_mbps = 0.0
        self._session_sum_level = 0
        self._session_level_counts = {idx: 0 for idx in range(1, 6)}

        # 当前图表对应的监听对象键，用于避免同一对象重复触发清空
        self._current_target_key = ""
        self._target_switched_at = time.time()

        # 防黑屏执行状态
        self._prevent_sleep_applied = False

        # 专注模式（锁定IP监听时启用，降低内存占用）
        self._focused_mode = False
        self._focused_target_pid: int | None = None
        self._focused_target_ip: str = ""
        self._original_process_interval: float = 12.0  # 保存原始刷新间隔

        # 网络波动统计（按本次监听会话）
        self._high_latency_threshold_ms = 120.0
        self._high_latency_frames = 0
        self._total_frames = 0
        self._high_latency_active_since: float | None = None
        self._high_latency_last_start = "-"
        self._high_latency_last_duration_sec = 0

        self._disconnect_active_since: float | None = None
        self._disconnect_last_start = "-"
        self._disconnect_last_duration_sec = 0

        self._loss_active_since: float | None = None
        self._loss_last_start = "-"
        self._loss_last_duration_sec = 0
        self._loss_peak_pct = 0.0

        # 不可用诊断与重连统计
        self._unavailable_cause = "-"
        self._network_unavailable_since: float | None = None
        self._reconnect_count = 0
        self._reconnect_last_start = "-"
        self._reconnect_last_duration_sec = 0
        self._reconnect_max_duration_sec = 0
        self._reconnect_max_at = "-"

        # 网络健康状态机（只记录真实网络断连/重连）
        self._health_state = "HEALTHY"
        self._down_fail_count = 0
        self._up_ok_count = 0
        self._down_confirm_seconds = 3

        # 动态异常检测状态
        self._baseline_latency_ms: float | None = None  # 基准延迟（正常值）
        self._baseline_loss_pct: float = 0.0  # 基准丢包率
        self._baseline_samples: int = 0  # 基准计算样本数
        self._anomaly_event_active: dict[str, tuple[bool, float, int]] = {
            "high_latency": (False, 0.0, 0),  # (是否活跃, 开始时间, 持续秒数)
            "high_loss": (False, 0.0, 0),
        }
        self._anomaly_threshold_multiplier: float = 2.0  # 阈值倍数（200%）
        self._anomaly_min_duration_sec: int = 3  # 最少持续3秒才标记
        self._up_confirm_seconds = 2
        self._down_bps_threshold = 10_000.0
        self._up_bps_threshold = 20_000.0

        # 延迟图去抖状态（仅图表）
        self._latency_ema_ms: float | None = None

        # 进程主服务器粘性状态：用于减少"最活跃远端"频繁跳变
        self._primary_remote_state: dict[int, dict[str, object]] = {}
        self._endpoint_ranker = EndpointRanker()
        self._selected_endpoint_by_pid: dict[int, EndpointKey] = {}

        self._build_layout()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        # 添加菜单栏
        self._build_menu()

        self._start_services()
        self._refresh_processes()
        self._refresh_lan_devices(force_discover=True)
        self._tick()

    @staticmethod
    def _setup_style() -> None:
        """设置基础主题与字体。"""
        style = ttk.Style()
        try:
            style.theme_use("vista")
        except tk.TclError:
            pass
        style.configure("Title.TLabel", font=("Segoe UI Semibold", 14))
        style.configure("Sub.TLabel", font=("Segoe UI", 10))
        style.configure("MetricValue.TLabel", font=("Segoe UI Semibold", 16))
        style.configure("State.TLabel", font=("Segoe UI Semibold", 10))

    def _build_menu(self) -> None:
        """构建菜单栏。"""
        menubar = tk.Menu(self)
        self.config(menu=menubar)

        # 设置菜单
        settings_menu = tk.Menu(menubar, tearoff=0)
        menubar.add_cascade(label="设置", menu=settings_menu)
        settings_menu.add_command(label="AI 分析配置...", command=self._open_ai_settings)
        settings_menu.add_command(label="AI 网络诊断", command=self._start_ai_network_diagnosis)
        settings_menu.add_command(label="Agent 悬浮控制台", command=self._open_agent_console)

    def _load_ai_config(self) -> None:
        """从本地文件加载 AI 配置。"""
        config_path = Path("ai_config.json")
        if not config_path.exists():
            return

        try:
            import json
            with config_path.open("r", encoding="utf-8") as f:
                data = json.load(f)

            self.ai_config = AIConfig(
                api_key=data.get("api_key", ""),
                base_url=data.get("base_url", "https://api.openai.com/v1"),
                model=data.get("model", "gpt-4o-mini"),
                enabled=data.get("enabled", False),
                auto_manage=data.get("auto_manage", False),
                timeout=data.get("timeout", 30.0),
                temperature=data.get("temperature", 0.3),
            )
        except Exception:
            # 配置加载失败时使用默认值
            self.ai_config = AIConfig()

    def _save_ai_config(self) -> None:
        """保存 AI 配置到本地文件。"""
        config_path = Path("ai_config.json")
        try:
            import json
            with config_path.open("w", encoding="utf-8") as f:
                json.dump(
                    {
                        "api_key": self.ai_config.api_key,
                        "base_url": self.ai_config.base_url,
                        "model": self.ai_config.model,
                        "enabled": self.ai_config.enabled,
                        "auto_manage": self.ai_config.auto_manage,
                        "timeout": self.ai_config.timeout,
                        "temperature": self.ai_config.temperature,
                    },
                    f,
                    ensure_ascii=False,
                    indent=2,
                )
        except Exception as e:
            messagebox.showerror("保存失败", f"AI 配置保存失败：{e}")

    def _open_ai_settings(self) -> None:
        """打开 AI 设置对话框。"""
        dialog = tk.Toplevel(self)
        dialog.title("AI 分析配置")
        dialog.geometry("600x520")
        dialog.resizable(False, False)
        dialog.transient(self)
        dialog.grab_set()

        # 居中显示
        dialog.update_idletasks()
        x = (dialog.winfo_screenwidth() // 2) - 300
        y = (dialog.winfo_screenheight() // 2) - 260
        dialog.geometry(f"600x520+{x}+{y}")

        main_frame = ttk.Frame(dialog, padding=20)
        main_frame.pack(fill="both", expand=True)

        # API Key
        ttk.Label(main_frame, text="API Key：").grid(row=0, column=0, sticky="w", pady=(0, 8))
        api_key_var = tk.StringVar(value=self.ai_config.api_key)
        api_key_entry = ttk.Entry(main_frame, textvariable=api_key_var, width=50, show="*")
        api_key_entry.grid(row=0, column=1, sticky="ew", pady=(0, 8), padx=(10, 0))

        # Base URL
        ttk.Label(main_frame, text="Base URL：").grid(row=1, column=0, sticky="w", pady=(0, 8))
        base_url_var = tk.StringVar(value=self.ai_config.base_url)
        base_url_entry = ttk.Entry(main_frame, textvariable=base_url_var, width=50)
        base_url_entry.grid(row=1, column=1, sticky="ew", pady=(0, 8), padx=(10, 0))

        # Model
        ttk.Label(main_frame, text="模型名称：").grid(row=2, column=0, sticky="w", pady=(0, 8))
        model_var = tk.StringVar(value=self.ai_config.model)
        model_entry = ttk.Entry(main_frame, textvariable=model_var, width=50)
        model_entry.grid(row=2, column=1, sticky="ew", pady=(0, 8), padx=(10, 0))

        # 启用开关
        enabled_var = tk.BooleanVar(value=self.ai_config.enabled)
        ttk.Checkbutton(
            main_frame,
            text="启用 AI 分析（生成报表时自动调用 AI）",
            variable=enabled_var,
        ).grid(row=3, column=0, columnspan=2, sticky="w", pady=(0, 8))

        auto_manage_var = tk.BooleanVar(value=self.ai_config.auto_manage)
        ttk.Checkbutton(
            main_frame,
            text="AI 自动托管（监听中按状态变化和间隔重新评估端点）",
            variable=auto_manage_var,
        ).grid(row=4, column=0, columnspan=2, sticky="w", pady=(0, 8))

        # Timeout
        ttk.Label(main_frame, text="超时时间（秒）：").grid(row=5, column=0, sticky="w", pady=(0, 8))
        timeout_var = tk.StringVar(value=str(self.ai_config.timeout))
        timeout_spinbox = ttk.Spinbox(main_frame, from_=5, to=120, textvariable=timeout_var, width=10)
        timeout_spinbox.grid(row=5, column=1, sticky="w", pady=(0, 8), padx=(10, 0))

        # Temperature
        ttk.Label(main_frame, text="Temperature（创造性）：").grid(row=6, column=0, sticky="w", pady=(0, 8))
        temp_var = tk.StringVar(value=str(self.ai_config.temperature))
        temp_scale = ttk.Scale(main_frame, from_=0.0, to=1.0, variable=tk.DoubleVar(value=self.ai_config.temperature))
        temp_scale.grid(row=6, column=1, sticky="ew", pady=(0, 8), padx=(10, 0))
        temp_value_label = ttk.Label(main_frame, text=f"{self.ai_config.temperature:.2f}")
        temp_value_label.grid(row=6, column=2, sticky="w", padx=(5, 0))

        def update_temp_label(*args):
            val = temp_scale.get()
            temp_value_label.config(text=f"{val:.2f}")

        temp_scale.bind("<B1-Motion>", update_temp_label)

        # 预设模型按钮
        ttk.Label(main_frame, text="快速选择：").grid(row=8, column=0, sticky="w", pady=(0, 8))
        preset_frame = ttk.Frame(main_frame)
        preset_frame.grid(row=8, column=1, sticky="w", padx=(10, 0))

        def set_preset(model_name: str, url: str):
            model_var.set(model_name)
            base_url_var.set(url)

        ttk.Button(preset_frame, text="OpenAI", command=lambda: set_preset("gpt-4o-mini", "https://api.openai.com/v1")).pack(side="left", padx=(0, 5))
        ttk.Button(preset_frame, text="通义千问", command=lambda: set_preset("qwen-plus", "https://dashscope.aliyuncs.com/compatible-mode/v1")).pack(side="left", padx=(0, 5))
        ttk.Button(preset_frame, text="DeepSeek", command=lambda: set_preset("deepseek-chat", "https://api.deepseek.com/v1")).pack(side="left", padx=(0, 5))
        ttk.Button(preset_frame, text="Ollama", command=lambda: set_preset("llama3", "http://localhost:11434/v1")).pack(side="left")

        # 说明文本
        info_text = (
            "说明：\n"
            "• API Key 请从模型服务商处获取\n"
            "• Base URL 需符合 OpenAI API 格式\n"
            "• 使用本地部署模型时请确保服务已启动\n"
            "• max_tokens 已自动设为 2000（适用于大部分模型）"
        )
        ttk.Label(main_frame, text=info_text, foreground="gray").grid(
            row=7, column=0, columnspan=3, sticky="w", pady=(15, 0)
        )

        # 按钮
        button_frame = ttk.Frame(main_frame)
        button_frame.grid(row=9, column=0, columnspan=3, pady=(20, 0))

        def on_save():
            self.ai_config.api_key = api_key_var.get().strip()
            self.ai_config.base_url = base_url_var.get().strip() or "https://api.openai.com/v1"
            self.ai_config.model = model_var.get().strip() or "gpt-4o-mini"
            self.ai_config.enabled = enabled_var.get()
            self.ai_config.auto_manage = auto_manage_var.get()
            try:
                self.ai_config.timeout = float(timeout_var.get())
                self.ai_config.temperature = float(temp_scale.get())
            except ValueError:
                messagebox.showerror("输入错误", "请检查数值格式是否正确")
                return

            self._save_ai_config()
            messagebox.showinfo("保存成功", "AI 配置已保存")
            dialog.destroy()

        def on_cancel():
            dialog.destroy()

        ttk.Button(button_frame, text="保存", command=on_save).pack(side="left", padx=(0, 10))
        ttk.Button(button_frame, text="取消", command=on_cancel).pack(side="left")
        ttk.Button(button_frame, text="测试连接", command=lambda: self._test_ai_connection(
            api_key_var.get().strip(),
            base_url_var.get().strip(),
            model_var.get().strip()
        )).pack(side="left", padx=(10, 0))

        main_frame.columnconfigure(1, weight=1)

    def _test_ai_connection(self, api_key: str, base_url: str, model: str) -> None:
        """测试 AI API 连接。"""
        if not api_key:
            messagebox.showwarning("提示", "请先填写 API Key")
            return

        if not base_url:
            base_url = "https://api.openai.com/v1"

        if not model:
            model = "gpt-4o-mini"

        # 显示测试中状态
        test_btn = None  # 简化处理，直接调用

        try:
            from .ai_analyzer import call_ai_api, AIConfig
            test_config = AIConfig(
                api_key=api_key,
                base_url=base_url,
                model=model,
                timeout=10.0,
                max_tokens=50,
            )
            messages = [
                {"role": "user", "content": "请回复OK，这是一个连接测试"}
            ]
            result = call_ai_api(test_config, messages)

            if result.startswith("[AI 分析]"):
                messagebox.showerror("连接失败", result)
            else:
                messagebox.showinfo("连接成功", f"API 连接正常！\n模型响应：{result[:100]}")
        except Exception as e:
            messagebox.showerror("连接失败", f"测试失败：{e}")

    def _build_layout(self) -> None:
        """构建主界面布局。"""
        root = ttk.Frame(self, padding=10)
        root.pack(fill="both", expand=True)

        top = ttk.Frame(root)
        top.pack(fill="x")
        ttk.Label(top, text="实时网络监听", style="Title.TLabel").pack(side="left")
        ttk.Label(top, text="数据源：WinDivert Flow + Packet 关联", style="Sub.TLabel").pack(side="right")

        self._build_control_panel(root)

        content = ttk.Panedwindow(root, orient="horizontal")
        content.pack(fill="both", expand=True, pady=(8, 0))

        left = ttk.Frame(content, padding=(0, 0, 8, 0))
        right = ttk.Frame(content)
        content.add(left, weight=2)
        content.add(right, weight=3)

        self._build_process_panel(left)
        self._build_node_panel(left)
        self._build_metrics_panel(right)
        self._build_charts(right)

    def _build_control_panel(self, parent: ttk.Frame) -> None:
        """构建目标选择、监听控制、定时配置区域。"""
        frame = ttk.LabelFrame(parent, text="监听控制", padding=8)
        frame.pack(fill="x", pady=(8, 0))

        # 第一行：监听目标模式
        ttk.Radiobutton(
            frame,
            text="按进程",
            value="process",
            variable=self.mode_var,
            command=self._switch_to_process,
        ).grid(row=0, column=0, sticky="w")
        ttk.Radiobutton(
            frame,
            text="按域名/IP",
            value="custom",
            variable=self.mode_var,
            command=self._switch_to_custom,
        ).grid(row=0, column=1, sticky="w", padx=(12, 0))
        ttk.Radiobutton(
            frame,
            text="按局域网设备",
            value="lan",
            variable=self.mode_var,
            command=self._switch_to_lan,
        ).grid(row=0, column=2, sticky="w", padx=(12, 0))

        ttk.Label(frame, text="自定义目标：").grid(row=0, column=3, sticky="e", padx=(16, 4))
        self.custom_entry = ttk.Entry(frame, textvariable=self.custom_target_var, width=34)
        self.custom_entry.grid(row=0, column=4, sticky="ew")
        ttk.Button(frame, text="应用", command=self._apply_custom_target).grid(row=0, column=5, padx=(6, 0))

        self.prevent_sleep_check = ttk.Checkbutton(
            frame,
            text="防黑屏/休眠",
            variable=self.prevent_sleep_var,
            command=self._on_prevent_sleep_toggle,
        )
        self.prevent_sleep_check.grid(row=0, column=6, sticky="w", padx=(14, 0))

        self.dejitter_check = ttk.Checkbutton(
            frame,
            text="延迟去抖(图表)",
            variable=self.dejitter_var,
        )
        self.dejitter_check.grid(row=0, column=7, sticky="w", padx=(10, 0))

        self.primary_server_check = ttk.Checkbutton(
            frame,
            text="监听主服务器优先",
            variable=self.primary_server_first_var,
            command=self._on_primary_server_toggle,
        )
        self.primary_server_check.grid(row=0, column=8, sticky="w", padx=(10, 0))

        self.focused_mode_check = ttk.Checkbutton(
            frame,
            text="专注模式(省内存)",
            variable=self.focused_mode_enabled_var,
            command=self._on_focused_mode_toggle,
        )
        self.focused_mode_check.grid(row=0, column=9, sticky="w", padx=(10, 0))

        # 第二行：开始/暂停/结束 + 定时监听
        self.start_button = ttk.Button(frame, text="开始监听", command=self._start_monitoring)
        self.pause_button = ttk.Button(frame, text="暂停监听", command=self._toggle_pause_monitoring, state="disabled")
        self.stop_button = ttk.Button(frame, text="结束监听", command=self._stop_monitoring, state="disabled")
        self.start_button.grid(row=1, column=0, sticky="w", pady=(8, 0))
        self.pause_button.grid(row=1, column=1, sticky="w", padx=(12, 0), pady=(8, 0))
        self.stop_button.grid(row=1, column=2, sticky="w", padx=(12, 0), pady=(8, 0))

        self.enable_timer_check = ttk.Checkbutton(
            frame,
            text="启用定时",
            variable=self.enable_timer_var,
            command=self._on_timer_toggle,
        )
        self.enable_timer_check.grid(row=1, column=3, sticky="e", padx=(16, 4), pady=(8, 0))

        ttk.Label(frame, text="时长：").grid(row=1, column=4, sticky="e", padx=(8, 4), pady=(8, 0))
        self.duration_entry = ttk.Spinbox(frame, from_=1, to=9999, textvariable=self.duration_value_var, width=8)
        self.duration_entry.grid(row=1, column=5, sticky="w", pady=(8, 0))
        self.duration_unit = ttk.Combobox(
            frame,
            values=["分钟", "小时"],
            textvariable=self.duration_unit_var,
            width=8,
            state="readonly",
        )
        self.duration_unit.grid(row=1, column=6, sticky="w", padx=(6, 0), pady=(8, 0))

        ttk.Label(frame, textvariable=self.monitor_status_var, style="State.TLabel").grid(
            row=1, column=7, sticky="e", padx=(20, 0), pady=(8, 0)
        )
        ttk.Label(frame, textvariable=self.timer_var, style="State.TLabel").grid(
            row=1, column=8, sticky="e", padx=(12, 0), pady=(8, 0)
        )
        
        # 专注模式状态显示
        self.focused_mode_label = ttk.Label(
            frame, 
            textvariable=self.focused_mode_var,
            font=("Segoe UI", 9, "bold"),
            foreground="#27ae60"  # 绿色突出显示
        )
        self.focused_mode_label.grid(row=1, column=9, sticky="e", padx=(8, 0), pady=(8, 0))

        frame.columnconfigure(4, weight=1)
        frame.columnconfigure(7, weight=1)
        frame.columnconfigure(8, weight=1)

        # 默认不启用定时，由用户手动结束
        self._on_timer_toggle()

    def _on_timer_toggle(self) -> None:
        """处理“启用定时”开关。"""
        if self.enable_timer_var.get():
            self.duration_entry.configure(state="normal")
            self.duration_unit.configure(state="readonly")
            if self.monitor_state == "idle":
                self.timer_var.set("剩余：待开始")
        else:
            self.duration_entry.configure(state="disabled")
            self.duration_unit.configure(state="disabled")
            if self.monitor_state == "idle":
                self.timer_var.set("剩余：手动结束")

    def _on_primary_server_toggle(self) -> None:
        """切换主服务器优先监听模式时，重置粘性状态。"""
        self._primary_remote_state.clear()
        self._render_process_remote_rows()

    def _on_focused_mode_toggle(self) -> None:
        """处理专注模式开关切换。"""
        enabled = self.focused_mode_enabled_var.get()
        if enabled:
            print("[专注模式] 已启用 - 开始监听时将进入低内存模式")
        else:
            print("[专注模式] 已禁用 - 将保持完整监控功能")

    def _on_prevent_sleep_toggle(self) -> None:
        """处理防黑屏开关。"""
        self._apply_prevent_sleep_state(self.prevent_sleep_var.get())

    def _apply_prevent_sleep_state(self, enable: bool) -> None:
        """调用系统 API 设置/取消防休眠策略。"""
        try:
            if enable:
                # 持续要求系统和显示器保持唤醒
                ctypes.windll.kernel32.SetThreadExecutionState(0x80000000 | 0x00000001 | 0x00000002)
                self._prevent_sleep_applied = True
            else:
                # 恢复系统默认电源策略
                ctypes.windll.kernel32.SetThreadExecutionState(0x80000000)
                self._prevent_sleep_applied = False
        except Exception:
            # 不因系统 API 异常影响主流程
            self._prevent_sleep_applied = False

    def _build_process_panel(self, parent: ttk.Frame) -> None:
        """构建进程列表 + 局域网设备列表（并排）。"""
        frame = ttk.LabelFrame(parent, text="进程与局域网设备", padding=8)
        frame.pack(fill="both", expand=True)

        row = ttk.Frame(frame)
        row.pack(fill="x", pady=(0, 6))
        ttk.Label(row, text="搜索：").pack(side="left")
        search_entry = ttk.Entry(row, textvariable=self.search_var)
        search_entry.pack(side="left", fill="x", expand=True, padx=(6, 6))
        search_entry.bind("<KeyRelease>", lambda _event: self._render_process_rows())
        ttk.Button(row, text="刷新", command=self._refresh_processes).pack(side="left")
        ttk.Button(row, text="刷新局域网", command=lambda: self._refresh_lan_devices(force_discover=True)).pack(
            side="left", padx=(6, 0)
        )

        split = ttk.Panedwindow(frame, orient="horizontal")
        split.pack(fill="both", expand=True)

        process_wrap = ttk.Frame(split)
        lan_wrap = ttk.Frame(split)
        split.add(process_wrap, weight=3)
        split.add(lan_wrap, weight=2)

        columns = ("pid", "name", "up", "down", "remote")
        self.process_tree = ttk.Treeview(process_wrap, columns=columns, show="headings", height=16)
        self.process_tree.heading("pid", text="PID")
        self.process_tree.heading("name", text="进程名")
        self.process_tree.heading("up", text="上行")
        self.process_tree.heading("down", text="下行")
        self.process_tree.heading("remote", text="活跃远端")
        self.process_tree.column("pid", width=72, anchor="e")
        self.process_tree.column("name", width=215, anchor="w")
        self.process_tree.column("up", width=100, anchor="e")
        self.process_tree.column("down", width=100, anchor="e")
        self.process_tree.column("remote", width=170, anchor="w")
        self.process_tree.pack(fill="both", expand=True)
        self.process_tree.bind("<<TreeviewSelect>>", self._on_process_selected)
        self.process_tree.bind("<Button-1>", self._on_process_click, add=True)

        self.process_remote_hint_var = tk.StringVar(value="该进程远端 IP（点击可手动锁定为当前生效）")
        ttk.Label(process_wrap, textvariable=self.process_remote_hint_var, style="Sub.TLabel").pack(
            anchor="w", pady=(6, 2)
        )
        remote_cols = ("ip", "location", "latency", "tag")
        self.process_remote_tree = ttk.Treeview(process_wrap, columns=remote_cols, show="headings", height=7)
        self.process_remote_tree.heading("ip", text="远端 IP")
        self.process_remote_tree.heading("location", text="归属地")
        self.process_remote_tree.heading("latency", text="实时延迟")
        self.process_remote_tree.heading("tag", text="标签")
        self.process_remote_tree.column("ip", width=150, anchor="w")
        self.process_remote_tree.column("location", width=190, anchor="w")
        self.process_remote_tree.column("latency", width=95, anchor="e")
        self.process_remote_tree.column("tag", width=130, anchor="w")
        self.process_remote_tree.pack(fill="x")
        self.process_remote_tree.bind("<Button-1>", self._on_process_remote_click, add=True)

        ttk.Label(lan_wrap, text="局域网设备（可作为监听目标）", style="Sub.TLabel").pack(anchor="w", pady=(0, 4))
        lan_columns = ("ip", "mac", "type")
        self.lan_tree = ttk.Treeview(lan_wrap, columns=lan_columns, show="headings", height=16)
        self.lan_tree.heading("ip", text="IP")
        self.lan_tree.heading("mac", text="MAC")
        self.lan_tree.heading("type", text="设备类型")
        self.lan_tree.column("ip", width=120, anchor="w")
        self.lan_tree.column("mac", width=150, anchor="w")
        self.lan_tree.column("type", width=65, anchor="center")
        self.lan_tree.pack(fill="both", expand=True)
        self.lan_tree.bind("<<TreeviewSelect>>", self._on_lan_selected)
        self.lan_tree.bind("<Button-1>", self._on_lan_click, add=True)

    def _refresh_lan_devices(self, force_discover: bool = False) -> None:
        """刷新局域网设备列表。"""
        discover = force_discover or (not self._lan_discovery_attempted and not self.lan_devices)
        if self._lan_discovery_in_progress:
            return
        self._lan_discovery_in_progress = True

        def worker() -> None:
            devices = list_lan_devices(force_discover=discover)
            self._lan_discovery_result_queue.put(devices)

        Thread(target=worker, name="lan-discovery", daemon=True).start()

    def _process_lan_discovery_results(self) -> None:
        """在 UI 线程应用后台主动扫描结果。"""
        try:
            devices = self._lan_discovery_result_queue.get_nowait()
        except Empty:
            return
        self._apply_lan_discovery_result(devices)

    def _apply_lan_discovery_result(self, devices: list[tuple[str, str, str]]) -> None:
        """写入一次主动发现结果并刷新设备表格。"""
        self.lan_devices = devices
        self._lan_discovery_in_progress = False
        self._lan_discovery_attempted = True
        self._last_lan_refresh = time.time()
        self._render_lan_rows()

    def _render_lan_rows(self) -> None:
        """渲染局域网设备表格。"""
        selected_before = self.selected_lan_ip
        self._updating_lan_tree = True
        try:
            for item in self.lan_tree.get_children():
                self.lan_tree.delete(item)

            for ip, mac, entry_type in self.lan_devices:
                row_id = ip.replace(".", "_")
                self.lan_tree.insert("", "end", iid=row_id, values=(ip, mac, entry_type))

            if selected_before:
                row_id = selected_before.replace(".", "_")
                if row_id in self.lan_tree.get_children():
                    self.lan_tree.selection_set(row_id)
        finally:
            self._updating_lan_tree = False

    def _build_node_panel(self, parent: ttk.Frame) -> None:
        """构建节点探测表格。"""
        frame = ttk.LabelFrame(parent, text="常用节点（可点击作为当前监听目标）", padding=8)
        frame.pack(fill="both", expand=False, pady=(8, 0))

        columns = ("category", "name", "host", "ip", "location", "latency", "loss", "down", "up", "status")
        self.node_tree = ttk.Treeview(frame, columns=columns, show="headings", height=10)
        self.node_tree.heading("category", text="分类")
        self.node_tree.heading("name", text="节点名")
        self.node_tree.heading("host", text="域名")
        self.node_tree.heading("ip", text="IP")
        self.node_tree.heading("location", text="归属地")
        self.node_tree.heading("latency", text="延迟")
        self.node_tree.heading("loss", text="丢包")
        self.node_tree.heading("down", text="下行")
        self.node_tree.heading("up", text="上行")
        self.node_tree.heading("status", text="状态")

        self.node_tree.column("category", width=90, anchor="w")
        self.node_tree.column("name", width=90, anchor="w")
        self.node_tree.column("host", width=150, anchor="w")
        self.node_tree.column("ip", width=120, anchor="w")
        self.node_tree.column("location", width=160, anchor="w")
        self.node_tree.column("latency", width=70, anchor="e")
        self.node_tree.column("loss", width=65, anchor="e")
        self.node_tree.column("down", width=75, anchor="e")
        self.node_tree.column("up", width=75, anchor="e")
        self.node_tree.column("status", width=65, anchor="center")

        self.node_tree.pack(fill="x")
        self.node_tree.bind("<<TreeviewSelect>>", self._on_node_selected)

        for node in DEFAULT_NODES:
            self.node_tree.insert(
                "",
                "end",
                iid=node.name,
                values=(node.category, node.name, node.host, "-", "-", "-", "-", "-", "-", "等待中"),
            )

    def _build_metrics_panel(self, parent: ttk.Frame) -> None:
        """构建当前指标区域。"""
        frame = ttk.LabelFrame(parent, text="当前指标", padding=10)
        frame.pack(fill="x")

        self.target_label = ttk.Label(frame, text="目标：未选择", style="Sub.TLabel")
        self.target_label.grid(row=0, column=0, columnspan=4, sticky="w", pady=(0, 8))

        self.ip_label = ttk.Label(frame, text="当前 IP：-", style="Sub.TLabel")
        self.location_label = ttk.Label(frame, text="IP 归属地：-", style="Sub.TLabel")
        self.ip_label.grid(row=1, column=0, columnspan=2, sticky="w")
        self.location_label.grid(row=1, column=2, columnspan=2, sticky="w")

        ttk.Label(frame, text="上行", style="Sub.TLabel").grid(row=2, column=0, sticky="w", pady=(8, 0))
        ttk.Label(frame, text="下行", style="Sub.TLabel").grid(row=2, column=1, sticky="w", pady=(8, 0))
        ttk.Label(frame, text="延迟", style="Sub.TLabel").grid(row=2, column=2, sticky="w", pady=(8, 0))
        ttk.Label(frame, text="丢包", style="Sub.TLabel").grid(row=2, column=3, sticky="w", pady=(8, 0))

        self.up_value = ttk.Label(frame, text="0.00 Mbps", style="MetricValue.TLabel")
        self.down_value = ttk.Label(frame, text="0.00 Mbps", style="MetricValue.TLabel")
        self.latency_value = ttk.Label(frame, text="-", style="MetricValue.TLabel")
        self.loss_value = ttk.Label(frame, text="-", style="MetricValue.TLabel")
        self.up_value.grid(row=3, column=0, sticky="w")
        self.down_value.grid(row=3, column=1, sticky="w")
        self.latency_value.grid(row=3, column=2, sticky="w")
        self.loss_value.grid(row=3, column=3, sticky="w")

        self.quality_value = ttk.Label(frame, text="质量：-", style="Sub.TLabel")
        self.quality_value.grid(row=4, column=0, columnspan=2, sticky="w", pady=(6, 0))

        self.application_health_value = ttk.Label(frame, text="应用流：-", style="Sub.TLabel")
        self.application_health_value.grid(row=5, column=0, columnspan=3, sticky="w", pady=(6, 0))

        ttk.Label(frame, text="网络强度：", style="Sub.TLabel").grid(row=4, column=2, sticky="e", pady=(6, 0))
        self.strength_canvas = tk.Canvas(frame, width=160, height=28, highlightthickness=0, bg=self.cget("bg"))
        self.strength_canvas.grid(row=4, column=3, sticky="w", pady=(6, 0))
        self.strength_text = ttk.Label(frame, text="1/5（极弱）", style="Sub.TLabel")
        self.strength_text.grid(row=6, column=3, sticky="w")

        for col in range(4):
            frame.columnconfigure(col, weight=1)

    def _build_charts(self, parent: ttk.Frame) -> None:
        """构建三张实时折线图与波动统计区。"""
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True, pady=(8, 0))

        viewport = tk.Canvas(frame, highlightthickness=0, bg=self.cget("bg"))
        scrollbar = ttk.Scrollbar(frame, orient="vertical", command=viewport.yview)
        viewport.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        viewport.pack(side="left", fill="both", expand=True)

        charts_area = ttk.Frame(viewport)
        chart_window = viewport.create_window((0, 0), window=charts_area, anchor="nw")

        def update_scroll_region(_event: tk.Event) -> None:
            viewport.configure(scrollregion=viewport.bbox("all"))

        def resize_chart_area(event: tk.Event) -> None:
            viewport.itemconfigure(chart_window, width=event.width)

        charts_area.bind("<Configure>", update_scroll_region)
        viewport.bind("<Configure>", resize_chart_area)

        self.throughput_chart = RealtimeChart(
            charts_area,
            title="吞吐（上行 / 下行）",
            series=[("上行", "#f39c12"), ("下行", "#2ecc71")],
            max_points=1800,
            unit=" Mbps",
        )
        self.throughput_chart.pack(fill="both", expand=True, pady=(0, 8))

        self.latency_chart = RealtimeChart(
            charts_area,
            title="延迟",
            series=[("延迟", "#3498db")],
            max_points=1800,
            unit=" ms",
        )
        self.latency_chart.pack(fill="both", expand=True, pady=(0, 8))

        self.loss_chart = RealtimeChart(
            charts_area,
            title="丢包",
            series=[("丢包", "#e74c3c")],
            max_points=1800,
            fixed_y_max=100.0,
            unit=" %",
        )
        self.loss_chart.pack(fill="both", expand=True)

        # 折线图下方：网络波动统计
        stat_frame = ttk.LabelFrame(charts_area, text="网络波动统计", padding=8)
        stat_frame.pack(fill="x", pady=(8, 0))

        self.high_latency_var = tk.StringVar(value="高延迟帧率：0.00% | 发生时间：- | 持续时长：0秒")
        self.disconnect_var = tk.StringVar(value="断网时间：- | 持续时长：0秒")
        self.loss_event_var = tk.StringVar(value="丢包率：0.0% | 丢包时间：- | 持续时长：0秒")
        self.unavailable_var = tk.StringVar(value="不可用原因：-")
        self.reconnect_var = tk.StringVar(
            value="重连次数：0 | 最近重连：- | 重连时长：0秒 | 最长重连：0秒（发生时间：-）"
        )

        ttk.Label(stat_frame, textvariable=self.high_latency_var, style="Sub.TLabel").pack(anchor="w")
        ttk.Label(stat_frame, textvariable=self.disconnect_var, style="Sub.TLabel").pack(anchor="w", pady=(2, 0))
        ttk.Label(stat_frame, textvariable=self.loss_event_var, style="Sub.TLabel").pack(anchor="w", pady=(2, 0))
        ttk.Label(stat_frame, textvariable=self.unavailable_var, style="Sub.TLabel").pack(anchor="w", pady=(2, 0))
        ttk.Label(stat_frame, textvariable=self.reconnect_var, style="Sub.TLabel").pack(anchor="w", pady=(2, 0))

    def _read_mcp_snapshot(self) -> dict[str, object]:
        """为后台 AI 返回不可变的监控快照副本。"""
        with self._mcp_snapshot_lock:
            snapshot = dict(self._mcp_snapshot)
            for key in ("metrics", "capture_health", "application_health"):
                value = snapshot.get(key)
                if isinstance(value, dict):
                    snapshot[key] = dict(value)
            for key in ("endpoints", "lan_devices"):
                value = snapshot.get(key)
                if isinstance(value, list):
                    snapshot[key] = [dict(item) if isinstance(item, dict) else item for item in value]
            return snapshot

    def _queue_mcp_command(self, name: str, arguments: dict[str, object]) -> None:
        """从 AI 工具线程投递受控命令，禁止直接调用 Tk 控件。"""
        self._mcp_command_queue.put((name, dict(arguments)))

    @staticmethod
    def _probe_mcp_endpoint(endpoint: str) -> dict[str, object]:
        """供 AI 工具调用的单端点路径探测，不访问 Tkinter 状态。"""
        result = ping_once(endpoint)
        return {
            "endpoint": endpoint,
            "latency_ms": result.latency_ms,
            "loss_pct": result.loss_pct,
            "success": result.success,
        }

    def _find_agent_process_candidates(self, query: str) -> list[dict[str, object]]:
        """从已发布快照构建候选，并请求 UI 显示确认列表。"""
        payload = self._find_agent_process_candidates_without_queue(query)
        self._queue_mcp_command(
            "show_process_candidates",
            {"query": query, "candidates": payload, "agent_request_id": self._active_agent_request_id},
        )
        return payload

    def _find_agent_process_candidates_without_queue(self, query: str) -> list[dict[str, object]]:
        """仅从快照构建进程候选，供含义判断阶段使用。"""
        snapshot = self._read_mcp_snapshot()
        raw_processes = snapshot.get("processes", [])
        process_snapshots: list[ProcessSnapshot] = []
        for item in raw_processes if isinstance(raw_processes, list) else []:
            if not isinstance(item, dict):
                continue
            process_snapshots.append(
                ProcessSnapshot(
                    pid=self._to_int(item.get("pid")),
                    name=str(item.get("name") or ""),
                    total_bps=self._to_float(item.get("total_bps")),
                    active_endpoint_count=self._to_int(item.get("active_endpoint_count")),
                )
            )

        controller = CandidateSelectionController(timeout_sec=10.0)
        candidates = controller.begin(query, process_snapshots, now=time.time())
        payload = [
            {
                "pid": item.pid,
                "name": item.name,
                "total_bps": item.total_bps,
                "active_endpoint_count": item.active_endpoint_count,
                "score": item.score,
            }
            for item in candidates
        ]
        return payload

    def _find_agent_builtin_nodes(self, query: str) -> list[dict[str, object]]:
        candidates = self._find_agent_builtin_nodes_without_queue(query)
        self._queue_agent_target_candidates(
            "节点候选",
            [
                {
                    "kind": "node",
                    "identifier": str(item["name"]),
                    "label": f"{item['name']} ({item['host']})",
                    "score": item["score"],
                    "reason": str(item["category"]),
                }
                for item in candidates
            ],
        )
        return candidates

    @staticmethod
    def _find_agent_builtin_nodes_without_queue(query: str) -> list[dict[str, object]]:
        normalized = query.casefold().replace(" ", "")
        candidates: list[dict[str, object]] = []
        for node in DEFAULT_NODES:
            searchable = f"{node.name}{node.category}{node.host}".casefold().replace(" ", "")
            if normalized and normalized not in searchable:
                continue
            score = 100.0 if normalized in node.name.casefold().replace(" ", "") else 75.0
            candidates.append({"name": node.name, "host": node.host, "category": node.category, "score": score})
        candidates.sort(key=lambda item: float(item["score"]), reverse=True)
        return candidates

    def _find_agent_monitoring_interpretations(self, query: str) -> list[dict[str, object]]:
        nodes = self._find_agent_builtin_nodes_without_queue(query)
        matching_processes = self._find_agent_process_candidates_without_queue(query)
        candidates = rank_monitoring_interpretations(
            query,
            builtin_nodes=nodes,
            process_count=len(matching_processes),
        )
        self._queue_agent_target_candidates(
            "目标含义候选",
            [
                {
                    "kind": item.kind,
                    "identifier": item.identifier,
                    "label": item.label,
                    "score": item.score,
                    "reason": item.reason,
                }
                for item in candidates
            ],
        )
        return [
            {
                "kind": item.kind,
                "identifier": item.identifier,
                "label": item.label,
                "score": item.score,
                "reason": item.reason,
            }
            for item in candidates
        ]

    def _resolve_agent_hostname(self, hostname: str) -> dict[str, object]:
        normalized = hostname.strip().casefold()
        ips = sorted(resolve_host_ips(normalized))
        if ips:
            self._queue_agent_target_candidates(
                "域名候选",
                [{"kind": "custom", "identifier": normalized, "label": normalized, "score": 100.0, "reason": f"DNS 已验证: {ips[0]}"}],
            )
        return {"hostname": normalized, "ips": ips}

    @staticmethod
    def _get_agent_default_gateway() -> dict[str, object]:
        return {"ip": get_default_gateway()}

    def _find_agent_lan_candidates(self, query: str) -> list[dict[str, object]]:
        normalized = query.casefold()
        gateway = get_default_gateway()
        candidates: list[dict[str, object]] = []
        for ip, mac, device_type in self.lan_devices:
            searchable = f"{ip} {device_type}".casefold()
            is_router = ip == gateway or "路由" in device_type or "网关" in device_type
            if normalized and normalized not in searchable and not ("路由" in normalized and is_router):
                continue
            score = 100.0 if ip == gateway else (90.0 if is_router else 40.0)
            candidates.append({"ip": ip, "mac": mac, "type": device_type, "score": score})
        if gateway and not any(item["ip"] == gateway for item in candidates):
            candidates.append({"ip": gateway, "mac": "--", "type": "网关/路由器", "score": 100.0})
        candidates.sort(key=lambda item: float(item["score"]), reverse=True)
        self._queue_agent_target_candidates(
            "局域网候选",
            [
                {
                    "kind": "lan",
                    "identifier": str(item["ip"]),
                    "label": f"{item['ip']} ({item['type']})",
                    "score": item["score"],
                    "reason": "默认网关优先" if item["ip"] == gateway else str(item["type"]),
                }
                for item in candidates
            ],
        )
        return candidates

    def _queue_agent_target_candidates(self, title: str, candidates: list[dict[str, object]]) -> None:
        request_id = self._active_agent_request_id
        if request_id is None:
            return
        self._queue_mcp_command(
            "show_target_candidates",
            {"title": title, "candidates": candidates, "agent_request_id": request_id},
        )

    def _publish_mcp_snapshot(self, metrics: CurrentMetrics) -> None:
        """由 UI 线程发布供 AI 读取的单帧数据。"""
        health = self.capture.health_snapshot()
        endpoints = []
        for key, telemetry in self._last_snapshot.endpoint_telemetry.items():
            endpoints.append(
                {
                    "pid": key.pid,
                    "protocol": key.protocol,
                    "remote_ip": key.remote_ip,
                    "remote_port": key.remote_port,
                    "packet_count": telemetry.packet_count,
                    "up_bytes": telemetry.up_bytes,
                    "down_bytes": telemetry.down_bytes,
                    "last_packet_gap_sec": telemetry.last_packet_gap_sec,
                    "max_packet_gap_sec": telemetry.max_packet_gap_sec,
                    "last_down_seen": telemetry.last_down_seen,
                }
            )

        processes = []
        for pid, name in self.processes:
            rate = self._last_snapshot.pid_rates.get(pid, RateCounter())
            active_endpoint_count = sum(
                1 for key in self._last_snapshot.endpoint_telemetry if key.pid == pid
            )
            processes.append(
                {
                    "pid": pid,
                    "name": name,
                    "total_bps": max(rate.up_bps + rate.down_bps, 0.0),
                    "active_endpoint_count": active_endpoint_count,
                }
            )

        snapshot = {
            "metrics": {
                "target": metrics.target_text,
                "path_rtt_ms": metrics.latency_ms,
                "loss_pct": metrics.loss_pct,
                "application_status": metrics.application_status,
                "application_stall_ms": metrics.application_stall_ms,
                "application_confidence": metrics.application_confidence,
                "application_reason": metrics.application_reason,
            },
            "capture_health": {
                "running": health.running,
                "packet_errors": health.packet_errors,
                "packets_seen": health.packets_seen,
                "packets_mapped": health.packets_mapped,
                "supports_flow": health.supports_flow,
            },
            "application_health": {
                "status": metrics.application_status,
                "stall_ms": metrics.application_stall_ms,
                "confidence": metrics.application_confidence,
                "reason": metrics.application_reason,
            },
            "endpoints": endpoints,
            "processes": processes,
            "lan_devices": [
                {"ip": ip, "mac": mac, "type": device_type}
                for ip, mac, device_type in self.lan_devices
            ],
        }
        with self._mcp_snapshot_lock:
            self._mcp_snapshot = snapshot

    def _process_mcp_commands(self) -> None:
        """在 Tk 主线程执行来自 AI 的白名单命令。"""
        for _ in range(8):
            try:
                name, arguments = self._mcp_command_queue.get_nowait()
            except Empty:
                return

            if name == "show_process_candidates":
                self._agent_request_guard.expect_candidates(self._to_int(arguments.get("agent_request_id")))
                self._show_agent_process_candidates(arguments)
            elif name == "show_target_candidates":
                self._agent_request_guard.expect_candidates(self._to_int(arguments.get("agent_request_id")))
                self._show_agent_target_candidates(arguments)
            elif self._defer_agent_command_if_needed(name, arguments):
                continue
            elif name == "start_monitoring":
                self._start_monitoring()
            elif name in {"pause_monitoring", "resume_monitoring"}:
                self._toggle_pause_monitoring()
            elif name == "stop_monitoring":
                self._stop_monitoring()
            elif name == "scan_lan":
                self._refresh_lan_devices(force_discover=True)
            elif name == "configure_monitoring":
                if "duration_minutes" in arguments:
                    duration = max(self._to_int(arguments.get("duration_minutes")), 1)
                    self.enable_timer_var.set(True)
                    self.duration_value_var.set(str(duration))
                    self.duration_unit_var.set("分钟")
                    self._agent_session.update_monitoring_options(duration_minutes=duration)
                    if self.monitor_state in {"running", "paused"}:
                        self._session_total_seconds = duration * 60
                        self._session_active_seconds = 0
                        self._update_timer_labels()
                if "enable_ai_report" in arguments:
                    self._session_ai_report_enabled = bool(arguments.get("enable_ai_report"))
                    self._agent_session.update_monitoring_options(
                        enable_ai_report=self._session_ai_report_enabled
                    )
            elif name == "select_process":
                if self._agent_confirmation_required:
                    self._deferred_agent_commands.append((name, arguments))
                    continue
                pid = self._to_int(arguments.get("pid"))
                if pid in self.process_by_pid:
                    self.selected_pid = pid
                    self.mode_var.set("process")
                    self._switch_to_process()
                    self._on_target_switched(self._build_target_key("process", str(pid)))
            elif name == "select_endpoint":
                pid = self._to_int(arguments.get("pid"))
                endpoint = str(arguments.get("endpoint") or "").strip()
                if pid in self.process_by_pid and self._is_ip_address(endpoint):
                    self._process_manual_remote[pid] = endpoint
                    self.selected_pid = pid
                    self.mode_var.set("process")
                    self._switch_to_process()
                    self._on_target_switched(self._build_target_key("process", str(pid)))
            elif name == "select_builtin_node":
                node = self._find_node(str(arguments.get("name") or ""))
                if node is not None:
                    self.selected_node_name = node.name
                    self.mode_var.set("node")
                    self._active_source = "node"
                    self._on_target_switched(self._build_target_key("node", node.name))
            elif name == "select_custom_target":
                target = str(arguments.get("target") or "").strip()
                if target:
                    self.applied_custom_target = target
                    self.custom_target_var.set(target)
                    self.mode_var.set("custom")
                    self._switch_to_custom()
                    self._on_target_switched(self._build_target_key("custom", target))
            elif name == "select_lan_device":
                ip = str(arguments.get("ip") or "").strip()
                match = next((item for item in self.lan_devices if item[0] == ip), None)
                if match is not None:
                    self.selected_lan_ip, self.selected_lan_mac, self.selected_lan_type = match
                    self.mode_var.set("lan")
                    self._switch_to_lan()
                    self._on_target_switched(self._build_target_key("lan", ip))

    def _defer_agent_command_if_needed(self, name: str, arguments: dict[str, object]) -> bool:
        request_id = self._to_int(arguments.get("agent_request_id"))
        if not request_id:
            return False
        if request_id != self._agent_request_guard.active_request_id:
            return True
        deferred_names = {
            "start_monitoring", "pause_monitoring", "resume_monitoring", "stop_monitoring",
            "scan_lan", "configure_monitoring", "select_process", "select_endpoint",
            "select_builtin_node", "select_custom_target", "select_lan_device",
        }
        if name in deferred_names:
            self._agent_request_guard.defer_command(request_id, name, arguments)
            return True
        return False

    def _show_agent_process_candidates(self, arguments: dict[str, object]) -> None:
        """在悬浮控制台展示模型请求的进程候选，开始 10 秒确认。"""
        self._agent_candidate_requested = True
        raw_candidates = arguments.get("candidates", [])
        candidates: list[ProcessCandidate] = []
        for item in raw_candidates if isinstance(raw_candidates, list) else []:
            if not isinstance(item, dict):
                continue
            candidates.append(
                ProcessCandidate(
                    pid=self._to_int(item.get("pid")),
                    name=str(item.get("name") or ""),
                    total_bps=self._to_float(item.get("total_bps")),
                    active_endpoint_count=self._to_int(item.get("active_endpoint_count")),
                    score=self._to_float(item.get("score")),
                )
            )

        self._show_agent_target_candidates(
            {
                "title": "进程候选",
                "agent_request_id": arguments.get("agent_request_id"),
                "candidates": [
                    {
                        "kind": "process",
                        "identifier": str(item.pid),
                        "label": f"{item.name}  PID {item.pid}",
                        "score": item.score,
                        "reason": f"端点 {item.active_endpoint_count}，{format_rate_mbps(item.total_bps)}",
                    }
                    for item in candidates
                ],
            }
        )

    def _show_agent_target_candidates(self, arguments: dict[str, object]) -> None:
        request_id = self._to_int(arguments.get("agent_request_id"))
        if request_id != self._agent_request_guard.active_request_id:
            return
        raw_candidates = arguments.get("candidates", [])
        candidates: list[TargetCandidate] = []
        for item in raw_candidates if isinstance(raw_candidates, list) else []:
            if not isinstance(item, dict):
                continue
            identifier = str(item.get("identifier") or "").strip()
            kind = str(item.get("kind") or "").strip()
            if identifier and kind:
                candidates.append(
                    TargetCandidate(
                        kind=kind,
                        identifier=identifier,
                        label=str(item.get("label") or identifier),
                        score=self._to_float(item.get("score")),
                        reason=str(item.get("reason") or ""),
                    )
                )
        selected = self._agent_request_guard.set_candidates(request_id, candidates, now=time.time())
        if not selected:
            self._agent_confirmation_required = False
            self._active_agent_request_id = None
            self._append_agent_message("系统", "未找到可验证的目标，已取消本次操作。")
            return
        self._agent_target_candidates = selected
        self._append_agent_message("系统", f"{arguments.get('title') or '目标候选'}：10 秒后将自动执行评分最高的计划。")
        self._render_agent_target_candidates(selected)

    def _render_agent_target_candidates(self, candidates: list[TargetCandidate]) -> None:
        if self._agent_candidate_frame is None or not self._agent_candidate_frame.winfo_exists():
            return
        for child in self._agent_candidate_frame.winfo_children():
            child.destroy()
        for candidate in candidates:
            reason = f" | {candidate.reason}" if candidate.reason else ""
            ttk.Button(
                self._agent_candidate_frame,
                text=f"{candidate.label} | 评分 {candidate.score:.0f}{reason}",
                command=lambda item=candidate: self._select_agent_target(item.identifier),
            ).pack(fill="x", pady=2)

    def _select_agent_target(self, identifier: str) -> None:
        request_id = self._active_agent_request_id
        if request_id is None:
            return
        selected = self._agent_request_guard.select(request_id, identifier)
        if selected is not None:
            self._apply_agent_target(request_id, selected, automatic=False)

    def _apply_agent_candidate(self, candidate: ProcessCandidate, *, automatic: bool) -> None:
        """应用用户或倒计时选择的进程，并继续被延后的监控命令。"""
        if candidate.pid not in self.process_by_pid:
            self._append_agent_message("系统", f"候选 PID {candidate.pid} 已退出，已取消本次操作。")
            self._deferred_agent_commands.clear()
            return

        self.selected_pid = candidate.pid
        self.mode_var.set("process")
        self._switch_to_process()
        self._on_target_switched(self._build_target_key("process", str(candidate.pid)))
        mode_text = "自动选择" if automatic else "已选择"
        self._append_agent_message("系统", f"{mode_text} {candidate.name} (PID {candidate.pid})。")
        self._clear_agent_candidates()
        self._agent_confirmation_required = False

        deferred = list(self._deferred_agent_commands)
        self._deferred_agent_commands.clear()
        for name, arguments in deferred:
            self._mcp_command_queue.put((name, arguments))

    def _resolve_agent_candidate_timeout(self) -> None:
        """每秒检查候选倒计时并自动应用最优候选。"""
        request_id = self._active_agent_request_id
        selected = self._agent_request_guard.resolve(now=time.time())
        if selected is not None and request_id is not None:
            self._apply_agent_target(request_id, selected, automatic=True)
        elif self._agent_request_guard.pending:
            self._agent_countdown_var.set(
                f"将在 {self._agent_request_guard.remaining_seconds(now=time.time())} 秒后自动执行最高评分计划"
            )

    def _apply_agent_target(self, request_id: int, candidate: TargetCandidate, *, automatic: bool) -> None:
        mode_text = "自动执行" if automatic else "已选择"
        self._append_agent_message("系统", f"{mode_text}：{candidate.label}。")
        self._clear_agent_candidates()
        self._agent_confirmation_required = False
        self._agent_target_candidates = []

        if candidate.kind != "process_lookup":
            self._agent_session.select_target(candidate)
            self.enable_timer_var.set(False)
            self._session_ai_report_enabled = False

        if candidate.kind == "process_lookup":
            self._agent_request_guard.expect_candidates(request_id)
            process_candidates = self._find_agent_process_candidates_without_queue(candidate.identifier)
            self._show_agent_process_candidates(
                {
                    "title": "进程候选",
                    "agent_request_id": request_id,
                    "candidates": process_candidates,
                }
            )
            return

        target_command = {
            "process": ("select_process", {"pid": self._to_int(candidate.identifier)}),
            "node": ("select_builtin_node", {"name": candidate.identifier}),
            "custom": ("select_custom_target", {"target": candidate.identifier}),
            "lan": ("select_lan_device", {"ip": candidate.identifier}),
        }.get(candidate.kind)
        commands = filter_deferred_agent_commands(self._agent_request_guard.release_commands(request_id))
        self._active_agent_request_id = None
        if target_command is not None:
            commands.insert(0, target_command)
        if candidate.kind != "process_lookup" and not any(name == "start_monitoring" for name, _args in commands):
            commands.append(("start_monitoring", {}))
        for name, arguments in commands:
            payload = dict(arguments)
            payload.pop("agent_request_id", None)
            self._mcp_command_queue.put((name, payload))

    def _start_ai_network_diagnosis(self, interactive: bool = True) -> None:
        """在后台调用 OpenAI 兼容模型执行受控网络诊断。"""
        if self._ai_diagnosis_running:
            if interactive:
                messagebox.showinfo("AI 网络诊断", "AI 网络诊断正在进行中。")
            return
        if not self.ai_config.enabled:
            if interactive:
                messagebox.showwarning("AI 网络诊断", "请先在 AI 分析配置中启用 AI。")
            return

        self._ai_diagnosis_running = True
        self._last_ai_diagnosis_at = time.time()
        self._last_ai_application_status = self._last_metrics.application_status
        prompt = (
            "你是网络诊断代理。必须先读取当前指标、应用流健康状态和活动端点，"
            "可对少量候选端点调用路径探测以比较 RTT 和丢包，再判断最可能的游戏数据面端点与问题原因。不要执行未提供的工具，"
            "输出路径 RTT、应用流状态、置信度和可操作建议。"
        )

        def worker() -> None:
            result = OpenAICompatibleToolAgent(self.ai_config, self._mcp_registry).run(prompt)
            self._ai_result_queue.put((result.text, result.error, interactive))

        Thread(target=worker, name="ai-network-diagnosis", daemon=True).start()

    def _finish_ai_network_diagnosis(self, text: str, error: str, *, interactive: bool) -> None:
        self._ai_diagnosis_running = False
        if error:
            if interactive:
                messagebox.showerror("AI 网络诊断失败", error)
            return
        self._last_ai_diagnosis_text = text
        if interactive:
            messagebox.showinfo("AI 网络诊断", text or "模型未返回诊断内容。")

    def _process_ai_results(self) -> None:
        """在 UI 线程显示后台 AI 诊断结果。"""
        try:
            text, error, interactive = self._ai_result_queue.get_nowait()
        except Empty:
            return
        self._finish_ai_network_diagnosis(text, error, interactive=interactive)

    def _open_agent_console(self) -> None:
        """打开单例的受限 Agent 悬浮控制台。"""
        if self._agent_window is not None and self._agent_window.winfo_exists():
            self._agent_window.deiconify()
            self._agent_window.lift()
            return

        window = tk.Toplevel(self)
        window.title("Agent 悬浮控制台")
        window.geometry("500x520")
        window.minsize(400, 360)
        window.attributes("-topmost", True)
        window.protocol("WM_DELETE_WINDOW", window.withdraw)
        self._agent_window = window

        frame = ttk.Frame(window, padding=10)
        frame.pack(fill="both", expand=True)
        transcript = tk.Text(frame, height=16, wrap="word", state="disabled")
        transcript.pack(fill="both", expand=True)
        self._agent_transcript = transcript
        self._agent_candidate_frame = ttk.Frame(frame)
        self._agent_candidate_frame.pack(fill="x", pady=(8, 0))
        ttk.Label(frame, textvariable=self._agent_countdown_var, style="Sub.TLabel").pack(anchor="w", pady=(4, 0))

        input_row = ttk.Frame(frame)
        input_row.pack(fill="x", pady=(8, 0))
        entry = ttk.Entry(input_row)
        entry.pack(side="left", fill="x", expand=True)
        entry.bind("<Return>", lambda _event: self._send_agent_message())
        self._agent_input = entry
        ttk.Button(input_row, text="发送", command=self._send_agent_message).pack(side="left", padx=(6, 0))
        ttk.Button(input_row, text="取消选择", command=self._cancel_agent_candidate).pack(side="left", padx=(6, 0))
        self._append_agent_message("系统", "我是受限 Agent，只能调用本应用提供的监控工具。")
        entry.focus_set()

    def _append_agent_message(self, sender: str, text: str) -> None:
        if self._agent_transcript is None or not self._agent_transcript.winfo_exists():
            return
        self._agent_transcript.configure(state="normal")
        self._agent_transcript.insert("end", f"{sender}：{text}\n\n")
        self._agent_transcript.see("end")
        self._agent_transcript.configure(state="disabled")

    def _render_agent_candidates(self, candidates: list[ProcessCandidate]) -> None:
        if self._agent_candidate_frame is None or not self._agent_candidate_frame.winfo_exists():
            return
        for child in self._agent_candidate_frame.winfo_children():
            child.destroy()
        for candidate in candidates:
            label = (
                f"{candidate.name}  PID {candidate.pid}  "
                f"端点 {candidate.active_endpoint_count}  {format_rate_mbps(candidate.total_bps)}"
            )
            ttk.Button(
                self._agent_candidate_frame,
                text=label,
                command=lambda item=candidate: self._select_agent_candidate(item.pid),
            ).pack(fill="x", pady=2)

    def _clear_agent_candidates(self) -> None:
        self._agent_countdown_var.set("")
        if self._agent_candidate_frame is not None and self._agent_candidate_frame.winfo_exists():
            for child in self._agent_candidate_frame.winfo_children():
                child.destroy()

    def _select_agent_candidate(self, pid: int) -> None:
        selected = self._agent_candidate_controller.select(pid)
        if selected is not None:
            self._apply_agent_candidate(selected, automatic=False)

    def _cancel_agent_candidate(self) -> None:
        request_id = self._active_agent_request_id
        if request_id is not None:
            self._agent_request_guard.cancel(request_id)
        self._active_agent_request_id = None
        self._agent_confirmation_required = False
        self._deferred_agent_commands.clear()
        self._clear_agent_candidates()
        self._append_agent_message("系统", "已取消本次候选选择和延后操作。")

    def _send_agent_message(self) -> None:
        if self._agent_input is None:
            return
        text = self._agent_input.get().strip()
        if not text:
            return
        option_patch = parse_monitoring_options_patch(text)
        if option_patch and self._active_agent_request_id is not None and (
            self._agent_request_guard.pending or self._agent_request_guard.awaiting_candidates
        ):
            self._agent_input.delete(0, "end")
            self._append_agent_message("你", text)
            self._agent_request_guard.defer_command(
                self._active_agent_request_id,
                "configure_monitoring",
                option_patch,
            )
            self._append_agent_message("系统", "已将时长和报告设置合并到当前待执行计划。")
            return
        if option_patch and (self._agent_session.has_target or self.monitor_state in {"running", "paused"}):
            self._agent_input.delete(0, "end")
            self._append_agent_message("你", text)
            self._start_agent_session_update(option_patch)
            return
        if self._agent_request_in_progress or self._agent_confirmation_required:
            self._append_agent_message("系统", "当前请求仍在处理或等待候选确认，请先选择或取消。")
            return
        if not self.ai_config.enabled:
            self._append_agent_message("系统", "请先在 AI 分析配置中启用支持 tool_calls 的模型。")
            return
        self._agent_input.delete(0, "end")
        self._append_agent_message("你", text)
        request_id = self._agent_request_guard.begin(now=time.time())
        if request_id is None:
            self._append_agent_message("系统", "当前请求尚未完成，请先等待、选择或取消。")
            return
        self._active_agent_request_id = request_id
        self._agent_request_in_progress = True
        self._agent_confirmation_required = True
        self._agent_candidate_requested = False
        self._append_agent_message("系统", "已接收，正在分析目标并准备受限执行计划。")
        prompt = (
            "你是本应用的受限规划型网络监控 Agent。只能使用提供的工具，不得声称拥有文件、Shell、"
            "其他应用或系统控制权限。对于“网易游戏”这类可能表示进程或服务节点的泛称，必须先调用 "
            "find_monitoring_interpretations，让应用展示含义候选；不得仅因出现“游戏”就调用 find_process_candidates。"
            "路由器或设备先查询网关和局域网候选；明确说“节点”时使用节点查询；品牌或网站可提出候选域名，"
            "但必须用 resolve_hostname 验证后才可监听。候选和计划会由应用展示，10 秒后自动执行最高评分项。"
            "用户未明确时长时，默认持续监听到手动结束；未明确报告时，默认不生成 AI 报告。"
            "目标选择完成后必须调用 start_monitoring，不得因缺少时长或报告而等待用户补充。"
            "后续只包含时长或报告的消息由应用合并到当前监听会话。"
            "用户请求如下：\n"
            f"{text}\n\n"
            "对于监听任务，先调用适当的发现工具；只有用户明确说出时长或报告时才调用 configure_monitoring，"
            "再选择目标和 start_monitoring；"
            "所有变更命令会被应用延后，直到候选自动或手动选择后执行。"
        )

        def worker() -> None:
            def publish(name: str, payload: dict[str, object]) -> None:
                self._agent_chat_result_queue.put((name, payload))

            result = OpenAICompatibleToolAgent(
                self.ai_config,
                self._mcp_registry,
                stream_request_fn=OpenAICompatibleToolAgent._request_streaming_chat_completion,
            ).run(prompt, event_callback=publish)
            if result.error:
                publish("error", {"message": result.error})

        Thread(target=worker, name="agent-console", daemon=True).start()

    def _start_agent_session_update(self, option_patch: dict[str, object]) -> None:
        """把后续时长或报告语句合并到当前监听任务，而非重新理解目标。"""
        request_id = self._agent_request_guard.begin(now=time.time())
        if request_id is None:
            self._append_agent_message("系统", "当前请求尚未完成，请先等待、选择或取消。")
            return
        self._active_agent_request_id = request_id
        self._agent_confirmation_required = True
        self._agent_request_guard.defer_command(request_id, "configure_monitoring", option_patch)
        target_label = self._agent_session.target_label or self._last_metrics.target_text or "当前监听会话"
        detail_parts = []
        if "duration_minutes" in option_patch:
            detail_parts.append(f"定时 {option_patch['duration_minutes']} 分钟")
        if "enable_ai_report" in option_patch:
            detail_parts.append("生成 AI 报告" if option_patch["enable_ai_report"] else "不生成 AI 报告")
        self._show_agent_target_candidates(
            {
                "title": "当前监听更新计划",
                "agent_request_id": request_id,
                "candidates": [
                    {
                        "kind": "current",
                        "identifier": "current",
                        "label": f"更新 {target_label}",
                        "score": 100.0,
                        "reason": "，".join(detail_parts),
                    }
                ],
            }
        )

    def _process_agent_chat_results(self) -> None:
        for _ in range(24):
            try:
                name, payload = self._agent_chat_result_queue.get_nowait()
            except Empty:
                return
            if name == "request_started":
                self._append_agent_message("系统", str(payload.get("message") or "正在等待模型响应"))
            elif name == "tool_started":
                self._append_agent_message("系统", f"正在调用工具：{payload.get('name') or '未知工具'}")
            elif name == "tool_completed":
                self._append_agent_message("系统", f"工具完成：{payload.get('name') or '未知工具'}")
            elif name == "text_delta":
                self._append_agent_stream_delta(str(payload.get("text") or ""))
            elif name == "error":
                self._agent_request_in_progress = False
                self._append_agent_message("Agent", str(payload.get("message") or "请求失败"))
                request_id = self._active_agent_request_id
                if request_id is not None:
                    self._agent_request_guard.cancel(request_id)
                    self._active_agent_request_id = None
                self._agent_confirmation_required = False
                self._clear_agent_candidates()
            elif name == "completed":
                self._agent_request_in_progress = False
                request_id = self._active_agent_request_id
                if (
                    request_id is not None
                    and not self._agent_request_guard.pending
                    and not self._agent_request_guard.awaiting_candidates
                    and self._agent_request_guard.has_deferred_commands(request_id)
                ):
                    self._show_agent_target_candidates(
                        {
                            "title": "当前会话操作计划",
                            "agent_request_id": request_id,
                            "candidates": [
                                {
                                    "kind": "current",
                                    "identifier": "current",
                                    "label": "对当前监听会话执行操作",
                                    "score": 100.0,
                                    "reason": "不切换监听目标",
                                }
                            ],
                        }
                    )
                if not self._agent_request_guard.pending and not self._agent_request_guard.awaiting_candidates:
                    self._agent_confirmation_required = False
                    request_id = self._active_agent_request_id
                    if request_id is not None:
                        self._agent_request_guard.cancel(request_id)
                        self._active_agent_request_id = None

    def _append_agent_stream_delta(self, text: str) -> None:
        if not text or self._agent_transcript is None or not self._agent_transcript.winfo_exists():
            return
        self._agent_transcript.configure(state="normal")
        self._agent_transcript.insert("end", text)
        self._agent_transcript.see("end")
        self._agent_transcript.configure(state="disabled")

    def _maybe_run_auto_ai_diagnosis(self) -> None:
        """在监听会话中按状态变化或最小间隔触发后台 AI 评估。"""
        if should_schedule_auto_diagnosis(
            enabled=self.ai_config.enabled,
            auto_manage=self.ai_config.auto_manage,
            monitoring=self.monitor_state == "running",
            running=self._ai_diagnosis_running,
            now=time.time(),
            last_run_at=self._last_ai_diagnosis_at,
            status=self._last_metrics.application_status,
            last_status=self._last_ai_application_status,
        ):
            self._start_ai_network_diagnosis(interactive=False)

    def _start_services(self) -> None:
        """启动后台服务线程。"""
        if not self._is_admin():
            messagebox.showwarning("建议管理员运行", "建议以管理员权限运行，以获得更准确的抓包归因结果。")

        try:
            self.capture.start()
        except Exception as exc:
            messagebox.showerror(
                "采集启动失败",
                "无法启动 WinDivert 采集。\n"
                "1) 安装依赖：pip install pydivert\n"
                "2) 将 WinDivert64.sys + WinDivert.dll 放在程序目录或 PATH 中\n"
                f"\n详情：{exc}",
            )

        self.target_probe.start()
        self.node_probe.start()

    def _tick(self) -> None:
        """每秒 UI 主循环。"""
        self._process_mcp_commands()
        self._process_lan_discovery_results()
        self._process_ai_results()
        self._process_agent_chat_results()
        self._resolve_agent_candidate_timeout()
        try:
            self._last_snapshot = self.capture.sample()
        except Exception:
            self._last_snapshot = SampleSnapshot(dt=1.0, pid_rates={}, remote_rates={}, pid_remote_rates={})

        now = time.time()
        
        # 专注模式下跳过非必要的后台任务
        if not self._focused_mode:
            # 正常模式：刷新进程和局域网设备
            if now - self._last_process_refresh > 12:
                self._refresh_processes()
            if now - self._last_lan_refresh > 30:
                self._refresh_lan_devices()
        else:
            # 专注模式：大幅降低刷新频率（每60秒一次）
            if now - self._last_process_refresh > 60:
                self._refresh_processes()
            # 专注模式下不刷新局域网设备

        # 进程表与节点表渲染频率降低到 2 秒，减少 UI 卡顿
        if now - self._last_process_render_at >= self._process_render_interval_sec:
            self._render_process_rows()
            self._last_process_render_at = now

        if now - self._last_node_render_at >= self._node_render_interval_sec:
            self._render_node_rows()
            self._last_node_render_at = now

        if now - self._last_process_remote_render_at >= self._process_remote_render_interval_sec:
            self._render_process_remote_rows()
            self._last_process_remote_render_at = now

        if self.monitor_state != "paused":
            metrics = self._collect_current_metrics()
            self._last_metrics = metrics
            self._render_metrics(metrics)

            if self.monitor_state == "running":
                self._append_chart_points(metrics)
                self._record_session(metrics)
                self._update_fluctuation_stats(metrics)
                self._session_active_seconds += 1
                self._update_timer_labels()

                if self._session_total_seconds > 0 and self._session_active_seconds >= self._session_total_seconds:
                    self._stop_monitoring(auto=True)

        self._publish_mcp_snapshot(self._last_metrics)
        self._maybe_run_auto_ai_diagnosis()
        self.after(1000, self._tick)

    def _refresh_processes(self) -> None:
        """刷新进程列表。"""
        self.processes = list_processes()
        self.process_by_pid = {pid: name for pid, name in self.processes}
        self._last_process_refresh = time.time()
        self._render_process_rows()
        self._last_process_render_at = self._last_process_refresh

    def _render_process_rows(self) -> None:
        """渲染进程表格，按实时吞吐从高到低排序。"""
        snapshot = self._last_snapshot
        query = self.search_var.get().strip().lower()

        rows: list[tuple[float, int, str, str, str, str]] = []
        for pid, name in self.processes:
            pid_text = str(pid)
            if query and query not in name.lower() and query not in pid_text:
                continue

            rate = snapshot.pid_rates.get(pid, RateCounter())
            pid_remote = snapshot.pid_remote_rates.get(pid, {})

            top_remote = "-"
            if pid_remote and (rate.up_bps + rate.down_bps) > 0:
                top_remote = max(
                    pid_remote.items(),
                    key=lambda item: item[1].up_bps + item[1].down_bps,
                )[0]

            rows.append(
                (
                    rate.up_bps + rate.down_bps,
                    pid,
                    name,
                    format_rate_mbps(rate.up_bps),
                    format_rate_mbps(rate.down_bps),
                    top_remote,
                )
            )

        rows.sort(key=lambda item: item[0], reverse=True)
        selected_before = self.selected_pid

        # 清理主服务器粘性状态中已退出进程，降低内存占用
        active_pids = {pid for pid, _name in self.processes}
        stale_pids = [pid for pid in self._primary_remote_state.keys() if pid not in active_pids]
        for pid in stale_pids:
            self._primary_remote_state.pop(pid, None)
            self._process_manual_remote.pop(pid, None)

        display_rows = rows[:220]
        if selected_before is not None and not any(row[1] == selected_before for row in display_rows):
            selected_row = next((row for row in rows if row[1] == selected_before), None)
            if selected_row is not None:
                display_rows.append(selected_row)

        self._updating_process_tree = True
        try:
            for item in self.process_tree.get_children():
                self.process_tree.delete(item)

            for _total, pid, name, up, down, remote in display_rows:
                self.process_tree.insert("", "end", iid=str(pid), values=(pid, name, up, down, remote))

            if selected_before is not None and str(selected_before) in self.process_tree.get_children():
                self.process_tree.selection_set(str(selected_before))
        finally:
            self._updating_process_tree = False

    def _render_process_remote_rows(self) -> None:
        """渲染“已选进程”的远端 IP 列表，支持手动选择候选 IP。"""
        for item in self.process_remote_tree.get_children():
            self.process_remote_tree.delete(item)

        if not self.selected_pid:
            self.process_remote_hint_var.set("该进程远端 IP（点击可手动锁定为当前生效）")
            return

        snapshot = self._last_snapshot
        pid_remote = snapshot.pid_remote_rates.get(self.selected_pid, {})
        if not pid_remote:
            self.process_remote_hint_var.set("该进程当前无可见远端连接")
            return

        process_name = self.process_by_pid.get(self.selected_pid, "未知进程")
        self.process_remote_hint_var.set(
            f"{process_name} (PID {self.selected_pid}) 远端 IP（点击可手动锁定）"
        )

        # 标签计算：主服务器 / 最活跃 / 手动候选 / 当前生效
        primary_ip = ""
        if self.primary_server_first_var.get():
            state = self._primary_remote_state.get(self.selected_pid, {})
            primary_ip = str(state.get("selected_ip") or "") if isinstance(state, dict) else ""

        active_ip = self._pick_most_active_remote(pid_remote)
        manual_ip = self._process_manual_remote.get(self.selected_pid, "")
        effective_ip = ""
        if self._active_source == "process" and self.selected_pid:
            effective_ip = self._last_metrics.probe_target or ""

        # 计算疑似主服务器（评分最高的数据服务器）
        suspected_primary_ip = self._get_suspected_primary_server(pid_remote)
        
        rows: list[tuple[float, str, str, str, str]] = []
        prefetch_ips: list[str] = []
        prefetch_latency_ips: list[str] = []
        for remote_ip, rc in pid_remote.items():
            total = max(rc.up_bps + rc.down_bps, 0.0)
            location = self._get_cached_location_text(remote_ip)
            if location == "待查询":
                prefetch_ips.append(remote_ip)

            latency_text = self._get_cached_remote_latency_text(remote_ip)
            if latency_text == "待查询":
                prefetch_latency_ips.append(remote_ip)

            tags: list[str] = []
            if remote_ip == primary_ip:
                tags.append("主服务器")
            if remote_ip == active_ip:
                tags.append("最活跃")
            if remote_ip == manual_ip:
                tags.append("手动锁定")
            if remote_ip == effective_ip:
                tags.append("当前生效")
            
            # 添加服务器类型标签
            server_type = self._classify_remote_server_type(self.selected_pid, remote_ip, total)
            if server_type == "data":
                tags.append("数据面")
            elif server_type == "control":
                tags.append("控制面")
            
            # 标记疑似主服务器
            if remote_ip == suspected_primary_ip:
                tags.append("★疑似主服务器")

            tag_text = " / ".join(tags) if tags else "-"
            rows.append(
                (
                    total,
                    remote_ip,
                    location,
                    latency_text,
                    tag_text,
                )
            )

        rows.sort(key=lambda row: row[0], reverse=True)
        max_rows = 40
        for idx, (_total, ip, location, latency_text, tag_text) in enumerate(rows[:max_rows]):
            row_id = f"r{idx}"
            self.process_remote_tree.insert(
                "",
                "end",
                iid=row_id,
                values=(ip, location, latency_text, tag_text),
            )

        # 控制每秒最多触发少量异步归属地查询，避免大量线程导致卡顿
        self._prefetch_ip_locations(prefetch_ips, limit=self._remote_location_prefetch_limit)
        self._prefetch_remote_latencies(prefetch_latency_ips, limit=self._remote_latency_prefetch_limit)

        # 高亮手动候选行
        if manual_ip:
            for row_id in self.process_remote_tree.get_children():
                values = self.process_remote_tree.item(row_id, "values")
                if values and str(values[0]) == manual_ip:
                    self.process_remote_tree.selection_set(row_id)
                    break

    def _classify_remote_server_type(self, pid: int, remote_ip: str, current_total_bps: float) -> str:
        """根据历史流量特征判断远端服务器类型。
        
        Returns:
            "data": 数据传输服务器（平均流量高或有高带宽记录）
            "control": 控制/登录服务器（流量低但持续连接）
            "unknown": 无法判断
        """
        state = self._primary_remote_state.get(pid, {})
        if not isinstance(state, dict):
            state = {}
        remote_stats = state.get("remote_stats", {}) if isinstance(state, dict) else {}
        if not isinstance(remote_stats, dict):
            remote_stats = {}
        item = remote_stats.get(remote_ip)
        
        if not isinstance(item, dict):
            # 根据当前流量简单判断
            if current_total_bps > 1_000_000:
                return "data"
            elif current_total_bps > 0 and current_total_bps < 100_000:
                return "control"
            return "unknown"
        
        active_seen = max(self._to_int(item.get("active_seen", 0)), 1)
        total_bps_acc = self._to_float(item.get("total_bps_acc", 0.0))
        high_bw_seen = self._to_int(item.get("high_bw_seen", 0))
        avg_bps = total_bps_acc / active_seen
        
        # 判断逻辑
        if avg_bps > 500_000 or high_bw_seen >= 3:
            return "data"  # 数据传输服务器
        elif avg_bps < 100_000 and high_bw_seen == 0:
            return "control"  # 控制/登录服务器
        return "unknown"

    def _get_suspected_primary_server(self, pid_remote: dict[str, RateCounter]) -> str:
        """根据流量特征判断哪个远端 IP 最可能是真正的数据传输服务器（疑似主服务器）。
        
        Returns:
            疑似主服务器的 IP，如果没有则返回空字符串
        """
        if not pid_remote or not self.selected_pid:
            return ""
        
        pid = self.selected_pid
        state = self._primary_remote_state.get(pid, {})
        if not isinstance(state, dict):
            state = {}
        remote_stats = state.get("remote_stats", {}) if isinstance(state, dict) else {}
        if not isinstance(remote_stats, dict):
            remote_stats = {}
        
        candidates: list[tuple[str, float]] = []
        
        for remote_ip, rc in pid_remote.items():
            total_bps = max(rc.up_bps + rc.down_bps, 0.0)
            item = remote_stats.get(remote_ip, {}) if isinstance(remote_stats, dict) else {}
            
            if not isinstance(item, dict):
                item = {}
            
            active_seen = max(self._to_int(item.get("active_seen", 0)), 1)
            total_bps_acc = self._to_float(item.get("total_bps_acc", 0.0))
            high_bw_seen = self._to_int(item.get("high_bw_seen", 0))
            avg_bps = total_bps_acc / active_seen if active_seen > 0 else 0.0
            
            # 评分：高流量 + 高带宽记录 + 数据服务器类型
            score = 0.0
            
            # 当前流量评分
            score += min(total_bps / 1_000_000, 10.0)  # 当前流量，最高10分
            
            # 平均流量评分
            score += min(avg_bps / 500_000, 5.0)  # 平均流量，最高5分
            
            # 高带宽记录加分
            score += min(high_bw_seen * 0.5, 3.0)  # 每次高带宽记录加0.5分，最高3分
            
            # 数据服务器类型额外加分
            if avg_bps > 500_000 or high_bw_seen >= 3:
                score += 5.0
            
            candidates.append((remote_ip, score))
        
        if not candidates:
            return ""
        
        # 按评分排序，返回得分最高的
        candidates.sort(key=lambda x: x[1], reverse=True)
        best_ip, best_score = candidates[0]
        
        # 只有得分大于阈值的才被认为是疑似主服务器
        if best_score >= 3.0:
            return best_ip
        return ""

    def _get_cached_location_text(self, ip: str) -> str:
        """非阻塞地获取 IP 归属地文本；未命中时返回待查询。"""
        if not ip:
            return "未知"
        with self._location_lock:
            cached = self._ip_location_cache.get(ip)
            if cached:
                return cached
            if ip in self._pending_location_queries:
                return "查询中"
        return "待查询"

    def _prefetch_ip_locations(self, ips: list[str], limit: int = 3) -> None:
        """限速预取远端 IP 归属地，避免 UI 卡顿。"""
        if limit <= 0:
            return

        seen: set[str] = set()
        count = 0
        for ip in ips:
            if not ip or ip in seen:
                continue
            seen.add(ip)

            should_spawn = False
            with self._location_lock:
                if ip not in self._ip_location_cache and ip not in self._pending_location_queries:
                    self._pending_location_queries.add(ip)
                    should_spawn = True

            if should_spawn:
                Thread(target=self._lookup_location_worker, args=(ip,), daemon=True).start()
                count += 1
                if count >= limit:
                    break

    def _get_cached_remote_latency_text(self, ip: str) -> str:
        """非阻塞获取远端延迟文本。"""
        if not ip:
            return "-"

        now = time.time()
        with self._remote_latency_lock:
            cached = self._remote_latency_cache.get(ip)
            if cached is not None:
                latency_ms, ts = cached
                # 10 秒内认为是实时可用值
                if (now - ts) <= 10:
                    return "-" if latency_ms is None else f"{latency_ms:.0f} ms"
            if ip in self._pending_remote_latency_queries:
                return "查询中"

        return "待查询"

    def _prefetch_remote_latencies(self, ips: list[str], limit: int = 2) -> None:
        """限速预取远端延迟，避免并发 ping 过高导致卡顿。"""
        if limit <= 0:
            return

        seen: set[str] = set()
        count = 0
        now = time.time()
        for ip in ips:
            if not ip or ip in seen:
                continue
            seen.add(ip)

            should_spawn = False
            with self._remote_latency_lock:
                cached = self._remote_latency_cache.get(ip)
                stale = True
                if cached is not None:
                    _lat, ts = cached
                    stale = (now - ts) > 8.0

                if stale and ip not in self._pending_remote_latency_queries:
                    self._pending_remote_latency_queries.add(ip)
                    should_spawn = True

            if should_spawn:
                Thread(target=self._lookup_remote_latency_worker, args=(ip,), daemon=True).start()
                count += 1
                if count >= limit:
                    break

    def _lookup_remote_latency_worker(self, ip: str) -> None:
        """后台探测单个远端 IP 延迟。"""
        latency_ms: float | None = None
        try:
            quality = ping_once(ip, timeout_ms=800)
            latency_ms = quality.latency_ms if quality.success else None
        except Exception:
            latency_ms = None

        with self._remote_latency_lock:
            self._remote_latency_cache[ip] = (latency_ms, time.time())
            self._pending_remote_latency_queries.discard(ip)

    def _render_node_rows(self) -> None:
        """渲染节点探测信息。"""
        statuses = self.node_probe.snapshot()
        self._last_node_snapshot = statuses

        for node in DEFAULT_NODES:
            status = statuses.get(node.name)
            if status is None:
                continue

            latency = "-" if status.latency_ms is None else f"{status.latency_ms:.0f} ms"
            loss = f"{status.loss_pct:.1f}%"
            down = f"{status.down_mbps:.2f} Mbps"
            up = f"{status.up_mbps:.2f} Mbps"
            ip = status.ip or "-"
            location = status.location or "未知"
            mark = "正常" if status.ok else "失败"

            self.node_tree.item(
                node.name,
                values=(node.category, node.name, node.host, ip, location, latency, loss, down, up, mark),
            )

        # 保持节点选中状态
        if self.selected_node_name and self.selected_node_name in self.node_tree.get_children():
            self.node_tree.selection_set(self.selected_node_name)

    def _collect_current_metrics(self) -> CurrentMetrics:
        """根据当前监听来源收集一帧指标。"""
        snapshot = self._last_snapshot

        if self._active_source == "node" and self.selected_node_name:
            node = self._find_node(self.selected_node_name)
            status = self._last_node_snapshot.get(self.selected_node_name, NodeStatus())
            host = node.host if node else self.selected_node_name
            return CurrentMetrics(
                target_text=f"{self.selected_node_name}（{host}）",
                up_bps=max(status.up_mbps, 0.0) * 1_000_000,
                down_bps=max(status.down_mbps, 0.0) * 1_000_000,
                latency_ms=status.latency_ms,
                loss_pct=max(status.loss_pct, 0.0),
                ip=status.ip,
                location=status.location,
                probe_target=host,
            )

        if self._active_source == "lan":
            return self._collect_lan_metrics(snapshot)

        if self._active_source == "process":
            return self._collect_process_metrics(snapshot)

        return self._collect_custom_metrics(snapshot)

    def _collect_lan_metrics(self, snapshot: SampleSnapshot) -> CurrentMetrics:
        """按局域网设备模式收集指标。"""
        if not self.selected_lan_ip:
            return CurrentMetrics("未选择局域网设备", 0.0, 0.0, None, 0.0, "", "局域网", "")

        rate = snapshot.remote_rates.get(self.selected_lan_ip, RateCounter())
        self.target_probe.set_target(self.selected_lan_ip)
        latency_ms, loss_pct = self.target_probe.get_latest()

        target_text = f"局域网设备 {self.selected_lan_ip}"
        if self.selected_lan_mac:
            target_text += f"（{self.selected_lan_mac}）"
        if self.selected_lan_type:
            target_text += f" [{self.selected_lan_type}]"

        return CurrentMetrics(
            target_text,
            rate.up_bps,
            rate.down_bps,
            latency_ms,
            loss_pct,
            self.selected_lan_ip,
            "局域网",
            self.selected_lan_ip,
        )

    def _collect_process_metrics(self, snapshot: SampleSnapshot) -> CurrentMetrics:
        """按进程模式收集指标。"""
        if not self.selected_pid:
            return CurrentMetrics("未选择进程", 0.0, 0.0, None, 0.0, "", "未知", "")

        process_name = self.process_by_pid.get(self.selected_pid, "未知进程")
        rate = snapshot.pid_rates.get(self.selected_pid, RateCounter())
        pid_remote = snapshot.pid_remote_rates.get(self.selected_pid, {})

        probe_target = ""
        target_text = f"{process_name} (PID {self.selected_pid})"
        source = "none"
        probe_target, source = self._choose_process_probe_target(
            self.selected_pid,
            pid_remote,
            snapshot.endpoint_telemetry,
        )

        self.target_probe.set_target(probe_target)
        latency_ms, loss_pct = self.target_probe.get_latest()

        application_health = self._assess_process_application_health(
            pid=self.selected_pid,
            probe_target=probe_target,
            selected_endpoint=self._selected_endpoint_by_pid.get(self.selected_pid),
            snapshot=snapshot,
            path_rtt_ms=latency_ms,
        )

        ip = probe_target if self._is_ip_address(probe_target) else ""
        location = self._resolve_ip_location(ip)

        if source == "manual":
            target_text += f"  |  手动锁定：{probe_target}（{location}）"
        elif source == "ranked":
            target_text += f"  |  数据面评分：{probe_target}"
        elif source == "primary":
            target_text += f"  |  主服务器优先：{probe_target}"
        elif source == "active":
            target_text += f"  |  最活跃远端：{probe_target}"

        return CurrentMetrics(
            target_text,
            rate.up_bps,
            rate.down_bps,
            latency_ms,
            loss_pct,
            ip,
            location,
            probe_target,
            application_health.status,
            application_health.stall_ms,
            application_health.confidence,
            application_health.reason,
        )

    @staticmethod
    def _assess_process_application_health(
        *,
        pid: int,
        probe_target: str,
        selected_endpoint: EndpointKey | None,
        snapshot: SampleSnapshot,
        path_rtt_ms: float | None,
    ) -> ApplicationHealth:
        """将当前进程的目标 IP 映射到端点流健康状态。"""
        if not probe_target:
            return ApplicationHealth(
                status="NO_ENDPOINT",
                path_rtt_ms=path_rtt_ms,
                stall_ms=0,
                confidence="low",
                reason="当前进程没有可用远端端点",
            )

        if (
            selected_endpoint is not None
            and selected_endpoint.pid == pid
            and selected_endpoint.remote_ip == probe_target
            and selected_endpoint in snapshot.endpoint_telemetry
        ):
            return evaluate_application_health(
                snapshot.endpoint_telemetry[selected_endpoint],
                now=time.monotonic(),
                path_rtt_ms=path_rtt_ms,
            )

        candidates = [
            (key, telemetry)
            for key, telemetry in snapshot.endpoint_telemetry.items()
            if key.pid == pid and key.remote_ip == probe_target
        ]
        if not candidates:
            return ApplicationHealth(
                status="NO_ENDPOINT_DATA",
                path_rtt_ms=path_rtt_ms,
                stall_ms=0,
                confidence="low",
                reason="尚未采集到该目标端点的流数据",
            )

        _key, telemetry = max(candidates, key=lambda item: item[1].last_seen)
        return evaluate_application_health(
            telemetry,
            now=max(telemetry.last_seen, time.monotonic()),
            path_rtt_ms=path_rtt_ms,
        )

    def _choose_process_probe_target(
        self,
        pid: int,
        pid_remote: dict[str, RateCounter],
        endpoint_telemetry: dict[EndpointKey, EndpointTelemetry],
    ) -> tuple[str, str]:
        """按优先级选择进程探测目标：手动锁定 > 数据面评分 > 旧策略回退。"""
        manual_ip = self._process_manual_remote.get(pid, "")
        endpoint_snapshot = {
            key: telemetry
            for key, telemetry in endpoint_telemetry.items()
            if key.pid == pid
        }

        # 用户主动点击后，手动锁定具有最高优先级
        if manual_ip:
            same_ip_endpoints = {
                key: telemetry
                for key, telemetry in endpoint_snapshot.items()
                if key.remote_ip == manual_ip
            }
            if same_ip_endpoints:
                self._selected_endpoint_by_pid[pid] = self._endpoint_ranker.rank(
                    same_ip_endpoints,
                    now=time.monotonic(),
                )[0].key
            return manual_ip, "manual"

        if endpoint_snapshot:
            current = self._selected_endpoint_by_pid.get(pid)
            selected = self._endpoint_ranker.choose(
                endpoint_snapshot,
                now=time.monotonic(),
                current=current,
            )
            if selected is not None:
                self._selected_endpoint_by_pid[pid] = selected
                return selected.remote_ip, "ranked"

        if not pid_remote:
            return "", "none"

        # 1) 主服务器优先（仅开关开启时生效）
        if self.primary_server_first_var.get():
            primary_ip = self._pick_primary_remote(pid, pid_remote)
            if primary_ip:
                return primary_ip, "primary"

        # 2) 最活跃远端
        active_ip = self._pick_most_active_remote(pid_remote)
        if active_ip:
            return active_ip, "active"

        return "", "none"

    @staticmethod
    def _pick_most_active_remote(pid_remote: dict[str, RateCounter]) -> str:
        """选择当前秒流量最大的远端。"""
        return max(pid_remote.items(), key=lambda item: item[1].up_bps + item[1].down_bps)[0]

    def _pick_primary_remote(self, pid: int, pid_remote: dict[str, RateCounter]) -> str:
        """按粘性评分选择"主服务器"远端，减少 IP 跳变。
        
        优化：优先选择真正的数据传输服务器而非控制/登录服务器。
        判断标准：
        - 数据服务器：平均流量 > 1 Mbps，持续活跃，流量稳定
        - 控制服务器：平均流量 < 0.1 Mbps，但持续连接
        """
        if self._health_state == "DOWN":
            state = self._primary_remote_state.get(pid)
            if state and state.get("selected_ip"):
                return str(state.get("selected_ip"))
            return self._pick_most_active_remote(pid_remote)

        now = time.time()
        state = self._primary_remote_state.get(pid)
        if not state:
            state = {
                "selected_ip": "",
                "candidate_ip": "",
                "candidate_wins": 0,
                "remote_stats": {},
            }
            self._primary_remote_state[pid] = state

        remote_stats = state.get("remote_stats")
        if not isinstance(remote_stats, dict):
            remote_stats = {}
            state["remote_stats"] = remote_stats

        # 更新各远端统计信息
        for remote_ip, rc in pid_remote.items():
            total_bps = max(rc.up_bps + rc.down_bps, 0.0)
            item = remote_stats.get(remote_ip)
            if not isinstance(item, dict):
                item = {
                    "active_seen": 0,
                    "total_bps_acc": 0.0,
                    "last_seen": 0.0,
                    "high_bw_seen": 0,  # 高带宽出现次数
                    "last_high_bw": 0.0,  # 上次高带宽时间
                }
                remote_stats[remote_ip] = item

            if total_bps > 0.0:
                item["active_seen"] = int(item.get("active_seen", 0)) + 1
                item["total_bps_acc"] = float(item.get("total_bps_acc", 0.0)) + total_bps
                item["last_seen"] = now
                
                # 记录高带宽出现（> 1 Mbps 认为是数据传输）
                if total_bps > 1_000_000:
                    item["high_bw_seen"] = int(item.get("high_bw_seen", 0)) + 1
                    item["last_high_bw"] = now

        # 清理长期无活动远端，避免状态无限增长
        stale_keys = [
            key
            for key, value in remote_stats.items()
            if isinstance(value, dict) and (now - float(value.get("last_seen", 0.0))) > 180
        ]
        for key in stale_keys:
            remote_stats.pop(key, None)

        scored: list[tuple[str, float]] = []
        for remote_ip, item in remote_stats.items():
            if not isinstance(item, dict):
                continue
            active_seen = max(self._to_int(item.get("active_seen", 0)), 1)
            total_bps_acc = self._to_float(item.get("total_bps_acc", 0.0))
            last_seen = self._to_float(item.get("last_seen", 0.0))
            high_bw_seen = self._to_int(item.get("high_bw_seen", 0))
            avg_bps = total_bps_acc / active_seen
            age_sec = max(now - last_seen, 0.0)
            
            # 判断是否为数据传输服务器
            is_data_server = avg_bps > 500_000 or high_bw_seen >= 3  # 平均>0.5Mbps 或 至少3次高带宽
            is_control_server = avg_bps < 100_000 and high_bw_seen == 0  # 平均<0.1Mbps 且无高带宽记录

            # 粘性评分：活跃次数 + 平均吞吐 + 最近活跃加权 + 数据服务器加成
            recency_bonus = max(0.0, 30.0 - age_sec) * 0.12
            stability_bonus = min(active_seen, 120) * 0.22
            throughput_bonus = min(avg_bps / 1_000_000, 12.0) * 0.9
            
            # 数据传输服务器额外加分（优先选择数据面而非控制面）
            data_server_bonus = 3.0 if is_data_server else 0.0
            control_penalty = -2.0 if is_control_server else 0.0
            
            score = recency_bonus + stability_bonus + throughput_bonus + data_server_bonus + control_penalty
            scored.append((remote_ip, score))

        if not scored:
            return self._pick_most_active_remote(pid_remote)

        scored.sort(key=lambda x: x[1], reverse=True)
        best_ip, best_score = scored[0]

        selected_ip = str(state.get("selected_ip") or "")
        if not selected_ip:
            state["selected_ip"] = best_ip
            state["candidate_ip"] = ""
            state["candidate_wins"] = 0
            return best_ip

        selected_score = 0.0
        for remote_ip, score in scored:
            if remote_ip == selected_ip:
                selected_score = score
                break

        # 当前主服务器长期不活跃时，允许快速切换
        selected_item = remote_stats.get(selected_ip)
        selected_stale = True
        if isinstance(selected_item, dict):
            selected_stale = (now - self._to_float(selected_item.get("last_seen", 0.0))) > 15.0

        if best_ip != selected_ip:
            need_switch = False
            # 正常切换条件：挑战者持续领先 3 秒（抑制抖动）
            if best_score > (selected_score * 1.18 + 0.25):
                if state.get("candidate_ip") == best_ip:
                    state["candidate_wins"] = self._to_int(state.get("candidate_wins", 0)) + 1
                else:
                    state["candidate_ip"] = best_ip
                    state["candidate_wins"] = 1
                if self._to_int(state.get("candidate_wins", 0)) >= 3:
                    need_switch = True
            else:
                state["candidate_ip"] = ""
                state["candidate_wins"] = 0

            # 主服务器已失活时，快速切换到新目标
            if selected_stale and best_score > 0.15:
                need_switch = True

            if need_switch:
                state["selected_ip"] = best_ip
                state["candidate_ip"] = ""
                state["candidate_wins"] = 0
                return best_ip

        return selected_ip

    def _collect_custom_metrics(self, snapshot: SampleSnapshot) -> CurrentMetrics:
        """按自定义域名/IP 模式收集指标。"""
        target = self.applied_custom_target.strip()
        if not target:
            return CurrentMetrics("未应用自定义目标", 0.0, 0.0, None, 0.0, "", "未知", "")

        # 自定义目标在“应用”时已解析，这里只在空结果时补偿重试，避免每秒阻塞 UI。
        if not self._resolved_ips:
            self._resolved_ips = self._resolve_target_ips(target)

        total_up = 0.0
        total_down = 0.0
        for ip in self._resolved_ips:
            rate = snapshot.remote_rates.get(ip)
            if rate:
                total_up += rate.up_bps
                total_down += rate.down_bps

        self.target_probe.set_target(target)
        latency_ms, loss_pct = self.target_probe.get_latest()

        ip = target if self._is_ip_address(target) else pick_preferred_ip(self._resolved_ips)
        location = self._resolve_ip_location(ip)
        return CurrentMetrics(target, total_up, total_down, latency_ms, loss_pct, ip, location, target)

    def _render_metrics(self, metrics: CurrentMetrics) -> None:
        """把当前指标渲染到右侧信息面板。"""
        self.target_label.configure(text=f"目标：{metrics.target_text}")
        self.up_value.configure(text=format_rate_mbps(metrics.up_bps))
        self.down_value.configure(text=format_rate_mbps(metrics.down_bps))
        self.latency_value.configure(text="-" if metrics.latency_ms is None else f"{metrics.latency_ms:.0f} ms")
        self.loss_value.configure(text=f"{metrics.loss_pct:.1f}%")

        show_ip = metrics.ip or "-"
        self.ip_label.configure(text=f"当前 IP：{show_ip}")
        self.location_label.configure(text=f"IP 归属地：{metrics.location}")
        self.quality_value.configure(text=f"质量：{quality_text(metrics.latency_ms, metrics.loss_pct)}")

        app_text = metrics.application_status
        if metrics.application_stall_ms > 0:
            app_text += f"，空窗 {metrics.application_stall_ms / 1000:.1f}s"
        if metrics.application_confidence:
            app_text += f"，置信度：{metrics.application_confidence}"
        self.application_health_value.configure(text=f"应用流：{app_text}")

        level, label = self._calc_strength_level(metrics)
        self._render_strength(level)
        self.strength_text.configure(text=f"{level}/5（{label}）")

    def _append_chart_points(self, metrics: CurrentMetrics) -> None:
        """把当前指标写入折线图，并标记异常事件（动态阈值 + 持续时间）。"""
        now = time.time()
        
        # Step 1: 更新基准值（使用正常样本计算平均值）
        self._update_baseline(metrics)
        
        # Step 2: 检测异常（超过基准值的阈值倍数）
        event_type = ""
        event_desc = ""
        
        # 断网检测（最高优先级）
        if metrics.latency_ms is None and metrics.loss_pct >= 100.0:
            event_type = "disconnect"
            event_desc = "断网"
        else:
            # 动态高延迟检测
            if self._baseline_latency_ms is not None and metrics.latency_ms is not None:
                threshold = self._baseline_latency_ms * self._anomaly_threshold_multiplier
                if metrics.latency_ms > threshold and self._baseline_latency_ms > 0:
                    # 检查是否满足持续时间
                    is_active, start_time, duration = self._anomaly_event_active["high_latency"]
                    if not is_active:
                        # 新异常开始
                        self._anomaly_event_active["high_latency"] = (True, now, 1)
                    else:
                        # 异常持续中
                        new_duration = int(now - start_time) + 1
                        self._anomaly_event_active["high_latency"] = (True, start_time, new_duration)
                        
                        # 达到持续时间阈值才标记
                        if new_duration >= self._anomaly_min_duration_sec:
                            event_type = "high_latency"
                            event_desc = f"延迟 {metrics.latency_ms:.0f}ms (基准 {self._baseline_latency_ms:.0f}ms 的 {metrics.latency_ms/self._baseline_latency_ms:.1f}倍)"
                else:
                    # 延迟恢复正常，重置状态
                    self._anomaly_event_active["high_latency"] = (False, 0.0, 0)
            
            # 动态高丢包检测
            if not event_type and self._baseline_loss_pct >= 0:
                threshold = max(self._baseline_loss_pct * self._anomaly_threshold_multiplier, 5.0)  # 至少5%
                if metrics.loss_pct > threshold:
                    is_active, start_time, duration = self._anomaly_event_active["high_loss"]
                    if not is_active:
                        self._anomaly_event_active["high_loss"] = (True, now, 1)
                    else:
                        new_duration = int(now - start_time) + 1
                        self._anomaly_event_active["high_loss"] = (True, start_time, new_duration)
                        
                        if new_duration >= self._anomaly_min_duration_sec:
                            event_type = "high_loss"
                            event_desc = f"丢包 {metrics.loss_pct:.1f}% (基准 {self._baseline_loss_pct:.1f}% 的 {metrics.loss_pct/max(self._baseline_loss_pct, 0.1):.1f}倍)"
                else:
                    self._anomaly_event_active["high_loss"] = (False, 0.0, 0)
        
        # Step 3: 写入图表
        self.throughput_chart.append(
            {
                "上行": max(metrics.up_bps, 0.0) / 1_000_000,
                "下行": max(metrics.down_bps, 0.0) / 1_000_000,
            }
        )
        
        # 写入延迟图表
        if metrics.application_status == "FLOW_STALL" and not event_type:
            event_type = "disconnect"
            event_desc = metrics.application_reason or "应用数据流中断"

        if event_type in ("high_latency", "disconnect"):
            self.latency_chart.append(
                {"延迟": self._latency_value_for_chart(metrics.latency_ms)},
                event_type=event_type,
                event_desc=event_desc
            )
        else:
            self.latency_chart.append({"延迟": self._latency_value_for_chart(metrics.latency_ms)})
        
        # 写入丢包图表
        if event_type == "high_loss":
            self.loss_chart.append(
                {"丢包": float(metrics.loss_pct)},
                event_type=event_type,
                event_desc=event_desc
            )
        else:
            self.loss_chart.append({"丢包": float(metrics.loss_pct)})
    
    def _update_baseline(self, metrics: CurrentMetrics) -> None:
        """更新基准值（正常网络状况的平均值）。
        
        使用正常样本（丢包<5%, 延迟<100ms）计算滚动平均值。
        """
        # 只使用正常样本更新基准
        is_normal = (metrics.loss_pct < 5.0 and 
                    metrics.latency_ms is not None and 
                    metrics.latency_ms < 100.0)
        
        if is_normal:
            self._baseline_samples += 1
            
            # 延迟基准：指数移动平均
            if metrics.latency_ms is not None:
                if self._baseline_latency_ms is None:
                    self._baseline_latency_ms = float(metrics.latency_ms)
                else:
                    alpha = 0.1  # 缓慢更新基准
                    self._baseline_latency_ms = (self._baseline_latency_ms * (1 - alpha) + 
                                                 float(metrics.latency_ms) * alpha)
            
            # 丢包基准：指数移动平均
            alpha = 0.1
            self._baseline_loss_pct = (self._baseline_loss_pct * (1 - alpha) + 
                                       float(metrics.loss_pct) * alpha)
        
        # 如果一直没有正常样本，使用当前值作为初始基准（前10个样本）
        if self._baseline_samples < 10:
            if self._baseline_latency_ms is None and metrics.latency_ms is not None:
                self._baseline_latency_ms = float(metrics.latency_ms)
            if metrics.latency_ms is not None:
                self._baseline_latency_ms = (self._baseline_latency_ms or float(metrics.latency_ms) * 0.7 + 
                                            float(metrics.latency_ms) * 0.3)

    def _latency_value_for_chart(self, latency_ms: float | None) -> float:
        """返回用于折线图的延迟值（可选去抖）。

        说明：
        - 右侧实时指标仍显示原始延迟，不做平滑；
        - 图表中断样本(None)不直接记为 0，避免制造非真实尖峰。
        """
        # 不可用样本：沿用上一有效值，避免图表突然掉到 0 造成视觉误抖
        if latency_ms is None:
            self._latency_ema_ms = None
            return chart_latency_value(None)

        raw = float(max(latency_ms, 0.0))
        if self._latency_ema_ms is None:
            self._latency_ema_ms = raw
            return raw

        if not self.dejitter_var.get():
            self._latency_ema_ms = raw
            return raw

        # 自适应 EMA：小波动更平滑，大波动保留更多真实变化
        delta = abs(raw - self._latency_ema_ms)
        if delta <= 12:
            alpha = 0.2
        elif delta <= 35:
            alpha = 0.35
        else:
            alpha = 0.55

        self._latency_ema_ms = self._latency_ema_ms + alpha * (raw - self._latency_ema_ms)
        return float(self._latency_ema_ms)

    def _record_session(self, metrics: CurrentMetrics) -> None:
        """记录当前一秒数据，用于监听结束后生成报表。"""
        level, label = self._calc_strength_level(metrics)

        up_mbps = max(metrics.up_bps, 0.0) / 1_000_000
        down_mbps = max(metrics.down_bps, 0.0) / 1_000_000

        self._session_records.append(
            {
                "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "target": metrics.target_text,
                "up_mbps": up_mbps,
                "down_mbps": down_mbps,
                "latency_ms": metrics.latency_ms,
                "loss_pct": metrics.loss_pct,
                "ip": metrics.ip,
                "location": metrics.location,
                "strength_level": level,
                "strength_text": label,
            }
        )

        # 会话统计聚合（完整会话口径，不依赖 _session_records 长度）
        self._session_sample_count += 1
        self._session_sum_up_mbps += up_mbps
        self._session_sum_down_mbps += down_mbps
        self._session_sum_loss_pct += float(metrics.loss_pct)

        if metrics.latency_ms is not None:
            self._session_sum_latency_ms += float(metrics.latency_ms)
            self._session_latency_count += 1

        if up_mbps > self._session_peak_up_mbps:
            self._session_peak_up_mbps = up_mbps
        if down_mbps > self._session_peak_down_mbps:
            self._session_peak_down_mbps = down_mbps

        self._session_sum_level += level
        self._session_level_counts[level] = self._session_level_counts.get(level, 0) + 1

    def _reset_fluctuation_stats(self) -> None:
        """重置网络波动统计（开始新会话时调用）。"""
        self._high_latency_frames = 0
        self._total_frames = 0
        self._high_latency_active_since = None
        self._high_latency_last_start = "-"
        self._high_latency_last_duration_sec = 0

        self._disconnect_active_since = None
        self._disconnect_last_start = "-"
        self._disconnect_last_duration_sec = 0

        self._loss_active_since = None
        self._loss_last_start = "-"
        self._loss_last_duration_sec = 0
        self._loss_peak_pct = 0.0

        self._unavailable_cause = "-"
        self._network_unavailable_since = None
        self._reconnect_count = 0
        self._reconnect_last_start = "-"
        self._reconnect_last_duration_sec = 0
        self._reconnect_max_duration_sec = 0
        self._reconnect_max_at = "-"

        self._health_state = "HEALTHY"
        self._down_fail_count = 0
        self._up_ok_count = 0
        self._refresh_fluctuation_labels()

    def _reset_anomaly_detection(self) -> None:
        """重置动态异常检测基准（开始新会话时调用）。"""
        self._baseline_latency_ms = None
        self._baseline_loss_pct = 0.0
        self._baseline_samples = 0
        self._anomaly_event_active = {
            "high_latency": (False, 0.0, 0),
            "high_loss": (False, 0.0, 0),
        }
        print("[异常检测] 基准值已重置，开始重新计算正常网络状况")

    def _update_fluctuation_stats(self, metrics: CurrentMetrics) -> None:
        """按每秒采样更新网络波动统计。"""
        now = time.time()
        self._total_frames += 1

        unavailable_cause, allow_eval, probe_ok = self._availability_context(metrics, now)
        self._unavailable_cause = unavailable_cause

        total_bps = max(metrics.up_bps + metrics.down_bps, 0.0)
        low_throughput = total_bps < self._down_bps_threshold
        recovery_throughput = total_bps > self._up_bps_threshold

        if allow_eval:
            # 网络健康状态机：只记录真实断连重连
            if self._health_state == "HEALTHY":
                if (not probe_ok) and low_throughput:
                    self._down_fail_count += 1
                    if self._down_fail_count >= self._down_confirm_seconds:
                        self._health_state = "DOWN"
                        self._network_unavailable_since = now
                        self._reconnect_last_start = datetime.fromtimestamp(now).strftime("%H:%M:%S")
                        self._down_fail_count = 0
                        self._up_ok_count = 0
                else:
                    self._down_fail_count = 0

            elif self._health_state == "DOWN":
                if probe_ok and recovery_throughput:
                    self._up_ok_count += 1
                    if self._up_ok_count >= self._up_confirm_seconds:
                        # 确认重连完成
                        duration = 0
                        if self._network_unavailable_since is not None:
                            duration = int(now - self._network_unavailable_since)
                        self._reconnect_count += 1
                        self._reconnect_last_duration_sec = duration
                        if duration >= self._reconnect_max_duration_sec:
                            self._reconnect_max_duration_sec = duration
                            self._reconnect_max_at = self._reconnect_last_start

                        self._network_unavailable_since = None
                        self._health_state = "HEALTHY"
                        self._down_fail_count = 0
                        self._up_ok_count = 0
                else:
                    self._up_ok_count = 0

        # 断网统计（仅统计真实网络不可用）
        is_disconnect = self._health_state == "DOWN"
        if is_disconnect:
            if self._disconnect_active_since is None:
                self._disconnect_active_since = self._network_unavailable_since or now
                self._disconnect_last_start = self._reconnect_last_start
        elif self._disconnect_active_since is not None:
            self._disconnect_last_duration_sec = int(now - self._disconnect_active_since)
            self._disconnect_active_since = None

        # 高延迟统计
        is_high_latency = metrics.latency_ms is not None and metrics.latency_ms >= self._high_latency_threshold_ms
        if is_high_latency:
            self._high_latency_frames += 1
            if self._high_latency_active_since is None:
                self._high_latency_active_since = now
                self._high_latency_last_start = datetime.fromtimestamp(now).strftime("%H:%M:%S")
        elif self._high_latency_active_since is not None:
            self._high_latency_last_duration_sec = int(now - self._high_latency_active_since)
            self._high_latency_active_since = None

        # 丢包事件统计
        has_loss = metrics.loss_pct > 0.0
        if has_loss:
            if self._loss_active_since is None:
                self._loss_active_since = now
                self._loss_last_start = datetime.fromtimestamp(now).strftime("%H:%M:%S")
                self._loss_peak_pct = metrics.loss_pct
            else:
                self._loss_peak_pct = max(self._loss_peak_pct, metrics.loss_pct)
        elif self._loss_active_since is not None:
            self._loss_last_duration_sec = int(now - self._loss_active_since)
            self._loss_active_since = None

        self._refresh_fluctuation_labels()

    def _availability_context(self, metrics: CurrentMetrics, now: float) -> tuple[str, bool, bool]:
        """返回不可用原因、是否允许判定网络、探测是否成功。"""
        capture_health: CaptureHealth = self.capture.health_snapshot()
        if not capture_health.running or capture_health.packet_errors > 0:
            return "软件采集异常", False, False

        probe_diag: ProbeDiagnostics = self.target_probe.get_diagnostics()
        if not probe_diag.running or not probe_diag.thread_alive:
            return "软件探测异常", False, False

        if not metrics.probe_target:
            return "无有效探测目标", False, False

        if (now - self._target_switched_at) < 2.0:
            return "目标切换预热", False, False

        if probe_diag.target and probe_diag.target != metrics.probe_target:
            return "目标切换同步中", False, False

        if probe_diag.last_update > 0 and (now - probe_diag.last_update) > 3.5:
            return "软件探测超时", False, False

        if metrics.application_status == "FLOW_STALL":
            # 游戏数据流中断不等同于本机网络不可达，不能写入“真实断网/重连”统计。
            return "应用数据流中断", False, True

        probe_ok = metrics.latency_ms is not None
        return ("正常" if probe_ok else "网络不可用"), True, probe_ok

    def _finalize_fluctuation_events(self) -> None:
        """会话结束时收口仍在进行中的事件。"""
        now = time.time()

        if self._health_state == "DOWN" and self._network_unavailable_since is not None:
            duration = int(now - self._network_unavailable_since)
            self._reconnect_count += 1
            self._reconnect_last_duration_sec = duration
            if duration >= self._reconnect_max_duration_sec:
                self._reconnect_max_duration_sec = duration
                self._reconnect_max_at = self._reconnect_last_start
            self._network_unavailable_since = None
            self._health_state = "HEALTHY"

        if self._high_latency_active_since is not None:
            self._high_latency_last_duration_sec = int(now - self._high_latency_active_since)
            self._high_latency_active_since = None

        if self._disconnect_active_since is not None:
            self._disconnect_last_duration_sec = int(now - self._disconnect_active_since)
            self._disconnect_active_since = None

        if self._loss_active_since is not None:
            self._loss_last_duration_sec = int(now - self._loss_active_since)
            self._loss_active_since = None

    def _refresh_fluctuation_labels(self) -> None:
        """刷新“网络波动统计”显示文本。"""
        high_ratio = (self._high_latency_frames / self._total_frames * 100.0) if self._total_frames > 0 else 0.0
        high_duration = self._high_latency_last_duration_sec
        if self._high_latency_active_since is not None:
            high_duration = int(time.time() - self._high_latency_active_since)

        disconnect_duration = self._disconnect_last_duration_sec
        if self._disconnect_active_since is not None:
            disconnect_duration = int(time.time() - self._disconnect_active_since)

        loss_duration = self._loss_last_duration_sec
        if self._loss_active_since is not None:
            loss_duration = int(time.time() - self._loss_active_since)

        self.high_latency_var.set(
            f"高延迟帧率：{high_ratio:.2f}% | 发生时间：{self._high_latency_last_start} | 持续时长：{high_duration}秒"
        )
        self.disconnect_var.set(
            f"断网时间：{self._disconnect_last_start} | 持续时长：{disconnect_duration}秒"
        )
        self.loss_event_var.set(
            f"丢包率：{self._loss_peak_pct:.1f}% | 丢包时间：{self._loss_last_start} | 持续时长：{loss_duration}秒"
        )
        self.unavailable_var.set(f"不可用原因：{self._unavailable_cause}")
        self.reconnect_var.set(
            "重连次数："
            f"{self._reconnect_count} | 最近重连：{self._reconnect_last_start} | "
            f"重连时长：{self._reconnect_last_duration_sec}秒 | "
            f"最长重连：{self._reconnect_max_duration_sec}秒（发生时间：{self._reconnect_max_at}）"
        )

    def _calc_strength_level(self, metrics: CurrentMetrics) -> tuple[int, str]:
        """计算网络强度等级（1~5）。"""
        score = 100.0

        if metrics.latency_ms is None:
            score -= 35
        else:
            score -= max(metrics.latency_ms - 20.0, 0.0) * 0.35

        if metrics.application_status == "FLOW_STALL":
            score -= 55
        elif metrics.application_status == "PATH_DEGRADED":
            score -= 20

        score -= metrics.loss_pct * 2.6
        score += min((metrics.down_bps / 1_000_000) * 1.5, 12.0)
        score = max(0.0, min(score, 100.0))

        if score >= 85:
            return 5, "极强"
        if score >= 70:
            return 4, "强"
        if score >= 55:
            return 3, "中"
        if score >= 35:
            return 2, "弱"
        return 1, "极弱"

    def _render_strength(self, level: int) -> None:
        """绘制 5 格网络强度条。"""
        self.strength_canvas.delete("all")

        active_colors = {
            1: "#e74c3c",
            2: "#e67e22",
            3: "#f1c40f",
            4: "#2ecc71",
            5: "#16a085",
        }
        color = active_colors.get(level, "#95a5a6")

        x = 6
        for idx in range(5):
            height = 8 + idx * 3
            y1 = 24 - height
            y2 = 24
            fill = color if idx < level else "#d8dde3"
            self.strength_canvas.create_rectangle(x, y1, x + 20, y2, fill=fill, outline="")
            x += 28

    def _start_monitoring(self) -> None:
        """开始监听；若当前为暂停状态则恢复。"""
        if self.monitor_state == "paused":
            self.monitor_state = "running"
            self.monitor_status_var.set("状态：监听中")
            self.pause_button.configure(text="暂停监听")
            self.start_button.configure(state="disabled")
            self.pause_button.configure(state="normal")
            self.stop_button.configure(state="normal")
            return

        if self.enable_timer_var.get():
            self._session_total_seconds = self._read_duration_seconds()
        else:
            self._session_total_seconds = 0
        self._session_active_seconds = 0
        self._session_records.clear()
        self._reset_session_aggregates()
        self._reset_fluctuation_stats()
        self._reset_anomaly_detection()

        # 开始新会话时清空图表历史
        self.throughput_chart.clear()
        self.latency_chart.clear()
        self.loss_chart.clear()
        self._latency_ema_ms = None
        self._primary_remote_state.clear()

        self.monitor_state = "running"
        self.monitor_status_var.set("状态：监听中")
        self.start_button.configure(state="disabled")
        self.pause_button.configure(state="normal", text="暂停监听")
        self.stop_button.configure(state="normal")
        
        # 激活专注模式（如果锁定了特定目标）
        self._enter_focused_mode()
        
        self._update_timer_labels()

    def _toggle_pause_monitoring(self) -> None:
        """暂停/继续监听。"""
        if self.monitor_state == "running":
            self.monitor_state = "paused"
            self.monitor_status_var.set("状态：已暂停")
            self.pause_button.configure(text="继续监听")
            self.start_button.configure(state="normal")
            return

        if self.monitor_state == "paused":
            self._start_monitoring()

    def _stop_monitoring(self, auto: bool = False) -> None:
        """结束监听并输出报表。"""
        if self.monitor_state not in ("running", "paused"):
            return

        self._finalize_fluctuation_events()
        self._refresh_fluctuation_labels()
        
        # 退出专注模式，恢复正常监控
        self._exit_focused_mode()

        self.monitor_state = "idle"
        self.monitor_status_var.set("状态：已结束")
        self.start_button.configure(state="normal")
        self.pause_button.configure(state="disabled", text="暂停监听")
        self.stop_button.configure(state="disabled")

        if self.enable_timer_var.get():
            self.timer_var.set("剩余：--:--")
        else:
            self.timer_var.set("剩余：手动结束")
        self._generate_report(auto=auto)

    def _read_duration_seconds(self) -> int:
        """读取用户设置的定时监听时长（秒）。"""
        try:
            value = int(float(self.duration_value_var.get()))
        except Exception:
            value = 30

        value = max(1, value)
        unit = self.duration_unit_var.get().strip()
        if unit == "小时":
            return value * 3600
        return value * 60

    def _update_timer_labels(self) -> None:
        """刷新状态栏中的剩余时间。"""
        if self._session_total_seconds <= 0:
            self.timer_var.set("剩余：手动结束")
            return

        remain = max(self._session_total_seconds - self._session_active_seconds, 0)
        minute, sec = divmod(remain, 60)
        hour, minute = divmod(minute, 60)
        if hour > 0:
            self.timer_var.set(f"剩余：{hour:02d}:{minute:02d}:{sec:02d}")
        else:
            self.timer_var.set(f"剩余：{minute:02d}:{sec:02d}")

    def _enter_focused_mode(self) -> None:
        """进入专注模式（锁定IP监听时启用，大幅降低内存占用）。"""
        # 检查用户是否启用了专注模式
        if not self.focused_mode_enabled_var.get():
            print("[专注模式] 用户已禁用，保持完整监控模式")
            return
        
        # 判断是否满足专注模式条件：有选定的PID或节点或自定义目标
        has_locked_target = False
        locked_pid = None
        locked_ip = ""
        
        if self._active_source == "process" and self.selected_pid:
            has_locked_target = True
            locked_pid = self.selected_pid
            # 获取当前锁定的IP（如果有手动锁定）
            manual_ip = self._process_manual_remote.get(self.selected_pid, "")
            if manual_ip:
                locked_ip = manual_ip
            elif self._last_metrics.probe_target:
                locked_ip = self._last_metrics.probe_target
        elif self._active_source == "node" and self.selected_node_name:
            has_locked_target = True
            node = self._find_node(self.selected_node_name)
            if node:
                locked_ip = node.host
        elif self._active_source == "lan" and self.selected_lan_ip:
            has_locked_target = True
            locked_ip = self.selected_lan_ip
        elif self._active_source == "custom" and self.applied_custom_target:
            has_locked_target = True
            locked_ip = self.applied_custom_target
        
        if not has_locked_target:
            return
        
        self._focused_mode = True
        self._focused_target_pid = locked_pid
        self._focused_target_ip = locked_ip
        self._original_process_interval = 12.0
        
        # 清理非目标进程的统计数据（释放内存）
        self._cleanup_non_target_stats()
        
        # 通知采集引擎进入专注模式
        if self.capture:
            self.capture.enter_focused_mode(locked_pid, locked_ip)
        
        # 暂停节点探测（节省资源）
        if self.node_probe:
            self.node_probe.stop()
        
            # 更新UI显示
            self.focused_mode_var.set("专注模式")
            print(f"[专注模式] 已激活 | 目标PID: {locked_pid} | 目标IP: {locked_ip}")
    
    def _exit_focused_mode(self) -> None:
        """退出专注模式，恢复正常监控。"""
        if not self._focused_mode:
            return
        
        self._focused_mode = False
        self._focused_target_pid = None
        self._focused_target_ip = ""
        
        # 恢复采集引擎正常模式
        if self.capture:
            self.capture.exit_focused_mode()
        
        # 恢复节点探测
        if self.node_probe:
            self.node_probe.start()
        
        # 恢复进程刷新间隔
        self._last_process_refresh = time.time()
        
        # 清除UI显示
        self.focused_mode_var.set("")
        
        print("[专注模式] 已退出，恢复正常监控")

    def _cleanup_non_target_stats(self) -> None:
        """清理非目标进程的统计数据，释放内存。"""
        target_pid = self._focused_target_pid
        target_ip = self._focused_target_ip
        
        if target_pid is None and not target_ip:
            return
        
        # 清理远端IP地理位置缓存（只保留目标IP相关的）
        keys_to_remove = []
        for ip in self._ip_location_cache:
            if target_ip and ip != target_ip:
                keys_to_remove.append(ip)
        for ip in keys_to_remove:
            self._ip_location_cache.pop(ip, None)
        
        # 清理主服务器状态（只保留目标PID）
        if target_pid is not None:
            keys_to_remove = [pid for pid in self._primary_remote_state if pid != target_pid]
            for pid in keys_to_remove:
                self._primary_remote_state.pop(pid, None)
        
        # 清理远端延迟缓存
        keys_to_remove = [ip for ip in self._remote_latency_cache if not target_ip or ip != target_ip]
        for ip in keys_to_remove:
            self._remote_latency_cache.pop(ip, None)
        
        print(f"[专注模式] 已清理非目标统计数据，释放内存")

    def _generate_report(self, auto: bool) -> None:
        """生成监听报表并落盘。"""
        if self._session_sample_count <= 0:
            messagebox.showinfo("监听结束", "本次会话没有可用数据，未生成报表。")
            return

        reason = "定时自动结束" if auto else "手动结束"
        want_save = messagebox.askyesno(
            "保存报表",
            f"{reason}。\n是否保存本次监听报表？\n选择“否”将不保存本次结果文件。",
        )
        if not want_save:
            messagebox.showinfo("监听结束", "已取消保存，本次未生成报表文件。")
            return

        report_time = datetime.now().strftime("%Y%m%d_%H%M%S")
        report_dir = Path("reports")
        report_dir.mkdir(parents=True, exist_ok=True)
        report_path = report_dir / f"report_{report_time}.txt"

        avg_up = self._session_sum_up_mbps / self._session_sample_count
        avg_down = self._session_sum_down_mbps / self._session_sample_count
        avg_lat = (
            self._session_sum_latency_ms / self._session_latency_count
            if self._session_latency_count > 0
            else 0.0
        )
        avg_loss = self._session_sum_loss_pct / self._session_sample_count
        avg_level = self._session_sum_level / self._session_sample_count

        latest_target = self._last_metrics.target_text or "-"
        latest_ip = self._last_metrics.ip or "-"
        latest_location = self._last_metrics.location or "未知"
        with report_path.open("w", encoding="utf-8") as fp:
            fp.write("网络监听会话报表\n")
            fp.write("=" * 42 + "\n")
            fp.write(f"生成时间：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            fp.write(f"监听目标：{latest_target}\n")
            fp.write(f"目标 IP：{latest_ip}\n")
            fp.write(f"目标归属地：{latest_location}\n")
            fp.write(f"采样点数：{self._session_sample_count}\n")
            fp.write(f"有效时长：{self._session_active_seconds} 秒\n\n")

            fp.write("核心统计\n")
            fp.write(f"- 平均上行：{avg_up:.2f} Mbps\n")
            fp.write(f"- 峰值上行：{self._session_peak_up_mbps:.2f} Mbps\n")
            fp.write(f"- 平均下行：{avg_down:.2f} Mbps\n")
            fp.write(f"- 峰值下行：{self._session_peak_down_mbps:.2f} Mbps\n")
            fp.write(f"- 平均延迟：{avg_lat:.2f} ms\n")
            fp.write(f"- 平均丢包：{avg_loss:.2f}%\n")
            fp.write(f"- 平均网络强度：{avg_level:.2f}/5\n\n")

            high_ratio = (self._high_latency_frames / self._total_frames * 100.0) if self._total_frames > 0 else 0.0
            fp.write("网络波动统计\n")
            fp.write(f"- 高延迟帧率：{high_ratio:.2f}%\n")
            fp.write(f"- 高延迟最近发生：{self._high_latency_last_start}\n")
            fp.write(f"- 高延迟持续时长：{self._high_latency_last_duration_sec} 秒\n")
            fp.write(f"- 断网最近发生：{self._disconnect_last_start}\n")
            fp.write(f"- 断网持续时长：{self._disconnect_last_duration_sec} 秒\n")
            fp.write(f"- 丢包峰值：{self._loss_peak_pct:.1f}%\n")
            fp.write(f"- 丢包最近发生：{self._loss_last_start}\n")
            fp.write(f"- 丢包持续时长：{self._loss_last_duration_sec} 秒\n")
            fp.write(f"- 最近不可用原因：{self._unavailable_cause}\n")
            fp.write(f"- 网络重连次数：{self._reconnect_count}\n")
            fp.write(f"- 最近重连发生时间：{self._reconnect_last_start}\n")
            fp.write(f"- 最近重连时长：{self._reconnect_last_duration_sec} 秒\n")
            fp.write(f"- 最长重连时长：{self._reconnect_max_duration_sec} 秒\n")
            fp.write(f"- 最长重连发生时间：{self._reconnect_max_at}\n\n")

            fp.write("强度等级分布（秒）\n")
            fp.write(f"- 1格（极弱）：{self._session_level_counts.get(1, 0)}\n")
            fp.write(f"- 2格（弱）：{self._session_level_counts.get(2, 0)}\n")
            fp.write(f"- 3格（中）：{self._session_level_counts.get(3, 0)}\n")
            fp.write(f"- 4格（强）：{self._session_level_counts.get(4, 0)}\n")
            fp.write(f"- 5格（极强）：{self._session_level_counts.get(5, 0)}\n")

        # AI 报表分析在后台执行，避免外部 API 阻塞 Tkinter 主线程。
        if self._session_ai_report_enabled and self.ai_config.enabled:
            high_ratio = (self._high_latency_frames / self._total_frames * 100.0) if self._total_frames > 0 else 0.0
            report_ctx = ReportContext(
                target_name=latest_target,
                target_ip=latest_ip,
                target_location=latest_location,
                sample_count=self._session_sample_count,
                duration_seconds=self._session_active_seconds,
                avg_up_mbps=avg_up,
                peak_up_mbps=self._session_peak_up_mbps,
                avg_down_mbps=avg_down,
                peak_down_mbps=self._session_peak_down_mbps,
                avg_latency_ms=avg_lat,
                avg_loss_pct=avg_loss,
                avg_strength_level=avg_level,
                high_latency_frame_pct=high_ratio,
                high_latency_last_start=self._high_latency_last_start,
                high_latency_last_duration_sec=self._high_latency_last_duration_sec,
                disconnect_last_start=self._disconnect_last_start,
                disconnect_last_duration_sec=self._disconnect_last_duration_sec,
                loss_peak_pct=self._loss_peak_pct,
                loss_last_start=self._loss_last_start,
                loss_last_duration_sec=self._loss_last_duration_sec,
                unavailable_cause=self._unavailable_cause,
                reconnect_count=self._reconnect_count,
                reconnect_last_duration_sec=self._reconnect_last_duration_sec,
                reconnect_max_duration_sec=self._reconnect_max_duration_sec,
                strength_distribution=dict(self._session_level_counts),
            )

            def append_ai_report() -> None:
                analysis_text = analyze_report(self.ai_config, report_ctx)
                heading = "AI 智能分析（失败）" if analysis_text.startswith("[AI 分析]") else "AI 智能分析报告"
                with report_path.open("a", encoding="utf-8") as fp:
                    fp.write("\n\n" + "=" * 42 + "\n")
                    fp.write(heading + "\n")
                    fp.write("=" * 42 + "\n")
                    fp.write(f"分析模型：{self.ai_config.model}\n")
                    fp.write(f"生成时间：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
                    fp.write(analysis_text or "模型未返回分析内容。")
                    fp.write("\n")

            Thread(target=append_ai_report, name="ai-report-analysis", daemon=True).start()

        # 构建结束消息
        end_message = (
            f"{reason}，已生成报表。\n"
            f"文件：{report_path}\n"
            f"平均下行：{avg_down:.2f} Mbps\n"
            f"平均延迟：{avg_lat:.2f} ms\n"
            f"平均丢包：{avg_loss:.2f}%"
        )

        if self._session_ai_report_enabled and self.ai_config.enabled:
            end_message += "\n\nAI 分析正在后台生成，完成后将追加到报表文件。"

        messagebox.showinfo("监听结束", end_message)

    def _resolve_target_ips(self, target: str) -> set[str]:
        """解析自定义目标为 IP 集合，并缓存 30 秒。"""
        target = target.strip()
        if not target:
            return set()

        now = time.time()
        should_refresh = target != self._last_resolve_target or now - self._last_resolve_at > 30
        if not should_refresh:
            return self._resolved_ips

        self._last_resolve_target = target
        self._last_resolve_at = now

        if self._is_ip_address(target):
            self._resolved_ips = {target}
            return self._resolved_ips

        self._resolved_ips = resolve_host_ips(target)
        return self._resolved_ips

    def _resolve_ip_location(self, ip: str) -> str:
        """根据 IP 获取归属地（异步），避免阻塞 UI 线程。"""
        if not ip:
            return "未知"

        with self._location_lock:
            cached = self._ip_location_cache.get(ip)
            if cached:
                return cached

            if ip in self._pending_location_queries:
                return "查询中"

            self._pending_location_queries.add(ip)

        # 后台查询，UI 线程先返回“查询中”
        Thread(target=self._lookup_location_worker, args=(ip,), daemon=True).start()
        return "查询中"

    def _lookup_location_worker(self, ip: str) -> None:
        """后台执行 IP 地理位置查询。"""
        location = lookup_ip_location(ip)
        with self._location_lock:
            self._ip_location_cache[ip] = location
            self._pending_location_queries.discard(ip)

    def _switch_to_process(self) -> None:
        """切换到按进程模式。"""
        self._active_source = "process"
        self.selected_node_name = None
        self.selected_lan_ip = ""
        self.selected_lan_mac = ""
        self.selected_lan_type = ""

    def _switch_to_custom(self) -> None:
        """切换到按域名/IP 模式。"""
        self._active_source = "custom"
        self.selected_node_name = None
        self.selected_lan_ip = ""
        self.selected_lan_mac = ""
        self.selected_lan_type = ""

    def _switch_to_lan(self) -> None:
        """切换到按局域网设备模式。"""
        self._active_source = "lan"
        self.selected_node_name = None

    def _on_target_switched(self, target_key: str) -> None:
        """监听对象切换时重置图表和波动统计。

        为避免列表刷新触发重复选中事件导致图表反复清空：
        - 只有 target_key 变化时才执行重置。
        """
        if not target_key:
            return
        if target_key == self._current_target_key:
            return

        self._current_target_key = target_key
        self._target_switched_at = time.time()
        self.throughput_chart.clear()
        self.latency_chart.clear()
        self.loss_chart.clear()
        self._latency_ema_ms = None
        self._primary_remote_state.clear()
        self._session_records.clear()
        self._reset_session_aggregates()
        self._reset_fluctuation_stats()

    def _reset_session_aggregates(self) -> None:
        """重置会话统计聚合值，避免长时间监听占用过多内存。"""
        self._session_sample_count = 0
        self._session_sum_up_mbps = 0.0
        self._session_sum_down_mbps = 0.0
        self._session_sum_loss_pct = 0.0
        self._session_sum_latency_ms = 0.0
        self._session_latency_count = 0
        self._session_peak_up_mbps = 0.0
        self._session_peak_down_mbps = 0.0
        self._session_sum_level = 0
        self._session_level_counts = {idx: 0 for idx in range(1, 6)}

    def _apply_custom_target(self) -> None:
        """应用自定义目标并切换到自定义模式。"""
        target = self.custom_target_var.get().strip()
        if not target:
            messagebox.showwarning("提示", "请输入要监听的 IP 或域名。")
            return

        self.mode_var.set("custom")
        self._switch_to_custom()
        self.applied_custom_target = target
        self._resolved_ips = self._resolve_target_ips(target)
        self._on_target_switched(self._build_target_key("custom", target))

    def _on_process_selected(self, _event: tk.Event) -> None:
        """处理进程选中事件。"""
        if self._updating_process_tree:
            return

        selected = self.process_tree.selection()
        if not selected:
            return
        try:
            new_pid = int(selected[0])
        except Exception:
            self.selected_pid = None
            return

        self.selected_pid = new_pid

        # 用户选中进程时，自动切回进程模式
        self.mode_var.set("process")
        self._switch_to_process()
        self._on_target_switched(self._build_target_key("process", str(new_pid)))
        self._render_process_remote_rows()

    def _on_process_click(self, event: tk.Event) -> str | None:
        """支持再次点击已选中进程时取消选择。"""
        # 仅处理点击数据行，点击表头不干预
        row_id = self.process_tree.identify_row(event.y)
        region = self.process_tree.identify("region", event.x, event.y)
        if not row_id or region != "cell":
            return None

        selected = self.process_tree.selection()
        if len(selected) == 1 and selected[0] == row_id:
            self.process_tree.selection_remove(row_id)
            self.selected_pid = None
            self._render_process_remote_rows()
            # 清空后保持当前模式不变，只更新右侧目标文字
            if self._active_source == "process":
                self._last_metrics = CurrentMetrics(
                    target_text="未选择进程",
                    up_bps=0.0,
                    down_bps=0.0,
                    latency_ms=None,
                    loss_pct=0.0,
                    ip="",
                    location="未知",
                    probe_target="",
                )
                self._render_metrics(self._last_metrics)
            return "break"

        return None

    def _on_process_remote_click(self, event: tk.Event) -> str | None:
        """支持再次点击已选远端时取消手动候选。"""
        if not self.selected_pid:
            return None

        row_id = self.process_remote_tree.identify_row(event.y)
        region = self.process_remote_tree.identify("region", event.x, event.y)
        if not row_id or region != "cell":
            return None

        values = self.process_remote_tree.item(row_id, "values")
        if not values:
            return None
        remote_ip = str(values[0])

        manual_ip = self._process_manual_remote.get(self.selected_pid, "")

        # 点击当前手动候选：取消候选
        if remote_ip == manual_ip:
            self.process_remote_tree.selection_remove(row_id)
            self._process_manual_remote.pop(self.selected_pid, None)
            self.after_idle(self._render_process_remote_rows)
            self.after_idle(self._refresh_current_metrics_now)
            return "break"

        # 点击其它远端：设置为手动候选
        self.process_remote_tree.selection_set(row_id)
        self._process_manual_remote[self.selected_pid] = remote_ip
        self.after_idle(self._render_process_remote_rows)
        self.after_idle(self._refresh_current_metrics_now)
        return "break"

        return None

    def _refresh_current_metrics_now(self) -> None:
        """在用户手动操作后立即刷新右侧当前指标。"""
        if self.monitor_state == "paused":
            return
        metrics = self._collect_current_metrics()
        self._last_metrics = metrics
        self._render_metrics(metrics)

    def _on_node_selected(self, _event: tk.Event) -> None:
        """处理节点选中事件：把当前监听来源切换为节点。"""
        selected = self.node_tree.selection()
        if not selected:
            return
        node_name = str(selected[0])
        self.selected_node_name = node_name
        self._active_source = "node"
        self._on_target_switched(self._build_target_key("node", node_name))

    def _on_lan_selected(self, _event: tk.Event) -> None:
        """处理局域网设备选中事件。"""
        if self._updating_lan_tree:
            return

        selected = self.lan_tree.selection()
        if not selected:
            return

        values = self.lan_tree.item(selected[0], "values")
        if len(values) >= 3:
            self.selected_lan_ip = str(values[0])
            self.selected_lan_mac = str(values[1])
            self.selected_lan_type = str(values[2])

        self.mode_var.set("lan")
        self._switch_to_lan()
        self._on_target_switched(self._build_target_key("lan", self.selected_lan_ip))

    def _on_lan_click(self, event: tk.Event) -> str | None:
        """支持再次点击已选局域网设备时取消选择。"""
        row_id = self.lan_tree.identify_row(event.y)
        region = self.lan_tree.identify("region", event.x, event.y)
        if not row_id or region != "cell":
            return None

        selected = self.lan_tree.selection()
        if len(selected) == 1 and selected[0] == row_id:
            self.lan_tree.selection_remove(row_id)
            self.selected_lan_ip = ""
            self.selected_lan_mac = ""
            self.selected_lan_type = ""

            if self._active_source == "lan":
                self._last_metrics = CurrentMetrics(
                    target_text="未选择局域网设备",
                    up_bps=0.0,
                    down_bps=0.0,
                    latency_ms=None,
                    loss_pct=0.0,
                    ip="",
                    location="局域网",
                    probe_target="",
                )
                self._render_metrics(self._last_metrics)
            return "break"

        return None

    @staticmethod
    def _build_target_key(mode: str, identifier: str) -> str:
        """构建监听对象唯一键。"""
        return f"{mode}:{(identifier or '').strip().lower()}"

    def _find_node(self, node_name: str) -> NodeDefinition | None:
        """根据节点名查找节点定义。"""
        for node in DEFAULT_NODES:
            if node.name == node_name:
                return node
        return None

    @staticmethod
    def _to_float(value: object) -> float:
        """安全转换为 float。"""
        if value is None:
            return 0.0
        try:
            if isinstance(value, (int, float, str)):
                return float(value)
            return 0.0
        except Exception:
            return 0.0

    @staticmethod
    def _to_int(value: object) -> int:
        """安全转换为 int。"""
        if value is None:
            return 0
        try:
            if isinstance(value, (int, float, str)):
                return int(value)
            return 0
        except Exception:
            return 0

    @staticmethod
    def _is_ip_address(value: str) -> bool:
        """判断字符串是否为 IPv4/IPv6。"""
        try:
            socket.inet_pton(socket.AF_INET, value)
            return True
        except OSError:
            pass
        try:
            socket.inet_pton(socket.AF_INET6, value)
            return True
        except OSError:
            return False

    def _on_close(self) -> None:
        """关闭应用并停止后台线程。"""
        # 应用退出前恢复系统默认电源策略
        if self._prevent_sleep_applied:
            self._apply_prevent_sleep_state(False)

        self.capture.stop()
        self.target_probe.stop()
        self.node_probe.stop()
        self.destroy()

    @staticmethod
    def _is_admin() -> bool:
        """判断当前进程是否管理员权限。"""
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
