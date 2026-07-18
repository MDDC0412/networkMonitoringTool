from __future__ import annotations

from collections import deque
import tkinter as tk
from tkinter import ttk


class RealtimeChart(ttk.Frame):
    """轻量实时折线图组件（基于 Tkinter Canvas）。

    设计要点：
    - 使用 deque 保存固定长度时间序列，天然支持滑动窗口；
    - 每次 append 后立即重绘，满足 1 秒刷新；
    - 通过 fixed_y_max 支持固定纵轴（如丢包率 0-100%）。
    """

    MIN_CANVAS_HEIGHT = 170

    def __init__(
        self,
        master: tk.Misc,
        title: str,
        series: list[tuple[str, str]],
        max_points: int = 1800,
        fixed_y_max: float | None = None,
        unit: str = "",
    ) -> None:
        super().__init__(master)
        self.title = title
        self.series_meta = series
        self.max_points = max_points
        self.fixed_y_max = fixed_y_max
        self.unit = unit

        self.series_data: dict[str, deque[float]] = {
            name: deque(maxlen=max_points) for name, _ in series
        }
        
        # 异常事件标记列表：(全局序列号, 事件类型, 描述)
        # 使用全局序列号而非 deque 索引，确保数据滑动后仍能正确定位
        # 事件类型: "high_loss"(高丢包), "high_latency"(高延迟), "disconnect"(断网)
        self._event_markers: deque[tuple[int, str, str]] = deque(maxlen=max_points)
        
        # 全局序列号计数器，每 append 一个数据点递增
        self._global_sequence: int = 0

        self._title_label = ttk.Label(self, text=title)
        self._title_label.pack(anchor="w", padx=4, pady=(0, 2))

        self.canvas = tk.Canvas(
            self,
            height=self.MIN_CANVAS_HEIGHT,
            bg="#0f1720",
            highlightthickness=0,
        )
        self.canvas.pack(fill="both", expand=True)
        self.canvas.bind("<Configure>", lambda _event: self.redraw())

    def append(self, values: dict[str, float], event_type: str = "", event_desc: str = "") -> None:
        """写入一帧数据并触发重绘。
        
        Args:
            values: 各系列的数据值
            event_type: 异常事件类型 ("high_loss", "high_latency", "disconnect", "")
            event_desc: 事件描述
        """
        for name, _color in self.series_meta:
            self.series_data[name].append(float(values.get(name, 0.0)))
        
        # 记录异常事件（使用全局序列号而非 deque 索引）
        if event_type:
            self._event_markers.append((self._global_sequence, event_type, event_desc))
        
        # 递增全局序列号
        self._global_sequence += 1
        
        self.redraw()

    def clear(self) -> None:
        """清空图表数据并立即重绘。"""
        for name, _color in self.series_meta:
            self.series_data[name].clear()
        self._event_markers.clear()
        self._global_sequence = 0
        self.redraw()

    def redraw(self) -> None:
        """重绘网格、曲线、图例与角标。"""
        width = max(self.canvas.winfo_width(), 40)
        height = max(self.canvas.winfo_height(), 60)

        self.canvas.delete("all")
        self.canvas.create_rectangle(0, 0, width, height, fill="#0f1720", outline="")

        max_value = self.fixed_y_max
        if max_value is None:
            # 自适应纵轴：取当前窗口最大值并留 15% 余量
            max_value = 1.0
            for name, _ in self.series_meta:
                if self.series_data[name]:
                    max_value = max(max_value, max(self.series_data[name]))
            max_value = max_value * 1.15

        max_value = max(max_value, 1e-6)

        # 左侧预留更宽空间用于显示 Y 轴刻度值
        left_pad = 62
        right_pad = 8
        top_pad = 30
        bottom_pad = 30
        plot_width = max(width - left_pad - right_pad, 10)
        plot_height = max(height - top_pad - bottom_pad, 10)
        
        # 计算 X 轴步长（用于事件标记定位）
        data_len = len(self.series_data[self.series_meta[0][0]]) if self.series_meta else 0
        step_x = plot_width / max(self.max_points - 1, 1)
        start_offset = self.max_points - data_len

        grid_color = "#2c3e50"
        label_color = "#95a8bb"

        # Y 轴网格与左侧刻度标签（0~max_value）
        for i in range(0, 6):
            ratio = i / 5
            y = top_pad + ratio * plot_height
            value = (1.0 - ratio) * max_value
            self.canvas.create_line(left_pad, y, left_pad + plot_width, y, fill=grid_color, width=1)
            self.canvas.create_text(
                left_pad - 6,
                y,
                text=f"{value:.1f}",
                anchor="e",
                fill=label_color,
                font=("Segoe UI", 8),
            )

        # 绘制左侧 Y 轴线
        self.canvas.create_line(left_pad, top_pad, left_pad, top_pad + plot_height, fill=grid_color, width=1)

        # X 轴刻度（时间，从左到右：30 -> 5 分钟）
        x_ticks_min = [30, 25, 20, 15, 10, 5]
        for minute_left in x_ticks_min:
            ratio = (30.0 - float(minute_left)) / 30.0
            x = left_pad + ratio * plot_width

            # 竖向网格线
            self.canvas.create_line(x, top_pad, x, top_pad + plot_height, fill=grid_color, width=1)

            # 底部刻度文本
            self.canvas.create_text(
                x,
                top_pad + plot_height + 12,
                text=f"{minute_left}分钟",
                anchor="n",
                fill=label_color,
                font=("Segoe UI", 8),
            )

        # X 轴底线
        self.canvas.create_line(
            left_pad,
            top_pad + plot_height,
            left_pad + plot_width,
            top_pad + plot_height,
            fill=grid_color,
            width=1,
        )

        # 右侧当前时刻标记
        self.canvas.create_text(
            left_pad + plot_width,
            top_pad + plot_height + 12,
            text="当前",
            anchor="n",
            fill="#6f889e",
            font=("Segoe UI", 8),
        )

        for idx, (name, color) in enumerate(self.series_meta):
            data = list(self.series_data[name])
            if len(data) < 2:
                continue

            points: list[float] = []
            # 横轴总长度固定为 max_points，未填满数据时从右侧向左补齐
            step_x = plot_width / max(self.max_points - 1, 1)
            start_offset = self.max_points - len(data)

            # 性能优化：点数远大于像素宽度时按像素级抽样，减少 Canvas 绘制负担
            max_draw_points = max(int(plot_width), 80)
            data_len = len(data)
            if data_len > max_draw_points:
                step = data_len / max_draw_points
                sample_indices = [min(int(i * step), data_len - 1) for i in range(max_draw_points)]
            else:
                sample_indices = list(range(data_len))

            for i in sample_indices:
                value = data[i]
                x = left_pad + (start_offset + i) * step_x
                y_ratio = min(max(value / max_value, 0.0), 1.0)
                y = top_pad + (1.0 - y_ratio) * plot_height
                points.extend([x, y])

            self.canvas.create_line(
                points,
                fill=color,
                width=2,
                smooth=False,
            )

            legend_x = left_pad + 6 + idx * 140
            legend_y = 8
            self.canvas.create_rectangle(
                legend_x,
                legend_y,
                legend_x + 10,
                legend_y + 10,
                fill=color,
                outline="",
            )
            self.canvas.create_text(
                legend_x + 16,
                legend_y + 5,
                text=name,
                anchor="w",
                fill="#dbe4ee",
                font=("Segoe UI", 9),
            )

        # 右上角优先显示“最新值”，与右侧当前指标保持同口径，避免误解
        latest_parts: list[str] = []
        for name, _ in self.series_meta:
            data = self.series_data[name]
            if data:
                latest_parts.append(f"{name}:{data[-1]:.2f}{self.unit}")

        latest_text = "  ".join(latest_parts) if latest_parts else "最新: -"
        self.canvas.create_text(
            width - 6,
            8,
            text=latest_text,
            anchor="ne",
            fill="#dbe4ee",
            font=("Segoe UI Semibold", 11),
        )

        # 右上角第二行显示当前纵轴上限（便于判断曲线比例）
        self.canvas.create_text(
            width - 6,
            22,
            text=f"量程上限:{max_value:.1f}{self.unit}",
            anchor="ne",
            fill="#9ab0c5",
            font=("Segoe UI", 9),
        )

        # 绘制异常事件标记
        self._draw_event_markers(left_pad, top_pad, plot_width, plot_height, step_x, max_value)

        # 左下角补充时间方向说明
        self.canvas.create_text(
            left_pad,
            height - 4,
            text="时间轴：左旧右新",
            anchor="sw",
            fill="#6f889e",
            font=("Segoe UI", 8),
        )

    def _draw_event_markers(
        self,
        left_pad: int,
        top_pad: int,
        plot_width: int,
        plot_height: int,
        step_x: float,
        max_value: float
    ) -> None:
        """在图表上绘制异常事件标记。

        关键逻辑：
        1. 全局序列号表示数据点的绝对时间顺序（0, 1, 2, ...）
        2. 当前显示的数据范围：[current_start_seq, current_start_seq + data_len - 1]
        3. 事件位置 = (event_seq - current_start_seq + start_offset) * step_x

        Args:
            left_pad: 左侧留白
            top_pad: 顶部留白
            plot_width: 绘图区宽度
            plot_height: 绘图区高度
            step_x: X轴步长
            max_value: Y轴最大值
        """
        if not self._event_markers:
            return

        data_len = len(self.series_data[self.series_meta[0][0]]) if self.series_meta else 0
        if data_len == 0:
            return

        start_offset = self.max_points - data_len

        # 计算当前显示数据的起始全局序列号
        # 如果总数据量 <= max_points，起始序列号为 0
        # 如果总数据量 > max_points，起始序列号为 _global_sequence - data_len
        if self._global_sequence <= self.max_points:
            current_start_seq = 0
        else:
            current_start_seq = self._global_sequence - data_len

        # 事件类型颜色映射
        color_map = {
            "high_loss": "#e74c3c",      # 红色 - 高丢包
            "high_latency": "#f39c12",   # 橙色 - 高延迟
            "disconnect": "#9b59b6",     # 紫色 - 断网
        }

        for event_seq, event_type, event_desc in self._event_markers:
            # 检查事件是否在当前显示范围内
            if event_seq < current_start_seq or event_seq >= current_start_seq + data_len:
                continue

            # 计算事件在图表中的相对位置（0 到 data_len-1）
            relative_idx = event_seq - current_start_seq

            # 计算 x 坐标（加上 start_offset 实现右对齐）
            x = left_pad + (start_offset + relative_idx) * step_x

            # 只在可视范围内绘制
            if x < left_pad or x > left_pad + plot_width:
                continue

            # 获取事件颜色
            color = color_map.get(event_type, "#95a8bb")

            # 绘制垂直虚线标记
            self.canvas.create_line(
                x, top_pad,
                x, top_pad + plot_height,
                fill=color,
                width=1,
                dash=(3, 3)  # 虚线
            )

            # 在顶部绘制三角形标记
            triangle_size = 6
            self.canvas.create_polygon(
                x, top_pad - 2,
                x - triangle_size, top_pad - 2 - triangle_size,
                x + triangle_size, top_pad - 2 - triangle_size,
                fill=color,
                outline=""
            )
