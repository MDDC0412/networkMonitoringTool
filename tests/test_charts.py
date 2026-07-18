from network_monitor.charts import RealtimeChart


def test_realtime_chart_declares_minimum_observable_canvas_height():
    assert RealtimeChart.MIN_CANVAS_HEIGHT >= 170
