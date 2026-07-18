from network_monitor.probe import TargetPingMonitor, TargetQuality


def test_stale_ping_result_is_not_applied_after_target_switch():
    monitor = TargetPingMonitor()
    monitor.set_target("new.example")

    monitor._apply_probe_result(
        "old.example",
        TargetQuality(latency_ms=12.0, loss_pct=0.0, success=True),
        now=10.0,
    )

    assert monitor.get_latest() == (None, 0.0)
