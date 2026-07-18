from network_monitor.flow_health import (
    EndpointTelemetry,
    chart_latency_value,
    evaluate_application_health,
)
from network_monitor.capture import SampleSnapshot
from network_monitor.ui import NetworkMonitorApp
from network_monitor.flow_health import EndpointKey


def _telemetry(last_up: float, last_down: float) -> EndpointTelemetry:
    return EndpointTelemetry(
        packet_count=30,
        up_packet_count=15,
        down_packet_count=15,
        up_bytes=2_000,
        down_bytes=4_000,
        first_seen=1.0,
        last_seen=max(last_up, last_down),
        last_up_seen=last_up,
        last_down_seen=last_down,
        last_packet_gap_sec=0.3,
        max_packet_gap_sec=3.0,
    )


def test_path_ping_can_be_normal_while_application_flow_is_stalled():
    health = evaluate_application_health(
        _telemetry(last_up=10.0, last_down=10.0),
        now=13.0,
        path_rtt_ms=35.0,
        stall_threshold_sec=2.0,
    )

    assert health.status == "FLOW_STALL"
    assert health.path_rtt_ms == 35.0
    assert health.stall_ms == 3000


def test_healthy_bidirectional_flow_is_not_marked_stalled():
    health = evaluate_application_health(
        _telemetry(last_up=12.8, last_down=12.7),
        now=13.0,
        path_rtt_ms=35.0,
        stall_threshold_sec=2.0,
    )

    assert health.status == "HEALTHY"
    assert health.stall_ms == 0


def test_unavailable_latency_is_not_carried_into_next_chart_sample():
    assert chart_latency_value(None, previous_value=180.0) == 0.0
    assert chart_latency_value(42.0, previous_value=180.0) == 42.0


def test_process_metrics_health_uses_flow_stall_even_when_path_ping_is_normal():
    key = EndpointKey(99, 17, "203.0.113.20", 30000)
    snapshot = SampleSnapshot(
        dt=1.0,
        pid_rates={},
        remote_rates={},
        pid_remote_rates={},
        endpoint_telemetry={key: _telemetry(last_up=10.0, last_down=10.0)},
    )

    health = NetworkMonitorApp._assess_process_application_health(
        pid=99,
        probe_target="203.0.113.20",
        selected_endpoint=None,
        snapshot=snapshot,
        path_rtt_ms=35.0,
    )

    assert health.status == "FLOW_STALL"


def test_process_health_keeps_selected_port_isolated_from_same_ip_control_flow():
    game_key = EndpointKey(99, 17, "203.0.113.20", 30000)
    control_key = EndpointKey(99, 6, "203.0.113.20", 443)
    snapshot = SampleSnapshot(
        dt=1.0,
        pid_rates={},
        remote_rates={},
        pid_remote_rates={},
        endpoint_telemetry={
            game_key: _telemetry(last_up=10.0, last_down=10.0),
            control_key: _telemetry(last_up=12.9, last_down=12.8),
        },
    )

    health = NetworkMonitorApp._assess_process_application_health(
        pid=99,
        probe_target="203.0.113.20",
        selected_endpoint=game_key,
        snapshot=snapshot,
        path_rtt_ms=35.0,
    )

    assert health.status == "FLOW_STALL"
