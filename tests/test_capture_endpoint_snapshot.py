from network_monitor.capture import WinDivertCaptureEngine
from network_monitor.flow_health import EndpointKey


def test_capture_engine_exposes_endpoint_snapshot():
    engine = WinDivertCaptureEngine()
    key = EndpointKey(pid=9, protocol=17, remote_ip="203.0.113.8", remote_port=27015)

    engine.record_endpoint_packet(key, timestamp=1.0, direction="down", payload_bytes=120)
    engine.record_endpoint_packet(key, timestamp=1.5, direction="up", payload_bytes=60)

    snapshot = engine.endpoint_snapshot(now=2.0)

    assert snapshot[key].packet_count == 2
    assert snapshot[key].up_bytes == 60
    assert snapshot[key].down_bytes == 120
