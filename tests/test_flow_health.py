import pytest

from network_monitor.flow_health import EndpointKey, EndpointTelemetryStore


def test_endpoint_store_tracks_rates_and_packet_gap():
    store = EndpointTelemetryStore(window_size=4, stale_after_sec=30.0)
    key = EndpointKey(pid=42, protocol=17, remote_ip="203.0.113.10", remote_port=27015)

    store.record_packet(key, timestamp=1.0, direction="down", payload_bytes=100)
    store.record_packet(key, timestamp=1.2, direction="up", payload_bytes=40)
    store.record_packet(key, timestamp=1.8, direction="down", payload_bytes=200)

    item = store.snapshot(now=2.0)[key]
    assert item.packet_count == 3
    assert item.down_bytes == 300
    assert item.up_bytes == 40
    assert item.last_packet_gap_sec == pytest.approx(0.6)
    assert item.max_packet_gap_sec == pytest.approx(0.6)


def test_endpoint_store_drops_stale_endpoints():
    store = EndpointTelemetryStore(window_size=4, stale_after_sec=5.0)
    key = EndpointKey(pid=7, protocol=6, remote_ip="198.51.100.5", remote_port=443)
    store.record_packet(key, timestamp=1.0, direction="down", payload_bytes=20)

    snapshot = store.snapshot(now=7.0)

    assert snapshot == {}
