from network_monitor.flow_health import (
    EndpointAssessment,
    EndpointKey,
    EndpointRanker,
    EndpointTelemetry,
)
from network_monitor.ui import NetworkMonitorApp


def _telemetry(
    up: int,
    down: int,
    first: float = 0.0,
    last: float = 10.0,
    packet_count: int = 20,
) -> EndpointTelemetry:
    return EndpointTelemetry(
        packet_count=packet_count,
        up_bytes=up,
        down_bytes=down,
        first_seen=first,
        last_seen=last,
        last_packet_gap_sec=0.2,
        max_packet_gap_sec=0.8,
    )


def test_data_endpoint_outscores_control_endpoint():
    ranker = EndpointRanker()
    data_key = EndpointKey(1, 17, "203.0.113.10", 30000)
    control_key = EndpointKey(1, 17, "203.0.113.11", 443)

    assessments = ranker.rank(
        {
            data_key: _telemetry(2_000_000, 20_000_000),
            control_key: _telemetry(1_000, 4_000, packet_count=2),
        },
        now=10.0,
    )

    assert assessments[0].key == data_key
    assert assessments[0].role == "data"
    assert assessments[0].score > assessments[1].score


def test_low_bitrate_but_frequent_bidirectional_udp_is_data_candidate():
    ranker = EndpointRanker()
    key = EndpointKey(4, 17, "203.0.113.40", 27015)

    assessment = ranker.assess(key, _telemetry(2_000, 12_000, packet_count=60), now=10.0)

    assert assessment.role == "data"


def test_candidate_must_lead_for_three_samples_before_switching():
    ranker = EndpointRanker()
    current = EndpointKey(2, 17, "198.51.100.1", 4000)
    challenger = EndpointKey(2, 17, "198.51.100.2", 4000)
    snapshot = {
        current: _telemetry(1_000_000, 1_000_000),
        challenger: _telemetry(5_000_000, 12_000_000),
    }

    assert ranker.choose(snapshot, now=10.0, current=current) == current
    assert ranker.choose(snapshot, now=11.0, current=current) == current
    assert ranker.choose(snapshot, now=12.0, current=current) == challenger


def test_process_target_selection_prefers_ranked_data_endpoint():
    app = NetworkMonitorApp.__new__(NetworkMonitorApp)
    app._process_manual_remote = {}
    app._selected_endpoint_by_pid = {}
    app._endpoint_ranker = EndpointRanker()
    data_key = EndpointKey(3, 17, "203.0.113.30", 27015)
    control_key = EndpointKey(3, 17, "203.0.113.31", 443)

    target, source = app._choose_process_probe_target(
        3,
        {},
        {
            data_key: _telemetry(3_000_000, 18_000_000),
            control_key: _telemetry(1_000, 5_000),
        },
    )

    assert target == "203.0.113.30"
    assert source == "ranked"
