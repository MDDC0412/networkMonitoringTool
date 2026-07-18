from network_monitor.system_info import merge_lan_devices


def test_merge_keeps_reachable_device_without_mac():
    merged = merge_lan_devices(
        arp_items=[("192.168.1.2", "aa-bb-cc-dd-ee-ff", "dynamic")],
        neighbor_items=[("192.168.1.2", "", "reachable")],
        probe_items=[("192.168.1.3", "", "reachable")],
    )

    assert merged["192.168.1.2"][:2] == ("192.168.1.2", "aa-bb-cc-dd-ee-ff")
    assert merged["192.168.1.3"] == ("192.168.1.3", "", "reachable")
