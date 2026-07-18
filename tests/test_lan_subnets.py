import ipaddress

from network_monitor.system_info import (
    _is_private_unicast_ipv4,
    enumerate_network_hosts,
    network_from_ip_prefix,
)


def test_network_from_ip_prefix_uses_real_prefix_length():
    assert network_from_ip_prefix("10.20.30.40", 16) == ipaddress.ip_network("10.20.0.0/16")


def test_enumerate_network_hosts_excludes_local_network_and_broadcast():
    hosts = enumerate_network_hosts(
        ipaddress.ip_network("192.168.1.0/30"),
        local_ips={"192.168.1.1"},
    )

    assert hosts == ["192.168.1.2"]


def test_link_local_apipa_address_is_not_a_scannable_lan_host():
    assert not _is_private_unicast_ipv4("169.254.123.137")
