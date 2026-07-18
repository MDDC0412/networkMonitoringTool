from network_monitor.ui import NetworkMonitorApp


def test_apply_lan_discovery_result_updates_state_on_ui_thread():
    app = NetworkMonitorApp.__new__(NetworkMonitorApp)
    app._lan_discovery_in_progress = True
    app._last_lan_refresh = 0.0
    rendered = []
    app._render_lan_rows = lambda: rendered.append(True)

    app._apply_lan_discovery_result([("192.168.1.9", "aa-bb-cc-dd-ee-ff", "终端设备")])

    assert app.lan_devices == [("192.168.1.9", "aa-bb-cc-dd-ee-ff", "终端设备")]
    assert not app._lan_discovery_in_progress
    assert rendered == [True]
