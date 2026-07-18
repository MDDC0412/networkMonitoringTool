from queue import Queue

from network_monitor.ui import NetworkMonitorApp


def test_ui_consumes_ai_result_from_queue_on_main_thread():
    app = NetworkMonitorApp.__new__(NetworkMonitorApp)
    app._ai_result_queue = Queue()
    applied = []
    app._finish_ai_network_diagnosis = lambda text, error, *, interactive: applied.append(
        (text, error, interactive)
    )
    app._ai_result_queue.put(("诊断完成", "", False))

    app._process_ai_results()

    assert applied == [("诊断完成", "", False)]
