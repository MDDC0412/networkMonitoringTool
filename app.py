from network_monitor.ui import NetworkMonitorApp


def main() -> None:
    # 程序入口：创建主窗口并进入 Tk 事件循环
    app = NetworkMonitorApp()
    app.mainloop()


if __name__ == "__main__":
    main()
