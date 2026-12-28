from __future__ import annotations

import argparse
import socket
import webbrowser
from pathlib import Path

from proxy_pool.scheduler import PoolManager
from proxy_pool.server import create_server


def find_free_port(host: str, preferred: int) -> int:
    for port in range(preferred, preferred + 50):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind((host, port))
                return port
            except OSError:
                continue
    return preferred


def main() -> None:
    parser = argparse.ArgumentParser(description="住宅代理池 · 轻量本地 Web 工作台")
    parser.add_argument("--config", default="sources.toml", help="sources.toml 路径")
    parser.add_argument("--host", default=None, help="监听地址")
    parser.add_argument("--port", type=int, default=None, help="监听端口")
    parser.add_argument("--no-browser", action="store_true", help="启动时不自动打开浏览器")
    parser.add_argument("--auto-run", action="store_true", help="启动后立即跑一轮采集与探测")
    args = parser.parse_args()

    base_dir = Path(__file__).resolve().parent
    config_path = Path(args.config)
    if not config_path.is_absolute():
        config_path = base_dir / config_path
    web_dir = base_dir / "web"

    import os
    manager = PoolManager(config_path)
    host = args.host or os.environ.get("RPP_HOST") or manager.settings.host
    port = args.port or int(os.environ.get("RPP_PORT") or 0) or find_free_port(host, manager.settings.port)
    url = f"http://{host}:{port}"

    server = create_server(manager, web_dir, host, port)
    print(f"============================================")
    print(f"  住宅代理池 · Residential Proxy Pool")
    print(f"  工作台地址: {url}")
    print(f"  数据库路径: {manager.db.db_path}")
    print(f"  配置文件  : {manager.config_path}")
    print(f"  按 Ctrl+C 停止服务")
    print(f"============================================")

    if args.auto_run:
        manager.start_pipeline(trigger="自动流水线")
    if not args.no_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n正在退出...")
    finally:
        manager.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
