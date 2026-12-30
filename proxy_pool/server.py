from __future__ import annotations

import json
import mimetypes
import os
import subprocess
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .scheduler import PoolManager, export_rows_to_bytes


def _detect_local_ipv4s() -> list[str]:
    ips: list[str] = []
    # Pure-Python Linux interface scan (works in slim Docker containers without `hostname -I`)
    fib = Path("/proc/net/fib_trie")
    if fib.is_file():
        try:
            prev = ""
            for line in fib.read_text("utf-8", "replace").splitlines():
                if "/32 host LOCAL" in line:
                    m = prev.strip().lstrip("|+-- ").strip()
                    if m and m.count(".") == 3 and not m.startswith(("127.", "0.")):
                        if m not in ips:
                            ips.append(m)
                prev = line
        except Exception:
            pass
    return ips


def _get_gateway_endpoints() -> list[dict[str, str]]:
    ips = _detect_local_ipv4s()
    lan_ip = (os.environ.get("RPP_LAN_IP") or "").strip() or next((x for x in ips if x.startswith("192.168.")), "")
    internal_ip = (os.environ.get("RPP_INTERNAL_IP") or "").strip() or next((x for x in ips if x.startswith(("172.", "10."))), "")
    in_docker = Path("/.dockerenv").exists()
    container_name = (os.environ.get("RPP_CONTAINER_NAME") or "").strip() or ("residential-proxy-pool" if in_docker else "")

    out: list[dict[str, str]] = []
    if lan_ip:
        out.append({"key": "lan", "label": "局域网", "host": lan_ip})
    if internal_ip:
        out.append({"key": "internal", "label": "内网", "host": internal_ip})
    if container_name:
        out.append({"key": "container", "label": "容器名", "host": container_name})
    return out


def _open_in_os(target: Path) -> None:
    if sys.platform == "win32":
        os.startfile(str(target))  # type: ignore[attr-defined]
    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(target)])
    else:
        subprocess.Popen(["xdg-open", str(target)])


def make_handler(manager: PoolManager, web_dir: Path):
    web_dir = web_dir.resolve()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            # Keep console quiet during normal polling
            return

        def _get_session_cookie(self) -> str:
            raw_cookie = self.headers.get("Cookie", "")
            for part in raw_cookie.split(";"):
                if "=" in part:
                    k, v = part.strip().split("=", 1)
                    if k.strip() == "rpp_session":
                        return v.strip()
            return ""

        def _is_authorized(self) -> bool:
            if not manager.is_panel_auth_enabled():
                return True
            return manager.verify_session_token(self._get_session_cookie())

        def _send_json(self, payload: Any, status: int = 200, set_cookie: str | None = None) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            if set_cookie is not None:
                self.send_header("Set-Cookie", set_cookie)
            self.end_headers()
            self.wfile.write(raw)

        def _send_bytes(
            self,
            data: bytes,
            content_type: str,
            status: int = 200,
            filename: str | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            self.wfile.write(data)

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length <= 0:
                return {}
            if length > 2 * 1024 * 1024:
                raise ValueError("请求体过大")
            raw = self.rfile.read(length)
            return json.loads(raw.decode("utf-8"))

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            def qval(name: str, default: str = "") -> str:
                vals = qs.get(name)
                return vals[0] if vals else default

            try:
                if path == "/api/auth/status":
                    req = manager.is_panel_auth_enabled()
                    authed = (not req) or self._is_authorized()
                    self._send_json({"auth_required": req, "authenticated": authed})
                    return

                if path.startswith("/api/") and not self._is_authorized():
                    self._send_json({"ok": False, "error": "unauthorized", "auth_required": True}, 401)
                    return

                if path == "/api/settings":
                    self._send_json({
                        "notify": manager.get_notify_config(redact=True),
                        "auth": manager.get_auth_view(),
                    })
                    return

                if path == "/api/state":
                    self._send_json(manager.get_state())
                    return

                if path == "/api/sources":
                    try:
                        max_latency = max(0, int(qval("max_latency", "0") or 0))
                    except ValueError:
                        max_latency = 0
                    self._send_json({
                        "sources": manager.get_sources_view(),
                        "db_sources": manager.db.get_distinct_sources_in_db(),
                        "subscriptions": manager.db.list_subscriptions(),
                        "chips": manager.db.get_chip_summary(
                            q=qval("q"),
                            protocol=qval("protocol"),
                            status=qval("status"),
                            anonymity=qval("anonymity"),
                            residential=qval("residential"),
                            source=qval("source"),
                            origin=qval("origin"),
                            country=qval("country"),
                            max_latency=max_latency,
                            sent_cn=qval("sent_cn"),
                        ),
                    })
                    return

                if path == "/api/sources/raw":
                    self._send_json({"content": manager.get_raw_config(), "path": str(manager.config_path)})
                    return

                if path == "/api/proxies":
                    limit = int(qval("limit", "200"))
                    offset = int(qval("offset", "0"))
                    try:
                        max_latency = max(0, int(qval("max_latency", "0") or 0))
                    except ValueError:
                        max_latency = 0
                    rows, total = manager.db.query_proxies(
                        q=qval("q"),
                        protocol=qval("protocol"),
                        status=qval("status"),
                        anonymity=qval("anonymity"),
                        residential=qval("residential"),
                        source=qval("source"),
                        origin=qval("origin"),
                        country=qval("country"),
                        max_latency=max_latency,
                        sent_cn=qval("sent_cn"),
                        limit=limit,
                        offset=offset,
                        sort=qval("sort", "latency_asc"),
                    )
                    self._send_json({"items": rows, "total": total})
                    return

                if path.startswith("/api/proxies/"):
                    pid_str = path.rsplit("/", 1)[-1]
                    if not pid_str.isdigit():
                        self._send_json({"error": "无效的代理 ID"}, 400)
                        return
                    detail = manager.db.get_proxy_detail(int(pid_str))
                    if detail is None:
                        self._send_json({"error": "代理不存在"}, 404)
                        return
                    self._send_json(detail)
                    return

                if path == "/api/logs":
                    limit = int(qval("limit", "300"))
                    after_id = int(qval("after_id", "0"))
                    self._send_json({"logs": manager.db.get_logs(limit=limit, after_id=after_id)})
                    return

                if path == "/api/export":
                    fmt = qval("format", "txt").lower()
                    scope = qval("scope", "valid")
                    status_filter = "" if scope == "filtered" else "valid"
                    if scope == "filtered" and qval("status"):
                        status_filter = qval("status")
                    try:
                        max_latency = max(0, int(qval("max_latency", "0") or 0))
                    except ValueError:
                        max_latency = 0
                    rows, _ = manager.db.query_proxies(
                        q=qval("q"),
                        protocol=qval("protocol"),
                        status=status_filter,
                        anonymity=qval("anonymity"),
                        residential=qval("residential"),
                        source=qval("source"),
                        origin=qval("origin"),
                        country=qval("country"),
                        max_latency=max_latency,
                        sent_cn=qval("sent_cn"),
                        limit=5000,
                        sort=qval("sort", "latency_asc"),
                    )
                    data, ctype, fname = export_rows_to_bytes(rows, fmt)
                    self._send_bytes(data, ctype, 200, filename=fname)
                    return

                if path == "/api/gateways":
                    pa = manager.get_proxy_auth_runtime()
                    self._send_json({
                        "gateways": manager.gateways.list_status(),
                        "mihomo": manager.bridge.status(),
                        "meta": manager.db.get_gateway_filter_meta(),
                        "endpoints": _get_gateway_endpoints(),
                        "proxy_auth": {"enabled": bool(pa.get("enabled")), "username": str(pa.get("username") or "")},
                    })
                    return

                if path == "/api/gateways/ip-logs":
                    limit = int(qval("limit", "200"))
                    gid = int(qval("gateway_id", "0") or 0)
                    self._send_json({"logs": manager.db.get_ip_change_logs(limit=limit, gateway_id=gid)})
                    return

                if path == "/api/sent-cn/history":
                    limit = int(qval("limit", "200"))
                    pid = int(qval("proxy_id", "0") or 0)
                    self._send_json({"logs": manager.db.get_sent_cn_history(limit=limit, proxy_id=pid)})
                    return

                if path == "/api/subscriptions":
                    self._send_json({
                        "subscriptions": manager.db.list_subscriptions(),
                        "mihomo": manager.bridge.status(),
                        "schedule": manager.get_sub_schedule_view(),
                    })
                    return

                if path.startswith("/api/subscriptions/"):
                    sid_str = path.rsplit("/", 1)[-1]
                    if not sid_str.isdigit():
                        self._send_json({"error": "无效的订阅 ID"}, 400)
                        return
                    detail = manager.get_subscription_detail(int(sid_str))
                    if detail is None:
                        self._send_json({"error": "订阅不存在"}, 404)
                        return
                    self._send_json(detail)
                    return

                if path == "/api/mihomo/status":
                    self._send_json(manager.bridge.status())
                    return

                if path == "/api/fetch-proxy":
                    self._send_json(manager.get_fetch_proxy_view())
                    return

                # Static files
                rel = "index.html" if path in ("/", "/index.html") else path.lstrip("/")
                target = (web_dir / rel).resolve()
                if not str(target).startswith(str(web_dir)) or not target.is_file():
                    self._send_json({"error": "Not Found"}, 404)
                    return
                ctype, _ = mimetypes.guess_type(str(target))
                self._send_bytes(target.read_bytes(), ctype or "application/octet-stream", 200)
            except Exception as exc:
                self._send_json({"error": str(exc)}, 500)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            try:
                if path == "/api/auth/login":
                    body = self._read_json_body()
                    pwd = str(body.get("password") or "")
                    if not manager.verify_panel_password(pwd):
                        self._send_json({"ok": False, "message": "密码错误"}, 401)
                        return
                    tok = manager.create_session_token()
                    ck = f"rpp_session={tok}; HttpOnly; SameSite=Lax; Path=/; Max-Age=2592000" if tok else "rpp_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"
                    self._send_json({"ok": True, "message": "登录成功"}, 200, set_cookie=ck)
                    return

                if path == "/api/auth/logout":
                    self._send_json(
                        {"ok": True, "message": "已退出登录"},
                        200,
                        set_cookie="rpp_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0",
                    )
                    return

                if path.startswith("/api/") and not self._is_authorized():
                    self._send_json({"ok": False, "error": "unauthorized", "auth_required": True}, 401)
                    return

                if path == "/api/settings/probe":
                    body = self._read_json_body()
                    cfg = manager.save_probe_options(body)
                    self._send_json({"ok": True, "message": "探测选项已保存", "probe_options": cfg})
                    return

                if path == "/api/settings/notify":
                    body = self._read_json_body()
                    ok, msg, cfg = manager.save_notify_config(body)
                    self._send_json({"ok": ok, "message": msg, "notify": cfg}, 200 if ok else 400)
                    return

                if path == "/api/settings/notify/test":
                    body = self._read_json_body()
                    ok, msg = manager.test_notify(override=body if body else None)
                    self._send_json({"ok": ok, "message": msg}, 200)
                    return

                if path == "/api/settings/auth":
                    body = self._read_json_body()
                    ok, msg, view, new_tok = manager.save_auth_config(body)
                    ck = None
                    if ok:
                        ck = f"rpp_session={new_tok}; HttpOnly; SameSite=Lax; Path=/; Max-Age=2592000" if new_tok else "rpp_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"
                    self._send_json({"ok": ok, "message": msg, "auth": view}, 200 if ok else 400, set_cookie=ck)
                    return

                if path == "/api/proxies/test":
                    body = self._read_json_body()
                    pid = int(body.get("id") or 0)
                    if pid <= 0:
                        self._send_json({"ok": False, "message": "无效的代理 ID"}, 400)
                        return
                    ok, msg, data = manager.test_single_proxy(pid)
                    self._send_json({"ok": ok, "message": msg, **data}, 200)
                    return

                if path == "/api/proxies/clear-failed":
                    body = self._read_json_body()
                    origin = str(body.get("origin") or "public").strip().lower()
                    source = str(body.get("source") or "").strip()
                    include_expired = bool(body.get("include_expired", True))
                    include_pending = bool(body.get("include_pending", False))
                    if bool(body.get("dry_run")):
                        eff_origin = "subscription" if source.startswith("sub:") else (origin if origin in ("public", "subscription", "all") else "public")
                        bd = manager.db.count_stale_breakdown(
                            origin=eff_origin, source=source, include_expired=include_expired, include_pending=include_pending
                        )
                        self._send_json({
                            "ok": True,
                            "count": bd["total"],
                            "failed_count": bd["failed"],
                            "expired_count": bd["expired"],
                            "pending_count": bd["pending"],
                            "origin": eff_origin,
                            "source": source,
                        })
                        return
                    deleted, msg = manager.clear_failed_proxies(
                        origin=origin, source=source, include_expired=include_expired, include_pending=include_pending
                    )
                    self._send_json({"ok": True, "deleted": deleted, "message": msg})
                    return

                if path == "/api/proxies/check-sent-cn":
                    body = self._read_json_body()
                    pid = int(body.get("id") or 0)
                    if pid <= 0:
                        self._send_json({"ok": False, "message": "无效的代理 ID"}, 400)
                        return
                    ok, msg, data = manager.check_sent_cn_single(pid)
                    self._send_json({"ok": ok, "message": msg, **data}, 200)
                    return

                if path == "/api/actions/check-sent-cn":
                    body = self._read_json_body()
                    ids = body.get("ids") or []
                    scope = str(body.get("scope") or "selected").strip().lower()
                    bypass_cache = bool(body.get("bypass_cache", False))
                    ok, msg = manager.start_check_sent_cn(ids, scope=scope, bypass_cache=bypass_cache)
                    self._send_json({"ok": ok, "message": msg}, 200 if ok else 409)
                    return

                if path == "/api/sent-cn/history/clear":
                    manager.db.clear_sent_cn_history()
                    self._send_json({"ok": True, "message": "已清空送中漂移记录"})
                    return

                if path == "/api/actions/run":
                    ok, msg = manager.start_pipeline(trigger="自动流水线")
                    self._send_json({"ok": ok, "message": msg}, 200 if ok else 409)
                    return

                if path == "/api/actions/verify-selected":
                    body = self._read_json_body()
                    ids = body.get("ids") or []
                    ok, msg = manager.start_verify_selected(ids)
                    self._send_json({"ok": ok, "message": msg}, 200 if ok else 409)
                    return

                if path == "/api/actions/verify-all":
                    ok, msg = manager.start_verify_all()
                    self._send_json({"ok": ok, "message": msg}, 200 if ok else 409)
                    return

                if path == "/api/actions/cancel":
                    body = self._read_json_body()
                    lane = str(body.get("lane") or "all").strip().lower()
                    ok = manager.cancel_task(lane)
                    self._send_json({"ok": ok, "message": "已发送取消信号" if ok else "当前没有运行中的任务"})
                    return

                if path == "/api/scheduler/start":
                    body = self._read_json_body()
                    interval = body.get("interval_minutes")
                    manager.start_scheduler(int(interval) if interval else None)
                    self._send_json({"ok": True, "message": "定时调度已启动"})
                    return

                if path == "/api/scheduler/stop":
                    manager.stop_scheduler()
                    self._send_json({"ok": True, "message": "定时调度已停止"})
                    return

                if path == "/api/sources/toggle":
                    body = self._read_json_body()
                    sid = str(body.get("id") or "")
                    enabled = bool(body.get("enabled"))
                    ok, msg = manager.toggle_source(sid, enabled)
                    self._send_json({"ok": ok, "message": msg}, 200 if ok else 400)
                    return

                if path == "/api/sources/raw":
                    body = self._read_json_body()
                    content = body.get("content")
                    if not isinstance(content, str):
                        self._send_json({"ok": False, "message": "缺少 content"}, 400)
                        return
                    ok, msg = manager.save_raw_config(content)
                    self._send_json({"ok": ok, "message": msg}, 200 if ok else 400)
                    return

                if path == "/api/sources/reload":
                    ok, msg = manager.reload_config()
                    self._send_json({"ok": ok, "message": msg}, 200 if ok else 400)
                    return

                if path == "/api/sources/open":
                    body = self._read_json_body()
                    what = str(body.get("target") or "config")
                    target = manager.export_dir.parent if what == "data" else manager.config_path
                    _open_in_os(target)
                    self._send_json({"ok": True, "message": f"已打开 {target}"})
                    return

                if path == "/api/logs/clear":
                    manager.db.clear_logs()
                    self._send_json({"ok": True})
                    return

                # ---------- Gateways ----------
                if path == "/api/gateways":
                    body = self._read_json_body()
                    port = int(body.get("listen_port") or 0)
                    if not (1024 <= port <= 65535):
                        self._send_json({"ok": False, "message": "端口需在 1024~65535 之间"}, 400)
                        return
                    gw = manager.db.create_gateway(body)
                    ok, msg = manager.gateways.start_gateway(int(gw["id"])) if body.get("enabled", True) else (True, "已创建（未启动）")
                    self._send_json({"ok": ok, "message": msg, "gateway": gw}, 200 if ok else 400)
                    return

                if path == "/api/gateways/update":
                    body = self._read_json_body()
                    gid = int(body.get("id") or 0)
                    port = int(body.get("listen_port") or 0)
                    if not gid or not (1024 <= port <= 65535):
                        self._send_json({"ok": False, "message": "参数无效"}, 400)
                        return
                    prev = manager.db.get_gateway(gid)
                    if not prev:
                        self._send_json({"ok": False, "message": "网关不存在"}, 404)
                        return
                    was_enabled = bool(prev.get("enabled"))
                    updated = manager.db.update_gateway(gid, body)
                    if was_enabled:
                        ok, msg = manager.gateways.restart_gateway(gid)
                    else:
                        ok, msg = True, "配置已更新"
                    self._send_json({"ok": ok, "message": msg, "gateway": updated}, 200 if ok else 400)
                    return

                if path == "/api/gateways/start":
                    body = self._read_json_body()
                    ok, msg = manager.gateways.start_gateway(int(body.get("id") or 0))
                    self._send_json({"ok": ok, "message": msg}, 200 if ok else 400)
                    return

                if path == "/api/gateways/stop":
                    body = self._read_json_body()
                    ok, msg = manager.gateways.stop_gateway(int(body.get("id") or 0))
                    self._send_json({"ok": ok, "message": msg}, 200 if ok else 400)
                    return

                if path == "/api/gateways/rotate":
                    body = self._read_json_body()
                    ok, msg = manager.gateways.rotate_gateway(int(body.get("id") or 0))
                    self._send_json({"ok": ok, "message": msg}, 200 if ok else 400)
                    return

                if path == "/api/gateways/test":
                    body = self._read_json_body()
                    ok, msg, data = manager.gateways.test_gateway(int(body.get("id") or 0))
                    self._send_json({"ok": ok, "message": msg, **data}, 200)
                    return

                if path == "/api/gateways/delete":
                    body = self._read_json_body()
                    ok, msg = manager.gateways.remove_gateway(int(body.get("id") or 0))
                    self._send_json({"ok": ok, "message": msg}, 200 if ok else 400)
                    return

                if path == "/api/gateways/ip-logs/clear":
                    manager.db.clear_ip_change_logs()
                    self._send_json({"ok": True, "message": "已清空 IP 变更记录"})
                    return

                # ---------- Subscriptions ----------
                if path == "/api/subscriptions/import":
                    body = self._read_json_body()
                    ok, msg, data = manager.import_subscriptions_batch(
                        name=str(body.get("name") or ""),
                        url=str(body.get("url") or ""),
                        raw_content=str(body.get("content") or ""),
                        auto_probe=bool(body.get("auto_probe", True)),
                    )
                    self._send_json({"ok": ok, "message": msg, **data}, 200 if ok else 400)
                    return

                if path == "/api/subscriptions/refresh":
                    body = self._read_json_body()
                    ok, msg, data = manager.refresh_subscription(
                        int(body.get("id") or 0),
                        auto_probe=bool(body.get("auto_probe", True)),
                    )
                    self._send_json({"ok": ok, "message": msg, **data}, 200 if ok else 400)
                    return

                if path == "/api/subscriptions/filters":
                    body = self._read_json_body()
                    ok, msg, data = manager.save_subscription_filter_rules(
                        int(body.get("id") or 0),
                        body.get("filter_rules") or {},
                        reapply_refresh=bool(body.get("reapply_refresh", False)),
                    )
                    self._send_json({"ok": ok, "message": msg, **data}, 200 if ok else 400)
                    return

                if path == "/api/subscriptions/node-block":
                    body = self._read_json_body()
                    ok, msg, data = manager.toggle_subscription_node_block(
                        int(body.get("id") or 0),
                        str(body.get("node_name") or ""),
                        bool(body.get("blocked", True)),
                    )
                    self._send_json({"ok": ok, "message": msg, **data}, 200 if ok else 400)
                    return

                if path == "/api/subscriptions/delete":
                    body = self._read_json_body()
                    ok, msg = manager.delete_subscription(int(body.get("id") or 0))
                    self._send_json({"ok": ok, "message": msg}, 200 if ok else 400)
                    return

                if path == "/api/subscriptions/schedule":
                    body = self._read_json_body()
                    sched = manager.save_sub_schedule_config(body)
                    self._send_json({"ok": True, "message": "订阅自动维护设置已保存", "schedule": sched})
                    return

                if path == "/api/subscriptions/refresh-all":
                    ok, msg, data = manager.refresh_all_subscriptions(auto_probe=True)
                    self._send_json({"ok": ok, "message": msg, **data}, 200 if ok else 400)
                    return

                if path == "/api/subscriptions/probe-all":
                    ok, msg = manager.start_probe_all_subscriptions()
                    self._send_json({"ok": ok, "message": msg}, 200 if ok else 409)
                    return

                if path == "/api/mihomo/restart":
                    st = manager.sync_mihomo_bridge()
                    self._send_json({"ok": bool(st.get("running") or not st.get("node_count")), "mihomo": st})
                    return

                if path == "/api/fetch-proxy":
                    body = self._read_json_body()
                    ok, msg, cfg = manager.save_fetch_proxy_config(body)
                    self._send_json({"ok": ok, "message": msg, "config": cfg, **manager.get_fetch_proxy_view()}, 200 if ok else 400)
                    return

                if path == "/api/fetch-proxy/test":
                    body = self._read_json_body()
                    override = body if body else None
                    ok, msg, data = manager.test_fetch_proxy(override_cfg=override)
                    self._send_json({"ok": ok, "message": msg, **data}, 200)
                    return

                self._send_json({"error": "Not Found"}, HTTPStatus.NOT_FOUND)
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, 500)

    return Handler


def create_server(manager: PoolManager, web_dir: Path, host: str, port: int) -> ThreadingHTTPServer:
    handler = make_handler(manager, web_dir)
    return ThreadingHTTPServer((host, port), handler)
