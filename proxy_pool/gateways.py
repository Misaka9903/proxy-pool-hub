from __future__ import annotations

import asyncio
import base64
import hmac
import ipaddress
import os
import random
import socket
import ssl
import struct
import threading
import time
from typing import Any, Callable, Optional
from urllib.parse import urlparse

from .db import ProxyDatabase
from .models import ENCRYPTED_PROTOCOLS
from .prober import _socks4_handshake, _socks5_handshake


def _is_blocked_target(host: str) -> Optional[str]:
    """Default SSRF/loopback protection: block proxying to loopback, private, link-local, or multicast targets."""
    if os.environ.get("RPP_ALLOW_PRIVATE_TARGETS", "").strip() in ("1", "true", "yes"):
        return None
    h = (host or "").strip().strip("[]").lower()
    if not h:
        return "empty target host"
    if h == "localhost" or h.endswith((".localhost", ".local")):
        return f"blocked local target: {h}"
    try:
        ip = ipaddress.ip_address(h)
        if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
            return f"blocked private/loopback target: {h}"
    except ValueError:
        pass
    return None


async def _pipe_streams(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    idle_timeout: float = 60.0,
    on_bytes: Optional[Callable[[int], None]] = None,
) -> None:
    try:
        while True:
            data = await asyncio.wait_for(reader.read(16384), timeout=idle_timeout)
            if not data:
                break
            if on_bytes is not None:
                on_bytes(len(data))
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
        except Exception:
            try:
                if writer.transport is not None:
                    writer.transport.abort()
            except Exception:
                pass


async def _open_upstream_tunnel(
    upstream: dict[str, Any],
    target_host: str,
    target_port: int,
    connect_timeout: float = 6.0,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Open a raw TCP tunnel to (target_host, target_port) through any pool proxy (including mihomo-bridged nodes)."""
    proto = str(upstream["protocol"]).lower()
    if proto in ENCRYPTED_PROTOCOLS:
        bport = int(upstream.get("bridge_port") or 0)
        if bport <= 0:
            raise ConnectionError(f"{proto} node has no active mihomo bridge port")
        host, port = "127.0.0.1", bport
        username = password = None
        proto = "http"
    else:
        host = str(upstream["host"])
        port = int(upstream["port"])
        username = upstream.get("username")
        password = upstream.get("password")

    ssl_ctx = None
    if proto == "https":
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port, ssl=ssl_ctx),
        timeout=connect_timeout,
    )
    try:
        if proto in ("http", "https"):
            auth_hdr = ""
            if username and password:
                tok = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
                auth_hdr = f"Proxy-Authorization: Basic {tok}\r\n"
            req = (
                f"CONNECT {target_host}:{target_port} HTTP/1.1\r\n"
                f"Host: {target_host}:{target_port}\r\n"
                f"{auth_hdr}"
                f"Proxy-Connection: keep-alive\r\n\r\n"
            )
            writer.write(req.encode("latin-1"))
            await writer.drain()
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=connect_timeout)
            status_line = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
            parts = status_line.split(" ", 2)
            if len(parts) < 2 or not parts[1].startswith("2"):
                raise ConnectionError(f"upstream CONNECT rejected: {status_line[:60]}")
        elif proto == "socks5":
            await _socks5_handshake(
                reader, writer, target_host, target_port, username, password, connect_timeout
            )
        elif proto == "socks4":
            tip = await asyncio.get_running_loop().run_in_executor(
                None, socket.gethostbyname, target_host
            )
            await _socks4_handshake(reader, writer, tip, target_port, connect_timeout)
        else:
            raise ConnectionError(f"unsupported upstream protocol: {proto}")
        return reader, writer
    except Exception:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
        raise


async def _open_upstream_http(
    upstream: dict[str, Any],
    method: str,
    url: str,
    headers: list[tuple[str, str]],
    body: bytes,
    connect_timeout: float = 6.0,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Forward a plain HTTP request through any upstream proxy."""
    parsed = urlparse(url)
    target_host = parsed.hostname or ""
    target_port = parsed.port or 80
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    proto = str(upstream["protocol"]).lower()
    is_bridged = proto in ENCRYPTED_PROTOCOLS
    if is_bridged:
        bport = int(upstream.get("bridge_port") or 0)
        if bport <= 0:
            raise ConnectionError(f"{proto} node has no active mihomo bridge port")
        host, port = "127.0.0.1", bport
        username = password = None
        proto = "http"
    else:
        host = str(upstream["host"])
        port = int(upstream["port"])
        username = upstream.get("username")
        password = upstream.get("password")

    if proto in ("socks4", "socks5"):
        reader, writer = await _open_upstream_tunnel(upstream, target_host, target_port, connect_timeout)
        req_line = f"{method} {path} HTTP/1.1\r\n"
    else:
        ssl_ctx = None
        if proto == "https":
            ssl_ctx = ssl.create_default_context()
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ssl_ctx),
            timeout=connect_timeout,
        )
        req_line = f"{method} {url} HTTP/1.1\r\n"

    out_headers = [req_line]
    has_host = False
    for k, v in headers:
        kl = k.lower()
        if kl in ("proxy-connection", "proxy-authorization", "connection"):
            continue
        if kl == "host":
            has_host = True
        out_headers.append(f"{k}: {v}\r\n")
    if not has_host and target_host:
        out_headers.append(f"Host: {target_host}\r\n")
    if proto in ("http", "https") and username and password:
        tok = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
        out_headers.append(f"Proxy-Authorization: Basic {tok}\r\n")
    out_headers.append("Connection: close\r\n\r\n")
    writer.write("".join(out_headers).encode("latin-1", "replace") + body)
    await writer.drain()
    return reader, writer


def _upstream_label(p: dict[str, Any]) -> str:
    proto = p["protocol"]
    if p.get("node_name"):
        return f"[{proto}] {p['node_name']}"
    return f"{proto}://{p['host']}:{p['port']}"


class GatewayRuntime:
    def __init__(self, cfg: dict[str, Any], manager: "GatewayManager"):
        self.cfg = dict(cfg)
        self.manager = manager
        self.server: Optional[asyncio.AbstractServer] = None
        self.rr_index = 0
        self.sticky_id: Optional[int] = None
        self.sticky_since: float = 0.0
        self.session_map: dict[str, tuple[int, float]] = {}  # session_id -> (proxy_id, bound_at_ts)
        self.cooldown: dict[int, float] = {}  # proxy_id -> retry_after_ts
        self.active_conns = 0
        self.total_requests = 0
        self.success_requests = 0
        self.failed_requests = 0
        self.blocked_requests = 0
        self.bytes_up = 0
        self.bytes_down = 0
        self.last_upstream = ""
        self.last_exit_ip = ""
        self.last_error = ""
        self.last_used_at = ""
        self.listen_error = ""
        self.bind_host = ""
        self.last_test_ok: Optional[bool] = None
        self.last_test_latency_ms: Optional[int] = None
        self.last_test_location: str = ""
        self.last_test_type: str = ""
        self.last_test_at: str = ""
        self.last_test_error: str = ""
        self.consecutive_failures: int = 0
        self.using_fallback: bool = False

    def _add_up(self, n: int) -> None:
        self.bytes_up += n

    def _add_down(self, n: int) -> None:
        self.bytes_down += n

    def _record_ip_change(
        self, new_ip: str, node_label: str, reason: str, ok: bool = True, detail: str = "", force: bool = False
    ) -> None:
        old_ip = self.last_exit_ip or ""
        if not force and (not new_ip or new_ip == old_ip):
            return
        try:
            self.manager.db.add_ip_change_log(
                gateway_id=self.gid,
                gateway_name=str(self.cfg.get("name") or ""),
                listen_port=int(self.cfg.get("listen_port") or 0),
                old_ip=old_ip,
                new_ip=new_ip,
                node_label=node_label,
                reason=reason,
                ok=ok,
                detail=detail,
            )
        except Exception:
            pass

    @property
    def gid(self) -> int:
        return int(self.cfg["id"])

    @property
    def running(self) -> bool:
        return self.server is not None and self.server.is_serving()

    def snapshot(self) -> dict[str, Any]:
        cands = self.manager.get_candidates(self.cfg, exclude_cooldown=False, cooldown=self.cooldown)
        pool_count = len(cands)
        # Ensure cards show the active/ready exit IP even before the first request arrives
        if not self.last_exit_ip and cands:
            mode = str(self.cfg.get("mode") or "rotate").lower()
            preview = None
            if mode == "pinned" and self.cfg.get("pinned_proxy_id"):
                pin = int(self.cfg["pinned_proxy_id"])
                preview = next((c for c in cands if int(c["id"]) == pin), None)
            elif self.sticky_id is not None:
                preview = next((c for c in cands if int(c["id"]) == self.sticky_id), None)
            else:
                preview = cands[0]
            if preview is not None:
                if mode in ("sticky", "session") and self.sticky_id is None:
                    self.sticky_id = int(preview["id"])
                    if self.sticky_since == 0.0:
                        self.sticky_since = time.time()
                self.last_upstream = _upstream_label(preview)
                self.last_exit_ip = str(preview.get("exit_ip") or preview.get("host") or "")

        rot_min = int(self.cfg.get("rotate_interval_minutes") or 0)
        next_rot_in = None
        if rot_min > 0 and self.sticky_since > 0:
            next_rot_in = max(0, int(self.sticky_since + rot_min * 60 - time.time()))
        effective_host = self.bind_host or str(self.cfg.get("listen_host") or "127.0.0.1")
        return {
            **self.cfg,
            "listen_host": effective_host,
            "bind_host": effective_host,
            "running": self.running,
            "active_conns": self.active_conns,
            "total_requests": self.total_requests,
            "success_requests": self.success_requests,
            "failed_requests": self.failed_requests,
            "blocked_requests": self.blocked_requests,
            "bytes_up": self.bytes_up,
            "bytes_down": self.bytes_down,
            "last_upstream": self.last_upstream,
            "last_exit_ip": self.last_exit_ip,
            "last_error": self.last_error,
            "last_used_at": self.last_used_at,
            "listen_error": self.listen_error,
            "pool_match_count": pool_count,
            "sticky_proxy_id": self.sticky_id,
            "session_count": len(self.session_map),
            "next_rotate_in_seconds": next_rot_in,
            "last_test_ok": self.last_test_ok,
            "last_test_latency_ms": self.last_test_latency_ms,
            "last_test_location": self.last_test_location,
            "last_test_type": self.last_test_type,
            "last_test_at": self.last_test_at,
            "last_test_error": self.last_test_error,
            "consecutive_failures": self.consecutive_failures,
            "using_fallback": self.using_fallback,
        }

    def rotate_now(self) -> tuple[bool, str]:
        """Force-switch this gateway to a fresh node with a different exit IP."""
        old_id = self.sticky_id
        old_ip = self.last_exit_ip
        cands = self.manager.get_candidates(self.cfg, exclude_cooldown=True, cooldown=self.cooldown)
        if not cands:
            cands = self.manager.get_candidates(self.cfg, exclude_cooldown=False, cooldown=self.cooldown)
        if not cands:
            return False, "当前网关下没有可用节点可切换"

        # Prefer a candidate with a DIFFERENT exit_ip and DIFFERENT id
        diff = [
            c for c in cands
            if int(c["id"]) != (old_id or -1) and (not old_ip or str(c.get("exit_ip") or c.get("host")) != old_ip)
        ]
        pool = diff if diff else [c for c in cands if int(c["id"]) != (old_id or -1)] or cands
        chosen = pool[self.rr_index % len(pool)]
        self.rr_index += 1
        self.sticky_id = int(chosen["id"])
        self.sticky_since = time.time()
        self.session_map.clear()
        new_label = _upstream_label(chosen)
        new_ip = str(chosen.get("exit_ip") or chosen.get("host") or "")
        self._record_ip_change(new_ip, new_label, "手动换IP", ok=True, force=True)
        self.last_upstream = new_label
        self.last_exit_ip = new_ip
        self.last_error = ""
        return True, f"已切换到新出口：{new_label}（IP {self.last_exit_ip}）"

    def pick_candidate(self, tried: set[int], session_id: Optional[str] = None) -> Optional[dict[str, Any]]:
        cands = self.manager.get_candidates(self.cfg, exclude_cooldown=True, cooldown=self.cooldown)
        cands = [c for c in cands if int(c["id"]) not in tried]
        if not cands:
            cands = [
                c
                for c in self.manager.get_candidates(self.cfg, exclude_cooldown=False, cooldown=self.cooldown)
                if int(c["id"]) not in tried
            ]
        if not cands:
            return None

        now = time.time()
        rot_sec = max(0, int(self.cfg.get("rotate_interval_minutes") or 0)) * 60

        # 1. Explicit per-session sticky binding (e.g. username "sess-job1")
        if session_id:
            bound = self.session_map.get(session_id)
            if bound is not None:
                b_pid, b_ts = bound
                expired = rot_sec > 0 and (now - b_ts) >= rot_sec
                if not expired:
                    for c in cands:
                        if int(c["id"]) == b_pid:
                            return c
            # Avoid reusing the old exit IP when rotating an expired session
            old_pid = bound[0] if bound else -1
            fresh_pool = [c for c in cands if int(c["id"]) != old_pid] or cands
            chosen = fresh_pool[self.rr_index % len(fresh_pool)]
            self.rr_index += 1
            self.session_map[session_id] = (int(chosen["id"]), now)
            # Cap session map size
            if len(self.session_map) > 500:
                oldest_k = min(self.session_map, key=lambda k: self.session_map[k][1])
                self.session_map.pop(oldest_k, None)
            return chosen

        mode = str(self.cfg.get("mode") or "rotate").lower()
        if mode == "pinned":
            pin = self.cfg.get("pinned_proxy_id")
            if pin:
                pin_id = int(pin)
                for c in cands:
                    if int(c["id"]) == pin_id:
                        if self.using_fallback:
                            self.using_fallback = False
                            rec_ip = str(c.get("exit_ip") or c.get("host") or "")
                            self._record_ip_change(rec_ip, _upstream_label(c), "主节点恢复切回", ok=True, force=True)
                        return c
                if self.cfg.get("pinned_fallback") and cands:
                    backup = cands[0]
                    if not self.using_fallback:
                        self.using_fallback = True
                        b_ip = str(backup.get("exit_ip") or backup.get("host") or "")
                        self._record_ip_change(b_ip, _upstream_label(backup), "主备故障切换", ok=True, force=True)
                        self.manager.log("WARN", f"网关 [{self.cfg.get('name')}] 主节点暂不可用，已自动切到备援：{_upstream_label(backup)}")
                    return backup
            return None

        if mode in ("sticky", "session"):
            expired = rot_sec > 0 and self.sticky_since > 0 and (now - self.sticky_since) >= rot_sec
            if self.sticky_id is not None and not expired:
                for c in cands:
                    if int(c["id"]) == self.sticky_id:
                        return c
            # Pick a different node/exit IP on expiration
            old_id = self.sticky_id or -1
            old_ip = self.last_exit_ip if expired else ""
            diff = [
                c for c in cands
                if int(c["id"]) != old_id and (not old_ip or str(c.get("exit_ip") or c.get("host")) != old_ip)
            ]
            pool = diff if diff else ([c for c in cands if int(c["id"]) != old_id] or cands)
            chosen = pool[self.rr_index % len(pool)]
            self.rr_index += 1
            self.sticky_id = int(chosen["id"])
            self.sticky_since = now
            new_ip = str(chosen.get("exit_ip") or chosen.get("host") or "")
            reason = "定时/过期换IP" if expired else ("首次选取" if not self.last_exit_ip else "故障切换")
            self._record_ip_change(new_ip, _upstream_label(chosen), reason, ok=True)
            return chosen

        if mode == "fastest":
            top = cands[: min(5, len(cands))]
            chosen = random.choice(top)
            return chosen

        # default: rotate (round-robin)
        idx = self.rr_index % len(cands)
        self.rr_index += 1
        return cands[idx]

    def _record_success(self) -> None:
        self.consecutive_failures = 0

    def _record_failure(self, err: str) -> None:
        self.consecutive_failures += 1
        self.manager.maybe_alert_gateway(self, err)

    def mark_failure(self, proxy_id: int, err: str, session_id: Optional[str] = None) -> None:
        self.cooldown[proxy_id] = time.time() + 60.0
        if self.sticky_id == proxy_id:
            self.sticky_id = None
            self.sticky_since = 0.0
        if session_id and self.session_map.get(session_id, (None, 0))[0] == proxy_id:
            self.session_map.pop(session_id, None)
        self.last_error = err[:160]

    async def handle_client(
        self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter
    ) -> None:
        self.active_conns += 1
        self.total_requests += 1
        self.last_used_at = time.strftime("%H:%M:%S")
        try:
            first = await asyncio.wait_for(client_reader.readexactly(1), timeout=15.0)
            if first == b"\x05":
                await self._handle_socks5_client(client_reader, client_writer)
            else:
                await self._handle_http_client(first, client_reader, client_writer)
        except Exception as exc:
            self.failed_requests += 1
            self.last_error = str(exc)[:160]
        finally:
            self.active_conns = max(0, self.active_conns - 1)
            try:
                client_writer.close()
                await client_writer.wait_closed()
            except Exception:
                pass

    def _extract_http_basic_auth(self, headers: list[tuple[str, str]]) -> tuple[Optional[str], Optional[str]]:
        for k, v in headers:
            if k.lower() == "proxy-authorization" and v.lower().startswith("basic "):
                try:
                    raw = base64.b64decode(v.split(" ", 1)[1].strip()).decode("utf-8", "replace")
                    if ":" in raw:
                        u, p = raw.split(":", 1)
                        return u.strip(), p
                    return raw.strip(), ""
                except Exception:
                    return None, None
        return None, None

    def _check_proxy_auth(self, user: Optional[str], pwd: Optional[str]) -> tuple[bool, Optional[str]]:
        """Validate optional gateway Basic/SOCKS5 auth. Returns (allowed, session_id)."""
        auth = self.manager.get_proxy_auth()
        if not auth.get("enabled"):
            sid = user[:64] if user else None
            return True, sid
        expected_u = str(auth.get("username") or "")
        expected_p = str(auth.get("password") or "")
        if user is None or pwd is None:
            return False, None
        if not hmac.compare_digest(pwd, expected_p):
            return False, None
        if hmac.compare_digest(user, expected_u):
            return True, None
        prefix = f"{expected_u}-sess-"
        if user.startswith(prefix) and len(user) > len(prefix):
            return True, user[len(prefix):][:64]
        return False, None

    async def _dial_tunnel_with_retry(
        self, target_host: str, target_port: int, session_id: Optional[str] = None
    ) -> tuple[Optional[asyncio.StreamReader], Optional[asyncio.StreamWriter], Optional[dict[str, Any]]]:
        max_retries = max(1, min(8, int(self.cfg.get("max_retries") or 3)))
        tried: set[int] = set()
        last_err = "no matching valid proxy"
        for _ in range(max_retries):
            cand = self.pick_candidate(tried, session_id=session_id)
            if cand is None:
                break
            pid = int(cand["id"])
            tried.add(pid)
            try:
                up_r, up_w = await _open_upstream_tunnel(cand, target_host, target_port, connect_timeout=6.0)
                self.last_upstream = _upstream_label(cand)
                self.last_exit_ip = str(cand.get("exit_ip") or cand.get("host") or "")
                self.last_error = ""
                return up_r, up_w, cand
            except Exception as exc:
                last_err = f"{_upstream_label(cand)}: {exc}"
                self.mark_failure(pid, last_err, session_id=session_id)
        self.last_error = last_err[:160]
        return None, None, None

    async def _handle_socks5_client(
        self, r: asyncio.StreamReader, w: asyncio.StreamWriter
    ) -> None:
        # Greeting (0x05 already read); accept username/password (0x02) if client passes a session name!
        nmethods = (await asyncio.wait_for(r.readexactly(1), timeout=10.0))[0]
        methods = await asyncio.wait_for(r.readexactly(nmethods), timeout=10.0)
        session_id: Optional[str] = None
        auth_cfg = self.manager.get_proxy_auth()
        if auth_cfg.get("enabled"):
            if 0x02 not in methods:
                w.write(b"\x05\xff")
                await w.drain()
                self.blocked_requests += 1
                return
            w.write(b"\x05\x02")
            await w.drain()
            ver_ulen = await asyncio.wait_for(r.readexactly(2), timeout=10.0)
            user_b = await asyncio.wait_for(r.readexactly(ver_ulen[1]), timeout=10.0)
            plen = (await asyncio.wait_for(r.readexactly(1), timeout=10.0))[0]
            pwd_b = await asyncio.wait_for(r.readexactly(plen), timeout=10.0) if plen > 0 else b""
            user_s = user_b.decode("utf-8", "replace").strip()
            pwd_s = pwd_b.decode("utf-8", "replace")
            ok_auth, session_id = self._check_proxy_auth(user_s, pwd_s)
            if not ok_auth:
                w.write(b"\x01\x01")
                await w.drain()
                self.blocked_requests += 1
                self.last_error = "SOCKS5 auth failed"
                return
            w.write(b"\x01\x00")
            await w.drain()
        elif 0x02 in methods:
            w.write(b"\x05\x02")
            await w.drain()
            ver_ulen = await asyncio.wait_for(r.readexactly(2), timeout=10.0)
            user_b = await asyncio.wait_for(r.readexactly(ver_ulen[1]), timeout=10.0)
            plen = (await asyncio.wait_for(r.readexactly(1), timeout=10.0))[0]
            if plen > 0:
                await asyncio.wait_for(r.readexactly(plen), timeout=10.0)
            user_s = user_b.decode("utf-8", "replace").strip()
            if user_s:
                session_id = user_s[:64]
            w.write(b"\x01\x00")
            await w.drain()
        else:
            w.write(b"\x05\x00")
            await w.drain()

        # Request header
        hdr = await asyncio.wait_for(r.readexactly(4), timeout=10.0)
        if hdr[0] != 0x05 or hdr[1] != 0x01:
            w.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            await w.drain()
            self.failed_requests += 1
            return
        atyp = hdr[3]
        if atyp == 0x01:
            target_host = socket.inet_ntop(socket.AF_INET, await asyncio.wait_for(r.readexactly(4), timeout=10.0))
        elif atyp == 0x03:
            ln = (await asyncio.wait_for(r.readexactly(1), timeout=10.0))[0]
            target_host = (await asyncio.wait_for(r.readexactly(ln), timeout=10.0)).decode("utf-8", "replace")
        elif atyp == 0x04:
            target_host = socket.inet_ntop(socket.AF_INET6, await asyncio.wait_for(r.readexactly(16), timeout=10.0))
        else:
            w.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            await w.drain()
            self.failed_requests += 1
            return
        target_port = struct.unpack("!H", await asyncio.wait_for(r.readexactly(2), timeout=10.0))[0]

        blocked = _is_blocked_target(target_host)
        if blocked:
            self.blocked_requests += 1
            self.last_error = blocked
            w.write(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
            await w.drain()
            return

        up_r, up_w, _cand = await self._dial_tunnel_with_retry(target_host, target_port, session_id=session_id)
        if up_r is None or up_w is None:
            w.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            await w.drain()
            self.failed_requests += 1
            self._record_failure(self.last_error)
            return

        w.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        await w.drain()
        self.success_requests += 1
        self._record_success()
        await asyncio.gather(
            _pipe_streams(r, up_w, on_bytes=self._add_up),
            _pipe_streams(up_r, w, on_bytes=self._add_down),
        )

    async def _handle_http_client(
        self, first: bytes, r: asyncio.StreamReader, w: asyncio.StreamWriter
    ) -> None:
        rest = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=15.0)
        head = (first + rest).decode("iso-8859-1", "replace")
        lines = head.split("\r\n")
        req_parts = lines[0].split(" ")
        if len(req_parts) < 2:
            self.failed_requests += 1
            return
        method = req_parts[0].upper()
        target = req_parts[1]
        headers: list[tuple[str, str]] = []
        content_len = 0
        for ln in lines[1:]:
            if not ln or ":" not in ln:
                continue
            k, v = ln.split(":", 1)
            k, v = k.strip(), v.strip()
            headers.append((k, v))
            if k.lower() == "content-length" and v.isdigit():
                content_len = min(int(v), 4 * 1024 * 1024)

        auth_user, auth_pwd = self._extract_http_basic_auth(headers)
        ok_auth, session_id = self._check_proxy_auth(auth_user, auth_pwd)
        if not ok_auth:
            self.blocked_requests += 1
            self.last_error = "HTTP 407 auth required"
            w.write(
                b'HTTP/1.1 407 Proxy Authentication Required\r\n'
                b'Proxy-Authenticate: Basic realm="ProxyPoolHub"\r\n'
                b'Content-Length: 0\r\nConnection: close\r\n\r\n'
            )
            await w.drain()
            return

        if method == "CONNECT":
            if ":" in target:
                thost, tport_s = target.rsplit(":", 1)
                tport = int(tport_s)
            else:
                thost, tport = target, 443
            blocked = _is_blocked_target(thost)
            if blocked:
                self.blocked_requests += 1
                self.last_error = blocked
                w.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                await w.drain()
                return
            up_r, up_w, _cand = await self._dial_tunnel_with_retry(thost, tport, session_id=session_id)
            if up_r is None or up_w is None:
                w.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                await w.drain()
                self.failed_requests += 1
                self._record_failure(self.last_error)
                return
            w.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await w.drain()
            self.success_requests += 1
            self._record_success()
            await asyncio.gather(
                _pipe_streams(r, up_w, on_bytes=self._add_up),
                _pipe_streams(up_r, w, on_bytes=self._add_down),
            )
            return

        # Plain HTTP request
        body = b""
        if content_len > 0:
            body = await asyncio.wait_for(r.readexactly(content_len), timeout=15.0)
        url = target
        if not url.startswith("http://") and not url.startswith("https://"):
            host_hdr = next((v for k, v in headers if k.lower() == "host"), "")
            url = f"http://{host_hdr}{target}"
        blocked = _is_blocked_target(urlparse(url).hostname or "")
        if blocked:
            self.blocked_requests += 1
            self.last_error = blocked
            w.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await w.drain()
            return

        max_retries = max(1, min(8, int(self.cfg.get("max_retries") or 3)))
        tried: set[int] = set()
        last_err = "no matching valid proxy"
        for _ in range(max_retries):
            cand = self.pick_candidate(tried, session_id=session_id)
            if cand is None:
                break
            pid = int(cand["id"])
            tried.add(pid)
            try:
                up_r, up_w = await _open_upstream_http(cand, method, url, headers, body, connect_timeout=6.0)
                self._add_up(len(body) + len(head))
                self.last_upstream = _upstream_label(cand)
                self.last_exit_ip = str(cand.get("exit_ip") or cand.get("host") or "")
                self.last_error = ""
                self.success_requests += 1
                self._record_success()
                await _pipe_streams(up_r, w, on_bytes=self._add_down)
                try:
                    up_w.close()
                    await up_w.wait_closed()
                except Exception:
                    pass
                return
            except Exception as exc:
                last_err = f"{_upstream_label(cand)}: {exc}"
                self.mark_failure(pid, last_err, session_id=session_id)

        self.failed_requests += 1
        self.last_error = last_err[:160]
        self._record_failure(self.last_error)
        w.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        await w.drain()


class GatewayManager:
    """Runs multiple fixed local proxy gateways inside a dedicated asyncio event loop thread."""

    def __init__(
        self,
        db: ProxyDatabase,
        log_fn: Callable[[str, str], None],
        auth_provider: Optional[Callable[[], dict[str, Any]]] = None,
        on_alert: Optional[Callable[[str, str, str, int], None]] = None,
    ):
        self.db = db
        self.log = log_fn
        self._auth_provider = auth_provider
        self._on_alert = on_alert
        self._lock = threading.RLock()
        self._runtimes: dict[int, GatewayRuntime] = {}
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._loop_main, name="proxy-gateways", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=3.0)

    def get_proxy_auth(self) -> dict[str, Any]:
        if self._auth_provider:
            try:
                return self._auth_provider() or {"enabled": False}
            except Exception:
                return {"enabled": False}
        return {"enabled": False}

    def maybe_alert_gateway(self, rt: GatewayRuntime, err: str) -> None:
        if self._on_alert:
            try:
                self._on_alert(
                    f"gw_fail:{rt.gid}",
                    f"出口网关异常：{rt.cfg.get('name')} (:{rt.cfg.get('listen_port')})",
                    f"连续失败 {rt.consecutive_failures} 次\n最近错误：{err}",
                    rt.consecutive_failures,
                )
            except Exception:
                pass

    def _loop_main(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        self._ready.set()
        try:
            loop.run_forever()
        finally:
            loop.close()

    def _run_coro(self, coro: Any, timeout: float = 5.0) -> Any:
        if not self._loop or not self._loop.is_running():
            return None
        fut = asyncio.run_coroutine_threadsafe(coro, self._loop)
        return fut.result(timeout=timeout)

    def get_candidates(
        self,
        cfg: dict[str, Any],
        exclude_cooldown: bool = True,
        cooldown: Optional[dict[int, float]] = None,
    ) -> list[dict[str, Any]]:
        rows = self.db.query_gateway_candidates(cfg)
        if exclude_cooldown and cooldown:
            now = time.time()
            rows = [r for r in rows if cooldown.get(int(r["id"]), 0.0) <= now]
        return rows

    def start_enabled_from_db(self) -> None:
        gws = self.db.list_gateways()
        for g in gws:
            if g.get("enabled"):
                self.start_gateway(int(g["id"]))

    def list_status(self) -> list[dict[str, Any]]:
        gws = self.db.list_gateways()
        out: list[dict[str, Any]] = []
        with self._lock:
            for g in gws:
                gid = int(g["id"])
                rt = self._runtimes.get(gid)
                if rt is None:
                    rt = GatewayRuntime(g, self)
                    self._runtimes[gid] = rt
                else:
                    rt.cfg = dict(g)
                out.append(rt.snapshot())
        return out

    def start_gateway(self, gid: int) -> tuple[bool, str]:
        cfg = self.db.get_gateway(gid)
        if cfg is None:
            return False, "网关不存在"
        self.db.set_gateway_enabled(gid, True)
        cfg["enabled"] = 1
        with self._lock:
            rt = self._runtimes.get(gid)
            if rt is None:
                rt = GatewayRuntime(cfg, self)
                self._runtimes[gid] = rt
            else:
                rt.cfg = dict(cfg)

        async def _start() -> tuple[bool, str]:
            import os as _os
            if rt.running:
                return True, f"端口 {cfg['listen_port']} 已在运行"
            bind_host = (_os.environ.get("RPP_GATEWAY_LISTEN_HOST") or str(cfg.get("listen_host") or "127.0.0.1")).strip()
            try:
                srv = await asyncio.start_server(
                    rt.handle_client,
                    bind_host,
                    int(cfg["listen_port"]),
                )
                rt.server = srv
                rt.bind_host = bind_host
                rt.cfg["listen_host"] = bind_host
                rt.listen_error = ""
                return True, f"网关 [{cfg['name']}] 已监听 {bind_host}:{cfg['listen_port']}"
            except Exception as exc:
                rt.listen_error = str(exc)
                return False, f"监听端口 {cfg['listen_port']} 失败: {exc}"

        ok, msg = self._run_coro(_start())
        self.log("INFO" if ok else "ERROR", msg)
        return ok, msg

    def stop_gateway(self, gid: int) -> tuple[bool, str]:
        self.db.set_gateway_enabled(gid, False)
        with self._lock:
            rt = self._runtimes.get(gid)
        if rt is None:
            return True, "网关已停止"

        async def _stop() -> None:
            if rt.server is not None:
                rt.server.close()
                try:
                    await rt.server.wait_closed()
                except Exception:
                    pass
                rt.server = None

        self._run_coro(_stop())
        rt.cfg["enabled"] = 0
        self.log("INFO", f"网关 [{rt.cfg.get('name')}] (端口 {rt.cfg.get('listen_port')}) 已停止")
        return True, f"端口 {rt.cfg.get('listen_port')} 已停止"

    def restart_gateway(self, gid: int) -> tuple[bool, str]:
        self.stop_gateway(gid)
        return self.start_gateway(gid)

    def rotate_gateway(self, gid: int) -> tuple[bool, str]:
        cfg = self.db.get_gateway(gid)
        if cfg is None:
            return False, "网关不存在"
        with self._lock:
            rt = self._runtimes.get(gid)
            if rt is None:
                rt = GatewayRuntime(cfg, self)
                self._runtimes[gid] = rt
            else:
                rt.cfg = dict(cfg)
        ok, msg = rt.rotate_now()
        self.log("INFO" if ok else "WARN", f"网关 [{cfg['name']}] 手动换 IP：{msg}")
        return ok, msg

    def test_gateway(self, gid: int) -> tuple[bool, str, dict[str, Any]]:
        """Send a real end-to-end HTTP + HTTPS check through this gateway's local port."""
        import json as _json
        import urllib.request as _ureq

        cfg = self.db.get_gateway(gid)
        if cfg is None:
            return False, "网关不存在", {}
        with self._lock:
            rt = self._runtimes.get(gid)
            if rt is None:
                rt = GatewayRuntime(cfg, self)
                self._runtimes[gid] = rt
            else:
                rt.cfg = dict(cfg)

        if not rt.running:
            return False, f"端口 {cfg['listen_port']} 尚未启动，请先点击「启动」", {"gateway": rt.snapshot()}

        dial_host = str(cfg.get("listen_host") or "127.0.0.1")
        if dial_host in ("0.0.0.0", "::", "*"):
            dial_host = "127.0.0.1"
        auth_cfg = self.get_proxy_auth()
        if auth_cfg.get("enabled") and auth_cfg.get("username"):
            from urllib.parse import quote as _q
            proxy_url = f"http://{_q(str(auth_cfg['username']), safe='')}:{_q(str(auth_cfg.get('password') or ''), safe='')}@{dial_host}:{cfg['listen_port']}"
        else:
            proxy_url = f"http://{dial_host}:{cfg['listen_port']}"
        opener = _ureq.build_opener(_ureq.ProxyHandler({"http": proxy_url, "https": proxy_url}))
        t0 = time.perf_counter()
        now_s = time.strftime("%H:%M:%S")
        try:
            # 1. HTTP probe to ip-api.com to get real exit IP + location + ISP/hosting type
            url1 = "http://ip-api.com/json/?fields=status,query,countryCode,city,isp,hosting,mobile"
            req1 = _ureq.Request(url1, headers={"User-Agent": "ResidentialProxyPool/1.0"})
            with opener.open(req1, timeout=10.0) as r:
                d1 = _json.loads(r.read().decode("utf-8", "replace"))
            if d1.get("status") != "success" or not d1.get("query"):
                raise ValueError(f"ip-api 返回异常: {d1}")
            exit_ip = str(d1["query"])
            loc = " / ".join(x for x in [d1.get("countryCode"), d1.get("city")] if x)
            if d1.get("mobile"):
                rtype = "移动"
            elif d1.get("hosting"):
                rtype = "机房"
            else:
                rtype = "ISP"

            # 2. Strict-TLS HTTPS check through the same gateway port
            req2 = _ureq.Request("https://www.cloudflare.com/cdn-cgi/trace", headers={"User-Agent": "ResidentialProxyPool/1.0"})
            with opener.open(req2, timeout=10.0) as r2:
                trace = r2.read().decode("utf-8", "replace")
            if "ip=" not in trace:
                raise ValueError("HTTPS 校验响应异常")

            ms = max(1, int((time.perf_counter() - t0) * 1000))
            rt._record_ip_change(exit_ip, rt.last_upstream, "实测更新", ok=True, detail=f"{ms} ms · {loc or '未知'} · {rtype}")
            rt.last_test_ok = True
            rt.last_test_latency_ms = ms
            rt.last_exit_ip = exit_ip
            rt.last_test_location = loc
            rt.last_test_type = rtype
            rt.last_test_at = now_s
            rt.last_test_error = ""
            msg = f"出口 [{cfg['name']}] ({cfg['listen_port']}) 可用 · {ms} ms · IP {exit_ip} ({loc or '未知'} · {rtype})"
            self.log("INFO", msg)
            return True, msg, {"gateway": rt.snapshot()}
        except Exception as exc:
            err_s = str(exc)[:120]
            rt.last_test_ok = False
            rt.last_test_latency_ms = None
            rt.last_test_location = ""
            rt.last_test_type = ""
            rt.last_test_at = now_s
            rt.last_test_error = err_s
            msg = f"出口 [{cfg['name']}] ({cfg['listen_port']}) 测试失败：{err_s}"
            self.log("WARN", msg)
            return False, msg, {"gateway": rt.snapshot()}

    def remove_gateway(self, gid: int) -> tuple[bool, str]:
        self.stop_gateway(gid)
        with self._lock:
            self._runtimes.pop(gid, None)
        ok = self.db.delete_gateway(gid)
        return ok, "已删除网关" if ok else "网关不存在"

    def shutdown(self) -> None:
        with self._lock:
            ids = list(self._runtimes.keys())
        for gid in ids:
            with self._lock:
                rt = self._runtimes.get(gid)
            if rt and rt.running:
                async def _close(target: GatewayRuntime = rt) -> None:
                    if target.server:
                        target.server.close()
                        await target.server.wait_closed()
                        target.server = None
                try:
                    self._run_coro(_close(), timeout=2.0)
                except Exception:
                    pass
        if self._loop and self._loop.is_running():
            self._loop.call_soon_threadsafe(self._loop.stop)
