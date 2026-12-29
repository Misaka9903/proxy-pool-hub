from __future__ import annotations

import asyncio
import base64
import json
import re
import socket
import ssl
import struct
import time
import urllib.request
from typing import Any, Callable, Optional
from urllib.parse import urlparse

from .models import ENCRYPTED_PROTOCOLS, AppSettings, ProbeResult

_DATACENTER_KEYWORDS = (
    "amazon", "aws", "google cloud", "google llc", "microsoft", "azure",
    "digitalocean", "linode", "akamai connected", "vultr", "hetzner",
    "ovh", "oracle", "alibaba", "aliyun", "tencent", "huawei cloud",
    "choopa", "contabo", "scaleway", "hostinger", "leaseweb", "datacamp",
    "m247", "packethub", "clouvider", "cloudflare", "fastly", "upcloud",
    "kamatera", "ionos", "godaddy", "rackspace", "server", "hosting",
    "datacenter", "data center", "vps", "cloud",
)

_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def fetch_local_public_ip(timeout: float = 4.0) -> Optional[str]:
    """Race multiple endpoints concurrently and return the first valid public IPv4."""
    from concurrent.futures import ThreadPoolExecutor, as_completed

    urls = (
        "https://myip.ipip.net/ip",
        "http://ip-api.com/json/?fields=query",
        "https://api.ipify.org?format=json",
    )

    def _fetch_one(url: str) -> Optional[str]:
        req = urllib.request.Request(url, headers={"User-Agent": "ResidentialProxyPool/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            text = resp.read().decode("utf-8", "replace").strip()
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                ip = data.get("ip") or data.get("query")
                if isinstance(ip, str) and _IP_RE.fullmatch(ip.strip()):
                    return ip.strip()
        except Exception:
            pass
        m = _IP_RE.search(text)
        return m.group(1) if m else None

    ex = ThreadPoolExecutor(max_workers=len(urls))
    try:
        futs = [ex.submit(_fetch_one, u) for u in urls]
        for fut in as_completed(futs, timeout=timeout + 0.5):
            try:
                ip = fut.result()
                if ip:
                    return ip
            except Exception:
                continue
    except Exception:
        pass
    finally:
        ex.shutdown(wait=False, cancel_futures=True)
    return None


def classify_residential_type(
    is_hosting: Optional[bool],
    is_mobile: Optional[bool],
    org: str = "",
    isp: str = "",
) -> str:
    if is_mobile:
        return "mobile"
    if is_hosting:
        return "datacenter"
    combined = f"{org} {isp}".lower()
    if any(kw in combined for kw in _DATACENTER_KEYWORDS):
        return "datacenter"
    if is_hosting is False and (org or isp):
        return "isp"
    return "unknown"


def _decode_chunked(body: bytes) -> bytes:
    out = bytearray()
    pos = 0
    length = len(body)
    while pos < length:
        end = body.find(b"\r\n", pos)
        if end == -1:
            break
        size_line = body[pos:end].split(b";", 1)[0].strip()
        if not size_line:
            break
        try:
            size = int(size_line, 16)
        except ValueError:
            break
        if size == 0:
            break
        pos = end + 2
        out.extend(body[pos : pos + size])
        pos += size + 2
    return bytes(out)


async def _safe_close_writer(writer: Optional[asyncio.StreamWriter], timeout: float = 1.0) -> None:
    """Close a StreamWriter without hanging forever on stalled TLS close_notify handshakes."""
    if writer is None:
        return
    try:
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), timeout=timeout)
    except Exception:
        try:
            transport = writer.transport
            if transport is not None:
                transport.abort()
        except Exception:
            pass


async def _read_http_response(
    reader: asyncio.StreamReader, timeout: float
) -> tuple[int, dict[str, str], bytes]:
    deadline = time.monotonic() + max(0.5, float(timeout))

    def _rem() -> float:
        r = deadline - time.monotonic()
        if r <= 0:
            raise asyncio.TimeoutError("response deadline exceeded")
        return r

    raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=_rem())
    head_text = raw_head.decode("iso-8859-1", errors="replace")
    lines = head_text.split("\r\n")
    if not lines:
        raise ValueError("empty HTTP response")
    parts = lines[0].split(" ", 2)
    status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    headers: dict[str, str] = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    body = bytearray()
    if "content-length" in headers and headers["content-length"].isdigit():
        target_len = min(int(headers["content-length"]), 65536)
        if target_len > 0:
            body.extend(await asyncio.wait_for(reader.readexactly(target_len), timeout=_rem()))
    else:
        while len(body) < 65536:
            try:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=_rem())
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            body.extend(chunk)
    raw_body = bytes(body)
    if "chunked" in headers.get("transfer-encoding", "").lower():
        raw_body = _decode_chunked(raw_body)
    return status, headers, raw_body


def _parse_probe_json(
    body: bytes, local_ip: Optional[str]
) -> tuple[Optional[str], str, Optional[dict[str, Any]]]:
    text = body.decode("utf-8", errors="replace").strip()
    if not text:
        return None, "unknown", None

    # Cloudflare /cdn-cgi/trace key=value format
    if "ip=" in text and ("\nfl=" in text or text.startswith("fl=") or "\nh=" in text):
        kv: dict[str, str] = {}
        for line in text.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                kv[k.strip()] = v.strip()
        ip_val = kv.get("ip", "")
        if _IP_RE.fullmatch(ip_val):
            return ip_val, "unknown", None

    try:
        data = json.loads(text)
    except Exception:
        m = _IP_RE.search(text)
        return (m.group(1) if m else None), "unknown", None

    if not isinstance(data, dict):
        return None, "unknown", None

    # ip-api.com format
    if data.get("status") == "success" and data.get("query"):
        exit_ip = str(data["query"]).strip()
        is_hosting = bool(data.get("hosting")) if "hosting" in data else None
        is_mobile = bool(data.get("mobile")) if "mobile" in data else None
        is_proxy_flag = bool(data.get("proxy")) if "proxy" in data else None
        org = str(data.get("org") or "").strip() or None
        isp = str(data.get("isp") or "").strip() or None
        rtype = classify_residential_type(is_hosting, is_mobile, org or "", isp or "")
        geo = {
            "country_code": str(data.get("countryCode") or "").upper() or None,
            "country_name": str(data.get("country") or "").strip() or None,
            "region": str(data.get("regionName") or "").strip() or None,
            "city": str(data.get("city") or "").strip() or None,
            "asn": str(data.get("as") or "").strip() or None,
            "org": org,
            "isp": isp,
            "is_hosting": int(is_hosting) if is_hosting is not None else None,
            "is_mobile": int(is_mobile) if is_mobile is not None else None,
            "is_proxy_flag": int(is_proxy_flag) if is_proxy_flag is not None else None,
            "residential_type": rtype,
        }
        return exit_ip, "unknown", geo

    # httpbin /get format
    origin = str(data.get("origin") or "").strip()
    headers_raw = data.get("headers") or {}
    headers_l = {str(k).lower(): str(v) for k, v in headers_raw.items()} if isinstance(headers_raw, dict) else {}

    exit_ip = None
    if origin:
        ips = _IP_RE.findall(origin)
        if ips:
            exit_ip = ips[0]
    elif data.get("ip"):
        m = _IP_RE.search(str(data["ip"]))
        if m:
            exit_ip = m.group(1)

    anonymity = "unknown"
    if exit_ip:
        xff = headers_l.get("x-forwarded-for", "")
        via = headers_l.get("via", "")
        proxy_conn = headers_l.get("proxy-connection", "")
        client_ip = headers_l.get("x-real-ip", "")
        has_local = bool(local_ip) and (
            local_ip in origin or local_ip in xff or local_ip in client_ip
        )
        if has_local:
            anonymity = "transparent"
        elif via or proxy_conn or ("," in origin):
            anonymity = "anonymous"
        else:
            anonymity = "elite"

    return exit_ip, anonymity, None


async def _socks5_handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    target_host: str,
    target_port: int,
    username: Optional[str],
    password: Optional[str],
    timeout: float,
) -> None:
    if username and password:
        writer.write(b"\x05\x02\x00\x02")
    else:
        writer.write(b"\x05\x01\x00")
    await writer.drain()
    resp = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
    if resp[0] != 0x05:
        raise ConnectionError("SOCKS5 invalid greeting")
    method = resp[1]
    if method == 0x02:
        u = (username or "").encode("utf-8")
        p = (password or "").encode("utf-8")
        writer.write(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
        await writer.drain()
        auth_resp = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        if auth_resp[1] != 0x00:
            raise ConnectionError("SOCKS5 auth failed")
    elif method != 0x00:
        raise ConnectionError(f"SOCKS5 unsupported auth method: {method}")

    host_b = target_host.encode("ascii")
    req = b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + struct.pack("!H", target_port)
    writer.write(req)
    await writer.drain()
    rep = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
    if rep[0] != 0x05 or rep[1] != 0x00:
        raise ConnectionError(f"SOCKS5 connect rejected: {rep[1]}")
    atyp = rep[3]
    if atyp == 0x01:
        await asyncio.wait_for(reader.readexactly(4 + 2), timeout=timeout)
    elif atyp == 0x03:
        ln = (await asyncio.wait_for(reader.readexactly(1), timeout=timeout))[0]
        await asyncio.wait_for(reader.readexactly(ln + 2), timeout=timeout)
    elif atyp == 0x04:
        await asyncio.wait_for(reader.readexactly(16 + 2), timeout=timeout)


async def _socks4_handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    target_ip: str,
    target_port: int,
    timeout: float,
) -> None:
    req = b"\x04\x01" + struct.pack("!H", target_port) + socket.inet_aton(target_ip) + b"\x00"
    writer.write(req)
    await writer.drain()
    rep = await asyncio.wait_for(reader.readexactly(8), timeout=timeout)
    if rep[0] != 0x00 or rep[1] != 0x5A:
        raise ConnectionError(f"SOCKS4 connect rejected: {rep[1]}")


async def _probe_via_url(
    proxy: dict[str, Any],
    url: str,
    target_ip_cache: dict[str, str],
    settings: AppSettings,
    local_ip: Optional[str],
) -> ProbeResult:
    parsed = urlparse(url)
    target_host = parsed.hostname or "httpbin.org"
    target_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    proto = proxy["protocol"]
    pid = int(proxy["id"])
    if proto in ENCRYPTED_PROTOCOLS:
        bport = int(proxy.get("bridge_port") or 0)
        if bport <= 0:
            return ProbeResult(proxy_id=pid, ok=False, error="mihomo bridge not ready")
        proto = "http"
        host = "127.0.0.1"
        port = bport
        username = None
        password = None
    else:
        host = proxy["host"]
        port = int(proxy["port"])
        username = proxy.get("username")
        password = proxy.get("password")

    writer: Optional[asyncio.StreamWriter] = None
    t0 = time.perf_counter()
    try:
        ssl_ctx = None
        if proto == "https":
            ssl_ctx = ssl.create_default_context()
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE

        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ssl_ctx),
            timeout=settings.connect_timeout_seconds,
        )

        if proto in ("http", "https"):
            auth_hdr = ""
            if username and password:
                tok = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
                auth_hdr = f"Proxy-Authorization: Basic {tok}\r\n"
            req = (
                f"GET {url} HTTP/1.1\r\n"
                f"Host: {target_host}\r\n"
                f"User-Agent: ResidentialProxyPool/1.0\r\n"
                f"Accept: application/json\r\n"
                f"{auth_hdr}"
                f"Connection: close\r\n\r\n"
            )
            writer.write(req.encode("latin-1"))
            await asyncio.wait_for(writer.drain(), timeout=settings.connect_timeout_seconds)
        elif proto == "socks5":
            await _socks5_handshake(
                reader, writer, target_host, target_port, username, password, settings.connect_timeout_seconds
            )
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {target_host}\r\n"
                f"User-Agent: ResidentialProxyPool/1.0\r\n"
                f"Accept: application/json\r\n"
                f"Connection: close\r\n\r\n"
            )
            writer.write(req.encode("latin-1"))
            await asyncio.wait_for(writer.drain(), timeout=settings.connect_timeout_seconds)
        elif proto == "socks4":
            tip = target_ip_cache.get(target_host)
            if not tip:
                tip = await asyncio.get_running_loop().run_in_executor(
                    None, socket.gethostbyname, target_host
                )
                target_ip_cache[target_host] = tip
            await _socks4_handshake(reader, writer, tip, target_port, settings.connect_timeout_seconds)
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {target_host}\r\n"
                f"User-Agent: ResidentialProxyPool/1.0\r\n"
                f"Accept: application/json\r\n"
                f"Connection: close\r\n\r\n"
            )
            writer.write(req.encode("latin-1"))
            await asyncio.wait_for(writer.drain(), timeout=settings.connect_timeout_seconds)
        else:
            return ProbeResult(proxy_id=pid, ok=False, error=f"unsupported protocol: {proto}")

        status, _hdrs, body = await _read_http_response(reader, settings.timeout_seconds)
        latency_ms = max(1, int((time.perf_counter() - t0) * 1000))
        if status != 200:
            return ProbeResult(proxy_id=pid, ok=False, latency_ms=latency_ms, error=f"HTTP {status}")

        exit_ip, anonymity, geo = _parse_probe_json(body, local_ip)
        if not exit_ip:
            return ProbeResult(proxy_id=pid, ok=False, latency_ms=latency_ms, error="no exit ip in response")
        return ProbeResult(
            proxy_id=pid,
            ok=True,
            latency_ms=latency_ms,
            exit_ip=exit_ip,
            anonymity=anonymity,
            geo=geo,
        )
    except asyncio.TimeoutError:
        return ProbeResult(proxy_id=pid, ok=False, error="timeout")
    except Exception as exc:
        return ProbeResult(proxy_id=pid, ok=False, error=f"{type(exc).__name__}: {str(exc)[:100]}")
    finally:
        await _safe_close_writer(writer)


async def _probe_https_tunnel(
    proxy: dict[str, Any],
    url: str,
    target_ip_cache: dict[str, str],
    settings: AppSettings,
    local_ip: Optional[str],
) -> ProbeResult:
    """Stage 2: Open a real CONNECT/SOCKS tunnel and perform strict TLS verification against target HTTPS URL."""
    parsed = urlparse(url)
    target_host = parsed.hostname or "www.cloudflare.com"
    target_port = parsed.port or 443
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    proto = proxy["protocol"]
    pid = int(proxy["id"])
    if proto in ENCRYPTED_PROTOCOLS:
        bport = int(proxy.get("bridge_port") or 0)
        if bport <= 0:
            return ProbeResult(proxy_id=pid, ok=False, error="mihomo bridge not ready")
        proto, host, port, username, password = "http", "127.0.0.1", bport, None, None
    else:
        host = proxy["host"]
        port = int(proxy["port"])
        username = proxy.get("username")
        password = proxy.get("password")

    writer: Optional[asyncio.StreamWriter] = None
    t0 = time.perf_counter()
    try:
        proxy_ssl_ctx = None
        if proto == "https":
            proxy_ssl_ctx = ssl.create_default_context()
            proxy_ssl_ctx.check_hostname = False
            proxy_ssl_ctx.verify_mode = ssl.CERT_NONE

        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=proxy_ssl_ctx),
            timeout=settings.connect_timeout_seconds,
        )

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
            await asyncio.wait_for(writer.drain(), timeout=settings.connect_timeout_seconds)
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=settings.connect_timeout_seconds)
            status_line = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
            parts = status_line.split(" ", 2)
            if len(parts) < 2 or not parts[1].startswith("2"):
                return ProbeResult(proxy_id=pid, ok=False, error=f"CONNECT rejected: {status_line[:50]}")
        elif proto == "socks5":
            await _socks5_handshake(
                reader, writer, target_host, target_port, username, password, settings.connect_timeout_seconds
            )
        elif proto == "socks4":
            tip = target_ip_cache.get(target_host)
            if not tip:
                tip = await asyncio.get_running_loop().run_in_executor(
                    None, socket.gethostbyname, target_host
                )
                target_ip_cache[target_host] = tip
            await _socks4_handshake(reader, writer, tip, target_port, settings.connect_timeout_seconds)
        else:
            return ProbeResult(proxy_id=pid, ok=False, error=f"unsupported protocol: {proto}")

        # Strict TLS verification on the tunneled target (blocks MITM/SSL-spoofing honeypots!)
        strict_ssl = ssl.create_default_context()
        await asyncio.wait_for(
            writer.start_tls(strict_ssl, server_hostname=target_host),
            timeout=settings.connect_timeout_seconds,
        )

        http_req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {target_host}\r\n"
            f"User-Agent: ResidentialProxyPool/1.0\r\n"
            f"Accept: */*\r\n"
            f"Connection: close\r\n\r\n"
        )
        writer.write(http_req.encode("latin-1"))
        await asyncio.wait_for(writer.drain(), timeout=settings.connect_timeout_seconds)

        status, _hdrs, body = await _read_http_response(reader, settings.timeout_seconds)
        latency_ms = max(1, int((time.perf_counter() - t0) * 1000))
        if status != 200:
            return ProbeResult(proxy_id=pid, ok=False, latency_ms=latency_ms, error=f"HTTPS {status}")

        exit_ip, _anon, _geo = _parse_probe_json(body, local_ip)
        if not exit_ip:
            return ProbeResult(proxy_id=pid, ok=False, latency_ms=latency_ms, error="HTTPS no exit ip")
        return ProbeResult(proxy_id=pid, ok=True, latency_ms=latency_ms, exit_ip=exit_ip)
    except ssl.SSLError as exc:
        return ProbeResult(proxy_id=pid, ok=False, error=f"TLS/MITM error: {str(exc)[:80]}")
    except asyncio.TimeoutError:
        return ProbeResult(proxy_id=pid, ok=False, error="HTTPS timeout")
    except Exception as exc:
        return ProbeResult(proxy_id=pid, ok=False, error=f"HTTPS {type(exc).__name__}: {str(exc)[:80]}")
    finally:
        await _safe_close_writer(writer)


async def probe_batch(
    proxies: list[dict[str, Any]],
    settings: AppSettings,
    local_ip: Optional[str],
    cancel_event: asyncio.Event,
    on_batch_done: Optional[Callable[[list[ProbeResult], int, int], None]] = None,
) -> list[ProbeResult]:
    total = len(proxies)
    if total == 0:
        return []
    sem = asyncio.Semaphore(settings.concurrency)
    target_ip_cache: dict[str, str] = {}
    all_results: list[ProbeResult] = []
    pending_flush: list[ProbeResult] = []
    done = 0
    last_flush_ts = time.monotonic()
    flush_lock = asyncio.Lock()

    per_proxy_cap = max(12.0, float(settings.timeout_seconds) * 2.5 + float(settings.connect_timeout_seconds))

    async def _probe_one(p: dict[str, Any]) -> ProbeResult:
        # Stage 1: anti-honeypot primary HTTP check (ip-api.com gives geo/ISP/hosting immediately!)
        res = await _probe_via_url(p, settings.probe_url, target_ip_cache, settings, local_ip)
        if (
            not res.ok
            and not cancel_event.is_set()
            and settings.fallback_probe_url
            and res.error
            and res.error in ("HTTP 429", "HTTP 503", "no exit ip in response")
        ):
            # Only fall back on rate-limit/503 — DO NOT mask 501 Gateway error from honeypots!
            res = await _probe_via_url(
                p, settings.fallback_probe_url, target_ip_cache, settings, local_ip
            )

        # Stage 2: strict-TLS HTTPS CONNECT verification (blocks MITM/fake HTTP-only honeypots!)
        if res.ok and settings.dual_check_enabled and settings.https_check_url and not cancel_event.is_set():
            res2 = await _probe_https_tunnel(
                p, settings.https_check_url, target_ip_cache, settings, local_ip
            )
            if not res2.ok:
                res = ProbeResult(
                    proxy_id=res.proxy_id,
                    ok=False,
                    latency_ms=res.latency_ms,
                    exit_ip=res.exit_ip,
                    error=f"dual-check {res2.error}",
                )
            else:
                # Prefer Stage 2 real HTTPS tunnel RTT & keep Stage 1 geo metadata
                res = ProbeResult(
                    proxy_id=res.proxy_id,
                    ok=True,
                    latency_ms=res2.latency_ms or res.latency_ms,
                    exit_ip=res2.exit_ip or res.exit_ip,
                    anonymity=res.anonymity,
                    geo=res.geo,
                )

        # Stage 3 (optional, non-fatal): anonymity header check via httpbin.org
        if (
            res.ok
            and settings.check_anonymity
            and settings.anonymity_check_url
            and res.anonymity == "unknown"
            and not cancel_event.is_set()
        ):
            res_anon = await _probe_via_url(
                p, settings.anonymity_check_url, target_ip_cache, settings, local_ip
            )
            if res_anon.ok and res_anon.anonymity != "unknown":
                res.anonymity = res_anon.anonymity
        return res

    async def worker(p: dict[str, Any]) -> None:
        nonlocal done
        if cancel_event.is_set():
            return
        async with sem:
            if cancel_event.is_set():
                return
            try:
                res = await asyncio.wait_for(_probe_one(p), timeout=per_proxy_cap)
            except asyncio.TimeoutError:
                res = ProbeResult(proxy_id=int(p["id"]), ok=False, error="probe total timeout")
            except asyncio.CancelledError:
                raise

            async with flush_lock:
                nonlocal last_flush_ts
                done += 1
                all_results.append(res)
                pending_flush.append(res)
                now_m = time.monotonic()
                if on_batch_done and (
                    done == 1
                    or len(pending_flush) >= 10
                    or (now_m - last_flush_ts) >= 0.4
                    or done == total
                ):
                    chunk = list(pending_flush)
                    pending_flush.clear()
                    last_flush_ts = now_m
                    on_batch_done(chunk, done, total)

    tasks = [asyncio.create_task(worker(p)) for p in proxies]

    async def _watch_cancel() -> None:
        await cancel_event.wait()
        for t in tasks:
            if not t.done():
                t.cancel()

    watcher = asyncio.create_task(_watch_cancel())
    try:
        await asyncio.gather(*tasks, return_exceptions=True)
    finally:
        watcher.cancel()
        try:
            await watcher
        except (asyncio.CancelledError, Exception):
            pass

    if pending_flush and on_batch_done:
        on_batch_done(list(pending_flush), done, total)
        pending_flush.clear()

    return all_results


def enrich_ips_via_ip_api(ips: list[str], timeout: float = 10.0) -> dict[str, dict[str, Any]]:
    """Batch-query ip-api.com (up to 100 IPs per POST) for ASN/ISP/hosting/mobile metadata."""
    unique = [ip.strip() for ip in dict.fromkeys(ips) if ip and _IP_RE.fullmatch(ip.strip())]
    if not unique:
        return {}
    out: dict[str, dict[str, Any]] = {}
    fields = "status,query,countryCode,country,regionName,city,isp,org,as,mobile,proxy,hosting"
    url = f"http://ip-api.com/batch?fields={fields}"
    for i in range(0, len(unique), 100):
        chunk = unique[i : i + 100]
        payload = json.dumps([{"query": ip} for ip in chunk]).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=payload,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "User-Agent": "ResidentialProxyPool/1.0",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                rows = json.loads(resp.read().decode("utf-8", "replace"))
            if not isinstance(rows, list):
                continue
            for d in rows:
                if not isinstance(d, dict) or d.get("status") != "success":
                    continue
                ip = str(d.get("query") or "").strip()
                if not ip:
                    continue
                is_hosting = bool(d.get("hosting")) if "hosting" in d else None
                is_mobile = bool(d.get("mobile")) if "mobile" in d else None
                is_proxy_flag = bool(d.get("proxy")) if "proxy" in d else None
                org = str(d.get("org") or "").strip() or None
                isp = str(d.get("isp") or "").strip() or None
                rtype = classify_residential_type(is_hosting, is_mobile, org or "", isp or "")
                out[ip] = {
                    "ip": ip,
                    "country_code": str(d.get("countryCode") or "").upper() or None,
                    "country_name": str(d.get("country") or "").strip() or None,
                    "region": str(d.get("regionName") or "").strip() or None,
                    "city": str(d.get("city") or "").strip() or None,
                    "asn": str(d.get("as") or "").strip() or None,
                    "org": org,
                    "isp": isp,
                    "is_hosting": int(is_hosting) if is_hosting is not None else None,
                    "is_mobile": int(is_mobile) if is_mobile is not None else None,
                    "is_proxy_flag": int(is_proxy_flag) if is_proxy_flag is not None else None,
                    "residential_type": rtype,
                }
        except Exception:
            break
    return out
