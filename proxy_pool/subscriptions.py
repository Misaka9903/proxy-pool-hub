from __future__ import annotations

import base64
import hashlib
import json
import re
import ssl
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, unquote, urlparse

try:
    import yaml  # type: ignore
except Exception:
    yaml = None

from .models import ENCRYPTED_PROTOCOLS, ProxyCandidate, SourceConfig


def _b64_decode_text(raw: str) -> Optional[str]:
    s = "".join(raw.strip().split())
    if not s or len(s) < 8:
        return None
    # Reject obviously plain YAML or URI text before base64 decoding
    if any(tok in s for tok in ("://", "proxies:")):
        return None
    # URL-safe & standard base64 with auto padding
    s_norm = s.replace("-", "+").replace("_", "/")
    pad = (-len(s_norm)) % 4
    s_norm += "=" * pad
    try:
        decoded = base64.b64decode(s_norm, validate=False).decode("utf-8", errors="strict")
    except Exception:
        return None
    if any(k in decoded for k in ("://", "proxies:", "server:")):
        return decoded
    return None


def _short_hash(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()[:8]


def _make_node_name(raw_name: str, proto: str, host: str, port: int) -> str:
    name = unquote(raw_name or "").strip()
    if name:
        return name[:80]
    return f"{proto}-{host}:{port}"


def _qs_first(qs: dict[str, list[str]], *keys: str, default: str = "") -> str:
    for k in keys:
        vals = qs.get(k)
        if vals and vals[0] != "":
            return vals[0]
    return default


def _parse_bool(val: Any) -> bool:
    return str(val).strip().lower() in ("1", "true", "yes", "on")


def _apply_transport_mihomo(cfg: dict[str, Any], network: str, qs: dict[str, list[str]]) -> None:
    net = (network or "tcp").strip().lower()
    if net in ("tcp", "raw", "none", ""):
        return
    if net in ("ws", "websocket"):
        cfg["network"] = "ws"
        ws_opts: dict[str, Any] = {}
        path = _qs_first(qs, "path")
        host = _qs_first(qs, "host")
        if path:
            ws_opts["path"] = unquote(path)
        if host:
            ws_opts["headers"] = {"Host": unquote(host)}
        if ws_opts:
            cfg["ws-opts"] = ws_opts
    elif net == "grpc":
        cfg["network"] = "grpc"
        svc = _qs_first(qs, "serviceName", "service-name", "path")
        if svc:
            cfg["grpc-opts"] = {"grpc-service-name": unquote(svc)}
    elif net in ("h2", "http"):
        cfg["network"] = "h2"
        h2_opts: dict[str, Any] = {}
        path = _qs_first(qs, "path")
        host = _qs_first(qs, "host")
        if path:
            h2_opts["path"] = unquote(path)
        if host:
            h2_opts["host"] = [h.strip() for h in unquote(host).split(",") if h.strip()]
        if h2_opts:
            cfg["h2-opts"] = h2_opts


def _parse_vmess_uri(uri: str, source_id: str) -> Optional[ProxyCandidate]:
    body = uri[len("vmess://"):].strip()
    decoded = _b64_decode_text(body)
    if not decoded:
        # Handle plain base64 JSON without ://
        b = body.replace("-", "+").replace("_", "/")
        b += "=" * ((-len(b)) % 4)
        try:
            decoded = base64.b64decode(b).decode("utf-8", errors="strict")
        except Exception:
            return None
    try:
        d = json.loads(decoded)
    except Exception:
        return None
    if not isinstance(d, dict):
        return None
    host = str(d.get("add") or d.get("host") or "").strip()
    try:
        port = int(d.get("port"))
    except Exception:
        return None
    uuid = str(d.get("id") or "").strip()
    if not host or not (1 <= port <= 65535) or not uuid:
        return None

    name = _make_node_name(str(d.get("ps") or ""), "vmess", host, port)
    try:
        aid = int(d.get("aid") or 0)
    except Exception:
        aid = 0
    cipher = str(d.get("scy") or "auto").strip() or "auto"
    tls_on = str(d.get("tls") or "").lower() in ("tls", "1", "true")
    sni = str(d.get("sni") or "").strip()
    net = str(d.get("net") or "tcp").strip().lower()

    mihomo_cfg: dict[str, Any] = {
        "name": f"{name}#{_short_hash(uri)}",
        "type": "vmess",
        "server": host,
        "port": port,
        "uuid": uuid,
        "alterId": aid,
        "cipher": cipher,
        "udp": True,
    }
    if tls_on:
        mihomo_cfg["tls"] = True
        if sni:
            mihomo_cfg["servername"] = sni
        elif d.get("host") and net == "ws":
            mihomo_cfg["servername"] = str(d["host"]).strip()
    if net == "ws":
        mihomo_cfg["network"] = "ws"
        ws_opts: dict[str, Any] = {}
        if d.get("path"):
            ws_opts["path"] = str(d["path"])
        if d.get("host"):
            ws_opts["headers"] = {"Host": str(d["host"])}
        if ws_opts:
            mihomo_cfg["ws-opts"] = ws_opts
    elif net == "grpc":
        mihomo_cfg["network"] = "grpc"
        if d.get("path"):
            mihomo_cfg["grpc-opts"] = {"grpc-service-name": str(d["path"])}
    elif net == "h2":
        mihomo_cfg["network"] = "h2"
        h2_opts: dict[str, Any] = {}
        if d.get("path"):
            h2_opts["path"] = str(d["path"])
        if d.get("host"):
            h2_opts["host"] = [str(d["host"])]
        if h2_opts:
            mihomo_cfg["h2-opts"] = h2_opts

    return ProxyCandidate(
        protocol="vmess",
        host=host,
        port=port,
        source_id=source_id,
        node_name=name,
        origin="subscription",
        raw_config=json.dumps(mihomo_cfg, ensure_ascii=False),
    )


def _parse_vless_uri(uri: str, source_id: str) -> Optional[ProxyCandidate]:
    u = urlparse(uri)
    host = u.hostname or ""
    port = u.port or 0
    uuid = unquote(u.username or "")
    if not host or not (1 <= port <= 65535) or not uuid:
        return None
    qs = parse_qs(u.query, keep_blank_values=False)
    name = _make_node_name(u.fragment, "vless", host, port)
    sec = _qs_first(qs, "security", default="none").lower()
    net = _qs_first(qs, "type", "net", default="tcp").lower()

    mihomo_cfg: dict[str, Any] = {
        "name": f"{name}#{_short_hash(uri)}",
        "type": "vless",
        "server": host,
        "port": port,
        "uuid": uuid,
        "udp": True,
    }
    if sec in ("tls", "reality"):
        mihomo_cfg["tls"] = True
        sni = _qs_first(qs, "sni", "peer")
        if sni:
            mihomo_cfg["servername"] = sni
        fp = _qs_first(qs, "fp")
        if fp:
            mihomo_cfg["client-fingerprint"] = fp
        alpn = _qs_first(qs, "alpn")
        if alpn:
            mihomo_cfg["alpn"] = [x.strip() for x in unquote(alpn).split(",") if x.strip()]
        if _parse_bool(_qs_first(qs, "allowInsecure", "insecure")):
            mihomo_cfg["skip-cert-verify"] = True
        if sec == "reality":
            ropts: dict[str, Any] = {}
            pbk = _qs_first(qs, "pbk")
            sid = _qs_first(qs, "sid")
            if pbk:
                ropts["public-key"] = pbk
            if sid:
                ropts["short-id"] = sid
            if ropts:
                mihomo_cfg["reality-opts"] = ropts
    flow = _qs_first(qs, "flow")
    if flow:
        mihomo_cfg["flow"] = flow
    _apply_transport_mihomo(mihomo_cfg, net, qs)

    return ProxyCandidate(
        protocol="vless",
        host=host,
        port=port,
        source_id=source_id,
        node_name=name,
        origin="subscription",
        raw_config=json.dumps(mihomo_cfg, ensure_ascii=False),
    )


def _parse_trojan_uri(uri: str, source_id: str) -> Optional[ProxyCandidate]:
    u = urlparse(uri)
    host = u.hostname or ""
    port = u.port or 0
    password = unquote(u.username or "")
    if not host or not (1 <= port <= 65535) or not password:
        return None
    qs = parse_qs(u.query, keep_blank_values=False)
    name = _make_node_name(u.fragment, "trojan", host, port)
    net = _qs_first(qs, "type", "net", default="tcp").lower()

    mihomo_cfg: dict[str, Any] = {
        "name": f"{name}#{_short_hash(uri)}",
        "type": "trojan",
        "server": host,
        "port": port,
        "password": password,
        "udp": True,
    }
    sni = _qs_first(qs, "sni", "peer")
    if sni:
        mihomo_cfg["sni"] = sni
    if _parse_bool(_qs_first(qs, "allowInsecure", "insecure")):
        mihomo_cfg["skip-cert-verify"] = True
    fp = _qs_first(qs, "fp")
    if fp:
        mihomo_cfg["client-fingerprint"] = fp
    alpn = _qs_first(qs, "alpn")
    if alpn:
        mihomo_cfg["alpn"] = [x.strip() for x in unquote(alpn).split(",") if x.strip()]
    _apply_transport_mihomo(mihomo_cfg, net, qs)

    return ProxyCandidate(
        protocol="trojan",
        host=host,
        port=port,
        source_id=source_id,
        node_name=name,
        origin="subscription",
        raw_config=json.dumps(mihomo_cfg, ensure_ascii=False),
    )


def _parse_ss_uri(uri: str, source_id: str) -> Optional[ProxyCandidate]:
    raw = uri[len("ss://"):].strip()
    frag = ""
    if "#" in raw:
        raw, frag = raw.split("#", 1)
    query = ""
    if "?" in raw:
        raw, query = raw.split("?", 1)

    method = password = host = ""
    port = 0
    if "@" in raw:
        userinfo, hostport = raw.rsplit("@", 1)
        if ":" not in userinfo:
            b = userinfo.replace("-", "+").replace("_", "/")
            b += "=" * ((-len(b)) % 4)
            try:
                userinfo = base64.b64decode(b).decode("utf-8", errors="strict")
            except Exception:
                return None
        if ":" in userinfo:
            method, password = userinfo.split(":", 1)
        else:
            return None
        u = urlparse(f"ss://x@{hostport}")
        host = u.hostname or ""
        port = u.port or 0
    else:
        b = raw.replace("-", "+").replace("_", "/")
        b += "=" * ((-len(b)) % 4)
        try:
            decoded = base64.b64decode(b).decode("utf-8", errors="strict")
        except Exception:
            return None
        if "@" not in decoded:
            return None
        userinfo, hostport = decoded.rsplit("@", 1)
        if ":" not in userinfo:
            return None
        method, password = userinfo.split(":", 1)
        u = urlparse(f"ss://x@{hostport}")
        host = u.hostname or ""
        port = u.port or 0

    method = unquote(method).strip()
    password = unquote(password)
    if not host or not (1 <= port <= 65535) or not method:
        return None
    name = _make_node_name(frag, "ss", host, port)
    mihomo_cfg: dict[str, Any] = {
        "name": f"{name}#{_short_hash(uri)}",
        "type": "ss",
        "server": host,
        "port": port,
        "cipher": method,
        "password": password,
        "udp": True,
    }
    return ProxyCandidate(
        protocol="ss",
        host=host,
        port=port,
        source_id=source_id,
        node_name=name,
        origin="subscription",
        raw_config=json.dumps(mihomo_cfg, ensure_ascii=False),
    )


def _parse_hy2_uri(uri: str, source_id: str) -> Optional[ProxyCandidate]:
    norm = "https://" + uri.split("://", 1)[1]
    u = urlparse(norm)
    host = u.hostname or ""
    port = u.port or 443
    password = unquote(u.username or "")
    if u.password:
        password = f"{password}:{unquote(u.password)}"
    if not host or not (1 <= port <= 65535) or not password:
        return None
    qs = parse_qs(u.query, keep_blank_values=False)
    name = _make_node_name(u.fragment, "hysteria2", host, port)
    mihomo_cfg: dict[str, Any] = {
        "name": f"{name}#{_short_hash(uri)}",
        "type": "hysteria2",
        "server": host,
        "port": port,
        "password": password,
        "udp": True,
    }
    sni = _qs_first(qs, "sni")
    if sni:
        mihomo_cfg["sni"] = sni
    if _parse_bool(_qs_first(qs, "insecure", "allowInsecure")):
        mihomo_cfg["skip-cert-verify"] = True
    obfs = _qs_first(qs, "obfs")
    if obfs:
        mihomo_cfg["obfs"] = obfs
        obfs_pw = _qs_first(qs, "obfs-password")
        if obfs_pw:
            mihomo_cfg["obfs-password"] = obfs_pw
    alpn = _qs_first(qs, "alpn")
    if alpn:
        mihomo_cfg["alpn"] = [x.strip() for x in unquote(alpn).split(",") if x.strip()]
    return ProxyCandidate(
        protocol="hysteria2",
        host=host,
        port=port,
        source_id=source_id,
        node_name=name,
        origin="subscription",
        raw_config=json.dumps(mihomo_cfg, ensure_ascii=False),
    )


def _parse_tuic_uri(uri: str, source_id: str) -> Optional[ProxyCandidate]:
    norm = "https://" + uri.split("://", 1)[1]
    u = urlparse(norm)
    host = u.hostname or ""
    port = u.port or 443
    uuid = unquote(u.username or "")
    password = unquote(u.password or "")
    if not host or not (1 <= port <= 65535) or not uuid:
        return None
    qs = parse_qs(u.query, keep_blank_values=False)
    name = _make_node_name(u.fragment, "tuic", host, port)
    mihomo_cfg: dict[str, Any] = {
        "name": f"{name}#{_short_hash(uri)}",
        "type": "tuic",
        "server": host,
        "port": port,
        "uuid": uuid,
        "password": password,
        "udp": True,
    }
    sni = _qs_first(qs, "sni")
    if sni:
        mihomo_cfg["sni"] = sni
    if _parse_bool(_qs_first(qs, "allow_insecure", "insecure")):
        mihomo_cfg["skip-cert-verify"] = True
    cc = _qs_first(qs, "congestion_control")
    if cc:
        mihomo_cfg["congestion-controller"] = cc
    umode = _qs_first(qs, "udp_relay_mode")
    if umode:
        mihomo_cfg["udp-relay-mode"] = umode
    alpn = _qs_first(qs, "alpn")
    if alpn:
        mihomo_cfg["alpn"] = [x.strip() for x in unquote(alpn).split(",") if x.strip()]
    return ProxyCandidate(
        protocol="tuic",
        host=host,
        port=port,
        source_id=source_id,
        node_name=name,
        origin="subscription",
        raw_config=json.dumps(mihomo_cfg, ensure_ascii=False),
    )


def _parse_anytls_uri(uri: str, source_id: str) -> Optional[ProxyCandidate]:
    norm = "https://" + uri.split("://", 1)[1]
    u = urlparse(norm)
    host = u.hostname or ""
    port = u.port or 443
    password = unquote(u.username or "")
    if u.password:
        password = f"{password}:{unquote(u.password)}"
    if not host or not (1 <= port <= 65535) or not password:
        return None
    qs = parse_qs(u.query, keep_blank_values=False)
    name = _make_node_name(u.fragment, "anytls", host, port)
    mihomo_cfg: dict[str, Any] = {
        "name": f"{name}#{_short_hash(uri)}",
        "type": "anytls",
        "server": host,
        "port": port,
        "password": password,
        "udp": True,
    }
    sni = _qs_first(qs, "sni", "peer")
    if sni:
        mihomo_cfg["sni"] = sni
    if _parse_bool(_qs_first(qs, "insecure", "allowInsecure")):
        mihomo_cfg["skip-cert-verify"] = True
    alpn = _qs_first(qs, "alpn")
    if alpn:
        mihomo_cfg["alpn"] = [x.strip() for x in unquote(alpn).split(",") if x.strip()]
    fp = _qs_first(qs, "fp")
    if fp:
        mihomo_cfg["client-fingerprint"] = fp
    return ProxyCandidate(
        protocol="anytls",
        host=host,
        port=port,
        source_id=source_id,
        node_name=name,
        origin="subscription",
        raw_config=json.dumps(mihomo_cfg, ensure_ascii=False),
    )


def _parse_plain_proxy_uri(uri: str, source_id: str) -> Optional[ProxyCandidate]:
    u = urlparse(uri)
    proto = (u.scheme or "").lower()
    if proto == "socks5h":
        proto = "socks5"
    elif proto == "socks4a":
        proto = "socks4"
    if proto not in ("http", "https", "socks4", "socks5"):
        return None
    host = u.hostname or ""
    port = u.port or 0
    if not host or not (1 <= port <= 65535):
        return None
    name = unquote(u.fragment).strip() or None
    return ProxyCandidate(
        protocol=proto,
        host=host,
        port=port,
        source_id=source_id,
        username=unquote(u.username) if u.username else None,
        password=unquote(u.password) if u.password else None,
        node_name=name,
        origin="subscription",
    )


def _parse_clash_proxy_dict(d: dict[str, Any], source_id: str) -> Optional[ProxyCandidate]:
    if not isinstance(d, dict):
        return None
    raw_type = str(d.get("type") or "").strip().lower()
    if raw_type == "hy2":
        raw_type = "hysteria2"
    elif raw_type == "socks":
        raw_type = "socks5"
    host = str(d.get("server") or "").strip()
    try:
        port = int(d.get("port"))
    except Exception:
        return None
    if not host or not (1 <= port <= 65535):
        return None
    name = str(d.get("name") or "").strip() or f"{raw_type}-{host}:{port}"

    if raw_type in ("http", "https", "socks5", "socks4"):
        proto = "https" if (raw_type == "http" and d.get("tls")) else raw_type
        return ProxyCandidate(
            protocol=proto,
            host=host,
            port=port,
            source_id=source_id,
            username=str(d.get("username")) if d.get("username") else None,
            password=str(d.get("password")) if d.get("password") else None,
            node_name=name,
            origin="subscription",
        )

    if raw_type in ENCRYPTED_PROTOCOLS:
        cfg = dict(d)
        cfg["type"] = raw_type
        cfg["server"] = host
        cfg["port"] = port
        cfg["name"] = f"{name}#{_short_hash(json.dumps(d, sort_keys=True, ensure_ascii=False))}"
        return ProxyCandidate(
            protocol=raw_type,
            host=host,
            port=port,
            source_id=source_id,
            node_name=name,
            origin="subscription",
            raw_config=json.dumps(cfg, ensure_ascii=False),
        )
    return None


_INFO_NODE_KEYWORDS = (
    "剩余流量", "距离下次重置", "套餐到期", "到期时间", "过期时间",
    "防丢失", "放丢失", "官网:", "官网：", "建议：", "公告",
)


def _is_info_banner_node(name: str) -> bool:
    s = (name or "").strip()
    if not s:
        return False
    return any(kw in s for kw in _INFO_NODE_KEYWORDS)


def _split_kw_list(raw: Any) -> list[str]:
    if isinstance(raw, list):
        items = [str(x).strip() for x in raw]
    else:
        items = re.split(r"[,，;\n\r]+", str(raw or ""))
    out: list[str] = []
    seen: set[str] = set()
    for it in items:
        s = it.strip()
        if s and s.lower() not in seen:
            seen.add(s.lower())
            out.append(s)
    return out


def normalize_filter_rules(raw: dict[str, Any] | None) -> dict[str, Any]:
    d = raw if isinstance(raw, dict) else {}
    inc_raw = d.get("include_keywords", "")
    exc_raw = d.get("exclude_keywords", "")
    inc_list = _split_kw_list(inc_raw)
    exc_list = _split_kw_list(exc_raw)
    protos = [x.lower() for x in _split_kw_list(d.get("protocols", []))]
    excluded_names_raw = d.get("excluded_node_names", [])
    excluded_names: list[str] = []
    seen_ex: set[str] = set()
    if isinstance(excluded_names_raw, list):
        for n in excluded_names_raw:
            s = str(n or "").strip()
            if s and s not in seen_ex:
                seen_ex.add(s)
                excluded_names.append(s)
    return {
        "skip_info_nodes": bool(d.get("skip_info_nodes", True)),
        "include_keywords": ", ".join(inc_list),
        "exclude_keywords": ", ".join(exc_list),
        "exclude_regex": str(d.get("exclude_regex") or "").strip(),
        "protocols": protos,
        "excluded_node_names": excluded_names,
    }


def should_keep_node(node_name: str, protocol: str, rules: dict[str, Any] | None) -> tuple[bool, str]:
    r = normalize_filter_rules(rules)
    name = (node_name or "").strip()
    name_l = name.lower()
    proto_l = (protocol or "").strip().lower()
    if r["skip_info_nodes"] and _is_info_banner_node(name):
        return False, "info_node"
    if name and name in r["excluded_node_names"]:
        return False, "excluded_node"
    if r["protocols"] and proto_l not in r["protocols"]:
        return False, "protocol"
    inc_kws = _split_kw_list(r["include_keywords"])
    if inc_kws and not any(kw.lower() in name_l for kw in inc_kws):
        return False, "include_miss"
    exc_kws = _split_kw_list(r["exclude_keywords"])
    if exc_kws and any(kw.lower() in name_l for kw in exc_kws):
        return False, "exclude_kw"
    rx_str = r["exclude_regex"]
    if rx_str:
        try:
            if re.search(rx_str, name, re.IGNORECASE):
                return False, "exclude_regex"
        except re.error:
            pass
    return True, ""


def parse_subscription_userinfo(header_val: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if not header_val:
        return out
    for part in re.split(r"[;\s,]+", str(header_val).strip()):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip().lower()
        v = v.strip()
        try:
            num = int(float(v))
        except ValueError:
            continue
        if k == "upload" and num >= 0:
            out["upload_bytes"] = num
        elif k == "download" and num >= 0:
            out["download_bytes"] = num
        elif k == "total" and num >= 0:
            out["total_bytes"] = num
        elif k == "expire" and num > 0:
            out["expire_ts"] = num
    return out


def extract_banner_meta(info_notes: list[str]) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    cleaned = [str(n).strip() for n in info_notes if str(n).strip()]
    if cleaned:
        meta["info_notes"] = cleaned[:10]
    for note in cleaned:
        if "剩余流量" in note and "remaining_text" not in meta:
            m = re.search(r"([0-9]+(?:\.[0-9]+)?\s*(?:TB|GB|MB|KB|TiB|GiB|MiB|B))", note, re.IGNORECASE)
            if m:
                meta["remaining_text"] = m.group(1).strip()
        if ("到期" in note or "过期" in note) and "expire_date" not in meta:
            m = re.search(r"(\d{4}[-/年]\d{1,2}[-/月]\d{1,2})", note)
            if m:
                raw_d = m.group(1).replace("年", "-").replace("月", "-").replace("/", "-")
                try:
                    dt = datetime.strptime(raw_d, "%Y-%m-%d").replace(tzinfo=timezone.utc)
                    meta["expire_date"] = dt.strftime("%Y-%m-%d")
                    meta["expire_ts"] = int(dt.timestamp())
                except ValueError:
                    pass
        if "重置" in note and "reset_days" not in meta:
            m = re.search(r"(\d+)\s*天", note)
            if m:
                meta["reset_days"] = int(m.group(1))
    return meta


def parse_subscription_content(
    content: str,
    source_id: str,
    skip_info_nodes: bool = True,
    filter_rules: dict[str, Any] | None = None,
    info_notes_out: list[str] | None = None,
) -> tuple[list[ProxyCandidate], int, dict[str, int]]:
    """Parse Clash/Mihomo YAML, Base64 URI lists, or plain URI lists."""
    text = (content or "").lstrip("\ufeff").strip()
    if not text:
        return [], 0, {"empty": 1}

    eff_rules = normalize_filter_rules(filter_rules if filter_rules is not None else {"skip_info_nodes": skip_info_nodes})

    # 1. Try Base64 decode if applicable
    decoded = _b64_decode_text(text)
    if decoded:
        text = decoded.lstrip("\ufeff").strip()

    accepted: list[ProxyCandidate] = []
    seen: set[tuple[str, str, int, str]] = set()
    rej: dict[str, int] = {}
    fetched = 0
    notes_seen: set[str] = set()

    def push(c: Optional[ProxyCandidate]) -> None:
        if c is None:
            rej["invalid"] = rej.get("invalid", 0) + 1
            return
        nm = (c.node_name or "").strip()
        if _is_info_banner_node(nm) and info_notes_out is not None and nm not in notes_seen:
            notes_seen.add(nm)
            info_notes_out.append(nm)
        keep, reason = should_keep_node(nm, c.protocol, eff_rules)
        if not keep:
            rej[reason] = rej.get(reason, 0) + 1
            return
        # Subscription nodes may share server:port with different UUID/path/name
        key = (c.protocol, c.host, c.port, c.node_name or "")
        if key in seen:
            rej["dup"] = rej.get("dup", 0) + 1
            return
        seen.add(key)
        accepted.append(c)

    # 2. Try Clash / Mihomo YAML
    if yaml is not None and re.search(r"(?m)^\s*proxies\s*:", text):
        try:
            obj = yaml.safe_load(text)
            if isinstance(obj, dict) and isinstance(obj.get("proxies"), list):
                for item in obj["proxies"]:
                    fetched += 1
                    push(_parse_clash_proxy_dict(item, source_id))
                return accepted, fetched, rej
        except Exception:
            pass

    # 3. Line-by-line URI parsing
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        if "://" not in line:
            continue
        fetched += 1
        scheme = line.split("://", 1)[0].lower()
        if scheme == "vmess":
            push(_parse_vmess_uri(line, source_id))
        elif scheme == "vless":
            push(_parse_vless_uri(line, source_id))
        elif scheme == "trojan":
            push(_parse_trojan_uri(line, source_id))
        elif scheme == "ss":
            push(_parse_ss_uri(line, source_id))
        elif scheme in ("hysteria2", "hy2"):
            push(_parse_hy2_uri(line, source_id))
        elif scheme == "tuic":
            push(_parse_tuic_uri(line, source_id))
        elif scheme == "anytls":
            push(_parse_anytls_uri(line, source_id))
        elif scheme in ("http", "https", "socks4", "socks4a", "socks5", "socks5h"):
            push(_parse_plain_proxy_uri(line, source_id))
        else:
            rej["unsupported"] = rej.get("unsupported", 0) + 1

    return accepted, fetched, rej


def _extract_response_meta(headers: Any) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    if not headers:
        return meta
    uinfo = headers.get("Subscription-Userinfo") or headers.get("subscription-userinfo") or ""
    if uinfo:
        meta.update(parse_subscription_userinfo(str(uinfo)))
    web_url = (headers.get("Profile-Web-Page-Url") or headers.get("profile-web-page-url") or "").strip()
    if web_url:
        meta["web_page_url"] = web_url
    upd_iv = (headers.get("Profile-Update-Interval") or headers.get("profile-update-interval") or "").strip()
    if upd_iv.isdigit():
        meta["profile_update_interval_hours"] = int(upd_iv)
    title = (headers.get("Profile-Title") or headers.get("profile-title") or "").strip()
    if title:
        if title.lower().startswith("base64:"):
            try:
                title = base64.b64decode(title.split(":", 1)[1].strip()).decode("utf-8", "replace").strip()
            except Exception:
                pass
        meta["profile_title"] = title[:80]
    return meta


def fetch_subscription_url_with_meta(
    url: str, timeout: float = 20.0, proxy_url: str | None = None
) -> tuple[str, dict[str, Any]]:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "clash-verge/v2.0 mihomo/1.18 ResidentialProxyPool/1.0",
            "Accept": "*/*",
        },
    )
    ctx = ssl.create_default_context()
    if proxy_url:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}),
            urllib.request.HTTPSHandler(context=ctx),
        )
        with opener.open(req, timeout=timeout) as resp:
            data = resp.read()
            encoding = resp.headers.get_content_charset() or "utf-8"
            return data.decode(encoding, errors="replace"), _extract_response_meta(resp.headers)
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        data = resp.read()
        encoding = resp.headers.get_content_charset() or "utf-8"
        return data.decode(encoding, errors="replace"), _extract_response_meta(resp.headers)


def fetch_subscription_url(url: str, timeout: float = 20.0, proxy_url: str | None = None) -> str:
    return fetch_subscription_url_with_meta(url, timeout=timeout, proxy_url=proxy_url)[0]


def fetch_subscription_source(
    source: SourceConfig, timeout: float = 20.0, proxy_url: str | None = None
) -> tuple[list[ProxyCandidate], int, dict[str, int]]:
    if source.type == "file_yaml" or (source.path and not source.url):
        text = Path(source.path).read_text(encoding="utf-8")
    else:
        text = fetch_subscription_url(source.url, timeout=timeout, proxy_url=proxy_url)
    return parse_subscription_content(text, source.id)
