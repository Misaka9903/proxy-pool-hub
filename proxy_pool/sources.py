from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
import ssl
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .models import VALID_PROTOCOLS, ProxyCandidate, SourceConfig

_LINE_URL_RE = re.compile(
    r"^\s*(?:(?P<proto>https?|socks4a?|socks5h?)://)?"
    r"(?:(?P<user>[^:@\s]+):(?P<pwd>[^@\s]+)@)?"
    r"(?P<host>\d{1,3}(?:\.\d{1,3}){3}):(?P<port>\d{1,5})(?::.*)?\s*$",
    re.IGNORECASE,
)


def _normalize_protocol(raw: str | None, fallback: str = "http") -> str | None:
    p = (raw or fallback or "http").strip().lower()
    if "/" in p:
        parts = [x.strip() for x in p.split("/") if x.strip()]
        # "HTTP/HTTPS" denotes an HTTP proxy that supports HTTPS CONNECT tunneling
        for preferred in ("socks5", "socks4", "http", "https"):
            if preferred in parts:
                p = preferred
                break
    if p == "socks4a":
        p = "socks4"
    elif p == "socks5h":
        p = "socks5"
    if p in VALID_PROTOCOLS:
        return p
    return None


def _is_public_ipv4(host: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(host)
    except ValueError:
        return False
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_link_local
        or ip.is_unspecified
    )


def _valid_port(port: Any) -> int | None:
    try:
        p = int(str(port).strip())
    except Exception:
        return None
    if 1 <= p <= 65535:
        return p
    return None


def _normalize_anonymity(val: Any) -> str:
    if not val:
        return "unknown"
    s = str(val).strip().lower()
    if s in ("elite", "high", "high anonymous", "high_anonymous"):
        return "elite"
    if s in ("anonymous", "anon", "medium"):
        return "anonymous"
    if s in ("transparent", "low"):
        return "transparent"
    return "unknown"


def _add_candidate(
    out: list[ProxyCandidate],
    seen: set[tuple[str, str, int]],
    reject_detail: dict[str, int],
    cand: ProxyCandidate | None,
    cap: int,
) -> None:
    if cand is None:
        reject_detail["invalid"] = reject_detail.get("invalid", 0) + 1
        return
    if not _is_public_ipv4(cand.host):
        reject_detail["private"] = reject_detail.get("private", 0) + 1
        return
    if not (1 <= cand.port <= 65535):
        reject_detail["invalid"] = reject_detail.get("invalid", 0) + 1
        return
    key = (cand.protocol, cand.host, cand.port)
    if key in seen:
        reject_detail["dup"] = reject_detail.get("dup", 0) + 1
        return
    if cap > 0 and len(out) >= cap:
        reject_detail["capped"] = reject_detail.get("capped", 0) + 1
        return
    seen.add(key)
    out.append(cand)


def _parse_text_line(line: str, source: SourceConfig) -> ProxyCandidate | None:
    s = line.strip()
    if not s or s.startswith("#") or s.startswith("//"):
        return None
    # Strip trailing metadata after whitespace/comma if present
    token = re.split(r"[\s,;]+", s, maxsplit=1)[0]
    m = _LINE_URL_RE.match(token)
    if not m:
        return None
    proto = _normalize_protocol(m.group("proto"), source.default_protocol)
    port = _valid_port(m.group("port"))
    if not proto or port is None:
        return None
    return ProxyCandidate(
        protocol=proto,
        host=m.group("host"),
        port=port,
        source_id=source.id,
        username=m.group("user") or None,
        password=m.group("pwd") or None,
    )


def _parse_json_item(item: Any, source: SourceConfig) -> ProxyCandidate | None:
    if isinstance(item, str):
        return _parse_text_line(item, source)
    if not isinstance(item, dict):
        return None

    proto = item.get("protocol") or item.get("type") or item.get("scheme")
    if not proto and isinstance(item.get("protocols"), list) and item["protocols"]:
        # Prefer socks5/socks4/https/http order if multiple protocols are listed (e.g. GeoNode)
        plist = [str(x).strip().lower() for x in item["protocols"] if x]
        for preferred in ("socks5", "socks4", "https", "http"):
            if preferred in plist:
                proto = preferred
                break
        if not proto and plist:
            proto = plist[0]
    host = item.get("host") or item.get("ip") or item.get("address")
    port = item.get("port")
    username = item.get("username") or item.get("user")
    password = item.get("password") or item.get("pass")

    proxy_url = item.get("proxy") or item.get("url")
    if isinstance(proxy_url, str) and (not host or not port):
        if "://" in proxy_url:
            u = urlparse(proxy_url)
            proto = proto or u.scheme
            host = host or u.hostname
            port = port or u.port
            username = username or u.username
            password = password or u.password
        else:
            parsed = _parse_text_line(proxy_url, source)
            if parsed:
                return parsed

    norm_proto = _normalize_protocol(str(proto) if proto else None, source.default_protocol)
    norm_port = _valid_port(port)
    if not norm_proto or not host or norm_port is None:
        return None

    # Extract optional metadata (supports monosans & proxifly schemas)
    exit_ip = item.get("exit_ip") or item.get("exitIp")
    anonymity = _normalize_anonymity(item.get("anonymity") or item.get("anonymityLevel"))

    country_code = None
    country_name = None
    city = None
    geo = item.get("geolocation")
    if isinstance(geo, dict):
        country = geo.get("country")
        if isinstance(country, dict):
            country_code = country.get("iso_code") or country.get("code")
            names = country.get("names")
            if isinstance(names, dict):
                country_name = names.get("en") or names.get("zh-CN")
        elif isinstance(country, str):
            if len(country) == 2:
                country_code = country.upper()
            else:
                country_name = country
        city_obj = geo.get("city")
        if isinstance(city_obj, dict):
            cnames = city_obj.get("names")
            if isinstance(cnames, dict):
                city = cnames.get("en") or cnames.get("zh-CN")
        elif isinstance(city_obj, str):
            city = city_obj
    else:
        c = item.get("country") or item.get("country_code")
        if isinstance(c, str) and c.strip():
            if len(c.strip()) == 2:
                country_code = c.strip().upper()
            else:
                country_name = c.strip()
        if isinstance(item.get("city"), str):
            city = item.get("city").strip() or None

    asn_str = None
    org_str = None
    asn_obj = item.get("asn")
    if isinstance(asn_obj, dict):
        num = asn_obj.get("autonomous_system_number")
        org = asn_obj.get("autonomous_system_organization")
        if num:
            asn_str = f"AS{num}"
        if org:
            org_str = str(org)
    elif isinstance(asn_obj, str) and asn_obj.strip():
        asn_str = asn_obj.strip()
    if not org_str and isinstance(item.get("org"), str):
        org_str = item.get("org").strip() or None

    return ProxyCandidate(
        protocol=norm_proto,
        host=str(host).strip(),
        port=norm_port,
        source_id=source.id,
        username=str(username).strip() if username else None,
        password=str(password).strip() if password else None,
        exit_ip=str(exit_ip).strip() if exit_ip else None,
        anonymity=anonymity,
        country_code=str(country_code).upper() if country_code else None,
        country_name=str(country_name) if country_name else None,
        city=str(city) if city else None,
        asn=asn_str,
        org=org_str,
    )


def parse_source_payload(
    text: str, source: SourceConfig
) -> tuple[list[ProxyCandidate], int, dict[str, int]]:
    """Return (accepted_candidates, fetched_raw_count, reject_detail)."""
    accepted: list[ProxyCandidate] = []
    seen: set[tuple[str, str, int]] = set()
    reject_detail: dict[str, int] = {}
    fetched = 0
    cap = source.max_per_source

    if source.type in ("json", "file_json"):
        data = json.loads(text)
        if isinstance(data, dict):
            for key in ("proxies", "data", "items", "results", "list"):
                if isinstance(data.get(key), list):
                    data = data[key]
                    break
            else:
                data = []
        if not isinstance(data, list):
            return [], 0, {"invalid": 1}
        fetched = len(data)
        for item in data:
            _add_candidate(accepted, seen, reject_detail, _parse_json_item(item, source), cap)

    elif source.type == "csv":
        reader = csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
        for row in reader:
            fetched += 1
            norm_row = {str(k).strip().lower(): (v.strip() if isinstance(v, str) else v) for k, v in row.items() if k}
            _add_candidate(accepted, seen, reject_detail, _parse_json_item(norm_row, source), cap)

    else:  # text
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#") or s.startswith("//"):
                continue
            fetched += 1
            _add_candidate(accepted, seen, reject_detail, _parse_text_line(s, source), cap)

    return accepted, fetched, reject_detail


def fetch_source(
    source: SourceConfig, timeout: float = 15.0, proxy_url: str | None = None
) -> tuple[list[ProxyCandidate], int, dict[str, int]]:
    """Fetch source payload synchronously (run inside executor/worker thread)."""
    if source.type == "file_json":
        p = Path(source.path)
        if not p.exists():
            raise FileNotFoundError(f"本地文件不存在: {p}")
        text = p.read_text(encoding="utf-8")
        return parse_source_payload(text, source)

    headers = {
        "User-Agent": "ResidentialProxyPool/1.0 (+local-workbench)",
        "Accept": "application/json, text/plain, text/csv, */*",
    }
    headers.update(source.headers)
    req = urllib.request.Request(source.url, headers=headers)
    ctx = ssl.create_default_context()
    if proxy_url:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}),
            urllib.request.HTTPSHandler(context=ctx),
        )
        with opener.open(req, timeout=timeout) as resp:
            data = resp.read()
            encoding = resp.headers.get_content_charset() or "utf-8"
            text = data.decode(encoding, errors="replace")
    else:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            data = resp.read()
            encoding = resp.headers.get_content_charset() or "utf-8"
            text = data.decode(encoding, errors="replace")
    return parse_source_payload(text, source)
