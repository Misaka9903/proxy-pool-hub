from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

PLAIN_PROTOCOLS = ("http", "https", "socks4", "socks5")
ENCRYPTED_PROTOCOLS = ("vmess", "vless", "trojan", "ss", "hysteria2", "tuic", "anytls")
VALID_PROTOCOLS = PLAIN_PROTOCOLS + ENCRYPTED_PROTOCOLS
VALID_STATUSES = ("pending", "valid", "expired", "failed")
VALID_ANONYMITY = ("elite", "anonymous", "transparent", "unknown")
VALID_RESIDENTIAL = ("residential", "isp", "mobile", "datacenter", "unknown")
VALID_SENT_CN = ("clean", "partial", "both", "unknown")


def normalize_region_code(code: Optional[str]) -> Optional[str]:
    if not code:
        return None
    s = str(code).strip().upper()
    if len(s) == 2 and s.isascii() and s.isalpha():
        return s
    return None


def compute_sent_cn_status(google_region: Optional[str], meta_region: Optional[str]) -> str:
    g = normalize_region_code(google_region)
    m = normalize_region_code(meta_region)
    if g == "CN" and m == "CN":
        return "both"
    if g == "CN" or m == "CN":
        return "partial"
    if g and m:
        return "clean"
    return "unknown"


@dataclass
class AppSettings:
    host: str = "127.0.0.1"
    port: int = 8765
    db_path: str = "data/pool.sqlite3"
    export_dir: str = "data/exports"
    auto_start_scheduler: bool = False
    interval_minutes: int = 15
    concurrency: int = 60
    timeout_seconds: float = 6.0
    connect_timeout_seconds: float = 4.0
    valid_ttl_minutes: int = 45
    max_fail_before_remove: int = 5
    auto_export_on_finish: bool = True
    enrich_ip_info: bool = True
    probe_url: str = (
        "http://ip-api.com/json/"
        "?fields=status,query,countryCode,country,regionName,city,isp,org,as,mobile,proxy,hosting"
    )
    fallback_probe_url: str = "http://api.ipify.org?format=json"
    dual_check_enabled: bool = True
    https_check_url: str = "https://www.cloudflare.com/cdn-cgi/trace"
    check_anonymity: bool = True
    anonymity_check_url: str = "http://httpbin.org/get?show_env=1"
    max_probe_per_round: int = 2000
    mihomo_path: str = ""


@dataclass
class SourceConfig:
    id: str
    name: str
    type: str  # text | json | csv | file_json
    url: str = ""
    path: str = ""
    default_protocol: str = "http"
    enabled: bool = False
    compliance_verified: bool = False
    terms_url: str = ""
    min_interval_seconds: int = 3600
    max_requests_per_round: int = 1
    max_per_source: int = 300
    headers: dict[str, str] = field(default_factory=dict)
    notes: str = ""

    def validation_errors(self) -> list[str]:
        errs: list[str] = []
        if not self.id:
            errs.append("缺少 id")
        if self.type not in ("text", "json", "csv", "file_json", "clash", "subscription", "file_yaml"):
            errs.append(f"不支持的类型: {self.type}")
        if self.type in ("file_json", "file_yaml"):
            if not self.path:
                errs.append("缺少本地 path")
        else:
            if not self.url or "example.com" in self.url:
                errs.append("未填写有效 URL")
        if not self.enabled:
            errs.append("未启用")
        if not self.compliance_verified:
            errs.append("合规声明未勾选")
        if self.type not in ("file_json", "file_yaml") and not self.terms_url:
            errs.append("未填写条款链接")
        return errs

    @property
    def collectible(self) -> bool:
        return len(self.validation_errors()) == 0


@dataclass
class ProxyCandidate:
    protocol: str
    host: str
    port: int
    source_id: str
    username: Optional[str] = None
    password: Optional[str] = None
    exit_ip: Optional[str] = None
    anonymity: str = "unknown"
    country_code: Optional[str] = None
    country_name: Optional[str] = None
    city: Optional[str] = None
    asn: Optional[str] = None
    org: Optional[str] = None
    notes: Optional[str] = None
    node_name: Optional[str] = None
    origin: str = "public"
    raw_config: Optional[str] = None


@dataclass
class ProbeResult:
    proxy_id: int
    ok: bool
    latency_ms: Optional[int] = None
    exit_ip: Optional[str] = None
    anonymity: str = "unknown"
    error: Optional[str] = None
    geo: Optional[dict] = None
    google_region: Optional[str] = None
    meta_region: Optional[str] = None
    google_error: Optional[str] = None
    meta_error: Optional[str] = None
    sent_cn_checked: bool = False
