from __future__ import annotations

import re
import tomllib
from pathlib import Path

from .models import AppSettings, SourceConfig

DEFAULT_CONFIG_PATH = Path("sources.toml")


def load_config(path: Path | str = DEFAULT_CONFIG_PATH) -> tuple[AppSettings, list[SourceConfig]]:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"配置文件不存在: {p}")

    raw = tomllib.loads(p.read_text(encoding="utf-8"))
    app_raw = raw.get("app", {}) or {}
    settings = AppSettings(
        host=str(app_raw.get("host", "127.0.0.1")),
        port=int(app_raw.get("port", 8765)),
        db_path=str(app_raw.get("db_path", "data/pool.sqlite3")),
        export_dir=str(app_raw.get("export_dir", "data/exports")),
        auto_start_scheduler=bool(app_raw.get("auto_start_scheduler", False)),
        interval_minutes=max(1, int(app_raw.get("interval_minutes", 15))),
        concurrency=max(1, min(300, int(app_raw.get("concurrency", 60)))),
        timeout_seconds=max(1.0, float(app_raw.get("timeout_seconds", 6.0))),
        connect_timeout_seconds=max(1.0, float(app_raw.get("connect_timeout_seconds", 4.0))),
        valid_ttl_minutes=max(5, int(app_raw.get("valid_ttl_minutes", 45))),
        max_fail_before_remove=max(1, int(app_raw.get("max_fail_before_remove", 5))),
        auto_export_on_finish=bool(app_raw.get("auto_export_on_finish", True)),
        enrich_ip_info=bool(app_raw.get("enrich_ip_info", True)),
        probe_url=str(app_raw.get("probe_url", AppSettings.probe_url)),
        fallback_probe_url=str(app_raw.get("fallback_probe_url", AppSettings.fallback_probe_url)),
        dual_check_enabled=bool(app_raw.get("dual_check_enabled", True)),
        https_check_url=str(app_raw.get("https_check_url", AppSettings.https_check_url)),
        check_anonymity=bool(app_raw.get("check_anonymity", True)),
        anonymity_check_url=str(app_raw.get("anonymity_check_url", AppSettings.anonymity_check_url)),
        max_probe_per_round=max(0, int(app_raw.get("max_probe_per_round", 2000))),
        mihomo_path=str(app_raw.get("mihomo_path", "")).strip(),
    )

    sources: list[SourceConfig] = []
    seen_ids: set[str] = set()
    for item in raw.get("sources", []) or []:
        sid = str(item.get("id", "")).strip()
        if not sid or sid in seen_ids:
            continue
        seen_ids.add(sid)
        proto = str(item.get("default_protocol", "http")).strip().lower()
        if proto not in ("http", "https", "socks4", "socks5"):
            proto = "http"
        sources.append(
            SourceConfig(
                id=sid,
                name=str(item.get("name", sid)).strip() or sid,
                type=str(item.get("type", "text")).strip().lower(),
                url=str(item.get("url", "")).strip(),
                path=str(item.get("path", "")).strip(),
                default_protocol=proto,
                enabled=bool(item.get("enabled", False)),
                compliance_verified=bool(item.get("compliance_verified", False)),
                terms_url=str(item.get("terms_url", "")).strip(),
                min_interval_seconds=max(0, int(item.get("min_interval_seconds", 3600))),
                max_requests_per_round=max(1, int(item.get("max_requests_per_round", 1))),
                max_per_source=max(1, int(item.get("max_per_source", 300))),
                headers={str(k): str(v) for k, v in (item.get("headers") or {}).items()},
                notes=str(item.get("notes", "")).strip(),
            )
        )
    return settings, sources


def validate_toml_text(content: str) -> tuple[bool, str]:
    try:
        tomllib.loads(content)
        return True, ""
    except Exception as exc:
        return False, str(exc)


def toggle_source_enabled_in_toml(path: Path | str, source_id: str, enabled: bool) -> bool:
    """Flip enabled = true/false for a [[sources]] block while keeping comments intact."""
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    parts = re.split(r"(?m)(?=^\[\[sources\]\])", text)
    changed = False
    new_parts: list[str] = []
    id_pat = re.compile(rf'(?m)^id\s*=\s*"{re.escape(source_id)}"\s*$')
    en_pat = re.compile(r"(?m)^enabled\s*=\s*(true|false)\s*$")
    for part in parts:
        if part.startswith("[[sources]]") and id_pat.search(part):
            val = "true" if enabled else "false"
            if en_pat.search(part):
                part = en_pat.sub(f"enabled = {val}", part, count=1)
            else:
                part = part.rstrip() + f"\nenabled = {val}\n\n"
            changed = True
        new_parts.append(part)
    if changed:
        candidate = "".join(new_parts)
        ok, err = validate_toml_text(candidate)
        if not ok:
            raise ValueError(f"修改后 TOML 校验失败: {err}")
        p.write_text(candidate, encoding="utf-8")
    return changed
