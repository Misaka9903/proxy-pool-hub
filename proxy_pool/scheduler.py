from __future__ import annotations

import asyncio
import csv
import hashlib
import hmac
import io
import json
import secrets
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Optional

from .config import load_config, toggle_source_enabled_in_toml, validate_toml_text
from .db import ProxyDatabase, LOCAL_TZ
from .gateways import GatewayManager
from .mihomo_bridge import MihomoBridge
from .models import ENCRYPTED_PROTOCOLS, AppSettings, ProbeResult, SourceConfig, compute_sent_cn_status
from .notifier import AlertDispatcher, mask_webhook_url, send_notification
from .prober import check_sent_cn_batch, check_sent_cn_for_proxy, enrich_ips_via_ip_api, fetch_local_public_ip, probe_batch
from .sources import fetch_source
from .subscriptions import (
    extract_banner_meta,
    fetch_subscription_source,
    fetch_subscription_url_with_meta,
    normalize_filter_rules,
    parse_subscription_content,
    should_keep_node,
)


def format_proxy_endpoint(row: dict[str, Any]) -> str:
    proto = row["protocol"]
    host = row["host"]
    port = row["port"]
    user = row.get("username")
    pwd = row.get("password")
    if user and pwd:
        return f"{proto}://{user}:{pwd}@{host}:{port}"
    return f"{proto}://{host}:{port}"


def export_rows_to_bytes(rows: list[dict[str, Any]], fmt: str) -> tuple[bytes, str, str]:
    fmt = fmt.lower()
    if fmt == "json":
        payload = [
            {
                "endpoint": format_proxy_endpoint(r),
                "protocol": r["protocol"],
                "host": r["host"],
                "port": r["port"],
                "username": r.get("username"),
                "password": r.get("password"),
                "source_id": r["source_id"],
                "status": r["status"],
                "exit_ip": r.get("exit_ip"),
                "latency_ms": r.get("latency_ms"),
                "anonymity": r.get("anonymity"),
                "residential_type": r.get("residential_type"),
                "country_code": r.get("country_code"),
                "country_name": r.get("country_name"),
                "city": r.get("city"),
                "asn": r.get("asn"),
                "isp": r.get("isp"),
                "org": r.get("org"),
                "google_region": r.get("google_region"),
                "meta_region": r.get("meta_region"),
                "google_error": r.get("google_error"),
                "meta_error": r.get("meta_error"),
                "sent_cn": r.get("sent_cn") or compute_sent_cn_status(r.get("google_region"), r.get("meta_region")),
                "sent_cn_checked_at": r.get("sent_cn_checked_at"),
                "last_checked_at": r.get("last_checked_at"),
                "expires_at": r.get("expires_at"),
            }
            for r in rows
        ]
        return (
            json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8"),
            "application/json; charset=utf-8",
            "proxies.json",
        )
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "endpoint", "protocol", "host", "port", "source_id", "status",
            "exit_ip", "latency_ms", "anonymity", "residential_type",
            "country_code", "country_name", "city", "asn", "isp", "org",
            "google_region", "meta_region", "google_error", "meta_error", "sent_cn", "sent_cn_checked_at",
            "last_checked_at", "expires_at",
        ])
        for r in rows:
            writer.writerow([
                format_proxy_endpoint(r),
                r["protocol"], r["host"], r["port"], r["source_id"], r["status"],
                r.get("exit_ip") or "", r.get("latency_ms") if r.get("latency_ms") is not None else "",
                r.get("anonymity") or "", r.get("residential_type") or "",
                r.get("country_code") or "", r.get("country_name") or "",
                r.get("city") or "", r.get("asn") or "", r.get("isp") or "",
                r.get("org") or "",
                r.get("google_region") or "", r.get("meta_region") or "",
                r.get("google_error") or "", r.get("meta_error") or "",
                r.get("sent_cn") or compute_sent_cn_status(r.get("google_region"), r.get("meta_region")),
                r.get("sent_cn_checked_at") or "",
                r.get("last_checked_at") or "", r.get("expires_at") or "",
            ])
        return (
            ("\ufeff" + buf.getvalue()).encode("utf-8"),
            "text/csv; charset=utf-8",
            "proxies.csv",
        )
    # default txt
    lines = [format_proxy_endpoint(r) for r in rows]
    return (
        ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8"),
        "text/plain; charset=utf-8",
        "proxies.txt",
    )


class PoolManager:
    def __init__(self, config_path: Path | str):
        self.config_path = Path(config_path).resolve()
        self.base_dir = self.config_path.parent
        self.settings, self.sources = load_config(self.config_path)
        db_path = Path(self.settings.db_path)
        if not db_path.is_absolute():
            db_path = self.base_dir / db_path
        export_dir = Path(self.settings.export_dir)
        if not export_dir.is_absolute():
            export_dir = self.base_dir / export_dir
        self.export_dir = export_dir.resolve()
        self.export_dir.mkdir(parents=True, exist_ok=True)
        self.db = ProxyDatabase(db_path)
        self.bridge = MihomoBridge(self.base_dir / "data" / "mihomo", self.settings.mihomo_path, self.base_dir)
        self.alerts = AlertDispatcher(self.log)
        self.gateways = GatewayManager(
            self.db,
            self.log,
            auth_provider=self.get_proxy_auth_runtime,
            on_alert=self._on_gateway_alert,
        )

        self._state_lock = threading.RLock()
        self._lanes: dict[str, dict[str, Any]] = {
            "public": self._new_lane_state(),
            "sub": self._new_lane_state(),
        }
        self._local_ip: Optional[str] = None
        self._local_ip_fetching = False

        # Scheduler state
        self._scheduler_enabled = self.settings.auto_start_scheduler
        self._interval_minutes = self.settings.interval_minutes
        self._next_run_ts: Optional[float] = (
            time.time() + 2.0 if self._scheduler_enabled else None
        )
        # Subscription auto-maintenance state (Clash/v2rayN-style periodic probe & update)
        sub_cfg = self.get_sub_schedule_config()
        now0 = time.time()
        self._next_sub_probe_ts: Optional[float] = (
            now0 + sub_cfg["probe_interval_minutes"] * 60 if sub_cfg["probe_interval_minutes"] > 0 else None
        )
        self._next_sub_update_ts: Optional[float] = (
            now0 + sub_cfg["update_interval_hours"] * 3600 if sub_cfg["update_interval_hours"] > 0 else None
        )
        p_opt = self.get_probe_options()
        self._next_sent_cn_recheck_ts: Optional[float] = (
            now0 + p_opt["sent_cn_recheck_hours"] * 3600 if p_opt["sent_cn_recheck_hours"] > 0 else None
        )
        self._stop_event = threading.Event()
        self._sched_thread = threading.Thread(
            target=self._scheduler_loop, name="proxy-pool-scheduler", daemon=True
        )
        self._sched_thread.start()

        self.sync_mihomo_bridge()
        self.gateways.start_enabled_from_db()
        self._ensure_local_ip_async()

        self.log("INFO", f"代理池服务已启动，共加载 {len(self.sources)} 个来源（{sum(1 for s in self.sources if s.collectible)} 个可采集）")

    def _ensure_local_ip_async(self) -> None:
        with self._state_lock:
            if self._local_ip or self._local_ip_fetching:
                return
            self._local_ip_fetching = True

        def _worker() -> None:
            try:
                lip = fetch_local_public_ip(4.0)
                if lip:
                    with self._state_lock:
                        self._local_ip = lip
                    self.log("INFO", f"已获取本机出口 IP（仅用于本地匿名度对比）: {lip}")
            finally:
                with self._state_lock:
                    self._local_ip_fetching = False

        threading.Thread(target=_worker, name="local-ip-prewarm", daemon=True).start()

    @staticmethod
    def _new_lane_state() -> dict[str, Any]:
        return {
            "running": False,
            "cancel_requested": False,
            "loop": None,
            "cancel_event": None,
            "phase": "空闲",
            "task_label": "",
            "done": 0,
            "total": 0,
            "last_finished_at": None,
            "last_summary": "",
        }

    def _lane_view(self, name: str) -> dict[str, Any]:
        ln = self._lanes[name]
        return {
            "running": ln["running"],
            "phase": ln["phase"],
            "task_label": ln["task_label"],
            "done": ln["done"],
            "total": ln["total"],
            "last_finished_at": ln["last_finished_at"],
            "last_summary": ln["last_summary"],
        }

    def shutdown(self) -> None:
        self._stop_event.set()
        self.cancel_task("all")
        self.gateways.shutdown()
        self.bridge.stop()
        self.db.close()

    def sync_mihomo_bridge(self) -> dict[str, Any]:
        nodes = self.db.get_encrypted_nodes()
        port_map = self.bridge.sync_nodes(nodes)
        self.db.set_bridge_ports(port_map)
        st = self.bridge.status()
        if nodes and st.get("last_error"):
            self.log("WARN", f"Mihomo 边车警告: {st['last_error']}")
        elif nodes and st.get("running"):
            self.log("INFO", f"Mihomo 边车已同步 {st['node_count']} 个加密订阅节点")
        return st

    # ---------- Probe Options (e.g. optional sent-to-CN check during regular probes) ----------
    def get_probe_options(self) -> dict[str, Any]:
        saved = self.db.get_setting("probe_options", {})
        if not isinstance(saved, dict):
            saved = {}
        return {
            "auto_check_sent_cn": bool(saved.get("auto_check_sent_cn", False)),
            "sent_cn_cache_ttl_minutes": max(0, min(1440, int(saved.get("sent_cn_cache_ttl_minutes", 180)))),
            "sent_cn_recheck_hours": max(0, min(168, int(saved.get("sent_cn_recheck_hours", 0)))),
        }

    def save_probe_options(self, raw: dict[str, Any]) -> dict[str, Any]:
        cfg = self.get_probe_options()
        if "auto_check_sent_cn" in raw:
            cfg["auto_check_sent_cn"] = bool(raw.get("auto_check_sent_cn"))
        if "sent_cn_cache_ttl_minutes" in raw:
            cfg["sent_cn_cache_ttl_minutes"] = max(0, min(1440, int(raw.get("sent_cn_cache_ttl_minutes") or 0)))
        if "sent_cn_recheck_hours" in raw:
            cfg["sent_cn_recheck_hours"] = max(0, min(168, int(raw.get("sent_cn_recheck_hours") or 0)))
            with self._state_lock:
                self._next_sent_cn_recheck_ts = (
                    time.time() + cfg["sent_cn_recheck_hours"] * 3600 if cfg["sent_cn_recheck_hours"] > 0 else None
                )
        self.db.set_setting("probe_options", cfg)
        recheck_txt = f"每 {cfg['sent_cn_recheck_hours']}h" if cfg["sent_cn_recheck_hours"] > 0 else "关"
        self.log(
            "INFO",
            f"已更新探测选项：测速顺带查送中={'开启' if cfg['auto_check_sent_cn'] else '关闭'}，IP缓存={cfg['sent_cn_cache_ttl_minutes']}分，定时复检={recheck_txt}",
        )
        return cfg

    def _handle_sent_cn_drifts(self, drifts: list[dict[str, Any]]) -> None:
        if not drifts:
            return
        st_map = {"clean": "双正常", "partial": "半送中", "both": "全送中", "unknown": "未知"}
        for d in drifts:
            old_lbl = st_map.get(d.get("old_sent_cn") or "", d.get("old_sent_cn") or "")
            new_lbl = st_map.get(d.get("new_sent_cn") or "", d.get("new_sent_cn") or "")
            is_worse = d.get("new_sent_cn") in ("partial", "both")
            self.log(
                "WARN" if is_worse else "INFO",
                f"送中状态漂移：{d.get('node_label')} ({d.get('exit_ip') or '无IP'}) {old_lbl} → {new_lbl} · {d.get('detail')}",
            )
            if is_worse:
                key = f"sent_cn_drift:{d.get('exit_ip') or d.get('proxy_id')}"
                self.dispatch_alert(
                    key,
                    f"节点送中漂移：{d.get('node_label')}",
                    f"出口 IP：{d.get('exit_ip') or '—'}\n变化：{old_lbl} → {new_lbl}\n详情：{d.get('detail')}",
                )

    # ---------- Notification & Auth Settings ----------
    def get_notify_config(self, redact: bool = False) -> dict[str, Any]:
        default = {
            "enabled": False,
            "webhook_url": "",
            "tg_bot_token": "",
            "tg_chat_id": "",
            "fail_threshold": 3,
            "cooldown_minutes": 15,
        }
        saved = self.db.get_setting("notify", {})
        out = dict(default)
        if isinstance(saved, dict):
            out.update(saved)
        out["enabled"] = bool(out.get("enabled", False))
        out["fail_threshold"] = max(1, min(50, int(out.get("fail_threshold") or 3)))
        out["cooldown_minutes"] = max(1, min(1440, int(out.get("cooldown_minutes") or 15)))
        out["webhook_url"] = str(out.get("webhook_url") or "").strip()
        out["tg_bot_token"] = str(out.get("tg_bot_token") or "").strip()
        out["tg_chat_id"] = str(out.get("tg_chat_id") or "").strip()
        if redact:
            return {
                "enabled": out["enabled"],
                "has_webhook_url": bool(out["webhook_url"]),
                "webhook_url_masked": mask_webhook_url(out["webhook_url"]),
                "has_tg_token": bool(out["tg_bot_token"]),
                "tg_bot_token": "",
                "tg_chat_id": out["tg_chat_id"],
                "fail_threshold": out["fail_threshold"],
                "cooldown_minutes": out["cooldown_minutes"],
            }
        return out

    def save_notify_config(self, raw: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
        cfg = self.get_notify_config(redact=False)
        if "enabled" in raw:
            cfg["enabled"] = bool(raw.get("enabled"))
        if raw.get("clear_webhook_url"):
            cfg["webhook_url"] = ""
        elif str(raw.get("webhook_url") or "").strip():
            cfg["webhook_url"] = str(raw["webhook_url"]).strip()
        if raw.get("clear_tg_token"):
            cfg["tg_bot_token"] = ""
        elif str(raw.get("tg_bot_token") or "").strip():
            cfg["tg_bot_token"] = str(raw["tg_bot_token"]).strip()
        if "tg_chat_id" in raw:
            cfg["tg_chat_id"] = str(raw.get("tg_chat_id") or "").strip()
        if "fail_threshold" in raw:
            cfg["fail_threshold"] = max(1, min(50, int(raw.get("fail_threshold") or 3)))
        if "cooldown_minutes" in raw:
            cfg["cooldown_minutes"] = max(1, min(1440, int(raw.get("cooldown_minutes") or 15)))
        self.db.set_setting("notify", cfg)
        self.log("INFO", f"已保存异常告警设置（{'启用' if cfg['enabled'] else '关闭'}，阈值 {cfg['fail_threshold']} 次，冷却 {cfg['cooldown_minutes']} 分钟）")
        return True, "告警设置已保存", self.get_notify_config(redact=True)

    def test_notify(self, override: Optional[dict[str, Any]] = None) -> tuple[bool, str]:
        cfg = self.get_notify_config(redact=False)
        if isinstance(override, dict):
            if str(override.get("webhook_url") or "").strip():
                cfg["webhook_url"] = str(override["webhook_url"]).strip()
            if str(override.get("tg_bot_token") or "").strip():
                cfg["tg_bot_token"] = str(override["tg_bot_token"]).strip()
            if str(override.get("tg_chat_id") or "").strip():
                cfg["tg_chat_id"] = str(override["tg_chat_id"]).strip()
        proxy_url, _label = self.resolve_fetch_proxy_url(purpose="sources")
        ok, msg = send_notification(
            cfg,
            "Proxy Pool Hub 测试通知",
            f"告警通道连通正常（{datetime.now(LOCAL_TZ).strftime('%Y-%m-%d %H:%M:%S')}）",
            proxy_url=proxy_url,
        )
        self.log("INFO" if ok else "WARN", f"测试通知{'成功' if ok else '失败'}：{msg}")
        return ok, msg

    def dispatch_alert(self, key: str, title: str, body: str) -> None:
        cfg = self.get_notify_config(redact=False)
        if not cfg.get("enabled"):
            return
        proxy_url, _label = self.resolve_fetch_proxy_url(purpose="sources")
        self.alerts.dispatch(cfg, key, title, body, proxy_url=proxy_url, force=False)

    def _on_gateway_alert(self, key: str, title: str, body: str, streak: int) -> None:
        cfg = self.get_notify_config(redact=False)
        if not cfg.get("enabled"):
            return
        if streak >= int(cfg.get("fail_threshold") or 3):
            proxy_url, _label = self.resolve_fetch_proxy_url(purpose="sources")
            self.alerts.dispatch(cfg, key, title, body, proxy_url=proxy_url, force=False)

    def _hash_password(self, password: str, salt: Optional[str] = None) -> str:
        s = salt or secrets.token_hex(16)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), s.encode("ascii"), 120_000).hex()
        return f"pbkdf2${s}${dk}"

    def _check_password_hash(self, password: str, stored: str) -> bool:
        if not stored or not stored.startswith("pbkdf2$"):
            return False
        parts = stored.split("$", 2)
        if len(parts) != 3:
            return False
        _alg, salt, expected = parts
        calc = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("ascii"), 120_000).hex()
        return hmac.compare_digest(calc, expected)

    def _get_auth_raw(self) -> dict[str, Any]:
        saved = self.db.get_setting("auth", {})
        if not isinstance(saved, dict):
            saved = {}
        return {
            "panel_password_hash": str(saved.get("panel_password_hash") or ""),
            "session_secret": str(saved.get("session_secret") or ""),
            "proxy_username": str(saved.get("proxy_username") or "").strip(),
            "proxy_password": str(saved.get("proxy_password") or ""),
        }

    def is_panel_auth_enabled(self) -> bool:
        return bool(self._get_auth_raw().get("panel_password_hash"))

    def get_proxy_auth_runtime(self) -> dict[str, Any]:
        raw = self._get_auth_raw()
        enabled = bool(raw["proxy_username"] and raw["proxy_password"])
        return {
            "enabled": enabled,
            "username": raw["proxy_username"],
            "password": raw["proxy_password"],
        }

    def get_auth_view(self) -> dict[str, Any]:
        raw = self._get_auth_raw()
        return {
            "panel_auth_enabled": bool(raw["panel_password_hash"]),
            "proxy_auth_enabled": bool(raw["proxy_username"] and raw["proxy_password"]),
            "proxy_username": raw["proxy_username"],
        }

    def save_auth_config(self, raw_in: dict[str, Any]) -> tuple[bool, str, dict[str, Any], Optional[str]]:
        cfg = self._get_auth_raw()
        new_token: Optional[str] = None
        if raw_in.get("clear_panel_password"):
            cfg["panel_password_hash"] = ""
            cfg["session_secret"] = ""
        elif str(raw_in.get("panel_password") or ""):
            pwd = str(raw_in["panel_password"])
            if len(pwd) < 4:
                return False, "面板密码至少需要 4 个字符", self.get_auth_view(), None
            cfg["panel_password_hash"] = self._hash_password(pwd)
            cfg["session_secret"] = secrets.token_hex(32)

        if raw_in.get("clear_proxy_auth"):
            cfg["proxy_username"] = ""
            cfg["proxy_password"] = ""
        elif "proxy_username" in raw_in or "proxy_password" in raw_in:
            uname = str(raw_in.get("proxy_username") if "proxy_username" in raw_in else cfg["proxy_username"]).strip()
            upwd = str(raw_in.get("proxy_password") or "")
            if uname:
                if upwd:
                    cfg["proxy_username"] = uname
                    cfg["proxy_password"] = upwd
                elif cfg["proxy_password"]:
                    cfg["proxy_username"] = uname
                else:
                    return False, "启用出口代理鉴权时请同时填写密码", self.get_auth_view(), None
            else:
                cfg["proxy_username"] = ""
                cfg["proxy_password"] = ""

        self.db.set_setting("auth", cfg)
        if cfg["panel_password_hash"]:
            new_token = self.create_session_token()
        self.log(
            "INFO",
            f"已更新安全鉴权设置（面板密码：{'启用' if cfg['panel_password_hash'] else '关闭'}，出口鉴权：{'启用' if (cfg['proxy_username'] and cfg['proxy_password']) else '关闭'}）",
        )
        return True, "安全与鉴权设置已保存", self.get_auth_view(), new_token

    def verify_panel_password(self, password: str) -> bool:
        raw = self._get_auth_raw()
        if not raw["panel_password_hash"]:
            return True
        return self._check_password_hash(str(password or ""), raw["panel_password_hash"])

    def create_session_token(self) -> str:
        raw = self._get_auth_raw()
        if not raw["panel_password_hash"]:
            return ""
        secret = raw["session_secret"] or secrets.token_hex(32)
        if not raw["session_secret"]:
            raw["session_secret"] = secret
            self.db.set_setting("auth", raw)
        exp = int(time.time()) + 30 * 86400
        sig_key = f"{secret}:{raw['panel_password_hash']}".encode("utf-8")
        sig = hmac.new(sig_key, str(exp).encode("ascii"), hashlib.sha256).hexdigest()
        return f"{exp}.{sig}"

    def verify_session_token(self, token: str) -> bool:
        raw = self._get_auth_raw()
        if not raw["panel_password_hash"]:
            return True
        if not token or "." not in token or not raw["session_secret"]:
            return False
        try:
            exp_s, sig = token.split(".", 1)
            exp = int(exp_s)
            if exp < int(time.time()):
                return False
            sig_key = f"{raw['session_secret']}:{raw['panel_password_hash']}".encode("utf-8")
            expected = hmac.new(sig_key, exp_s.encode("ascii"), hashlib.sha256).hexdigest()
            return hmac.compare_digest(sig, expected)
        except Exception:
            return False

    # ---------- Scoped Fetch Proxy (ONLY for fetching public sources & subscriptions) ----------
    def get_fetch_proxy_config(self) -> dict[str, Any]:
        default = {
            "mode": "direct",
            "subscription_name": "",
            "proxy_id": None,
            "custom_url": "",
            "apply_to_sources": True,
            "apply_to_subscriptions": True,
            "auto_fallback": True,
        }
        saved = self.db.get_setting("fetch_proxy", {})
        if not isinstance(saved, dict):
            return default
        out = dict(default)
        out.update(saved)
        out["mode"] = str(out.get("mode") or "direct").lower()
        if out["mode"] not in ("direct", "subscription", "node", "custom"):
            out["mode"] = "direct"
        out["proxy_id"] = int(out["proxy_id"]) if out.get("proxy_id") else None
        out["apply_to_sources"] = bool(out.get("apply_to_sources", True))
        out["apply_to_subscriptions"] = bool(out.get("apply_to_subscriptions", True))
        out["auto_fallback"] = bool(out.get("auto_fallback", True))
        return out

    def save_fetch_proxy_config(self, raw: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
        cfg = self.get_fetch_proxy_config()
        mode = str(raw.get("mode", cfg["mode"])).strip().lower()
        if mode not in ("direct", "subscription", "node", "custom"):
            return False, "不支持的前置代理模式", cfg
        cfg["mode"] = mode
        cfg["subscription_name"] = str(raw.get("subscription_name", cfg.get("subscription_name") or "")).strip()
        pid = raw.get("proxy_id", cfg.get("proxy_id"))
        cfg["proxy_id"] = int(pid) if pid else None
        cfg["custom_url"] = str(raw.get("custom_url", cfg.get("custom_url") or "")).strip()
        cfg["apply_to_sources"] = bool(raw.get("apply_to_sources", cfg["apply_to_sources"]))
        cfg["apply_to_subscriptions"] = bool(raw.get("apply_to_subscriptions", cfg["apply_to_subscriptions"]))
        cfg["auto_fallback"] = bool(raw.get("auto_fallback", cfg.get("auto_fallback", True)))
        if mode == "custom" and not cfg["custom_url"]:
            return False, "自定义模式请填写代理地址（如 http://127.0.0.1:7890）", cfg
        self.db.set_setting("fetch_proxy", cfg)
        _url, label = self.resolve_fetch_proxy_url(purpose="any", override_cfg=cfg)
        self.log("INFO", f"已更新拉取前置代理：{label}")
        return True, f"已保存前置代理：{label}", cfg

    def _node_to_local_proxy_url(self, row: dict[str, Any]) -> Optional[str]:
        proto = str(row.get("protocol") or "").lower()
        if proto in ENCRYPTED_PROTOCOLS:
            bp = int(row.get("bridge_port") or 0)
            if bp > 0:
                return f"http://127.0.0.1:{bp}"
            return None
        user = row.get("username")
        pwd = row.get("password")
        auth = f"{user}:{pwd}@" if (user and pwd) else ""
        return f"{proto}://{auth}{row['host']}:{row['port']}"

    def resolve_fetch_proxy_url(
        self,
        purpose: str = "sources",
        target_sub_name: str = "",
        override_cfg: Optional[dict[str, Any]] = None,
    ) -> tuple[Optional[str], str]:
        cfg = override_cfg if override_cfg is not None else self.get_fetch_proxy_config()
        if purpose == "sources" and not cfg.get("apply_to_sources", True):
            return None, "直连（未对公开来源启用前置）"
        if purpose == "subscriptions" and not cfg.get("apply_to_subscriptions", True):
            return None, "直连（未对订阅拉取启用前置）"

        mode = cfg.get("mode", "direct")
        if mode == "direct":
            return None, "直连"
        if mode == "custom":
            cu = str(cfg.get("custom_url") or "").strip()
            return (cu, f"自定义 {cu}") if cu else (None, "直连")
        if mode == "node" and cfg.get("proxy_id"):
            row = self.db.get_proxy_detail(int(cfg["proxy_id"]))
            if row:
                url = self._node_to_local_proxy_url(row)
                name = row.get("node_name") or f"{row['host']}:{row['port']}"
                if url:
                    return url, f"节点 {name}"
            return None, "指定节点不可用（已回退直连）"
        if mode == "subscription" and cfg.get("subscription_name"):
            sub_name = str(cfg["subscription_name"]).strip()
            if target_sub_name and target_sub_name == sub_name:
                # Never deadlock refreshing a subscription through itself
                return None, "直连（刷新前置订阅自身）"
            sid = f"sub:{sub_name}"
            rows, _ = self.db.query_proxies(source=sid, status="valid", limit=50, sort="latency_asc")
            for r in rows:
                u = self._node_to_local_proxy_url(r)
                if u:
                    nm = r.get("node_name") or f"{r['host']}:{r['port']}"
                    return u, f"{sub_name} ({nm})"
            # Fallback to any bridged node under that subscription if none marked valid yet
            rows_any, _ = self.db.query_proxies(source=sid, limit=50, sort="latency_asc")
            for r in rows_any:
                u = self._node_to_local_proxy_url(r)
                if u:
                    nm = r.get("node_name") or f"{r['host']}:{r['port']}"
                    return u, f"{sub_name} ({nm})"
            return None, f"{sub_name}（暂无可用桥接节点）"
        return None, "直连"

    def resolve_fetch_proxy_candidates(
        self,
        purpose: str = "sources",
        target_sub_name: str = "",
        override_cfg: Optional[dict[str, Any]] = None,
    ) -> list[tuple[Optional[str], str]]:
        cfg = override_cfg if override_cfg is not None else self.get_fetch_proxy_config()
        primary_url, primary_label = self.resolve_fetch_proxy_url(
            purpose=purpose, target_sub_name=target_sub_name, override_cfg=cfg
        )
        out: list[tuple[Optional[str], str]] = [(primary_url, primary_label)]
        if not cfg.get("auto_fallback", True) or primary_url is None:
            return out
        seen_urls: set[Optional[str]] = {primary_url}
        target_sid = f"sub:{target_sub_name}" if target_sub_name else ""
        pref_sub = str(cfg.get("subscription_name") or "").strip()
        pref_sid = f"sub:{pref_sub}" if pref_sub else ""
        # 1. Up to 2 valid backup nodes from the same preferred subscription
        if pref_sid and pref_sid != target_sid:
            same_rows, _ = self.db.query_proxies(source=pref_sid, status="valid", limit=15, sort="latency_asc")
            added = 0
            for r in same_rows:
                u = self._node_to_local_proxy_url(r)
                if u and u not in seen_urls:
                    seen_urls.add(u)
                    nm = r.get("node_name") or f"{r['host']}:{r['port']}"
                    out.append((u, f"备援 {pref_sub} ({nm})"))
                    added += 1
                    if added >= 2:
                        break
        # 2. One valid node from any other subscription
        other_rows, _ = self.db.query_proxies(origin="subscription", status="valid", limit=15, sort="latency_asc")
        for r in other_rows:
            if target_sid and r.get("source_id") == target_sid:
                continue
            u = self._node_to_local_proxy_url(r)
            if u and u not in seen_urls:
                seen_urls.add(u)
                nm = r.get("node_name") or f"{r['host']}:{r['port']}"
                out.append((u, f"备援 {r.get('source_id','sub')} ({nm})"))
                break
        # 3. Direct fallback as last resort
        out.append((None, "直连回退"))
        return out

    def get_fetch_proxy_view(self) -> dict[str, Any]:
        cfg = self.get_fetch_proxy_config()
        _url, label = self.resolve_fetch_proxy_url(purpose="any", override_cfg=cfg)
        subs = self.db.list_subscriptions()
        sub_nodes: list[dict[str, Any]] = []
        for s in subs:
            rows, _ = self.db.query_proxies(source=s["source_id"], limit=200, sort="latency_asc")
            for r in rows:
                if r.get("bridge_port") or r.get("protocol") not in ENCRYPTED_PROTOCOLS:
                    sub_nodes.append({
                        "id": r["id"],
                        "source_id": r["source_id"],
                        "subscription_name": s["name"],
                        "node_name": r.get("node_name") or f"{r['host']}:{r['port']}",
                        "protocol": r["protocol"],
                        "status": r["status"],
                        "latency_ms": r.get("latency_ms"),
                        "country_code": r.get("country_code"),
                        "bridge_port": r.get("bridge_port"),
                    })
        return {
            "config": cfg,
            "active_label": label,
            "subscriptions": subs,
            "nodes": sub_nodes,
        }

    def test_fetch_proxy(self, override_cfg: Optional[dict[str, Any]] = None) -> tuple[bool, str, dict[str, Any]]:
        import ssl as _ssl
        import urllib.request as _ureq

        proxy_url, label = self.resolve_fetch_proxy_url(purpose="any", override_cfg=override_cfg)
        t0 = time.perf_counter()
        try:
            ctx = _ssl.create_default_context()
            req = _ureq.Request(
                "https://www.cloudflare.com/cdn-cgi/trace",
                headers={"User-Agent": "ResidentialProxyPool/1.0"},
            )
            if proxy_url:
                opener = _ureq.build_opener(
                    _ureq.ProxyHandler({"http": proxy_url, "https": proxy_url}),
                    _ureq.HTTPSHandler(context=ctx),
                )
                with opener.open(req, timeout=10.0) as r:
                    text = r.read().decode("utf-8", "replace")
            else:
                with _ureq.urlopen(req, timeout=10.0, context=ctx) as r:
                    text = r.read().decode("utf-8", "replace")
            kv = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
            ms = max(1, int((time.perf_counter() - t0) * 1000))
            ip = kv.get("ip", "")
            loc = kv.get("loc", "")
            msg = f"前置代理可用 [{label}] · {ms} ms · 出口 {ip} ({loc})"
            self.log("INFO", msg)
            return True, msg, {"latency_ms": ms, "exit_ip": ip, "loc": loc, "label": label}
        except Exception as exc:
            msg = f"前置代理测试失败 [{label}]：{exc}"
            self.log("WARN", msg)
            return False, msg, {"label": label}

    def _extract_subscription_urls(self, url: str, raw_content: str) -> list[str]:
        """Detect one or multiple http(s) subscription URLs pasted into either url or content field."""
        candidates: list[str] = []
        if url.strip():
            for ln in url.splitlines():
                s = ln.strip()
                if s.startswith("http://") or s.startswith("https://"):
                    candidates.append(s)
        if not candidates and raw_content.strip():
            lines = [ln.strip() for ln in raw_content.splitlines() if ln.strip() and not ln.strip().startswith("#")]
            if lines and all(ln.startswith("http://") or ln.startswith("https://") for ln in lines):
                # Avoid treating plain proxy URI lists (http://1.2.3.4:8080) as subscription URLs
                import re as _re
                proxy_like = _re.compile(r"^https?://(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}(?:/|#|$)", _re.I)
                if not all(proxy_like.match(ln) for ln in lines):
                    candidates.extend(lines)
        return list(dict.fromkeys(candidates))

    def _auto_sub_name(self, url: str, base_name: str, idx: int, total: int, used: set[str]) -> str:
        from urllib.parse import urlparse as _urlparse
        host = (_urlparse(url).hostname or f"sub-{idx}").strip()
        if base_name and total == 1:
            name = base_name
        elif base_name:
            name = f"{base_name}-{idx} ({host})"
        else:
            name = host
        orig = name
        n = 2
        while name in used:
            name = f"{orig}-{n}"
            n += 1
        used.add(name)
        return name

    def import_subscriptions_batch(
        self,
        name: str,
        url: str = "",
        raw_content: str = "",
        auto_probe: bool = True,
    ) -> tuple[bool, str, dict[str, Any]]:
        urls = self._extract_subscription_urls(url, raw_content)
        if len(urls) <= 1:
            # Single URL or pasted YAML / Base64 / node URI content
            final_name = name.strip()
            if not final_name and len(urls) == 1:
                from urllib.parse import urlparse as _urlparse
                final_name = (_urlparse(urls[0]).hostname or "订阅1").strip()
            final_url = urls[0] if (urls and not raw_content.strip()) else url.strip()
            if urls and raw_content.strip() and len(raw_content.strip().splitlines()) == 1:
                final_url = urls[0]
                raw_content = ""
            return self.import_subscription(final_name, url=final_url, raw_content=raw_content, auto_probe=auto_probe)

        # Multiple subscription URLs: import each independently, sync mihomo once, probe all!
        base_name = name.strip()
        used_names: set[str] = set()
        results: list[dict[str, Any]] = []
        all_ids: list[int] = []
        total_ok = 0
        total_nodes = 0
        for idx, sub_url in enumerate(urls, 1):
            sub_name = self._auto_sub_name(sub_url, base_name, idx, len(urls), used_names)
            ok, msg, data = self.import_subscription(
                sub_name, url=sub_url, raw_content="", auto_probe=False, _sync_bridge=False
            )
            results.append({"name": sub_name, "ok": ok, "message": msg, "count": data.get("count", 0)})
            if ok:
                total_ok += 1
                total_nodes += int(data.get("count", 0))
                all_ids.extend(data.get("ids") or [])

        bridge_st = self.sync_mihomo_bridge()
        probe_started = False
        if auto_probe and all_ids:
            ok_p, _ = self.start_verify_sub_ids(list(dict.fromkeys(all_ids)), label="批量导入测速")
            probe_started = ok_p
        summary = f"批量导入完成：{total_ok}/{len(urls)} 条订阅成功，共 {total_nodes} 个节点"
        self.log("INFO" if total_ok > 0 else "ERROR", summary)
        return total_ok > 0, summary, {
            "results": results,
            "count": total_nodes,
            "ok_subs": total_ok,
            "total_subs": len(urls),
            "bridge": bridge_st,
            "probe_started": probe_started,
        }

    def _guess_content_name(self, content: str) -> str:
        import re as _re
        # Prefer first proxy-group name if Clash YAML contains one (e.g. "宝可梦")
        if "proxy-groups:" in content:
            try:
                import yaml as _yaml  # type: ignore
                obj = _yaml.safe_load(content)
                if isinstance(obj, dict) and isinstance(obj.get("proxy-groups"), list) and obj["proxy-groups"]:
                    g0 = obj["proxy-groups"][0]
                    if isinstance(g0, dict) and g0.get("name"):
                        return str(g0["name"]).strip()[:40]
            except Exception:
                pass
        existing = {s["name"] for s in self.db.list_subscriptions()}
        base = datetime.now(LOCAL_TZ).strftime("导入订阅-%m%d-%H%M")
        name = base
        n = 2
        while name in existing:
            name = f"{base}-{n}"
            n += 1
        return name

    def import_subscription(
        self,
        name: str,
        url: str = "",
        raw_content: str = "",
        auto_probe: bool = True,
        _sync_bridge: bool = True,
    ) -> tuple[bool, str, dict[str, Any]]:
        clean_url = url.strip()
        content = raw_content.strip()
        if not clean_url and not content:
            return False, "请填写订阅链接，或直接粘贴 YAML / Base64 / 节点链接内容", {}
        clean_name = name.strip()
        if not clean_name:
            if clean_url:
                from urllib.parse import urlparse as _urlparse
                clean_name = (_urlparse(clean_url).hostname or "").strip()
            if not clean_name:
                clean_name = self._guess_content_name(content) if content else datetime.now(LOCAL_TZ).strftime("订阅-%m%d-%H%M")
        source_id = f"sub:{clean_name}"
        _, existing_total = self.db.query_proxies(source=source_id, limit=1)
        existing_sub_obj = next((s for s in self.db.list_subscriptions() if s["name"] == clean_name), None)
        filter_rules = existing_sub_obj.get("filter_rules") if existing_sub_obj else None
        http_meta: dict[str, Any] = {}
        info_notes: list[str] = []
        try:
            if not content and clean_url:
                candidates = self.resolve_fetch_proxy_candidates(purpose="subscriptions", target_sub_name=clean_name)
                last_exc: Optional[Exception] = None
                for idx_c, (fp_url, fp_label) in enumerate(candidates):
                    try:
                        content, http_meta = fetch_subscription_url_with_meta(clean_url, timeout=20.0, proxy_url=fp_url)
                        if idx_c > 0:
                            self.log("INFO", f"订阅 [{clean_name}] 已通过 [{fp_label}] 拉取成功")
                        break
                    except Exception as exc_c:
                        last_exc = exc_c
                        if idx_c + 1 < len(candidates):
                            self.log("WARN", f"订阅 [{clean_name}] 经 [{fp_label}] 拉取失败，尝试下一备援通道")
                if not content and last_exc is not None:
                    raise last_exc
            cands, fetched, rej = parse_subscription_content(
                content, source_id, filter_rules=filter_rules, info_notes_out=info_notes
            )
            banner_meta = extract_banner_meta(info_notes)
            merged_meta: dict[str, Any] = {**banner_meta, **http_meta}
            if info_notes and "info_notes" not in merged_meta:
                merged_meta["info_notes"] = info_notes[:10]
            filtered_cnt = sum(v for k, v in rej.items() if k not in ("invalid", "dup"))
            merged_meta["last_filtered_count"] = filtered_cnt
            merged_meta["last_filter_detail"] = rej

            if not cands:
                reason = f"未解析出有效节点 (fetched={fetched}, rej={rej})"
                if existing_total > 0:
                    err_msg = f"已保留原有 {existing_total} 个节点不覆盖 · {reason}"
                    if existing_sub_obj:
                        self.db.update_subscription_meta(int(existing_sub_obj["id"]), merged_meta)
                        self.db.record_subscription_result(int(existing_sub_obj["id"]), False, existing_total, err_msg)
                    else:
                        sub = self.db.upsert_subscription(clean_name, clean_url, enabled=True)
                        self.db.update_subscription_meta(int(sub["id"]), merged_meta)
                        self.db.record_subscription_result(int(sub["id"]), False, existing_total, err_msg)
                    self.log("WARN", f"订阅 [{clean_name}] {err_msg}")
                    return False, f"刷新失败，已保留旧节点（{existing_total} 条）：{reason}", {"preserved_count": existing_total}
                sub = self.db.upsert_subscription(clean_name, clean_url, enabled=True)
                self.db.update_subscription_meta(int(sub["id"]), merged_meta)
                self.db.record_subscription_result(int(sub["id"]), False, 0, reason)
                return False, f"未解析出有效节点（读取 {fetched} 条，拒绝 {rej}）", {"preserved_count": 0}
            sub = self.db.upsert_subscription(clean_name, clean_url, enabled=True)
            self.db.update_subscription_meta(int(sub["id"]), merged_meta)
            ins, upd, ids = self.db.upsert_candidates(cands)
            removed = self.db.delete_subscription_nodes_not_in(source_id, ids)
            self.db.record_subscription_result(int(sub["id"]), True, len(cands), None)
            bridge_st = self.sync_mihomo_bridge() if _sync_bridge else self.bridge.status()
            enc_cnt = sum(1 for c in cands if c.protocol in ENCRYPTED_PROTOCOLS)
            extra_parts = []
            if filtered_cnt > 0:
                extra_parts.append(f"过滤 {filtered_cnt}")
            if removed > 0:
                extra_parts.append(f"移除失效/被过滤 {removed}")
            extra_str = f"，{'，'.join(extra_parts)}" if extra_parts else ""
            msg = f"订阅 [{clean_name}] 导入成功：保留 {len(cands)} 条（新增 {ins} / 更新 {upd}{extra_str}）"
            self.log("INFO", msg)
            if _sync_bridge and enc_cnt > 0 and not bridge_st.get("available"):
                self.log("WARN", "未检测到 mihomo.exe，加密节点暂时无法测速或转发")
            probe_started = False
            if auto_probe and ids:
                ok_p, _ = self.start_verify_sub_ids(ids, label=f"订阅测速 · {clean_name}")
                probe_started = ok_p
            return True, msg, {
                "subscription": self.db.get_subscription(int(sub["id"])),
                "count": len(cands),
                "inserted": ins,
                "updated": upd,
                "removed": removed,
                "filtered": filtered_cnt,
                "encrypted": enc_cnt,
                "ids": ids,
                "bridge": bridge_st,
                "probe_started": probe_started,
            }
        except Exception as exc:
            if clean_url:
                try:
                    sub = self.db.upsert_subscription(clean_name, clean_url, enabled=True)
                    if existing_total > 0:
                        err_msg = f"已保留原有 {existing_total} 个节点不覆盖 · {str(exc)[:180]}"
                        self.db.record_subscription_result(int(sub["id"]), False, existing_total, err_msg)
                    else:
                        self.db.record_subscription_result(int(sub["id"]), False, 0, str(exc)[:200])
                except Exception:
                    pass
            if existing_total > 0:
                self.log("WARN", f"订阅 [{clean_name}] 拉取失败，已保留原有 {existing_total} 个节点不覆盖：{exc}")
                self.dispatch_alert(
                    f"sub_fail:{clean_name}",
                    f"订阅更新失败：{clean_name}",
                    f"已保留原有 {existing_total} 个节点不覆盖。\n错误：{str(exc)[:160]}",
                )
                return False, f"拉取失败，已保留旧节点（{existing_total} 条）：{exc}", {"preserved_count": existing_total}
            self.log("ERROR", f"导入订阅 [{clean_name}] 失败: {exc}")
            return False, f"导入失败: {exc}", {"preserved_count": 0}

    def refresh_subscription(self, sub_id: int, auto_probe: bool = True) -> tuple[bool, str, dict[str, Any]]:
        sub = self.db.get_subscription(sub_id)
        if not sub:
            return False, "订阅不存在", {}
        if not sub.get("url"):
            return False, "该订阅是粘贴导入的静态内容，没有可刷新的 URL", {}
        return self.import_subscription(sub["name"], url=sub["url"], auto_probe=auto_probe)

    def get_subscription_detail(self, sub_id: int) -> Optional[dict[str, Any]]:
        sub = self.db.get_subscription(sub_id)
        if not sub:
            return None
        nodes, _ = self.db.query_proxies(source=sub["source_id"], limit=500, sort="latency_asc")
        protos = sorted({str(n.get("protocol") or "").lower() for n in nodes if n.get("protocol")})
        return {
            "subscription": sub,
            "nodes": nodes,
            "protocols": protos,
        }

    def save_subscription_filter_rules(
        self, sub_id: int, rules_raw: dict[str, Any], reapply_refresh: bool = False
    ) -> tuple[bool, str, dict[str, Any]]:
        sub = self.db.get_subscription(sub_id)
        if not sub:
            return False, "订阅不存在", {}
        norm = normalize_filter_rules(rules_raw)
        self.db.update_subscription_filter_rules(sub_id, norm)
        if reapply_refresh and sub.get("url"):
            ok, msg, _ = self.refresh_subscription(sub_id, auto_probe=False)
            detail = self.get_subscription_detail(sub_id) or {}
            return ok, msg, detail
        # Apply rules immediately against currently stored DB nodes
        rows, _ = self.db.query_proxies(source=sub["source_id"], limit=1000)
        to_del: list[int] = []
        for r in rows:
            keep, _reason = should_keep_node(r.get("node_name") or "", r.get("protocol") or "", norm)
            if not keep:
                to_del.append(int(r["id"]))
        removed = self.db.delete_proxies_by_ids(to_del) if to_del else 0
        if removed > 0:
            self.sync_mihomo_bridge()
        msg = (
            f"过滤规则已保存，并从当前订阅移除 {removed} 个匹配节点"
            if removed > 0
            else "过滤规则已保存（当前节点均符合条件，下次更新订阅自动生效）"
        )
        self.log("INFO", f"订阅 [{sub['name']}] {msg}")
        return True, msg, self.get_subscription_detail(sub_id) or {}

    def toggle_subscription_node_block(
        self, sub_id: int, node_name: str, blocked: bool
    ) -> tuple[bool, str, dict[str, Any]]:
        sub = self.db.get_subscription(sub_id)
        if not sub:
            return False, "订阅不存在", {}
        nm = str(node_name or "").strip()
        if not nm:
            return False, "节点名称为空", {}
        rules = normalize_filter_rules(sub.get("filter_rules"))
        ex = list(rules["excluded_node_names"])
        if blocked:
            if nm not in ex:
                ex.append(nm)
        else:
            ex = [x for x in ex if x != nm]
        rules["excluded_node_names"] = ex
        self.db.update_subscription_filter_rules(sub_id, rules)
        removed = 0
        if blocked:
            rows, _ = self.db.query_proxies(source=sub["source_id"], limit=1000)
            to_del = [int(r["id"]) for r in rows if str(r.get("node_name") or "").strip() == nm]
            removed = self.db.delete_proxies_by_ids(to_del) if to_del else 0
            if removed > 0:
                self.sync_mihomo_bridge()
        msg = f"已屏蔽节点 [{nm}]（移除 {removed} 条，下次更新不再导回）" if blocked else f"已恢复节点 [{nm}]（点击「保存并重新拉取订阅」即可重新导回）"
        self.log("INFO", f"订阅 [{sub['name']}] {msg}")
        return True, msg, self.get_subscription_detail(sub_id) or {}

    def get_sub_schedule_config(self) -> dict[str, int]:
        default = {"probe_interval_minutes": 60, "update_interval_hours": 24}
        saved = self.db.get_setting("sub_schedule", {})
        if not isinstance(saved, dict):
            return default
        return {
            "probe_interval_minutes": max(0, int(saved.get("probe_interval_minutes", 60))),
            "update_interval_hours": max(0, int(saved.get("update_interval_hours", 24))),
        }

    def save_sub_schedule_config(self, raw: dict[str, Any]) -> dict[str, Any]:
        cfg = {
            "probe_interval_minutes": max(0, min(10080, int(raw.get("probe_interval_minutes", 60)))),
            "update_interval_hours": max(0, min(720, int(raw.get("update_interval_hours", 24)))),
        }
        self.db.set_setting("sub_schedule", cfg)
        now = time.time()
        with self._state_lock:
            self._next_sub_probe_ts = (
                now + cfg["probe_interval_minutes"] * 60 if cfg["probe_interval_minutes"] > 0 else None
            )
            self._next_sub_update_ts = (
                now + cfg["update_interval_hours"] * 3600 if cfg["update_interval_hours"] > 0 else None
            )
        self.log(
            "INFO",
            f"订阅自动维护已更新：测速每 {cfg['probe_interval_minutes'] or '关'} 分钟 / 更新每 {cfg['update_interval_hours'] or '关'} 小时",
        )
        return self.get_sub_schedule_view()

    def get_sub_schedule_view(self) -> dict[str, Any]:
        cfg = self.get_sub_schedule_config()
        now = time.time()
        with self._state_lock:
            np = max(0, int(self._next_sub_probe_ts - now)) if self._next_sub_probe_ts else None
            nu = max(0, int(self._next_sub_update_ts - now)) if self._next_sub_update_ts else None
        return {
            **cfg,
            "next_probe_in_seconds": np,
            "next_update_in_seconds": nu,
        }

    def start_probe_all_subscriptions(self) -> tuple[bool, str]:
        rows, _ = self.db.query_proxies(origin="subscription", limit=5000)
        ids = [int(r["id"]) for r in rows]
        if not ids:
            return False, "暂无订阅节点可测速"
        return self.start_verify_sub_ids(ids, label="测速全部订阅")

    def refresh_all_subscriptions(self, auto_probe: bool = True) -> tuple[bool, str, dict[str, Any]]:
        subs = [s for s in self.db.list_subscriptions() if s.get("url") and s.get("enabled", 1)]
        if not subs:
            return False, "没有可自动更新的在线订阅（粘贴导入的静态订阅不会自动刷新）", {}
        ok_cnt = 0
        preserved_cnt = 0
        all_ids: list[int] = []
        total_nodes = 0
        for s in subs:
            ok, _msg, data = self.import_subscription(
                s["name"], url=s["url"], auto_probe=False, _sync_bridge=False
            )
            if ok:
                ok_cnt += 1
                total_nodes += int(data.get("count", 0))
                all_ids.extend(data.get("ids") or [])
            else:
                if int(data.get("preserved_count") or 0) > 0:
                    preserved_cnt += 1
        # Only reload mihomo when at least one subscription actually updated cleanly
        if ok_cnt > 0:
            self.sync_mihomo_bridge()
        if auto_probe and all_ids:
            self.start_verify_sub_ids(list(dict.fromkeys(all_ids)), label="订阅更新后测速")
        extra = f"（失败的 {preserved_cnt} 条已保留旧节点）" if preserved_cnt > 0 else ""
        msg = f"全部订阅更新完成：{ok_cnt}/{len(subs)} 条成功，共 {total_nodes} 个节点{extra}"
        self.log("INFO" if ok_cnt > 0 else "WARN", msg)
        return ok_cnt > 0, msg, {"ok_subs": ok_cnt, "total_subs": len(subs), "count": total_nodes, "preserved_subs": preserved_cnt}

    def clear_failed_proxies(
        self, origin: str = "public", source: str = "", include_expired: bool = True, include_pending: bool = False
    ) -> tuple[int, str]:
        orig = origin if origin in ("public", "subscription", "all") else "public"
        src = source.strip()
        if src.startswith("sub:"):
            orig = "subscription"
        bd = self.db.count_stale_breakdown(origin=orig, source=src, include_expired=include_expired, include_pending=include_pending)
        deleted = self.db.delete_failed_proxies(origin=orig, source=src, include_expired=include_expired, include_pending=include_pending)
        if deleted > 0 and orig in ("subscription", "all"):
            self.sync_mihomo_bridge()
        scope_label = (
            f"来源 {src}" if src
            else ("公开池" if orig == "public" else ("订阅节点" if orig == "subscription" else "全部"))
        )
        if deleted > 0:
            parts = [f"已失效 {bd['failed']}"]
            if include_expired:
                parts.append(f"已过期 {bd['expired']}")
            if include_pending:
                parts.append(f"待验证 {bd['pending']}")
            msg = f"已清理 {deleted} 条节点（{' + '.join(parts)}，范围：{scope_label}）"
        else:
            msg = f"当前范围（{scope_label}）没有可清理的失效/过期节点"
        self.log("INFO", msg)
        return deleted, msg

    def delete_subscription(self, sub_id: int) -> tuple[bool, str]:
        ok, sid = self.db.delete_subscription(sub_id)
        if not ok:
            return False, "订阅不存在"
        self.sync_mihomo_bridge()
        self.log("INFO", f"已删除订阅 {sid} 及其关联节点")
        return True, "订阅已删除"

    def log(self, level: str, message: str) -> None:
        self.db.add_log(level, message)

    # ---------- Config ----------
    def reload_config(self) -> tuple[bool, str]:
        try:
            settings, sources = load_config(self.config_path)
            with self._state_lock:
                self.settings = settings
                self.sources = sources
                self._interval_minutes = settings.interval_minutes
            collectible = sum(1 for s in sources if s.collectible)
            self.log("INFO", f"配置已重载：{len(sources)} 个来源，{collectible} 个可采集")
            return True, f"已重载 {len(sources)} 个来源（{collectible} 个可采集）"
        except Exception as exc:
            self.log("ERROR", f"重载配置失败: {exc}")
            return False, str(exc)

    def get_raw_config(self) -> str:
        return self.config_path.read_text(encoding="utf-8")

    def save_raw_config(self, content: str) -> tuple[bool, str]:
        ok, err = validate_toml_text(content)
        if not ok:
            return False, f"TOML 语法错误: {err}"
        self.config_path.write_text(content, encoding="utf-8")
        return self.reload_config()

    def toggle_source(self, source_id: str, enabled: bool) -> tuple[bool, str]:
        try:
            changed = toggle_source_enabled_in_toml(self.config_path, source_id, enabled)
            if not changed:
                return False, f"未找到来源: {source_id}"
            ok, msg = self.reload_config()
            if ok:
                self.log("INFO", f"来源 {source_id} 已{'启用' if enabled else '停用'}")
            return ok, msg
        except Exception as exc:
            return False, str(exc)

    # ---------- Status ----------
    def get_sources_view(self) -> list[dict[str, Any]]:
        runs = self.db.get_source_runs()
        counts = self.db.get_source_counts()
        with self._state_lock:
            sources = list(self.sources)
        out: list[dict[str, Any]] = []
        for s in sources:
            errs = s.validation_errors()
            run = runs.get(s.id, {})
            cnt = counts.get(s.id, {"total": 0, "valid": 0, "pending": 0, "by_protocol": {}})
            out.append({
                "id": s.id,
                "name": s.name,
                "type": s.type,
                "url": s.url,
                "path": s.path,
                "default_protocol": s.default_protocol,
                "enabled": s.enabled,
                "compliance_verified": s.compliance_verified,
                "terms_url": s.terms_url,
                "min_interval_seconds": s.min_interval_seconds,
                "max_requests_per_round": s.max_requests_per_round,
                "max_per_source": s.max_per_source,
                "notes": s.notes,
                "collectible": len(errs) == 0,
                "validation_errors": errs,
                "last_run_at": run.get("last_run_at"),
                "last_ok": bool(run.get("last_ok")) if run else None,
                "fetched": run.get("fetched", 0),
                "accepted": run.get("accepted", 0),
                "rejected": run.get("rejected", 0),
                "reject_detail": run.get("reject_detail", {}),
                "last_error": run.get("last_error"),
                "db_total": cnt["total"],
                "db_valid": cnt["valid"],
                "db_pending": cnt["pending"],
                "by_protocol": cnt.get("by_protocol", {}),
            })
        return out

    def get_state(self) -> dict[str, Any]:
        self.db.expire_stale()
        stats = self.db.get_stats()
        with self._state_lock:
            sources = list(self.sources)
            collectible_count = sum(1 for s in sources if s.collectible)
            now_ts = time.time()
            next_run_in = None
            next_run_str = None
            if self._scheduler_enabled and self._next_run_ts is not None:
                next_run_in = max(0, int(self._next_run_ts - now_ts))
                next_run_str = datetime.fromtimestamp(self._next_run_ts, tz=LOCAL_TZ).strftime("%H:%M:%S")
            pub_lane = self._lanes["public"]
            sub_lane = self._lanes["sub"]
            any_running = bool(pub_lane["running"] or sub_lane["running"])
            primary = pub_lane if pub_lane["running"] else (sub_lane if sub_lane["running"] else pub_lane)
            last_fin = max(
                [x for x in (pub_lane["last_finished_at"], sub_lane["last_finished_at"]) if x],
                default=None,
            )
            last_sum = primary["last_summary"] or sub_lane["last_summary"] or pub_lane["last_summary"]
            return {
                "stats": stats,
                "sources_total": len(sources),
                "sources_collectible": collectible_count,
                "running": any_running,
                "phase": primary["phase"],
                "task_label": primary["task_label"],
                "done": primary["done"],
                "total": primary["total"],
                "last_finished_at": last_fin,
                "last_summary": last_sum,
                "lanes": {
                    "public": self._lane_view("public"),
                    "sub": self._lane_view("sub"),
                },
                "local_ip": self._local_ip,
                "scheduler": {
                    "enabled": self._scheduler_enabled,
                    "interval_minutes": self._interval_minutes,
                    "next_run_at": next_run_str,
                    "next_run_in_seconds": next_run_in,
                },
                "db_path": str(self.db.db_path),
                "export_dir": str(self.export_dir),
                "concurrency": self.settings.concurrency,
                "timeout_seconds": self.settings.timeout_seconds,
                "server_time": datetime.now(LOCAL_TZ).strftime("%H:%M:%S"),
                "mihomo": self.bridge.status(),
                "gateways_running": sum(1 for g in self.gateways.list_status() if g.get("running")),
                "gateways_total": len(self.db.list_gateways()),
                "subscriptions_count": len(self.db.list_subscriptions()),
                "fetch_proxy": {
                    "mode": self.get_fetch_proxy_config().get("mode", "direct"),
                    "label": self.resolve_fetch_proxy_url(purpose="any")[1],
                },
                "probe_options": self.get_probe_options(),
            }

    # ---------- Scheduler ----------
    def start_scheduler(self, interval_minutes: Optional[int] = None) -> None:
        with self._state_lock:
            if interval_minutes is not None:
                self._interval_minutes = max(1, min(1440, int(interval_minutes)))
            self._scheduler_enabled = True
            self._next_run_ts = time.time() + self._interval_minutes * 60
        self.log("INFO", f"定时调度已启动：每 {self._interval_minutes} 分钟执行一轮")
        if not self._lanes["public"]["running"]:
            self.start_pipeline(trigger="定时调度")

    def stop_scheduler(self) -> None:
        with self._state_lock:
            self._scheduler_enabled = False
            self._next_run_ts = None
        self.log("INFO", "定时调度已停止")

    def _scheduler_loop(self) -> None:
        while not self._stop_event.wait(1.0):
            actions: list[str] = []
            now = time.time()
            with self._state_lock:
                if (
                    self._scheduler_enabled
                    and self._next_run_ts is not None
                    and now >= self._next_run_ts
                ):
                    if self._lanes["public"]["running"]:
                        self._next_run_ts = now + 30.0
                        self.log("WARN", "公开池上一轮任务仍在执行，本轮定时调度已自动顺延 30 秒")
                    else:
                        self._next_run_ts = now + self._interval_minutes * 60
                        actions.append("pipeline")
                if self._next_sub_update_ts is not None and now >= self._next_sub_update_ts:
                    if not self._lanes["sub"]["running"]:
                        cfg = self.get_sub_schedule_config()
                        self._next_sub_update_ts = now + cfg["update_interval_hours"] * 3600 if cfg["update_interval_hours"] > 0 else None
                        actions.append("sub_update")
                elif self._next_sub_probe_ts is not None and now >= self._next_sub_probe_ts:
                    if not self._lanes["sub"]["running"]:
                        cfg = self.get_sub_schedule_config()
                        self._next_sub_probe_ts = now + cfg["probe_interval_minutes"] * 60 if cfg["probe_interval_minutes"] > 0 else None
                        actions.append("sub_probe")
                elif self._next_sent_cn_recheck_ts is not None and now >= self._next_sent_cn_recheck_ts:
                    if not self._lanes["sub"]["running"]:
                        pcfg = self.get_probe_options()
                        self._next_sent_cn_recheck_ts = (
                            now + pcfg["sent_cn_recheck_hours"] * 3600 if pcfg["sent_cn_recheck_hours"] > 0 else None
                        )
                        actions.append("sent_cn_recheck")
            for action in actions:
                if action == "pipeline":
                    self.start_pipeline(trigger="定时调度")
                elif action == "sub_update":
                    self.log("INFO", "触发定时任务：自动更新全部订阅并测速（独立订阅队列）")
                    threading.Thread(target=self.refresh_all_subscriptions, kwargs={"auto_probe": True}, daemon=True).start()
                elif action == "sub_probe":
                    self.log("INFO", "触发定时任务：自动测速全部订阅节点（独立订阅队列）")
                    self.start_probe_all_subscriptions()
                elif action == "sent_cn_recheck":
                    self.log("INFO", "触发定时任务：周期复检可用订阅节点送中状态（独立订阅队列）")
                    rows_sub, _ = self.db.query_proxies(origin="subscription", status="valid", limit=500)
                    s_ids = [int(r["id"]) for r in rows_sub]
                    if s_ids:
                        self.start_check_sent_cn(s_ids, scope="selected", bypass_cache=True)

    # ---------- Actions ----------
    def cancel_task(self, lane: str = "all") -> bool:
        target_lanes = ("public", "sub") if lane not in ("public", "sub") else (lane,)
        cancelled = False
        with self._state_lock:
            for lname in target_lanes:
                ln = self._lanes[lname]
                if not ln["running"]:
                    continue
                ln["cancel_requested"] = True
                ln["phase"] = "正在取消..."
                if ln["loop"] and ln["cancel_event"]:
                    ln["loop"].call_soon_threadsafe(ln["cancel_event"].set)
                cancelled = True
        if cancelled:
            tag = "全部" if len(target_lanes) == 2 else ("公开池" if target_lanes[0] == "public" else "订阅")
            self.log("WARN", f"已请求取消{tag}队列任务")
        return cancelled

    def test_single_proxy(self, proxy_id: int) -> tuple[bool, str, dict[str, Any]]:
        """Probe one proxy immediately (independent of the batch pipeline lock) and return fresh detail."""
        row = self.db.get_proxy_detail(int(proxy_id))
        if row is None:
            return False, "代理不存在", {}
        # Ensure mihomo bridge port is ready for encrypted nodes
        if row.get("raw_config") and not row.get("bridge_port"):
            self.sync_mihomo_bridge()
            row = self.db.get_proxy_detail(int(proxy_id)) or row

        settings = self.settings
        self._ensure_local_ip_async()
        auto_cn = bool(self.get_probe_options().get("auto_check_sent_cn"))

        loop = asyncio.new_event_loop()
        try:
            cancel_ev = asyncio.Event()
            results = loop.run_until_complete(
                probe_batch([row], settings, self._local_ip, cancel_ev, check_sent_cn=auto_cn)
            )
        finally:
            loop.close()

        if not results:
            return False, "测试未返回结果", {}

        res = results[0]
        # Do NOT auto-delete on manual single test so the user can inspect the failure in Detail pane
        self.db.apply_probe_results(
            [res],
            valid_ttl_minutes=settings.valid_ttl_minutes,
            max_fail_before_remove=0,
        )
        fresh = self.db.get_proxy_detail(int(proxy_id)) or row
        label = fresh.get("node_name") or f"{fresh['protocol']}://{fresh['host']}:{fresh['port']}"
        if res.ok:
            loc = [fresh.get("country_code"), fresh.get("city")]
            loc_str = " / ".join(x for x in loc if x)
            msg = f"测试成功：{label} · {res.latency_ms} ms"
            if res.exit_ip:
                msg += f" · 出口 {res.exit_ip}"
            if loc_str:
                msg += f" ({loc_str})"
            self.log("INFO", msg)
        else:
            msg = f"测试失败：{label} · {res.error or 'probe failed'}"
            self.log("WARN", msg)
        return res.ok, msg, {"detail": fresh, "ok": res.ok, "latency_ms": res.latency_ms, "exit_ip": res.exit_ip, "error": res.error}

    def _launch_lane(
        self,
        lane: str,
        mode: str,
        ids: Optional[list[int]],
        label: str,
        total: int = 0,
        phase: str = "准备中",
        bypass_cache: bool = False,
    ) -> tuple[bool, str]:
        with self._state_lock:
            ln = self._lanes[lane]
            if ln["running"]:
                tag = "公开池" if lane == "public" else "订阅"
                return False, f"{tag}队列已有任务正在运行中"
            ln["running"] = True
            ln["cancel_requested"] = False
            ln["task_label"] = label
            ln["phase"] = phase
            ln["done"] = 0
            ln["total"] = total
        t = threading.Thread(
            target=self._run_worker,
            args=(lane, mode, ids, label, bypass_cache),
            daemon=True,
        )
        t.start()
        return True, f"已启动{label}"

    def start_pipeline(self, trigger: str = "自动流水线") -> tuple[bool, str]:
        return self._launch_lane("public", "pipeline", None, trigger, 0, "准备采集来源")

    def start_verify_sub_ids(self, ids: list[int], label: str = "验证订阅节点") -> tuple[bool, str]:
        clean_ids = list(dict.fromkeys(int(x) for x in ids if int(x) > 0))
        if not clean_ids:
            return False, "没有可验证的订阅节点"
        ok, msg = self._launch_lane("sub", "verify_selected", clean_ids, label, len(clean_ids), "准备验证")
        if ok:
            return True, f"已在订阅队列并行验证 {len(clean_ids)} 条节点"
        return False, msg

    def start_verify_selected(self, ids: list[int]) -> tuple[bool, str]:
        clean_ids = list(dict.fromkeys(int(x) for x in ids if int(x) > 0))
        if not clean_ids:
            return False, "请先勾选至少一条代理"
        rows = self.db.get_proxies_by_ids(clean_ids)
        pub_ids = [int(r["id"]) for r in rows if (r.get("origin") or "public") != "subscription"]
        sub_ids = [int(r["id"]) for r in rows if (r.get("origin") or "public") == "subscription"]
        started_msgs: list[str] = []
        busy_msgs: list[str] = []
        if pub_ids:
            ok_p, msg_p = self._launch_lane("public", "verify_selected", pub_ids, "验证选中(公开池)", len(pub_ids), "准备验证")
            if ok_p:
                started_msgs.append(f"公开池 {len(pub_ids)} 条")
            else:
                busy_msgs.append(msg_p)
        if sub_ids:
            ok_s, msg_s = self._launch_lane("sub", "verify_selected", sub_ids, "验证选中(订阅)", len(sub_ids), "准备验证")
            if ok_s:
                started_msgs.append(f"订阅 {len(sub_ids)} 条")
            else:
                busy_msgs.append(msg_s)
        if started_msgs:
            msg = f"开始验证：{' + '.join(started_msgs)}"
            if busy_msgs:
                msg += f"（另：{'；'.join(busy_msgs)}）"
            return True, msg
        return False, "；".join(busy_msgs) or "未找到可验证的代理"

    def check_sent_cn_single(self, proxy_id: int) -> tuple[bool, str, dict[str, Any]]:
        """Check Google GL & Meta country_code through a single proxy node immediately."""
        row = self.db.get_proxy_detail(int(proxy_id))
        if row is None:
            return False, "代理不存在", {}
        if row.get("raw_config") and not row.get("bridge_port"):
            self.sync_mihomo_bridge()
            row = self.db.get_proxy_detail(int(proxy_id)) or row

        loop = asyncio.new_event_loop()
        try:
            res = loop.run_until_complete(check_sent_cn_for_proxy(row, self.settings))
        finally:
            loop.close()

        drifts = self.db.update_sent_cn_results([res])
        self._handle_sent_cn_drifts(drifts)
        fresh = self.db.get_proxy_detail(int(proxy_id)) or row
        label = fresh.get("node_name") or f"{fresh['protocol']}://{fresh['host']}:{fresh['port']}"
        g_txt = res.get("google_region") or (f"未知({res['google_error']})" if res.get("google_error") else "未知")
        m_txt = res.get("meta_region") or (f"未知({res['meta_error']})" if res.get("meta_error") else "未知")
        st_map = {"clean": "双正常", "partial": "半送中", "both": "全送中", "unknown": "未知"}
        st_txt = st_map.get(res.get("sent_cn") or "unknown", "未知")
        msg = f"送中检测：{label} · Google: {g_txt} / Meta: {m_txt}（{st_txt}）"
        lvl = "WARN" if res.get("sent_cn") in ("partial", "both") else "INFO"
        self.log(lvl, msg)
        return True, msg, {"detail": fresh, "result": res, "drifts": drifts}

    def start_check_sent_cn(self, ids: list[int], scope: str = "selected", bypass_cache: bool = False) -> tuple[bool, str]:
        clean_ids = list(dict.fromkeys(int(x) for x in ids if int(x) > 0))
        eff_bypass = bool(bypass_cache)
        label_suffix = ""
        if not clean_ids:
            if scope == "retry_unknown":
                clean_ids = self.db.get_unknown_sent_cn_proxy_ids(only_previously_checked=True, limit=500)
                if not clean_ids:
                    clean_ids = self.db.get_unknown_sent_cn_proxy_ids(only_previously_checked=False, limit=500)
                eff_bypass = True
                label_suffix = "·重测未知"
                if not clean_ids:
                    return False, "当前没有待重测的未知状态可用节点"
            elif scope == "valid":
                rows_all, _ = self.db.query_proxies(status="valid", limit=500)
                clean_ids = [int(r["id"]) for r in rows_all]
            if not clean_ids:
                return False, "没有可检测的节点（请先勾选节点或确保池内有可用节点）"
        rows = self.db.get_proxies_by_ids(clean_ids)
        pub_ids = [int(r["id"]) for r in rows if (r.get("origin") or "public") != "subscription"]
        sub_ids = [int(r["id"]) for r in rows if (r.get("origin") or "public") == "subscription"]
        started_msgs: list[str] = []
        busy_msgs: list[str] = []
        if pub_ids:
            ok_p, msg_p = self._launch_lane("public", "check_sent_cn", pub_ids, f"检测送中{label_suffix}(公开池)", len(pub_ids), "准备检测送中", bypass_cache=eff_bypass)
            if ok_p:
                started_msgs.append(f"公开池 {len(pub_ids)} 条")
            else:
                busy_msgs.append(msg_p)
        if sub_ids:
            ok_s, msg_s = self._launch_lane("sub", "check_sent_cn", sub_ids, f"检测送中{label_suffix}(订阅)", len(sub_ids), "准备检测送中", bypass_cache=eff_bypass)
            if ok_s:
                started_msgs.append(f"订阅 {len(sub_ids)} 条")
            else:
                busy_msgs.append(msg_s)
        if started_msgs:
            msg = f"开始检测送中：{' + '.join(started_msgs)}"
            if busy_msgs:
                msg += f"（另：{'；'.join(busy_msgs)}）"
            return True, msg
        return False, "；".join(busy_msgs) or "未找到可检测的节点"

    def start_verify_all(self) -> tuple[bool, str]:
        return self._launch_lane("public", "verify_all", None, "验证全部", 0, "准备验证")

    def _run_worker(self, lane: str, mode: str, ids: Optional[list[int]], label: str, bypass_cache: bool = False) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        cancel_ev = asyncio.Event()
        with self._state_lock:
            ln = self._lanes[lane]
            ln["loop"] = loop
            ln["cancel_event"] = cancel_ev
        try:
            loop.run_until_complete(self._execute_task(lane, mode, ids, label, cancel_ev, bypass_cache=bypass_cache))
        except Exception as exc:
            self.log("ERROR", f"{label}执行异常: {exc}")
        finally:
            with self._state_lock:
                ln = self._lanes[lane]
                ln["running"] = False
                ln["loop"] = None
                ln["cancel_event"] = None
                ln["phase"] = "已取消" if ln["cancel_requested"] else "空闲"
                ln["last_finished_at"] = datetime.now(LOCAL_TZ).strftime("%H:%M:%S")
                if lane == "public" and self._scheduler_enabled and self._next_run_ts is not None and self._next_run_ts < time.time():
                    self._next_run_ts = time.time() + self._interval_minutes * 60
            loop.close()

    async def _execute_task(
        self,
        lane: str,
        mode: str,
        ids: Optional[list[int]],
        label: str,
        cancel_ev: asyncio.Event,
        bypass_cache: bool = False,
    ) -> None:
        settings = self.settings
        loop = asyncio.get_running_loop()
        ln = self._lanes[lane]

        # Never block probing on local public IP lookup; warm it concurrently in background
        self._ensure_local_ip_async()

        probe_targets: list[dict[str, Any]] = []

        if mode == "pipeline":
            collectible = [s for s in self.sources if s.collectible]
            skipped = len(self.sources) - len(collectible)
            if not collectible:
                self.log("WARN", f"没有可采集来源（共 {len(self.sources)} 个来源，全部未启用或校验未通过）")
                with self._state_lock:
                    ln["last_summary"] = "无可用来源"
                return
            self.log("INFO", f"[{label}] 开始采集 {len(collectible)} 个已启用来源（跳过 {skipped} 个未启用/未合规）")
            collected_ids: list[int] = []
            total_ins = 0
            total_upd = 0
            has_sub_src = False
            for idx, src in enumerate(collectible, 1):
                if cancel_ev.is_set():
                    break
                with self._state_lock:
                    ln["phase"] = f"采集中 ({idx}/{len(collectible)}) · {src.id}"
                try:
                    fp_candidates = self.resolve_fetch_proxy_candidates(purpose="sources")
                    cands, fetched, rej_detail = [], 0, {}
                    last_exc_s: Optional[Exception] = None
                    for idx_c, (fp_url, fp_label) in enumerate(fp_candidates):
                        try:
                            if src.type in ("clash", "subscription", "file_yaml"):
                                has_sub_src = True
                                cands, fetched, rej_detail = await loop.run_in_executor(
                                    None, fetch_subscription_source, src, 20.0, fp_url
                                )
                            else:
                                cands, fetched, rej_detail = await loop.run_in_executor(
                                    None, fetch_source, src, 15.0, fp_url
                                )
                            last_exc_s = None
                            if idx_c > 0:
                                self.log("INFO", f"source {src.id} 已通过 [{fp_label}] 采集成功")
                            break
                        except Exception as exc_c:
                            last_exc_s = exc_c
                    if last_exc_s is not None:
                        raise last_exc_s
                    rejected = sum(rej_detail.values())
                    ins, upd, cids = self.db.upsert_candidates(cands)
                    total_ins += ins
                    total_upd += upd
                    collected_ids.extend(cids)
                    self.db.record_source_run(
                        src.id, True, fetched, len(cands), rejected, rej_detail, None
                    )
                    detail_str = ""
                    if rej_detail:
                        detail_str = " (" + ", ".join(f"{k}={v}" for k, v in rej_detail.items()) + ")"
                    self.log(
                        "INFO",
                        f"source {src.id}: fetched={fetched} accepted={len(cands)} rejected={rejected}{detail_str} [+{ins} 新/↻{upd}]",
                    )
                except Exception as exc:
                    self.db.record_source_run(src.id, False, 0, 0, 0, {}, str(exc)[:200])
                    self.log("ERROR", f"source {src.id} 采集失败: {exc}")

            if cancel_ev.is_set():
                return

            expired_cnt = self.db.expire_stale()
            if expired_cnt:
                self.log("INFO", f"已标记 {expired_cnt} 条过期代理")

            # Deduplicate target IDs while prioritizing newly seen & pending
            unique_ids = list(dict.fromkeys(collected_ids))
            if settings.max_probe_per_round > 0:
                unique_ids = unique_ids[: settings.max_probe_per_round]
            # Only reload mihomo when the pipeline actually collected an encrypted/clash source,
            # so public-pool runs never interrupt a concurrent subscription probe!
            if has_sub_src and self.db.get_encrypted_nodes():
                self.sync_mihomo_bridge()
            probe_targets = self.db.get_proxies_by_ids(unique_ids)
            self.log("INFO", f"采集完成：新增 {total_ins} 条，更新 {total_upd} 条，准备探测 {len(probe_targets)} 条（并发 {settings.concurrency}）")

        elif mode == "check_sent_cn" and ids:
            cn_targets = self.db.get_proxies_by_ids(ids)
            if not cn_targets:
                return
            need_bridge = any(r.get("raw_config") and not r.get("bridge_port") for r in cn_targets)
            if need_bridge:
                self.sync_mihomo_bridge()
                cn_targets = self.db.get_proxies_by_ids(ids)
            p_opts = self.get_probe_options()
            ttl_min = int(p_opts.get("sent_cn_cache_ttl_minutes") or 0)
            cached_by_ip: dict[str, dict[str, Any]] = {}
            if not bypass_cache and ttl_min > 0:
                ips = [str(r.get("exit_ip") or "").strip() for r in cn_targets if r.get("exit_ip")]
                cached_by_ip = self.db.get_recent_sent_cn_by_ips(ips, ttl_minutes=ttl_min)
            self.log(
                "INFO",
                f"[{label}] 开始检测 {len(cn_targets)} 条节点的 Google / Meta 送中状态（并发 8，缓存命中 {len(cached_by_ip)} IP）",
            )
            with self._state_lock:
                ln["phase"] = "检测送中中"
                ln["done"] = 0
                ln["total"] = len(cn_targets)

            all_drifts: list[dict[str, Any]] = []

            def on_cn_batch(chunk: list[dict[str, Any]], done: int, total: int) -> None:
                drifts = self.db.update_sent_cn_results(chunk)
                if drifts:
                    all_drifts.extend(drifts)
                with self._state_lock:
                    ln["done"] = done
                    ln["total"] = total
                    ln["phase"] = f"已检测送中 {done}/{total}"

            final_results = await check_sent_cn_batch(
                cn_targets,
                settings,
                cancel_ev,
                concurrency=8,
                on_batch_done=on_cn_batch,
                cached_by_ip=cached_by_ip,
                retry_unknown_pass=True,
            )
            self._handle_sent_cn_drifts(all_drifts)

            cnt_map = {"clean": 0, "partial": 0, "both": 0, "unknown": 0}
            cache_hits = 0
            dedup_hits = 0
            for item in final_results:
                st = item.get("sent_cn") or "unknown"
                cnt_map[st] = cnt_map.get(st, 0) + 1
                if item.get("from_cache"):
                    cache_hits += 1
                elif item.get("deduped"):
                    dedup_hits += 1
            probed_cnt = max(0, len(final_results) - cache_hits - dedup_hits)
            summary = (
                f"共 {len(final_results)} 节点（实测 {probed_cnt} / 同IP去重 {dedup_hits} / 缓存 {cache_hits}）· "
                f"双正常 {cnt_map['clean']}，半送中 {cnt_map['partial']}，全送中 {cnt_map['both']}，未知 {cnt_map['unknown']}"
            )
            with self._state_lock:
                ln["last_summary"] = summary
            if cancel_ev.is_set():
                self.log("WARN", f"[{label}] 已取消，{summary}")
            else:
                self.log("INFO", f"[{label}] 完成：{summary}")
            return

        elif mode == "verify_selected" and ids:
            probe_targets = self.db.get_proxies_by_ids(ids)
            self.log("INFO", f"[{label}] 开始验证 {len(probe_targets)} 条代理")

        elif mode == "verify_all":
            probe_targets = self.db.get_all_proxy_rows_for_probe(settings.max_probe_per_round)
            self.log("INFO", f"[{label}] 开始验证 {len(probe_targets)} 条代理（并发 {settings.concurrency}）")

        if cancel_ev.is_set() or not probe_targets:
            return

        with self._state_lock:
            ln["phase"] = "探测中"
            ln["done"] = 0
            ln["total"] = len(probe_targets)

        ok_total = 0

        def on_batch(chunk: list[ProbeResult], done: int, total: int) -> None:
            nonlocal ok_total
            ok_total += sum(1 for r in chunk if r.ok)
            self.db.apply_probe_results(
                chunk,
                valid_ttl_minutes=settings.valid_ttl_minutes,
                max_fail_before_remove=settings.max_fail_before_remove,
            )
            with self._state_lock:
                ln["done"] = done
                ln["total"] = total
                ln["phase"] = f"已探测 {done}/{total}（可用 {ok_total}）"

        auto_cn = bool(self.get_probe_options().get("auto_check_sent_cn"))
        await probe_batch(
            probe_targets,
            settings,
            self._local_ip,
            cancel_ev,
            on_batch_done=on_batch,
            check_sent_cn=auto_cn,
        )

        if cancel_ev.is_set():
            self.log("WARN", f"[{label}] 已取消，已完成 {ln['done']}/{ln['total']}（本轮可用 {ok_total}）")
            return

        # Enrich exit IPs with ASN/ISP/hosting/mobile metadata (batched)
        if settings.enrich_ip_info:
            missing_ips = self.db.get_exit_ips_missing_geo(limit=500)
            if missing_ips:
                with self._state_lock:
                    ln["phase"] = f"识别出口归属/住宅属性 ({len(missing_ips)} IP)"
                cached = self.db.get_cached_ips(missing_ips)
                if cached:
                    self.db.apply_ip_info_to_proxies(cached)
                to_query = [ip for ip in missing_ips if ip not in cached]
                if to_query:
                    self.log("INFO", f"批量查询 {len(to_query)} 个新出口 IP 的 ASN/ISP/机房属性...")
                    fetched_geo = await loop.run_in_executor(None, enrich_ips_via_ip_api, to_query, 10.0)
                    if fetched_geo:
                        self.db.save_ip_cache_batch(list(fetched_geo.values()))
                        self.db.apply_ip_info_to_proxies(fetched_geo)
                        res_cnt = sum(
                            1 for d in fetched_geo.values() if d.get("residential_type") in ("residential", "isp", "mobile")
                        )
                        self.log("INFO", f"归属识别完成：{len(fetched_geo)} 个 IP，其中 ISP/移动/住宅特征 {res_cnt} 个")

        # Auto-export valid proxies
        if settings.auto_export_on_finish:
            valid_rows, _ = self.db.query_proxies(status="valid", limit=5000, sort="latency_asc")
            for fmt in ("txt", "json", "csv"):
                data, _ct, fname = export_rows_to_bytes(valid_rows, fmt)
                (self.export_dir / fname).write_bytes(data)

        stats = self.db.get_stats()
        summary = (
            f"探测 {ln['done']}/{ln['total']}，本轮可用 {ok_total}，"
            f"池内可用 {stats['valid']}，住宅/ISP {stats['residential']}"
        )
        with self._state_lock:
            ln["last_summary"] = summary
        self.log("INFO", f"[{label}] 完成：{summary}")
