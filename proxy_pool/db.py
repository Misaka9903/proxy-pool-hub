from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

from .models import ProbeResult, ProxyCandidate, compute_sent_cn_status, normalize_region_code

_SENT_CN_EXPR = """
CASE
    WHEN UPPER(COALESCE(google_region, '')) = 'CN' AND UPPER(COALESCE(meta_region, '')) = 'CN' THEN 'both'
    WHEN UPPER(COALESCE(google_region, '')) = 'CN' OR UPPER(COALESCE(meta_region, '')) = 'CN' THEN 'partial'
    WHEN UPPER(COALESCE(google_region, '')) != '' AND UPPER(COALESCE(meta_region, '')) != '' THEN 'clean'
    ELSE 'unknown'
END
""".strip()


def _hydrate_proxy_row(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    d = dict(row)
    d["sent_cn"] = compute_sent_cn_status(d.get("google_region"), d.get("meta_region"))
    return d

LOCAL_TZ = datetime.now().astimezone().tzinfo or timezone(timedelta(hours=8))


def now_iso() -> str:
    return datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S")


def future_iso(minutes: int) -> str:
    return (datetime.now(LOCAL_TZ) + timedelta(minutes=minutes)).strftime("%Y-%m-%d %H:%M:%S")


class ProxyDatabase:
    def __init__(self, db_path: Path | str):
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=30.0)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._init_schema()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS proxies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                protocol TEXT NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                username TEXT,
                password TEXT,
                source_id TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                exit_ip TEXT,
                latency_ms INTEGER,
                anonymity TEXT NOT NULL DEFAULT 'unknown',
                residential_type TEXT NOT NULL DEFAULT 'unknown',
                country_code TEXT,
                country_name TEXT,
                region TEXT,
                city TEXT,
                asn TEXT,
                org TEXT,
                isp TEXT,
                is_hosting INTEGER,
                is_mobile INTEGER,
                is_proxy_flag INTEGER,
                fail_count INTEGER NOT NULL DEFAULT 0,
                success_count INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                notes TEXT,
                first_seen_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                last_checked_at TEXT,
                expires_at TEXT,
                google_region TEXT,
                meta_region TEXT,
                google_error TEXT,
                meta_error TEXT,
                sent_cn_checked_at TEXT,
                UNIQUE(protocol, host, port)
            );
            CREATE INDEX IF NOT EXISTS idx_proxies_status ON proxies(status);
            CREATE INDEX IF NOT EXISTS idx_proxies_source ON proxies(source_id);
            CREATE INDEX IF NOT EXISTS idx_proxies_protocol ON proxies(protocol);
            CREATE INDEX IF NOT EXISTS idx_proxies_exit_ip ON proxies(exit_ip);
            CREATE INDEX IF NOT EXISTS idx_proxies_latency ON proxies(latency_ms);

            CREATE TABLE IF NOT EXISTS probe_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                proxy_id INTEGER NOT NULL,
                checked_at TEXT NOT NULL,
                ok INTEGER NOT NULL,
                latency_ms INTEGER,
                exit_ip TEXT,
                anonymity TEXT,
                error TEXT,
                FOREIGN KEY(proxy_id) REFERENCES proxies(id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_history_proxy ON probe_history(proxy_id, id DESC);

            CREATE TABLE IF NOT EXISTS source_runs (
                source_id TEXT PRIMARY KEY,
                last_run_at TEXT,
                last_ok INTEGER NOT NULL DEFAULT 0,
                fetched INTEGER NOT NULL DEFAULT 0,
                accepted INTEGER NOT NULL DEFAULT 0,
                rejected INTEGER NOT NULL DEFAULT 0,
                reject_detail TEXT,
                last_error TEXT
            );

            CREATE TABLE IF NOT EXISTS ip_cache (
                ip TEXT PRIMARY KEY,
                country_code TEXT,
                country_name TEXT,
                region TEXT,
                city TEXT,
                asn TEXT,
                org TEXT,
                isp TEXT,
                is_hosting INTEGER,
                is_mobile INTEGER,
                is_proxy_flag INTEGER,
                residential_type TEXT NOT NULL DEFAULT 'unknown',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                level TEXT NOT NULL,
                message TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ip_change_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                gateway_id INTEGER,
                gateway_name TEXT,
                listen_port INTEGER,
                old_ip TEXT,
                new_ip TEXT,
                node_label TEXT,
                reason TEXT,
                ok INTEGER NOT NULL DEFAULT 1,
                detail TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_ip_change_logs_gw ON ip_change_logs(gateway_id, id DESC);

            CREATE TABLE IF NOT EXISTS sent_cn_ip_cache (
                exit_ip TEXT PRIMARY KEY,
                google_region TEXT,
                meta_region TEXT,
                google_error TEXT,
                meta_error TEXT,
                checked_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sent_cn_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                proxy_id INTEGER,
                node_label TEXT,
                exit_ip TEXT,
                old_google TEXT,
                new_google TEXT,
                old_meta TEXT,
                new_meta TEXT,
                old_sent_cn TEXT,
                new_sent_cn TEXT,
                detail TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_sent_cn_history_proxy ON sent_cn_history(proxy_id, id DESC);

            CREATE TABLE IF NOT EXISTS kv_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS subscriptions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                url TEXT,
                enabled INTEGER NOT NULL DEFAULT 1,
                last_updated_at TEXT,
                last_ok INTEGER,
                last_count INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS gateways (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                listen_host TEXT NOT NULL DEFAULT '127.0.0.1',
                listen_port INTEGER NOT NULL UNIQUE,
                enabled INTEGER NOT NULL DEFAULT 1,
                mode TEXT NOT NULL DEFAULT 'rotate',
                origin_filter TEXT NOT NULL DEFAULT 'all',
                protocol_filter TEXT NOT NULL DEFAULT '',
                anonymity_filter TEXT NOT NULL DEFAULT '',
                residential_filter TEXT NOT NULL DEFAULT '',
                country_filter TEXT NOT NULL DEFAULT '',
                source_filter TEXT NOT NULL DEFAULT '',
                max_latency_ms INTEGER NOT NULL DEFAULT 0,
                max_retries INTEGER NOT NULL DEFAULT 3,
                pinned_proxy_id INTEGER,
                pinned_fallback INTEGER NOT NULL DEFAULT 0,
                exclude_sent_cn TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            """
        )
        # Safe migrations for existing databases
        existing_cols = {
            r["name"] for r in self._conn.execute("PRAGMA table_info(proxies)").fetchall()
        }
        migrations = [
            ("node_name", "TEXT"),
            ("origin", "TEXT NOT NULL DEFAULT 'public'"),
            ("raw_config", "TEXT"),
            ("bridge_port", "INTEGER"),
            ("google_region", "TEXT"),
            ("meta_region", "TEXT"),
            ("google_error", "TEXT"),
            ("meta_error", "TEXT"),
            ("sent_cn_checked_at", "TEXT"),
        ]
        for col, ddl in migrations:
            if col not in existing_cols:
                self._conn.execute(f"ALTER TABLE proxies ADD COLUMN {col} {ddl}")
        # Remove legacy UNIQUE(protocol, host, port) constraint by safely migrating table if present
        tbl_sql_row = self._conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='proxies'"
        ).fetchone()
        tbl_sql = (tbl_sql_row["sql"] if tbl_sql_row else "") or ""
        if "UNIQUE(protocol, host, port)" in tbl_sql.replace(" ", "").replace("UNIQUE(protocol,host,port)", "UNIQUE(protocol, host, port)"):
            self._conn.execute("PRAGMA foreign_keys=OFF;")
            self._conn.executescript(
                """
                CREATE TABLE proxies_new (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    protocol TEXT NOT NULL,
                    host TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    username TEXT,
                    password TEXT,
                    source_id TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    exit_ip TEXT,
                    latency_ms INTEGER,
                    anonymity TEXT NOT NULL DEFAULT 'unknown',
                    residential_type TEXT NOT NULL DEFAULT 'unknown',
                    country_code TEXT,
                    country_name TEXT,
                    region TEXT,
                    city TEXT,
                    asn TEXT,
                    org TEXT,
                    isp TEXT,
                    is_hosting INTEGER,
                    is_mobile INTEGER,
                    is_proxy_flag INTEGER,
                    fail_count INTEGER NOT NULL DEFAULT 0,
                    success_count INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT,
                    notes TEXT,
                    node_name TEXT,
                    origin TEXT NOT NULL DEFAULT 'public',
                    raw_config TEXT,
                    bridge_port INTEGER,
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    last_checked_at TEXT,
                    expires_at TEXT,
                    google_region TEXT,
                    meta_region TEXT,
                    google_error TEXT,
                    meta_error TEXT,
                    sent_cn_checked_at TEXT
                );
                INSERT INTO proxies_new (
                    id, protocol, host, port, username, password, source_id, status,
                    exit_ip, latency_ms, anonymity, residential_type, country_code, country_name,
                    region, city, asn, org, isp, is_hosting, is_mobile, is_proxy_flag,
                    fail_count, success_count, last_error, notes, node_name, origin, raw_config,
                    bridge_port, first_seen_at, last_seen_at, last_checked_at, expires_at,
                    google_region, meta_region, google_error, meta_error, sent_cn_checked_at
                ) SELECT
                    id, protocol, host, port, username, password, source_id, status,
                    exit_ip, latency_ms, anonymity, residential_type, country_code, country_name,
                    region, city, asn, org, isp, is_hosting, is_mobile, is_proxy_flag,
                    fail_count, success_count, last_error, notes, node_name, origin, raw_config,
                    bridge_port, first_seen_at, last_seen_at, last_checked_at, expires_at,
                    google_region, meta_region, google_error, meta_error, sent_cn_checked_at
                FROM proxies;
                DROP TABLE proxies;
                ALTER TABLE proxies_new RENAME TO proxies;
                CREATE INDEX IF NOT EXISTS idx_proxies_status ON proxies(status);
                CREATE INDEX IF NOT EXISTS idx_proxies_source ON proxies(source_id);
                CREATE INDEX IF NOT EXISTS idx_proxies_protocol ON proxies(protocol);
                CREATE INDEX IF NOT EXISTS idx_proxies_exit_ip ON proxies(exit_ip);
                CREATE INDEX IF NOT EXISTS idx_proxies_latency ON proxies(latency_ms);
                """
            )
            self._conn.execute("PRAGMA foreign_keys=ON;")

        # Replace legacy single unique index with scoped partial unique indexes:
        # - public proxies deduplicate globally by (protocol, host, port)
        # - subscription nodes isolate per source_id so overlapping subscriptions NEVER overwrite each other
        self._conn.execute("DROP INDEX IF EXISTS uq_proxies_entry")
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_proxies_origin ON proxies(origin)")
        # Safe migration for gateways.rotate_interval_minutes & pinned_fallback
        gw_cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(gateways)").fetchall()}
        if "rotate_interval_minutes" not in gw_cols:
            self._conn.execute("ALTER TABLE gateways ADD COLUMN rotate_interval_minutes INTEGER NOT NULL DEFAULT 0")
        if "pinned_fallback" not in gw_cols:
            self._conn.execute("ALTER TABLE gateways ADD COLUMN pinned_fallback INTEGER NOT NULL DEFAULT 0")
        if "exclude_sent_cn" not in gw_cols:
            self._conn.execute("ALTER TABLE gateways ADD COLUMN exclude_sent_cn TEXT NOT NULL DEFAULT ''")
        # Safe migrations for subscriptions quota/expiry metadata & filter rules
        sub_cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(subscriptions)").fetchall()}
        for col_name, col_ddl in (
            ("upload_bytes", "INTEGER"),
            ("download_bytes", "INTEGER"),
            ("total_bytes", "INTEGER"),
            ("expire_ts", "INTEGER"),
            ("meta_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("filter_rules", "TEXT NOT NULL DEFAULT '{}'"),
        ):
            if col_name not in sub_cols:
                self._conn.execute(f"ALTER TABLE subscriptions ADD COLUMN {col_name} {col_ddl}")
        self._conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_proxies_public ON proxies(protocol, host, port) WHERE COALESCE(origin, 'public') = 'public'"
        )
        self._conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_proxies_sub ON proxies(source_id, protocol, host, port, COALESCE(node_name, '')) WHERE origin = 'subscription'"
        )

        # Seed default multi-port gateways only once when table is empty
        gw_count = int(self._conn.execute("SELECT COUNT(*) FROM gateways").fetchone()[0])
        if gw_count == 0:
            ts = now_iso()
            defaults = [
                ("公开池 · 综合轮换", "127.0.0.1", 18080, 1, "rotate", "public", "", "", "", "", "", 0, 3, None, 0, ts),
                ("公开池 · 住宅/ISP", "127.0.0.1", 18081, 1, "rotate", "public", "", "", "residential_any", "", "", 0, 3, None, 0, ts),
                ("公开池 · 高匿低延迟", "127.0.0.1", 18082, 1, "fastest", "public", "", "elite", "", "", "", 1500, 3, None, 0, ts),
                ("订阅节点专属", "127.0.0.1", 18083, 1, "sticky", "subscription", "", "", "", "", "", 0, 3, None, 0, ts),
                ("公开池 · 亚太地区", "127.0.0.1", 18084, 1, "rotate", "public", "", "", "", "ID,VN,KR,TH,PK,MN,HK,KH,KG,IN,BD,SG,JP,TW,MY,PH,CN,AU,NZ", "", 0, 3, None, 0, ts),
                ("公开池 · 欧洲地区", "127.0.0.1", 18085, 1, "rotate", "public", "", "", "", "RU,UA,NL,TR,PL,GB,DE,AL,FR,ES,IT,SE,FI,NO,CH,AT,BE,CZ,RO,BG,PT,IE,GR,DK,HU,SK,HR,RS,MD,BY", "", 0, 3, None, 0, ts),
                ("公开池 · 北美/拉美", "127.0.0.1", 18086, 1, "rotate", "public", "", "", "", "US,MX,CA,BR,AR,VE,CL,CO,PE,EC,UY,PY,BO,CR,PA", "", 0, 3, None, 0, ts),
                ("公开池 · 中东/非洲", "127.0.0.1", 18087, 1, "rotate", "public", "", "", "", "ZA,UG,PS,NG,MG,KE,BW,AZ,AE,EG,MA,SA,IL,IR,IQ,JO,KW,QA,OM,BH,TN,DZ,GH,TZ,ET,SN", "", 0, 3, None, 0, ts),
            ]
            self._conn.executemany(
                """
                INSERT INTO gateways (
                    name, listen_host, listen_port, enabled, mode, origin_filter,
                    protocol_filter, anonymity_filter, residential_filter, country_filter,
                    source_filter, max_latency_ms, max_retries, pinned_proxy_id,
                    rotate_interval_minutes, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                defaults,
            )
        self._conn.commit()

    # ---------- Logs ----------
    def add_log(self, level: str, message: str) -> dict[str, Any]:
        ts = now_iso()
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO logs (ts, level, message) VALUES (?, ?, ?)",
                (ts, level.upper(), message),
            )
            log_id = cur.lastrowid
            # Keep last 2000 log lines
            if log_id and log_id % 100 == 0:
                self._conn.execute(
                    "DELETE FROM logs WHERE id <= (SELECT MAX(id) - 2000 FROM logs)"
                )
            self._conn.commit()
        return {"id": log_id, "ts": ts, "level": level.upper(), "message": message}

    def get_logs(self, limit: int = 300, after_id: int = 0) -> list[dict[str, Any]]:
        limit = max(1, min(1000, limit))
        with self._lock:
            if after_id > 0:
                rows = self._conn.execute(
                    "SELECT id, ts, level, message FROM logs WHERE id > ? ORDER BY id ASC LIMIT ?",
                    (after_id, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT id, ts, level, message FROM (SELECT id, ts, level, message FROM logs ORDER BY id DESC LIMIT ?) ORDER BY id ASC",
                    (limit,),
                ).fetchall()
        return [dict(r) for r in rows]

    def clear_logs(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM logs")
            self._conn.commit()

    def add_ip_change_log(
        self,
        gateway_id: int | None,
        gateway_name: str,
        listen_port: int | None,
        old_ip: str,
        new_ip: str,
        node_label: str,
        reason: str,
        ok: bool = True,
        detail: str = "",
    ) -> dict[str, Any]:
        ts = now_iso()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO ip_change_logs (
                    ts, gateway_id, gateway_name, listen_port, old_ip, new_ip, node_label, reason, ok, detail
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    gateway_id,
                    (gateway_name or "")[:64],
                    listen_port,
                    (old_ip or "")[:64],
                    (new_ip or "")[:64],
                    (node_label or "")[:120],
                    (reason or "")[:40],
                    1 if ok else 0,
                    (detail or "")[:160],
                ),
            )
            rid = cur.lastrowid
            if rid and rid % 50 == 0:
                self._conn.execute(
                    "DELETE FROM ip_change_logs WHERE id <= (SELECT MAX(id) - 500 FROM ip_change_logs)"
                )
            self._conn.commit()
        return {"id": rid, "ts": ts, "gateway_id": gateway_id, "old_ip": old_ip, "new_ip": new_ip, "reason": reason, "ok": ok}

    def get_ip_change_logs(self, limit: int = 200, gateway_id: int = 0) -> list[dict[str, Any]]:
        limit = max(1, min(500, int(limit)))
        with self._lock:
            if gateway_id > 0:
                rows = self._conn.execute(
                    "SELECT * FROM ip_change_logs WHERE gateway_id = ? ORDER BY id DESC LIMIT ?",
                    (int(gateway_id), limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM ip_change_logs ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [dict(r) for r in rows]

    def clear_ip_change_logs(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM ip_change_logs")
            self._conn.commit()

    # ---------- Key-Value Settings ----------
    def get_setting(self, key: str, default: Any = None) -> Any:
        with self._lock:
            row = self._conn.execute("SELECT value FROM kv_settings WHERE key = ?", (key,)).fetchone()
        if row is None:
            return default
        try:
            return json.loads(row["value"])
        except Exception:
            return default

    def set_setting(self, key: str, value: Any) -> None:
        raw = json.dumps(value, ensure_ascii=False)
        with self._lock:
            self._conn.execute(
                "INSERT INTO kv_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, raw),
            )
            self._conn.commit()

    # ---------- Sources ----------
    def record_source_run(
        self,
        source_id: str,
        ok: bool,
        fetched: int,
        accepted: int,
        rejected: int,
        reject_detail: dict[str, int] | None = None,
        error: str | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO source_runs (source_id, last_run_at, last_ok, fetched, accepted, rejected, reject_detail, last_error)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(source_id) DO UPDATE SET
                    last_run_at = excluded.last_run_at,
                    last_ok = excluded.last_ok,
                    fetched = excluded.fetched,
                    accepted = excluded.accepted,
                    rejected = excluded.rejected,
                    reject_detail = excluded.reject_detail,
                    last_error = excluded.last_error
                """,
                (
                    source_id,
                    now_iso(),
                    1 if ok else 0,
                    fetched,
                    accepted,
                    rejected,
                    json.dumps(reject_detail or {}, ensure_ascii=False),
                    error,
                ),
            )
            self._conn.commit()

    def get_source_runs(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM source_runs").fetchall()
        result: dict[str, dict[str, Any]] = {}
        for r in rows:
            d = dict(r)
            try:
                d["reject_detail"] = json.loads(d["reject_detail"] or "{}")
            except Exception:
                d["reject_detail"] = {}
            result[d["source_id"]] = d
        return result

    def get_source_counts(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT source_id,
                       COUNT(*) AS total,
                       SUM(CASE WHEN status='valid' THEN 1 ELSE 0 END) AS valid,
                       SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END) AS pending
                FROM proxies
                GROUP BY source_id
                """
            ).fetchall()
            proto_rows = self._conn.execute(
                """
                SELECT source_id, protocol,
                       COUNT(*) AS total,
                       SUM(CASE WHEN status='valid' THEN 1 ELSE 0 END) AS valid
                FROM proxies
                GROUP BY source_id, protocol
                """
            ).fetchall()
        out: dict[str, dict[str, Any]] = {
            r["source_id"]: {
                "total": int(r["total"] or 0),
                "valid": int(r["valid"] or 0),
                "pending": int(r["pending"] or 0),
                "by_protocol": {},
            }
            for r in rows
        }
        for pr in proto_rows:
            sid = pr["source_id"]
            if sid in out:
                out[sid]["by_protocol"][pr["protocol"]] = {
                    "total": int(pr["total"] or 0),
                    "valid": int(pr["valid"] or 0),
                }
        return out

    def _build_proxy_where(
        self,
        q: str = "",
        protocol: str = "",
        status: str = "",
        anonymity: str = "",
        residential: str = "",
        source: str = "",
        origin: str = "",
        country: str = "",
        max_latency: int = 0,
        sent_cn: str = "",
    ) -> tuple[str, list[Any]]:
        def _split_csv(val: str, transform) -> list[str]:
            out: list[str] = []
            seen: set[str] = set()
            for part in str(val or "").split(","):
                item = transform(part.strip())
                if item and item not in seen:
                    seen.add(item)
                    out.append(item)
            return out

        where: list[str] = []
        params: list[Any] = []
        if q:
            like = f"%{q.strip()}%"
            where.append(
                "(host LIKE ? OR CAST(port AS TEXT) LIKE ? OR source_id LIKE ? OR COALESCE(node_name,'') LIKE ? OR COALESCE(exit_ip,'') LIKE ? OR COALESCE(country_name,'') LIKE ? OR COALESCE(country_code,'') LIKE ? OR COALESCE(city,'') LIKE ? OR COALESCE(org,'') LIKE ? OR COALESCE(notes,'') LIKE ?)"
            )
            params.extend([like] * 10)
        protos = _split_csv(protocol, str.lower)
        if protos:
            where.append(f"protocol IN ({','.join('?' for _ in protos)})")
            params.extend(protos)
        statuses = _split_csv(status, str.lower)
        if statuses:
            where.append(f"status IN ({','.join('?' for _ in statuses)})")
            params.extend(statuses)
        anons = _split_csv(anonymity, str.lower)
        if anons:
            where.append(f"anonymity IN ({','.join('?' for _ in anons)})")
            params.extend(anons)
        res_raw = _split_csv(residential, str.lower)
        if res_raw:
            res_vals: list[str] = []
            for rv in res_raw:
                if rv == "residential_any":
                    for sub in ("residential", "isp", "mobile"):
                        if sub not in res_vals:
                            res_vals.append(sub)
                elif rv not in res_vals:
                    res_vals.append(rv)
            where.append(f"residential_type IN ({','.join('?' for _ in res_vals)})")
            params.extend(res_vals)
        srcs = _split_csv(source, lambda s: s)
        if srcs:
            where.append(f"source_id IN ({','.join('?' for _ in srcs)})")
            params.extend(srcs)
        if origin in ("public", "subscription"):
            where.append("COALESCE(origin, 'public') = ?")
            params.append(origin)
        countries = _split_csv(country, str.upper)
        if countries:
            where.append(f"UPPER(COALESCE(country_code, '')) IN ({','.join('?' for _ in countries)})")
            params.extend(countries)
        try:
            max_lat = int(max_latency or 0)
        except (TypeError, ValueError):
            max_lat = 0
        if max_lat > 0:
            where.append("latency_ms IS NOT NULL AND latency_ms <= ?")
            params.append(max_lat)

        sent_vals = _split_csv(sent_cn, str.lower)
        if sent_vals:
            sent_clauses: list[str] = []
            for sv in sent_vals:
                if sv in ("clean", "partial", "both", "unknown"):
                    sent_clauses.append(f"({_SENT_CN_EXPR}) = '{sv}'")
                elif sv == "any_cn":
                    sent_clauses.append("(UPPER(COALESCE(google_region,'')) = 'CN' OR UPPER(COALESCE(meta_region,'')) = 'CN')")
                elif sv == "google_cn":
                    sent_clauses.append("UPPER(COALESCE(google_region,'')) = 'CN'")
                elif sv == "meta_cn":
                    sent_clauses.append("UPPER(COALESCE(meta_region,'')) = 'CN'")
            if sent_clauses:
                where.append(f"({' OR '.join(sent_clauses)})")

        where_sql = f"WHERE {' AND '.join(where)}" if where else ""
        return where_sql, params

    def get_chip_summary(
        self,
        q: str = "",
        protocol: str = "",
        status: str = "",
        anonymity: str = "",
        residential: str = "",
        source: str = "",
        origin: str = "",
        country: str = "",
        max_latency: int = 0,
        sent_cn: str = "",
    ) -> dict[str, Any]:
        # Faceted counts:
        # - origins stay global so the top bar always lets you switch between all sources/subscriptions
        # - protocols apply all active filters EXCEPT protocol
        # - countries apply all active filters EXCEPT country
        # - sent_cn applies all active filters EXCEPT sent_cn
        proto_where, proto_params = self._build_proxy_where(
            q=q, protocol="", status=status, anonymity=anonymity, residential=residential,
            source=source, origin=origin, country=country, max_latency=max_latency, sent_cn=sent_cn,
        )
        c_where_raw, c_params = self._build_proxy_where(
            q=q, protocol=protocol, status=status, anonymity=anonymity, residential=residential,
            source=source, origin=origin, country="", max_latency=max_latency, sent_cn=sent_cn,
        )
        sc_where, sc_params = self._build_proxy_where(
            q=q, protocol=protocol, status=status, anonymity=anonymity, residential=residential,
            source=source, origin=origin, country=country, max_latency=max_latency, sent_cn="",
        )
        if c_where_raw:
            country_where = f"{c_where_raw} AND country_code IS NOT NULL AND country_code != ''"
        else:
            country_where = "WHERE country_code IS NOT NULL AND country_code != ''"
        with self._lock:
            origin_rows = self._conn.execute(
                "SELECT COALESCE(origin,'public') origin, COUNT(*) total, SUM(CASE WHEN status='valid' THEN 1 ELSE 0 END) valid FROM proxies GROUP BY COALESCE(origin,'public')"
            ).fetchall()
            proto_rows = self._conn.execute(
                f"SELECT protocol, COUNT(*) total, SUM(CASE WHEN status='valid' THEN 1 ELSE 0 END) valid FROM proxies {proto_where} GROUP BY protocol ORDER BY total DESC",
                proto_params,
            ).fetchall()
            country_rows = self._conn.execute(
                f"""
                SELECT UPPER(country_code) cc, MAX(COALESCE(country_name,'')) cn,
                       COUNT(*) total, SUM(CASE WHEN status='valid' THEN 1 ELSE 0 END) valid
                FROM proxies
                {country_where}
                GROUP BY UPPER(country_code)
                ORDER BY valid DESC, total DESC
                LIMIT 30
                """,
                c_params,
            ).fetchall()
            sc_row = self._conn.execute(
                f"""
                SELECT
                    SUM(CASE WHEN ({_SENT_CN_EXPR}) = 'clean' THEN 1 ELSE 0 END) clean,
                    SUM(CASE WHEN ({_SENT_CN_EXPR}) = 'partial' THEN 1 ELSE 0 END) partial,
                    SUM(CASE WHEN ({_SENT_CN_EXPR}) = 'both' THEN 1 ELSE 0 END) both,
                    SUM(CASE WHEN ({_SENT_CN_EXPR}) = 'unknown' THEN 1 ELSE 0 END) unknown,
                    SUM(CASE WHEN UPPER(COALESCE(google_region,'')) = 'CN' THEN 1 ELSE 0 END) google_cn,
                    SUM(CASE WHEN UPPER(COALESCE(meta_region,'')) = 'CN' THEN 1 ELSE 0 END) meta_cn,
                    SUM(CASE WHEN UPPER(COALESCE(google_region,'')) = 'CN' OR UPPER(COALESCE(meta_region,'')) = 'CN' THEN 1 ELSE 0 END) any_cn
                FROM proxies
                {sc_where}
                """,
                sc_params,
            ).fetchone()
        origins = {r["origin"]: {"total": int(r["total"] or 0), "valid": int(r["valid"] or 0)} for r in origin_rows}
        protocols = [
            {"protocol": r["protocol"], "total": int(r["total"] or 0), "valid": int(r["valid"] or 0)}
            for r in proto_rows
        ]
        countries = [
            {"cc": r["cc"], "cn": r["cn"], "total": int(r["total"] or 0), "valid": int(r["valid"] or 0)}
            for r in country_rows
        ]
        sent_cn_counts = {
            "clean": int(sc_row["clean"] or 0),
            "partial": int(sc_row["partial"] or 0),
            "both": int(sc_row["both"] or 0),
            "unknown": int(sc_row["unknown"] or 0),
            "google_cn": int(sc_row["google_cn"] or 0),
            "meta_cn": int(sc_row["meta_cn"] or 0),
            "any_cn": int(sc_row["any_cn"] or 0),
        }
        return {"origins": origins, "protocols": protocols, "countries": countries, "sent_cn": sent_cn_counts}

    # ---------- Proxies ----------
    def upsert_candidates(self, candidates: Iterable[ProxyCandidate]) -> tuple[int, int, list[int]]:
        """Insert new candidates or refresh last_seen_at. Returns (inserted, updated, ids)."""
        ts = now_iso()
        inserted = 0
        updated = 0
        ids: list[int] = []
        with self._lock:
            for c in candidates:
                origin = c.origin or "public"
                if origin == "subscription":
                    row = self._conn.execute(
                        "SELECT id, status FROM proxies WHERE origin='subscription' AND source_id=? AND protocol=? AND host=? AND port=? AND COALESCE(node_name,'')=?",
                        (c.source_id, c.protocol, c.host, c.port, c.node_name or ""),
                    ).fetchone()
                else:
                    row = self._conn.execute(
                        "SELECT id, status FROM proxies WHERE COALESCE(origin,'public')='public' AND protocol=? AND host=? AND port=?",
                        (c.protocol, c.host, c.port),
                    ).fetchone()
                if row is None:
                    cur = self._conn.execute(
                        """
                        INSERT INTO proxies (
                            protocol, host, port, username, password, source_id, status,
                            exit_ip, anonymity, country_code, country_name, city, asn, org, notes,
                            node_name, origin, raw_config,
                            first_seen_at, last_seen_at
                        ) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            c.protocol,
                            c.host,
                            c.port,
                            c.username,
                            c.password,
                            c.source_id,
                            c.exit_ip,
                            c.anonymity or "unknown",
                            c.country_code,
                            c.country_name,
                            c.city,
                            c.asn,
                            c.org,
                            c.notes,
                            c.node_name,
                            origin,
                            c.raw_config,
                            ts,
                            ts,
                        ),
                    )
                    if cur.lastrowid:
                        ids.append(int(cur.lastrowid))
                    inserted += 1
                else:
                    pid = int(row["id"])
                    ids.append(pid)
                    # Re-queue expired/failed entries on re-sighting, keep valid as-is until re-probe
                    new_status = "pending" if row["status"] in ("expired", "failed") else row["status"]
                    self._conn.execute(
                        """
                        UPDATE proxies SET
                            source_id = ?,
                            status = ?,
                            username = COALESCE(?, username),
                            password = COALESCE(?, password),
                            country_code = COALESCE(country_code, ?),
                            country_name = COALESCE(country_name, ?),
                            city = COALESCE(city, ?),
                            asn = COALESCE(asn, ?),
                            org = COALESCE(org, ?),
                            node_name = COALESCE(?, node_name),
                            origin = ?,
                            raw_config = COALESCE(?, raw_config),
                            last_seen_at = ?
                        WHERE id = ?
                        """,
                        (
                            c.source_id,
                            new_status,
                            c.username,
                            c.password,
                            c.country_code,
                            c.country_name,
                            c.city,
                            c.asn,
                            c.org,
                            c.node_name,
                            origin,
                            c.raw_config,
                            ts,
                            pid,
                        ),
                    )
                    updated += 1
            self._conn.commit()
        return inserted, updated, ids

    def get_proxies_by_ids(self, ids: list[int]) -> list[dict[str, Any]]:
        if not ids:
            return []
        placeholders = ",".join("?" for _ in ids)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM proxies WHERE id IN ({placeholders})",
                ids,
            ).fetchall()
        return [_hydrate_proxy_row(r) for r in rows]

    def get_all_proxy_rows_for_probe(self, limit: int = 0) -> list[dict[str, Any]]:
        sql = """
            SELECT * FROM proxies
            ORDER BY
                CASE status
                    WHEN 'pending' THEN 0
                    WHEN 'expired' THEN 1
                    WHEN 'valid' THEN 2
                    ELSE 3
                END,
                COALESCE(last_checked_at, '') ASC
        """
        params: list[Any] = []
        if limit > 0:
            sql += " LIMIT ?"
            params.append(limit)
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def apply_probe_results(
        self,
        results: list[ProbeResult],
        valid_ttl_minutes: int = 45,
        max_fail_before_remove: int = 5,
    ) -> None:
        if not results:
            return
        ts = now_iso()
        exp = future_iso(valid_ttl_minutes)
        with self._lock:
            for r in results:
                self._conn.execute(
                    """
                    INSERT INTO probe_history (proxy_id, checked_at, ok, latency_ms, exit_ip, anonymity, error)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        r.proxy_id,
                        ts,
                        1 if r.ok else 0,
                        r.latency_ms,
                        r.exit_ip,
                        r.anonymity,
                        r.error,
                    ),
                )
                # Trim per-proxy history to latest 20 entries
                self._conn.execute(
                    """
                    DELETE FROM probe_history
                    WHERE proxy_id = ? AND id NOT IN (
                        SELECT id FROM probe_history WHERE proxy_id = ? ORDER BY id DESC LIMIT 20
                    )
                    """,
                    (r.proxy_id, r.proxy_id),
                )
                if r.ok:
                    geo = r.geo or {}
                    # Subscription nodes behave like Clash/Mihomo nodes: stay valid (no auto TTL expiry)
                    # Public free proxies expire after valid_ttl_minutes
                    self._conn.execute(
                        """
                        UPDATE proxies SET
                            status = 'valid',
                            exit_ip = COALESCE(?, exit_ip),
                            latency_ms = ?,
                            anonymity = CASE WHEN ? != 'unknown' THEN ? ELSE anonymity END,
                            country_code = COALESCE(?, country_code),
                            country_name = COALESCE(?, country_name),
                            region = COALESCE(?, region),
                            city = COALESCE(?, city),
                            asn = COALESCE(?, asn),
                            org = COALESCE(?, org),
                            isp = COALESCE(?, isp),
                            is_hosting = COALESCE(?, is_hosting),
                            is_mobile = COALESCE(?, is_mobile),
                            is_proxy_flag = COALESCE(?, is_proxy_flag),
                            residential_type = COALESCE(?, residential_type),
                            success_count = success_count + 1,
                            fail_count = 0,
                            last_error = NULL,
                            last_checked_at = ?,
                            expires_at = CASE WHEN origin = 'subscription' THEN NULL ELSE ? END,
                            google_region = CASE WHEN ? THEN ? ELSE google_region END,
                            meta_region = CASE WHEN ? THEN ? ELSE meta_region END,
                            google_error = CASE WHEN ? THEN ? ELSE google_error END,
                            meta_error = CASE WHEN ? THEN ? ELSE meta_error END,
                            sent_cn_checked_at = CASE WHEN ? THEN ? ELSE sent_cn_checked_at END
                        WHERE id = ?
                        """,
                        (
                            r.exit_ip,
                            r.latency_ms,
                            r.anonymity,
                            r.anonymity,
                            geo.get("country_code"),
                            geo.get("country_name"),
                            geo.get("region"),
                            geo.get("city"),
                            geo.get("asn"),
                            geo.get("org"),
                            geo.get("isp"),
                            geo.get("is_hosting"),
                            geo.get("is_mobile"),
                            geo.get("is_proxy_flag"),
                            geo.get("residential_type"),
                            ts,
                            exp,
                            1 if r.sent_cn_checked else 0,
                            normalize_region_code(r.google_region),
                            1 if r.sent_cn_checked else 0,
                            normalize_region_code(r.meta_region),
                            1 if r.sent_cn_checked else 0,
                            None if normalize_region_code(r.google_region) else ((r.google_error or "")[:120] or None),
                            1 if r.sent_cn_checked else 0,
                            None if normalize_region_code(r.meta_region) else ((r.meta_error or "")[:120] or None),
                            1 if r.sent_cn_checked else 0,
                            ts if r.sent_cn_checked else None,
                            r.proxy_id,
                        ),
                    )
                else:
                    self._conn.execute(
                        """
                        UPDATE proxies SET
                            status = 'failed',
                            fail_count = fail_count + 1,
                            last_error = ?,
                            last_checked_at = ?,
                            expires_at = NULL
                        WHERE id = ?
                        """,
                        ((r.error or "probe failed")[:200], ts, r.proxy_id),
                    )
            if max_fail_before_remove > 0:
                # Never auto-delete user's own subscription nodes!
                self._conn.execute(
                    "DELETE FROM proxies WHERE COALESCE(origin, 'public') = 'public' AND status = 'failed' AND fail_count >= ?",
                    (max_fail_before_remove,),
                )
            self._conn.commit()

    def get_recent_sent_cn_by_ips(self, ips: list[str], ttl_minutes: int = 180) -> dict[str, dict[str, Any]]:
        if ttl_minutes <= 0:
            return {}
        unique = [str(ip).strip() for ip in dict.fromkeys(ips) if ip and str(ip).strip()]
        if not unique:
            return {}
        cutoff = (datetime.now(LOCAL_TZ) - timedelta(minutes=int(ttl_minutes))).strftime("%Y-%m-%d %H:%M:%S")
        out: dict[str, dict[str, Any]] = {}
        with self._lock:
            for i in range(0, len(unique), 400):
                chunk = unique[i : i + 400]
                placeholders = ",".join("?" for _ in chunk)
                rows = self._conn.execute(
                    f"""
                    SELECT exit_ip, google_region, meta_region, google_error, meta_error, checked_at
                    FROM sent_cn_ip_cache
                    WHERE exit_ip IN ({placeholders}) AND checked_at >= ?
                    """,
                    [*chunk, cutoff],
                ).fetchall()
                for r in rows:
                    d = dict(r)
                    st = compute_sent_cn_status(d.get("google_region"), d.get("meta_region"))
                    if st == "unknown":
                        continue
                    d["sent_cn"] = st
                    out[str(d["exit_ip"])] = d
        return out

    def save_sent_cn_ip_cache(self, items: list[dict[str, Any]]) -> None:
        if not items:
            return
        ts = now_iso()
        with self._lock:
            for it in items:
                ip = str(it.get("exit_ip") or "").strip()
                if not ip:
                    continue
                g = normalize_region_code(it.get("google_region"))
                m = normalize_region_code(it.get("meta_region"))
                st = compute_sent_cn_status(g, m)
                if st == "unknown":
                    continue
                g_err = None if g else ((str(it.get("google_error") or "").strip()[:120]) or None)
                m_err = None if m else ((str(it.get("meta_error") or "").strip()[:120]) or None)
                self._conn.execute(
                    """
                    INSERT INTO sent_cn_ip_cache (exit_ip, google_region, meta_region, google_error, meta_error, checked_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(exit_ip) DO UPDATE SET
                        google_region = excluded.google_region,
                        meta_region = excluded.meta_region,
                        google_error = excluded.google_error,
                        meta_error = excluded.meta_error,
                        checked_at = excluded.checked_at
                    """,
                    (ip, g, m, g_err, m_err, ts),
                )
            self._conn.commit()

    def get_sent_cn_history(self, limit: int = 200, proxy_id: int = 0) -> list[dict[str, Any]]:
        limit = max(1, min(500, int(limit)))
        with self._lock:
            if proxy_id > 0:
                rows = self._conn.execute(
                    "SELECT * FROM sent_cn_history WHERE proxy_id = ? ORDER BY id DESC LIMIT ?",
                    (int(proxy_id), limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM sent_cn_history ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [dict(r) for r in rows]

    def clear_sent_cn_history(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM sent_cn_history")
            self._conn.commit()

    def get_unknown_sent_cn_proxy_ids(self, only_previously_checked: bool = True, limit: int = 500) -> list[int]:
        cond = f"status = 'valid' AND ({_SENT_CN_EXPR}) = 'unknown'"
        if only_previously_checked:
            cond += " AND sent_cn_checked_at IS NOT NULL"
        with self._lock:
            rows = self._conn.execute(
                f"SELECT id FROM proxies WHERE {cond} ORDER BY COALESCE(latency_ms, 999999) ASC LIMIT ?",
                (max(1, min(5000, int(limit))),),
            ).fetchall()
        return [int(r["id"]) for r in rows]

    def update_sent_cn_results(self, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not items:
            return []
        ts = now_iso()
        drifts: list[dict[str, Any]] = []
        cache_candidates: list[dict[str, Any]] = []
        with self._lock:
            for it in items:
                pid = int(it.get("proxy_id") or 0)
                if pid <= 0:
                    continue
                prev = self._conn.execute(
                    "SELECT id, protocol, host, port, node_name, exit_ip, google_region, meta_region FROM proxies WHERE id = ?",
                    (pid,),
                ).fetchone()
                g = normalize_region_code(it.get("google_region"))
                m = normalize_region_code(it.get("meta_region"))
                g_err = None if g else ((str(it.get("google_error") or "").strip()[:120]) or None)
                m_err = None if m else ((str(it.get("meta_error") or "").strip()[:120]) or None)
                new_st = compute_sent_cn_status(g, m)

                self._conn.execute(
                    """
                    UPDATE proxies SET
                        google_region = ?,
                        meta_region = ?,
                        google_error = ?,
                        meta_error = ?,
                        sent_cn_checked_at = ?
                    WHERE id = ?
                    """,
                    (g, m, g_err, m_err, ts, pid),
                )

                eff_ip = str(it.get("exit_ip") or (prev["exit_ip"] if prev else "") or "").strip()
                if eff_ip and new_st != "unknown":
                    cache_candidates.append({
                        "exit_ip": eff_ip,
                        "google_region": g,
                        "meta_region": m,
                        "google_error": g_err,
                        "meta_error": m_err,
                    })

                if prev is not None:
                    old_g = normalize_region_code(prev["google_region"])
                    old_m = normalize_region_code(prev["meta_region"])
                    old_st = compute_sent_cn_status(old_g, old_m)
                    if old_st != "unknown" and new_st != "unknown" and (old_g != g or old_m != m or old_st != new_st):
                        nm = prev["node_name"] or f"{prev['protocol']}://{prev['host']}:{prev['port']}"
                        detail = f"G:{old_g or '—'}→{g or '—'} / M:{old_m or '—'}→{m or '—'}"
                        cur = self._conn.execute(
                            """
                            INSERT INTO sent_cn_history (
                                ts, proxy_id, node_label, exit_ip,
                                old_google, new_google, old_meta, new_meta,
                                old_sent_cn, new_sent_cn, detail
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (ts, pid, str(nm)[:120], eff_ip[:64], old_g, g, old_m, m, old_st, new_st, detail[:160]),
                        )
                        rid = cur.lastrowid
                        if rid and rid % 50 == 0:
                            self._conn.execute(
                                "DELETE FROM sent_cn_history WHERE id <= (SELECT MAX(id) - 500 FROM sent_cn_history)"
                            )
                        drifts.append({
                            "proxy_id": pid,
                            "node_label": str(nm)[:120],
                            "exit_ip": eff_ip,
                            "old_google": old_g,
                            "new_google": g,
                            "old_meta": old_m,
                            "new_meta": m,
                            "old_sent_cn": old_st,
                            "new_sent_cn": new_st,
                            "detail": detail,
                        })
            self._conn.commit()
        if cache_candidates:
            self.save_sent_cn_ip_cache(cache_candidates)
        return drifts

    def expire_stale(self) -> int:
        ts = now_iso()
        with self._lock:
            # Only expire public free proxies; subscription nodes stay valid until a probe actually fails
            cur = self._conn.execute(
                "UPDATE proxies SET status = 'expired' WHERE COALESCE(origin, 'public') = 'public' AND status = 'valid' AND expires_at IS NOT NULL AND expires_at < ?",
                (ts,),
            )
            count = cur.rowcount or 0
            # Also clear any stale expires_at left on previously-validated subscription nodes
            self._conn.execute(
                "UPDATE proxies SET expires_at = NULL WHERE origin = 'subscription' AND status = 'valid' AND expires_at IS NOT NULL"
            )
            self._conn.commit()
        return count

    # ---------- IP Geo/Residential Cache ----------
    def get_cached_ips(self, ips: list[str]) -> dict[str, dict[str, Any]]:
        if not ips:
            return {}
        unique = list(dict.fromkeys(ips))
        out: dict[str, dict[str, Any]] = {}
        with self._lock:
            for i in range(0, len(unique), 400):
                chunk = unique[i : i + 400]
                placeholders = ",".join("?" for _ in chunk)
                rows = self._conn.execute(
                    f"SELECT * FROM ip_cache WHERE ip IN ({placeholders})", chunk
                ).fetchall()
                for r in rows:
                    out[r["ip"]] = dict(r)
        return out

    def save_ip_cache_batch(self, items: list[dict[str, Any]]) -> None:
        if not items:
            return
        ts = now_iso()
        with self._lock:
            for d in items:
                ip = d.get("ip")
                if not ip:
                    continue
                self._conn.execute(
                    """
                    INSERT INTO ip_cache (
                        ip, country_code, country_name, region, city, asn, org, isp,
                        is_hosting, is_mobile, is_proxy_flag, residential_type, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(ip) DO UPDATE SET
                        country_code = excluded.country_code,
                        country_name = excluded.country_name,
                        region = excluded.region,
                        city = excluded.city,
                        asn = excluded.asn,
                        org = excluded.org,
                        isp = excluded.isp,
                        is_hosting = excluded.is_hosting,
                        is_mobile = excluded.is_mobile,
                        is_proxy_flag = excluded.is_proxy_flag,
                        residential_type = excluded.residential_type,
                        updated_at = excluded.updated_at
                    """,
                    (
                        ip,
                        d.get("country_code"),
                        d.get("country_name"),
                        d.get("region"),
                        d.get("city"),
                        d.get("asn"),
                        d.get("org"),
                        d.get("isp"),
                        d.get("is_hosting"),
                        d.get("is_mobile"),
                        d.get("is_proxy_flag"),
                        d.get("residential_type", "unknown"),
                        ts,
                    ),
                )
            self._conn.commit()

    def apply_ip_info_to_proxies(self, ip_map: dict[str, dict[str, Any]]) -> int:
        if not ip_map:
            return 0
        updated = 0
        with self._lock:
            for ip, d in ip_map.items():
                cur = self._conn.execute(
                    """
                    UPDATE proxies SET
                        country_code = COALESCE(?, country_code),
                        country_name = COALESCE(?, country_name),
                        region = COALESCE(?, region),
                        city = COALESCE(?, city),
                        asn = COALESCE(?, asn),
                        org = COALESCE(?, org),
                        isp = COALESCE(?, isp),
                        is_hosting = ?,
                        is_mobile = ?,
                        is_proxy_flag = ?,
                        residential_type = ?
                    WHERE exit_ip = ?
                    """,
                    (
                        d.get("country_code"),
                        d.get("country_name"),
                        d.get("region"),
                        d.get("city"),
                        d.get("asn"),
                        d.get("org"),
                        d.get("isp"),
                        d.get("is_hosting"),
                        d.get("is_mobile"),
                        d.get("is_proxy_flag"),
                        d.get("residential_type", "unknown"),
                        ip,
                    ),
                )
                updated += cur.rowcount or 0
            self._conn.commit()
        return updated

    def get_exit_ips_missing_geo(self, limit: int = 500) -> list[str]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT DISTINCT exit_ip FROM proxies
                WHERE status = 'valid' AND exit_ip IS NOT NULL AND exit_ip != ''
                  AND (residential_type = 'unknown' OR residential_type IS NULL)
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [str(r["exit_ip"]) for r in rows]

    # ---------- Stats & Queries ----------
    def get_stats(self) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN status='valid' THEN 1 ELSE 0 END) AS valid,
                    SUM(CASE WHEN status='valid' AND residential_type IN ('residential','isp','mobile') THEN 1 ELSE 0 END) AS residential,
                    SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END) AS pending,
                    SUM(CASE WHEN status='expired' THEN 1 ELSE 0 END) AS expired,
                    SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END) AS failed,
                    SUM(CASE WHEN status='valid' AND ({_SENT_CN_EXPR}) = 'unknown' AND sent_cn_checked_at IS NOT NULL THEN 1 ELSE 0 END) AS sent_cn_unknown_checked,
                    SUM(CASE WHEN status='valid' AND sent_cn_checked_at IS NULL THEN 1 ELSE 0 END) AS sent_cn_unchecked_valid,
                    AVG(CASE WHEN status='valid' AND latency_ms IS NOT NULL THEN latency_ms ELSE NULL END) AS avg_latency
                FROM proxies
                """
            ).fetchone()
        avg_lat = row["avg_latency"]
        return {
            "total": int(row["total"] or 0),
            "valid": int(row["valid"] or 0),
            "residential": int(row["residential"] or 0),
            "pending": int(row["pending"] or 0),
            "expired": int(row["expired"] or 0),
            "failed": int(row["failed"] or 0),
            "sent_cn_unknown_checked": int(row["sent_cn_unknown_checked"] or 0),
            "sent_cn_unchecked_valid": int(row["sent_cn_unchecked_valid"] or 0),
            "avg_latency_ms": round(avg_lat) if avg_lat is not None else None,
        }

    def query_proxies(
        self,
        q: str = "",
        protocol: str = "",
        status: str = "",
        anonymity: str = "",
        residential: str = "",
        source: str = "",
        origin: str = "",
        country: str = "",
        max_latency: int = 0,
        sent_cn: str = "",
        limit: int = 200,
        offset: int = 0,
        sort: str = "latency_asc",
    ) -> tuple[list[dict[str, Any]], int]:
        where_sql, params = self._build_proxy_where(
            q=q,
            protocol=protocol,
            status=status,
            anonymity=anonymity,
            residential=residential,
            source=source,
            origin=origin,
            country=country,
            max_latency=max_latency,
            sent_cn=sent_cn,
        )
        order_map = {
            "default": "CASE status WHEN 'valid' THEN 0 WHEN 'pending' THEN 1 WHEN 'expired' THEN 2 ELSE 3 END, COALESCE(latency_ms, 999999) ASC, id DESC",
            "latency_asc": "CASE status WHEN 'valid' THEN 0 WHEN 'pending' THEN 1 WHEN 'expired' THEN 2 ELSE 3 END, COALESCE(latency_ms, 999999) ASC, id DESC",
            "latency_desc": "CASE WHEN latency_ms IS NULL THEN 1 ELSE 0 END, latency_ms DESC, id DESC",
            "addr_asc": "LOWER(COALESCE(NULLIF(node_name,''), host)) ASC, port ASC, id DESC",
            "addr_desc": "LOWER(COALESCE(NULLIF(node_name,''), host)) DESC, port DESC, id DESC",
            "proto_asc": "protocol ASC, COALESCE(latency_ms, 999999) ASC, id DESC",
            "proto_desc": "protocol DESC, COALESCE(latency_ms, 999999) ASC, id DESC",
            "status_asc": "CASE status WHEN 'valid' THEN 0 WHEN 'pending' THEN 1 WHEN 'expired' THEN 2 ELSE 3 END ASC, COALESCE(latency_ms, 999999) ASC, id DESC",
            "status_desc": "CASE status WHEN 'valid' THEN 0 WHEN 'pending' THEN 1 WHEN 'expired' THEN 2 ELSE 3 END DESC, COALESCE(latency_ms, 999999) ASC, id DESC",
            "anon_asc": "CASE anonymity WHEN 'elite' THEN 0 WHEN 'anonymous' THEN 1 WHEN 'transparent' THEN 2 ELSE 3 END ASC, COALESCE(latency_ms, 999999) ASC, id DESC",
            "anon_desc": "CASE anonymity WHEN 'elite' THEN 0 WHEN 'anonymous' THEN 1 WHEN 'transparent' THEN 2 ELSE 3 END DESC, COALESCE(latency_ms, 999999) ASC, id DESC",
            "res_asc": "CASE residential_type WHEN 'residential' THEN 0 WHEN 'isp' THEN 1 WHEN 'mobile' THEN 2 WHEN 'datacenter' THEN 3 ELSE 4 END ASC, COALESCE(latency_ms, 999999) ASC, id DESC",
            "res_desc": "CASE residential_type WHEN 'residential' THEN 0 WHEN 'isp' THEN 1 WHEN 'mobile' THEN 2 WHEN 'datacenter' THEN 3 ELSE 4 END DESC, COALESCE(latency_ms, 999999) ASC, id DESC",
            "exit_asc": "CASE WHEN COALESCE(country_code,'')='' THEN 1 ELSE 0 END, UPPER(COALESCE(country_code,'')) ASC, COALESCE(city,'') ASC, COALESCE(exit_ip,'') ASC, id DESC",
            "exit_desc": "CASE WHEN COALESCE(country_code,'')='' THEN 1 ELSE 0 END, UPPER(COALESCE(country_code,'')) DESC, COALESCE(city,'') DESC, COALESCE(exit_ip,'') DESC, id DESC",
            "sent_cn_asc": f"CASE ({_SENT_CN_EXPR}) WHEN 'clean' THEN 0 WHEN 'partial' THEN 1 WHEN 'both' THEN 2 ELSE 3 END ASC, COALESCE(latency_ms, 999999) ASC, id DESC",
            "sent_cn_desc": f"CASE ({_SENT_CN_EXPR}) WHEN 'clean' THEN 0 WHEN 'partial' THEN 1 WHEN 'both' THEN 2 ELSE 3 END DESC, COALESCE(latency_ms, 999999) ASC, id DESC",
            "source_asc": "source_id ASC, COALESCE(latency_ms, 999999) ASC, id DESC",
            "source_desc": "source_id DESC, COALESCE(latency_ms, 999999) ASC, id DESC",
            "recent": "COALESCE(last_checked_at, last_seen_at) DESC, id DESC",
            "source": "source_id ASC, COALESCE(latency_ms, 999999) ASC",
        }
        order_sql = order_map.get(sort, order_map["latency_asc"])

        with self._lock:
            total = int(
                self._conn.execute(f"SELECT COUNT(*) FROM proxies {where_sql}", params).fetchone()[0]
            )
            rows = self._conn.execute(
                f"SELECT * FROM proxies {where_sql} ORDER BY {order_sql} LIMIT ? OFFSET ?",
                [*params, max(1, min(5000, limit)), max(0, offset)],
            ).fetchall()
        return [_hydrate_proxy_row(r) for r in rows], total

    def get_proxy_detail(self, proxy_id: int) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM proxies WHERE id = ?", (proxy_id,)).fetchone()
            if row is None:
                return None
            hist = self._conn.execute(
                "SELECT checked_at, ok, latency_ms, exit_ip, anonymity, error FROM probe_history WHERE proxy_id = ? ORDER BY id DESC LIMIT 20",
                (proxy_id,),
            ).fetchall()
            cn_hist = self._conn.execute(
                "SELECT ts, exit_ip, old_google, new_google, old_meta, new_meta, old_sent_cn, new_sent_cn, detail FROM sent_cn_history WHERE proxy_id = ? ORDER BY id DESC LIMIT 10",
                (proxy_id,),
            ).fetchall()
        d = _hydrate_proxy_row(row)
        d["history"] = [dict(h) for h in hist]
        d["sent_cn_history"] = [dict(h) for h in cn_hist]
        return d

    def get_distinct_sources_in_db(self) -> list[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT DISTINCT source_id FROM proxies ORDER BY source_id ASC"
            ).fetchall()
        return [str(r["source_id"]) for r in rows]

    # ---------- Encrypted nodes / Mihomo bridge ports ----------
    def get_encrypted_nodes(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM proxies
                WHERE raw_config IS NOT NULL AND raw_config != ''
                ORDER BY id ASC
                """
            ).fetchall()
        return [dict(r) for r in rows]

    def set_bridge_ports(self, port_map: dict[int, int]) -> None:
        with self._lock:
            self._conn.execute("UPDATE proxies SET bridge_port = NULL WHERE raw_config IS NOT NULL")
            for pid, port in port_map.items():
                self._conn.execute(
                    "UPDATE proxies SET bridge_port = ? WHERE id = ?",
                    (int(port), int(pid)),
                )
            self._conn.commit()

    def delete_proxies_by_source(self, source_id: str) -> int:
        with self._lock:
            cur = self._conn.execute("DELETE FROM proxies WHERE source_id = ?", (source_id,))
            self._conn.commit()
            return cur.rowcount or 0

    def count_stale_breakdown(
        self, origin: str = "public", source: str = "", include_expired: bool = True, include_pending: bool = False
    ) -> dict[str, int]:
        allowed = ["failed"]
        if include_expired:
            allowed.append("expired")
        if include_pending:
            allowed.append("pending")
        in_sql = ",".join(f"'{s}'" for s in allowed)
        where = [f"status IN ({in_sql})"]
        params: list[Any] = []
        if origin in ("public", "subscription"):
            where.append("COALESCE(origin, 'public') = ?")
            params.append(origin)
        if source:
            where.append("source_id = ?")
            params.append(source)
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT
                    SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed_cnt,
                    SUM(CASE WHEN status = 'expired' THEN 1 ELSE 0 END) AS expired_cnt,
                    SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) AS pending_cnt,
                    COUNT(*) AS total_cnt
                FROM proxies WHERE {' AND '.join(where)}
                """,
                params,
            ).fetchone()
        f_cnt = int(row["failed_cnt"] or 0)
        e_cnt = int(row["expired_cnt"] or 0) if include_expired else 0
        p_cnt = int(row["pending_cnt"] or 0) if include_pending else 0
        return {"failed": f_cnt, "expired": e_cnt, "pending": p_cnt, "total": f_cnt + e_cnt + p_cnt}

    def count_failed_proxies(
        self, origin: str = "public", source: str = "", include_expired: bool = True, include_pending: bool = False
    ) -> int:
        return self.count_stale_breakdown(
            origin=origin, source=source, include_expired=include_expired, include_pending=include_pending
        )["total"]

    def delete_failed_proxies(
        self, origin: str = "public", source: str = "", include_expired: bool = True, include_pending: bool = False
    ) -> int:
        allowed = ["failed"]
        if include_expired:
            allowed.append("expired")
        if include_pending:
            allowed.append("pending")
        in_sql = ",".join(f"'{s}'" for s in allowed)
        where = [f"status IN ({in_sql})"]
        params: list[Any] = []
        if origin in ("public", "subscription"):
            where.append("COALESCE(origin, 'public') = ?")
            params.append(origin)
        if source:
            where.append("source_id = ?")
            params.append(source)
        with self._lock:
            cur = self._conn.execute(
                f"DELETE FROM proxies WHERE {' AND '.join(where)}", params
            )
            self._conn.commit()
            return cur.rowcount or 0

    def delete_proxies_by_ids(self, ids: list[int]) -> int:
        clean = [int(x) for x in ids if int(x) > 0]
        if not clean:
            return 0
        deleted = 0
        with self._lock:
            for i in range(0, len(clean), 400):
                chunk = clean[i : i + 400]
                placeholders = ",".join("?" for _ in chunk)
                cur = self._conn.execute(f"DELETE FROM proxies WHERE id IN ({placeholders})", chunk)
                deleted += cur.rowcount or 0
            self._conn.commit()
        return deleted

    def delete_subscription_nodes_not_in(self, source_id: str, keep_ids: list[int]) -> int:
        keep = [int(x) for x in keep_ids if int(x) > 0]
        if not keep:
            return 0
        with self._lock:
            rows = self._conn.execute(
                "SELECT id FROM proxies WHERE origin = 'subscription' AND source_id = ?",
                (source_id,),
            ).fetchall()
        keep_set = set(keep)
        to_del = [int(r["id"]) for r in rows if int(r["id"]) not in keep_set]
        return self.delete_proxies_by_ids(to_del)

    # ---------- Subscriptions ----------
    def _hydrate_subscription(self, d: dict[str, Any]) -> dict[str, Any]:
        from .subscriptions import normalize_filter_rules

        try:
            meta = json.loads(d.get("meta_json") or "{}")
            if not isinstance(meta, dict):
                meta = {}
        except Exception:
            meta = {}
        try:
            rules_raw = json.loads(d.get("filter_rules") or "{}")
            if not isinstance(rules_raw, dict):
                rules_raw = {}
        except Exception:
            rules_raw = {}
        rules = normalize_filter_rules(rules_raw)
        d["meta"] = meta
        d["filter_rules"] = rules

        up = d.get("upload_bytes")
        down = d.get("download_bytes")
        total = d.get("total_bytes")
        used = (int(up or 0) + int(down or 0)) if (up is not None or down is not None) else None
        d["used_bytes"] = used
        if total is not None and int(total) > 0:
            t_val = int(total)
            u_val = int(used or 0)
            d["remaining_bytes"] = max(0, t_val - u_val)
            d["usage_pct"] = round(min(100.0, (u_val / t_val) * 100.0), 1)
        else:
            d["remaining_bytes"] = None
            d["usage_pct"] = None

        exp_ts = d.get("expire_ts")
        if exp_ts:
            try:
                exp_dt = datetime.fromtimestamp(int(exp_ts), tz=LOCAL_TZ)
                now_dt = datetime.now(LOCAL_TZ)
                d["expire_date"] = exp_dt.strftime("%Y-%m-%d")
                d["days_left"] = (exp_dt.date() - now_dt.date()).days
            except Exception:
                d["expire_date"] = meta.get("expire_date")
                d["days_left"] = None
        else:
            d["expire_date"] = meta.get("expire_date")
            d["days_left"] = None

        active_rules = 0
        if not rules["skip_info_nodes"]:
            active_rules += 1
        if rules["include_keywords"]:
            active_rules += 1
        if rules["exclude_keywords"]:
            active_rules += 1
        if rules["exclude_regex"]:
            active_rules += 1
        if rules["protocols"]:
            active_rules += 1
        active_rules += len(rules["excluded_node_names"])
        d["active_filter_count"] = active_rules
        return d

    def list_subscriptions(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM subscriptions ORDER BY id ASC"
            ).fetchall()
            counts = {
                r["source_id"]: {"total": int(r["total"]), "valid": int(r["valid"] or 0)}
                for r in self._conn.execute(
                    "SELECT source_id, COUNT(*) total, SUM(CASE WHEN status='valid' THEN 1 ELSE 0 END) valid FROM proxies WHERE origin='subscription' GROUP BY source_id"
                ).fetchall()
            }
        out = []
        for r in rows:
            d = self._hydrate_subscription(dict(r))
            sid = f"sub:{d['name']}"
            cnt = counts.get(sid, {"total": 0, "valid": 0})
            d["source_id"] = sid
            d["db_total"] = cnt["total"]
            d["db_valid"] = cnt["valid"]
            out.append(d)
        return out

    def upsert_subscription(self, name: str, url: str, enabled: bool = True) -> dict[str, Any]:
        ts = now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO subscriptions (name, url, enabled, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    url = CASE WHEN excluded.url != '' THEN excluded.url ELSE subscriptions.url END,
                    enabled = excluded.enabled
                """,
                (name.strip(), url.strip(), 1 if enabled else 0, ts),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM subscriptions WHERE name = ?", (name.strip(),)).fetchone()
        return self._hydrate_subscription(dict(row))

    def get_subscription(self, sub_id: int) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM subscriptions WHERE id = ?", (sub_id,)).fetchone()
            if not row:
                return None
            d = self._hydrate_subscription(dict(row))
            sid = f"sub:{d['name']}"
            cnt = self._conn.execute(
                "SELECT COUNT(*) total, SUM(CASE WHEN status='valid' THEN 1 ELSE 0 END) valid FROM proxies WHERE origin='subscription' AND source_id=?",
                (sid,),
            ).fetchone()
        d["source_id"] = sid
        d["db_total"] = int(cnt["total"] or 0) if cnt else 0
        d["db_valid"] = int(cnt["valid"] or 0) if cnt else 0
        return d

    def update_subscription_meta(self, sub_id: int, meta: dict[str, Any]) -> None:
        existing = self.get_subscription(sub_id)
        if not existing:
            return
        merged_meta = dict(existing.get("meta") or {})
        for k, v in meta.items():
            if k in ("upload_bytes", "download_bytes", "total_bytes", "expire_ts"):
                continue
            if v is not None and v != "":
                merged_meta[k] = v
        up = meta["upload_bytes"] if meta.get("upload_bytes") is not None else existing.get("upload_bytes")
        down = meta["download_bytes"] if meta.get("download_bytes") is not None else existing.get("download_bytes")
        total = meta["total_bytes"] if meta.get("total_bytes") is not None else existing.get("total_bytes")
        exp = meta["expire_ts"] if meta.get("expire_ts") is not None else existing.get("expire_ts")
        with self._lock:
            self._conn.execute(
                """
                UPDATE subscriptions SET
                    upload_bytes = ?, download_bytes = ?, total_bytes = ?, expire_ts = ?, meta_json = ?
                WHERE id = ?
                """,
                (up, down, total, exp, json.dumps(merged_meta, ensure_ascii=False), sub_id),
            )
            self._conn.commit()

    def update_subscription_filter_rules(self, sub_id: int, rules: dict[str, Any]) -> Optional[dict[str, Any]]:
        from .subscriptions import normalize_filter_rules

        norm = normalize_filter_rules(rules)
        with self._lock:
            cur = self._conn.execute(
                "UPDATE subscriptions SET filter_rules = ? WHERE id = ?",
                (json.dumps(norm, ensure_ascii=False), sub_id),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return None
        return self.get_subscription(sub_id)

    def record_subscription_result(self, sub_id: int, ok: bool, count: int, error: str | None = None) -> None:
        with self._lock:
            self._conn.execute(
                """
                UPDATE subscriptions SET
                    last_updated_at = ?, last_ok = ?, last_count = ?, last_error = ?
                WHERE id = ?
                """,
                (now_iso(), 1 if ok else 0, int(count), error, sub_id),
            )
            self._conn.commit()

    def delete_subscription(self, sub_id: int) -> tuple[bool, Optional[str]]:
        sub = self.get_subscription(sub_id)
        if not sub:
            return False, None
        sid = f"sub:{sub['name']}"
        with self._lock:
            self._conn.execute("DELETE FROM proxies WHERE source_id = ?", (sid,))
            self._conn.execute("DELETE FROM subscriptions WHERE id = ?", (sub_id,))
            self._conn.commit()
        return True, sid

    # ---------- Gateways ----------
    def list_gateways(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM gateways ORDER BY listen_port ASC").fetchall()
        return [dict(r) for r in rows]

    def get_gateway(self, gid: int) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM gateways WHERE id = ?", (gid,)).fetchone()
        return dict(row) if row else None

    def create_gateway(self, data: dict[str, Any]) -> dict[str, Any]:
        ts = now_iso()
        exc_sc = str(data.get("exclude_sent_cn") or "").strip().lower()
        if exc_sc not in ("", "any", "google", "meta", "strict_clean"):
            exc_sc = ""
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO gateways (
                    name, listen_host, listen_port, enabled, mode, origin_filter,
                    protocol_filter, anonymity_filter, residential_filter, country_filter,
                    source_filter, max_latency_ms, max_retries, pinned_proxy_id,
                    pinned_fallback, rotate_interval_minutes, exclude_sent_cn, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(data.get("name") or f"端口 {data['listen_port']}").strip(),
                    str(data.get("listen_host") or "127.0.0.1").strip(),
                    int(data["listen_port"]),
                    1 if data.get("enabled", True) else 0,
                    str(data.get("mode") or "rotate").strip().lower(),
                    str(data.get("origin_filter") or "all").strip().lower(),
                    str(data.get("protocol_filter") or "").strip().lower(),
                    str(data.get("anonymity_filter") or "").strip().lower(),
                    str(data.get("residential_filter") or "").strip().lower(),
                    str(data.get("country_filter") or "").strip().upper(),
                    str(data.get("source_filter") or "").strip(),
                    max(0, int(data.get("max_latency_ms") or 0)),
                    max(1, min(8, int(data.get("max_retries") or 3))),
                    int(data["pinned_proxy_id"]) if data.get("pinned_proxy_id") else None,
                    1 if data.get("pinned_fallback") else 0,
                    max(0, int(data.get("rotate_interval_minutes") or 0)),
                    exc_sc,
                    ts,
                ),
            )
            self._conn.commit()
            gid = int(cur.lastrowid)
        return self.get_gateway(gid) or {}

    def update_gateway(self, gid: int, data: dict[str, Any]) -> Optional[dict[str, Any]]:
        exc_sc = str(data.get("exclude_sent_cn") or "").strip().lower()
        if exc_sc not in ("", "any", "google", "meta", "strict_clean"):
            exc_sc = ""
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE gateways SET
                    name = ?, listen_host = ?, listen_port = ?, mode = ?,
                    origin_filter = ?, protocol_filter = ?, anonymity_filter = ?,
                    residential_filter = ?, country_filter = ?, source_filter = ?,
                    max_latency_ms = ?, max_retries = ?, pinned_proxy_id = ?,
                    pinned_fallback = ?, rotate_interval_minutes = ?, exclude_sent_cn = ?
                WHERE id = ?
                """,
                (
                    str(data.get("name") or f"端口 {data['listen_port']}").strip(),
                    str(data.get("listen_host") or "127.0.0.1").strip(),
                    int(data["listen_port"]),
                    str(data.get("mode") or "rotate").strip().lower(),
                    str(data.get("origin_filter") or "all").strip().lower(),
                    str(data.get("protocol_filter") or "").strip().lower(),
                    str(data.get("anonymity_filter") or "").strip().lower(),
                    str(data.get("residential_filter") or "").strip().lower(),
                    str(data.get("country_filter") or "").strip().upper(),
                    str(data.get("source_filter") or "").strip(),
                    max(0, int(data.get("max_latency_ms") or 0)),
                    max(1, min(8, int(data.get("max_retries") or 3))),
                    int(data["pinned_proxy_id"]) if data.get("pinned_proxy_id") else None,
                    1 if data.get("pinned_fallback") else 0,
                    max(0, int(data.get("rotate_interval_minutes") or 0)),
                    exc_sc,
                    gid,
                ),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return None
        return self.get_gateway(gid)

    def set_gateway_enabled(self, gid: int, enabled: bool) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE gateways SET enabled = ? WHERE id = ?",
                (1 if enabled else 0, gid),
            )
            self._conn.commit()

    def delete_gateway(self, gid: int) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM gateways WHERE id = ?", (gid,))
            self._conn.commit()
            return (cur.rowcount or 0) > 0

    def query_gateway_candidates(self, cfg: dict[str, Any]) -> list[dict[str, Any]]:
        exc_sc = str(cfg.get("exclude_sent_cn") or "").strip().lower()
        sent_cn_sql = ""
        if exc_sc == "any":
            sent_cn_sql = "UPPER(COALESCE(google_region,'')) != 'CN' AND UPPER(COALESCE(meta_region,'')) != 'CN'"
        elif exc_sc == "google":
            sent_cn_sql = "UPPER(COALESCE(google_region,'')) != 'CN'"
        elif exc_sc == "meta":
            sent_cn_sql = "UPPER(COALESCE(meta_region,'')) != 'CN'"
        elif exc_sc == "strict_clean":
            sent_cn_sql = f"({_SENT_CN_EXPR}) = 'clean'"

        where = ["status = 'valid'"]
        if sent_cn_sql:
            where.append(sent_cn_sql)
        params: list[Any] = []
        if str(cfg.get("mode") or "").lower() == "pinned" and cfg.get("pinned_proxy_id"):
            pin_id = int(cfg["pinned_proxy_id"])
            with self._lock:
                primary_row = self._conn.execute(
                    "SELECT * FROM proxies WHERE id = ?", (pin_id,)
                ).fetchone()
                if not primary_row:
                    return []
                primary = _hydrate_proxy_row(primary_row)
                if not cfg.get("pinned_fallback"):
                    return [primary]
                src_id = str(primary.get("source_id") or "")
                cc = str(primary.get("country_code") or "").strip().upper()
                orig = str(primary.get("origin") or "public")
                backup_extra = f" AND {sent_cn_sql}" if sent_cn_sql else ""
                backup_rows = self._conn.execute(
                    f"""
                    SELECT * FROM proxies
                    WHERE id != ? AND status = 'valid'{backup_extra}
                    ORDER BY
                        CASE
                            WHEN source_id = ? AND UPPER(COALESCE(country_code, '')) = ? AND ? != '' THEN 0
                            WHEN source_id = ? THEN 1
                            WHEN COALESCE(origin, 'public') = ? AND UPPER(COALESCE(country_code, '')) = ? AND ? != '' THEN 2
                            ELSE 3
                        END ASC,
                        COALESCE(latency_ms, 999999) ASC,
                        id DESC
                    LIMIT 30
                    """,
                    (pin_id, src_id, cc, cc, src_id, orig, cc, cc),
                ).fetchall()
            return [primary, *[_hydrate_proxy_row(r) for r in backup_rows]]

        origin = str(cfg.get("origin_filter") or "all").lower()
        if origin in ("public", "subscription"):
            where.append("COALESCE(origin, 'public') = ?")
            params.append(origin)
        proto_f = str(cfg.get("protocol_filter") or "").strip().lower()
        if proto_f:
            plist = [x.strip() for x in proto_f.split(",") if x.strip()]
            if plist:
                where.append(f"protocol IN ({','.join('?' for _ in plist)})")
                params.extend(plist)
        anon_f = str(cfg.get("anonymity_filter") or "").strip().lower()
        if anon_f:
            where.append("anonymity = ?")
            params.append(anon_f)
        res_f = str(cfg.get("residential_filter") or "").strip().lower()
        if res_f:
            if res_f == "residential_any":
                where.append("residential_type IN ('residential','isp','mobile')")
            else:
                where.append("residential_type = ?")
                params.append(res_f)
        country_f = str(cfg.get("country_filter") or "").strip().upper()
        if country_f:
            clist = [x.strip() for x in country_f.split(",") if x.strip()]
            if clist:
                where.append(f"UPPER(COALESCE(country_code,'')) IN ({','.join('?' for _ in clist)})")
                params.extend(clist)
        src_f = str(cfg.get("source_filter") or "").strip()
        if src_f:
            slist = [x.strip() for x in src_f.split(",") if x.strip()]
            if slist:
                where.append(f"source_id IN ({','.join('?' for _ in slist)})")
                params.extend(slist)
        max_lat = int(cfg.get("max_latency_ms") or 0)
        if max_lat > 0:
            where.append("latency_ms IS NOT NULL AND latency_ms <= ?")
            params.append(max_lat)

        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM proxies WHERE {' AND '.join(where)} ORDER BY COALESCE(latency_ms, 999999) ASC, id DESC LIMIT 200",
                params,
            ).fetchall()
        return [dict(r) for r in rows]

    def get_gateway_filter_meta(self) -> dict[str, Any]:
        with self._lock:
            countries = self._conn.execute(
                """
                SELECT UPPER(country_code) cc,
                       MAX(COALESCE(country_name, '')) cn,
                       SUM(CASE WHEN status='valid' THEN 1 ELSE 0 END) valid_all,
                       SUM(CASE WHEN status='valid' AND COALESCE(origin,'public')='public' THEN 1 ELSE 0 END) valid_public,
                       SUM(CASE WHEN status='valid' AND origin='subscription' THEN 1 ELSE 0 END) valid_sub,
                       COUNT(*) total
                FROM proxies
                WHERE country_code IS NOT NULL AND country_code != ''
                GROUP BY UPPER(country_code)
                ORDER BY valid_public DESC, valid_all DESC, total DESC
                LIMIT 80
                """
            ).fetchall()
            protocols = self._conn.execute(
                """
                SELECT protocol,
                       SUM(CASE WHEN status='valid' THEN 1 ELSE 0 END) valid_all,
                       SUM(CASE WHEN status='valid' AND COALESCE(origin,'public')='public' THEN 1 ELSE 0 END) valid_public,
                       SUM(CASE WHEN status='valid' AND origin='subscription' THEN 1 ELSE 0 END) valid_sub
                FROM proxies
                GROUP BY protocol
                ORDER BY valid_all DESC, protocol ASC
                """
            ).fetchall()
            sources = self._conn.execute(
                """
                SELECT source_id,
                       COALESCE(origin,'public') origin,
                       SUM(CASE WHEN status='valid' THEN 1 ELSE 0 END) valid,
                       COUNT(*) total
                FROM proxies
                GROUP BY source_id
                ORDER BY valid DESC, source_id ASC
                """
            ).fetchall()
            pinned_sub = self._conn.execute(
                """
                SELECT id, source_id, COALESCE(origin,'public') origin, protocol, host, port,
                       node_name, status, latency_ms, country_code, residential_type,
                       google_region, meta_region
                FROM proxies
                WHERE origin = 'subscription'
                   OR id IN (SELECT pinned_proxy_id FROM gateways WHERE pinned_proxy_id IS NOT NULL)
                ORDER BY CASE status WHEN 'valid' THEN 0 WHEN 'pending' THEN 1 WHEN 'expired' THEN 2 ELSE 3 END,
                         COALESCE(latency_ms, 999999) ASC, id DESC
                LIMIT 500
                """
            ).fetchall()
            pinned_pub = self._conn.execute(
                """
                SELECT id, source_id, COALESCE(origin,'public') origin, protocol, host, port,
                       node_name, status, latency_ms, country_code, residential_type,
                       google_region, meta_region
                FROM proxies
                WHERE COALESCE(origin,'public') = 'public' AND status = 'valid'
                ORDER BY COALESCE(latency_ms, 999999) ASC, id DESC
                LIMIT 120
                """
            ).fetchall()
        seen_pid: set[int] = set()
        pinned_nodes: list[dict[str, Any]] = []
        for r in list(pinned_sub) + list(pinned_pub):
            pid = int(r["id"])
            if pid in seen_pid:
                continue
            seen_pid.add(pid)
            pinned_nodes.append(_hydrate_proxy_row(r))
        return {
            "countries": [dict(r) for r in countries],
            "protocols": [dict(r) for r in protocols],
            "sources": [dict(r) for r in sources],
            "pinned_nodes": pinned_nodes,
        }
