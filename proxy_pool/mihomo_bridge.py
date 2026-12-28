from __future__ import annotations

import gzip
import io
import json
import os
import platform
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Optional

try:
    import yaml  # type: ignore
except Exception:
    yaml = None

DEFAULT_MIHOMO_VERSION = "v1.19.35"
_CANDIDATE_MIHOMO_PATHS: list[str] = []


def _resolve_mihomo_asset(version: str) -> tuple[Optional[str], Optional[str]]:
    arch = platform.machine().lower()
    if sys.platform == "win32" and arch in ("amd64", "x86_64"):
        return f"mihomo-windows-amd64-compatible-{version}.zip", "mihomo.exe"
    if sys.platform.startswith("linux") and arch in ("x86_64", "amd64"):
        return f"mihomo-linux-amd64-compatible-{version}.gz", "mihomo"
    if sys.platform.startswith("linux") and arch in ("aarch64", "arm64"):
        return f"mihomo-linux-arm64-{version}.gz", "mihomo"
    return None, None


def ensure_mihomo_binary(
    base_dir: Optional[Path] = None,
    version: Optional[str] = None,
    timeout: float = 30.0,
) -> tuple[Optional[Path], Optional[str]]:
    if os.environ.get("RPP_AUTO_DOWNLOAD_MIHOMO", "1").strip().lower() in ("0", "false", "no", "off"):
        return None, "已禁用自动下载 (RPP_AUTO_DOWNLOAD_MIHOMO=0)"
    ver = (version or os.environ.get("RPP_MIHOMO_VERSION") or DEFAULT_MIHOMO_VERSION).strip()
    asset, bin_name = _resolve_mihomo_asset(ver)
    if not asset or not bin_name:
        return None, f"暂不支持自动下载当前平台 {sys.platform}/{platform.machine()} 的 mihomo"
    target_dir = (base_dir or Path(".")).resolve() / "data" / "bin"
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / bin_name
    try:
        if target.is_file() and target.stat().st_size > 100000:
            if sys.platform != "win32":
                os.chmod(target, 0o755)
            return target.resolve(), None
    except Exception:
        pass
    url = f"https://github.com/MetaCubeX/mihomo/releases/download/{ver}/{asset}"
    tmp = target.with_suffix(target.suffix + ".tmp")
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "ProxyPoolHub/0.1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
        if asset.endswith(".gz"):
            payload = gzip.decompress(raw)
        elif asset.endswith(".zip"):
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                exes = [info for info in zf.infolist() if info.filename.lower().endswith(".exe")]
                if not exes:
                    return None, "压缩包中未找到 mihomo.exe"
                best = max(exes, key=lambda info: info.file_size)
                payload = zf.read(best)
        else:
            return None, f"不支持的压缩格式: {asset}"
        tmp.write_bytes(payload)
        if sys.platform != "win32":
            os.chmod(tmp, 0o755)
        os.replace(tmp, target)
        return target.resolve(), None
    except Exception as exc:
        try:
            if tmp.exists():
                tmp.unlink()
        except Exception:
            pass
        return None, f"自动下载 mihomo 失败: {exc}"


def find_mihomo_binary(configured_path: str = "", base_dir: Optional[Path] = None) -> Optional[Path]:
    checks: list[Path] = []
    if configured_path:
        p = Path(configured_path)
        checks.append(p if p.is_absolute() else ((base_dir or Path(".")) / p))
    if base_dir:
        checks.append(base_dir / "data" / "bin" / "mihomo.exe")
        checks.append(base_dir / "data" / "bin" / "mihomo")
        checks.append(base_dir / "bin" / "mihomo.exe")
        checks.append(base_dir / "bin" / "mihomo")
        checks.append(base_dir / "mihomo.exe")
        checks.append(base_dir / "mihomo")
    checks.append(Path("/usr/local/bin/mihomo"))
    checks.append(Path("/usr/bin/mihomo"))
    w = shutil.which("mihomo") or shutil.which("mihomo.exe")
    if w:
        checks.append(Path(w))
    for cp in _CANDIDATE_MIHOMO_PATHS:
        checks.append(Path(cp))
    for p in checks:
        try:
            if p.is_file():
                return p.resolve()
        except Exception:
            continue
    return None


def _is_port_free(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind((host, port))
            return True
        except OSError:
            return False


def _pick_free_port(preferred: int, used: set[int]) -> int:
    for p in range(preferred, preferred + 500):
        if p in used:
            continue
        if _is_port_free(p):
            return p
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class MihomoBridge:
    """Manages an isolated mihomo.exe sidecar exposing each encrypted subscription node on a local mixed port."""

    def __init__(self, work_dir: Path, binary_path: str = "", base_dir: Optional[Path] = None):
        self.work_dir = Path(work_dir).resolve()
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.config_file = self.work_dir / "config.yaml"
        self.configured_path = binary_path
        self.base_dir = base_dir
        self._lock = threading.RLock()
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._ctrl_port: Optional[int] = None
        self._secret = secrets.token_hex(12)
        self._port_map: dict[int, int] = {}  # proxy_id -> local 127.0.0.1 port
        self._node_count = 0
        self._last_error: Optional[str] = None
        self._started_at: Optional[float] = None
        self._auto_download_attempted = False

    @property
    def binary(self) -> Optional[Path]:
        return find_mihomo_binary(self.configured_path, self.base_dir)

    def status(self) -> dict[str, Any]:
        with self._lock:
            alive = self._proc is not None and self._proc.poll() is None
            b = self.binary
            return {
                "available": b is not None,
                "binary_path": str(b) if b else None,
                "running": alive,
                "pid": self._proc.pid if (alive and self._proc) else None,
                "node_count": self._node_count,
                "controller_port": self._ctrl_port,
                "last_error": self._last_error,
                "uptime_seconds": int(time.time() - self._started_at) if (alive and self._started_at) else 0,
            }

    def get_port(self, proxy_id: int) -> Optional[int]:
        with self._lock:
            return self._port_map.get(int(proxy_id))

    def sync_nodes(self, nodes: list[dict[str, Any]]) -> dict[int, int]:
        """Generate config.yaml with one mixed listener per encrypted node and start/reload mihomo.

        Returns mapping {proxy_id: local_bridge_port}.
        """
        with self._lock:
            if not nodes:
                self._port_map = {}
                self._node_count = 0
                self.stop()
                return {}

            b = self.binary
            if b is None and not self._auto_download_attempted:
                self._auto_download_attempted = True
                dl_path, dl_err = ensure_mihomo_binary(self.base_dir)
                if dl_path is not None:
                    b = dl_path
                elif dl_err:
                    self._last_error = f"{dl_err}；请手动将 mihomo 放入 data/bin/"
                    return {}
            if b is None:
                self._last_error = "未找到 mihomo，无法桥接加密订阅节点（可手动放入 data/bin/）"
                return {}
            if yaml is None:
                self._last_error = "缺少 PyYAML，无法生成 mihomo 配置"
                return {}

            # Assign stable ports for existing nodes
            used_ports: set[int] = set()
            if self._ctrl_port:
                used_ports.add(self._ctrl_port)
            new_port_map: dict[int, int] = {}
            proxies_list: list[dict[str, Any]] = []
            listeners_list: list[dict[str, Any]] = []
            used_names: set[str] = set()

            for row in nodes:
                pid = int(row["id"])
                raw_cfg = row.get("raw_config")
                if not raw_cfg:
                    continue
                try:
                    pcfg = json.loads(raw_cfg)
                except Exception:
                    continue
                if not isinstance(pcfg, dict):
                    continue

                # Ensure unique proxy name inside mihomo config
                base_name = str(pcfg.get("name") or f"node-{pid}")
                name = base_name
                if name in used_names:
                    name = f"{base_name}-{pid}"
                used_names.add(name)
                pcfg["name"] = name
                # Many panels omit skip-cert-verify on fake-SNI trojan/hy2/vless nodes; match Nikki/Clash default
                if (
                    str(pcfg.get("type") or "").lower() in ("trojan", "hysteria2", "vless", "tuic", "anytls")
                    and "skip-cert-verify" not in pcfg
                    and not pcfg.get("reality-opts")
                ):
                    pcfg["skip-cert-verify"] = True

                prev_port = int(row.get("bridge_port") or self._port_map.get(pid) or 0)
                if prev_port >= 1024 and prev_port not in used_ports and (prev_port in self._port_map.values() or _is_port_free(prev_port)):
                    port = prev_port
                else:
                    port = _pick_free_port(29000, used_ports)
                used_ports.add(port)
                new_port_map[pid] = port
                proxies_list.append(pcfg)
                listeners_list.append({
                    "name": f"in-{pid}",
                    "type": "mixed",
                    "port": port,
                    "listen": "127.0.0.1",
                    "proxy": name,
                })

            if not proxies_list:
                self._port_map = {}
                self._node_count = 0
                self.stop()
                return {}

            if self._ctrl_port is None or (self._proc is None and not _is_port_free(self._ctrl_port)):
                self._ctrl_port = _pick_free_port(28990, used_ports)

            cfg_obj: dict[str, Any] = {
                "allow-lan": False,
                "bind-address": "127.0.0.1",
                "mode": "global",
                "log-level": "warning",
                "ipv6": True,
                "dns": {
                    "enable": True,
                    "ipv6": True,
                    "default-nameserver": ["223.5.5.5", "119.29.29.29"],
                    "nameserver": ["223.5.5.5", "119.29.29.29"],
                },
                "external-controller": f"127.0.0.1:{self._ctrl_port}",
                "secret": self._secret,
                "proxies": proxies_list,
                "proxy-groups": [
                    {
                        "name": "SUB_POOL",
                        "type": "select",
                        "proxies": [p["name"] for p in proxies_list],
                    }
                ],
                "listeners": listeners_list,
                "rules": ["MATCH,SUB_POOL"],
            }
            self.config_file.write_text(
                yaml.safe_dump(cfg_obj, allow_unicode=True, sort_keys=False),
                encoding="utf-8",
            )
            self._port_map = new_port_map
            self._node_count = len(proxies_list)

            # Hot reload if already running, otherwise start fresh
            if self._proc is not None and self._proc.poll() is None:
                if self._try_hot_reload():
                    self._last_error = None
                    return dict(new_port_map)
                self.stop()

            self._start_process(b)
            return dict(new_port_map)

    def _try_hot_reload(self) -> bool:
        if not self._ctrl_port:
            return False
        url = f"http://127.0.0.1:{self._ctrl_port}/configs?force=true"
        payload = json.dumps({"path": str(self.config_file)}).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=payload,
            method="PUT",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self._secret}",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=5.0) as r:
                return 200 <= r.status < 300
        except Exception:
            return False

    def _start_process(self, binary: Path) -> None:
        creationflags = 0
        if sys.platform == "win32":
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        log_path = self.work_dir / "mihomo.log"
        log_f = open(log_path, "ab")
        try:
            self._proc = subprocess.Popen(
                [str(binary), "-d", str(self.work_dir), "-f", str(self.config_file)],
                cwd=str(self.work_dir),
                stdout=log_f,
                stderr=subprocess.STDOUT,
                creationflags=creationflags,
            )
            self._started_at = time.time()
            # Wait briefly for controller/listeners to come up
            deadline = time.time() + 4.0
            while time.time() < deadline:
                if self._proc.poll() is not None:
                    tail = ""
                    try:
                        if log_path.exists():
                            tail = log_path.read_text("utf-8", "replace").strip()[-240:]
                    except Exception:
                        pass
                    self._last_error = f"mihomo 退出（code={self._proc.returncode}）：{tail or '请查看 data/mihomo/mihomo.log'}"
                    return
                if self._ctrl_port and not _is_port_free(self._ctrl_port):
                    self._last_error = None
                    return
                time.sleep(0.15)
            self._last_error = None
        except Exception as exc:
            self._last_error = f"启动 mihomo 失败: {exc}"
        finally:
            try:
                log_f.close()
            except Exception:
                pass

    def stop(self) -> None:
        with self._lock:
            if self._proc is not None:
                try:
                    self._proc.terminate()
                    self._proc.wait(timeout=3.0)
                except Exception:
                    try:
                        self._proc.kill()
                    except Exception:
                        pass
                self._proc = None
            self._started_at = None
