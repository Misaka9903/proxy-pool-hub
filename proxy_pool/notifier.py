from __future__ import annotations

import json
import ssl
import threading
import time
import urllib.request
from typing import Any, Optional
from urllib.parse import urlparse


def mask_webhook_url(url: str) -> str:
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlparse(raw)
        if parsed.scheme and parsed.netloc:
            return f"{parsed.scheme}://{parsed.netloc}/***"
    except Exception:
        pass
    return "***"


def _build_webhook_payload(webhook_url: str, title: str, body: str) -> dict[str, Any]:
    host = (urlparse(webhook_url).hostname or "").lower()
    text = f"[{title}]\n{body}" if body else f"[{title}]"
    if "feishu.cn" in host or "larksuite.com" in host:
        return {
            "msg_type": "text",
            "content": {"text": text},
        }
    if "dingtalk.com" in host:
        return {
            "msgtype": "text",
            "text": {"content": text},
        }
    if "qyapi.weixin.qq.com" in host:
        return {
            "msgtype": "text",
            "text": {"content": text},
        }
    if "discord.com" in host or "discordapp.com" in host:
        return {"content": f"**{title}**\n{body}" if body else f"**{title}**"}
    return {"title": title, "text": text, "content": text, "body": body}


def _http_post_json(
    url: str,
    payload: dict[str, Any],
    proxy_url: Optional[str] = None,
    timeout: float = 10.0,
) -> tuple[bool, str]:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": "ProxyPoolHub/0.2.0",
        },
        method="POST",
    )
    ctx = ssl.create_default_context()
    if proxy_url:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}),
            urllib.request.HTTPSHandler(context=ctx),
        )
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            resp.read(1024)
            return 200 <= int(status) < 300, f"HTTP {status}"
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        status = getattr(resp, "status", 200)
        resp.read(1024)
        return 200 <= int(status) < 300, f"HTTP {status}"


def send_notification(
    cfg: dict[str, Any],
    title: str,
    body: str,
    proxy_url: Optional[str] = None,
    timeout: float = 10.0,
) -> tuple[bool, str]:
    webhook_url = str(cfg.get("webhook_url") or "").strip()
    tg_token = str(cfg.get("tg_bot_token") or "").strip()
    tg_chat = str(cfg.get("tg_chat_id") or "").strip()

    if not webhook_url and not (tg_token and tg_chat):
        return False, "未配置任何通知渠道（请填写 Webhook URL 或 Telegram Bot Token + Chat ID）"

    results: list[tuple[bool, str]] = []

    if webhook_url:
        try:
            payload = _build_webhook_payload(webhook_url, title, body)
            ok, detail = _http_post_json(webhook_url, payload, proxy_url=None, timeout=timeout)
            results.append((ok, f"Webhook {detail}"))
        except Exception as exc:
            if proxy_url:
                try:
                    payload = _build_webhook_payload(webhook_url, title, body)
                    ok, detail = _http_post_json(webhook_url, payload, proxy_url=proxy_url, timeout=timeout)
                    results.append((ok, f"Webhook(经前置) {detail}"))
                except Exception as exc2:
                    results.append((False, f"Webhook 失败: {str(exc2)[:100]}"))
            else:
                results.append((False, f"Webhook 失败: {str(exc)[:100]}"))

    if tg_token and tg_chat:
        tg_url = f"https://api.telegram.org/bot{tg_token}/sendMessage"
        tg_payload = {
            "chat_id": tg_chat,
            "text": f"[{title}]\n{body}" if body else f"[{title}]",
            "disable_web_page_preview": True,
        }
        try:
            if proxy_url:
                ok, detail = _http_post_json(tg_url, tg_payload, proxy_url=proxy_url, timeout=timeout)
                results.append((ok, f"Telegram {detail}"))
            else:
                ok, detail = _http_post_json(tg_url, tg_payload, proxy_url=None, timeout=timeout)
                results.append((ok, f"Telegram {detail}"))
        except Exception as exc:
            if proxy_url:
                try:
                    ok, detail = _http_post_json(tg_url, tg_payload, proxy_url=None, timeout=timeout)
                    results.append((ok, f"Telegram(直连) {detail}"))
                except Exception as exc2:
                    results.append((False, f"Telegram 失败: {str(exc2)[:100]}"))
            else:
                results.append((False, f"Telegram 失败: {str(exc)[:100]}"))

    any_ok = any(ok for ok, _ in results)
    summary = "；".join(msg for _, msg in results)
    return any_ok, summary


class AlertDispatcher:
    """Thread-safe alert dispatcher with per-key cooldown anti-spam."""

    def __init__(self, log_fn=None):
        self._lock = threading.Lock()
        self._last_sent: dict[str, float] = {}
        self._log = log_fn

    def dispatch(
        self,
        cfg: dict[str, Any],
        key: str,
        title: str,
        body: str,
        proxy_url: Optional[str] = None,
        force: bool = False,
    ) -> tuple[bool, str]:
        if not force and not cfg.get("enabled"):
            return False, "告警未启用"
        cooldown_sec = max(60, int(cfg.get("cooldown_minutes") or 15) * 60)
        now = time.time()
        if not force:
            with self._lock:
                last = self._last_sent.get(key, 0.0)
                if now - last < cooldown_sec:
                    return False, "冷却中"
                self._last_sent[key] = now
            t = threading.Thread(
                target=self._send_async,
                args=(dict(cfg), title, body, proxy_url),
                daemon=True,
            )
            t.start()
            return True, "已异步发送"
        return send_notification(cfg, title, body, proxy_url=proxy_url)

    def _send_async(
        self,
        cfg: dict[str, Any],
        title: str,
        body: str,
        proxy_url: Optional[str],
    ) -> None:
        ok, msg = send_notification(cfg, title, body, proxy_url=proxy_url)
        if self._log:
            self._log("INFO" if ok else "WARN", f"告警推送{'成功' if ok else '失败'}：{title} ({msg})")
