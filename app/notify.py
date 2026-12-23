"""Outgoing notifications about journal events (Telegram and webhook)."""

import json
import queue
import threading
import urllib.error
import urllib.request

from . import journal, models
from .database import SessionLocal

KEYS = ("notify_telegram_token", "notify_telegram_chat", "notify_webhook", "notify_language")
EVENTS = {
    "server_down", "server_up", "haproxy_down", "haproxy_up",
    "certificate_expiring", "rolled_back",
}
TEXT = {
    "en": {
        "server_down": "🔴 {subject} is down. {check}",
        "server_up": "🟢 {subject} is back.",
        "haproxy_down": "🔴 HAProxy does not respond.",
        "haproxy_up": "🟢 HAProxy responds again.",
        "certificate_expiring": "🟡 The certificate for {subject} expires in {days} days.",
        "rolled_back": "🟡 The new HAProxy configuration was rolled back: {reason}.",
        "test": "HAProxy Manager can reach this chat.",
    },
    "ru": {
        "server_down": "🔴 {subject} не отвечает. {check}",
        "server_up": "🟢 {subject} снова работает.",
        "haproxy_down": "🔴 HAProxy не отвечает.",
        "haproxy_up": "🟢 HAProxy снова отвечает.",
        "certificate_expiring": "🟡 Сертификат {subject} истекает через {days} дн.",
        "rolled_back": "🟡 Новая конфигурация HAProxy отменена: {reason}.",
        "test": "HAProxy Manager может писать в этот чат.",
    },
}
_queue: queue.Queue = queue.Queue(maxsize=500)


class _Values(dict):
    def __missing__(self, _key):
        return ""


def load_settings() -> dict[str, str]:
    with SessionLocal() as db:
        rows = db.query(models.AppSetting).filter(models.AppSetting.key.in_(KEYS)).all()
        return {row.key: row.value for row in rows}


def message(event: dict, language: str) -> str:
    template = TEXT.get(language, TEXT["en"]).get(event["kind"], "{subject}")
    return template.format_map(_Values(event["data"], subject=event["subject"])).strip()


def _post(url: str, payload: dict) -> None:
    request = urllib.request.Request(
        url, data=json.dumps(payload, ensure_ascii=False).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "haproxy-manager"},
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        response.read(10_000)


def deliver(event: dict) -> list[str]:
    """Send to every configured channel; returns readable errors without secrets."""
    settings = load_settings()
    text = message(event, settings.get("notify_language", "en"))
    channels = []
    if settings.get("notify_telegram_token") and settings.get("notify_telegram_chat"):
        channels.append((
            "Telegram",
            f"https://api.telegram.org/bot{settings['notify_telegram_token']}/sendMessage",
            {"chat_id": settings["notify_telegram_chat"], "text": text},
        ))
    if settings.get("notify_webhook"):
        channels.append(("Webhook", settings["notify_webhook"], {**event, "text": text}))
    if not channels:
        return ["No notification channel is configured"]
    errors = []
    for name, url, payload in channels:
        try:
            _post(url, payload)
        except urllib.error.HTTPError as exc:
            errors.append(f"{name}: HTTP {exc.code}")
        except (OSError, ValueError) as exc:
            errors.append(f"{name}: {getattr(exc, 'reason', None) or type(exc).__name__}")
    return errors


def _enqueue(event: dict) -> None:
    if event["kind"] in EVENTS:
        try:
            _queue.put_nowait(event)
        except queue.Full:
            pass


def _worker() -> None:
    while True:
        event = _queue.get()
        try:
            settings = load_settings()
            if settings.get("notify_telegram_token") or settings.get("notify_webhook"):
                for error in deliver(event):
                    print(f"notification failed: {error}", flush=True)
        except Exception as exc:  # never lose the worker to one bad event
            print(f"notification failed: {type(exc).__name__}", flush=True)


def start() -> None:
    journal.subscribe(_enqueue)
    threading.Thread(target=_worker, name="notifications", daemon=True).start()
