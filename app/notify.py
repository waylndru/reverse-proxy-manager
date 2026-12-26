"""Outgoing notifications about journal events (Telegram and webhook)."""

import json
import os
import queue
import threading
import urllib.error
import urllib.request

from . import engines, journal, models
from .database import SessionLocal

KEYS = ("notify_telegram_token", "notify_telegram_chat", "notify_webhook", "notify_language",
        "bot_enabled", "notify_weekly")
EVENTS = {
    "server_down", "server_up", "proxy_down", "proxy_up",
    "certificate_expiring", "certificate_expired", "rolled_back", "rollback_failed", "site_down", "site_up", "copy_failed", "applied",
    "container_published", "container_refused", "container_lost", "node_lost", "node_back",
}
TEXT = {
    "en": {
        "server_down": "🔴 {subject} is down. {check}",
        "server_up": "🟢 {subject} is back.",
        "proxy_down": "🔴 {engine} does not respond.",
        "proxy_up": "🟢 {engine} responds again.",
        "certificate_expiring": "🟡 The certificate for {subject} expires in {days} days.",
        "certificate_expired": "🔴 The certificate for {subject} has expired.",
        "rollback_failed": "🔴 The previous {engine} configuration could not be put back: {message}",
        "site_silent": "🔴 {subject} does not answer: {error}",
        "rolled_back": "🟡 The new {engine} configuration was rolled back: {reason}.",
        "site_down": "🔴 {subject} answers with an error: {status} {error}",
        "site_up": "🟢 {subject} works again.",
        "copy_failed": "🟡 The nightly copy failed: {error}.",
        "applied": "A new configuration is running. Keep it? Otherwise the previous one comes back in {confirm_seconds} s.",
        "container_published": "🟢 The container {container} is published: {address}",
        "container_lost": "🔴 {subject}: the container {container} does not run, and another one has its address. "
                          "Visitors get an error until it is back.",
        "container_refused": "🟡 The container {subject} asks for an address and cannot get it: {message}",
        "release_available": "🔵 Reverse Proxy Manager {subject} is out, you have {installed}.\n"
                             "What is new: {notes}\n\nTo update, run on the server:\n{command}",
        "node_lost": "🔴 The server {subject} cannot be reached: {error}",
        "node_back": "🟢 The server {subject} answers again.",
        "weekly": "{text}",
        "test": "Reverse Proxy Manager can reach this chat.",
    },
    "ru": {
        "server_down": "🔴 {subject} не отвечает. {check}",
        "server_up": "🟢 {subject} снова работает.",
        "proxy_down": "🔴 {engine} не отвечает.",
        "proxy_up": "🟢 {engine} снова отвечает.",
        "certificate_expiring": "🟡 Сертификат {subject} истекает через {days} дн.",
        "certificate_expired": "🔴 Сертификат {subject} истёк.",
        "rollback_failed": "🔴 Не удалось вернуть прежнюю конфигурацию {engine}: {message}",
        "site_silent": "🔴 {subject} не отвечает: {error}",
        "rolled_back": "🟡 Новая конфигурация {engine} отменена: {reason}.",
        "site_down": "🔴 {subject} отвечает с ошибкой: {status} {error}",
        "site_up": "🟢 {subject} снова работает.",
        "copy_failed": "🟡 Ночная копия не удалась: {error}.",
        "applied": "Работает новая конфигурация. Оставить её? Иначе прежняя вернётся через {confirm_seconds} с.",
        "container_published": "🟢 Контейнер {container} опубликован: {address}",
        "container_lost": "🔴 {subject}: контейнер {container} не работает, а его адрес занял другой. "
                          "Посетители видят ошибку, пока он не вернётся.",
        "container_refused": "🟡 Контейнер {subject} просит адрес, но получить его не может: {message}",
        "release_available": "🔵 Вышел Reverse Proxy Manager {subject}, у вас стоит {installed}.\n"
                             "Что нового: {notes}\n\nЧтобы обновить, выполните на сервере:\n{command}",
        "node_lost": "🔴 Нет связи с сервером {subject}: {error}",
        "node_back": "🟢 Сервер {subject} снова на связи.",
        "weekly": "{text}",
        "test": "Reverse Proxy Manager может писать в этот чат.",
    },
}
REASONS_RU = {
    "requested in Telegram": "по кнопке в Telegram",
    "requested by an assistant": "по просьбе помощника",
    "cancelled by the administrator": "по кнопке в менеджере",
    "not confirmed in time": "её не подтвердили вовремя",
    "no answer from ": "не отвечает ",
}
TELEGRAM_API = os.environ.get("RPM_TELEGRAM_API", "https://api.telegram.org")
_queue: queue.Queue = queue.Queue(maxsize=500)


class _Values(dict):
    def __missing__(self, _key):
        return ""


def load_settings() -> dict[str, str]:
    with SessionLocal() as db:
        rows = db.query(models.AppSetting).filter(models.AppSetting.key.in_(KEYS)).all()
        return {row.key: row.value for row in rows}


def message(event: dict, language: str) -> str:
    kind = "site_silent" if event["kind"] == "site_down" and not event["data"].get("status") else event["kind"]
    template = TEXT.get(language, TEXT["en"]).get(kind, "{subject}")
    data = dict(event["data"])
    if language == "ru" and event["kind"] == "rolled_back":
        for english, russian in REASONS_RU.items():
            data["reason"] = str(data.get("reason", "")).replace(english, russian)
    engine = engines.LABELS.get(event.get("engine") or engines.live(), "")
    text = template.format_map(_Values(data, subject=event["subject"], engine=engine)).strip()
    return f"[{event['node']}] {text}" if event.get("node") else text


class _Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args):
        """Wherever a receiver points us could be a door inside this network."""
        return None


_direct = urllib.request.build_opener(_Stay)


def _post(url: str, payload: dict) -> None:
    request = urllib.request.Request(
        url, data=json.dumps(payload, ensure_ascii=False).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "reverse-proxy-manager"},
    )
    with _direct.open(request, timeout=10) as response:
        response.read(10_000)


def channels_of(settings: dict[str, str]) -> int:
    return bool(settings.get("notify_telegram_token") and settings.get("notify_telegram_chat")) + bool(settings.get("notify_webhook"))


def deliver(event: dict) -> list[str]:
    """Send to every configured channel; returns readable errors without secrets."""
    settings = load_settings()
    text = message(event, settings.get("notify_language", "en"))
    channels = []
    if settings.get("notify_telegram_token") and settings.get("notify_telegram_chat"):
        payload = {"chat_id": settings["notify_telegram_chat"], "text": text}
        if event["kind"] == "applied" and settings.get("bot_enabled") == "true":
            words = {"ru": ("Оставить", "Вернуть")}.get(settings.get("notify_language"), ("Keep it", "Undo"))
            # The buttons stay in the chat, so they say which trial they decide about.
            trial = event["data"].get("backup") or "-"
            payload["reply_markup"] = {"inline_keyboard": [[
                {"text": words[0], "callback_data": f"keep {trial}"}, {"text": words[1], "callback_data": f"undo {trial}"},
            ]]}
        channels.append((
            "Telegram", f"{TELEGRAM_API}/bot{settings['notify_telegram_token']}/sendMessage", payload,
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
    # An applied configuration is only news while it waits for a decision.
    if event["kind"] == "applied" and not event["data"].get("confirm_seconds"):
        return
    if event["kind"] in EVENTS:
        try:
            _queue.put_nowait(event)
        except queue.Full:
            pass


def pass_on(event: dict) -> None:
    """News of another server, which has no channel of its own."""
    _enqueue(event)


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
