"""Telegram conversation: state on demand and buttons for urgent decisions."""

import json
import threading
import time
import urllib.error
import urllib.request

from sqlalchemy.orm import Session

from . import changes, journal, models, nodes, notify, portal, runtime
from .database import SessionLocal
from .locks import FRONTEND_WRITE_LOCK
from .metrics import collector
from .watch import site_watch

API = notify.TELEGRAM_API
POLL_SECONDS = 25
TEXT = {
    "en": {
        "help": "What I can do:\n/status – what works and what does not\n/services – close a service for maintenance or open it\n/blocked – who is turned away\n/undo – bring the previous configuration back",
        "all_good": "🟢 All {n} services work.", "bad": "🔴 Not working:", "traffic": "{rps} requests per second, {sessions} connections.",
        "node_good": "🟢 {name}: works", "node_bad": "🔴 {name}: not working: {down}", "node_silent": "🔴 {name}: the web server does not respond",
        "node_lost": "🔴 {name}: cannot be reached", "node_new": "⚪ {name}: not asked yet",
        "no_server": "🔴 The web server does not respond.", "pick": "Choose a service:", "closed": "closed",
        "blocked": "Turned away now: {n}.", "nobody": "Nobody is blocked.",
        "kept": "The new configuration stays.", "undone": "The previous configuration is back.",
        "nothing": "Nothing is waiting for a decision.", "keep": "Keep it", "undo": "Undo",
        "close": "Close for maintenance", "open": "Open again", "close_q": "Close {name}? Visitors will see the maintenance page.",
        "open_q": "Open {name} again?", "now_closed": "{name} is closed for maintenance.", "now_open": "{name} is open again.",
        "dirty": "There are other unapplied changes in the manager. Apply or discard them there first.",
        "failed": "That did not work: {error}",
        "week": "Last week\n{requests} requests, {errors}% of them failed.\nAvailability: {availability}\nBlocked clients: {blocked}. Configuration changes: {applied}.",
        "week_worst": "Least available: {name}, {share}%.",
    },
    "ru": {
        "help": "Что я умею:\n/status – что работает, а что нет\n/services – закрыть сервис на обслуживание или открыть\n/blocked – кого не пускаем\n/undo – вернуть прежнюю конфигурацию",
        "all_good": "🟢 Работают все сервисы: {n}.", "bad": "🔴 Не работает:", "traffic": "{rps} запросов в секунду, {sessions} подключений.",
        "node_good": "🟢 {name}: работает", "node_bad": "🔴 {name}: не работает: {down}", "node_silent": "🔴 {name}: веб-сервер не отвечает",
        "node_lost": "🔴 {name}: нет связи", "node_new": "⚪ {name}: ещё не опрошен",
        "no_server": "🔴 Веб-сервер не отвечает.", "pick": "Выберите сервис:", "closed": "закрыт",
        "blocked": "Сейчас заблокировано: {n}.", "nobody": "Никто не заблокирован.",
        "kept": "Новая конфигурация остаётся.", "undone": "Прежняя конфигурация возвращена.",
        "nothing": "Сейчас ничего не ждёт решения.", "keep": "Оставить", "undo": "Вернуть",
        "close": "Закрыть на обслуживание", "open": "Открыть", "close_q": "Закрыть {name}? Посетители увидят страницу обслуживания.",
        "open_q": "Снова открыть {name}?", "now_closed": "{name} закрыт на обслуживание.", "now_open": "{name} снова открыт.",
        "dirty": "В менеджере есть другие неприменённые изменения. Сначала примените или отмените их там.",
        "failed": "Не получилось: {error}",
        "week": "Итоги недели\nЗапросов: {requests}, с ошибкой {errors}%.\nДоступность: {availability}\nЗаблокировано: {blocked}. Изменений конфигурации: {applied}.",
        "week_worst": "Хуже всех был доступен {name}: {share}%.",
    },
}


def call(token: str, method: str, payload: dict, timeout: int = 15) -> dict:
    request = urllib.request.Request(
        f"{API}/bot{token}/{method}", data=json.dumps(payload, ensure_ascii=False).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "reverse-proxy-manager"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read(2_000_000))


def buttons(*rows: list[tuple[str, str]]) -> dict:
    return {"inline_keyboard": [
        [{"text": text, "callback_data": data[:64]} for text, data in row] for row in rows
    ]}


def _name(backend: models.Backend) -> str:
    return backend.title or backend.name


def status_text(db: Session, text: dict) -> str:
    snapshot = collector.snapshot
    if not snapshot.get("ok"):
        return text["no_server"]
    lines, count = [], 0
    for backend in sorted(portal.in_force(db)["backends"], key=lambda row: row["name"]):
        if not backend["enabled"]:
            continue
        count += 1
        name = backend.get("title") or backend["name"]
        servers = snapshot["proxies"].get(backend["name"], {}).get("servers", {}).values()
        trouble = site_watch.trouble.get(backend["name"])
        if backend.get("maintenance"):
            lines.append(f"• {name}: {text['closed']}")
        elif servers and all(server["up"] is False for server in servers):
            lines.append(f"• {name}")
        elif trouble and trouble["kind"] != "slow":
            lines.append(f"• {name}: {trouble.get('status') or trouble.get('error') or '?'}")
    total = snapshot["total"]
    traffic = text["traffic"].format(rps=total["rps"], sessions=total["sessions"])
    head = f"{text['bad']}\n" + "\n".join(lines) if lines else text["all_good"].format(n=count)
    return f"{head}\n{traffic}"


def nodes_text(db: Session, text: dict) -> str:
    """A line for each of the other servers."""
    lines = []
    for node in db.query(models.Node).order_by(models.Node.name):
        state = nodes.describe(node)
        seen = state["summary"] if isinstance(state["summary"], dict) else {}
        down = seen.get("down") if isinstance(seen.get("down"), list) else []
        if not state["ok"]:
            kind = "node_new" if state["ok"] is None else "node_lost"
        elif not seen.get("engine_ok"):
            kind = "node_silent"
        else:
            kind = "node_bad" if down else "node_good"
        names = ", ".join(str(name)[:40] for name in down[:3]) + (f" +{len(down) - 3}" if len(down) > 3 else "")
        lines.append(text[kind].format(name=node.name, down=names))
    return "\n".join(lines)


def set_maintenance(db: Session, backend: models.Backend, closed: bool, text: dict) -> str:
    # Nobody may prepare anything between the look and the apply.
    with FRONTEND_WRITE_LOCK:
        db.expire_all()
        if changes.review(db)["dirty"]:
            return text["dirty"]
        before, backend.maintenance = backend.maintenance, closed
        db.commit()
        try:
            result = changes.apply(db)
            if not result["ok"]:
                raise ValueError(result["message"])
        except ValueError as exc:
            backend.maintenance = before
            db.commit()
            return text["failed"].format(error=exc)
    return text["now_closed" if closed else "now_open"].format(name=_name(backend))


def answer(db: Session, words: str, text: dict) -> tuple[str, dict | None]:
    """Reply to a command or to the data of a pressed button."""
    command, _, argument = words.strip().partition(" ")
    command = command.lstrip("/").partition("@")[0].lower()
    if command == "status":
        others = nodes_text(db, text)
        # Telegram refuses messages of more than 4096 characters.
        return f"{status_text(db, text)}\n\n{others}"[:4000] if others else status_text(db, text), None
    if command == "services":
        rows = [
            [(f"{'⏸ ' if backend.maintenance else ''}{_name(backend)}", f"service {backend.id}")]
            for backend in db.query(models.Backend).filter_by(enabled=True, mode="http").order_by(models.Backend.name)
        ]
        return text["pick"], buttons(*rows)
    if command in {"service", "close", "open"} and argument.isdigit():
        backend = db.get(models.Backend, int(argument))
        if not backend:
            return text["nothing"], None
        if command == "service":
            verb = "open" if backend.maintenance else "close"
            return text[f"{verb}_q"].format(name=_name(backend)), buttons([(text[verb], f"{verb} {backend.id}")])
        return set_maintenance(db, backend, command == "close", text), None
    if command == "blocked":
        rows = db.query(models.BlockedClient).order_by(models.BlockedClient.created_at.desc()).all()
        blocked = set(runtime.blocked_addresses(db))
        active = [row for row in rows if row.address in blocked]
        if not active:
            return text["nobody"], None
        return text["blocked"].format(n=len(active)) + "\n" + "\n".join(row.address for row in active[:20]), None
    if command in {"keep", "undo"}:
        with FRONTEND_WRITE_LOCK:
            waiting = changes.pending()
            if waiting is None or argument and argument != waiting["backup"]:  # a button of an earlier trial
                return text["nothing"], None
            if command == "keep":
                return text["kept" if changes.confirm() else "nothing"], None
            done, message = changes.roll_back_pending("requested in Telegram")
        return text["undone"] if done else text["failed"].format(error=message), None
    return text["help"], None


def weekly_text(db: Session, text: dict) -> str:
    history = journal.history("*", 7 * 86400, points=7 * 96)  # single quarters of an hour are not extrapolated
    requests = sum(value or 0 for value in history["req"])
    failed = sum(value or 0 for value in history["e5"])
    titles = {f"site:{site['host']}": site["host"] for site in site_watch.sites.values()}
    shares = {}
    for proxy, days in journal.availability(7).items():
        known = [value for value in days if value is not None]
        if proxy in titles and known:
            shares[titles[proxy]] = sum(known) / len(known) * 100
    events = journal.count_events(time.time() - 7 * 86400)
    average = f"{sum(shares.values()) / len(shares):.2f}%" if shares else "–"
    result = text["week"].format(
        requests=f"{requests:,.0f}".replace(",", " "), errors=round(100 * failed / requests, 1) if requests else 0,
        availability=average, blocked=events.get("client_blocked", 0), applied=events.get("applied", 0),
    )
    if shares and min(shares.values()) < 99.9:
        name = min(shares, key=shares.get)
        result += "\n" + text["week_worst"].format(name=name, share=round(shares[name], 1))
    return result


def send_weekly(now: time.struct_time) -> None:
    settings = notify.load_settings()
    channels, week = notify.channels_of(settings), time.strftime("%G-%V", now)
    if now.tm_wday or now.tm_hour != 9 or settings.get("notify_weekly") != "true" or not channels:
        return
    with SessionLocal() as db:
        sent = db.get(models.AppSetting, "weekly_sent")
        if sent and sent.value == week:
            return
        text = weekly_text(db, TEXT.get(settings.get("notify_language", "en"), TEXT["en"]))
        errors = notify.deliver({
            "kind": "weekly", "severity": "info", "subject": "week", "ts": time.time(), "data": {"text": text},
        })
        for error in errors:
            print(f"weekly summary: {error}", flush=True)
        if len(errors) < channels:  # otherwise nobody got it, and it is tried again within the hour
            db.merge(models.AppSetting(key="weekly_sent", value=week))
            db.commit()


class Bot:
    def __init__(self) -> None:
        self.offset = 0

    def start(self) -> None:
        threading.Thread(target=self._loop, name="telegram", daemon=True).start()
        threading.Thread(target=self._weekly, name="weekly", daemon=True).start()

    def handle(self, update: dict, settings: dict) -> None:
        self.offset = max(self.offset, update.get("update_id", 0) + 1)
        query = update.get("callback_query")
        message = (query or update).get("message") or {}
        chat = str(message.get("chat", {}).get("id", ""))
        token = settings["notify_telegram_token"]
        # Anybody can write to a bot; only the configured chat is answered.
        if chat != settings.get("notify_telegram_chat"):
            return
        text = TEXT.get(settings.get("notify_language", "en"), TEXT["en"])
        words = query.get("data", "") if query else message.get("text", "")
        if query and words in {"keep", "undo"}:
            words += " -"  # made before buttons said which trial they mean
        if query:
            # A button works once, so an old message cannot repeat a decision.
            for method, payload in (
                ("answerCallbackQuery", {"callback_query_id": query["id"]}),
                ("editMessageReplyMarkup", {
                    "chat_id": chat, "message_id": message.get("message_id"), "reply_markup": {"inline_keyboard": []},
                }),
            ):
                try:
                    call(token, method, payload)
                except (OSError, ValueError):
                    pass  # only looks; the decision itself must not get lost
        if not words:
            return
        with SessionLocal() as db:
            reply, markup = answer(db, words, text)
        call(token, "sendMessage", {"chat_id": chat, "text": reply, **({"reply_markup": markup} if markup else {})})

    def _loop(self) -> None:
        skipped = False
        while True:
            settings = notify.load_settings()
            token = settings.get("notify_telegram_token")
            if not (token and settings.get("notify_telegram_chat") and settings.get("bot_enabled") == "true"):
                skipped = False
                time.sleep(10)
                continue
            try:
                if not skipped:
                    # Commands sent while the manager was down are not carried out later.
                    stale = call(token, "getUpdates", {"offset": -1, "timeout": 0})["result"]
                    self.offset = stale[-1]["update_id"] + 1 if stale else self.offset
                    skipped = True
                found = call(token, "getUpdates", {
                    "offset": self.offset, "timeout": POLL_SECONDS,
                    "allowed_updates": ["message", "callback_query"],
                }, timeout=POLL_SECONDS + 10)["result"]
                for update in found:
                    self.offset = update["update_id"] + 1
                    self.handle(update, settings)
            except (OSError, ValueError, KeyError) as exc:
                print(f"telegram: {getattr(exc, 'code', None) or type(exc).__name__}", flush=True)
                time.sleep(20)
            except Exception as exc:  # one odd message must not end the conversation
                print(f"telegram: {type(exc).__name__}: {exc}", flush=True)
                time.sleep(5)

    @staticmethod
    def _weekly() -> None:
        while True:
            time.sleep(300)
            try:
                send_weekly(time.localtime())
            except Exception as exc:
                print(f"weekly summary: {type(exc).__name__}: {exc}", flush=True)


bot = Bot()
