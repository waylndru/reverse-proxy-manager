import asyncio
import json
import threading
import time
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from .. import engines, insights, journal, metrics, models, notify, schemas, trace
from ..accesslog import access_log
from ..database import get_db
from ..metrics import collector
from ..watch import site_watch

router = APIRouter()
# Longer streams would outlive a revoked session.
STREAM_SECONDS = 300
# Set when the service stops, so open streams do not hold up a restart.
closing = threading.Event()


def _live_payload() -> dict:
    return {
        **collector.snapshot,
        "engine": engines.live(), "http3": engines.supports_http3(engines.live()),
        "udp": engines.live() != "haproxy" or Path(engines.NGINX).is_file(),
        "hosts": access_log.hosts(),
        "log": access_log.last_seen > 0,
        "trouble": site_watch.trouble,
        "turned_away": collector.turned_away,
    }


def _message(event: str, data: object) -> str:
    return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False, separators=(',', ':'))}\n\n"


@router.get("/api/live/stream")
async def live_stream(request: Request, requests: bool = False):
    async def generate():
        collector.viewers += 1
        collector.wake()
        version = -1
        last_entry = access_log.last_id
        last_event = journal.recent[-1]["id"] if journal.recent else 0
        deadline = time.monotonic() + STREAM_SECONDS
        try:
            yield _message("history", list(collector.live))
            while time.monotonic() < deadline and not closing.is_set() and not await request.is_disconnected():
                if collector.version != version:
                    version = collector.version
                    yield _message("live", _live_payload())
                if requests and access_log.last_id != last_entry:
                    entries = access_log.since(last_entry)
                    if entries:
                        last_entry = entries[-1]["id"]
                        yield _message("requests", entries)
                for event in [item for item in journal.recent if item["id"] > last_event]:
                    last_event = event["id"]
                    yield _message("journal", event)
                await asyncio.sleep(0.5)
        finally:
            collector.viewers -= 1

    return StreamingResponse(
        generate(), media_type="text/event-stream", headers={"X-Accel-Buffering": "no"}
    )


@router.get("/api/live")
def live_snapshot():
    return _live_payload()


@router.get("/api/live/info")
def live_info():
    return metrics.info()


@router.get("/api/metrics/history")
def metric_history(
    proxy: str = Query(default="*", max_length=120),
    seconds: int = Query(default=3600, ge=600, le=90 * 86400),
):
    return journal.history(proxy, seconds)


@router.get("/api/metrics/timeline")
def metric_timeline():
    return journal.timeline()


@router.get("/api/metrics/availability")
def metric_availability(days: int = Query(default=30, ge=1, le=90)):
    return journal.availability(days)


@router.get("/api/sites")
def list_sites():
    return sorted(site_watch.sites.values(), key=lambda site: (site["ok"], site["host"]))


@router.get("/api/requests")
def list_requests(
    q: str = Query(default="", max_length=200),
    status: str = Query(default="", pattern=r"^([1-5]xx|\d{3})?$"),
    backend: str = Query(default="", max_length=100),
    limit: int = Query(default=200, ge=1, le=1000),
):
    return access_log.search(q=q, status=status, backend=backend, limit=limit)


@router.get("/api/requests/summary")
def request_summary(seconds: int = Query(default=3600, ge=60, le=86400)):
    return access_log.summary(seconds)


@router.get("/api/events")
def list_events(
    limit: int = Query(default=100, ge=1, le=500),
    before: int | None = None,
    subject: str = Query(default="", max_length=200),
):
    return journal.list_events(limit, before, subject)


@router.get("/api/insights")
def list_insights(db: Session = Depends(get_db)):
    return insights.collect(db)


@router.post("/api/trace")
def trace_request(body: schemas.TraceRequest, db: Session = Depends(get_db)):
    try:
        return trace.trace(db, body.url.strip(), body.source.strip())
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.get("/api/notifications")
def notification_settings():
    values = notify.load_settings()
    return {
        "telegram_token_set": bool(values.get("notify_telegram_token")),
        "telegram_chat": values.get("notify_telegram_chat", ""),
        "webhook": values.get("notify_webhook", ""),
        "language": values.get("notify_language", "en"),
        "bot": values.get("bot_enabled") == "true",
        "weekly": values.get("notify_weekly") == "true",
    }


@router.put("/api/notifications")
def update_notifications(body: schemas.NotificationSettings, db: Session = Depends(get_db)):
    values = {
        "notify_telegram_chat": body.telegram_chat,
        "notify_webhook": body.webhook,
        "notify_language": body.language,
        "bot_enabled": str(body.bot).lower(),
        "notify_weekly": str(body.weekly).lower(),
    }
    if body.telegram_token is not None:
        values["notify_telegram_token"] = body.telegram_token
    for key, value in values.items():
        db.merge(models.AppSetting(key=key, value=value))
    db.commit()
    return notification_settings()


@router.post("/api/notifications/test")
def test_notification():
    errors = notify.deliver({
        "kind": "test", "severity": "info", "subject": "test", "ts": time.time(), "data": {},
    })
    if errors:
        raise HTTPException(400, "; ".join(errors))
    return {"ok": True}
