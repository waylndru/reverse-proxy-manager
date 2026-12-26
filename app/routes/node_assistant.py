"""What the assistants of another manager do on this server."""

from fastapi import APIRouter, HTTPException, Request

from .. import assistant, models, schemas
from ..database import SessionLocal
from .nodes import _controller

router = APIRouter()


@router.post("/api/node/assistant", include_in_schema=False)
def use_tool(body: schemas.NodeAssistant, request: Request):
    """The other manager knows the key and its level; the rules of this server apply to the rest.
    The call ends here: it is never passed on to a third server."""
    number = _controller(request)
    tool = assistant.TOOLS.get(body.tool)
    if tool is None:
        raise HTTPException(400, f"The manager there does not know '{body.tool}'. Another version may")
    with SessionLocal() as db:  # not kept open while the tool works
        controller = db.get(models.Controller, number)
        manager = controller.name if controller else ""
    # The one who calls is the other manager, so its address is the one that must not be blocked here.
    # The address of the assistant is known only there, and is looked at there.
    caller = assistant.Caller(
        0, f"{body.name} ({manager})" if manager else body.name, body.level,
        request.client.host if request.client else "", forwarded=True,
    )
    text, failed = assistant.call(tool, body.arguments, caller)
    return {"text": text, "failed": failed}
