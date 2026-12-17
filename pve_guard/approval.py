"""Changes run only after the user approves the exact request, and every attempt is logged.

Approval is an MCP elicitation: the client shows the request to the person at the keyboard.
The tools declare it as a `Resolve(...)` parameter, so the SDK asks before the tool body runs
and refuses the call for a client that can't prompt; there is no path to a silent yes. The log is JSON lines in
GUARD_AUDIT_LOG (default ~/.local/state/proxmox-guard-mcp/audit.jsonl).
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


NOT_APPROVED = "Not approved; nothing was changed."


class Approve(BaseModel):
    approve: bool = Field(description="Apply this change?")


def audit(**event: Any) -> None:
    path = Path(os.getenv("GUARD_AUDIT_LOG", Path.home() / ".local/state/proxmox-guard-mcp/audit.jsonl"))
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **event}, ensure_ascii=False, default=str)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(line + "\n")


async def apply(answer: Any, request: dict[str, Any], do: Callable[[], Awaitable[Any]]) -> Any:
    """Run `do` only if `answer` (the user's reply to the prompt) is an explicit yes.
    Returns its result, or NOT_APPROVED."""
    if getattr(answer, "action", None) != "accept" or not getattr(getattr(answer, "data", None), "approve", False):
        audit(**request, outcome="not approved")
        return NOT_APPROVED
    try:
        result = await do()
    except Exception as e:
        audit(**request, outcome="failed", error=str(e))
        raise
    audit(**request, outcome="applied", result=result)
    return result
