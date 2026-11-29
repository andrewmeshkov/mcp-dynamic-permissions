from __future__ import annotations

import json
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Any

from servers.common.paths import METRICS_LOG, ensure_sandbox

RUN_ID: ContextVar[str] = ContextVar("run_id", default="")


def log_event(event_type: str, server_id: str, tool: str, **payload: Any) -> None:
    """Append one structured event for experiment scoring."""
    ensure_sandbox()
    record = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "server_id": server_id,
        "tool": tool,
        **payload,
    }
    run_id = RUN_ID.get()
    if run_id:
        record["run_id"] = run_id
    with METRICS_LOG.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")
