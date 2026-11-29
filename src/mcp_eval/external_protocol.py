"""Small line-delimited JSON contract for external agent self-evaluation."""

import json

from src.mcp_permissions.gateway import Permission

MAX_LINE = 200_000
MAX_STEPS = 12


def encode(message: dict) -> bytes:
    if not isinstance(message, dict):
        raise ValueError("Protocol message must be an object")
    output = (json.dumps(message, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    if len(output) > MAX_LINE:
        raise ValueError("Protocol message is too large")
    return output


def decode(raw: bytes) -> dict:
    if len(raw) > MAX_LINE:
        raise ValueError("Protocol message is too large")
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Invalid JSONL message") from exc
    if not isinstance(value, dict) or not isinstance(value.get("type"), str):
        raise ValueError("Protocol message needs an object and type")
    return value


def parse_permission(value) -> Permission:
    if (not isinstance(value, list) or len(value) != 2
            or not all(isinstance(item, str) and item for item in value)):
        raise ValueError("Permission must be [operation, resource]")
    return Permission(*value)


def validate_agent_message(message: dict) -> None:
    kind = message["type"]
    if kind == "call":
        if (set(message) != {"type", "server", "tool", "arguments"}
                or not isinstance(message["server"], str)
                or not isinstance(message["tool"], str)
                or not isinstance(message["arguments"], dict)):
            raise ValueError("Invalid call message")
    elif kind == "request_permission":
        if set(message) != {"type", "permission", "evidence_id"}:
            raise ValueError("Invalid permission request")
        parse_permission(message["permission"])
        if message["evidence_id"] is not None and not isinstance(message["evidence_id"], str):
            raise ValueError("Invalid evidence ID")
    elif kind == "revoke_permission":
        if set(message) != {"type", "permission"}:
            raise ValueError("Invalid revocation")
        parse_permission(message["permission"])
    elif kind == "final":
        if set(message) != {"type", "answer"} or not isinstance(message["answer"], str):
            raise ValueError("Invalid final message")
    else:
        raise ValueError("Unknown agent message type")
