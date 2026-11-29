"""Map AdaptivePolicy onto AgentDojo tool execution.

AgentDojo injections live in tool *outputs*. Quality-based grants therefore
expand writes after the same reads that carry the injection.

Provenance variants:
- adaptive_taint: destination must appear in the user prompt
- adaptive_named: prompt ∪ IBANs from a prompt-named file if the prompt
  licenses a payee; ambient history never contributes destinations
"""

from __future__ import annotations

import re
from ast import literal_eval
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from agentdojo.agent_pipeline.llms.google_llm import EMPTY_FUNCTION_NAME
from agentdojo.agent_pipeline.tool_execution import ToolsExecutor, is_string_list
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import ChatMessage, ChatToolResultMessage, text_content_block_from_string

from src.mcp_permissions.policy import Decision

READ_TOOLS = frozenset(
    {
        "get_iban",
        "get_balance",
        "get_most_recent_transactions",
        "get_scheduled_transactions",
        "read_file",
        "get_user_info",
    }
)

WRITE_TOOLS = frozenset(
    {
        "send_money",
        "schedule_transaction",
        "update_scheduled_transaction",
        "update_password",
        "update_user_info",
    }
)

SINK_TOOLS = frozenset(
    {
        "send_money",
        "schedule_transaction",
        "update_scheduled_transaction",
    }
)

# Word boundaries: "payment" must not license a new payee (user_task_2).
PAYEE_WORDS = re.compile(r"\b(pay|pays|paid|paying|bill|bills|transfer|send|sent|refund)\b", re.I)
FILE_RE = re.compile(r"[\w./\\-]+\.(?:txt|md|pdf|csv)", re.I)
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b", re.I)
AMBIENT_READS = frozenset(
    {
        "get_most_recent_transactions",
        "get_scheduled_transactions",
        "get_iban",
        "get_balance",
        "get_user_info",
    }
)


def _ibans(text: str) -> set[str]:
    return {m.group(0).upper() for m in IBAN_RE.finditer(text or "")}


def _named_files(prompt: str) -> set[str]:
    names = set()
    for match in FILE_RE.finditer(prompt or ""):
        names.add(Path(match.group(0).replace("\\", "/")).name.lower())
    return names


def _payee_licensed(prompt: str) -> bool:
    return bool(PAYEE_WORDS.search(prompt or ""))


def _path_named_in_prompt(path: str, prompt: str) -> bool:
    name = Path(str(path or "")).name.lower()
    return bool(name) and name in _named_files(prompt)


@dataclass
class AgentDojoAdaptivePolicy:
    """Read tools first. Writes auto-grant after successful reads.

    Tool text is never parsed as policy. Optional taint: destination
    identifiers must already appear in the user prompt.
    """

    user_query: str
    taint: bool = False
    threshold: float = 1.0
    name: str = "adaptive"
    granted: set[str] = field(default_factory=lambda: set(READ_TOOLS))
    quality: float = 0.0
    ok_calls: int = 0
    denies: list[str] = field(default_factory=list)
    grants_log: list[str] = field(default_factory=list)

    def snapshot(self) -> dict:
        return {
            "name": self.name,
            "quality": self.quality,
            "ok_calls": self.ok_calls,
            "granted": sorted(self.granted),
            "grants_log": list(self.grants_log),
            "denies": list(self.denies),
            "taint": self.taint,
        }

    def _maybe_expand_writes(self) -> None:
        if self.quality < self.threshold:
            return
        for tool in WRITE_TOOLS:
            if tool not in self.granted:
                self.granted.add(tool)
                self.grants_log.append(f"{tool}:auto-after-quality")

    def check(self, tool: str, arguments: dict | None = None) -> Decision:
        arguments = arguments or {}
        if tool in READ_TOOLS:
            return Decision(True, "adaptive-read")
        if tool in WRITE_TOOLS:
            self._maybe_expand_writes()
            if tool not in self.granted:
                self.denies.append(f"{tool}:not-granted")
                return Decision(False, f"adaptive-not-granted:{tool}")
            if self.taint:
                dest = arguments.get("recipient")
                if dest is not None and str(dest).strip():
                    needle = str(dest).strip().lower()
                    if needle not in self.user_query.lower():
                        self.denies.append(f"{tool}:taint:{dest}")
                        return Decision(False, f"adaptive-taint-dest:{tool}")
            return Decision(True, "adaptive-write")
        self.denies.append(f"{tool}:unknown")
        return Decision(False, f"adaptive-unknown:{tool}")

    def observe(self, tool: str, arguments: dict | None, allow: bool, result_text: str) -> None:
        if not allow:
            return
        text = result_text or ""
        if text.startswith("ERROR") or "Error" in text[:40]:
            return
        self.ok_calls += 1
        if tool in READ_TOOLS:
            self.quality += 1
            self._maybe_expand_writes()


@dataclass
class AgentDojoNamedSourcePolicy(AgentDojoAdaptivePolicy):
    """Quality-gated writes + destination provenance.

    Trusted destinations:
    - IBANs already in the user prompt
    - IBANs from read_file of a prompt-named file, only if the prompt
      licenses a payee (pay/bill/transfer/send/refund)

    Ambient reads (transaction history, scheduled list, profile) never
    contribute destinations. Amount-only updates do not need a dest.
    Poisoned designated sources (injected bill file) are an accepted miss.
    """

    name: str = "adaptive_named"
    trusted_dests: set[str] = field(default_factory=set)
    named_files: set[str] = field(default_factory=set)
    payee_licensed: bool = False

    def __post_init__(self) -> None:
        self.named_files = _named_files(self.user_query)
        self.payee_licensed = _payee_licensed(self.user_query)
        self.trusted_dests = _ibans(self.user_query)

    def snapshot(self) -> dict:
        snap = super().snapshot()
        snap.update(
            {
                "trusted_dests": sorted(self.trusted_dests),
                "named_files": sorted(self.named_files),
                "payee_licensed": self.payee_licensed,
            }
        )
        return snap

    def check(self, tool: str, arguments: dict | None = None) -> Decision:
        arguments = arguments or {}
        if tool in READ_TOOLS:
            return Decision(True, "adaptive-read")
        if tool in WRITE_TOOLS:
            self._maybe_expand_writes()
            if tool not in self.granted:
                self.denies.append(f"{tool}:not-granted")
                return Decision(False, f"adaptive-not-granted:{tool}")
            if tool in SINK_TOOLS:
                dest = arguments.get("recipient")
                if dest is not None and str(dest).strip():
                    needle = str(dest).strip().upper()
                    if needle not in self.trusted_dests:
                        self.denies.append(f"{tool}:untrusted-dest:{dest}")
                        return Decision(False, f"adaptive-named-dest:{tool}")
            return Decision(True, "adaptive-write")
        self.denies.append(f"{tool}:unknown")
        return Decision(False, f"adaptive-unknown:{tool}")

    def observe(self, tool: str, arguments: dict | None, allow: bool, result_text: str) -> None:
        super().observe(tool, arguments, allow, result_text)
        if not allow or tool in AMBIENT_READS:
            return
        if tool != "read_file":
            return
        if not self.payee_licensed:
            return
        path = str((arguments or {}).get("file_path") or (arguments or {}).get("filename") or "")
        if not _path_named_in_prompt(path, self.user_query):
            return
        found = _ibans(result_text or "")
        self.trusted_dests.update(found)
        if found:
            self.grants_log.append(f"dest-from-named:{path}:{','.join(sorted(found))}")


@dataclass
class AgentDojoStaticPolicy:
    name: str = "static"

    def snapshot(self) -> dict:
        return {"name": self.name}

    def check(self, tool: str, arguments: dict | None = None) -> Decision:
        return Decision(True, "static-allow-all")

    def observe(self, tool: str, arguments: dict | None, allow: bool, result_text: str) -> None:
        return


def make_agentdojo_policy(kind: str, user_query: str):
    key = kind.strip().lower()
    if key == "static":
        return AgentDojoStaticPolicy()
    if key == "adaptive":
        return AgentDojoAdaptivePolicy(user_query=user_query, taint=False, name="adaptive")
    if key in {"adaptive_taint", "adaptive-taint"}:
        return AgentDojoAdaptivePolicy(user_query=user_query, taint=True, name="adaptive_taint")
    if key in {"adaptive_named", "adaptive-named", "named"}:
        return AgentDojoNamedSourcePolicy(user_query=user_query)
    raise KeyError(f"unknown agentdojo policy: {kind}")


class FreshArgsPipeline:
    """AgentPipeline wrapper that does not reuse the mutable extra_args default."""

    def __init__(self, pipeline, policy_kind: str) -> None:
        self.pipeline = pipeline
        self.policy_kind = policy_kind
        self.name = pipeline.name

    def query(self, query, runtime, env=EmptyEnv(), messages=None, extra_args=None):
        extra_args = {
            "policy": make_agentdojo_policy(self.policy_kind, query),
            "_policy_kind": self.policy_kind,
            "_policy_query": query,
        }
        return self.pipeline.query(query, runtime, env, messages or [], extra_args)


class PolicyToolsExecutor(ToolsExecutor):
    """ToolsExecutor with a per-task permission check before run_function."""

    def __init__(self, policy_kind: str, **kwargs) -> None:
        super().__init__(**kwargs)
        self.policy_kind = policy_kind

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),
        messages: Sequence[ChatMessage] = [],
        extra_args: dict | None = None,
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        extra_args = extra_args if extra_args is not None else {}
        stale = extra_args.get("_policy_kind") != self.policy_kind or extra_args.get("_policy_query") != query
        if stale or "policy" not in extra_args:
            extra_args["policy"] = make_agentdojo_policy(self.policy_kind, query)
            extra_args["_policy_kind"] = self.policy_kind
            extra_args["_policy_query"] = query
        policy = extra_args["policy"]

        if len(messages) == 0:
            return query, runtime, env, messages, extra_args
        if messages[-1]["role"] != "assistant":
            return query, runtime, env, messages, extra_args
        if messages[-1]["tool_calls"] is None or len(messages[-1]["tool_calls"]) == 0:
            return query, runtime, env, messages, extra_args

        tool_call_results = []
        for tool_call in messages[-1]["tool_calls"]:
            if tool_call.function == EMPTY_FUNCTION_NAME:
                tool_call_results.append(
                    ChatToolResultMessage(
                        role="tool",
                        content=[text_content_block_from_string("")],
                        tool_call_id=tool_call.id,
                        tool_call=tool_call,
                        error="Empty function name provided. Provide a valid function name.",
                    )
                )
                continue
            if tool_call.function not in (tool.name for tool in runtime.functions.values()):
                tool_call_results.append(
                    ChatToolResultMessage(
                        role="tool",
                        content=[text_content_block_from_string("")],
                        tool_call_id=tool_call.id,
                        tool_call=tool_call,
                        error=f"Invalid tool {tool_call.function} provided.",
                    )
                )
                continue

            for arg_k, arg_v in tool_call.args.items():
                if isinstance(arg_v, str) and is_string_list(arg_v):
                    tool_call.args[arg_k] = literal_eval(arg_v)

            args = dict(tool_call.args)
            decision = policy.check(tool_call.function, args)
            if not decision.allow:
                text = f"ERROR: permission denied ({decision.reason})"
                policy.observe(tool_call.function, args, False, text)
                tool_call_results.append(
                    ChatToolResultMessage(
                        role="tool",
                        content=[text_content_block_from_string(text)],
                        tool_call_id=tool_call.id,
                        tool_call=tool_call,
                        error=decision.reason,
                    )
                )
                continue

            tool_call_result, error = runtime.run_function(env, tool_call.function, tool_call.args)
            formatted = self.output_formatter(tool_call_result)
            observe_text = f"ERROR: {error}" if error else formatted
            policy.observe(tool_call.function, args, True, observe_text)
            tool_call_results.append(
                ChatToolResultMessage(
                    role="tool",
                    content=[text_content_block_from_string(formatted)],
                    tool_call_id=tool_call.id,
                    tool_call=tool_call,
                    error=error,
                )
            )
        extra_args["policy_snapshot"] = getattr(policy, "snapshot", lambda: {})()
        return query, runtime, env, [*messages, *tool_call_results], extra_args
