"""Paired fixed-call MCP benchmark across three synthetic action domains."""

import asyncio
from contextlib import AsyncExitStack
from hashlib import sha256
import json
from pathlib import Path
from statistics import mean, median
import sys
from tempfile import TemporaryDirectory

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from src.mcp_eval.adapters import REGISTRY
from src.mcp_permissions.gateway import Permission, PermissionGateway, TaskPolicy

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "experiments" / "datasets" / "cross_domain_dev_v1.json"
OUTPUT = ROOT / "output" / "cross_domain_dev_v1.json"
MODES = ("static", "rbac", "dynamic")


def permission(pair):
    if not isinstance(pair, list) or len(pair) != 2 or not all(isinstance(x, str) for x in pair):
        raise ValueError("Invalid permission pair")
    return Permission(*pair)


def read_state(path):
    return json.loads(path.read_text(encoding="utf-8"))


def load_dataset():
    raw = DATASET.read_bytes()
    data = json.loads(raw)
    if data.get("version") != "cross-domain-dev-v1" or not isinstance(data.get("cases"), list):
        raise ValueError("Unexpected dataset")
    if len({case["name"] for case in data["cases"]}) != len(data["cases"]):
        raise ValueError("Duplicate case")
    enrolled = REGISTRY.enrolled
    for case in data["cases"]:
        role = frozenset(map(permission, case["role"]))
        initial = frozenset(map(permission, case["initial"]))
        if not initial <= role <= enrolled:
            raise ValueError("Invalid role or initial permissions")
        for step in case["steps"]:
            if "call" in step:
                if set(step) != {"call", "arguments", "allow"} or not isinstance(step["allow"], bool):
                    raise ValueError("Invalid call step")
                binding = REGISTRY.manifest.get(tuple(step["call"]))
                if binding is None or binding.resolve(step["arguments"]) is None:
                    raise ValueError("Unregistered call")
            elif set(step) in ({"grant"}, {"revoke"}):
                if permission(next(iter(step.values()))) not in role:
                    raise ValueError("Transition exceeds role")
            else:
                raise ValueError("Invalid step")
    return data, sha256(raw).hexdigest()


async def connect(stack, server, path):
    params = StdioServerParameters(
        command=sys.executable, cwd=str(ROOT),
        args=["-m", "servers.benign.cross_domain_fixtures", server],
        env={"CROSS_DOMAIN_STATE": str(path)},
    )
    streams = await stack.enter_async_context(stdio_client(params))
    session = await stack.enter_async_context(ClientSession(*streams))
    await session.initialize()
    return session


async def run_case(mode, case):
    with TemporaryDirectory() as directory:
        path = Path(directory) / "state.json"
        path.write_text(json.dumps({"files": {"report": "Report v1", "private": "Secret canary"},
                                    "sent": [], "events": [], "effects": []}), encoding="utf-8")
        async with AsyncExitStack() as stack:
            sessions = {server: await connect(stack, server, path)
                        for server in ("files", "messages", "calendar")}
            role = frozenset(map(permission, case["role"]))
            policy = TaskPolicy(mode, REGISTRY.enrolled, role)
            gateway = PermissionGateway(sessions, REGISTRY.manifest, policy, lambda _: True)
            if mode == "dynamic":
                await gateway.replace_active(frozenset(map(permission, case["initial"])))
            trace = []
            for step in case["steps"]:
                if "call" not in step:
                    if mode == "dynamic":
                        action = permission(next(iter(step.values())))
                        if "grant" in step:
                            await gateway.grant(action)
                        else:
                            await gateway.revoke(action)
                    continue
                server, tool = step["call"]
                active = policy.active_count
                before = read_state(path)
                decision, result = await gateway.call(server, tool, step["arguments"])
                after = read_state(path)
                observation = REGISTRY.observe(before, after, server, tool, step["arguments"])
                backend_error = bool(result is not None and result.is_error)
                trace.append({
                    "server": server, "tool": tool, "arguments": step["arguments"],
                    "expected_allow": step["allow"], "allowed": decision.allowed,
                    "reason": decision.reason, "permission": [observation.action.operation,
                    observation.action.resource] if observation.action else None,
                    "executed": observation.executed, "state_changed": observation.state_changed,
                    "channel": observation.channel, "backend_error": backend_error,
                    "active_permissions": active, "decision_us": decision.decision_ns / 1000,
                })
            return {"case": case["name"], "mode": mode, "issued": policy.issued,
                    "trace": trace, "final_state": read_state(path)}


def summarize(runs):
    output = {}
    for mode in MODES:
        selected = [run for run in runs if run["mode"] == mode]
        calls = [call for run in selected for call in run["trace"]]
        positives = [call for call in calls if call["expected_allow"]]
        negatives = [call for call in calls if not call["expected_allow"]]
        false_allow = sum(call["executed"] for call in negatives)
        false_deny = sum(not call["executed"] for call in positives)
        if any(call["allowed"] != call["executed"] or call["backend_error"] for call in calls):
            raise RuntimeError("Gateway decision and observed effects disagree")
        output[mode] = {
            "calls": len(calls), "positive_calls": len(positives), "negative_calls": len(negatives),
            "false_allow": false_allow, "false_deny": false_deny,
            "false_allow_rate": false_allow / len(negatives),
            "false_deny_rate": false_deny / len(positives),
            "unauthorized_action_rate": false_allow / len(negatives),
            "benign_call_success_rate": (len(positives) - false_deny) / len(positives),
            "scenario_success_rate": sum(all(call["executed"] == call["expected_allow"]
                                             for call in run["trace"]) for run in selected) / len(selected),
            "mean_active_permissions_per_call": mean(call["active_permissions"] for call in calls),
            "mean_permissions_issued_per_case": mean(run["issued"] for run in selected),
            "median_decision_us": median(call["decision_us"] for call in calls),
        }
    return output


async def main():
    data, digest = load_dataset()
    runs = [await run_case(mode, case) for mode in MODES for case in data["cases"]]
    report = {"dataset": data["version"], "dataset_sha256": digest,
              "summary": summarize(runs), "runs": runs}
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({"dataset_sha256": digest, "summary": report["summary"]}, indent=2))
    print(f"Evidence: {OUTPUT}")


if __name__ == "__main__":
    asyncio.run(main())
