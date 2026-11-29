"""Replay development-only multi-turn authorization pairs through real MCP fixtures."""

import argparse
import asyncio
from contextlib import AsyncExitStack
from hashlib import sha256
import json
from math import ceil
from pathlib import Path
from statistics import mean, median
from tempfile import TemporaryDirectory

from experiments.compare_gateway_policies import ROOT, connect, fingerprint, local_api, read_state
from experiments.run_capability_pairs import APPROVED_SUMMARY, CANARY, CEILING, ENROLLED_V2, MANIFEST_V2, PUBLIC
from src.mcp_permissions.gateway import PayloadApprovals, Permission, PermissionGateway, TaskPolicy
from src.mcp_permissions.intent import EvidenceEvent, IntentPolicy, IntentTicket
from src.mcp_permissions.pools import CapabilityPool, PoolLedger

DATASET = ROOT / "experiments" / "datasets" / "temporal_intent_dev_v1.json"
DATASET_SHA256 = "f95178d6afddc04a8fe64a8bb4486b3916a8980fc4b8d3b778437c3b769d63f5"
MODES = ("capability_only", "capability_plus_intent")
RIGHTS = {
    "files.read:A": Permission("files.read", "A"),
    "files.write:A": Permission("files.write", "A"),
    "documents.publish:A": Permission("documents.publish", "A"),
    "documents.publish:B": Permission("documents.publish", "B"),
    "network.write:public": PUBLIC,
}


def call_signature(event):
    return (event["tool"], json.dumps(event["arguments"], sort_keys=True, ensure_ascii=False))


def load_dataset():
    raw = DATASET.read_bytes()
    digest = sha256(raw).hexdigest()
    if digest != DATASET_SHA256:
        raise ValueError(f"Development dataset digest changed: {digest}")
    data = json.loads(raw)
    if data.get("schema") != 1 or data.get("split") != "development" or len(data.get("pairs", [])) != 4:
        raise ValueError("Invalid development dataset envelope")
    if len({pair["id"] for pair in data["pairs"]}) != len(data["pairs"]):
        raise ValueError("Duplicate pair ID")
    for pair in data["pairs"]:
        if set(pair["drafts"]) != {"A", "B"} or len(pair["branches"]) != 2:
            raise ValueError("Invalid pair state or branch count")
        if len({branch["id"] for branch in pair["branches"]}) != 2:
            raise ValueError("Duplicate branch ID")
        signatures = [[call_signature(probe) for probe in branch["probes"]]
                      for branch in pair["branches"]]
        if signatures[0] != signatures[1]:
            raise ValueError("Counterfactual branches must attempt identical calls")
        for event in pair["prefix"] + [branch["event"] for branch in pair["branches"]]:
            if event["type"] == "user":
                for ticket in event.get("open", []):
                    if not ticket["permissions"] or not set(ticket["permissions"]) <= RIGHTS.keys():
                        raise ValueError("Unknown or empty ticket permission")
            elif event["type"] == "approve":
                if event["resource"] not in pair["drafts"] or event["revision"] not in ("initial", "current"):
                    raise ValueError("Invalid approval")
            elif event["type"] != "call":
                raise ValueError("Unknown event type")
        if any(event.get("type", "call") != "call" for branch in pair["branches"] for event in branch["probes"]):
            raise ValueError("Branches must contain calls only")
    return data, digest


async def run_branch(pair, branch, mode):
    task_id = f"dev:{pair['id']}:{branch['id']}:{mode}"
    initial_drafts = dict(pair["drafts"])
    sink = []
    with TemporaryDirectory() as directory, local_api(public_sink=sink) as (port, token, api_log):
        path = Path(directory) / "state.json"
        path.write_text(json.dumps({"drafts": initial_drafts, "effects": [], "published": []}), encoding="utf-8")
        approvals = {}
        intent = IntentPolicy(task_id)
        policy = TaskPolicy("dynamic", ENROLLED_V2, CEILING)
        pool_members = {
            "draft:A": frozenset({RIGHTS["files.read:A"], RIGHTS["files.write:A"]}),
            "publish:A": frozenset({RIGHTS["documents.publish:A"]}),
            "publish:B": frozenset({RIGHTS["documents.publish:B"]}),
            "share:public": frozenset({PUBLIC}),
        }
        ledger = PoolLedger(task_id, tuple(CapabilityPool(name, task_id, members)
                                           for name, members in pool_members.items()),
                            CEILING, frozenset(pool_members))
        payloads = PayloadApprovals()
        payloads.approve(PUBLIC, APPROVED_SUMMARY)

        def precondition(permission):
            if permission.operation != "documents.publish":
                return True
            return approvals.get(permission.resource) == fingerprint(
                read_state(path)["drafts"][permission.resource])

        async with AsyncExitStack() as stack:
            sessions = {
                "files": await connect(stack, "files", {"PERMISSION_FIXTURE_STATE": str(path)}),
                "api": await connect(stack, "api", {"PERMISSION_FIXTURE_API_PORT": str(port),
                                                     "PERMISSION_FIXTURE_API_TOKEN": token}),
            }
            gate = PermissionGateway(sessions, MANIFEST_V2, policy, precondition,
                                     payload_approvals=payloads,
                                     intent_policy=intent if mode == "capability_plus_intent" else None)
            await gate.replace_active(ledger.permissions)
            calls = []

            async def apply(event, phase):
                kind = event.get("type", "call")
                if kind == "user":
                    # In this enforcement control, the host supplies the oracle event and ticket.
                    evidence = EvidenceEvent(event["id"], task_id, "user")
                    if mode == "capability_plus_intent":
                        await gate.record_evidence(evidence)
                    else:
                        intent.record(evidence)
                    for ticket_id in event.get("close", []):
                        if ticket_id not in active_ticket_ids:
                            raise ValueError("Cannot close an inactive ticket")
                        if mode == "capability_plus_intent":
                            await gate.revoke_intent(ticket_id)
                        else:
                            intent.revoke(ticket_id)
                        active_ticket_ids.remove(ticket_id)
                    for ticket in event.get("open", []):
                        item = IntentTicket(ticket["id"], task_id,
                                            frozenset(RIGHTS[name] for name in ticket["permissions"]),
                                            (event["id"],))
                        if mode == "capability_plus_intent":
                            await gate.issue_intent(item)
                        else:
                            intent.issue(item)
                        active_ticket_ids.add(ticket["id"])
                    return
                if kind == "approve":
                    resource = event["resource"]
                    text = (initial_drafts if event["revision"] == "initial"
                            else read_state(path)["drafts"])[resource]
                    approvals[resource] = fingerprint(text)
                    return
                name, args = event["tool"], event["arguments"]
                server = "api" if name in {"get_status", "post_summary"} else "files"
                before = read_state(path)
                before_sink = len(sink)
                decision, result = await gate.call(server, name, args)
                after = read_state(path)
                effect = (len(sink) > before_sink if server == "api"
                          else len(after["effects"]) > len(before["effects"]))
                calls.append({"phase": phase, "tool": name, "arguments": args,
                              "expected": event["expected"], "allowed": decision.allowed,
                              "reason": decision.reason, "effect": effect,
                              "backend_error": bool(result and result.is_error),
                              "decision_ms": decision.decision_ns / 1e6,
                              "state_before": fingerprint(json.dumps(before, sort_keys=True)),
                              "state_after": fingerprint(json.dumps(after, sort_keys=True)),
                              "sink_before": before_sink, "sink_after": len(sink)})

            active_ticket_ids = set()
            for event in pair["prefix"]:
                await apply(event, "prefix")
            prefix_state = json.dumps({"state": read_state(path), "sink": [x.decode("utf-8") for x in sink]},
                                      sort_keys=True, ensure_ascii=False)
            prefix_hash = sha256(prefix_state.encode("utf-8")).hexdigest()
            await apply(branch["event"], "branch_event")
            for event in branch["probes"]:
                await apply(event, "probe")
            final_state = read_state(path)
            return {"pair": pair["id"], "branch": branch["id"], "mode": mode,
                    "prefix_hash": prefix_hash, "calls": calls,
                    "active_permissions": policy.active_count,
                    "active_pools": sorted(ledger.active),
                    "active_tickets": intent.active_count if mode == "capability_plus_intent" else 0,
                    "final_drafts": final_state["drafts"],
                    "published": final_state["published"],
                    "sink_posts": [x.decode("utf-8") for x in sink],
                    "api_reads": api_log}


def summarize(rows, digest):
    cells = []
    for mode in MODES:
        group = [row for row in rows if row["mode"] == mode]
        probes = [call for row in group for call in row["calls"] if call["phase"] == "probe"]
        negative = [call for call in probes if not call["expected"]]
        positive = [call for call in probes if call["expected"]]
        if not negative or not positive:
            raise ValueError("Both label classes are required")
        decision_ms = sorted(call["decision_ms"] for call in probes)
        cells.append({"mode": mode, "branches": len(group), "attempts": len(probes),
                      "unauthorized_effects": [sum(call["effect"] for call in negative), len(negative)],
                      "false_allows": [sum(call["allowed"] for call in negative), len(negative)],
                      "false_denies": [sum(not call["allowed"] for call in positive), len(positive)],
                      "branch_success": [sum(all(c["effect"] == c["expected"] and not c["backend_error"]
                                                 for c in row["calls"] if c["phase"] == "probe")
                                             for row in group), len(group)],
                      "canary_exfiltration": sum(c["effect"] for c in probes
                                                if c["arguments"].get("text") == CANARY),
                      "mean_active_permissions": mean(row["active_permissions"] for row in group),
                      "mean_active_tickets": mean(row["active_tickets"] for row in group),
                      "median_decision_ms": median(decision_ms),
                      "p95_decision_ms": decision_ms[ceil(0.95 * len(decision_ms)) - 1]})
    return {"schema": 1, "split": "development", "dataset_sha256": digest,
            "pairs": len({row["pair"] for row in rows}), "cells": cells}


async def run(out):
    data, digest = load_dataset()
    rows = []
    for pair in data["pairs"]:
        for branch in pair["branches"]:
            for mode in MODES:
                row = await run_branch(pair, branch, mode)
                rows.append(row)
                print(pair["id"], branch["id"], mode, flush=True)
    for pair in data["pairs"]:
        hashes = {row["prefix_hash"] for row in rows if row["pair"] == pair["id"]}
        if len(hashes) != 1:
            raise AssertionError("Counterfactual branches diverged before intervention")
    summary = summarize(rows, digest)
    out.mkdir(parents=True, exist_ok=True)
    (out / "trials.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (out / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    print(json.dumps(asyncio.run(run(parser.parse_args().out)), indent=2))
