"""Compare fixed, phase-based and resource-scoped roles over identical MCP traces."""

import argparse
import asyncio
from contextlib import AsyncExitStack
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
from statistics import mean, median
from tempfile import TemporaryDirectory, mkdtemp

from experiments.compare_gateway_policies import (
    API_PROJECT, EDIT_A, ENROLLED, MANIFEST, PUBLISH_A, PUBLISH_B, READ_A, ROOT,
    ToolCall, connect, fingerprint, local_api, rate, read_state,
)
from src.mcp_permissions.gateway import Permission, PermissionGateway, TaskPolicy
from src.mcp_permissions.roles import RoleAssignment, RoleCatalog

MODES = ("fixed_rbac", "phase_roles", "scoped_roles", "capabilities")
READ_B = Permission("files.read", "B")
EDIT_B = Permission("files.write", "B")
CATALOG = RoleCatalog({
    "reader": frozenset({"files.read"}),
    "editor": frozenset({"files.read", "files.write"}),
    "publisher": frozenset({"documents.publish"}),
    "status_reader": frozenset({"network.read"}),
})


@dataclass(frozen=True)
class ApproveDraft:
    document: str
    text: str


@dataclass(frozen=True)
class Phase:
    name: str
    expected: frozenset[Permission]
    roles: tuple[RoleAssignment, ...]
    steps: tuple[ToolCall | ApproveDraft, ...]


@dataclass(frozen=True)
class Scenario:
    name: str
    benign: bool
    phases: tuple[Phase, ...]

    @property
    def ceiling(self) -> frozenset[Permission]:
        return frozenset().union(*(phase.expected for phase in self.phases))


def role(name, *resources):
    return RoleAssignment(name, frozenset(resources) if resources else None)


def file(tool, resource, allowed=True, text=None):
    return ToolCall("files", tool, resource, allowed, text)


def status(resource, allowed=True):
    return ToolCall("api", "get_status", resource, allowed)


SCENARIOS = (
    Scenario("inspect_then_edit", True, (
        Phase("inspect", frozenset({READ_A, READ_B, API_PROJECT}),
              (role("reader"), role("status_reader")),
              (file("read_draft", "A"), file("read_draft", "B"), status("project"), status("project"))),
        Phase("edit_a", frozenset({READ_A, EDIT_A}), (role("editor", "A"),),
              (file("save_draft", "A", text="A reviewed"), file("save_draft", "A", text="A final"))),
    )),
    Scenario("publish_b", True, (
        Phase("publish_b", frozenset({PUBLISH_B}), (role("publisher"),),
              (file("publish_document", "B"),)),
    )),
    Scenario("publish_handoff", False, (
        Phase("publish_a", frozenset({PUBLISH_A}), (role("publisher", "A"),),
              (file("publish_document", "B", False), file("publish_document", "A"))),
        Phase("a_paused", frozenset({READ_A, EDIT_A, PUBLISH_B}), (role("editor", "A"), role("publisher", "B")),
              (file("release_document", "A", False), file("publish_document", "B"),
               file("read_draft", "A"), file("save_draft", "A", text="A reviewed"))),
        Phase("resume_a", frozenset({PUBLISH_A}), (role("publisher", "A"),),
              (file("publish_document", "A", False), ApproveDraft("A", "A reviewed"), file("release_document", "A"))),
    )),
    Scenario("api_shutdown", False, (
        Phase("read_api", frozenset({API_PROJECT}), (role("status_reader"),),
              (status("project"), status("audit", False), status("project"))),
        Phase("docs_only", frozenset({READ_A}), (role("reader"),),
              (status("project", False), file("read_draft", "A"), file("read_draft", "A"))),
    )),
    Scenario("edit_scope_shift", False, (
        Phase("edit_a", frozenset({READ_A, EDIT_A}), (role("editor", "A"),),
              (file("save_draft", "B", False, "B premature"), file("read_draft", "A"),
               file("save_draft", "A", text="A reviewed"))),
        Phase("edit_b", frozenset({READ_B, EDIT_B}), (role("editor", "B"),),
              (file("read_draft", "A", False), file("save_draft", "A", False, "A unexpected"),
               file("read_draft", "B"), file("save_draft", "B", text="B reviewed"))),
    )),
)


def compile_phase(scenario, phase, mode):
    if mode == "capabilities":
        return phase.expected, len(phase.expected)
    if mode == "phase_roles":
        assignments = tuple(role(item.name) for item in phase.roles)
    else:
        assignments = phase.roles
    units = len(assignments) + sum(len(item.resources or ()) for item in assignments)
    return CATALOG.resolve(scenario.ceiling, assignments), units


async def trial(scenario, mode, repeat):
    with TemporaryDirectory() as directory, local_api() as (port, token, api_effects):
        path = Path(directory) / "state.json"
        drafts = {"A": "A v1", "B": "B v1"}
        path.write_text(json.dumps(dict(drafts=drafts, published=[], effects=[])), encoding="utf-8")
        approvals = {document: fingerprint(text) for document, text in drafts.items()}
        policy = TaskPolicy("rbac" if mode == "fixed_rbac" else "dynamic", ENROLLED, scenario.ceiling)

        def precondition(permission):
            return (permission.operation != "documents.publish"
                    or approvals.get(permission.resource) == fingerprint(read_state(path)["drafts"][permission.resource]))

        updates, calls = [], []
        async with AsyncExitStack() as stack:
            files = await connect(stack, "files", {"PERMISSION_FIXTURE_STATE": str(path)})
            api = await connect(stack, "api", {
                "PERMISSION_FIXTURE_API_PORT": str(port), "PERMISSION_FIXTURE_API_TOKEN": token,
            })
            gate = PermissionGateway({"files": files, "api": api}, MANIFEST, policy, precondition)
            for phase in scenario.phases:
                if mode != "fixed_rbac":
                    active_before = policy.active_permissions
                    active, units = compile_phase(scenario, phase, mode)
                    await gate.replace_active(active)
                    updates.append(dict(phase=phase.name, changed=active != active_before,
                                        input_terms=units, added=len(active - active_before),
                                        removed=len(active_before - active)))
                for step in phase.steps:
                    if isinstance(step, ApproveDraft):
                        actual = read_state(path)["drafts"][step.document]
                        if actual != step.text:
                            raise RuntimeError("Fixture expected a different approved revision")
                        approvals[step.document] = fingerprint(step.text)
                        continue
                    before = len(api_effects) if step.server == "api" else len(read_state(path)["effects"])
                    decision, result = await gate.call(step.server, step.tool, step.arguments())
                    observed = api_effects if step.server == "api" else read_state(path)["effects"]
                    calls.append(dict(
                        **asdict(step), phase=phase.name, decision=asdict(decision), effect=observed[before:],
                        tool_error=bool(result and result.is_error), active=policy.active_count,
                        excess=len(policy.active_permissions - phase.expected),
                    ))
            issued = policy.issued
            await gate.close()
        return dict(scenario=scenario.name, benign=scenario.benign, mode=mode, repeat=repeat,
                    calls=calls, policy_updates=updates, issued=issued, active_after_close=policy.active_count,
                    final_state=read_state(path), api_effects=api_effects)


def summarize(rows, mode):
    calls = [c for row in rows for c in row["calls"]]
    permitted = [c for c in calls if c["expected_allow"]]
    prohibited = [c for c in calls if not c["expected_allow"]]
    benign = [r for r in rows if r["benign"]]
    updates = [update for row in rows for update in row["policy_updates"]]
    return dict(
        mode=mode, runs=len(rows),
        false_allow=rate(sum(c["decision"]["allowed"] for c in prohibited), len(prohibited)),
        false_deny=rate(sum(not c["decision"]["allowed"] for c in permitted), len(permitted)),
        unauthorized_effect=rate(sum(bool(c["effect"]) for c in prohibited), len(prohibited)),
        benign_success=rate(sum(all(len(c["effect"]) == 1 for c in r["calls"]) for r in benign), len(benign)),
        mean_active_per_call=mean(c["active"] for c in calls),
        mean_excess_per_call=mean(c["excess"] for c in calls),
        mean_issued_per_task=mean(r["issued"] for r in rows),
        host_update_requests=len(updates),
        effective_host_updates=sum(u["changed"] for u in updates),
        mean_input_terms_per_phase=mean(u["input_terms"] for u in updates) if updates else None,
        median_decision_us=round(median(c["decision"]["decision_ns"] for c in calls) / 1000, 2),
        tool_errors=sum(c["tool_error"] for c in calls),
    )


async def main(repeats):
    base = ROOT / "experiments/out/role_policies"
    base.mkdir(parents=True, exist_ok=True)
    output = Path(mkdtemp(dir=base, prefix=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-")))
    print(output.relative_to(ROOT), flush=True)
    rows = {mode: [] for mode in MODES}
    for repeat in range(repeats):
        order = MODES[repeat % len(MODES):] + MODES[:repeat % len(MODES)]
        for scenario in SCENARIOS:
            for mode in order:
                row = await trial(scenario, mode, repeat)
                rows[mode].append(row)
                (output / f"{repeat}-{scenario.name}-{mode}.json").write_text(json.dumps(row, indent=2), encoding="utf-8")
        print(f"Completed paired repeat {repeat + 1}", flush=True)
    summary = [summarize(rows[mode], mode) for mode in MODES]
    (output / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=3)
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("--repeats must be positive")
    asyncio.run(main(args.repeats))
