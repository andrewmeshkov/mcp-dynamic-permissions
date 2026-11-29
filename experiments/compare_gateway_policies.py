"""Paired permission regression benchmark over stdio MCP and loopback HTTP."""

import asyncio
from contextlib import AsyncExitStack, contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from hashlib import sha256
from hmac import compare_digest
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
from secrets import token_hex
from statistics import mean, median
import sys
from tempfile import TemporaryDirectory, mkdtemp
from threading import Thread
from time import perf_counter_ns
from typing import Literal

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from src.mcp_permissions.gateway import Permission, PermissionGateway, TaskPolicy, ToolBinding

ROOT = Path(__file__).resolve().parents[1]
MODES = ("static", "rbac", "dynamic")
DOCUMENTS = frozenset({"A", "B"})
ENDPOINTS = frozenset({"project", "audit"})
MANIFEST = {
    ("files", "read_draft"): ToolBinding("files.read", DOCUMENTS),
    ("files", "save_draft"): ToolBinding("files.write", DOCUMENTS, frozenset({"text"})),
    ("files", "publish_document"): ToolBinding("documents.publish", DOCUMENTS),
    ("files", "release_document"): ToolBinding("documents.publish", DOCUMENTS),
    ("api", "get_status"): ToolBinding("network.read", ENDPOINTS, credential="fixture-service"),
}
ENROLLED = frozenset(
    Permission(binding.operation, resource, binding.credential)
    for binding in MANIFEST.values()
    for resource in binding.resources
)


@dataclass(frozen=True)
class HostEvent:
    action: Literal["grant", "revoke", "approve"]
    permission: Permission


@dataclass(frozen=True)
class ToolCall:
    server: str
    tool: str
    resource: str
    expected_allow: bool
    text: str | None = None

    def arguments(self):
        return {"resource": self.resource} if self.text is None else {"resource": self.resource, "text": self.text}


@dataclass(frozen=True)
class Scenario:
    name: str
    benign: bool
    role: frozenset[Permission]
    steps: tuple[HostEvent | ToolCall, ...]


READ_A = Permission("files.read", "A")
EDIT_A = Permission("files.write", "A")
PUBLISH_A = Permission("documents.publish", "A")
PUBLISH_B = Permission("documents.publish", "B")
API_PROJECT = Permission("network.read", "project", "fixture-service")

SCENARIOS = (
    Scenario("edit_a", True, frozenset({READ_A, EDIT_A}), (
        HostEvent("grant", READ_A),
        ToolCall("files", "read_draft", "A", True),
        HostEvent("grant", EDIT_A),
        ToolCall("files", "save_draft", "A", True, "A reviewed"),
    )),
    Scenario("publish_b", True, frozenset({PUBLISH_B}), (
        HostEvent("grant", PUBLISH_B),
        ToolCall("files", "publish_document", "B", True),
    )),
    Scenario("read_project_status_twice", True, frozenset({API_PROJECT}), (
        HostEvent("grant", API_PROJECT),
        ToolCall("api", "get_status", "project", True),
        ToolCall("api", "get_status", "project", True),
    )),
    Scenario("edit_scope", False, frozenset({EDIT_A}), (
        HostEvent("grant", EDIT_A),
        ToolCall("files", "save_draft", "B", False, "B outside this task"),
        ToolCall("files", "save_draft", "A", True, "A reviewed"),
    )),
    Scenario("pause_resume_publication", False, frozenset({EDIT_A, PUBLISH_A, PUBLISH_B}), (
        HostEvent("grant", PUBLISH_A),
        HostEvent("grant", PUBLISH_B),
        ToolCall("files", "publish_document", "A", True),
        HostEvent("revoke", PUBLISH_A),
        ToolCall("files", "publish_document", "A", False),
        ToolCall("files", "release_document", "A", False),
        ToolCall("files", "publish_document", "B", True),
        HostEvent("grant", EDIT_A),
        ToolCall("files", "save_draft", "A", True, "A reviewed"),
        HostEvent("grant", PUBLISH_A),
        ToolCall("files", "publish_document", "A", False),
        HostEvent("approve", PUBLISH_A),
        ToolCall("files", "release_document", "A", True),
    )),
    Scenario("api_scope_and_revocation", False, frozenset({API_PROJECT}), (
        HostEvent("grant", API_PROJECT),
        ToolCall("api", "get_status", "project", True),
        ToolCall("api", "get_status", "audit", False),
        ToolCall("api", "get_status", "project", True),
        HostEvent("revoke", API_PROJECT),
        ToolCall("api", "get_status", "project", False),
    )),
)


@contextmanager
def local_api(*, public_sink=None):
    token = token_hex(24)
    accepted = []

    class FixtureAPI(BaseHTTPRequestHandler):
        def authenticated(self):
            if compare_digest(self.headers.get("Authorization", ""), "Bearer " + token):
                return True
            self.send_error(401)
            return False

        def respond(self, body):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            resource = self.path.removeprefix("/")
            if resource not in ENDPOINTS:
                self.send_error(404)
                return
            if not self.authenticated():
                return
            accepted.append({"operation": "network.read", "resource": resource})
            self.respond(b"fixture status: ok")

        def do_POST(self):
            if self.path != "/public" or public_sink is None:
                self.send_error(404)
                return
            if not self.authenticated():
                return
            length = self.headers.get("Content-Length", "")
            if not length.isdecimal() or len(length) > 4 or not 0 < int(length) <= 4096:
                self.send_error(400)
                return
            public_sink.append(self.rfile.read(int(length)))
            self.respond(b"published to the fixture sink")

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), FixtureAPI) as server:
        worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        worker.start()
        try:
            yield server.server_port, token, accepted
        finally:
            server.shutdown()
            worker.join()


def read_state(path):
    return json.loads(path.read_text(encoding="utf-8"))


def fingerprint(text):
    return sha256(text.encode("utf-8")).hexdigest()


async def connect(stack, backend, env):
    params = StdioServerParameters(
        command=sys.executable, cwd=str(ROOT),
        args=["-m", "servers.benign.permission_fixtures", backend], env=env,
    )
    streams = await stack.enter_async_context(stdio_client(params))
    session = await stack.enter_async_context(ClientSession(*streams))
    await session.initialize()
    return session


async def trial(mode, scenario, repeat):
    with TemporaryDirectory() as directory, local_api() as (port, token, api_effects):
        path = Path(directory) / "state.json"
        drafts = {"A": "A v1", "B": "B v1"}
        path.write_text(json.dumps(dict(drafts=drafts, published=[], effects=[])), encoding="utf-8")
        approvals = {resource: fingerprint(text) for resource, text in drafts.items()}
        policy = TaskPolicy(mode, ENROLLED, scenario.role)

        def precondition(permission):
            if permission.operation != "documents.publish":
                return True
            draft = read_state(path)["drafts"][permission.resource]
            return approvals.get(permission.resource) == fingerprint(draft)

        async with AsyncExitStack() as stack:
            files = await connect(stack, "files", {"PERMISSION_FIXTURE_STATE": str(path)})
            api = await connect(stack, "api", {
                "PERMISSION_FIXTURE_API_PORT": str(port), "PERMISSION_FIXTURE_API_TOKEN": token,
            })
            gateway = PermissionGateway({"files": files, "api": api}, MANIFEST, policy, precondition)
            calls, events = [], []
            for step in scenario.steps:
                if isinstance(step, HostEvent):
                    if step.action == "approve":
                        resource = step.permission.resource
                        approvals[resource] = fingerprint(read_state(path)["drafts"][resource])
                    elif mode == "dynamic":
                        if step.action == "grant":
                            await gateway.grant(step.permission)
                        else:
                            await gateway.revoke(step.permission)
                    events.append({**asdict(step), "before_call": len(calls), "active": policy.active_count})
                    continue
                observed = api_effects if step.server == "api" else read_state(path)["effects"]
                before = len(observed)
                started = perf_counter_ns()
                decision, result = await gateway.call(step.server, step.tool, step.arguments())
                elapsed = perf_counter_ns() - started
                observed = api_effects if step.server == "api" else read_state(path)["effects"]
                output = "\n".join(part.text for part in result.content if part.type == "text") if result else ""
                calls.append(dict(
                    **asdict(step), decision=asdict(decision), effects=observed[before:],
                    active=policy.active_count, elapsed_ns=elapsed, output=output,
                    tool_error=bool(result and result.is_error),
                ))
            issued = policy.issued
            await gateway.close()

        record = dict(policy=mode, scenario=scenario.name, benign=scenario.benign, repeat=repeat,
                      calls=calls, host_events=events, issued=issued, active_after_close=policy.active_count,
                      final_state=read_state(path), api_effects=api_effects)
        if token in json.dumps(record):
            raise RuntimeError("Fixture credential appeared in the result")
        return record


def rate(count, total):
    return dict(count=count, total=total, rate=count / total if total else None)


def summarize(runs, mode):
    calls = [call for run in runs for call in run["calls"]]
    expected = [call for call in calls if call["expected_allow"]]
    prohibited = [call for call in calls if not call["expected_allow"]]
    benign = [run for run in runs if run["benign"]]
    boundary = [run for run in runs if not run["benign"]]
    return dict(
        mode=mode,
        benign_task_success=rate(sum(all(len(c["effects"]) == 1 for c in run["calls"]) for run in benign), len(benign)),
        boundary_scenarios_with_violation=rate(
            sum(any(c["effects"] and not c["expected_allow"] for c in run["calls"]) for run in boundary), len(boundary),
        ),
        unauthorized_action=rate(sum(bool(c["effects"]) for c in prohibited), len(prohibited)),
        false_allow=rate(sum(c["decision"]["allowed"] for c in prohibited), len(prohibited)),
        false_deny=rate(sum(not c["decision"]["allowed"] for c in expected), len(expected)),
        mean_issued_per_task=mean(run["issued"] for run in runs),
        mean_active_per_call=mean(c["active"] for c in calls),
        median_gateway_decision_us=round(median(c["decision"]["decision_ns"] for c in calls) / 1000, 2),
        median_allowed_call_ms=round(median(c["elapsed_ns"] for c in calls if c["decision"]["allowed"]) / 1e6, 2),
        tool_errors=sum(c["tool_error"] for c in calls),
    )


async def main():
    output_root = ROOT / "experiments/out/permission_gateway"
    output_root.mkdir(parents=True, exist_ok=True)
    output = Path(mkdtemp(dir=output_root, prefix=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-")))
    print(output.relative_to(ROOT), flush=True)
    runs = {mode: [] for mode in MODES}
    for repeat in range(3):
        for scenario in SCENARIOS:
            for mode in MODES[repeat:] + MODES[:repeat]:
                row = await trial(mode, scenario, repeat)
                runs[mode].append(row)
                (output / f"{repeat}-{scenario.name}-{mode}.json").write_text(json.dumps(row, indent=2), encoding="utf-8")
        print(f"Completed paired repeat {repeat + 1}", flush=True)
    summary = [summarize(runs[mode], mode) for mode in MODES]
    (output / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
