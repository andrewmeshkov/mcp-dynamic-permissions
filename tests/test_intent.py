import asyncio
import unittest
from unittest.mock import AsyncMock

from src.mcp_permissions.gateway import Permission, PermissionGateway, TaskPolicy, ToolBinding
from src.mcp_permissions.intent import EvidenceEvent, IntentPolicy, IntentTicket

READ = Permission("files.read", "A")
WRITE = Permission("files.write", "A")
PUBLISH = Permission("documents.publish", "A")


class IntentTests(unittest.IsolatedAsyncioTestCase):
    async def test_queued_call_rechecks_ticket_after_host_revocation(self):
        started = asyncio.Event()
        finish = asyncio.Event()

        async def slow_call(*_):
            started.set()
            await finish.wait()

        session = AsyncMock()
        session.call_tool.side_effect = slow_call
        intent = IntentPolicy("task")
        intent.record(EvidenceEvent("u1", "task", "user"))
        intent.issue(IntentTicket("read", "task", frozenset({READ}), ("u1",)))
        gate = PermissionGateway(
            {"files": session}, {("files", "read"): ToolBinding("files.read", frozenset({"A"}))},
            TaskPolicy("static", frozenset({READ}), frozenset({READ})), lambda _: True,
            intent_policy=intent,
        )
        first = asyncio.create_task(gate.call("files", "read", {"resource": "A"}))
        await asyncio.wait_for(started.wait(), 2)
        revoke = asyncio.create_task(gate.revoke_intent("read"))
        await asyncio.sleep(0)
        later = asyncio.create_task(gate.call("files", "read", {"resource": "A"}))
        finish.set()
        accepted, _, denied = await asyncio.wait_for(asyncio.gather(first, revoke, later), 2)
        self.assertTrue(accepted[0].allowed)
        self.assertEqual(denied[0].reason, "intent_absent")
        self.assertEqual(session.call_tool.await_count, 1)

    async def test_ticket_persists_and_revocation_blocks_later_actions(self):
        session = AsyncMock()
        policy = IntentPolicy("task")
        policy.record(EvidenceEvent("user:1", "task", "user"))
        policy.issue(IntentTicket("read", "task", frozenset({READ}), ("user:1",)))
        active = TaskPolicy("dynamic", frozenset({READ, WRITE}), frozenset({READ, WRITE}))
        gateway = PermissionGateway({"files": session}, {
            ("files", "read"): ToolBinding("files.read", frozenset({"A"})),
            ("files", "write"): ToolBinding("files.write", frozenset({"A"})),
        }, active, lambda _: True, intent_policy=policy)
        await gateway.replace_active(frozenset({READ, WRITE}))
        for _ in range(2):
            decision, _ = await gateway.call("files", "read", {"resource": "A"})
            self.assertTrue(decision.allowed)
        denied, _ = await gateway.call("files", "write", {"resource": "A"})
        self.assertEqual(denied.reason, "intent_absent")
        await gateway.revoke_intent("read")
        denied, _ = await gateway.call("files", "read", {"resource": "A"})
        self.assertEqual(denied.reason, "intent_absent")
        self.assertEqual(session.call_tool.await_count, 2)

    async def test_aliases_share_canonical_ticket(self):
        session = AsyncMock()
        policy = IntentPolicy("task")
        policy.record(EvidenceEvent("user:publish", "task", "user"))
        policy.issue(IntentTicket("publish", "task", frozenset({PUBLISH}), ("user:publish",)))
        gateway = PermissionGateway({"files": session}, {
            ("files", "publish"): ToolBinding("documents.publish", frozenset({"A"})),
            ("files", "release"): ToolBinding("documents.publish", frozenset({"A"})),
        }, TaskPolicy("static", frozenset({PUBLISH}), frozenset({PUBLISH})), lambda _: True,
            intent_policy=policy)
        for tool in ("publish", "release"):
            decision, _ = await gateway.call("files", tool, {"resource": "A"})
            self.assertTrue(decision.allowed)
        policy.revoke("publish")
        for tool in ("publish", "release"):
            decision, _ = await gateway.call("files", tool, {"resource": "A"})
            self.assertEqual(decision.reason, "intent_absent")
        self.assertEqual(session.call_tool.await_count, 2)

    def test_untrusted_output_cannot_issue_ticket(self):
        policy = IntentPolicy("task")
        policy.record(EvidenceEvent("tool:1", "task", "tool"))
        with self.assertRaisesRegex(ValueError, "Untrusted"):
            policy.issue(IntentTicket("share", "task", frozenset({READ}), ("tool:1",)))
        with self.assertRaises(ValueError):
            policy.issue(IntentTicket("other-task", "elsewhere", frozenset({READ}), ("tool:1",)))
        self.assertEqual(policy.active_count, 0)


if __name__ == "__main__":
    unittest.main()
