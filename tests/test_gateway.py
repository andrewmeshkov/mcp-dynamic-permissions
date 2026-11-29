import asyncio
import unittest
from unittest.mock import AsyncMock

from mcp.types import CallToolResult, TextContent

from src.mcp_permissions.gateway import PayloadApprovals, Permission, PermissionGateway, TaskPolicy, ToolBinding

READ_A = Permission("read", "A")
READ_B = Permission("read", "B")
POST = Permission("publish", "public", "test-connector")


def dynamic(*rights):
    grantable = frozenset(rights)
    return TaskPolicy("dynamic", grantable, grantable)


class GatewayTests(unittest.IsolatedAsyncioTestCase):
    async def test_revocation_orders_inflight_and_later_calls(self):
        started = asyncio.Event()
        finish = asyncio.Event()

        async def tool(*args):
            started.set()
            await finish.wait()
            return CallToolResult(content=[TextContent(text="done")])

        session = AsyncMock()
        session.call_tool.side_effect = tool
        manifest = {("files", "read"): ToolBinding("read", frozenset({"A"}))}
        gate = PermissionGateway({"files": session}, manifest, dynamic(READ_A), lambda _: True)
        await gate.grant(READ_A)
        first = asyncio.create_task(gate.call("files", "read", {"resource": "A"}))
        await asyncio.wait_for(started.wait(), 2)
        revocation = asyncio.create_task(gate.revoke(READ_A))
        await asyncio.sleep(0)
        self.assertFalse(revocation.done())
        later = asyncio.create_task(gate.call("files", "read", {"resource": "A"}))
        finish.set()
        accepted, _, denied = await asyncio.wait_for(asyncio.gather(first, revocation, later), 2)
        self.assertTrue(accepted[0].allowed)
        self.assertEqual(denied[0].reason, "permission_inactive")
        self.assertEqual(session.call_tool.await_count, 1)

    async def test_closing_one_task_does_not_change_another(self):
        session = AsyncMock()
        manifest = {("files", "read"): ToolBinding("read", frozenset({"A", "B"}))}
        a = PermissionGateway({"files": session}, manifest, dynamic(READ_A), lambda _: True)
        b = PermissionGateway({"files": session}, manifest, dynamic(READ_B), lambda _: True)
        await a.grant(READ_A)
        await b.grant(READ_B)
        with self.assertRaises(ValueError):
            await a.grant(READ_B)
        await a.close()
        with self.assertRaises(ValueError):
            await a.grant(READ_A)
        denied, _ = await a.call("files", "read", {"resource": "B"})
        allowed, _ = await b.call("files", "read", {"resource": "B"})
        self.assertFalse(denied.allowed)
        self.assertTrue(allowed.allowed)
        self.assertEqual(session.call_tool.await_count, 1)

    async def test_required_view_rejects_missing_views_and_discards_other_channels(self):
        session = AsyncMock()
        session.call_tool.return_value = CallToolResult(
            content=[TextContent(text="internal-value")],
            meta={"debug": "internal-value"},
            structured_content={"status": "ready", "internal": "internal-value"},
        )
        gate = PermissionGateway(
            {"files": session},
            {("files", "read"): ToolBinding("read", frozenset({"A", "B"}), result_view_required=True)},
            dynamic(READ_A, READ_B), lambda _: True, result_views={READ_A: ("status",)},
        )
        await gate.grant(READ_A)
        await gate.grant(READ_B)
        decision, result = await gate.call("files", "read", {"resource": "A"})
        self.assertTrue(decision.allowed)
        self.assertEqual(result.structured_content, {"status": "ready"})
        self.assertNotIn("internal-value", result.model_dump_json())
        denied, result = await gate.call("files", "read", {"resource": "B"})
        self.assertEqual(denied.reason, "result_view_required")
        self.assertIsNone(result)
        self.assertEqual(session.call_tool.await_count, 1)
        session.call_tool.side_effect = RuntimeError("internal-value")
        _, result = await gate.call("files", "read", {"resource": "A"})
        self.assertTrue(result.is_error)
        self.assertNotIn("internal-value", result.model_dump_json())

    async def test_authorized_bytes_do_not_override_revocation(self):
        session = AsyncMock()
        approval = PayloadApprovals()
        approval.approve(POST, "approved")
        binding = ToolBinding("publish", frozenset({"public"}), frozenset({"text"}),
                              credential="test-connector", approval_field="text")
        gate = PermissionGateway(
            {"sink": session}, {("sink", "post"): binding, ("sink", "release"): binding},
            dynamic(POST), lambda _: True, payload_approvals=approval,
        )
        await gate.grant(POST)
        for name in ("post", "release"):
            approved, _ = await gate.call("sink", name, {"resource": "public", "text": "approved"})
            extra, _ = await gate.call("sink", name, {"resource": "public", "text": "approved "})
            self.assertTrue(approved.allowed)
            self.assertEqual(extra.reason, "payload_not_approved")
        await gate.revoke(POST)
        paused, _ = await gate.call("sink", "release", {"resource": "public", "text": "approved"})
        self.assertEqual(paused.reason, "permission_inactive")
        self.assertEqual(session.call_tool.await_count, 2)

    def test_alias_cannot_silently_omit_required_view(self):
        session = AsyncMock()
        with self.assertRaisesRegex(ValueError, "same view and approval"):
            PermissionGateway(
                {"files": session}, {
                    ("files", "a"): ToolBinding("read", frozenset({"A"}), result_view_required=True),
                    ("files", "b"): ToolBinding("read", frozenset({"B"})),
                }, dynamic(READ_A, READ_B), lambda _: True,
            )


if __name__ == "__main__":
    unittest.main()
