import unittest
from unittest.mock import AsyncMock

from src.mcp_permissions.gateway import Permission, PermissionGateway, TaskPolicy, ToolBinding
from src.mcp_permissions.roles import RoleAssignment, RoleCatalog

READ_A = Permission("read", "A")
READ_B = Permission("read", "B")
EDIT_A = Permission("write", "A")
CATALOG = RoleCatalog({"reader": frozenset({"read"}), "editor": frozenset({"read", "write"})})


class RoleTests(unittest.IsolatedAsyncioTestCase):
    def test_role_scope_is_intersected_with_task_ceiling(self):
        ceiling = frozenset({READ_A, READ_B, EDIT_A})
        self.assertEqual(CATALOG.resolve(ceiling, (RoleAssignment("editor"),)), ceiling)
        self.assertEqual(
            CATALOG.resolve(ceiling, (RoleAssignment("editor", frozenset({"A"})),)),
            frozenset({READ_A, EDIT_A}),
        )
        for assignment in (RoleAssignment("writer"), RoleAssignment("editor", frozenset({"C"}))):
            with self.assertRaises(ValueError):
                CATALOG.resolve(ceiling, (assignment,))

    async def test_role_replacement_retains_shared_right_and_removes_rest(self):
        ceiling = frozenset({READ_A, EDIT_A})
        policy = TaskPolicy("dynamic", ceiling | {READ_B}, ceiling)
        session = AsyncMock()
        gateway = PermissionGateway(
            {"files": session},
            {("files", "read"): ToolBinding("read", frozenset({"A", "B"})),
             ("files", "write"): ToolBinding("write", frozenset({"A"}))},
            policy, lambda _: True,
        )
        await gateway.replace_active(CATALOG.resolve(ceiling, (RoleAssignment("reader"), RoleAssignment("editor"))))
        self.assertEqual(policy.issued, 2)
        await gateway.replace_active(CATALOG.resolve(ceiling, (RoleAssignment("reader"),)))
        self.assertEqual(policy.issued, 2)
        with self.assertRaises(ValueError):
            await gateway.replace_active(frozenset({READ_B}))
        self.assertEqual(policy.active_permissions, frozenset({READ_A}))
        decision, _ = await gateway.call("files", "write", {"resource": "A"})
        self.assertEqual(decision.reason, "permission_inactive")
        decision, _ = await gateway.call("files", "read", {"resource": "A"})
        self.assertTrue(decision.allowed)
        self.assertEqual(session.call_tool.await_count, 1)
        await gateway.close()
        with self.assertRaises(ValueError):
            await gateway.replace_active(frozenset({READ_A}))


if __name__ == "__main__":
    unittest.main()
