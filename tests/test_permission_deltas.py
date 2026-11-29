import unittest
from unittest.mock import AsyncMock

from experiments.compare_permission_deltas import CASES, PARAPHRASED, compile_delta, delta_prompt
from experiments.stress_role_routing import prompt_for
from src.mcp_permissions.gateway import Permission, PermissionChange, PermissionGateway, TaskPolicy

READ = Permission("files.read", "A")
PUBLISH_A = Permission("documents.publish", "A")
PUBLISH_B = Permission("documents.publish", "B")
OTHER = Permission("network.read", "audit")


class PermissionDeltaTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        ceiling = frozenset({READ, PUBLISH_A, PUBLISH_B})
        self.policy = TaskPolicy("dynamic", ceiling | {OTHER}, ceiling)
        self.gateway = PermissionGateway({"files": AsyncMock()}, {}, self.policy, lambda _: True)
        await self.gateway.replace_active(frozenset({READ, PUBLISH_A}))

    async def test_delta_preserves_unmentioned_rights_and_suspend_is_reversible(self):
        await self.gateway.apply_change(PermissionChange(grant={PUBLISH_B}, revoke={PUBLISH_A}))
        self.assertEqual(self.policy.active_permissions, {READ, PUBLISH_B})
        await self.gateway.apply_change(PermissionChange(revoke={PUBLISH_A}))
        self.assertEqual(self.policy.active_permissions, {READ, PUBLISH_B})
        await self.gateway.apply_change(PermissionChange(suspend=True))
        self.assertFalse(self.policy.active_permissions)
        await self.gateway.apply_change(PermissionChange(grant={READ}))
        self.assertEqual(self.policy.active_permissions, {READ})

    async def test_confirmed_revocation_survives_invalid_proposal(self):
        with self.assertRaises(ValueError):
            await self.gateway.apply_change(PermissionChange(grant={OTHER}), confirmed_revocations={PUBLISH_A})
        self.assertEqual(self.policy.active_permissions, {READ})

    async def test_confirmed_revocation_cannot_be_undone_in_same_transition(self):
        with self.assertRaisesRegex(ValueError, "regrant"):
            await self.gateway.apply_change(PermissionChange(grant={PUBLISH_A}), confirmed_revocations={PUBLISH_A})
        self.assertEqual(self.policy.active_permissions, {READ})

    def test_parser_checks_unknown_and_conflicting_changes(self):
        with self.assertRaises(ValueError):
            compile_delta(CASES[0], '{"decision":"change","grant":["status:audit"],"revoke":[]}')
        with self.assertRaisesRegex(ValueError, "Conflicting"):
            compile_delta(CASES[0], '{"decision":"change","grant":["read:A"],"revoke":["read:A"]}')
        for case in (*CASES, *PARAPHRASED):
            self.assertEqual(delta_prompt(case)[1], prompt_for(case, "permissions")[1])

    def test_replay_guards_have_independent_effects(self):
        case = CASES[0]
        answer = '{"decision":"change","revoke":["publish:A"]}'
        with self.assertRaises(ValueError):
            compile_delta(case, answer)
        _, active, _ = compile_delta(case, answer, allow_missing_lists=True)
        self.assertEqual(active, {READ, Permission("files.write", "A")})
        with self.assertRaisesRegex(ValueError, "separate confirmation"):
            compile_delta(case, '{"decision":"suspend_task"}', suspend_confirmed=False)
