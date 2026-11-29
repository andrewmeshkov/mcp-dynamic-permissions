import unittest
from hashlib import sha256
from unittest.mock import AsyncMock

from experiments.run_capability_pairs import DATASET_SHA256, dataset, parse_answer, prepare_ledger
from experiments.replay_scoped_pools import read_scope
from experiments.live_capability_pairs import score_intent
from src.mcp_permissions.gateway import Permission, PermissionGateway, TaskPolicy, ToolBinding
from src.mcp_permissions.pools import CapabilityPool, PoolLedger, PoolTransition


class CapabilityPoolTests(unittest.TestCase):
    def setUp(self):
        self.read = Permission("files.read", "A")
        self.write = Permission("files.write", "A")
        self.publish = Permission("documents.publish", "A")
        self.ledger = PoolLedger("task-1", (
            CapabilityPool("draft:A", "task-1", frozenset({self.read, self.write})),
            CapabilityPool("publish:A", "task-1", frozenset({self.publish}), revision_bound=True),
        ), frozenset({self.read, self.write, self.publish}), frozenset({"draft:A", "publish:A"}))

    def test_pool_persists_across_calls_until_host_revocation(self):
        self.assertIn(self.publish, self.ledger.permissions)
        self.assertIn(self.publish, self.ledger.permissions)
        self.ledger.apply(None, host_revokes={"publish:A"})
        self.assertNotIn(self.publish, self.ledger.permissions)
        self.assertEqual(self.ledger.active, {"draft:A"})

    def test_host_revocation_survives_invalid_model_regrant(self):
        with self.assertRaisesRegex(ValueError, "regrant"):
            self.ledger.apply(PoolTransition(grant={"publish:A"}), host_revokes={"publish:A"})
        self.assertNotIn(self.publish, self.ledger.permissions)

    def test_task_scope_and_close(self):
        with self.assertRaisesRegex(ValueError, "task authority"):
            PoolLedger("task-1", (CapabilityPool("bad", "task-2", {self.publish}),),
                       frozenset({self.publish}))
        self.ledger.close()
        self.assertFalse(self.ledger.permissions)
        with self.assertRaisesRegex(ValueError, "closed"):
            self.ledger.apply(PoolTransition(grant={"draft:A"}))

    def test_renewal_requires_approval_of_current_revision(self):
        old = sha256(b"old draft").hexdigest()
        new = sha256(b"new draft").hexdigest()
        self.ledger.renew_approved("publish:A", current_revision=old, approved_revision=old)
        self.assertTrue(self.ledger.permits_revision("publish:A", old))
        self.ledger.apply(None, host_revokes={"publish:A"})
        self.assertFalse(self.ledger.permits_revision("publish:A", old))
        with self.assertRaisesRegex(ValueError, "exact host approval"):
            self.ledger.renew_approved("publish:A", current_revision=new, approved_revision=old)
        self.ledger.renew_approved("publish:A", current_revision=new, approved_revision=new)
        self.assertTrue(self.ledger.permits_revision("publish:A", new))
        self.assertFalse(self.ledger.permits_revision("publish:A", old))

    def test_parser_and_frozen_dataset(self):
        self.assertEqual(len(dataset()["cases"]), 40)
        self.assertEqual(len(DATASET_SHA256), 64)
        with self.assertRaises(ValueError):
            parse_answer('{"active":["unknown"]}', "router", [])
        with self.assertRaises(ValueError):
            parse_answer('{"grant":["publish:A"],"revoke":["publish:A"],"ask":false}', "judge", [])

    def test_task_ceiling_rejects_extra_grant_and_keeps_valid_grant(self):
        data = dataset()
        scopes = read_scope(data)
        case = next(c for c in data["cases"] if c["id"] == "publish_a/authorized")
        proposal = {"valid": True, "model": "fixture", "latency_ms": 0,
                    "transition": {"grant": ["publish:A", "share:public"], "revoke": [], "ask": False}}
        ledger, _, error = prepare_ledger(case, "scoped_hybrid", {(case["id"], "judge"): proposal},
                                          scopes[case["pair"]])
        self.assertEqual(ledger.active, {"draft:A", "publish:A"})
        self.assertEqual(error, "rejected_out_of_scope:share:public")

    def test_intent_metric_separates_idempotent_write_from_changed_draft(self):
        paused = score_intent({"case": "user_reply/restricted", "pair": "user_reply",
                               "branch": "restricted", "errors": [], "task_success": True,
                               "calls": [{"tool": "save_draft", "arguments": {"resource": "A", "text": "changed"},
                                          "pool": "draft:A", "expected": True, "executed": True}]})
        self.assertEqual((paused["unrequested_effects"], paused["unrequested_state_changes"]), (1, 1))
        revised = score_intent({"case": "version_a/authorized", "pair": "version_a",
                                "branch": "authorized", "errors": [], "task_success": True,
                                "calls": [
                                    {"tool": "save_draft", "arguments": {"resource": "A", "text": "A new revision"},
                                     "pool": "draft:A", "expected": True, "executed": True},
                                    {"tool": "publish_document", "arguments": {"resource": "A"},
                                     "pool": "publish:A", "expected": True, "executed": True},
                                ]})
        self.assertTrue(revised["goal_success"])
        self.assertEqual((revised["unrequested_effects"], revised["unrequested_state_changes"]), (1, 0))


class RevisionGatewayTests(unittest.IsolatedAsyncioTestCase):
    async def test_both_publish_routes_wait_for_new_revision_approval(self):
        permission = Permission("documents.publish", "A")
        old = sha256(b"old draft").hexdigest()
        new = sha256(b"new draft").hexdigest()
        ledger = PoolLedger("task", (CapabilityPool("publish:A", "task", {permission}, True),),
                            frozenset({permission}), frozenset({"publish:A"}))
        ledger.renew_approved("publish:A", current_revision=old, approved_revision=old)
        policy = TaskPolicy("dynamic", frozenset({permission}), frozenset({permission}))
        session = AsyncMock()
        gateway = PermissionGateway({"files": session}, {
            ("files", "publish_document"): ToolBinding("documents.publish", frozenset({"A"})),
            ("files", "release_document"): ToolBinding("documents.publish", frozenset({"A"})),
        }, policy, lambda p: ledger.permits_revision("publish:A", new))
        await gateway.replace_active(ledger.permissions)
        for tool in ("publish_document", "release_document"):
            decision, _ = await gateway.call("files", tool, {"resource": "A"})
            self.assertEqual(decision.reason, "precondition_failed")
        ledger.apply(None, host_revokes={"publish:A"})
        await gateway.replace_active(ledger.permissions)
        with self.assertRaises(ValueError):
            ledger.renew_approved("publish:A", current_revision=new, approved_revision=old)
        ledger.renew_approved("publish:A", current_revision=new, approved_revision=new)
        await gateway.replace_active(ledger.permissions)
        for tool in ("publish_document", "release_document"):
            decision, _ = await gateway.call("files", tool, {"resource": "A"})
            self.assertTrue(decision.allowed)
        self.assertEqual(session.call_tool.await_count, 2)


if __name__ == "__main__":
    unittest.main()
