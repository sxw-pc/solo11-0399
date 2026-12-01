import pathlib
import sqlite3
import tempfile
import unittest

from cloudlab.rbac import RoleBook, RoleError


class RbacLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = sqlite3.connect(str(pathlib.Path(self.tmp.name) / 'rbac.sqlite'))
        self.db.row_factory = sqlite3.Row
        self.roles = RoleBook(self.db)
        self.roles.source('reader', 1, {'team-a'}, {'get:pods', 'list:pods'})
        self.roles.aggregate('aggregate', 1, {'team-a'})
        self.roles.bind('service-a', 'aggregate', 'prod', 1, bound_at=5)

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_effective_permission_and_namespace(self):
        allowed = self.roles.resolve('service-a', 'prod', 'pods', 'get', 'aggregate', 10)
        self.assertTrue(allowed.allowed)
        self.assertEqual(allowed.proof, ('reader',))
        denied = self.roles.resolve('service-a', 'stage', 'pods', 'get', 'aggregate', 10)
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason, 'no binding')

    def test_withdrawn_source_changes_effective_result(self):
        self.roles.source('reader', 2, {'team-a'}, {'get:pods'}, withdrawn=True)
        self.assertEqual(self.roles.aggregate('aggregate', 2, {'team-a'}), set())
        stale = self.roles.resolve('service-a', 'prod', 'pods', 'get', 'aggregate', 10)
        self.assertFalse(stale.allowed)
        self.roles.bind('service-a', 'aggregate', 'prod', 2, bound_at=11)
        fresh = self.roles.resolve('service-a', 'prod', 'pods', 'get', 'aggregate', 10)
        self.assertFalse(fresh.allowed)
        self.assertEqual(fresh.reason, 'rule absent')

    def test_selector_changes_source_provenance(self):
        self.roles.source('writer', 1, {'team-b'}, {'update:pods'})
        self.assertEqual(self.roles.aggregate('aggregate', 2, {'team-a', 'team-b'}),
                         {'get:pods', 'list:pods', 'update:pods'})
        self.roles.bind('service-a', 'aggregate', 'prod', 2, bound_at=11)
        decision = self.roles.resolve('service-a', 'prod', 'pods', 'update', 'aggregate', 10)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.proof, ('reader', 'writer'))

    def test_revoke_and_late_receipt_audit(self):
        self.assertTrue(self.roles.record_use('before', 'service-a', 'prod', 'pods', 'get',
                                              'aggregate', 10).allowed)
        self.roles.revoke('service-a', 'aggregate', 'prod', 12)
        self.assertFalse(self.roles.record_use('after', 'service-a', 'prod', 'pods', 'get',
                                               'aggregate', 13).allowed)
        self.assertEqual(self.roles.audit('service-a', 'aggregate', 'prod')['status'], 'recheck')

    def test_revoke_without_late_usage_completes_after_ack(self):
        self.roles.revoke('service-a', 'aggregate', 'prod', 12)
        self.assertEqual(self.roles.audit('service-a', 'aggregate', 'prod')['status'], 'pending')
        self.roles.acknowledge('service-a', 'aggregate', 'prod', 14)
        self.assertEqual(self.roles.audit('service-a', 'aggregate', 'prod')['status'], 'complete')

    def test_duplicate_version_conflict(self):
        with self.assertRaises(RoleError):
            self.roles.source('reader', 1, {'team-a'}, {'delete:pods'})

    def test_receipt_idempotency_and_conflict(self):
        first = self.roles.record_use('receipt-1', 'service-a', 'prod', 'pods', 'get', 'aggregate', 10)
        same = self.roles.record_use('receipt-1', 'service-a', 'prod', 'pods', 'get', 'aggregate', 10)
        self.assertEqual(first.allowed, same.allowed)
        with self.assertRaises(RoleError):
            self.roles.record_use('receipt-1', 'service-a', 'prod', 'pods', 'delete', 'aggregate', 10)


if __name__ == '__main__':
    unittest.main()
