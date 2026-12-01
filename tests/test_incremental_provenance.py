"""Incremental provenance against a full-scan reference, step by step.

Every published version is compared with a reference algorithm that scans all
source role versions and re-derives effective rules, supporters and per-rule
provenance.  The same file exercises re-adding a withdrawn source, interrupted
index progress, restart after a new source version, and the separately
recorded one-off index build for legacy databases.

Performance assertions are made from the counted reader access log: a change
must only visit the affected source, its index entries and the aggregates
whose selectors may match.  Tests never delete provenance evidence to make a
number look small.
"""

import json
import pathlib
import sqlite3
import tempfile
import unittest

from cloudlab.rbac import RoleBook, RoleError
from cloudlab.rbac_report import build_report


def reference(db, selector):
    """Full-scan reference: latest version per role, then label merge."""
    latest = {}
    for row in db.execute('SELECT * FROM source_roles').fetchall():
        item = dict(row)
        current = latest.get(item['role_id'])
        if current is None or item['version'] > current['version']:
            latest[item['role_id']] = item
    selected = {role: item for role, item in latest.items()
                if not item['withdrawn']
                and set(json.loads(item['labels'])) & selector}
    effective = sorted({rule for item in selected.values()
                        for rule in json.loads(item['rules'])})
    provenance = {role: item['version'] for role, item in selected.items()}
    rules = {}
    for role, item in selected.items():
        for rule in json.loads(item['rules']):
            rules.setdefault(rule, []).append(role)
    return effective, provenance, {rule: sorted(roles) for rule, roles in sorted(rules.items())}


class Base(unittest.TestCase):
    selector = {'team-a'}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(pathlib.Path(self.tmp.name) / 'rbac.sqlite')
        self.db = self.connect()
        self.book = RoleBook(self.db)

    def connect(self):
        db = sqlite3.connect(self.path)
        db.row_factory = sqlite3.Row
        return db

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def assert_matches_reference(self, aggregate_id, version):
        effective, provenance, rules = reference(self.db, self.selector)
        self.assertEqual(self.book.aggregate(aggregate_id, version, self.selector), set(effective))
        report = build_report(self.book, aggregate_id, [])
        self.assertEqual(report['source_versions'], provenance)
        self.assertEqual(report['provenance'], rules)
        self.assertEqual(report['aggregate_version'], version)
        self.assertEqual({item['role_id'] for item in report['supporters']}, set(provenance))
        return effective, provenance, rules


class ReferenceComparisonTests(Base):
    def test_each_label_and_withdrawal_step_matches_reference(self):
        steps = [
            lambda: (self.book.source('s1', 1, {'team-a'}, {'get:pods', 'list:pods'}),
                     self.book.aggregate('agg', 1, self.selector)),
            lambda: (self.book.source('s2', 1, {'team-a'}, {'get:pods', 'delete:pods'}),
                     self.book.aggregate('agg', 2, self.selector)),
            # One of two sources sharing get:pods exits: permission remains.
            lambda: (self.book.source('s1', 2, {'team-a'}, {'get:pods', 'list:pods'}, withdrawn=True),
                     self.book.aggregate('agg', 3, self.selector)),
            # Last source of list:pods is gone; get:pods survives via s2.
            lambda: (self.book.source('s2', 2, {'team-a'}, {'get:pods', 'delete:pods'}, withdrawn=True),
                     self.book.aggregate('agg', 4, self.selector)),
            # Re-add the withdrawn source with a fresh version.
            lambda: (self.book.source('s1', 3, {'team-a'}, {'get:pods', 'list:pods'}),
                     self.book.aggregate('agg', 5, self.selector)),
            # Label hit -> miss has the same effect as an explicit withdrawal.
            lambda: (self.book.source('s1', 4, {'team-b'}, {'get:pods', 'list:pods'}),
                     self.book.aggregate('agg', 6, self.selector)),
            # And a label miss -> hit brings the source back.
            lambda: (self.book.source('s1', 5, {'team-a'}, {'get:pods', 'list:pods'}),
                     self.book.aggregate('agg', 7, self.selector)),
        ]
        for index, step in enumerate(steps, 1):
            step()
            with self.subTest(step=index):
                self.assertEqual(self.book.pending_roles(), [])
                self.assert_matches_reference('agg', index)

    def test_shared_rule_is_not_revoked_by_one_withdrawal(self):
        self.book.source('s1', 1, {'team-a'}, {'get:pods'})
        self.book.source('s2', 1, {'team-a'}, {'get:pods'})
        self.book.aggregate('agg', 1, self.selector)
        self.book.bind('service', 'agg', 'prod', 1)
        self.assertEqual(self.book.resolve('service', 'prod', 'pods', 'get', 'agg', 10).proof,
                         ('s1', 's2'))
        self.book.source('s1', 2, {'team-a'}, {'get:pods'}, withdrawn=True)
        self.book.aggregate('agg', 2, self.selector)
        self.book.bind('service', 'agg', 'prod', 2)
        decision = self.book.resolve('service', 'prod', 'pods', 'get', 'agg', 10)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.proof, ('s2',))
        self.book.source('s2', 2, {'team-a'}, {'get:pods'}, withdrawn=True)
        self.book.aggregate('agg', 3, self.selector)
        self.book.bind('service', 'agg', 'prod', 3)
        self.assertFalse(self.book.resolve('service', 'prod', 'pods', 'get', 'agg', 10).allowed)

    def test_label_switch_batch_publishes_when_caught_up(self):
        self.book.source('s1', 1, {'team-a'}, {'get:pods'})
        self.book.source('s2', 1, {'team-a'}, {'delete:pods'})
        self.book.aggregate('agg', 1, self.selector)
        # A batch of one label switch and one withdrawal is queued.
        self.book.source('s1', 2, {'team-b'}, {'get:pods'})
        self.book.source('s2', 2, {'team-a'}, {'delete:pods'}, withdrawn=True)
        self.assertEqual(self.book.pending_roles(), ['s1', 's2'])
        self.assertFalse(self.book.caught_up())
        self.assertEqual(self.book.aggregate('agg', 2, self.selector), set())
        self.assertTrue(self.book.caught_up())
        self.assertEqual(self.book.pending_roles(), [])
        self.assert_matches_reference('agg', 2)


class RestartAndImmutabilityTests(Base):
    def test_restart_after_new_source_keeps_old_snapshot_and_receipts(self):
        self.book.source('s1', 1, {'team-a'}, {'get:pods'})
        self.book.aggregate('agg', 1, self.selector)
        self.book.bind('service', 'agg', 'prod', 1)
        receipt = self.book.record_use('r1', 'service', 'prod', 'pods', 'get', 'agg', 10)
        self.assertTrue(receipt.allowed)
        old_receipt = dict(self.db.execute("SELECT * FROM access_receipts WHERE receipt_id='r1'").fetchone())
        old_aggregate = dict(self.db.execute(
            "SELECT * FROM aggregates WHERE aggregate_id='agg' AND version=1").fetchone())

        # New source arrives, then the process restarts before publishing.
        self.book.source('s2', 1, {'team-a'}, {'get:pods', 'list:pods'})
        self.db.close()
        self.db = self.connect()
        self.book = RoleBook(self.db)

        # Publishing a fresh version expands the current supporters.
        self.assertEqual(self.book.aggregate('agg', 2, self.selector), {'get:pods', 'list:pods'})
        self.assert_matches_reference('agg', 2)
        self.book.bind('service', 'agg', 'prod', 2)
        decision = self.book.resolve('service', 'prod', 'pods', 'list', 'agg', 10)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.proof, ('s1', 's2'))

        # Old aggregate and old receipt stay byte-for-byte immutable.
        self.assertEqual(dict(self.db.execute(
            "SELECT * FROM aggregates WHERE aggregate_id='agg' AND version=1").fetchone()), old_aggregate)
        self.assertEqual(dict(self.db.execute(
            "SELECT * FROM access_receipts WHERE receipt_id='r1'").fetchone()), old_receipt)
        self.assertEqual(self.book.aggregate('agg', 1, self.selector), {'get:pods'})

    def test_exited_source_is_not_the_only_authorization_evidence(self):
        self.book.source('s1', 1, {'team-a'}, {'get:pods'})
        self.book.aggregate('agg', 1, self.selector)
        self.book.bind('service', 'agg', 'prod', 1)
        self.book.source('s1', 2, {'team-a'}, {'get:pods'}, withdrawn=True)
        self.book.source('s2', 1, {'team-a'}, {'get:pods'})
        self.assertEqual(self.book.aggregate('agg', 2, self.selector), {'get:pods'})
        self.book.bind('service', 'agg', 'prod', 2)
        report = build_report(self.book, 'agg', [])
        self.assertEqual(report['source_versions'], {'s2': 1})
        self.assertEqual([item['role_id'] for item in report['supporters']], ['s2'])
        self.assertEqual(report['provenance'], {'get:pods': ['s2']})
        self.assertTrue(self.book.resolve('service', 'prod', 'pods', 'get', 'agg', 10).allowed)
        # The old snapshot still names its own supporter; the per-version
        # index records that, so history is never rewritten to point at s2.
        old_snapshot = dict(self.db.execute(
            "SELECT * FROM aggregates WHERE aggregate_id='agg' AND version=1").fetchone())
        old_version = self.db.execute(
            "SELECT * FROM aggregate_source_versions WHERE aggregate_id='agg' AND version=1").fetchall()
        self.assertEqual({row['role_id'] for row in old_version}, {'s1'})
        self.assertNotIn('s1', report['source_versions'])
        self.assertEqual(old_snapshot['source_versions'], json.dumps({'s1': 1}))


class InterruptedProgressTests(Base):
    def test_retry_after_interrupted_drain_catches_up(self):
        self.book.source('s1', 1, {'team-a'}, {'get:pods'})
        self.book.aggregate('agg', 1, self.selector)
        self.book.source('s1', 2, {'team-a'}, {'get:pods'}, withdrawn=True)
        original = self.book._apply_role
        calls = []

        def crash(role_id, version):
            original(role_id, version)
            calls.append(role_id)
            raise RuntimeError('simulated crash mid-drain')

        self.book._apply_role = crash
        with self.assertRaises(RuntimeError):
            self.book.aggregate('agg', 2, self.selector)
        self.assertTrue(calls)
        self.book._apply_role = original
        # Nothing partially published, pending work retained.
        self.assertEqual(self.db.execute(
            "SELECT MAX(version) FROM aggregates WHERE aggregate_id='agg'").fetchone()[0], 1)
        self.assertEqual(self.book.pending_roles(), ['s1'])
        self.assertEqual(self.book.aggregate('agg', 1, self.selector), {'get:pods'})
        # Retry catches up and matches the full-scan reference exactly.
        self.assertEqual(self.book.aggregate('agg', 2, self.selector), set())
        self.assertTrue(self.book.caught_up())
        self.assert_matches_reference('agg', 2)

    def test_missing_pending_version_blocks_publication(self):
        self.book.source('s1', 1, {'team-a'}, {'get:pods'})
        self.book.aggregate('agg', 1, self.selector)
        self.db.execute("INSERT INTO index_pending VALUES ('ghost',9)")
        self.db.commit()
        with self.assertRaises(RoleError):
            self.book.aggregate('agg', 2, self.selector)
        self.assertEqual(self.db.execute(
            "SELECT MAX(version) FROM aggregates WHERE aggregate_id='agg'").fetchone()[0], 1)
        self.assertFalse(self.book.caught_up())
        self.db.execute("DELETE FROM index_pending WHERE role_id='ghost'")
        self.db.commit()
        self.book.aggregate('agg', 2, self.selector)
        self.assertTrue(self.book.caught_up())
        self.assert_matches_reference('agg', 2)


class AccessCountTests(Base):
    def _publish_initial(self, unrelated=30):
        self.book.source('s1', 1, {'team-a'}, {'get:pods'})
        for index in range(unrelated):
            self.book.source(f'other-{index}', 1, {'other'}, {f'rule-{index}'})
        self.book.aggregate('agg', 1, self.selector)

    def test_small_change_does_not_rescan_all_roles(self):
        self._publish_initial(unrelated=30)
        self.book.stats.reset()
        self.book.source('s2', 1, {'team-a'}, {'get:pods'})
        self.book.aggregate('agg', 2, self.selector)
        stats = self.book.stats
        # Only the changed role, its index rows and matching aggregates are
        # visited.  A full scan of 31 roles would exceed this bound.
        self.assertLess(stats.incremental, 20)
        self.assertNotIn('legacy-source-scan', stats.by_label)
        visited = stats.by_label
        self.assertIn('role-row', visited)
        self.assertIn('aggregate-by-label', visited)
        self.assertEqual(visited.get('role-row'), 1)
        # Provenance is still complete: the cheap result is not produced by
        # discarding attribution evidence.
        self.assert_matches_reference('agg', 2)
        self.assertEqual(build_report(self.book, 'agg', [])['provenance'],
                         {'get:pods': ['s1', 's2']})

    def test_proof_and_report_reads_are_counted(self):
        self._publish_initial(unrelated=3)
        self.book.bind('service', 'agg', 'prod', 1)
        self.book.source('s2', 1, {'team-a'}, {'get:pods'})
        self.book.aggregate('agg', 2, self.selector)
        self.book.bind('service', 'agg', 'prod', 2)
        self.book.stats.reset()
        decision = self.book.resolve('service', 'prod', 'pods', 'get', 'agg', 10)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.proof, ('s1', 's2'))
        # The decision's proof expansion is a counted index read too.
        self.assertIn('proof-expand', self.book.stats.by_label)
        self.assertIn('aggregate-current', self.book.stats.by_label)
        self.assertGreater(self.book.stats.incremental, 0)
        self.book.stats.reset()
        report = build_report(self.book, 'agg', [])
        labels = self.book.stats.by_label
        self.assertIn('report-aggregate', labels)
        # Implicit proof expansion performed while building the report is
        # counted, not hidden in an uncounted cache warm-up.
        self.assertIn('report-rule-sources', labels)
        self.assertIn('report-source-version', labels)
        self.assertGreater(self.book.stats.incremental, 0)
        self.assertEqual(report['provenance'], {'get:pods': ['s1', 's2']})


class LegacyIndexTests(Base):
    def test_first_index_build_is_recorded_separately(self):
        # Start from a database that predates the provenance index.
        self.db.close()
        pathlib.Path(self.path).unlink()
        db = sqlite3.connect(self.path)
        db.row_factory = sqlite3.Row
        db.executescript("""
        CREATE TABLE source_roles (
          role_id TEXT NOT NULL, version INTEGER NOT NULL,
          labels TEXT NOT NULL, rules TEXT NOT NULL, withdrawn INTEGER NOT NULL,
          PRIMARY KEY(role_id,version));
        CREATE TABLE aggregates (
          aggregate_id TEXT NOT NULL, version INTEGER NOT NULL,
          selector TEXT NOT NULL, source_versions TEXT NOT NULL,
          effective_rules TEXT NOT NULL, PRIMARY KEY(aggregate_id,version));
        """)
        db.execute("INSERT INTO source_roles VALUES ('read-pods',1,?,?,0)",
                   (json.dumps(['ops']), json.dumps(['get:pods', 'list:pods'])))
        db.execute("INSERT INTO aggregates VALUES ('ops-role',1,?,?,?)",
                   (json.dumps(['ops']), json.dumps({'read-pods': 1}),
                    json.dumps(['get:pods', 'list:pods'])))
        db.commit()
        db.close()

        legacy = sqlite3.connect(self.path)
        legacy.row_factory = sqlite3.Row
        book = RoleBook(legacy)
        self.assertEqual(book.stats.incremental, 0)
        # The one-off build reads the two legacy rows first, then the label
        # index it just built to reconstruct working state. All of it is
        # recorded as migration, never as incremental work.
        scanned = [event['rows'] for event in book.stats.events
                   if event.get('migration') and event['label'] == 'legacy-source-scan']
        self.assertEqual(scanned, [1])
        agg_scanned = [event['rows'] for event in book.stats.events
                       if event.get('migration') and event['label'] == 'legacy-aggregate-scan']
        self.assertEqual(agg_scanned, [1])
        self.assertGreaterEqual(book.stats.migration, 2)
        self.assertEqual({event['label'] for event in book.stats.events if event.get('migration')}
                         & {'legacy-source-scan', 'legacy-aggregate-scan'},
                         {'legacy-source-scan', 'legacy-aggregate-scan'})
        recorded = legacy.execute(
            "SELECT rows_scanned FROM migration_stats WHERE name='provenance-index'").fetchone()[0]
        self.assertEqual(recorded, 2)
        # Reconstructed provenance and the next incremental publish agree
        # with the full-scan reference.
        report = build_report(book, 'ops-role', [])
        self.assertEqual(report['source_versions'], {'read-pods': 1})
        self.assertEqual(report['provenance'], {'get:pods': ['read-pods'],
                                                'list:pods': ['read-pods']})
        book.source('writer', 1, {'ops'}, {'update:pods'})
        book.stats.reset()
        book.aggregate('ops-role', 2, {'ops'})
        self.assertEqual(book.stats.migration, 0)
        self.assertLess(book.stats.incremental, 20)
        legacy.close()

        # Re-opening does not rebuild the index again.
        reopened = sqlite3.connect(self.path)
        reopened.row_factory = sqlite3.Row
        again = RoleBook(reopened)
        self.assertEqual(again.stats.migration, 0)
        self.assertEqual(again.stats.incremental, 0)
        # A fresh source version after the restart is applied incrementally,
        # not by rebuilding the whole legacy index again.
        again.source('writer', 2, {'ops'}, {'update:pods'})
        again.stats.reset()
        again.aggregate('ops-role', 3, {'ops'})
        self.assertEqual(again.stats.migration, 0)
        self.assertLess(again.stats.incremental, 20)
        reopened.close()

    def test_migration_stats_survive_reopen_without_rescan(self):
        self.db.close()
        pathlib.Path(self.path).unlink()
        db = sqlite3.connect(self.path)
        db.row_factory = sqlite3.Row
        db.executescript("""
        CREATE TABLE source_roles (
          role_id TEXT NOT NULL, version INTEGER NOT NULL,
          labels TEXT NOT NULL, rules TEXT NOT NULL, withdrawn INTEGER NOT NULL,
          PRIMARY KEY(role_id,version));
        CREATE TABLE aggregates (
          aggregate_id TEXT NOT NULL, version INTEGER NOT NULL,
          selector TEXT NOT NULL, source_versions TEXT NOT NULL,
          effective_rules TEXT NOT NULL, PRIMARY KEY(aggregate_id,version));
        """)
        for index in range(5):
            db.execute('INSERT INTO source_roles VALUES (?,1,?,?,0)',
                       (f'role-{index}', json.dumps(['ops']), json.dumps([f'r:{index}'])))
        db.commit()
        db.close()
        first = sqlite3.connect(self.path)
        first.row_factory = sqlite3.Row
        book = RoleBook(first)
        scanned = sum(event['rows'] for event in book.stats.events
                      if event.get('migration') and event['label'] == 'legacy-source-scan')
        self.assertEqual(scanned, 5)
        rows = first.execute(
            "SELECT rows_scanned FROM migration_stats WHERE name='provenance-index'").fetchone()[0]
        self.assertEqual(rows, 5)
        first.close()
        second = sqlite3.connect(self.path)
        second.row_factory = sqlite3.Row
        again = RoleBook(second)
        self.assertEqual(again.stats.migration, 0)
        self.assertEqual(again.stats.events, [])
        second.close()


if __name__ == '__main__':
    unittest.main()
