"""Verifiable compaction of long-running revocation audit receipts.

These tests read the SQLite database and the local block files directly; they
do not trust the report's own claims.  They prove, in order:

1. A block spanning the revocation time still accounts for *which* receipts
   happened after ``t`` - a total + first/last span cannot answer that, so
   every block stores the full per-receipt payload.
2. Corrections: a pre-revocation use that arrives late only changes history and
   must not be blamed on revocation; a post-revocation use reopens the audit and
   is not masked by compaction, even after acknowledgment.
3. Only a scope + time range proven by a verified block replaces detail; gaps,
   corruption, missing files and unreached boundaries report ``undecided`` for
   that scope while unrelated scopes still recompute.
4. Idempotent switching, duplicate re-delivery, restart, boundary moves, and
   crash-interruption (main table and archive never disagree, receipts are
   never lost or double-counted).
5. The archive is local, read-only, and compactions never re-resolve past
   usage with the *current* role state.
"""

import json
import os
import pathlib
import sqlite3
import tempfile
import unittest

from cloudlab.audit_archive import ACTIVE, SUPERSEDED, scope_of
from cloudlab.rbac import RoleBook
from cloudlab.rbac_report import build_report


class ArchiveTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)
        self.archive_dir = self.dir / 'archive'
        self.db = sqlite3.connect(str(self.dir / 'rbac.sqlite'))
        self.db.row_factory = sqlite3.Row
        self.book = RoleBook(self.db, self.archive_dir)
        self._standard_role()

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def _standard_role(self):
        self.book.source('reader', 1, {'team-a'}, {'get:pods', 'list:pods'})
        self.book.aggregate('agg', 1, {'team-a'})

    def bind(self, subject='svc', namespace='prod', aggregate='agg', version=1):
        self.book.bind(subject, aggregate, namespace, version)

    def use(self, receipt_id, used_at, subject='svc', namespace='prod',
            resource='pods', verb='get', aggregate='agg'):
        return self.book.record_use(receipt_id, subject, namespace, resource,
                                    verb, aggregate, used_at)

    def report(self, aggregate='agg', bindings=None):
        return build_report(self.book, aggregate, bindings or [])

    def reread(self):
        """Open the same database anew, as a restarted process would."""
        db = sqlite3.connect(str(self.dir / 'rbac.sqlite'))
        db.row_factory = sqlite3.Row
        return db, RoleBook(db, self.archive_dir)

    def table_rows(self, subject='svc', namespace='prod', aggregate='agg'):
        return [dict(r) for r in self.db.execute(
            '''SELECT * FROM access_receipts WHERE subject=? AND aggregate_id=?
               AND namespace=? ORDER BY used_at,receipt_id''',
            (subject, aggregate, namespace))]

    def block_files(self, scope):
        archive = self.book.archive
        return [archive.folder / b['file_name'] for b in archive.blocks(scope)]

    def audit(self, subject='svc', namespace='prod', aggregate='agg'):
        return self.book.audit(subject, aggregate, namespace)


class ProofOfBoundaryAttributionTests(ArchiveTestBase):
    """A block crossing ``t`` must keep per-receipt detail, not just totals."""

    def test_cross_boundary_block_preserves_which_receipts_are_late(self):
        self.bind()
        self.use('u-before', 10)
        self.book.revoke('svc', 'agg', 'prod', 12)
        self.use('u-after', 13)
        self.book.compact('svc', 'agg', 'prod', 15, sealed_at=20)

        scope = scope_of('svc', 'agg', 'prod')
        block = self.book.archive.blocks(scope)[0]
        self.assertEqual((block['first'], block['last']), (10, 15))
        self.assertEqual(block['receipt_count'], 2)

        # Read the block file itself: the late receipt's identity survives.
        document = json.loads(pathlib.Path(
            self.book.archive.folder / block['file_name']).read_text(encoding='utf-8'))
        ids = {d['receipt_id'] for d in document['receipts']}
        self.assertEqual(ids, {'u-before', 'u-after'})
        self.assertEqual([d['used_at'] for d in document['receipts']], [10, 13])
        self.assertEqual(
            {d['receipt_id']: d['allowed'] for d in document['receipts']},
            {'u-before': 1, 'u-after': 0})

        # The audit names the late receipt although the table is compacted.
        view = self.audit()
        self.assertEqual(view['status'], 'recheck')
        self.assertEqual([r['receipt_id'] for r in view['late_receipts']], ['u-after'])

    def test_block_covering_gap_after_t_cannot_claim_no_usage(self):
        # Revocation boundary beyond the sealed range must be undecided.
        self.bind()
        self.use('u10', 10)
        self.book.revoke('svc', 'agg', 'prod', 12)
        self.book.compact('svc', 'agg', 'prod', 11)

        view = self.audit()
        self.assertEqual(view['status'], 'undecided')
        self.assertIn('revocation boundary is not proven', view['reason'])
        self.assertEqual(self.report()['outcome'], 'undecided')


class CorrectionAndLateReceiptTests(ArchiveTestBase):
    def test_pre_revocation_correction_is_history_only(self):
        self.bind()
        self.use('u10', 10)
        self.book.revoke('svc', 'agg', 'prod', 12)
        self.book.acknowledge('svc', 'agg', 'prod', 14)
        self.book.compact('svc', 'agg', 'prod', 12, sealed_at=15)
        self.assertEqual(self.audit()['status'], 'complete')

        # A pre-revocation use arrives late, inside the sealed range.
        self.use('late-pre', 9)
        view = self.audit()
        self.assertEqual(view['status'], 'complete',
                         'a pre-revocation correction must not reopen the audit')
        self.assertEqual(view['late_receipts'], [])
        self.assertEqual(view['late_receipt_count'], 0)
        self.assertTrue(view['eligible'])

        # History count changed, and the archive re-sealed rather than lying.
        scope = scope_of('svc', 'agg', 'prod')
        self.assertEqual(self.audit()['archived_receipt_count'], 2)
        self.assertTrue(self.book.archive.verify_scope('svc', 'agg', 'prod')['ok'])
        report = self.report()
        self.assertEqual(report['receipt_count'], 2)
        self.assertEqual(report['outcome'], 'traceable')

    def test_post_revocation_correction_reopens_even_after_ack(self):
        self.bind()
        self.use('u10', 10)
        self.book.revoke('svc', 'agg', 'prod', 12)
        self.book.acknowledge('svc', 'agg', 'prod', 14)
        self.book.compact('svc', 'agg', 'prod', 12, sealed_at=15)
        self.assertEqual(self.audit()['status'], 'complete')

        self.use('late-post', 13)
        view = self.audit()
        self.assertEqual(view['status'], 'recheck')
        self.assertEqual([r['receipt_id'] for r in view['late_receipts']], ['late-post'])
        self.assertEqual(self.report()['outcome'], 'recheck')

    def test_late_receipt_outside_sealed_range_still_rechecks(self):
        self.bind()
        self.use('u10', 10)
        self.book.compact('svc', 'agg', 'prod', 10)
        self.book.revoke('svc', 'agg', 'prod', 12)
        self.use('u13', 13)  # uncompressed tail beyond the cursor
        view = self.audit()
        self.assertEqual(view['status'], 'recheck')
        self.assertEqual([r['receipt_id'] for r in view['late_receipts']], ['u13'])
        self.assertEqual(self.report()['uncompressed_receipt_count'], 1)


class MissingEvidenceTests(ArchiveTestBase):
    def test_zero_count_segment_cannot_stand_in_for_usage(self):
        # A scope with a revocation but no receipts at all.  An archive segment
        # that claims the post-revocation range while carrying zero receipts
        # must be rejected: a total of zero over a range can never prove there
        # was no usage.
        self.bind()
        self.book.revoke('svc', 'agg', 'prod', 12)
        scope = scope_of('svc', 'agg', 'prod')
        archive = self.book.archive
        empty = {
            'format': 'cloudlab.audit.block/v1', 'block_id': 'empty-claim',
            'scope': scope, 'subject': 'svc', 'aggregate_id': 'agg',
            'namespace': 'prod', 'first': 10, 'last': 20, 'receipts': [],
            'sealed_at': 20, 'digest': 'empty-claim',
        }
        (archive.folder).mkdir(parents=True, exist_ok=True)
        (archive.folder / 'empty-claim.json').write_text(json.dumps(empty), encoding='utf-8')
        with self.db:
            self.db.execute(
                '''INSERT INTO audit_blocks VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                ('empty-claim', scope, 1, 'svc', 'agg', 'prod', 10, 20, 0,
                 'empty-claim', 'empty-claim.json', 20, ACTIVE))
            self.db.execute(
                '''INSERT INTO audit_cursors VALUES (?,?,?)''', (scope, 20, 20))
        view = self.audit()
        self.assertEqual(view['status'], 'undecided')
        self.assertIn('empty segment', view['reason'])
        self.assertEqual(view['late_receipt_count'], 0)
        self.assertEqual(self.report()['outcome'], 'undecided')

        # A scope that never opted into summarisation keeps a full per-receipt
        # record in the append-only table, so its revocation can still complete.
        self.bind('live')
        self.use('l10', 10, subject='live')
        self.book.revoke('live', 'agg', 'prod', 12)
        self.book.acknowledge('live', 'agg', 'prod', 14)
        self.assertEqual(self.audit('live')['status'], 'complete')

    def test_corrupt_block_makes_only_affected_scope_undecided(self):
        self.bind('svc')
        self.bind('other')
        self.use('a10', 10)
        self.use('b10', 10, subject='other')
        self.book.revoke('svc', 'agg', 'prod', 12)
        self.book.revoke('other', 'agg', 'prod', 12)
        self.book.compact('svc', 'agg', 'prod', 12, sealed_at=15)
        self.book.compact('other', 'agg', 'prod', 12, sealed_at=15)
        self.assertEqual(self.audit('svc')['status'], 'pending')
        self.assertEqual(self.audit('other')['status'], 'pending')

        scope = scope_of('svc', 'agg', 'prod')
        path = self.block_files(scope)[0]
        os.chmod(path, 0o644)
        path.write_text('{"format": "cloudlab.audit.block/v1", "truncated": true}',
                        encoding='utf-8')

        broken = self.audit('svc')
        self.assertEqual(broken['status'], 'undecided')
        other = self.audit('other')
        self.assertEqual(other['status'], 'pending')
        report = self.report(bindings=[{'subject': 'svc', 'namespace': 'prod'},
                                       {'subject': 'other', 'namespace': 'prod'}])
        self.assertEqual(report['outcome'], 'undecided')
        self.assertEqual([u['subject'] for u in report['undecided_scopes']], ['svc'])
        # The unrelated subject's receipts are still recomputed.
        self.assertEqual([r['receipt_id'] for r in report['audits'][1]['late_receipts']], [])

    def test_missing_block_file_is_undecided_not_complete(self):
        self.bind()
        self.use('u10', 10)
        self.book.revoke('svc', 'agg', 'prod', 12)
        self.book.compact('svc', 'agg', 'prod', 12, sealed_at=15)
        path = self.block_files(scope_of('svc', 'agg', 'prod'))[0]
        os.chmod(path, 0o644)
        path.unlink()
        view = self.audit()
        self.assertEqual(view['status'], 'undecided')
        self.assertIn('missing', view['reason'])
        self.assertEqual(self.report()['outcome'], 'undecided')

    def test_gap_in_claimed_archive_range_is_undecided(self):
        # Seal 10..10 then 11..12 so the manifest has a contiguous, verified
        # range.  Then advance the cursor to 13 with no segment covering 13,
        # simulating a gap/partial switch: receipts inside the claimed range
        # that were never compressed must be reported, never implied away.
        self.bind()
        self.use('u10', 10)
        self.book.compact('svc', 'agg', 'prod', 10)
        self.use('u11', 11)
        self.book.revoke('svc', 'agg', 'prod', 12)
        self.book.compact('svc', 'agg', 'prod', 12)
        self.assertEqual(self.audit()['status'], 'pending')

        self.db.execute('UPDATE audit_cursors SET archived_through=13')
        self.db.commit()
        view = self.audit()
        self.assertEqual(view['status'], 'undecided')
        self.assertIn('disagrees with its segments', view['reason'])
        self.assertEqual(self.report()['outcome'], 'undecided')

        # A real hole between two segments is caught the same way.
        archive = self.book.archive
        scope = scope_of('svc', 'agg', 'prod')
        self.db.execute("UPDATE audit_blocks SET last=11 WHERE first=10")
        self.db.commit()
        view = self.audit()
        self.assertEqual(view['status'], 'undecided')
        self.assertIn('cursor disagrees with its segments', view['reason'])

    def test_block_disagreeing_with_main_table_is_undecided(self):
        self.bind()
        self.use('u10', 10)
        self.book.revoke('svc', 'agg', 'prod', 12)
        self.book.compact('svc', 'agg', 'prod', 12, sealed_at=15)

        # Tamper the authoritative table after compaction: the block and table
        # must agree exactly, or the scope is undecided.
        with self.db:
            self.db.execute("UPDATE access_receipts SET resource='secrets' "
                            "WHERE receipt_id='u10'")
        view = self.audit()
        self.assertEqual(view['status'], 'undecided')
        self.assertIn('disagrees with main table', view['reason'])


class IdempotenceAndRestartTests(ArchiveTestBase):
    def test_compaction_is_idempotent(self):
        self.bind()
        self.use('u10', 10)
        self.book.revoke('svc', 'agg', 'prod', 12)
        first = self.book.compact('svc', 'agg', 'prod', 12, sealed_at=15)
        second = self.book.compact('svc', 'agg', 'prod', 12, sealed_at=15)
        self.assertEqual(first, second)
        scope = scope_of('svc', 'agg', 'prod')
        archive = self.book.archive
        self.assertEqual(len(archive.blocks(scope)), 1)
        self.assertEqual(archive.archived_count(scope), 1)
        self.assertEqual(archive.cursor(scope), 12)

    def test_boundary_moves_forward_and_back_after_use_and_restart(self):
        self.bind()
        self.use('u10', 10)
        self.book.compact('svc', 'agg', 'prod', 10, sealed_at=15)
        self.use('u11', 11)
        self.book.compact('svc', 'agg', 'prod', 12, sealed_at=16)  # move forward
        # Move the boundary back over the earlier, smaller range.
        self.book.compact('svc', 'agg', 'prod', 10, sealed_at=17)
        view = self.audit()
        self.assertEqual(view['archived_receipt_count'], 1)
        self.assertEqual(view['uncompressed_receipt_count'], 1)
        self.assertEqual(view['status'], 'active')

        db, book = self.reread()
        try:
            scope = scope_of('svc', 'agg', 'prod')
            history = book.archive.history(scope)
            self.assertEqual(sum(1 for b in history if b['status'] == ACTIVE), 1)
            self.assertTrue(any(b['status'] == SUPERSEDED for b in history))
            self.assertEqual(book.archive.audit_view('svc', 'agg', 'prod')['status'], 'active')
            report = build_report(book, 'agg', [])
            self.assertEqual(report['receipt_count'], 2)
            self.assertEqual(report['outcome'], 'traceable')
        finally:
            db.close()

    def test_duplicate_receipt_redelivery_never_double_counts(self):
        self.bind()
        self.use('u10', 10)
        self.book.compact('svc', 'agg', 'prod', 10)
        self.use('u10', 10)  # redelivery after compaction
        self.assertEqual(len(self.table_rows()), 1)
        self.assertEqual(self.audit()['archived_receipt_count'], 1)
        self.assertEqual(self.report()['receipt_count'], 1)

    def test_interrupted_switch_recovers_without_loss_or_double_count(self):
        # Simulate a crash after the block file was written but before the
        # manifest/cursor committed: the on-disk file is an orphan.
        self.bind()
        self.use('u10', 10)
        scope = scope_of('svc', 'agg', 'prod')
        archive = self.book.archive
        document = {
            'format': 'cloudlab.audit.block/v1',
            'scope': scope, 'subject': 'svc', 'aggregate_id': 'agg',
            'namespace': 'prod', 'first': 10, 'last': 10,
            'receipts': [], 'sealed_at': 12, 'block_id': 'orphan', 'digest': 'orphan',
        }
        archive.folder.mkdir(parents=True, exist_ok=True)
        (archive.folder / 'orphan.json').write_text(json.dumps(document), encoding='utf-8')

        self.book.compact('svc', 'agg', 'prod', 10)
        view = self.audit()
        self.assertTrue(view['eligible'])
        self.assertEqual(view['archived_receipt_count'], 1)
        self.assertEqual(self.report()['receipt_count'], 1)

        # Crash between manifest insert and cursor advance: drop the cursor row
        # while keeping the block, then restart.
        with self.db:
            self.db.execute('DELETE FROM audit_cursors')
        view = self.audit()
        self.assertEqual(view['status'], 'undecided')
        self.assertIn('without a cursor', view['reason'])
        assert archive.repair('svc', 'agg', 'prod') is not None
        db, book = self.reread()
        try:
            self.assertTrue(book.archive.verify_scope('svc', 'agg', 'prod')['ok'])
            self.assertEqual(book.archive.audit_view('svc', 'agg', 'prod')['eligible'], True)
            self.assertEqual(build_report(book, 'agg', [])['receipt_count'], 1)
        finally:
            db.close()

    def test_no_receipt_is_counted_twice_or_lost(self):
        self.bind()
        for i in range(4):
            self.use(f'u{i}', i)
        self.book.compact('svc', 'agg', 'prod', 1)
        self.book.compact('svc', 'agg', 'prod', 3)
        report = self.report()
        self.assertEqual(report['receipt_count'], 4)
        self.assertEqual(report['archived_receipt_count'] +
                         report['uncompressed_receipt_count'], 4)
        ids = [r['receipt_id'] for r in report['audits'][0]['late_receipts']]
        self.assertEqual(ids, [])


class ReadOnlyArchiveTests(ArchiveTestBase):
    def test_block_files_are_local_and_read_only(self):
        self.bind()
        self.use('u10', 10)
        self.book.compact('svc', 'agg', 'prod', 10)
        scope = scope_of('svc', 'agg', 'prod')
        files = self.block_files(scope)
        self.assertTrue(files)
        for path in files:
            mode = path.stat().st_mode & 0o777
            self.assertEqual(mode, 0o444, f'{path} must be read-only')
        self.assertTrue(str(files[0]).startswith(str(self.archive_dir)))

    def test_restart_can_read_blocks_without_resealing(self):
        self.bind()
        self.use('u10', 10)
        self.book.revoke('svc', 'agg', 'prod', 12)
        self.book.compact('svc', 'agg', 'prod', 12, sealed_at=15)
        self.assertEqual(self.audit()['status'], 'pending')
        before = [r['receipt_id'] for r in self.report()['audits'][0]['late_receipts']]
        db, book = self.reread()
        try:
            self.assertEqual(book.archive.audit_view('svc', 'agg', 'prod')['status'], 'pending')
            self.assertEqual(build_report(book, 'agg', [])['receipt_count'], 1)
            # no reseal happened on restart: same one active segment
            self.assertEqual(len(book.archive.blocks(scope_of('svc', 'agg', 'prod'))), 1)
        finally:
            db.close()
        self.assertEqual(before, [])


class NoBackfillTests(ArchiveTestBase):
    def test_compaction_does_not_reresolve_past_usage_with_current_rules(self):
        self.bind()
        self.use('u10', 10)  # allowed: get:pods
        self.assertEqual(self.audit('svc')['status'], 'active')

        # Role changes after the receipt: new aggregate version that no longer
        # grants the used verb.  The stored receipt decision must stand.
        self.book.source('reader', 2, {'team-a'}, {'update:pods'})
        self.book.aggregate('agg', 2, {'team-a'})
        self.book.bind('svc', 'agg', 'prod', 2)
        self.book.compact('svc', 'agg', 'prod', 10)

        scope = scope_of('svc', 'agg', 'prod')
        block = json.loads(pathlib.Path(
            self.book.archive.folder / self.book.archive.blocks(scope)[0]['file_name']
        ).read_text(encoding='utf-8'))
        stored = {d['receipt_id']: d for d in block['receipts']}['u10']
        self.assertEqual(stored['allowed'], 1)
        self.assertEqual(stored['reason'], 'matching effective rule')
        self.assertEqual(self.report()['receipt_count'], 1)


class EndToEndReportsTests(ArchiveTestBase):
    def test_report_recomputes_from_segments_plus_tail(self):
        self.bind()
        self.use('pre', 10)
        self.book.revoke('svc', 'agg', 'prod', 12)
        self.book.acknowledge('svc', 'agg', 'prod', 14)
        self.book.compact('svc', 'agg', 'prod', 12, sealed_at=15)
        self.use('tail', 16)

        report = self.report(bindings=[{'subject': 'svc', 'namespace': 'prod'}])
        self.assertEqual(report['receipt_count'], 2)
        self.assertEqual(report['archived_receipt_count'], 1)
        self.assertEqual(report['uncompressed_receipt_count'], 1)
        self.assertEqual(report['outcome'], 'recheck')  # tail receipt after t
        self.assertEqual(report['archive_outcome'], 'compacted')
        # first receipt decision still traceable through the archive
        self.assertEqual(report['source_versions'], {'reader': 1})


class RandomisedInvariantTests(ArchiveTestBase):
    """Shuffled uses, boundary moves and restarts never lose or duplicate."""

    def test_shuffled_operations_preserve_receipt_count(self):
        import random
        random.seed(20261201)
        subjects = ['s0', 's1']
        for subject in subjects:
            self.bind(subject)

        for trial in range(40):
            with self.subTest(trial=trial):
                tmp = tempfile.TemporaryDirectory()
                try:
                    path = pathlib.Path(tmp.name)
                    db = sqlite3.connect(str(path / 'r.sqlite'))
                    db.row_factory = sqlite3.Row
                    book = RoleBook(db, path / 'archive')
                    book.source('reader', 1, {'t'}, {'get:pods'})
                    book.aggregate('agg', 1, {'t'})
                    for subject in subjects:
                        book.bind(subject, 'agg', 'prod', 1)

                    for i in range(random.randint(0, 10)):
                        book.record_use(f'{trial}-{i}', random.choice(subjects),
                                        'prod', 'pods', 'get', 'agg',
                                        random.randint(0, 40))
                    for subject in subjects:
                        if random.random() < 0.6:
                            book.revoke(subject, 'agg', 'prod', random.randint(0, 40))
                    for _ in range(random.randint(0, 3)):
                        book.compact(random.choice(subjects), 'agg', 'prod',
                                     random.randint(0, 40))

                    # restart and keep operating
                    db2 = sqlite3.connect(str(path / 'r.sqlite'))
                    db2.row_factory = sqlite3.Row
                    book2 = RoleBook(db2, path / 'archive')
                    if random.random() < 0.5:
                        try:
                            book2.record_use(f'{trial}-late', random.choice(subjects),
                                             'prod', 'pods', 'get', 'agg',
                                             random.randint(0, 40))
                        except RoleError:
                            pass
                    for _ in range(random.randint(0, 2)):
                        book2.compact(random.choice(subjects), 'agg', 'prod',
                                      random.randint(0, 40))

                    report = build_report(book2, 'agg', [])
                    table = db2.execute('SELECT COUNT(*) FROM access_receipts').fetchone()[0]
                    self.assertEqual(report['receipt_count'], table)
                    for audit in report['audits']:
                        if audit['status'] == 'recheck':
                            for late in audit['late_receipts']:
                                self.assertGreaterEqual(late['used_at'], audit['revoked_at'])
                    db2.close()
                    db.close()
                finally:
                    tmp.cleanup()


if __name__ == '__main__':
    unittest.main()
