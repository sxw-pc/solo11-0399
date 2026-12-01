import pathlib
import sqlite3
import tempfile
import unittest

from cloudlab.rbac import RoleBook, RoleError
from cloudlab.field_patch import (
    PatchError, PatchSession, static_effects,
)


class PatchFixture(unittest.TestCase):
    """Shared synthetic object store with a field-restricted controller."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = sqlite3.connect(str(pathlib.Path(self.tmp.name) / 'patch.sqlite'))
        self.db.row_factory = sqlite3.Row
        self.book = RoleBook(self.db)

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def grant(self, rules, *, aggregate='images-role', version=1, labels=('controller',)):
        self.book.source('image-role', version, set(labels), set(rules))
        self.book.aggregate(aggregate, version, set(labels))
        self.book.bind('image-controller', aggregate, 'prod', version)

    def session(self, aggregate='images-role', at=1):
        return PatchSession(self.book, 'image-controller', 'prod', aggregate,
                            resource='images', verb='patch', at_time=at)

    def version_and_receipts(self, object_id):
        stored = self.book.get_object(object_id)
        receipts = [dict(row) for row in self.db.execute(
            'SELECT * FROM access_receipts ORDER BY receipt_id')]
        return stored['version'], receipts

    SECRET_IMAGE = {
        'spec': {'image': 'registry/local:v1', 'token': 's3cr3t-token'},
        'status': {'ready': True},
    }


class FieldPatchTests(PatchFixture):
    def test_copy_reads_private_field_and_is_denied(self):
        # The classic laundering attempt: copy the token into the image field
        # and immediately overwrite it, so the final diff only shows the write
        # to /spec/image.
        self.grant({'patch:images', 'update:/spec/image'})
        self.book.put_object('image-a', 'prod', self.SECRET_IMAGE)
        patch = [
            {'op': 'copy', 'from': '/spec/token', 'path': '/spec/image'},
            {'op': 'replace', 'path': '/spec/image', 'value': 'registry/local:v2'},
        ]
        session = self.session()
        preview = session.preview('image-a', patch)
        self.assertFalse(preview.allowed)
        self.assertIn('/spec/token', preview.reason)
        result = session.commit('image-a', patch, 'copy-receipt')
        self.assertFalse(result.allowed)
        self.assertFalse(result.committed)
        stored = self.book.get_object('image-a')
        self.assertEqual(stored['body'], self.SECRET_IMAGE)
        self.assertEqual(stored['version'], 1)
        self.assertEqual(self.version_and_receipts('image-a')[1], [])

    def test_legit_image_update_commits_and_records_effect(self):
        self.grant({'patch:images', 'update:/spec/image'})
        self.book.put_object('image-a', 'prod', self.SECRET_IMAGE)
        patch = [{'op': 'replace', 'path': '/spec/image',
                  'value': 'registry/local:v2'}]
        session = self.session()
        preview = session.preview('image-a', patch)
        self.assertTrue(preview.allowed)
        result = session.commit('image-a', patch, 'legit-receipt')
        self.assertTrue(result.allowed)
        self.assertTrue(result.committed)
        stored = self.book.get_object('image-a')
        self.assertEqual(stored['body']['spec']['image'], 'registry/local:v2')
        self.assertEqual(stored['body']['spec']['token'], 's3cr3t-token')
        self.assertEqual(stored['version'], 2)
        version, receipts = self.version_and_receipts('image-a')
        self.assertEqual(version, 2)
        self.assertEqual(len(receipts), 1)
        self.assertEqual(receipts[0]['receipt_id'], 'legit-receipt')
        self.assertEqual(receipts[0]['aggregate_version'], 1)
        self.assertEqual(receipts[0]['allowed'], 1)

    def test_move_requires_delete_of_source_path(self):
        # get + update are granted, but the source disappearing needs delete.
        self.grant({'patch:images', 'get:/spec/token', 'update:/spec/image'})
        self.book.put_object('image-a', 'prod', self.SECRET_IMAGE)
        patch = [{'op': 'move', 'from': '/spec/token', 'path': '/spec/image'}]
        result = self.session().commit('image-a', patch, 'move-receipt')
        self.assertFalse(result.allowed)
        self.assertIn("delete:/spec/token", result.reason)
        self.assertEqual(self.book.get_object('image-a')['body'], self.SECRET_IMAGE)
        self.assertEqual(self.book.get_object('image-a')['version'], 1)

    def test_move_allowed_only_with_get_delete_update(self):
        self.grant({'patch:images', 'get:/spec/token', 'delete:/spec/token',
                    'update:/spec/image'})
        self.book.put_object('image-a', 'prod', self.SECRET_IMAGE)
        patch = [{'op': 'move', 'from': '/spec/token', 'path': '/spec/image'}]
        result = self.session().commit('image-a', patch, 'move-ok')
        self.assertTrue(result.allowed)
        body = self.book.get_object('image-a')['body']
        self.assertNotIn('token', body['spec'])
        self.assertEqual(body['spec']['image'], 's3cr3t-token')

    def test_escaped_pointer_fields(self):
        self.grant({'patch:images', 'get:/a~1b', 'update:/a~1b'})
        body = {'a/b': 'one', 'a~b': 'two'}
        self.book.put_object('image-a', 'prod', body)
        patch = [{'op': 'replace', 'path': '/a~1b', 'value': 'three'}]
        result = self.session().commit('image-a', patch, 'escape')
        self.assertTrue(result.allowed)
        self.assertEqual(self.book.get_object('image-a')['body'],
                         {'a/b': 'three', 'a~b': 'two'})

    def test_escaped_pointer_is_not_unescaped_pattern_collision(self):
        # A rule for /a~1b (field "a/b") must not authorize field "a~0b".
        self.grant({'patch:images', 'update:/a~1b'})
        self.book.put_object('image-a', 'prod', {'a/b': 1, 'a~b': 2})
        denied = self.session().commit(
            'image-a', [{'op': 'replace', 'path': '/a~0b', 'value': 3}], 'r1')
        self.assertFalse(denied.allowed)
        self.assertIn('/a~0b', denied.reason)

    def test_wildcard_field_rule_covers_children(self):
        self.grant({'patch:images', 'update:/spec/*'})
        self.book.put_object('image-a', 'prod', {'spec': {'image': 'v1', 'tag': 't'}})
        result = self.session().commit(
            'image-a', [{'op': 'replace', 'path': '/spec/tag', 'value': 'u'}], 'r')
        self.assertTrue(result.allowed)

    def test_array_index_is_reinterpreted_after_removal(self):
        # Removing /list/0 shifts the original element 1 to index 0.  The
        # second op targets /list/1, which is the *original* element 2.
        # Rules cover writing /list/1; the shifted original /list/1 is write
        # allowed too, but the deleted /list/0 subtree needs delete rules.
        self.grant({'patch:images', 'delete:/list/0', 'delete:/list/0/id',
                    'update:/list/1'})
        body = {'list': [{'id': 'a'}, {'id': 'b'}, {'id': 'c'}]}
        self.book.put_object('image-a', 'prod', body)
        patch = [{'op': 'remove', 'path': '/list/0'},
                 {'op': 'replace', 'path': '/list/1', 'value': {'id': 'X'}}]
        result = self.session().commit('image-a', patch, 'shift')
        self.assertTrue(result.allowed)
        self.assertEqual(self.book.get_object('image-a')['body']['list'],
                         [{'id': 'b'}, {'id': 'X'}])

    def test_array_shift_does_not_borrow_rule_for_old_index(self):
        # /list/1 is writable, but the removal shifts a *different* element
        # into place; the write target is now the original /list/2, whose
        # value the patch needs no read of, but we prove the index is
        # resolved against the mutated shadow, not the original document.
        self.grant({'patch:images', 'delete:/list/0', 'update:/list/0'})
        body = {'list': ['a', 'b', 'c']}
        self.book.put_object('image-a', 'prod', body)
        # After remove /list/0 the surviving list is [b, c]; writing /list/0
        # rewrites 'b'.  Rule update:/list/0 is needed, which we grant.
        result = self.session().commit(
            'image-a', [{'op': 'remove', 'path': '/list/0'},
                        {'op': 'replace', 'path': '/list/0', 'value': 'B'}], 'r')
        self.assertTrue(result.allowed)
        self.assertEqual(self.book.get_object('image-a')['body']['list'], ['B', 'c'])

    def test_denied_array_remove_expands_deleted_subtree(self):
        # Removing an object requires delete on each descendant pointer, so a
        # later hidden removal of a sensitive subtree is caught.
        self.grant({'patch:images', 'delete:/list/0'})
        body = {'list': [{'id': 'a', 'secret': 'x'}]}
        self.book.put_object('image-a', 'prod', body)
        result = self.session().commit(
            'image-a', [{'op': 'remove', 'path': '/list/0'}], 'r')
        self.assertFalse(result.allowed)
        self.assertTrue(result.reason.startswith('field rule absent for delete:/list/0/'))
        self.assertEqual(self.book.get_object('image-a')['body'], body)

    def test_test_op_branches_on_real_value(self):
        self.grant({'patch:images', 'get:/spec/image', 'update:/spec/image'})
        self.book.put_object('image-a', 'prod', self.SECRET_IMAGE)
        failing = self.session().commit(
            'image-a', [{'op': 'test', 'path': '/spec/image', 'value': 'nope'}], 'r1')
        self.assertFalse(failing.allowed)
        self.assertEqual(self.book.get_object('image-a')['body'], self.SECRET_IMAGE)
        passing = self.session().commit(
            'image-a', [{'op': 'test', 'path': '/spec/image',
                         'value': 'registry/local:v1'}], 'r2')
        self.assertTrue(passing.allowed)
        self.assertTrue(passing.committed)
        self.assertEqual(self.book.get_object('image-a')['version'], 2)

    def test_test_requires_read_rule(self):
        self.grant({'patch:images', 'update:/spec/image'})
        self.book.put_object('image-a', 'prod', self.SECRET_IMAGE)
        result = self.session().commit(
            'image-a', [{'op': 'test', 'path': '/spec/image',
                         'value': 'registry/local:v1'}], 'r')
        self.assertFalse(result.allowed)
        self.assertIn('get:/spec/image', result.reason)

    def test_static_effects_prove_public_only_patch_without_values(self):
        rules = {'patch:images', 'update:/spec/image'}
        proof = static_effects([{'op': 'replace', 'path': '/spec/image', 'value': 'v2'}])
        self.assertEqual(proof, [('update', '/spec/image')])
        # A symbolic copy proof names the source read even though nothing was
        # fetched from the object.
        copy_effects = static_effects(
            [{'op': 'copy', 'from': '/spec/token', 'path': '/spec/image'}])
        self.assertIn(('get', '/spec/token'), copy_effects)


class PatchPreviewRaceTests(PatchFixture):
    def setUp(self):
        super().setUp()
        self.grant({'patch:images', 'update:/spec/image'})
        self.book.put_object('image-a', 'prod', self.SECRET_IMAGE)

    def update_patch(self, value='registry/local:v2'):
        return [{'op': 'replace', 'path': '/spec/image', 'value': value}]

    def test_preview_success_then_object_changes_before_commit(self):
        session = self.session()
        patch = self.update_patch()
        self.assertTrue(session.preview('image-a', patch).allowed)
        # Another writer moves the object forward under the same generation.
        self.book.put_object('image-a', 'prod',
                             {'spec': {'image': 'other:v9', 'token': 'other'}})
        result = session.commit('image-a', patch, 'race-receipt')
        self.assertTrue(result.allowed)
        self.assertTrue(result.preview_stale)
        stored = self.book.get_object('image-a')
        # Commit re-executed against the *actual* current input, not the preview.
        self.assertEqual(stored['body']['spec']['image'], 'registry/local:v2')
        self.assertEqual(stored['body']['spec']['token'], 'other')
        self.assertEqual(stored['version'], 3)
        self.assertEqual(self.version_and_receipts('image-a')[1][-1]['receipt_id'],
                         'race-receipt')

    def test_preview_success_then_rule_withdrawn_before_commit(self):
        session = self.session()
        patch = self.update_patch()
        self.assertTrue(session.preview('image-a', patch).allowed)
        # Remove the field rule by publishing a new aggregate generation.
        self.book.source('image-role', 2, {'controller'}, {'patch:images'})
        self.book.aggregate('images-role', 2, {'controller'})
        self.book.bind('image-controller', 'images-role', 'prod', 2)
        result = session.commit('image-a', patch, 'race-rule')
        self.assertFalse(result.allowed)
        self.assertTrue(result.preview_stale)
        self.assertEqual(self.book.get_object('image-a')['body'], self.SECRET_IMAGE)
        self.assertEqual(self.book.get_object('image-a')['version'], 1)
        self.assertEqual(self.version_and_receipts('image-a')[1], [])

    def test_preview_success_then_revoke_before_commit(self):
        session = self.session()
        patch = self.update_patch()
        self.assertTrue(session.preview('image-a', patch).allowed)
        self.book.revoke('image-controller', 'images-role', 'prod', 1)
        result = session.commit('image-a', patch, 'race-revoke')
        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, 'binding revoked')
        self.assertEqual(self.book.get_object('image-a')['version'], 1)

    def test_preview_different_patch_cannot_be_committed(self):
        session = self.session()
        self.assertTrue(session.preview('image-a', self.update_patch('v2')).allowed)
        with self.assertRaises(PatchError):
            session.commit('image-a', self.update_patch('v3'), 'swap')

    def test_commit_without_preview_rechecks_current_input(self):
        # No preview is trusted: authorization runs at commit time.
        result = self.session().commit('image-a', self.update_patch(), 'direct')
        self.assertTrue(result.allowed)
        self.assertTrue(result.committed)


class PatchReceiptReuseTests(PatchFixture):
    """Acceptance: successful image update, then withdraw the rule and retry."""

    def test_successful_update_then_rule_withdrawal_rejects_second_patch(self):
        self.grant({'patch:images', 'update:/spec/image'})
        self.book.put_object('image-a', 'prod', self.SECRET_IMAGE)
        first = self.session().commit(
            'image-a', [{'op': 'replace', 'path': '/spec/image',
                         'value': 'registry/local:v2'}], 'receipt-first')
        self.assertTrue(first.allowed)
        self.assertTrue(first.committed)
        self.assertEqual(first.object_version, 2)
        self.assertEqual(first.aggregate_version, 1)

        # Withdraw the rule and publish generation 2 without the field grant.
        self.book.source('image-role', 2, {'controller'}, {'patch:images'})
        self.book.aggregate('images-role', 2, {'controller'})
        self.book.bind('image-controller', 'images-role', 'prod', 2)

        # Retrying the same receipt ID must not extend the old authorization.
        with self.assertRaises(RoleError):
            self.session(at=1).commit(
                'image-a', [{'op': 'replace', 'path': '/spec/image',
                             'value': 'registry/local:v3'}], 'receipt-first')

        # A fresh receipt against the new content is refused as well.
        second = self.session().commit(
            'image-a', [{'op': 'replace', 'path': '/spec/image',
                         'value': 'registry/local:v3'}], 'receipt-second')
        self.assertFalse(second.allowed)
        self.assertFalse(second.committed)

        stored = self.book.get_object('image-a')
        self.assertEqual(stored['body']['spec']['image'], 'registry/local:v2')
        self.assertEqual(stored['version'], 2)
        receipts = {row['receipt_id']: row for row in
                    self.version_and_receipts('image-a')[1]}
        self.assertEqual(set(receipts), {'receipt-first'})
        self.assertEqual(receipts['receipt-first']['aggregate_version'], 1)
        self.assertEqual(receipts['receipt-first']['allowed'], 1)

    def test_receipt_replay_same_content_same_generation_is_idempotent(self):
        self.grant({'patch:images', 'update:/spec/image'})
        self.book.put_object('image-a', 'prod', self.SECRET_IMAGE)
        patch = [{'op': 'replace', 'path': '/spec/image', 'value': 'v2'}]
        first = self.session().commit('image-a', patch, 'same')
        self.assertTrue(first.allowed)
        # Same receipt, same input, same generation: idempotent success.
        replay = self.session().commit('image-a', patch, 'same')
        self.assertTrue(replay.allowed)
        self.assertEqual(self.book.get_object('image-a')['version'], 2)
        self.assertEqual(len(self.version_and_receipts('image-a')[1]), 1)

    def test_receipt_replay_with_different_input_is_conflict(self):
        self.grant({'patch:images', 'update:/spec/image'})
        self.book.put_object('image-a', 'prod', self.SECRET_IMAGE)
        self.session().commit(
            'image-a', [{'op': 'replace', 'path': '/spec/image', 'value': 'v2'}], 'r')
        with self.assertRaises(RoleError):
            self.session().commit(
                'image-a', [{'op': 'replace', 'path': '/spec/image', 'value': 'v3'}], 'r')


class FieldResolutionTests(PatchFixture):
    def test_resolve_checks_read_and_write_fields_independently(self):
        self.grant({'get:pods', 'update:/spec/image'})
        allowed = self.book.resolve('image-controller', 'prod', 'pods', 'get',
                                    'images-role', 1,
                                    fields=['/metadata/name'])
        self.assertFalse(allowed.allowed)
        self.assertIn('get:/metadata/name', allowed.reason)
        write = self.book.resolve('image-controller', 'prod', 'pods', 'get',
                                  'images-role', 1, fields=[])
        self.assertTrue(write.allowed)

    def test_patch_resource_rule_required(self):
        self.grant({'update:/spec/image'})
        self.book.put_object('image-a', 'prod', self.SECRET_IMAGE)
        result = self.session().commit(
            'image-a', [{'op': 'replace', 'path': '/spec/image', 'value': 'v2'}], 'r')
        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, 'rule absent')
        self.assertEqual(self.book.get_object('image-a')['version'], 1)


class PatchOperationsTests(PatchFixture):
    def setUp(self):
        super().setUp()
        self.grant({'patch:images', 'get:/spec/**', 'update:/spec/**',
                    'delete:/spec/**', 'update:/items/**', 'get:/items/**',
                    'delete:/items/**'})

    def test_add_replace_remove_and_test_op(self):
        self.book.put_object('o', 'prod', {'spec': {'a': 1}})
        result = self.session().commit('o', [
            {'op': 'add', 'path': '/spec/b', 'value': 2},
            {'op': 'test', 'path': '/spec/b', 'value': 2},
            {'op': 'replace', 'path': '/spec/a', 'value': 9},
            {'op': 'remove', 'path': '/spec/b'},
        ], 'r')
        self.assertTrue(result.allowed)
        self.assertEqual(self.book.get_object('o')['body'], {'spec': {'a': 9}})

    def test_add_to_array_root_uses_dash(self):
        self.book.put_object('o', 'prod', {'items': [1, 2]})
        result = self.session().commit(
            'o', [{'op': 'add', 'path': '/items/-', 'value': 3}], 'r')
        self.assertTrue(result.allowed)
        self.assertEqual(self.book.get_object('o')['body']['items'], [1, 2, 3])

    def test_invalid_pointer_is_rejected_without_mutation(self):
        self.book.put_object('o', 'prod', {'spec': {'a': 1}})
        for bad in ['spec/a', '/spec/~2', '/spec/a/0']:
            with self.subTest(bad=bad):
                result = self.session().commit(
                    'o', [{'op': 'replace', 'path': bad, 'value': 2}], f'r-{bad}')
                self.assertFalse(result.allowed)
                self.assertEqual(self.book.get_object('o')['body'],
                                 {'spec': {'a': 1}})
                self.assertEqual(self.book.get_object('o')['version'], 1)

    def test_unknown_op_rejected(self):
        self.book.put_object('o', 'prod', {'spec': {'a': 1}})
        result = self.session().commit(
            'o', [{'op': 'merge', 'path': '/spec', 'value': {}}], 'r')
        self.assertFalse(result.allowed)
        self.assertIn('unknown patch op', result.reason)


if __name__ == '__main__':
    unittest.main()
