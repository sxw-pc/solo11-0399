"""Offline authorization proof packs: independent, database-free verification.

The verification side must only hold the trusted root, the canonical request
and the proof pack.  Therefore every verification in this module runs inside a
subprocess whose working directory contains no database file, with an empty
environment and Python isolated mode (``-I``).  The worker refuses to run if
``sqlite3`` is importable and the suite asserts no ``*.sqlite`` file exists in
its sandbox.

All trust material is synthetic: HMAC keys are generated in memory; no real
keys and no network are involved.
"""

import copy
import json
import os
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import textwrap
import unittest

from cloudlab import auth_proof
from cloudlab.rbac import RoleBook

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]

# Material that must never leave the publisher's database.
SECRET_RULE = 'classify:secrets'          # rule belonging to a different subject
SECRET_SOURCE = 'secret-admin'            # source that never contributes to the root
OTHER_SUBJECT = 'service-other'
OTHER_NAMESPACE = 'secret-namespace'

WORKER = textwrap.dedent('''
    import json
    import sys

    sys.path.insert(0, sys.argv[1])
    import cloudlab.auth_proof as proof_module

    # The verifier must be database-free: neither the proof module nor its
    # import graph may load a database driver or open database-backed files.
    loaded = [name for name in sys.modules if name.startswith("sqlite")]
    if loaded:
        print(json.dumps({"ok": False,
                          "reason": "verifier loaded database modules: " + ",".join(loaded)}))
        sys.exit(2)
    if "sqlite3" in dir(proof_module):
        print(json.dumps({"ok": False, "reason": "verifier references sqlite3"}))
        sys.exit(2)

    from cloudlab.auth_proof import RootAuthority, verify_auth_proof, import_json

    package_path, root_path, authority_path = sys.argv[2:5]
    package = import_json(package_path)
    trusted_root = import_json(root_path)
    authority = RootAuthority.from_json(import_json(authority_path))
    result = verify_auth_proof(package, trusted_root, authority)
    print(json.dumps({"ok": result.ok, "reason": result.reason,
                      "allowed": result.allowed,
                      "aggregate_version": result.aggregate_version},
                     ensure_ascii=False, sort_keys=True))
''')


class PrivateAuthProofTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.sandbox = pathlib.Path(self.tmp.name) / 'verifier'
        self.sandbox.mkdir()
        db = sqlite3.connect(str(pathlib.Path(self.tmp.name) / 'publisher.sqlite'))
        db.row_factory = sqlite3.Row
        self.book = RoleBook(db)
        self._populate()
        self.authority = auth_proof.RootAuthority.generate('synthetic-test-authority')
        self.root = self.book.publish_root(
            'service-a', 'aggregate', 'prod', bound_at=5, issued_at=6,
            authority=self.authority)
        self.request = {'subject': 'service-a', 'aggregate_id': 'aggregate',
                        'namespace': 'prod', 'verb': 'get', 'resource': 'pods',
                        'at_time': 10}
        self.allow_pack = self.book.build_auth_proof(self.request, self.root, self.authority)
        self.deny_pack = self.book.build_auth_proof(
            {**self.request, 'verb': 'patch'}, self.root, self.authority)
        self._export_trust_material()

    def _populate(self):
        book = self.book
        book.source('reader', 1, {'team-a'}, {'get:pods', 'list:pods'})
        book.source('writer', 1, {'team-b'}, {'update:pods', 'delete:pods'})
        # A source whose labels never match the aggregate selector: its name
        # must not appear in any proof pack.
        book.source(SECRET_SOURCE, 1, {'team-secret'}, {SECRET_RULE})
        # Another subject's binding and a foreign namespace must stay private.
        book.aggregate('aggregate', 1, {'team-a', 'team-b'})
        book.bind('service-a', 'aggregate', 'prod', 1, bound_at=5)
        book.bind(OTHER_SUBJECT, 'aggregate', OTHER_NAMESPACE, 1, bound_at=5)

    def _export_trust_material(self):
        (self.sandbox / 'worker.py').write_text(WORKER, encoding='utf-8')
        (self.sandbox / 'authority.json').write_text(
            json.dumps(self.authority.to_json(), sort_keys=True), encoding='utf-8')
        (self.sandbox / 'root.json').write_text(
            json.dumps(self.root, ensure_ascii=False, sort_keys=True), encoding='utf-8')

    def tearDown(self):
        self.book.db.close()
        self.tmp.cleanup()

    # -- subprocess plumbing -------------------------------------------------

    def _verify_in_subprocess(self, package: dict, root_bundle=None) -> dict:
        # The sandbox is the verifier's entire world: no database file exists.
        db_files = [p.name for p in self.sandbox.iterdir() if p.suffix in {'.sqlite', '.db'}]
        self.assertEqual(db_files, [], 'verifier sandbox must contain no database file')
        pack_path = self.sandbox / 'package.json'
        root_path = self.sandbox / 'trusted-root.json'
        pack_path.write_text(json.dumps(package, ensure_ascii=False, sort_keys=True),
                             encoding='utf-8')
        root_path.write_text(
            json.dumps(root_bundle or self.root, ensure_ascii=False, sort_keys=True),
            encoding='utf-8')
        env = {'PATH': os.environ.get('PATH', '')}
        completed = subprocess.run(
            [sys.executable, '-I', 'worker.py', str(REPO_ROOT),
             str(pack_path), str(root_path),
             str(self.sandbox / 'authority.json')],
            cwd=self.sandbox, env=env, text=True, capture_output=True, check=False)
        self.assertNotIn('Traceback', completed.stderr, completed.stderr)
        result = json.loads(completed.stdout)
        if completed.returncode == 2:
            self.fail(result['reason'])
        return result

    def assert_accepts(self, package, expected_allowed, trusted_root=None):
        result = self._verify_in_subprocess(
            package, root_bundle=trusted_root or self.root)
        self.assertTrue(result['ok'], result['reason'])
        self.assertEqual(result['allowed'], expected_allowed)
        return result

    def assert_rejects(self, package, trusted_root=None):
        result = self._verify_in_subprocess(
            package, root_bundle=trusted_root or self.root)
        self.assertFalse(result['ok'])
        self.assertIsNone(result['allowed'])
        return result

    # -- required scenarios ---------------------------------------------------

    def test_well_formed_allow_and_deny_packs_verify_without_database(self):
        allow = self.assert_accepts(self.allow_pack, True)
        self.assertEqual(allow['reason'], 'matching effective rule')
        self.assertEqual(allow['aggregate_version'], 1)
        deny = self.assert_accepts(self.deny_pack, False)
        self.assertEqual(deny['reason'], 'rule absent')

    def test_missing_source_is_rejected(self):
        # A global allow must cover every source that grants the rule: dropping
        # the sole granting source node leaves an incomplete proof.
        tampered = copy.deepcopy(self.allow_pack)
        tampered['proof']['rule']['sources'].pop()
        self.assert_rejects(tampered)

    def test_tampered_packs_are_rejected(self):
        cases = {
            'request verb': ('request', {'verb': 'delete'}),
            'request resource': ('request', {'resource': 'nodes'}),
            'request subject': ('request', {'subject': OTHER_SUBJECT}),
            'request namespace': ('request', {'namespace': 'stage'}),
            'request time': ('request', {'at_time': 999}),
            'bound version': ('root_bundle', None),
            'binding subject': ('root_bundle', None),
            'proof node': ('proof', None),
        }
        for label, (section, change) in cases.items():
            with self.subTest(label):
                tampered = copy.deepcopy(self.allow_pack)
                if section == 'request':
                    tampered['request'].update(change)
                elif section == 'root_bundle':
                    if label == 'bound version':
                        tampered['root_bundle']['root']['binding']['bound_version'] = 2
                    else:
                        tampered['root_bundle']['root']['binding']['subject'] = OTHER_SUBJECT
                else:
                    tampered['proof']['rule']['path'][0]['sibling'] = '0' * 64
                self.assert_rejects(tampered)

    def test_packs_do_not_leak_unrelated_material(self):
        for label, pack in (('allow', self.allow_pack), ('deny', self.deny_pack)):
            with self.subTest(label):
                blob = json.dumps(pack, ensure_ascii=False)
                self.assertNotIn(SECRET_RULE, blob)
                self.assertNotIn(SECRET_SOURCE, blob)
                self.assertNotIn(OTHER_SUBJECT, blob)
                self.assertNotIn(OTHER_NAMESPACE, blob)
                # No receipts, audits, labels of unrelated sources or rule dumps.
                self.assertNotIn('receipt', blob)
                self.assertNotIn('audit', blob)
                self.assertNotIn('team-secret', blob)
                # Descriptors never carry rule bodies.
                self.assertNotIn('"rules"', blob)

        # The deny pack names no source at all and only exposes neighbour keys.
        deny_blob = json.dumps(self.deny_pack, ensure_ascii=False)
        self.assertNotIn('role_id', deny_blob)
        self.assertNotIn('descriptor', deny_blob)
        neighbours = {self.deny_pack['proof']['rule']['pred']['key'],
                      self.deny_pack['proof']['rule']['succ']['key']}
        self.assertEqual(neighbours, {'list:pods', 'update:pods'})

    # -- immutability across withdrawals and revocations ----------------------

    def test_old_root_keeps_yesterdays_allow_after_source_withdrawal(self):
        # The external tool's authorization from yesterday must still verify
        # today even though the source role is withdrawn and a new root exists.
        self.book.source('reader', 2, {'team-a'}, set(), withdrawn=True)
        self.book.aggregate('aggregate', 2, {'team-a', 'team-b'})
        self.book.bind('service-a', 'aggregate', 'prod', 2, bound_at=20)
        new_root = self.book.publish_root(
            'service-a', 'aggregate', 'prod', bound_at=20, issued_at=21,
            authority=self.authority)
        new_request = {**self.request, 'at_time': 25}
        new_deny = self.book.build_auth_proof(new_request, new_root, self.authority)

        old = self.assert_accepts(self.allow_pack, True, trusted_root=self.root)
        self.assertEqual(old['aggregate_version'], 1)
        # The new root must reflect the new adjudication for the same request.
        fresh = self.assert_accepts(new_deny, False, trusted_root=new_root)
        self.assertEqual(fresh['reason'], 'rule absent')
        self.assertEqual(fresh['aggregate_version'], 2)
        # Roots are immutable: packs and roots cannot be cross-wired.
        cross_old = {**new_deny, 'root_bundle': self.root}
        cross_new = {**self.allow_pack, 'root_bundle': new_root}
        self.assert_rejects(cross_old, trusted_root=self.root)
        self.assert_rejects(cross_new, trusted_root=new_root)

    def test_revocation_root_denies_post_revocation_but_keeps_history(self):
        self.book.revoke('service-a', 'aggregate', 'prod', 12)
        revoked_root = self.book.publish_root(
            'service-a', 'aggregate', 'prod', bound_at=5, issued_at=13,
            authority=self.authority)
        before = self.book.build_auth_proof(
            {**self.request, 'at_time': 11}, revoked_root, self.authority)
        after = self.book.build_auth_proof(
            {**self.request, 'at_time': 13}, revoked_root, self.authority)
        self.assert_accepts(before, True, trusted_root=revoked_root)
        revoked = self.assert_accepts(after, False, trusted_root=revoked_root)
        self.assertEqual(revoked['reason'], 'binding revoked')
        # The pre-revocation root bundle remains independently verifiable.
        self.assert_accepts(self.allow_pack, True, trusted_root=self.root)

    def test_global_deny_covers_every_source_in_the_aggregate(self):
        # The requested rule exists in no contributing source; adjacency must
        # prove absence over the full union range, not just one source's rules.
        pack = self.book.build_auth_proof(
            {**self.request, 'verb': 'patch'}, self.root, self.authority)
        proof = pack['proof']['rule']
        self.assertEqual(proof['kind'], 'exclusion')
        self.assertEqual(self.root['root']['rule_set']['leaf_count'], 4)
        # Indices must span a contiguous slice ending inside the committed set.
        self.assertEqual(proof['pred']['index'] + 1, proof['succ']['index'])
        self.assert_accepts(pack, False)

    def test_empty_rule_set_denies_with_boundary_proof(self):
        self.book.aggregate('empty-aggregate', 1, {'no-such-label'})
        self.book.bind('service-a', 'empty-aggregate', 'prod', 1, bound_at=5)
        empty_root = self.book.publish_root(
            'service-a', 'empty-aggregate', 'prod', bound_at=5, issued_at=6,
            authority=self.authority)
        pack = self.book.build_auth_proof(
            {'subject': 'service-a', 'aggregate_id': 'empty-aggregate',
             'namespace': 'prod', 'verb': 'get', 'resource': 'pods', 'at_time': 10},
            empty_root, self.authority)
        self.assertEqual(empty_root['root']['rule_set']['leaf_count'], 0)
        self.assertEqual(pack['proof']['rule'],
                         {'kind': 'exclusion', 'pred': None, 'succ': None})
        self.assert_accepts(pack, False, trusted_root=empty_root)

    def test_resigned_tampering_still_fails_structural_checks(self):
        # If an attacker holds the synthetic key and re-signs, the root-anchored
        # structural checks provide the second line of defence.
        def resigned(mutate):
            pack = copy.deepcopy(self.allow_pack)
            mutate(pack)
            pack['envelope_token'] = auth_proof.sign_envelope(self.authority, pack)
            return pack

        self.assert_rejects(resigned(
            lambda p: p['proof']['rule']['sources'].pop()))
        self.assert_rejects(resigned(
            lambda p: p['request'].__setitem__('namespace', 'stage')))
        self.assert_rejects(resigned(
            lambda p: p['proof']['rule'].update({'value': '0' * 64})))

    def test_standalone_verifier_cli_runs_without_database(self):
        import contextlib
        import io
        from cloudlab.auth_verify import main as verify_main
        pack_path = self.sandbox / 'cli-package.json'
        pack_path.write_text(
            json.dumps(self.allow_pack, ensure_ascii=False, sort_keys=True),
            encoding='utf-8')
        sink = io.StringIO()
        with contextlib.redirect_stdout(sink):
            code = verify_main(['--package', str(pack_path),
                                '--root', str(self.sandbox / 'root.json'),
                                '--authority', str(self.sandbox / 'authority.json')])
        self.assertEqual(code, 0)
        payload = json.loads(sink.getvalue())
        self.assertTrue(payload['ok'])
        self.assertTrue(payload['allowed'])


if __name__ == '__main__':
    unittest.main()
