import json
import pathlib
import tempfile
import unittest
from cloudlab.rbac_cli import run


EXAMPLES = pathlib.Path(__file__).resolve().parents[1] / 'examples'


class PublicCommandTests(unittest.TestCase):
    def case(self, index, kind):
        return json.loads((EXAMPLES / f'{index}-{kind}.json').read_text(encoding='utf-8'))

    def execute(self, command, case):
        with tempfile.TemporaryDirectory() as folder:
            return run(str(pathlib.Path(folder) / 'rbac.sqlite'), case, command)

    def test_withdrawn_source_removes_effective_rules(self):
        normal=self.execute('role-source', self.case(1, 'normal'))
        failure=self.execute('role-source', self.case(1, 'failure'))
        self.assertEqual(normal['outcome'], 'effective')
        self.assertEqual(failure['outcome'], 'empty')
        self.assertEqual(normal['evidence_report']['source_versions'], {'read-pods': 1})
        self.assertNotEqual(normal['evidence_report']['digest'],failure['evidence_report']['digest'])

    def test_namespace_boundary_changes_access_decision(self):
        self.assertEqual(self.execute('permission-resolution', self.case(2, 'normal'))['outcome'],
                         'resolved')
        self.assertEqual(self.execute('permission-resolution', self.case(2, 'failure'))['outcome'],
                         'denied')

    def test_late_receipt_reopens_revocation_audit(self):
        self.assertEqual(self.execute('revocation-ledger', self.case(3, 'normal'))['outcome'],
                         'resolved')
        failed=self.execute('revocation-ledger', self.case(3, 'failure'))
        self.assertEqual(failed['outcome'], 'recheck')
        self.assertEqual(failed['evidence_report']['outcome'],'recheck')


if __name__ == '__main__':
    unittest.main()
