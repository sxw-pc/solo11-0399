"""Tests for exhaustive delegation containment and its RBAC integration.

The proof must cover the whole request space of arbitrary finite-length
strings, never a bounded name enumeration.  These tests exercise:

* safe inclusions over large/long namespaces proved without a name-length
  ceiling;
* unsafe delegations that return a concrete counterexample, re-checked by the
  independent derivative-free request interpreter;
* the single countable state budget, whose exhaustion yields ``undecided``
  while leaving the original binding untouched;
* the lifecycle after registration: parent-role shrinkage and source
  withdrawal suspend the delegation, unrelated role updates do not, and
  historical usage receipts are immutable.
"""

import json
import pathlib
import sqlite3
import tempfile
import unittest

from cloudlab.delegation_language import (
    PatternSyntaxError, parse_pattern, parse_policy, prove_containment,
    tree_formula_allows, tree_matches)
from cloudlab.rbac import RoleBook, RoleError
from cloudlab.rbac_report import build_delegation_report


def glob_rule(verb, resource, namespace=None):
    atoms = [{'verb': verb}, {'resource': resource}]
    if namespace is not None:
        atoms.append({'namespace': namespace})
    return json.dumps({'rule': {'all': atoms}})


def policy(rule_text):
    return parse_policy(rule_text)


class PatternLanguageTests(unittest.TestCase):
    def test_wildcard_semantics(self):
        self.assertTrue(tree_matches(parse_pattern('?'), 'a'))
        self.assertFalse(tree_matches(parse_pattern('?'), ''))
        self.assertFalse(tree_matches(parse_pattern('?'), 'ab'))
        self.assertTrue(tree_matches(parse_pattern('*'), ''))
        self.assertTrue(tree_matches(parse_pattern('*'), 'anything'))
        # postfix closure, not a standalone segment
        self.assertTrue(tree_matches(parse_pattern('a*'), ''))
        self.assertTrue(tree_matches(parse_pattern('a*'), 'aaa'))
        self.assertFalse(tree_matches(parse_pattern('a*'), 'ab'))
        self.assertTrue(tree_matches(parse_pattern('a?c'), 'abc'))
        self.assertFalse(tree_matches(parse_pattern('a?c'), 'ac'))

    def test_union_complement_and_escapes(self):
        self.assertTrue(tree_matches(parse_pattern('a|aa'), 'aa'))
        self.assertFalse(tree_matches(parse_pattern('a|aa'), 'aaa'))
        self.assertFalse(tree_matches(parse_pattern('~(ab)'), 'ab'))
        self.assertTrue(tree_matches(parse_pattern('~(ab)'), 'abc'))
        self.assertTrue(tree_matches(parse_pattern('a\\*b'), 'a*b'))
        self.assertFalse(tree_matches(parse_pattern('a\\*b'), 'axxb'))

    def test_reject_executable_or_regex_like_input(self):
        with self.assertRaises(PatternSyntaxError):
            parse_pattern('a(b')
        with self.assertRaises(PatternSyntaxError):
            parse_pattern('~')
        with self.assertRaises(PatternSyntaxError):
            parse_pattern('(a|b')


class ContainmentProofTests(unittest.TestCase):
    def assertIncluded(self, child, parent, namespace=None, limit=100000):
        result = prove_containment(limit, child, parent, namespace)
        self.assertEqual(result['verdict'], 'included', result)
        return result

    def assertCounterexample(self, child, parent, namespace=None, limit=100000):
        result = prove_containment(limit, child, parent, namespace)
        self.assertEqual(result['verdict'], 'counterexample', result)
        witness = result['witness']
        self.assertEqual(len(witness), 3)
        # Independent re-check with the derivative-free interpreter.
        self.assertTrue(tree_formula_allows(child, witness), witness)
        self.assertFalse(tree_formula_allows(parent, witness), witness)
        return result

    def test_safe_inclusions_are_proved_exhaustively(self):
        # even-a language is a subset of all-a language
        self.assertIncluded(policy(glob_rule('get', '(aa)*b')),
                            policy(glob_rule('get', 'a*b')))
        # single-char wildcard subset of the full universe
        self.assertIncluded(policy(glob_rule('get', '?')),
                            policy(glob_rule('get', '*')))
        # any concrete policy is subset of the universe
        self.assertIncluded(policy(glob_rule('get', 'a*b*')),
                            policy(glob_rule('get', '*')))

    def test_counterexample_through_complement_overlap(self):
        child = policy(glob_rule('get', '~(a*)'))
        parent = policy(glob_rule('get', 'a*|b*'))
        result = self.assertCounterexample(child, parent)
        # witness must be a finite string the child allows but parent rejects
        self.assertTrue(result['witness'][2])

    def test_namespace_partition_is_exhaustive(self):
        parent = policy(glob_rule('get', 'a*', namespace='prod'))
        child = policy(glob_rule('get', 'a*'))
        self.assertIncluded(child, parent, namespace='prod')
        result = self.assertCounterexample(child, parent, namespace='stage')
        self.assertEqual(result['witness'][0], 'stage')

    def test_long_names_do_not_need_a_name_length_ceiling(self):
        # A 50k-character literal is contained in the universe, and the proof
        # work (derivative states) is constant because the universe atom
        # normalizes at seed construction.  No finite name bound is used.
        big = 'a' * 50000
        child = policy(glob_rule('get', big))
        parent = policy(glob_rule('get', '*'))
        result = self.assertIncluded(child, parent, limit=1000)
        self.assertLess(result['states_used'], 50)
        # Compare against a short literal: the proof effort is the same even
        # though the input name differs by five orders of magnitude, proving
        # there is no per-name enumeration in the proof.
        small = policy(glob_rule('get', 'a'))
        small_result = self.assertIncluded(small, parent, limit=1000)
        self.assertEqual(result['states_used'], small_result['states_used'])
        self.assertEqual(result['explored_states'],
                         small_result['explored_states'])

    def test_long_prefix_difference_is_detected(self):
        # Difference hiding behind a long shared prefix: the child language
        # accepts an extra long name the parent does not.
        prefix = 'a' * 5000
        child = policy(glob_rule('get', prefix + 'b|' + prefix + 'c'))
        parent = policy(glob_rule('get', prefix + 'b'))
        result = self.assertCounterexample(child, parent, limit=200000)
        self.assertEqual(result['witness'][2], prefix + 'c')

    def test_proof_is_deterministic_and_recheckable(self):
        child = policy(glob_rule('get', 'a*b'))
        parent = policy(glob_rule('get', '(aa)*b'))
        first = prove_containment(100000, child, parent)
        second = prove_containment(100000, child, parent)
        self.assertEqual(first['verdict'], second['verdict'])
        self.assertEqual(first['witness'], second['witness'])
        # the same witness must survive an independent interpreter re-check
        self.assertTrue(tree_formula_allows(child, first['witness']))
        self.assertFalse(tree_formula_allows(parent, first['witness']))

    def test_state_budget_is_single_and_enforced(self):
        child = policy(glob_rule('get', 'a*b'))
        parent = policy(glob_rule('get', '(aa)*b'))
        # A capacity too small to finish must report undecided, never claim
        # containment, and the same policies succeed with a larger budget.
        tight = prove_containment(20, child, parent)
        self.assertEqual(tight['verdict'], 'undecided')
        self.assertEqual(tight['states_used'], tight['state_limit'])
        generous = prove_containment(100000, child, parent)
        self.assertEqual(generous['verdict'], 'counterexample')
        # capacity is not a policy: witnesses agree where both finish
        self.assertIsNotNone(generous['witness'])

    def test_undecided_never_falsely_claims_inclusion(self):
        child = policy(glob_rule('get', '(ab|a)*c'))
        parent = policy(glob_rule('get', '(ab)*c|a*c'))
        result = prove_containment(5, child, parent)
        self.assertEqual(result['verdict'], 'undecided')
        self.assertIn('budget', result['reason'])


class DelegationRbacTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = sqlite3.connect(str(pathlib.Path(self.tmp.name) / 'rbac.sqlite'))
        self.db.row_factory = sqlite3.Row
        self.book = RoleBook(self.db, state_limit=50000)

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def _make_aggregate(self, agg_id, role_id, labels, rules, version=1):
        self.book.source(role_id, version, labels, set(rules))
        self.book.aggregate(agg_id, version, set(labels))
        return version

    def _bind(self, subject, agg_id, namespace='prod', version=1):
        self.book.bind(subject, agg_id, namespace, version)

    def test_safe_delegation_is_active_and_usable(self):
        # parent grants get on a*b; child only asks the even-a subset
        self._make_aggregate('parent-agg', 'parent-role', {'team-a'},
                             {glob_rule('get', 'a*b')})
        self._make_aggregate('child-agg', 'child-role', {'team-b'},
                             {glob_rule('get', '(aa)*b')})
        self._bind('parent-svc', 'parent-agg')
        self._bind('child-svc', 'child-agg')
        reg = self.book.register_delegation('d1', 'parent-svc', 'parent-agg',
                                            'child-svc', 'child-agg', 'prod', 10)
        self.assertEqual(reg['status'], 'active')
        decision = self.book.record_delegation_use(
            'r1', 'd1', 'child-svc', 'prod', 'aab', 'get', 11)
        self.assertTrue(decision.allowed)

    def test_unsafe_delegation_is_rejected_with_verifiable_counterexample(self):
        self._make_aggregate('parent-agg', 'parent-role', {'team-a'},
                             {glob_rule('get', '(aa)*b')})
        self._make_aggregate('child-agg', 'child-role', {'team-b'},
                             {glob_rule('get', 'a*b')})
        self._bind('parent-svc', 'parent-agg')
        reg = self.book.register_delegation('d2', 'parent-svc', 'parent-agg',
                                            'child-svc', 'child-agg', 'prod', 10)
        self.assertEqual(reg['status'], 'rejected')
        witness = reg['proof']['witness']
        self.assertIsNotNone(witness)
        # counterexample re-checked through the independent interpreter
        check = self.book.verify_witness('d2')
        self.assertTrue(check['has_witness'])
        self.assertTrue(check['child_allows'])
        self.assertFalse(check['parent_allows_currently'])
        self.assertTrue(check['counterexample_still_valid'])
        # a rejected delegation cannot be used
        denied = self.book.resolve_delegation('d2', 'prod', witness[2],
                                              witness[1], 11)
        self.assertFalse(denied.allowed)

    def test_undecided_delegation_grants_nothing(self):
        book = RoleBook(self.db, state_limit=10)
        self._make_aggregate('parent-agg', 'parent-role', {'team-a'},
                             {glob_rule('get', '(aa)*b')})
        self._make_aggregate('child-agg', 'child-role', {'team-b'},
                             {glob_rule('get', 'a*b')})
        self._bind('parent-svc', 'parent-agg')
        self._bind('child-svc', 'child-agg')
        reg = book.register_delegation('d3', 'parent-svc', 'parent-agg',
                                       'child-svc', 'child-agg', 'prod', 10)
        self.assertEqual(reg['status'], 'undecided')
        denied = book.resolve_delegation('d3', 'prod', 'aab', 'get', 11)
        self.assertFalse(denied.allowed)
        # the original subject bindings are untouched
        binding = self.db.execute(
            'SELECT * FROM subject_bindings WHERE subject=?',
            ('child-svc',)).fetchone()
        self.assertIsNotNone(binding)

    def test_parent_shrinkage_suspends_previously_active_delegation(self):
        self._make_aggregate('parent-agg', 'parent-role', {'team-a'},
                             {glob_rule('get', 'a*b')})
        self._make_aggregate('child-agg', 'child-role', {'team-b'},
                             {glob_rule('get', '(aa)*b')})
        self._bind('parent-svc', 'parent-agg')
        self.book.register_delegation('d4', 'parent-svc', 'parent-agg',
                                      'child-svc', 'child-agg', 'prod', 10)
        self.book.record_delegation_use('before', 'd4', 'child-svc', 'prod',
                                        'aab', 'get', 11)
        # First shrink: parent becomes the even-a language, which still fully
        # contains the even-a child, so the delegation stays active.
        self.book.source('parent-role', 2, {'team-a'},
                         {glob_rule('get', '(aa)*b')})
        self.book.aggregate('parent-agg', 2, {'team-a'})
        self.book.bind('parent-svc', 'parent-agg', 'prod', 2)
        still_active = self.book.revalidate_delegation('d4')
        self.assertEqual(still_active['status'], 'active')
        # Second shrink to multiples of four a's: the child's two-a request
        # 'aab' now escapes the parent, so the old proof must stop backing it.
        self.book.source('parent-role', 3, {'team-a'},
                         {glob_rule('get', '(aaaa)*b')})
        self.book.aggregate('parent-agg', 3, {'team-a'})
        self.book.bind('parent-svc', 'parent-agg', 'prod', 3)
        revalidated = self.book.revalidate_delegation('d4')
        self.assertEqual(revalidated['status'], 'suspended')
        denied = self.book.resolve_delegation('d4', 'prod', 'aab', 'get', 12)
        self.assertFalse(denied.allowed)
        # historical receipt must survive unchanged
        old = self.db.execute(
            'SELECT * FROM delegation_receipts WHERE receipt_id=?',
            ('before',)).fetchone()
        self.assertTrue(old['allowed'])

    def test_source_withdrawal_suspends_delegation(self):
        self._make_aggregate('parent-agg', 'parent-role', {'team-a'},
                             {glob_rule('get', 'a*b')})
        self._make_aggregate('child-agg', 'child-role', {'team-b'},
                             {glob_rule('get', '(aa)*b')})
        self._bind('parent-svc', 'parent-agg')
        self.book.register_delegation('d5', 'parent-svc', 'parent-agg',
                                      'child-svc', 'child-agg', 'prod', 10)
        # withdraw the parent source: new aggregate has no effective rules
        self.book.source('parent-role', 2, {'team-a'}, set(), withdrawn=True)
        self.book.aggregate('parent-agg', 2, {'team-a'})
        self.book.bind('parent-svc', 'parent-agg', 'prod', 2)
        revalidated = self.book.revalidate_delegation('d5')
        self.assertEqual(revalidated['status'], 'suspended')

    def test_unrelated_role_update_does_not_suspend(self):
        self._make_aggregate('parent-agg', 'parent-role', {'team-a'},
                             {glob_rule('get', 'a*b')})
        self._make_aggregate('child-agg', 'child-role', {'team-b'},
                             {glob_rule('get', '(aa)*b')})
        self._bind('parent-svc', 'parent-agg')
        self.book.register_delegation('d6', 'parent-svc', 'parent-agg',
                                      'child-svc', 'child-agg', 'prod', 10)
        # A wholly separate aggregate changes; the delegation's parent content
        # is identical, so the proof must continue to stand.
        self._make_aggregate('other-agg', 'other-role', {'team-c'},
                             {'delete:things'}, version=1)
        self.book.bind('other-svc', 'other-agg', 'prod', 1)
        # Even a new parent *version* with identical effective rules must not
        # suspend the delegation (content equality, not version equality).
        self.book.source('parent-role', 2, {'team-a'},
                         {glob_rule('get', 'a*b')})
        self.book.aggregate('parent-agg', 2, {'team-a'})
        self.book.bind('parent-svc', 'parent-agg', 'prod', 2)
        revalidated = self.book.revalidate_delegation('d6')
        self.assertEqual(revalidated['status'], 'active')
        decision = self.book.resolve_delegation('d6', 'prod', 'aab', 'get', 12)
        self.assertTrue(decision.allowed)

    def test_usage_history_is_immutable(self):
        self._make_aggregate('parent-agg', 'parent-role', {'team-a'},
                             {glob_rule('get', 'a*b')})
        self._make_aggregate('child-agg', 'child-role', {'team-b'},
                             {glob_rule('get', '(aa)*b')})
        self._bind('parent-svc', 'parent-agg')
        self.book.register_delegation('d7', 'parent-svc', 'parent-agg',
                                      'child-svc', 'child-agg', 'prod', 10)
        first = self.book.record_delegation_use('h1', 'd7', 'child-svc',
                                                'prod', 'aab', 'get', 11)
        self.assertTrue(first.allowed)
        # Later suspension must not rewrite the earlier receipt.
        self.book.source('parent-role', 2, {'team-a'},
                         {glob_rule('get', '(aaaa)*b')})
        self.book.aggregate('parent-agg', 2, {'team-a'})
        self.book.bind('parent-svc', 'parent-agg', 'prod', 2)
        self.book.revalidate_delegation('d7')
        receipt = self.db.execute(
            'SELECT * FROM delegation_receipts WHERE receipt_id=?',
            ('h1',)).fetchone()
        self.assertTrue(receipt['allowed'])
        self.assertEqual(receipt['reason'], first.reason)
        # receipt idempotency
        again = self.book.record_delegation_use('h1', 'd7', 'child-svc',
                                                'prod', 'aab', 'get', 11)
        self.assertEqual(again.allowed, first.allowed)

    def test_report_revalidates_from_persisted_rules(self):
        self._make_aggregate('parent-agg', 'parent-role', {'team-a'},
                             {glob_rule('get', 'a*b')})
        self._make_aggregate('child-agg', 'child-role', {'team-b'},
                             {glob_rule('get', '(aa)*b')})
        self._bind('parent-svc', 'parent-agg')
        self.book.register_delegation('d8', 'parent-svc', 'parent-agg',
                                      'child-svc', 'child-agg', 'prod', 10)
        report = build_delegation_report(self.book)
        self.assertEqual(report['delegation_count'], 1)
        entry = report['delegations'][0]
        self.assertEqual(entry['current_verdict'], 'included')
        self.assertIn('parent-role', entry['parent_sources'])
        self.assertFalse(entry['parent_changed_since_registration'])

    def test_report_independently_confirms_counterexample(self):
        self._make_aggregate('parent-agg', 'parent-role', {'team-a'},
                             {glob_rule('get', '(aa)*b')})
        self._make_aggregate('child-agg', 'child-role', {'team-b'},
                             {glob_rule('get', 'a*b')})
        self._bind('parent-svc', 'parent-agg')
        self.book.register_delegation('d9', 'parent-svc', 'parent-agg',
                                      'child-svc', 'child-agg', 'prod', 10)
        report = build_delegation_report(self.book)
        entry = report['delegations'][0]
        self.assertEqual(entry['current_verdict'], 'counterexample')
        check = entry['witness_check']
        self.assertIsNotNone(check)
        self.assertTrue(check['independently_confirmed'])
        self.assertTrue(check['child_allows'])
        self.assertTrue(check['parent_denies'])


if __name__ == '__main__':
    unittest.main()
