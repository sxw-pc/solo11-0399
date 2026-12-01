"""Versioned role aggregation, permission resolution and revocation evidence."""

import hashlib
import json
import sqlite3
from dataclasses import dataclass

from .delegation_language import (parse_policy, prove_containment,
                                  tree_formula_allows, PatternSyntaxError)


class RoleError(ValueError):
    pass


# One countable proof-state budget shared by every piece of delegation proof
# work in this RoleBook.  It is a capacity of the proof representation, not a
# different authorization policy: the same limit governs every delegation.
DEFAULT_STATE_LIMIT = 20000


@dataclass(frozen=True)
class AccessDecision:
    allowed: bool
    reason: str
    aggregate_version: int
    proof: tuple[str, ...]


class RoleBook:
    def __init__(self, db: sqlite3.Connection, state_limit: int = DEFAULT_STATE_LIMIT):
        self.db = db
        self.state_limit = state_limit
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS source_roles (
          role_id TEXT NOT NULL, version INTEGER NOT NULL,
          labels TEXT NOT NULL, rules TEXT NOT NULL, withdrawn INTEGER NOT NULL,
          PRIMARY KEY(role_id,version));
        CREATE TABLE IF NOT EXISTS aggregates (
          aggregate_id TEXT NOT NULL, version INTEGER NOT NULL,
          selector TEXT NOT NULL, source_versions TEXT NOT NULL,
          effective_rules TEXT NOT NULL, PRIMARY KEY(aggregate_id,version));
        CREATE TABLE IF NOT EXISTS subject_bindings (
          subject TEXT NOT NULL, aggregate_id TEXT NOT NULL,
          namespace TEXT NOT NULL, bound_version INTEGER NOT NULL,
          PRIMARY KEY(subject,aggregate_id,namespace));
        CREATE TABLE IF NOT EXISTS access_receipts (
          receipt_id TEXT PRIMARY KEY, subject TEXT NOT NULL,
          namespace TEXT NOT NULL, resource TEXT NOT NULL,
          verb TEXT NOT NULL, used_at INTEGER NOT NULL,
          aggregate_id TEXT NOT NULL, aggregate_version INTEGER NOT NULL,
          allowed INTEGER NOT NULL, reason TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS revocations (
          subject TEXT NOT NULL, aggregate_id TEXT NOT NULL,
          namespace TEXT NOT NULL, revoked_at INTEGER NOT NULL,
          acknowledged_at INTEGER, PRIMARY KEY(subject,aggregate_id,namespace));
        CREATE TABLE IF NOT EXISTS delegations (
          delegation_id TEXT NOT NULL,
          parent_subject TEXT NOT NULL, parent_aggregate_id TEXT NOT NULL,
          child_subject TEXT NOT NULL, child_aggregate_id TEXT NOT NULL,
          namespace TEXT NOT NULL,
          parent_version INTEGER NOT NULL, child_version INTEGER NOT NULL,
          parent_digest TEXT NOT NULL, child_digest TEXT NOT NULL,
          status TEXT NOT NULL, proof TEXT NOT NULL,
          proof_digest TEXT NOT NULL, registered_at INTEGER NOT NULL,
          PRIMARY KEY(delegation_id));
        CREATE TABLE IF NOT EXISTS delegation_receipts (
          receipt_id TEXT PRIMARY KEY, delegation_id TEXT NOT NULL,
          subject TEXT NOT NULL, namespace TEXT NOT NULL,
          resource TEXT NOT NULL, verb TEXT NOT NULL, used_at INTEGER NOT NULL,
          allowed INTEGER NOT NULL, reason TEXT NOT NULL,
          parent_version INTEGER NOT NULL, parent_digest TEXT NOT NULL);
        """)

    def source(self, role_id: str, version: int, labels: set[str], rules: set[str],
               withdrawn: bool = False):
        if version < 1:
            raise RoleError('role version must be positive')
        old = self.db.execute('SELECT * FROM source_roles WHERE role_id=? AND version=?',
                              (role_id, version)).fetchone()
        data = (json.dumps(sorted(labels)), json.dumps(sorted(rules)), int(withdrawn))
        if old:
            if (old['labels'], old['rules'], old['withdrawn']) != data:
                raise RoleError('same source role version changed')
            return
        maximum = self.db.execute('SELECT MAX(version) FROM source_roles WHERE role_id=?',
                                  (role_id,)).fetchone()[0] or 0
        if version < maximum:
            raise RoleError('stale source role cannot become current')
        with self.db:
            self.db.execute('INSERT INTO source_roles VALUES (?,?,?,?,?)',
                            (role_id, version, *data))

    def aggregate(self, aggregate_id: str, version: int, selector: set[str]) -> set[str]:
        if version < 1:
            raise RoleError('aggregate version must be positive')
        rows = self.db.execute('''SELECT r.* FROM source_roles r JOIN
            (SELECT role_id,MAX(version) AS v FROM source_roles GROUP BY role_id) latest
            ON latest.role_id=r.role_id AND latest.v=r.version ORDER BY r.role_id''').fetchall()
        selected = [r for r in rows if not r['withdrawn']
                    and set(json.loads(r['labels'])) & selector]
        provenance = {r['role_id']: r['version'] for r in selected}
        effective = sorted({rule for r in selected for rule in json.loads(r['rules'])})
        old = self.db.execute('SELECT * FROM aggregates WHERE aggregate_id=? AND version=?',
                              (aggregate_id, version)).fetchone()
        if old:
            if old['source_versions'] != json.dumps(provenance, sort_keys=True):
                raise RoleError('same aggregate version cannot silently change sources')
            return set(json.loads(old['effective_rules']))
        maximum = self.db.execute('SELECT MAX(version) FROM aggregates WHERE aggregate_id=?',
                                  (aggregate_id,)).fetchone()[0] or 0
        if version < maximum:
            raise RoleError('aggregate version regressed')
        with self.db:
            self.db.execute('INSERT INTO aggregates VALUES (?,?,?,?,?)',
                            (aggregate_id, version, json.dumps(sorted(selector)),
                             json.dumps(provenance, sort_keys=True), json.dumps(effective)))
        return set(effective)

    def bind(self, subject: str, aggregate_id: str, namespace: str, version: int):
        current = self.db.execute('SELECT MAX(version) FROM aggregates WHERE aggregate_id=?',
                                  (aggregate_id,)).fetchone()[0]
        if current != version:
            raise RoleError('binding refers to stale or absent aggregate')
        with self.db:
            self.db.execute('''INSERT INTO subject_bindings VALUES (?,?,?,?)
                ON CONFLICT(subject,aggregate_id,namespace) DO UPDATE SET bound_version=excluded.bound_version''',
                (subject, aggregate_id, namespace, version))

    def resolve(self, subject: str, namespace: str, resource: str,
                verb: str, aggregate_id: str, at_time: int) -> AccessDecision:
        binding = self.db.execute('''SELECT * FROM subject_bindings
            WHERE subject=? AND aggregate_id=? AND namespace=?''',
            (subject, aggregate_id, namespace)).fetchone()
        current = self.db.execute('''SELECT * FROM aggregates
            WHERE aggregate_id=? ORDER BY version DESC LIMIT 1''',
            (aggregate_id,)).fetchone()
        if not binding or not current:
            return AccessDecision(False, 'no binding', 0, ())
        revoked = self.db.execute('''SELECT * FROM revocations WHERE
            subject=? AND aggregate_id=? AND namespace=?''',
            (subject, aggregate_id, namespace)).fetchone()
        if revoked and at_time >= revoked['revoked_at']:
            return AccessDecision(False, 'binding revoked', current['version'], ())
        if binding['bound_version'] != current['version']:
            return AccessDecision(False, 'binding uses obsolete aggregate version', current['version'], ())
        rules = set(json.loads(current['effective_rules']))
        sources = json.loads(current['source_versions'])
        request = (namespace, verb, resource)
        # A request is allowed when any effective rule's policy accepts it.
        # Plain legacy "verb:resource" rules parse to literal patterns, so
        # their original exact-match behavior is preserved.
        matched = any(tree_formula_allows(parse_policy(rule), request)
                      for rule in rules)
        return AccessDecision(matched,
                              'matching effective rule' if matched else 'rule absent',
                              current['version'], tuple(sorted(sources)))

    def record_use(self, receipt_id: str, subject: str, namespace: str,
                   resource: str, verb: str, aggregate_id: str, used_at: int) -> AccessDecision:
        decision = self.resolve(subject, namespace, resource, verb, aggregate_id, used_at)
        old = self.db.execute('SELECT * FROM access_receipts WHERE receipt_id=?', (receipt_id,)).fetchone()
        if old:
            if (old['subject'], old['resource'], old['verb'], old['used_at']) != (subject, resource, verb, used_at):
                raise RoleError('receipt ID reused with different access')
            return AccessDecision(bool(old['allowed']), old['reason'], old['aggregate_version'], ())
        with self.db:
            self.db.execute('INSERT INTO access_receipts VALUES (?,?,?,?,?,?,?,?,?,?)',
                            (receipt_id, subject, namespace, resource, verb, used_at,
                             aggregate_id, decision.aggregate_version, int(decision.allowed), decision.reason))
        return decision

    def revoke(self, subject: str, aggregate_id: str, namespace: str, at_time: int):
        if not self.db.execute('SELECT 1 FROM subject_bindings WHERE subject=? AND aggregate_id=? AND namespace=?',
                               (subject, aggregate_id, namespace)).fetchone():
            raise RoleError('no binding to revoke')
        old = self.db.execute('SELECT revoked_at FROM revocations WHERE subject=? AND aggregate_id=? AND namespace=?',
                              (subject, aggregate_id, namespace)).fetchone()
        if old and old['revoked_at'] != at_time:
            raise RoleError('conflicting revocation time')
        with self.db:
            self.db.execute('INSERT OR IGNORE INTO revocations VALUES (?,?,?, ?,NULL)',
                            (subject, aggregate_id, namespace, at_time))

    def acknowledge(self, subject: str, aggregate_id: str, namespace: str, at_time: int):
        row = self.db.execute('SELECT * FROM revocations WHERE subject=? AND aggregate_id=? AND namespace=?',
                              (subject, aggregate_id, namespace)).fetchone()
        if not row or at_time < row['revoked_at']:
            raise RoleError('acknowledgment has no prior revocation')
        with self.db:
            self.db.execute('''UPDATE revocations SET acknowledged_at=?
                WHERE subject=? AND aggregate_id=? AND namespace=?''',
                (at_time, subject, aggregate_id, namespace))

    # ------------------------------------------------------------------
    # Delegation: a child role may act only where every request it can issue
    # is contained in the delegator's *current* permission over the request
    # space.  Containment is proved exhaustively (or refuted with a concrete
    # counterexample, or reported undecided under the shared state budget).
    # ------------------------------------------------------------------

    @staticmethod
    def _rules_digest(rules) -> str:
        return hashlib.sha256(
            json.dumps(sorted(rules), sort_keys=True, ensure_ascii=False).encode()
        ).hexdigest()

    def _aggregate_row(self, aggregate_id, version=None):
        if version is None:
            return self.db.execute('''SELECT * FROM aggregates WHERE aggregate_id=?
                ORDER BY version DESC LIMIT 1''', (aggregate_id,)).fetchone()
        return self.db.execute('''SELECT * FROM aggregates WHERE aggregate_id=?
            AND version=?''', (aggregate_id, version)).fetchone()

    def _policy_of(self, aggregate_row):
        """OR of all effective rules in an aggregate -> one policy tree."""
        rules = sorted(json.loads(aggregate_row['effective_rules']))
        disjuncts = [parse_policy(rule) for rule in rules]
        if not disjuncts:
            return ('bool', False)
        if len(disjuncts) == 1:
            return disjuncts[0]
        return ('or', tuple(disjuncts))

    def register_delegation(self, delegation_id, parent_subject, parent_aggregate_id,
                            child_subject, child_aggregate_id, namespace, registered_at):
        """Prove the child request space is inside the parent's, then register.

        The delegation is created in every case, but it is only ``active``
        when the proof verdict is ``included``.  A ``counterexample`` yields
        ``rejected`` with a witness that the existing resolution entry point
        can independently re-check; an exhausted budget yields ``undecided``
        and the original binding is left untouched (the child gains nothing).
        """
        if self.db.execute('SELECT 1 FROM delegations WHERE delegation_id=?',
                          (delegation_id,)).fetchone():
            raise RoleError('delegation id already registered')
        parent = self._aggregate_row(parent_aggregate_id)
        child = self._aggregate_row(child_aggregate_id)
        if parent is None or child is None:
            raise RoleError('delegation refers to an absent aggregate')
        parent_policy = self._policy_of(parent)
        child_policy = self._policy_of(child)
        try:
            verdict = prove_containment(self.state_limit, child_policy,
                                        parent_policy, namespace=namespace)
        except PatternSyntaxError as exc:
            raise RoleError(f'undecidable rule syntax: {exc}') from exc
        parent_digest = self._rules_digest(json.loads(parent['effective_rules']))
        child_digest = self._rules_digest(json.loads(child['effective_rules']))
        if verdict['verdict'] == 'included':
            status = 'active'
        elif verdict['verdict'] == 'counterexample':
            status = 'rejected'
        else:
            status = 'undecided'
        proof_doc = {
            'verdict': verdict['verdict'],
            'witness': list(verdict['witness']) if verdict['witness'] else None,
            'state_limit': verdict['state_limit'],
            'states_used': verdict['states_used'],
            'seed_states': verdict['seed_states'],
            'explored_states': verdict['explored_states'],
            'proof': verdict['proof'],
            'reason': verdict.get('reason'),
        }
        proof_text = json.dumps(proof_doc, ensure_ascii=False, sort_keys=True)
        proof_digest = hashlib.sha256(proof_text.encode()).hexdigest()
        with self.db:
            self.db.execute('''INSERT INTO delegations VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                            (delegation_id, parent_subject, parent_aggregate_id,
                             child_subject, child_aggregate_id, namespace,
                             parent['version'], child['version'],
                             parent_digest, child_digest, status,
                             proof_text, proof_digest, registered_at))
        return self.delegation(delegation_id)

    def delegation(self, delegation_id):
        row = self.db.execute('SELECT * FROM delegations WHERE delegation_id=?',
                              (delegation_id,)).fetchone()
        if row is None:
            raise RoleError('unknown delegation')
        doc = dict(row)
        doc['proof'] = json.loads(row['proof'])
        return doc

    def _current_parent_digest(self, row):
        current = self._aggregate_row(row['parent_aggregate_id'])
        if current is None:
            return None, None
        digest = self._rules_digest(json.loads(current['effective_rules']))
        return current, digest

    def revalidate_delegation(self, delegation_id):
        """Re-prove against the parent's currently persisted permission.

        Returns the (possibly updated) delegation document.  A delegation is
        suspended only when its *parent content* changed and re-proof no
        longer returns ``included``.  Changes to unrelated aggregates, or a
        new parent version with identical effective rules, do not suspend it.
        Historical receipts are never rewritten here.
        """
        row = self.db.execute('SELECT * FROM delegations WHERE delegation_id=?',
                              (delegation_id,)).fetchone()
        if row is None:
            raise RoleError('unknown delegation')
        current, current_digest = self._current_parent_digest(row)
        if current is None:
            self._suspend(row, 'parent aggregate withdrawn', current_digest=None,
                          current_version=None)
            return self.delegation(delegation_id)
        if current_digest == row['parent_digest']:
            # Parent permission content unchanged: an earlier proof still
            # stands regardless of aggregate version churn elsewhere.
            return self.delegation(delegation_id)
        parent_policy = self._policy_of(current)
        child_row = self._aggregate_row(row['child_aggregate_id'], row['child_version'])
        if child_row is None:
            self._suspend(row, 'child aggregate missing', current_digest, current['version'])
            return self.delegation(delegation_id)
        child_policy = self._policy_of(child_row)
        verdict = prove_containment(self.state_limit, child_policy,
                                    parent_policy, namespace=row['namespace'])
        if verdict['verdict'] == 'included':
            # Parent changed but still covers the child: refresh the proof
            # while keeping the delegation active.
            proof_doc = {
                'verdict': 'included', 'witness': None,
                'state_limit': verdict['state_limit'],
                'states_used': verdict['states_used'],
                'seed_states': verdict['seed_states'],
                'explored_states': verdict['explored_states'],
                'proof': verdict['proof'], 'reason': None,
            }
            proof_text = json.dumps(proof_doc, ensure_ascii=False, sort_keys=True)
            proof_digest = hashlib.sha256(proof_text.encode()).hexdigest()
            with self.db:
                self.db.execute('''UPDATE delegations SET parent_version=?,
                    parent_digest=?, status='active', proof=?, proof_digest=?
                    WHERE delegation_id=?''',
                    (current['version'], current_digest, proof_text,
                     proof_digest, delegation_id))
        elif verdict['verdict'] == 'counterexample':
            self._suspend(row, 'parent no longer contains child; counterexample '
                          + json.dumps(verdict['witness'], ensure_ascii=False),
                          current_digest, current['version'], verdict)
        else:
            self._suspend(row, 're-proof undecided: ' + verdict.get('reason', ''),
                          current_digest, current['version'], verdict)
        return self.delegation(delegation_id)

    def _suspend(self, row, reason, current_digest, current_version, verdict=None):
        proof = json.loads(row['proof'])
        proof = dict(proof)
        proof['suspension_reason'] = reason
        if verdict is not None:
            proof['latest_verdict'] = verdict['verdict']
            proof['latest_witness'] = (list(verdict['witness'])
                                       if verdict['witness'] else None)
        proof_text = json.dumps(proof, ensure_ascii=False, sort_keys=True)
        proof_digest = hashlib.sha256(proof_text.encode()).hexdigest()
        with self.db:
            self.db.execute('''UPDATE delegations SET status='suspended',
                proof=?, proof_digest=? WHERE delegation_id=?''',
                (proof_text, proof_digest, row['delegation_id']))

    def resolve_delegation(self, delegation_id, namespace, resource, verb, at_time):
        """Check an actual use of a registered delegation.

        The child may act only while the delegation is active and the parent's
        current permission independently allows this concrete request through
        the existing resolution entry point.  Every decision is persisted as
        an immutable receipt; history is never rewritten.
        """
        row = self.db.execute('SELECT * FROM delegations WHERE delegation_id=?',
                              (delegation_id,)).fetchone()
        if row is None:
            raise RoleError('unknown delegation')
        current, current_digest = self._current_parent_digest(row)
        if current is None and row['status'] == 'active':
            self.revalidate_delegation(delegation_id)
            row = self.db.execute('SELECT * FROM delegations WHERE delegation_id=?',
                                  (delegation_id,)).fetchone()
        elif current is not None and current_digest != row['parent_digest'] \
                and row['status'] == 'active':
            # Parent changed since the last proof: re-validate before use,
            # then refresh both the row and the parent snapshot.
            self.revalidate_delegation(delegation_id)
            row = self.db.execute('SELECT * FROM delegations WHERE delegation_id=?',
                                  (delegation_id,)).fetchone()
            current, current_digest = self._current_parent_digest(row)
        if row['status'] != 'active':
            return self._delegation_denial(row, current, current_digest,
                                           namespace, resource, verb, at_time,
                                           f'delegation {row["status"]}')
        if current is None:
            return self._delegation_denial(row, current, current_digest,
                                           namespace, resource, verb, at_time,
                                           'parent aggregate absent')
        # Independent concrete-request check through the normal entry point.
        parent_decision = self.resolve(row['parent_subject'], namespace,
                                       resource, verb, row['parent_aggregate_id'],
                                       at_time)
        if not parent_decision.allowed:
            return self._delegation_denial(row, current, current_digest,
                                           namespace, resource, verb, at_time,
                                           'parent denies request: '
                                           + parent_decision.reason)
        return AccessDecision(True, 'delegated request within proven containment',
                              current['version'], tuple(sorted(
                                  json.loads(current['source_versions']))))

    def _delegation_denial(self, row, current, current_digest, namespace,
                           resource, verb, at_time, reason):
        version = current['version'] if current is not None else 0
        return AccessDecision(False, reason, version, ())

    def record_delegation_use(self, receipt_id, delegation_id, subject, namespace,
                              resource, verb, at_time):
        old = self.db.execute('SELECT * FROM delegation_receipts WHERE receipt_id=?',
                              (receipt_id,)).fetchone()
        if old:
            if (old['delegation_id'], old['subject'], old['resource'],
                    old['verb'], old['used_at']) != (
                    delegation_id, subject, resource, verb, at_time):
                raise RoleError('delegation receipt id reused with different access')
            return AccessDecision(bool(old['allowed']), old['reason'],
                                  old['parent_version'], ())
        decision = self.resolve_delegation(delegation_id, namespace, resource,
                                           verb, at_time)
        row = self.db.execute('SELECT * FROM delegations WHERE delegation_id=?',
                              (delegation_id,)).fetchone()
        with self.db:
            self.db.execute('''INSERT INTO delegation_receipts VALUES (?,?,?,?,?,?,?,?,?,?,?)''',
                            (receipt_id, delegation_id, subject, namespace,
                             resource, verb, at_time, int(decision.allowed),
                             decision.reason, decision.aggregate_version,
                             row['parent_digest']))
        return decision

    def verify_witness(self, delegation_id):
        """Independently re-check a stored counterexample via the interpreter.

        Returns a dict confirming the witness is allowed by the child's
        registered rules yet denied by the parent's *current* rules, using the
        derivative-free request interpreter rather than the proof engine.
        """
        row = self.db.execute('SELECT * FROM delegations WHERE delegation_id=?',
                              (delegation_id,)).fetchone()
        if row is None:
            raise RoleError('unknown delegation')
        proof = json.loads(row['proof'])
        witness = proof.get('witness')
        if not witness:
            return {'has_witness': False}
        namespace, verb, resource = witness
        child_row = self._aggregate_row(row['child_aggregate_id'], row['child_version'])
        parent_current = self._aggregate_row(row['parent_aggregate_id'])
        child_allows = tree_formula_allows(self._policy_of(child_row),
                                           (namespace, verb, resource))
        parent_allows_now = tree_formula_allows(self._policy_of(parent_current),
                                                (namespace, verb, resource))
        return {
            'has_witness': True,
            'witness': {'namespace': namespace, 'verb': verb, 'resource': resource},
            'child_allows': bool(child_allows),
            'parent_allows_currently': bool(parent_allows_now),
            'counterexample_still_valid': bool(child_allows and not parent_allows_now),
        }

    def audit(self, subject: str, aggregate_id: str, namespace: str) -> dict:
        row = self.db.execute('SELECT * FROM revocations WHERE subject=? AND aggregate_id=? AND namespace=?',
                              (subject, aggregate_id, namespace)).fetchone()
        if not row:
            return {'status': 'active', 'late_receipts': []}
        late = [dict(x) for x in self.db.execute('''SELECT * FROM access_receipts
            WHERE subject=? AND aggregate_id=? AND namespace=? AND used_at>=?
            ORDER BY used_at''', (subject, aggregate_id, namespace, row['revoked_at']))]
        return {'status': 'recheck' if late else 'complete' if row['acknowledged_at'] else 'pending',
                'late_receipts': late, 'acknowledged_at': row['acknowledged_at']}
