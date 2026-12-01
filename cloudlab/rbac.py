"""Versioned role aggregation, permission resolution and revocation evidence."""

import json
import sqlite3
from dataclasses import dataclass

from . import auth_proof


class RoleError(ValueError):
    pass


@dataclass(frozen=True)
class AccessDecision:
    allowed: bool
    reason: str
    aggregate_version: int
    proof: tuple[str, ...]


class RoleBook:
    def __init__(self, db: sqlite3.Connection):
        self.db = db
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
          bound_at INTEGER,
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

    def bind(self, subject: str, aggregate_id: str, namespace: str, version: int,
             bound_at: int | None = None):
        current = self.db.execute('SELECT MAX(version) FROM aggregates WHERE aggregate_id=?',
                                  (aggregate_id,)).fetchone()[0]
        if current != version:
            raise RoleError('binding refers to stale or absent aggregate')
        if bound_at is not None and (not isinstance(bound_at, int) or isinstance(bound_at, bool)):
            raise RoleError('binding point-in-time must be an integer')
        with self.db:
            self.db.execute('''INSERT INTO subject_bindings VALUES (?,?,?,?,?)
                ON CONFLICT(subject,aggregate_id,namespace) DO UPDATE
                SET bound_version=excluded.bound_version, bound_at=excluded.bound_at''',
                (subject, aggregate_id, namespace, version, bound_at))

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
        key = f'{verb}:{resource}'
        rules = set(json.loads(current['effective_rules']))
        sources = json.loads(current['source_versions'])
        return AccessDecision(key in rules, 'matching effective rule' if key in rules else 'rule absent',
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

    # -- offline trusted roots and proof packs -----------------------------

    def publish_root(self, subject: str, aggregate_id: str, namespace: str,
                     bound_at: int, issued_at: int, authority) -> dict:
        """Issue an immutable trusted root for a pinned aggregate and binding.

        The root is content-addressed by the pinned aggregate version, the
        binding point-in-time and the revocation state, so an old root keeps
        proving yesterday's facts after the source publishes new versions.
        """
        if not isinstance(bound_at, int) or isinstance(bound_at, bool):
            raise RoleError('binding point-in-time must be an integer')
        binding = self.db.execute('''SELECT * FROM subject_bindings
            WHERE subject=? AND aggregate_id=? AND namespace=?''',
                                  (subject, aggregate_id, namespace)).fetchone()
        if not binding:
            raise RoleError('no binding to anchor a root')
        pinned = self.db.execute('''SELECT * FROM aggregates
            WHERE aggregate_id=? AND version=?''',
                                 (aggregate_id, binding['bound_version'])).fetchone()
        if not pinned:
            raise RoleError('bound aggregate version is missing')
        if binding['bound_at'] is not None and binding['bound_at'] != bound_at:
            raise RoleError('recorded binding point-in-time disagrees')
        provenance = json.loads(pinned['source_versions'])
        descriptors, rule_sources = [], {}
        for role_id in sorted(provenance):
            row = self.db.execute('''SELECT * FROM source_roles
                WHERE role_id=? AND version=?''',
                                  (role_id, provenance[role_id])).fetchone()
            if not row or row['withdrawn']:
                raise RoleError('aggregate provenance points at a missing or withdrawn source')
            labels, rules = json.loads(row['labels']), json.loads(row['rules'])
            descriptor = auth_proof.make_source_descriptor(role_id, row['version'], labels, rules)
            digest = auth_proof.descriptor_digest(descriptor)
            descriptors.append((role_id, digest))
            for rule in rules:
                rule_sources.setdefault(rule, []).append(digest)
        effective = set(json.loads(pinned['effective_rules']))
        if set(rule_sources) != effective:
            raise RoleError('source attribution disagrees with the aggregate snapshot')
        rule_entries = sorted(
            (rule, auth_proof.rule_value_digest(digests))
            for rule, digests in rule_sources.items())
        source_entries = sorted(descriptors, key=lambda item: item[0])
        revocation = self.db.execute('''SELECT * FROM revocations
            WHERE subject=? AND aggregate_id=? AND namespace=?''',
                                     (subject, aggregate_id, namespace)).fetchone()
        root_id = auth_proof.stable_identifier([
            aggregate_id, pinned['version'], subject, namespace, bound_at,
            None if not revocation else revocation['revoked_at']])
        record = auth_proof.make_root_record(
            root_id=root_id, aggregate_id=aggregate_id,
            aggregate_version=pinned['version'], selector=json.loads(pinned['selector']),
            rule_entries=rule_entries, source_entries=source_entries,
            binding={'subject': subject, 'namespace': namespace,
                     'bound_version': binding['bound_version'], 'bound_at': bound_at},
            revocation={'revoked_at': None if not revocation else revocation['revoked_at']},
            issued_at=issued_at)
        return auth_proof.sign_root_bundle(authority, record)

    def build_auth_proof(self, request: dict, root_bundle: dict, authority) -> dict:
        """Build a self-contained offline proof pack for one canonical request."""
        record = root_bundle['root']
        if auth_proof.root_digest(record) != root_bundle['root_digest']:
            raise RoleError('root bundle digest does not match its record')
        canonical = auth_proof.canonical_request(
            request['subject'], request['aggregate_id'], request['namespace'],
            request['verb'], request['resource'], request['at_time'])
        if canonical['aggregate_id'] != record['aggregate_id']:
            raise RoleError('request aggregate does not match the root')
        key = f'{canonical["verb"]}:{canonical["resource"]}'

        # Reconstruct the exact ordered sets committed by the root so the
        # inclusion/exclusion paths are derived from database content the
        # verifier will re-check against the root, never against the database.
        provenance = self.db.execute('SELECT * FROM aggregates WHERE aggregate_id=? AND version=?',
                                     (record['aggregate_id'], record['aggregate_version'])).fetchone()
        if not provenance:
            raise RoleError('pinned aggregate version is missing')
        source_digests = {}
        rule_sources = {}
        for role_id, role_version in json.loads(provenance['source_versions']).items():
            row = self.db.execute('SELECT * FROM source_roles WHERE role_id=? AND version=?',
                                  (role_id, role_version)).fetchone()
            if not row or row['withdrawn']:
                raise RoleError('aggregate provenance points at a missing or withdrawn source')
            descriptor = auth_proof.make_source_descriptor(
                role_id, role_version, json.loads(row['labels']), json.loads(row['rules']))
            digest = auth_proof.descriptor_digest(descriptor)
            source_digests[role_id] = (descriptor, digest)
            for rule in json.loads(row['rules']):
                rule_sources.setdefault(rule, []).append(digest)
        rule_commitment = auth_proof.OrderedCommitment(
            sorted((rule, auth_proof.rule_value_digest(digests))
                   for rule, digests in rule_sources.items()))
        source_commitment = auth_proof.OrderedCommitment(
            sorted((role_id, digest) for role_id, (_, digest) in source_digests.items()))
        if rule_commitment.root() != record['rule_set'] or source_commitment.root() != record['source_set']:
            raise RoleError('database state no longer matches the published root')

        revoked_at = record['revocation']['revoked_at']
        if revoked_at is not None and canonical['at_time'] >= revoked_at:
            proof = {'rule': {'kind': 'revoked'}}
            reason, allowed = 'binding revoked', False
        elif key in rule_sources:
            inclusion = rule_commitment.inclusion(key)
            nodes = []
            for digest in sorted(rule_sources[key]):
                role_id = next(name for name, (_, d) in source_digests.items() if d == digest)
                descriptor, _ = source_digests[role_id]
                node = source_commitment.inclusion(role_id)
                nodes.append({'descriptor': descriptor,
                              'index': node['index'], 'path': node['path']})
            proof = {'rule': {'kind': 'inclusion', 'key': key,
                              'index': inclusion['index'], 'value': inclusion['value'],
                              'path': inclusion['path'], 'sources': nodes}}
            reason, allowed = 'matching effective rule', True
        else:
            exclusion = rule_commitment.exclusion(key)
            exclusion['kind'] = 'exclusion'
            proof = {'rule': exclusion}
            reason, allowed = 'rule absent', False

        package = {
            'schema': auth_proof.SCHEMA,
            'request': canonical,
            'decision': {'allowed': allowed, 'reason': reason,
                         'aggregate_version': record['aggregate_version']},
            'root_bundle': root_bundle,
            'proof': proof,
        }
        package['envelope_token'] = auth_proof.sign_envelope(authority, package)
        return package
