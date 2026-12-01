"""Versioned role aggregation, permission resolution and revocation evidence."""

import json
import sqlite3
from dataclasses import dataclass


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
