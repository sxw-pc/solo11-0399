"""Versioned role aggregation, permission resolution and revocation evidence."""

import json
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass


class RoleError(ValueError):
    pass


@dataclass(frozen=True)
class AccessDecision:
    allowed: bool
    reason: str
    aggregate_version: int
    proof: tuple[str, ...]


@contextmanager
def _writing(db):
    """Commit only when this context owns the transaction.

    Nested callers join the outer transaction so an object update and its
    usage receipt succeed or fail as one unit.
    """
    started = not db.in_transaction
    if started:
        db.execute('BEGIN IMMEDIATE')
    try:
        yield
    except BaseException:
        if started:
            db.rollback()
        raise
    else:
        if started:
            db.commit()


def _unescape_token(token: str) -> str:
    out = []
    index = 0
    while index < len(token):
        char = token[index]
        if char == '~':
            if index + 1 >= len(token) or token[index + 1] not in '01':
                raise RoleError('malformed JSON Pointer escape')
            out.append('~' if token[index + 1] == '0' else '/')
            index += 2
        else:
            out.append(char)
            index += 1
    return ''.join(out)


def _pointer_tokens(pointer: str) -> list[str]:
    if pointer == '':
        return []
    if not pointer.startswith('/'):
        raise RoleError('field pointer must start with /')
    return [_unescape_token(token) for token in pointer[1:].split('/')]


def _pattern_tokens(pattern: str) -> list[str]:
    if pattern == '':
        return []
    if not pattern.startswith('/'):
        raise RoleError('field rule pointer must start with /')
    tokens = []
    for token in pattern[1:].split('/'):
        tokens.append(token if token in ('*', '**') else _unescape_token(token))
    return tokens


def _tokens_match(pattern: list[str], actual: list[str]) -> bool:
    if not pattern:
        return not actual
    head = pattern[0]
    if head == '**':
        return _tokens_match(pattern[1:], actual) or (
            bool(actual) and _tokens_match(pattern, actual[1:]))
    if not actual:
        return False
    if head == '*' or head == actual[0]:
        return _tokens_match(pattern[1:], actual[1:])
    return False


def _rule_covers(pattern: str, pointer: str) -> bool:
    try:
        return _tokens_match(_pattern_tokens(pattern), _pointer_tokens(pointer))
    except RoleError:
        return False


def _field_allowed(rules: set[str], verb: str, pointer: str) -> bool:
    return any(_rule_covers(rule.split(':', 1)[1], pointer)
               for rule in rules
               if ':' in rule and rule.split(':', 1)[0] == verb)


def _supported_verb(verb: str) -> bool:
    return verb in ('get', 'update', 'patch', 'delete')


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
          allowed INTEGER NOT NULL, reason TEXT NOT NULL,
          input_digest TEXT);
        CREATE TABLE IF NOT EXISTS revocations (
          subject TEXT NOT NULL, aggregate_id TEXT NOT NULL,
          namespace TEXT NOT NULL, revoked_at INTEGER NOT NULL,
          acknowledged_at INTEGER, PRIMARY KEY(subject,aggregate_id,namespace));
        CREATE TABLE IF NOT EXISTS synthetic_objects (
          object_id TEXT PRIMARY KEY, namespace TEXT NOT NULL,
          body TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 0);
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

    def _bound_rules(self, subject: str, namespace: str, aggregate_id: str,
                     at_time: int) -> tuple[AccessDecision | None, set[str]]:
        binding = self.db.execute('''SELECT * FROM subject_bindings
            WHERE subject=? AND aggregate_id=? AND namespace=?''',
            (subject, aggregate_id, namespace)).fetchone()
        current = self.db.execute('''SELECT * FROM aggregates
            WHERE aggregate_id=? ORDER BY version DESC LIMIT 1''',
            (aggregate_id,)).fetchone()
        if not binding or not current:
            return AccessDecision(False, 'no binding', 0, ()), set()
        revoked = self.db.execute('''SELECT * FROM revocations WHERE
            subject=? AND aggregate_id=? AND namespace=?''',
            (subject, aggregate_id, namespace)).fetchone()
        if revoked and at_time >= revoked['revoked_at']:
            return AccessDecision(False, 'binding revoked', current['version'], ()), set()
        if binding['bound_version'] != current['version']:
            return AccessDecision(
                False, 'binding uses obsolete aggregate version', current['version'], ()), set()
        sources = json.loads(current['source_versions'])
        return (AccessDecision(True, 'matching effective rule', current['version'],
                               tuple(sorted(sources))),
                set(json.loads(current['effective_rules'])))

    def generation(self, subject: str, namespace: str,
                   aggregate_id: str) -> tuple:
        """Fingerprint of everything that decides field authorization.

        ``(aggregate version, bound version, revoked_at)``; a change in any
        part means a preview made against the old value must be rechecked.
        """
        binding = self.db.execute('''SELECT * FROM subject_bindings
            WHERE subject=? AND aggregate_id=? AND namespace=?''',
            (subject, aggregate_id, namespace)).fetchone()
        current = self.db.execute('''SELECT * FROM aggregates
            WHERE aggregate_id=? ORDER BY version DESC LIMIT 1''',
            (aggregate_id,)).fetchone()
        revoked = self.db.execute('''SELECT * FROM revocations WHERE
            subject=? AND aggregate_id=? AND namespace=?''',
            (subject, aggregate_id, namespace)).fetchone()
        return (current['version'] if current else None,
                binding['bound_version'] if binding else None,
                revoked['revoked_at'] if revoked else None)

    def resolve(self, subject: str, namespace: str, resource: str,
                verb: str, aggregate_id: str, at_time: int, *,
                fields: list[str] | None = None) -> AccessDecision:
        """Resolve verb:resource, and when fields are supplied also verb:<field>.

        Field arguments are JSON Pointers. The read set and the write set are
        checked independently, so a rule for a public field cannot authorize a
        read of the sensitive field that feeds it.
        """
        if fields is None:
            status, rules = self._bound_rules(subject, namespace, aggregate_id, at_time)
            if not status.allowed:
                return status
            if not _supported_verb(verb):
                return AccessDecision(False, 'unsupported verb', status.aggregate_version, status.proof)
            key = f'{verb}:{resource}'
            return AccessDecision(key in rules,
                                  'matching effective rule' if key in rules else 'rule absent',
                                  status.aggregate_version, status.proof)
        return self.authorize_object(subject, namespace, aggregate_id, at_time,
                                     resource, verb, [(verb, pointer) for pointer in fields])

    def authorize_object(self, subject: str, namespace: str, aggregate_id: str,
                         at_time: int, resource: str, verb: str,
                         checks: list[tuple[str, str]],
                         resource_required: bool = True) -> AccessDecision:
        """Check the resource rule and every (verb, field pointer) effect.

        Each effect carries its own verb, so a patch that reads a sensitive
        field with ``get`` and writes a public field with ``update`` needs a
        rule for each, not one rule for the final write target.
        """
        status, rules = self._bound_rules(subject, namespace, aggregate_id, at_time)
        if not status.allowed:
            return status
        key = f'{verb}:{resource}'
        resource_ok = key in rules
        if resource_required and not resource_ok:
            return AccessDecision(False, 'rule absent', status.aggregate_version, status.proof)
        for field_verb, pointer in checks:
            if not _supported_verb(field_verb):
                return AccessDecision(False, 'unsupported verb',
                                      status.aggregate_version, status.proof)
            try:
                _pointer_tokens(pointer)
            except RoleError:
                return AccessDecision(False, 'malformed field pointer',
                                      status.aggregate_version, status.proof)
            if not _field_allowed(rules, field_verb, pointer):
                return AccessDecision(False, f'field rule absent for {field_verb}:{pointer or "/"}',
                                      status.aggregate_version, status.proof)
        allowed = resource_ok if resource_required else True
        return AccessDecision(allowed,
                              'matching effective rule' if resource_ok else 'field rules only',
                              status.aggregate_version, status.proof)

    def record_use(self, receipt_id: str, subject: str, namespace: str,
                   resource: str, verb: str, aggregate_id: str, used_at: int, *,
                   fields: list[str] | None = None,
                   checks: list[tuple[str, str]] | None = None,
                   input_digest: str | None = None) -> AccessDecision:
        """Persist a usage receipt for a use that is about to happen.

        ``checks`` are (verb, JSON Pointer) effects evaluated against the
        current aggregate generation; ``fields`` is the symmetric shorthand
        where every field carries ``verb``. The receipt is written inside the
        caller's transaction so a rejected use leaves no successful receipt.
        ``input_digest`` binds the receipt to the exact request content, and a
        reused receipt ID is only replayed for the same aggregate generation
        and the same input.
        """
        if checks is not None:
            decision = self.authorize_object(subject, namespace, aggregate_id, used_at,
                                             resource, verb, checks)
        else:
            decision = self.resolve(subject, namespace, resource, verb, aggregate_id,
                                    used_at, fields=fields)
        old = self.db.execute('SELECT * FROM access_receipts WHERE receipt_id=?', (receipt_id,)).fetchone()
        if old:
            same_request = (old['subject'], old['namespace'], old['resource'],
                            old['verb'], old['used_at']) == (
                                subject, namespace, resource, verb, used_at)
            same_generation = old['aggregate_version'] == decision.aggregate_version
            same_input = old['input_digest'] == input_digest
            if not same_request or not same_generation or not same_input:
                raise RoleError('receipt ID reused with different access')
            replayed = AccessDecision(bool(old['allowed']), old['reason'],
                                      old['aggregate_version'], decision.proof)
            if not decision.allowed:
                return decision
            if not replayed.allowed:
                return replayed
            return decision
        with _writing(self.db):
            self.db.execute('''INSERT INTO access_receipts(receipt_id,subject,namespace,
                resource,verb,used_at,aggregate_id,aggregate_version,allowed,reason,
                input_digest) VALUES (?,?,?,?,?,?,?,?,?,?,?)''',
                            (receipt_id, subject, namespace, resource, verb, used_at,
                             aggregate_id, decision.aggregate_version, int(decision.allowed),
                             decision.reason, input_digest))
        return decision

    def get_object(self, object_id: str) -> dict | None:
        row = self.db.execute('SELECT * FROM synthetic_objects WHERE object_id=?',
                              (object_id,)).fetchone()
        if not row:
            return None
        return {'object_id': row['object_id'], 'namespace': row['namespace'],
                'body': json.loads(row['body']), 'version': row['version']}

    def put_object(self, object_id: str, namespace: str, body: dict) -> dict:
        """Store a whole synthetic object body; every write bumps its version."""
        current = self.get_object(object_id)
        if current is not None and current['namespace'] != namespace:
            raise RoleError('synthetic object cannot change namespace')
        version = (current['version'] if current else 0) + 1
        with _writing(self.db):
            self.db.execute('''INSERT INTO synthetic_objects(object_id,namespace,body,version)
                VALUES (?,?,?,?) ON CONFLICT(object_id) DO UPDATE SET
                body=excluded.body, version=excluded.version''',
                (object_id, namespace,
                 json.dumps(body, ensure_ascii=False, sort_keys=True), version))
        return {'object_id': object_id, 'namespace': namespace,
                'body': body, 'version': version}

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
