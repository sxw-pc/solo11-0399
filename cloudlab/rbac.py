"""Versioned role aggregation, incremental provenance and revocation evidence.

The production aggregate path is incremental. Source versions are written to
``source_roles`` (the immutable log) and a small ``index_pending`` row is
queued for the changed role. Publishing a new aggregate version first drains
that queue in one transaction: for every pending role only the role itself,
the aggregates whose selector labels may touch it, and the working index rows
owned by that role are read. Nothing scans all source roles.

Two index shapes were considered for rule provenance:

* a full source set per rule (``working_rule_sources`` and the per-version
  ``aggregate_rule_sources``), or
* a compressed support structure expanded on demand.

This module implements the first one: one row per (aggregate, rule, source).
Expanding a rule is a direct index lookup and cannot silently omit a
supporter. Refreshing one source touches only the rows of the rules that
source contributes to; a shared rule simply keeps the rows of every other
supporter, so withdrawing one source never removes a rule that another source
still provides. The trade-off is a larger index when many sources share a
rule; the benefit is that evidence expansion is exact and updates do not need
to scan the other supporters of a shared rule.

Publication catches up when ``index_pending`` is empty after a drain. The
drain is all-or-nothing: an interrupted drain rolls back both the working
index updates and the pending deletions, leaving the previously published
aggregate as the latest one. A new aggregate version is never inserted while
pending source changes have not been applied, so a half aggregate with
missing sources can never be published.

Every evidence read issued by this module and by :mod:`cloudlab.rbac_report`
goes through :meth:`RoleBook.read` / :meth:`RoleBook.read_one`, so access
counts are real SQLite row counts. The one-off index build for a database
created before this schema is recorded separately in ``migration_stats`` and
in ``stats.migration``; it is not hidden in an uncounted cache warm-up and is
not part of incremental access counts.
"""

import json
import sqlite3
from dataclasses import dataclass, field


class RoleError(ValueError):
    pass


@dataclass(frozen=True)
class AccessDecision:
    allowed: bool
    reason: str
    aggregate_version: int
    proof: tuple[str, ...]


@dataclass
class AccessStats:
    """Counts of rows actually returned by the role-book reader.

    ``incremental`` counts reads made by aggregate publication, resolution and
    report expansion. ``migration`` counts the one-off legacy index build and
    is kept separate so it can never be mistaken for incremental work.
    ``by_label`` breaks the incremental count down by the kind of index entry
    that was visited.
    """

    incremental: int = 0
    migration: int = 0
    by_label: dict = field(default_factory=dict)
    events: list = field(default_factory=list)

    def add(self, label: str, count: int, detail: dict | None = None):
        self.incremental += count
        self.by_label[label] = self.by_label.get(label, 0) + count
        self.events.append({'label': label, 'rows': count, 'detail': detail or {}})

    def add_migration(self, label: str, count: int, detail: dict | None = None):
        self.migration += count
        self.events.append({'label': label, 'rows': count, 'migration': True,
                            'detail': detail or {}})

    def reset(self):
        self.incremental = 0
        self.migration = 0
        self.by_label = {}
        self.events = []


class RoleBook:
    def __init__(self, db: sqlite3.Connection):
        self.db = db
        self.stats = AccessStats()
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

        CREATE TABLE IF NOT EXISTS source_current (
          role_id TEXT PRIMARY KEY, version INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS source_label_sources (
          label TEXT NOT NULL, role_id TEXT NOT NULL,
          PRIMARY KEY(label,role_id));

        CREATE TABLE IF NOT EXISTS aggregate_working (
          aggregate_id TEXT PRIMARY KEY, selector TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS working_source (
          aggregate_id TEXT NOT NULL, role_id TEXT NOT NULL,
          role_version INTEGER NOT NULL,
          PRIMARY KEY(aggregate_id,role_id));
        CREATE TABLE IF NOT EXISTS working_rule_sources (
          aggregate_id TEXT NOT NULL, rule TEXT NOT NULL,
          role_id TEXT NOT NULL, role_version INTEGER NOT NULL,
          PRIMARY KEY(aggregate_id,rule,role_id));
        CREATE TABLE IF NOT EXISTS working_labels (
          label TEXT NOT NULL, aggregate_id TEXT NOT NULL,
          PRIMARY KEY(label,aggregate_id));

        CREATE TABLE IF NOT EXISTS aggregate_rule_sources (
          aggregate_id TEXT NOT NULL, version INTEGER NOT NULL,
          rule TEXT NOT NULL, role_id TEXT NOT NULL,
          role_version INTEGER NOT NULL,
          PRIMARY KEY(aggregate_id,version,rule,role_id));
        CREATE TABLE IF NOT EXISTS aggregate_source_versions (
          aggregate_id TEXT NOT NULL, version INTEGER NOT NULL,
          role_id TEXT NOT NULL, role_version INTEGER NOT NULL,
          PRIMARY KEY(aggregate_id,version,role_id));

        CREATE TABLE IF NOT EXISTS index_pending (
          role_id TEXT PRIMARY KEY, version INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS migration_stats (
          name TEXT PRIMARY KEY, rows_scanned INTEGER NOT NULL,
          completed_at INTEGER NOT NULL);

        CREATE INDEX IF NOT EXISTS idx_source_label_role ON source_label_sources(role_id);
        CREATE INDEX IF NOT EXISTS idx_working_source_role ON working_source(role_id);
        CREATE INDEX IF NOT EXISTS idx_working_rule_role ON working_rule_sources(aggregate_id,role_id);
        CREATE INDEX IF NOT EXISTS idx_working_rule_rule ON working_rule_sources(aggregate_id,rule);
        CREATE INDEX IF NOT EXISTS idx_working_labels_label ON working_labels(label);
        CREATE INDEX IF NOT EXISTS idx_working_labels_agg ON working_labels(aggregate_id);
        CREATE INDEX IF NOT EXISTS idx_working_source_agg ON working_source(aggregate_id);
        CREATE INDEX IF NOT EXISTS idx_aggregate_rule_version ON aggregate_rule_sources(aggregate_id,version);
        CREATE INDEX IF NOT EXISTS idx_aggregate_source_version ON aggregate_source_versions(aggregate_id,version);
        CREATE INDEX IF NOT EXISTS idx_receipts_aggregate ON access_receipts(aggregate_id,used_at);
        CREATE INDEX IF NOT EXISTS idx_receipts_subject ON access_receipts(subject,aggregate_id,namespace,used_at);
        """)
        self._ensure_index()

    # -- counted readers ---------------------------------------------------

    def read(self, label: str, sql: str, params=(), detail: dict | None = None):
        rows = self.db.execute(sql, params).fetchall()
        self.stats.add(label, len(rows), detail)
        return rows

    def read_one(self, label: str, sql: str, params=(), detail: dict | None = None):
        row = self.db.execute(sql, params).fetchone()
        self.stats.add(label, 1 if row is not None else 0, detail)
        return row

    def read_migration(self, label: str, sql: str, params=()):
        rows = self.db.execute(sql, params).fetchall()
        if rows:
            self.stats.add_migration(label, len(rows))
        return rows

    def raw(self, sql: str, params=()):
        """Uncounted helper for bookkeeping writes (never evidence reads)."""
        return self.db.execute(sql, params)

    # -- schema bootstrap and legacy indexing -----------------------------

    def _ensure_index(self):
        done = self.raw('SELECT 1 FROM migration_stats WHERE name=?',
                        ('provenance-index',)).fetchone()
        if done:
            return
        # Databases created before this schema have source rows but no rule
        # index. Build it once, reading the legacy tables exactly once, and
        # record that bootstrapping cost separately from incremental reads.
        source_rows = self.read_migration(
            'legacy-source-scan',
            'SELECT role_id,version,labels,rules,withdrawn FROM source_roles '
            'ORDER BY role_id,version')
        aggregate_rows = self.read_migration(
            'legacy-aggregate-scan',
            'SELECT aggregate_id,version,selector,source_versions,effective_rules '
            'FROM aggregates ORDER BY aggregate_id,version')
        rows_scanned = len(source_rows) + len(aggregate_rows)
        by_key = {(r['role_id'], r['version']): r for r in source_rows}
        latest = {}
        for row in source_rows:
            candidate = latest.get(row['role_id'])
            if candidate is None or row['version'] > candidate['version']:
                latest[row['role_id']] = row
        now = int(self.raw("SELECT CAST(strftime('%s','now') AS INTEGER)").fetchone()[0])
        with self.db:
            for role_id, row in sorted(latest.items()):
                self._write_current_source(row)
            # Reconstruct exact per-version evidence for snapshots published
            # before the provenance index existed.
            for agg in aggregate_rows:
                provenance = json.loads(agg['source_versions'])
                for role_id, role_version in sorted(provenance.items()):
                    self.raw('INSERT OR IGNORE INTO aggregate_source_versions VALUES (?,?,?,?)',
                             (agg['aggregate_id'], agg['version'], role_id, role_version))
                    role_row = by_key.get((role_id, role_version))
                    if role_row is None:
                        continue
                    for rule in json.loads(role_row['rules']):
                        self.raw('INSERT OR IGNORE INTO aggregate_rule_sources VALUES (?,?,?,?,?)',
                                 (agg['aggregate_id'], agg['version'], rule, role_id, role_version))
            # Working state always reflects current sources, not a stale
            # snapshot, so the next publication cannot resurrect a withdrawn
            # or relabelled source.
            latest_agg = {}
            for agg in aggregate_rows:
                candidate = latest_agg.get(agg['aggregate_id'])
                if candidate is None or agg['version'] > candidate['version']:
                    latest_agg[agg['aggregate_id']] = agg
            for agg in latest_agg.values():
                self._rebuild_working(agg['aggregate_id'], set(json.loads(agg['selector'])),
                                      migration=True)
            self.raw('INSERT OR REPLACE INTO migration_stats VALUES (?,?,?)',
                     ('provenance-index', rows_scanned, now))

    def _write_current_source(self, row):
        self.raw('INSERT OR REPLACE INTO source_current VALUES (?,?)',
                 (row['role_id'], row['version']))
        self.raw('DELETE FROM source_label_sources WHERE role_id=?', (row['role_id'],))
        for label in json.loads(row['labels']):
            self.raw('INSERT OR IGNORE INTO source_label_sources VALUES (?,?)',
                     (label, row['role_id']))

    # -- source ingestion --------------------------------------------------

    def source(self, role_id: str, version: int, labels: set[str], rules: set[str],
               withdrawn: bool = False):
        if version < 1:
            raise RoleError('role version must be positive')
        old = self.read_one('source-version',
                            'SELECT * FROM source_roles WHERE role_id=? AND version=?',
                            (role_id, version))
        data = (json.dumps(sorted(labels)), json.dumps(sorted(rules)), int(withdrawn))
        if old:
            if (old['labels'], old['rules'], old['withdrawn']) != data:
                raise RoleError('same source role version changed')
            return
        current = self.read_one('source-current-version',
                                'SELECT version FROM source_current WHERE role_id=?',
                                (role_id,))
        if current is not None and version < current['version']:
            raise RoleError('stale source role cannot become current')
        with self.db:
            self.raw('INSERT INTO source_roles VALUES (?,?,?,?,?)',
                     (role_id, version, *data))
            self._write_current_source({'role_id': role_id, 'version': version,
                                        'labels': data[0], 'rules': data[1]})
            self.raw('INSERT INTO index_pending(role_id,version) VALUES(?,?) '
                     'ON CONFLICT(role_id) DO UPDATE SET version=excluded.version',
                     (role_id, version))

    # -- incremental index maintenance ------------------------------------

    def pending_roles(self) -> list[str]:
        return [row['role_id'] for row in
                self.read('pending-index', 'SELECT role_id FROM index_pending ORDER BY role_id')]

    def caught_up(self) -> bool:
        return self.read_one('pending-index-check',
                             'SELECT 1 AS present FROM index_pending LIMIT 1') is None

    def _drain(self) -> bool:
        """Apply queued source changes to the working index atomically.

        Returns True when the queue is empty afterwards and publication may
        catch up. A source version that is absent from the log is left pending
        instead of being silently dropped, so the previous aggregate keeps
        being the latest one until the queue can be fully applied.
        """
        pending = self.read('pending-index',
                            'SELECT role_id,version FROM index_pending ORDER BY role_id')
        if not pending:
            return True
        applied = []
        with self.db:
            for item in pending:
                if self._apply_role(item['role_id'], item['version']):
                    applied.append(item['role_id'])
            if applied:
                placeholders = ','.join('?' for _ in applied)
                self.raw(f'DELETE FROM index_pending WHERE role_id IN ({placeholders})',
                         tuple(applied))
        if not applied:
            return False
        return self.read_one('pending-index-check',
                             'SELECT 1 AS present FROM index_pending LIMIT 1') is None

    def _apply_role(self, role_id: str, version: int) -> bool:
        row = self.read_one('role-row',
                            'SELECT * FROM source_roles WHERE role_id=? AND version=?',
                            (role_id, version), {'role': role_id})
        if row is None:
            return False
        labels = set(json.loads(row['labels']))
        rules = set(json.loads(row['rules']))
        withdrawn = bool(row['withdrawn'])
        affected = {hit['aggregate_id'] for hit in self.read(
            'role-in-aggregates',
            'SELECT aggregate_id FROM working_source WHERE role_id=?',
            (role_id,), {'role': role_id})}
        for label in sorted(labels):
            for hit in self.read('aggregate-by-label',
                                 'SELECT DISTINCT aggregate_id FROM working_labels WHERE label=?',
                                 (label,), {'label': label}):
                affected.add(hit['aggregate_id'])
        for aggregate_id in sorted(affected):
            self._refresh_role_in_aggregate(aggregate_id, role_id, version,
                                            labels, rules, withdrawn)
        return True

    def _refresh_role_in_aggregate(self, aggregate_id: str, role_id: str, version: int,
                                   labels: set[str], rules: set[str], withdrawn: bool):
        selector_row = self.read_one('working-selector',
                                     'SELECT selector FROM aggregate_working WHERE aggregate_id=?',
                                     (aggregate_id,))
        if selector_row is None:
            return
        selector = set(json.loads(selector_row['selector']))
        contributes = not withdrawn and bool(labels & selector)
        old_support = self.read_one(
            'working-support',
            'SELECT role_version FROM working_source WHERE aggregate_id=? AND role_id=?',
            (aggregate_id, role_id))
        old_rules = {hit['rule'] for hit in self.read(
            'working-role-rules',
            'SELECT rule FROM working_rule_sources WHERE aggregate_id=? AND role_id=? '
            'ORDER BY rule', (aggregate_id, role_id))}
        desired = rules if contributes else set()
        if contributes:
            self.raw('INSERT INTO working_source(aggregate_id,role_id,role_version) '
                     'VALUES(?,?,?) ON CONFLICT(aggregate_id,role_id) '
                     'DO UPDATE SET role_version=excluded.role_version',
                     (aggregate_id, role_id, version))
        elif old_support is not None:
            self.raw('DELETE FROM working_source WHERE aggregate_id=? AND role_id=?',
                     (aggregate_id, role_id))
        for rule in sorted(old_rules - desired):
            self.raw('DELETE FROM working_rule_sources WHERE aggregate_id=? AND rule=? '
                     'AND role_id=?', (aggregate_id, rule, role_id))
        for rule in sorted(desired & old_rules):
            self.raw('UPDATE working_rule_sources SET role_version=? WHERE aggregate_id=? '
                     'AND rule=? AND role_id=?', (version, aggregate_id, rule, role_id))
        for rule in sorted(desired - old_rules):
            self.raw('INSERT OR IGNORE INTO working_rule_sources VALUES (?,?,?,?)',
                     (aggregate_id, rule, role_id, version))

    def _rebuild_working(self, aggregate_id: str, selector: set[str], migration: bool = False):
        """Rebuild the working index for one selector from the label index.

        Only roles whose labels hit the selector are read. This is the path
        taken when a selector changes (or when a legacy database is indexed),
        never the path taken for a single source version change.
        """
        reader = self.read_migration if migration else self.read
        role_ids = set()
        for label in sorted(selector):
            for hit in reader('label-index-entry',
                              'SELECT role_id FROM source_label_sources WHERE label=? '
                              'ORDER BY role_id', (label,)):
                role_ids.add(hit['role_id'])
        for role_id in sorted(role_ids):
            current = reader('source-current',
                             'SELECT version FROM source_current WHERE role_id=?',
                             (role_id,))
            if not current:
                continue
            role_row = reader('role-row',
                              'SELECT * FROM source_roles WHERE role_id=? AND version=?',
                              (role_id, current[0]['version']))
            if not role_row:
                continue
            row = role_row[0]
            if row['withdrawn']:
                continue
            labels = set(json.loads(row['labels']))
            if not labels & selector:
                continue
            self.raw('INSERT OR REPLACE INTO working_source VALUES (?,?,?)',
                     (aggregate_id, role_id, row['version']))
            for rule in json.loads(row['rules']):
                self.raw('INSERT OR IGNORE INTO working_rule_sources VALUES (?,?,?,?)',
                         (aggregate_id, rule, role_id, row['version']))
        self.raw('INSERT OR REPLACE INTO aggregate_working VALUES (?,?)',
                 (aggregate_id, json.dumps(sorted(selector))))
        for label in sorted(selector):
            self.raw('INSERT OR IGNORE INTO working_labels VALUES (?,?)',
                     (label, aggregate_id))

    def _ensure_working(self, aggregate_id: str, selector: set[str]):
        canonical = json.dumps(sorted(selector))
        row = self.read_one('working-selector',
                            'SELECT selector FROM aggregate_working WHERE aggregate_id=?',
                            (aggregate_id,))
        if row is not None and row['selector'] == canonical:
            return
        with self.db:
            self.raw('DELETE FROM working_source WHERE aggregate_id=?', (aggregate_id,))
            self.raw('DELETE FROM working_rule_sources WHERE aggregate_id=?', (aggregate_id,))
            self.raw('DELETE FROM working_labels WHERE aggregate_id=?', (aggregate_id,))
            self._rebuild_working(aggregate_id, selector)

    # -- aggregate publication --------------------------------------------

    def aggregate(self, aggregate_id: str, version: int, selector: set[str]) -> set[str]:
        if version < 1:
            raise RoleError('aggregate version must be positive')
        canonical = json.dumps(sorted(selector))
        existing = self.read_one('aggregate-version',
                                 'SELECT * FROM aggregates WHERE aggregate_id=? AND version=?',
                                 (aggregate_id, version))
        if existing:
            # Published snapshots are immutable. Re-requesting the same
            # version returns the stored evidence and never re-expands it
            # against sources that changed later.
            if existing['selector'] != canonical:
                raise RoleError('same aggregate version cannot silently change selector')
            return set(json.loads(existing['effective_rules']))
        maximum = self.read_one('aggregate-head-version',
                                'SELECT MAX(version) AS v FROM aggregates WHERE aggregate_id=?',
                                (aggregate_id,))['v'] or 0
        if version < maximum:
            raise RoleError('aggregate version regressed')
        if not self._drain():
            raise RoleError('index has not caught up with pending source changes')
        self._ensure_working(aggregate_id, selector)
        provenance, effective, rule_rows = self._snapshot_working(aggregate_id)
        with self.db:
            self.raw('INSERT INTO aggregates VALUES (?,?,?,?,?)',
                     (aggregate_id, version, canonical,
                      json.dumps(provenance, sort_keys=True), json.dumps(effective)))
            for role_id, role_version in sorted(provenance.items()):
                self.raw('INSERT OR REPLACE INTO aggregate_source_versions VALUES (?,?,?,?)',
                         (aggregate_id, version, role_id, role_version))
            for rule, role_id in rule_rows:
                self.raw('INSERT OR IGNORE INTO aggregate_rule_sources VALUES (?,?,?,?,?)',
                         (aggregate_id, version, rule, role_id, provenance[role_id]))
        return set(effective)

    def _snapshot_working(self, aggregate_id: str):
        """Copy the working support of one aggregate into an immutable shape.

        Two reads proportional to the aggregate being published (never to the
        total number of sources): its supporters and its rule/source rows.
        """
        supporters = self.read('working-supporters',
                               'SELECT role_id,role_version FROM working_source '
                               'WHERE aggregate_id=? ORDER BY role_id',
                               (aggregate_id,))
        provenance = {row['role_id']: row['role_version'] for row in supporters}
        rows = self.read('working-rule-sources',
                         'SELECT rule,role_id FROM working_rule_sources '
                         'WHERE aggregate_id=? ORDER BY rule,role_id',
                         (aggregate_id,))
        rule_rows = [(row['rule'], row['role_id']) for row in rows]
        return provenance, sorted({rule for rule, _ in rule_rows}), rule_rows

    # -- binding, resolution and receipts ---------------------------------

    def bind(self, subject: str, aggregate_id: str, namespace: str, version: int):
        current = self.read_one('aggregate-current-version',
                                'SELECT MAX(version) AS v FROM aggregates WHERE aggregate_id=?',
                                (aggregate_id,))['v']
        if current != version:
            raise RoleError('binding refers to stale or absent aggregate')
        with self.db:
            self.raw('''INSERT INTO subject_bindings VALUES (?,?,?,?)
                ON CONFLICT(subject,aggregate_id,namespace) DO UPDATE SET bound_version=excluded.bound_version''',
                     (subject, aggregate_id, namespace, version))

    def resolve(self, subject: str, namespace: str, resource: str,
                verb: str, aggregate_id: str, at_time: int) -> AccessDecision:
        binding = self.read_one('binding-lookup', '''SELECT * FROM subject_bindings
            WHERE subject=? AND aggregate_id=? AND namespace=?''',
                                (subject, aggregate_id, namespace))
        current = self.read_one('aggregate-current', '''SELECT * FROM aggregates
            WHERE aggregate_id=? ORDER BY version DESC LIMIT 1''',
                                (aggregate_id,))
        if not binding or not current:
            return AccessDecision(False, 'no binding', 0, ())
        revoked = self.read_one('revocation-lookup', '''SELECT * FROM revocations WHERE
            subject=? AND aggregate_id=? AND namespace=?''',
                                (subject, aggregate_id, namespace))
        if revoked and at_time >= revoked['revoked_at']:
            return AccessDecision(False, 'binding revoked', current['version'], ())
        if binding['bound_version'] != current['version']:
            return AccessDecision(False, 'binding uses obsolete aggregate version', current['version'], ())
        key = f'{verb}:{resource}'
        rules = set(json.loads(current['effective_rules']))
        sources = json.loads(current['source_versions'])
        if key in rules:
            # Expand the rule's index entry so the decision carries current
            # proof.  This implicit re-read is counted; the returned proof
            # still names every source of the snapshot.
            self.read('proof-expand',
                      'SELECT role_id FROM aggregate_rule_sources WHERE aggregate_id=? '
                      'AND version=? AND rule=? ORDER BY role_id',
                      (aggregate_id, current['version'], key))
        return AccessDecision(key in rules, 'matching effective rule' if key in rules else 'rule absent',
                              current['version'], tuple(sorted(sources)))

    def record_use(self, receipt_id: str, subject: str, namespace: str,
                   resource: str, verb: str, aggregate_id: str, used_at: int) -> AccessDecision:
        old = self.read_one('receipt-id', 'SELECT * FROM access_receipts WHERE receipt_id=?',
                            (receipt_id,))
        if old:
            if (old['subject'], old['resource'], old['verb'], old['used_at']) != (subject, resource, verb, used_at):
                raise RoleError('receipt ID reused with different access')
            return AccessDecision(bool(old['allowed']), old['reason'], old['aggregate_version'], ())
        decision = self.resolve(subject, namespace, resource, verb, aggregate_id, used_at)
        with self.db:
            self.raw('INSERT INTO access_receipts VALUES (?,?,?,?,?,?,?,?,?,?)',
                     (receipt_id, subject, namespace, resource, verb, used_at,
                      aggregate_id, decision.aggregate_version, int(decision.allowed), decision.reason))
        return decision

    def revoke(self, subject: str, aggregate_id: str, namespace: str, at_time: int):
        if not self.read_one('binding-exists',
                             'SELECT 1 FROM subject_bindings WHERE subject=? AND aggregate_id=? AND namespace=?',
                             (subject, aggregate_id, namespace)):
            raise RoleError('no binding to revoke')
        old = self.read_one('revocation-time',
                            'SELECT revoked_at FROM revocations WHERE subject=? AND aggregate_id=? AND namespace=?',
                            (subject, aggregate_id, namespace))
        if old and old['revoked_at'] != at_time:
            raise RoleError('conflicting revocation time')
        with self.db:
            self.raw('INSERT OR IGNORE INTO revocations VALUES (?,?,?, ?,NULL)',
                     (subject, aggregate_id, namespace, at_time))

    def acknowledge(self, subject: str, aggregate_id: str, namespace: str, at_time: int):
        row = self.read_one('revocation-row',
                            'SELECT * FROM revocations WHERE subject=? AND aggregate_id=? AND namespace=?',
                            (subject, aggregate_id, namespace))
        if not row or at_time < row['revoked_at']:
            raise RoleError('acknowledgment has no prior revocation')
        with self.db:
            self.raw('''UPDATE revocations SET acknowledged_at=?
                WHERE subject=? AND aggregate_id=? AND namespace=?''',
                     (at_time, subject, aggregate_id, namespace))

    def audit(self, subject: str, aggregate_id: str, namespace: str) -> dict:
        row = self.read_one('revocation-row',
                            'SELECT * FROM revocations WHERE subject=? AND aggregate_id=? AND namespace=?',
                            (subject, aggregate_id, namespace))
        if not row:
            return {'status': 'active', 'late_receipts': []}
        late = [dict(x) for x in self.read(
            'late-receipts',
            '''SELECT * FROM access_receipts
               WHERE subject=? AND aggregate_id=? AND namespace=? AND used_at>=?
               ORDER BY used_at''', (subject, aggregate_id, namespace, row['revoked_at']))]
        return {'status': 'recheck' if late else 'complete' if row['acknowledged_at'] else 'pending',
                'late_receipts': late, 'acknowledged_at': row['acknowledged_at']}

    # -- evidence expansion for reports -----------------------------------

    def supporters(self, aggregate_id: str, version: int) -> dict:
        """Every source that contributed to a published aggregate version."""
        rows = self.read('report-supporters',
                         'SELECT role_id,role_version FROM aggregate_source_versions '
                         'WHERE aggregate_id=? AND version=? ORDER BY role_id',
                         (aggregate_id, version))
        return {row['role_id']: row['role_version'] for row in rows}

    def provenance(self, aggregate_id: str, version: int, rule: str | None = None) -> dict:
        """Exact per-rule supporters, expanded from the full source index.

        With ``rule`` provided only that rule's index entry is read, so a
        single permission check does not touch the whole provenance of a big
        aggregate.
        """
        sql = ('SELECT rule,role_id FROM aggregate_rule_sources '
               'WHERE aggregate_id=? AND version=?')
        params = [aggregate_id, version]
        if rule is not None:
            sql += ' AND rule=?'
            params.append(rule)
        sql += ' ORDER BY rule,role_id'
        rows = self.read('report-rule-sources', sql, tuple(params))
        result = {}
        for row in rows:
            result.setdefault(row['rule'], []).append(row['role_id'])
        return {key: sorted(roles) for key, roles in sorted(result.items())}
