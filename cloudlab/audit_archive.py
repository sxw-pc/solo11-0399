"""Immutable, range-proven compaction of revocation audit receipts.

The live receipt table (``access_receipts``) only grows.  This module seals
*provably complete* contiguous time ranges of a single scope
(``subject`` / ``aggregate_id`` / ``namespace``) into immutable, sorted block
files and lets reports recompute from those blocks plus the uncompressed tail.

Design rules (exercised by ``tests/test_audit_compaction.py``):

* **A segment only replaces per-receipt detail for the exact scope and time
  range it covers.**  A block records the full sorted receipt payload (never
  just totals), so a range spanning the revocation time ``t`` can still say
  *which* receipts happened after ``t``.  Its ``first``/``last`` bounds are
  measured from real receipts: a zero count proves nothing, so no empty block
  is ever created and an empty block claim is rejected.
* **Any gap or doubt makes the affected scope ``undecided``.**  A missing or
  corrupt block file, a digest mismatch, a receipt inside a block span that the
  block did not archive, a receipt inside the claimed archive range that was
  never compressed, a cursor without a segment, or a gap between segments all
  yield ``undecided`` for *that scope only*.  Other scopes remain fully
  recomputable.  Absence is never inferred from a zero count.
* **Receipts are attributed by their own ``used_at`` and their stored
  decision.**  A receipt recorded late but *before* ``t`` only changes
  history; it can never flip a revocation verdict.  A receipt whose ``used_at``
  is at or after ``t`` reopens the audit even if the revocation was already
  acknowledged.  Compaction copies the stored ``allowed``/``reason`` verbatim
  and never re-resolves past usage against the current role state.
* **Sealed ranges are corrected by a new immutable generation.**  A late
  receipt that falls inside an already sealed range (even below the block's
  first receipt) triggers a re-seal; old blocks are kept on disk but marked
  ``superseded``.  Block ids are content digests, so repeating a boundary move
  yields the same file.
* **The main table <-> archive switch is idempotent.**  Receipts are never
  deleted from ``access_receipts``; the archive cursor only decides what is
  hidden from reports.  A block file is written *before* the manifest row and
  cursor move commit together, so an interruption leaves either "file orphan,
  no claim" (retryable, same digest) or "claim + file" - never a receipt
  counted twice or missing from both sides.
* **The archive is local and read-only.**  One JSON block file per digest plus
  a manifest index in SQLite; block files are chmod 444 after writing.  No
  network storage is involved.

Upper-tail assumption: there are no receipts after the last compacted range
beyond what the live table holds.  To claim "no post-revocation usage" for a
scope with a revocation, the revocation time must lie inside a proven archive
range (``cursor >= revoked_at``); otherwise the scope is ``undecided``.
"""

import hashlib
import json
import os
import pathlib

# Audit outcomes shared with rbac_report / rbac.audit.
COMPLETE = 'complete'
PENDING = 'pending'
RECHECK = 'recheck'
UNDECIDED = 'undecided'

BLOCK_FORMAT = 'cloudlab.audit.block/v1'
SCOPE_SEPARATOR = '\x1f'
ACTIVE = 'active'
SUPERSEDED = 'superseded'

ARCHIVE_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_blocks (
  block_id TEXT PRIMARY KEY, scope TEXT NOT NULL, generation INTEGER NOT NULL,
  subject TEXT NOT NULL, aggregate_id TEXT NOT NULL, namespace TEXT NOT NULL,
  first INTEGER NOT NULL, last INTEGER NOT NULL,
  receipt_count INTEGER NOT NULL, digest TEXT NOT NULL,
  file_name TEXT NOT NULL, sealed_at INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'active');
CREATE INDEX IF NOT EXISTS audit_blocks_scope ON audit_blocks(scope,status,first);
CREATE TABLE IF NOT EXISTS audit_cursors (
  scope TEXT PRIMARY KEY, archived_through INTEGER NOT NULL,
  updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS archive_meta (
  key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


class ArchiveError(ValueError):
    pass


def scope_of(subject, aggregate_id, namespace):
    return SCOPE_SEPARATOR.join((subject, aggregate_id, namespace))


def receipt_doc(row):
    """Canonical receipt payload: identical whether read from table or block."""
    return {
        'receipt_id': row['receipt_id'],
        'subject': row['subject'],
        'namespace': row['namespace'],
        'resource': row['resource'],
        'verb': row['verb'],
        'used_at': row['used_at'],
        'aggregate_id': row['aggregate_id'],
        'aggregate_version': row['aggregate_version'],
        'allowed': row['allowed'],
        'reason': row['reason'],
    }


def receipt_hash(doc):
    return hashlib.sha256(
        json.dumps(doc, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def sort_key(doc):
    return (doc['used_at'], doc['receipt_id'])


def block_digest(scope, subject, aggregate_id, namespace, first, last, receipts):
    """Order-independent digest binding scope, bounds and full receipt payload."""
    return hashlib.sha256(json.dumps({
        'format': BLOCK_FORMAT,
        'scope': scope,
        'subject': subject,
        'aggregate_id': aggregate_id,
        'namespace': namespace,
        'first': first,
        'last': last,
        'receipts': sorted(receipt_hash(doc) for doc in receipts),
    }, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def _set_cursor(db, scope, through, updated_at):
    db.execute(
        '''INSERT INTO audit_cursors VALUES (?,?,?)
           ON CONFLICT(scope) DO UPDATE SET
             archived_through=excluded.archived_through,
             updated_at=excluded.updated_at''',
        (scope, through, updated_at))


class AuditArchive:
    """Immutable block files + a manifest/cursor index over one SQLite db."""

    def __init__(self, db, folder):
        self.db = db
        self.folder = pathlib.Path(folder)
        self.db.executescript(ARCHIVE_SCHEMA)

    # ------------------------------------------------------------------ read
    def cursor(self, scope):
        row = self.db.execute('SELECT archived_through FROM audit_cursors WHERE scope=?',
                              (scope,)).fetchone()
        return row['archived_through'] if row else None

    def blocks(self, scope):
        """Active segments of a scope, ordered by time."""
        return [dict(row) for row in self.db.execute(
            '''SELECT * FROM audit_blocks WHERE scope=? AND status=?
               ORDER BY first,block_id''', (scope, ACTIVE))]

    def history(self, scope):
        """All segments, including superseded generations (kept on disk)."""
        return [dict(row) for row in self.db.execute(
            'SELECT * FROM audit_blocks WHERE scope=? ORDER BY generation', (scope,))]

    def block_ids(self, scope):
        return [b['block_id'] for b in self.blocks(scope)]

    def archived_count(self, scope):
        return sum(b['receipt_count'] for b in self.blocks(scope))

    # ---------------------------------------------------------- verification
    def load_block(self, scope, block):
        """Load and fully verify a block file; any doubt raises ``ArchiveError``."""
        path = self.folder / block['file_name']
        if not path.exists():
            raise ArchiveError(f'archive segment missing for scope {scope!r}: {block["file_name"]}')
        try:
            document = json.loads(path.read_text(encoding='utf-8'))
        except (OSError, ValueError) as exc:
            raise ArchiveError(f'archive segment unreadable for scope {scope!r}: {exc}') from exc
        if not isinstance(document, dict) or document.get('format') != BLOCK_FORMAT:
            raise ArchiveError(f'archive segment has unknown format for scope {scope!r}')

        required = {'scope', 'subject', 'aggregate_id', 'namespace',
                    'first', 'last', 'receipts', 'block_id', 'digest'}
        if not required <= set(document):
            raise ArchiveError(f'archive segment is truncated for scope {scope!r}')
        if document['scope'] != scope:
            raise ArchiveError(f'archive segment scope mismatch for scope {scope!r}')
        if (document['block_id'] != block['block_id']
                or document['first'] != block['first']
                or document['last'] != block['last']):
            raise ArchiveError(f'archive segment disagrees with its manifest for scope {scope!r}')

        receipts = document['receipts']
        if not isinstance(receipts, list):
            raise ArchiveError(f'archive segment payload malformed for scope {scope!r}')
        if len(receipts) != block['receipt_count']:
            raise ArchiveError(f'archive segment count disagrees with its manifest for scope {scope!r}')

        computed = block_digest(scope, document['subject'], document['aggregate_id'],
                                document['namespace'], document['first'],
                                document['last'], receipts)
        if computed != block['digest'] or document.get('digest') != block['digest']:
            raise ArchiveError(f'archive segment digest mismatch for scope {scope!r}')
        if not all('receipt_id' in doc for doc in receipts):
            raise ArchiveError(f'archive segment has a receipt without an id for scope {scope!r}')
        return document

    def _state(self, subject, aggregate_id, namespace):
        """Verify manifest/cursor consistency and segment/table partition.

        Returns ``(ok, reason, rows, blocks, cursor)``.  Nothing here trusts a
        count or a cursor on its own; only a block whose payload reproduces the
        main table for its exact span counts as coverage.
        """
        scope = scope_of(subject, aggregate_id, namespace)
        rows = [dict(r) for r in self.db.execute(
            '''SELECT * FROM access_receipts
               WHERE subject=? AND aggregate_id=? AND namespace=?
               ORDER BY used_at,receipt_id''', (subject, aggregate_id, namespace))]
        blocks = self.blocks(scope)
        cursor = self.cursor(scope)

        if not blocks:
            if cursor is not None:
                return (False, 'archive cursor claims coverage without any segment',
                        rows, blocks, cursor)
            return True, 'uncompressed', rows, blocks, cursor

        if cursor is None:
            return False, 'archive segments exist without a cursor', rows, blocks, cursor
        spans = sorted((b['first'], b['last']) for b in blocks)
        if spans[-1][1] != cursor:
            return False, 'archive cursor disagrees with its segments', rows, blocks, cursor
        if any(last > cursor for _, last in spans):
            return False, 'archive segment extends past the cursor', rows, blocks, cursor

        covered = set()
        table = {r['receipt_id']: receipt_doc(r) for r in rows}
        for block in blocks:
            if block['receipt_count'] <= 0:
                return False, f'empty segment {block["block_id"]!r} claims a range', rows, blocks, cursor
            try:
                document = self.load_block(scope, block)
            except ArchiveError as exc:
                return False, str(exc), rows, blocks, cursor
            receipts = document['receipts']
            if not receipts:
                return False, f'segment {block["block_id"]!r} has no receipts', rows, blocks, cursor
            first_doc = min(d['used_at'] for d in receipts)
            if first_doc != block['first']:
                return False, f'segment {block["block_id"]!r} range does not start at its first receipt', rows, blocks, cursor
            if any(d['used_at'] > block['last'] for d in receipts):
                return False, f'segment {block["block_id"]!r} holds a receipt past its range', rows, blocks, cursor
            for doc in receipts:
                rid = doc.get('receipt_id')
                if rid not in table:
                    return False, f'archived receipt {rid!r} missing from main table', rows, blocks, cursor
                if table[rid] != doc:
                    return False, f'archived receipt {rid!r} disagrees with main table', rows, blocks, cursor
                if rid in covered:
                    return False, f'archived receipt {rid!r} counted in two segments', rows, blocks, cursor
                covered.add(rid)

        thresholds = sorted((b['first'], b['last']) for b in blocks)
        for previous, current in zip(thresholds, thresholds[1:]):
            if current[0] <= previous[1]:
                return False, 'overlapping archive segments', rows, blocks, cursor
            if current[0] > previous[1] + 1:
                return False, 'gap between archive segments', rows, blocks, cursor

        for row in rows:
            t = row['used_at']
            if t <= cursor:
                inside = any(first <= t <= last for first, last in thresholds)
                if not inside:
                    return False, (f'receipt {row["receipt_id"]!r} inside the claimed archive '
                                   'range was never compressed'), rows, blocks, cursor
                if row['receipt_id'] not in covered:
                    return False, (f'receipt {row["receipt_id"]!r} inside a segment span '
                                   'is not archived'), rows, blocks, cursor
        return True, 'covered', rows, blocks, cursor

    def _documents(self, rows, blocks):
        """Receipts reconstructed from verified segments + uncompressed tail."""
        spans = [(b['first'], b['last']) for b in blocks]
        docs = []
        for block in blocks:
            scope = scope_of(block['subject'], block['aggregate_id'], block['namespace'])
            document = self.load_block(scope, block)
            docs.extend(document['receipts'])
        docs.extend(receipt_doc(row) for row in rows
                    if not any(first <= row['used_at'] <= last for first, last in spans))
        return sorted(docs, key=sort_key)

    def verify_scope(self, subject, aggregate_id, namespace):
        ok, reason, rows, blocks, cursor = self._state(subject, aggregate_id, namespace)
        return {'ok': ok, 'reason': reason, 'receipt_rows': rows,
                'block_ids': [b['block_id'] for b in blocks],
                'archived_through': cursor}

    def collect_scope(self, subject, aggregate_id, namespace):
        """Canonical receipt evidence: verified segments plus live tail.

        On archive doubt the live main-table rows are still returned (the
        table is never discarded), but ``ok`` is false so callers must not
        treat the scope as fully audited.
        """
        ok, reason, rows, blocks, cursor = self._state(subject, aggregate_id, namespace)
        if ok:
            receipts = self._documents(rows, blocks)
            archived = sum(b['receipt_count'] for b in blocks)
            raw = [receipt_doc(r) for r in rows]
        else:
            receipts = sorted((receipt_doc(r) for r in rows), key=sort_key)
            archived = 0
            raw = list(receipts)
        spans = [(b['first'], b['last']) for b in blocks] if ok else []
        tail = [d for d in receipts
                if not any(first <= d['used_at'] <= last for first, last in spans)]
        table_ids = {d['receipt_id'] for d in raw}
        segment_ids = {d['receipt_id'] for d in receipts} if ok else set()
        return {
            'ok': ok, 'reason': reason, 'receipts': receipts,
            'archived_receipt_count': archived,
            'uncompressed_receipt_count': len(tail),
            'archived_through': cursor,
            'block_ids': [b['block_id'] for b in blocks],
            'missing_receipts': sorted(table_ids - segment_ids),
        }

    # ------------------------------------------------------------- mutation
    def _write_block(self, block_id, digest, document):
        self.folder.mkdir(parents=True, exist_ok=True)
        path = self.folder / f'{block_id}.json'
        if path.exists():
            try:
                written = json.loads(path.read_text(encoding='utf-8'))
            except (OSError, ValueError) as exc:
                raise ArchiveError(f'archive segment {path.name} is corrupt: {exc}') from exc
            if written.get('digest') != digest or written.get('block_id') != block_id:
                raise ArchiveError(f'archive segment {path.name} has different content')
            return
        tmp = self.folder / f'.{path.name}.tmp-{os.getpid()}'
        tmp.write_text(json.dumps(document, sort_keys=True, ensure_ascii=False),
                       encoding='utf-8')
        os.replace(tmp, path)
        os.chmod(path, 0o444)  # local, read-only archive file

    def append(self, subject, aggregate_id, namespace, through, sealed_at=None):
        """Seal every receipt of one scope with ``used_at <= through``.

        Creates an immutable sorted block, supersedes earlier active
        generations of the same scope, and moves the cursor.  Idempotent:
        repeating the same request writes the same digest-named file and
        leaves the same manifest state.  A boundary move in either direction
        is safe (old generations stay on disk but inactive).  Returns the
        block id, or ``None`` when the range holds no receipts - a zero count
        proves nothing, so no segment or cursor is produced.
        """
        scope = scope_of(subject, aggregate_id, namespace)
        sealed_at = through if sealed_at is None else sealed_at
        if not isinstance(through, int):
            raise ArchiveError('archive boundary must be an integer time')

        rows = self.db.execute(
            '''SELECT * FROM access_receipts
               WHERE subject=? AND aggregate_id=? AND namespace=? AND used_at<=?
               ORDER BY used_at,receipt_id''',
            (subject, aggregate_id, namespace, through)).fetchall()
        if not rows:
            return None

        receipts = sorted((receipt_doc(r) for r in rows), key=sort_key)
        first = receipts[0]['used_at']
        digest = block_digest(scope, subject, aggregate_id, namespace,
                              first, through, receipts)
        block_id = f'block-{digest[:32]}'
        document = {
            'format': BLOCK_FORMAT, 'block_id': block_id, 'scope': scope,
            'subject': subject, 'aggregate_id': aggregate_id, 'namespace': namespace,
            'first': first, 'last': through, 'receipts': receipts,
            'sealed_at': sealed_at, 'digest': digest,
        }
        # File first, claim second: a crash leaves at worst an orphan file that
        # a retry recognises by its content digest.  The main table is untouched.
        self._write_block(block_id, digest, document)

        with self.db:
            existing = self.db.execute('SELECT * FROM audit_blocks WHERE block_id=?',
                                       (block_id,)).fetchone()
            maximum = self.db.execute(
                'SELECT MAX(generation) FROM audit_blocks WHERE scope=?',
                (scope,)).fetchone()[0] or 0
            generation = maximum + 1
            if existing:
                if existing['digest'] != digest or existing['scope'] != scope:
                    raise ArchiveError('block id collision with different content')
                self.db.execute(
                    '''UPDATE audit_blocks SET status=?,generation=?,sealed_at=?
                       WHERE block_id=?''', (ACTIVE, generation, sealed_at, block_id))
            else:
                self.db.execute(
                    'INSERT INTO audit_blocks VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
                    (block_id, scope, generation, subject, aggregate_id, namespace,
                     first, through, len(receipts), digest, f'{block_id}.json',
                     sealed_at, ACTIVE))
            self.db.execute(
                'UPDATE audit_blocks SET status=? WHERE scope=? AND status=? AND block_id<>?',
                (SUPERSEDED, scope, ACTIVE, block_id))
            _set_cursor(self.db, scope, through, sealed_at)
        return block_id

    def repair(self, subject, aggregate_id, namespace):
        """Re-seal a scope if new receipts landed inside an already sealed range.

        Only extends/corrects segments from the authoritative main table; it
        never drops an archived receipt that the table lost.  Corruption is not
        healed here - the scope stays ``undecided`` until an explicit compact.
        """
        scope = scope_of(subject, aggregate_id, namespace)
        blocks = self.blocks(scope)
        cursor = self.cursor(scope)
        if not blocks:
            if cursor is not None:
                # Orphan cursor (crash before any block commit): drop the
                # unsupported claim; no receipts are affected.
                with self.db:
                    self.db.execute('DELETE FROM audit_cursors WHERE scope=?', (scope,))
            return None
        try:
            archived = [doc for block in blocks
                        for doc in self.load_block(scope, block)['receipts']]
        except ArchiveError:
            return None
        table = [receipt_doc(r) for r in self.db.execute(
            '''SELECT * FROM access_receipts WHERE subject=? AND aggregate_id=?
               AND namespace=?''', (subject, aggregate_id, namespace))]
        archived_ids = {d['receipt_id'] for d in archived}
        table_ids = {d['receipt_id'] for d in table}
        if not archived_ids <= table_ids:
            return None  # archived evidence vanished from the table: undecided

        if cursor is None:
            # Crash between the block commit and the cursor advance: the
            # verified blocks themselves bound the range; re-derive it.
            inferred = max(b['last'] for b in blocks)
            with self.db:
                _set_cursor(self.db, scope, inferred, max(b['sealed_at'] for b in blocks))
            cursor = inferred
            return self.repair(subject, aggregate_id, namespace)

        table_in_range = [d for d in table if d['used_at'] <= cursor]
        archived_ids = {d['receipt_id'] for d in archived}
        table_range_ids = {d['receipt_id'] for d in table_in_range}
        if archived_ids == table_range_ids and self.archived_count(scope) == len(archived):
            return blocks[-1]['block_id']
        return self.append(subject, aggregate_id, namespace, cursor)

    # ------------------------------------------------------------------ audit
    def audit_view(self, subject, aggregate_id, namespace):
        """Audit one scope from segments + tail, or mark it ``undecided``.

        Never raises for archive doubt: the doubt is scoped to this
        subject/aggregate/namespace so unrelated scopes keep recomputing.
        """
        scope = scope_of(subject, aggregate_id, namespace)
        ok, reason, rows, blocks, cursor = self._state(subject, aggregate_id, namespace)
        revocation = self.db.execute(
            'SELECT * FROM revocations WHERE subject=? AND aggregate_id=? AND namespace=?',
            (subject, aggregate_id, namespace)).fetchone()

        base = {
            'scope': {'subject': subject, 'aggregate_id': aggregate_id,
                      'namespace': namespace},
            'archived_through': cursor,
            'block_ids': [b['block_id'] for b in blocks],
            'archived_receipt_count': sum(b['receipt_count'] for b in blocks),
            'uncompressed_receipt_count': 0,
            'late_receipts': [], 'late_receipt_count': 0, 'eligible': False,
            'revoked_at': revocation['revoked_at'] if revocation else None,
            'acknowledged_at': revocation['acknowledged_at'] if revocation else None,
        }
        table_late = ([receipt_doc(r) for r in rows
                       if r['used_at'] >= revocation['revoked_at']]
                      if revocation is not None else [])
        if table_late:
            # The append-only main table is authoritative for positive usage
            # evidence.  A post-revocation receipt reopens the audit even while
            # the archive is stale or damaged: an adverse verdict needs no
            # absence proof and must never be masked by archive repair state.
            spans = [(b['first'], b['last']) for b in blocks] if ok else []
            docs = self._documents(rows, blocks) if ok else table_late
            base['reason'] = ('post-revocation usage; archive disagrees with the '
                              'main table and needs re-sealing' if not ok
                              else 'post-revocation usage')
            base['archive_ok'] = ok
            base['uncompressed_receipt_count'] = sum(
                1 for r in rows if not any(first <= r['used_at'] <= last
                                           for first, last in spans))
            return {**base, 'status': RECHECK,
                    'late_receipts': sorted(table_late, key=sort_key),
                    'late_receipt_count': len(table_late),
                    'eligible': ok}

        if not ok:
            return {**base, 'status': UNDECIDED, 'reason': reason}

        spans = [(b['first'], b['last']) for b in blocks]
        docs = self._documents(rows, blocks)
        base['uncompressed_receipt_count'] = sum(
            1 for d in docs if not any(first <= d['used_at'] <= last
                                       for first, last in spans))

        if revocation is None:
            return {**base, 'status': 'active', 'reason': 'no revocation',
                    'eligible': True}

        revoked_at = revocation['revoked_at']
        if not blocks and cursor is None:
            # This scope never opted into summarisation: the append-only table
            # is the complete, per-receipt record, so absence of a late receipt
            # there is a real observation, not a zero-count guess.  Unrelated
            # subjects keep recomputing even when another scope's archive is
            # damaged.
            late = [receipt_doc(r) for r in rows if r['used_at'] >= revoked_at]
            if late:
                return {**base, 'status': RECHECK, 'reason': 'post-revocation usage',
                        'late_receipts': sorted(late, key=sort_key),
                        'late_receipt_count': len(late), 'eligible': True}
            status = COMPLETE if revocation['acknowledged_at'] is not None else PENDING
            return {**base, 'status': status,
                    'reason': 'no post-revocation usage in the uncompacted table',
                    'eligible': True}

        if cursor is None or cursor < revoked_at:
            return {**base, 'status': UNDECIDED,
                    'reason': ('revocation boundary is not proven: no compressed '
                               'segment covers it, and a zero count cannot stand in '
                               'for per-receipt absence')}

        status = COMPLETE if revocation['acknowledged_at'] is not None else PENDING
        return {**base, 'status': status,
                'reason': 'no post-revocation usage in a proven range and verified tail',
                'eligible': True}
