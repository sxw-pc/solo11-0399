"""Recompute role and revocation conclusions from persistent source evidence.

Reports are rebuilt from *both* sides of the archive switch: every receipt
either comes from a verified compacted segment or from the uncompressed live
tail.  A scope whose archive cannot be proven is reported as ``undecided``;
unrelated scopes still recompute, so one corrupt/missing segment does not
blind the whole report.
"""

import hashlib
import json

from .audit_archive import UNDECIDED, scope_of


def _scopes(db, aggregate_id):
    """All (subject, aggregate_id, namespace) tuples that own receipts or revocations."""
    rows = db.execute('''SELECT subject,aggregate_id,namespace FROM access_receipts
        WHERE aggregate_id=? UNION
        SELECT subject,aggregate_id,namespace FROM revocations
        WHERE aggregate_id=?''', (aggregate_id, aggregate_id)).fetchall()
    return sorted({(r['subject'], r['aggregate_id'], r['namespace']) for r in rows})


def _collect(book, subject, aggregate_id, namespace):
    if book.archive is not None:
        collected = book.archive.collect_scope(subject, aggregate_id, namespace)
        audit = book.archive.audit_view(subject, aggregate_id, namespace)
        return collected, audit
    rows = [dict(r) for r in book.db.execute(
        '''SELECT * FROM access_receipts WHERE subject=? AND aggregate_id=?
           AND namespace=? ORDER BY used_at,receipt_id''',
        (subject, aggregate_id, namespace))]
    collected = {'ok': True, 'reason': 'uncompacted', 'receipts': rows,
                 'archived_receipt_count': 0,
                 'uncompressed_receipt_count': len(rows),
                 'archived_through': None, 'block_ids': [], 'missing_receipts': []}
    return collected, book.audit(subject, aggregate_id, namespace)


def build_report(book, aggregate_id: str, bindings: list[dict] | None = None) -> dict:
    db = book.db
    aggregate = db.execute('''SELECT * FROM aggregates WHERE aggregate_id=?
        ORDER BY version DESC LIMIT 1''', (aggregate_id,)).fetchone()
    sources = [dict(row) for row in db.execute('''SELECT * FROM source_roles
        ORDER BY role_id,version''')]
    scope_set = set(_scopes(db, aggregate_id))
    for item in bindings or []:
        scope_set.add((item['subject'], aggregate_id, item['namespace']))

    collected_scopes = {}
    audits = []
    for subject, agg, namespace in sorted(scope_set):
        collected, audit = _collect(book, subject, agg, namespace)
        collected_scopes[(subject, agg, namespace)] = collected
        audits.append(audit)

    receipts = []
    for key in sorted(collected_scopes):
        receipts.extend(collected_scopes[key]['receipts'])
    receipts.sort(key=lambda r: (r['used_at'], r['receipt_id']))

    uncompacted = any(not c['ok'] for c in collected_scopes.values())
    archive_outcome = 'undecided' if uncompacted else (
        'compacted' if any(c['archived_receipt_count'] for c in collected_scopes.values())
        else 'live-only')

    if any(a['status'] == 'recheck' for a in audits):
        outcome = 'recheck'
    elif any(a['status'] == UNDECIDED for a in audits) or uncompacted:
        outcome = 'undecided'
    elif any(a['status'] == 'pending' for a in audits):
        outcome = 'pending-revocation'
    elif aggregate is None:
        outcome = 'no-aggregate'
    else:
        outcome = 'traceable'

    evidence = {
        'aggregate': dict(aggregate) if aggregate else None,
        'sources': sources,
        'receipts': receipts,
        'audits': audits,
        'archive': [
            {
                'subject': key[0], 'aggregate_id': key[1], 'namespace': key[2],
                'archived_receipt_count': c['archived_receipt_count'],
                'uncompressed_receipt_count': c['uncompressed_receipt_count'],
                'archived_through': c['archived_through'],
                'block_ids': c['block_ids'],
                'ok': c['ok'], 'reason': c['reason'],
            } for key, c in sorted(collected_scopes.items())
        ],
    }
    digest = hashlib.sha256(json.dumps(evidence, sort_keys=True, ensure_ascii=False,
                                       default=str).encode()).hexdigest()
    return {
        'outcome': outcome, 'digest': digest,
        'aggregate_version': aggregate['version'] if aggregate else None,
        'source_versions': json.loads(aggregate['source_versions']) if aggregate else {},
        'receipt_count': len(receipts), 'archived_receipt_count': sum(
            c['archived_receipt_count'] for c in collected_scopes.values()),
        'uncompressed_receipt_count': sum(
            c['uncompressed_receipt_count'] for c in collected_scopes.values()),
        'archive_outcome': archive_outcome,
        'undecided_scopes': [
            {'subject': a['scope']['subject'],
             'aggregate_id': a['scope']['aggregate_id'],
             'namespace': a['scope']['namespace'], 'reason': a['reason']}
            for a in audits if a['status'] == UNDECIDED],
        'audits': audits,
    }
