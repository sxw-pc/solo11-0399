"""Recompute role and revocation conclusions from persistent source evidence."""

import hashlib
import json


def build_report(book, aggregate_id: str, bindings: list[dict]) -> dict:
    db = book.db
    aggregate = db.execute('''SELECT * FROM aggregates WHERE aggregate_id=?
        ORDER BY version DESC LIMIT 1''', (aggregate_id,)).fetchone()
    sources = [dict(row) for row in db.execute('''SELECT * FROM source_roles
        ORDER BY role_id,version''')]
    receipts = [dict(row) for row in db.execute('''SELECT * FROM access_receipts
        WHERE aggregate_id=? ORDER BY used_at,receipt_id''', (aggregate_id,))]
    audits = [book.audit(item['subject'], aggregate_id, item['namespace'])
              for item in bindings]
    if any(a['status'] == 'recheck' for a in audits):
        outcome = 'recheck'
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
    }
    digest = hashlib.sha256(json.dumps(evidence, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    return {'outcome': outcome, 'digest': digest,
            'aggregate_version': aggregate['version'] if aggregate else None,
            'source_versions': json.loads(aggregate['source_versions']) if aggregate else {},
            'receipt_count': len(receipts), 'audits': audits}
