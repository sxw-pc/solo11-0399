"""Recompute role and revocation conclusions from persistent source evidence.

The report is an evidence expansion, not a rescan.  It reads:

* the current aggregate snapshot (one row),
* the immutable source versions that snapshot cites (one row per supporter),
* the exact per-rule supporters from the published provenance index,
* receipts and revocation audits for the subjects it was asked about.

Every read goes through the counted reader on :class:`cloudlab.rbac.RoleBook`,
so implicit re-reads performed while expanding proof are part of the access
counts.  A stale aggregate version is never used as the only authorization
evidence: supporters are resolved from the immutable ``source_roles`` rows for
the versions the snapshot cites, and the report exposes ``superseded_sources``
when a cited role has a newer version.
"""

import hashlib
import json


def build_report(book, aggregate_id: str, bindings: list[dict]) -> dict:
    db = book.db
    aggregate = book.read_one('report-aggregate',
                              '''SELECT * FROM aggregates WHERE aggregate_id=?
                                 ORDER BY version DESC LIMIT 1''',
                              (aggregate_id,))
    version = aggregate['version'] if aggregate else None
    cited = json.loads(aggregate['source_versions']) if aggregate else {}
    supporters = []
    superseded = []
    for role_id, role_version in sorted(cited.items()):
        row = book.read_one('report-source-version',
                            'SELECT * FROM source_roles WHERE role_id=? AND version=?',
                            (role_id, role_version), {'role': role_id})
        current = book.read_one('report-source-current',
                                'SELECT version FROM source_current WHERE role_id=?',
                                (role_id,), {'role': role_id})
        if row is None:
            continue
        item = {'role_id': role_id, 'role_version': role_version,
                'withdrawn': bool(row['withdrawn']),
                'labels': json.loads(row['labels']),
                'current_version': current['version'] if current else None}
        supporters.append(item)
        if current is None or current['version'] != role_version:
            superseded.append({'role_id': role_id, 'cited_version': role_version,
                               'current_version': current['version'] if current else None})
    provenance = book.provenance(aggregate_id, version) if aggregate else {}
    receipts = [dict(row) for row in book.read(
        'report-receipts',
        '''SELECT * FROM access_receipts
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
        'supporters': supporters,
        'superseded_sources': superseded,
        'provenance': provenance,
        'receipts': receipts,
        'audits': audits,
    }
    digest = hashlib.sha256(json.dumps(evidence, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    return {'outcome': outcome, 'digest': digest,
            'aggregate_version': version,
            'source_versions': dict(cited),
            'supporters': supporters,
            'superseded_sources': superseded,
            'provenance': provenance,
            'receipt_count': len(receipts), 'audits': audits}
