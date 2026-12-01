"""Recompute role and revocation conclusions from persistent source evidence."""

import hashlib
import json

from . import auth_proof
from .auth_proof import (
    RootAuthority,
    export_json,
    import_json,
    verify_auth_proof,
)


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


# ---------------------------------------------------------------------------
# Independent offline proof verification and export helpers.
#
# These functions take only files on disk: the verifier never opens a role
# database, trusts only the pinned root bundle and the synthetic authority key.
# ---------------------------------------------------------------------------

def load_authority(path: str) -> RootAuthority:
    return RootAuthority.from_json(import_json(path))


def verify_proof_file(package_path: str, root_path: str, authority_path: str) -> dict:
    package = import_json(package_path)
    trusted_bundle = import_json(root_path)
    authority = load_authority(authority_path)
    result = verify_auth_proof(package, trusted_bundle, authority)
    return {'ok': result.ok, 'reason': result.reason,
            'allowed': result.allowed, 'aggregate_version': result.aggregate_version}


def export_proof(path: str, package: dict) -> None:
    export_json(path, package)


def export_root(path: str, bundle: dict) -> None:
    export_json(path, bundle)
