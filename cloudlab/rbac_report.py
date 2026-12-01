"""Recompute role and revocation conclusions from persistent source evidence."""

import hashlib
import json

from .delegation_language import prove_containment, tree_formula_allows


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


def build_delegation_report(book) -> dict:
    """Re-validate every delegation purely from persisted rules and receipts.

    For each delegation the report recomputes:

    * the parent sources the current permission actually depends on
      (provenance, not just a version number);
    * whether the stored proof still holds against current parent content,
      distinguishing ``included`` / ``counterexample`` / ``undecided`` /
      ``suspended``;
    * for a counterexample, an independent interpreter re-check that the child
      allows the witness while the current parent denies it;
    * the immutable usage history, which is reported but never recomputed away.
    """
    db = book.db
    rows = db.execute('SELECT * FROM delegations ORDER BY delegation_id').fetchall()
    results = []
    for row in rows:
        item = _revalidate_one(book, row)
        results.append(item)
    payload = {'delegations': results}
    digest = hashlib.sha256(
        json.dumps(payload, sort_keys=True, ensure_ascii=False).encode()
    ).hexdigest()
    counts = {}
    for item in results:
        counts[item['current_verdict']] = counts.get(item['current_verdict'], 0) + 1
    return {'digest': digest, 'delegation_count': len(results),
            'verdict_counts': counts, 'delegations': results}


def _revalidate_one(book, row):
    row = dict(row)
    stored_proof = json.loads(row['proof'])
    parent_current = book._aggregate_row(row['parent_aggregate_id'])
    child_row = book._aggregate_row(row['child_aggregate_id'], row['child_version'])

    if parent_current is None:
        current_verdict = 'undecided'
        parent_sources = {}
        parent_changed = True
        witness_check = None
        current_digest = None
    else:
        current_digest = book._rules_digest(
            json.loads(parent_current['effective_rules']))
        parent_changed = current_digest != row['parent_digest']
        parent_sources = json.loads(parent_current['source_versions'])
        if child_row is None:
            current_verdict = 'undecided'
            witness_check = None
        elif not parent_changed and row['status'] == 'active':
            current_verdict = 'included'
            witness_check = None
        elif not parent_changed and stored_proof.get('verdict') == 'counterexample':
            # Parent unchanged: the stored counterexample is still a valid
            # refutation, but re-run the independent interpreter check rather
            # than trusting the stored conclusion.
            current_verdict = 'counterexample'
            witness_check = _recheck_stored_witness(
                book, row, child_row, parent_current, stored_proof)
        else:
            recheck = _recompute(book, row, child_row, parent_current)
            current_verdict = recheck['verdict']
            witness_check = recheck.get('witness_check')

    usage = [dict(r) for r in db_execute(book, row['delegation_id'])]
    return {
        'delegation_id': row['delegation_id'],
        'status': row['status'],
        'parent_subject': row['parent_subject'],
        'child_subject': row['child_subject'],
        'namespace': row['namespace'],
        'registered_at': row['registered_at'],
        'stored_verdict': stored_proof.get('verdict'),
        'current_verdict': current_verdict,
        'parent_changed_since_registration': parent_changed,
        'parent_aggregate_version': parent_current['version']
            if parent_current is not None else None,
        'parent_sources': parent_sources,
        'parent_digest': current_digest if parent_current is not None else None,
        'registered_parent_digest': row['parent_digest'],
        'witness_check': witness_check,
        'proof_detail': stored_proof,
        'usage_receipt_count': len(usage),
        'usage_receipts': usage,
    }


def db_execute(book, delegation_id):
    return book.db.execute('''SELECT * FROM delegation_receipts
        WHERE delegation_id=? ORDER BY used_at,receipt_id''',
                           (delegation_id,)).fetchall()


def _recheck_stored_witness(book, row, child_row, parent_current, stored_proof):
    """Re-verify a persisted counterexample with the request interpreter."""
    witness = stored_proof.get('witness')
    if not witness:
        return None
    namespace, verb, resource = witness
    child_policy = book._policy_of(child_row)
    parent_policy = book._policy_of(parent_current)
    child_allows = tree_formula_allows(
        child_policy, (namespace, verb, resource))
    parent_denies = not tree_formula_allows(
        parent_policy, (namespace, verb, resource))
    return {
        'witness': {'namespace': namespace, 'verb': verb, 'resource': resource},
        'child_allows': bool(child_allows),
        'parent_denies': bool(parent_denies),
        'independently_confirmed': bool(child_allows and parent_denies),
    }


def _recompute(book, row, child_row, parent_current):
    child_policy = book._policy_of(child_row)
    parent_policy = book._policy_of(parent_current)
    verdict = prove_containment(book.state_limit, child_policy, parent_policy,
                                namespace=row['namespace'])
    result = {'verdict': verdict['verdict']}
    if verdict['verdict'] == 'counterexample' and verdict['witness']:
        namespace, verb, resource = verdict['witness']
        child_allows = tree_formula_allows(
            child_policy, (namespace, verb, resource))
        parent_denies = not tree_formula_allows(
            parent_policy, (namespace, verb, resource))
        result['witness_check'] = {
            'witness': {'namespace': namespace, 'verb': verb,
                        'resource': resource},
            'child_allows': bool(child_allows),
            'parent_denies': bool(parent_denies),
            'independently_confirmed': bool(child_allows and parent_denies),
        }
    return result

