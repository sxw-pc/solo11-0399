"""Offline scenario runner for aggregate RBAC and revocation evidence."""

import argparse
import json
import sqlite3
from .rbac import RoleBook
from .field_patch import PatchSession
from .rbac_report import build_report


def _run_patch(book, aggregate, action, trace):
    session = PatchSession(
        book, action['subject'], action['namespace'], aggregate['id'],
        resource=action['resource'], verb=action.get('verb', 'patch'),
        at_time=action['at'])
    operations = action['operations']
    if action.get('preview', True):
        preview = session.preview(action['object_id'], operations)
        trace.append({'stage': 'patch-preview', 'receipt': action['receipt'],
                      'allowed': preview.allowed, 'reason': preview.reason,
                      'effects': list(preview.effects)})
        # A rejected preview is advisory only: commit still rechecks the
        # current object and generation, so the authoritative patch stage is
        # always recorded.
    result = session.commit(action['object_id'], operations, action['receipt'])
    trace.append({'stage': 'patch', 'receipt': action['receipt'],
                  'allowed': result.allowed, 'reason': result.reason,
                  'committed': result.committed,
                  'object_version': result.object_version,
                  'aggregate_version': result.aggregate_version,
                  'preview_stale': result.preview_stale,
                  'effects': list(result.effects)})
    if action.get('object_id'):
        stored = book.get_object(action['object_id'])
        if stored is not None:
            trace.append({'stage': 'object', 'object_id': stored['object_id'],
                          'version': stored['version'], 'body': stored['body']})
    return result


def run(db_path, scenario, command='demo'):
    db = sqlite3.connect(db_path)
    db.row_factory = sqlite3.Row
    book = RoleBook(db)
    trace = []
    try:
        for source in scenario['sources']:
            book.source(source['id'], source['version'], set(source['labels']),
                        set(source['rules']), source.get('withdrawn', False))
            trace.append({'stage': 'source', 'role': source['id'], 'version': source['version']})
        aggregate = scenario['aggregate']
        effective = book.aggregate(aggregate['id'], aggregate['version'], set(aggregate['selector']))
        trace.append({'stage': 'aggregate', 'effective_rules': sorted(effective)})
        if command == 'role-source':
            return {'outcome': 'effective' if effective else 'empty', 'trace': trace,
                    'evidence_report': build_report(book, aggregate['id'], [])}
        for binding in scenario['bindings']:
            book.bind(binding['subject'], aggregate['id'], binding['namespace'], aggregate['version'])
        for action in scenario['actions']:
            if command == 'permission-resolution' and action['kind'] not in ('use', 'patch'):
                continue
            if action['kind'] == 'use':
                decision = book.record_use(action['receipt'], action['subject'], action['namespace'],
                                           action['resource'], action['verb'], aggregate['id'],
                                           action['at'], fields=action.get('fields'))
                trace.append({'stage': 'use', 'receipt': action['receipt'],
                              'allowed': decision.allowed, 'reason': decision.reason,
                              'proof': decision.proof})
            elif action['kind'] == 'patch':
                _run_patch(book, aggregate, action, trace)
            elif action['kind'] == 'revoke':
                book.revoke(action['subject'], aggregate['id'], action['namespace'], action['at'])
                trace.append({'stage': 'revoke', 'at': action['at']})
            elif action['kind'] == 'ack':
                book.acknowledge(action['subject'], aggregate['id'], action['namespace'], action['at'])
                trace.append({'stage': 'ack', 'at': action['at']})
            else:
                raise ValueError('unknown action kind')
        audits = [book.audit(b['subject'], aggregate['id'], b['namespace'])
                  for b in scenario['bindings']]
        evidence_report = build_report(book, aggregate['id'], scenario['bindings'])
        denied = any(x['stage'] in ('use', 'patch') and not x['allowed'] for x in trace)
        outcome = 'recheck' if any(a['status']=='recheck' for a in audits) else 'denied' if denied else 'resolved'
        return {'outcome': outcome,
                'trace': trace, 'audits': audits, 'evidence_report': evidence_report}
    finally:
        db.close()


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=['demo','role-source','permission-resolution','revocation-ledger'])
    parser.add_argument('--db', default='demo.sqlite')
    parser.add_argument('--fixture')
    args = parser.parse_args(argv)
    fixture=args.fixture or 'examples/rbac-workflow.json'
    with open(fixture, encoding='utf-8') as handle:
        scenario = json.load(handle)
    print(json.dumps(run(args.db, scenario, args.command), ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
