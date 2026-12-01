"""Offline scenario runner for aggregate RBAC and revocation evidence."""

import argparse
import json
import sqlite3
from .rbac import RoleBook
from .rbac_report import build_report


def run(db_path, scenario, command='demo', archive_dir=None):
    db = sqlite3.connect(db_path)
    db.row_factory = sqlite3.Row
    book = RoleBook(db, archive_dir)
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
            if command == 'permission-resolution' and action['kind'] != 'use':
                continue
            if action['kind'] == 'use':
                decision = book.record_use(action['receipt'], action['subject'], action['namespace'],
                                           action['resource'], action['verb'], aggregate['id'], action['at'])
                trace.append({'stage': 'use', 'receipt': action['receipt'],
                              'allowed': decision.allowed, 'reason': decision.reason,
                              'proof': decision.proof})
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
        if archive_dir and 'compact_through' in scenario:
            for binding in scenario['bindings']:
                book.compact(binding['subject'], aggregate['id'], binding['namespace'],
                             scenario['compact_through'], scenario.get('sealed_at'))
            audits = [book.audit(b['subject'], aggregate['id'], b['namespace'])
                      for b in scenario['bindings']]
        evidence_report = build_report(book, aggregate['id'], scenario['bindings'])
        denied = any(x['stage']=='use' and not x['allowed'] for x in trace)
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
    parser.add_argument('--archive', help='local directory for compacted audit blocks')
    args = parser.parse_args(argv)
    fixture=args.fixture or 'examples/rbac-workflow.json'
    with open(fixture, encoding='utf-8') as handle:
        scenario = json.load(handle)
    print(json.dumps(run(args.db, scenario, args.command, args.archive), ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
