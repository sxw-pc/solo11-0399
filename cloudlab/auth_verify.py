"""Standalone offline proof verifier.

This entry point deliberately imports only :mod:`cloudlab.auth_proof`, which
uses the Python standard library exclusively.  It never opens a role database
and never performs network access, so it is safe to run inside a sandboxed
verifier process that only holds a trusted root, a request and a proof pack.
"""

import argparse
import json
import pathlib
import sys

try:  # package mode: python -m cloudlab.auth_verify
    from .auth_proof import RootAuthority, ProofError, import_json, verify_auth_proof
except ImportError:  # standalone script mode in an isolated verifier sandbox
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
    from cloudlab.auth_proof import RootAuthority, ProofError, import_json, verify_auth_proof


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Verify an offline RBAC proof pack')
    parser.add_argument('--package', required=True)
    parser.add_argument('--root', required=True)
    parser.add_argument('--authority', required=True)
    args = parser.parse_args(argv)
    try:
        package = import_json(args.package)
        trusted_bundle = import_json(args.root)
        authority = RootAuthority.from_json(import_json(args.authority))
        result = verify_auth_proof(package, trusted_bundle, authority)
    except (ProofError, ValueError, OSError, json.JSONDecodeError) as exc:
        payload = {'ok': False, 'reason': f'malformed input: {exc}',
                   'allowed': None, 'aggregate_version': None}
    else:
        payload = {'ok': result.ok, 'reason': result.reason,
                   'allowed': result.allowed, 'aggregate_version': result.aggregate_version}
    print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
    return 0 if payload['ok'] else 1


if __name__ == '__main__':
    sys.exit(main())
