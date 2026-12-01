"""Offline authorization proof packs with independent verification.

Trust model
-----------
A publisher holds an immutable :class:`~cloudlab.rbac.RoleBook` and issues a
*trusted root* for one pinned aggregate version together with a binding
point-in-time.  The root commits two ordered Merkle sets:

* the aggregate's effective ``verb:resource`` rules, each leaf carrying the
  digests of exactly the sources that grant the rule;
* the source descriptors that contribute to the aggregate (never withdrawn
  versions, never rule bodies).

An independent verifier only receives the trusted root bundle, the canonical
request and the proof pack.  Verification never opens a database and never
touches the network.  Authenticity uses HMAC tags over *synthetic* keys
generated in memory (see :class:`RootAuthority`); the key-id based interface is
the same one an asymmetric signature scheme would plug into.

Design choice: ordered commitments
----------------------------------
The normalized request scope is committed as a key-ordered set.  An allow is
proved by a Merkle inclusion path for the requested ``verb:resource`` key; a
deny is proved by the two leaves adjacent to that key (or the set boundary).
Adjacency plus the committed leaf count establishes *complete coverage* of the
ordered range, so an aggregate-wide denial can never be reduced to "one rule
was absent from one source".  Cross-scope rules are covered because every
contributing source is folded into the single union set the root commits.

Privacy: packs never contain unrelated subjects, names of sources that did not
match the request, or full rule bodies.  A deny pack names no source at all and
exposes at most the two neighbouring rule keys; an allow pack exposes only the
requested key and the descriptors of its granting sources (rule text is
replaced by a digest on the descriptors).
"""

import bisect
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass

SCHEMA = 'cloudlab-rbac-auth-proof/v1'

REQUEST_FIELDS = ('subject', 'aggregate_id', 'namespace', 'verb', 'resource', 'at_time')
_STRING_FIELDS = REQUEST_FIELDS[:5]


class ProofError(ValueError):
    """Raised when a proof pack or root bundle is structurally malformed."""


# ---------------------------------------------------------------------------
# Canonical encoding and synthetic trust material
# ---------------------------------------------------------------------------

def canonical_bytes(value) -> bytes:
    """Deterministic byte encoding used for every hash and tag."""
    return json.dumps(value, sort_keys=True, ensure_ascii=False,
                      separators=(',', ':')).encode('utf-8')


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def stable_identifier(parts) -> str:
    return 'root-' + sha256_hex(b'id:' + canonical_bytes(list(parts)))[:16]


def _is_digest(value) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


@dataclass(frozen=True)
class RootAuthority:
    """Synthetic HMAC trust material.

    Real deployments would replace the symmetric key by a private signing key;
    the verifier only needs :meth:`tag` / :meth:`accepts` addressed by key id.
    """

    key_id: str
    key: bytes

    @classmethod
    def generate(cls, key_id: str) -> 'RootAuthority':
        if not isinstance(key_id, str) or not key_id:
            raise ProofError('key id must be a non-empty string')
        return cls(key_id, secrets.token_bytes(32))

    @classmethod
    def from_json(cls, obj: dict) -> 'RootAuthority':
        if not isinstance(obj, dict) or set(obj) != {'key_id', 'key'}:
            raise ProofError('invalid authority export')
        key = obj['key']
        if not isinstance(key, str):
            raise ProofError('invalid authority key')
        try:
            raw = bytes.fromhex(key)
        except ValueError as exc:
            raise ProofError('invalid authority key') from exc
        return cls(obj['key_id'], raw)

    def to_json(self) -> dict:
        return {'key_id': self.key_id, 'key': self.key.hex()}

    def tag(self, message: bytes) -> str:
        return hmac.new(self.key, message, hashlib.sha256).hexdigest()

    def accepts(self, message: bytes, signature: str) -> bool:
        if not _is_digest(signature):
            return False
        return hmac.compare_digest(self.tag(message), signature)


# ---------------------------------------------------------------------------
# Ordered commitment (Merkle set over sorted keys)
# ---------------------------------------------------------------------------

def _leaf_digest(key: str, value_digest: str) -> str:
    return sha256_hex(b'L:' + canonical_bytes({'k': key, 'v': value_digest}))


def _node_digest(left: str, right: str) -> str:
    return sha256_hex(b'N:' + left.encode('ascii') + b':' + right.encode('ascii'))


_EMPTY_ROOT = sha256_hex(b'empty:ordered-set')


class OrderedCommitment:
    """A key-ordered Merkle set with inclusion and exclusion proofs."""

    def __init__(self, entries):
        ordered = sorted(entries, key=lambda item: item[0])
        keys = [key for key, _ in ordered]
        if len(set(keys)) != len(keys):
            raise ProofError('duplicate commitment leaf key')
        self.entries = ordered
        if not ordered:
            self._levels = []
            return
        levels = [[_leaf_digest(key, value) for key, value in ordered]]
        while len(levels[-1]) > 1:
            current, nxt, i = levels[-1], [], 0
            while i < len(current):
                if i + 1 < len(current):
                    nxt.append(_node_digest(current[i], current[i + 1]))
                    i += 2
                else:  # promote the odd trailing node unchanged
                    nxt.append(current[i])
                    i += 1
            levels.append(nxt)
        self._levels = levels

    @property
    def leaf_count(self) -> int:
        return len(self.entries)

    def root(self) -> dict:
        return {'leaf_count': self.leaf_count,
                'root': self._levels[-1][0] if self.leaf_count else _EMPTY_ROOT}

    def _index_of(self, key: str) -> int:
        keys = [k for k, _ in self.entries]
        index = bisect.bisect_left(keys, key)
        if index >= len(keys) or keys[index] != key:
            raise KeyError(key)
        return index

    def inclusion(self, key: str) -> dict:
        index = self._index_of(key)
        value = self.entries[index][1]
        path, pos = [], index
        for level in self._levels[:-1]:
            width = len(level)
            if pos % 2 == 1:
                path.append({'side': 'L', 'sibling': level[pos - 1]})
            elif pos + 1 < width:
                path.append({'side': 'R', 'sibling': level[pos + 1]})
            else:
                path.append({'promote': True})
            pos //= 2
        return {'index': index, 'value': value, 'path': path}

    def exclusion(self, key: str) -> dict:
        keys = [k for k, _ in self.entries]
        index = bisect.bisect_left(keys, key)
        neighbours = {'pred': None, 'succ': None}
        if index > 0:
            at = index - 1
            proof = self.inclusion(keys[at])
            neighbours['pred'] = {'index': at, 'key': keys[at],
                                  'value': proof['value'], 'path': proof['path']}
        if index < len(keys):
            proof = self.inclusion(keys[index])
            neighbours['succ'] = {'index': index, 'key': keys[index],
                                  'value': proof['value'], 'path': proof['path']}
        return neighbours


def _tree_depth(leaf_count: int) -> int:
    depth, width = 0, leaf_count
    while width > 1:
        width = (width + 1) // 2
        depth += 1
    return depth


def verify_inclusion(set_root: dict, key, value_digest: str, index, path) -> bool:
    """Recompute the set root from an inclusion path without any database."""
    if not isinstance(set_root, dict) or set(set_root) != {'leaf_count', 'root'}:
        return False
    leaf_count, root = set_root['leaf_count'], set_root['root']
    if not isinstance(leaf_count, int) or isinstance(leaf_count, bool) or leaf_count <= 0:
        return False
    if not _is_digest(root) or not _is_digest(value_digest) or not isinstance(key, str):
        return False
    if not isinstance(index, int) or isinstance(index, bool) or not (0 <= index < leaf_count):
        return False
    depth = _tree_depth(leaf_count)
    if not isinstance(path, list) or len(path) != depth:
        return False
    current, pos, width = _leaf_digest(key, value_digest), index, leaf_count
    if depth == 0:
        return current == root
    for step in path:
        if not isinstance(step, dict):
            return False
        if step.get('promote') is True:
            if set(step) != {'promote'}:
                return False
            if not (pos % 2 == 0 and pos == width - 1):
                return False
        elif set(step) == {'side', 'sibling'}:
            sibling, side = step['sibling'], step['side']
            if not _is_digest(sibling):
                return False
            if side == 'R':
                if pos % 2 != 0:
                    return False
                current = _node_digest(current, sibling)
            elif side == 'L':
                if pos % 2 != 1:
                    return False
                current = _node_digest(sibling, current)
            else:
                return False
        else:
            return False
        pos //= 2
        width = (width + 1) // 2
    return width == 1 and pos == 0 and current == root


def verify_exclusion(set_root: dict, key, neighbours: dict) -> bool:
    """Prove absence by adjacency over the whole committed ordered range."""
    if not isinstance(set_root, dict) or set(set_root) != {'leaf_count', 'root'}:
        return False
    leaf_count = set_root['leaf_count']
    if not isinstance(leaf_count, int) or isinstance(leaf_count, bool) or leaf_count < 0:
        return False
    if not isinstance(key, str) or not isinstance(neighbours, dict) or set(neighbours) != {'pred', 'succ'}:
        return False
    if leaf_count == 0:
        return neighbours['pred'] is None and neighbours['succ'] is None
    pred, succ = neighbours['pred'], neighbours['succ']
    if pred is None and succ is None:
        return False

    def check(node, expected_index):
        if not isinstance(node, dict) or set(node) != {'index', 'key', 'value', 'path'}:
            return False
        if node['index'] != expected_index or not isinstance(node['key'], str):
            return False
        return verify_inclusion(set_root, node['key'], node['value'], node['index'], node['path'])

    if pred is not None:
        expected_index = (succ['index'] - 1) if succ is not None else leaf_count - 1
        if not check(pred, expected_index) or not pred['key'] < key or pred['key'] == key:
            return False
    if succ is not None:
        expected_index = (pred['index'] + 1) if pred is not None else 0
        if not check(succ, expected_index) or not succ['key'] > key or succ['key'] == key:
            return False
    return True


# ---------------------------------------------------------------------------
# Source descriptors, root records and root bundles
# ---------------------------------------------------------------------------

def make_source_descriptor(role_id: str, role_version: int, labels, rules) -> dict:
    """Descriptor without rule bodies: rule text is replaced by a digest."""
    return {
        'role_id': role_id,
        'role_version': role_version,
        'labels': sorted(labels),
        'rules_digest': sha256_hex(canonical_bytes(sorted(rules))),
        'withdrawn': False,
    }


def descriptor_digest(descriptor: dict) -> str:
    return sha256_hex(b'D:' + canonical_bytes(descriptor))


def rule_value_digest(source_digests) -> str:
    return sha256_hex(b'G:' + canonical_bytes(sorted(source_digests)))


def make_root_record(*, root_id: str, aggregate_id: str, aggregate_version: int,
                     selector, rule_entries, source_entries, binding: dict,
                     revocation: dict, issued_at: int) -> dict:
    rule_set = OrderedCommitment(rule_entries).root()
    source_set = OrderedCommitment(source_entries).root()
    return {
        'schema': SCHEMA,
        'root_id': root_id,
        'aggregate_id': aggregate_id,
        'aggregate_version': aggregate_version,
        'selector': sorted(selector),
        'rule_set': rule_set,
        'source_set': source_set,
        'binding': {
            'subject': binding['subject'],
            'namespace': binding['namespace'],
            'bound_version': binding['bound_version'],
            'bound_at': binding['bound_at'],
        },
        'revocation': {'revoked_at': revocation.get('revoked_at')},
        'issued_at': issued_at,
    }


def root_digest(record: dict) -> str:
    return sha256_hex(b'root-record:' + canonical_bytes(record))


def sign_root_bundle(authority: RootAuthority, record: dict) -> dict:
    digest = root_digest(record)
    return {
        'root': record,
        'root_digest': digest,
        'key_id': authority.key_id,
        'token': authority.tag(b'root:' + digest.encode('ascii')),
    }


def verify_root_bundle(bundle: dict, authority: RootAuthority) -> bool:
    if not isinstance(bundle, dict) or set(bundle) != {'root', 'root_digest', 'key_id', 'token'}:
        return False
    if bundle['key_id'] != authority.key_id:
        return False
    digest = root_digest(bundle['root'])
    if not hmac.compare_digest(digest, bundle['root_digest']):
        return False
    return authority.accepts(b'root:' + digest.encode('ascii'), bundle['token'])


# ---------------------------------------------------------------------------
# Canonical requests and envelope signing
# ---------------------------------------------------------------------------

def canonical_request(subject: str, aggregate_id: str, namespace: str,
                      verb: str, resource: str, at_time: int) -> dict:
    for name in _STRING_FIELDS:
        value = locals()[name]
        if not isinstance(value, str) or not value:
            raise ProofError(f'request field {name} must be a non-empty string')
    if not isinstance(at_time, int) or isinstance(at_time, bool):
        raise ProofError('request field at_time must be an integer')
    return {
        'subject': subject,
        'aggregate_id': aggregate_id,
        'namespace': namespace,
        'verb': verb,
        'resource': resource,
        'at_time': at_time,
    }


def sign_envelope(authority: RootAuthority, package: dict) -> str:
    body = {key: value for key, value in package.items() if key != 'envelope_token'}
    return authority.tag(b'envelope:' + canonical_bytes(body))


# ---------------------------------------------------------------------------
# Independent verification (no database, no network)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class VerificationResult:
    ok: bool
    reason: str
    allowed: bool | None
    aggregate_version: int | None


def _reject(reason: str) -> VerificationResult:
    return VerificationResult(False, reason, None, None)


def verify_auth_proof(package: dict, trusted_bundle: dict,
                      authority: RootAuthority) -> VerificationResult:
    """Verify a proof pack against a pinned trusted root and canonical request."""
    if not isinstance(package, dict):
        raise ProofError('package must be an object')
    expected = {'schema', 'request', 'decision', 'root_bundle', 'proof', 'envelope_token'}
    if set(package) != expected:
        return _reject('unexpected package structure')
    if package['schema'] != SCHEMA:
        return _reject('unknown proof schema')

    # 1. Authenticity of the envelope and of the root bundle.
    envelope_body = {k: v for k, v in package.items() if k != 'envelope_token'}
    if not authority.accepts(b'envelope:' + canonical_bytes(envelope_body),
                             package['envelope_token']):
        return _reject('envelope authentication failed')
    bundle = package['root_bundle']
    if not verify_root_bundle(bundle, authority):
        return _reject('root bundle authentication failed')
    if not verify_root_bundle(trusted_bundle, authority):
        return _reject('trusted root is not authentic')
    record = bundle['root']
    if not hmac.compare_digest(bundle['root_digest'], trusted_bundle['root_digest']):
        return _reject('pack is pinned to a different root')

    # 2. The request must be canonical and must match the committed binding.
    request = package['request']
    if not isinstance(request, dict) or set(request) != set(REQUEST_FIELDS):
        return _reject('request must carry exactly the canonical fields')
    try:
        rebuilt = canonical_request(**request)
    except ProofError as exc:
        return _reject(str(exc))
    if rebuilt != request:
        return _reject('request is not in canonical form')
    binding = record['binding']
    if (request['subject'] != binding['subject']
            or request['namespace'] != binding['namespace']
            or request['aggregate_id'] != record['aggregate_id']):
        return _reject('request escapes the committed subject binding or namespace')
    if binding['bound_version'] != record['aggregate_version']:
        return _reject('binding does not pin the aggregate version')

    decision = package['decision']
    if not isinstance(decision, dict) or set(decision) != {'allowed', 'reason', 'aggregate_version'}:
        return _reject('malformed decision block')
    if not isinstance(decision['allowed'], bool) or decision['aggregate_version'] != record['aggregate_version']:
        return _reject('decision does not match the pinned aggregate')
    proof = package['proof']
    if not isinstance(proof, dict) or set(proof) != {'rule'}:
        return _reject('malformed proof block')
    rule_proof = proof['rule']
    if not isinstance(rule_proof, dict):
        return _reject('malformed rule proof')
    rule_set = record['rule_set']
    source_set = record['source_set']
    key = f'{request["verb"]}:{request["resource"]}'
    revoked_at = record['revocation']['revoked_at']
    if revoked_at is not None and request['at_time'] >= revoked_at:
        if rule_proof != {'kind': 'revoked'}:
            return _reject('post-revocation request must carry a revocation proof')
        if decision['allowed'] or decision['reason'] != 'binding revoked':
            return _reject('revocation must deny the request')
        return VerificationResult(True, 'binding revoked', False, record['aggregate_version'])
    if rule_proof.get('kind') == 'revoked':
        return _reject('revocation proof does not apply to this request time')

    # 3. Rule-level proof over the union of every contributing source.
    if decision['allowed']:
        if set(rule_proof) != {'kind', 'key', 'index', 'value', 'path', 'sources'} \
                or rule_proof['kind'] != 'inclusion':
            return _reject('malformed inclusion proof')
        if rule_proof['key'] != key:
            return _reject('inclusion proof is for a different rule key')
        if not verify_inclusion(rule_set, key, rule_proof['value'],
                                rule_proof['index'], rule_proof['path']):
            return _reject('rule inclusion path does not match the root')
        nodes = rule_proof['sources']
        if not isinstance(nodes, list) or not nodes:
            return _reject('allow proof must name granting sources')
        digests, role_ids = [], set()
        for node in nodes:
            if not isinstance(node, dict) or set(node) != {'descriptor', 'index', 'path'}:
                return _reject('malformed source node')
            descriptor = node['descriptor']
            if not isinstance(descriptor, dict) or set(descriptor) != {
                    'role_id', 'role_version', 'labels', 'rules_digest', 'withdrawn'}:
                return _reject('malformed source descriptor')
            if descriptor['withdrawn'] is not False:
                return _reject('withdrawn source cannot authorize')
            digest = descriptor_digest(descriptor)
            if descriptor['role_id'] in role_ids:
                return _reject('duplicate source in allow proof')
            role_ids.add(descriptor['role_id'])
            if not verify_inclusion(source_set, descriptor['role_id'], digest,
                                    node['index'], node['path']):
                return _reject('source is not committed by the root')
            digests.append(digest)
        # The committed leaf value pins the exact granting source set: a missing
        # or extra source changes this digest and is rejected.
        if not hmac.compare_digest(rule_value_digest(digests), rule_proof['value']):
            return _reject('proof does not cover every valid source of the rule')
        if decision['reason'] != 'matching effective rule':
            return _reject('allow decision reason mismatch')
        return VerificationResult(True, 'matching effective rule', True,
                                  record['aggregate_version'])

    if set(rule_proof) != {'kind', 'pred', 'succ'} or rule_proof['kind'] != 'exclusion':
        return _reject('malformed exclusion proof')
    neighbours = {'pred': rule_proof['pred'], 'succ': rule_proof['succ']}
    if not verify_exclusion(rule_set, key, neighbours):
        return _reject('exclusion proof does not cover the full rule range')
    if decision['reason'] != 'rule absent':
        return _reject('deny decision reason mismatch')
    return VerificationResult(True, 'rule absent', False, record['aggregate_version'])


# ---------------------------------------------------------------------------
# Export / import helpers (plain JSON files, still fully offline)
# ---------------------------------------------------------------------------

def export_json(path, value) -> None:
    with open(path, 'w', encoding='utf-8') as handle:
        json.dump(value, handle, ensure_ascii=False, sort_keys=True, indent=2)


def import_json(path) -> dict:
    with open(path, encoding='utf-8') as handle:
        return json.load(handle)
