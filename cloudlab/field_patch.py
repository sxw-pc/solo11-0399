"""Field-restricted patches over the synthetic object store.

Production entry point: :class:`PatchSession`.  Every operation is executed
against a shadow copy of the *real* object and each access is routed through
:class:`AuthMonitor` before the value is touched.  The monitor checks the read
set and the write set independently, so:

* ``copy`` from ``/spec/token`` to ``/spec/image`` requires ``get`` on the
  source as well as ``update`` on the target;
* ``move`` additionally requires ``delete`` on the source subtree, because the
  original path disappears;
* later operations re-resolve array indices against the mutated shadow, so a
  removal in front of a target is observed at its new position.

A desensitized (redacted) view cannot make this decision.  Once secret values
are masked, the monitor can no longer tell which field a ``copy``/``move``/
``test`` actually consumed, and a ``test`` can take a different branch than it
does on the real document; authorization would then be based on a value the
caller never sees.  The final object diff is no better: it only shows the last
writer, which is exactly how ``copy /spec/token -> /spec/image`` followed by
``replace /spec/image`` hides the sensitive read.  Only intercepting the actual
reads and writes of the shadow sees it.

A successful commit is all-or-nothing: the (possibly stale) preview is never
trusted, the patch is re-executed against the object body loaded in the same
transaction, the usage receipt is issued for that *actual* input and the object
version is bumped, or neither changes.
"""

import copy
import hashlib
import json
from contextlib import contextmanager
from dataclasses import dataclass

from .rbac import (RoleBook, RoleError, _field_allowed, _pointer_tokens,
                   _writing)


class PatchError(RoleError):
    """Malformed patch or malformed pointer."""


class PatchDenied(PatchError):
    """An access was intercepted by the authorization monitor."""

    def __init__(self, verb: str, pointer: str, reason: str):
        super().__init__(reason)
        self.verb = verb
        self.pointer = pointer
        self.reason = reason
        self.effects: tuple[tuple[str, str], ...] = ()


def _pointer(tokens: list[str]) -> str:
    return ''.join('/' + token.replace('~', '~0').replace('/', '~1')
                   for token in tokens)


def _tokens(pointer: str) -> list[str]:
    try:
        return _pointer_tokens(pointer)
    except RoleError as exc:
        raise PatchError(str(exc)) from exc


def _list_index(token: str, length: int, allow_end: bool = False) -> int:
    if token == '-':
        if allow_end:
            return length
        raise PatchError('"-" is only valid for insertion')
    if token == '0':
        index = 0
    elif token.isdigit() and not token.startswith('0'):
        index = int(token)
    else:
        raise PatchError(f'invalid array index {token!r}')
    limit = length + (1 if allow_end else 0)
    if index >= limit:
        raise PatchError('array index out of range')
    return index


def _descendants(base: list[str], node):
    """Yield pointers for every node below ``node`` (containers included)."""
    if isinstance(node, dict):
        for key, value in node.items():
            child = base + [key]
            yield _pointer(child)
            yield from _descendants(child, value)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            child = base + [str(index)]
            yield _pointer(child)
            yield from _descendants(child, value)


def _json_equal(left, right) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(
            _json_equal(left[key], right[key]) for key in left)
    if isinstance(left, list):
        return len(left) == len(right) and all(
            _json_equal(a, b) for a, b in zip(left, right))
    return left == right


class AuthMonitor:
    """Authorization boundary for every value read or write.

    ``permit`` is called before the shadow exposes a value.  It never looks at
    the value itself; it only asks the role book whether the current aggregate
    generation grants ``verb`` on that JSON Pointer.
    """

    def __init__(self, authorize):
        self.authorize = authorize
        self.effects: list[tuple[str, str]] = []
        self.denied: PatchDenied | None = None

    def permit(self, verb: str, pointer: str):
        if self.denied is not None:
            raise self.denied
        self.effects.append((verb, pointer))
        if not self.authorize(verb, pointer):
            denied = PatchDenied(
                verb, pointer, f'field rule absent for {verb}:{pointer or "/"}')
            denied.effects = tuple(self.effects)
            self.denied = denied
            raise denied


class _Shadow:
    """Mutable copy of one object; every access passes through the monitor."""

    def __init__(self, body, monitor: AuthMonitor):
        self.body = copy.deepcopy(body)
        self.monitor = monitor

    # -- structure -------------------------------------------------------
    def _parent(self, tokens: list[str]):
        if not tokens:
            raise PatchError('document root has no parent')
        node = self.body
        for depth, token in enumerate(tokens[:-1]):
            if isinstance(node, dict):
                if token not in node:
                    raise PatchError(f'missing member {token!r}')
                node = node[token]
            elif isinstance(node, list):
                node = node[_list_index(token, len(node))]
            else:
                raise PatchError('cannot descend into a scalar')
        return node, tokens[-1]

    def _resolve(self, tokens: list[str]):
        node = self.body
        for token in tokens:
            if isinstance(node, dict):
                if token not in node:
                    raise PatchError(f'missing member {token!r}')
                node = node[token]
            elif isinstance(node, list):
                node = node[_list_index(token, len(node))]
            else:
                raise PatchError('cannot descend into a scalar')
        return node

    def _member(self, parent, last: str):
        if isinstance(parent, dict):
            if last not in parent:
                raise PatchError(f'missing member {last!r}')
            return parent[last]
        if isinstance(parent, list):
            return parent[_list_index(last, len(parent))]
        raise PatchError('parent is not a container')

    # -- monitored operations -------------------------------------------
    def read(self, pointer: str):
        tokens = _tokens(pointer)
        self.monitor.permit('get', pointer)
        value = self._resolve(tokens)
        for child in _descendants(tokens, value):
            self.monitor.permit('get', child)
        return value

    def add(self, pointer: str, value):
        tokens = _tokens(pointer)
        if not tokens:
            self.monitor.permit('update', '')
            self.body = copy.deepcopy(value)
            return
        parent, last = self._parent(tokens)
        self.monitor.permit('update', pointer)
        if isinstance(parent, dict):
            parent[last] = copy.deepcopy(value)
        elif isinstance(parent, list):
            parent.insert(_list_index(last, len(parent), allow_end=True),
                          copy.deepcopy(value))
        else:
            raise PatchError('parent is not a container')

    def replace(self, pointer: str, value):
        tokens = _tokens(pointer)
        if not tokens:
            self.monitor.permit('update', '')
            self.body = copy.deepcopy(value)
            return
        parent, last = self._parent(tokens)
        self._member(parent, last)
        self.monitor.permit('update', pointer)
        if isinstance(parent, dict):
            parent[last] = copy.deepcopy(value)
        else:
            parent[_list_index(last, len(parent))] = copy.deepcopy(value)

    def remove(self, pointer: str):
        tokens = _tokens(pointer)
        if not tokens:
            raise PatchError('cannot remove the document root')
        parent, last = self._parent(tokens)
        value = self._member(parent, last)
        self.monitor.permit('delete', pointer)
        if isinstance(parent, dict):
            removed = parent.pop(last)
        else:
            removed = parent.pop(_list_index(last, len(parent)))
        for child in _descendants(tokens, removed):
            self.monitor.permit('delete', child)
        return removed

    def copy_from(self, source: str, pointer: str):
        value = copy.deepcopy(self.read(source))
        self.add(pointer, value)

    def move_from(self, source: str, pointer: str):
        source_tokens = _tokens(source)
        target_tokens = _tokens(pointer)
        if target_tokens[:len(source_tokens)] == source_tokens:
            raise PatchError('cannot move a value into its own subtree')
        value = self.read(source)
        self.remove(source)
        self.add(pointer, value)

    def test(self, pointer: str, expected):
        actual = self.read(pointer)
        if not _json_equal(actual, expected):
            raise PatchError(f'test failed at {pointer or "/"}')


def _apply(shadow: _Shadow, operation: dict):
    if not isinstance(operation, dict):
        raise PatchError('patch operation must be an object')
    kind = operation.get('op')
    if kind == 'add':
        if 'path' not in operation or 'value' not in operation:
            raise PatchError('add requires path and value')
        shadow.add(operation['path'], operation['value'])
    elif kind == 'replace':
        if 'path' not in operation or 'value' not in operation:
            raise PatchError('replace requires path and value')
        shadow.replace(operation['path'], operation['value'])
    elif kind == 'remove':
        if 'path' not in operation:
            raise PatchError('remove requires path')
        shadow.remove(operation['path'])
    elif kind == 'copy':
        if 'from' not in operation or 'path' not in operation:
            raise PatchError('copy requires from and path')
        shadow.copy_from(operation['from'], operation['path'])
    elif kind == 'move':
        if 'from' not in operation or 'path' not in operation:
            raise PatchError('move requires from and path')
        shadow.move_from(operation['from'], operation['path'])
    elif kind == 'test':
        if 'path' not in operation or 'value' not in operation:
            raise PatchError('test requires path and value')
        shadow.test(operation['path'], operation['value'])
    else:
        raise PatchError(f'unknown patch op {kind!r}')


def _digest(operations) -> str:
    text = json.dumps(operations, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'))
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def static_effects(operations: list[dict]) -> list[tuple[str, str]]:
    """Symbolic (verb, pointer) effects of a patch, without reading a value.

    This is the value-free proof route: for a patch that only names fields
    whose rules are already held, the list is a complete permission proof and
    no unrelated sensitive value is fetched.  The production authorization
    decision still runs the shadow monitor, because array indices only mean
    something after mutation and ``test`` must branch on the real value.
    Subtree effects are not expanded here; ``remove``/``move`` report the
    source as ``delete`` on the exact path only.
    """
    effects = []
    for operation in operations:
        if not isinstance(operation, dict):
            raise PatchError('patch operation must be an object')
        kind = operation.get('op')
        if kind in ('add', 'replace', 'copy', 'move', 'test'):
            if 'path' not in operation:
                raise PatchError(f'{kind} requires path')
            _tokens(operation['path'])
        if kind in ('copy', 'move'):
            if 'from' not in operation:
                raise PatchError(f'{kind} requires from')
            _tokens(operation['from'])
            effects.append(('get', operation['from']))
        if kind in ('copy', 'move', 'add', 'replace'):
            effects.append(('update', operation['path']))
        elif kind == 'remove':
            effects.append(('delete', operation['path']))
        elif kind == 'test':
            effects.append(('get', operation['path']))
        elif kind not in ('copy', 'move'):
            raise PatchError(f'unknown patch op {kind!r}')
        if kind in ('move', 'remove'):
            effects.append(('delete', operation.get('from', operation['path'])))
    return effects


def prove_effects(operations: list[dict], rules: set[str]) -> dict:
    """Check the symbolic effects against the effective field rules."""
    effects = static_effects(operations)
    uncovered = [(verb, pointer) for verb, pointer in effects
                 if not _field_allowed(rules, verb, pointer)]
    return {'proof_complete': not uncovered, 'effects': effects,
            'uncovered': uncovered}


@dataclass(frozen=True)
class PatchResult:
    allowed: bool
    reason: str
    object_id: str
    base_version: int
    object_version: int
    aggregate_version: int
    effects: tuple[tuple[str, str], ...]
    committed: bool = False
    receipt_id: str | None = None
    preview_stale: bool = False


@dataclass(frozen=True)
class _PreviewState:
    object_id: str
    patch_digest: str
    base_version: int
    generation: tuple


class _Rejected(Exception):
    def __init__(self, result: PatchResult):
        super().__init__(result.reason)
        self.result = result


@contextmanager
def _atomic(db):
    """One write transaction: a rejected commit rolls back object and receipt.

    ``BEGIN IMMEDIATE`` reserves the writer slot so the input read at the start
    of commit cannot be changed by another writer before the receipt and new
    object version are written.
    """
    with _writing(db):
        yield


class PatchSession:
    """Preview and commit field-restricted patches for one subject.

    ``resource``/``verb`` select the resource-level rule (for example
    ``patch:images``); individual field accesses are checked separately with
    ``get``/``update``/``delete`` rules over JSON Pointers.
    """

    def __init__(self, book: RoleBook, subject: str, namespace: str,
                 aggregate_id: str, *, resource: str, verb: str = 'patch',
                 at_time: int = 1):
        self.book = book
        self.subject = subject
        self.namespace = namespace
        self.aggregate_id = aggregate_id
        self.resource = resource
        self.verb = verb
        self.at_time = at_time
        self._preview: _PreviewState | None = None

    # -- authorization ---------------------------------------------------
    def _resource_decision(self):
        return self.book.authorize_object(
            self.subject, self.namespace, self.aggregate_id, self.at_time,
            self.resource, self.verb, [])

    def _field_authorizer(self):
        def authorize(field_verb: str, pointer: str) -> bool:
            decision = self.book.authorize_object(
                self.subject, self.namespace, self.aggregate_id, self.at_time,
                self.resource, self.verb, [(field_verb, pointer)],
                resource_required=False)
            return decision.allowed
        return authorize

    def _execute(self, body, operations: list[dict]):
        """Run the full patch on a shadow; raises PatchDenied on violation."""
        monitor = AuthMonitor(self._field_authorizer())
        shadow = _Shadow(body, monitor)
        for operation in operations:
            _apply(shadow, operation)
        return monitor, shadow.body

    def _denied(self, object_id: str, base_version: int, generation: tuple,
                reason: str, effects, committed=False, receipt_id=None,
                preview_stale=False) -> PatchResult:
        return PatchResult(False, reason, object_id, base_version, base_version,
                           generation[0] or 0, tuple(effects), committed,
                           receipt_id, preview_stale)

    # -- preview ---------------------------------------------------------
    def preview(self, object_id: str, operations: list[dict]) -> PatchResult:
        current = self.book.get_object(object_id)
        if current is None:
            raise PatchError('unknown synthetic object')
        if current['namespace'] != self.namespace:
            raise PatchError('object lives in another namespace')
        generation = self.book.generation(self.subject, self.namespace,
                                          self.aggregate_id)
        resource = self._resource_decision()
        if not resource.allowed:
            result = self._denied(object_id, current['version'], generation,
                                  resource.reason, [])
            self._preview = _PreviewState(object_id, _digest(operations),
                                          current['version'], generation)
            return result
        try:
            monitor, _ = self._execute(current['body'], operations)
        except PatchDenied as denied:
            result = self._denied(object_id, current['version'], generation,
                                  denied.reason, denied.effects)
        except PatchError as error:
            result = self._denied(object_id, current['version'], generation,
                                  f'invalid patch: {error}', [])
        else:
            result = PatchResult(
                True, 'patch satisfies field predicates', object_id,
                current['version'], current['version'], generation[0] or 0,
                tuple(monitor.effects))
        self._preview = _PreviewState(object_id, _digest(operations),
                                      current['version'], generation)
        return result

    # -- commit ----------------------------------------------------------
    def commit(self, object_id: str, operations: list[dict],
               receipt_id: str) -> PatchResult:
        digest = _digest(operations)
        if self._preview is not None:
            if self._preview.object_id != object_id or self._preview.patch_digest != digest:
                raise PatchError('commit does not match the previewed patch')
        try:
            with _atomic(self.book.db):
                current = self.book.get_object(object_id)
                if current is None:
                    raise PatchError('unknown synthetic object')
                if current['namespace'] != self.namespace:
                    raise PatchError('object lives in another namespace')
                generation = self.book.generation(
                    self.subject, self.namespace, self.aggregate_id)
                stale = (self._preview is not None
                         and (self._preview.base_version != current['version']
                              or self._preview.generation != generation))
                replayed = self.book.db.execute(
                    'SELECT * FROM access_receipts WHERE receipt_id=?',
                    (receipt_id,)).fetchone()
                if replayed is not None:
                    # A repeated receipt is not a new write: validate it against
                    # the *current* aggregate generation and input, then leave
                    # the object untouched.  If the rule was withdrawn or the
                    # content differs, record_use raises and nothing changes.
                    decision = self.book.record_use(
                        receipt_id, self.subject, self.namespace, self.resource,
                        self.verb, self.aggregate_id, self.at_time,
                        checks=[], input_digest=digest)
                    if not decision.allowed:
                        raise _Rejected(self._denied(
                            object_id, current['version'], generation,
                            decision.reason, [], preview_stale=stale))
                    self._preview = None
                    return PatchResult(
                        True, 'receipt replay', object_id, current['version'],
                        current['version'], decision.aggregate_version, (),
                        False, receipt_id, stale)
                resource = self._resource_decision()
                if not resource.allowed:
                    raise _Rejected(self._denied(
                        object_id, current['version'], generation,
                        resource.reason, [], preview_stale=stale))
                try:
                    monitor, body = self._execute(current['body'], operations)
                except PatchDenied as denied:
                    raise _Rejected(self._denied(
                        object_id, current['version'], generation,
                        denied.reason, denied.effects,
                        preview_stale=stale)) from None
                except PatchError as error:
                    raise _Rejected(self._denied(
                        object_id, current['version'], generation,
                        f'patch no longer valid: {error}', [],
                        preview_stale=stale)) from None
                decision = self.book.record_use(
                    receipt_id, self.subject, self.namespace, self.resource,
                    self.verb, self.aggregate_id, self.at_time,
                    checks=monitor.effects, input_digest=digest)
                if not decision.allowed:
                    raise _Rejected(self._denied(
                        object_id, current['version'], generation,
                        decision.reason, monitor.effects,
                        preview_stale=stale))
                stored = self.book.put_object(object_id, self.namespace, body)
                result = PatchResult(
                    True, 'patch applied', object_id, current['version'],
                    stored['version'], decision.aggregate_version,
                    tuple(monitor.effects), True, receipt_id, stale)
        except _Rejected as rejected:
            return rejected.result
        self._preview = None
        return result
