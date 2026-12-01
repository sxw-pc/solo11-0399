"""Pattern language and exhaustive containment proofs for role delegation.

The request space is the set of triples ``(namespace, verb, resource)`` where
each component is an arbitrary finite-length string.  A delegation is sound
only when *every* request the child role allows is also allowed by the
delegator's current permission; sampling a few names can never establish that.

Pattern grammar (no regex, no backtracking, no executable expressions)::

    pattern := union
    union   := complement ('|' complement)*
    complement := '~' atom | atom
    atom    := '(' pattern ')' | '*' | '?' | literal
    literal := any character, with '\\' escaping the special set |~()*?

Semantics:

* a literal character matches itself;
* ``?`` matches exactly one arbitrary character;
* ``*`` matches any (including zero) number of arbitrary characters;
* ``a|b`` is union, adjacency is concatenation, ``~p`` is the complement of
  ``p`` over the universe of finite strings.

Policies are boolean combinations (all/any/not) of field atoms, where an atom
constrains one of the three fields with a pattern.

Proof representation: Brzozowski language derivatives over hash-consed,
ACI-normalized nodes.  Derivatives of regular expressions with union and
complement, normalized under associativity/commutativity/idempotence, reach
only finitely many distinct states, so an exhaustive search is a genuine proof
rather than a bounded enumeration.  One shared, countable node budget backs
every piece of proof work; exhausting it raises :class:`StateLimitExceeded`
and the caller must report "undecided" -- it must never claim containment.

The module also exposes :func:`tree_matches` and :func:`tree_formula_allows`,
an independent derivative-free dynamic-programming interpreter over plain
pattern trees, used to re-check concrete requests and counterexamples through
the existing resolution entry points.
"""

import json

# Tree-form node tuples (nested tuples, no interning, no shared state).
EPS = ('eps',)          # language containing only the empty string
EMPTY = ('empty',)      # empty language
ANY = ('any',)          # language of all one-character strings
FIELDS = ('namespace', 'verb', 'resource')
SPECIAL = set('|~()*?')


class PatternSyntaxError(ValueError):
    pass


class StateLimitExceeded(Exception):
    """Raised when the single shared proof-state budget is exhausted."""


# ---------------------------------------------------------------------------
# Parsing (produces plain tree-form nodes)
# ---------------------------------------------------------------------------

class _Parser:
    def __init__(self, text):
        self.text = text
        self.i = 0

    def peek(self):
        return self.text[self.i] if self.i < len(self.text) else None

    def parse(self):
        node = self.parse_union()
        if self.i != len(self.text):
            raise PatternSyntaxError(f'unexpected input at {self.i}: {self.text!r}')
        return node

    def parse_union(self):
        parts = [self.parse_concat()]
        while self.peek() == '|':
            self.i += 1
            parts.append(self.parse_concat())
        if len(parts) == 1:
            return parts[0]
        return ('union', tuple(parts))

    def parse_concat(self):
        # ``*`` is a postfix closure over the immediately preceding atom
        # (``a*``, ``(ab)*``); a leading or otherwise bare ``*`` denotes the
        # universe Sigma* of all finite strings.  ``?`` stays a standalone
        # single-character wildcard.
        items = []
        while self.peek() is not None and self.peek() not in ('|', ')'):
            atom = self.parse_complement()
            while self.peek() == '*':
                self.i += 1
                atom = ('star', atom)
            items.append(atom)
        if not items:
            return EPS
        if len(items) == 1:
            return items[0]
        return ('cat', tuple(items))

    def parse_complement(self):
        if self.peek() == '~':
            self.i += 1
            return ('not', self.parse_atom())
        return self.parse_atom()

    def parse_atom(self):
        ch = self.peek()
        if ch is None:
            raise PatternSyntaxError('unexpected end of pattern')
        if ch == '(':
            self.i += 1
            node = self.parse_union()
            if self.peek() != ')':
                raise PatternSyntaxError('missing closing parenthesis')
            self.i += 1
            return node
        if ch == '*':
            # Bare star with nothing before it: the full universe.
            self.i += 1
            return ('star', ANY)
        if ch == '?':
            self.i += 1
            return ANY
        if ch == '\\':
            self.i += 1
            if self.i >= len(self.text):
                raise PatternSyntaxError('dangling escape')
            ch = self.text[self.i]
        elif ch in SPECIAL:
            raise PatternSyntaxError(f'unexpected special character {ch!r}')
        self.i += 1
        return ('char', ch)


def parse_pattern(text):
    """Parse a pattern string into a plain pattern tree."""
    return _Parser(text).parse()


def literal_pattern(text):
    """Build a pattern tree matching exactly ``text``."""
    if text == '':
        return EPS
    return ('cat', tuple(('char', ch) for ch in text))


def parse_policy(rule_text):
    """Parse a persisted rule into a policy tree.

    Legacy rules ``"verb:resource"`` are conjunctions of two field patterns.
    Plain names without wildcard characters behave exactly as literal rules
    (the original semantics), while names containing pattern syntax use it.
    Structured rules are JSON objects of the form ``{"rule": <policy>}`` where
    policy nodes are ``all`` / ``any`` / ``not`` junctions and
    ``namespace`` / ``verb`` / ``resource`` pattern atoms.
    """
    try:
        obj = json.loads(rule_text)
    except (TypeError, ValueError):
        obj = None
    if isinstance(obj, dict) and 'rule' in obj:
        return _policy_to_tree(obj['rule'])
    verb, _, resource = rule_text.partition(':')
    return ('and', (('atom', 'verb', parse_pattern(verb)),
                    ('atom', 'resource', parse_pattern(resource))))


def _policy_to_tree(spec):
    if not isinstance(spec, dict) or len(spec) != 1:
        raise PatternSyntaxError(f'invalid policy node: {spec!r}')
    (key, value), = spec.items()
    if key == 'all':
        return ('and', tuple(_policy_to_tree(item) for item in value))
    if key == 'any':
        return ('or', tuple(_policy_to_tree(item) for item in value))
    if key == 'not':
        return ('not', _policy_to_tree(value))
    if key in FIELDS:
        return ('atom', key, parse_pattern(value))
    raise PatternSyntaxError(f'unknown policy key: {key!r}')


# ---------------------------------------------------------------------------
# Independent interpreter: derivative-free dynamic programming over trees.
# A concrete request never expands the state space, so request evaluation is
# bounded by (pattern size x string length^2) and needs no proof budget.
# ---------------------------------------------------------------------------

def _nullable_tree(node):
    """Nullability evaluated with an explicit postorder stack so a deep
    literal concatenation cannot trigger a recursion-limit error."""
    values = {}
    stack = [(node, False)]
    while stack:
        current, expanded = stack.pop()
        kind = current[0]
        if kind in ('eps', 'star'):
            values[id(current)] = True
            continue
        if kind in ('empty', 'char', 'any'):
            values[id(current)] = False
            continue
        if not expanded:
            stack.append((current, True))
            if kind == 'not':
                stack.append((current[1], False))
            else:
                stack.extend((child, False) for child in current[1])
            continue
        if kind == 'not':
            values[id(current)] = not values[id(current[1])]
        elif kind == 'cat':
            values[id(current)] = all(values[id(c)] for c in current[1])
        elif kind == 'union':
            values[id(current)] = any(values[id(c)] for c in current[1])
        else:  # pragma: no cover
            raise PatternSyntaxError(f'unknown pattern node {kind!r}')
    return values[id(node)]


def _star_fast(inner, text, i, j):
    """Linear-time membership for common star bodies; None for the general
    case so the caller falls back to dynamic programming."""
    kind = inner[0]
    if kind == 'any':
        # Sigma* matches any substring
        return True
    if kind == 'char':
        ch = inner[1]
        return all(text[p] == ch for p in range(i, j))
    literal = _flatten_chars(inner)
    if literal is not None:
        word = ''.join(literal)
        if not word:
            return True
        span = j - i
        if span % len(word) != 0:
            return False
        return all(text[i + p] == word[p % len(word)]
                   for p in range(span))
    return None


def _flatten_chars(node):
    """If node is a pure concatenation of literal characters, return them;
    otherwise return None.  Lets long literals match in linear time."""
    kind = node[0]
    if kind == 'char':
        return [node[1]]
    if kind == 'cat':
        out = []
        for child in node[1]:
            chars = _flatten_chars(child)
            if chars is None:
                return None
            out.extend(chars)
        return out
    return None


def _literal_prefix(node):
    """Return (prefix_string, residual_node_or_None) for a concatenation.

    A leading run of literal characters can be matched exactly by slicing,
    which keeps long-name patterns linear even when followed by wildcards.
    """
    if node[0] == 'char':
        return node[1], None
    if node[0] != 'cat':
        return '', node
    chars = []
    index = 0
    for child in node[1]:
        piece = _flatten_chars(child)
        if piece is None:
            break
        chars.extend(piece)
        index += 1
    residual = None
    if index < len(node[1]):
        rest = node[1][index:]
        residual = rest[0] if len(rest) == 1 else ('cat', tuple(rest))
    return ''.join(chars), residual


def tree_matches(node, text):
    """Return True iff the pattern tree matches the whole finite string.

    A derivative-free dynamic-programming interpreter, independent of the
    proof engine and needing no proof budget.  Leading literal runs use a
    linear-time slice fast path, and general concatenation uses an explicit
    stack, so very long names neither recurse deeply nor time out.
    """
    literal = _flatten_chars(node)
    if literal is not None:
        return ''.join(literal) == text
    prefix, residual = _literal_prefix(node)
    if prefix and (residual is not None):
        if not text.startswith(prefix):
            return False
        if residual is None:
            return text == prefix
        return tree_matches(residual, text[len(prefix):])
    n = len(text)
    memo = {}
    pending = object()

    def match(nid, i, j):
        key = (id(nid), i, j)
        cached = memo.get(key, pending)
        if cached is not pending:
            return cached
        kind = nid[0]
        if i == j:
            result = _nullable_tree(nid)
            memo[key] = result
            return result
        if kind == 'eps':
            result = False
        elif kind == 'empty':
            result = False
        elif kind == 'char':
            result = j == i + 1 and text[i] == nid[1]
        elif kind == 'any':
            result = j == i + 1
        elif kind == 'star':
            inner = nid[1]
            fast = _star_fast(inner, text, i, j)
            if fast is not None:
                result = fast
            else:
                result = any(match(inner, i, k) and match(nid, k, j)
                             for k in range(i + 1, j + 1))
        elif kind == 'cat':
            result = _seq_iter(nid[1], i, j)
        elif kind == 'union':
            result = any(match(child, i, j) for child in nid[1])
        elif kind == 'not':
            result = not match(nid[1], i, j)
        else:  # pragma: no cover - guarded by parser
            raise PatternSyntaxError(f'unknown pattern node {kind!r}')
        memo[key] = result
        return result

    def _seq_iter(children, start, end):
        # Depth-first matching of a concatenation without recursion.  Each
        # frame is (child_index, begin_position, next_cut_to_try); we backtrack
        # over cut positions until all children line up exactly at ``end``.
        stack = [(0, start, start)]
        while stack:
            index, begin, cut = stack[-1]
            if index == len(children):
                if begin == end:
                    return True
                stack.pop()
                continue
            if cut > end:
                stack.pop()
                continue
            if match(children[index], begin, cut):
                # commit this cut and move to the next child
                stack[-1] = (index, begin, cut + 1)
                stack.append((index + 1, cut, cut))
            else:
                stack[-1] = (index, begin, cut + 1)
        return False

    return match(node, 0, n)


def tree_formula_allows(formula, request):
    """Evaluate a policy tree against a concrete ``(namespace, verb, resource)``."""
    namespace, verb, resource = request
    kind = formula[0]
    if kind == 'bool':
        return formula[1]
    if kind == 'atom':
        field, pattern = formula[1], formula[2]
        value = {'namespace': namespace, 'verb': verb, 'resource': resource}[field]
        return tree_matches(pattern, value)
    if kind == 'not':
        return not tree_formula_allows(formula[1], request)
    if kind == 'and':
        return all(tree_formula_allows(child, request) for child in formula[1])
    if kind == 'or':
        return any(tree_formula_allows(child, request) for child in formula[1])
    raise PatternSyntaxError(f'unknown formula node {kind!r}')


# ---------------------------------------------------------------------------
# Proof context: hash-consed derivative engine with one countable budget.
# Nodes reference children by integer id; smart constructors normalize under
# flattening, sorting, idempotence and double-complement elimination, which is
# the normalization that keeps Brzozowski derivative states finite.
# ---------------------------------------------------------------------------

OTHER = object()
_OTHER_CANDIDATES = ('_', 'a', 'b', '0', '1', 'x', '~', 'λ', '中', '\x00')


class ProofContext:
    def __init__(self, state_limit):
        if state_limit < 1:
            raise ValueError('state_limit must be positive')
        self.state_limit = state_limit
        self.pattern_nodes = []
        self.pattern_ids = {}
        self.formula_nodes = []
        self.formula_ids = {}
        self._nullable_cache = {}
        self._literal_cache = {}
        self.explored_states = 0
        # Seed nodes materialize the input policies and are free: their size
        # is the size of the rules themselves, not of the proof.  Only nodes
        # created while metering is on (derivative exploration) draw on the
        # single countable proof-state budget.
        self._metering = False
        self.seed_states = 0
        self.proof_states = 0
        self.eps = self._intern_pattern(EPS)
        self.empty = self._intern_pattern(EMPTY)
        self.any = self._intern_pattern(ANY)
        self.true = self._intern_formula(('bool', True))
        self.false = self._intern_formula(('bool', False))

    @property
    def states_used(self):
        """Proof-budget consumption: exploration states only."""
        return self.proof_states

    @property
    def total_nodes(self):
        return len(self.pattern_nodes) + len(self.formula_nodes)

    def _bump(self):
        if self._metering:
            if self.proof_states >= self.state_limit:
                raise StateLimitExceeded(
                    f'proof-state budget exhausted at {self.state_limit}')
            self.proof_states += 1
        else:
            self.seed_states += 1

    def _intern_pattern(self, node):
        existing = self.pattern_ids.get(node)
        if existing is not None:
            return existing
        self._bump()
        nid = len(self.pattern_nodes)
        self.pattern_nodes.append(node)
        self.pattern_ids[node] = nid
        return nid

    def _intern_formula(self, node):
        existing = self.formula_ids.get(node)
        if existing is not None:
            return existing
        self._bump()
        fid = len(self.formula_nodes)
        self.formula_nodes.append(node)
        self.formula_ids[node] = fid
        return fid

    # -- pattern smart constructors ----------------------------------------

    def p_char(self, ch):
        return self._intern_pattern(('char', ch))

    def p_star(self, pid):
        node = self.pattern_nodes[pid]
        if node in (EPS, EMPTY):
            return self.eps                      # e* = empty* = eps
        if node[0] == 'star':
            return pid
        return self._intern_pattern(('star', pid))

    def p_not(self, pid):
        node = self.pattern_nodes[pid]
        if node[0] == 'not':
            return node[1]
        if node == EMPTY:
            return self.p_star(self.any)         # complement of empty is Sigma*
        if node == ('star', self.any):
            return self.empty
        return self._intern_pattern(('not', pid))

    def p_concat(self, pids):
        out = []
        for pid in pids:
            node = self.pattern_nodes[pid]
            if node == EMPTY:
                return self.empty
            if node == EPS:
                continue
            if node[0] == 'cat':
                out.extend(node[1])
            else:
                out.append(pid)
        if not out:
            return self.eps
        if len(out) == 1:
            return out[0]
        return self._intern_pattern(('cat', tuple(out)))

    def p_union(self, pids):
        out = set()
        for pid in pids:
            node = self.pattern_nodes[pid]
            if node == EMPTY:
                continue
            if node == ('star', self.any):
                return pid
            if node[0] == 'union':
                out.update(node[1])
            else:
                out.add(pid)
        if not out:
            return self.empty
        # p | ~p = Sigma*
        for pid in out:
            node = self.pattern_nodes[pid]
            if node[0] == 'not' and node[1] in out:
                return self.p_star(self.any)
        if len(out) == 1:
            return next(iter(out))
        return self._intern_pattern(('union', tuple(sorted(out))))

    def intern_pattern_tree(self, tree):
        kind = tree[0]
        if kind == 'eps':
            return self.eps
        if kind == 'empty':
            return self.empty
        if kind == 'any':
            return self.any
        if kind == 'char':
            return self.p_char(tree[1])
        if kind == 'star':
            return self.p_star(self.intern_pattern_tree(tree[1]))
        if kind == 'not':
            return self.p_not(self.intern_pattern_tree(tree[1]))
        if kind == 'cat':
            return self.p_concat([self.intern_pattern_tree(c) for c in tree[1]])
        if kind == 'union':
            return self.p_union([self.intern_pattern_tree(c) for c in tree[1]])
        raise PatternSyntaxError(f'unknown pattern node {kind!r}')

    # -- pattern derivatives and nullability -------------------------------

    def nullable(self, pid):
        cached = self._nullable_cache.get(pid)
        if cached is not None:
            return cached
        node = self.pattern_nodes[pid]
        kind = node[0]
        if kind in ('eps', 'star'):
            result = True
        elif kind in ('empty', 'char', 'any'):
            result = False
        elif kind == 'cat':
            result = all(self.nullable(child) for child in node[1])
        elif kind == 'union':
            result = any(self.nullable(child) for child in node[1])
        elif kind == 'not':
            result = not self.nullable(node[1])
        else:  # pragma: no cover
            raise PatternSyntaxError(f'unknown pattern node {kind!r}')
        self._nullable_cache[pid] = result
        return result

    def derivative(self, pid, ch):
        """Brzozowski derivative d_ch of an interned pattern."""
        node = self.pattern_nodes[pid]
        kind = node[0]
        if kind in ('eps', 'empty'):
            return self.empty
        if kind == 'char':
            return self.eps if node[1] == ch else self.empty
        if kind == 'any':
            return self.eps
        if kind == 'star':
            return self.p_concat([self.derivative(node[1], ch), pid])
        if kind == 'union':
            return self.p_union([self.derivative(child, ch) for child in node[1]])
        if kind == 'not':
            return self.p_not(self.derivative(node[1], ch))
        if kind == 'cat':
            return self._cat_derivative(node[1], ch, 0)
        raise PatternSyntaxError(f'unknown pattern node {kind!r}')  # pragma: no cover

    def _cat_derivative(self, children, ch, index):
        """Exact Brzozowski derivative of a concatenation.

        ``d_ch(r1 r2 ... rn) = d_ch(r1) r2...rn | v(r1) d_ch(r2...rn)``
        where ``v`` is nullability.  Two subtleties are preserved here:

        * a dead alternative (``empty`` head) must be dropped *before* the
          smart union constructor sees it -- p_union treats a lone empty as
          the identity and would otherwise erase the live continuation;
        * the recursive form is required because a nullable union with a
          non-nullable derivative branch contributes no continuation even
          though its nullability is true.
        """
        if index == len(children):
            return self.empty
        child = children[index]
        head = self.derivative(child, ch)
        rest = list(children[index + 1:])
        alternatives = []
        if self.pattern_nodes[head] != EMPTY:
            alternatives.append(self.p_concat([head, *rest]))
        if self.nullable(child):
            continuation = self._cat_derivative(children, ch, index + 1)
            if self.pattern_nodes[continuation] != EMPTY:
                alternatives.append(continuation)
        if not alternatives:
            return self.empty
        if len(alternatives) == 1:
            return alternatives[0]
        return self.p_union(alternatives)

    def literal_chars(self, pid):
        """Distinct literal characters appearing in an interned pattern."""
        cached = self._literal_cache.get(pid)
        if cached is not None:
            return cached
        node = self.pattern_nodes[pid]
        kind = node[0]
        if kind == 'char':
            result = {node[1]}
        elif kind in ('eps', 'empty', 'any'):
            result = set()
        elif kind in ('star', 'not'):
            result = self.literal_chars(node[1])
        elif kind in ('cat', 'union'):
            result = {ch for child in node[1] for ch in self.literal_chars(child)}
        else:  # pragma: no cover
            raise PatternSyntaxError(f'unknown pattern node {kind!r}')
        self._literal_cache[pid] = result
        return result

    # -- formula smart constructors ----------------------------------------

    def f_not(self, fid):
        node = self.formula_nodes[fid]
        kind = node[0]
        if kind == 'bool':
            return self.false if node[1] else self.true
        if kind == 'not':
            return node[1]
        if kind == 'and':
            return self._junction('or', [self.f_not(child) for child in node[1]])
        if kind == 'or':
            return self._junction('and', [self.f_not(child) for child in node[1]])
        return self._intern_formula(('not', fid))

    def _junction(self, kind, fids):
        neutral = self.true if kind == 'and' else self.false
        annihilator = self.false if kind == 'and' else self.true
        members = set()
        for fid in fids:
            node = self.formula_nodes[fid]
            if node == ('bool', True):
                if kind == 'and':
                    continue
                return self.true
            if node == ('bool', False):
                if kind == 'or':
                    continue
                return self.false
            if node[0] == kind:
                members.update(node[1])
            else:
                members.add(fid)
        if not members:
            return neutral
        # x and ~x = false ; x or ~x = true
        for fid in members:
            node = self.formula_nodes[fid]
            if node[0] == 'not' and node[1] in members:
                return annihilator
        # absorption: a & (a | b) = a ; a | (a & b) = a
        absorbed = set()
        opposite = 'or' if kind == 'and' else 'and'
        for fid in members:
            node = self.formula_nodes[fid]
            if node[0] != opposite:
                continue
            if any(other != fid and other in node[1] for other in members):
                absorbed.add(fid)
        members -= absorbed
        if len(members) == 1:
            return next(iter(members))
        return self._intern_formula((kind, tuple(sorted(members))))

    def f_and(self, fids):
        return self._junction('and', list(fids))

    def f_or(self, fids):
        return self._junction('or', list(fids))

    def intern_formula_tree(self, tree):
        kind = tree[0]
        if kind == 'bool':
            return self.true if tree[1] else self.false
        if kind == 'atom':
            pid = self.intern_pattern_tree(tree[2])
            pnode = self.pattern_nodes[pid]
            # A field constrained to the universe imposes no constraint; a
            # field constrained to the empty language makes the atom false.
            if pnode == ('star', self.any):
                return self.true
            if pnode == EMPTY:
                return self.false
            return self._intern_formula(('atom', tree[1], pid))
        if kind == 'not':
            return self.f_not(self.intern_formula_tree(tree[1]))
        children = [self.intern_formula_tree(child) for child in tree[1]]
        return self._junction(kind, children)

    # -- formula derivatives and empty-string acceptance -------------------

    def formula_derivative(self, fid, field, ch):
        node = self.formula_nodes[fid]
        kind = node[0]
        if kind == 'bool':
            return fid
        if kind == 'atom':
            if node[1] != field:
                return fid
            return self._intern_formula(
                ('atom', field, self.derivative(node[2], ch)))
        if kind == 'not':
            return self.f_not(self.formula_derivative(node[1], field, ch))
        return self._junction(
            kind, [self.formula_derivative(child, field, ch) for child in node[1]])

    def formula_epsilon(self, fid):
        """Truth of the formula when every field holds the empty string."""
        node = self.formula_nodes[fid]
        kind = node[0]
        if kind == 'bool':
            return node[1]
        if kind == 'atom':
            return self.nullable(node[2])
        if kind == 'not':
            return not self.formula_epsilon(node[1])
        if kind == 'and':
            return all(self.formula_epsilon(child) for child in node[1])
        if kind == 'or':
            return any(self.formula_epsilon(child) for child in node[1])
        raise PatternSyntaxError(f'unknown formula node {kind!r}')  # pragma: no cover

    def field_literals(self, fid, field):
        """Literal characters partition the alphabet for one field."""
        node = self.formula_nodes[fid]
        kind = node[0]
        if kind == 'bool':
            return set()
        if kind == 'atom':
            return self.literal_chars(node[2]) if node[1] == field else set()
        if kind == 'not':
            return self.field_literals(node[1], field)
        result = set()
        for child in node[1]:
            result |= self.field_literals(child, field)
        return result


def _other_character(literals):
    for candidate in _OTHER_CANDIDATES:
        if candidate not in literals:
            return candidate
    code = 0
    while chr(code) in literals:
        code += 1
    return chr(code)


def prove_containment(state_limit, child_formula, parent_formula, namespace=None):
    """Exhaustively prove ``child`` is a subset of ``parent`` over requests.

    Returns a dict::

        {"verdict": "included"}
        {"verdict": "counterexample", "witness": (namespace, verb, resource)}
        {"verdict": "undecided", "reason": ...}

    The search is over derivative states of the formula
    ``child AND NOT parent``; the per-field alphabet is partitioned into the
    literal characters still present in the residual patterns plus one OTHER
    equivalence class, so the finite search covers every finite-length string
    without any name-length bound.  When ``namespace`` is given, the child is
    additionally restricted to requests in that exact namespace.
    """
    ctx = ProofContext(state_limit)
    try:
        child_id = ctx.intern_formula_tree(child_formula)
        if namespace is not None:
            ns_atom = ('atom', 'namespace', literal_pattern(namespace))
            child_id = ctx.f_and([child_id, ctx.intern_formula_tree(ns_atom)])
        difference_id = ctx.f_and(
            [child_id, ctx.f_not(ctx.intern_formula_tree(parent_formula))])
        # Input rules are fully materialized above; from here every new node
        # is generated by the proof search and counts against the budget.
        ctx._metering = True

        parents = {difference_id: None}
        queue = [difference_id]
        head = 0
        while head < len(queue):
            current = queue[head]
            head += 1
            ctx.explored_states += 1
            if ctx.formula_epsilon(current):
                return {'verdict': 'counterexample',
                        'witness': _reconstruct(parents, current),
                        'states_used': ctx.states_used,
                        'seed_states': ctx.seed_states,
                        'explored_states': ctx.explored_states,
                        'state_limit': state_limit,
                        'proof': 'brzozowski-derivative'}
            for field in FIELDS:
                literals = ctx.field_literals(current, field)
                classes = sorted(literals)
                other = _other_character(literals)
                classes.append(other)
                for representative in classes:
                    nxt = ctx.formula_derivative(current, field, representative)
                    if nxt not in parents:
                        parents[nxt] = (current, field, representative)
                        queue.append(nxt)
        return {'verdict': 'included', 'witness': None,
                'states_used': ctx.states_used,
                'seed_states': ctx.seed_states,
                'explored_states': ctx.explored_states,
                'state_limit': state_limit,
                'proof': 'brzozowski-derivative'}
    except StateLimitExceeded as exc:
        return {'verdict': 'undecided', 'witness': None,
                'states_used': ctx.states_used,
                'seed_states': ctx.seed_states,
                'explored_states': ctx.explored_states,
                'state_limit': state_limit,
                'proof': 'brzozowski-derivative',
                'reason': str(exc)}


def _reconstruct(parents, accepting_id):
    steps = []
    current = accepting_id
    while parents[current] is not None:
        previous, field, character = parents[current]
        steps.append((field, character))
        current = previous
    steps.reverse()
    parts = {field: [] for field in FIELDS}
    for field, character in steps:
        parts[field].append(character)
    return tuple(''.join(parts[field]) for field in FIELDS)
