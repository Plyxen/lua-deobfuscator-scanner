"""Work out small functions and loops that only do sums on text, such as the decoder that a script brings along.

This is a calculator, not a Lua that runs scripts: it knows numbers, texts, tables and the functions of ``pure.py``.
There is nothing in it that could reach a file, a program, the web or a game. At the first thing that it does not
know it stops, and the result does not count.
"""
import math

from .pure import (FUNCTIONS, MAX_ITEMS, SIGNS, Name, Stop, Table, as_text, calculate, find, find_all, length, number_of,
                   text_of, whole)

MAX_ONE = 1_500_000      # steps of one calculation
MAX_ALL = 4_000_000      # steps in one script
MAX_LENGTH = 2_000_000   # of a text in here
MAX_COPIED = 3_000_000_000
MAX_CALLS = 60           # functions that call each other
MAX_SIZE = 6_000         # parts of code of one function
MAX_CODE = 500_000       # parts of code of all functions, each as often as it is tried

_COMPARE = {"==", "~=", "<", ">", "<=", ">="}
_END = object()          # leaves a loop
_FAILED = (Stop, TypeError, ValueError, OverflowError, KeyError, IndexError, AttributeError, ZeroDivisionError, RecursionError)


class _Return:
    def __init__(self, values):
        self.values = values


class Budget:
    """How much was worked out so far. A script cannot keep the tool busy for ever."""

    def __init__(self):
        self.all = self.copied = self.depth = self.code = self.limit = 0
        self.too_long = self.texts = False  # texts: the calculation that is going on works on text
        self.names, self.tables = [], {}  # changed by the calculation that is going on

    def step(self, count=1):
        self.all += count
        if self.all > self.limit:
            self.too_long = self.too_long or self.texts
            raise Stop

    def text(self, value):
        self.copied += len(value)
        self.texts = True
        if len(value) > MAX_LENGTH or self.copied > MAX_COPIED:
            self.too_long = True
            raise Stop
        return value


    def start(self):
        self.limit = min(MAX_ALL, self.all + MAX_ONE)
        self.names, self.tables, self.texts = [], {}, False

    def undo(self):
        """What a calculation changed is not known when it stopped half way."""
        for scope, name in self.names:
            scope[name] = None
        for table in self.tables.values():
            table.forget()


class Function:
    """A function of the script. ``outer`` finds and changes what stands outside of it."""

    def __init__(self, source, place, outer, budget):
        self.source, self.place, self.outer, self.budget = source, place, outer, budget
        self.body, self.bad = None, 0

    def __call__(self, *values):
        if self.bad > 3:
            raise Stop
        top = not self.budget.depth
        if top:
            self.budget.start()
        self.budget.depth += 1
        try:
            if self.budget.depth > MAX_CALLS:
                raise Stop
            if self.body is None:
                self.body = _Compiler(self.source, self.outer, self.budget).function(self.place)[0]
            return self.body({}, values)
        except _FAILED:
            self.bad += 1
            if top:
                self.budget.undo()
            raise Stop from None
        finally:
            self.budget.depth -= 1


def loop(source, place, outer, budget):
    """Work out one ``for``, ``while`` or ``repeat``. Returns the place after it; what it changed is in ``outer``."""
    budget.start()
    budget.depth += 1
    try:
        run, after = _Compiler(source, outer, budget).statement(place)
        if run({}) is not None:
            raise Stop
        return after
    except _FAILED:
        budget.undo()
        raise Stop from None
    finally:
        budget.depth -= 1


# --- what the functions of Lua give that have more than one result, or that work on tables ---

def _first(values):
    return values[0] if values else None


def _key(key):
    if isinstance(key, bool) or key is None or key != key or not isinstance(key, (bytes, int, float)):
        raise Stop
    return key


def _get(table, key):
    if isinstance(table, Table):
        value = table.get(_key(key))
        if value is None and (not table.sure or key in table):
            raise Stop
        return value
    if isinstance(table, Name) and isinstance(key, bytes) and not table.result:
        return Name(f"{table.path}.{key.decode('latin-1')}" if table.path else key.decode("latin-1"))
    raise Stop


def _equal(a, b):
    if isinstance(a, bool) or isinstance(b, bool) or a is None or b is None or isinstance(a, dict):
        return a is b
    if isinstance(a, Name) or isinstance(b, Name):
        raise Stop
    return a == b


def _insert(table, *values):
    if not isinstance(table, Table) or not values:
        raise Stop
    size = length(table)
    if len(table) > MAX_ITEMS * 10:
        raise Stop
    if len(values) == 1:
        table[size + 1] = values[0]
    else:
        place = whole(values[0])
        for i in range(size, place - 1, -1):
            table[i + 1] = table[i]
        table[place] = values[1]
    return ()


def _remove(table, place=None):
    size = length(table)
    if not size:
        return (None,)
    place = size if place is None else whole(place)
    value = table.get(place)
    for i in range(place, size):
        table[i] = table[i + 1]
    table.pop(size, None)
    return (value,)


def _bytes(text, first=1, last=None):
    text, first = as_text(text), whole(first)
    last = first if last is None else whole(last)
    size = len(text)
    first = max(1, first + size + 1 if first < 0 else first)
    last = min(size, last + size + 1 if last < 0 else last)
    return tuple(text[first - 1:max(last, first - 1)])


def _unpack(table, first=1, last=None):
    last = length(table) if last is None else whole(last)
    if last - whole(first) > MAX_ITEMS:
        raise Stop
    return tuple(table.get(i) for i in range(whole(first), last + 1))


def _type(value=None):
    if isinstance(value, Name):
        raise Stop
    return (b"nil" if value is None else b"boolean" if isinstance(value, bool) else b"number" if isinstance(value, (int, float))
            else b"string" if isinstance(value, bytes) else b"table" if isinstance(value, dict) else b"function",)


def _select(which, *values):
    if which == b"#":
        return (len(values),)
    which = whole(which)
    return values[which - 1:] if which > 0 else values[which:]


def _text(value=None):
    return (b"nil" if value is None else (b"false", b"true")[value] if isinstance(value, bool) else as_text(value),)


def _number(value=None, base=10):
    if value is None or isinstance(value, (bool, dict)):
        return (None,)
    if not isinstance(value, bytes):
        return (value,)
    try:
        return (int(value, whole(base)) if base != 10 else number_of(value.strip()),)
    except ValueError:
        return (None,)


def _next(table, key=None):
    keys = list(table)
    place = 0 if key is None else keys.index(key) + 1
    return (keys[place], table[keys[place]]) if place < len(keys) else (None,)


def _numbers(function):
    def run(*values):
        if not values or not all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in values):
            raise Stop
        return (function(*values),)
    return run


def _shift(way):
    def run(value, count):
        value, count = whole(value) & 0xffffffff, whole(count)
        count = count if way == "left" else -count
        return ((value << count if count >= 0 else value >> -count) & 0xffffffff,) if abs(count) < 32 else (0,)
    return run


def _turn(value, count):
    value, count = whole(value) & 0xffffffff, whole(count) % 32
    return ((value << count | value >> 32 - count) & 0xffffffff,)


def _bits(sign):
    def run(*values):
        result = whole(values[0])
        for value in values[1:]:
            value = whole(value)
            result = result ^ value if sign == "^" else result & value if sign == "&" else result | value
        return (result & 0xffffffff,)
    return run


def _require(value=None, *more):
    if value is None or value is False:
        raise Stop
    return (value, *more)


_LIBRARY = {
    "table.insert": _insert, "table.remove": _remove, "table.unpack": _unpack, "unpack": _unpack, "string.byte": _bytes,
    "type": _type, "select": _select, "tostring": _text, "tonumber": _number, "next": _next, "assert": _require,
    "string.find": lambda *a: find(*a)[0], "string.match": lambda *a: find(*a)[1],
    "table.pack": lambda *a: (Table({**{i: v for i, v in enumerate(a, 1) if v is not None}, b"n": len(a)}),),
    "rawget": lambda t, k: (_get(t, k),), "rawlen": lambda t: (length(t),),
    "math.floor": _numbers(math.floor), "math.ceil": _numbers(math.ceil), "math.abs": _numbers(abs), "math.max": _numbers(max),
    "math.min": _numbers(min), "math.fmod": _numbers(math.fmod), "math.sqrt": _numbers(math.sqrt), "math.ldexp": _numbers(math.ldexp),
    "math.pow": _numbers(lambda a, b: calculate("^", a, b)), "math.modf": lambda v: (int(v), v - int(v)),
}
for _bit in ("bit", "bit32"):
    _some = {"bxor": _bits("^"), "band": _bits("&"), "bor": _bits("|"), "bnot": lambda v: (~whole(v) & 0xffffffff,),
             "lshift": _shift("left"), "rshift": _shift("right"), "rol": _turn, "lrotate": _turn,
             "ror": lambda v, n: _turn(v, -whole(n)), "rrotate": lambda v, n: _turn(v, -whole(n))}
    if _bit == "bit":  # the one of LuaJIT gives numbers below zero for the upper half
        _some = {name: (lambda f: lambda *a: ((f(*a)[0] ^ 0x80000000) - 0x80000000,))(function) for name, function in _some.items()}
    _LIBRARY.update({f"{_bit}.{name}": function for name, function in _some.items()})
_LIBRARY.update({name: (lambda f: lambda *a: (f(*a),))(function) for name, function in FUNCTIONS.items() if name not in _LIBRARY})
_VALUES = {"math.huge": math.inf, "math.pi": math.pi}


def _call(function, values, budget):
    budget.step()
    if isinstance(function, Function):
        return function(*values)
    if isinstance(function, Name) and not function.result and function.path in _LIBRARY:
        if any(isinstance(v, Name) for v in values):
            raise Stop
        budget.texts = budget.texts or any(isinstance(v, bytes) for v in values)
        if function.path.startswith("table.") and values and isinstance(values[0], Table):
            budget.tables[id(values[0])] = values[0]
            if len(values) > 1:  # it may have to move all that comes after
                budget.step(len(values[0]) // 4 if len(values) > 2 or function.path == "table.remove" else 1)
        found = _LIBRARY[function.path](*values)
        for value in found:
            if isinstance(value, bytes):
                budget.text(value)
        return found
    if callable(function):
        return function(*values)
    raise Stop


class _Compiler:
    """Turns the code of a function into Python functions that take ``env``, the values of its own names by number."""

    def __init__(self, source, outer, budget):
        self.kinds, self.values, self.ends = source
        self.outer, self.budget = outer, budget
        self.scopes, self.count, self.size = [{}], 0, 0

    # --- names ---

    def own(self, name):
        self.count += 1
        self.scopes[-1][name] = self.count
        return self.count

    def slot(self, name):
        return next((scope[name] for scope in reversed(self.scopes) if name in scope), None)

    def sign(self, i, *signs):
        return self.values[i] in signs and self.kinds[i] in "ok" and self.kinds[i] != ""

    def need(self, i, sign):
        if not self.sign(i, sign):
            raise Stop
        return i + 1

    def grow(self):
        self.size += 1
        self.budget.code += 1
        if self.size > MAX_SIZE or self.budget.code > MAX_CODE:
            self.budget.too_long = self.budget.too_long or self.budget.code > MAX_CODE
            raise Stop

    # --- functions and blocks ---

    def function(self, i):
        """``i`` is the place of the bracket with the names. Returns (python function, place after ``end``)."""
        i = self.need(i, "(")
        self.scopes.append({})
        names, rest = [], False
        while not self.sign(i, ")"):
            if self.sign(i, "..."):
                rest, i = True, i + 1
            elif self.kinds[i] == "w":
                names.append(self.own(self.values[i]))
                i += 1
            else:
                raise Stop
            if self.sign(i, ","):
                i += 1
        others = self.own("...") if rest else None
        body, i = self.block(i + 1)
        self.scopes.pop()
        i = self.need(i, "end")

        def run(env, values):
            env = dict(env)
            for number, name in enumerate(names):
                env[name] = values[number] if number < len(values) else None
            if others:
                env[others] = tuple(values[len(names):])
            result = body(env)
            return result.values if isinstance(result, _Return) else ()
        return run, i

    def block(self, i):
        self.scopes.append({})
        steps = []
        while not (self.kinds[i] == "k" and self.values[i] in ("end", "else", "elseif", "until")):
            if self.kinds[i] == "":
                raise Stop
            if self.sign(i, ";"):
                i += 1
                continue
            last = self.sign(i, "return", "break")
            step, i = self.statement(i)
            steps.append(step)
            if last:
                break
        self.closed = self.scopes.pop()
        step_one = self.budget.step

        def run(env):
            for step in steps:
                step_one()
                result = step(env)
                if result is not None:
                    return result
            return None
        return run, i

    def names(self, i):
        names = []
        while self.kinds[i] == "w":
            names.append(self.values[i])
            i += 4 if self.sign(i + 1, "<") else 1
            if not self.sign(i, ","):
                return names, i
            i += 1
        raise Stop

    def statement(self, i):
        self.grow()
        word = self.values[i] if self.kinds[i] == "k" else ""
        if word == "return":
            if self.sign(i + 1, ";", "end", "else", "elseif", "until"):
                return lambda env: _Return(()), i + 1 + self.sign(i + 1, ";")
            values, i = self.list(i + 1)
            return lambda env: _Return(values(env)), i + self.sign(i, ";")
        if word == "break":
            return lambda env: _END, i + 1
        if word == "do":
            run, i = self.block(i + 1)
            return run, self.need(i, "end")
        if word == "local":
            return self.local(i + 1)
        if word == "if":
            return self.choice(i)
        if word == "while":
            test, i = self.expression(i + 1)
            body, i = self.block(self.need(i, "do"))

            def run(env):
                while _true(test(env)):
                    self.budget.step()
                    result = body(env)
                    if result is _END:
                        return None
                    if result is not None:
                        return result
                return None
            return run, self.need(i, "end")
        if word == "repeat":
            body, i = self.block(i + 1)
            self.scopes.append(self.closed)
            test, i = self.expression(self.need(i, "until"))
            self.scopes.pop()

            def run(env):
                while True:
                    self.budget.step()
                    result = body(env)
                    if result is not None:
                        return None if result is _END else result
                    if _true(test(env)):
                        return None
            return run, i
        if word == "for":
            return self.repeat(i + 1)
        if self.kinds[i] == "w" or self.sign(i, "("):
            return self.change(i)
        raise Stop

    def local(self, i):
        if self.sign(i, "function"):
            slot = self.own(self.values[i + 1])
            make, i = self.inner(i + 2)
            return lambda env: env.__setitem__(slot, make(env)), i
        names, i = self.names(i)
        values = None
        if self.sign(i, "="):
            values, i = self.list(i + 1)
        slots = [self.own(name) for name in names]
        if len(slots) == 1 and values and values.one:
            slot, one = slots[0], values.one
            return lambda env: env.__setitem__(slot, one(env)), i

        def run(env):
            found = values(env) if values else ()
            for number, slot in enumerate(slots):
                env[slot] = found[number] if number < len(found) else None
        return run, i

    def choice(self, i):
        ways, other = [], None
        while True:
            test, i = self.expression(i + 1)
            body, i = self.block(self.need(i, "then"))
            ways.append((test, body))
            if self.sign(i, "elseif"):
                continue
            if self.sign(i, "else"):
                other, i = self.block(i + 1)
            break

        def run(env):
            for test, body in ways:
                if _true(test(env)):
                    return body(env)
            return other(env) if other else None
        return run, self.need(i, "end")

    def repeat(self, i):
        names, i = self.names(i)
        if self.sign(i, "="):
            values, i = self.list(i + 1)
            self.scopes.append({})
            slot = self.own(names[0])
            body, i = self.block(self.need(i, "do"))
            self.scopes.pop()

            def run(env):
                found = values(env)
                at, last, step = (*found, 1)[:3]
                if not all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in (at, last, step)) or not step:
                    raise Stop
                while at <= last if step > 0 else at >= last:
                    self.budget.step()
                    env[slot] = at
                    result = body(env)
                    if result is not None:
                        return None if result is _END else result
                    at += step
                return None
            return run, self.need(i, "end")
        values, i = self.list(self.need(i, "in"))
        self.scopes.append({})
        slots = [self.own(name) for name in names]
        body, i = self.block(self.need(i, "do"))
        self.scopes.pop()

        def run(env):
            found = values(env)
            for items in found[0] if found and isinstance(found[0], _Items) else self.asked(*(*found, None, None)[:3]):
                self.budget.step()
                for number, slot in enumerate(slots):
                    env[slot] = items[number] if number < len(items) else None
                result = body(env)
                if result is not None:
                    return None if result is _END else result
            return None
        return run, self.need(i, "end")

    def asked(self, function, state, value):
        while True:
            items = _call(function, (state, value), self.budget)
            if not items or items[0] is None:
                return
            yield items
            value = items[0]

    def change(self, i):
        """A call on its own, or ``a, b[c] = ...``."""
        targets = []
        while True:
            value, i, place = self.simple(i)
            if place is None:
                if targets or value.many is None:
                    raise Stop
                return lambda env: (value.many(env), None)[1], i
            targets.append(place)
            if not self.sign(i, ","):
                break
            i += 1
        values, i = self.list(self.need(i, "="))
        if len(targets) == 1 and values.one:
            target, one = targets[0], values.one
            return lambda env: target(env, one(env)), i

        def run(env):
            found = values(env)
            for number, target in enumerate(targets):
                target(env, found[number] if number < len(found) else None)
        return run, i

    # --- values ---

    def list(self, i):
        parts = []
        while True:
            value, i = self.expression(i)
            parts.append(value)
            if not self.sign(i, ","):
                break
            i += 1
        many = getattr(parts[-1], "many", None)
        first = parts[:-1] if many else parts

        def run(env):
            found = tuple([part(env) for part in first])
            return found + tuple(many(env)) if many else found
        run.one = parts[0] if len(parts) == 1 else None
        return run, i

    def expression(self, i, least=0):
        self.grow()
        if self.sign(i, "not", "-", "#", "~"):
            sign = self.values[i]
            value, i = self.expression(i + 1, 11)
            left = {"not": lambda env: not _true(value(env)), "-": lambda env: calculate("-", 0, value(env)),
                    "#": lambda env: length(value(env)), "~": lambda env: ~whole(value(env))}[sign]
        else:
            left, i, _ = self.simple(i)
        while self.kinds[i] in ("o", "k") and self.kinds[i]:
            sign = self.values[i]
            strength = 1 if sign == "or" else 2 if sign == "and" else 3 if sign in _COMPARE else SIGNS.get(sign, -9) + 3
            if strength < 1 or strength < least:
                break
            right, i = self.expression(i + 1, strength + (sign not in ("^", "..")))
            left = self.pair(sign, left, right)
        return left, i

    def pair(self, sign, a, b):
        if sign == "or":
            def run(env):
                value = a(env)
                return value if _true(value) else b(env)
        elif sign == "and":
            def run(env):
                value = a(env)
                return b(env) if _true(value) else value
        elif sign == "==":
            return lambda env: _equal(a(env), b(env))
        elif sign == "~=":
            return lambda env: not _equal(a(env), b(env))
        elif sign in _COMPARE:
            def run(env):
                left, right = a(env), b(env)
                if isinstance(left, bool) or isinstance(right, bool) or isinstance(left, bytes) != isinstance(right, bytes):
                    raise Stop
                return left < right if sign == "<" else left > right if sign == ">" else left <= right if sign == "<=" else left >= right
        elif sign == "..":
            def run(env):
                return self.budget.text(as_text(a(env)) + as_text(b(env)))
        else:
            def run(env):
                left, right = a(env), b(env)
                if type(left) is int and type(right) is int:
                    if sign == "%" and right:
                        return left % right
                    if sign in "+-*":
                        value = left + right if sign == "+" else left - right if sign == "-" else left * right
                        # numbers in games are exact up to here
                        return value if -(1 << 53) < value < 1 << 53 else float(value)
                return calculate(sign, left, right)
        return run

    def inner(self, i):
        """A function inside this one. It may read the names around it but not change them."""
        self.fixed = getattr(self, "fixed", 0)
        before, self.fixed = self.fixed, self.count + 1
        body, i = self.function(i)
        self.fixed = before
        budget = self.budget

        def make(env):
            def run(*values):
                budget.step()
                budget.depth += 1
                try:
                    if budget.depth > MAX_CALLS:
                        raise Stop
                    return body(env, values)
                finally:
                    budget.depth -= 1
            return run
        return make, i

    def table(self, i):
        end, parts, place = self.ends.get(i), [], 1
        if end is None:
            raise Stop
        i += 1
        while i < end:
            if self.kinds[i] == "w" and self.sign(i + 1, "="):
                name = self.values[i].encode()
                value, i = self.expression(i + 2)
                parts.append((lambda env, name=name: name, value, None))
            elif self.sign(i, "["):
                key, i = self.expression(i + 1)
                value, i = self.expression(self.need(self.need(i, "]"), "="))
                parts.append((key, value, None))
            else:
                value, i = self.expression(i)
                parts.append((None, value, getattr(value, "many", None) if i == end or i + 1 == end else None))
            if i < end:
                if not self.sign(i, ",", ";"):
                    raise Stop
                i += 1

        def run(env):
            table, place = Table(), 1
            self.budget.step(len(parts))
            for key, value, many in parts:
                if many:
                    for item in many(env):
                        if item is not None:
                            table[place] = item
                        place += 1
                    continue
                item = value(env)
                if key is None:
                    key, place = place, place + 1
                else:
                    key = _key(key(env))
                if item is not None:
                    table[key] = item
            return table
        return run, end + 1

    def name(self, i):
        name = self.values[i]
        slot = self.slot(name)
        if slot is not None:
            if slot < getattr(self, "fixed", 0):
                def put(env, value):
                    raise Stop
            else:
                def put(env, value):
                    env[slot] = value
            return lambda env: env[slot], put
        read, write = self.outer
        value = read(name)
        if isinstance(value, Name) and (value.result or value.path.split(".")[0] not in _ROOTS) and not self.sign(i + 1, "=", ","):
            raise Stop
        return lambda env: read(name), lambda env, value: write(name, value)

    def simple(self, i):
        """(value, place after it, how to give it another value)"""
        kind, sign, put = self.kinds[i], self.values[i], None
        if kind == "s":
            text = text_of(sign)
            return lambda env: text, i + 1, None
        if kind == "n":
            try:
                number = number_of(sign)
            except (ValueError, OverflowError):
                raise Stop from None
            return lambda env: number, i + 1, None
        if kind == "k" and sign in ("nil", "true", "false"):
            fixed = {"nil": None, "true": True, "false": False}[sign]
            return lambda env: fixed, i + 1, None
        if kind == "k" and sign == "function":
            make, i = self.inner(i + 1)
            return make, i, None
        if kind == "o" and sign == "...":
            slot = self.slot("...")
            if slot is None:
                raise Stop

            def value(env):
                return _first(env[slot])
            value.many = lambda env: env[slot]
            return value, i + 1, None
        if kind == "o" and sign == "{":
            return (*self.table(i), None)
        if kind == "w":
            value, put = self.name(i)
            i += 1
        elif kind == "o" and sign == "(":
            inside, i = self.expression(i + 1)
            i = self.need(i, ")")

            def value(env):  # brackets leave only the first value
                return inside(env)
        else:
            raise Stop
        while True:
            kind, sign = self.kinds[i], self.values[i]
            if kind == "o" and sign == "." and self.kinds[i + 1] == "w":
                value, put, i = *self.item(value, lambda env, name=self.values[i + 1].encode(): name), i + 2
            elif kind == "o" and sign == "[":
                key, i = self.expression(i + 1)
                value, put, i = *self.item(value, key), self.need(i, "]")
            elif kind == "s" or kind == "o" and sign in ("(", "{"):
                value, put, i = self.called(value, None, i)
            elif kind == "o" and sign == ":" and self.kinds[i + 1] == "w":
                value, put, i = self.called(value, self.values[i + 1], i + 2)
            else:
                return value, i, put

    def item(self, table, key):
        def get(env):
            found = _get(table(env), key(env))
            return _VALUES.get(found.path, found) if isinstance(found, Name) else found

        def put(env, value):
            to, place = table(env), _key(key(env))
            if not isinstance(to, dict) or len(to) > MAX_ITEMS * 10:
                raise Stop
            self.budget.tables[id(to)] = to
            if value is None:
                to.pop(place, None)
            else:
                to[place] = value
        return get, put

    def called(self, function, method, i):
        if self.kinds[i] == "s" or self.sign(i, "{"):
            given, i, _ = self.simple_one(i)
        elif self.sign(i, "(") and self.sign(i + 1, ")"):
            given, i = (lambda env: ()), i + 2
        else:
            given, i = self.list(self.need(i, "("))
            i = self.need(i, ")")
        budget = self.budget

        def many(env):
            target = function(env)
            values = given(env)
            if method:
                if isinstance(target, bytes):
                    if method == "gmatch":
                        return (_Items("string.gmatch", (target, *values)),)
                    return _call(Name("string." + method), (target, *values), budget)
                if isinstance(target, dict):
                    return _call(target.get(method.encode()), (target, *values), budget)
                raise Stop
            if isinstance(target, Name) and target.path in ("ipairs", "pairs", "string.gmatch"):
                return (_Items(target.path, values),)
            return _call(target, values, budget)

        def one(env):
            return _first(many(env))
        one.many = many
        return one, None, i

    def simple_one(self, i):
        if self.kinds[i] == "s":
            text = text_of(self.values[i])
            return lambda env: (text,), i + 1, None
        table, i = self.table(i)
        return lambda env: (table(env),), i, None


class _Items:
    """What ``ipairs``, ``pairs`` and ``gmatch`` go through."""

    def __init__(self, sort, values):
        self.sort, self.values = sort, values

    def __iter__(self):
        if self.sort == "string.gmatch":
            yield from find_all(*self.values)
            return
        table = self.values[0]
        if not isinstance(table, Table) or not table.sure:
            raise Stop
        if self.sort == "pairs":
            yield from list(table.items())
            return
        place = 1
        while place in table:
            yield place, table[place]
            place += 1


def _true(value):
    if isinstance(value, Name):
        raise Stop
    return value is not None and value is not False


#: Everything else that is not from the script itself makes it stop before it starts.
_ROOTS = frozenset((*(name.split(".")[0] for name in _LIBRARY), "ipairs", "pairs", "math", "error", ""))
