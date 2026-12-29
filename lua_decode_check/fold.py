"""Work out text that a Lua script puts together from fixed pieces, and names it reaches in a roundabout way.

``_G["o" .. "s"]["exe" .. "cute"]`` becomes ``os.execute``, and ``("sptth"):reverse()`` becomes ``https``.
Nothing is run. Only a short list of text and number functions is imitated here, on fixed values, within limits.
Small functions and loops of the script that need nothing else are worked out by ``calc.py``.
A value that depends on anything else is left alone.
"""
import re

from . import calc
from .pure import (FUNCTIONS, MAX_ITEMS, MAX_TEXT, METHODS, SIGNS, Name, Stop, Table, as_text, calculate, length, number_of,
                   text_of, whole)

MAX_WORK = 60_000_000    # bytes put together in one script
MAX_STEPS = 2_000_000
MAX_DEPTH = 40
MAX_SCOPES = 250         # functions, loops and conditions inside each other; Lua allows about 200
MAX_FOUND = 20_000

_TOKEN = re.compile(
    rb"\s+|(?P<s>\"(?:\\z\s*|\\\r\n|\\.|[^\"\\\r\n])*\"|'(?:\\z\s*|\\\r\n|\\.|[^'\\\r\n])*')|(?P<l>\[=*\[)|"
    rb"(?P<n>0[xX][0-9a-fA-F_]+|0[bB][01_]+|(?:\d[\d_]*(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)|(?P<w>[A-Za-z_]\w*)|"
    rb"(?P<o>\.\.\.|\.\.|::|<<|>>|//|[=~<>]=|[^\s\w\"'])", re.S)
_WORDS = frozenset("and break do else elseif end false for function goto if in local nil not or repeat return then true "
                   "until while".split())
_LOADERS = ("load", "loadstring", "RunString", "RunStringEx", "CompileString")
#: Names for the table of all global names. What is looked up in them is a global name itself.
_ALL = ("_G", "_ENV", "getfenv", "getgenv", "getrenv", "shared")


def _tokens(code):
    kinds, values, endless = [], [], set()
    pos, size, alone = 0, len(code), {}  # alone: up to where a kind of quote has no partner
    while pos < size:
        match = _TOKEN.match(code, pos) if alone.get(code[pos], 0) <= pos else None
        if not match:  # a quote without an end
            if alone.get(code[pos], 0) <= pos:
                end = code.find(b"\n", pos)
                alone[code[pos]] = size if end < 0 else end
            pos += 1
            continue
        start, pos, kind = pos, match.end(), match.lastgroup
        if kind is None:
            continue
        if kind == "l":  # a long text; each kind of ending is only searched for once in vain
            mark = b"]" + match[0][1:-1] + b"]"
            end = -1 if mark in endless else code.find(mark, pos)
            if end < 0:
                endless.add(mark)
                kind, value, pos = "o", "[", start + 1
            else:
                kind, value, pos = "s", code[start:end + len(mark)], end + len(mark)
        elif kind in "sn":
            value = match[0]
        else:
            value = match[0].decode("latin-1")
            if kind == "w" and value in _WORDS:
                kind = "k"
        kinds.append(kind)
        values.append(value)
    return kinds, values


def _pairs(kinds, values):
    """Where each bracket ends, and each function, loop and condition."""
    ends, stack, blocks = {}, [], []
    closing = {")": "(", "]": "[", "}": "{"}
    for i, value in enumerate(values):
        if kinds[i] == "k":
            if value in ("function", "if", "do", "repeat"):
                blocks.append(i)
            elif value in ("end", "until") and blocks:
                ends[blocks.pop()] = i
        if kinds[i] != "o":
            continue
        if value in "([{":
            stack.append(i)
        elif value in closing:
            if stack and values[stack[-1]] == closing[value]:
                ends[stack.pop()] = i
            else:
                stack.clear()
    return ends


class _Body:
    """A function whose code is being read. Reading it is not the same as calling it."""

    def __init__(self, end, scopes):
        self.end, self.outer, self.before = end, {id(scope) for scope in scopes}, {}

    def changes(self, scope, name):
        if id(scope) in self.outer and scope.get(name) is not None:
            self.before.setdefault((id(scope), name), (scope, name, scope[name]))

    def leave(self):
        """What it would have set to something unknown, or counted, is as it was."""
        for scope, name, value in self.before.values():
            if scope[name] is None or isinstance(scope[name], (int, float)):
                scope[name] = value


class _Script:
    def __init__(self, code):
        self.kinds, self.values = _tokens(code)
        self.size = len(self.kinds)
        self.kinds += [""] * 4
        self.values += [""] * 4
        self.ends = _pairs(self.kinds, self.values)
        self.scopes = [{}]
        self.around = []  # the brackets and blocks that are open here
        self.found = {}
        self.did = self.work = self.steps = 0  # did: number of things worked out so far
        self.budget = calc.Budget()
        self.called = {}  # what the functions of the script gave, by place: each call counts only once
        self.made = set()  # names that functions and loops of the script gave a value
        self.bodies = []  # the functions around the place that is being read
        self.many = set()  # the places after calls that gave more than one value

    # --- names ---

    def lookup(self, name):
        for scope in reversed(self.scopes):
            if name in scope:
                value = scope[name]
                if value is None:
                    raise Stop
                self.did += name in self.made
                return Name(value.path, True, value.result) if isinstance(value, Name) else value
        return Name("" if name in _ALL else name)

    def store(self, name, value, local):
        scope = self.scopes[-1] if local else next((scope for scope in reversed(self.scopes) if name in scope), self.scopes[0])
        self.change(scope, name, value)

    def change(self, scope, name, value):
        for body in self.bodies:
            body.changes(scope, name)
        scope[name] = value

    def from_outside(self, name):
        """Whether the name belongs to something outside of the function that is being read."""
        return bool(self.bodies) and not any(
            name in scope for scope in self.scopes if id(scope) not in self.bodies[-1].outer)

    def outside(self):
        """How a function finds and changes the names that stand around it."""
        scopes = self.scopes[:]

        def read(name):
            for scope in reversed(scopes):
                if name in scope:
                    if scope[name] is None:
                        raise Stop
                    return scope[name]
            return Name("" if name in _ALL else name)

        def write(name, value):
            scope = next((scope for scope in reversed(scopes) if name in scope), scopes[0])
            self.budget.names.append((scope, name))
            self.made.add(name)
            self.change(scope, name, value)
        return read, write

    def own(self, i):
        """The function of the script whose brackets with names are at ``i``."""
        return calc.Function((self.kinds, self.values, self.ends), i, self.outside(), self.budget)

    def index(self, value, key, written=False):
        if isinstance(value, Name):
            if value.result:
                return value
            if not isinstance(key, bytes) or not re.fullmatch(rb"[A-Za-z_]\w{0,80}", key):
                raise Stop
            name = key.decode()
            if not value.path:
                return Name("" if name in _ALL else name, value.odd or not written)
            return Name(f"{value.path}.{name}", value.odd or not written)
        if isinstance(value, bytes) and key in (b"char", *(m.encode() for m in METHODS)):
            return Name("string." + key.decode(), True)
        if isinstance(key, float) and key.is_integer():
            key = int(key)
        found = value.get(key) if isinstance(value, dict) and isinstance(key, (bytes, int)) else None
        if found is None:
            raise Stop
        return found

    # --- values ---

    def expression(self, i, least=0, depth=0):
        """(value, place after it). Ends before the first part that cannot be worked out."""
        self.steps += 1
        if depth > MAX_DEPTH or self.steps > MAX_STEPS:
            raise Stop
        sign = self.values[i] if self.kinds[i] == "o" else ""
        if sign and sign in "-#~":
            value, i = self.expression(i + 1, 8, depth + 1)
            value = length(value) if sign == "#" else calculate("-", 0, value) if sign == "-" else ~whole(value)
        else:
            value, i = self.simple(i, depth)
        while self.kinds[i] == "o" and SIGNS.get(self.values[i], -1) >= least:
            sign = self.values[i]
            if sign == "..":
                joined, after = self.join(value, i, depth)
                if after == i:
                    break
                value, i = joined, after
            else:
                right, i = self.expression(i + 1, SIGNS[sign] + (sign != "^"), depth + 1)
                value = calculate(sign, value, right)
                self.did += 1
        return value, i

    def join(self, value, i, depth):
        if isinstance(value, Name):
            raise Stop
        parts = [as_text(value)]
        while self.values[i] == ".." and self.kinds[i] == "o":
            try:
                part, after = self.expression(i + 1, SIGNS[".."] + 1, depth + 1)
                parts.append(as_text(part))
            except Stop:
                break
            i = after
            self.did += 1
        return self.paid(b"".join(parts)), i

    def paid(self, value):
        """Texts cost work, so a script cannot keep this busy for ever."""
        if isinstance(value, bytes):
            self.work += len(value)
            if len(value) > MAX_TEXT or self.work > MAX_WORK:
                raise Stop
        return value

    def simple(self, i, depth):
        kind, value = self.kinds[i], self.values[i]
        if kind == "s":
            return text_of(value), i + 1
        if kind == "n":
            try:
                return number_of(value), i + 1
            except (ValueError, OverflowError):
                raise Stop from None
        if kind == "w":
            return self.after(self.lookup(value), i + 1, depth)
        if value == "{" and kind == "o":
            return self.table(i, depth)
        if value == "function" and kind == "k" and i in self.ends and self.values[i + 1] == "(":
            return self.own(i + 1), self.ends[i] + 1
        if value == "(" and kind == "o":
            value, i = self.expression(i + 1, 0, depth + 1)
            if self.values[i] != ")":
                raise Stop
            return self.after(value, i + 1, depth)
        raise Stop

    def after(self, value, i, depth):
        """Whatever follows a value: ``.name``, ``[key]``, ``:name(...)`` and calls."""
        while True:
            kind, sign = self.kinds[i], self.values[i]
            if kind == "s" or kind == "o" and sign in "({":
                value, i = self.call(value, None, i, depth)
            elif kind != "o":
                return value, i
            elif sign == "." and self.kinds[i + 1] == "w":
                value, i = self.index(value, self.values[i + 1].encode(), True), i + 2
            elif sign == "[":
                key, end = self.expression(i + 1, 0, depth + 1)
                if self.values[end] != "]":
                    raise Stop
                value, i = self.index(value, key), end + 1
                self.did += 1
            elif sign == ":" and self.kinds[i + 1] == "w" and (self.kinds[i + 2] == "s" or self.values[i + 2] in ("(", "{")):
                value, i = self.call(value, self.values[i + 1], i + 2, depth)
            else:
                return value, i

    def call(self, value, method, i, depth):
        """(what a call gives, the place after it); ``i`` is the place of what the function is given."""
        found = self.called.get(i)
        if not found:
            before = self.budget.all
            try:
                found = self.call_once(value, method, i, depth)
            except Stop:
                if self.budget.all != before:
                    self.called[i] = Stop
                raise
            if self.budget.all != before:
                self.called[i] = found
        if found is Stop:
            raise Stop
        self.did += 1
        return found

    def call_once(self, value, method, i, depth):
        end = i + 1 if self.kinds[i] == "s" else self.ends.get(i, -2) + 1
        if end < 0:
            raise Stop
        if isinstance(value, bytes) and method in METHODS:
            return self.use(METHODS[method], [value, *self.arguments(i, end, depth)]), end
        if isinstance(value, dict) and method:
            own = value.get(method.encode())
            if not isinstance(own, calc.Function):
                raise Stop
            return self.give(own, [value, *self.arguments(i, end, depth)], end), end
        if isinstance(value, calc.Function) and not method:
            return self.give(value, self.arguments(i, end, depth), end), end
        if not isinstance(value, Name):
            raise Stop
        path = value.path
        if value.result:
            return value, end  # still something that came from the first call
        if method:
            if method == "GetService" and path == "game":
                name = self.arguments(i, end, depth)
                return self.index(Name("", True), name[0] if name else None), end
            path = f"{path}:{method}" if path else method
        elif not path:
            return value, end  # getfenv()
        if path in FUNCTIONS:
            values = self.arguments(i, end, depth)
            try:
                return self.use(FUNCTIONS[path], values), end
            except Stop:
                if path == "table.concat" and values and isinstance(values[0], Table):
                    self.start_of(*values[:2])
                raise
        if path in ("table.insert", "table.remove"):
            return self.change_list(path, i, end, depth), end
        if path in ("unpack", "table.unpack"):
            table = self.arguments(i, end, depth)
            if not table or not isinstance(table[0], dict):
                raise Stop
            return [table[0][n] for n in range(1, length(table[0]) + 1)], end
        if path == "rawget":
            table = self.arguments(i, end, depth)
            if len(table) != 2:
                raise Stop
            self.did += 1
            return self.index(*table), end
        if path == "require":
            name = self.arguments(i, end, depth)
            if name and isinstance(name[0], bytes) and re.fullmatch(rb"[\w./-]{1,80}", name[0]):
                return Name(re.split(r"[/.]", name[0].decode())[-1], True), end
            raise Stop
        if value.odd:
            self.tell(path + "(")
        if path.split(".")[-1] in _LOADERS:
            try:
                given, _ = self.expression(i if self.kinds[i] == "s" else i + 1, 0, depth + 1)
            except Stop:
                given = None
            if isinstance(given, Name) and given.result:
                self.tell(f"{path}({given.path}(")
        return Name(path, value.odd, True), end

    def change_list(self, path, i, end, depth):
        self.called[i] = Stop  # only once
        if self.values[i] != "(" or self.kinds[i + 1] == "w" and self.from_outside(self.values[i + 1]):
            raise Stop
        table, _ = self.expression(i + 1, 0, depth + 1)
        if not isinstance(table, Table):
            raise Stop
        try:
            values = self.arguments(i, end, depth)
            if len(table) > MAX_ITEMS or any(isinstance(v, list) for v in values):
                raise Stop
            found = calc._LIBRARY[path](*values)
        except (Stop, TypeError):
            table.forget()
            raise Stop from None
        if not found or found[0] is None:
            raise Stop
        self.called[i] = found[0], end
        return found[0]

    def give(self, function, values, end):
        """What a function of the script makes of fixed values."""
        if any(isinstance(v, (Name, list)) for v in values):
            raise Stop
        found = function(*values)
        if not found or not isinstance(found[0], (bytes, int, float, dict, calc.Function)) or isinstance(found[0], bool):
            raise Stop
        self.did += 1
        if len(found) > 1:
            self.many.add(end)
        return found[0]

    def start_of(self, table, between=b""):
        """Write down how a joined list begins when not all of it is known."""
        parts = []
        while isinstance(table.get(len(parts) + 1), (bytes, int, float)) and len(parts) < 1000:
            parts.append(as_text(table[len(parts) + 1]))
        if len(parts) > 1 and isinstance(between, bytes):
            self.tell(self.paid(between.join(parts)))

    def use(self, function, values):
        if any(isinstance(v, (Name, list)) for v in values):
            raise Stop
        try:
            value = function(*values)
        except (TypeError, ValueError, OverflowError, KeyError, IndexError):
            raise Stop from None
        self.did += 1
        return self.paid(value)

    def arguments(self, i, end, depth):
        if self.kinds[i] == "s" or self.values[i] == "{":
            return [self.simple(i, depth + 1)[0]]
        values, i = [], i + 1
        while i < end - 1:
            value, i = self.expression(i, 0, depth + 1)
            if i != end - 1 and self.values[i] != ",":
                raise Stop
            if i == end - 1 and i in self.many:
                raise Stop
            values += value if isinstance(value, list) else [value]
            i += 1
        return values

    def skip(self, i, end):
        """The place of the next comma that does not lie inside something."""
        blocks = 0
        while i < end:
            kind, value = self.kinds[i], self.values[i]
            if kind == "o" and value in self.OPEN:
                i = self.ends.get(i, end)
            elif kind == "k":
                blocks += (value in ("function", "if", "do", "repeat")) - (value in ("end", "until"))
            elif kind == "o" and value in ",;" and blocks <= 0:
                return i
            i += 1
            self.steps += 1
        return end

    OPEN = ("(", "[", "{")

    def table(self, i, depth):
        end = self.ends.get(i)
        if end is None:
            raise Stop
        table, place, i, sure = Table(), 1, i + 1, True
        while i < end and len(table) < MAX_ITEMS:
            key = None
            if self.kinds[i] == "w" and self.values[i + 1] == "=":
                key, i = self.values[i].encode(), i + 2
            elif self.values[i] == "[" and self.values[self.ends.get(i, i) + 1] == "=":
                try:
                    key, _ = self.expression(i + 1, 0, depth + 1)
                except Stop:
                    pass
                i = self.ends[i] + 2
                if isinstance(key, float) and key.is_integer():
                    key = int(key)
                if not isinstance(key, (bytes, int)):
                    key = b""
            else:
                key, place = place, place + 1
            value = None
            try:
                value, after = self.expression(i, 0, depth + 1)
                if after != end and self.values[after] not in (",", ";"):
                    raise Stop
            except Stop:
                value, after = None, self.skip(i, end)
            if after == end and place > 1 and key == place - 1:  # the last one can be more than one, or none
                if isinstance(value, list):
                    table.update(enumerate(value[1:], place))
                    value = value[0] if value else None
                    sure = sure and value is not None
                elif after in self.many or isinstance(value, Name) and value.result:
                    sure = False
            if isinstance(value, list):
                value = None
            if value is None or key == b"":
                sure = False
            else:
                table[key] = value
            i = after + 1
        table.sure = sure and i >= end
        return table, end + 1

    # --- the script as a whole ---

    def tell(self, text):
        if isinstance(text, bytes):
            if len(text) < 3 or sum(32 <= c < 127 or c in (9, 10, 13) or c > 127 for c in text) < 0.93 * len(text):
                return
            text = text.decode("utf-8", "replace")
        self.found.setdefault(text)

    def result(self, value, before):
        """Write down what was worked out. True when nothing inside it needs another look."""
        if isinstance(value, bytes):
            if self.did > before:
                self.tell(value)
            return True
        if isinstance(value, Name):
            if value.odd and not value.result:
                self.tell(value.path)
            return not value.result
        return isinstance(value, (int, float))

    def run_loop(self, i):
        """The place after a loop that only does sums on known values, or None."""
        if i not in self.ends and self.values[i] == "repeat":
            return None
        try:
            after = calc.loop((self.kinds, self.values, self.ends), i, self.outside(), self.budget)
        except Stop:
            return None
        for scope, name in dict.fromkeys((id(scope), name) for scope, name in self.budget.names):
            value = next((scope[name] for scope in reversed(self.scopes) if name in scope), None)
            if isinstance(value, bytes):
                self.tell(value)
        return after

    def assign(self, names, i, local):
        """``names`` are plain names or (table, key, whether it is from outside). Returns where to go on reading."""
        start, place = i, i
        done = known = True  # done: nothing in the values needs another look
        for number, name in enumerate(names):
            value = None
            if known:
                before = self.did
                try:
                    value, place = self.expression(place)
                    if isinstance(value, list) or self.values[place] == "and" or self.kinds[place] == "o" \
                            and self.values[place] not in (";", ",", "(", ")", "}", "::"):
                        raise Stop
                    done = self.result(value, before) and done
                except Stop:
                    value, known = None, False
            if isinstance(name, tuple):
                if value is None:
                    if not name[2]:
                        name[0].pop(name[1], None)
                elif len(name[0]) < MAX_ITEMS:
                    name[0][name[1]] = value
            else:
                self.store(name, value, local)
            if known and number + 1 < len(names):
                known = self.values[place] == ","
                place += known
        return place if done and known and place > start else start

    def writes(self, i):
        """Whether ``=`` follows on the brackets after ``i`` or on the ones after those."""
        for _ in range(8):
            if self.values[i] == "=" and self.kinds[i] == "o":
                return True
            if self.values[i] in ("[", "(", "{") and self.kinds[i] == "o":
                i = self.ends.get(i, i)
            elif self.kinds[i] == "" or self.kinds[i] == "k":
                return False
            i += 1
        return False

    def target(self, i):
        """The names before ``=``, and the place after it, or None."""
        names = []
        while self.kinds[i] == "w":
            if self.values[i + 1] in (",", "="):
                names.append(self.values[i])
                i += 1
            elif self.values[i + 1] in (".", "["):
                table, outside = None, self.from_outside(self.values[i])
                try:
                    table = self.lookup(self.values[i])
                    if not isinstance(table, Table):
                        return None
                    if self.values[i + 1] == ".":
                        key, i = self.values[i + 2].encode() if self.kinds[i + 2] == "w" else None, i + 3
                    else:
                        key, i = self.expression(i + 2)
                        i += 1
                    if not isinstance(key, (bytes, int)):
                        raise Stop
                except Stop:
                    if table is not None and not outside and self.writes(i):
                        table.forget()
                    return None
                names.append((table, key, outside))
            else:
                return None
            if self.values[i] == "=" and self.kinds[i] == "o":
                return names, i + 1
            if self.values[i] != ",":
                return None
            i += 1
        return None

    def keyword(self, i):
        word = self.values[i]
        while self.bodies and i >= self.bodies[-1].end:
            self.bodies.pop().leave()
        if word == "function":
            start, i = i, i + 1
            if self.kinds[i] == "w":
                if self.values[i + 1] == "(":
                    self.store(self.values[i], self.own(i + 1), False)
                elif self.values[i + 1] in (".", ":") and self.kinds[i + 2] == "w" and self.values[i + 3] == "(":
                    table = self.scopes and next((s[self.values[i]] for s in reversed(self.scopes) if self.values[i] in s), None)
                    if isinstance(table, dict) and self.values[i + 1] == ".":
                        table[self.values[i + 2].encode()] = self.own(i + 3)
                while self.kinds[i] == "w" or self.values[i] in (".", ":"):
                    i += 1
            end = self.ends.get(i, i)
            self.around.append("function")
            if end > i:
                self.bodies.append(_Body(self.ends.get(start, 0), self.scopes))
            self.scopes.append({self.values[j]: None for j in range(i + 1, end) if self.kinds[j] == "w"})
            return end + 1 if end > i else i
        if word == "local":
            if self.values[i + 1] == "function":
                self.store(self.values[i + 2], None, True)
                return i + 1
            names, i = [], i + 1
            while self.kinds[i] == "w":
                names.append(self.values[i])
                i += 4 if self.values[i + 1] == "<" else 1
                if self.values[i] != ",":
                    break
                i += 1
            if self.values[i] == "=" and self.kinds[i] == "o":
                return self.assign(names, i + 1, True)
            for name in names:
                self.store(name, None, True)
            return i
        if word in ("for", "while", "repeat"):
            after = self.run_loop(i)
            if after:
                return after
        if word == "for":
            names, i = {}, i + 1
            while self.kinds[i] == "w" or self.values[i] == ",":
                names[self.values[i]] = None
                i += 1
            self.loop = names
            return i
        if word in ("if", "do", "repeat"):
            self.around.append(word)
            self.scopes.append(self.loop if word == "do" else {})
            self.loop = {}
        elif word in ("end", "until"):
            while self.around and self.around.pop() in self.OPEN:
                pass
            if len(self.scopes) > 1:
                self.scopes.pop()
        return i + 1

    loop = {}

    def read(self):
        i = 0
        while i < self.size and self.steps <= MAX_STEPS:
            if len(self.scopes) > MAX_SCOPES:  # not Lua, such as JavaScript, which has no "end"
                self.scopes, self.around, self.bodies = [{}], [], []
            kind, value = self.kinds[i], self.values[i]
            if kind == "k":
                i = self.keyword(i)
                continue
            before, start = self.values[i - 1] if i else "", i
            if kind == "w" and before in (".", ":"):
                i += 1
                continue
            if kind == "w" and not (self.around and self.around[-1] in self.OPEN):
                found = self.target(i)
                if found:
                    i = self.assign(*found, False)
                    continue
            # after a name, these are what a function is given, not a value of their own
            given = i and value != "" and kind != "w" and (self.kinds[i - 1] in "ws" or before in (")", "]"))
            sign = kind == "o" and value in ("#", "-", "~") and (not i or self.kinds[i - 1] == "k" or before in ("(", ",", "=", "{", "["))
            if not given and (kind in "sw" or value == "(" or sign):
                did = self.did
                try:
                    known, end = self.expression(i)
                    if self.result(known, did):
                        i = max(end, i + 1)
                        continue
                except Stop:
                    pass
            if kind == "o":
                if value in self.OPEN:
                    self.around.append(value)
                elif value in (")", "]", "}") and self.around and self.around[-1] in self.OPEN:
                    self.around.pop()
            i = start + 1
        return list(self.found)


def fold(code):
    """(texts, whole): everything in plain Lua code that only shows once its pieces are put together.

    ``whole`` is False when the script was too long to work out all of it.
    """
    script = _Script(code)
    try:
        found = script.read()
    except (ArithmeticError, AttributeError, LookupError, RecursionError, Stop, TypeError, ValueError):
        # code that nobody thought of; what was found up to there still counts
        found, script.budget.too_long = list(script.found), True
    whole = (not script.budget.too_long and script.steps <= MAX_STEPS and script.work <= MAX_WORK
             and len(found) <= MAX_FOUND)
    return [text for text in found[:MAX_FOUND] if text.encode("utf-8", "replace") not in code], whole
