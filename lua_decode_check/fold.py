"""Work out text that a Lua script puts together from fixed pieces, and names it reaches in a roundabout way.

``_G["o" .. "s"]["exe" .. "cute"]`` becomes ``os.execute``, and ``("sptth"):reverse()`` becomes ``https``.
Nothing is run. Only a short list of text and number functions is imitated here, on fixed values, within limits.
A value that depends on anything else is left alone.
"""
import re

from .luatext import unescape

MAX_TEXT = 200_000       # longest text that is put together
MAX_WORK = 60_000_000    # bytes put together in one script
MAX_STEPS = 2_000_000
MAX_DEPTH = 40
MAX_FOUND = 20_000
MAX_ITEMS = 20_000       # of one table

_TOKEN = re.compile(
    rb"\s+|(?P<s>\"(?:\\z\s*|\\\r\n|\\.|[^\"\\\r\n])*\"|'(?:\\z\s*|\\\r\n|\\.|[^'\\\r\n])*')|(?P<l>\[=*\[)|"
    rb"(?P<n>0[xX][0-9a-fA-F_]+|0[bB][01_]+|(?:\d[\d_]*(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)|(?P<w>[A-Za-z_]\w*)|"
    rb"(?P<o>\.\.\.|\.\.|::|<<|>>|//|[=~<>]=|[^\s\w\"'])", re.S)
_WORDS = frozenset("and break do else elseif end false for function goto if in local nil not or repeat return then true "
                   "until while".split())
_CLASSES = {"a": "A-Za-z", "d": "0-9", "l": "a-z", "u": "A-Z", "w": "A-Za-z0-9", "x": "0-9A-Fa-f",
            "s": r" \t-\r", "p": "!-/:-@\\[-`{-~", "c": r"\x00-\x1f\x7f"}
_NOT = {name.upper(): name for name in _CLASSES}
_LOADERS = ("load", "loadstring", "RunString", "RunStringEx", "CompileString")
#: Names for the table of all global names. What is looked up in them is a global name itself.
_ALL = ("_G", "_ENV", "getfenv", "getgenv", "getrenv", "shared")


class _Stop(Exception):
    """This cannot be worked out."""


class _Name:
    """Something known only by name, such as ``os.execute``. ``odd`` when the script does not write it like that."""

    def __init__(self, path, odd=False, result=False):
        self.path, self.odd, self.result = path, odd, result  # result: what calling it gives


class _Hidden:
    """A function given to ``gsub`` that turns numbers into letters."""

    def __init__(self, base):
        self.base = base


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
    """Where each bracket ends."""
    ends, stack = {}, []
    closing = {")": "(", "]": "[", "}": "{"}
    for i, value in enumerate(values):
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


def _text(raw):
    if raw[:1] == b"[":
        size = raw.index(b"[", 1) + 1
        return raw[size:-size]
    return unescape(raw[1:-1])


def _number(raw):
    raw = raw.replace(b"_", b"")
    if raw[:2] in (b"0x", b"0X"):
        return int(raw, 16)
    if raw[:2] in (b"0b", b"0B"):
        return int(raw, 2)
    return int(raw) if raw.isdigit() and len(raw) < 40 else float(raw)


def _whole(value):
    if isinstance(value, bytes):
        try:
            value = float(value)
        except ValueError:
            raise _Stop from None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value or abs(value) > 1 << 63 or value != int(value):
        raise _Stop
    return int(value)


def _as_text(value):
    if isinstance(value, bytes):
        return value
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise _Stop
    if isinstance(value, int) or value == value and abs(value) < 1e15 and value == int(value):
        return b"%d" % value
    return ("%.14g" % value).encode()


def _pattern(pattern):
    """A Lua pattern as (regular expression, number of open-ended parts). Only the usual parts are known."""
    text, out, i, open_ended = pattern.decode("latin-1"), "", 0, 0
    if text.startswith("^"):
        raise _Stop

    def one(i, inside=False):
        c = text[i]
        if c == "%":
            if i + 1 >= len(text):
                raise _Stop
            c = text[i + 1]
            if c in _CLASSES:
                return _CLASSES[c] if inside else f"[{_CLASSES[c]}]", i + 2
            if c in _NOT and not inside:
                return f"[^{_CLASSES[_NOT[c]]}]", i + 2
            if c.isalnum():
                raise _Stop
            return re.escape(c), i + 2
        return ("." if c == "." and not inside else re.escape(c)), i + 1

    while i < len(text):
        c = text[i]
        if c in "()":
            out += c
            i += 1
            continue
        if c == "$" and i == len(text) - 1:
            out += r"\Z"
            break
        if c == "[":
            i += 1
            piece = "["
            if text[i:i + 1] == "^":
                piece += "^"
                i += 1
            first = True
            while i < len(text) and (first or text[i] != "]"):
                if text[i] == "-" and not first and text[i + 1:i + 2] not in ("", "]"):
                    piece += "-"
                    i += 1
                else:
                    more, i = one(i, True)
                    piece += more
                first = False
            if i >= len(text):
                raise _Stop
            piece, i = piece + "]", i + 1
        else:
            piece, i = one(i)
        if text[i:i + 1] and text[i] in "*+-?":
            piece += "*?" if text[i] == "-" else text[i]
            open_ended += text[i] != "?"
            i += 1
        out += piece
    try:
        return re.compile(out.encode("latin-1"), re.S), open_ended
    except (re.error, OverflowError):
        raise _Stop from None


def _gsub(text, pattern, new, most=None):
    pattern, open_ended = _pattern(_as_text(pattern))
    if len(text) > (MAX_TEXT, 4000, 300)[min(open_ended, 2)] or open_ended > 2:
        raise _Stop  # it could take very long
    most = 0 if most is None else _whole(most)
    if most < 0:
        raise _Stop
    if isinstance(new, _Hidden):
        def change(match):
            try:
                return bytes([int(match[match.lastindex or 0], new.base)])
            except ValueError:
                raise _Stop from None
    elif isinstance(new, dict):
        def change(match):
            value = new.get(match[1 if match.lastindex else 0])
            return match[0] if value is None else _as_text(value)
    else:
        new = _as_text(new)

        def change(match):
            def part(p):
                if p[1] == b"%":
                    return b"%"
                number = int(p[1])
                if number == 1 and not match.lastindex:
                    number = 0
                if number > (match.lastindex or 0):
                    raise _Stop
                return match[number] or b""
            return re.sub(rb"%([%\d])", part, new)
        if len(text) * (len(new) + 1) > 20 * MAX_TEXT:
            raise _Stop
    return pattern.sub(change, text, count=most)


def _sub(text, first=1, last=-1):
    first, last, size = _whole(first), _whole(last), len(text)
    first = max(1, first + size + 1 if first < 0 else first)
    last = min(size, last + size + 1 if last < 0 else last)
    return text[first - 1:max(last, first - 1)]


def _rep(text, count, between=b""):
    count, between = max(0, _whole(count)), _as_text(between)
    if count * (len(text) + len(between)) > MAX_TEXT:
        raise _Stop
    return between.join([text] * count)


def _format(text, *values):
    values = list(values)

    def part(match):
        if match[2] == b"%":
            return b"%"
        if not values:
            raise _Stop
        value, sort = values.pop(0), match[2].decode()
        width = re.findall(rb"\d+", match[1])
        if any(int(w) > 99 for w in width):
            raise _Stop
        if sort == "s":
            return (b"%" + match[1] + b"s") % _as_text(value)
        if sort == "q":
            return b'"' + _as_text(value) + b'"'
        number = _whole(value)
        if sort == "c":
            return bytes([number & 255])
        return ("%" + match[1].decode() + ("d" if sort in "diu" else sort)).encode() % number
    return re.sub(rb"%([-+ #0]*\d*(?:\.\d*)?)([%A-Za-z])", part, text)


def _char(*values):
    values = [_whole(v) for v in values]
    if any(not 0 <= v < 256 for v in values):
        raise _Stop
    return bytes(values)


def _utf8(*values):
    try:
        return "".join(chr(_whole(v)) for v in values).encode("utf-8", "surrogatepass")
    except (ValueError, OverflowError):
        raise _Stop from None


def _join(table, between=b"", first=1, last=None):
    if not isinstance(table, dict):
        raise _Stop
    last = _length(table) if last is None else _whole(last)
    first = _whole(first)
    if last - first > MAX_ITEMS or first > last:
        raise _Stop
    return _as_text(between).join(_as_text(table.get(i)) for i in range(first, last + 1))


def _length(value):
    if isinstance(value, bytes):
        return len(value)
    if not isinstance(value, dict):
        raise _Stop
    count = 0
    while count + 1 in value:
        count += 1
    return count


def _byte(text, first=1, last=None):
    part = _sub(text, first, first if last is None else last)
    if len(part) != 1:
        raise _Stop
    return part[0]


def _tonumber(value, base=10):
    base = _whole(base)
    try:
        return int(_as_text(value), base) if base != 10 else _number(_as_text(value).strip())
    except ValueError:
        raise _Stop from None


def _of_text(function):
    return lambda text, *more: function(_as_text(text), *more)


_METHODS = {"reverse": lambda t: t[::-1], "upper": bytes.upper, "lower": bytes.lower, "sub": _sub, "rep": _rep,
            "gsub": _gsub, "format": _format, "len": len, "byte": _byte}
_METHODS = {name: _of_text(function) for name, function in _METHODS.items()}
_FUNCTIONS = {"string." + name: function for name, function in _METHODS.items()}
_FUNCTIONS.update({"string.char": _char, "utf8.char": _utf8, "table.concat": _join, "tostring": _as_text, "tonumber": _tonumber,
                   "math.floor": lambda v: _whole(v // 1) if isinstance(v, (int, float)) else _whole(v)})
for _library in ("bit", "bit32"):
    _FUNCTIONS[_library + ".bxor"] = lambda a, b: (_whole(a) ^ _whole(b)) & 0xffffffff
    _FUNCTIONS[_library + ".band"] = lambda a, b: _whole(a) & _whole(b) & 0xffffffff
    _FUNCTIONS[_library + ".bor"] = lambda a, b: (_whole(a) | _whole(b)) & 0xffffffff

# how strongly each sign binds; ".." is joined in one go
_SIGNS = {"|": 1, "~": 2, "&": 3, "<<": 4, ">>": 4, "..": 5, "+": 6, "-": 6, "*": 7, "/": 7, "//": 7, "%": 7, "^": 9}


def _calculate(sign, a, b):
    if sign in "|~&<<>>":
        a, b = _whole(a), _whole(b)
        if sign in ("<<", ">>"):
            if not 0 <= b < 64:
                raise _Stop
            return (a << b) & 0xffffffffffffffff if sign == "<<" else a >> b
        return a | b if sign == "|" else a ^ b if sign == "~" else a & b
    if isinstance(a, bytes) or isinstance(b, bytes):
        a, b = _whole(a), _whole(b)
    if not all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in (a, b)):
        raise _Stop
    try:
        if sign == "^":
            if abs(a) > 1e6 or abs(b) > 64:
                raise _Stop
            value = float(a) ** b
        else:
            value = {"+": lambda: a + b, "-": lambda: a - b, "*": lambda: a * b, "/": lambda: a / b,
                     "//": lambda: a // b, "%": lambda: a % b}[sign]()
    except (ZeroDivisionError, OverflowError):
        raise _Stop from None
    if isinstance(value, complex) or isinstance(value, int) and abs(value) > 1 << 64:
        raise _Stop
    return value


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

    # --- names ---

    def lookup(self, name):
        for scope in reversed(self.scopes):
            if name in scope:
                value = scope[name]
                if value is None:
                    raise _Stop
                return _Name(value.path, True, value.result) if isinstance(value, _Name) else value
        return _Name("" if name in _ALL else name)

    def store(self, name, value, local):
        for scope in self.scopes[-1:] if local else reversed(self.scopes):
            if name in scope or local:
                scope[name] = value
                return
        self.scopes[0][name] = value

    def index(self, value, key, written=False):
        if isinstance(value, _Name):
            if value.result:
                return value
            if not isinstance(key, bytes) or not re.fullmatch(rb"[A-Za-z_]\w{0,80}", key):
                raise _Stop
            name = key.decode()
            if not value.path:
                return _Name("" if name in _ALL else name, value.odd or not written)
            return _Name(f"{value.path}.{name}", value.odd or not written)
        if isinstance(value, bytes) and key in (b"char", *(m.encode() for m in _METHODS)):
            return _Name("string." + key.decode(), True)
        if isinstance(key, float) and key == int(key):
            key = int(key)
        found = value.get(key) if isinstance(value, dict) and isinstance(key, (bytes, int)) else None
        if found is None:
            raise _Stop
        return found

    # --- values ---

    def expression(self, i, least=0, depth=0):
        """(value, place after it). Ends before the first part that cannot be worked out."""
        self.steps += 1
        if depth > MAX_DEPTH or self.steps > MAX_STEPS:
            raise _Stop
        sign = self.values[i] if self.kinds[i] == "o" else ""
        if sign and sign in "-#~":
            value, i = self.expression(i + 1, 8, depth + 1)
            value = _length(value) if sign == "#" else _calculate("-", 0, value) if sign == "-" else ~_whole(value)
        else:
            value, i = self.simple(i, depth)
        while self.kinds[i] == "o" and _SIGNS.get(self.values[i], -1) >= least:
            sign = self.values[i]
            if sign == "..":
                joined, after = self.join(value, i, depth)
                if after == i:
                    break
                value, i = joined, after
            else:
                right, i = self.expression(i + 1, _SIGNS[sign] + (sign != "^"), depth + 1)
                value = _calculate(sign, value, right)
                self.did += 1
        return value, i

    def join(self, value, i, depth):
        if isinstance(value, _Name):
            raise _Stop
        parts = [_as_text(value)]
        while self.values[i] == ".." and self.kinds[i] == "o":
            try:
                part, after = self.expression(i + 1, _SIGNS[".."] + 1, depth + 1)
                parts.append(_as_text(part))
            except _Stop:
                break
            i = after
            self.did += 1
        return self.paid(b"".join(parts)), i

    def paid(self, value):
        """Texts cost work, so a script cannot keep this busy for ever."""
        if isinstance(value, bytes):
            self.work += len(value)
            if len(value) > MAX_TEXT or self.work > MAX_WORK:
                raise _Stop
        return value

    def simple(self, i, depth):
        kind, value = self.kinds[i], self.values[i]
        if kind == "s":
            return _text(value), i + 1
        if kind == "n":
            try:
                return _number(value), i + 1
            except (ValueError, OverflowError):
                raise _Stop from None
        if kind == "w":
            return self.after(self.lookup(value), i + 1, depth)
        if value == "{" and kind == "o":
            return self.table(i, depth)
        if value == "(" and kind == "o":
            value, i = self.expression(i + 1, 0, depth + 1)
            if self.values[i] != ")":
                raise _Stop
            return self.after(value, i + 1, depth)
        raise _Stop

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
                    raise _Stop
                value, i = self.index(value, key), end + 1
                self.did += 1
            elif sign == ":" and self.kinds[i + 1] == "w" and (self.kinds[i + 2] == "s" or self.values[i + 2] in ("(", "{")):
                value, i = self.call(value, self.values[i + 1], i + 2, depth)
            else:
                return value, i

    def call(self, value, method, i, depth):
        end = i + 1 if self.kinds[i] == "s" else self.ends.get(i, -2) + 1
        if end < 0:
            raise _Stop
        if isinstance(value, bytes) and method in _METHODS:
            return self.use(_METHODS[method], [value, *self.arguments(i, end, depth)]), end
        if not isinstance(value, _Name):
            raise _Stop
        path = value.path
        if value.result:
            return value, end  # still something that came from the first call
        if method:
            if method == "GetService" and path == "game":
                name = self.arguments(i, end, depth)
                return self.index(_Name("", True), name[0] if name else None), end
            path = f"{path}:{method}" if path else method
        elif not path:
            return value, end  # getfenv()
        if path in _FUNCTIONS:
            return self.use(_FUNCTIONS[path], self.arguments(i, end, depth)), end
        if path in ("unpack", "table.unpack"):
            table = self.arguments(i, end, depth)
            if not table or not isinstance(table[0], dict):
                raise _Stop
            return [table[0][n] for n in range(1, _length(table[0]) + 1)], end
        if path == "rawget":
            table = self.arguments(i, end, depth)
            if len(table) != 2:
                raise _Stop
            self.did += 1
            return self.index(*table), end
        if path == "require":
            name = self.arguments(i, end, depth)
            if name and isinstance(name[0], bytes) and re.fullmatch(rb"[\w./-]{1,80}", name[0]):
                return _Name(re.split(r"[/.]", name[0].decode())[-1], True), end
            raise _Stop
        if value.odd:
            self.tell(path + "(")
        if path.split(".")[-1] in _LOADERS:
            try:
                given, _ = self.expression(i if self.kinds[i] == "s" else i + 1, 0, depth + 1)
            except _Stop:
                given = None
            if isinstance(given, _Name) and given.result:
                self.tell(f"{path}({given.path}(")
        return _Name(path, value.odd, True), end

    def use(self, function, values):
        if any(isinstance(v, (_Name, list)) for v in values):
            raise _Stop
        try:
            value = function(*values)
        except (TypeError, ValueError, OverflowError, KeyError, IndexError):
            raise _Stop from None
        self.did += 1
        return self.paid(value)

    def arguments(self, i, end, depth):
        if self.kinds[i] == "s" or self.values[i] == "{":
            return [self.simple(i, depth + 1)[0]]
        values, i = [], i + 1
        while i < end - 1:
            if self.values[i] == "function" and self.kinds[i] == "k":
                value, i = self.letters(i, end)
            else:
                value, i = self.expression(i, 0, depth + 1)
            if i != end - 1 and self.values[i] != ",":
                raise _Stop
            values += value if isinstance(value, list) else [value]
            i += 1
        return values

    def letters(self, i, end):
        """A function like ``function(x) return string.char(tonumber(x, 16)) end``."""
        after = self.skip(i, end - 1)
        inside = self.values[i:after]
        if "char" not in inside or any(v in ("+", "-", "*", "/", "%", "^", "~", "#", "bxor", "if") for v in inside if isinstance(v, str)) \
                or len(inside) > 40:
            raise _Stop
        return _Hidden(16 if b"16" in inside or b"0x10" in inside else 10), after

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
            raise _Stop
        table, place, i = {}, 1, i + 1
        while i < end and len(table) < MAX_ITEMS:
            key = None
            if self.kinds[i] == "w" and self.values[i + 1] == "=":
                key, i = self.values[i].encode(), i + 2
            elif self.values[i] == "[" and self.values[self.ends.get(i, i) + 1] == "=":
                try:
                    key, _ = self.expression(i + 1, 0, depth + 1)
                except _Stop:
                    pass
                i = self.ends[i] + 2
                if isinstance(key, float) and key == int(key):
                    key = int(key)
                if not isinstance(key, (bytes, int)):
                    key = b""
            else:
                key, place = place, place + 1
            value = None
            try:
                value, after = self.expression(i, 0, depth + 1)
                if after != end and self.values[after] not in (",", ";"):
                    raise _Stop
            except _Stop:
                value, after = None, self.skip(i, end)
            if isinstance(value, list):
                value = None
            if value is not None:
                table[key] = value
            i = after + 1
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
        if isinstance(value, _Name):
            if value.odd and not value.result:
                self.tell(value.path)
            return not value.result
        return isinstance(value, (int, float))

    def assign(self, names, i, local):
        """``names`` are plain names or (table, key). Returns where to go on reading."""
        start, place = i, i
        done = True
        for number, name in enumerate(names):
            value = None
            if done:
                before = self.did
                try:
                    value, place = self.expression(place)
                    if isinstance(value, list) or self.kinds[place] == "o" and self.values[place] not in (";", ",", "(", ")", "}", "::") \
                            or self.values[place] == "and":
                        raise _Stop
                    done = self.result(value, before)
                except _Stop:
                    value, done = None, False
            if isinstance(name, tuple):
                if value is None:
                    name[0].pop(name[1], None)
                elif len(name[0]) < MAX_ITEMS:
                    name[0][name[1]] = value
            else:
                self.store(name, value, local)
            if done and number + 1 < len(names):
                done = self.values[place] == ","
                place += done
        return place if done and place > start else start

    def target(self, i):
        """The names before ``=``, and the place after it, or None."""
        names = []
        while self.kinds[i] == "w":
            if self.values[i + 1] in (",", "="):
                names.append(self.values[i])
                i += 1
            elif self.values[i + 1] in (".", "["):
                try:
                    table = self.lookup(self.values[i])
                    if not isinstance(table, dict):
                        return None
                    if self.values[i + 1] == ".":
                        key, i = self.values[i + 2].encode() if self.kinds[i + 2] == "w" else None, i + 3
                    else:
                        key, i = self.expression(i + 2)
                        i += 1
                except _Stop:
                    return None
                if not isinstance(key, (bytes, int)):
                    return None
                names.append((table, key))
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
        if word == "function":
            i += 1
            if self.kinds[i] == "w":
                if self.values[i + 1] == "(":
                    self.store(self.values[i], None, False)
                while self.kinds[i] == "w" or self.values[i] in (".", ":"):
                    i += 1
            end = self.ends.get(i, i)
            self.around.append("function")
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
                except _Stop:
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
    found = script.read()
    whole = script.steps <= MAX_STEPS and script.work <= MAX_WORK and len(found) <= MAX_FOUND
    return [text for text in found[:MAX_FOUND] if text.encode("utf-8", "replace") not in code], whole
