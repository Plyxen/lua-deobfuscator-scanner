"""The text and number functions of Lua, on fixed values only. Nothing here can reach files, programs or the web."""
import re

from .luatext import unescape

MAX_TEXT = 200_000       # longest text that is put together
MAX_ITEMS = 20_000       # of one table
_CLASSES = {"a": "A-Za-z", "d": "0-9", "l": "a-z", "u": "A-Z", "w": "A-Za-z0-9", "x": "0-9A-Fa-f",
            "s": r" \t-\r", "p": "!-/:-@\\[-`{-~", "c": r"\x00-\x1f\x7f"}
_NOT = {name.upper(): name for name in _CLASSES}


class Stop(Exception):
    """This cannot be worked out."""


class Name:
    """Something known only by name, such as ``os.execute``. ``odd`` when the script does not write it like that."""

    def __init__(self, path, odd=False, result=False):
        self.path, self.odd, self.result = path, odd, result  # result: what calling it gives


class Table(dict):
    """A table of Lua. ``sure`` is False when not everything in it is known."""
    sure = True
    size = 0  # the entries from 1 up to here are all there

    def pop(self, key, *other):
        if isinstance(key, (int, float)) and key <= self.size:
            self.size = max(0, int(key) - 1)
        return super().pop(key, *other)

    def forget(self):
        self.clear()
        self.size, self.sure = 0, False


def text_of(raw):
    if raw[:1] == b"[":
        size = raw.index(b"[", 1) + 1
        return raw[size:-size]
    return unescape(raw[1:-1])


def number_of(raw):
    raw = raw.replace(b"_", b"")
    if raw[:2] in (b"0x", b"0X"):
        return int(raw, 16)
    if raw[:2] in (b"0b", b"0B"):
        return int(raw, 2)
    return int(raw) if raw.isdigit() and len(raw) < 40 else float(raw)


def whole(value):
    if isinstance(value, bytes):
        try:
            value = float(value)
        except ValueError:
            raise Stop from None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value or abs(value) > 1 << 63 or value != int(value):
        raise Stop
    return int(value)


def as_text(value):
    if isinstance(value, bytes):
        return value
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise Stop
    if isinstance(value, int) or value == value and abs(value) < 1e15 and value == int(value):
        return b"%d" % value
    return ("%.14g" % value).encode()


def pattern_of(pattern):
    """A Lua pattern as (regular expression, number of open-ended parts). Only the usual parts are known."""
    text, out, i, open_ended = pattern.decode("latin-1"), "", 0, 0
    if text.startswith("^"):
        raise Stop

    def one(i, inside=False):
        c = text[i]
        if c == "%":
            if i + 1 >= len(text):
                raise Stop
            c = text[i + 1]
            if c in _CLASSES:
                return _CLASSES[c] if inside else f"[{_CLASSES[c]}]", i + 2
            if c in _NOT and not inside:
                return f"[^{_CLASSES[_NOT[c]]}]", i + 2
            if c.isalnum():
                raise Stop
            return re.escape(c), i + 2
        return ("." if c == "." and not inside else re.escape(c)), i + 1

    while i < len(text):
        c = text[i]
        if text[i:i + 2] == "()":
            raise Stop  # a place, not a text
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
                raise Stop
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
        raise Stop from None


def _gsub(text, pattern, new, most=None):
    pattern, open_ended = pattern_of(as_text(pattern))
    if len(text) > (MAX_TEXT, 4000, 300)[min(open_ended, 2)] or open_ended > 2:
        raise Stop  # it could take very long
    most = 0 if most is None else whole(most)
    if most < 0:
        raise Stop
    if callable(new):
        def change(match):
            value = new(*(match.groups() or (match[0],)))
            value = value[0] if value else None
            return match[0] if value is None or value is False else as_text(value)
    elif isinstance(new, dict):
        def change(match):
            value = new.get(match[1 if match.lastindex else 0])
            return match[0] if value is None else as_text(value)
    else:
        new = as_text(new)

        def change(match):
            def part(p):
                if p[1] == b"%":
                    return b"%"
                number = int(p[1])
                if number == 1 and not match.lastindex:
                    number = 0
                if number > (match.lastindex or 0):
                    raise Stop
                return match[number] or b""
            return re.sub(rb"%([%\d])", part, new)
        if len(text) * (len(new) + 1) > 20 * MAX_TEXT:
            raise Stop
    return pattern.sub(change, text, count=most)


def _search(text, pattern, first):
    if pattern[:1] == b"^":
        expression, open_ended = pattern_of(pattern[1:])
        search = expression.match
    else:
        expression, open_ended = pattern_of(pattern)
        search = expression.search
    if len(text) > (20 * MAX_TEXT, 4000, 300)[min(open_ended, 2)] or open_ended > 2 and len(text) > 60:
        raise Stop  # it could take very long
    return search(text, first)


def find(text, pattern, first=1, plain=None):
    """What ``string.find`` and ``string.match`` give."""
    text, pattern, first = as_text(text), as_text(pattern), whole(first)
    first = max(0, first - 1 if first > 0 else first + len(text) if first else 0)
    if plain is not None and plain is not False:
        place = text.find(pattern, first)
        return ((place + 1, place + len(pattern)), (pattern,)) if place >= 0 else ((None,), (None,))
    match = _search(text, pattern, first)
    if not match:
        return (None,), (None,)
    return (match.start() + 1, match.end(), *match.groups()), match.groups() or (match[0],)


def find_all(text, pattern):
    """What ``string.gmatch`` goes through."""
    text, pattern, place = as_text(text), as_text(pattern), 0
    if pattern[:1] == b"^":
        raise Stop
    while place <= len(text):
        match = _search(text, pattern, place)
        if not match:
            return
        yield match.groups() or (match[0],)
        place = match.end() + (match.end() == match.start())


def cut(text, first=1, last=-1):
    first, last, size = whole(first), whole(last), len(text)
    first = max(1, first + size + 1 if first < 0 else first)
    last = min(size, last + size + 1 if last < 0 else last)
    return text[first - 1:max(last, first - 1)]


def _rep(text, count, between=b""):
    count, between = max(0, whole(count)), as_text(between)
    if count * (len(text) + len(between)) > MAX_TEXT:
        raise Stop
    return between.join([text] * count)


def fill(text, *values):
    values = list(values)

    def part(match):
        if match[2] == b"%":
            return b"%"
        if not values:
            raise Stop
        value, sort = values.pop(0), match[2].decode()
        width = re.findall(rb"\d+", match[1])
        if any(int(w) > 99 for w in width):
            raise Stop
        if sort == "s":
            return (b"%" + match[1] + b"s") % as_text(value)
        if sort == "q":
            return b'"' + as_text(value) + b'"'
        number = whole(value)
        if sort == "c":
            return bytes([number & 255])
        return ("%" + match[1].decode() + ("d" if sort in "diu" else sort)).encode() % number
    return re.sub(rb"%([-+ #0]*\d*(?:\.\d*)?)([%A-Za-z])", part, text)


def _char(*values):
    values = [whole(v) for v in values]
    if any(not 0 <= v < 256 for v in values):
        raise Stop
    return bytes(values)


def _utf8(*values):
    try:
        return "".join(chr(whole(v)) for v in values).encode("utf-8", "surrogatepass")
    except (ValueError, OverflowError):
        raise Stop from None


def _join(table, between=b"", first=1, last=None):
    if not isinstance(table, dict):
        raise Stop
    last = length(table) if last is None else whole(last)
    first = whole(first)
    if last - first > 20 * MAX_ITEMS:
        raise Stop
    return as_text(between).join(as_text(table.get(i)) for i in range(first, last + 1))


def length(value):
    if isinstance(value, bytes):
        return len(value)
    if not isinstance(value, Table) or not value.sure:
        raise Stop
    while value.size + 1 in value:
        value.size += 1
    return value.size


def one_byte(text, first=1, last=None):
    part = cut(text, first, first if last is None else last)
    if len(part) != 1:
        raise Stop
    return part[0]


def to_number(value, base=10):
    base = whole(base)
    try:
        return int(as_text(value), base) if base != 10 else number_of(as_text(value).strip())
    except ValueError:
        raise Stop from None


def _of_text(function):
    return lambda text, *more: function(as_text(text), *more)


METHODS = {"reverse": lambda t: t[::-1], "upper": bytes.upper, "lower": bytes.lower, "sub": cut, "rep": _rep,
            "gsub": _gsub, "format": fill, "len": len, "byte": one_byte}
METHODS = {name: _of_text(function) for name, function in METHODS.items()}
FUNCTIONS = {"string." + name: function for name, function in METHODS.items()}
FUNCTIONS.update({"string.char": _char, "utf8.char": _utf8, "table.concat": _join, "tostring": as_text, "tonumber": to_number,
                   "math.floor": lambda v: whole(v // 1) if isinstance(v, (int, float)) else whole(v)})
for _library in ("bit", "bit32"):
    FUNCTIONS[_library + ".bxor"] = lambda a, b: (whole(a) ^ whole(b)) & 0xffffffff
    FUNCTIONS[_library + ".band"] = lambda a, b: whole(a) & whole(b) & 0xffffffff
    FUNCTIONS[_library + ".bor"] = lambda a, b: (whole(a) | whole(b)) & 0xffffffff

# how strongly each sign binds; ".." is joined in one go
SIGNS = {"|": 1, "~": 2, "&": 3, "<<": 4, ">>": 4, "..": 5, "+": 6, "-": 6, "*": 7, "/": 7, "//": 7, "%": 7, "^": 9}


def calculate(sign, a, b):
    if sign in "|~&<<>>":
        a, b = whole(a), whole(b)
        if sign in ("<<", ">>"):
            if not 0 <= b < 64:
                raise Stop
            return (a << b) & 0xffffffffffffffff if sign == "<<" else a >> b
        return a | b if sign == "|" else a ^ b if sign == "~" else a & b
    if isinstance(a, bytes) or isinstance(b, bytes):
        a, b = whole(a), whole(b)
    if not all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in (a, b)):
        raise Stop
    try:
        if sign == "^":
            if abs(a) > 1e6 or abs(b) > 64:
                raise Stop
            value = float(a) ** b
        else:
            value = {"+": lambda: a + b, "-": lambda: a - b, "*": lambda: a * b, "/": lambda: a / b,
                     "//": lambda: a // b, "%": lambda: a % b}[sign]()
    except (ZeroDivisionError, OverflowError):
        raise Stop from None
    if isinstance(value, complex) or isinstance(value, int) and abs(value) > 1 << 64:
        raise Stop
    return value
