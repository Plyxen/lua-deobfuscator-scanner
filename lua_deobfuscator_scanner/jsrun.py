"""A small imitation of JavaScript, to see what a script makes of its own texts. See ``little.py`` for what that means.

``undo(code)`` works out loops, functions and the lists of texts of javascript-obfuscator, and gives the calls that the script
wants to make with the texts that it put together for them.
"""
import base64
import binascii
import functools
import hashlib
import json
import math
import re
import urllib.parse

from . import ciphers, jsread
from .little import MAX_LOOK, MAX_STEPS, MAX_TEXT, Enough, Notes, Stop, Unknown, Vague, cost, pattern, quick, shown


class _Null:
    def __repr__(self):
        return "null"


NULL = _Null()
NAN, INFINITY = float("nan"), float("inf")


class Thrown(Exception):
    def __init__(self, value=None):
        super().__init__()
        self.value = value


class Array(list):
    __slots__ = ("more",)
    __hash__ = object.__hash__


class Bytes(Array):
    __slots__ = ()


class Object(dict):
    __slots__ = ("proto",)
    __hash__ = object.__hash__

    def __init__(self, *given, proto=None, **more):
        super().__init__(*given, **more)
        self.proto = proto


class Regex:
    def __init__(self, source, flags):
        self.source, self.flags, self.at, self.done = source, flags, 0, None

    def compiled(self, text):
        if self.done is None:
            source = re.sub(r"\(\?<(?=[A-Za-z_])", "(?P<", self.source).replace("[^]", r"[\s\S]").replace(r"\/", "/").replace(r"\$", "\\$")
            flags = (re.I if "i" in self.flags else 0) | (re.M if "m" in self.flags else 0) | (re.S if "s" in self.flags else 0)
            self.done = pattern(re.sub(r"(?<!\\)\$$", r"\\Z", source) if "m" not in self.flags else source, flags)
        return quick(self.done, text)


class Getter:
    def __init__(self, get):
        self.get = get


class Native:
    """One of the few functions of JavaScript itself that are imitated."""

    def __init__(self, name, run):
        self.name, self.run, self.more = name, run, {}


class Function:
    """A function of the script."""
    __slots__ = ("node", "env", "run", "more", "this", "home")

    def __init__(self, node, env, this=None):
        self.node, self.env, self.this, self.more, self.home = node, env, this, {}, None


class Scope:
    __slots__ = ("names", "up", "top", "this", "given", "home")

    def __init__(self, up, top=None):
        self.names, self.up, self.top = {}, up, top or self
        if top:
            self.this, self.given, self.home = up.this, up.given, up.home


class _Whole:
    """window, globalThis and the like."""


WHOLE = _Whole()
BREAK, CONTINUE = ("break", None), ("continue", None)
_NAMES_OF_ALL = frozenset(("window", "globalThis", "self", "global", "top", "parent", "frames"))


# --- values ---

def is_number(value):
    kind = type(value)
    return kind is int or kind is float


def tidy(value):
    """Numbers are kept whole where they are, as that is how they are written."""
    if type(value) is int:
        return value if -9007199254740992 <= value <= 9007199254740992 else float(value) if abs(value) < 1 << 1023 else INFINITY
    return int(value) if value.is_integer() and abs(value) < 9007199254740992 else value


def text_of(value, depth=0):
    kind = type(value)
    if kind is str:
        return value
    if kind is int:
        return str(value)
    if value is None:
        return "undefined"
    if kind is bool:
        return "true" if value else "false"
    if kind is float:
        if value != value:
            return "NaN"
        if value in (INFINITY, -INFINITY):
            return "Infinity" if value > 0 else "-Infinity"
        raw = repr(value)
        if "e" not in raw:
            return raw[:-2] if raw.endswith(".0") else raw
        digits, power = raw.split("e")
        if -7 <= int(power) < 21:
            return format(value, "f").rstrip("0").rstrip(".") if int(power) > 0 else ("%.*f" % (len(digits.replace(".", "").strip("-")) - 1 - int(power), value))
        return digits + "e" + ("+" if int(power) > 0 else "-") + str(abs(int(power)))
    if isinstance(value, list):
        if depth > 20 or len(value) > 1_000_000:
            raise Vague
        return ",".join(["" if item is None or item is NULL else text_of(item, depth + 1) for item in value])
    if kind is Unknown:
        return "{" + value.path + "}"
    if kind is Function:
        return value.env[1][slice(*value.node[4])]
    if kind is Native:
        return f"function {value.name.rpartition('.')[2]}() {{ [native code] }}"
    if kind is Regex:
        return f"/{value.source}/{value.flags}"
    if kind is Object and "message" in value and "name" in value:
        return f"{text_of(value['name'], depth + 1)}: {text_of(value['message'], depth + 1)}"
    return "null" if value is NULL else "[object Window]" if value is WHOLE else "[object Object]"


_NUMBER = re.compile(r"[+-]?(?:\d+\.?\d*(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?)")


def number_of(value):
    kind = type(value)
    if kind is int or kind is float:
        return value
    if kind is bool:
        return int(value)
    if value is None:
        return NAN
    if value is NULL:
        return 0
    if kind is Unknown:
        raise Vague
    if kind is not str:
        value = text_of(value)
    value = value.strip()
    if not value:
        return 0
    if value[:2].lower() in ("0x", "0b", "0o"):
        try:
            return tidy(int(value, 0))
        except ValueError:
            return NAN
    if _NUMBER.fullmatch(value) and len(value) < 400:
        return tidy(float(value))
    return {"Infinity": INFINITY, "+Infinity": INFINITY, "-Infinity": -INFINITY}.get(value, NAN)


def int32(value):
    if type(value) is not int:
        value = number_of(value)
        if type(value) is float:
            if value != value or value in (INFINITY, -INFINITY):
                return 0
            value = int(value)
    value &= 0xffffffff
    return value - 0x100000000 if value & 0x80000000 else value


def true(value):
    kind = type(value)
    if kind is bool:
        return value
    if kind is int or kind is str:
        return bool(value)
    if value is None or value is NULL:
        return False
    if kind is float:
        return value == value and value != 0
    if kind is Unknown:
        raise Vague
    return True


def same(a, b):
    """``===``"""
    ta, tb = type(a), type(b)
    if ta is Unknown or tb is Unknown:
        raise Vague
    if ta is tb and ta in (str, int, bool) or ta in (int, float) and tb in (int, float):
        return a == b
    return a is b


def alike(a, b):
    """``==``"""
    none_a, none_b = a is None or a is NULL, b is None or b is NULL
    if type(a) is Unknown or type(b) is Unknown:
        raise Vague
    if none_a or none_b:
        return none_a and none_b
    simple = (str, int, float, bool)
    ta, tb = type(a), type(b)
    if ta in simple and tb in simple:
        return a == b if ta is tb else number_of(a) == number_of(b)
    if ta not in simple and tb not in simple:
        return a is b
    a, b = (a if ta in simple else text_of(a)), (b if tb in simple else text_of(b))
    return a == b if type(a) is type(b) else number_of(a) == number_of(b)


def less(a, b):
    if type(a) is str and type(b) is str:
        return a < b
    return number_of(a) < number_of(b)


def _divide(a, b):
    a, b = number_of(a), number_of(b)
    if b == 0:
        return NAN if a == 0 or a != a else INFINITY if (a > 0) == (math.copysign(1, b) > 0) else -INFINITY
    return tidy(a / b)


def _remainder(a, b):
    a, b = number_of(a), number_of(b)
    if type(a) is int and type(b) is int and b:
        return abs(a) % abs(b) if a >= 0 else -(abs(a) % abs(b))
    if b == 0 or a != a or b != b or a in (INFINITY, -INFINITY):
        return NAN
    return tidy(math.fmod(a, b))


def _power(a, b):
    a, b = number_of(a), number_of(b)
    if type(a) is int and type(b) is int and 0 <= b and abs(a).bit_length() * b < 1100:
        return tidy(a ** b)
    try:
        found = float(a) ** b
        return tidy(found) if type(found) is float else NAN
    except (OverflowError, ZeroDivisionError):
        return INFINITY


def _index(text, value, default=0):
    value = default if value is None else number_of(value)
    if value != value:
        return 0
    return len(text) + 1 if value == INFINITY else 0 if value == -INFINITY else int(value)


def _slice(text, a=None, b=None):
    a, b = _index(text, a), _index(text, b, len(text))
    return text[a:b]


def _substring(text, a=None, b=None):
    a, b = max(0, _index(text, a)), max(0, _index(text, b, len(text)))
    return text[min(a, b):max(a, b)]


def _substr(text, a=None, size=None):
    a = _index(text, a)
    a = max(0, len(text) + a) if a < 0 else a
    return text[a:] if size is None else text[a:a + max(0, _index(text, size))]


_DIGITS = "0123456789abcdefghijklmnopqrstuvwxyz"


def parse_int(value=None, base=None):
    if type(value) is Unknown:
        raise Vague
    text = text_of(value).strip()
    base = int32(base) if base is not None else 0
    sign = -1 if text[:1] == "-" else 1
    text = text[1:] if text[:1] in ("-", "+") else text
    if text[:2].lower() == "0x" and base in (0, 16):
        text, base = text[2:], 16
    base = base or 10
    if not 2 <= base <= 36:
        return NAN
    end, digits = 0, _DIGITS[:base]
    lower = text[:400].lower()
    while end < len(lower) and lower[end] in digits:
        end += 1
    return tidy(sign * int(lower[:end], base)) if end else NAN


def parse_float(value=None):
    match = _NUMBER.match(text_of(value).strip())
    return tidy(float(match[0])) if match else NAN


def in_base(value, base=None):
    base = 10 if base is None else int32(base)
    if type(value) is str or base == 10:
        return text_of(value)
    if not 2 <= base <= 36 or value != value or value in (INFINITY, -INFINITY):
        return text_of(value)
    whole, rest, out = int(abs(value)), abs(value) % 1, ""
    while whole:
        whole, digit = divmod(whole, base)
        out = _DIGITS[digit] + out
    out = out or "0"
    if rest:
        out += "."
        for _ in range(52):
            rest *= base
            out += _DIGITS[int(rest)]
            rest %= 1
            if not rest:
                break
    return "-" + out if value < 0 else out


def _atob(value=None):
    text = re.sub(r"[ \t\n\f\r]", "", text_of(value)).rstrip("=")
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), validate=True).decode("latin-1")
    except (binascii.Error, ValueError):
        raise Thrown(Object(name="InvalidCharacterError", message="not base64")) from None


def _unescape(value=None):
    return re.sub(r"%u([0-9a-fA-F]{4})|%([0-9a-fA-F]{2})", lambda m: chr(int(m[1] or m[2], 16)), text_of(value))


def _decode_uri(value=None):
    text = text_of(value)
    if re.search(r"%(?![0-9a-fA-F]{2})", text):
        raise Thrown(Object(name="URIError", message="URI malformed"))
    try:
        return re.sub(r"(?:%[0-9a-fA-F]{2})+", lambda m: bytes.fromhex(m[0].replace("%", "")).decode("utf-8"), text)
    except UnicodeDecodeError:
        raise Thrown(Object(name="URIError", message="URI malformed")) from None


# --- the functions of texts, lists and so on ---

def _replace(run, text, old=None, new=None, every=False):
    if type(old) is Unknown or type(new) is Unknown:
        raise Vague

    def change(match):
        if type(new) in (Function, Native):
            return text_of(run.call(new, [match[0], *match.groups(), match.start(), text]))
        value = text_of(new)
        if "$" not in value:
            return value
        return re.sub(r"\$(?:(\$)|(&)|(\d{1,2}))", lambda m: "$" if m[1] else match[0] if m[2] else
                      (match[int(m[3])] or "") if 0 < int(m[3]) <= match.re.groups else m[0], value)
    if type(old) is Regex:
        found = old.compiled(text).sub(change, text, 0 if "g" in old.flags else 1)
    elif type(new) in (Function, Native) or "$" in text_of(new):
        found = re.sub(re.escape(text_of(old)), change, text, 0 if every else 1)
    else:
        found = text.replace(text_of(old), text_of(new), -1 if every else 1)
    run.notes.pay(len(found))
    return found


def _split(run, text, by=None, most=None):
    if by is None:
        found = [text]
    elif type(by) is Regex:
        found = [part for part in by.compiled(text).split(text)]
        if by.source in ("", "(?:)"):
            found = found[1:-1]
    else:
        by = text_of(by)
        found = text.split(by) if by else list(text)
    run.notes.pay(len(found))
    return Array(found if most is None else found[:int32(most)])


def _match(run, text, old=None):
    old = old if type(old) is Regex else Regex(text_of(old), "")
    if "g" in old.flags:
        return Array([m[0] for m in old.compiled(text).finditer(text)]) or NULL
    return _groups(old.compiled(text).search(text))


def _groups(match):
    if not match:
        return NULL
    found = Array([match[0], *match.groups()])
    found.more = {"index": match.start(), "input": match.string}
    return found


def _exec(run, regex, text=None):
    text = text_of(text)
    repeat = "g" in regex.flags or "y" in regex.flags
    match = regex.compiled(text).search(text, regex.at if repeat else 0)
    if repeat:
        regex.at = match.end() + (match.end() == match.start()) if match else 0
    return _groups(match)


def _pad(front):
    def pad(run, text, size=None, by=" "):
        need = min(int32(size), 100_000) - len(text)
        fill = (text_of(by) * (need // max(1, len(text_of(by))) + 1))[:need] if need > 0 and by else ""
        return fill + text if front else text + fill
    return pad


def _repeat(run, text, times=0):
    times = int32(times)
    if times < 0 or times * len(text) > MAX_TEXT:
        raise Vague
    run.notes.pay(times * len(text))
    return text * times


def _code_at(run, text, i=None):
    i = _index(text, i)
    return ord(text[i]) if 0 <= i < len(text) else NAN


def _char_at(run, text, i=None):
    i = _index(text, i)
    return text[i] if 0 <= i < len(text) else ""


def _at(run, items, i=None):
    i = _index(items, i)
    return items[i] if -len(items) <= i < len(items) else None


_STRING = {
    "charAt": _char_at, "charCodeAt": _code_at, "codePointAt": _code_at, "at": _at, "replace": _replace, "split": _split, "match": _match,
    "replaceAll": lambda run, t, a=None, b=None: _replace(run, t, a, b, True), "repeat": _repeat, "padStart": _pad(True), "padEnd": _pad(False),
    "concat": lambda run, t, *more: t + "".join(map(text_of, more)), "slice": lambda run, t, a=None, b=None: _slice(t, a, b),
    "substring": lambda run, t, a=None, b=None: _substring(t, a, b), "substr": lambda run, t, a=None, b=None: _substr(t, a, b),
    "indexOf": lambda run, t, v=None, at=None: t.find(text_of(v), _index(t, at)), "lastIndexOf": lambda run, t, v=None: t.rfind(text_of(v)),
    "includes": lambda run, t, v=None: text_of(v) in t, "startsWith": lambda run, t, v=None, at=None: t.startswith(text_of(v), _index(t, at)),
    "endsWith": lambda run, t, v=None: t.endswith(text_of(v)), "toLowerCase": lambda run, t: t.lower(), "toUpperCase": lambda run, t: t.upper(),
    "toLocaleLowerCase": lambda run, t: t.lower(), "toLocaleUpperCase": lambda run, t: t.upper(), "normalize": lambda run, t, *_: t,
    "trim": lambda run, t: t.strip(), "trimStart": lambda run, t: t.lstrip(), "trimEnd": lambda run, t: t.rstrip(),
    "toString": lambda run, t, *_: t, "valueOf": lambda run, t: t,
    "search": lambda run, t, v=None: (lambda m: m.start() if m else -1)((v if type(v) is Regex else Regex(text_of(v), "")).compiled(t).search(t)),
    "matchAll": lambda run, t, v=None: Array([_groups(m) for m in v.compiled(t).finditer(t)]),
    "italics": lambda run, t: f"<i>{t}</i>", "bold": lambda run, t: f"<b>{t}</b>", "link": lambda run, t, v=None: f'<a href="{text_of(v)}">{t}</a>',
    "fontcolor": lambda run, t, v=None: f'<font color="{text_of(v)}">{t}</font>',
}


def _splice(run, items, a=None, size=None, *new):
    a = _index(items, a)
    a = max(0, len(items) + a) if a < 0 else min(a, len(items))
    b = len(items) if size is None else a + max(0, _index(items, size))
    out = Array(items[a:b])
    items[a:b] = new
    run.notes.pay(len(items) // 16)
    return out


def _flat(run, items, depth=1):
    out = Array()
    for item in items:
        if isinstance(item, list) and depth > 0:
            out.extend(_flat(run, item, depth - 1))
        else:
            out.append(item)
    run.notes.pay(len(out))
    return out


def _reduce(back):
    def reduce(run, items, change, *first):
        places = range(len(items) - 1, -1, -1) if back else range(len(items))
        places = iter(places)
        value = first[0] if first else items[next(places)]
        for i in places:
            value = run.call(change, [value, items[i], i, items])
        return value
    return reduce


def _sort(run, items, order=None):
    if any(type(item) is Unknown for item in items):
        raise Vague
    if order is None:
        items.sort(key=text_of)
    else:
        items.sort(key=functools.cmp_to_key(lambda a, b: (lambda v: 0 if v != v else (v > 0) - (v < 0))(number_of(run.call(order, [a, b])))))
    return items


def _find(items, value):
    for i, item in enumerate(items):
        if type(item) is not Unknown and same(item, value):
            return i
    return -1


def _array_concat(run, items, *more):
    out = type(items)(items)
    for item in more:
        if isinstance(item, list):
            out.extend(item)
        else:
            out.append(item)
    run.notes.pay(len(out))
    return out


def _pushed(run, items, *new):
    items.extend(new)
    return len(items)


def _put_first(run, items, *new):
    items[0:0] = new
    run.notes.pay(len(items) // 16)
    return len(items)


def _array_join(run, items, by=None):
    found = ("," if by is None else text_of(by)).join(["" if v is None or v is NULL else v if type(v) is str else text_of(v) for v in items])
    run.notes.pay(len(found))
    return found


def _bytes_text(run, items, how=None, a=None, b=None):
    if type(items) is not Bytes:
        return _array_join(run, items)
    data = bytes([int32(v) & 255 for v in items[_index(items, a):_index(items, b, len(items))]])
    how = "utf8" if how is None else text_of(how).lower()
    if how == "hex":
        return data.hex()
    if how == "base64":
        return base64.b64encode(data).decode()
    return data.decode({"utf16le": "utf-16-le", "ucs2": "utf-16-le", "latin1": "latin-1", "binary": "latin-1", "ascii": "latin-1"}.get(how, "utf-8"), "replace")


def _kept(test):
    def each(run, items, change, *_):
        return test(run, items, lambda v, i: run.call(change, [v, i, items]))
    return each


_ARRAY = {
    "push": _pushed, "pop": lambda run, a: a.pop() if a else None, "unshift": _put_first, "splice": _splice, "join": _array_join,
    "shift": lambda run, a: a.pop(0) if a else None, "concat": _array_concat, "slice": lambda run, a, x=None, y=None: type(a)(_slice(a, x, y)),
    "reverse": lambda run, a: a.reverse() or a, "indexOf": lambda run, a, v=None, *_: _find(a, v), "includes": lambda run, a, v=None: _find(a, v) >= 0,
    "lastIndexOf": lambda run, a, v=None: next((i for i in range(len(a) - 1, -1, -1) if same(a[i], v)), -1), "at": _at, "flat": _flat, "sort": _sort,
    "map": _kept(lambda run, a, f: Array([f(v, i) for i, v in enumerate(a)])), "filter": _kept(lambda run, a, f: Array([v for i, v in enumerate(a) if true(f(v, i))])),
    "forEach": _kept(lambda run, a, f: [f(v, i) for i, v in enumerate(a)] and None), "some": _kept(lambda run, a, f: any(true(f(v, i)) for i, v in enumerate(a))),
    "every": _kept(lambda run, a, f: all(true(f(v, i)) for i, v in enumerate(a))), "find": _kept(lambda run, a, f: next((v for i, v in enumerate(a) if true(f(v, i))), None)),
    "findIndex": _kept(lambda run, a, f: next((i for i, v in enumerate(a) if true(f(v, i))), -1)), "reduce": _reduce(False), "reduceRight": _reduce(True),
    "flatMap": _kept(lambda run, a, f: _flat(run, [f(v, i) for i, v in enumerate(a)])), "keys": lambda run, a: Array(range(len(a))), "values": lambda run, a: Array(a),
    "entries": lambda run, a: Array(Array(p) for p in enumerate(a)), "toString": _bytes_text, "valueOf": lambda run, a: a,
    "fill": lambda run, a, v=None: a.__setitem__(slice(None), [v] * len(a)) or a, "subarray": lambda run, a, x=None, y=None: type(a)(_slice(a, x, y)),
}


def _bound(run, function, this=None, *first):
    return Native("bound", lambda run, _, *args: run.call(function, [*first, *args], this))


_FUNCTION = {
    "call": lambda run, f, this=None, *args: run.call(f, list(args), this),
    "apply": lambda run, f, this=None, args=None: run.call(f, list(args) if isinstance(args, list) else [], this),
    "bind": _bound, "toString": lambda run, f: text_of(f),
}
_NUMBERS = {"toString": lambda run, v, base=None: in_base(v, base), "valueOf": lambda run, v: v,
            "toFixed": lambda run, v, n=0: "%.*f" % (min(20, int32(n)), v)}
_REGEX = {"test": lambda run, r, t=None: _exec(run, r, t) is not NULL, "exec": _exec, "toString": lambda run, r: text_of(r)}
_OBJECT = {"hasOwnProperty": lambda run, o, key=None: text_of(key) in o, "toString": lambda run, o: text_of(o), "valueOf": lambda run, o: o}


def _methods(value):
    kind = type(value)
    return _STRING if kind is str else _ARRAY if isinstance(value, list) else _FUNCTION if kind in (Function, Native) else \
        _NUMBERS if kind in (int, float, bool) else _REGEX if kind is Regex else _OBJECT


def _from_json(value):
    if isinstance(value, dict):
        return Object({k: _from_json(v) for k, v in value.items()})
    if isinstance(value, list):
        return Array(map(_from_json, value))
    return NULL if value is None else value


def _to_json(value, depth=0):
    if depth > 20 or type(value) is Unknown:
        raise Vague
    if isinstance(value, list):
        return [_to_json(v, depth + 1) for v in value]
    if isinstance(value, dict):
        return {k: _to_json(v, depth + 1) for k, v in value.items() if v is not None}
    return None if value is None or value is NULL else value if type(value) in (str, int, float, bool) else {}


def _parse_json(value=None, *_):
    try:
        return _from_json(json.loads(text_of(value)))
    except (ValueError, RecursionError):
        raise Thrown(Object(name="SyntaxError", message="JSON")) from None


def _keys(value=None):
    if type(value) is Unknown or value is WHOLE:
        raise Vague
    return Array(map(str, range(len(value)))) if isinstance(value, (list, str)) else Array(value if isinstance(value, dict) else [])


def _some_bytes(value=None, how=None, *_):
    if type(value) is str:
        how = "utf8" if how is None else text_of(how).lower()
        if how in ("base64", "base64url"):
            value = re.sub(r"[^A-Za-z0-9+/]", "", value.replace("-", "+").replace("_", "/"))
            return Bytes(base64.b64decode(value[:len(value) - (len(value) % 4 == 1)] + "=" * (-len(value) % 4)))
        if how == "hex":
            return Bytes(bytes.fromhex(re.match(r"(?:[0-9a-fA-F]{2})*", value)[0]))
        return Bytes(value.encode({"utf16le": "utf-16-le", "ucs2": "utf-16-le", "latin1": "latin-1", "binary": "latin-1"}.get(how, "utf-8"), "replace"))
    if isinstance(value, list):
        return Bytes(int32(v) & 255 for v in value)
    if type(value) is int and 0 <= value <= 1_000_000:
        return Bytes([0] * value)
    raise Vague


def _array(*given):
    if len(given) == 1 and type(given[0]) is int:
        if given[0] > 1_000_000 or given[0] < 0:
            raise Vague
        return Array([None] * given[0])
    return Array(given)


def _array_from(run, value=None, change=None):
    if isinstance(value, dict) and type(value.get("length")) is int and value["length"] <= 100_000:
        value = [None] * value["length"]
    if not isinstance(value, (str, list)):
        raise Vague
    return Array(value) if change is None else Array([run.call(change, [v, i]) for i, v in enumerate(value)])


def _codes(*codes):
    return "".join([chr(int32(c) & 0xffff) for c in codes])


def _assign(target=None, *more):
    for item in more:
        if isinstance(item, dict):
            target.update(item)
    return target


def _simple(function):
    return lambda run, this, *args: function(*args)


def _error(name):
    return lambda run, this, message="", *_: Object(name=name, message=message)


def _math(function):
    def run(run, this, *args):
        value = function(*[number_of(a) for a in args])
        return tidy(value) if type(value) in (int, float) else value
    return run


def _round_down(v):
    return v if v != v or v in (INFINITY, -INFINITY) else math.floor(v)


def _natives():
    found = {}

    def add(name, run):
        owner, _, last = name.rpartition(".")
        native = Native(name, run)
        if owner:
            found[owner].more[last] = native
        else:
            found[name] = native

    add("String", lambda run, this, v="", *_: text_of(v))
    add("String.fromCharCode", _simple(_codes))
    add("String.fromCodePoint", _simple(lambda *c: "".join([chr(int32(v) % 0x110000) for v in c])))
    add("Number", _simple(lambda v=0, *_: number_of(v)))
    add("Boolean", _simple(lambda v=False, *_: true(v)))
    for name in ("parseInt", "Number.parseInt"):
        add(name, _simple(lambda v=None, base=None, *_: parse_int(v, base)))
    for name in ("parseFloat", "Number.parseFloat"):
        add(name, _simple(lambda v=None, *_: parse_float(v)))
    for name in ("isNaN", "Number.isNaN"):
        add(name, _simple(lambda v=None, *_: number_of(v) != number_of(v)))
    add("Number.isInteger", _simple(lambda v=None, *_: type(v) is int))
    add("isFinite", _simple(lambda v=None, *_: abs(number_of(v)) < INFINITY))
    add("Array", _simple(_array))
    add("Array.isArray", _simple(lambda v=None, *_: isinstance(v, list)))
    add("Array.from", lambda run, this, *a: _array_from(run, *a))
    add("Array.of", _simple(lambda *a: Array(a)))
    add("Object", _simple(lambda v=None, *_: Object() if v is None or v is NULL else v))
    add("Object.keys", _simple(_keys))
    add("Object.getOwnPropertyNames", _simple(_keys))
    add("Object.values", _simple(lambda v=None, *_: Array(v.values() if isinstance(v, dict) else v)))
    add("Object.entries", _simple(lambda v=None, *_: Array(Array(p) for p in v.items())))
    add("Object.assign", _simple(_assign))
    add("Object.freeze", _simple(lambda v=None, *_: v))
    add("Object.create", _simple(lambda v=None, *_: Object(proto=v if isinstance(v, dict) else None)))
    add("Object.fromEntries", _simple(lambda v=None, *_: Object({text_of(p[0]): p[1] for p in v})))
    for name, run in (("atob", _atob), ("unescape", _unescape), ("decodeURIComponent", _decode_uri), ("decodeURI", _decode_uri)):
        add(name, _simple(lambda v=None, *_, run=run: run(v)))
    add("btoa", _simple(lambda v=None, *_: base64.b64encode(text_of(v).encode("latin-1")).decode()))
    add("encodeURIComponent", _simple(lambda v=None, *_: urllib.parse.quote(text_of(v), safe="!'()*~-_.", errors="replace")))
    add("encodeURI", _simple(lambda v=None, *_: urllib.parse.quote(text_of(v), safe="!'()*~-_.;,/?:@&=+$#", errors="replace")))
    add("escape", _simple(lambda v=None, *_: "".join(c if c.isascii() and (c.isalnum() or c in "@*_+-./") else "%%%02X" % ord(c) if ord(c) < 256 else
                                                     "%%u%04X" % ord(c) for c in text_of(v))))
    add("RegExp", _simple(lambda v="", flags="", *_: Regex(v.source if type(v) is Regex else text_of(v), text_of(flags))))
    add("Buffer", _simple(_some_bytes))
    for name in ("Buffer.from", "Buffer.alloc"):
        add(name, _simple(_some_bytes))
    add("Buffer.concat", _simple(lambda v=None, *_: Bytes([x for part in v for x in part])))
    add("Uint8Array", _simple(lambda v=0, *_: Bytes([0] * v) if type(v) is int and v <= 1_000_000 else _some_bytes(v)))
    add("Uint8Array.from", lambda run, this, *a: Bytes(int32(v) & 255 for v in _array_from(run, *a)))
    add("JSON", _simple(lambda *_: None))
    add("JSON.parse", _simple(_parse_json))
    add("JSON.stringify", _simple(lambda v=None, *_: json.dumps(_to_json(v), ensure_ascii=False, separators=(",", ":"))))
    add("Math", _simple(lambda *_: None))
    for name, run in (("floor", _round_down), ("ceil", lambda v: -_round_down(-v)), ("round", lambda v: _round_down(v + 0.5)), ("abs", abs), ("trunc", lambda v: int32(v) if abs(v) < 1 << 31 else math.trunc(v)),
                      ("min", lambda *v: min(v, default=INFINITY)), ("max", lambda *v: max(v, default=-INFINITY)), ("pow", _power), ("sqrt", lambda v: math.sqrt(v) if v >= 0 else NAN),
                      ("sin", math.sin), ("cos", math.cos), ("log", lambda v: math.log(v) if v > 0 else NAN), ("sign", lambda v: (v > 0) - (v < 0)),
                      ("imul", lambda a, b: int32(int32(a) * int32(b)))):
        add("Math." + name, _math(run))
    found["Math"].more["PI"] = math.pi
    for name in ("Error", "TypeError", "RangeError", "SyntaxError", "ReferenceError", "EvalError"):
        add(name, _error(name))
    add("Function", lambda run, this, *args: run.make(args))
    add("eval", lambda run, this, code=None, *_: run.inside(code, True) if type(code) is str else code)
    for name in ("setTimeout", "setInterval", "setImmediate", "execScript"):
        add(name, lambda run, this, *args, name=name: run.later(name, list(args)))
    return found


_ALL = _natives()
_FIXED = {"undefined": None, "NaN": NAN, "Infinity": INFINITY}
_MAKERS = {str: "String", int: "Number", float: "Number", bool: "Boolean", Array: "Array", Bytes: "Array", Function: "Function", Native: "Function", Regex: "RegExp"}


# --- crypto of Node.js, and CryptoJS ---

_CIPHER = re.compile(r"(aes)-?(128|192|256)(?:-(cbc|ecb|ctr|gcm))?|(des)-(?:(ede3|ede)-?)?(cbc|ecb)?")
_CRYPTO = re.compile(r"(?:^|\.)(createDecipher(?:iv)?|createHash|scryptSync|pbkdf2Sync)$|"
                     r"\.(AES|DES|TripleDES)\.decrypt$|\.enc\.(\w+)\.(parse|stringify)$|CryptoJS\S*\.(MD5|SHA1|SHA256|SHA512)$|crypto-js\S*\.(MD5|SHA1|SHA256|SHA512)$", re.I)


def _raw(value, how=None):
    if type(value) is Object and "words" in value:
        value = value["words"]
    if type(value) not in (str, Bytes, Array):
        raise Vague
    if type(value) is Bytes:
        try:
            return bytes(value)
        except (TypeError, ValueError):
            pass
    return bytes(_some_bytes(value, how))


def _native(name):
    return lambda run: Native(name, lambda _, this, *args: run(*args))


def _words(run, data):
    """What CryptoJS calls a WordArray."""
    made = Object(words=Bytes(data), sigBytes=len(data))
    made["toString"] = _native("toString")(lambda how=None: _bytes_text(run, made["words"], shown(how, text_of).rpartition(".")[2] if how is not None else "hex"))
    return made


def _decipher(run, name, key, iv):
    found = _CIPHER.fullmatch(name.lower())
    if not found:
        raise Vague
    sort, mode = found[1] or found[4], found[3] or found[6] or "cbc"
    state = {"data": b"", "given": 0, "padding": "pkcs7"}

    def give(data, how):
        run.notes.pay(len(data))
        run.notes.unlocked(data)
        return Bytes(data) if how is None else _bytes_text(run, Bytes(data), how)

    def update(data=None, how=None, out=None):
        state["data"] += _raw(data, how)
        run.notes.decrypting(sort, len(state["data"]))
        try:
            plain = ciphers.decrypt(sort, mode, key, iv, state["data"], state["padding"])
        except ciphers.Wrong:  # maybe more is coming
            size = 16 if sort == "aes" else 8
            plain = ciphers.decrypt(sort, mode, key, iv, state["data"][:len(state["data"]) // size * size], "none")
        plain, state["given"] = plain[state["given"]:], len(plain)
        return give(plain, out)

    made = Object(update=_native("update")(update), final=_native("final")(lambda how=None: give(b"", how)))
    for other in ("setAuthTag", "setAAD"):
        made[other] = _native(other)(lambda *_: made)
    made["setAutoPadding"] = _native("setAutoPadding")(lambda on=True, *_: state.update(padding="pkcs7" if on else "none") or made)
    return made


def _hash(run, sort):
    state = hashlib.new(sort)

    def digest(how=None):
        return Bytes(state.digest()) if how is None else _bytes_text(run, Bytes(state.digest()), how)

    made = Object(digest=_native("digest")(digest))

    def update(data=None, how=None):
        data = _raw(data, how)
        run.notes.spend(2000 + 10 * len(data))
        state.update(data)
        return made

    made["update"] = _native("update")(update)
    return made


def _crypto(run, path, args):
    """The result of a function that decrypts or makes a key, or None when ``path`` is something else."""
    found = _CRYPTO.search(path)
    if not found:
        return None
    run.notes.spend(3000 + 10 * sum([len(arg) for arg in args if isinstance(arg, (str, list))]))
    if found[3]:
        how, value = found[3].lower(), args[0]
        return _words(run, _raw(value, how)) if found[4] == "parse" else _bytes_text(run, Bytes(_raw(value)), how)
    if found[5] or found[6]:
        return _words(run, hashlib.new((found[5] or found[6]).lower(), _raw(args[0])).digest())
    if found[2]:
        data, key, more = args[0], args[1], args[2] if len(args) > 2 and type(args[2]) is Object else {}
        data = _raw(data.get("ciphertext") if type(data) is Object else data, "base64")
        sort = "aes" if found[2].lower() == "aes" else "des"
        run.notes.decrypting(sort, len(data))
        if type(key) is str:
            if sort != "aes":
                raise Vague
            plain = ciphers.openssl(data, key.encode("utf-8"))
        else:
            mode, padding = (shown(more[name], text_of).rpartition(".")[2].lower() if name in more else usual for name, usual in (("mode", "cbc"), ("padding", "pkcs7")))
            plain = ciphers.decrypt(sort, mode, _raw(key), _raw(more["iv"]) if "iv" in more else b"", data, {"nopadding": "none", "zeropadding": "zeros"}.get(padding, padding))
        run.notes.unlocked(plain)
        return _words(run, plain)
    name = found[1].lower()
    if name == "createhash":
        return _hash(run, text_of(args[0]).lower().replace("-", ""))
    if name == "scryptsync":
        cost_, block, times = (int32(args[3].get(a, args[3].get(b, usual))) if len(args) > 3 and type(args[3]) is Object else usual
                               for a, b, usual in (("N", "cost", 16384), ("r", "blockSize", 8), ("p", "parallelization", 1)))
        if cost_ * block * times > 1 << 18 or int32(args[2]) > 1024:
            raise Vague
        run.notes.spend(3 * MAX_TEXT)
        return Bytes(hashlib.scrypt(_raw(args[0]), salt=_raw(args[1]), n=cost_, r=block, p=times, dklen=int32(args[2]), maxmem=1 << 28))
    if name == "pbkdf2sync":
        rounds, size = int32(args[2]), int32(args[3])
        run.notes.spend(max(0, rounds) * 40)
        return Bytes(ciphers.slow_key(text_of(args[4]).lower().replace("-", "") if len(args) > 4 else "sha1", _raw(args[0]), _raw(args[1]), rounds, size))
    sort = text_of(args[0])
    if name == "createdecipheriv":
        return _decipher(run, sort, _raw(args[1]), _raw(args[2]) if args[2] is not None and args[2] is not NULL else b"")
    size = _CIPHER.fullmatch(sort.lower())
    if not size or not size[1]:
        raise Vague
    both = ciphers.key_from_password(_raw(args[1]), b"", int(size[2]) // 8 + 16)
    return _decipher(run, sort, both[:-16], both[-16:])


# --- the decoders of javascript-obfuscator ---

_ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/"
_STANDARD = bytes.maketrans(_ALPHABET.encode(), b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")


def _swapped(text):
    """Base64 where small and big letters have changed places."""
    data = text.split("=")[0].encode("ascii").translate(_STANDARD)
    data = data[:len(data) - (len(data) % 4 == 1)]
    return base64.b64decode(data + b"=" * (-len(data) % 4), validate=True).decode("utf-8")


@functools.lru_cache(1000)
def _order(key):
    order, j = list(range(256)), 0
    for i in range(256):
        j = (j + order[i] + ord(key[i % len(key)])) & 255
        order[i], order[j] = order[j], order[i]
    return order


def _rc4(text, key):
    order, i, j, out = _order(key)[:], 0, 0, []
    for c in _swapped(text):
        i = (i + 1) & 255
        a = order[i]
        j = (j + a) & 255
        order[i], order[j] = b, a = order[j], a
        out.append(chr(ord(c) ^ order[(a + b) & 255]))
    return "".join(out)


_WELL_KNOWN = {1: _swapped, 2: _rc4}


def _is_readable(text):
    """A text list that is not in its right order yet gives letters without any sense."""
    odd = sum([c < " " and c not in "\t\r\n" or "\x7e" < c < "\u0100" for c in text[:300]])
    return odd <= 0.1 * min(300, len(text))


# --- running ---

#: Code that nobody thought of. It ends one part of the script and not all of the work.
_MISTAKES = (Thrown, Vague, ArithmeticError, AttributeError, LookupError, RuntimeError, TypeError, ValueError)


class _Run:
    """One script and the scripts inside it."""

    def __init__(self, notes=None):
        self.notes = notes or Notes()
        self.top = Scope(None)
        self.top.this, self.top.given, self.top.home = WHOLE, Array(), None
        self.functions, self.used, self.code = [], set(), ""
        self.depth = self.guess = 0
        self.outside = 0      # how often something unknown was used
        self.whole = True
        self.proved = {}      # function: how often a well-known decoder gave the same, or None when it does not
        self.asked = {}       # function: how often it was called with fixed values, and how often that gave a text

    # --- names and members ---

    def look(self, name):
        if name in _FIXED:
            return _FIXED[name]
        if name in _NAMES_OF_ALL:
            return WHOLE
        return _ALL.get(name) or Unknown(name)

    def get(self, value, key):
        kind = type(value)
        if kind is Unknown:
            return self.beyond(value, key)
        if value is None or value is NULL:
            raise Thrown(Object(name="TypeError", message="undefined"))
        if type(key) is int and kind is not Object:
            if kind is str or isinstance(value, list):
                return value[key] if 0 <= key < len(value) else None
        if type(key) is Unknown:
            raise Vague
        if kind is not Object:
            if key == "length":
                if kind is str or isinstance(value, list):
                    return len(value)
                if kind is Function:
                    return len(value.node[2])
            if type(key) is not str:
                key = text_of(key)
            if (kind is str or isinstance(value, list)) and key.isdigit():
                return self.get(value, int(key)) if len(key) < 12 else None
            if value is WHOLE:
                return self.top.names[key] if key in self.top.names else self.look(key)
            if kind in (Function, Native) or kind is Array and hasattr(value, "more"):
                if key in value.more:
                    return value.more[key]
                if key == "prototype" and kind is Function:
                    value.more[key] = Object({"constructor": value})
                    return value.more[key]
                if key == "name":
                    return value.node[1] if kind is Function else value.name
                if key == "prototype":
                    return Object({name: Native(name, lambda run, this, *a, f=f: f(run, this, *a)) for name, f in {
                        "String": _STRING, "Array": _ARRAY, "Function": _FUNCTION, "Object": _OBJECT}.get(getattr(value, "name", ""), {}).items()})
            if kind is Regex and key in ("source", "flags", "lastIndex"):
                return {"source": value.source, "flags": value.flags, "lastIndex": value.at}[key]
        else:
            if type(key) is not str:
                key = text_of(key)
            holder = value
            for _ in range(50):
                if key in holder:
                    found = dict.__getitem__(holder, key)
                    return self.call(found.get, [], value) if type(found) is Getter else found
                holder = holder.proto
                if holder is None:
                    break
        if key == "constructor":
            return _ALL[_MAKERS.get(kind, "Object")]
        method = _methods(value).get(key)
        if method:
            return Native("?." + key, lambda run, this, *args, method=method, value=value: method(run, value if this is None else this, *args))
        return None

    def beyond(self, value, key):
        name = text_of(key) if type(key) is not Unknown else f"[{key.path}]" if key.text else "?"
        return Unknown(f"{value.path}.{name}" if value.path else name, value.text)

    def put(self, value, key, new):
        kind = type(value)
        if kind is Unknown:
            if type(new) is str or type(new) is Unknown and new.text:
                self.notes.add(f"{self.beyond(value, key).path} = {shown(new, text_of)}")
            return
        if type(key) is Unknown:
            return
        if kind is Object:
            value[key if type(key) is str else text_of(key)] = new
        elif isinstance(value, list):
            if type(key) is str and key.isdigit() and len(key) < 9:
                key = int(key)
            if type(key) is int:
                if key < len(value) and key >= 0:
                    value[key] = new
                elif 0 <= key < len(value) + 100_000:
                    self.notes.pay(key - len(value))
                    value.extend([None] * (key - len(value)))
                    value.append(new)
            elif key == "length" and type(new) is int:
                del value[max(0, new):]
        elif value is WHOLE:
            self.top.names[text_of(key)] = new
        elif kind in (Function, Native) and value not in _ALL.values():
            value.more[text_of(key)] = new
        elif kind is Regex and key == "lastIndex":
            value.at = int32(new)

    # --- calls ---

    def call(self, function, args, this=None, made=False):
        kind = type(function)
        if kind is Function:
            return self.enter(function, args, this)
        if kind is Native:
            self.notes.call(function.name, *args)
            try:
                found = function.run(self, this, *args)
                if type(found) is str or isinstance(found, list):
                    self.notes.pay(len(found))
                return found
            except (Vague, TypeError, ValueError, IndexError, KeyError, AttributeError, OverflowError, ZeroDivisionError):
                return self.unknown_call(Unknown(function.name), args)
        if kind is Unknown:
            if args:
                try:
                    found = _crypto(self, function.path, args)
                    if found is not None:
                        return found
                except (Vague, ArithmeticError, AttributeError, LookupError, TypeError, ValueError):
                    pass
            return self.unknown_call(function, args, made)
        raise Thrown(Object(name="TypeError", message="not a function"))

    def unknown_call(self, function, args, made=False):
        self.outside += 1
        if function.path.startswith("_0x") and args and not self.guess:  # a decoder that is not in this file
            self.asked.setdefault(function.path, [0, 0])[0] += 1
        texts = [shown(a, lambda v: text_of(v)[:200] if type(v) in (int, float, bool) or isinstance(v, list) else "..." if v is not None else "undefined") for a in args[:50]]
        path = ("new " if made else "") + function.path + "(" + ", ".join(texts) + ")"
        text = function.text or any(type(a) is str and a or type(a) is Unknown and a.text or isinstance(a, list) and a for a in args)
        if text:
            self.notes.add(path)
        for arg in args:
            if type(arg) is Bytes and len(arg) > 200:
                self.notes.spend(10 * len(arg))
                self.notes.keep(arg)
        for arg in args:  # what should be called later
            for one in list(arg.values()) if type(arg) is Object else [arg]:
                if type(one) is Function and id(one.node) not in self.used:
                    self.guessed(one)
        if len(path) > 600:
            path = path[:600] + "..."
        return Unknown(path, bool(text))

    def guessed(self, function):
        """Look into a function without knowing what it is given."""
        self.guess += 1
        notes, limit = self.notes, self.notes.limit
        notes.limit = min(limit, notes.steps + MAX_LOOK // self.guess)
        try:
            if self.guess < 12:
                self.enter(function, [Unknown("?") for _ in function.node[2]], Unknown("this"))
        except Enough:
            if notes.steps > limit:
                raise
        except _MISTAKES:
            pass
        finally:
            self.guess -= 1
            notes.limit = limit

    def shortcut(self, function, args):
        """What a decoder of javascript-obfuscator gives, once it has shown that it is one, or None."""
        node = function.node
        proved = self.proved.get(id(node), 0)
        if proved is None or len(args) != len(node[2]) or not all([type(a) is str for a in args]):
            return None
        if not proved and "charCodeAt" not in function.env[1][slice(*node[4])]:
            self.proved[id(node)] = None
            return None
        try:
            known = _WELL_KNOWN[len(args)](*args)
        except (ValueError, ZeroDivisionError):
            return None
        if proved < 3:
            self.proved[id(node)] = -100
            try:
                same_text = self.enter(function, args) == known
            except Thrown:
                same_text = False
            self.proved[id(node)] = proved + 1 if same_text else None
            return known if same_text else None
        return known

    def enter(self, function, args, this=None):
        self.notes.step()
        if 0 < len(args) < 3 and type(args[0]) is str and self.proved.get(id(function.node), 0) != -100:
            found = self.shortcut(function, args)
            if found is not None:
                return found
        self.depth += 1
        if self.depth > 60:
            self.depth -= 1
            raise Thrown(Object(name="RangeError", message="Maximum call stack size exceeded"))
        try:
            node, up = function.node, function.env[0]
            self.used.add(id(node))
            scope = Scope(up)
            if node[5]:
                scope.this, scope.given, scope.home = up.this, up.given, up.home
            else:
                scope.this, scope.given, scope.home = this, Array(args), function.home
                if node[6]:
                    scope.names[node[1]] = function
            names = scope.names
            for i, (name, bind) in enumerate(function.run[0]):
                if name:
                    names[name] = args[i] if i < len(args) else None
                else:
                    bind(scope, args, i)
            result = function.run[1](scope)
            value = result[1] if result is not None and result[0] == "return" else None
        finally:
            self.depth -= 1
        if type(value) is str and 3 < len(value) and value not in self.notes.lines and _is_readable(value):
            self.notes.add(value)
        if args and not self.guess and all([type(a) in (int, str) for a in args]):
            tally = self.asked.setdefault(node[1], [0, 0])
            tally[0] += 1
            tally[1] += type(value) in (str, int)
        return value

    def create(self, function, args):
        if type(function) is Function:
            above = self.get(function, "prototype")
            this = Object(proto=above if type(above) is Object else None)
            found = self.build(function, args, this)
            return found if type(found) in (Object, Array, Function, Unknown) else this
        return self.call(function, args, None, True)

    def build(self, function, args, this):
        """Run what makes a new object, for a class with what it is based on."""
        if function.home:
            up, fields, own = function.home
            if not own and type(up) is Function:
                self.build(up, args, this)
            for key, value in fields:
                this[key] = value(this)
        return self.enter(function, args, this)

    def later(self, name, args):
        if args and type(args[0]) is str:
            self.inside(args[0], False)
        return self.unknown_call(Unknown(name), args)

    # --- scripts inside of scripts ---

    def make(self, args):
        """``Function("a", "b", "return a + b")``"""
        if any(type(a) is Unknown for a in args):
            raise Vague
        args = [text_of(a) for a in args]
        body = args[-1] if args else ""
        self.notes.add(body)
        code = f"(function({','.join(args[:-1])}){{{body}\n}})"
        return self.inside(code, True)

    def inside(self, code, note):
        if note and len(code) > 3 and not code.startswith("(function("):
            self.notes.add(code)
        self.depth += 5
        try:
            if self.depth > 60:
                raise Vague
            return self.script(code)
        finally:
            self.depth -= 5

    def script(self, code):
        try:
            tree, whole = jsread.parse(code)
        except (Stop, RecursionError):
            self.whole = False
            return None
        self.whole = self.whole and whole
        run = _Maker(self, code).statements(tree, True)
        return run(self.top)

    def left(self):
        """Look into the functions that were never used."""
        i = 0
        self.notes.limit = MAX_STEPS
        while i < len(self.functions):
            function = self.functions[i]
            i += 1
            if id(function.node) not in self.used:
                self.guess = 0
                self.guessed(function)


def _plus(notes):
    def plus(a, b):
        ta, tb = type(a), type(b)
        if ta is str and tb is str:
            notes.pay(len(a) + len(b))
            return a + b
        if ta is int and tb is int:
            return tidy(a + b)
        if ta is Unknown or tb is Unknown:
            if ta is str or tb is str or ta is Unknown and a.text or tb is Unknown and b.text:
                parts = [v if type(v) is str else v.path if type(v) is Unknown and v.text else text_of(v) for v in (a, b)]
                return Unknown("".join(parts), True)
            return Unknown(f"{shown(a, text_of)}+{shown(b, text_of)}")
        numbers = (int, float, bool)
        if (ta in numbers or a is None or a is NULL) and (tb in numbers or b is None or b is NULL):
            return tidy(number_of(a) + number_of(b))
        _heavy(notes, a)
        _heavy(notes, b)
        a, b = text_of(a), text_of(b)
        notes.pay(len(a) + len(b))
        return a + b
    return plus


def _is_in(run):
    def inside(key, value):
        if type(value) is Unknown or value is WHOLE:
            raise Vague
        return text_of(key) in value if isinstance(value, dict) else run.get(value, key) is not None
    return inside


def _instance(a, b):
    raise Vague


def _heavy(notes, value):
    """Long texts and lists are work for a sign such as ``==`` too."""
    if (type(value) is str or isinstance(value, list)) and len(value) > 1000:
        notes.pay((60 if isinstance(value, list) else 10) * len(value))


def _long(function, notes):
    def counted(a, b):
        if type(a) is not int:
            _heavy(notes, a)
        if type(b) is not int:
            _heavy(notes, b)
        return function(a, b)
    return counted


def _known(function):
    """The same with an ``Unknown`` for everything that cannot be worked out."""
    def safe(a, b):
        try:
            return function(a, b)
        except Vague:
            return Unknown("?")
    return safe


_SIGNS = {
    "-": lambda a, b: tidy(number_of(a) - number_of(b)), "*": lambda a, b: tidy(number_of(a) * number_of(b)), "/": _divide, "%": _remainder, "**": _power,
    "&": lambda a, b: int32(int32(a) & int32(b)), "|": lambda a, b: int32(int32(a) | int32(b)), "^": lambda a, b: int32(int32(a) ^ int32(b)),
    "<<": lambda a, b: int32(int32(a) << (int32(b) & 31)), ">>": lambda a, b: int32(a) >> (int32(b) & 31), ">>>": lambda a, b: (int32(a) & 0xffffffff) >> (int32(b) & 31),
    "==": alike, "!=": lambda a, b: not alike(a, b), "===": same, "!==": lambda a, b: not same(a, b), "<": less, ">": lambda a, b: less(b, a),
    "<=": lambda a, b: a <= b if type(a) is str and type(b) is str else number_of(a) <= number_of(b), "instanceof": _instance,
    ">=": lambda a, b: a >= b if type(a) is str and type(b) is str else number_of(a) >= number_of(b),
}
_SIGNS = {sign: _known(function) for sign, function in _SIGNS.items()}


class _Maker:
    """Makes Python functions, which take the names that are known, out of the tree of a script."""

    def __init__(self, run, code):
        self.run, self.code = run, code
        self.signs = {**_SIGNS, **{sign: _long(function, run.notes) for sign, function in _SIGNS.items()}, "+": _plus(run.notes), "in": _known(_is_in(run))}

    def of(self, node):
        return getattr(self, "x_" + node[0])(node)

    # --- statements ---

    def statements(self, nodes, top=False):
        run = self.run
        first = [(node[1], self.function(node[2])) for node in nodes if node[0] == "function"]
        rest = [(self.of(node), node[0] == "expr") for node in nodes if node[0] != "function"]

        def go(scope):
            names = scope.names
            for name, make in first:
                names[name] = make(scope)
            for do, _ in rest:
                result = do(scope)
                if result is not None:
                    return result
            return None

        def go_on(scope):
            """A mistake, or something unknown, does not end the whole script here."""
            last = None
            for name, make in first:
                scope.names[name] = make(scope)
            for do, keep in rest:
                try:
                    result = do(scope)
                    last = result[1] if keep and result else last
                except _MISTAKES:
                    last = None
            return last
        if top:
            rest = [(self.valued(node) if node[0] == "expr" else self.of(node), node[0] == "expr") for node in nodes if node[0] != "function"]
            return go_on
        if len(rest) == 1 and not first:
            return rest[0][0]
        return go

    def valued(self, node):
        value = self.of(node[1])
        return lambda scope: ("value", value(scope))

    def x_block(self, node):
        go = self.statements(node[1])
        if not any(n[0] == "var" and n[1] == "let" or n[0] == "function" for n in node[1]):
            return go
        return lambda scope: go(Scope(scope, scope.top))

    def x_expr(self, node):
        value = self.of(node[1])

        def go(scope):
            value(scope)
        return go

    def x_var(self, node):
        whole = node[1] == "var"
        parts = []
        for target, value in node[2]:
            if value is None and target[0] == "id" and whole:
                parts.append((self.declare(target[1]), None))
            else:
                parts.append((self.bind(target, whole), self.of(value) if value else lambda scope: None))
        if len(parts) == 1:
            bind, value = parts[0]
            return (lambda scope: bind(scope, value(scope))) if value else bind

        def go(scope):
            for bind, value in parts:
                if value:
                    bind(scope, value(scope))
                else:
                    bind(scope)
        return go

    def declare(self, name):
        def go(scope):
            scope.top.names.setdefault(name, None)
        return go

    def bind(self, target, whole):
        """Give a new name its value."""
        if target[0] == "id":
            name = target[1]

            def put(scope, value):
                (scope.top if whole else scope).names[name] = value
            return put
        return self.spread_out(target, lambda t: self.bind(t, whole))

    def spread_out(self, target, inner):
        """``[a, b] = ...`` and ``{a, b} = ...``"""
        run, kind = self.run, target[0]
        if kind == "default":
            put, value = inner(target[1]), self.of(target[2])
            return lambda scope, given: put(scope, value(scope) if given is None else given)
        if kind == "items":
            puts = [None if t is None else (inner(t[1]), True) if t[0] == "rest" else (inner(t), False) for t in target[1]]

            def items(scope, given):
                for i, put in enumerate(puts):
                    if put:
                        put[0](scope, Array(given[i:]) if put[1] and isinstance(given, (list, str)) else run.get(given, i))
            return items
        if kind == "keys":
            puts = [(self.of(key) if key else None, inner(t)) for key, t in target[1]]

            def keys(scope, given):
                for key, put in puts:
                    put(scope, run.get(given, key(scope)) if key else given)
            return keys
        return self.target(target)

    def target(self, target):
        """Give something that is there a new value."""
        run = self.run
        if target[0] == "id":
            name = target[1]

            def put(scope, value):
                while scope is not None:
                    if name in scope.names:
                        scope.names[name] = value
                        return
                    scope = scope.up
                run.top.names[name] = value
            return put
        if target[0] == "get":
            owner, key = self.of(target[1]), self.of(target[2])
            return lambda scope, value: run.put(owner(scope), key(scope), value)
        return self.spread_out(target, self.target)

    def x_return(self, node):
        if node[1] is None:
            return lambda scope: ("return", None)
        value = self.of(node[1])
        return lambda scope: ("return", value(scope))

    def test(self, node):
        """True, False or None when that is not known."""
        value = self.of(node)

        def test(scope):
            found = value(scope)
            if found is True or found is False:
                return found
            return None if type(found) is Unknown else true(found)
        return test

    def x_if(self, node):
        parts, other = [(self.test(test), self.of(body)) for test, body in node[1]], self.of(node[2]) if node[2] else None

        def go(scope):
            ends = []
            for test, body in parts:
                found = test(scope)
                if found:
                    result = body(scope)
                    return result if not ends else None
                if found is None:  # look into all ways that are possible
                    try:
                        ends.append(body(scope))
                    except Thrown:
                        ends.append(("throw", None))
            if other:
                result = other(scope)
                if not ends:
                    return result
                if result is not None and None not in ends:
                    return ("return", Unknown("?")) if "return" in (result[0], ends[0][0]) else result
            return None
        return go

    def loop(self, first, test, after, body, body_first=False):
        run = self.run

        def go(scope, label=None):
            if first:
                first(scope)
            skip, used = body_first, 0
            while True:
                found = True if skip or test is None else test(scope)
                skip = False
                if found is False:
                    return None
                run.notes.step()
                before = run.outside
                result = body(scope)
                if result is not None:
                    if result[0] == "return":
                        return result
                    if result[1] is not None and result[1] != label:
                        return result
                    if result[0] == "break":
                        return None
                used += run.outside != before
                if found is None or used > 300:  # it waits for something outside, or goes on for ever
                    return None
                if after:
                    after(scope)
        return go

    def x_for(self, node):
        first = self.of(node[1]) if node[1] else None
        go = self.loop(first, self.test(node[2]) if node[2] else None, self.of(node[3]) if node[3] else None, self.of(node[4]))
        if node[1] and node[1][0] == "var" and node[1][1] == "let":
            return lambda scope, label=None: go(Scope(scope, scope.top), label)
        return go

    def x_do(self, node):
        return self.loop(None, self.test(node[2]), None, self.of(node[1]), True)

    def x_each(self, node):
        run, how, body, items = self.run, node[1], self.of(node[5]), self.of(node[4])
        put = self.bind(node[3], node[2] == "var") if node[2] else self.target(node[3])

        def go(scope, label=None):
            value = items(scope)
            _heavy(run.notes, value)
            scope = Scope(scope, scope.top)
            if type(value) is Unknown or value is WHOLE:
                found = [Unknown(shown(value, text_of) + "[?]")]
            elif how == "in":
                found = _keys(value)
            else:
                found = list(value) if isinstance(value, (list, str)) else []
            for item in found:
                run.notes.step()
                put(scope, item)
                result = body(scope)
                if result is not None:
                    if result[0] == "return" or result[1] is not None and result[1] != label:
                        return result
                    if result[0] == "break":
                        break
            return None
        return go

    def x_label(self, node):
        name, go = node[1], self.of(node[2])
        loop = node[2][0] in ("for", "do", "each")

        def labelled(scope):
            result = go(scope, name) if loop else go(scope)
            return None if result == ("break", name) else result
        return labelled

    def x_break(self, node):
        return lambda scope: node

    x_continue = x_break

    def x_throw(self, node):
        value = self.of(node[1])

        def go(scope):
            raise Thrown(value(scope))
        return go

    def x_try(self, node):
        body, caught, last = self.of(node[1]), self.of(node[3]) if node[3] else None, self.of(node[4]) if node[4] else None
        put = self.bind(node[2], False) if node[2] else None

        def go(scope):
            result = None
            try:
                try:
                    result = body(scope)
                except (Thrown, Vague, RecursionError) as error:
                    if caught:
                        scope_of = Scope(scope, scope.top)
                        if put:
                            put(scope_of, error.value if type(error) is Thrown else Unknown("error"))
                        result = caught(scope_of)
                    elif not last:
                        raise
            finally:
                ended = last(scope) if last else None
            return ended or result
        return go

    def x_switch(self, node):
        value = self.of(node[1])
        cases = [(self.of(test) if test else None, self.statements(body)) for test, body in node[2]]

        def go(scope):
            given, start = value(scope), None
            scope = Scope(scope, scope.top)
            for i, (test, _) in enumerate(cases):
                if test and start is None:
                    try:
                        if same(given, test(scope)):
                            start = i
                    except Vague:
                        break
            else:
                if start is None:
                    start = next((i for i, (test, _) in enumerate(cases) if not test), len(cases))
            if start is None:  # not known, so look into all of them
                for _, body in cases:
                    try:
                        body(scope)
                    except Thrown:
                        pass
                return None
            for _, body in cases[start:]:
                result = body(scope)
                if result is not None:
                    return None if result == BREAK else result
            return None
        return go

    # --- expressions ---

    def x_value(self, node):
        value = node[1]
        return lambda scope: value

    def x_null(self, node):
        return lambda scope: NULL

    def x_this(self, node):
        return lambda scope: scope.this

    def x_super(self, node):
        return lambda scope: Unknown("super")

    def x_id(self, node):
        name, run = node[1], self.run
        if name == "arguments":
            return lambda scope: scope.given

        def look(scope):
            while scope is not None:
                names = scope.names
                if name in names:
                    return names[name]
                scope = scope.up
            return run.look(name)
        return look

    def x_regex(self, node):
        return lambda scope: Regex(node[1], node[2])

    def x_comma(self, node):
        parts = [self.of(part) for part in node[1]]
        if len(parts) == 1:
            return parts[0]

        def go(scope):
            for part in parts:
                value = part(scope)
            return value
        return go

    def x_await(self, node):
        return self.of(node[1])

    def x_template(self, node):
        parts, values, plus = node[1], [self.of(value) for value in node[2]], self.signs["+"]

        def go(scope):
            found = parts[0]
            for value, part in zip(values, parts[1:]):
                found = plus(plus(found, value(scope)), part)
            return found
        return go

    def listed(self, nodes):
        """The values of a list or of a call, where ``...`` can stand for several."""
        parts = [(lambda scope: None, False) if n is None else (self.of(n[1]), True) if n[0] == "spread" else (self.of(n), False) for n in nodes]
        if not any(many for _, many in parts):
            plain = [part for part, _ in parts]
            if len(plain) == 1:
                only = plain[0]
                return lambda scope: [only(scope)]
            return lambda scope: [part(scope) for part in plain]
        notes = self.run.notes

        def go(scope):
            found = []
            for part, many in parts:
                value = part(scope)
                if many and isinstance(value, (list, str)):
                    notes.pay(8 * len(value))
                    found.extend(value)
                else:
                    found.append(value)
            return found
        return go

    def x_array(self, node):
        items = self.listed(node[1])
        return lambda scope: Array(items(scope))

    def x_object(self, node):
        parts = [(self.of(key) if key else None, self.of(value), sort) for key, value, sort in node[1]]

        def go(scope):
            found = Object()
            for key, value, sort in parts:
                if sort == "spread":
                    more = value(scope)
                    if type(more) is Object:
                        found.update(more)
                elif sort != "set":
                    name = key(scope)
                    found[name if type(name) is str else text_of(name)] = Getter(value(scope)) if sort == "get" else value(scope)
            return found
        return go

    def function(self, node):
        code, functions = self.code, self.run.functions

        def go(scope):
            function = Function(node, (scope, code))
            function.run = body
            if len(functions) < 20_000:
                functions.append(function)
            return function

        class Body:
            """The parts of a function, made when it is called for the first time."""
            parts = None

            def __getitem__(body, i):
                if body.parts is None:
                    body.parts = [self.param(p) for p in node[2]], self.statements(node[3])
                return body.parts[i]
        body = Body()
        return go

    def param(self, node):
        if node[0] == "id":
            return node[1], None
        if node[0] == "rest":
            put = self.bind(node[1], False)
            return None, lambda scope, args, i: put(scope, Array(args[i:]))
        put = self.bind(node, False)
        return None, lambda scope, args, i: put(scope, args[i] if i < len(args) else None)

    def x_fn(self, node):
        return self.function(node)

    def x_class(self, node):
        run, name = self.run, node[1]
        base = self.of(node[2]) if node[2] else None
        members = [(self.of(key), self.of(value), sort, static, key) for key, value, sort, static in node[3]]
        empty = self.function(("fn", name, [], [], (0, 0), False, False))

        def go(scope):
            up = base(scope) if base else None
            parts, fixed, fields, made = {}, {}, [], None
            for key, value, sort, static, _ in members:
                key = text_of(key(scope))
                if sort == "field":
                    if static:
                        fixed[key] = value(scope)
                    else:
                        fields.append((key, lambda this, value=value: value(scope)))
                elif key == "constructor" and not static:
                    made = value(scope)
                elif sort != "set":
                    (fixed if static else parts)[key] = Getter(value(scope)) if sort == "get" else value(scope)
            own = made is not None
            above = run.get(up, "prototype") if type(up) is Function else None
            made = made or empty(scope)
            made.home = (up, fields, own)
            made.more = {**fixed, "prototype": Object({**parts, "constructor": made}, proto=above if type(above) is Object else None)}
            return made
        return go

    def x_get(self, node):
        run, owner, key, maybe = self.run, self.of(node[1]), self.of(node[2]), node[3]
        if node[2][0] == "value" and type(node[2][1]) is str and not maybe:
            name = node[2][1]

            def get(scope):
                value = owner(scope)
                if type(value) is Object and name in value:
                    found = value[name]
                    if type(found) is not Getter:
                        return found
                return run.get(value, name)
            return get

        def go(scope):
            value = owner(scope)
            if maybe and (value is None or value is NULL):
                return None
            name = key(scope)
            if type(name) is int and isinstance(value, list) and 0 <= name < len(value):
                return value[name]
            try:
                return run.get(value, name)
            except Vague:
                return Unknown(f"{shown(value, text_of)[:200]}[?]")
        return go

    def x_call(self, node):
        run, args, maybe = self.run, self.listed(node[2]), node[3]
        if node[1][0] == "super":
            def above(scope):
                home = scope.home
                if home and type(home[0]) is Function:
                    this = scope.this
                    if type(this) is Object:
                        return run.build(home[0], args(scope), this)
                return run.unknown_call(Unknown("super"), args(scope))
            return above
        if node[1][0] == "get":
            owner, key, maybe_owner = self.of(node[1][1]), self.of(node[1][2]), node[1][3]

            def method(scope):
                value = owner(scope)
                if maybe_owner and (value is None or value is NULL):
                    return None
                name, kind = key(scope), type(value)
                if type(name) is str and (kind is str or kind is Array or kind is Bytes):
                    do = _methods(value).get(name)
                    if do:
                        given = args(scope)
                        run.notes.pay(cost(name, value, *given))
                        try:
                            found = do(run, value, *given)
                            if type(found) is str or type(found) is Array and found is not value:
                                run.notes.pay(len(found))
                            return found
                        except (Vague, TypeError, ValueError, IndexError, KeyError, AttributeError, OverflowError):
                            return run.unknown_call(Unknown(f"{shown(value, text_of)[:300]}.{name}", True), given)
                try:
                    function = run.get(value, name)
                except Vague:
                    function = Unknown("?")
                if maybe and function is None:
                    return None
                return run.call(function, args(scope), value if type(function) is not Native or kind in (Function, Object) else None)
            return method
        function = self.of(node[1])

        def go(scope):
            value = function(scope)
            if maybe and (value is None or value is NULL):
                return None
            return run.call(value, args(scope))
        return go

    def x_new(self, node):
        run, function, args = self.run, self.of(node[1]), self.listed(node[2])
        return lambda scope: run.create(function(scope), args(scope))

    def x_sum(self, node):
        first, rest = self.of(node[1]), [(self.signs[sign], self.of(part)) for sign, part in node[2]]
        if len(rest) == 1:
            sign, second = rest[0]
            return lambda scope: sign(first(scope), second(scope))

        def go(scope):
            value = first(scope)
            for sign, part in rest:
                value = sign(value, part(scope))
            return value
        return go

    def x_logic(self, node):
        first, rest = self.of(node[1]), [(sign, self.of(part)) for sign, part in node[2]]

        def go(scope):
            value = first(scope)
            for sign, part in rest:
                if type(value) is Unknown:
                    part(scope)
                    return value
                if sign == "??":
                    done = value is not None and value is not NULL
                else:
                    done = true(value) == (sign == "||")
                if not done:
                    value = part(scope)
            return value
        return go

    def x_either(self, node):
        test, yes, no = self.test(node[1]), self.of(node[2]), self.of(node[3])

        def go(scope):
            found = test(scope)
            if found is None:
                first, second = yes(scope), no(scope)
                return first if type(first) is Unknown and first.text or type(second) is Unknown and not second.text else \
                    second if type(second) is Unknown else Unknown(f"({shown(first, text_of)} or {shown(second, text_of)})", type(first) is str)
            return yes(scope) if found else no(scope)
        return go

    def x_assign(self, node):
        how, value = node[1], self.of(node[3])
        put = self.target(node[2])
        if how == "=":
            def go(scope):
                new = value(scope)
                put(scope, new)
                return new
            return go
        old = self.of(node[2])
        if how in ("||=", "&&=", "??="):
            logic = self.x_logic(("logic", node[2], [(how[:-1], node[3])]))

            def go_logic(scope):
                new = logic(scope)
                put(scope, new)
                return new
            return go_logic
        sign = self.signs[how[:-1]]

        def go_sign(scope):
            new = sign(old(scope), value(scope))
            put(scope, new)
            return new
        return go_sign

    def x_step(self, node):
        old, put, by, before = self.of(node[2]), self.target(node[2]), 1 if node[1] == "++" else -1, node[3]

        def go(scope):
            value = old(scope)
            if type(value) is not int:
                if type(value) is Unknown:
                    return value
                value = number_of(value)
            put(scope, value + by)
            return value + by if before else value
        return go

    def x_unary(self, node):
        sign, value = node[1], self.of(node[2])
        if sign == "typeof":
            def kind_of(scope):
                found = value(scope)
                kind = type(found)
                if kind is Unknown:
                    return Unknown("typeof " + found.path)
                return "undefined" if found is None else "string" if kind is str else "boolean" if kind is bool else "number" if kind in (int, float) else \
                    "function" if kind in (Function, Native) and found not in (_ALL["Math"], _ALL["JSON"]) else "object"
            return kind_of
        if sign == "delete":
            if node[2][0] == "get":
                owner, key = self.of(node[2][1]), self.of(node[2][2])

                def delete(scope):
                    found = owner(scope)
                    if type(found) is Object:
                        found.pop(text_of(key(scope)), None)
                    return True
                return delete
            return lambda scope: True
        change = {"!": lambda v: not true(v), "-": lambda v: tidy(-number_of(v)) if number_of(v) else -0.0, "+": number_of, "~": lambda v: ~int32(v), "void": lambda v: None}[sign]

        notes = self.run.notes

        def go(scope):
            try:
                given = value(scope)
                _heavy(notes, given)
                return change(given)
            except Vague:
                return Unknown("?")
        return go


def undo(code, budget=None):
    """(what the script does with the texts that it made, whether all of it was worked out, whether its text decoder was)"""
    run = _Run(budget)
    done = True
    try:
        run.script(code)
        run.left()
    except (Stop, Enough, MemoryError, *_MISTAKES):
        done = False
    texts = [tally for name, tally in run.asked.items() if tally[0] >= 5]
    solved = all(good >= 0.8 * count for count, good in texts)
    return list(run.notes.lines), done and run.whole and not run.depth, solved

