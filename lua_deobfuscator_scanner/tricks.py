"""Undo the usual ways in which PowerShell, batch, VBScript and JavaScript files hide what they do.

``& ('i' + 'ex')`` becomes ``& iex``, and ``Chr(87) & "Script.Shell"`` becomes ``WScript.Shell``. Nothing is run: only
fixed pieces are put together, by the few text functions below, within limits. Everything else is left alone.
"""
import base64
import binascii
import collections
import re
import warnings
import zlib

from . import jsrun, psrun
from .little import Notes

MAX_WORK = 30_000_000    # letters put together in one file
MAX_TEXT = 3_000_000     # length of one text
MAX_LIST = 200_000
MAX_NESTED = 5           # hidden text inside hidden text ...

LANGUAGES = {".ps1": "ps", ".psm1": "ps", ".bat": "bat", ".cmd": "bat", ".vbs": "vb", ".vbe": "vb", ".vba": "vb", ".js": "js",
             ".jse": "js", ".mjs": "js", ".hta": "web", ".wsf": "web"}


class Side:
    """What else came up while a file was undone, and what its parts need to know about the whole file."""

    def __init__(self, own=None):
        self.trouble = []        # reasons why some of it stays hidden
        self.files = {}          # programs that were inside
        self.locked = {}         # texts that were encrypted
        self.own, self.names = own, {}  # the text of the whole file, and the variables that a batch file sets


class Stop(Exception):
    """This cannot be worked out."""


# --- scripts that were encoded by Windows (.vbe and .jse) ---

_ORDER = "0120121221210212021200122102122100212120200120210212001220012021"
_SIGNS = "\t" + "".join(map(chr, range(32, 128)))
_TABLES = [dict(zip(table, _SIGNS)) for table in (
    "7~ZE:yY'vcbMQSR &Tq+f*X\x7f{01lI<x>_@)$/93o!u(BFJ\\H6K}]jPi#\tpet,wD?m|C8^[nWL4r%VshUG25.dO;-Aaz\"`kN=g",
    "i,er[fuLEv*C3B cJZ8y2Wl+FRO=p<{>Q@z~;GAwV_&xndtg}h5\"U:`jqoI\\]'Y%|#m(19\x7f6T4bN0^s\tKa$MkD!7SXH.P-)?/",
    "dP\"Ja^][B`#e_~ORz!F &c*vG%,)i<'>g@bAZf2sMCq9|SH1rnpI?Kj.\x7f(5}$-T7{=l4mN+0otkL3V:xWw;D/YE\\h6Xy\tu8UQ")]
_ESCAPES = {"@&": "\n", "@#": "\r", "@*": ">", "@!": "<", "@$": "@"}
_ENCODED_SIGN = re.compile(r"@[&#*!$]|.", re.S)


def decode_script(body):
    """The text of an encoded script, between its header and its checksum."""
    out = []
    for place, match in enumerate(_ENCODED_SIGN.finditer(body)):
        sign = match[0]
        out.append(_ESCAPES.get(sign) or _TABLES[int(_ORDER[place % 64])].get(sign, sign))
    return "".join(out)


def encoded(code):
    """The text of every encoded part."""
    found, start = [], code.find("#@~^")
    while start >= 0:
        end = code.find("^#~@", start + 20)
        if end < 0:
            break
        found.append(decode_script(code[start + 12:end - 8]))
        start = code.find("#@~^", end)
    return found


# --- the pieces of a script ---
# A text without an end goes on to the end of its line or file, so that no place is looked at again and again.

_JS = re.compile(
    r"(?P<skip>[ \t\r\f\v\xa0]+|//[^\n]*|/\*.*?(?:\*/|\Z))|(?P<end>\n)|(?P<s>\"(?:[^\"\\\n]|\\.)*(?:\"|(?=\n)|\\?\Z)|'(?:[^'\\\n]|\\.)*(?:'|(?=\n)|\\?\Z)|"
    r"`(?:[^`\\$]|\\.){0,500}`)|"
    r"(?P<r>(?<=[(,=:])/(?![/*])(?:[^/\\\n\[]|\\.|\[(?:[^\]\\\n]|\\.){0,200}\]){1,500}/[a-z]*)|"
    r"(?P<n>0[xX][0-9a-fA-F]+|\d+)(?![\w.])|(?P<w>[\w$]+)|(?P<o>\+=|[=!<>]=+|=>|&&|\|\||\+\+|--|.)", re.S)
_PS = re.compile(
    r"(?P<skip>[ \t\r\f\v\xa0]+|`\r?\n|<\#.*?(?:\#>|\Z)|(?<![\w`$])\#[^\n]*)|(?P<end>[\n;])|"
    r"(?P<s>@'\r?\n.*?(?:\n'@|\Z)|@\"\r?\n.*?(?:\n\"@|\Z)|'(?:[^']|'')*(?:'|\Z)|\"(?:[^\"`]|`.|\"\")*(?:\"|`?\Z))|"
    r"(?P<v>\$\{[^}\n]+\}|\$[\w:]*\w|\$_)|(?P<n>0[xX][0-9a-fA-F]+|\d+)(?![\w`]|\.\d)|(?P<o>-[A-Za-z]+\b)|"
    r"(?P<w>[A-Za-z_`][\w`]*(?:-[A-Za-z`][\w`]*)*)|(?P<o2>::|\.\.|\+=|.)", re.S)
_VB = re.compile(
    r"(?P<skip>[ \t\r\f\v\xa0]+|_[ \t]*\r?\n|'[^\n]*|\b[Rr][Ee][Mm]\b[^\n]*)|(?P<end>[\n:])|(?P<s>\"(?:[^\"\n]|\"\")*(?:\"|(?=\n)|\Z))|"
    r"(?P<n>&[hH][0-9a-fA-F]+&?|\d+)(?![\w.])|(?P<w>[A-Za-z]\w*)|(?P<o><>|<=|>=|.)", re.S)
_JS_ESCAPE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|u\{([0-9a-fA-F]{1,6})\}|([0-7]{1,3})|(\r?\n)|(.))", re.S)
_PS_ESCAPE = {"n": "\n", "r": "\r", "t": "\t", "0": "\0", "a": "\a", "b": "\b", "f": "\f", "v": "\v"}
_PS_NAME = re.compile(r"(?<!`)\$(?:\{([^}\n]+)\}|(\w+(?::\w+)?))")
_LIKE = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v"}

#: Values that every Windows has. Single letters are taken out of them to spell a command.
_KNOWN = {"$shellid": "Microsoft.PowerShell", "$pshome": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0",
          "$env:comspec": "C:\\Windows\\system32\\cmd.exe", "$env:public": "C:\\Users\\Public",
          "$verbosepreference": "SilentlyContinue", "$env:systemroot": "C:\\Windows", "$env:windir": "C:\\Windows",
          "$env:programfiles": "C:\\Program Files", "$env:programdata": "C:\\ProgramData"}


def _js_text(raw):
    def change(match):
        code = match[1] or match[2] or match[3]
        if code:
            return chr(int(code, 16)) if int(code, 16) < 0x110000 else "?"
        if match[4]:
            return chr(int(match[4], 8))
        return "" if match[5] else _LIKE.get(match[6], match[6])
    return _JS_ESCAPE.sub(change, raw[1:-1]) if "\\" in raw else raw[1:-1]


def _pieces(code, language):
    """[(kind, value, how it was written)] with kinds S text, N number, V variable, W word, O sign and E end of a line."""
    out = []
    for match in {"js": _JS, "ps": _PS, "vb": _VB}[language].finditer(code):
        kind, raw = match.lastgroup, match[0]
        if kind == "skip":
            continue
        if kind == "s":
            if language == "js":
                out.append(("S", _js_text(raw), raw))
            elif language == "vb":
                out.append(("S", raw[1:-1].replace('""', '"'), raw))
            elif raw[0] == "@":
                out.append(("S", raw[raw.index("\n") + 1:-2].rstrip("\r\n"), raw))
            elif raw[0] == "'":
                out.append(("S", raw[1:-1].replace("''", "'"), raw))
            else:
                out.append(("S", raw, raw))  # variables in it are filled in later
        elif kind == "n":
            text = raw.lower().rstrip("&")
            out.append(("N", int(text.replace("&h", "").replace("0x", ""), 16 if text[0] == "&" or text[:2] == "0x" else 10)
                        if len(text) < 20 else 0, raw))
        elif kind == "v":
            out.append(("V", "$" + raw[1:].strip("{}").replace("`", "").lower(), raw))
        elif kind == "w":
            out.append(("W", raw.replace("`", "") if language == "ps" else raw, raw))
        elif kind == "r":
            out.append(("R", raw, raw))
        elif kind == "end":
            out.append(("E", raw, raw))
        else:
            out.append(("O", raw.lower(), raw))
    out.append(("E", "\n", "\n"))
    return out


# --- what the text functions give ---

def readable(data):
    """Bytes as text, also when they are UTF-16 or packed with gzip or zlib, or None."""
    for wrap in (0, 47, -15):
        try:
            if wrap:
                data = zlib.decompressobj(wrap).decompress(data, MAX_TEXT)
        except zlib.error:
            continue
        text = data[::2] if len(data) > 7 and not any(data[1:40:2]) else data
        if text and sum(32 <= c < 127 or c in (9, 10, 13) for c in text) > 0.9 * len(text):
            return text.decode("latin-1")
        if wrap:
            break
    return None


def _from_base64(text):
    text = re.sub(r"\s", "", text).rstrip("=")
    try:
        data = base64.b64decode(text[:len(text) - (len(text) % 4 == 1)] + "=" * (-len(text) % 4), validate=True)
    except (binascii.Error, ValueError):
        raise Stop from None
    found = readable(data)
    return found if found is not None else data.decode("latin-1")


def _texts(items):
    if isinstance(items, str):
        return items
    return [str(item) for item in items]


def _one(items, i):
    try:
        return items[i]
    except IndexError:
        raise Stop from None


def _unescape(text):
    return re.sub(r"%u([0-9a-fA-F]{4})|%([0-9a-fA-F]{2})", lambda m: chr(int(m[1] or m[2], 16)), text)


def _format(pattern, values):
    return re.sub(r"\{(\d{1,4})(?:,-?\d+)?(?::[^{}]*)?\}|\{\{|\}\}", lambda m: str(_one(values, int(m[1]))) if m[1] else m[0][0], pattern)


def _swap(text, old, new, anywhere=True):
    """Replace; ``old`` can be a pattern when it is a simple one."""
    if isinstance(old, str):
        return text.replace(old, new) if anywhere else text.replace(old, new, 1)
    return _quick(old, text).sub(lambda m: new, text, 0 if anywhere else 1)


def _pattern(text, flags=0):
    if len(text) > 200 or text.count("?") > 8 or re.search(r"[*+})][*+{]|\\[1-9]|\(\?[^:i]", text):
        raise Stop  # it could take very long
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # about odd patterns; they are not ours
            return re.compile(text, flags)
    except re.error:
        raise Stop from None


def _quick(pattern, text):
    """The pattern, when searching ``text`` for it cannot take long."""
    repeats = len(re.findall(r"[*+]|\{\d*,", pattern.pattern))
    if len(text) > (1_000_000, 5_000, 500, 60)[min(repeats, 3)] or repeats > 6:
        raise Stop
    return pattern


def _part(text, first, size=None):
    if first < 0 or size is not None and size < 0:
        raise Stop
    return text[first:] if size is None else text[first:first + size]


_METHODS = {
    "js": {
        "split": lambda t, by=None: [t] if by is None else list(t) if by == "" else t.split(by), "reverse": lambda t: t[::-1] if isinstance(t, list) else 1 / 0,
        "join": lambda t, by=",": str(by).join(_texts(t)) if isinstance(t, list) else 1 / 0, "charat": lambda t, i=0: t[i:i + 1],
        "charcodeat": lambda t, i=0: ord(_one(t, i)), "substr": lambda t, a, n=None: _part(t, a if a >= 0 else max(0, len(t) + a), n),
        "substring": lambda t, a, b=None: t[min(max(a, 0), b):max(a, b)] if b is not None else t[max(a, 0):], "slice": lambda t, a=0, b=None: t[a:b],
        "concat": lambda t, *more: t + "".join(map(str, more)), "tolowercase": str.lower, "touppercase": str.upper, "trim": str.strip,
        "tostring": lambda t: str(t), "replace": lambda t, old, new: _swap(t, old, new, not isinstance(old, str)),
        "replaceall": lambda t, old, new: _swap(t, old, new), "valueof": lambda t: t},
    "ps": {
        "replace": lambda t, old, new: _swap(t, old, new), "split": lambda t, *by: re.split("[" + re.escape("".join(by)) + "]", t) if "".join(by) else t.split(),
        "substring": lambda t, a, n=None: _part(t, a, n), "tolower": str.lower, "toupper": str.upper, "trim": lambda t, c=None: t.strip(c),
        "tochararray": list, "tostring": lambda t: str(t), "insert": lambda t, i, more: t[:i] + more + t[i:], "remove": lambda t, i, n=None:
        t[:i] + (t[i + n:] if n is not None else ""), "chars": lambda t, i: _one(t, i), "invoke": None, "normalize": lambda t: t,
        "tolowerinvariant": str.lower, "toupperinvariant": str.upper, "padleft": lambda t, n, c=" ": t.rjust(min(n, 1000), c)},
    "vb": {},
}
_METHODS["ps"].pop("invoke")


def _join(by, *items):
    items = items[0] if len(items) == 1 and isinstance(items[0], list) else items
    return str(by).join(_texts(items))


_CALLS = {
    "js": {
        "string.fromcharcode": lambda *codes: "".join(chr(c & 0xffff) for c in codes), "string.fromcodepoint": lambda *codes: "".join(map(chr, codes)),
        "string.fromcharcode.apply": lambda _, codes: "".join(chr(c & 0xffff) for c in codes), "atob": _from_base64, "window.atob": _from_base64,
        "unescape": _unescape, "decodeuricomponent": _unescape, "decodeuri": _unescape, "parseint": lambda t, base=10: int(str(t), base), "string": str},
    "ps": {
        "string::join": _join, "string::concat": lambda *items: _join("", *items), "string::format": lambda t, *values: _format(t, values),
        "convert::frombase64string": _from_base64, "convert::toint16": lambda t, base=10: int(str(t), base), "char::convertfromutf32": chr,
        "convert::toint32": lambda t, base=10: int(str(t), base), "convert::tobyte": lambda t, base=10: int(str(t), base), "convert::tochar": chr,
        "regex::replace": lambda t, old, new: _swap(t, _pattern(old), new), "regex::unescape": lambda t: _js_text('"' + t + '"'),
        "regex::split": lambda t, by: _quick(_pattern(by), t).split(t),
        "regex::matches": lambda t, old, way="": [m[0] for m in _quick(_pattern(old), t).finditer(t)][::-1 if "righttoleft" in str(way).lower() else 1]},
    "vb": {
        "chr": chr, "chrw": lambda c: chr(c & 0xffff), "chrb": chr, "strreverse": lambda t: t[::-1], "replace": lambda t, old, new, *_: t.replace(old, new) if old else t,
        "join": lambda items, by=" ": by.join(_texts(items)) if isinstance(items, list) else 1 / 0, "split": lambda t, by=" ", *_: t.split(by), "array": lambda *items: list(items),
        "mid": lambda t, a, n=None: _part(t, a - 1, n), "left": lambda t, n: _part(t, 0, n), "right": lambda t, n: t[-n:] if n else "", "lcase": str.lower, "ucase": str.upper,
        "trim": str.strip, "cstr": str, "clng": lambda t: _vb_number(t), "cint": lambda t: _vb_number(t), "len": len, "asc": lambda t: ord(_one(t, 0)),
        "unescape": _unescape, "space": lambda n: " " * min(n, 1000), "string": lambda n, t: str(t)[:1] * min(n, 1000), "eval": lambda t: t},
}
for _name in ("chr", "chrw", "strreverse", "replace", "join", "split", "mid", "left", "right", "lcase", "ucase"):
    _CALLS["vb"]["vba." + _name] = _CALLS["vb"]["strings." + _name] = _CALLS["vb"][_name]


def _vb_number(value):
    text = str(value).strip().lower()
    return int(text[2:], 16) if text[:2] == "&h" else int(text)


_ERRORS = (Stop, TypeError, ValueError, OverflowError, KeyError, IndexError, AttributeError, ZeroDivisionError, RecursionError, re.error)
_VALUES = ("S", "N", "L")
_NOT_CALLED = {"return", "typeof", "case", "in", "of", "else", "do", "new", "void", "throw", "delete", "and", "or", "not", "if", "while", "call",
               "then", "set", "let", "to", "is", "xor", "mod", "elseif", "until", "wscript.echo"}
_RUNS = re.compile(r"\b(?:eval|iex|Invoke-Expression|Execute|ExecuteGlobal|Function|setTimeout|ScriptBlock|Create)\b", re.I)
_EACH = ("%", "foreach-object", "foreach", "select-object", "select")


class _Reader:
    """Puts the fixed pieces of one script together, from left to right."""

    def __init__(self, language, budget, values=None):
        self.language, self.budget = language, budget
        self.values = values if values is not None else {}
        self.out, self.start, self.changed, self.opened = [], 0, False, []
        self.lines, self.made, self.once = [], [], None

    # --- putting pieces together ---

    def pay(self, value):
        size = len(value) if isinstance(value, (str, list)) else 1
        self.budget[0] -= size
        if self.budget[0] < 0 or size > (MAX_TEXT if isinstance(value, str) else MAX_LIST):
            raise Stop
        return value

    def put(self, count, value):
        """Set ``value`` in the place of the last ``count`` pieces."""
        self.pay(value)
        del self.out[len(self.out) - count:]
        self.out.append(("S" if isinstance(value, str) else "L" if isinstance(value, list) else "N", value, None))
        self.changed = True

    def is_sign(self, place, *signs):
        return len(self.out) >= -place and self.out[place][0] == "O" and self.out[place][1] in signs

    def is_value(self, place):
        return len(self.out) >= -place and self.out[place][0] in _VALUES

    def settle(self, following):
        """Put together what is complete at the end; ``following`` is the next piece."""
        while self.step(following):
            pass

    def step(self, following):
        out, language = self.out, self.language
        if not out:
            return False
        kind, value, _ = out[-1]
        sign = following[1] if following[0] in "OW" else ""
        if kind == "O":
            if value in ")]":
                return self.close(following)
            return False
        if kind in "WV":
            return self.name(value, sign)
        if kind not in _VALUES:
            return False
        if language == "ps" and self.is_sign(-2, "]") is False and len(out) > 1 and out[-2][0] == "T" and sign not in (".", "[", "::"):
            return self.cast(out[-2][1], value)
        if sign in (".", "[") and following[0] == "O" and not (language == "vb"):
            return False
        before = out[-2] if len(out) > 1 else ("E", "", "")
        if before[0] == "O" and before[1] == "-" and kind == "N" and not self.is_value(-3) and not (len(out) > 2 and out[-3][0] in "WV" or self.is_sign(-3, ")", "]")):
            self.put(2, -value)
            return True
        if before[0] not in "OW":
            return False
        how = before[1].lower()
        if language == "ps" and how in ("-join", "-split") and not self.is_value(-3) and len(out) > 1:
            if len(out) > 2 and out[-3][0] in "WV" or self.is_sign(-3, ")", "]", "}"):
                return False
            self.put(2, "".join(_texts(value)) if how == "-join" else value.split())
            return True
        if language == "ps" and sign != ",":
            place = len(out) - 1  # a, b, c after -f or -replace
            while place >= 2 and out[place - 1][:2] == ("O", ",") and out[place - 2][0] in _VALUES:
                place -= 2
            if place >= 2 and out[place - 1][0] == "O" and out[place - 2][0] in _VALUES:
                how = out[place - 1][1]
                if how in ("-f", "-replace", "-creplace", "-ireplace", "-split", "-csplit", "-isplit", "-join"):
                    if how != "-f" and sign in ("+", "*"):
                        return False
                    given = [item[1] for item in out[place:] if item[0] in _VALUES]
                    self.put(len(out) - place + 2, self.powershell(how, out[place - 2][1], given))
                    return True
        return self.is_value(-3) and self.pair(out[-3][1], how, value, sign)

    def powershell(self, how, left, given):
        if how == "-f":
            return _format(left, given[0] if len(given) == 1 and isinstance(given[0], list) else given)
        if how == "-join":
            return str(given[0]).join(_texts(left if isinstance(left, list) else [left]))
        if "split" in how:
            return _quick(_pattern(given[0], re.I), left).split(left)
        pattern, new = _pattern(given[0], 0 if how == "-creplace" else re.I), given[1] if len(given) > 1 else ""
        if "$" in new:
            raise Stop
        return [_swap(t, pattern, new) for t in left] if isinstance(left, list) else _swap(left, pattern, new)

    def pair(self, a, how, b, sign):
        language = self.language
        numbers = isinstance(a, int) and isinstance(b, int)
        if how == "+" or how == "&" and language == "vb":
            if sign in ("-f", "*") or numbers and how == "+" and (sign in ("*", "/", "%") or self.is_sign(-4, "-", "*", "/", "%")):
                return False
            if numbers and how == "+":
                self.put(3, a + b)
            elif isinstance(a, list) or isinstance(b, list):
                if language != "ps" or not isinstance(a, list):
                    return False
                self.put(3, a + (b if isinstance(b, list) else [b]))
            else:
                self.put(3, str(a) + str(b))
            return True
        if language == "ps" and how == "*" and isinstance(a, str) and isinstance(b, int):
            self.put(3, a * b if 0 <= b * len(a) <= MAX_TEXT else 1 / 0)
            return True
        if not numbers:
            return False
        if how == ".." and language == "ps":
            if sign in ("+", "-", "*"):
                return False
            if abs(a - b) > MAX_LIST:
                raise Stop
            self.put(3, list(range(a, b + 1) if a <= b else range(a, b - 1, -1)))
            return True
        if how in ("-", "*", "%", "/"):
            if how == "-" and (sign in ("*", "/", "%") or self.is_sign(-4, "-", "*", "/", "%")) or self.is_sign(-4, "/", "%", ".."):
                return False
            if how == "/" and (not b or a % b):
                return False
            self.put(3, a - b if how == "-" else a * b if how == "*" else a % b if how == "%" else a // b)
            return True
        if how in ("-bxor", "xor") or how == "^" and language == "js":
            if sign in ("+", "-", "*", "/", "%"):
                return False
            self.put(3, a ^ b)
            return True
        return False

    def cast(self, sort, value):
        value_of = {
            "char": lambda: chr(value) if isinstance(value, int) else value if len(value) == 1 else [chr(int(v)) if str(v).isdigit() else v for v in value] if isinstance(value, list) else 1 / 0,
            "char[]": lambda: list(value) if isinstance(value, str) else [chr(v) if isinstance(v, int) else chr(int(v)) if len(v) > 1 else v for v in value] if isinstance(value, list) else [chr(value)],
            "string": lambda: value if isinstance(value, str) else " ".join(_texts(value)) if isinstance(value, list) else str(value),
            "int": lambda: int(value) if isinstance(value, int) else ord(value) if len(value) == 1 and not value.isdigit() else int(value, 16 if value[:2].lower() == "0x" else 10),
        }
        value_of["int32"] = value_of["byte"] = value_of["int16"] = value_of["convert"] = value_of["int"]
        value_of["string[]"] = value_of["array"] = value_of["byte[]"] = value_of["int[]"] = lambda: value
        if sort not in value_of:
            return False
        self.put(2, value_of[sort]())
        return True

    def name(self, value, sign):
        out = self.out
        if len(out) > 1 and out[-2][0] == "O" and out[-2][1] in (".", "::"):
            if self.language != "vb" and self.is_value(-3) and value.lower() in ("length", "count") and sign != "(":
                self.put(3, len(out[-3][1]))
                return True
            return False
        if sign in ("=", "+=") or self.language != "ps" and sign == "(" and self.language != "vb":
            return False
        key = value.lower() if self.language != "js" else value
        found = self.values.get(key)
        if found is None and sign in ("[", ".") and self.language == "ps":
            found = _KNOWN.get(key)
        if found is None or self.language == "vb" and sign == "(":
            return False
        self.put(1, found)
        return True

    # --- brackets ---

    def close(self, following):
        """The last piece is a closing bracket."""
        out = self.out
        if not self.opened:
            return False
        first = self.opened[-1]
        if first >= len(out) or out[first][1] != {")": "(", "]": "["}[out[-1][1]]:
            return False
        inside = out[first + 1:-1]
        given, fixed = [], True
        for number, item in enumerate(inside):
            if number % 2:
                fixed = fixed and item[:2] == ("O", ",")
            elif item[0] in _VALUES or item[0] == "R":
                given.append(item[1])
            elif item[0] == "W" and item[1].lower() in ("null", "$null", "this"):
                given.append(None)
            else:
                fixed = False
        fixed = fixed and (len(inside) % 2 == 1 or not inside)
        self.opened.pop()
        try:
            if out[-1][1] == ")":
                self.round(first, inside, given, fixed)
            else:
                self.square(first, inside, given, fixed, following)
        except _ERRORS:
            pass
        return not (out and out[-1][0] == "O")  # something new may be possible now

    def callee(self, first):
        """(name, how many pieces it has) of what stands in front of a bracket."""
        out, i, name = self.out, first - 1, []
        while i >= self.start and out[i][0] in "WT":
            name.append(out[i][1])
            i -= 1
            if i < self.start or out[i][0] != "O" or out[i][1] not in (".", "::"):
                break
            name.append(out[i][1])
            i -= 1
        return "".join(reversed(name)).lower(), first - 1 - i

    def round(self, first, inside, given, fixed):
        out, language = self.out, self.language
        count = len(out) - first
        name, size = self.callee(first)
        before = out[first - 1] if first > self.start else ("E", "", "")
        method = size and first - size > self.start and name[:1] in ".:"
        if name and not (language == "ps" and size == 1):
            if not fixed:
                return
            if name[:1] == "." and out[first - size - 1 + 1][:2] == ("O", ".") and out[first - size][0] in _VALUES or method and self.owner(first, size):
                owner = self.owner(first, size)
                word = name.lstrip(".")
                if owner and word in _METHODS[language]:
                    self.put(count + size + 1, _METHODS[language][word](owner[1], *self.patterns(given)))
                return
            if language == "vb" and name in self.values and isinstance(self.values[name], list) and len(given) == 1:
                self.put(count + size, _one(self.values[name], given[0]))
                return
            for prefix in ("system.", "microsoft.visualbasic."):
                name = name[len(prefix):] if name.startswith(prefix) else name
            function = _CALLS[language].get(name)
            if function:
                self.put(count + size, function(*given))
            elif language == "ps" and name.endswith(".getstring") and len(given) == 1 and isinstance(given[0], str):
                self.put(count + size, given[0])
            elif name in _NOT_CALLED and len(given) == 1:
                self.put(count, given[0])
            return
        if before[0] in _VALUES or before[0] == "O" and before[1] in (")", "]") or before[0] == "V" and language == "ps":
            return
        extra = language == "ps" and before[:2] in (("O", "@"), ("O", "$"))
        if fixed and given and (len(given) == 1 and not (extra and before[1] == "@") or language == "ps"):
            changed = self.changed
            self.put(count + bool(extra), given[0] if len(given) == 1 and not (extra and before[1] == "@") else given)
            self.changed = changed  # brackets alone hide nothing
        elif len(inside) == 1 and inside[0][0] == "W" and language == "ps":
            out[first:] = inside

    def owner(self, first, size):
        """The value whose method is called."""
        out, i = self.out, first - size - 1
        return out[i] if i >= self.start and out[i][0] in _VALUES and out[i + 1][:2] == ("O", ".") else None

    def patterns(self, given):
        for value in given:
            if isinstance(value, str) and self.language == "js" and value[:1] == "/" and re.fullmatch(r"/.+/[a-z]*", value, re.S):
                body, _, flags = value[1:].rpartition("/")
                value = _pattern(body, re.I if "i" in flags else 0) if "g" in flags else 1 / 0
            yield value

    def square(self, first, inside, given, fixed, following):
        out, language = self.out, self.language
        count = len(out) - first
        before = out[first - 1] if first > self.start else ("E", "", "")
        if language == "ps" and before[0] == "W" and not inside:
            word = out[first - 1][1]
            del out[first - 1:]
            out.append(("W", word + "[]", None))
            return
        if before[0] in ("S", "L"):
            if fixed and given and all(isinstance(i, int) or isinstance(i, list) for i in given):
                places = [n for i in given for n in (i if isinstance(i, list) else [i])]
                many = len(places) > 1 or isinstance(given[0], list)
                self.put(count + 1, [_one(before[1], n) for n in places if -len(before[1]) <= n < len(before[1])] if many else _one(before[1], places[0]))
            elif fixed and len(given) == 1 and isinstance(given[0], str) and language == "js":
                del out[first:]
                out += [("O", ".", "."), ("W", given[0], None)]
            return
        if language == "ps" and before[0] not in "VW" and inside and all(item[0] in "WO" and item[1] not in "()," for item in inside):
            sort = "".join(item[1] for item in inside).lower()
            del out[first:]
            out.append(("T", sort[7:] if sort.startswith("system.") else sort, None))
            return
        if before[0] in "WVT" or before[0] == "O" and before[1] in (")", "]"):
            if fixed and len(given) == 1 and isinstance(given[0], str) and inside[0][2] is None:
                del out[first:]  # x["ev" + "al"] is shown as: x eval
                out.append(("S", given[0], ""))
            return
        if language == "js" and fixed and given:
            changed = self.changed
            self.put(count, given)
            self.changed = changed

    # --- the script as a whole ---

    def end(self):
        """The end of a statement."""
        out, start = self.out, self.start
        line = out[start:]
        if self.language == "js":
            place = start
            while place < len(out):  # var a = "x", b = "y"
                if place + 1 < len(out) and out[place][0] == "W" and out[place + 1][0] == "O" and out[place + 1][1] in ("=", "+="):
                    self.assign(out, place, next((n for n in range(place + 2, len(out)) if out[n][:2] == ("O", ",")), len(out)))
                place += 1
        else:
            place = start + (len(line) > 1 and line[0][0] == "W" and line[1][0] in "WV" and line[0][1].lower() in ("set", "const", "let", "dim"))
            while place < len(out) and out[place][0] == "T":
                place += 1
            if place + 1 < len(out) and out[place][0] in "WV" and out[place + 1][0] == "O" and out[place + 1][1] in ("=", "+="):
                self.assign(out, place, len(out))
        if self.changed and line:
            self.lines.append(_written(line))
        if line and (self.changed or _RUNS.search(" ".join(str(item[1]) for item in line if item[0] in "WS")[:2000])):
            self.made += [item[1] for item in line if item[0] == "S" and len(item[1]) >= 12]
        del out[start:]
        self.changed, self.opened = False, [n for n in self.opened if n < start]

    def assign(self, out, place, end):
        name, how = out[place][1], out[place + 1][1]
        name = name if self.language == "js" else name.lower()
        given = out[place + 2:end]
        value = given[0][1] if len(given) == 1 and given[0][0] in _VALUES else None
        if value is None and self.language == "ps" and len(given) > 2 and len(given) % 2 and all(
                item[0] in _VALUES if n % 2 == 0 else item[:2] == ("O", ",") for n, item in enumerate(given)):
            value = [item[1] for item in given[::2]]
        if how == "+=" and value is not None:
            old = self.values.get(name)
            value = None if old is None or isinstance(old, list) or isinstance(value, list) else \
                old + value if isinstance(old, int) and isinstance(value, int) else str(old) + str(value)
        if value is None or self.once is not None and how == "=" and self.once[name] != 1:
            self.values.pop(name, None)
            return
        try:
            self.values[name] = self.pay(value)
        except Stop:
            self.values.pop(name, None)

    def fill_in(self, raw):
        """The value of a PowerShell text in double quotes."""
        body = raw[1:-1].replace('""', '"') if raw[0] == '"' else raw[raw.index("\n") + 1:-2].rstrip("\r\n")

        def change(match):
            value = self.values.get("$" + (match[1] or match[2]).lower())
            if not isinstance(value, (str, int)):
                return match[0]
            self.changed = True
            return str(value)
        if "$" in body:
            body = _PS_NAME.sub(change, body)
        return re.sub(r"`(.)", lambda m: _PS_ESCAPE.get(m[1], m[1]), body, flags=re.S) if "`" in body else body

    def each(self, pieces, i):
        """``list | % { ... }``: work out what the block makes of every item. Returns the place after it, or None."""
        first = i + 2
        while self.is_value(-1) and self.is_sign(-2, ",") and self.is_value(-3):  # 1, 2, 3 | % { ... }
            more = self.out[-1][1]
            self.put(3, [*(self.out[-3][1] if isinstance(self.out[-3][1], list) else [self.out[-3][1]]), *(more if isinstance(more, list) else [more])])
        if not (self.is_value(-1) and first < len(pieces) and str(pieces[i + 1][1]).lower() in _EACH and pieces[first][:2] == ("O", "{")):
            return None
        depth, end = 0, first
        while end < len(pieces):
            if pieces[end][0] == "O":
                depth += (pieces[end][1] == "{") - (pieces[end][1] == "}")
                if not depth:
                    break
            end += 1
        block, items = pieces[first + 1:end], self.out[-1][1]
        items = items if isinstance(items, list) else [items]
        if end == len(pieces) or len(block) > 60 or len(block) * len(items) > 300_000:
            return None
        found = []
        for item in items:
            if [b[1] for b in block] in (["$_"], ["$_", ".", "value"], ["$_", ".", "Value"]):
                found.append(item)
                continue
            inner = _Reader("ps", self.budget, {**self.values, "$_": item})
            inner.read([*block, ("O", ")", ")")], False)
            if len(inner.out) != 2 or inner.out[0][0] not in _VALUES:
                return None
            found.append(inner.out[0][1])
        self.put(1, found)
        return end + 1

    def read(self, pieces, whole=True):
        if self.language == "js" and whole:
            self.once = collections.Counter(a[1] for a, b in zip(pieces, pieces[1:]) if a[0] == "W" and b[:2] == ("O", "="))
        i, size = 0, len(pieces)
        while i < size:
            piece = pieces[i]
            kind, value, raw = piece
            out = self.out
            if kind == "E":
                following = pieces[i + 1] if i + 1 < size else ("E", "", "")
                last = out[-1] if len(out) > self.start else None
                goes_on = whole and last and value == "\n" and (
                    self.language == "js" and (following[0] == "O" and following[1] in "+.,)]?:" or last[0] == "O" and last[1] in "+,(=[")
                    or self.language == "ps" and (last[0] == "O" and last[1] in ("+", ",", "|", "(", "=", "-f", "-join") or any(
                        n < len(out) and out[n][1] in "([" for n in self.opened[-1:])))
                if not goes_on:
                    self.end()
                i += 1
                continue
            if kind == "O" and value in ("{", "}", ";"):
                self.end()
                i += 1
                continue
            if kind == "O" and value == "|" and self.language == "ps":
                after = self.each(pieces, i)
                if after:
                    i = after
                    self.finish(pieces[i] if i < size else ("E", "", ""))
                    continue
            if kind == "S" and self.language == "ps" and raw[0] in '"@' and raw[:2] != "@'":
                out.append(("S", self.fill_in(raw), raw))
            else:
                out.append(piece)
                if kind == "W" and self.language == "ps" and "`" in raw.strip("`"):
                    self.changed = True
            if kind == "O" and value in "([":
                self.opened.append(len(out) - 1)
            self.finish(pieces[i + 1] if i + 1 < size else ("E", "", ""))
            i += 1
        if whole:
            self.end()

    def finish(self, following):
        try:
            self.settle(following)
        except _ERRORS:
            pass


def _written(line):
    """Pieces as text again. Texts without spaces lose their quotes, so that a command reads as one."""
    out, close = [], True  # close: no space in front of the next one
    for kind, value, _ in line:
        if kind == "L":
            value = ", ".join(map(str, value))
        elif kind == "S" and re.search(r"\s", value):
            value = '"' + value + '"'
        elif kind == "T":
            value = f"[{value}]"
        joins = kind == "O" and value in (".", "::")
        out += [str(value)] if close or joins else [" ", str(value)]
        close = joins
    return "".join(out)


# --- batch ---

_SET = re.compile(r"(?:^|[&|(@\s])set\s+(/[ap]\s+)?(\"?)([^=\s\"&|]+)=([^\"&|\r\n]*)", re.I)
_PERCENT = re.compile(r"%%|%~?[a-z]*[0-9*]|%([^%\r\n:=\s][^%\r\n:=]*)(?::([^%\r\n]*))?%", re.I)
_LATE = re.compile(r"!([^!\r\n:=\s]+)(?::([^!\r\n]*))?!")
_CUT = re.compile(r"~(-?\d+)(?:,(-?\d+))?$")
#: Set by Windows itself. What a file takes out of them is known, and any other use stays as it is.
_WINDOWS = {"comspec": "C:\\Windows\\system32\\cmd.exe", "public": "C:\\Users\\Public", "systemroot": "C:\\Windows", "windir": "C:\\Windows",
            "programfiles": "C:\\Program Files", "allusersprofile": "C:\\ProgramData", "programdata": "C:\\ProgramData", "systemdrive": "C:",
            "commonprogramfiles": "C:\\Program Files\\Common Files", "pathext": ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC"}
_OTHERS = {"path", "temp", "tmp", "appdata", "localappdata", "userprofile", "username", "computername", "homedrive", "homepath", "cd", "date", "time",
           "random", "errorlevel", "os", "processor_architecture", "number_of_processors", "programfiles(x86)", "userdomain", "logonserver",
           "cmdcmdline", "psmodulepath", "programw6432", "onedrive", "sessionname", "java_home", "prompt"}


def _batch(code, budget, values):
    """The lines of a batch file that read differently once their variables and ``^`` signs are gone. ``values`` gets its variables."""
    found = []

    def change(match):
        if match.re is _PERCENT and match[1] is None:
            return match[0]
        name, how = match[1].lower(), match[2]
        value = values.get(name)
        if value is None:
            if how is None or name not in _WINDOWS:
                return match[0] if name in _WINDOWS or name in _OTHERS or how is not None or match.re is _LATE else ""
            value = _WINDOWS[name]
        if how:
            cut = _CUT.match(how)
            if cut:
                first, size = int(cut[1]), cut[2]
                first = max(0, len(value) + first) if first < 0 else first
                value = value[first:]
                value = value if size is None else value[:int(size)] if int(size) else ""
            elif "=" in how:
                old, _, new = how.partition("=")
                if old and old[0] != "*":
                    value = re.sub(re.escape(old), lambda m: new, value, flags=re.I)
        budget[0] -= len(value)
        if budget[0] < 0:
            raise Stop
        return value

    for line in re.sub(r"\^\r?\n", "", code).splitlines():
        budget[0] -= len(line)
        if budget[0] < 0:
            break
        try:
            new = _PERCENT.sub(change, line) if "%" in line else line
            new = _LATE.sub(change, new) if "!" in new else new
        except Stop:
            break
        if "^" in new:
            parts = new.split('"')
            new = '"'.join(re.sub(r"\^(.)", r"\1", part) if n % 2 == 0 else part for n, part in enumerate(parts))
        for match in _SET.finditer(new):
            if match[1] and match[1].strip().lower() == "/p":
                values.pop(match[3].lower(), None)
            else:
                values[match[3].lower()] = match[4] if match[2] else match[4].rstrip("\r\n")
        if new != line and new.strip():
            found.append(new)
    return found


# --- everything ---

_BLOCK = re.compile(r"<script\b([^>]{0,1000})>(.*?)(?:</script|\Z)", re.I | re.S)
_SHELL = re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]*", re.I)
_COMMAND = re.compile(r"[ \t\"]-c(?:ommand)?[ \t]+([^\r\n]{12,})", re.I)
_CODE = re.compile(r"[+&(]\s*['\"]|\bchr\w*\s*\(|\[char|fromcharcode|`|-join|-f\b|reverse|replace|base64|\^|%\w+%", re.I)
_SCRAMBLED = re.compile(r"_0x[0-9a-f]{4,6}\b")
MAX_SCRIPT = 1_500_000   # longer JavaScript is only looked at piece by piece
#: Without any of these a script does not hide much, and working it out would only take time.
_WORTH_IT = re.compile(r"_0x[0-9a-f]{4}|charCodeAt|fromCharCode|\batob\b|unescape|base64|\beval\b|\bFunction\s*\(|ActiveXObject|WScript|child_process|createDecipher|CryptoJS|"
                       r"\.reverse\(\)|\]\.join\(|parseInt\([^()]{1,60},\s*(?:16|0x10|36|2)\)")

_WORTH_IT_PS = re.compile(r"-bxor|\[char|\[scriptblock|\biex\b|invoke-expression|frombase64|-join|-f\b|reverse|[&.]\s*\(|\.invoke|replace|`\w|['\"]\s*\+|split|enc|createdecryptor|securestring", re.I)


def _work_out(code, language, side):
    """What a whole JavaScript or PowerShell file does with its texts, also those from loops and functions."""
    notes = Notes()
    if language == "ps":
        if len(code) > MAX_SCRIPT or not _WORTH_IT_PS.search(code):
            return []
        notes.own = side.own
        lines = psrun.undo(code, notes, side.names)[0]
        side.files.update(notes.files)
        side.locked.update(notes.locked)
        return lines
    scrambled = len(set(_SCRAMBLED.findall(code[:3_000_000]))) >= 25
    if len(code) > MAX_SCRIPT or not _WORTH_IT.search(code):
        lines, whole, solved = [], not scrambled, True
    else:
        lines, whole, solved = jsrun.undo(code, notes)
        side.files.update(notes.files)
        side.locked.update(notes.locked)
    if scrambled and not (whole and solved):
        side.trouble.append("it was scrambled with javascript-obfuscator or something like it, and only some of its text could be read")
    return lines


def undo(code, language, budget=None, depth=0, side=None):
    """Texts that only show once the hidden parts of ``code`` are undone."""
    budget = budget if budget is not None else [MAX_WORK]
    side = side or Side(code)
    found = []
    if "#@~^" in code:
        for plain in encoded(code):
            found += [plain, *undo(plain, language, budget, depth + 1, side)] if depth < MAX_NESTED else [plain]
    if language == "web":
        kept = "js"
        for match in _BLOCK.finditer(code):
            kept = "vb" if re.search(r"vbs", match[1], re.I) else "js" if re.search(r"javascript|jscript", match[1], re.I) else kept
            found += undo(match[2], kept, budget, depth, side)
        return found
    made = []
    if language == "bat":
        lines = _batch(code, budget, side.names)
        found += ["\n".join(lines)] if lines else []
        made = [m[0] for text in (code, *found) for m in _SHELL.finditer(text)]
        made += [m[1] for text in (code, *found) for m in _COMMAND.finditer(text)]  # also when the program has another name
        for command in dict.fromkeys(made):
            command = command.replace("%%", "%").replace('\\"', "\0").replace('"', " ").replace("\0", '"')
            found += undo(command, "ps", budget, depth + 1, side) if depth < MAX_NESTED else []
        return found
    reader = _Reader(language, budget)
    try:
        reader.read(_pieces(code, language))
    except _ERRORS:
        pass
    found += ["\n".join(reader.lines)] if reader.lines else []
    if language in ("js", "ps") and depth < 2:
        lines = _work_out(code, language, side)
        found += ["\n".join(lines)] if lines else []
        reader.made += [line for line in lines if language == "js" and _SHELL.search(line)]
    if depth < MAX_NESTED:
        for text in dict.fromkeys(reader.made):
            shell = _SHELL.search(text)
            if budget[0] > 0 and (shell or _CODE.search(text)):
                found += undo(text, "ps" if shell else language, budget, depth + 1, side)
    return found
