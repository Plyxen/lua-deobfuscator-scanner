"""Undo the simple ways to hide the text of a Lua script: a fixed key, a shift, a password that
stands in the script, an own base64 alphabet, reversed text and lists of numbers.

Nothing in the script is run. A key is only believed when nearly all texts become readable with it.
"""
import re

from .luatext import literals, split_comments, unescape
from .luraph import _WEIGHT, readable

MAX_TEXTS = 20_000
_QUOTED = r"""(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')"""
_LIST = r"\{\s*\d{1,3}(?:\s*,\s*\d{1,3}){3,}\s*,?\s*\}"
_CALL = re.compile(
    rf"(?<![\w.:])([A-Za-z_][\w.:]{{0,80}})\s*\(\s*({_QUOTED}|{_LIST})\s*,\s*(-?\d{{1,6}}|0x[0-9A-Fa-f]{{1,4}}|{_QUOTED})\s*\)".encode(), re.S)
_LISTS = re.compile(_LIST.encode())
_REVERSED = re.compile(rf"\breverse\s*\(\s*({_QUOTED})\s*\)|\(\s*({_QUOTED})\s*\)\s*:\s*reverse\s*\(".encode(), re.S)
_PLACE = re.compile(rb"""\[?\s*(?:"((?:\\\d{1,3}|\\.|[^"\\]))"|'((?:\\\d{1,3}|\\.|[^'\\]))'|\b([A-Za-z]))\s*\]?\s*=\s*"""
                    rb"""(-?\s*\(?-?\d+\)?(?:\s*[+-]\s*\(?-?\d+\)?)*)\s*[,;}]""")


def _natural(texts):
    """How much the texts look like words, from about -6 to 2; random letters and signs give less than 1."""
    size = sum(map(len, texts))
    return sum(_WEIGHT[v] for text in texts for v in text) / size if size else -9


#: Words that turn up in nearly every script. Without some of them a guessed key is not believed.
_WORDS = re.compile(
    rb"function|return|local|string|table|insert|remove|concat|format|print|error|require|loadstring|load|pcall|unpack|"
    rb"https?|www|discord|webhook|github|pastebin|download|request|response|token|username|password|user|name|value|"
    rb"game|player|local|client|server|entity|weapon|event|callback|render|screen|color|menu|config|settings?|"
    rb"enabled?|disabled?|button|slider|checkbox|visible|default|message|hello|world|text|file|path|open|close|read|write|"
    rb"execute|powershell|command|shell|windows|system|math|random|floor|time|tick|angle|speed|distance|damage|"
    rb"get|set|the|and|for|with|this|that|you|your|not|from|have|script|version|update|check|key|data|json|code|run|"
    rb"head|body|character|humanoid|service|instance|workspace|gui|frame|label|ammo|health|target|mode|type", re.I)


def _words(texts):
    """(share of the text that is known words, number of different ones)"""
    found = [m[0].lower() for text in texts for m in _WORDS.finditer(text)]
    return sum(map(len, found)) / max(1, sum(map(len, texts))), len(set(found))


def _good(texts, share=0.8):
    """Whether these are the real texts. Short ones prove little, so enough is needed in total."""
    texts = [t for t in texts if t]
    fine = [t for t in texts if readable(t)]
    if sum(map(len, fine)) < 12 or len(fine) < share * len(texts) or _natural(fine) < 0.9:
        return False
    covered, different = _words(fine)
    return covered > 0.12 and different >= 3


def _values(raw):
    """A quoted string or a list of numbers from the source as bytes, or None."""
    if raw[:1] == b"{":
        numbers = [int(n) for n in re.findall(rb"\d+", raw)]
        return bytes(numbers) if max(numbers) < 256 else None
    return unescape(raw[1:-1])


_XOR = [bytes(v ^ k for v in range(256)) for k in range(256)]
_ADD = [bytes(v + k & 255 for v in range(256)) for k in range(256)]

_MINUS = bytes(-v & 255 for v in range(256))


def _repeat(data, key, how):
    size = len(data)
    if how == "sub":  # the same as adding what is missing to 256
        key = key.translate(_MINUS)
    a, b = (int.from_bytes(v, "little") for v in (data, (key * (size // len(key) + 1))[:size]))
    if how != "xor":
        # add all letters at once: seven bits of each, then the eighth without what it would carry over
        low = int.from_bytes(b"\x7f" * size, "little")
        return ((a & low) + (b & low) ^ (a ^ b) & int.from_bytes(b"\x80" * size, "little")).to_bytes(size, "little")
    return (a ^ b).to_bytes(size, "little")


def _with_calls(code):
    """``decode("...", key)``: each text comes with its own key."""
    calls = {}
    for match in _CALL.finditer(code):
        data, key = _values(match[2]), match[3]
        if data:
            calls.setdefault((match[1], key[:1] in b"\"'"), []).append((match.start(2), data, key))
    for (name, password), found in calls.items():
        if password:
            keys = [unescape(key[1:-1]) for _, _, key in found]
            if not all(keys):
                continue
            ways = [("a password next to the text", [_repeat(d, k, how) for (_, d, _), k in zip(found, keys)])
                    for how in ("xor", "add", "sub")]
        else:
            keys = [int(key, 16 if key[:2] == b"0x" else 10) & 255 for _, _, key in found]
            ways = [("a number next to the text", [d.translate(table[k if sign > 0 else -k & 255])
                                                  for (_, d, _), k in zip(found, keys)])
                    for table, sign in ((_XOR, 1), (_ADD, 1), (_ADD, -1))]
        before = [d for _, d, _ in found]
        way, texts = max(ways, key=lambda w: (sum(map(readable, filter(None, w[1]))), _words(w[1])))
        # normal calls also look like f("text", 5), so the new text must be clearly better than the old one
        if _good(texts) and not _good(before) and _words(texts)[0] > 2 * _words(before)[0]:
            yield way, [(at, t) for (at, _, _), t in zip(found, texts)]


def _same_key(items, passwords, others=()):
    """One key for all texts. ``others`` look like normal text, but some can be hidden with it too."""
    datas = [d for _, d in items]
    # the longer texts prove more
    sample = sorted(datas, key=len, reverse=True)[:40]
    best = (0, None, None)

    def attempt(how, change):
        nonlocal best
        texts = [change(d) for d in sample[:4]]
        if sum(map(readable, texts)) < 0.7 * len(texts):
            return
        texts = [change(d) for d in sample]
        score = _natural(texts)
        if score > best[0] and _good(texts, 0.7):
            best = score, how, change

    for key in range(1, 256):
        attempt("one fixed key (xor)", lambda d, t=_XOR[key]: d.translate(t))
        attempt("letters moved by a fixed number", lambda d, t=_ADD[key]: d.translate(t))
    for step in (1, 255):
        steps = bytes(i * step & 255 for i in range(256))
        for key in range(256):
            moved = steps.translate(_ADD[key])
            attempt("a key that counts up or down", lambda d, k=moved: _repeat(d, k, "xor"))
            attempt("a key that counts up or down", lambda d, k=moved: _repeat(d, k, "add"))
    for key in passwords:
        for how in ("xor", "add", "sub"):
            attempt("a password that stands in the script", lambda d, k=key, h=how: _repeat(d, k, h))
    if best[2]:
        more = [(at, d, best[2](d)) for at, d in others]
        more = [(at, new) for at, old, new in more if readable(new) and _words([new])[0] > max(0.25, 2 * _words([old])[0])]
        return best[1], [(at, best[2](d)) for at, d in items] + more
    return None


def _sum(text):
    """``-12+(-3)-4`` as a number."""
    text = re.sub(rb"[()\s]", b"", text).replace(b"--", b"+").replace(b"+-", b"-").replace(b"-+", b"-")
    return sum(int(n) for n in re.findall(rb"[+-]?\d+", text))


def _alphabets(code, values):
    """Lists of 64 different characters, written as one string or as a table character = place."""
    standard = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    for _, value in values:
        if len(value) in (64, 65) and len(set(value)) == len(value) and not value.startswith(standard):
            yield {c: i for i, c in enumerate(value[:64])}
    places, last = {}, None
    for match in _PLACE.finditer(code):
        if last is not None and match.start() - last > 6:
            places = {}
        last = match.end()
        char = unescape(match[1] or match[2] or match[3])
        places[char[0]] = _sum(match[4])
        if len(places) == 64:
            if sorted(places.values()) == list(range(64)):
                yield dict(places)
            places, last = {}, None


def _own_base64(items, places):
    texts = []
    for at, value in items:
        value = value.rstrip(b"=")
        if len(value) < 2 or len(value) % 4 == 1 or any(c not in places for c in value):
            continue
        bits = 0
        for c in value:
            bits = bits << 6 | places[c]
        size = len(value) * 6 // 8
        texts.append((at, (bits >> len(value) * 6 - size * 8).to_bytes(size, "big")))
    # some normal texts can fit the alphabet by accident
    kept = [(at, t) for at, t in texts if readable(t)]
    return kept if len(kept) >= 0.6 * len(texts) and _good([t for _, t in kept]) else None


def _hidden(value):
    """Whether a string is not text, colour codes or a memory pattern."""
    return len(value) >= 3 and b"\xcc\xcc" not in value and b"\0\0" not in value and not readable(value)


def _clearly_hidden(value):
    strange = sum(not (32 <= v < 127 or v in (9, 10, 13)) for v in value)
    return len(value) >= 6 and strange > 0.25 * len(value) and len(set(value)) > 0.4 * min(len(value), 100)


def solve(source):
    """Return (list of (how it was hidden, texts), number of texts that stay hidden)."""
    code, _ = split_comments(source)
    values = [(start, value) for start, _, value in literals(code) if 0 < len(value) <= 20_000]
    lists = [(m.start(), bytes(numbers)) for m in _LISTS.finditer(code)
             for numbers in [[int(n) for n in re.findall(rb"\d+", m[0])]] if max(numbers) < 256]
    if len(values) + len(lists) > MAX_TEXTS:
        values, lists = values[:MAX_TEXTS], lists[:MAX_TEXTS]
    results, done = [], set()

    def add(how, texts):
        texts = [(at, t) for at, t in texts if t and readable(t)]
        done.update(at for at, _ in texts)
        results.append((how, list(dict.fromkeys(t.decode("utf-8", "replace") for _, t in texts))))

    turned = [(m.start(), _values(m[1] or m[2])[::-1]) for m in _REVERSED.finditer(code)]
    turned = [(at, t) for at, t in turned if t]
    if turned and all(readable(t) for _, t in turned):
        add("reversed text", turned)
    for how, texts in _with_calls(code):
        add(how, texts)
    for places in _alphabets(code, values):
        texts = _own_base64([v for v in values if v[0] not in done], places)
        if texts:
            add("an own base64 alphabet", texts)
            break
    hidden = [(at, v) for at, v in values if at not in done and _hidden(v)]
    if sum(len(v) for _, v in hidden) >= 12:
        passwords = list(dict.fromkeys(v for _, v in values if 2 <= len(v) <= 64))[:300]
        known = {at for at, _ in hidden} | done
        found = _same_key(hidden, passwords, [v for v in values if v[0] not in known])
        if found:
            add(*found)
            hidden = [(at, v) for at, v in hidden if at not in done]
    hidden = [v for _, v in hidden if _clearly_hidden(v)]
    if len(lists) >= 2:
        plain = [t for t in lists if readable(t[1])]
        if len(plain) >= 0.8 * len(lists) and _good([t for _, t in plain]):
            add("lists of numbers", plain)
        elif sum(len(v) for _, v in lists) >= 24:
            found = _same_key(lists, list(dict.fromkeys(v for _, v in values if 2 <= len(v) <= 64))[:300])
            if found:
                add("lists of numbers with " + found[0], found[1])
    long = sum(len(v) >= 4 for _, v in values)
    left = len(hidden) if len(hidden) >= 15 and len(hidden) >= 0.3 * long else 0
    return results, left
