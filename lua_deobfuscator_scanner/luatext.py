"""Small helpers for reading Lua source as text."""
import re

_OPEN = re.compile(rb"[\"']|\[=*\[")
_CLOSE = {b'"': re.compile(rb"[^\"\\]*(?:\\.[^\"\\]*)*\"", re.S), b"'": re.compile(rb"[^'\\]*(?:\\.[^'\\]*)*'", re.S)}
_ESCAPE = re.compile(rb"\\(z\s*|x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]{1,8}\}|\d{1,3}|.)", re.S)
_NAMED = {b"n": b"\n", b"t": b"\t", b"r": b"\r", b"a": b"\a", b"b": b"\b", b"f": b"\f", b"v": b"\v"}
_HEXNUM = re.compile(r"\b0[xX][0-9a-fA-F_]+(?:\.[0-9a-fA-F]*)?(?:[pP][+-]?\d+)?")


def _escape(match):
    body = match[1]
    if body[:1] == b"z":
        return b""
    if body[:1] == b"x" and len(body) == 3:
        return bytes([int(body[1:], 16)])
    if body[:2] == b"u{":
        number = int(body[2:-1], 16)
        return chr(number).encode("utf-8", "surrogatepass") if number < 0x110000 else b"?"
    if body.isdigit():
        return bytes([int(body) & 255])
    return _NAMED.get(body, body)


def unescape(raw):
    """Turn the inside of a quoted Lua string into the bytes it stands for."""
    return _ESCAPE.sub(_escape, raw)


def literals(source, minimum=0):
    """Yield (start, end, value) for every string literal of at least ``minimum`` bytes."""
    endless = set()  # kinds that have no end from here on, so a script cannot make this search again and again
    match = _OPEN.search(source)
    while match:
        start, first, mark = match.start(), match.end(), match[0]
        last = -1
        if mark not in endless:
            if mark in _CLOSE:
                closing = _CLOSE[mark].match(source, first)
                end = closing.end() if closing else -1
                last = end - 1 if closing else -1
            else:
                last = source.find(b"]" + mark[1:-1] + b"]", first)
                end = last + len(mark)
        if last < 0:
            endless.add(mark)
            match = _OPEN.search(source, start + 1)
            continue
        if end - start >= minimum:
            value = unescape(source[first:last]) if mark in _CLOSE else source[first:last]
            if len(value) >= minimum:
                yield start, end, value
        match = _OPEN.search(source, end)


_TOKEN = re.compile(
    rb"(?P<long>(?:--)?\[=*\[)|--[^\r\n]*|"                                 # long strings and comments
    rb"\"(?:\\z\s*|\\\r\n|\\.|[^\"\\\r\n])*\"|'(?:\\z\s*|\\\r\n|\\.|[^'\\\r\n])*'|"  # quoted strings
    rb"[\"'`]|//|/\*", re.S)                                              # not (plain) Lua


_LINE = re.compile(rb"[^\r\n]*")


def split_comments(source):
    """Return (code, comments).

    Whenever the text is not clearly plain Lua, all of it counts as code. Otherwise something
    could be hidden by making working code look like a comment.
    """
    if source[:1] == b"#":
        return source, b""
    code, comments, last, endless = [], [], 0, set()
    match = _TOKEN.search(source)
    while match:
        token, start, end = match[0], match.start(), match.end()
        if match["long"]:
            mark = b"]" + token.lstrip(b"-")[1:-1] + b"]"
            end = -1 if mark in endless else source.find(mark, end)
            if end >= 0:
                end += len(mark)
            else:
                endless.add(mark)
                if token[:2] != b"--":
                    match = _TOKEN.search(source, start + 1)
                    continue
                end = _LINE.match(source, start).end()  # only a comment of one line
            token = source[start:end]
        if len(token) <= 2 and token in (b'"', b"'", b"`", b"//", b"/*"):
            return source, b""
        if token[:2] == b"--":
            code += (source[last:start], b" ")
            comments.append(token)
            last = end
        match = _TOKEN.search(source, end)
    code.append(source[last:])
    return b"".join(code), b"\n".join(comments)


def plain_numbers(text):
    """Rewrite hexadecimal numbers as decimal ones, which makes loaders easier to read."""

    def convert(match):
        token = match[0].replace("_", "")
        try:
            value = float.fromhex(token) if re.search(r"[pP.]", token) else int(token, 16)
            return str(int(value)) if value == int(value) else str(value)
        except (ValueError, OverflowError):
            return match[0]

    return _HEXNUM.sub(convert, text)


def printable(data):
    return all(c in (9, 10, 13) or 32 <= c < 127 for c in data)


def strings(data, minimum=4):
    """Readable ASCII runs in binary data, without repeats, in order."""
    found = re.findall(rb"[\x20-\x7e]{%d,}" % minimum, data)
    return list(dict.fromkeys(s.decode("ascii") for s in found))


def safe(text, limit=300):
    """Make text from a sample harmless to print: no terminal control codes, no huge lines."""
    clean = "".join(c if c.isprintable() else "\\x%02x" % ord(c) if ord(c) < 256 else "?" for c in text)
    return clean if len(clean) <= limit else clean[:limit] + "..."
