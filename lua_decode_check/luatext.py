"""Small helpers for reading Lua source as text."""
import re

STRING = re.compile(rb"\"((?:[^\"\\]|\\.)*)\"|'((?:[^'\\]|\\.)*)'|\[(=*)\[(.*?)\]\3\]", re.S)
_ESCAPE = re.compile(rb"\\(z\s*|x[0-9a-fA-F]{2}|\d{1,3}|.)", re.S)
_NAMED = {b"n": b"\n", b"t": b"\t", b"r": b"\r", b"a": b"\a", b"b": b"\b", b"f": b"\f", b"v": b"\v"}
_HEXNUM = re.compile(r"\b0[xX][0-9a-fA-F_]+(?:\.[0-9a-fA-F]*)?(?:[pP][+-]?\d+)?")


def _escape(match):
    body = match[1]
    if body[:1] == b"z":
        return b""
    if body[:1] == b"x" and len(body) == 3:
        return bytes([int(body[1:], 16)])
    if body.isdigit():
        return bytes([int(body) & 255])
    return _NAMED.get(body, body)


def unescape(raw):
    """Turn the inside of a quoted Lua string into the bytes it stands for."""
    return _ESCAPE.sub(_escape, raw)


def literals(source, minimum=0):
    """Yield (start, end, value) for every string literal of at least ``minimum`` bytes."""
    for match in STRING.finditer(source):
        if match.end() - match.start() < minimum:
            continue
        if match[4] is not None:
            value = match[4]
        else:
            value = unescape(match[1] if match[1] is not None else match[2])
        if len(value) >= minimum:
            yield match.start(), match.end(), value


_TOKEN = re.compile(
    rb"--\[(=*)\[.*?\]\1\]|--[^\r\n]*|"                                    # comments
    rb"\"(?:\\z\s*|\\\r\n|\\.|[^\"\\\r\n])*\"|'(?:\\z\s*|\\\r\n|\\.|[^'\\\r\n])*'|"  # quoted strings
    rb"\[(=*)\[.*?\]\2\]|"                                                # long strings
    rb"[\"'`]|//|/\*", re.S)                                              # not (plain) Lua


def split_comments(source):
    """Return (code, comments).

    Whenever the text is not clearly plain Lua, all of it counts as code. Otherwise something
    could be hidden by making working code look like a comment.
    """
    if source[:1] == b"#":
        return source, b""
    code, comments, last = [], [], 0
    for match in _TOKEN.finditer(source):
        token = match[0]
        if len(token) <= 2 and token in (b'"', b"'", b"`", b"//", b"/*"):
            return source, b""
        if token[:2] == b"--":
            code += (source[last:match.start()], b" ")
            comments.append(token)
            last = match.end()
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
