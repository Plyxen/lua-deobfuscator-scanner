"""Open the containers used by common Lua protectors, without running them.

Each unpacker takes the bytes of a script and returns a list of Result objects.
The formats were worked out from real samples, so newer protector versions may differ.
"""
import base64
import binascii
import collections
import ctypes
import itertools
import re
import struct
import sys
import zlib

from . import files
from .luatext import literals, plain_numbers, printable, strings

MAX_OUTPUT = 50_000_000


class Result:
    def __init__(self, protector, label, data=b"", texts=(), notes=(), loader=None, complete=False, functions=()):
        self.protector = protector
        self.label = label
        self.data = data
        self.texts = list(texts)
        self.notes = list(notes)
        self.loader = loader
        #: True only when the whole container was parsed, so ``texts`` is the full list.
        self.complete = complete
        #: The texts of each function on its own, where the format shows that.
        self.functions = list(functions)


class Bad(Exception):
    """The data does not have the layout that was tried."""


class Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def take(self, count):
        if count < 0 or self.pos + count > len(self.data):
            raise Bad
        self.pos += count
        return self.data[self.pos - count:self.pos]

    def unpack(self, fmt):
        return struct.unpack(fmt, self.take(struct.calcsize(fmt)))

    def count(self):
        value = self.unpack("<i")[0]
        if not 0 <= value <= len(self.data):
            raise Bad
        return value


_READABLE = bytes([9, 10, 13, *range(32, 127)])


# --- shared encodings -------------------------------------------------------

def _flat(groups):
    return list(dict.fromkeys(text for group in groups for text in group))


def hex_rle(body):
    """Hex pairs where e.g. ``4H`` or ``4Q`` means "repeat the next byte 4 times".

    Returns (bytes, number of pairs that made no sense).
    """
    out, repeat, bad = bytearray(), 1, 0
    for i in range(0, len(body) - 1, 2):
        pair = body[i:i + 2]
        try:
            out += bytes([int(pair, 16)]) * repeat
            repeat = 1
        except ValueError:
            if pair[1:2].isalpha() and pair[:1].isalnum():
                repeat = int(pair[:1], 36)
            else:
                bad += 1
                repeat = 1
        if len(out) > MAX_OUTPUT:
            raise Bad
    return bytes(out), bad


def base85(body):
    """Luraph's base85: five characters from ``!`` to ``u``, with ``z`` for four zero bytes."""
    body = bytes(c for c in body.replace(b"z", b"!!!!!") if 33 <= c <= 117)
    out = bytearray()
    for i in range(0, len(body), 5):
        group = body[i:i + 5]
        value = 0
        for c in group + b"u" * (5 - len(group)):
            value = value * 85 + c - 33
        out += struct.pack(">I", value & 0xFFFFFFFF)[:len(group) - 1 if len(group) < 5 else 4]
    return bytes(out)


def lzw36(body):
    """LZW whose codes are written in base 36, each with a one-character length in front."""
    codes, pos = [], 0
    try:
        while pos < len(body):
            size = int(body[pos:pos + 1], 36)
            codes.append(int(body[pos + 1:pos + 1 + size], 36))
            pos += 1 + size
    except ValueError as error:
        raise Bad from error
    if not codes or codes[0] > 255:
        raise Bad
    table = {i: bytes([i]) for i in range(256)}
    previous = table[codes[0]]
    out = bytearray(previous)
    for code in codes[1:]:
        if code in table:
            entry = table[code]
        elif code == len(table):
            entry = previous + previous[:1]
        else:
            raise Bad
        out += entry
        table[len(table)] = previous + entry[:1]
        previous = entry
        if len(out) > MAX_OUTPUT:
            raise Bad
    return bytes(out)


def _sized_strings(data, minimum=1, limit=4000):
    """Strings stored as a type byte, a 32-bit length and the text."""
    found, pos = [], 0
    while pos + 5 <= len(data):
        size = struct.unpack_from("<I", data, pos + 1)[0]
        if minimum <= size < limit:
            text = data[pos + 5:pos + 5 + size]
            if len(text) == size and printable(text):
                found.append(text.decode("ascii"))
                pos += 5 + size
                continue
        pos += 1
    return list(dict.fromkeys(found))


# --- Luraph -----------------------------------------------------------------

_STEP = re.compile(r"=\((\w+)\*(\w+)\+(\d+)\)%256")


def luraph_keys(loader):
    """Find ``k = (a*k + c) % 256`` in a loader: the byte stream that hides its strings.

    ``a`` is often kept in a variable, so then every value that gives a full cycle is returned.
    """
    found = []
    for m in _STEP.finditer(loader):
        known = [int(x) for x in m.groups()[:2] if x.isdigit()]
        for mul in known or range(1, 256, 4):
            if (mul, int(m[3])) not in found:
                found.append((mul, int(m[3])))
    return found


def _xor(left, right):
    size = len(left)
    return (int.from_bytes(left, "little") ^ int.from_bytes(right, "little")).to_bytes(size, "little")


class _Stream:
    """The running key ``k = (mul*k + add) % 256`` laid over text; it only moves on when a string is read."""

    def __init__(self, data, mul, add):
        self.data = data
        order, state, seen = [], data[0], set()
        while state not in seen:
            seen.add(state)
            order.append(state)
            state = (mul * state + add) & 255
        self.cycle = len(order) if state == data[0] else 0
        self.keys = bytes(order) * 24
        self.longest = self.cycle * 20

    def read(self, pos, size, phase, minimum=3):
        """The text at ``pos`` if the key fits there, else None. Up to 15 junk bytes may come first."""
        # the last bytes first: almost every wrong guess stops here
        at = pos + max(size - 8, min(size - 1, 15))
        if _xor(self.data[at:pos + size], self.keys[phase + at - pos:phase + size]).translate(None, _READABLE):
            return None
        plain = _xor(self.data[pos:pos + size], self.keys[phase:phase + size])
        for skip in range(min(16, size - minimum + 1)):
            if not plain[skip:].translate(None, _READABLE):
                return plain[skip:].decode("ascii")
        return None

    def anywhere(self, pos, size, minimum):
        for phase in range(self.cycle):
            text = self.read(pos, size, phase, minimum)
            if text is not None:
                return phase, text
        return None

    def strings(self, tags):
        found, pos, phase, last, data = [], 1, 0, 0, self.data
        while pos + 5 < len(data):
            if data[pos] in tags:
                size = int.from_bytes(data[pos + 1:pos + 5], "little")
                if 1 <= size < self.longest and pos + 5 + size <= len(data):
                    # a short text proves little, so only trust it right after another one
                    near = pos - last <= 64
                    text = self.read(pos + 5, size, phase, 1 if near else 6)
                    hit = None if text is None else (phase, text)
                    if hit is None and size >= 14:
                        hit = self.anywhere(pos + 5, size, 12)
                    if hit:
                        found.append(hit[1])
                        phase = (hit[0] + size) % self.cycle
                        pos = last = pos + 5 + size
                        continue
            pos += 1
        return found


def _luraph_texts(data, candidates):
    """Read the strings with every key that fits; one file can hold several programs, each with its own key."""
    places = []
    for pos in range(1, len(data) - 5):
        size = int.from_bytes(data[pos + 1:pos + 5], "little")
        if 28 <= size <= 200 and pos + 5 + size <= len(data) and len(set(data[pos + 5:pos + 5 + size])) > size * 0.45:
            places.append((pos, size))
            if len(places) == 400:
                break
    keys, texts = [], []
    for mul, add in candidates:
        stream = _Stream(data, mul, add)
        # 24 readable characters in a row do not happen by accident
        tags = {data[pos] for pos, size in places if stream.anywhere(pos + 5, size, 24)}
        if tags:
            keys.append((mul, add))
            texts += stream.strings(tags)
    return keys, [t for t in dict.fromkeys(texts) if len(t) >= 3]


def luraph(source):
    results = []
    for start, end, value in literals(source, 200):
        if value[:3] != b"LPH":
            continue
        text = source[:start] + b'"<PACKED DATA>"' + source[end:]
        loader = plain_numbers(text.decode("latin-1"))
        body = value[4:]
        if value[3:4] == b")":
            results.append(Result(
                "Luraph 14", "base85 container", base85(body), loader=loader,
                notes=["Container opened. Its text has another layer that differs per file: NOT readable here."]))
            continue
        try:
            data, bad = hex_rle(body)
        except Bad:
            continue
        if not data or bad > len(body) // 100:
            continue
        notes, texts = [], []
        keys, texts = _luraph_texts(data, luraph_keys(loader))
        for mul, add in keys:
            notes.append(f"String key found: k = ({mul}*k + {add}) % 256")
        if not keys:
            notes.append("No string key found.")
        notes.append("Mostly the protector's own text. The script's main text can have a second layer: "
                     "treat it as NOT checked.")
        results.append(Result("Luraph 13", "hex container", data, texts, notes, loader))
    return results


# --- IronBrew2 --------------------------------------------------------------

def ironbrew2(source):
    results = []
    for _, _, value in literals(source, 100):
        if value[:4] != b"LOL!":
            continue
        try:
            data, bad = hex_rle(value[4:])
        except Bad:
            continue
        if not data or bad > len(value) // 100:
            continue
        texts = _sized_strings(data)
        results.append(Result("IronBrew2", "LOL! container", data, texts or strings(data),
                              [] if texts else ["Text is encrypted in this file; showing raw strings."]))
    return results


# --- MoonSec V3 -------------------------------------------------------------

_WORDS = (b"string", b"table", b"function", b"return", b"insert", b"local ", b"get", b"math", b"print")


def _moonsec_bytes(value, key, limit=None):
    table = {c: i for i, c in enumerate(value[:16])}
    body = value[16:16 + limit * 2] if limit else value[16:]
    out, rolling = bytearray(), key
    for i in range(0, len(body) - 1, 2):
        # characters outside the alphabet are junk and count as 0
        out.append((table.get(body[i], 0) * 16 + table.get(body[i + 1], 0) + rolling) & 255)
        rolling = (rolling + key) & 255
    return bytes(out)


def _moonsec_parse(data, order, tags):
    """Read the function tree. ``order`` and ``tags`` are shuffled in every protected file."""
    reader, functions = Reader(data), []

    def function(depth):
        if depth > 60:
            raise Bad
        consts = []
        functions.append(consts)
        for section in order:
            if section == "I":
                for _ in range(reader.count()):
                    flags = reader.take(1)[0]
                    if flags & 1:
                        continue
                    reader.take(4 + (4, 4, 4, 6)[flags >> 1 & 3])
            elif section == "C":
                for _ in range(reader.count()):
                    tag = reader.take(1)[0]
                    if tag == tags[0]:
                        if reader.take(1)[0] > 1:
                            raise Bad
                    elif tag == tags[1]:
                        reader.take(8)
                    elif tag == tags[2]:
                        consts.append(reader.take(reader.count()))
                    elif tag > 8:
                        raise Bad
            elif section == "F":
                for _ in range(reader.count()):
                    function(depth + 1)
            else:
                reader.take(1)

    function(0)
    if len(data) - reader.pos > 8:
        raise Bad
    return functions


def _moonsec_texts(functions):
    """The texts of each function, with the second key removed."""
    raw = [c for f in functions for c in f]
    hidden = [c for c in raw if len(c) > 1 and c[0] > 127]

    def score(key):
        # whole texts that become readable count first, then ordinary letters
        plain = [bytes(x + key & 255 for x in c[1:]) for c in hidden]
        return (sum(not c.translate(None, _READABLE) for c in plain),
                sum(97 <= x <= 122 or x in (32, 95) for c in plain for x in c))

    key = max(range(256), key=score) if hidden else 0

    def plain(c):
        if len(c) > 1 and c[0] > 127:
            c = bytes(x + key & 255 for x in c[1:])
        return c.decode("utf-8", "replace")

    return [[plain(c) for c in f] for f in functions]


def moonsec(source):
    results = []
    for _, _, value in literals(source, 400):
        alphabet = bytes(set(value[:16]))
        if len(alphabet) != 16 or len(value.translate(None, alphabet)) > len(value) // 6:
            continue

        def score(key):
            sample = _moonsec_bytes(value, key, 6000)
            return sum(sample.count(w) for w in _WORDS) + sample.count(b"\0") / 60

        best = None
        # the right key usually scores highest, but not always
        likely = sorted(range(256), key=score, reverse=True)[:4]
        zeros = sorted(range(256), key=lambda k: _moonsec_bytes(value, k, 400).count(b"\0"), reverse=True)[:4]
        data = _moonsec_bytes(value, likely[0])
        for key in dict.fromkeys(likely + zeros):
            attempt = _moonsec_bytes(value, key)
            if printable(attempt):
                data = attempt
                break
            for order in itertools.permutations("ICFN"):
                for tags in itertools.permutations(range(7), 3):
                    try:
                        functions = _moonsec_parse(attempt, order, tags)
                    except (Bad, struct.error, RecursionError):
                        continue
                    size = sum(len(c) for f in functions for c in f)
                    if best is None or size > best[0]:
                        best = size, functions
            if best and best[0]:
                data = attempt
                break
        if best and best[0]:
            groups = _moonsec_texts(best[1])
            results.append(Result("MoonSec V3", f"{len(groups)} functions", data, _flat(groups),
                                  complete=True, functions=groups))
        elif len(value) > 5000:
            results.append(Result("MoonSec-like", "alphabet container", data, strings(data),
                                  ["Decoded to readable Lua." if printable(data) else
                                   "Layout not recognised; showing raw strings only."],
                                  complete=printable(data)))
    return results


# --- PSU --------------------------------------------------------------------

def _psu_parse(data, key):
    reader, functions = Reader(data), []
    state = [key]

    def read(count):
        out = bytearray()
        for c in reader.take(count):
            state[0] ^= c
            out.append(state[0])
        return bytes(out)

    def number(fmt):
        return struct.unpack(fmt, read(struct.calcsize(fmt)))[0]

    def count():
        value = number("<I")
        if value > len(data):
            raise Bad
        return value

    def function(depth):
        if depth > 50:
            raise Bad
        texts = []
        functions.append(texts)
        read(1)
        for _ in range(count()):
            function(depth + 1)
        read(2)
        for _ in range(count()):
            tag = read(1)[0]
            if tag == 8:
                read(1)
            elif tag == 18:
                texts.append(read(count()))
            elif tag == 26:
                read(8)
            elif tag == 36:
                texts.append(reader.take(count()))
        for _ in range(count()):
            flags = read(1)[0]
            if not flags:
                continue
            flags -= 1
            shape = flags & 7
            if shape in (1, 2):
                read(7)
            elif shape in (3, 5):
                read(3)
                extra = number("<H")
                read(4)
                if shape == 5:
                    read(3 * extra)
            elif shape == 0:
                read(7)
            if flags >> 7 & 1:
                read(4)
            if flags >> 6 & 1:
                read(4 * read(1)[0])

    function(0)
    if len(data) - reader.pos >= 16:
        raise Bad
    return functions


def psu(source):
    results = []
    for _, _, value in literals(source, 100):
        if value[:4] != b"PSU|":
            continue
        try:
            data = lzw36(value[4:])
        except Bad:
            continue
        for key in range(256):
            try:
                groups = _psu_parse(data, key)
            except (Bad, struct.error, RecursionError):
                continue
            groups = [[t.decode("utf-8", "replace") for t in group] for group in groups]
            results.append(Result("PSU", "PSU| container", data, _flat(groups), complete=True, functions=groups))
            break
        else:
            results.append(Result("PSU", "PSU| container", data, strings(data),
                                  ["Layout not recognised; showing raw strings only."]))
    return results


# --- files hidden as base64 -------------------------------------------------

_COMPRESSION_API = b"\x0aQ\xe5\xc0"


def _windows_decompress(data):
    """Undo the Windows Compression API (cabinet.dll). It only decompresses, it runs nothing."""
    if sys.platform != "win32":
        raise Bad("packed with the Windows Compression API; can only be opened on Windows")
    if len(data) < 16:
        raise Bad("too short")
    size = struct.unpack("<Q", data[8:16])[0]
    if size > MAX_OUTPUT:
        raise Bad("claims to be too large")
    cabinet = ctypes.WinDLL("cabinet.dll")
    handle = ctypes.c_void_p()
    if not cabinet.CreateDecompressor(ctypes.c_uint32(data[7]), None, ctypes.byref(handle)):
        raise Bad("unknown compression type")
    try:
        buffer = ctypes.create_string_buffer(max(size, 1))
        done = ctypes.c_size_t()
        ok = cabinet.Decompress(handle, data, ctypes.c_size_t(len(data)), buffer,
                                ctypes.c_size_t(size), ctypes.byref(done))
    finally:
        cabinet.CloseDecompressor(handle)
    if not ok:
        raise Bad("damaged")
    return buffer.raw[:done.value]


def _inflate(data):
    worker = zlib.decompressobj(47)  # zlib or gzip
    out = worker.decompress(data, MAX_OUTPUT)
    if worker.unconsumed_tail:
        raise Bad("too large")
    return out


def embedded(source):
    results = []
    for start, _, value in literals(source, 300):
        line = source.count(b"\n", 0, start) + 1
        data, note = value, []
        compact = re.sub(rb"\s+", b"", value)
        if re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", compact):
            try:
                data = base64.b64decode(compact + b"=" * (-len(compact) % 4))
            except (binascii.Error, ValueError):
                continue
        packed = data[:4] == _COMPRESSION_API or data[:2] in (b"\x1f\x8b", b"\x78\x9c", b"\x78\xda", b"\x78\x01")
        if packed:
            try:
                data = _windows_decompress(data) if data[:4] == _COMPRESSION_API else _inflate(data)
            except (Bad, zlib.error, OSError) as error:
                if data[:4] == _COMPRESSION_API:
                    results.append(Result("Hidden file", f"line {line}", data, notes=[f"NOT opened: {error}"]))
                continue
        sort = files.kind(data)
        if not packed and sort in ("text", "binary"):
            continue
        texts = [data.decode("utf-8", "replace")] if sort == "text" else strings(data, 6)
        results.append(Result("Hidden file", f"line {line}, {sort}", data, texts, note, complete=True))
    return results


UNPACKERS = (luraph, ironbrew2, moonsec, psu, embedded)


def unpack(source):
    return [result for unpacker in UNPACKERS for result in unpacker(source)]
