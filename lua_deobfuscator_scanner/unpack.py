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

from . import bytecode, files, prometheus, python, scramble
from .luraph import letters, readable, texts13, texts14
from .luatext import literals, plain_numbers, printable, strings
from .pe import PE, NotPE

MAX_OUTPUT = 50_000_000


class Result:
    def __init__(self, protector, label, data=b"", texts=(), notes=(), loader=None, complete=False, functions=(),
                 mostly=False, names=()):
        self.protector = protector
        self.label = label
        self.data = data
        self.texts = list(texts)
        self.notes = list(notes)
        self.loader = loader
        #: True only when the whole container was parsed, so ``texts`` is the full list.
        self.complete = complete
        #: True when nearly all of the text was found, without proof that none is missing.
        self.mostly = mostly
        #: The texts of each function on its own, where the format shows that.
        self.functions = list(functions)
        #: What to call those parts, when they are not simply numbered functions.
        self.names = list(names)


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


def _function_tree(data, order, tags):
    """Read the text of each function in an IronBrew2 or MoonSec file.

    ``order`` and ``tags`` are shuffled in every protected file.
    """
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


# --- Luraph -----------------------------------------------------------------

_STEP = re.compile(r"=\((\w+)\*(\w+)\+(\d+)\)%256")


def luraph_steps(loader):
    """Find the ``c`` of ``k = (a*k + c) % 256`` in a loader: the byte stream that hides its strings."""
    return list(dict.fromkeys(int(m[3]) for m in _STEP.finditer(loader)))


_ABOUT = ("The script's own text was opened, but not the order of its steps. "
          "A few texts can be missing or wrong.")


_VERSION = re.compile(rb"Luraph\s+(?:Obfuscator\s+)?v?(\d+(?:\.\d+)*)", re.I)


def _whole_luraph14(version, data, whole, loader):
    texts = _decoded(t for t in whole if t and readable(t))
    other = [t for t in whole if t and not readable(t)]
    long = sum(len(t) >= 12 for t in other)
    notes = [f"The whole list of {len(whole)} texts was read; the script itself says how long the list is."]
    if other:
        notes.append(f"{len(other)} of them are data and not text, {long} of those longer than 11 bytes.")
    return Result("Luraph 14", "base85 container" + version, data, texts, notes, loader, complete=not long, mostly=True)


def _whole_luraph13(version, data, own, main, loader):
    result = _luraph_result("Luraph 13", "hex container" + version, data, own, main, "", loader)
    texts = [t for f in main for t in f]
    result.notes = [f"All {len(texts)} texts of the script were read: every list has as many items as it says, "
                    "and the key runs through all of them without a gap."]
    odd = [t for t in texts if len(t) >= 12 and letters(t) < 0.6 * len(t)]
    if odd:
        result.notes.append(f"{len(odd)} of them are data and not text.")
    result.complete = not odd
    return result


def _luraph_result(protector, label, data, own, main, note, loader):
    """``own`` and ``main`` are lists of functions, each a list of raw texts."""
    parts = [("the protector itself", [t for f in own for t in f])] if own else []
    parts += [(f"script, function {i}", f) for i, f in enumerate(main or (), 1)]
    parts = [(name, _decoded(texts)) for name, texts in parts]
    return Result(protector, label, data, _flat([texts for _, texts in parts]), [note], loader, mostly=bool(main),
                  functions=[t for _, t in parts] if main else (), names=[n for n, _ in parts] if main else ())


def luraph(source):
    results = []
    version = _VERSION.search(source[:2000])
    version = f", says it is version {version[1].decode()}" if version else ""
    for start, end, value in literals(source, 200):
        if value[:3] != b"LPH":
            continue
        text = source[:start] + b'"<PACKED DATA>"' + source[end:]
        loader = plain_numbers(text.decode("latin-1"))
        body = value[4:]
        # one of the numbers that it subtracts hides how long its lists are
        offsets = sorted({int(n) for n in re.findall(r"-\s*\(?\s*(\d{3,7})\b", loader)})
        if value[3:4] == b")":
            data = base85(body)
            main, whole = texts14(data, offsets)
            if whole:
                results.append(_whole_luraph14(version, data, whole, loader))
                continue
            results.append(_luraph_result(
                "Luraph 14", "base85 container" + version, data, (), main,
                _ABOUT if main else "Container opened, but its text is NOT readable here.", loader))
            continue
        try:
            data, bad = hex_rle(body)
        except Bad:
            data, bad = b"", 0
        if not data or bad > len(body) // 100:
            results.append(Result("Luraph", "unknown layout" + version, value, loader=loader,
                                  notes=["This version of Luraph cannot be opened here: treat it as NOT checked."]))
            continue
        own, main, whole = [], None, False
        for step in luraph_steps(loader):
            own, main, whole = texts13(data, step, offsets)
            if own:
                break
        if whole:
            results.append(_whole_luraph13(version, data, own, main, loader))
            continue
        note = _ABOUT if main else "Only the protector's own text was opened: treat the script as NOT checked."
        results.append(_luraph_result("Luraph 13", "hex container" + version, data, own, main, note, loader))
    return results


def _decoded(texts):
    return [t for t in dict.fromkeys(t.decode("utf-8", "replace") for t in texts) if t]


# --- IronBrew2 --------------------------------------------------------------

def _ironbrew2_parse(data):
    """The texts of each function, or None. One fixed key can lie over the whole file."""
    for key in range(256):
        plain = data.translate(bytes(v ^ key for v in range(256))) if key else data
        for order in itertools.permutations("CNIF"):
            for tags in itertools.permutations(range(4), 3):
                try:
                    functions = _function_tree(plain, order, tags)
                except (Bad, struct.error, RecursionError):
                    continue
                raw = [c for f in functions for c in f]
                if raw and sum(readable(c) for c in raw) >= 0.9 * len(raw):
                    return [[c.decode("utf-8", "replace") for c in f] for f in functions]
    return None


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
        groups = _ironbrew2_parse(data)
        if groups:
            results.append(Result("IronBrew2", f"{len(groups)} functions", data, _flat(groups),
                                  complete=True, functions=groups))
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
                        functions = _function_tree(attempt, order, tags)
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


def program_texts(data):
    """All texts in a program, also those that .NET and Windows keep as UTF-16."""
    try:
        net = PE(data).dotnet()
    except NotPE:
        net = None
    if net:  # its texts stand so close together that they would run into each other
        return strings(data, 6) + [m[0].decode("utf-16-le") for m in re.finditer(rb"(?:[ -~]\0){6,}", data)] + net.texts + net.calls
    return strings(data, 6) + strings(data.replace(b"\0", b""), 6)


def hidden_program(data, where):
    return Result("Hidden file", f"{where}, {files.kind(data)}", data, program_texts(data), complete=True)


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
        if sort in files.COMPILED_LUA:
            results.append(compiled_lua(data, f", in line {line}"))
            continue
        if sort in PROGRAMS:
            results.append(hidden_program(data, f"line {line}"))
            continue
        texts = [data.decode("utf-8", "replace")] if sort == "text" else strings(data, 6)
        results.append(Result("Hidden file", f"line {line}, {sort}", data, texts, note, complete=True))
    return results


# --- compiled code and simple scramblers -------------------------------------

def _line(source, start):
    return source.count(b"\n", 0, start) + 1


def compiled_lua(data, where=""):
    try:
        version, functions = bytecode.read(data)
    except bytecode.Damaged as error:
        return Result("Compiled Lua", str(error) + where, data, strings(data),
                      ["It could not be read as a whole: treat it as NOT checked."])
    return Result(f"Compiled {version}", f"{len(functions)} functions{where}", data, _flat(functions),
                  complete=True, functions=functions)


def compiled_python(data):
    try:
        version, functions, blobs = python.read(data)
    except python.Damaged as error:
        return [Result("Compiled Python", str(error), data, strings(data),
                       ["It could not be read as a whole: treat it as NOT checked."])]
    names, texts = zip(*functions)
    results = [Result(f"Compiled Python {version[0]}.{version[1]}", f"{len(functions)} functions", data, _flat(texts),
                      complete=True, functions=texts, names=names)]
    inner = list(dict.fromkeys(t for blob in blobs for t in python.layers(blob, version)))
    if inner:
        results.append(Result("Packed code", f"{len(inner)} layers", texts=inner, complete=True))
    if any("pyarmor" in t.lower() or "pytransform" in t.lower() for t in results[0].texts):
        results.append(Result("PyArmor", "locked Python code", notes=["The script itself is locked: treat it as NOT checked."]))
    return results


_BYTECODE = re.compile(rb"Lua|LJ|\\0?76|\\x4[Cc]|\\u\{0*4[Cc]\}")  # the letter L, plain or escaped


def bytecode_inside(source):
    """Compiled Lua that a script carries in a string and loads itself."""
    if not _BYTECODE.search(source):
        return []
    return [compiled_lua(value, f", in line {_line(source, start)}")
            for start, _, value in literals(source, 12) if value[:4] == b"\x1bLua" or value[:3] == b"\x1bLJ"]


def scrambled(source):
    results = []
    found, left = scramble.solve(source)
    for how, texts in found:
        results.append(Result("Scrambled text", how, texts=texts, complete=True))
    if left:
        results.append(Result("Scrambled text", f"{left} texts with an unknown key",
                              notes=["These texts could not be read: treat the script as NOT checked."]))
    return results


def prometheus_texts(source):
    found = prometheus.texts(source)
    if found is None:
        return []
    texts, left, short, encrypted = found
    label = "encrypted text" if encrypted else "own alphabet"
    if not left and not short:
        return [Result("Prometheus", label, texts=texts, complete=True)]
    if len(texts) > 9 * left:
        return [Result("Prometheus", label, texts=texts, mostly=True,
                       notes=[f"{left + short} of its texts could not be read, {short} of them shorter than 4 letters."])]
    return [Result("Prometheus", label, texts=texts, notes=["Its text could not be decoded: treat it as NOT checked."])]


#: Protectors that write their name into the script. Most of them cannot be opened here.
_NAMES = tuple((name, re.compile(pattern, re.I)) for name, pattern in (
    ("WeAreDevs", rb"wearedevs\.net"), ("Synapse Xen", rb"synapse\s?xen"), ("AztupBrew", rb"aztup\s?brew"),
    ("Boronide", rb"\bboronide\b"), ("77Fuscator", rb"\b77\s?fuscator\b"), ("MoonSec", rb"\bmoonsec\b"),
    ("Luraph", rb"\bluraph\b"), ("IronBrew", rb"\biron\s?brew"), ("PSU", rb"\bPSU\b.{0,30}obfuscat|perth\s?security"),
    ("MoonVeil", rb"\bmoonveil\b"), ("Hercules", rb"\bhercules\b.{0,30}obfuscat"),
    ("LuaObfuscator.com", rb"\bluaobfuscator\.com\b"), ("Prometheus", rb"\bprometheus\b.{0,30}obfuscat"),
))
_SAYS = re.compile(rb"\b(?:obfuscated|protected|encrypted|secured)\s+(?:with|by|using)\s+([\w .-]{2,40})", re.I)


def says(source):
    """The protector that a packed script names at its start, or None."""
    if max(map(len, source.split(b"\n"))) < 1500:
        return None  # not packed, it only talks about it
    start = source[:600]
    for name, pattern in _NAMES:
        if pattern.search(start):
            return name
    if b"SynapseXen_" in source:
        return "Synapse Xen"
    match = _SAYS.search(start)
    return match[1].decode("latin-1").strip() if match else None


UNPACKERS = (luraph, ironbrew2, moonsec, psu, prometheus_texts, embedded, bytecode_inside)
#: Results that do not say that the script as a whole is packed.
PARTS = ("Hidden file", "Scrambled text", "Packed code")
PROGRAMS = ("WINDOWS PROGRAM", "LINUX PROGRAM")


def unpack(source, name=""):
    """Open whatever is known in a script. ``name`` tells the language when the script is not Lua."""
    sort = files.kind(source)
    if sort in files.COMPILED_LUA:
        return [compiled_lua(source)]
    if sort == "PYTHON BYTECODE":
        return compiled_python(source)
    if name.endswith(files.JAVA):
        return []
    if name.lower().endswith((".py", ".pyw")):
        inner = list(dict.fromkeys(python.source_layers(source)))
        return [Result("Packed code", f"{len(inner)} layers", texts=inner, complete=True)] if inner else []
    results = [result for unpacker in UNPACKERS for result in unpacker(source)]
    named = says(source)
    if all(r.protector in PARTS for r in results):
        results += scrambled(source)
        if named:
            results.append(Result(named, "known by its name only", notes=[
                "This protector, or this version of it, cannot be opened here: treat the script as NOT checked."]))
    elif named and [r.protector for r in results if r.protector not in PARTS] == ["Prometheus"] != [named]:
        next(r for r in results if r.protector == "Prometheus").label += f", says it is {named}"
    return results
