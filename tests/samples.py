"""Builds small, harmless samples in the layouts the unpackers expect. No real script is included."""
import base64
import gzip
import hmac
import importlib.util
import marshal
import random
import struct
import sys
import zlib


def hex_rle(data, marker):
    out, i = "", 0
    while i < len(data):
        run = 1
        while run < 9 and data[i:i + 1] * (run + 1) == data[i:i + run + 1]:
            run += 1
        if run > 2:
            out += f"{run}{marker}"
            i += run - 1
        out += "%02X" % data[i]
        i += 1
    return out


def base85(data):
    data += b"\0" * (-len(data) % 4)
    out = ""
    for (value,) in struct.iter_unpack(">I", data):
        if not value:
            out += "z"
            continue
        out += "".join(chr(value // 85 ** p % 85 + 33) for p in range(4, -1, -1))
    return out


def quoted(text):
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


OWN = ["string", "setfenv", "getmetatable", "table index is out of range", "bad argument to the function", "number",
       "attempt to call a missing value", "boolean", "unable to dump the given function", "coroutine", "rawset"]
SCRIPT = ["set_event_callback", "get_local_player", "Anti-aim builder", "readfile", "https://example.com/pack.zip",
          "renderer", "Slow motion", "clipboard", "Default config was loaded", "x", "visible", "\u043f\u0440\u0438\u0432\u0435\u0442",
          "get_prop", "loadstring", "measure_text", "Double tap", "client", "entity", "Hide shots", "globals"]


def _second(text, seed, a=69, c=19, mixed=7):
    out, key = bytearray([seed]), seed
    for v in text.encode() if isinstance(text, str) else text:
        key = (a * key + c) & 255
        out.append(v ^ key ^ mixed)
    return bytes(out)


def luraph13(own=OWN, script=SCRIPT, add=19, junk=4, per_function=8, listed=0):
    """The protector's own functions, then the script's, whose texts have a second key.

    ``listed``: the size of each list stands in front of it, with this number added.
    """
    noise = random.Random(5)
    state = 91
    data = bytearray([state])
    texts = [t.encode() for t in own] + [_second(t, noise.randrange(256)) for t in script]
    starts = {*range(0, len(own), per_function), *range(len(own), len(texts), per_function)}
    for number, text in enumerate(texts):
        if number in starts:
            mul = noise.randrange(1, 256, 4)
            here = range(number, min([n for n in starts if n > number], default=len(texts)))
            size = struct.pack("<I", listed + len(here) + sum(n % 5 == 2 for n in here)) if listed else b""
            data += bytes(noise.randrange(128, 256) for _ in range(90)) + size + bytes([mul, 9])
        body = bytes(noise.randrange(256) for _ in range(junk)) + text
        data += b"\x07" + struct.pack("<I", len(body))
        for v in body:
            data.append(v ^ state)
            state = (mul * state + add) & 255
        if number % 5 == 2:
            data += b"\x21" + struct.pack("<d", number)
    data += bytes(range(200, 256))
    size = f"local s=M()-({listed});" if listed else ""
    return f"{size}local d,k=\"LPH]{hex_rle(bytes(data), 'H')}\",0;while true do k=(a*k+0x13)%256;end".encode()


def luraph14(texts=None, listed=None, data_items=()):
    """Without texts: only noise, as in a version that is not known.

    ``listed``: a whole list with other items between the texts, and this number added to its size.
    """
    noise = random.Random(6)
    data, items = b"", 0
    for text in [*(texts or ()), *data_items]:
        body = _second(text, noise.randrange(256), 153, 159, 206)
        size = bytes([len(body) & 127 | 128, len(body) >> 7]) if len(body) > 127 else bytes([len(body)])
        data += b"\x78" + size + body
        items += 1
        if listed and noise.random() < 0.5:
            items += 1
            data += b"\x77" + bytes(noise.randrange(256) for _ in range(8))
            if noise.random() < 0.2:
                items += 1
                data += noise.choice((b"\x3d\1", b"\xd6"))
    data += bytes(noise.randrange(256) for _ in range(1000))
    start = ""
    if listed:
        count = items + listed
        head = bytes([count & 127 | 128, count >> 7 & 127 | 128, count >> 14])
        data = bytes(noise.randrange(256) for _ in range(300)) + head + b"\x2a" + data
        start = f"local s=M()-({listed});"
    return f"{start}return({quoted('LPH)' + base85(data))})".encode()


def ironbrew2(texts, key=0, whole=True):
    """``whole`` is the full layout: constants, parameter count, steps, inner functions."""
    data = b"" if whole else b"\x01\x02"
    if whole:
        data += struct.pack("<i", len(texts) + 1) + b"\x01\x01"
    data += b"".join(b"\x03" + struct.pack("<I", len(t)) + t.encode() for t in texts)
    if whole:
        data += b"\x02" + struct.pack("<i", 40) + b"\x00" + b"\x01\x00\x02\x00\x03\x00\x04\x00" + b"\x01" * 39
        data += struct.pack("<i", 0)
    data = bytes(v ^ key for v in data)
    return f"return v15(\"LOL!{hex_rle(data, 'Q')}\",getfenv())".encode()


def moonsec(texts, key=77, alphabet="qwertyuiopasdfgh", junk=True):
    data = struct.pack("<i", 0)                       # section F: no inner functions
    data += b"\x02"                                   # section N
    data += struct.pack("<i", len(texts) + 1)         # section C
    data += b"\x05\x01"                               # a boolean
    for text in texts:
        hidden = b"\xc8" + bytes(c - 9 & 255 for c in text.encode())
        data += b"\x03" + struct.pack("<i", len(hidden)) + hidden
    data += struct.pack("<i", 40) + b"\x00" + b"\x01\x00\x02\x00\x03\x00\x04\x00" + b"\x01" * 39
    out, rolling = alphabet, key
    for i, c in enumerate(data):
        value = c - rolling & 255
        high = alphabet[value >> 4]
        out += ("#" if junk and value >> 4 == 0 and i % 2 else high) + alphabet[value & 15]
        rolling = rolling + key & 255
    return f"return(function() end)({quoted(out)})".encode()


def lzw36(data):
    digits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

    def write(code):
        text = ""
        while code or not text:
            text = digits[code % 36] + text
            code //= 36
        return digits[len(text)] + text

    table = {bytes([i]): i for i in range(256)}
    out, current = "", b""
    for c in data:
        longer = current + bytes([c])
        if longer in table:
            current = longer
            continue
        out += write(table[current])
        table[longer] = len(table)
        current = bytes([c])
    return out + write(table[current])


def psu(texts, key=99):
    body = b"\x01" + struct.pack("<I", 0) + b"\x00\x00" + struct.pack("<I", len(texts))
    for text in texts:
        body += b"\x12" + struct.pack("<I", len(text)) + text.encode()
    body += struct.pack("<I", 1) + b"\x01" + bytes(7)
    out, previous = bytearray(), key
    for c in body:
        out.append(c ^ previous)
        previous = c
    return f'return e("PSU|{lzw36(bytes(out))}")'.encode()


def hidden_file(data):
    return f'local x = decode("{base64.b64encode(zlib.compress(data)).decode()}")'.encode()


def dll(imports, strings=b""):
    """A tiny 32-bit DLL image that only has an import table. It has no code and cannot run."""
    va, raw = 0x1000, 0x200
    tables, names = b"", b""
    base = 20 * (len(imports) + 1)
    thunk_size = sum(4 * (len(f) + 1) for f in imports.values())
    names_at, thunk_at = base + thunk_size, base
    for library, functions in imports.items():
        first = thunk_at
        thunks = b""
        for function in functions:
            thunks += struct.pack("<I", va + names_at + len(names))
            names += b"\0\0" + function.encode() + b"\0"
        thunks += bytes(4)
        library_at = names_at + len(names)
        names += library.encode() + b"\0"
        tables += struct.pack("<IIIII", va + first, 0, 0, va + library_at, va + first)
        imports[library] = thunks
        thunk_at += len(thunks)
    section = tables + bytes(20) + b"".join(imports.values()) + names + strings
    optional = struct.pack("<H", 0x10B) + bytes(94) + bytes(8) + struct.pack("<II", va, base) + bytes(112)
    header = b"MZ" + bytes(58) + struct.pack("<I", 64)
    header += b"PE\0\0" + struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, len(optional), 0x2102) + optional
    header += b".rdata\0\0" + struct.pack("<IIII", len(section), va, len(section), raw) + bytes(12)
    header += struct.pack("<I", 0x40000040)
    return header.ljust(raw, b"\0") + section


# --- compiled Lua: functions is a list of (constants, variable names); the first one holds the others ---

def _sized(number, size, order="<"):
    return number.to_bytes(size, "little" if order == "<" else "big")


def _varint(number):
    """Lua 5.4: highest part first, the last byte is marked."""
    out = [number & 127 | 128]
    while number > 127:
        number >>= 7
        out.append(number & 127)
    return bytes(reversed(out))


def lua(version, functions, order="<", size_t=8):
    new = version == 0x54

    def count(number):
        return _varint(number) if new else _sized(number, 4, order)

    def text(value):
        value = value.encode()
        if new:
            return _varint(len(value) + 1) + value
        if version == 0x53:
            size = len(value) + 1
            return (bytes([size]) if size < 255 else b"\xff" + _sized(size, size_t, order)) + value
        return _sized(len(value) + 1, size_t, order) + value + b"\0"

    def function(constants, variables, inner=()):
        items = [b"\x04" + text(t) for t in constants]
        items += [b"\0", b"\x03" + bytes(8)] + ([b"\x13" + bytes(8)] if version >= 0x53 else [])
        items += [b"\x01"] if new else [b"\x01\x01"]
        steps = count(3) + bytes(12)
        names = count(len(variables)) + b"".join(text(v) + count(0) * 2 for v in variables)
        ups = count(1) + bytes(3 if new else 2)
        up_name = count(1) + text("_ENV")
        start = count(0) * 2 + bytes(4 if version == 0x51 else 3)
        body = steps + count(len(items)) + b"".join(items)
        inside = count(len(inner)) + b"".join(inner)
        lines = count(3) + bytes(3 if new else 12)
        if version == 0x51:
            return text("@a.lua") + start + body + inside + lines + names + up_name
        if version == 0x52:
            return start + body + inside + ups + text("@a.lua") + lines + names + up_name
        return text("@a.lua") + start + body + ups + inside + lines + (count(1) + count(300) * 2 if new else b"") \
            + names + up_name

    check = b"\x19\x93\r\n\x1a\n"
    head = b"\x1bLua" + bytes([version, 0])
    if version < 0x53:
        head += bytes([order == "<", 4, size_t, 4, 8, 0]) + (check if version == 0x52 else b"")
    else:
        numbers = _sized(0x5678, 8, order) + struct.pack(order + "d", 370.5)
        head += check + (bytes([4, size_t]) if version == 0x53 else b"") + b"\x04\x08\x08" + numbers + b"\1"
    return head + function(*functions[0], inner=[function(*f) for f in functions[1:]])


def _uleb(number):
    out = bytearray()
    while number > 127:
        out.append(number & 127 | 128)
        number >>= 7
    return bytes(out) + bytes([number])


def luajit(functions, stripped=False):
    """The constants of each function are strings; the last one is put into a table."""
    out = b"\x1bLJ\x02" + (b"\x02" if stripped else b"\0" + _uleb(6) + b"@a.lua")
    for constants, variables in functions:
        texts = [_uleb(len(t.encode()) + 5) + t.encode() for t in constants]
        # a table with one item in the list part and one pair
        table = b"\x01\x01\x01" + texts[-1] + b"\x02" + b"\x03\x05"
        items = [table] + texts[-2::-1]
        names = b"up\0" + b"\x01\x00\x03" + b"".join(v.encode() + b"\0\x81\x01\x02" for v in variables) + b"\0"
        debug = bytes(2) + names
        body = bytes(3) + b"\1" + _uleb(len(items)) + _uleb(1) + _uleb(2)
        body += b"" if stripped else _uleb(len(debug)) + b"\x01\x05"
        body += bytes(8 + 2) + b"".join(items) + b"\x0a" + (b"" if stripped else debug)
        out += _uleb(len(body)) + body
    return out + b"\0"


def lua50(functions, order="<", size_t=4):
    def count(number):
        return _sized(number, 4, order)

    def text(value):
        value = value.encode()
        return _sized(len(value) + 1, size_t, order) + value + b"\0"

    def function(constants, variables, inner=()):
        items = [b"\x04" + text(t) for t in constants] + [b"\0", b"\x03" + bytes(8)]
        names = count(len(variables)) + b"".join(text(v) + count(0) * 2 for v in variables)
        return text("@a.lua") + count(0) + bytes(4) + count(3) + bytes(12) + names + count(1) + text("up") + \
            count(len(items)) + b"".join(items) + count(len(inner)) + b"".join(inner) + count(3) + bytes(12)

    head = b"\x1bLua\x50" + bytes([order == "<", 4, size_t, 4, 6, 8, 9, 9, 8]) + struct.pack(order + "d", 3.14159265358979323846e7)
    return head + function(*functions[0], inner=[function(*f) for f in functions[1:]])


def lua55(functions, order="<"):
    """Every text is written once; after that only its number stands there."""
    out = bytearray(b"\x1bLua\x55\0\x19\x93\r\n\x1a\n")
    sort = "little" if order == "<" else "big"
    out += b"\4" + (-0x5678).to_bytes(4, sort, signed=True) + b"\4" + (0x12345678).to_bytes(4, sort)
    out += b"\x08" + (-0x5678).to_bytes(8, sort, signed=True) + b"\x08" + struct.pack(order + "d", -370.5) + b"\1"
    saved = {}

    def count(*numbers):
        for number in numbers:
            part = [number & 127]
            while number > 127:
                number >>= 7
                part.append(number & 127 | 128)
            out.extend(reversed(part))

    def text(value):
        if value in saved:
            return count(0, saved[value])
        saved[value] = len(saved) + 1
        count(len(value.encode()) + 1)
        out.extend(value.encode() + b"\0")

    def align():
        out.extend(bytes(-len(out) % 4))

    def function(constants, variables, inner=()):
        count(0, 300)
        out.extend(bytes(3))
        count(3)
        align()
        out.extend(bytes(12))
        count(len(constants) + 4)
        for value in constants:
            out.append(4 if len(value) < 41 else 20)
            text(value)
        out.extend(b"\0\x11\x03\x81\x01\x13" + bytes(8))
        count(1)
        out.extend(bytes(3))
        count(len(inner))
        for f in inner:
            function(*f)
        text("@a.lua")
        count(3)
        out.extend(bytes(3))
        count(1)
        align()
        out.extend(bytes(8))
        count(len(variables))
        for value in variables:
            text(value)
            count(0, 3)
        count(1)
        text("_ENV")

    function(*functions[0], inner=functions[1:])
    return bytes(out)


def luau(functions, version=6, types=3):
    """Compiled code of Roblox: one list of texts, then the functions, the main one last."""
    texts = []

    def text(value):
        if value not in texts:
            texts.append(value)
        return _uleb(texts.index(value) + 1)

    bodies = []
    for constants, variables in reversed(functions):
        items = [b"\3" + text(t) for t in constants]
        items += [b"\0", b"\1\1", b"\2" + bytes(8), b"\4" + bytes(4), b"\5\2\0\1", b"\6\0"]
        items += [b"\7" + bytes(16)] if version >= 5 else []
        items += [b"\x08\1\0" + bytes(4)] if version >= 7 else []
        body = bytes([2, 0, 1, 1]) + (b"\0" + _uleb(3) + bytes(3) if version >= 4 else b"")
        body += _uleb(5) + bytes(20) + _uleb(len(items)) + b"".join(items) + b"\1\0" + _uleb(300) + b"\0"
        body += b"\1\1" + bytes(5 + 4 * 3)
        body += b"\1" + _uleb(len(variables)) + b"".join(text(v) + b"\0\5\1" for v in variables) + b"\1" + text("up")
        body += b"\1\0\3" if version >= 11 else b""
        bodies.append(_uleb(len(body) + 2) + body + b"\0\0" if version >= 12 else body)
    kinds = b"\1" + text("Vector3") + b"\0" if version >= 4 and types == 3 else b""
    out = bytes([version]) + (bytes([types]) if version >= 4 else b"") + _uleb(len(texts))
    out += b"".join(_uleb(len(t.encode())) + t.encode() for t in texts) + kinds
    return out + _uleb(len(bodies)) + b"".join(bodies) + _uleb(len(bodies) - 1)


# --- compiled Python and PyInstaller; the code is only compiled, never run ---

def code(source):
    return marshal.dumps(compile(source, "a.py", "exec"))


def pyc(source):
    return importlib.util.MAGIC_NUMBER + bytes(12) + code(source)


def pyinstaller(scripts, modules=(), files=(), locked=False):
    """A program with {name: source} scripts and modules, and {name: bytes} files."""
    body, places = b"", []
    for name, source in dict(modules).items():
        data = bytes(range(200, 240)) if locked else zlib.compress(code(source))
        places.append((name, (0, 17 + len(body), len(data))))
        body += data
    pyz = b"PYZ\0" + importlib.util.MAGIC_NUMBER + struct.pack(">I", 17 + len(body)) + bytes(5) + body + marshal.dumps(places)
    parts = [("s", "pyiboot01_bootstrap", code("ignored = 1")), ("b", "python3.dll", b"x"), ("z", "PYZ.pyz", pyz)]
    parts += [("s", name, code(source)) for name, source in dict(scripts).items()]
    parts += [("x", name, data) for name, data in dict(files).items()]
    archive, toc = b"", b""
    for kind, name, data in parts:
        packed = data if kind == "z" else zlib.compress(data)
        label = name.encode() + b"\0"
        label += bytes(-(18 + len(label)) % 16)
        toc += struct.pack(">IIIIBc", 18 + len(label), len(archive), len(packed), len(data), kind != "z", kind.encode()) + label
        archive += packed
    version = sys.version_info[0] * 100 + sys.version_info[1]
    cookie = struct.pack(">8sIIII64s", b"MEI\x0c\x0b\x0a\x0b\x0e", len(archive) + len(toc) + 88, len(archive), len(toc),
                         version, b"python.dll")
    return dll({"KERNEL32.dll": ["CreateProcessW"]}) + archive + toc + cookie


# --- simple scramblers ---

def escaped(data):
    return '"' + "".join(f"\\{v:03d}" for v in data) + '"'


# --- Prometheus: written after its format, with only the parts that matter for the text ---

def _calculation(value, rand, depth=0):
    """A number as a sum, sometimes of sums."""
    if depth > 3 or depth and rand.random() < 0.7:
        return hex(value).replace("0x", "0X") if value >= 0 and rand.random() < 0.2 else str(value)
    other = rand.randrange(-(1 << 20), 1 << 20)
    if rand.random() < 0.3 and value >= 0:
        big = value + rand.randrange(1, 1 << 24)
        parts, sign = (value + big * rand.randrange(1, 256), big), "%"
        if parts[0] >= 1 << 53:  # Lua could not store that exactly
            return str(value)
    else:
        parts, sign = rand.choice((((other, value - other), "+"), ((value + other, other), "-")))
    left, right = (_calculation(p, rand, depth + 1) for p in parts)
    return f"({left}){sign}({right})"


def prometheus(texts, encoding="mixed", encrypt=True, sums=True, mixed_order=False, seed=1, plain=()):
    rand = random.Random(seed)
    multiply, add, root, first = rand.randrange(64) * 4 + 1, rand.randrange(1 << 20, 1 << 44) * 2 + 1, \
        pow(3, rand.randrange(128) * 2 + 1, 257), rand.randrange(256)

    def number(value):
        return _calculation(value, rand) if sums else str(value)

    def lock(text):
        start = rand.randrange(1 << 45)
        big, small, before, out, key = start, start % 255 + 2, first, bytearray(), []
        for c in text:
            if not key:
                big = (big * multiply + add) % (1 << 45)
                small = small * root % 257
                if small == 1:
                    small = root
                r = small % 32
                word = big >> 13 - (small - r) // 32 & 0xFFFFFFFF
                key = list(((word >> r | word << 32 - r) & 0xFFFFFFFF).to_bytes(4, "big"))
            out.append(c - key.pop(0) - before & 255)
            before = c
        return bytes(out), start

    a64 = rand.sample(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", 64)
    a85 = rand.sample(range(33, 118), 85)
    marks = rand.sample("0Ab!{;", 2)

    def as64(data):
        return base64.b64encode(data).translate(bytes.maketrans(
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", bytes(a64)))

    def as85(data):
        out = b""
        for i in range(0, len(data), 4):
            part = data[i:i + 4]
            value, chars = int.from_bytes(part.ljust(4, b"\0"), "big"), []
            for _ in range(5):
                value, c = divmod(value, 85)
                chars.append(a85[c])
            out += bytes(chars[::-1])[:len(part) + 1]
        return out

    def encode(data):
        if encoding == "mixed":
            return marks[0].encode() + as64(data) if rand.random() < 0.5 else marks[1].encode() + as85(data)
        return as64(data) if encoding == "base64" else as85(data)

    def quote(data):
        return '"' + "".join(chr(v) if 32 <= v < 127 and v not in b"\"'\\" else f"\\{v:03d}" for v in data) + '"'

    def alphabet(chars):
        items = [(c, i) for i, c in enumerate(chars)]
        rand.shuffle(items)
        return "{" + ",".join((chr(c) if chr(c).isalpha() else f"[{quote(bytes([c]))}]") + "=" + number(i) for c, i in items) + "}"

    items = [(lock(t.encode()) if encrypt else (t.encode(), None)) for t in texts] + [(t.encode(), None) for t in plain]
    order = list(range(len(items)))
    rand.shuffle(order)
    stored = [items[i][0] for i in order]
    places = {i: n for n, i in enumerate(order)}
    turn = rand.randrange(1, len(items)) if len(items) > 1 else 0
    # what the script does with it: turn all around, then the first part, then the rest
    turned = (stored[:turn][::-1] + stored[turn:][::-1])[::-1]
    offset = rand.randrange(-65535, 65535)

    def use(i):
        return f"A({number(places[i] + 1 - offset)})"

    size = len(items)
    code = "return(function(...)local L={" + ";".join(quote(encode(t)) for t in turned) + "}"
    if turn:
        pairs = ((1, size), (1, turn), (turn + 1, size))
        code += "for i,v in ipairs({" + ",".join(f"{{{number(a)},{number(b)}}}" for a, b in pairs) + "})do end "
    code += f"local function A(i)return L[i{'-' if offset < 0 else '+'}({number(abs(offset))})]end "
    if encoding != "base85":
        code += f"local b={alphabet(a64)} "
    if encoding != "base64":
        code += f"local c={alphabet(a85)} "
    if encrypt:
        keys = [f"R={number(multiply)}", f"Q={number(add)}", f"P={number(1 << 45)}", f"O={number(root)}", f"N={number(257)}",
                f"M={number(first)}", f"K={number(256)}"]
        if mixed_order:
            rand.shuffle(keys)
            code += " ".join(keys) + " "
        else:
            code += f"s=(s*({number(multiply)})+({number(add)}))%({number(1 << 45)}) t=t*({number(root)})%({number(257)}) " \
                    f"p=({number(first)}) "
    uses = []
    for i, (_, own) in enumerate(items):
        if own is None:
            uses.append([f"r{i}={use(i)}"])
        elif mixed_order:
            uses.append([f"r{i}={use(i)}", f"q{i}={number(own)}"])
        else:
            uses.append([f"print(S[D({use(i)},{number(own)})])"])
    if mixed_order:  # a register machine: things that do not depend on each other change places
        parts = [part for item in uses for part in item]
        for i in range(len(parts)):
            j = max(0, i - rand.randrange(12))
            parts.insert(j, parts.pop(i))
        code += " ".join(parts)
    else:
        code += " ".join(part for item in uses for part in item)
    return (code + " end)(...)").encode()


# --- other things malware travels in ---

def shortcut(target, arguments):
    """A .lnk with a target and arguments."""
    info = struct.pack("<7I", 0, 28, 1, 0, 28, 0, 29 + len(target)) + target.encode() + b"\0\0"
    info = struct.pack("<I", len(info)) + info[4:]
    return struct.pack("<I", 76) + b"\1\x14\2" + bytes(13) + struct.pack("<I", 2 | 32 | 128) + bytes(52) + info + \
        struct.pack("<H", len(arguments)) + arguments.encode("utf-16-le") + bytes(4)


def java_class(texts, calls):
    """A class with only a list of constants."""
    out, number = b"", 1

    def add(data):
        nonlocal out, number
        out += data
        number += 1
        return number - 1

    def text(value):
        raw = value.encode()
        return add(b"\1" + struct.pack(">H", len(raw)) + raw)

    add(b"\5" + bytes(8))  # a long number takes two places
    number += 1
    for value in texts:
        add(b"\x08" + struct.pack(">H", text(value)))
    for owner, name in calls:
        home = add(b"\7" + struct.pack(">H", text(owner)))
        what = add(b"\x0c" + struct.pack(">HH", text(name), text("()V")))
        add(b"\x0a" + struct.pack(">HH", home, what))
    return b"\xca\xfe\xba\xbe" + struct.pack(">HHH", 0, 61, number) + out + bytes(20)


def ole(streams):
    """An OLE file with these (name, data); small ones share one place, as in real files."""
    small, small_fat, sectors, fat, entries = b"", [], [], [0xFFFFFFFD], []

    def put(data):
        first = len(fat)
        parts = [data[i:i + 512].ljust(512, b"\0") for i in range(0, len(data), 512)]
        sectors.extend(parts)
        fat.extend([*range(first + 1, first + len(parts)), 0xFFFFFFFE])
        return first

    def entry(name, sort, start, size):
        raw = name.encode("utf-16-le")
        return raw.ljust(64, b"\0") + struct.pack("<HBB", len(raw) + 2, sort, 1) + b"\xff" * 12 + bytes(36) + \
            struct.pack("<IQ", start, size)

    for name, data in streams:
        if len(data) >= 4096:
            entries.append(entry(name, 2, put(data), len(data)))
            continue
        first, count = len(small_fat), max(1, -(-len(data) // 64))
        small_fat.extend([*range(first + 1, first + count), 0xFFFFFFFE])
        small += data.ljust(count * 64, b"\0")
        entries.append(entry(name, 2, first, len(data)))
    root = entry("Root Entry", 5, put(small) if small else 0xFFFFFFFE, len(small))
    table = put(struct.pack(f"<{len(small_fat)}I", *small_fat).ljust(512, b"\xff")) if small_fat else 0xFFFFFFFE
    directory = put(root + b"".join(entries))
    head = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(16) + struct.pack("<HHHHH", 62, 3, 0xFFFE, 9, 6) + bytes(10)
    head += struct.pack("<8I", 1, directory, 0, 4096, table, 1, 0xFFFFFFFE, 0) + struct.pack("<I", 0) + b"\xff" * 432
    return head + struct.pack(f"<{len(fat)}I", *fat).ljust(512, b"\xff") + b"".join(sectors)


def macro(source):
    """Macro source, packed without looking for repeats."""
    source = b"Attribut" + source
    body = b""
    for i in range(0, len(source), 8):
        body += b"\0" + source[i:i + 8]
    return bytes(50) + b"\1" + struct.pack("<H", 0xB000 | len(body) - 1) + body


def msi(actions, files=()):
    """An MSI with these (type, source, target) steps."""
    from lua_deobfuscator_scanner.carriers import _packed_name
    texts, number = ["CustomAction"], {"CustomAction": 1}

    def place(value):
        if not value:
            return 0
        if value not in number:
            texts.append(value)
            number[value] = len(texts)
        return number[value]

    names = [place(f"action{i}") for i in range(len(actions))]
    rows = [(n, kind | 0x8000, place(source), place(target)) for n, (kind, source, target) in zip(names, actions)]
    table = b"".join(struct.pack(f"<{len(rows)}H", *column) for column in zip(*rows))
    columns = struct.pack("<4H", 1, 1, 1, 1) + bytes(24)
    pool = struct.pack("<I", 1252) + b"".join(struct.pack("<HH", len(t.encode()), 1) for t in texts)
    streams = [("_StringPool", pool), ("_StringData", "".join(texts).encode()), ("_Columns", columns), ("CustomAction", table)]
    return ole([(_packed_name(n), d) for n, d in streams] + [(_packed_name(n)[1:], d) for n, d in files])


def nsis(files, texts, solid=True):
    """An installer made with NSIS, on the end of a DLL."""
    import lzma
    import zlib

    def pack(data):
        if not solid:
            packer = zlib.compressobj(9, zlib.DEFLATED, -15)
            data = packer.compress(data) + packer.flush()
            return struct.pack("<I", len(data) | 1 << 31) + data
        filters = [{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 23, "lc": 3, "lp": 0, "pb": 2}]
        return b"\x5d\0\0\x80\0" + lzma.compress(data, lzma.FORMAT_RAW, filters=filters)

    table, places, entries, body = "\0", {}, b"", b""
    for text in [*(name for name, _ in files), *texts]:
        places[text] = len(table)
        table += text + "\0"
    for name, data in files:
        entries += struct.pack("<7I", 20, 0, places[name], len(body), 0, 0, 0)
        body += struct.pack("<I", len(data)) + data if solid else pack(data)
    blocks = [0, 0, 0, 0, 68, len(files), 68 + len(entries), 0] + [0] * 8
    header = struct.pack("<17I", 0, *blocks) + entries + table.encode("utf-16-le")
    packed = pack(struct.pack("<I", len(header)) + header + body) if solid else pack(header) + body
    program = dll({"KERNEL32.dll": ["Sleep"]})
    return program + struct.pack("<I", 0) + b"\xef\xbe\xad\xdeNullsoftInst" + \
        struct.pack("<II", len(header), len(packed) + 28) + packed


def cab(files, block=32768):
    """A cab whose blocks build on each other (MSZIP)."""
    import zlib
    whole, blocks, last = b"".join(d for _, d in files), b"", b""
    parts = [whole[i:i + block] for i in range(0, len(whole), block)]
    for part in parts:
        packer = zlib.compressobj(9, zlib.DEFLATED, -15, zdict=last) if last else zlib.compressobj(9, zlib.DEFLATED, -15)
        data = b"CK" + packer.compress(part) + packer.flush()
        blocks += struct.pack("<IHH", 0, len(data), len(part)) + data
        last = part
    names, at = b"", 0
    for name, data in files:
        names += struct.pack("<IIHHHH", len(data), at, 0, 0, 0, 32) + name.encode() + b"\0"
        at += len(data)
    size = 44 + len(names) + len(blocks)
    return b"MSCF" + struct.pack("<IIIIIBBHHHHH", 0, size, 0, 44, 0, 3, 1, 1, len(files), 0, 1, 0) + \
        struct.pack("<IHH", 44 + len(names), len(parts), 1) + names + blocks


# --- encrypted scripts and .NET programs ---

KEY, IV = bytes(range(32)), bytes(range(50, 66))


def locked(data, key=KEY, iv=IV):
    """AES in CBC mode. The reader only decrypts this way, so the steps for it stand here."""
    from lua_deobfuscator_scanner.ciphers import _aes
    size, out = 16 - len(data) % 16, b""
    data += bytes([size]) * size
    for i in range(0, len(data), 16):
        iv = _aes(bytes(a ^ b for a, b in zip(iv, data[i:i + 16])), key, True)
        out += iv
    return out


def text64(data):
    return base64.b64encode(data).decode()


def fernet(data, key=bytes(range(100, 132))):
    body = b"\x80" + bytes(8) + IV + locked(data, key[16:])
    return base64.urlsafe_b64encode(key).decode(), base64.urlsafe_b64encode(body + hmac.new(key[:16], body, "sha256").digest()).decode()


def loader_batch(program, name="powershell.exe"):
    """A batch file that keeps an encrypted program in its last line and runs it out of memory."""
    return ("@echo off\r\n\"" + name + "\" -noprofile -command "
            "function d($p){$a=[System.Security.Cryptography.Aes]::Create();$a.Mode=[System.Security.Cryptography.CipherMode]::CBC;"
            f"$a.Key=[Convert]::('gnirtS46esaBmorF'[-1..-16] -join '')('{text64(KEY)}');$a.IV=[Convert]::FromBase64String('{text64(IV)}');"
            "$t=$a.CreateDecryptor();$r=$t.TransformFinalBlock($p,0,$p.Length);$t.Dispose();$r;}"
            "function z($p){$m=New-Object System.IO.MemoryStream(,$p);$o=New-Object System.IO.MemoryStream;"
            "$g=New-Object System.IO.Compression.GZipStream($m,[IO.Compression.CompressionMode]::Decompress);$g.CopyTo($o);$o.ToArray();}"
            "$c=[System.IO.File]::ReadAllText('%~f0').Split([Environment]::NewLine);"
            "foreach($l in $c){if($l.StartsWith(':: ')){$x=$l.Substring(3);break;}}"
            "$y=z (d ([Convert]::FromBase64String($x)));[System.Reflection.Assembly]::Load([byte[]]$y).EntryPoint.Invoke($null,$null);\r\n"
            "exit /b\r\n:: " + text64(locked(gzip.compress(program))) + "\r\n")


def dotnet(calls=(), texts=(), native=(), files=(), own=("Main",)):
    """A 32-bit .NET program without any code. ``calls``: (namespace, class, method), ``native``: (function, DLL)."""
    names, places = bytearray(b"\0"), {"": 0}

    def name(text):
        if text not in places:
            places[text] = len(names)
            names.extend(text.encode() + b"\0")
        return places[text]

    def sized(data):
        return bytes([len(data)]) + data if len(data) < 128 else struct.pack(">H", len(data) | 0x8000) + data

    types = list(dict.fromkeys(call[:2] for call in calls))
    libraries = list(dict.fromkeys(library for _, library in native))
    kept, resources = b"", []
    for title, data in files:
        resources.append(struct.pack("<IIHH", len(kept), 1, name(title), 0))
        kept += struct.pack("<I", len(data)) + data
    rows = {
        0: [struct.pack("<HHHHH", 0, name("made-up.exe"), 0, 0, 0)],
        1: [struct.pack("<HHH", 0, name(kind), name(space)) for space, kind in types],
        6: [struct.pack("<IHHHHH", 0, 0, 0, name(title), 0, 1) for title in own],
        10: [struct.pack("<HHH", types.index(call[:2]) + 1 << 3 | 1, name(call[2]), 0) for call in calls],
        26: [struct.pack("<H", name(library)) for library in libraries],
        28: [struct.pack("<HHHH", 0, 3, name(function), libraries.index(library) + 1) for function, library in native],
        40: resources,
    }
    rows = {number: made for number, made in rows.items() if made}
    tables = struct.pack("<IBBBBQQ", 0, 2, 0, 0, 1, sum(1 << number for number in rows), 0)
    tables += b"".join(struct.pack("<I", len(made)) for made in rows.values()) + b"".join(b"".join(made) for made in rows.values())
    user = b"\0" + b"".join(sized(text.encode("utf-16-le") + b"\0") for text in texts)
    lists = [(b"#~\0\0", tables), (b"#Strings\0\0\0\0", bytes(names)), (b"#US\0", user)]
    root = struct.pack("<IHHII", 0x424A5342, 1, 1, 0, 12) + b"v4.0.30319\0\0" + struct.pack("<HH", 0, len(lists))
    at, body = len(root) + sum(8 + len(title) for title, _ in lists), b""
    for title, data in lists:
        root += struct.pack("<II", at + len(body), len(data)) + title
        body += data + bytes(-len(data) % 4)
    root += body
    section = struct.pack("<IHHIIIIII", 72, 2, 5, 0x1048, len(root), 1, 0, 0x1048 + len(root), len(kept)) + bytes(40) + root + kept
    head = bytearray(0x200)
    head[:2], head[60:64] = b"MZ", struct.pack("<I", 0x80)
    head[0x80:0x98] = b"PE\0\0" + struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 224, 0x102)
    struct.pack_into("<H", head, 0x98, 0x10B)
    struct.pack_into("<I", head, 0x98 + 92, 16)
    struct.pack_into("<II", head, 0x98 + 96 + 14 * 8, 0x1000, 72)
    struct.pack_into("<8sIIII", head, 0x98 + 224, b".text", len(section), 0x1000, len(section), 0x200)
    return bytes(head) + section
