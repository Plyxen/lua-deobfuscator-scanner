"""Builds small, harmless samples in the layouts the unpackers expect. No real script is included."""
import base64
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
    for v in text.encode():
        key = (a * key + c) & 255
        out.append(v ^ key ^ mixed)
    return bytes(out)


def luraph13(own=OWN, script=SCRIPT, add=19, junk=4, per_function=8):
    """The protector's own functions, then the script's, whose texts have a second key."""
    noise = random.Random(5)
    state = 91
    data = bytearray([state])
    texts = [t.encode() for t in own] + [_second(t, noise.randrange(256)) for t in script]
    starts = {*range(0, len(own), per_function), *range(len(own), len(texts), per_function)}
    for number, text in enumerate(texts):
        if number in starts:
            mul = noise.randrange(1, 256, 4)
            data += bytes(noise.randrange(128, 256) for _ in range(90)) + bytes([mul, 9])
        body = bytes(noise.randrange(256) for _ in range(junk)) + text
        data += b"\x07" + struct.pack("<I", len(body))
        for v in body:
            data.append(v ^ state)
            state = (mul * state + add) & 255
        if number % 5 == 2:
            data += b"\x21" + struct.pack("<d", number)
    data += bytes(range(200, 256))
    return f"local d,k=\"LPH]{hex_rle(bytes(data), 'H')}\",0;while true do k=(a*k+0x13)%256;end".encode()


def luraph14(texts=None):
    """Without texts: only noise, as in a version that is not known."""
    noise = random.Random(6)
    data = b""
    for text in texts or ():
        body = _second(text, noise.randrange(256), 153, 159, 206)
        size = bytes([len(body) & 127 | 128, len(body) >> 7]) if len(body) > 127 else bytes([len(body)])
        data += b"\x78" + size + body
    data += bytes(noise.randrange(256) for _ in range(1000))
    return f"return({quoted('LPH)' + base85(data))})".encode()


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
