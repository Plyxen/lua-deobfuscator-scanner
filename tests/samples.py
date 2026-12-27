"""Builds small, harmless samples in the layouts the unpackers expect. No real script is included."""
import base64
import struct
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


def luraph13(programs, add=19):
    """``programs`` is a list of (multiplier, texts); the first key byte of the file is shared."""
    first = 91
    data = bytearray([first])
    for mul, texts in programs:
        key = first
        for text in texts:
            data += b"\x07" + struct.pack("<I", len(text))
            for c in text.encode():
                data.append(c ^ key)
                key = (mul * key + add) & 255
            data += b"\x03\xff\xfe"
        data += bytes(range(200, 256)) * 2
    return f"local d,k=\"LPH]{hex_rle(bytes(data), 'H')}\",0;while true do k=(a*k+0x13)%256;end".encode()


def luraph14():
    return f"return({quoted('LPH)' + base85(bytes(range(256)) * 4))})".encode()


def ironbrew2(texts):
    data = b"\x01\x02" + b"".join(b"\x03" + struct.pack("<I", len(t)) + t.encode() for t in texts)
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
