"""Look inside the other things malware travels in, without running or installing them.

Shortcuts, Java programs, macros of Office files, and installers (MSI, NSIS and programs with an archive in them).
"""
import collections
import lzma
import re
import struct
import sys
import zlib


class Damaged(ValueError):
    pass


def _u(fmt, data, at):
    try:
        return struct.unpack_from("<" + fmt, data, at)
    except struct.error as error:
        raise Damaged("cut off") from error


# --- shortcuts --------------------------------------------------------------

def shortcut(data):
    """What a .lnk file starts: {"target", "arguments", "folder", "icon"}, only what it has."""
    flags = _u("I", data, 20)[0]
    pos, found = 76, {}
    if flags & 1:  # the target as Windows' own list of folders
        size = _u("H", data, pos)[0]
        names = re.findall(rb"(?:[ -~]\0){3,}", data[pos:pos + 2 + size])
        if names:
            found["target"] = "\\".join(n.decode("utf-16-le") for n in names)
        pos += 2 + size
    if flags & 2:
        size, _, info, _, base, _, suffix = _u("7I", data, pos)
        parts = [data[pos + at:data.find(b"\0", pos + at)] for at in (base if info & 1 else 0, suffix) if at]
        if any(parts):
            found["target"] = b"".join(parts).decode("mbcs" if sys.platform == "win32" else "latin-1", "replace")
        pos += size
    for bit, name in ((4, "name"), (8, "relative"), (16, "folder"), (32, "arguments"), (64, "icon")):
        if flags & bit:
            size = _u("H", data, pos)[0] * (2 if flags & 128 else 1)
            text = data[pos + 2:pos + 2 + size]
            found[name] = text.decode("utf-16-le" if flags & 128 else "latin-1", "replace")
            pos += 2 + size
    while pos + 8 <= len(data):
        size, sort = _u("II", data, pos)
        if size < 8:
            break
        if sort == 0xA0000001 and size >= 788:  # the target written with %variables%, which Windows prefers
            text = data[pos + 268:pos + 788].decode("utf-16-le", "replace").split("\0")[0]
            found["target"] = text or found.get("target", "")
        pos += size
    if not found.get("target") and found.get("relative"):
        found["target"] = found["relative"]
    return found


# --- Java -------------------------------------------------------------------

def is_class(data):
    return data[:4] == b"\xca\xfe\xba\xbe" and len(data) > 10 and 44 < int.from_bytes(data[6:8], "big") < 100


def java_class(data):
    """The texts of a .class file, and the methods it uses as "java/lang/Runtime.exec"."""
    if not is_class(data):
        raise Damaged("not a Java class")
    count, pos = int.from_bytes(data[8:10], "big"), 10
    raw, refs = {}, []
    sizes = {3: 4, 4: 4, 5: 8, 6: 8, 7: 2, 8: 2, 9: 4, 10: 4, 11: 4, 12: 4, 15: 3, 16: 2, 17: 4, 18: 4, 19: 2, 20: 2}
    number = 1
    while number < count:
        if pos + 3 > len(data):
            raise Damaged("cut off")
        tag = data[pos]
        if tag == 1:
            size = int.from_bytes(data[pos + 1:pos + 3], "big")
            raw[number] = data[pos + 3:pos + 3 + size]
            pos += 3 + size
        elif tag in sizes:
            raw[number] = tag, data[pos + 1:pos + 1 + sizes[tag]]
            if tag in (10, 11):
                refs.append(number)
            pos += 1 + sizes[tag]
        else:
            raise Damaged("unknown constant")
        number += 2 if tag in (5, 6) else 1  # long numbers take two places

    def at(index, half=0):
        value = raw.get(index)
        if not isinstance(value, tuple) or len(value[1]) < half + 2:
            raise Damaged("broken link")
        return int.from_bytes(value[1][half:half + 2], "big")

    def text(index):
        value = raw.get(index)
        if not isinstance(value, bytes):
            raise Damaged("broken link")
        return value.replace(b"\xc0\x80", b"\0").decode("utf-8", "replace")

    texts = [text(at(n)) for n, value in raw.items() if isinstance(value, tuple) and value[0] == 8]
    calls = [f"{text(at(at(n)))}.{text(at(at(n, 2)))}" for n in refs]
    return texts, calls


# --- OLE files: old Office files, macros and MSI ----------------------------

class Ole:
    """The files in an OLE file: ``streams`` is a list of (name, data)."""

    def __init__(self, data):
        self.data = data
        shift, small = _u("HH", data, 30)
        if data[:8] != b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" or shift not in (9, 12) or small != 6:
            raise Damaged("not an OLE file")
        self.size = 1 << shift
        directory, _, self.cutoff, small_fat, _, more, _ = _u("7I", data, 48)
        places = list(_u("109I", data, 76))
        seen = set()
        while more < 0xFFFFFFFA and more not in seen:
            seen.add(more)
            block = self._sector(more)
            numbers = struct.unpack(f"<{len(block) // 4}I", block)
            places += numbers[:-1]
            more = numbers[-1]
        self.fat = self._numbers(self._sector(p) for p in places if p < 0xFFFFFFFA)
        self.small_fat = self._numbers([self._chain(small_fat)])
        entries = self._chain(directory)
        self.small, self.streams = b"", []
        for at in range(0, len(entries) - 127, 128):
            entry = entries[at:at + 128]
            length, sort = entry[64] | entry[65] << 8, entry[66]
            start, size = _u("IQ", entry, 116)
            size &= 0xFFFFFFFF if shift == 9 else 0xFFFFFFFFFFFFFFFF
            if sort == 5:
                self.small = self._chain(start)[:size]
            elif sort == 2:
                name = entry[:max(0, min(length, 64) - 2)].decode("utf-16-le", "replace")
                content = self._small(start) if size < self.cutoff else self._chain(start)
                self.streams.append((msi_name(name), content[:size]))

    def _sector(self, number):
        block = self.data[(number + 1) * self.size:(number + 2) * self.size]
        return block.ljust(self.size, b"\0") if block else bytes(self.size)

    @staticmethod
    def _numbers(blocks):
        joined = b"".join(blocks)
        return struct.unpack(f"<{len(joined) // 4}I", joined[:len(joined) // 4 * 4])

    def _walk(self, number, table):
        for _ in range(len(table)):
            if number >= len(table):
                return
            yield number
            number = table[number]

    def _chain(self, number):
        out, most = [], len(self.data) // self.size + 2
        for step, n in enumerate(self._walk(number, self.fat)):
            if step > most:
                raise Damaged("goes round in circles")
            out.append(self._sector(n))
        return b"".join(out)

    def _small(self, number):
        return b"".join(self.small[n * 64:n * 64 + 64] for n in self._walk(number, self.small_fat))


_MSI = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"


def msi_name(name):
    """Names in an MSI are packed two letters into one; other names stay as they are."""
    out = ""
    for c in name:
        v = ord(c)
        if 0x3800 <= v < 0x4800:
            out += _MSI[v - 0x3800 & 63] + _MSI[v - 0x3800 >> 6]
        elif 0x4800 <= v < 0x4840:
            out += _MSI[v - 0x4800]
        else:
            out += "!" if v == 0x4840 else c
    return out


def _packed_name(name):
    pairs = [name[i:i + 2] for i in range(0, len(name), 2)]
    return "\u4840" + "".join(chr(0x3800 + _MSI.index(p[0]) + (_MSI.index(p[1]) << 6)) if len(p) == 2
                              else chr(0x4800 + _MSI.index(p)) for p in pairs)


#: Every MSI has this table, so its packed name tells an MSI from an Office file.
MSI_MARK = _packed_name("_StringPool").encode("utf-16-le")


def vba(data):
    """Unpack the source of a macro (MS-OVBA)."""
    if data[:1] != b"\1":
        raise Damaged("not a macro")
    out, pos = bytearray(), 1
    while pos + 2 <= len(data):
        header = data[pos] | data[pos + 1] << 8
        end = min(len(data), pos + (header & 0xFFF) + 3)
        pos += 2
        if not header & 0x8000:
            out += data[pos:pos + 4096]
            pos += 4096
            continue
        base = len(out)
        while pos < end:
            flags = data[pos]
            pos += 1
            for bit in range(8):
                if pos >= end:
                    break
                if not flags >> bit & 1:
                    out.append(data[pos])
                    pos += 1
                    continue
                token = int.from_bytes(data[pos:pos + 2], "little")
                pos += 2
                bits = max(4, (len(out) - base - 1).bit_length())
                size = (token & 0xFFFF >> bits) + 3
                back = (token >> 16 - bits) + 1
                if back > len(out):
                    raise Damaged("broken macro")
                for _ in range(size):
                    out.append(out[-back])
    return bytes(out)


def macros(ole):
    """[(name, source)] of the macros, and the number of modules that could not be read."""
    found, bad = [], 0
    for name, data in ole.streams:
        at = data.find(b"\0Attribut")  # every module starts with this word, which the packing leaves alone
        if at < 3:
            continue
        try:
            found.append((name, vba(data[at - 3:])))
        except Damaged:
            bad += 1
    if not found and any(name == "_VBA_PROJECT" for name, _ in ole.streams):
        bad = max(bad, 1)
    return found, bad


def old_macro_sheets(ole):
    """Number of Excel 4 macro sheets in an .xls."""
    count = 0
    for name, data in ole.streams:
        pos = 0
        while name in ("Workbook", "Book") and pos + 4 <= len(data):
            sort, size = _u("HH", data, pos)
            if sort == 0x85 and data[pos + 9:pos + 10] == b"\1":
                count += 1
            if sort == 10:  # end of the part that lists the sheets
                break
            pos += 4 + size
    return count


def attached(data):
    """(name, content) of a file that was put into a document, from its "Ole10Native" part."""
    try:
        end = data.index(b"\0", 6)
        name = data[6:end].decode("latin-1")
        pos = data.index(b"\0", end + 1) + 1 + 4
        pos += 4 + _u("I", data, pos)[0]
        size = _u("I", data, pos)[0]
    except ValueError as error:
        raise Damaged("broken attachment") from error
    return name, data[pos + 4:pos + 4 + size]


class Msi:
    """The steps of an MSI that run something: ``actions`` is a list of (type, source, target)."""

    def __init__(self, ole):
        streams = dict(ole.streams)
        pool, text = streams.get("!_StringPool", b""), streams.get("!_StringData", b"")
        self.texts, pos, at = [""], 0, 4
        self.wide = 3 if len(pool) > 3 and pool[3] & 0x80 else 2
        while at + 4 <= len(pool):
            size, uses = _u("HH", pool, at)
            at += 4
            if not size and uses:  # a long text has its size in the next place
                size = _u("I", pool, at)[0]
                at += 4
            self.texts.append(text[pos:pos + size].decode("utf-8", "replace"))
            pos += size
        s = self.wide
        columns = collections.Counter(row[0] for row in self._rows(streams.get("!_Columns", b""), (s, 2, s, 2), (0,)))
        layout = (s, 2, s, s, 4) if columns["CustomAction"] == 5 else (s, 2, s, s)
        self.actions = [(kind ^ 0x8000, source, target) for _, kind, source, target, *_ in
                        self._rows(streams.get("!CustomAction", b""), layout, (0, 2, 3))]

    def _rows(self, data, layout, texts):
        """Tables are stored column by column."""
        count, columns, pos = len(data) // sum(layout), [], 0
        for number, width in enumerate(layout):
            values = [int.from_bytes(data[pos + i * width:pos + (i + 1) * width], "little") for i in range(count)]
            pos += count * width
            columns.append([self.texts[v] if v < len(self.texts) else "?" for v in values]
                           if number in texts else values)
        return list(zip(*columns))

    def scripts(self):
        """(ending, name) of the scripts that are stored as a file of their own."""
        return [(".js" if kind & 3 == 1 else ".vbs", source) for kind, source, _ in self.actions if kind & 63 in (5, 6)]

    def steps(self):
        """(what kind of step, its text) for everything that runs a program or a script."""
        for kind, source, target in self.actions:
            sort = kind & 63
            if sort in (2, 18, 34, 50):
                yield "program", f"{source} {target}".strip()
            elif sort in (37, 38):
                yield "js" if sort == 37 else "vbs", target
            elif sort in (5, 6, 21, 22, 53, 54):
                yield "script", f"{source} {target}".strip()
            elif sort in (1, 17):
                yield "dll", f"{source} {target}".strip()


# --- installers and programs with something in them -------------------------

class Nsis:
    """An installer made with NSIS: its texts at once, its files on request."""

    MARK = b"\xef\xbe\xad\xdeNullsoftInst"

    def __init__(self, data):
        at = data.find(self.MARK) - 4
        size, every = _u("II", data, at + 20)
        self.body = data[at + 28:at + every]
        first = _u("I", self.body, 0)[0]
        self.start = 4 + (first & 0x7FFFFFFF)
        header = b""
        if first >> 31 and self.start <= len(self.body):  # every part packed on its own
            try:
                header = _unpacked(self.body[4:self.start], size)
            except Damaged:
                pass
        self.solid = len(header) != size
        if self.solid:
            whole = _unpacked(self.body, size + 4)
            if len(whole) != size + 4 or _u("I", whole, 0)[0] != size:
                raise Damaged("packed in an unknown way")
            header = whole[4:]
        self.size = size
        places = _u("16I", header, 4)
        self.entries = [_u("7I", header, places[4] + 28 * i) for i in range(min(places[5], len(header) // 28))
                        if places[4] + 28 * i + 28 <= len(header)]
        table = header[places[6]:places[8] if places[8] > places[6] else None]
        self.wide = table[:2] == b"\0\0"
        self.table = table
        text = table.decode("utf-16-le", "replace") if self.wide else table.decode("latin-1")
        self.texts = [t for t in dict.fromkeys(_no_codes(t) for t in text.split("\0")) if len(t) > 2]

    def _text(self, place):
        if self.wide:
            text = self.table[2 * place:2 * place + 2000].decode("utf-16-le", "replace")
        else:
            text = self.table[place:place + 1000].decode("latin-1")
        return _no_codes(text.split("\0")[0])

    def files(self, limit):
        """Yield (name, content); content is None for what could not be unpacked."""
        if self.solid:
            data, pos = _unpacked(self.body, limit)[4 + self.size:], 0
        else:
            data, pos = self.body, self.start
        base, found = pos, []
        while pos + 4 <= len(data):
            size = _u("I", data, pos)[0]
            packed, size = size >> 31 and not self.solid, size & 0x7FFFFFFF
            if pos + 4 + size > len(data) or not size:
                break
            found.append((pos - base, pos + 4, size, packed))
            pos += 4 + size
        starts = {f[0] for f in found}
        # the step that writes a file is the one whose third value is the start of a file
        votes = collections.Counter(e[0] for e in self.entries if e[3] in starts and e[3])
        step = votes.most_common(1)[0][0] if votes else 20
        names = {e[3]: self._text(e[2]) for e in self.entries if e[0] == step}
        for number, (key, at, size, packed) in enumerate(found):
            content = data[at:at + size]
            if packed:
                try:
                    content = _unpacked(content, limit)
                except Damaged:
                    content = None
            yield names.get(key) or f"file {number}", content
        if len(data) - pos > 4:
            yield "the rest", None


def _no_codes(text):
    """Without the marks that stand for folders and variables."""
    text = re.sub("[\1-\3].", "$", text, flags=re.S)
    return "".join(c for c in text if c.isprintable()).strip()


def _unpacked(data, limit):
    """LZMA as NSIS writes it (with or without a leading filter byte), or deflate."""
    for skip in (0, 1):
        head = data[skip:skip + 5]
        if len(head) == 5 and head[0] == 0x5D and head[1:3] == b"\0\0":
            filters = [{"id": lzma.FILTER_LZMA1, "lc": 3, "lp": 0, "pb": 2,
                        "dict_size": max(4096, int.from_bytes(head[1:], "little"))}]
            try:
                return lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=filters).decompress(data[skip + 5:], limit)
            except lzma.LZMAError as error:
                raise Damaged("broken data") from error
    try:
        return zlib.decompressobj(-15).decompress(data, limit)
    except zlib.error as error:
        raise Damaged("packed in an unknown way") from error


def program_end(data):
    """Where a Windows program ends and other data starts."""
    header = _u("I", data, 60)[0]
    if data[header:header + 4] != b"PE\0\0":
        raise Damaged("not a Windows program")
    count, optional = _u("H", data, header + 6)[0], _u("H", data, header + 20)[0]
    ends = [0]
    for i in range(count):
        size, start = _u("II", data, header + 24 + optional + 40 * i + 16)
        ends.append(size + start)
    return max(ends)


_INNO = re.compile(rb"Inno Setup Setup Data \((\d[\d.]*)\)")


def inside(data):
    """What a program carries. Yields ("archive", bytes), ("nsis", Nsis) or ("unread", reason)."""
    try:
        end = program_end(data)
    except Damaged:
        return
    if data.find(Nsis.MARK, max(0, end - 512)) > 0:
        try:
            yield "nsis", Nsis(data)
        except Damaged as error:
            yield "unread", f"installer made with NSIS, {error}"
    for mark in (b"Rar!\x1a\x07", b"7z\xbc\xaf\x27\x1c"):
        at = data.find(mark, end, end + 200_000)
        if at >= 0:
            yield "archive", data[at:]
    pos = 0
    for _ in range(20):
        pos = data.find(b"MSCF\0\0\0\0", pos)
        if pos < 0:
            break
        size = int.from_bytes(data[pos + 8:pos + 12], "little")
        if 36 < size <= len(data) - pos and data[pos + 24:pos + 26] == b"\3\1":
            yield "archive", data[pos:pos + size]
            pos += size
        else:
            pos += 4
    inno = _INNO.search(data, end)
    if inno:
        yield "unread", f"installer made with Inno Setup {inno[1].decode()}"
    if b"AU3!EA0" in data:
        yield "unread", "compiled AutoIt script"


def cab(data, limit):
    """[(name, content)] of a cab file that is stored or packed the usual way (MSZIP)."""
    where, folders, count, flags = _u("I", data, 16)[0], *_u("HHH", data, 26)
    if data[:4] != b"MSCF" or flags & 3:
        raise Damaged("one part of several")
    pos, per_folder, per_block = 36, 0, 0
    if flags & 4:
        size, per_folder, per_block = _u("HBB", data, 36)
        pos = 40 + size
    plain, left = [], limit
    for number in range(folders):
        at, blocks, packing = _u("IHH", data, pos + number * (8 + per_folder))
        if packing & 15 > 1:
            raise Damaged("packed in another way")
        out, last = [], b""
        for _ in range(blocks):
            size, full = _u("HH", data, at + 4)
            block = data[at + 8 + per_block:at + 8 + per_block + size]
            at += 8 + per_block + size
            if packing & 15:
                try:
                    # every block goes on with the text of the one before it
                    block = zlib.decompressobj(-15, zdict=last).decompress(block[2:], 32768)
                except zlib.error as error:
                    raise Damaged("broken data") from error
            if len(block) != full or left < full:
                raise Damaged("broken data or too large")
            left -= full
            last = block
            out.append(block)
        plain.append(b"".join(out))
    found = []
    for _ in range(count):
        size, start, folder, _, _, sort = _u("IIHHHH", data, where)
        end = data.index(b"\0", where + 16, where + 16 + 300)
        name = data[where + 16:end].decode("utf-8" if sort & 128 else "latin-1", "replace")
        if folder >= folders or start + size > len(plain[folder]):
            raise Damaged("broken list of files")
        found.append((name, plain[folder][start:start + size]))
        where = end + 1
    return found
