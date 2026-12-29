"""Read the tables of a .NET program: which functions it uses, all of its texts, and the files inside. Nothing is loaded or run."""
import re
import struct
import zlib

MAX_ROWS = 500_000
MAX_FILE = 60_000_000

GROUPS = tuple((label, re.compile(pattern)) for label, pattern in (
    ("goes online", r"System\.Net\.(?:WebClient|WebRequest|HttpWebRequest|Http\.\w+|Sockets\.\w+|WebSockets\.\w+|Mail\.\w+)::"),
    ("starts programs", r"System\.Diagnostics\.Process::Start$|Microsoft\.VisualBasic\.Interaction::Shell$"),
    ("loads more code while it runs", r"System\.Reflection\.Assembly::Load\w*$|System\.AppDomain::(?:Load|ExecuteAssembly)\w*$|::CompileAssemblyFrom\w+$|"
                                      r"System\.Reflection\.Emit\.DynamicMethod::"),
    ("registry", r"Microsoft\.Win32\.Registry(?:Key)?::(?:SetValue|CreateSubKey|OpenSubKey|DeleteValue|GetValue)$"),
    ("records the screen", r"System\.Drawing\.Graphics::CopyFromScreen$"),
    ("clipboard", r"\.Clipboard::(?:Get|Set)\w+$"),
    ("decrypts saved secrets", r"System\.Security\.Cryptography\.ProtectedData::Unprotect$"),
    ("decrypts data", r"System\.Security\.Cryptography\.\w+::CreateDecryptor$"),
    ("asks Windows about the PC", r"System\.Management\.ManagementObjectSearcher::"),
    ("sets files to hidden", r"System\.IO\.File::SetAttributes$"),
))

#: What the numbers in a row are: 2 and 4 are plain numbers, "s", "g" and "b" places in the lists of names, GUIDs and data,
#: other letters a row of one of several tables, and [n] a row of table n.
_CODED = {
    "T": (2, (2, 1, 27)), "C": (2, (4, 8, 23)), "A": (5, (6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43)),
    "M": (1, (4, 8)), "D": (2, (2, 6, 32)), "P": (3, (2, 1, 26, 6, 27)), "S": (1, (20, 23)), "O": (1, (6, 10)), "F": (1, (4, 6)),
    "I": (2, (38, 35, 39)), "Y": (3, (6, 10)), "R": (2, (0, 26, 35, 1)),
}
_TABLES = {
    0: (2, "s", "g", "g", "g"), 1: ("R", "s", "s"), 2: (4, "s", "s", "T", [4], [6]), 3: ([4],), 4: (2, "s", "b"), 5: ([6],), 6: (4, 2, 2, "s", "b", [8]),
    7: ([8],), 8: (2, 2, "s"), 9: ([2], "T"), 10: ("P", "s", "b"), 11: (2, "C", "b"), 12: ("A", "Y", "b"), 13: ("M", "b"), 14: (2, "D", "b"),
    15: (2, 4, [2]), 16: (4, [4]), 17: ("b",), 18: ([2], [20]), 19: ([20],), 20: (2, "s", "T"), 21: ([2], [23]), 22: ([23],), 23: (2, "s", "b"),
    24: (2, [6], "S"), 25: ([2], "O", "O"), 26: ("s",), 27: ("b",), 28: (2, "F", "s", [26]), 29: (4, [4]), 30: (4, 4), 31: (4,),
    32: (4, 2, 2, 2, 2, 4, "b", "s", "s"), 33: (4,), 34: (4, 4, 4), 35: (2, 2, 2, 2, 4, "b", "s", "s", "b"), 36: (4, [35]), 37: (4, 4, 4, [35]),
    38: (4, "s", "b"), 39: (4, 4, "s", "s", "I"), 40: (4, 4, "s", "I"),
}
_WANTED = (1, 2, 6, 10, 26, 28, 40)


class DotNet:
    """``calls``: "Namespace.Class::Method" from outside, ``native``: (function, DLL), ``texts``, ``names`` of its own functions."""

    def __init__(self, image):
        self.image, self.data = image, image.data
        header = image._offset(image._u("I", image.directories + 14 * 8)[0])
        root, _, _, _, files, self.files_size = image._u("IIIIII", header + 8)
        self.files_at = image._offset(files) if files else None
        root = image._offset(root)
        if image._u("I", root)[0] != 0x424A5342:
            raise ValueError
        at = root + 16 + image._u("I", root + 12)[0]
        lists, at = {}, at + 4
        for _ in range(min(image._u("H", at - 2)[0], 20)):
            place, size = image._u("II", at)
            end = self.data.index(b"\0", at + 8, at + 44)
            lists.setdefault(self.data[at + 8:end], self.data[root + place:root + place + size])
            at = at + 8 + (end - at - 8) // 4 * 4 + 4
        self.strings = lists.get(b"#Strings", b"")
        self.texts = self._texts(lists.get(b"#US", b""))
        self._read(lists.get(b"#~") or lists[b"#-"])

    @staticmethod
    def _texts(data):
        found, at = {}, 1
        while at < len(data):
            size, at = data[at], at + 1
            if size & 0xC0 == 0x80:
                size, at = (size & 0x3F) << 8 | data[at] if at < len(data) else 0, at + 1
            elif size & 0xC0 == 0xC0:
                size, at = (size & 0x1F) << 24 | int.from_bytes(data[at:at + 3], "big"), at + 3
            if size > 1:
                found[data[at:at + size - 1].decode("utf-16-le", "replace")] = None
            at += size
        return list(found)

    def _name(self, place):
        end = self.strings.find(b"\0", place)
        return self.strings[place:end].decode("utf-8", "replace") if 0 <= place < end and end - place < 1000 else ""

    def _read(self, data):
        sizes, = struct.unpack_from("<B", data, 6)
        valid, = struct.unpack_from("<Q", data, 8)
        numbers = [i for i in range(64) if valid >> i & 1]
        rows = dict(zip(numbers, struct.unpack_from(f"<{len(numbers)}I", data, 24)))
        at = 24 + 4 * len(numbers) + (4 if sizes & 0x40 else 0)

        def width(column):
            if isinstance(column, int):
                return column
            if isinstance(column, list):
                return 4 if rows.get(column[0], 0) > 0xFFFF else 2
            if column in "sgb":
                return 4 if sizes >> "sgb".index(column) & 1 else 2
            bits, tables = _CODED[column]
            return 4 if max(rows.get(t, 0) for t in tables) >= 1 << 16 - bits else 2

        found = {number: [] for number in _WANTED}
        for number in numbers:
            if number not in _TABLES:
                break
            layout = struct.Struct("<" + "".join("H" if width(column) == 2 else "I" for column in _TABLES[number]))
            size = layout.size * rows[number]
            if at + size > len(data):
                raise ValueError
            if number in found:
                if rows[number] > MAX_ROWS:
                    raise ValueError
                found[number] = list(layout.iter_unpack(data[at:at + size]))
            at += size
        kinds = [".".join(filter(None, (self._name(space), self._name(name)))) for _, name, space in found[1]]
        self.calls = {}
        for parent, name, _ in found[10]:
            if parent & 7 == 1 and 0 < parent >> 3 <= len(kinds):
                self.calls[f"{kinds[(parent >> 3) - 1]}::{self._name(name)}"] = None
        self.calls = list(self.calls)
        self.names = [self._name(row[3]) for row in found[6]]
        self.native = [(self._name(name), self._name(found[26][dll - 1][0]) if 0 < dll <= len(found[26]) else "") for _, _, name, dll in found[28]]
        self.resources = [(self._name(name), place) for place, _, name, where in found[40] if where >> 2 == 0]

    def abilities(self):
        for label, pattern in GROUPS:
            hits = sorted({call for call in self.calls if pattern.search(call)})
            if hits:
                yield label, hits

    def scrambled(self):
        """Whether its own names were replaced by signs without a meaning."""
        names = [name for name in self.names if not name.startswith((".", "<", "get_", "set_"))]
        return len(names) >= 20 and sum(not re.search(r"[A-Za-z]{2}", name) or not name.isascii() for name in names) > 0.5 * len(names)

    def files(self):
        """(name, data) of the files inside, unpacked when they were packed with Deflate or GZip."""
        for name, place in self.resources[:500]:
            if self.files_at is None or place + 4 > self.files_size:
                continue
            start = self.files_at + place
            size = self.image._u("I", start)[0]
            data = self.data[start + 4:start + 4 + size]
            if data[:2] != b"MZ" and len(data) > 20:
                for wrap in (47,) if data[:2] == b"\x1f\x8b" else (-15,) if name.lower().endswith((".compressed", ".deflate")) else ():
                    try:
                        data = zlib.decompressobj(wrap).decompress(data, MAX_FILE)
                    except zlib.error:
                        pass
            if data[:4] == b"\xce\xca\xef\xbe":  # a list of resources, which can hold whole programs
                for match in re.finditer(rb"MZ(?=.{58}(.{4}))", data, re.S):
                    header = match.start() + int.from_bytes(match[1], "little")
                    if data[header:header + 4] == b"PE\0\0":
                        yield f"{name} at {match.start()}", data[match.start():]
                        break
            yield name, data
