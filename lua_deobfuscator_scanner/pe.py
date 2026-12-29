"""Describe a Windows program or DLL without loading it."""
import re
import struct

from .dotnet import DotNet
from .files import entropy

GROUPS = (
    ("goes online", r"^(?:Internet|Http|WinHttp|URLDownload|WSA|socket$|connect$|send$|recv$|getaddrinfo)"),
    ("starts programs", r"^(?:CreateProcess|ShellExecute|WinExec)"),
    ("changes other programs", r"^(?:WriteProcessMemory|CreateRemoteThread|OpenProcess$|NtCreateThread|QueueUserAPC)"),
    ("registry", r"^Reg(?:Open|Set|Create|Query|Delete)"),
    ("keyboard, screen or clipboard", r"^(?:GetAsyncKeyState|GetKeyboardState|GetKeyState|SetWindowsHook|BitBlt|"
                                      r"GetClipboardData|RegisterRawInput)"),
    ("decrypts saved secrets", r"^(?:CryptUnprotect|BCrypt|CryptDecrypt)"),
    ("loads code by name (real imports may be hidden)", r"^(?:LoadLibrary|GetProcAddress|LdrLoadDll)"),
)


#: Protections and packers by the names of the parts they add. A name can be changed, so no match proves nothing.
SECTIONS = (
    ("VMProtect", r"\.vmp\d"), ("Themida or WinLicense", r"\.themida|\.winlice"), ("Enigma Protector", r"\.enigma\d"),
    ("UPX", r"UPX\d"), ("ASPack", r"\.aspack|\.adata"), ("MPRESS", r"\.MPRESS\d"), ("PECompact", r"PEC2\w*|pec\d"),
    ("Petite", r"\.petite"), ("NsPack", r"\.?nsp\d"), ("StarForce", r"\.sforce\d"), ("Yoda's Protector", r"\.yP|\.y0da"),
)
#: The same for .NET programs, by names in their data.
DOTNET = (
    ("ConfuserEx", rb"ConfusedByAttribute"), (".NET Reactor", rb"\.NET Reactor"), ("SmartAssembly", rb"SmartAssembly\.Attributes"),
    ("Dotfuscator", rb"DotfuscatorAttribute"), ("Babel", rb"BabelObfuscatorAttribute|BabelAttribute"),
    ("Eazfuscator", rb"Eazfuscator"),
)
#: These only make a file smaller; the others are made to keep people from reading it.
SMALLER = ("UPX", "ASPack", "MPRESS", "PECompact", "Petite", "NsPack")


class NotPE(ValueError):
    pass


class PE:
    def __init__(self, data):
        self.data, self._dotnet = data, False
        try:
            self._parse()
        except (struct.error, IndexError, ValueError) as error:
            raise NotPE("not a valid Windows program") from error

    def _u(self, fmt, offset):
        if offset is None or offset < 0:
            raise ValueError
        return struct.unpack_from("<" + fmt, self.data, offset)

    def _offset(self, rva):
        for _, va, virtual, raw, raw_size in self.sections:
            if va <= rva < va + max(virtual, raw_size):
                return raw + rva - va
        return None

    def _name(self, rva):
        start = self._offset(rva)
        if start is None:
            raise ValueError
        end = self.data.index(b"\0", start, start + 512)
        return self.data[start:end].decode("latin-1")

    def _parse(self):
        header = self._u("I", 60)[0]
        if self.data[:2] != b"MZ" or self.data[header:header + 4] != b"PE\0\0":
            raise ValueError
        count = self._u("H", header + 6)[0]
        optional_size = self._u("H", header + 20)[0]
        optional = header + 24
        self.bits = {0x10B: 32, 0x20B: 64}[self._u("H", optional)[0]] if optional_size else 32
        self.is_dll = bool(self._u("H", header + 22)[0] & 0x2000)
        self.sections, self.writable_code = [], []
        for i in range(count):
            at = optional + optional_size + 40 * i
            name = self.data[at:at + 8].rstrip(b"\0").decode("latin-1")
            virtual, va, raw_size, raw = self._u("IIII", at + 8)
            self.sections.append((name, va, virtual, raw, raw_size))
            if self._u("I", at + 36)[0] & 0xA0000000 == 0xA0000000:
                self.writable_code.append(name)
        end = max((s[3] + s[4] for s in self.sections), default=0)
        self.extra = max(0, len(self.data) - end)
        self.directories = optional + (96 if self.bits == 32 else 112)
        self.imports = self._imports()

    def _imports(self):
        found = {}
        rva = self._u("I", self.directories + 8)[0]
        if not rva:
            return found
        entry, size = self._offset(rva), self.bits // 8
        fmt, top = ("I", 1 << 31) if size == 4 else ("Q", 1 << 63)
        for _ in range(2000):
            table, _, _, name, first = self._u("IIIII", entry)
            if not name:
                break
            at, functions = self._offset(table or first), []
            for _ in range(20000):
                value = self._u(fmt, at)[0]
                if not value:
                    break
                functions.append(f"#{value & 65535}" if value & top else self._name(value + 2))
                at += size
            found.setdefault(self._name(name), []).extend(functions)
            entry += 20
        return found

    def dotnet(self):
        """What the tables of a .NET program say, or None when it is not one or they are damaged."""
        if self._dotnet is False:
            try:
                self._dotnet = DotNet(self) if self.is_dotnet() else None
            except (struct.error, IndexError, KeyError, TypeError, ValueError):
                self._dotnet = None
        return self._dotnet

    def abilities(self):
        names = [f for functions in self.imports.values() for f in functions]
        if self.dotnet():
            yield from self.dotnet().abilities()
            names = [name for name, _ in self.dotnet().native]
        for label, pattern in GROUPS:
            hits = sorted({n for n in names if re.match(pattern, n)})
            if hits:
                yield label, hits

    def is_dotnet(self):
        """Whether it is made for .NET, whose programs can be read far better than others."""
        try:
            return self._u("I", self.directories + 14 * 8)[0] != 0
        except (struct.error, ValueError):
            return False

    def protection(self):
        """Names of the protections and packers that left their name in it."""
        names = [name for name, pattern in SECTIONS if any(re.fullmatch(pattern, s[0]) for s in self.sections)]
        if self.is_dotnet():
            names += [name for name, pattern in DOTNET if re.search(pattern, self.data)]
        return names

    def section_entropy(self):
        return [(name, size, entropy(self.data[raw:raw + size])) for name, _, _, raw, size in self.sections]

    def strings(self):
        plain = {m[0].decode() for m in re.finditer(rb"[ -~]{6,}", self.data)}
        wide = {m[0].decode("utf-16-le") for m in re.finditer(rb"(?:[ -~]\0){6,}", self.data)}
        return plain | wide
