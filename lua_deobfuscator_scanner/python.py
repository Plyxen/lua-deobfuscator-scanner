"""Read the text in compiled Python and find the scripts inside PyInstaller programs.

Python's own ``marshal`` module is not safe with files from strangers and only knows its own version,
so the format is read here. Nothing is loaded or run.
"""
import base64
import binascii
import bz2
import collections
import lzma
import os
import re
import struct
import sys
import zlib

from . import ciphers

MAX_ITEMS = 5_000_000
MAX_OUTPUT = 60_000_000

#: First and last magic number of each version, as in Python's importlib/_bootstrap_external.py.
_MAGIC = (
    (62171, 62211, (2, 7)), (3000, 3131, (3, 0)), (3141, 3151, (3, 1)), (3160, 3180, (3, 2)), (3190, 3230, (3, 3)),
    (3250, 3310, (3, 4)), (3320, 3351, (3, 5)), (3360, 3379, (3, 6)), (3390, 3394, (3, 7)), (3400, 3413, (3, 8)),
    (3420, 3425, (3, 9)), (3430, 3439, (3, 10)), (3450, 3495, (3, 11)), (3500, 3531, (3, 12)), (3550, 3571, (3, 13)),
    (3600, 3649, (3, 14)),
)


class Damaged(ValueError):
    pass


def version(data):
    """The Python version of a .pyc file, or None if it is something else."""
    if len(data) < 12 or data[2:4] != b"\r\n":
        return None
    magic = data[0] | data[1] << 8
    return next((v for first, last, v in _MAGIC if first <= magic <= last), None)


def with_header(code, python):
    """Put the start of a .pyc file before the bare code that PyInstaller stores."""
    magic = next((last for _, last, v in _MAGIC if v == python), None)
    if magic is None:
        raise Damaged(f"Python {python[0]}.{python[1]} is not known here")
    return struct.pack("<H", magic) + b"\r\n" + bytes(_header(python) - 4) + code


def _header(python):
    return 16 if python >= (3, 7) else 12 if python >= (3, 3) else 8


class _Marshal:
    """Collects (function name, texts) and all longer byte strings."""

    def __init__(self, data, python):
        self.data, self.pos, self.python = data, 0, python
        self.refs, self.interned = [], []
        self.functions, self.blobs = [], []
        self.items = 0

    def take(self, count):
        if count < 0 or self.pos + count > len(self.data):
            raise Damaged("the file ends too early")
        self.pos += count
        return self.data[self.pos - count:self.pos]

    def int(self):
        return struct.unpack("<i", self.take(4))[0]

    def many(self, count, depth):
        self.items += max(0, count)
        if not 0 <= count <= MAX_ITEMS or self.items > MAX_ITEMS:
            raise Damaged("unlikely number of items")
        return [self.value(depth + 1) for _ in range(count)]

    def value(self, depth=0):
        """Text as str, bytes as bytes, groups as lists; anything else as None."""
        if depth > 300:
            raise Damaged("nested too deeply")
        kind = self.take(1)[0]
        keep, kind = kind & 128, chr(kind & 127)
        place = None
        if keep:  # later parts of the file may point back to this one
            place = len(self.refs)
            self.refs.append(None)
        value = self._value(kind, depth)
        if keep:
            self.refs[place] = value
        return value

    def _value(self, kind, depth):
        if kind in "0NFTS.":
            return None
        if kind in "iIgflyx":
            if kind == "l":
                self.take(2 * abs(self.int()))
            elif kind in "fx":
                for _ in range(1 if kind == "f" else 2):
                    self.take(self.take(1)[0])
            else:
                self.take({"i": 4, "I": 8, "g": 8, "y": 16}[kind])
            return None
        if kind in "zZ":
            return self.take(self.take(1)[0]).decode("latin-1")
        if kind in "aA":
            return self.take(self.int()).decode("latin-1")
        if kind in "ut":
            text = self.take(self.int()).decode("utf-8", "replace")
            if kind == "t":
                self.interned.append(text)
            return text
        if kind == "s":
            data = self.take(self.int())
            if self.python < (3, 0) and data and all(c in (9, 10, 13) or 32 <= c < 127 for c in data):
                return data.decode("latin-1")  # Python 2 has no difference between the two
            return data
        if kind in "rR":
            refs, at = self.refs if kind == "r" else self.interned, self.int()
            if not 0 <= at < len(refs):
                raise Damaged("points to nothing")
            return refs[at]
        if kind == ")":
            return self.many(self.take(1)[0], depth)
        if kind in "([<>":
            return self.many(self.int(), depth)
        if kind == ":":
            return self.many(3, depth)
        if kind == "{":
            out = []
            while self.data[self.pos:self.pos + 1] != b"0":
                out += self.many(2, depth)
            self.take(1)
            return out
        if kind == "c":
            return self._code(depth)
        raise Damaged(f"unknown item {kind!r}")

    def _code(self, depth):
        v = self.python
        place = len(self.functions)
        self.functions.append(None)  # keeps a function before the ones inside it
        self.take(4 * (4 if v < (3, 0) else 5 if v < (3, 8) else 6 if v < (3, 11) else 5))
        self.value(depth + 1)  # the steps
        constants, names = self.value(depth + 1), self.value(depth + 1)
        own = [self.value(depth + 1)]
        if v < (3, 11):
            own += [self.value(depth + 1), self.value(depth + 1)]
        else:
            self.value(depth + 1)
        self.value(depth + 1)  # name of the source file
        name = self.value(depth + 1)
        if v >= (3, 11):
            name = self.value(depth + 1) or name
        self.take(4)
        self.value(depth + 1)
        if v >= (3, 11):
            self.value(depth + 1)
        texts = []
        self._texts(names, texts)
        self._texts(constants, texts)
        self._texts(own, texts)
        self.functions[place] = (name if isinstance(name, str) else "?", list(dict.fromkeys(t for t in texts if t)))
        return None

    def _texts(self, value, out, depth=0):
        stack = [value]
        while stack:
            value = stack.pop()
            if isinstance(value, str):
                out.append(value)
            elif isinstance(value, bytes):
                if len(value) >= 40:
                    self.blobs.append(value)
                if value and all(c in (9, 10, 13) or 32 <= c < 127 for c in value):
                    out.append(value.decode("latin-1"))
            elif isinstance(value, list):
                stack.extend(reversed(value))
                if len(out) + len(stack) > MAX_ITEMS:
                    raise Damaged("unlikely number of items")


def read(data):
    """Return (version, [(function name, texts)], long byte strings) of a .pyc file."""
    python = version(data)
    if not python:
        raise Damaged("not compiled Python of a known version")
    reader = _Marshal(data[_header(python):], python)
    try:
        reader.value()
    except (struct.error, IndexError, RecursionError) as error:
        raise Damaged("damaged") from error
    if not reader.functions:
        raise Damaged("there is no code in it")
    return python, reader.functions, reader.blobs


# --- code packed inside code ------------------------------------------------

def _limited(worker, data):
    out = worker.decompress(data, MAX_OUTPUT)
    if len(out) >= MAX_OUTPUT:
        raise Damaged("too large")
    return out


def _step(data):
    """Undo one layer of packing, or return None."""
    if data[:1] == b"\x78":
        try:
            return _limited(zlib.decompressobj(), data)
        except zlib.error:
            pass
    for start, worker in ((b"\x1f\x8b", lambda: zlib.decompressobj(47)), (b"BZh", bz2.BZ2Decompressor),
                          (b"\xfd7zXZ\0", lzma.LZMADecompressor), (b"\x5d\0\0", lzma.LZMADecompressor)):
        if data.startswith(start):
            try:
                return _limited(worker(), data)
            except (zlib.error, OSError, lzma.LZMAError, EOFError):
                return None
    compact = b"".join(data.split())
    if len(compact) >= 40 and re.fullmatch(rb"=*[A-Za-z0-9+/_-]+=*", compact):
        if re.fullmatch(rb"[0-9A-Fa-f]+", compact) and len(compact) % 2 == 0:
            return bytes.fromhex(compact.decode())
        body = compact.replace(b"-", b"+").replace(b"_", b"/")
        for turned in (body, body[::-1]):
            if turned.startswith(b"="):
                continue
            try:
                out = base64.b64decode(turned.rstrip(b"=") + b"=" * (-len(turned.rstrip(b"=")) % 4))
            except (binascii.Error, ValueError):
                continue
            if _known(out) or _known(out[::-1]):
                return out
    if data[-1:] == b"\x78" and not _known(data):
        return data[::-1]
    return None


def _known(data):
    """Whether data looks like another layer or like the end of the search."""
    return data[:1] == b"\x78" and len(data) > 1 and (data[0] << 8 | data[1]) % 31 == 0 or \
        data.startswith((b"\x1f\x8b", b"BZh", b"\xfd7zXZ\0", b"\x5d\0\0", b"\xe3\0\0\0", b"c\0\0\0")) or \
        bool(data) and all(c in (9, 10, 13) or 32 <= c < 127 for c in data[:400])


_SOURCE = re.compile(rb"\b(?:import|exec|eval|def|lambda|print|from|class|return)\b")
# comments first, so that a quote in one does not start a string
_STRINGS = re.compile(
    rb"#[^\n]*"
    rb"|'''([^'\\]*(?:(?:\\.|'(?!''))[^'\\]*)*)'''"
    rb'|"""([^"\\]*(?:(?:\\.|"(?!""))[^"\\]*)*)"""'
    rb"|'([^'\\\n]*(?:\\.[^'\\\n]*)*)'"
    rb'|"([^"\\\n]*(?:\\.[^"\\\n]*)*)"', re.S)


def _literals(source, least):
    """The raw content of every string with at least ``least`` bytes."""
    found = (match[match.lastindex] for match in _STRINGS.finditer(source) if match.lastindex)
    return [text for text in found if len(text) >= least]


def layers(blob, python=None, most=100):
    """Follow ``exec(decompress(b64decode(...)))`` and the like. Returns the texts found on the way."""
    found, packed = [], False
    while most:
        most -= 1
        step = _step(blob)
        if step is not None:
            blob, packed = step, True
            continue
        if python and blob[:4] in (b"\xe3\0\0\0", b"c\0\0\0"):
            try:
                _, functions, blobs = read(with_header(blob, python))
            except Damaged:
                break
            found.append("\n".join(t for _, texts in functions for t in texts))
            if not blobs:
                break
            blob = max(blobs, key=len)
            continue
        if _SOURCE.search(blob) and _known(blob):
            if packed:  # otherwise it is a normal text, which the search sees anyway
                found.append(blob.decode("utf-8", "replace"))
            inner = max(_literals(blob, 40), key=len, default=None)
            if not inner:
                break
            blob = _unescape(inner)
            continue
        break
    return found


def _unescape(raw):
    named = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"a": b"\a", b"b": b"\b", b"f": b"\f", b"v": b"\v", b"\n": b""}

    def change(match):
        body = match[1]
        if body[:1] == b"x" and len(body) == 3:
            return bytes([int(body[1:], 16)])
        if body[:1] in b"01234567":
            return bytes([int(body, 8) & 255])
        return named.get(body, body if body in b"\\'\"" else b"\\" + body)

    return re.sub(rb"\\(x[0-9A-Fa-f]{2}|[0-7]{1,3}|.)", change, raw, flags=re.S)


def source_layers(source):
    """The same for a Python script that is not compiled."""
    found = [text for raw in _literals(source, 60) for text in layers(_unescape(raw))]
    for plain in ciphers.fernets(source):
        found += [plain.decode("utf-8", "replace"), *source_layers(plain), *layers(plain)]
    return found


# --- PyInstaller ------------------------------------------------------------

_COOKIE = b"MEI\x0c\x0b\x0a\x0b\x0e"
#: Scripts that PyInstaller adds to every program.
_ITS_OWN = re.compile(r"^(?:pyi_rth|pyiboot|pyimod|pyi_|struct$|_pyi)")


#: Well-known packages. They are searched as a whole and not listed one by one.
_PACKAGES = frozenset("""
    IPython OpenSSL _pytest absl babel bokeh jedi numba pytest sklearn sympy tensorflow torch torchvision transformers
    aiohttp aiosignal anyio attr attrs bs4 certifi cffi chardet charset_normalizer click colorama cryptography Crypto
    Cryptodome customtkinter cv2 dateutil discord flask frozenlist google h11 httpcore httpx idna importlib_metadata
    jinja2 keyboard lxml markupsafe matplotlib mouse mss multidict numpy packaging pandas PIL pip pkg_resources
    platformdirs propcache psutil pyasn1 pyautogui pycparser pydantic pygame pygments pynput PyQt5 PyQt6 PySide2 PySide6
    pythoncom pywin pywintypes pytz qtpy regex requests rich scipy selenium setuptools simplejson six sniffio socks
    soupsieve telebot telegram telethon tkinter tqdm typing_extensions tzdata urllib3 websocket websockets werkzeug wheel
    win32com win32con wx yaml yarl zipp
    BaseHTTPServer ConfigParser Cookie HTMLParser Queue SocketServer StringIO UserDict cPickle cStringIO commands
    cookielib asynchat asyncore smtpd imp distutils annotationlib compression htmlentitydefs httplib md5 mimetools rfc822 sets sha urllib2 urlparse
""".split())


def _standard():
    """Names of the modules that belong to Python."""
    names = getattr(sys, "stdlib_module_names", None)
    if names is None:  # before Python 3.10
        names = {name.split(".")[0] for name in os.listdir(os.path.dirname(os.__file__))} | set(sys.builtin_module_names)
    return names


class PyInstaller:
    """The archive at the end of a program made with PyInstaller. ``find`` returns None for other programs."""

    def __init__(self, data):
        at = data.rfind(_COOKIE)
        if at < 0:
            raise Damaged("no PyInstaller archive")
        length, toc, toc_size, python = struct.unpack_from(">IIII", data, at + 8)
        # the cookie got 64 bytes longer in PyInstaller 2.1
        ends = [at + size for size in (88, 24)]
        start = next((e - length for e in ends if 0 <= e - length and self._fits(data, e - length + toc, toc_size)), None)
        if start is None:
            raise Damaged("damaged PyInstaller archive")
        self.python = (python // 100, python % 100) if python >= 100 else (python // 10, python % 10)
        self.scripts, self.modules, self.files, self.problems = [], [], [], []
        self.budget = 10 * MAX_OUTPUT
        self.libraries = 0
        pos, stop = start + toc, start + toc + toc_size
        while pos < stop:
            size, offset, packed, full, squeezed, kind = struct.unpack_from(">IIIIBc", data, pos)
            if size < 19:
                raise Damaged("damaged PyInstaller archive")
            name = data[pos + 18:pos + size].split(b"\0")[0].decode("utf-8", "replace")
            pos += size
            kind = kind.decode("latin-1")
            if kind in "bno":
                self.libraries += kind == "b"
                continue
            if kind == "s" and _ITS_OWN.match(name):
                continue
            body = data[start + offset:start + offset + packed]
            try:
                body = self._open(body, full) if squeezed else body
            except (zlib.error, Damaged):
                self.problems.append(f"{name} could not be opened")
                continue
            if kind == "s":
                self.scripts.append((name, self._script(body)))
            elif kind in "zZ":
                self._modules(body)
            elif kind in "mM":
                self.modules.append((name, body))
            else:
                self.files.append((name, body))

    def own_modules(self):
        """Modules that belong neither to Python nor to a well-known package, so probably to the author."""
        standard = _standard()
        own = [(name, body) for name, body in self.modules for top in [name.split(".")[0]]
               if top not in standard and top not in _PACKAGES and not _ITS_OWN.match(top)]
        # the author's modules usually stand alone or in small packages, so these come first
        sizes = collections.Counter(name.split(".")[0] for name, _ in own)
        own.sort(key=lambda item: sizes[item[0].split(".")[0]])
        return [(name, self._script(body)) for name, body in own]

    @staticmethod
    def _fits(data, at, size):
        return at + size <= len(data) and size >= 19 and 19 <= struct.unpack_from(">I", data, at)[0] <= size

    def _open(self, body, full):
        if full > min(MAX_OUTPUT, self.budget):
            raise Damaged("too large")
        out = zlib.decompressobj().decompress(body, full + 1)
        self.budget -= len(out)
        return out

    def _script(self, body):
        """A script is stored as bare code, or in old versions as source or a whole .pyc file."""
        if version(body) or body[:1] not in b"\xe3c":
            return body
        try:
            return with_header(body, self.python)
        except Damaged as error:
            self.problems.append(str(error))
            return body

    def _modules(self, body):
        if body[:4] != b"PYZ\0":
            self.problems.append("its module archive has an unknown format")
            return
        table = _Table(body[struct.unpack_from(">I", body, 8)[0]:], self.python)
        locked = 0
        for name, at, size in table.entries():
            try:
                worker = zlib.decompressobj()
                out = worker.decompress(body[at:at + size], min(MAX_OUTPUT, self.budget) or 1)
                self.budget -= len(out)
                self.modules.append((name, out))
            except zlib.error:
                locked += size > 0
        if locked:
            self.problems.append(f"{locked} of its modules are locked with a key")


class _Table(_Marshal):
    """The list of modules: name, (type, position, size). It has numbers, which are not needed elsewhere."""

    def _value(self, kind, depth):
        if kind == "i":
            return self.int()
        return super()._value(kind, depth)

    def entries(self):
        value = self.value()
        if not isinstance(value, list):
            raise Damaged("damaged list of modules")
        if len(value) % 2 == 0 and value and isinstance(value[0], (str, bytes)):  # a dictionary in old versions
            value = [list(pair) for pair in zip(value[::2], value[1::2])]
        for item in value:
            if not (isinstance(item, list) and len(item) == 2 and isinstance(item[1], list) and len(item[1]) == 3):
                raise Damaged("damaged list of modules")
            name, (_, at, size) = item
            if isinstance(name, bytes):
                name = name.decode("utf-8", "replace")
            if not (isinstance(name, str) and isinstance(at, int) and isinstance(size, int) and at >= 0 and size >= 0):
                raise Damaged("damaged list of modules")
            yield name, at, size


def pyinstaller(data):
    """Return a PyInstaller object, None if the program was not made with it, or raise Damaged."""
    if _COOKIE not in data:
        return None
    try:
        return PyInstaller(data)
    except (struct.error, IndexError, RecursionError) as error:
        raise Damaged("damaged PyInstaller archive") from error
