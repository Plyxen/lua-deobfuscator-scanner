"""Find files, look inside zip archives, and tell what a file really is."""
import collections
import errno
import hashlib
import io
import math
import os
import zipfile

MAX_FILE = 60_000_000      # bytes read from one file
MAX_ARCHIVE = 500_000_000  # bytes unpacked from one top-level archive
MAX_DEPTH = 4              # zip inside zip inside zip ...

MAGIC = (
    (b"MZ", "WINDOWS PROGRAM"),
    (b"\x7fELF", "LINUX PROGRAM"),
    (b"PK\3\4", "zip"),
    (b"Rar!", "rar"),
    (b"7z\xbc\xaf", "7z"),
    (b"\x1bLJ", "LUAJIT BYTECODE"),
    (b"\x1bLua", "LUA BYTECODE"),
    (b"\x4c\0\0\0\x01\x14\x02", "SHORTCUT"),
    (b"\x89PNG", "png"),
    (b"\0\1\0\0\0", "font"),
    (b"OTTO", "font"),
)
#: Kinds that deserve a look when they turn up in a folder of scripts.
ODD = {"WINDOWS PROGRAM", "LINUX PROGRAM", "SHORTCUT", "LUA BYTECODE", "LUAJIT BYTECODE"}
#: Kinds that are not read as a script.
NOT_SCRIPTS = {"zip", "rar", "7z", "png", "font", "WINDOWS PROGRAM", "LINUX PROGRAM", "SHORTCUT"}


def kind(data):
    for magic, name in MAGIC:
        if data.startswith(magic):
            return name
    return "binary" if b"\0" in data[:4000] else "text"


def entropy(data):
    """Bits per byte: about 4-5 for source code, close to 8 for packed or encrypted data."""
    if not data:
        return 0.0
    n = len(data)
    return sum(v / n * math.log2(n / v) for v in collections.Counter(data).values())


class Entry:
    """One file, on disk or inside an archive. ``problem`` says why it could not be read."""

    def __init__(self, name, data=b"", problem=None):
        self.name = name
        self.data = data
        self.problem = problem

    @property
    def sha256(self):
        return hashlib.sha256(self.data).hexdigest()


def _inside_zip(name, data, depth, budget):
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        infos = archive.infolist()
    except (zipfile.BadZipFile, ValueError, OSError) as error:
        yield Entry(name, problem=f"damaged zip: {error}")
        return
    for info in infos:
        if info.is_dir():
            continue
        inner = f"{name} >> {info.filename}"
        if info.flag_bits & 1:
            yield Entry(inner, problem="password protected, NOT CHECKED")
            continue
        if info.file_size > MAX_FILE or info.file_size > budget[0]:
            yield Entry(inner, problem="too large, NOT CHECKED")
            continue
        budget[0] -= info.file_size
        try:
            content = archive.read(info)
        except Exception as error:  # zipfile raises many different types on bad input
            yield Entry(inner, problem=f"cannot unpack: {error}")
            continue
        yield from _expand(inner, content, depth + 1, budget)


def _expand(name, data, depth, budget):
    yield Entry(name, data)
    if data[:4] == b"PK\3\4":
        if depth < MAX_DEPTH:
            yield from _inside_zip(name, data, depth, budget)
        else:
            yield Entry(name, problem="archives nested too deeply, NOT CHECKED")


def walk(path):
    """Yield an Entry for every file below ``path``, including files inside zips."""
    if not os.path.exists(path):
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path)
    closed = []  # folders that could not be opened
    if os.path.isfile(path):
        found = [path]
        base = os.path.dirname(path)
    else:
        base = path
        found = [os.path.join(d, f) for d, _, names in os.walk(path, onerror=closed.append) for f in names]
    for error in closed:
        yield Entry(os.path.relpath(error.filename, base), problem=f"cannot open folder: {error.strerror}")
    for full in sorted(found, key=str.lower):
        name = os.path.relpath(full, base or ".")
        try:
            if os.path.getsize(full) > MAX_FILE:
                yield Entry(name, problem="too large, NOT CHECKED")
                continue
            with open(full, "rb") as handle:
                data = handle.read()
        except OSError as error:
            yield Entry(name, problem=f"cannot read: {error.strerror}")
            continue
        yield from _expand(name, data, 0, [MAX_ARCHIVE])
