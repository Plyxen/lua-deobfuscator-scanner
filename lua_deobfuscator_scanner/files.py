"""Find files, look inside archives, and tell what a file really is."""
import collections
import errno
import hashlib
import io
import math
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import threading
import zipfile
import zlib

from . import bytecode, carriers, python

MAX_FILE = 60_000_000      # bytes read from one file
MAX_ARCHIVE = 500_000_000  # bytes unpacked from one top-level archive
MAX_DEPTH = 4              # zip inside zip inside zip ...
MAX_SECONDS = 120          # time to unpack one rar, 7z, cab or tar

MAGIC = (
    (b"MZ", "WINDOWS PROGRAM"),
    (b"\x7fELF", "LINUX PROGRAM"),
    (b"PK\3\4", "zip"),
    (b"Rar!", "rar"),
    (b"7z\xbc\xaf", "7z"),
    (b"MSCF", "cab"),
    (b"\x1f\x8b", "gz"),
    (b"BZh", "bz2"),
    (b"\xfd7zXZ\0", "xz"),
    (b"\x1bLJ", "LUAJIT BYTECODE"),
    (b"\x1bLua", "LUA BYTECODE"),
    (b"\x4c\0\0\0\x01\x14\x02", "SHORTCUT"),
    (b"\x89PNG", "png"),
    (b"\0\1\0\0\0", "font"),
    (b"OTTO", "font"),
)
#: Kinds that deserve a look when they turn up in a folder of scripts.
ODD = {"WINDOWS PROGRAM", "LINUX PROGRAM", "SHORTCUT", "MSI INSTALLER", "JAVA CLASS", "LUA BYTECODE", "LUAJIT BYTECODE",
       "LUAU BYTECODE", "PYTHON BYTECODE"}
COMPILED_LUA = ("LUA BYTECODE", "LUAJIT BYTECODE", "LUAU BYTECODE")
#: Kinds that are not read as a script.
OTHER_ARCHIVES = {"rar", "7z", "cab", "gz", "bz2", "xz", "tar", "iso"}
NOT_SCRIPTS = OTHER_ARCHIVES | {"zip", "png", "font", "WINDOWS PROGRAM", "LINUX PROGRAM", "SHORTCUT", "MSI INSTALLER",
                                "JAVA CLASS", "OFFICE FILE"}

#: Every byte that text is made of: all but the control characters.
_USUAL = bytes({*b"\t\n\v\f\r", *range(32, 256)} - {127})


def kind(data):
    for magic, name in MAGIC:
        if data.startswith(magic):
            return name
    if data[257:262] == b"ustar":
        return "tar"
    if data[0x8001:0x8006] == b"CD001":
        return "iso"
    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "MSI INSTALLER" if carriers.MSI_MARK in data else "OFFICE FILE"
    if carriers.is_class(data):
        return "JAVA CLASS"
    if python.version(data):
        return "PYTHON BYTECODE"
    if bytecode.is_luau(data):
        return "LUAU BYTECODE"
    if utf16(data):
        return "text"
    return "binary" if _is_binary(data[:4000]) else "text"


def _is_binary(start):
    """A few odd bytes do not make a script binary: Lua allows them in its texts, and one would be enough to hide it.
    Other formats show them at once, in their first bytes."""
    return b"\0" in start and (_odd(start[:16]) > 3 or _odd(start) * 20 > len(start))


def _odd(data):
    """How many bytes are not text."""
    text = data.decode("utf-8", "ignore").encode()
    return len(data) - len(text) + len(text.translate(None, _USUAL))


def utf16(data):
    """The codec name when the data is UTF-16 text, which Windows scripts often are."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return "utf-16"
    start = data[:400]
    if len(start) >= 8 and start[1::2].count(0) > 0.9 * len(start[1::2]) and 0 not in start[::2]:
        return "utf-16-le"
    return None


def entropy(data):
    """Bits per byte: about 4-5 for source code, close to 8 for packed or encrypted data."""
    if not data:
        return 0.0
    n = len(data)
    return sum(v / n * math.log2(n / v) for v in collections.Counter(data).values())


class Entry:
    """One file, on disk or inside an archive.

    ``problem`` says why it could not be read. ``same_as`` names a file that was read and has the same
    size and checksum, so a locked file with it was checked after all.
    """

    def __init__(self, name, data=b"", problem=None, same_as=None, mark=None):
        self.name = name
        self.data = data
        self.problem = problem
        self.same_as = same_as
        self.mark = mark  # (size, checksum) of a locked file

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
    classes = []
    for info in infos:
        if info.is_dir():
            continue
        inner = f"{name} >> {info.filename}"
        if info.flag_bits & 1:
            yield Entry(inner, problem="password protected, NOT CHECKED",
                        mark=(info.file_size, info.CRC) if info.CRC else None)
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
        if carriers.is_class(content):
            classes.append(content)
            continue
        if re.search(r"(?:^|/)macrosheets/", info.filename):
            yield Entry(inner, problem="Excel 4 macros, only searched for known words, NOT CHECKED")
        yield from _expand(inner, content, depth + 1, budget)
    if classes:
        yield from _java(name, classes)


#: Stands in the name of the text of all Java classes in one place.
JAVA = " >> all Java code"


def _java(name, classes):
    """One entry for all classes together: every text and every used method on a line of its own."""
    lines, bad = {}, 0
    for content in classes:
        try:
            texts, calls = carriers.java_class(content)
        except carriers.Damaged:
            bad += 1
            continue
        lines.update(dict.fromkeys(texts + calls))
    yield Entry(name + JAVA, "\n".join(lines).encode("utf-8", "replace"))
    if bad:
        yield Entry(name, problem=f"{bad} of {len(classes)} Java classes are damaged on purpose or by accident, NOT CHECKED")


def _inside_ole(name, data, depth, budget):
    """Macros and attached files of an Office file; programs, scripts and archives of an MSI."""
    try:
        ole = carriers.Ole(data)
        msi = carriers.Msi(ole) if kind(data) == "MSI INSTALLER" else None
    except carriers.Damaged as error:
        yield Entry(name, problem=f"damaged Office or MSI file ({error}), NOT CHECKED")
        return
    if msi:
        for number, (sort, text) in enumerate(msi.steps(), 1):
            if sort in ("js", "vbs"):
                yield Entry(f"{name} >> step {number}.{sort}", text.encode("utf-8", "replace"))
        scripts = {source: sort for sort, source in msi.scripts()}
        for inner, content in ole.streams:
            if not inner.startswith("!") and (inner[7:] in scripts or kind(content) not in ("text", "binary")):
                ending = scripts.get(inner[7:], "")
                yield from _expand(f"{name} >> {inner}{ending}", content, depth + 1, budget)
        return
    macros, bad = carriers.macros(ole)
    for inner, source in macros:
        yield Entry(f"{name} >> {inner}.vba", source)
    if bad:
        yield Entry(name, problem="macros in it could not be read, NOT CHECKED")
    if carriers.old_macro_sheets(ole):
        yield Entry(name, problem="Excel 4 macros, NOT CHECKED")
    if any(inner == "EncryptedPackage" for inner, _ in ole.streams):
        yield Entry(name, problem="password protected, NOT CHECKED")
    for inner, content in ole.streams:
        if inner == "\1Ole10Native":
            try:
                inner, content = carriers.attached(content)
            except carriers.Damaged as error:
                yield Entry(name, problem=f"{error}, NOT CHECKED")
                continue
            yield from _expand(f"{name} >> {inner}", content, depth + 1, budget)


#: Most modules of one Python program that are checked one by one.
MAX_MODULES = 300
#: Stands in the name of such a module.
MODULE = " >> module "
#: Files that a program made with PyInstaller can carry along and that are worth a look of their own.
_CARRIED = (".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".lua", ".py", ".pyc", ".zip", ".rar", ".7z")


def _inside_program(name, data, depth, budget):
    """What a program carries: files of an installer, archives, files in a .NET program and the scripts of one made from Python."""
    from .pe import PE, NotPE  # it needs this module too
    try:
        net = PE(data).dotnet()
    except NotPE:
        net = None
    for inner, content in net.files() if net else ():
        # libraries that were packed with Costura are part of nearly every other program
        if kind(content) in ("WINDOWS PROGRAM", "LINUX PROGRAM", "zip") or inner.lower().endswith(_CARRIED):
            if not inner.lower().startswith("costura.") and len(content) <= budget[0]:
                budget[0] -= len(content)
                yield from _expand(f"{name} >> {inner}", content, depth + 1, budget)
    for sort, found in carriers.inside(data):
        if sort == "unread":
            yield Entry(name, problem=f"{found}: what is in it is NOT CHECKED")
        elif sort == "archive":
            yield from _expand(f"{name} >> archive in it", found, depth + 1, budget)
        else:
            for inner, content in found.files(budget[0]):
                if content is None or len(content) > min(MAX_FILE, budget[0]):
                    yield Entry(f"{name} >> {inner}", problem="cannot unpack or too large, NOT CHECKED")
                    continue
                budget[0] -= len(content)
                yield from _expand(f"{name} >> {inner}", content, depth + 1, budget)
    try:
        archive = python.pyinstaller(data)
    except python.Damaged as error:
        yield Entry(name, problem=f"{error}: the Python code in it is NOT CHECKED")
        return
    if archive:
        for inner, content in archive.scripts:
            yield Entry(f"{name} >> {inner}{'.pyc' if python.version(content) else '.py'}", content)
        for inner, content in archive.files:
            if inner.lower().endswith(_CARRIED) and os.path.basename(inner) != "base_library.zip":
                yield from _expand(f"{name} >> {inner}", content, depth + 1, budget)
        own = archive.own_modules()
        for inner, content in own[:MAX_MODULES]:
            yield Entry(f"{name}{MODULE}{inner}{'.pyc' if python.version(content) else '.py'}", content)
        if len(own) > MAX_MODULES:
            yield Entry(name, problem=f"{len(own) - MAX_MODULES} more modules in it were only searched for upload addresses and logins, NOT CHECKED one by one")
        for problem in archive.problems:
            yield Entry(name, problem=f"{problem}, NOT CHECKED")
    elif data.rfind(b"PK\5\6", max(0, len(data) - 70_000)) > 0 and zipfile.is_zipfile(io.BytesIO(data)):
        yield from _inside_zip(name, data, depth, budget)


def _tar_program():
    """The archive reader that comes with Windows 10 and newer, or bsdtar elsewhere."""
    if os.name == "nt":
        path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "tar.exe")
        return path if os.path.isfile(path) else None
    return shutil.which("bsdtar")


def _run_tar(arguments, limit):
    """Run it without a window or input. Returns (output, True if it ended well)."""
    process = subprocess.Popen(
        [_tar_program(), *arguments], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    timer = threading.Timer(MAX_SECONDS, process.kill)
    timer.start()
    try:
        output = process.stdout.read(limit + 1)
        if len(output) > limit:
            process.kill()
        process.stdout.close()
        return output, process.wait() == 0
    finally:
        timer.cancel()


def _inside_other(name, data, depth, budget):
    """Files inside a rar, 7z and so on. They are read from a stream and never written to disk."""
    if kind(data) == "cab":
        try:
            found = carriers.cab(data, budget[0])
        except ValueError:
            pass  # the other reader knows more ways of packing
        else:
            for inner, content in found:
                budget[0] -= len(content)
                yield from _expand(f"{name} >> {inner}", content, depth + 1, budget)
            return
    if not _tar_program():
        yield Entry(name, problem="this archive type cannot be opened here, NOT CHECKED")
        return
    handle, path = tempfile.mkstemp(suffix=".bin")
    try:
        with os.fdopen(handle, "wb") as target:
            target.write(data)
        listing, _ = _run_tar(["-tf", path], 5_000_000)
        # "@file" copies the files of one archive into a new one, here a plain tar on standard output
        stream, good = _run_tar(["-cf", "-", "--format=pax", "@" + path], budget[0])
    except OSError as error:
        yield Entry(name, problem=f"cannot unpack: {error}")
        return
    finally:
        os.unlink(path)
    expected = sum(map(bool, listing.splitlines()))  # folders too, they are not always marked as such
    found = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(stream), mode="r:") as archive:
            for info in archive:
                if info.isdir():
                    found += 1
                    continue
                inner = f"{name} >> {info.name}"
                if not info.isreg():
                    found += 1
                    yield Entry(inner, problem="a link, not a file")
                    continue
                if info.size > MAX_FILE or info.size > budget[0]:
                    found += 1
                    yield Entry(inner, problem="too large, NOT CHECKED")
                    continue
                content = archive.extractfile(info).read()
                if len(content) < info.size:
                    break
                found += 1
                budget[0] -= info.size
                yield from _expand(inner, content, depth + 1, budget)
    except (tarfile.TarError, EOFError, OSError, ValueError):
        good = False
    if found < expected or not good or not expected:
        amount = f"{expected - found} of {expected} files" if found < expected else "some files may be missing:"
        yield Entry(name, problem=f"{amount if expected else 'it'} could not be opened "
                                  "(password, damage or size), NOT CHECKED")


def _expand(name, data, depth, budget):
    yield Entry(name, data)
    sort = kind(data)
    if sort == "zip" or sort in OTHER_ARCHIVES:
        if depth < MAX_DEPTH:
            yield from (_inside_zip if sort == "zip" else _inside_other)(name, data, depth, budget)
        else:
            yield Entry(name, problem="archives nested too deeply, NOT CHECKED")
    elif sort in ("WINDOWS PROGRAM", "LINUX PROGRAM") and depth < MAX_DEPTH:
        yield from _inside_program(name, data, depth, budget)
    elif sort in ("MSI INSTALLER", "OFFICE FILE") and depth < MAX_DEPTH:
        yield from _inside_ole(name, data, depth, budget)
    elif sort == "JAVA CLASS":
        yield from _java(name, [data])


def walk(path):
    """Yield an Entry for every file below ``path``, including files inside archives."""
    read, locked = {}, []
    for entry in _walk(path):
        if entry.mark:
            locked.append(entry)
            continue
        if not entry.problem:
            read.setdefault((len(entry.data), zlib.crc32(entry.data)), entry.name)
        yield entry
    for entry in locked:  # last, because an unpacked copy may come after the archive
        entry.same_as = read.get(entry.mark)
        if entry.same_as:
            entry.problem = f"password protected, but the same size and checksum as {entry.same_as}"
        yield entry


def _walk(path):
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
