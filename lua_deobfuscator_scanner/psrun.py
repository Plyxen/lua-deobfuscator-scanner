"""A small imitation of PowerShell, to see what a script makes of its own texts. See ``little.py`` for what that means.

``undo(code)`` works out loops, functions and packed data, and gives the commands that the script wants to use with the texts
that it put together for them.
"""
import base64
import binascii
import collections
import fnmatch
import hashlib
import re
import zlib

from . import ciphers
from .little import MAX_LOOK, MAX_TEXT, WHOLE_DATA, Enough, Notes, Stop, Unknown, Vague, cost, pattern, quick, shown


class Broken(Exception):
    """The code cannot be read from here on."""


class Thrown(Exception):
    pass


class Char(str):
    """One letter with the type ``[char]``, which counts as a number."""
    __slots__ = ()


class Type(str):
    """``[Convert]``"""
    __slots__ = ()


class Param(str):
    """``-Name`` in a command."""
    __slots__ = ()


class Table(dict):
    __hash__ = object.__hash__


class Tool(Table):
    """An object of .NET that decrypts, makes keys or keeps a password. What the script sets, such as ``Key``, is in the table."""

    def __init__(self, kind, **given):
        super().__init__(given)
        self.kind, self.at = kind, 0


class Block:
    """``{ ... }`` or a function."""

    def __init__(self, params, body, scope=None, name=""):
        self.params, self.body, self.scope, self.name = params, body, scope, name


class Stream:
    """MemoryStream, StreamReader, StringBuilder and the like: data and a place in it."""

    def __init__(self, kind, data=None):
        self.kind, self.data, self.at = kind, data if data is not None else [], 0
        self.to = None  # for a CryptoStream: where the decrypted data goes, and what decrypts it


class Scope:
    __slots__ = ("names", "up")

    def __init__(self, up=None):
        self.names, self.up = {}, up


#: How a script calls the file that it stands in. ``%~f0`` comes from batch files.
_ITSELF = re.compile(r"%~?\w*0(?!\w)|PSCommandPath|MyInvocation", re.I)
_KNOWN = {"shellid": "Microsoft.PowerShell", "pshome": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0", "verbosepreference": "SilentlyContinue",
          "true": True, "false": False, "null": None, "ofs": " ", "maximumdrivecount": 4096, "errorview": "NormalView", "erroractionpreference": "Continue"}
_KNOWN_ENV = {"comspec": "C:\\Windows\\system32\\cmd.exe", "public": "C:\\Users\\Public", "systemroot": "C:\\Windows", "windir": "C:\\Windows",
              "programfiles": "C:\\Program Files", "programdata": "C:\\ProgramData", "systemdrive": "C:", "allusersprofile": "C:\\ProgramData",
              "pathext": ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC"}
_ALIASES = {"%": "foreach-object", "foreach": "foreach-object", "?": "where-object", "where": "where-object", "iex": "invoke-expression", "echo": "write-output",
            "write": "write-output", "gv": "get-variable", "sv": "set-variable", "set": "set-variable", "sal": "set-alias", "new-alias": "set-alias", "nal": "set-alias",
            "gcm": "get-command", "gal": "get-alias", "select": "select-object", "sort": "sort-object", "icm": "invoke-command", "pwsh": "powershell",
            "powershell.exe": "powershell", "pwsh.exe": "powershell", "si": "set-item", "gci": "get-childitem", "gi": "get-item", "item": "get-item",
            "variable": "get-variable", "new-variable": "set-variable", "nv": "set-variable", "childitem": "get-childitem", "dir": "get-childitem", "ls": "get-childitem",
            "gc": "get-content", "cat": "get-content", "type": "get-content"}
#: Commands that scripts look up with a pattern such as ``gcm *ke-e*``, the most likely ones first.
_COMMANDS = ("Invoke-Expression", "New-Object", "Invoke-WebRequest", "Invoke-RestMethod", "Start-Process", "Invoke-Command", "Set-Alias", "Get-Variable", "Set-Variable",
             "Start-Sleep", "ForEach-Object", "Where-Object", "Get-Command", "Get-Content", "Set-Content", "Write-Output", "Write-Host", "Out-String", "Out-Null", "Out-File")
_SPACE = re.compile(r"(?:[ \t\r\f\v\xa0]+|`\r?\n|<\#.*?(?:\#>|\Z)|(?<![\w$`])\#[^\n]*)*", re.S)
_SPACES = re.compile(r"(?:\s+|`\r?\n|<\#.*?(?:\#>|\Z)|(?<![\w$`])\#[^\n]*)*", re.S)
_NUMBER = re.compile(r"(0[xX][0-9a-fA-F]+|(?:\d+\.\d+|\.\d+|\d+)(?:[eE][+-]?\d+)?)(kb|mb|gb|l|d)?(?![\w])", re.I)
_VARIABLE = re.compile(r"\$(?:\{([^}]*)\}|((?:\w+:)?\w+|[$?^]))")
_TYPE = re.compile(r"\[\s*([A-Za-z_][\w.+]*(?:\s*\[[\w.,\s\[\]]*\])*)\s*\]")
_WORD = re.compile(r"[A-Za-z_][\w-]*")
_LEVELS = (("and", "or", "xor"), ("band", "bor", "bxor", "shl", "shr"), tuple(
    prefix + name for prefix in ("", "c", "i") for name in ("eq", "ne", "gt", "ge", "lt", "le", "like", "notlike", "match", "notmatch", "replace", "split", "contains",
                                                           "notcontains", "in", "notin")) + ("join", "is", "isnot", "as"), ("+", "-"), ("*", "/", "%"), ("f",), ("..",))
_LEVEL = {name: level for level, names in enumerate(_LEVELS) for name in names}
_SIGN = re.compile(r"\.\.|[-\u2013\u2014](?:(" + "|".join(sorted((n for n in _LEVEL if n.isalpha()), key=len, reverse=True)) + r")(?![\w-])|(?!-))|[+*/%](?!=)", re.I)
_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "0": "\0", "a": "\a", "b": "\b", "f": "\f", "v": "\v"}
_QUOTES = {"'": "'\u2018\u2019\u201a\u201b", '"': '"\u201c\u201d\u201e'}
_SINGLE, _DOUBLE = _QUOTES["'"], _QUOTES['"']


# --- values ---

def text_of(value, depth=0):
    if isinstance(value, str):
        return str(value)
    if value is None:
        return ""
    if value is True or value is False:
        return str(value)
    if isinstance(value, (int, float)):
        return repr(value) if type(value) is int or not value.is_integer() else str(int(value))
    if isinstance(value, list):
        if depth > 5:
            raise Vague
        return " ".join([text_of(item, depth + 1) for item in value])
    if isinstance(value, Unknown):
        return "{" + value.path + "}"
    if isinstance(value, Stream) and value.kind == "stringbuilder":
        return "".join(value.data)
    if isinstance(value, Block):
        return value.name
    return "System.Collections.Hashtable" if isinstance(value, Table) else "System.Object"


def number_of(value):
    if isinstance(value, Char):
        return ord(value)
    if isinstance(value, (int, float)):
        return int(value) if isinstance(value, bool) else value
    if value is None:
        return 0
    if isinstance(value, str):
        text = value.strip()
        try:
            return int(text, 16) if text[:2].lower() == "0x" else int(text) if len(text) < 400 else 1 / 0
        except ValueError:
            return float(text) if text else 0
    if isinstance(value, list) and len(value) == 1:
        return number_of(value[0])
    raise Vague


def whole(value):
    value = number_of(value)
    return round(value) if isinstance(value, float) else value


def true(value):
    if isinstance(value, Unknown):
        raise Vague
    if isinstance(value, list):
        return len(value) > 1 or bool(value) and true(value[0])
    return bool(value) if not isinstance(value, (Block, Stream, Table)) else True


def items_of(value):
    return value if type(value) is list else [] if value is None else [value]


def result_of(out):
    return out[0] if len(out) == 1 else out if out else None


def data_of(value):
    """Bytes from a list of numbers."""
    if isinstance(value, Stream):
        value = value.data
    if type(value) is list:
        try:
            return bytes(value)
        except (TypeError, ValueError):
            pass
    return bytes([whole(v) & 255 for v in items_of(value)])


def _decode64(text):
    text = re.sub(r"\s", "", text_of(text))
    try:
        return list(base64.b64decode(text, validate=True))
    except (binascii.Error, ValueError):
        raise Vague from None


_CIPHERS = {**dict.fromkeys(("aes", "aesmanaged", "aescryptoserviceprovider", "aescng", "rijndael", "rijndaelmanaged"), "aes"),
            **dict.fromkeys(("des", "descryptoserviceprovider", "tripledes", "tripledescryptoserviceprovider", "tripledescng"), "des")}
_HASH = re.compile(r"(md5|sha1|sha256|sha384|sha512)(?:cng|managed|cryptoserviceprovider)?")
_PADDINGS = {"1": "none", "2": "pkcs7", "3": "zeros", "4": "ansix923", "5": "iso10126"}


def _last_word(value, usual, numbers):
    """``[CipherMode]::CBC``, ``"CBC"`` or 1"""
    found = re.search(r"(\w+)\W*$", text_of(value)) if value is not None else None
    word = found[1].lower() if found else usual
    return numbers.get(word, word)


def _tool(short, name=""):
    """An object for a class of ``System.Security.Cryptography``, or None."""
    short = name.lower().replace("-", "").rpartition(".")[2] if short in ("symmetricalgorithm", "hashalgorithm") else short
    if short in _CIPHERS:
        return Tool("cipher", sort=_CIPHERS[short])
    found = _HASH.fullmatch(short)
    return Tool("hash", sort=found[1]) if found else None


def _known_bytes(value):
    """Bytes of a key, or of a text as UTF-8."""
    return value.encode("utf-8") if isinstance(value, str) else data_of(value)


def _decrypted(tool, data):
    iv = data_of(tool["iv"]) if tool["mode"] != "ecb" else b""
    return ciphers.decrypt(tool["sort"], tool["mode"], data_of(tool["key"]), iv, data, tool["padding"])


def _inflate(data, wrap):
    try:
        return list(zlib.decompressobj(wrap).decompress(data, MAX_TEXT))
    except zlib.error:
        raise Vague from None


def _wild(text):
    return re.compile(fnmatch.translate(text), re.I | re.S)


_CODECS = {"unicode": "utf-16-le", "bigendianunicode": "utf-16-be", "utf8": "utf-8", "ascii": "latin-1", "default": "latin-1", "utf7": "utf-7", "utf32": "utf-32-le", "latin1": "latin-1"}


def cast(sort, value):
    """``[int]"5"``"""
    sort = sort.lower().replace(" ", "")
    sort = sort[7:] if sort.startswith("system.") else sort
    if sort in ("void",):
        return None
    if isinstance(value, Unknown):
        return value
    if sort.endswith("[]"):
        items = list(value) if isinstance(value, str) and sort == "char[]" else data_items(value)
        return [cast(sort[:-2], item) for item in items]
    if sort in ("int", "int32", "int64", "long", "byte", "int16", "uint32", "uint64", "uint16", "short", "sbyte", "bigint", "numerics.biginteger"):
        return whole(value)
    if sort in ("char",):
        return Char(value) if isinstance(value, str) and len(value) == 1 else Char(chr(whole(value) & 0xffff))
    if sort in ("string",):
        return text_of(value)
    if sort in ("bool", "switch"):
        return true(value)
    if sort in ("double", "float", "decimal", "single"):
        return float(number_of(value))
    if sort == "array":
        return items_of(value)
    if sort in ("type",):
        return Type(text_of(value))
    if sort in ("scriptblock", "regex", "xml", "ref", "pscustomobject", "ordered", "psobject", "object", "collections.hashtable", "hashtable"):
        return value
    if sort in ("text.stringbuilder", "io.memorystream", "collections.arraylist"):
        return Stream(sort.rpartition(".")[2], list(items_of(value)))
    raise Vague


def data_items(value):
    return list(value.data) if isinstance(value, Stream) else items_of(value)


def _compare(a, b, exact=False):
    if isinstance(a, str) and len(a) > 100_000:
        raise Vague
    return _order(a, b, exact)


def _order(a, b, exact):
    """-1, 0 or 1"""
    if isinstance(a, Unknown) or isinstance(b, Unknown):
        raise Vague
    if isinstance(a, (int, float)) or isinstance(a, Char) and isinstance(b, (int, float)):
        a, b = number_of(a), number_of(b)
    else:
        a, b = text_of(a), text_of(b)
        if not exact:
            a, b = a.lower(), b.lower()
    return (a > b) - (a < b)


# --- reading and running, which is done by functions that are made while reading ---

_NEXT, _BREAK, _RETURN = "continue", "break", "return"


class _Reader:
    """Makes functions of a script: ``statement(scope, out)`` and ``value(scope)``."""

    def __init__(self, code, run, depth=0):
        self.code, self.run, self.i, self.size, self.loose, self.depth = code, run, 0, len(code), False, depth

    # --- letters ---

    def skip(self, lines=False):
        self.i = (_SPACES if lines or self.loose else _SPACE).match(self.code, self.i).end()

    def at(self, text):
        return self.code.startswith(text, self.i)

    def take(self, text):
        if self.code.startswith(text, self.i):
            self.i += len(text)
            return True
        return False

    def need(self, text):
        self.skip(True)
        if not self.take(text):
            raise Broken

    def word(self):
        match = _WORD.match(self.code, self.i)
        return match[0].lower() if match else ""

    def ends(self):
        """Whether a statement cannot go on here."""
        return self.i >= self.size or self.code[self.i] in "\n;})|"

    # --- statements ---

    def statements(self, end=""):
        loose, depth = self.loose, self.depth
        self.loose, self.depth = False, depth + 1
        if depth > 60:
            raise Broken
        try:
            return self.lines(end)
        finally:
            self.loose, self.depth = loose, depth

    def lines(self, end):
        found = []
        while True:
            self.i = re.compile(r"(?:[\s;]+|`\r?\n|<\#.*?(?:\#>|\Z)|(?<![\w$`])\#[^\n]*)*", re.S).match(self.code, self.i).end()
            if self.i >= self.size:
                if end:
                    raise Broken
                break
            if end and self.take(end):
                break
            start = self.i
            try:
                self.closed = False
                found.append(self.statement())
                closed = self.closed
                self.skip()
                if not (closed or self.i >= self.size or self.code[self.i] in "\n;" or end and self.at(end)):
                    raise Broken
            except Broken:
                if self.depth > 1:
                    raise
                self.run.whole = False
                self.run.broken += 1
                if self.run.broken > 100:  # this is not PowerShell
                    break
                following = re.compile(r"[;\n]").search(self.code, max(self.i, start))
                self.i = following.end() if following else self.size
                self.loose = False
        return self.listed(found, self.depth == 1)

    @staticmethod
    def listed(found, top):
        def go(scope, out):
            for do in found:
                try:
                    end = do(scope, out)
                except (Vague, ArithmeticError, AttributeError, LookupError, RuntimeError, TypeError, ValueError):
                    continue  # PowerShell goes on after a mistake too
                except Thrown:
                    if not top:
                        raise
                    continue
                if end:
                    return end
            return None
        return go

    def block(self):
        self.need("{")
        return self.statements("}")

    def attributes(self):
        """Go past ``[CmdletBinding()]`` and the types in front of a name."""
        while self.at("["):
            depth = 0
            while self.i < self.size:
                sign = self.code[self.i]
                if sign in _SINGLE or sign in _DOUBLE:
                    self.quoted()
                    continue
                depth += (sign in "[(") - (sign in "])")
                self.i += 1
                if not depth:
                    break
            self.skip(True)

    def do_class(self):
        """Classes are not looked into."""
        start = re.compile(r"\s+[\w-]+[^{}\n;]*\{").match(self.code, self.i)
        if not start:
            return None
        self.i, depth = start.end(), 1
        for sign in re.compile(r"[{}]").finditer(self.code, self.i):
            depth += 1 if sign[0] == "{" else -1
            self.i = sign.end()
            if not depth:
                return lambda scope, out: None
        raise Broken

    do_enum = do_class

    def statement(self):
        if re.compile(r"\[\s*[\w.]+\s*\(").match(self.code, self.i):
            self.attributes()
        word = self.word()
        do = getattr(self, "do_" + word, None) if word else None
        if do and not (word in ("process", "begin", "end", "param", "filter", "trap") and not re.match(r"\s*[{(\w\[]", self.code[self.i + len(word):self.i + len(word) + 20])):
            start = self.i
            self.i += len(word)
            made = do()
            if made:
                # after "}" of a function or loop the next statement can follow at once
                self.closed = word not in ("return", "throw", "break", "continue", "do") and self.code[max(start, self.i - 200):self.i].rstrip()[-1:] == "}"
                return made
            self.i = start
        return self.pipeline_statement()

    def test(self):
        """``( ... )``: true, false or None when that is not known."""
        self.need("(")
        value = self.inner()

        def test(scope):
            try:
                return true(value(scope))
            except Vague:
                return None
        return test

    def inner(self):
        """What stands in round brackets, up to the closing one."""
        loose, self.loose = self.loose, True
        self.skip()
        value = self.assignment()
        self.need(")")
        self.loose = loose
        return value

    def do_if(self):
        parts, other = [(self.test(), self.block())], None
        while True:
            place = self.i
            self.skip(True)
            word = self.word()
            if word == "elseif":
                self.i += 6
                parts.append((self.test(), self.block()))
            elif word == "else":
                self.i += 4
                other = self.block()
                break
            else:
                self.i = place
                break

        def go(scope, out):
            unsure = False
            for test, body in parts:
                found = test(scope)
                if found is False:
                    continue
                end = body(scope, out)
                if found:
                    return None if unsure else end
                unsure = True  # look into all ways that are possible
            end = other(scope, out) if other else None
            return None if unsure else end
        return go

    def loop(self, test, body, after=None, body_first=False, until=False):
        run = self.run

        def go(scope, out):
            used, skip = 0, body_first
            while True:
                found = True if skip or not test else test(scope)
                if found is not None and until and not skip:
                    found = not found
                skip = False
                if found is False:
                    return None
                run.notes.step()
                before = run.outside
                end = body(scope, out)
                if end == _RETURN:
                    return end
                if end == _BREAK:
                    return None
                used += run.outside != before
                if found is None or used > 300:
                    return None
                if after:
                    after(scope)
        return go

    def do_while(self):
        return self.loop(self.test(), self.block())

    def do_do(self):
        body = self.block()
        self.skip(True)
        word = self.word()
        if word not in ("while", "until"):
            raise Broken
        self.i += 5
        return self.loop(self.test(), body, None, True, word == "until")

    def do_for(self):
        self.need("(")
        parts, loose, self.loose = [], self.loose, True
        for end in ";;)":
            self.skip()
            if self.at(end):
                parts.append(None)
            else:
                parts.append(self.assignment())
            self.need(end)
        self.loose = loose
        first, test, after = parts
        test = (lambda value: lambda scope: self.known(value, scope))(test) if test else None
        go = self.loop(test, self.block(), after)

        def start(scope, out):
            if first:
                first(scope)
            return go(scope, out)
        return start

    @staticmethod
    def known(value, scope):
        try:
            return true(value(scope))
        except Vague:
            return None

    def do_foreach(self):
        self.skip(True)
        if not self.take("("):
            return None
        self.skip(True)
        match = _VARIABLE.match(self.code, self.i)
        if not match:
            raise Broken
        self.i = match.end()
        name = (match[1] or match[2]).lower()
        self.skip(True)
        if self.word() != "in":
            raise Broken
        self.i += 2
        items, body, run = self.inner(), self.block(), self.run

        def go(scope, out):
            value = items(scope)
            for item in [Unknown(value.path + "[?]")] if isinstance(value, Unknown) else list(data_items(value)):
                run.notes.step()
                scope.names[name] = item
                end = body(scope, out)
                if end == _RETURN:
                    return end
                if end == _BREAK:
                    break
            return None
        return go

    def params(self):
        """``([string]$a, $b = 5)`` as [(name, value when nothing is given)]"""
        self.need("(")
        found, loose, self.loose = [], self.loose, True
        while True:
            self.skip()
            if self.take(")"):
                break
            self.attributes()
            match = _VARIABLE.match(self.code, self.i)
            if not match:
                raise Broken
            self.i = match.end()
            self.skip()
            value = None
            if self.take("="):
                self.skip()
                value = self.value_in_call()
                self.skip()
            found.append(((match[1] or match[2]).lower(), value))
            self.take(",")
        self.loose = loose
        return found

    def do_function(self):
        self.skip()
        match = re.compile(r"[^\s({]+").match(self.code, self.i)
        if not match:
            raise Broken
        self.i = match.end()
        name = match[0].replace("`", "")
        name = name.partition(":")[2] or name
        self.skip(True)
        params = self.params() if self.at("(") else []
        block, run = self.script_block(params, name), self.run

        def go(scope, out):
            run.functions[name.lower()] = found = block(scope)
            run.made.append(found)
        return go

    do_filter = do_function

    def script_block(self, params=(), name=""):
        """What ``{ ... }`` gives."""
        self.need("{")
        start = self.i
        self.skip(True)
        found = list(params)
        if self.at("["):
            place = self.i
            self.attributes()
            if self.word() != "param":
                self.i = place
        if self.word() == "param":
            self.i += 5
            found = self.params()
        body = self.statements("}")
        text = self.code[start:self.i - 1]
        return lambda scope: Block(found, body, scope, name or text)

    def do_process(self):
        return self.block()

    do_begin = do_end = do_process

    def do_param(self):
        params = self.params()

        def go(scope, out):
            for name, value in params:
                if name not in scope.names:
                    scope.names[name] = value(scope) if value else Unknown("$" + name)
        return go

    def do_trap(self):
        self.skip()
        match = _TYPE.match(self.code, self.i)
        self.i = match.end() if match else self.i
        self.block()
        return lambda scope, out: None

    def do_try(self):
        body, caught, last = self.block(), None, None
        while True:
            place = self.i
            self.skip(True)
            word = self.word()
            if word == "catch":
                self.i += 5
                self.skip(True)
                while self.at("["):
                    match = _TYPE.match(self.code, self.i)
                    if not match:
                        raise Broken
                    self.i = match.end()
                    self.skip(True)
                    self.take(",")
                    self.skip(True)
                caught = self.block()
            elif word == "finally":
                self.i += 7
                last = self.block()
            else:
                self.i = place
                break

        def go(scope, out):
            try:
                end = body(scope, out)
            except Thrown:
                end = caught(scope, out) if caught else None
            return (last(scope, out) if last else None) or end
        return go

    def do_switch(self):
        self.skip()
        while self.at("-"):
            self.i += 1 + len(re.match(r"\w*", self.code[self.i + 1:self.i + 20])[0])
            self.skip()
        self.need("(")
        value, cases = self.inner(), []
        self.need("{")
        loose, self.loose = self.loose, True
        while True:
            self.skip()
            self.take(";")
            self.skip()
            if self.take("}"):
                break
            if self.word() == "default":
                self.i += 7
                test = None
            else:
                test = self.script_block() if self.at("{") else self.primary() if self.code[self.i] in "$('\"" else self.bare()
            cases.append((test, self.block()))
        self.loose = loose

        def go(scope, out):
            for given in items_of(value(scope)):
                hit = False
                for test, body in cases:
                    if test:
                        wanted = test(scope)
                        if isinstance(wanted, Block) or isinstance(given, Unknown):
                            body(scope, out)  # not known, so look into it
                            continue
                        if _compare(given, wanted):
                            continue
                    elif hit:
                        continue
                    hit = True
                    end = body(scope, out)
                    if end == _BREAK:
                        break
                    if end:
                        return end
            return None
        return go

    def do_return(self):
        self.skip()
        if self.ends():
            return lambda scope, out: _RETURN
        inner = self.pipeline_statement()

        def go(scope, out):
            inner(scope, out)
            return _RETURN
        return go

    do_exit = do_return

    def do_throw(self):
        self.skip()
        inner = None if self.ends() else self.pipeline_statement()

        def go(scope, out):
            if inner:
                inner(scope, [])
            raise Thrown
        return go

    def do_break(self):
        self.i += len(re.match(r"[ \t]*\w*", self.code[self.i:self.i + 40])[0])
        return lambda scope, out: _BREAK

    def do_continue(self):
        self.i += len(re.match(r"[ \t]*\w*", self.code[self.i:self.i + 40])[0])
        return lambda scope, out: _NEXT

    def pipeline_statement(self):
        value = self.assignment(True)

        def go(scope, out):
            found = value(scope)
            if found is not None:
                out.extend(found if type(found) is list else [found])
        return go

    # --- commands ---

    def assignment(self, statement=False):
        """``$x = ...`` or a line of commands. Gives its value."""
        self.skip()
        start = self.i
        if self.word() in ("if", "foreach", "for", "while", "switch", "try", "do") and re.match(r"\w+\s*[({-]", self.code[self.i:self.i + 40]):
            body = self.statement()

            def outcome(scope):
                out = []
                body(scope, out)
                return result_of(out)
            return outcome
        if self.at("$") or self.at("["):
            targets = [self.target()]
            self.skip()
            while targets[-1] and self.take(","):
                self.skip()
                targets.append(self.target())
                self.skip()
            target = targets[0] if all(targets) else None
            match = re.compile(r"\?\?=|[-+*/%]?=(?!=)").match(self.code, self.i)
            if target and match:
                self.i = match.end()
                self.skip(True)
                value = self.assignment()
                if len(targets) > 1:
                    return self.put_all(targets, value, statement)
                return self.put(target, match[0][:-1], value, statement)
            self.i = start
        found = self.pipeline()
        self.skip()
        if re.compile(r"[-+*/%]?=(?!=)").match(self.code, self.i):  # what is in front of it is not a simple name
            self.i = self.code.index("=", self.i) + 1
            self.skip(True)
            value = self.assignment()
            return lambda scope: (found(scope), value(scope)) and None
        return found

    def put_all(self, targets, value, statement):
        """``$a, $b = 1, 2``"""
        given = [None]
        puts = [self.put(target, "", lambda scope, i=i: self.nth(given[0], i, len(targets)), True) for i, target in enumerate(targets)]

        def go(scope):
            given[0] = value(scope)
            for put in puts:
                put(scope)
            return None if statement else given[0]
        return go

    @staticmethod
    def nth(value, i, size):
        if isinstance(value, Unknown):
            return Unknown(f"{value.path}[{i}]")
        items = items_of(value)
        return result_of(items[i:]) if i == size - 1 else items[i] if i < len(items) else None

    def target(self):
        """(kind, parts) of what can stand in front of ``=``, or None."""
        sort = None
        while True:
            match = _TYPE.match(self.code, self.i)
            if not match:
                break
            sort = match[1]
            self.i = match.end()
            if self.take("::"):  # a setting such as [Net.ServicePointManager]::SecurityProtocol
                owner, key = Type(sort), self.member()
                return ("", None, (lambda scope: owner, key, True))
            self.skip()
        match = _VARIABLE.match(self.code, self.i)
        if not match:
            return None
        self.i = match.end()
        name = (match[1] or match[2]).lower()
        owner, last = self.variable(name), None
        while self.i < self.size and self.code[self.i] in ".[":
            place = self.i
            if self.take("["):
                loose, self.loose = self.loose, True
                key = self.value()
                self.need("]")
                self.loose = loose
            else:
                self.i += 1
                if self.i >= self.size or not re.match(r"[\w`$'\"]", self.code[self.i]):
                    self.i = place
                    break
                key = self.member()
            if last:
                owner = self.getter(*last)
            last = (owner, key, self.code[place] == ".")
        return (name, sort, last)

    def put(self, target, how, value, statement):
        name, sort, last = target
        run, plus = self.run, _BINARY.get(how)
        old = self.getter(*last) if last else self.variable(name)

        def go(scope):
            new = value(scope)
            if how == "??":
                before = old(scope)
                new = new if before is None else before
            elif plus:
                try:
                    new = plus(run, None if name not in run.local(scope, name) and not last else old(scope), new)
                except (Vague, TypeError, ValueError):
                    new = Unknown("$" + name)
            if sort:
                run.heavy(new)
                try:
                    new = cast(sort, new)
                except (Vague, TypeError, ValueError):
                    pass
            if type(new) is list and not how:
                new = list(new)
            if last:
                run.put(last[0](scope), last[1](scope), new)
            else:
                run.assign(scope, name, new)
            return None if statement else new
        return go

    def pipeline(self):
        parts = [self.element(True)]
        while True:
            self.skip()
            if not self.at("|") or self.at("||"):
                break
            self.i += 1
            self.skip(True)
            parts.append(self.element(False))
        if len(parts) == 1:
            return parts[0]

        def go(scope):
            value = parts[0](scope)
            for part in parts[1:]:
                value = part(scope, value)
            return value
        return go

    def element(self, first):
        """An expression or a command. After ``|`` it also takes what comes in."""
        self.skip()
        if self.i >= self.size:
            raise Broken
        sign = self.code[self.i]
        if sign in "&." and not re.match(r"\.\d", self.code[self.i:self.i + 2]):
            self.i += 1
            self.skip()
            return self.command(True, first)
        if sign in "$('\"[{@+-!,0123456789" + _SINGLE + _DOUBLE or sign == "<":
            value = self.value()
            self.redirect()
            return value if first else lambda scope, given: value(scope)
        return self.command(False, first)

    def redirect(self):
        """``> file`` after a command"""
        self.skip()
        match = re.compile(r"[1-6*]?>{1,2}(?:&[12])?").match(self.code, self.i)
        if match:
            self.i = match.end()
            self.skip()
            if "&" not in match[0] and not self.ends():
                self.argument()
        return match

    def command(self, called, first):
        name = self.argument() if called else self.bare(True)
        args = []
        while True:
            self.skip()
            if self.ends() or self.at("&"):
                self.take("&") if self.at("&") and not self.at("&&") else None
                break
            if self.redirect():
                continue
            args.append(self.argument())
        run = self.run

        def go(scope, given=None):
            return run.command(name(scope), [arg(scope) for arg in args], given, not first, scope)
        return go

    def argument(self):
        """One thing that a command is given."""
        sign = self.code[self.i]
        match = re.compile(r"[-\u2013\u2014]([A-Za-z_?][\w-]*):?").match(self.code, self.i)
        if match:
            self.i = match.end()
            name = Param(match[1])
            return lambda scope: name
        if sign in "$({@['\",0123456789" + _SINGLE + _DOUBLE:
            place = self.i
            if sign in "0123456789" and not re.compile(r"[\s,;|)}]|\Z").match(self.code, (_NUMBER.match(self.code, self.i) or re.match("", "")).end()):
                pass
            elif sign == "[" and not _TYPE.match(self.code, self.i):
                pass
            else:
                loose, self.loose = self.loose, False
                found = [self.postfix()]
                after = self.code[self.i:self.i + 1]
                if after and after not in " \t\r\n;,|)}`&>" and sign not in "({@[":  # "a"b is one word
                    self.i = place
                    self.loose = loose
                    return self.bare()
                found = self.more(found)
                self.loose = loose
                return found
        return self.more([self.bare()])

    def more(self, found):
        """``a, b, c`` as one list."""
        while True:
            place = self.i
            self.skip()
            if not self.take(","):
                self.i = place
                break
            self.skip(True)
            if self.i >= self.size:
                raise Broken
            found.append(self.postfix() if self.code[self.i] in "$({@'\"0123456789" + _SINGLE + _DOUBLE else self.bare())
        return found[0] if len(found) == 1 else lambda scope: [part(scope) for part in found]

    def bare(self, name=False):
        """A word without quotes, which can still have quotes and variables inside."""
        parts, plain, start = [], "", self.i
        while self.i < self.size:
            sign = self.code[self.i]
            if sign in " \t\r\n;|(){}\xa0" or sign in ",&" and not (name and sign == ","):
                break
            if sign == "`":
                plain += self.code[self.i + 1:self.i + 2].strip("\r\n")
                self.i += 2
            elif sign in _SINGLE or sign in _DOUBLE:
                parts += [plain, self.quoted()]
                plain = ""
            elif sign == "$" and _VARIABLE.match(self.code, self.i):
                parts += [plain, self.postfix()]
                plain = ""
            else:
                plain += sign
                self.i += 1
        if self.i == start:
            raise Broken
        if not parts:
            return lambda scope: plain
        parts.append(plain)
        return self.joined(parts)

    def joined(self, parts):
        parts = [part for part in parts if part != ""]
        notes = self.run.notes

        def go(scope):
            found, unknown = [], False
            for part in parts:
                value = part if isinstance(part, str) else part(scope)
                if isinstance(value, Unknown):
                    unknown = True
                    value = value.path if value.text else "{" + value.path + "}"
                found.append(value if isinstance(value, str) else text_of(value))
            found = "".join(found)
            notes.pay(len(found))
            return Unknown(found, True) if unknown else found
        return go

    # --- expressions ---

    def value(self, least=0):
        left = self.listing()
        run = self.run
        while True:
            self.skip()
            match = _SIGN.match(self.code, self.i)
            if not match:
                return left
            sign = (match[1] or match[0]).lower().replace("\u2013", "-").replace("\u2014", "-")
            level = _LEVEL.get(sign)
            if level is None or level < least or sign == "-" and self.at("--") or sign == "+" and self.at("++"):
                return left
            self.i = match.end()
            self.skip(True)
            right = self.value(level + 1)
            left = self.pair(left, _BINARY[sign], right, sign, run)

    @staticmethod
    def pair(left, do, right, sign, run):
        def go(scope):
            a = left(scope)
            if sign in ("and", "or"):
                known = _Reader.known(lambda scope: a, scope)
                if known is not None and known == (sign == "or"):
                    return known
            b = right(scope)
            run.heavy(a)
            run.heavy(b)
            try:
                return do(run, a, b)
            except (Vague, TypeError, ValueError, ArithmeticError, LookupError):
                texts = isinstance(a, Unknown) and a.text or isinstance(b, Unknown) and b.text or isinstance(a, str) or isinstance(b, str)
                if sign == "+" and texts:
                    return Unknown("".join([v.path if isinstance(v, Unknown) and v.text else text_of(v) for v in (a, b)]), True)
                return Unknown("?")
        return go

    def listing(self):
        found = [self.unary()]
        while True:
            place = self.i
            self.skip()
            if not self.take(","):
                self.i = place
                break
            self.skip(True)
            found.append(self.unary())
        return found[0] if len(found) == 1 else lambda scope: [part(scope) for part in found]

    def unary(self):
        signs = []
        while True:  # one after the other, so that a long row of them is not a deep tree
            self.skip()
            match = re.compile(r"!|[-\u2013](?:not|bnot|join|split|isplit|csplit)(?![\w-])|\+\+|--|,|[-+](?=\s*[\w$(.\[])", re.I).match(self.code, self.i)
            if match:
                signs.append(match[0].lower().replace("\u2013", "-"))
                self.i = match.end()
                continue
            match = _TYPE.match(self.code, self.i)
            if match and not self.code.startswith("::", match.end()):
                place = self.i
                self.i = match.end()
                self.skip()
                if self.i < self.size and self.code[self.i] in "$('\"[{@0123456789+-." + _SINGLE + _DOUBLE and not _SIGN.match(
                        self.code, self.i) and not re.match(r"\.\D", self.code[self.i:self.i + 2]):
                    signs.append(Type(match[1]))
                    continue
                self.i = place
            break
        value = self.postfix()
        for sign in reversed(signs):
            value = self.changed(sign, value)
        return value

    def changed(self, sign, value):
        run = self.run

        def go(scope):
            given = value(scope)
            run.heavy(given)
            try:
                if isinstance(sign, Type):
                    return Block([], run.read(given), scope, given) if sign.lower() == "scriptblock" and isinstance(given, str) else cast(sign, given)
                if sign == ",":
                    return [given]
                if sign in ("!", "-not"):
                    return not true(given)
                if sign == "-join":
                    return _join(run, given, "")
                if "split" in sign:
                    return [part for text in items_of(given) for part in text_of(text).split()]
                if sign == "-bnot":
                    return ~whole(given)
                return -number_of(given) if sign == "-" else number_of(given)
            except (Vague, TypeError, ValueError, ArithmeticError):
                return given if isinstance(given, Unknown) and given.text else Unknown(f"{sign}{shown(given, text_of)}"[:300])
        return go

    def postfix(self):
        value, run = self.primary(), self.run
        while self.i < self.size:
            sign = self.code[self.i]
            if sign == " ":
                counts = re.compile(r" +(?=(?:\+\+|--)[ \t]*[\r\n;})])").match(self.code, self.i)
                if not counts:
                    break
                self.i = counts.end()
                continue
            if sign == "[":
                self.i += 1
                loose, self.loose = self.loose, True
                self.skip()
                key = self.value()
                self.need("]")
                self.loose = loose
                value = self.getter(value, key, False)
            elif sign == "." and not self.at("..") or self.at("::"):
                static = sign == ":"
                self.i += 2 if static else 1
                self.skip(True) if self.code[self.i:self.i + 1] in "\r\n" else None
                key = self.member()
                if self.at("("):
                    self.i += 1
                    value = self.method(value, key, self.arguments(), static)
                else:
                    value = self.getter(value, key, True)
            elif self.at("++") or self.at("--"):
                by = 1 if sign == "+" else -1
                self.i += 2
                name = getattr(value, "name", None)
                old = value

                def value(scope, old=old, name=name, by=by):
                    before = old(scope)
                    if name:
                        run.assign(scope, name, number_of(before) + by if not isinstance(before, Unknown) else before)
                    return None
            else:
                break
        return value

    def member(self):
        if self.i >= self.size:
            raise Broken
        sign = self.code[self.i]
        if sign in "$('\"" or sign in _SINGLE or sign in _DOUBLE:
            return self.primary()
        match = re.compile(r"[\w`]+").match(self.code, self.i)
        if not match:
            raise Broken
        self.i = match.end()
        name = match[0].replace("`", "")
        return lambda scope: name

    def arguments(self):
        found, loose, self.loose = [], self.loose, True
        while True:
            self.skip()
            if self.take(")"):
                break
            found.append(self.value_in_call())
            self.skip()
            if not self.at(")") and not self.take(","):
                raise Broken
        self.loose = loose
        return found

    def value_in_call(self):
        """In ``f(a, b)`` the sign ``,`` stands between two values, and does not make a list."""
        run, left = self.run, self.unary()
        while True:
            self.skip()
            match = _SIGN.match(self.code, self.i)
            if not match:
                return left
            sign = (match[1] or match[0]).lower()
            self.i = match.end()
            self.skip()
            level = _LEVEL.get(sign, 0)
            if level < 3 or sign == "f":
                right = self.value(level + 1) if sign != "f" else self.unary()
            else:
                right = self.unary()
                self.skip()
                following = _SIGN.match(self.code, self.i)
                while following and _LEVEL.get((following[1] or following[0]).lower(), 0) > level:
                    self.i = following.end()
                    self.skip()
                    right = self.pair(right, _BINARY[(following[1] or following[0]).lower()], self.unary(), (following[1] or following[0]).lower(), run)
                    self.skip()
                    following = _SIGN.match(self.code, self.i)
            left = self.pair(left, _BINARY[sign], right, sign, run)

    def getter(self, owner, key, dot):
        run = self.run

        def get(scope):
            value, name = owner(scope), key(scope)
            try:
                return run.member(value, name) if dot else run.item(value, name)
            except (Vague, TypeError, ValueError, LookupError):
                return Unknown(f"{shown(value, text_of)[:300]}[?]")
        return get

    def method(self, owner, key, args, static):
        run = self.run

        def call(scope):
            return run.method(owner(scope), text_of(key(scope)), [arg(scope) for arg in args], static, scope)
        return call

    def variable(self, name):
        run = self.run

        def look(scope):
            return run.look(scope, name)
        look.name = name
        return look

    def primary(self):
        self.skip()
        if self.i >= self.size:
            raise Broken
        code, sign = self.code, self.code[self.i]
        if sign == "$":
            if self.at("$("):
                self.i += 2
                return self.outputs(False)
            match = _VARIABLE.match(code, self.i)
            if not match:
                raise Broken
            self.i = match.end()
            return self.variable((match[1] if match[1] is not None else match[2]).replace("`", "").lower())
        if sign in _SINGLE or sign in _DOUBLE:
            return self.quoted()
        if sign == "(":
            self.i += 1
            return self.inner()
        if sign == "@":
            if self.at("@("):
                self.i += 2
                return self.outputs(True)
            if self.at("@{"):
                self.i += 2
                return self.table()
            if code[self.i + 1:self.i + 2] in _SINGLE + _DOUBLE and code[self.i + 1:self.i + 2]:
                return self.long_text()
            match = _WORD.match(code, self.i + 1)
            if match:
                self.i = match.end()
                return self.variable(match[0].lower())
            raise Broken
        if sign == "{":
            return self.script_block()
        if sign == "[":
            match = _TYPE.match(code, self.i)
            if not match:
                raise Broken
            self.i = match.end()
            sort = Type(re.sub(r"\s", "", match[1]))
            return lambda scope: sort
        match = _NUMBER.match(code, self.i)
        if match:
            self.i = match.end()
            raw = match[1].lower()
            value = int(raw, 16) if raw[:2] == "0x" else int(raw) if raw.isdigit() and len(raw) < 100 else float(raw)
            value = value - (1 << 32) if raw[:2] == "0x" and len(raw) == 10 and value >> 31 == 1 else value
            value *= {"kb": 1 << 10, "mb": 1 << 20, "gb": 1 << 30}.get((match[2] or "").lower(), 1)
            return lambda scope: value
        raise Broken

    def outputs(self, listed):
        """``$( ... )`` and ``@( ... )``"""
        body = self.statements(")")

        def go(scope):
            out = []
            body(scope, out)
            return out if listed else result_of(out)
        return go

    def table(self):
        parts, loose, self.loose = [], self.loose, True
        while True:
            self.skip()
            if self.take("}"):
                break
            if self.take(";"):
                continue
            key = self.primary() if self.code[self.i] in "$('\"0123456789" + _SINGLE + _DOUBLE else self.member()
            self.need("=")
            self.loose = False
            self.skip(True)
            parts.append((key, self.assignment()))
            self.loose = True
        self.loose = loose

        def go(scope):
            return Table((text_of(key(scope)).lower(), value(scope)) for key, value in parts)
        return go

    def quoted(self):
        code, sign = self.code, self.code[self.i]
        if sign in _SINGLE:
            match = re.compile(f"[{_SINGLE}]((?:[^{_SINGLE}]|[{_SINGLE}]{{2}})*)[{_SINGLE}]").match(code, self.i)
            if not match:
                raise Broken
            self.i = match.end()
            text = re.sub(f"([{_SINGLE}])[{_SINGLE}]", r"\1", match[1])
            return lambda scope: text
        self.i += 1
        return self.filled(lambda i: (i + 2, code[i]) if code[i] in _DOUBLE and code[i + 1:i + 2] in _DOUBLE and code[i + 1:i + 2] else
                           (i + 1, None) if code[i] in _DOUBLE else None)

    def long_text(self):
        code, sign = self.code, self.code[self.i + 1]
        start = re.compile(r"[ \t]*\r?\n").match(code, self.i + 2)
        if not start:
            raise Broken
        end = re.compile(rf"\r?\n[{_SINGLE if sign in _SINGLE else _DOUBLE}]@").search(code, start.end() - 1)
        if not end:
            raise Broken
        if sign in _SINGLE:
            self.i = end.end()
            text = code[start.end():max(start.end(), end.start())]
            return lambda scope: text
        self.i = start.end()
        return self.filled(lambda i: (end.end(), None) if i >= end.start() else None)

    def filled(self, ends):
        """A text with variables in it. ``ends(place)`` gives (following place, letter or None at the end)."""
        code, parts, plain = self.code, [], []
        while True:
            if self.i >= self.size:
                raise Broken
            end = ends(self.i)
            if end:
                self.i = end[0]
                if end[1] is None:
                    break
                plain.append(end[1])
                continue
            sign = code[self.i]
            if sign == "`":
                following = code[self.i + 1:self.i + 2]
                plain.append(_ESCAPES.get(following, following))
                self.i += 2
                continue
            if sign == "$":
                if self.at("$("):
                    self.i += 2
                    parts += ["".join(plain), self.outputs(False)]
                    plain = []
                    continue
                match = _VARIABLE.match(code, self.i)
                if match and match[0] != "$?":
                    self.i = match.end()
                    parts += ["".join(plain), self.variable((match[1] if match[1] is not None else match[2]).lower())]
                    plain = []
                    continue
            plain.append(sign)
            self.i += 1
        text = "".join(plain)
        return self.joined([*parts, text]) if parts else lambda scope: text


# --- signs ---

def _join(run, value, by):
    if isinstance(value, Unknown):
        raise Vague
    items = items_of(value)
    if any([isinstance(item, Unknown) for item in items]):
        return Unknown(by.join([item.path if isinstance(item, Unknown) else text_of(item) for item in items]), True)
    found = by.join([item if isinstance(item, str) else text_of(item) for item in items])
    run.notes.pay(len(found))
    return found


def _plus(run, a, b):
    if isinstance(a, Unknown) or isinstance(b, Unknown) and type(a) is not list:
        raise Vague
    if type(a) is list:
        run.notes.pay(len(a) + 1)
        return a + items_of(b)
    if isinstance(a, str):
        b = b if isinstance(b, str) else text_of(b)
        run.notes.pay(len(a) + len(b))
        return str(a) + b
    if a is None:
        return b
    if isinstance(a, Table):
        return Table({**a, **b})
    if isinstance(a, Stream) and a.kind == "arraylist":
        return a.data + items_of(b)
    return number_of(a) + number_of(b)


def _times(run, a, b):
    if isinstance(a, (str, list)) and not isinstance(a, Char):
        b = max(0, whole(b))
        run.notes.pay(len(a) * b)
        return a * b
    return _not_huge(number_of(a) * number_of(b))


def _not_huge(value):
    if type(value) is int and value.bit_length() > 1000:
        raise Vague
    return value


def _divided(run, a, b):
    found = number_of(a) / number_of(b)
    return int(found) if found.is_integer() else found


def _format(run, a, b):
    values = b if type(b) is list else [b]

    def change(match):
        if not match[1]:
            return match[0][0]
        value = values[int(match[1])]
        how = (match[3] or "").lower()
        if re.fullmatch(r"[xd]\d{0,2}", how):
            text = format(whole(value), how[0]).zfill(int(how[1:] or 0))
            text = text.upper() if match[3][0] == "X" else text
        else:
            text = value.path if isinstance(value, Unknown) else text_of(value)
        width = int(match[2] or 0)
        return text.ljust(-width) if width < 0 else text.rjust(min(width, 1000))
    found = re.sub(r"\{(\d{1,4})(?:,(-?\d{1,4}))?(?::([^{}]*))?\}|\{\{|\}\}", change, text_of(a))
    run.notes.pay(len(found))
    return Unknown(found, True) if any(isinstance(value, Unknown) for value in values) else found


def _numbered(run, a, b):
    a, b = whole(a), whole(b)
    run.notes.pay(8 * abs(a - b) + 1)
    if abs(a - b) > 2_000_000:
        raise Vague
    return list(range(a, b + 1) if a <= b else range(a, b - 1, -1))


def _each(function):
    """These signs work on every item when the left side is a list."""
    def go(run, a, b):
        if isinstance(a, Unknown) or isinstance(b, Unknown):
            raise Vague
        if type(a) is list:
            return [item for value in a for item in items_of(function(run, value, b))]
        return function(run, a, b)
    return go


def _filter(function):
    """These give the items that fit when the left side is a list."""
    def go(run, a, b):
        if isinstance(a, Unknown) or isinstance(b, Unknown):
            raise Vague
        if type(a) is list:
            return [item for item in a if function(run, item, b)]
        return function(run, a, b)
    return go


def _new_text(new):
    """``$1`` in a new text as Python writes it."""
    return re.sub(r"\\", r"\\\\", text_of(new)) if "$" not in text_of(new) else re.sub(r"\$(?:(\d)|\{(\d)\})", r"\\g<\1\2>", text_of(new).replace("\\", "\\\\"))


def _replace(flags):
    def go(run, a, b):
        old, new = (b if type(b) is list else [b])[0], b[1] if type(b) is list and len(b) > 1 else ""
        a = text_of(a)
        if isinstance(new, Block):
            raise Vague
        found = quick(pattern(text_of(old), flags), a).sub(_new_text(new), a)
        run.notes.pay(len(found))
        return found
    return go


def _split(flags):
    def go(run, a, b):
        by, most = (b if type(b) is list else [b])[0], whole(b[1]) if type(b) is list and len(b) > 1 else 0
        if isinstance(by, Block):
            raise Vague
        a = text_of(a)
        found = [part for part in quick(pattern(text_of(by), flags), a).split(a, max(0, most - 1)) if part is not None]
        run.notes.pay(len(found))
        return found
    return go


def _match(flags):
    def go(run, a, b):
        a = text_of(a)
        found = quick(pattern(text_of(b), flags), a).search(a)
        if found:
            run.top.names["matches"] = Table({str(i): text for i, text in enumerate([found[0], *found.groups()])})
        return bool(found)
    return go


def _bits(function):
    return lambda run, a, b: function(whole(a), whole(b))


def _is_type(run, a, b):
    raise Vague


_BINARY = {
    "+": _plus, "-": lambda run, a, b: number_of(a) - number_of(b), "*": _times, "/": _divided, "%": lambda run, a, b: number_of(a) % number_of(b), "..": _numbered, "f": _format,
    "and": lambda run, a, b: true(a) and true(b), "or": lambda run, a, b: true(a) or true(b), "xor": lambda run, a, b: true(a) != true(b),
    "band": _bits(lambda a, b: a & b), "bor": _bits(lambda a, b: a | b), "bxor": _bits(lambda a, b: a ^ b), "shl": _bits(lambda a, b: _not_huge(a << min(max(b, 0), 64))), "shr": _bits(lambda a, b: a >> b),
    "join": lambda run, a, b: _join(run, a, text_of(b)), "is": _is_type, "isnot": _is_type, "as": lambda run, a, b: cast(text_of(b), a),
}
for _prefix, _flags in (("", re.I), ("i", re.I), ("c", 0)):
    _exact = _prefix == "c"
    _BINARY.update({
        _prefix + "eq": _filter(lambda run, a, b, e=_exact: _compare(a, b, e) == 0), _prefix + "ne": _filter(lambda run, a, b, e=_exact: _compare(a, b, e) != 0),
        _prefix + "gt": _filter(lambda run, a, b, e=_exact: _compare(a, b, e) > 0), _prefix + "ge": _filter(lambda run, a, b, e=_exact: _compare(a, b, e) >= 0),
        _prefix + "lt": _filter(lambda run, a, b, e=_exact: _compare(a, b, e) < 0), _prefix + "le": _filter(lambda run, a, b, e=_exact: _compare(a, b, e) <= 0),
        _prefix + "like": _filter(lambda run, a, b: bool(quick(_wild(text_of(b)), text_of(a)[:200]).match(text_of(a)))),
        _prefix + "notlike": _filter(lambda run, a, b: not quick(_wild(text_of(b)), text_of(a)[:200]).match(text_of(a))),
        _prefix + "match": _filter(_match(_flags)), _prefix + "notmatch": _filter(lambda run, a, b, f=_flags: not _match(f)(run, a, b)),
        _prefix + "replace": _each(_replace(_flags)), _prefix + "split": _each(_split(_flags)),
        _prefix + "contains": lambda run, a, b, e=_exact: any(_compare(v, b, e) == 0 for v in items_of(a)), _prefix + "notcontains": lambda run, a, b, e=_exact: all(_compare(v, b, e) for v in items_of(a)),
        _prefix + "in": lambda run, a, b, e=_exact: any(_compare(v, a, e) == 0 for v in items_of(b)), _prefix + "notin": lambda run, a, b, e=_exact: all(_compare(v, a, e) for v in items_of(b)),
    })


# --- what belongs to values ---

def _cut(text, a, size=None):
    a = whole(a)
    if a < 0 or a > len(text) or size is not None and (whole(size) < 0 or a + whole(size) > len(text)):
        raise Vague
    return text[a:] if size is None else text[a:a + whole(size)]


def _split_at(text, by=None, *_):
    if by is None:
        return text.split()
    signs = [text_of(v) for v in items_of(by)]
    signs = signs if type(by) is list and any(len(v) > 1 for v in signs) else list("".join(signs))
    return re.split("|".join(map(re.escape, signs)), text) if signs else [text]


def _stripped(text, signs):
    return "".join([text_of(v) for v in signs]) or None


_TEXTS = {
    "replace": lambda t, old, new: t.replace(text_of(old), text_of(new)), "split": _split_at, "substring": _cut, "tochararray": lambda t: [Char(c) for c in t],
    "tolower": lambda t: t.lower(), "toupper": lambda t: t.upper(), "tolowerinvariant": lambda t: t.lower(), "toupperinvariant": lambda t: t.upper(), "tostring": lambda t, *_: str(t),
    "trim": lambda t, *s: t.strip(_stripped(t, s)), "trimstart": lambda t, *s: t.lstrip(_stripped(t, s)), "trimend": lambda t, *s: t.rstrip(_stripped(t, s)),
    "insert": lambda t, i, new: t[:whole(i)] + text_of(new) + t[whole(i):], "remove": lambda t, i, n=None: t[:whole(i)] + (t[whole(i) + whole(n):] if n is not None else ""),
    "indexof": lambda t, v, at=0: t.find(text_of(v), whole(at)), "lastindexof": lambda t, v: t.rfind(text_of(v)), "contains": lambda t, v: text_of(v) in t,
    "startswith": lambda t, v, *_: t.startswith(text_of(v)), "endswith": lambda t, v, *_: t.endswith(text_of(v)), "chars": lambda t, i: Char(t[whole(i)]),
    "padleft": lambda t, n, c=" ": t.rjust(min(100_000, whole(n)), text_of(c)), "padright": lambda t, n, c=" ": t.ljust(min(100_000, whole(n)), text_of(c)),
    "normalize": lambda t, *_: t, "equals": lambda t, v, *_: t == text_of(v), "getenumerator": lambda t: [Char(c) for c in t], "clone": lambda t: t, "get_chars": lambda t, i: Char(t[whole(i)]),
    "get_length": len, "compareto": lambda t, v: _compare(t, v, True),
}


def _whole_number(value, base=10):
    base = whole(base)
    if isinstance(value, str) and not isinstance(value, Char):
        text = value.strip()
        return int(text[2:] if text[:2].lower() == "0x" and base == 16 else text, base)
    return whole(value)


def _in_base(value, base=10, *_):
    if base == 10 or isinstance(base, Unknown):
        return text_of(value)
    value = whole(value)
    return {2: "{:b}", 8: "{:o}", 16: "{:x}"}[whole(base)].format(value)


def _reverse(items, *_):
    items.reverse()


def _dashed(value, *_):
    return "-".join("%02X" % v for v in data_of(value))


def _simple_join(run, by, *items):
    items = items[0] if len(items) == 1 and type(items[0]) is list else list(items)
    return _join(run, items, text_of(by))


def _copy(run, source, to, size, *_):
    to[:whole(size)] = source[:whole(size)]


_STATICS = {
    "convert::frombase64string": lambda run, t: _decode64(t), "convert::tobase64string": lambda run, v, *_: base64.b64encode(data_of(v)).decode(),
    "convert::tochar": lambda run, v: cast("char", v), "convert::tostring": lambda run, v, base=10: _in_base(v, base), "char::convertfromutf32": lambda run, v: chr(whole(v)),
    "char::parse": lambda run, v: Char(v), "char::tostring": lambda run, v: text_of(v), "char::toupper": lambda run, v: Char(v.upper()), "char::tolower": lambda run, v: Char(v.lower()),
    "string::join": _simple_join, "string::concat": lambda run, *v: _simple_join(run, "", *v), "string::format": lambda run, t, *v: _format(run, t, list(v)),
    "string::new": lambda run, v, n=None: _join(run, v, "") if n is None else text_of(v) * min(whole(n), 100_000), "string::isnullorempty": lambda run, v: not true(v),
    "string::isnullorwhitespace": lambda run, v: not text_of(v).strip(), "array::reverse": lambda run, v, *_: _reverse(v), "bitconverter::tostring": lambda run, v, *_: _dashed(v),
    "array::copy": _copy, "buffer::blockcopy": lambda run, a, at, b, to, n: b.__setitem__(slice(whole(to), whole(to) + whole(n)), a[whole(at):whole(at) + whole(n)]),
    "regex::replace": lambda run, t, old, new, *_: _replace(0)(run, t, [old, new]), "regex::split": lambda run, t, by, *_: _split(0)(run, t, by), "regex::escape": lambda run, t: re.escape(t),
    "regex::matches": lambda run, t, old, how=None: [Table(value=m[0], index=str(m.start())) for m in quick(pattern(text_of(old)), t).finditer(t)][
        ::-1 if "righttoleft" in text_of(how).lower() else 1], "regex::match": lambda run, t, old, *_: (lambda m: Table(value=m[0] if m else "", success=bool(m)))(
            quick(pattern(text_of(old)), t).search(t)), "regex::unescape": lambda run, t: re.sub(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|(.))", lambda m: chr(int(m[1] or m[2], 16)) if m[1] or m[2] else {
                "n": "\n", "r": "\r", "t": "\t"}.get(m[3], m[3]), t), "math::floor": lambda run, v: number_of(v) // 1, "math::abs": lambda run, v: abs(number_of(v)),
    "math::min": lambda run, a, b: min(number_of(a), number_of(b)), "math::max": lambda run, a, b: max(number_of(a), number_of(b)), "math::truncate": lambda run, v: int(number_of(v)),
    "math::ceiling": lambda run, v: -(-number_of(v) // 1), "math::round": lambda run, v, *_: round(number_of(v)), "math::pow": lambda run, a, b: number_of(a) ** min(number_of(b), 1000),
    "environment::getenvironmentvariable": lambda run, name, *_: run.look(run.top, "env:" + text_of(name).lower()), "encoding::getencoding": lambda run, name: Type("encoding::" + text_of(name).replace("-", "")),
    "encoding::convert": lambda run, a, b, data: list(data_of(data).decode(_codec(a), "replace").encode(_codec(b), "replace")), "convert::fromhexstring": lambda run, t: list(bytes.fromhex(t)),
    "webutility::htmldecode": lambda run, t: t, "uri::unescapedatastring": lambda run, t: _percent(t), "webutility::urldecode": lambda run, t: _percent(t), "httputility::urldecode": lambda run, t: _percent(t),
}
for _name in ("toint32", "toint16", "tobyte", "toint64", "touint32", "touint16", "touint64", "tosbyte"):
    _STATICS["convert::" + _name] = lambda run, v, base=10, *_: _whole_number(v, base)
for _name in ("int", "int32", "byte", "int64", "long"):
    _STATICS[_name + "::parse"] = lambda run, v, how=None, *_: int(text_of(v), 16) if "hex" in text_of(how).lower() else int(text_of(v))


def _percent(text):
    return re.sub(r"(?:%[0-9a-fA-F]{2})+", lambda m: bytes.fromhex(m[0].replace("%", "")).decode("utf-8", "replace"), text)


def _codec(value):
    name = text_of(value).lower().rpartition(".")[2].rpartition("::")[2]
    return _CODECS.get(name.replace("encoding", "") or name) or _CODECS.get(re.sub(r"\W", "", name), "latin-1")


def _short(sort):
    """``System.Text.Encoding`` as ``encoding``"""
    return re.sub(r"\[.*", "", sort.lower()).rpartition(".")[2]


# --- running ---

class _Run:
    def __init__(self, notes=None):
        self.notes = notes or Notes()
        self.top, self.functions, self.aliases, self.made, self.used = Scope(), {}, {}, [], set()
        self.outside = self.depth = self.guess = self.broken = 0
        self.whole, self.called = True, ""

    # --- names ---

    def look(self, scope, name):
        plain = name.partition(":")
        if plain[1] and plain[0] in ("script", "global", "local", "private", "variable", "using"):
            name = plain[2]
        while scope is not None:
            if name in scope.names:
                return scope.names[name]
            scope = scope.up
        if name in self.top.names:
            return self.top.names[name]
        if name.startswith("env:"):
            return _KNOWN_ENV.get(name[4:]) or Unknown("$" + name)
        return _KNOWN[name] if name in _KNOWN else Unknown("$" + name)

    @staticmethod
    def local(scope, name):
        while scope is not None:
            if name in scope.names:
                return scope.names
            scope = scope.up
        return ()

    def assign(self, scope, name, value):
        kind, colon, rest = name.partition(":")
        if colon and kind in ("script", "global", "local", "private", "variable"):
            (scope if kind in ("local", "private", "variable") else self.top).names[rest] = value
        elif colon:
            self.top.names[name] = value
        else:
            scope.names[name] = value

    def heavy(self, value):
        """Long texts and lists are work, whatever is done with them."""
        if isinstance(value, (str, list)) and len(value) > 1000:
            self.notes.pay((60 if isinstance(value, list) else 10) * len(value))

    # --- parts of values ---

    def item(self, value, key):
        if isinstance(value, Unknown):
            return Unknown(f"{value.path}[{shown(key, text_of)[:50]}]")
        if isinstance(value, Table):
            return value.get(text_of(key).lower())
        items = value.data if isinstance(value, Stream) else value
        if not isinstance(items, (str, list)):
            items = [value]
        text = isinstance(items, str)
        if type(key) is list:
            self.heavy(key)
            found = [items[whole(i)] for i in key if -len(items) <= whole(i) < len(items)]
            return [Char(c) for c in found] if text else found
        key = whole(key)
        if not -len(items) <= key < len(items):
            return None
        return Char(items[key]) if text else items[key]

    def member(self, value, name):
        if isinstance(name, Unknown):
            raise Vague
        name = text_of(name)
        lower = name.lower()
        if isinstance(value, Unknown):
            return Unknown(f"{value.path}.{name}", value.text)
        if isinstance(value, Type):
            sort = _short(value)
            if sort in ("encoding", "asciiencoding", "utf8encoding", "unicodeencoding"):
                return Type(f"encoding::{name}")
            if sort == "string" and lower == "empty":
                return ""
            if sort == "environment" and lower == "newline":
                return "\r\n"
            if sort in ("char", "int", "int32", "byte") and lower == "maxvalue":
                return {"char": 65535, "byte": 255}.get(sort, 2147483647)
            return Type(f"{sort}::{name}") if sort in ("regexoptions", "compressionmode") else Unknown(f"[{value}]::{name}")
        if isinstance(value, Table):
            if lower in value:
                return value[lower]
            if isinstance(value, Tool):
                raise Vague
            return list(value) if lower == "keys" else list(value.values()) if lower == "values" else len(value) if lower == "count" else None
        if lower in ("length", "count", "longlength"):
            return len(value.data) if isinstance(value, Stream) else len(value) if isinstance(value, (str, list)) else 1
        if type(value) is list:
            return [self.member(item, name) for item in value]
        if lower in ("value", "name", "definition") and isinstance(value, (str, int, Block)):
            return value
        if isinstance(value, Stream) and lower == "basestream":
            return value
        return None if value is None else Unknown(f"{shown(value, text_of)[:300]}.{name}")

    def put(self, value, key, new):
        if isinstance(value, (Unknown, Type)):
            if isinstance(value, Unknown) and (isinstance(new, str) or isinstance(new, Unknown) and new.text):
                self.notes.add(f"{value.path}.{text_of(key)} = {shown(new, text_of)}")
        elif isinstance(value, Table):
            value[text_of(key).lower()] = new
        elif isinstance(value, Stream) and isinstance(key, str):
            value.at = whole(new) if key.lower() == "position" else value.at
        else:
            items = value.data if isinstance(value, Stream) else value
            items[whole(key)] = new

    def method(self, value, name, args, static, scope):
        lower = name.lower()
        if isinstance(value, Type) and args and lower not in WHOLE_DATA:
            self.notes.pay(cost("", *args))
        else:
            self.notes.call(lower, value.data if isinstance(value, Stream) else value, *args)
        try:
            if isinstance(value, Type):
                return self.static(value, name, args, scope)
            if isinstance(value, Unknown):
                raise Vague
            if isinstance(value, Tool):
                return self.tool(value, lower, args)
            if isinstance(value, Block):
                if lower in ("invoke", "invokereturnasis", "invokewithcontext"):
                    return self.enter(value, args, scope)
                return value
            if isinstance(value, Stream):
                return self.stream(value, lower, args)
            if any([isinstance(arg, Unknown) for arg in args]) and isinstance(value, (str, list)):
                raise Vague
            if isinstance(value, str) and lower in _TEXTS:
                found = _TEXTS[lower](value, *args)
                self.notes.pay(len(found) if isinstance(found, (str, list)) else 1)
                return found
            if type(value) is list:
                return self.listed(value, lower, args, scope)
            if isinstance(value, Table):
                if lower in ("add", "set_item"):
                    value[text_of(args[0]).lower()] = args[1]
                    return None
                return text_of(args[0]).lower() in value if lower in ("containskey", "contains") else [Table(key=k, name=k, value=v) for k, v in value.items()]
            if lower == "tostring":
                return _format(self, "{0:" + text_of(args[0]) + "}", value) if args else text_of(value)
            if lower == "invoke" and isinstance(value, str):
                return value
        except (Vague, ArithmeticError, AttributeError, LookupError, TypeError, ValueError, re.error):
            pass
        if isinstance(value, Unknown) and lower in ("invoke", "invokescript", "newscriptblock") and value.path.lower().endswith(("invokecommand", "invokescript", "newscriptblock")):
            for arg in args:
                if isinstance(arg, str):
                    self.inside(arg, scope)
        mark = "::" if isinstance(value, Type) else "."
        path = f"[{value}]" if isinstance(value, Type) else shown(value, text_of)[:1000]
        return self.unknown_call(f"{path}{mark}{name}(" + ", ".join(self.shown(args)) + ")", args, isinstance(value, Unknown) and value.text)

    def static(self, sort, name, args, scope):
        short, lower = _short(sort), name.lower()
        if short.startswith("encoding::") or sort.lower().startswith("encoding::") or short in ("asciiencoding", "utf8encoding", "unicodeencoding"):
            if lower == "getstring":
                data = data_of(args[0]) if len(args) < 3 else data_of(args[0])[whole(args[1]):whole(args[1]) + whole(args[2])]
                self.notes.pay(len(data))
                return data.decode(_codec(sort), "replace")
            if lower in ("getbytes", "getchars"):
                return list(text_of(args[0]).encode(_codec(sort), "replace"))
            if lower == "new":
                return sort
            raise Vague
        if short == "scriptblock" and lower == "create":
            return Block([], self.read(text_of(args[0])), scope, text_of(args[0]))
        if lower == "new" and short != "string":
            return self.create(sort, args)
        if short == "file" and lower in ("readalltext", "readalllines", "readlines", "readallbytes"):
            own = self.own_text(args[0])
            return own if lower == "readalltext" else list(own.encode("utf-8", "replace")) if lower == "readallbytes" else own.splitlines()
        if any([isinstance(arg, Unknown) for arg in args]):
            raise Vague
        if lower == "create" and _tool(short, text_of(args[0]) if args else ""):
            return _tool(short, text_of(args[0]) if args else "")
        if lower == "hashdata" and _tool(short):
            return self.tool(_tool(short), "computehash", args)
        if short == "marshal":
            if lower.startswith("securestringto") and isinstance(args[0], Tool):
                return args[0]
            if lower.startswith("ptrtostring") and isinstance(args[0], Tool):
                return args[0]["password"]
        found = _STATICS[f"{short}::{lower}"](self, *args)
        if lower == "frombase64string":
            self.notes.keep(found)
        return found

    def own_text(self, path):
        """The text of the file that is being checked, when the script reads itself."""
        if self.notes.own is None or not _ITSELF.search(text_of(path)):
            raise Vague
        self.notes.pay(len(self.notes.own))
        return self.notes.own

    def tool(self, value, name, args):
        """Methods of objects that decrypt or make keys."""
        if name in ("dispose", "clear", "close", "reset"):
            return None
        if value.kind == "cipher" and name == "createdecryptor":
            key, iv = args if len(args) == 2 else (value.get("key"), value.get("iv"))
            mode = _last_word(value.get("mode"), "cbc", {"1": "cbc", "2": "ecb"})
            if isinstance(key, Unknown) or key is None or mode != "ecb" and (isinstance(iv, Unknown) or iv is None):
                raise Vague
            return Tool("decryptor", sort=value["sort"], mode=mode, key=key, iv=iv, padding=_last_word(value.get("padding"), "pkcs7", _PADDINGS))
        if value.kind == "decryptor" and name == "transformfinalblock":
            data, at, size = args
            return self.unlocked(value, data_of(data)[whole(at):whole(at) + whole(size)])
        if value.kind == "hash" and name == "computehash":
            data = data_of(args[0])[args[0].at if isinstance(args[0], Stream) else 0:]
            return list(hashlib.new(value["sort"], data).digest())
        if value.kind == "derive" and name == "getbytes":
            size = whole(args[0])
            value.at += size
            self.notes.spend(value["rounds"] * 40 * (value.at // 20 + 1))
            return list(ciphers.slow_key(value["sort"], value["password"], value["salt"], value["rounds"], value.at)[-size:])
        if value.kind == "login" and name == "getnetworkcredential":
            return value
        raise Vague

    def unlocked(self, tool, data):
        self.notes.decrypting(tool["sort"], len(data))
        found = _decrypted(tool, data)
        self.notes.unlocked(found)
        return self.opened(list(found))

    def opened(self, data):
        """Data that was just decrypted or unpacked."""
        self.notes.pay(len(data))
        self.notes.keep(data)
        return data

    def listed(self, items, name, args, scope):
        if name in ("foreach", "where") and args and isinstance(args[0], Block):
            return self.each(args[0], items, scope, name == "where")
        if name in ("contains", "indexof"):
            places = [i for i, item in enumerate(items) if _compare(item, args[0], True) == 0]
            return bool(places) if name == "contains" else places[0] if places else -1
        if name in ("getenumerator", "clone", "toarray"):
            return list(items)
        if name in ("getvalue", "get"):
            return items[whole(args[0])]
        if name in ("setvalue", "set"):
            items[whole(args[-1])] = args[0]
            return None
        if name in ("getupperbound", "getlength"):
            return len(items) - (name == "getupperbound")
        if name in _TEXTS:  # PowerShell does this with every item
            return [self.method(item, name, args, False, scope) for item in items]
        raise Vague

    def create(self, sort, args):
        """``New-Object``"""
        short, first = _short(sort), args[0] if args else None
        if short in ("memorystream", "streamreader", "bufferedstream") and not isinstance(first, Unknown):
            how = _codec(args[1]) if len(args) > 1 and isinstance(args[1], Type) else None
            found = Stream("stream", list(first.data[first.at:]) if isinstance(first, Stream) else list(items_of(first)) if len(args) < 2 or how or short != "memorystream" else [v for a in args for v in items_of(a)])
            found.kind = how or "stream"
            return found
        if short in ("deflatestream", "gzipstream", "zlibstream") and isinstance(first, Stream):
            if "decompress" in text_of(args[1]).lower() if len(args) > 1 else True:
                data = _inflate(data_of(first)[first.at:], {"deflatestream": -15, "gzipstream": 47, "zlibstream": 47}[short])
                return Stream("stream", self.opened(data))
        if short == "cryptostream" and isinstance(first, Stream) and isinstance(args[1], Tool):
            if "write" in text_of(args[2]).lower():
                found = Stream("stream", [])
                found.to = first, args[1]
                return found
            return Stream("stream", self.unlocked(args[1], data_of(first)[first.at:]))
        if _tool(short):
            return _tool(short)
        if short == "rfc2898derivebytes" and isinstance(args[1], (str, list)):
            sort = _last_word(args[3] if len(args) > 3 else None, "sha1", {})
            return Tool("derive", password=_known_bytes(first), salt=_known_bytes(args[1]), rounds=whole(args[2]) if len(args) > 2 else 1000, sort=sort)
        if short in ("pscredential", "networkcredential") and len(args) > 1:
            return Tool("login", username=first, password=args[1]["password"] if isinstance(args[1], Tool) else args[1])
        if short == "stringbuilder":
            return Stream(short, [text_of(first)] if isinstance(first, str) else [])
        if short in ("arraylist", "list", "queue", "stack"):
            return Stream("arraylist", list(first) if type(first) is list else [])
        if short in ("string",):
            return _STATICS["string::new"](self, *args)
        if short in ("asciiencoding", "utf8encoding", "unicodeencoding"):
            return Type("encoding::" + short.replace("encoding", ""))
        if short in ("byte", "char", "object", "int") and "[" in sort and type(first) is int and 0 <= first <= MAX_TEXT:
            self.notes.pay(first)
            return [0] * first
        return self.unknown_call(f"New-Object {sort}" + ("(" + ", ".join(self.shown(args)) + ")" if args else ""), args, False)

    def stream(self, value, name, args):
        data = value.data
        if value.kind == "stringbuilder":
            if name in ("append", "appendline"):
                data.append((text_of(args[0]) if args else "") + ("\r\n" if name == "appendline" else ""))
                self.notes.pay(len(data[-1]))
                return value
            if name == "tostring":
                found = "".join(data)
                self.notes.pay(len(found))
                return found
            raise Vague
        if value.kind == "arraylist":
            if name in ("add", "enqueue", "push"):
                data.append(args[0])
                return None
            if name == "addrange":
                data.extend(items_of(args[0]))
                return None
            if name == "reverse":
                return _reverse(data)
            if name == "toarray":
                return list(data)
            raise Vague
        if name == "readtoend":
            raw = data_of(data)[value.at:]
            value.at = len(data)
            how = value.kind if value.kind != "stream" else "utf-16-le" if raw[1:2] == b"\0" else "utf-8"
            return raw.decode(how, "replace")
        if name == "toarray":
            return list(data)
        if name == "read":
            found = data[value.at:value.at + whole(args[2])]
            args[0][whole(args[1]):whole(args[1]) + len(found)] = found
            value.at += len(found)
            self.notes.pay(len(args[0]) // 8)
            return len(found)
        if name == "readbyte":
            value.at += 1
            return data[value.at - 1] if value.at <= len(data) else -1
        if name == "write":
            new = items_of(args[0])[whole(args[1]):whole(args[1]) + whole(args[2])] if len(args) > 2 else items_of(args[0])
            self.notes.spend(10 * len(new))
            data.extend(new)
            return None
        if name == "copyto":
            args[0].data.extend(data[value.at:])
            return None
        if name in ("close", "dispose", "flush", "seek", "setlength", "writebyte", "flushfinalblock"):
            if value.to and name in ("close", "dispose", "flushfinalblock"):
                (to, tool), value.to = value.to, None
                to.data.extend(self.unlocked(tool, data_of(data)))
            return None
        raise Vague

    # --- commands ---

    def shown(self, args):
        return [("-" + arg) if isinstance(arg, Param) else shown(arg, lambda v: "{" + v.name[:2000] + "}" if isinstance(v, Block) else f"[{v}]" if isinstance(v, Type) else text_of(v[:300] if type(v) is list else v)[:500]) for arg in args[:60]]

    def unknown_call(self, path, args, text):
        self.outside += 1
        for arg in args:
            if type(arg) is list and len(arg) > 200 and arg[0] == 77 and arg[1] == 90:
                self.notes.spend(10 * len(arg))
                self.notes.keep(data_of(arg))
        if text or any([isinstance(a, str) and a or isinstance(a, Unknown) and a.text for arg in args for a in items_of(arg)]):
            self.notes.add(path)
            text = True
        for arg in args:
            if isinstance(arg, Block) and id(arg.body) not in self.used:
                self.guessed(arg)
        return Unknown(path if len(path) < 800 else path[:800] + "...", bool(text))

    def command(self, name, args, given, piped, scope):
        self.notes.step()
        if isinstance(name, Block):
            return self.enter(name, args, scope, given if piped else None)
        incoming = [] if not piped else items_of(given)
        self.heavy(incoming)
        if isinstance(name, Unknown):
            if re.search(r"invoke-expression\b|\biex\b", name.path, re.I):
                name = "iex"
            else:
                return self.unknown_call("& " + " ".join([name.path, *self.shown(args)]), args, name.text)
        name = text_of(name)
        lower = name.lower().strip()
        lower = self.aliases.get(lower, lower).lower()
        if lower in self.functions:
            return self.enter(self.functions[lower], args, scope, given if piped else None)
        lower = lower.rpartition("\\")[2] or lower
        lower = _ALIASES.get(lower, lower)
        do = getattr(self, "c_" + lower.replace("-", "_"), None) if re.fullmatch(r"[a-z]+(?:-[a-z]+)?", lower) else None
        if do:
            self.called = name  # as the script writes it
            try:
                return do(args, incoming, scope)
            except (Vague, ArithmeticError, AttributeError, LookupError, TypeError, ValueError):
                pass
        front = " ".join(self.shown(incoming[:5])) + " | " if any(isinstance(v, str) or isinstance(v, Unknown) and v.text for v in incoming[:5]) else ""
        return self.unknown_call(front + " ".join([name, *self.shown(args)]), args, bool(front or args))

    @staticmethod
    def plain(args, *with_value):
        """({name: value} of ``-Name value`` for the given names, everything else that is not a name)"""
        named, rest, i = {}, [], 0
        while i < len(args):
            if isinstance(args[i], Param):
                full = next((name for name in with_value if name.startswith(args[i].lower())), None)
                if full and i + 1 < len(args):
                    i += 1
                    named[full] = args[i]
                else:
                    named[args[i].lower()] = True
            else:
                rest.append(args[i])
            i += 1
        return named, rest

    def each(self, block, items, scope, only=False):
        out, old = [], scope.names.get("_")
        for item in items:
            self.notes.step()
            scope.names["_"] = scope.names["psitem"] = item
            found = []
            end = self.body(block)(scope, found)
            if only:
                try:
                    if true(result_of(found)):
                        out.append(item)
                except Vague:
                    out.append(item)
            else:
                out.extend(found)
            if end == _BREAK:
                break
        scope.names["_"] = old
        return out

    def body(self, block):
        self.used.add(id(block.body))
        return block.body

    def c_foreach_object(self, args, given, scope):
        named, rest = self.plain(args, "process", "begin", "end", "membername", "inputobject")
        blocks = [b for b in [named.get("begin"), named.get("process"), named.get("end")] if isinstance(b, Block)] + [b for b in rest if isinstance(b, Block)]
        given = items_of(named["inputobject"]) if "inputobject" in named else given
        if not blocks:
            name = text_of(named.get("membername", rest[0] if rest else ""))
            return result_of([self.method(v, name, rest[1:], False, scope) if name.lower() in _TEXTS and isinstance(v, str) else self.member(v, name) for v in given])
        out = []
        if len(blocks) > 1:
            self.body(blocks[0])(scope, out)
        out += self.each(blocks[1] if len(blocks) > 1 else blocks[0], given, scope)
        if len(blocks) > 2:
            self.body(blocks[2])(scope, out)
        return result_of(out)

    def c_where_object(self, args, given, scope):
        blocks = [arg for arg in args if isinstance(arg, Block)]
        if not blocks:
            raise Vague
        return result_of(self.each(blocks[0], given, scope, True))

    def c_invoke_expression(self, args, given, scope):
        named, rest = self.plain(args, "command")
        found = []
        for code in ([named["command"]] if "command" in named else []) + rest + given:
            if isinstance(code, Unknown):
                self.unknown_call(self.called + " " + code.path, [], True)
                if code.text and len(code.path) < 2900:
                    self.inside(code.path, scope)
                continue
            found += items_of(self.inside(text_of(code), scope))
        return result_of(found)

    def c_write_output(self, args, given, scope):
        return result_of([v for arg in self.plain(args)[1] for v in items_of(arg)] + given)

    def c_out_string(self, args, given, scope):
        return _join(self, given, "\r\n")

    def c_out_null(self, args, given, scope):
        return None

    def c_get_variable(self, args, given, scope):
        named, rest = self.plain(args, "name", "scope")
        name = text_of(named.get("name", rest[0] if rest else ""))
        name = name.partition(":")[2] or name
        if "*" in name or "?" in name:
            known = [k for k in (*self.top.names, *_KNOWN, "MaximumDriveCount") if _wild(name).match(k)]
            if not known:
                raise Vague
            name = known[0]
            if named.get("valueonly") is None and any(n.startswith("v") for n in named) is False:
                return Table(name={"maximumdrivecount": "MaximumDriveCount"}.get(name.lower(), name), value=self.look(scope, name.lower()))
        value = self.look(scope, name.lower())
        return value if any(n.startswith("v") for n in named) else Table(name=name, value=value)

    c_get_item = c_get_childitem = lambda self, args, given, scope: self.of_drive(args, scope)

    def of_drive(self, args, scope):
        named, rest = self.plain(args, "path", "literalpath")
        kind, colon, name = text_of(named.get("path", rest[0] if rest else "")).lower().partition(":")
        if not colon or kind not in ("variable", "env") or not name.strip("\\/"):
            raise Vague
        name = name.strip("\\/")
        value = self.look(scope, name if kind == "variable" else "env:" + name)
        return Table(name=name, value=value)

    def c_set_variable(self, args, given, scope):
        named, rest = self.plain(args, "name", "value", "scope", "option")
        name = named["name"] if "name" in named else rest.pop(0)
        value = named["value"] if "value" in named else rest[0] if rest else result_of(given)
        self.assign(scope, text_of(name).lower().rpartition(":")[2], value)

    def c_set_item(self, args, given, scope):
        named, rest = self.plain(args, "path", "value")
        name = text_of(named["path"] if "path" in named else rest.pop(0)).lower()
        value = named["value"] if "value" in named else rest[0]
        kind, colon, rest = name.partition(":")
        if not colon or kind not in ("variable", "env", "function", "alias"):
            raise Vague
        rest = rest.strip("\\/")
        if kind == "alias":
            self.aliases[rest] = text_of(value)
        elif kind != "function":
            self.assign(scope, rest if kind == "variable" else "env:" + rest, value)

    def c_set_alias(self, args, given, scope):
        named, rest = self.plain(args, "name", "value", "option", "scope")
        name = named["name"] if "name" in named else rest.pop(0)
        self.aliases[text_of(name).lower()] = text_of(named["value"] if "value" in named else rest[0])

    def c_get_content(self, args, given, scope):
        named, rest = self.plain(args, "path", "literalpath", "tail", "last", "totalcount", "head", "first", "encoding", "delimiter", "readcount")
        own = self.own_text(named.get("path", named.get("literalpath", rest[0] if rest else "")))
        lines = own.splitlines()
        last, first = named.get("tail", named.get("last")), named.get("totalcount", named.get("head", named.get("first")))
        lines = lines[-whole(last):] if last is not None else lines[:whole(first)] if first is not None else lines
        return own if "raw" in named else lines

    def c_convertto_securestring(self, args, given, scope):
        named, rest = self.plain(args, "string", "key", "securekey")
        text = text_of(named.get("string", rest[0] if rest else given[0] if given else ""))
        if "key" in named:
            text = ciphers.secure_string(text, data_of(named["key"]))
            self.notes.add(text)
            self.notes.unlocked(text.encode("utf-8", "replace"))
        elif not any(name.startswith("a") for name in named):
            raise Vague
        return Tool("secure", password=text)

    def c_get_command(self, args, given, scope):
        named, rest = self.plain(args, "name", "commandtype")
        name = text_of(named.get("name", rest[0] if rest else ""))
        return [command for command in _COMMANDS if _wild(name).match(command)][0]

    def c_get_alias(self, args, given, scope):
        named, rest = self.plain(args, "name", "definition")
        name = text_of(named.get("name", rest[0] if rest else ""))
        return [short for short in ("iex", "iwr", "irm", *_ALIASES) if name and _wild(name).match(short)][0]

    def c_select_object(self, args, given, scope):
        named, rest = self.plain(args, "first", "last", "skip", "index", "expandproperty", "property")
        if "index" in named:
            return self.item(given, items_of(named["index"]))
        given = given[whole(named.get("skip", 0)):]
        given = given[:whole(named["first"])] if "first" in named else given[-whole(named["last"]):] if "last" in named else given
        if "expandproperty" in named:
            given = [self.member(v, named["expandproperty"]) for v in given]
        return result_of(given)

    def c_sort_object(self, args, given, scope):
        named, rest = self.plain(args)
        if rest:
            raise Vague
        return sorted(given, key=lambda v: v if isinstance(v, (int, float)) else text_of(v).lower(), reverse="descending" in named)

    def c_new_object(self, args, given, scope):
        named, rest = self.plain(args, "typename", "argumentlist", "comobject", "property")
        if "comobject" in named:
            name = named["comobject"]
            return self.unknown_call("New-Object -ComObject " + shown(name, text_of), [name], False)
        sort = named["typename"] if "typename" in named else rest.pop(0)
        given = named["argumentlist"] if "argumentlist" in named else rest[0] if len(rest) == 1 else rest
        if isinstance(sort, Unknown):
            raise Vague
        given = given if type(given) is list else [given]
        short = _short(text_of(sort))
        if short == "memorystream" and given and not type(given[0]) is list:
            given = [given]
        return self.create(text_of(sort), given)

    def c_invoke_command(self, args, given, scope):
        blocks = [arg for arg in args if isinstance(arg, Block)]
        self.unknown_call("Invoke-Command " + " ".join(self.shown([arg for arg in args if not isinstance(arg, Block)])), [arg for arg in args if not isinstance(arg, (Block, Param))], False)
        return self.enter(blocks[0], [], scope, given or None)

    def c_powershell(self, args, given, scope):
        """Another PowerShell with a command, which can be written as base64."""
        self.unknown_call(self.called + " " + " ".join(self.shown(args)), args, True)
        for i, arg in enumerate(args):
            name = arg.lower() if isinstance(arg, Param) else ""
            if name and i + 1 < len(args):
                if "encodedcommand".startswith(name) or name == "ec":
                    code = data_of(_decode64(args[i + 1])).decode("utf-16-le", "replace")
                    self.notes.add(code)
                    return self.inside(code, scope, False)
                if "command".startswith(name):
                    code = args[i + 1]
                    return self.enter(code, [], scope) if isinstance(code, Block) else self.inside(" ".join(self.words(args[i + 1:])), scope, False)
        rest = [arg for arg in args if not isinstance(arg, Param)]
        if rest and isinstance(rest[-1], str) and len(rest[-1]) > 12:
            return self.inside(rest[-1], scope, False)
        return Unknown("powershell")

    def words(self, args):
        return ["-" + arg if isinstance(arg, Param) else text_of(arg) for arg in args]

    c_start_sleep = c_write_host = c_write_verbose = lambda self, args, given, scope: self.quiet(args)

    def quiet(self, args):
        """These do nothing, but what they are given can show something."""
        for arg in args:
            if isinstance(arg, str) and not isinstance(arg, Param) and len(arg) > 3:
                self.notes.add(arg)

    # --- blocks ---

    def enter(self, block, args, scope, given=None):
        self.notes.step()
        self.depth += 1
        try:
            if self.depth > 40:
                raise Vague
            inner = Scope(block.scope if block.scope is not None else scope)
            names = [name for name, _ in block.params]
            rest, i, set_ = [], 0, {}
            while i < len(args):
                if isinstance(args[i], Param):
                    name = next((n for n in names if n.startswith(args[i].lower())), None)
                    if name and i + 1 < len(args) and not isinstance(args[i + 1], Param):
                        i += 1
                        set_[name] = args[i]
                    elif name:
                        set_[name] = True
                    else:
                        rest.append(args[i])
                else:
                    rest.append(args[i])
                i += 1
            for name, value in block.params:
                inner.names[name] = set_[name] if name in set_ else rest.pop(0) if rest else value(inner) if value else None
            inner.names["args"] = rest
            inner.names["input"] = items_of(given)
            out = []
            body = self.body(block)
            if given is not None and not block.params:
                for item in items_of(given):
                    inner.names["_"] = item
                    if body(inner, out):
                        break
            else:
                if given is not None:
                    inner.names["_"] = given
                    first = next((name for name in names if inner.names[name] is None), None)
                    if first:
                        inner.names[first] = given
                body(inner, out)
            found = result_of(out)
            if isinstance(found, str) and len(found) > 3 and found.isprintable():
                self.notes.add(str(found))
            return found
        finally:
            self.depth -= 1

    def guessed(self, block):
        """Look into a function without knowing what it is given."""
        self.guess += 1
        notes, limit = self.notes, self.notes.limit
        notes.limit = min(limit, notes.steps + MAX_LOOK // self.guess)
        try:
            if self.guess < 8:
                self.enter(block, [Unknown("$" + name) for name, _ in block.params], self.top)
        except Enough:
            if notes.steps > limit:
                raise
        except (Thrown, Vague, ArithmeticError, AttributeError, LookupError, RuntimeError, TypeError, ValueError):
            pass
        finally:
            self.guess -= 1
            notes.limit = limit

    def read(self, code):
        return _Reader(code, self).statements()

    def inside(self, code, scope, note=True):
        """A script in a text."""
        if note and len(code) > 2:
            self.notes.add(code)
        self.depth += 4
        try:
            if self.depth > 40:
                raise Vague
            out = []
            self.read(code)(scope, out)
            return result_of(out)
        finally:
            self.depth -= 4


def undo(code, notes=None, names=None):
    """(what the script does with the texts that it made, whether all of it could be read). ``names`` are its environment variables."""
    run = _Run(notes)
    run.top.names.update({"env:" + name: value for name, value in (names or {}).items()})
    done = True
    try:
        run.read(code.lstrip("\ufeff"))(run.top, [])
        i, seen = 0, collections.Counter()
        while i < len(run.made):
            block = run.made[i]
            i += 1
            if id(block.body) not in run.used and not seen[id(block.body)]:
                seen[id(block.body)] += 1
                run.guessed(block)
    except (Stop, Enough, Broken, Thrown, Vague, MemoryError, ArithmeticError, AttributeError, LookupError, RuntimeError, TypeError, ValueError):
        done = False
    return list(run.notes.lines), done and run.whole

