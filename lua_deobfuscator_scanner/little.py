"""What the small imitations of JavaScript and PowerShell share.

They work out what a script does to its own texts and numbers. Nothing real can be reached from in here: there are no files,
no programs and no internet. Whatever is not known, such as ``new ActiveXObject("WScript.Shell").Run(x)``, is an ``Unknown``.
Using it does nothing, but what the script wanted from it is written down.
"""
import re
import warnings

MAX_STEPS = 1_200_000        # calls and rounds of loops
MAX_LOOK = 5_000             # the same while looking into a function that nobody called
MAX_WORK = 600_000_000       # letters and items put together
MAX_TEXT = 8_000_000
MAX_NOTES = 20_000
MAX_NOTED = 20_000_000


class Stop(Exception):
    """Too much work, or something that is not supported at all."""


class Vague(Exception):
    """This one value cannot be worked out."""


class Enough(Exception):
    """This part takes too long; the rest of the script can still be worked out."""


class Unknown:
    """Something from outside of the script. ``path`` is how the script got to it."""
    __slots__ = ("path", "text")

    def __init__(self, path="", text=False):
        self.path, self.text = path[:3000], text  # text: some of it was put together by the script

    def __repr__(self):
        return self.path


class Notes:
    """What the script wanted to do and the texts that it made, in order and without repeats."""

    def __init__(self):
        self.lines, self.size, self.steps, self.work, self.limit = {}, 0, 0, 0, MAX_STEPS
        self.files, self.own = {}, None  # programs that the script had inside; and its own text, which it can read
        self.locked = {}  # texts that were encrypted

    def keep(self, data):
        """Remember bytes that are a program."""
        if len(data) > 200 and data[0] == 77 and data[1] == 90 and len(self.files) < 20:
            self.files[bytes([v & 255 for v in data if isinstance(v, int)])] = None

    def add(self, line):
        if line and line not in self.lines and len(self.lines) < MAX_NOTES and self.size < MAX_NOTED:
            self.lines[line] = None
            self.size += len(line)

    def unlocked(self, data):
        """Remember what was encrypted: a program, or a text."""
        self.keep(data)
        if len(self.locked) < 1000:
            self.locked[bytes(data[:200_000]).decode("utf-8", "replace").replace("\0", "")] = None

    def step(self):
        self.steps += 1
        if self.steps > self.limit:
            raise Stop if self.steps > MAX_STEPS else Enough

    def decrypting(self, sort, size):
        """The work of opening ``size`` bytes, before it starts."""
        self.spend(100_000 + (100 if sort == "aes" else 400) * size)

    def spend(self, work):
        self.work += work
        if self.work > MAX_WORK:
            raise Stop

    def pay(self, size):
        self.spend(size)
        if size > MAX_TEXT:
            raise Stop

    def call(self, name, *values):
        """The work of one of the functions that every language has."""
        size = cost(name, *values)
        self.pay(size)
        if name.rpartition(".")[2].lower() in WHOLE_DATA:
            self.spend(5 * size)


#: Functions that only look at one place, in small letters. Loops use them on long texts.
FREE = frozenset(("charat", "charcodeat", "codepointat", "at", "substr", "substring", "slice", "push", "pop", "shift", "chars", "get_chars", "call", "apply", "bind", "add", "append", "getvalue",
                  "setvalue", "get", "set", "read", "readbyte", "write", "invoke", "getupperbound", "getlength", "clone", "tostring", "length"))
CHEAP = frozenset(("indexof", "includes", "contains", "startswith", "endswith", "concat", "tolowercase", "touppercase", "tolower", "toupper", "trim", "reverse", "fill", "join"))
#: These are given a whole file at once, so they may be long, but each one is some work.
WHOLE_DATA = frozenset(("frombase64string", "getstring", "getbytes", "transformfinalblock", "computehash", "load", "from", "readtoend", "toarray", "copyto"))


def cost(name, *values):
    """How much work a function has with its texts and lists, before it starts."""
    name = name.rpartition(".")[2].lower()
    if name in FREE:
        return 0
    size = sum([len(value) for value in values if isinstance(value, (str, list))])
    return size if name in CHEAP or name in WHOLE_DATA else (40 if name == "sort" else 10) * size


def shown(value, text_of):
    """A value in a note. Texts without spaces have no quotes, so that a command reads as one."""
    if isinstance(value, str):
        return '"' + value + '"' if re.search(r"\s", value[:1000]) else value
    return value.path if isinstance(value, Unknown) else text_of(value)


def pattern(text, flags=0):
    """A compiled pattern of the script, unless searching for it could take very long."""
    if len(text) > 300 or text.count("?") > 8 or re.search(r"[*+})][*+{]|\\[1-9]|\(\?[^:i]", text):
        raise Vague
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return re.compile(text, flags | re.A)
    except (re.error, OverflowError, RecursionError):
        raise Vague from None


def quick(found, text):
    """The pattern, when searching ``text`` for it cannot take long."""
    if re.fullmatch(r"(?:\[[^\]\\]*(?:\\.[^\]\\]*)*\]|\\?[^\\()|]|\([^()*+{|?]*\))[+*]?", found.pattern, re.S):
        return found  # one repeated sign and nothing else
    repeats = len(re.findall(r"[*+]|\{\d*,", found.pattern))
    if len(text) > (4_000_000, 10_000, 500, 60)[min(repeats, 3)] or repeats > 6:
        raise Vague
    return found
