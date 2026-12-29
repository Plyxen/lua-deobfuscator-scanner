"""Search scripts for things a harmless script rarely needs."""
import base64
import binascii
import collections
import os
import re

try:
    from re import _parser
except ImportError:  # before Python 3.11
    import sre_parse as _parser

from . import carriers, files, tricks
from .fold import fold
from .luatext import literals, split_comments, unescape
from .unpack import PARTS, PROGRAMS, hidden_program, program_texts, unpack

#: NOTE findings are normal enough not to be an alarm, but the user should know about them.
HIGH, NOTE, MEDIUM, INFO = "HIGH", "NOTE", "MEDIUM", "INFO"

RULES = (
    (HIGH, "starts programs",
     r"CreateProcess[AW]?\b|ShellExecute(?:Ex)?[AW]?\b|WinExec\b|os\.execute|io\.popen|cmd\.exe|cmd /c|"
     r"powershell|mshta|rundll32|regsvr32|wscript|cscript|bitsadmin|certutil|schtasks", re.I),
    (HIGH, "downloads outside the host's own web functions",
     r"URLDownloadToFile[AW]?|URLDownloadToCacheFile[AW]?|InternetOpen(?:Url)?[AW]?|InternetReadFile|WinHttp\w+|"
     r"\burlmon\b|\bwininet\b|\bwinhttp\b|\bws2_32\b", 0),
    (HIGH, "spies on the user",
     r"SetWindowsHook\w*|BitBlt|keylog\w*|GetComputerName\w*|GetUserName\w*|GetAdaptersInfo|GetVolumeInformation\w*", 0),
    (HIGH, "looks for logins or wallets",
     r"\bssfn|loginusers|config\.vdf|localstorage|local storage[\\/]|leveldb|Login Data|\bCookies\b|\bwallet|metamask|\bexodus(?:[\\/]|\.wallet)|"
     r"discord(?:canary|ptb)?[\\/]+(?:local|leveldb)|CryptUnprotectData|[\\/]Local State\b", re.I),
    (HIGH, "can send data to a chat or upload site",
     r"discord(?:app)?\.com/api/(?:v\d+/)?webhooks|api\.telegram\.org|pastebin\.com/api|transfer\.sh|anonfiles|"
     r"\bngrok\b|webhook\.site|guilded\.gg/webhooks|webhook\.lewisakura\.moe|hooks\.hyra\.io", re.I),
    (HIGH, "runs downloaded text as code",
     r"(?:(?<![\w.:])load|_G\.load|\bloadstring)\s*\(\s*(?:game\s*:\s*HttpGet|http\.\w+|network\.\w+|\w*(?:response|body)\w*\b|\w+\.body\b)", re.I),
    (HIGH, "turns off protection",
     r"(?:Add|Set)-MpPreference|DisableRealtimeMonitoring|DisableAntiSpyware|\bWinDefend\b|advfirewall|"
     r"vssadmin\s+delete", re.I),
    (HIGH, "hides a command",
     r"-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{16,}|-w(?:indowstyle)?\s+hidden|-ex\w*\s+bypass", re.I),
    (HIGH, "registry or start-up",
     r"\bReg(?:Open|Set|Create|Query|Delete)(?:Key|Value)\w*|HKEY_\w+|CurrentVersion\\+Run|"
     r"Programs[\\/]+Startup", 0),
    (NOTE, "loads text from a paste site, which its owner can change at any time",
     r"(?:pastebin\.com|hastebin\.\w+|rentry\.\w+|paste\.ee|ghostbin\.\w+|controlc\.com)/[\w/]+", re.I),
    (NOTE, "runs a saved setting, a file or copied text as code",
     r"(?:(?<![\w.:])load|_G\.load|\bloadstring)\s*\(\s*(?:ui\.get|database\.read|readfile|files\.read|clipboard\.\w+)", 0),
    (NOTE, "puts its own machine code into the program", r"\bFlushInstructionCache\b", 0),
    (MEDIUM, "touches memory or other programs",
     r"VirtualAlloc(?:Ex)?\b|WriteProcessMemory|CreateRemoteThread|OpenProcess\b|CreateThread\b|LoadLibrary\w*|"
     r"NtCreate\w+|GetProcAddress|VirtualProtect\w*", 0),
    (MEDIUM, "reads or writes files directly",
     r"CreateFile[AW]\b|DeleteFile[AW]\b|FindFirstFile\w*|CopyFile[AW]\b|MoveFile\w*|GetTempPath\w*|"
     r"ReadFile\b|WriteFile\b|\bio\.open\b", 0),
    (MEDIUM, "keyboard or clipboard", r"GetAsyncKeyState|[cC]lipboard\w*", 0),
    (INFO, "uses the web", r"\bhttp\.(?:get|post|request|put)|\bnetwork\.(?:get|post)|websocket\w*|AsyncWebRequest", 0),
    (INFO, "runs text as code", r"\bloadstring\b|(?<![\w.:])load\s*\(|\bsetfenv\b|string\.dump", 0),
    (INFO, "calls native code", r"\bffi\.(?:cast|load|cdef)|vtable_bind|create_interface", 0),
)
_RUN = r"(?<![\w.:])(?:_G\.)?(?:load|loadstring|RunString(?:Ex)?|CompileString)\s*\(\s*"
#: A function whose own argument is run as code soon after: function(a, b) ... load(b)
_RUNS_ITS_ARGUMENT = (r"(?=\s*\(?(?:[^()]|\([^()]{0,200}\)){0,300}?\bfunction\s*\((?:\s*\w+\s*,){0,6}?\s*(\w+)\s*[,)]"
                      r"(?:(?!\bfunction\b)[\s\S]){0,500}?" + _RUN + r"\1\b)")
#: Only for Lua: the web functions, events and backdoors of Garry's Mod, FiveM and Roblox.
LUA_RULES = (
    (HIGH, "runs downloaded text as code",
     _RUN + r"(?:(?:syn|fluxus|http)\.request|http_request|request|(?:game|HttpService)\s*[:.]\s*\w*(?:HttpGet|GetAsync|RequestAsync)\w*)\b", 0),
    (HIGH, "runs downloaded text as code",
     r"\b(?:http\.(?:Fetch|Post|get|post|request)|HTTP|PerformHttpRequest\w*)\b" + _RUNS_ITS_ARGUMENT, 0),
    (HIGH, "runs text that others send as code",
     _RUN + r"net\.Read\w+|\b(?:RegisterNetEvent|RegisterServerEvent|AddEventHandler|net\.Receive|"
     r"On(?:Server|Client)Event\s*:\s*Connect)\b" + _RUNS_ITS_ARGUMENT, 0),
    (HIGH, "reads the Roblox login", r"\.ROBLOSECURITY\b", 0),
    (NOTE, "runs a saved setting, a file or copied text as code", _RUN + r"(?:io\.open|file\.Read|LoadResourceFile)\b", 0),
    (NOTE, "loads a Roblox module by its number, which its owner can change at any time", r"\brequire\s*\(?\s*\d{6,}", 0),
    (INFO, "uses the web",
     r"\bhttp\.(?:Fetch|Post)\b|\bPerformHttpRequest\w*|\bHttp(?:Get|Post)(?:Async)?\b|\bHttpService\b|\bhttp_request\b|\bsyn\.request\b", 0),
    (INFO, "runs text as code", r"\bRunString(?:Ex)?\b|\bCompileString\b", 0),
)
#: Only for scripts that Windows or another program runs, where these are the usual ways to fetch and start malware.
OTHER_RULES = (
    (HIGH, "downloads files",
     r"Net\.WebClient|Download(?:String|File|Data)\b|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|Start-BitsTransfer|"
     r"\bcurl(?:\.exe)?\s|\bwget\s|urlretrieve|XMLHTTP(?!Request)|ADODB\.Stream", re.I),
    (HIGH, "runs text as code", r"Invoke-Expression|\biex\b|(?<![.\w])(?:exec|eval)\s*\(|\bExecuteGlobal\b|FromBase64String", re.I),
    (NOTE, "starts programs or commands",
     r"Start-Process|WScript\.Shell|\bsubprocess\b|\bos\.system\b|child_process|\bstart\s+\"", re.I),
    (NOTE, "runs a program out of memory", r"\bAssembly\]?\s*(?:::|\.)\s*Load\s*\(", re.I),
    (NOTE, "deletes files", r"\bdel\s+/|\brmdir\s+/s|Remove-Item|shutil\.rmtree|\brd\s+/s", re.I),
)
#: Only for Python, as source and compiled. In compiled code every name stands on a line of its own.
PYTHON_RULES = (
    (HIGH, "reads saved passwords, cookies or tokens",
     r"\bwin32crypt\b|\bbrowser_?cookie3?\b|\bos_crypt\b|\bencrypted_key\b|(?m:^Local State$)", 0),
    (HIGH, "can record the screen, the camera or what you type",
     r"\bpynput\b|\bImageGrab\b|\bVideoCapture\b|\bsounddevice\b|\bpyHook\b|\bkeyboard\.(?:hook|on_press|read_key)", 0),
    (NOTE, "goes online", r"\brequests\b|\burllib\b|\baiohttp\b|\bhttpx\b|\bsocket\b", 0),
    (NOTE, "runs text as code", r"(?m:^(?:exec|eval)$)", 0),
)
PYTHON_RULES = tuple((level, name, re.compile(pattern, flags)) for level, name, pattern, flags in PYTHON_RULES)
#: Names that stand apart in compiled and protected code but belong together.
PAIRS = tuple(tuple(p.split(".")) for p in (
    "os.execute", "io.popen", "io.open", "os.remove", "string.dump", "http.get", "http.post", "http.request",
    "network.get", "network.post", "ffi.load", "ffi.cast", "ffi.cdef", "http.Fetch", "http.Post", "net.ReadString"))
#: The same for running what was just downloaded, where both names mean little else.
CHAINS = tuple((a, b, f"{a}(game:{b}") for a in ("loadstring", "load") for b in ("HttpGet", "HttpGetAsync"))
#: What makes a library module inside a program worth reading. Libraries often use the rest for good reasons.
STRONG = ("can send data to a chat or upload site", "reads saved passwords, cookies or tokens", "looks for logins or wallets",
          "can record the screen, the camera or what you type", "spies on the user", "hides a command",
          "turns off protection", "runs downloaded text as code")
#: Only for the texts of Java programs.
JAVA_RULES = (
    (HIGH, "can record the screen, the camera or what you type",
     r"java/awt/Robot\.createScreenCapture|\bjnativehook\b|com/github/sarxos/webcam", 0),
    (HIGH, "reads saved passwords, cookies or tokens", r"[cC]ryptUnprotectData|\bencrypted_key\b", 0),
    (HIGH, "reads the login of a game launcher", r"\blauncher_accounts\w*|\blauncher_profiles\.json|\bfunc_148254_d\b", 0),
    (NOTE, "starts programs or commands", r"java/lang/Runtime\.exec|java/lang/ProcessBuilder\.start", 0),
    (NOTE, "loads more code while it runs", r"java/net/URLClassLoader\.<init>|java/lang/ClassLoader\.defineClass", 0),
    (NOTE, "goes online", r"java/net/(?:URL\.open\w+|Socket\.<init>|http/HttpClient\.\w+)", 0),
)
#: Only for macros in Office files.
MACRO_RULES = (
    (HIGH, "starts programs", r"\bShell\s*\(|WScript\.Shell|Shell\.Application|Win32_Process\b", re.I),
    (HIGH, "calls Windows directly", r"\bDeclare\s+(?:PtrSafe\s+)?(?:Function|Sub)\s+\w+\s+Lib\b", re.I),
    (NOTE, "runs by itself when the file is opened",
     r"\bAuto_?(?:Open|Exec|Close)\b|\b(?:Document|Workbook)_(?:Open|Activate|BeforeClose|Close)\b", re.I),
)
#: Only for the parts of newer Office files.
DOCUMENT_RULES = (
    (HIGH, "loads a part of the document from elsewhere",
     r"<Relationship(?=[^>]*TargetMode=[\"']External)(?=[^>]*(?:attachedTemplate|oleObject|/frame|subDocument))[^>]*>", re.I),
    (HIGH, "starts programs", r"\bDDEAUTO\b|\bDDE\s+[\"\\]", 0),
)
OTHER_SCRIPTS = (".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".wsf", ".hta", ".js", ".jse", ".mjs", ".py", ".pyw", ".sh", ".vba")
LUA_RULES = tuple((level, name, re.compile(pattern, flags)) for level, name, pattern, flags in LUA_RULES)
OTHER_RULES = tuple((level, name, re.compile(pattern, flags)) for level, name, pattern, flags in OTHER_RULES)
RULES = tuple((level, name, re.compile(pattern, flags)) for level, name, pattern, flags in RULES)
JAVA_RULES = tuple((level, name, re.compile(pattern, flags)) for level, name, pattern, flags in JAVA_RULES)
MACRO_RULES = tuple((level, name, re.compile(pattern, flags)) for level, name, pattern, flags in MACRO_RULES)
DOCUMENT_RULES = tuple((level, name, re.compile(pattern, flags)) for level, name, pattern, flags in DOCUMENT_RULES)
_DOCUMENT = re.compile(r"(?:^|[ /])(?:word|xl|ppt|_rels)/[^>]*\.(?:rels|xml)$")
URL = re.compile(r"(?:https?|wss?)://[^\s'\"\\\]\)<>,;`]{3,200}", re.I)
_PAIR = re.compile(rb"\\(?:z\s*|.)", re.S)
_BASE64 = re.compile(rb"[A-Za-z0-9+/]{24,}={0,2}")
_HEX = re.compile(rb"(?<![0-9A-Za-z+/])(?:[0-9A-Fa-f]{2}){12,}(?![0-9A-Za-z+/])")
_JOIN = re.compile(rb"([\"'])\s*\.\.\s*\1")
_CHAR = re.compile(rb"\bchar\s*\(([\d\s,]{5,})\)")
_CDEF = re.compile(rb"\bcdef\s{0,20}\(?\s{0,20}(?=[\"\'\[])")
# with these a function can be reached without its name standing in the script
_BY_NAME = re.compile(rb"\bffi\s*\.\s*(?:load|C\s*\[)|GetProcAddress|LoadLibrary|GetModuleHandle")
_PACKED = re.compile(rb"[^\s\"']{3000,}")
_CODE = re.compile(rb"\b(?:function|return|local|end)\b")
MAX_NESTED = 6           # script inside a script inside a script ...
MAX_INNER = 20_000_000   # bytes of such scripts in one file


_CONTROL = bytes([*range(1, 9), *range(14, 32), 127])


class Report:
    def __init__(self):
        self.hits = {}        # (level, rule) -> Counter of matched text
        self.off = {}         # the same for code that is switched off (comments)
        self.declared = {}    # the same for functions that are named but, as far as one can see, never used
        self.urls = []
        self.text = ""        # everything that could be read, all layers together, without comments
        self.protectors = []  # unpack.Result objects
        self.blind = []       # why parts of the script could not be checked

    @property
    def mostly(self):
        """True when the parts that could not be checked are small."""
        return bool(self.blind) and all(r.complete or r.mostly for r in self.protectors) and \
            len(self.blind) == sum(not r.complete for r in self.protectors)

    @property
    def level(self):
        for level in (HIGH, NOTE, MEDIUM, INFO):
            if any(key[0] == level for key in self.hits):
                return level
        return None


def _text_in(data):
    """Bytes as text when they are readable, also as UTF-16."""
    if len(data) > 7 and not any(data[1:40:2]):
        data = data[::2]
    if data and sum(32 <= c < 127 or c in (9, 10, 13) for c in data) > 0.93 * len(data):
        return data.decode("latin-1")
    return None


def _decoded(source):
    """Text written as base64, as hexadecimal digits, as numbers or in pieces."""
    for match in _BASE64.finditer(source):
        raw = match[0].rstrip(b"=")
        try:
            yield tricks.readable(base64.b64decode(raw + b"=" * (-len(raw) % 4) if len(raw) % 4 != 1 else raw[:-1]))
        except (binascii.Error, ValueError):
            continue
    for match in _HEX.finditer(source):
        yield _text_in(bytes.fromhex(match[0].decode()))
    for match in _CHAR.finditer(source):
        numbers = [int(n) for n in match[1].split(b",") if n.strip().isdigit()]
        yield _text_in(bytes(n for n in numbers if n < 256))
    if _JOIN.search(source):
        # only the lines that changed, the others are searched anyway
        yield "\n".join(line.replace(b"\0", b"").decode("utf-8", "replace")
                        for line in _JOIN.sub(b"\0", source).split(b"\n") if b"\0" in line)


def _undone(code, ending, layers, side):
    """What shows once the tricks of a PowerShell, batch, VBScript or JavaScript file are undone."""
    language = tricks.LANGUAGES[ending]
    side.own = code.decode("utf-8", "replace")
    found = tricks.undo(side.own, language, side=side)
    for text in dict.fromkeys(layers[2:]):  # what was written as base64 and the like
        found += tricks.undo(text, "ps" if language == "bat" else language, side=side)
    return found + [text for piece in found for text in _decoded(piece.encode("utf-8", "replace")) if text]


def _with_escapes(source):
    """The part of a script that reads differently once escapes like ``\104`` are undone."""
    if b"\\z" in source:  # \\z joins lines, so do that before looking at them one by one
        source = _PAIR.sub(lambda m: b"\\z" if m[0][1:2] == b"z" else m[0], source)
    return b"\n".join(line for line in source.split(b"\n") if b"\\" in line)


def _layers(source):
    plain = unescape(_with_escapes(source))
    return [source.decode("utf-8", "replace"), plain.decode("utf-8", "replace"),
            *filter(None, _decoded(source)), *filter(None, _decoded(plain))]


def _must_have(tree):
    """Texts of which one has to stand in every match of a pattern, in small letters, or None when that is not known."""
    best, run = None, ""
    for kind, value in [*tree, (None, None)]:
        kind, here = str(kind), None
        if kind == "LITERAL":
            run += chr(value).lower()
            continue
        if kind == "BRANCH":
            parts = [_must_have(part) for part in value[1]]
            here = None if None in parts else {text for part in parts for text in part}
        elif kind == "SUBPATTERN":
            here = _must_have(value[-1])
        elif kind in ("MAX_REPEAT", "MIN_REPEAT") and value[0]:
            here = _must_have(value[2])
        for texts in ({run} if len(run) > 1 else None, here):
            if texts and (best is None or min(map(len, texts)) > min(map(len, best))):
                best = texts
        run = ""
    return best


def _reach(tree, texts):
    """How far into a match one of ``texts`` can start at most, or None when that is not known."""
    before, run, best = 0, "", None
    for item in [*tree, (None, None)]:
        kind, value = str(item[0]), item[1]
        if kind == "LITERAL":
            run += chr(value).lower()
            continue
        if run in texts and texts == {run}:
            return before
        before, run = before + len(run), ""
        inner = {"SUBPATTERN": lambda: [value[-1]], "BRANCH": lambda: value[1]}.get(kind)
        if inner and _must_have([item]) == texts:
            far = [_reach(part, _must_have(part)) for part in inner()]
            return None if None in far else before + max(far)
        width = 0 if kind == "None" else _parser.SubPattern(tree.state, [item]).getwidth()[1]
        if width > 60:
            return best
        before += width
    return best


_needed = {}
_far = {}
MAX_PLACES = 60_000    # above this, searching for the whole pattern is as fast
SHORT = 100_000        # and in shorter texts too


def _matches(pattern, text, small):
    """Everything that ``pattern`` finds. It is only tried around the texts that it needs, which gives the same."""
    texts = _needed[pattern]
    if pattern not in _far:
        _far[pattern] = _reach(_parser.parse(pattern.pattern, pattern.flags & ~re.UNICODE), texts) if texts else None
    far = _far[pattern]
    if far is None or len(text) != len(small) or len(text) < SHORT:
        return [m[0] for m in pattern.finditer(text)]
    places = set()
    for word in texts:
        at = small.find(word)
        while at >= 0:
            places.update(range(max(0, at - far), at + 1))
            if len(places) > MAX_PLACES:
                return [m[0] for m in pattern.finditer(text)]
            at = small.find(word, at + 1)
    found, end = [], 0
    for at in sorted(places):
        match = pattern.match(text, at) if at >= end else None
        if match:
            found.append(match[0])
            end = match.end()
    return found


def _can_match(pattern, small):
    """False when a pattern cannot match, as nothing that it needs is there. Much faster than searching for it."""
    if pattern not in _needed:
        _needed[pattern] = _must_have(_parser.parse(pattern.pattern, pattern.flags & ~re.UNICODE))
    texts = _needed[pattern]
    return texts is None or any(text in small for text in texts)


def _find(rules, text):
    found = {}
    # these two are the only signs outside of ASCII that count as a letter in it, whatever their size
    small = text.lower().replace("\u017f", "s").replace("\u212a", "k")
    for level, name, pattern in rules:
        if not _can_match(pattern, small):
            continue
        counter = collections.Counter(_matches(pattern, text, small))
        if counter:
            found.setdefault((level, name), collections.Counter()).update(counter)
    return found


def _is_script(text):
    return len(text) >= 24 and (len(_CODE.findall(text[:200_000])) >= 3 or b"loadstring" in text or b"RunString" in text)


def _lua(code, opened):
    """(layers, unpacked parts, what was left out) of plain Lua, also of the scripts that it carries inside."""
    layers, parts, left, waiting, seen, size = [], [], set(), [(code, opened, 0)], {code}, 0
    while waiting:
        code, opened, depth = waiting.pop(0)
        here = _layers(code)
        first = 2  # the script itself, as it is and without escapes
        pieces, whole = fold(code)
        if not whole:
            left.add("it puts together more text than this tool works out")
        if pieces:
            # apart, as each can be a script of its own; together, for the rules
            here += [p for p in pieces if len(p) > 200]
            here.append("\n".join(pieces))
            here += filter(None, _decoded(here[-1].encode("utf-8", "replace")))
        layers += here
        if depth:
            parts += opened
        for text in here[first:] + [t for result in opened for t in result.texts if len(t) > 200]:
            inner = text.encode("utf-8", "replace")
            if inner in seen or not _is_script(inner):
                continue
            seen.add(inner)
            size += len(inner)
            if depth == MAX_NESTED or size > MAX_INNER:
                left.add("it has more scripts packed inside each other than this tool opens")
                break
            inner = split_comments(inner)[0]
            waiting.append((inner, unpack(inner), depth + 1))
    return layers, parts, sorted(left)


def _without_cdef(code):
    """The code without what it declares for native use, or None when it declares nothing."""
    places = [m.end() for m in _CDEF.finditer(code)]
    if not places:
        return None
    ends = {start: end for start, end, _ in literals(code)}
    parts, last = [], 0
    for place in places:
        if place >= last and place in ends:
            parts += (code[last:place], b" ")
            last = ends[place]
    return b"".join([*parts, code[last:]]) if parts else None


def _urls(text):
    """All web addresses. The key in a webhook address is hidden: whoever has it can post there."""
    return sorted({re.sub(r"(webhooks/\d+/)[\w-]+", r"\1(key hidden)", m[0].rstrip(".")) for m in URL.finditer(text)})


def _unknown_packing(code):
    """Size of the long unreadable data in a script that no unpacker knows, or 0 if it is not much."""
    if len(_CODE.findall(code[:200_000])) + len(_CODE.findall(code[-200_000:])) < 3:
        return 0  # settings, not a script
    size = 0
    for match in _PACKED.finditer(code):
        run = match[0]
        if files.entropy(run[:20_000]) < 3.5:
            continue  # hexadecimal has 4, long rows of the same thing less
        if _CODE.search(run) or run.count(b"(") > len(run) // 100:
            continue  # code without spaces
        try:
            start = base64.b64decode(run[:run.find(b"=") if b"=" in run else None][:400])
        except (binascii.Error, ValueError):
            start = b""
        if files.kind(start) not in ("text", "binary") or start[:3] == b"\xff\xd8\xff" or _text_in(start):
            continue
        size += len(run)
    return size if size > 0.3 * len(code) else 0


def _is_noise(data):
    """Encrypted data has about 10% control bytes. In 2,042 real scripts it was never more than 0.1%."""
    signs = len(data) - len(data.translate(None, _CONTROL))
    return signs >= 16 and signs > len(data) * 0.03


def scan(source, name=""):
    """Check one script, including whatever ``unpack`` can open inside it. ``name`` tells the language."""
    report = Report()
    codec = files.utf16(source)
    if codec:
        source = source.decode(codec, "replace").encode("utf-8", "replace")
    sort = files.kind(source)
    ending = os.path.splitext(name.lower())[1]
    snake = sort == "PYTHON BYTECODE" or ending in (".py", ".pyw")
    java = name.endswith(files.JAVA)
    document = bool(_DOCUMENT.search(name))
    other = snake or java or document or ending in OTHER_SCRIPTS
    opened, undone, locked = unpack(source, name), [], ""
    if sort in (*files.COMPILED_LUA, "PYTHON BYTECODE"):
        code, comments, layers = b"", b"", []
    else:
        code, comments = (source, b"") if other else split_comments(source)
        if other:
            layers = _layers(code)
            if ending in tricks.LANGUAGES:
                side = tricks.Side()
                undone = _undone(code, ending, layers, side)
                layers += undone
                report.blind += side.trouble
                locked = "\n".join(side.locked)
                opened += [hidden_program(data, "in packed data") for data in side.files if files.kind(data) in PROGRAMS]
        else:
            layers, inner, left = _lua(code, opened)
            report.blind += left
            for result in inner:
                result.label += ", in a script inside this one"
            opened = opened + inner
    undone = "\n".join(undone)
    own = len(layers)
    for result in opened:
        report.protectors.append(result)
        layers.append("\n".join(result.texts))
        for texts in result.functions:
            here = set(texts)
            layers.extend(f"{a}.{b}" for a, b in PAIRS if a in here and b in here)
            layers.extend(text for a, b, text in CHAINS if a in here and b in here)
        if not result.complete:
            report.blind.append(f"{result.protector}: " + (
                "nearly all of its text was read, but not the order of its steps" if result.mostly
                else "only partly readable"))
    if all(r.protector in PARTS for r in report.protectors) and not other:
        size = _unknown_packing(code)
        if size:
            report.blind.append(f"{size // 1000} KB of packed data that this tool does not know")
    if sort == "text" and not report.protectors and _is_noise(source):
        report.blind.append("it looks like encrypted or packed data and not like a script")
    text = report.text = "\n".join(layers)
    rules = RULES + JAVA_RULES if java else RULES + DOCUMENT_RULES if document else \
        RULES + OTHER_RULES if other else RULES + LUA_RULES
    if ending == ".vba":
        rules += MACRO_RULES
    if snake:
        rules += PYTHON_RULES
    report.hits = _find(rules, text)
    if any(result.protector == "Hidden file" and files.kind(result.data) in PROGRAMS for result in opened):
        report.hits[HIGH, "has a program hidden inside"] = collections.Counter(["Hidden file"])
    secret = [(rule, found) for (level, rule), found in _find(rules, locked).items() if level in (HIGH, NOTE)] if locked else []
    if secret:
        report.hits[HIGH, "hides commands with encryption"] = sum((found for _, found in secret), collections.Counter())
    if undone:
        plain = "".join(code.decode("utf-8", "replace").lower().split())
        hidden = collections.Counter({word: count for (level, _), words in _find(rules, undone).items() if level == HIGH
                                      for word, count in words.items() if "".join(word.lower().split()) not in plain})
        if hidden:
            report.hits[HIGH, "takes its commands apart to hide them"] = hidden
    if java or ending in (".js", ".mjs"):
        # everyday names there: the storage of a web page, and Java's own way to spell a function
        for key in list(report.hits):
            for word in [w for w in report.hits[key] if w in ("localStorage", "LocalStorage", "createProcess")]:
                del report.hits[key][word]
            if not report.hits[key]:
                del report.hits[key]
    if files.MODULE in name:
        report.hits = {(NOTE if level == HIGH and rule not in STRONG else level, rule): found
                       for (level, rule), found in report.hits.items()}
    if snake and any(r.protector == "Packed code" for r in report.protectors):
        report.hits[HIGH, "hides its own code in packed data"] = collections.Counter(["Packed code"])
    if comments:
        report.off = {key: hits for key, hits in _find(rules, "\n".join(_layers(comments))).items()
                      if key[0] in (HIGH, NOTE) and not set(hits) <= set(report.hits.get(key, ()))}
    rest = _without_cdef(code) if report.level == HIGH and not report.blind and not _BY_NAME.search(code) else None
    if rest is not None:
        used = _find(rules, "\n".join((_layers(rest) if other else _lua(rest, [])[0]) + layers[own:]))
        for key in [k for k in report.hits if k[0] == HIGH and k not in used]:
            report.declared[key] = report.hits.pop(key)
    report.urls = _urls(text)
    return report


def _packed_texts(data):
    """Texts of an installer that do not stand openly in the file."""
    return [text for sort, found in carriers.inside(data) if sort == "nsis" for text in found.texts]


def shortcut_reasons(command):
    """What stands out in the command of a shortcut."""
    return _find([rule for rule in RULES + OTHER_RULES if rule[0] in (HIGH, NOTE)], command)


def scan_program(data):
    """Search the text inside a program, DLL, shortcut or installer."""
    report = Report()
    report.text = "\n".join(program_texts(data) + _packed_texts(data))
    report.hits = {key: hits for key, hits in _find(RULES, report.text).items() if key[0] == HIGH}
    report.urls = _urls(report.text)
    return report
