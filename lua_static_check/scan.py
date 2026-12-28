"""Search scripts for things a harmless script rarely needs."""
import base64
import binascii
import collections
import re

from .luatext import unescape
from .unpack import unpack

HIGH, MEDIUM, INFO = "HIGH", "MEDIUM", "INFO"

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
     r"discord(?:canary|ptb)?[\\/]+(?:local|leveldb)", re.I),
    (HIGH, "sends data to a chat or paste site",
     r"discord(?:app)?\.com/api/webhooks|api\.telegram\.org|pastebin\.com|hastebin|transfer\.sh|anonfiles|\bngrok\b", re.I),
    (HIGH, "registry or start-up",
     r"\bReg(?:Open|Set|Create|Query|Delete)(?:Key|Value)\w*|HKEY_\w+|CurrentVersion\\+Run", 0),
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
RULES = tuple((level, name, re.compile(pattern, flags)) for level, name, pattern, flags in RULES)
URL = re.compile(r"(?:https?|wss?)://[^\s'\"\\\]\)<>,;`]{3,200}", re.I)
_PAIR = re.compile(rb"\\(?:z\s*|.)", re.S)
_BASE64 = re.compile(rb"[A-Za-z0-9+/]{24,}={0,2}")


class Report:
    def __init__(self):
        self.hits = {}        # (level, rule) -> Counter of matched text
        self.urls = []
        self.text = ""        # everything that could be read, all layers together
        self.protectors = []  # unpack.Result objects
        self.blind = []       # why parts of the script could not be checked

    @property
    def mostly(self):
        """True when the parts that could not be checked are small."""
        return bool(self.blind) and all(r.complete or r.mostly for r in self.protectors) and \
            len(self.blind) == sum(not r.complete for r in self.protectors)

    @property
    def level(self):
        for level in (HIGH, MEDIUM, INFO):
            if any(key[0] == level for key in self.hits):
                return level
        return None


def _decoded_base64(source):
    for match in _BASE64.finditer(source):
        raw = match[0].rstrip(b"=")
        try:
            data = base64.b64decode(raw[:len(raw) // 4 * 4])
        except (binascii.Error, ValueError):
            continue
        if data and sum(32 <= c < 127 or c in (9, 10, 13) for c in data) > 0.93 * len(data):
            yield data.decode("latin-1")


def _with_escapes(source):
    """The part of a script that reads differently once escapes like ``\\104`` are undone."""
    if b"\\z" in source:  # \\z joins lines, so do that before looking at them one by one
        source = _PAIR.sub(lambda m: b"\\z" if m[0][1:2] == b"z" else m[0], source)
    return b"\n".join(line for line in source.split(b"\n") if b"\\" in line)


def scan(source):
    """Check one script, including whatever ``unpack`` can open inside it."""
    report = Report()
    layers = [source.decode("utf-8", "replace"), unescape(_with_escapes(source)).decode("utf-8", "replace")]
    layers.extend(_decoded_base64(source))
    for result in unpack(source):
        report.protectors.append(result)
        layers.append("\n".join(result.texts))
        if not result.complete:
            report.blind.append(f"{result.protector}: " + (
                "nearly all of its text was read, but not the order of its steps" if result.mostly
                else "only partly readable"))
    if source[:4] == b"\x1bLua" or source[:3] == b"\x1bLJ":
        report.blind.append("compiled Lua: only its text was searched")
    text = report.text = "\n".join(layers)
    for level, name, pattern in RULES:
        counter = collections.Counter(m[0] for m in pattern.finditer(text))
        if counter:
            report.hits[level, name] = counter
    report.urls = sorted({m[0].rstrip(".") for m in URL.finditer(text)})
    return report
