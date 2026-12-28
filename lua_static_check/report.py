"""Write a report in plain words about what a script can do. It never contains the script's code."""
import collections
import re

from . import files, scan as scanner
from .luatext import safe

# (heading, what it means, names that show it)
ABILITIES = tuple((name, meaning, re.compile(pattern)) for name, meaning, pattern in (
    ("Starts programs", "can run other programs on the PC",
     r"\b(?:CreateProcess[AW]?|ShellExecute(?:Ex)?[AW]?|WinExec)\b|\bos\.execute\b|\bio\.popen\b|"
     r"(?i:\b(?:powershell|cmd\.exe|mshta|rundll32|regsvr32|wscript|cscript|bitsadmin|certutil|schtasks)\b)"),
    ("Goes online", "can download or send data",
     r"\bURLDownloadTo\w+|\bInternet(?:Open|ReadFile)\w*|\bWinHttp\w+|\b(?:urlmon|wininet|winhttp|ws2_32)\b|"
     r"\bgamesense/(?:http|websockets)\b|\bhttp\.(?:get|post|request|put)\b|\bnetwork\.(?:get|post)\b|"
     r"\bAsyncWebRequest\b|\bwebsockets?\b"),
    ("Opens links", "can open pages in the browser",
     r"\bOpenExternalBrowserURL\b|\bSteamOverlayAPI\b|\bopen_?url\b"),
    ("Files", "can read, write or delete files",
     r"\b(?:readfile|writefile|create_directory|remove_file)\b|\bio\.open\b|\bos\.(?:remove|rename)\b|"
     r"\b(?:Create|Delete|Copy|Move)File\w*|\bFindFirstFile\w*|\bGetTempPath\w*|\bfilesystem_stdio\b"),
    ("Registry or start-up", "can change Windows settings or start with Windows",
     r"\bReg(?:Open|Set|Create|Query|Delete)(?:Key|Value)\w*|\bHKEY_\w+|CurrentVersion\\+Run"),
    ("Clipboard", "can read or replace what you copied", r"\w{0,40}[cC]lipboard\w{0,40}"),
    ("Keyboard", "can see which keys are pressed", r"\bGetAsyncKeyState\b|\bSetWindowsHook\w*|\bkey_state\b"),
    ("Logins or wallets", "names places where logins or wallets are kept",
     r"(?i:\bssfn|\bloginusers\b|\bLogin Data\b|\bleveldb\b|\bmetamask\b|\bwallet\b)"),
    ("Who you are", "can read your name, Steam ID or PC details",
     r"\b(?:get_)?steam_?(?:id)?(?:3|64)\b|\besteamid\w*|\busername\b|\bGetComputerName\w*|\bGetUserName\w*|"
     r"\bGetVolumeInformation\w*|\bGetAdaptersInfo\b|(?i:\bhwid\b)"),
    ("Chat and console", "can type chat messages or console commands for you",
     r"\bclient\.exec\b|\bconsole\.execute\w*|\bclientexec\b|\bsay(?:_team)? "),
    ("Saved settings", "keeps its own settings between games", r"\bdatabase\.(?:read|write)\b|(?m:^database$)"),
    ("Native code", "can call Windows or the game directly, past the normal Lua limits",
     r"\bffi\.(?:cast|load|cdef|C)\b|(?m:^ffi$)|\bvtable_\w+|\bcreate_interface\b"),
    ("Memory", "can change memory or other programs",
     r"\bVirtual(?:Alloc|Protect)\w*|\bWriteProcessMemory\b|\bCreateRemoteThread\b|\bOpenProcess\b"),
    ("Runs text as code", "can build and run new code while it runs", r"\bloadstring\b|(?<![\w.:])load\s*\(|(?m:^load$)"),
))
_ENDING = re.compile(
    r"(?<=[\w-])\.(?:exe|dll|bat|cmd|ps1|vbs|scr|msi|zip|rar|txt|cfg|json|ini|wav|mp3|png|jpg|svg|ttf|lua)\b", re.I)
_START = re.compile(r"[\w./\\:%~-]*$")
_RUNS = re.compile(r"\.(?:exe|bat|cmd|ps1|vbs|scr|msi)$", re.I)


def _code(text, limit=100):
    """Untrusted text as Markdown code, so it cannot add links, pictures or table cells."""
    return "`" + safe(text, limit).replace("`", "'").replace("|", "/") + "`"


def _some(items, most=8):
    items = list(items)
    extra = f" and {len(items) - most} more" if len(items) > most else ""
    return ", ".join(_code(i) for i in items[:most]) + extra


def file_names(text):
    """Everything that looks like a file name with a known ending."""
    names = {_START.search(text[max(0, m.start() - 80):m.start()])[0] + m[0] for m in _ENDING.finditer(text)}
    return sorted(names, key=lambda name: (name.lower(), name))


def abilities(text):
    """{heading: Counter of the names that were found}"""
    found = {}
    for name, _, pattern in ABILITIES:
        hits = collections.Counter(m[0].strip() for m in pattern.finditer(text))
        if hits:
            found[name] = hits
    return found


def verdict(report):
    if report.level == scanner.HIGH:
        return "READ IT FIRST"
    if report.mostly:
        return "Nothing bad found, small parts unread"
    if report.blind:
        return "Not fully readable"
    return "Nothing bad found"


def describe(name, data):
    """Return (verdict, headings, Markdown lines) for one script."""
    report = scanner.scan(data)
    found = abilities(report.text)
    lines = [f"## {_code(name, 200)}", "", f"**{verdict(report)}**", ""]
    if report.level == scanner.HIGH:
        rules = [f"{rule} ({_some(hits, 4)})" for (level, rule), hits in report.hits.items() if level == scanner.HIGH]
        lines += [f"- **Why:** {'; '.join(rules)}"]
    for result in report.protectors:
        opened = "all of its text was opened" if result.complete else \
            "nearly all of its text was opened" if result.mostly else "only partly opened"
        what = "Hidden file inside" if result.protector == "Hidden file" else f"Packed with {_code(result.protector)}"
        lines.append(f"- **{what}** ({_code(result.label)}): {opened}, "
                     f"{len(result.texts)} text{'' if len(result.texts) == 1 else 's'}")
    for reason in dict.fromkeys(report.blind):
        lines.append(f"- **Not checked:** {safe(reason)}")

    if report.blind and not report.mostly:
        lines.append("- **The lists below are incomplete.** The packed part can do more than what is shown here.")

    lines += ["", "**What it can do**", ""]
    for heading, meaning, _ in ABILITIES:
        if heading in found:
            lines.append(f"- **{heading}:** {meaning}. Found: {_some(sorted(found[heading]))}")
    if not found:
        lines.append("- None of the abilities this tool looks for were found.")
    if report.urls:
        lines += ["", "**Web addresses**", ""] + [f"- {_code(u, 200)}" for u in report.urls[:30]]
        if len(report.urls) > 30:
            lines.append(f"- and {len(report.urls) - 30} more")
    direct = [u for u in report.urls if _ENDING.search(u) or "/raw/" in u or "//raw." in u or "//cdn." in u]
    if direct:
        lines += ["", f"**Points straight at a file, so probably a download:** {_some(direct, 12)}"]
    # addresses are listed above, so do not list their last part again as a file
    names = file_names(scanner.URL.sub(" ", report.text))
    if names:
        programs = [n for n in names if _RUNS.search(n)]
        lines += ["", "**File names in it**", ""]
        if programs:
            lines.append(f"- **Programs or batch files:** {_some(programs, 20)}")
        others = [n for n in names if n not in programs]
        if others:
            lines.append(f"- Other: {_some(others, 20)}")

    for result in report.protectors:
        rows = []
        for number, texts in enumerate(result.functions):
            hits = abilities("\n".join(texts))
            if hits:
                part = result.names[number] if result.names else number
                rows.append(f"| {part} | {', '.join(hits)} | {_some(sorted(set().union(*hits.values())), 6)} |")
        if rows:
            lines += ["", f"**Where in the {_code(result.protector)} part** "
                      + ("" if result.names else f" ({len(result.functions)} functions, only the ones that matter)"), "",
                      f"| {'Part' if result.names else 'Function'} | Ability | Found |", "|---|---|---|"] + rows
    return verdict(report), list(found), lines + [""]


def write(path):
    """Return a Markdown report about every script below ``path``."""
    table, details, seen, skipped = [], [], set(), []
    for entry in files.walk(path):
        if entry.problem:
            skipped.append((entry.name, entry.problem))
            continue
        sort = files.kind(entry.data)
        if sort in ("rar", "7z") or sort in files.ODD and sort in files.NOT_SCRIPTS:
            skipped.append((entry.name, f"this is a {sort.lower()}, not a script"))
            continue
        if sort in files.NOT_SCRIPTS or sort == "binary" or entry.sha256 in seen:
            continue
        seen.add(entry.sha256)
        result, headings, lines = describe(entry.name, entry.data)
        table.append(f"| {_code(entry.name, 200)} | {result} | {', '.join(headings) or '-'} |")
        details += lines
    out = ["# Script report", "",
           "Made by lua-static-check by reading only. Nothing was run.", "",
           "- **A name in this report means the script contains it**, not that it uses it or that it is malware. "
           "Code that is switched off counts too.",
           "- **\"Nothing bad found\" is not a guarantee.** Text that is still packed cannot be checked.", "",
           "| Script | Result | What it can do |", "|---|---|---|"] + table + [""]
    if skipped:
        out += ["## Not checked", ""] + [f"- {_code(n, 200)}: {safe(p)}" for n, p in skipped] + [""]
    return "\n".join(out + details), len(table)
