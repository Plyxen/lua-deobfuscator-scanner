"""Write a report in plain words about what a script can do. It never contains the script's code."""
import collections
import concurrent.futures
import os
import re

from . import carriers, files, python, scan as scanner
from .luatext import safe
from .pe import PE, SMALLER, NotPE

# (heading, what it means, names that show it)
ABILITIES = tuple((name, meaning, re.compile(pattern)) for name, meaning, pattern in (
    ("Starts programs", "can run other programs on the PC",
     r"\b(?:CreateProcess[AW]?|ShellExecute(?:Ex)?[AW]?|WinExec)\b|\bos\.execute\b|\bio\.popen\b|"
     r"\bjava/lang/(?:Runtime\.exec|ProcessBuilder\.start)\b|"
     r"(?i:\b(?:powershell|cmd\.exe|mshta|rundll32|regsvr32|wscript|cscript|bitsadmin|certutil|schtasks)\b)"),
    ("Goes online", "can download or send data",
     r"\bURLDownloadTo\w+|\bInternet(?:Open|ReadFile)\w*|\bWinHttp\w+|\b(?:urlmon|wininet|winhttp|ws2_32)\b|"
     r"\bgamesense/(?:http|websockets)\b|\bhttp\.(?:get|post|request|put)\b|\bnetwork\.(?:get|post)\b|"
     r"\bhttp\.(?:Fetch|Post)\b|\bPerformHttpRequest\w*|\bHttp(?:Get|Post)(?:Async)?\b|\bhttp_request\b|\bsyn\.request\b|"
     r"\bjava/net/(?:URL|Socket|http/HttpClient)\.|\bAsyncWebRequest\b|\bwebsockets?\b"),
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
    ("Runs text as code", "can build and run new code while it runs", r"\bloadstring\b|(?<![\w.:])load\s*\(|(?m:^load$)|\bRunString(?:Ex)?\b|\bCompileString\b"),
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


READ, PROGRAM, UNREADABLE, NOTE, SMALL, FINE = VERDICTS = (
    "READ IT FIRST", "PROGRAM, not a script", "Not fully readable", "Nothing bad found, read the note",
    "Nothing bad found, small parts unread", "Nothing bad found")
PROGRAMS = ("WINDOWS PROGRAM", "LINUX PROGRAM", "SHORTCUT", "MSI INSTALLER")


#: Files with these endings are named when they hold unknown data.
SCRIPTS = (".lua", ".ljbc", ".luac", ".txt", *scanner.OTHER_SCRIPTS)  # scripts are often shared as .txt


def verdict(report):
    if report.level == scanner.HIGH:
        return READ
    if report.blind and not report.mostly:
        return UNREADABLE
    if report.level == scanner.NOTE:
        return NOTE
    return SMALL if report.blind else FINE


def reasons(hits, *levels):
    """Findings as short Markdown texts."""
    return [f"{rule} ({_some(found, 4)})" for (level, rule), found in hits.items() if level in levels]


def _python(data):
    """Markdown lines about the Python code in a program made with PyInstaller."""
    try:
        archive = python.pyinstaller(data)
    except python.Damaged as error:
        return [f"- **Not checked:** {error}"]
    if not archive:
        return []
    lines = [f"- **Made from Python** {archive.python[0]}.{archive.python[1]} with PyInstaller: "
             f"{len(archive.scripts)} own script{'' if len(archive.scripts) == 1 else 's'} (listed apart), "
             f"{len(archive.modules)} modules. Judge it by its own scripts first."]
    own = {name.split(".")[0] for name, _ in archive.own_modules()}
    if own:
        lines.append(f"- **Modules that are not from Python or a well-known package:** {_some(sorted(own), 30)}")
    hits = {}
    for name, body in archive.modules:
        text = body.decode("latin-1")
        for level, rule, pattern in scanner.RULES:
            if rule in ("can send data to a chat or upload site", "looks for logins or wallets") and pattern.search(text):
                hits.setdefault(rule, []).append(name)
    lines += [f"- **In its modules,** {rule}: {_some(found, 6)}" for rule, found in hits.items()]
    return lines


def _shortcut(data):
    try:
        found = carriers.shortcut(data)
    except carriers.Damaged as error:
        return [f"- **Not checked:** damaged shortcut, {error}"]
    # spaces are a trick to push the real command out of sight
    command = " ".join(f"{found.get('target', '')} {found.get('arguments', '')}".split())
    lines = [f"- **Starts:** {_code(command, 600)}"] if command else ["- **Not checked:** it does not say what it starts"]
    lines += [f"- **Reason to look:** {reason}" for reason in
              reasons(scanner.shortcut_reasons(command), scanner.HIGH, scanner.NOTE)]
    if len(found.get("arguments", "")) > 260:
        lines.append("- **Reason to look:** the command is longer than Windows shows in the properties")
    return lines


def _msi(data):
    try:
        steps = list(carriers.Msi(carriers.Ole(data)).steps())
    except carriers.Damaged as error:
        return [f"- **Not checked:** {error}"]
    words = {"program": "Starts while installing", "dll": "Calls a DLL while installing"}
    grouped = {}
    for sort, text in steps:
        grouped.setdefault(words.get(sort, "Runs a script while installing"), []).append(text)
    return ["- Windows installer. Its files are listed apart."] + \
        [f"- **{heading}:** {_some(texts, 12)}" for heading, texts in grouped.items()]


def _program(data):
    """Markdown lines about a program, DLL, shortcut or installer."""
    sort = files.kind(data)
    lines = _shortcut(data) if sort == "SHORTCUT" else _msi(data) if sort == "MSI INSTALLER" else []
    if any(kind == "nsis" for kind, _ in carriers.inside(data)):
        lines.append("- Installer made with NSIS. Its files are listed apart.")
    try:
        image = PE(data)
    except NotPE:
        pass
    else:
        lines.append(f"- {image.bits}-bit {'DLL' if image.is_dll else 'program'}{', made for .NET' if image.is_dotnet() else ''}")
        for shield in image.protection():
            lines.append(f"- **Packed with {shield}** to make it smaller. This list can be incomplete." if shield in SMALLER else
                         f"- **Protected with {shield}**, which hides what the code does: treat it as NOT checked.")
        net = image.dotnet()
        if image.is_dotnet() and not net:
            lines.append("- **Not checked:** its .NET tables are damaged, which some protections do on purpose")
        packed = [name for name, _ in net.resources if name.lower().startswith("costura.")] if net else []
        if packed:
            lines.append(f"- **Libraries packed inside with Costura**, not checked one by one: {_some(packed, 12)}")
        if net and net.scrambled():
            lines.append("- **Its names were scrambled**, which hides what its own code does")
        lines += [f"- **{label.capitalize()}:** {_some(hits)}" for label, hits in image.abilities()]
        packed = [name for name, _, value in image.section_entropy() if value > 7.2]
        if packed:
            lines.append(f"- **Maybe packed or encrypted**, so this list can be incomplete: {_some(packed)}")
    lines += _python(data)
    found = scanner.scan_program(data)
    lines += [f"- **In its text:** {reason}" for reason in reasons(found.hits, scanner.HIGH)]
    if found.urls:
        lines.append(f"- **Web addresses:** {_some(found.urls, 10)}")
    return lines or ["- Nothing special was found in it."]


def describe(name, data):
    """Return (verdict, headings, Markdown lines, reasons) for one file."""
    if files.kind(data) in PROGRAMS:
        lines = _program(data)
        return PROGRAM, [], [f"## {_code(name, 200)}", "", f"**{PROGRAM}** ({files.kind(data).lower()})", "",
                             *lines, ""], []
    if files.kind(data) == "OFFICE FILE":
        try:
            count = len(carriers.macros(carriers.Ole(data))[0])
        except carriers.Damaged:
            count = 0
        note = [f"has {count} macros, which are listed apart"] if count else []
        lines = [f"- **Good to know:** {n}" for n in note] or ["- No macros were found in it."]
        result = NOTE if count else FINE
        return result, [], [f"## {_code(name, 200)}", "", f"**{result}** (Office file)", "", *lines, ""], note
    report = scanner.scan(data, name)
    found = abilities(report.text)
    why, notes = reasons(report.hits, scanner.HIGH), reasons(report.hits, scanner.NOTE)
    lines = [f"## {_code(name, 200)}", "", f"**{verdict(report)}**", ""]
    lines += [f"- **Why:** {reason}" for reason in why]
    lines += [f"- **Good to know:** {reason}" for reason in notes]
    lines += [f"- **Switched off**, only in comments: {reason}"
              for reason in reasons(report.off, scanner.HIGH, scanner.NOTE)]
    lines += [f"- **Named but not used**, as far as the text shows: {reason}"
              for reason in reasons(report.declared, scanner.HIGH)]
    for result in report.protectors:
        opened = "all of its text was opened" if result.complete else \
            "nearly all of its text was opened" if result.mostly else "only partly opened"
        what = {"Hidden file": "Hidden file inside", "Scrambled text": "Scrambled text",
                "Packed code": "Packed code inside"}.get(result.protector)
        what = what or (safe(result.protector) if result.protector.startswith("Compiled")
                        else f"Packed with {_code(result.protector)}")
        lines.append(f"- **{what}** ({_code(result.label)}): {opened}, "
                     f"{len(result.texts)} text{'' if len(result.texts) == 1 else 's'}")
        if result.protector == "Hidden file" and files.kind(result.data) in PROGRAMS:
            lines += ["  " + line for line in _program(result.data)]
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
        rows, parts = [], sum(map(bool, result.functions))
        for number, texts in enumerate(result.functions):
            hits = abilities("\n".join(texts))
            if hits:
                part = result.names[number] if result.names else number
                rows.append(f"| {part} | {', '.join(hits)} | {_some(sorted(set().union(*hits.values())), 6)} |")
        if rows:
            lines += ["", f"**Where in the {_code(result.protector)} part** "
                      f"({parts} parts with text, only the ones that matter)", "",
                      "| Function | Ability | Found |", "|---|---|---|"] + rows
    return verdict(report), list(found), lines + [""], why + notes


Checked = collections.namedtuple("Checked", "name verdict headings lines reasons")


def _describe(item):
    return Checked(item[0], *describe(*item))


def in_parallel(function, items, jobs=None):
    """``[function(item) ...]`` for (name, data) items, in several processes when that is worth it."""
    jobs = jobs or min(4, max(1, (os.cpu_count() or 2) // 2))
    if jobs < 2 or sum(len(data) for _, data in items) < 3_000_000:
        return [function(item) for item in items]
    # the big ones first, so that no process is left with a long one at the end
    order = sorted(range(len(items)), key=lambda i: -len(items[i][1]))
    with concurrent.futures.ProcessPoolExecutor(jobs) as pool:
        done = dict(zip(order, pool.map(function, [items[i] for i in order])))
    return [done[i] for i in range(len(items))]


def check(path, jobs=None):
    """Check every file below ``path``. Returns (list of Checked, worst first, and files that could not be read)."""
    todo, seen, skipped = [], set(), []
    for entry in files.walk(path):
        if entry.problem:
            skipped.append(entry)
            continue
        sort = files.kind(entry.data)
        if sort == "binary" and entry.name.lower().endswith(SCRIPTS):
            skipped.append(files.Entry(entry.name, problem="unknown binary data, NOT CHECKED"))
        if sort == "binary" or sort in files.NOT_SCRIPTS and sort not in (*PROGRAMS, "OFFICE FILE") or entry.sha256 in seen:
            continue
        seen.add(entry.sha256)
        todo.append((entry.name, entry.data))
    return sorted(in_parallel(_describe, todo, jobs), key=lambda c: VERDICTS.index(c.verdict)), skipped


def write(path, jobs=None):
    """Return a Markdown report about every script and program below ``path``."""
    checked, skipped = check(path, jobs)
    counts = collections.Counter(c.verdict for c in checked)
    out = ["# Script report", "",
           "Made by lua-deobfuscator-scanner by reading only. Nothing was run.", "",
           "- **A name in this report means the script contains it**, not that it is malware. "
           "Code that is switched off is listed apart.",
           "- **\"Nothing bad found\" is not a guarantee.** Text that is still packed cannot be checked.", "",
           "| Result | Files |", "|---|---|"]
    out += [f"| {v} | {counts[v]} |" for v in VERDICTS if counts[v]]
    out += [f"| **Total** | {len(checked)} |", "", "| Script | Result | What it can do |", "|---|---|---|"]
    out += [f"| {_code(c.name, 200)} | {c.verdict} | {', '.join(c.headings) or '-'} |" for c in checked] + [""]
    unread = [e for e in skipped if not e.same_as]
    if unread:
        out += ["## Not checked", ""] + [f"- {_code(e.name, 200)}: {safe(e.problem)}" for e in unread] + [""]
    if len(unread) < len(skipped):
        out += ["## Locked, but checked through a copy", ""]
        out += [f"- {_code(e.name, 200)}: same size and checksum as {_code(e.same_as, 200)}" for e in skipped if e.same_as]
        out.append("")
    return "\n".join(out + [line for c in checked for line in c.lines]), len(checked)
