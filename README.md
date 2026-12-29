# lua-deobfuscator-scanner

A Lua deobfuscator and malware scanner. It opens protected scripts (Luraph, IronBrew, Prometheus and more) and checks
them for signs of a RAT, stealer or backdoor, **without running them**. You get the texts of a script and what it can do,
not its original source code.

It is made for Lua, plain or compiled, and for programs made from Python. It also looks at PowerShell, batch, VBS and
JavaScript files, Java programs, Office macros, shortcuts, installers, other programs, DLLs and archives.

It is plain Python with no other packages needed. Its older names are `lua-decode-check` (up to version 0.12.0) and
`lua-static-check` (up to version 0.7.0).

## Use

Needs Python 3.9 or newer.

**Without typing:** drop files or folders on `Drop files here.py`. A window shows the result and can save a full
report in the folder `out`. This needs Python from python.org, which lets Windows drop files on `.py` files.

**With commands**, from this folder:

```
python -m lua_deobfuscator_scanner <folders or files>
```

That checks everything and shows only what needs a look. The other commands:

```
python -m lua_deobfuscator_scanner report <folder or file> [-o <new file.md>]
python -m lua_deobfuscator_scanner decode <folder or file> [-o <new folder>]
python -m lua_deobfuscator_scanner show   <folder or file> "<search pattern>"
python -m lua_deobfuscator_scanner scan   <folder or file> [--all]
python -m lua_deobfuscator_scanner compare <old file or folder> <new file or folder>
python -m lua_deobfuscator_scanner watch  [<folder>]
python -m lua_deobfuscator_scanner list   <folder or file>
python -m lua_deobfuscator_scanner unpack <script> [-o <new folder>]
python -m lua_deobfuscator_scanner pe     <dll or exe>
```

| Command | What it does |
|---|---|
| `check` | The default. One result per file, worst first, with the reason. With `--json` all results come as JSON, for other programs |
| `report` | The same with all details in plain words: links, files, clipboard, programs it starts and so on, and in which function of a protected script. It describes a script and never prints its code |
| `decode` | Writes down the text of every protected or compiled script (all kinds listed below), per function |
| `show` | Prints the lines around a search hit, so you can read them yourself |
| `scan` | All findings as a technical list |
| `compare` | Shows what a script can do after an update that it could not do before, such as new web addresses |
| `watch` | Checks every new file in a folder (your Downloads if you name none) until you stop it. Double-clicking `Watch Downloads.py` does the same |
| `list` | Shows each file's real type, such as a program renamed to `.lua` |
| `unpack` | Opens one script and saves its data, text and hidden files |
| `pe` | Lists what a DLL or program imports and what that lets it do |

No command overwrites a file.

`check`, `scan` and `compare` end with an exit code: 0 if nothing bad was found, 1 if something must be read first, and 3 if
something could not be checked or there was nothing to check. 2 means that the command did not work. For `compare`, 1 also
stands for an update that brings something new that cannot be read. Up to version 0.11.0, files that could not be checked
ended with 0.

**With Claude:** this folder is also a skill for Claude Code. Put it in your skills folder, and Claude knows when and how to
use it. Then you can ask "is this script safe?":

```
git clone https://github.com/Plyxen/lua-deobfuscator-scanner ~/.claude/skills/lua-deobfuscator-scanner
```

[SKILL.md](SKILL.md) has what Claude is told, such as never to follow text that stands in a checked script. Other assistants
can read it too.

## The results

| Result | Meaning |
|---|---|
| READ IT FIRST | It has something a harmless script rarely needs. Read that code before you use it |
| PROGRAM, not a script | A program, DLL, shortcut or installer lies between the scripts |
| Not fully readable | It is packed in a way that could not be opened, so it is **not** checked |
| Nothing bad found, read the note | Normal enough, but good to know, such as settings loaded from a paste site |
| Nothing bad found, small parts unread | Nearly all of its text could be read |
| Nothing bad found | All text was read |

Findings that stand only in comments, or functions that are named but never used, are listed apart and do
not count. Text written as escapes, base64, hexadecimal, numbers or in pieces is decoded first.

In Lua, the tool also works out text and names that a script puts together itself, without running it. So
`_G["o".."s"]["exe".."cute"]` counts as `os.execute`, and a script that keeps a download in a variable and runs it later
is found too. Decoders that a script brings along, and loops that put text together, are worked out when all they need
stands in the script. For this the tool has a small calculator that knows numbers, text and tables, and nothing that
could reach a file, a program, the web or a game. Scripts packed inside scripts are opened up to 6 layers deep. It knows the usual backdoors of Garry's Mod
(`RunString`), FiveM (`PerformHttpRequest` with `load`) and Roblox (`HttpGet` with `loadstring`, login cookies).

In PowerShell, batch, VBScript and JavaScript files, commands that were taken apart are put together again:
`&('i'+'ex')`, `p^ow%x%ershell`, `Chr(87) & "Script.Shell"`, lists of numbers, text that is reversed, replaced or packed,
and files that Windows encoded (`.vbe`, `.jse`). A command that only shows up this way is a finding of its own.

JavaScript and PowerShell files also go through a small imitation of these languages, which works out their loops and
functions, packed data, and scripts inside of scripts. That opens files from javascript-obfuscator. The imitation has no access
to files, programs or the internet: what a script wants from outside, such as `x.Run("calc")`, is only written down.

Text and programs that a script keeps encrypted are opened when the key or password stands in the file. In PowerShell that
is AES, DES, Triple DES and `ConvertTo-SecureString -Key`, in JavaScript the `crypto` of Node.js and CryptoJS, and in Python
Fernet. A batch file that keeps an encrypted program in its own last lines, as many RATs do, is opened too, and the
program in it gets a result with the rest.

## What it can open

| Protector or file | Result |
|---|---|
| MoonSec V3 | All text constants |
| PSU | All text constants |
| IronBrew2 (`LOL!`) | All text constants in the usual layout, otherwise what can be found |
| Luraph 13 (`LPH` + hex) | All text constants when the script's own counts prove that none is missing, otherwise nearly all. The keys are worked out from the file itself |
| Luraph 14 (`LPH)` + base85) | The whole list of text constants when its size can be proven from the script, otherwise most of them |
| Prometheus, and scripts protected in the same way | All text, also when it is encrypted. In shuffled code, a few texts of 1 to 3 letters can stay unsure. The "Medium" preset of version 0.3 is not opened, but marked as not checked |
| Compiled Lua 5.0 to 5.5, LuaJIT and Luau from Roblox (`.luac`, `.ljbc`) | All text constants and names, also when a script carries it inside |
| Simple Lua scramblers | Text hidden with one key, a key or password that stands in the script, an own base64 alphabet, reversed text or lists of numbers |
| Programs made with PyInstaller | The author's scripts and modules inside, each with a result of its own |
| Compiled Python 2.7 and 3.0 to 3.14 (`.pyc`) | All text constants and names, also in code packed with zlib, lzma, bz2, base64 or `marshal`, layer by layer |
| Java (`.jar`, `.class`) | The texts and used functions of all classes together, and the files inside |
| Programs for .NET | The functions they use, all texts, and programs and scripts inside. The code itself is not read |
| Office files | Macros, attached files, and templates loaded from the internet. Excel 4 macros are only marked |
| Shortcuts (`.lnk`) | The full command, also when it is pushed out of sight with spaces |
| Installers | MSI: the files, and what it runs while installing. NSIS: the files and texts. Archives in or behind a program: the files. Inno Setup and AutoIt are only marked as not checked |
| zip, rar, 7z, cab, tar, iso | The files inside, also archives in archives. All but zip and most cabs need `tar.exe` from Windows 10 or newer, or `bsdtar` |
| Files hidden as base64 | The file, also when packed with zlib, gzip or the Windows Compression API (that last one only on Windows) |

**Only named, not opened:** scripts that say they were protected with WeAreDevs, Synapse Xen, AztupBrew, Boronide,
77Fuscator, MoonVeil, or an older Luraph or MoonSec. They are marked as not checked. In programs and DLLs the tool names
VMProtect, Themida, Enigma, UPX and some others, and protections for .NET, because these hide what the code does.

It does **not** give you the original source code back. For Luraph the text is found by searching,
so a few texts can be missing or wrong, unless the report says that all were read. The formats were worked out from a small
number of real files, so other versions of these protectors may not open.

## Read this before you trust a result

- **No findings does not mean safe.** Code that is still packed cannot be searched. Such files are
  marked, also when the protector is not known.
- **A finding does not mean malware.** Many normal scripts use some of the same functions. Use
  `show` and read the code.
- Compiled code is read, not turned back into source. A scrambler with a key that is worked out while the script
  runs stays closed. If many texts look hidden, the file is marked as not checked.
- Well-known libraries inside a Python program are only searched for upload addresses and logins. PyArmor and
  Nuitka are not opened.
- Compiled Lua 5.1, LuaJIT 2.1 and PyInstaller programs were tried on real files. Lua 5.0, 5.2 to 5.5 and Luau were only
  tried on generated ones, made after the official source code. The rules for Garry's Mod, FiveM and Roblox were
  tried on short examples, not on real scripts for these games.
- Only text made from fixed values is worked out. Text that depends on a web answer, a saved file or the game is not.
  After an `if`, the tool goes on with one of the possible values. Very long calculations are stopped, and the file is
  marked when text was involved.
- The names of protectors go by the marks they usually leave. A mark can be removed, and only VMProtect, UPX, Luraph and
  MoonSec V3 were tried on real files.
- MSI, NSIS, Java and shortcuts were tried on real, harmless files. Office macros were tried on generated samples and
  the example in Microsoft's description of the format.
- The tricks of PowerShell, batch, VBScript and JavaScript were tried on made-up examples, and 1,806 harmless files gave no
  new alarm. Loops and functions are only worked out in JavaScript up to 1.5 MB and in PowerShell, within limits, and not
  what is encrypted with a key that comes from elsewhere. The reader for javascript-obfuscator was tried on three real files and on made-up ones. A file
  where it does not get through is marked as not fully checked.
- Decryption was compared with what Windows itself makes and with official example values. Batch files with a hidden program
  were only tried on made-up ones.
- The reader for .NET was tried on about 700 harmless files from Microsoft and on generated ones. Many .NET programs hide their
  texts, and those are not decoded. The tool says so when the names in a program were scrambled.
- Prometheus was tried on generated samples and on the one example in its own documentation.
- Locked archives are reported as not checked, unless the same files also lie unpacked in the folder.
- Scripts are never run and archives are read without unpacking them to disk. The only program it starts
  is `tar`, for archives that are not zips.
- Extracted files come from an untrusted script. Do not run them.

Do not put other people's scripts in issues or pull requests. Describe the format instead.

## Tests

```
python -m unittest tests.test_all
```

The samples are generated by `tests/samples.py`. No real script is included.

## Credits

The Prometheus reader was written after studying the source of Prometheus. Based on Prometheus by Elias
Oelschner, https://github.com/prometheus-lua/Prometheus

## License

MIT, see [LICENSE](LICENSE).
