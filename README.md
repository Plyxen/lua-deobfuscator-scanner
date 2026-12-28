# lua-static-check

Check scripts from strangers for signs of malware **without running them**. It is made for Lua, plain or
compiled, and for programs made from Python. It also looks at PowerShell, batch, VBS and JavaScript files,
other programs, DLLs and archives.

It is plain Python with no other packages needed.

## Use

Needs Python 3.9 or newer. Run it from this folder:

```
python -m lua_static_check <folder or file>
```

That checks everything and shows only what needs a look. The other commands:

```
python -m lua_static_check report <folder or file> [-o <new file.md>]
python -m lua_static_check decode <folder or file> [-o <new folder>]
python -m lua_static_check show   <folder or file> "<search pattern>"
python -m lua_static_check scan   <folder or file> [--all]
python -m lua_static_check list   <folder or file>
python -m lua_static_check unpack <script> [-o <new folder>]
python -m lua_static_check pe     <dll or exe>
```

| Command | What it does |
|---|---|
| `check` | The default. One result per file, worst first, with the reason. Ends with code 1 if something must be read first |
| `report` | The same with all details in plain words: links, files, clipboard, programs it starts and so on, and in which function of a protected script. It describes a script and never prints its code |
| `decode` | Writes down the text of every protected or compiled script (all kinds listed below), per function |
| `show` | Prints the lines around a search hit, so you can read them yourself |
| `scan` | All findings as a technical list |
| `list` | Shows each file's real type, such as a program renamed to `.lua` |
| `unpack` | Opens one script and saves its data, text and hidden files |
| `pe` | Lists what a DLL or program imports and what that lets it do |

No command overwrites a file.

## The results

| Result | Meaning |
|---|---|
| READ IT FIRST | It has something a harmless script rarely needs. Read that code before you use it |
| PROGRAM, not a script | A program, DLL or shortcut lies between the scripts |
| Not fully readable | It is packed in a way that could not be opened, so it is **not** checked |
| Nothing bad found, read the note | Normal enough, but good to know, such as settings loaded from a paste site |
| Nothing bad found, small parts unread | Nearly all of its text could be read |
| Nothing bad found | All text was read |

Findings that stand only in comments, or functions that are named but never used, are listed apart and do
not count. Text written as escapes, base64, hexadecimal, numbers or in pieces is decoded first.

## What it can open

| Protector or file | Result |
|---|---|
| MoonSec V3 | All text constants |
| PSU | All text constants |
| IronBrew2 (`LOL!`) | All text constants in the usual layout, otherwise what can be found |
| Luraph 13 (`LPH` + hex) | Nearly all text constants. The keys are worked out from the file itself |
| Luraph 14 (`LPH)` + base85) | Most text constants, same way |
| Prometheus, and scripts protected in the same way | All text, also when it is encrypted. In shuffled code, a few texts of 1 to 3 letters can stay unsure. The "Medium" preset of version 0.3 is not opened, but marked as not checked |
| Compiled Lua 5.1 to 5.4 and LuaJIT (`.luac`, `.ljbc`) | All text constants and names, also when a script carries it inside |
| Simple Lua scramblers | Text hidden with one key, a key or password that stands in the script, an own base64 alphabet, reversed text or lists of numbers |
| Programs made with PyInstaller | The author's scripts and modules inside, each with a result of its own |
| Compiled Python 2.7 and 3.0 to 3.14 (`.pyc`) | All text constants and names, also in code packed with zlib, lzma, bz2, base64 or `marshal`, layer by layer |
| zip, rar, 7z, cab, tar | The files inside, also archives in archives. All but zip need `tar.exe` from Windows 10 or newer, or `bsdtar` |
| Files hidden as base64 | The file, also when packed with zlib, gzip or the Windows Compression API (that last one only on Windows) |

It does **not** give you the original source code back. For Luraph the text is found by searching,
so a few texts can be missing or wrong. The formats were worked out from a small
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
- Compiled Lua 5.1, LuaJIT 2.1 and PyInstaller programs were tried on real files. Lua 5.2, 5.3 and 5.4 were only
  tried on generated ones.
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
