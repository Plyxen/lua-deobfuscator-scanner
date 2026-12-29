"""Read the text in compiled Lua: PUC Lua 5.0 to 5.5, LuaJIT 2 and Luau (Roblox). Nothing is loaded or run.

``read(data)`` returns (version, functions). A function is the list of its texts: string constants, which
include the names of everything it calls, then the names of its variables when the file still has them.
"""
import struct

MAX_ITEMS = 5_000_000


class Damaged(ValueError):
    pass


class _Reader:
    def __init__(self, data, pos=0, order="<"):
        self.data, self.pos, self.order = data, pos, order
        self.functions = []

    def take(self, count):
        if count < 0 or self.pos + count > len(self.data):
            raise Damaged("the file ends too early")
        self.pos += count
        return self.data[self.pos - count:self.pos]

    def byte(self):
        return self.take(1)[0]

    def number(self, size):
        if size not in (1, 2, 4, 8):
            raise Damaged("unknown number size")
        return int.from_bytes(self.take(size), "little" if self.order == "<" else "big")

    def count(self, size=4):
        value = self.number(size)
        if value > MAX_ITEMS:
            raise Damaged("unlikely number of items")
        return value

    def uleb(self):
        value = shift = 0
        while True:
            c = self.byte()
            value |= (c & 127) << shift
            shift += 7
            if c < 128:
                return value
            if shift > 63:
                raise Damaged("unlikely number")


class _Lua(_Reader):
    """PUC Lua. The versions store the same things in another order and with other sizes."""

    def __init__(self, data):
        super().__init__(data, 4)
        self.version = self.byte()
        if self.version not in (0x51, 0x52, 0x53, 0x54):
            raise Damaged(f"compiled Lua of an unknown version ({self.version >> 4}.{self.version & 15})")
        if self.byte():
            raise Damaged("compiled Lua in a changed format of its own")
        self.int = self.size_t = 4
        if self.version < 0x53:
            self.order = "<" if self.byte() else ">"
            self.int, self.size_t, self.instruction, self.float, _ = self.take(5)
            self.integer = 8
            if self.version == 0x52:
                self.take(6)
        else:
            self.take(6)
            if self.version == 0x53:
                self.int, self.size_t = self.take(2)
            self.instruction, self.integer, self.float = self.take(3)
            # a known number shows the byte order
            self.order = "<" if self.data[self.pos] == 0x78 else ">"
            self.take(self.integer + self.float + 1)

    def items(self):
        return self.varint() if self.version == 0x54 else self.count(self.int)

    def varint(self):
        value = 0
        for _ in range(10):
            c = self.byte()
            value = value << 7 | c & 127
            if c & 128:
                if value > 1 << 40:
                    break
                return value
        raise Damaged("unlikely number")

    def string(self):
        if self.version == 0x54:
            size = self.varint()
        elif self.version == 0x53:
            size = self.byte()
            if size == 255:
                size = self.number(self.size_t)
        else:
            text = self.take(self.number(self.size_t))
            return text[:-1]
        return self.take(size - 1) if size else b""

    def constants(self):
        texts = []
        for _ in range(self.items()):
            kind = self.byte()
            if kind == 1 and self.version < 0x54:
                self.byte()
            elif kind in (3, 19):
                # 5.4 has the two the other way round, but both are 8 bytes in practice
                whole = (kind == 19) == (self.version == 0x53) and self.version >= 0x53
                self.take(self.integer if whole else self.float)
            elif kind in (4, 20):
                texts.append(self.string())
            elif kind not in (0, 1, 17):
                raise Damaged(f"unknown constant type {kind}")
        return texts

    def function(self, depth=0):
        if depth > 200:
            raise Damaged("nested too deeply")
        old = self.version == 0x51
        if self.version != 0x52:
            self.string()  # name of the source file
        if self.version == 0x54:
            self.varint()
            self.varint()
        else:
            self.take(2 * self.int)
        self.take(4 if old else 3)
        self.take(self.items() * self.instruction)
        here = self.constants()
        self.functions.append(here)
        if self.version >= 0x53:
            self.take(self.items() * (3 if self.version == 0x54 else 2))
        for _ in range(self.items()):
            self.function(depth + 1)
        if self.version == 0x52:
            self.take(self.items() * 2)
            self.string()
        self.take(self.items() * (1 if self.version == 0x54 else self.int))  # line numbers
        if self.version == 0x54:
            for _ in range(self.items()):
                self.varint()
                self.varint()
        for _ in range(self.items()):
            here.append(self.string())
            if self.version == 0x54:
                self.varint()
                self.varint()
            else:
                self.take(2 * self.int)
        here.extend(self.string() for _ in range(self.items()))


class _LuaJIT(_Reader):
    def __init__(self, data):
        super().__init__(data, 3)
        self.version = self.byte()
        if self.version not in (1, 2):
            raise Damaged(f"LuaJIT code of an unknown version ({self.version})")
        flags = self.uleb()
        if flags > 15:
            raise Damaged("unknown LuaJIT flags")
        self.order = ">" if flags & 1 else "<"
        self.stripped = flags & 2
        if not self.stripped:
            self.take(self.uleb())

    def table_item(self):
        kind = self.uleb()
        if kind >= 5:
            return [self.take(kind - 5)]
        for _ in range((0, 0, 0, 1, 2)[kind]):
            self.uleb()
        return []

    def function(self, end):
        self.take(3)
        upvalues = self.byte()
        objects, numbers, steps = self.uleb(), self.uleb(), self.uleb()
        debug = lines = 0
        if not self.stripped:
            debug = self.uleb()
            if debug:
                self.uleb()
                lines = self.uleb()
        self.take(steps * 4 + upvalues * 2)
        texts = []
        for _ in range(objects):
            kind = self.uleb()
            if kind >= 5:
                texts.append(self.take(kind - 5))
            elif kind == 1:
                array, pairs = self.uleb(), self.uleb()
                if array + pairs > MAX_ITEMS:
                    raise Damaged("unlikely table")
                for _ in range(array + 2 * pairs):
                    texts += self.table_item()
            else:
                for _ in range((0, 0, 2, 2, 4)[kind]):
                    self.uleb()
        texts.reverse()  # LuaJIT stores them last to first
        if debug:
            at = end - debug + steps * (1 if lines < 256 else 2 if lines < 65536 else 4)
            if at < self.pos or at > end:
                raise Damaged("wrong size of the names")
            names = self.data[at:end]
            for _ in range(upvalues):
                name, _, names = names.partition(b"\0")
                texts.append(name)
            while names and names[0]:
                if names[0] < 7:  # a loop variable without a name of its own
                    names = names[1:]
                else:
                    name, _, names = names.partition(b"\0")
                    texts.append(name)
                for _ in range(2):  # where it starts and ends
                    while names and names[0] > 127:
                        names = names[1:]
                    names = names[1:]
        self.functions.append(texts)

    def read(self):
        while True:
            size = self.uleb()
            if not size:
                return
            end = self.pos + size
            if end > len(self.data):
                raise Damaged("the file ends too early")
            self.function(end)
            self.pos = end


class _Lua50(_Reader):
    """Lua 5.0, where the names come before the constants and the code comes last."""

    def __init__(self, data):
        super().__init__(data, 5)
        self.order = "<" if self.byte() else ">"
        self.int, self.size_t, self.instruction = self.take(3)
        self.take(4)  # how the parts of an instruction are laid out
        self.float = self.byte()
        self.take(self.float)

    def string(self):
        return self.take(self.number(self.size_t))[:-1]

    def function(self, depth=0):
        if depth > 200:
            raise Damaged("nested too deeply")
        self.string()  # name of the source file
        self.take(self.int + 4)
        self.take(self.count(self.int) * self.int)  # line numbers
        names, here = [], []
        for _ in range(self.count(self.int)):
            names.append(self.string())
            self.take(2 * self.int)
        names.extend(self.string() for _ in range(self.count(self.int)))
        for _ in range(self.count(self.int)):
            kind = self.byte()
            if kind == 3:
                self.take(self.float)
            elif kind == 4:
                here.append(self.string())
            elif kind:
                raise Damaged(f"unknown constant type {kind}")
        self.functions.append(here)
        here.extend(names)
        for _ in range(self.count(self.int)):
            self.function(depth + 1)
        self.take(self.count(self.int) * self.instruction)


class _Lua55(_Reader):
    """Lua 5.5, which writes every text once and later only its number."""

    def __init__(self, data):
        super().__init__(data, 5)
        if self.byte():
            raise Damaged("compiled Lua in a changed format of its own")
        self.take(6)
        self.int = self.byte()
        # a known negative number shows the byte order
        self.order = "<" if self.take(self.int)[-1:] == b"\xff" else ">"
        self.instruction = self.byte()
        self.take(self.instruction)
        self.take(self.byte())
        self.float = self.byte()
        self.take(self.float)
        if not self.int or not self.instruction:
            raise Damaged("unknown number size")
        self.saved = []

    def varint(self):
        value = 0
        for _ in range(10):
            c = self.byte()
            value = value << 7 | c & 127
            if c < 128:
                return value
        raise Damaged("unlikely number")

    def items(self):
        value = self.varint()
        if value > MAX_ITEMS:
            raise Damaged("unlikely number of items")
        return value

    def align(self, size):
        self.take(-self.pos % size)

    def string(self):
        size = self.varint()
        if size:
            self.saved.append(self.take(size)[:-1])
            return self.saved[-1]
        number = self.varint()
        if number > len(self.saved):
            raise Damaged("a text that does not exist")
        return self.saved[number - 1] if number else b""

    def function(self, depth=0):
        if depth > 200:
            raise Damaged("nested too deeply")
        self.varint()
        self.varint()
        self.take(3)
        steps = self.items()
        self.align(self.instruction)
        self.take(steps * self.instruction)
        here = []
        for _ in range(self.items()):
            kind = self.byte()
            if kind == 3:
                self.varint()
            elif kind == 19:
                self.take(self.float)
            elif kind in (4, 20):
                here.append(self.string())
            elif kind not in (0, 1, 17):
                raise Damaged(f"unknown constant type {kind}")
        self.functions.append(here)
        upvalues = self.items()
        self.take(3 * upvalues)
        for _ in range(self.items()):
            self.function(depth + 1)
        self.string()  # name of the source file
        self.take(self.items())  # line numbers
        lines = self.items()
        if lines:
            self.align(self.int)
            self.take(lines * 2 * self.int)
        for _ in range(self.items()):
            here.append(self.string())
            self.varint()
            self.varint()
        if self.varint():
            here.extend(self.string() for _ in range(upvalues))


class _Luau(_Reader):
    """Luau, the Lua of Roblox. It has no mark at its start, so everything in it has to fit."""

    def __init__(self, data):
        super().__init__(data)
        self.version = self.byte()
        if not 3 <= self.version <= 14 and self.version != 100:
            raise Damaged(f"Luau code of an unknown version ({self.version})")
        self.types = self.byte() if self.version > 3 else 0
        if self.version > 3 and not 1 <= self.types <= 3:
            raise Damaged("Luau code with unknown types")
        self.texts = [b""]
        for _ in range(self.items()):
            self.texts.append(self.take(self.uleb()))
        if self.types == 3:
            while self.byte():
                self.string()

    def items(self):
        value = self.uleb()
        if value > len(self.data):  # everything takes at least one byte
            raise Damaged("unlikely number of items")
        return value

    def string(self):
        number = self.uleb()
        if number >= len(self.texts):
            raise Damaged("a text that does not exist")
        return self.texts[number]

    def constant(self, here):
        kind = self.byte()
        if kind == 3:
            here.append(self.string())
        elif kind in (0, 1, 2, 4, 7, 9, 11):
            # nothing, yes or no, number, name that is looked up, direction, whole number, direction
            if kind == 9:
                self.take(1)
                self.uleb()
            else:
                self.take({0: 0, 1: 1, 2: 8, 4: 4, 7: 16, 11: 32}[kind])
        elif kind == 5:
            for _ in range(self.items()):
                self.uleb()
        elif kind == 6:
            self.uleb()
        elif kind == 8:
            for _ in range(self.items()):
                self.uleb()
                self.take(4)
        elif kind == 10:
            self.uleb()
            private, methods = self.take(2)
            members = self.items() + self.items() - private - methods
            for _ in range(members):
                self.uleb()
        else:
            raise Damaged(f"unknown constant type {kind}")

    def function(self):
        size = self.uleb() if self.version >= 12 else 0
        end = self.pos + size
        self.take(4)
        if self.version >= 4:
            self.take(1)
            self.take(self.uleb())
        steps = self.items()
        self.take(4 * steps)
        here = []
        for _ in range(self.items()):
            self.constant(here)
        for _ in range(self.items()):
            self.uleb()
        self.uleb()
        names = [self.string()]
        if self.byte():
            gap = self.byte()
            if gap > 31:
                raise Damaged("wrong line numbers")
            self.take(steps + 4 * ((steps - 1 >> gap) + 1))
        if self.byte():
            for _ in range(self.items()):
                names.append(self.string())
                self.uleb()
                self.uleb()
                self.take(1)
            names.extend(self.string() for _ in range(self.items()))
        if self.version >= 12:
            if end < self.pos or end > len(self.data):
                raise Damaged("wrong size of a function")
            self.pos = end
        elif self.version >= 11:
            for _ in range(self.items()):
                self.take(1)
                self.uleb()
        self.functions.append(here + names)

    def read(self):
        count = self.items()
        for _ in range(count):
            self.function()
        if self.uleb() >= count or self.pos != len(self.data):
            raise Damaged("it does not end where it should")
        used = {t for f in self.functions for t in f}
        self.functions[-1].extend(t for t in self.texts[1:] if t not in used)


def is_luau(data):
    """Whether this is compiled Luau. It is only believed when all of it can be read."""
    if len(data) < 12 or not (3 <= data[0] <= 14 or data[0] == 100) or data[0] > 3 and not 1 <= data[1] <= 3:
        return False
    try:
        _Luau(data).read()
    except Damaged:
        return False
    return True


def read(data):
    try:
        if data[:3] == b"\x1bLJ":
            reader = _LuaJIT(data)
            reader.read()
            version = "LuaJIT 2.0" if reader.version == 1 else "LuaJIT 2.1"
        elif data[:4] == b"\x1bLua":
            old = data[4:5]
            reader = _Lua50(data) if old == b"\x50" else _Lua55(data) if old == b"\x55" else _Lua(data)
            if old == b"\x55":
                reader.byte()  # number of upvalues
            reader.function()
            version = f"Lua {data[4] >> 4}.{data[4] & 15}"
        elif data[:1] and not data.startswith(b"\x1b"):
            reader = _Luau(data)
            reader.read()
            version = "Luau"
        else:
            raise Damaged("not compiled Lua")
    except (IndexError, struct.error, RecursionError) as error:
        raise Damaged("damaged") from error
    return version, [[t.decode("utf-8", "replace") for t in dict.fromkeys(f) if t] for f in reader.functions]
