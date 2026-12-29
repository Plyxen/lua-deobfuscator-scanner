"""Read JavaScript: ``parse(code)`` gives its statements as a tree of tuples."""
import re

from .little import Stop

_TOKEN = re.compile(
    r"(?P<n>0[xX][0-9a-fA-F_]+n?|0[bB][01_]+n?|0[oO][0-7_]+n?|(?:\d[\d_]*(?:\.[\d_]*)?|\.\d[\d_]*)(?:[eE][+-]?\d+)?n?)|"
    r"(?P<s>\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*')|(?P<w>(?:[A-Za-z_$#\x80-\U0010ffff]|\\u[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]+\})"
    r"(?:[\w$]|\\u[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]+\})*)|"
    r"(?P<o>>>>=|\.\.\.|===|!==|\*\*=|<<=|>>=|>>>|&&=|\|\|=|\?\?=|=>|==|!=|<=|>=|&&|\|\||\?\?|\?\.(?!\d)|\+\+|--|\*\*|<<|>>|[-+*/%&|^]=|[^\s\w])", re.S)
_SPACE = re.compile(r"(?:\s+|//[^\n]*|/\*.*?(?:\*/|\Z)|<!--[^\n]*)*", re.S)
_REGEX = re.compile(r"/(?![*/])((?:[^/\\\n\[]|\\.|\[(?:[^\]\\\n]|\\.){0,1000}\]){1,3000})/([a-z]*)")
_ESCAPE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|u\{([0-9a-fA-F]{1,6})\}|([0-3]?[0-7]{1,2})|(\r?\n)|(.))", re.S)
_LIKE = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v"}
_KEYWORDS = frozenset("break case catch class const continue debugger default delete do else export extends finally for function if import in "
                      "instanceof new return super switch this throw try typeof var void while with null true false".split())
_AFTER = frozenset(("return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "do", "else", "instanceof", "await", "yield"))
_LEVELS = [["??"], ["||"], ["&&"], ["|"], ["^"], ["&"], ["==", "!=", "===", "!=="], ["<", ">", "<=", ">=", "instanceof", "in"],
           ["<<", ">>", ">>>"], ["+", "-"], ["*", "/", "%"], ["**"]]
_LEVEL = {sign: level for level, signs in enumerate(_LEVELS) for sign in signs}
_ASSIGN = frozenset(("=", "+=", "-=", "*=", "/=", "%=", "**=", "<<=", ">>=", ">>>=", "&=", "|=", "^=", "&&=", "||=", "??="))


def unescape(text):
    def change(match):
        code = match[1] or match[2] or match[3]
        if code:
            return chr(min(int(code, 16), 0x10ffff))
        if match[4]:
            return chr(int(match[4], 8))
        return "" if match[5] else _LIKE.get(match[6], match[6])
    return _ESCAPE.sub(change, text) if "\\" in text else text


def number(raw):
    raw = raw.replace("_", "").rstrip("n") if raw[:2].lower() != "0x" else raw.replace("_", "").rstrip("n")
    kind = raw[:2].lower()
    if kind in ("0x", "0b", "0o"):
        return int(raw, 0)
    if raw.isdigit():
        return int(raw, 8) if len(raw) > 1 and raw[0] == "0" and not set(raw) & {"8", "9"} else int(raw) if len(raw) < 300 else float("inf")
    value = float(raw)
    return int(value) if value.is_integer() and abs(value) < 2 ** 53 else value


class _Tokens:
    """kinds: n number, s text, t template, r pattern, w name, k keyword, o sign, "" the end."""

    def __init__(self, code, pos=0, inside=False, depth=0):
        self.kinds, self.values, self.starts, self.ends, self.breaks, self.pairs = [], [], [], [], [], {}
        kinds, values, stack, size, last = self.kinds, self.values, [], len(code), pos
        if depth > 20:
            raise Stop
        while True:
            begin = _SPACE.match(code, pos).end()
            line, pos = "\n" in code[pos:begin], begin
            if pos >= size:
                break
            sign = code[pos]
            if sign == "`":
                parts, codes, at = [], [], pos + 1
                while True:
                    end = at
                    while end < size and code[end] != "`" and code[end:end + 2] != "${":
                        end += 2 if code[end] == "\\" else 1
                    parts.append(unescape(code[at:end]))
                    if end >= size:
                        raise Stop
                    if code[end] == "`":
                        break
                    inner = _Tokens(code, end + 2, True, depth + 1)
                    codes.append(inner)
                    at = inner.stop + 1
                kind, value, end = "t", (parts, codes), end + 1
            else:
                match = None
                if sign == "/":
                    before = kinds[-1] if kinds else "o"
                    if before == "o" and (not values or values[-1] not in (")", "]", "}")) or before == "k" and values[-1] != "this" or \
                            before == "w" and values[-1] in _AFTER:
                        match = _REGEX.match(code, pos)
                if match:
                    kind, value, end = "r", (match[1], match[2]), match.end()
                else:
                    match = _TOKEN.match(code, pos)
                    if not match:
                        raise Stop
                    kind, value, end = match.lastgroup, match[0], match.end()
                    if kind == "s":
                        value = unescape(value[1:-1])
                    elif kind == "n":
                        value = number(value)
                    elif kind == "w":
                        value = unescape(value)
                        kind = "k" if value in _KEYWORDS else "w"
                    elif value in ("(", "[", "{"):
                        stack.append(len(kinds))
                    elif value in (")", "]", "}"):
                        if not stack:
                            if inside and value == "}":
                                break
                            raise Stop
                        self.pairs[stack.pop()] = len(kinds)
            kinds.append(kind)
            values.append(value)
            self.starts.append(pos)
            self.ends.append(end)
            self.breaks.append(line)
            pos = last = end
        self.stop = pos
        for _ in range(3):
            kinds.append("")
            values.append("")
            self.starts.append(last)
            self.ends.append(last)
            self.breaks.append(True)


class _Parser:
    def __init__(self, tokens, code):
        self.t, self.code, self.i = tokens, code, 0
        self.kinds, self.values = tokens.kinds, tokens.values

    # --- helpers ---

    def sign(self, value):
        """Whether this sign or keyword is next."""
        return self.values[self.i] == value and self.kinds[self.i] in "ok" and self.kinds[self.i] != ""

    def word(self, value):
        return self.values[self.i] == value and self.kinds[self.i] == "w"

    def take(self, value):
        if self.sign(value):
            self.i += 1
            return True
        return False

    def need(self, value):
        if not self.take(value):
            raise Stop

    def name(self):
        if self.kinds[self.i] != "w":
            raise Stop
        self.i += 1
        return self.values[self.i - 1]

    def done(self):
        if not self.take(";") and not (self.sign("}") or self.t.breaks[self.i] or self.kinds[self.i] == ""):
            raise Stop

    # --- statements ---

    def program(self):
        """(statements, whole)"""
        found, whole = [], True
        while self.kinds[self.i]:
            start = self.i
            try:
                found.append(self.statement())
            except (Stop, RecursionError, IndexError):
                whole = False  # go on after the next ";" that is not inside of something
                self.i = start
                while self.kinds[self.i] and not self.sign(";"):
                    self.i = self.t.pairs.get(self.i, self.i) + 1
                self.i += 1 if self.kinds[self.i] else 0
        return found, whole

    def block(self):
        self.need("{")
        found = []
        while not self.sign("}"):
            if not self.kinds[self.i]:
                raise Stop
            found.append(self.statement())
        self.i += 1
        return ("block", found)

    def statement(self):
        kind, value = self.kinds[self.i], self.values[self.i]
        if kind == "o":
            if value == "{":
                return self.block()
            if value == ";":
                self.i += 1
                return ("block", [])
        elif kind == "k":
            do = getattr(self, "do_" + value, None)
            if do and not (value == "import" and self.values[self.i + 1] in ("(", ".")):
                self.i += 1
                return do()
        elif kind == "w":
            after = self.values[self.i + 1], self.kinds[self.i + 1]
            if after == (":", "o"):
                self.i += 2
                return ("label", value, self.statement())
            if value == "let" and (after[1] == "w" or after in (("[", "o"), ("{", "o"))):
                self.i += 1
                return self.variables("let")
            if value == "async" and after == ("function", "k"):
                self.i += 2
                return self.do_function()
        node = self.expression()
        self.done()
        return ("expr", node)

    def variables(self, kind, end=True):
        found = []
        while True:
            target = self.pattern(self.primary() if self.sign("[") or self.sign("{") else ("id", self.name()))
            found.append((target, self.assign(not end) if self.take("=") else None))
            if not self.take(","):
                break
        if end:
            self.done()
        return ("var", kind, found)

    def do_var(self):
        return self.variables("var")

    def do_const(self):
        return self.variables("let")

    def do_function(self):
        start = self.i - 1
        self.take("*")
        name = self.name()
        return ("function", name, self.function(name, start))

    def do_class(self):
        name = self.values[self.i]
        return ("var", "let", [(("id", name), self.klass())])

    def do_return(self):
        node = None
        if not (self.sign(";") or self.sign("}") or self.t.breaks[self.i]):
            node = self.expression()
        self.done()
        return ("return", node)

    def do_if(self):
        parts, other = [], None
        while True:  # "else if" can go on for long
            self.need("(")
            test = self.expression()
            self.need(")")
            parts.append((test, self.statement()))
            if not self.take("else"):
                break
            if not self.take("if"):
                other = self.statement()
                break
        return ("if", parts, other)

    def do_while(self):
        self.need("(")
        test = self.expression()
        self.need(")")
        return ("for", None, test, None, self.statement())

    def do_do(self):
        body = self.statement()
        self.need("while")
        self.need("(")
        test = self.expression()
        self.need(")")
        self.take(";")
        return ("do", body, test)

    def do_for(self):
        if self.word("await"):
            self.i += 1
        self.need("(")
        first = None
        if not self.sign(";"):
            kind = "var" if self.sign("var") else "let" if self.sign("const") or self.word("let") else None
            if kind:
                self.i += 1
                first = self.variables(kind, False)
            else:
                first = ("expr", self.expression(True))
            if self.sign("in") or self.word("of"):
                how = self.values[self.i]
                self.i += 1
                target = first[2][0][0] if kind else self.pattern(first[1])
                items = self.expression()
                self.need(")")
                return ("each", how, kind, target, items, self.statement())
        self.need(";")
        test = None if self.sign(";") else self.expression()
        self.need(";")
        after = None if self.sign(")") else self.expression()
        self.need(")")
        return ("for", first, test, after, self.statement())

    def jump(self, kind):
        label = None
        if self.kinds[self.i] == "w" and not self.t.breaks[self.i]:
            label = self.name()
        self.done()
        return (kind, label)

    def do_break(self):
        return self.jump("break")

    def do_continue(self):
        return self.jump("continue")

    def do_debugger(self):
        self.done()
        return ("block", [])

    def do_throw(self):
        node = self.expression()
        self.done()
        return ("throw", node)

    def do_try(self):
        body, name, caught, last = self.block(), None, None, None
        if self.take("catch"):
            if self.take("("):
                name = self.pattern(self.primary())
                self.need(")")
            caught = self.block()
        if self.take("finally"):
            last = self.block()
        return ("try", body, name, caught, last)

    def do_switch(self):
        self.need("(")
        value = self.expression()
        self.need(")")
        self.need("{")
        cases = []
        while not self.take("}"):
            test = None
            if not self.take("default"):
                self.need("case")
                test = self.expression()
            self.need(":")
            body = []
            while not (self.sign("case") or self.sign("default") or self.sign("}")):
                if not self.kinds[self.i]:
                    raise Stop
                body.append(self.statement())
            cases.append((test, body))
        return ("switch", value, cases)

    def do_with(self):
        self.need("(")
        value = self.expression()
        self.need(")")
        return ("block", [("expr", value), self.statement()])

    def do_import(self):
        while not self.sign(";") and self.kinds[self.i]:
            self.i = self.t.pairs.get(self.i, self.i) + 1
            if self.t.breaks[self.i]:
                break
        self.take(";")
        return ("block", [])

    def do_export(self):
        if self.take("default"):
            node = self.assign()
            self.take(";")
            return ("expr", node)
        if self.sign("{") or self.sign("*"):
            return self.do_import()
        return self.statement()

    # --- functions ---

    def params(self):
        self.need("(")
        found = []
        while not self.take(")"):
            if self.take("..."):
                found.append(("rest", self.pattern(self.primary())))
            else:
                target = self.pattern(self.primary())
                found.append(("default", target, self.assign()) if self.take("=") else target)
            if not self.sign(")"):
                self.need(",")
        return found

    def function(self, name, start, inner=False):
        """``inner``: its name is only known inside of it."""
        params, body = self.params(), self.block()
        return ("fn", name, params, body[1], (self.t.starts[start], self.t.ends[self.i - 1]), False, inner)

    def arrow(self, params, start):
        self.need("=>")
        body = self.block()[1] if self.sign("{") else [("return", self.assign())]
        return ("fn", "", params, body, (self.t.starts[start], self.t.ends[self.i - 1]), True, False)

    def key(self):
        """The name of something in an object or class."""
        kind, value = self.kinds[self.i], self.values[self.i]
        self.i += 1
        if kind == "o" and value == "[":
            node = self.assign()
            self.need("]")
            return node
        if kind in ("w", "k", "s"):
            return ("value", value)
        if kind == "n":
            return ("value", value)
        raise Stop

    def member(self):
        """(key, value, sort) of a function in an object or class, or (key, None, "") when it is something else."""
        start, sort = self.i, ""
        while self.kinds[self.i] == "w" and self.values[self.i] in ("async", "get", "set", "static") and not (
                self.kinds[self.i + 1] == "o" and self.values[self.i + 1] in ("(", ":", ",", "}", "=", ";")):
            sort = self.values[self.i] if self.values[self.i] != "async" else sort
            self.i += 1
        self.take("*")
        key = self.key()
        if self.sign("("):
            return key, self.function(key[1] if key[0] == "value" else "", start), sort
        return key, None, sort

    def klass(self):
        name = self.name() if self.kinds[self.i] == "w" else ""
        base = None
        if self.take("extends"):
            base = self.unary()
        self.need("{")
        members = []
        while not self.take("}"):
            if self.take(";"):
                continue
            if self.word("static") and self.values[self.i + 1] == "{":
                self.i += 1
                self.block()
                continue
            static = self.word("static")
            key, value, sort = self.member()
            if value is None:
                value = self.assign() if self.take("=") else ("value", None)
                sort = "field"
                self.take(";")
            members.append((key, value, sort, static))
        return ("class", name, base, members)

    # --- expressions ---

    def expression(self, no_in=False):
        node = self.assign(no_in)
        if not self.sign(","):
            return node
        found = [node]
        while self.take(","):
            found.append(self.assign(no_in))
        return ("comma", found)

    def pattern(self, node):
        """What stands on the left side of ``=``."""
        kind = node[0]
        if kind in ("id", "get"):
            return node
        if kind == "assign" and node[1] == "=":
            return ("default", node[2], node[3])
        if kind == "array":
            return ("items", [None if item is None else ("rest", self.pattern(item[1])) if item[0] == "spread" else self.pattern(item)
                              for item in node[1]])
        if kind == "object":
            return ("keys", [(None, self.pattern(value)) if sort == "spread" else (key, self.pattern(value)) for key, value, sort in node[1]])
        if kind in ("items", "keys", "default"):
            return node
        raise Stop

    def assign(self, no_in=False):
        i, kinds, values = self.i, self.kinds, self.values
        if kinds[i] == "w":
            if values[i] == "async" and not self.t.breaks[i + 1] and (kinds[i + 1] == "w" or values[i + 1] == "(" and
                                                                     values[self.t.pairs.get(i + 1, i) + 1] == "=>"):
                self.i = i = i + 1
                if kinds[i] == "o":
                    return self.arrow(self.params(), i)
            if values[i + 1] == "=>" and kinds[i + 1] == "o":
                self.i += 1
                return self.arrow([("id", values[i])], i)
            if values[i] == "yield":
                self.i += 1
                self.take("*")
                if self.kinds[self.i] == "o" and self.values[self.i] in (")", "]", "}", ",", ";") or self.t.breaks[self.i]:
                    return ("value", None)
                return ("await", self.assign(no_in))
        elif kinds[i] == "o" and values[i] == "(" and values[self.t.pairs.get(i, i) + 1] == "=>":
            return self.arrow(self.params(), i)
        left = self.binary(0, no_in)
        if self.take("?"):
            yes = self.assign()
            self.need(":")
            return ("either", left, yes, self.assign(no_in))
        if kinds[self.i] == "o" and values[self.i] in _ASSIGN:
            how = values[self.i]
            self.i += 1
            target = self.pattern(left)
            return ("assign", how, target, self.assign(no_in))
        return left

    def binary(self, least, no_in):
        """Signs of the same strength give one flat list, so that a sum of thousands of texts is not a deep tree."""
        node = self.unary()
        while True:
            sign = self.values[self.i]
            level = _LEVEL.get(sign) if self.kinds[self.i] in ("o", "k") else None
            if level is None or level < least or no_in and sign == "in":
                return node
            rest = []
            while self.kinds[self.i] in ("o", "k") and _LEVEL.get(self.values[self.i]) == level and not (no_in and self.values[self.i] == "in"):
                sign = self.values[self.i]
                self.i += 1
                rest.append((sign, self.binary(level + (sign != "**"), no_in)))
            node = (("logic" if level < 3 else "sum"), node, rest)

    def unary(self):
        signs = []
        while True:
            kind, value = self.kinds[self.i], self.values[self.i]
            if kind == "o" and value in ("!", "-", "+", "~", "++", "--") or kind == "k" and value in ("typeof", "void", "delete") or \
                    kind == "w" and value == "await" and (self.kinds[self.i + 1] not in ("o", "") or
                                                          self.values[self.i + 1] in ("(", "[", "!", "{")):
                signs.append(value)
                self.i += 1
            else:
                break
        node = self.postfix()
        for sign in reversed(signs):
            if sign in ("++", "--"):
                node = ("step", sign, self.pattern(node), True)
            elif sign == "-" and node[0] == "value" and isinstance(node[1], (int, float)) and node[1] and not isinstance(node[1], bool):
                node = ("value", -node[1])
            else:
                node = ("await", node) if sign == "await" else ("unary", sign, node)
        return node

    def arguments(self):
        found = []
        while not self.take(")"):
            found.append(("spread", self.assign()) if self.take("...") else self.assign())
            if not self.sign(")"):
                self.need(",")
        return found

    def postfix(self):
        if self.sign("new"):
            node = self.new()
        else:
            node = self.primary()
        while True:
            kind, value = self.kinds[self.i], self.values[self.i]
            if kind == "t":
                self.i += 1
                node = ("call", node, [("template", *self.template(value))], False)
                continue
            if kind != "o":
                return node
            if value == "." or value == "?.":
                self.i += 1
                if value == "?." and self.sign("("):
                    self.i += 1
                    node = ("call", node, self.arguments(), True)
                    continue
                if value == "?." and self.sign("["):
                    self.i += 1
                    node = ("get", node, self.expression(), True)
                    self.need("]")
                    continue
                if self.kinds[self.i] not in ("w", "k"):
                    raise Stop
                node = ("get", node, ("value", self.values[self.i]), value == "?.")
                self.i += 1
            elif value == "[":
                self.i += 1
                node = ("get", node, self.expression(), False)
                self.need("]")
            elif value == "(":
                self.i += 1
                node = ("call", node, self.arguments(), False)
            elif value in ("++", "--") and not self.t.breaks[self.i]:
                self.i += 1
                return ("step", value, self.pattern(node), False)
            else:
                return node

    def new(self):
        self.need("new")
        if self.take("."):
            self.i += 1
            return ("value", None)
        node = self.new() if self.sign("new") else self.primary()
        while True:
            if self.take("."):
                node = ("get", node, ("value", self.values[self.i]), False)
                self.i += 1
            elif self.take("["):
                node = ("get", node, self.expression(), False)
                self.need("]")
            else:
                break
        return ("new", node, self.arguments() if self.take("(") else [])

    def template(self, value):
        parts, codes = value
        found = []
        for tokens in codes:
            inner = _Parser(tokens, self.code)
            found.append(inner.expression())
        return parts, found

    def primary(self):
        i = self.i
        kind, value = self.kinds[i], self.values[i]
        self.i += 1
        if kind == "w":
            if value == "async" and self.sign("function"):
                self.i += 1
                kind, value = "k", "function"
            else:
                return ("id", value)
        if kind in ("n", "s"):
            return ("value", value)
        if kind == "t":
            return ("template", *self.template(value))
        if kind == "r":
            return ("regex", *value)
        if kind == "k":
            if value == "function":
                self.take("*")
                name = self.name() if self.kinds[self.i] == "w" else ""
                return self.function(name, i, bool(name))
            if value in ("true", "false"):
                return ("value", value == "true")
            if value in ("this", "null", "super"):
                return (value,)
            if value == "class":
                return self.klass()
            if value == "import":
                return ("id", "import")
            if value == "new":
                self.i -= 1
                return self.new()
            raise Stop
        if kind == "o":
            if value == "(":
                node = self.expression()
                self.need(")")
                return ("comma", [node]) if node[0] in ("logic", "sum") else node
            if value == "[":
                found = []
                while not self.take("]"):
                    if self.take(","):
                        found.append(None)
                        continue
                    found.append(("spread", self.assign()) if self.take("...") else self.assign())
                    if not self.sign("]"):
                        self.need(",")
                return ("array", found)
            if value == "{":
                return self.object()
        raise Stop

    def object(self):
        found = []
        while not self.take("}"):
            if self.take("..."):
                found.append((None, self.assign(), "spread"))
            else:
                word = self.kinds[self.i] == "w"
                key, value, sort = self.member()
                if value is None:
                    if self.take(":"):
                        value = self.assign()
                    elif word:
                        value = ("id", key[1])
                        if self.take("="):
                            value = ("assign", "=", value, self.assign())
                    else:
                        raise Stop
                found.append((key, value, sort))
            if not self.sign("}"):
                self.need(",")
        return ("object", found)


def parse(code):
    """(statements, whether all of the code could be read)"""
    start = code.find("\n") if code.startswith("#!") else 0
    return _Parser(_Tokens(code, max(0, start)), code).program()
