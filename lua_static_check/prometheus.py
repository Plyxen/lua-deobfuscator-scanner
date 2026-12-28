"""Read the text in scripts protected with Prometheus and its relatives. Nothing in the script is run.

Such a script keeps all of its text in one shuffled list, written with an own base64 or base85 alphabet.
Most settings also encrypt each text with a number of its own. The keys for that stand in the script,
often as sums and in mixed order, so they are found by trying the numbers that stand close together.

Based on Prometheus by Elias Oelschner, https://github.com/prometheus-lua/Prometheus
(the format was learned from its source, but no code was copied).
"""
import collections
import re

from .luatext import split_comments, unescape
from .luraph import _WEIGHT, readable
from .scramble import _words

M45 = 1 << 45
_TOKEN = re.compile(rb"""
    (?P<s>"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')
    | (?P<n>0[xX][0-9a-fA-F]+|0[bB][01]+|(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?)
    | (?P<w>[A-Za-z_]\w*)
    | (?P<p>\.\.\.|\.\.|==|~=|<=|>=|[^\s\w])
""", re.X | re.S)
_KEY = rb"""(?:\[\s*(?:"(?:\\\d{1,3}|\\.|[^"\\])"|'(?:\\\d{1,3}|\\.|[^'\\])')\s*\]|\b[A-Za-z])\s*=\s*"""
#: A table that gives many single characters a number.
_ALPHABET = re.compile(rb"\{\s*(?:" + _KEY + rb"[-(\d.][-+*%/^().\s\dxXa-fA-F]*[,;]\s*){50}")
#: The same table when the newest version has taken it apart.
_APART = re.compile(rb"\{\s*(?:\[\s*\w+(?:\[[^\[\]]{1,60}\])?\s*\]\s*=\s*\w+(?:\[[^\[\]]{1,60}\])?\s*[,;]\s*){62}")
_KEYWORDS = frozenset(b"and break do else elseif false for function goto if in local nil not or repeat return then true "
                      b"until while".split())
_PRIORITY = {b"+": 1, b"-": 1, b"*": 2, b"/": 2, b"%": 2, b"^": 4}
_ROOTS = frozenset(pow(3, i, 257) for i in range(1, 256, 2))
_PRINTS = [v in b"\t\n\r" or 32 <= v < 127 for v in range(256)]
#: For each value: the start keys, as bits, that turn it into a normal letter or sign.
_STARTS = [sum(1 << k for k in range(256) if _PRINTS[v + k & 255]) for v in range(256)]


# --- numbers written as sums ------------------------------------------------

def _tokens(code):
    out = []
    for match in _TOKEN.finditer(code):
        kind, text = match.lastgroup, match[0]
        if kind == "n":
            low = text.lower()
            value = int(low, 16) if low[:2] == b"0x" else int(low, 2) if low[:2] == b"0b" else \
                int(low) if low.isdigit() else _whole(float(low))
            out.append(("n", value))
        else:
            out.append((kind, unescape(text[1:-1]) if kind == "s" else text))
    return out


def _whole(value):
    """Lua has no difference between 3 and 3.0, and sums can be off by a tiny bit."""
    if isinstance(value, float) and abs(value) < 1 << 53:
        near = round(value)
        if abs(value - near) < 1e-3 * max(1.0, abs(value) / (1 << 40)) and (near or value == 0):
            return near
    return value


def _apply(sign, left, right):
    if sign == b"+":
        return left + right
    if sign == b"-":
        return left - right
    if sign == b"*":
        return left * right if abs(left) < 1e100 and abs(right) < 1e100 else None
    if sign == b"^":
        value = float(left) ** float(right)
        return value if isinstance(value, float) else None
    return left / right if sign == b"/" else left % right


def _number(tokens, i, least, depth=0):
    """Work out the sum that starts at ``i``. Returns (value, where it ends) or None if it is not only numbers."""
    if depth > 80 or i >= len(tokens):
        return None
    kind, value = tokens[i]
    if kind == "n":
        i += 1
    elif value == b"-":
        inner = _number(tokens, i + 1, 3, depth + 1)
        if inner is None:
            return None
        value, i = -inner[0], inner[1]
    elif value == b"(" and kind == "p":
        inner = _number(tokens, i + 1, 1, depth + 1)
        if inner is None or inner[1] >= len(tokens) or tokens[inner[1]][1] != b")":
            return None
        value, i = inner[0], inner[1] + 1
    else:
        return None
    while i < len(tokens):
        kind, sign = tokens[i]
        priority = _PRIORITY.get(sign, 0) if kind == "p" else 0
        if not priority or priority < least:
            break
        right = _number(tokens, i + 1, priority + (sign != b"^"), depth + 1)
        if right is None:
            break
        after = tokens[right[1]] if right[1] < len(tokens) else ("p", b"")
        if after[0] == "p" and _PRIORITY.get(after[1], 0) >= priority + (sign != b"^"):
            break  # that number belongs to something that is not a number
        try:
            result = _apply(sign, value, right[0])
        except (ArithmeticError, ValueError):
            result = None
        if result is None:
            return None
        value, i = _whole(result), right[1]
    return value, i


def _fold(tokens):
    """Replace every sum of plain numbers by its result."""
    out, i = [], 0
    while i < len(tokens):
        kind, value = tokens[i]
        if kind == "n" or kind == "p" and value in b"-(":
            before = out[-1] if out else ("p", b";")
            operand = before[0] in "ns" or before[0] == "w" and before[1] not in _KEYWORDS or \
                before[0] == "p" and before[1] in (b")", b"]", b"}", b"...")
            if not operand:
                least = _PRIORITY.get(before[1], 0) + 1 if before[0] == "p" else 1
                result = _number(tokens, i, least) if least < 5 else None
                if result:
                    out.append(("n", result[0]))
                    i = result[1]
                    continue
        out.append((kind, value))
        i += 1
    return out


# --- the list of texts ------------------------------------------------------

def _alphabets(tokens):
    """The tables {character = number}, by their size."""
    found = {}
    for start, token in enumerate(tokens):
        if token != ("p", b"{"):
            continue
        places, i = {}, start + 1
        while i + 2 < len(tokens):
            if tokens[i][0] == "w" and len(tokens[i][1]) == 1:
                key, i = tokens[i][1], i + 1
            elif tokens[i] == ("p", b"[") and tokens[i + 1][0] == "s" and len(tokens[i + 1][1]) == 1 \
                    and tokens[i + 2] == ("p", b"]"):
                key, i = tokens[i + 1][1], i + 3
            else:
                break
            if i + 2 >= len(tokens) or tokens[i] != ("p", b"=") or tokens[i + 1][0] != "n":
                break
            places[key[0]] = tokens[i + 1][1]
            i += 2
            if tokens[i][1] not in (b",", b";"):
                break
            i += 1
        if len(places) in (64, 85) and set(places.values()) == set(range(len(places))):
            found.setdefault(len(places), places)
    return found


def _lists(tokens):
    """All tables that hold nothing but texts, the longest first."""
    found, i = [], 0
    while i < len(tokens):
        if tokens[i] == ("p", b"{"):
            texts, j = [], i + 1
            while j + 1 < len(tokens) and tokens[j][0] == "s":
                texts.append(tokens[j][1])
                j += 1
                if tokens[j][0] != "p" or tokens[j][1] not in b",;":
                    break
                j += 1
            if texts and j < len(tokens) and tokens[j] == ("p", b"}"):
                found.append(texts)
                i = j
        i += 1
    return sorted(found, key=len, reverse=True)


def _base64(data, places):
    body = data.rstrip(b"=")
    if len(data) % 4 or len(data) - len(body) > 2 or len(body) % 4 == 1:
        return None
    bits = 0
    out = bytearray()
    for start in range(0, len(body), 4):
        part = body[start:start + 4]
        bits = 0
        for c in part:
            if c not in places:
                return None
            bits = bits << 6 | places[c]
        size = len(part) * 6 // 8
        out += (bits >> len(part) * 6 - size * 8).to_bytes(size, "big")
    return bytes(out)


def _base85(data, places):
    out = bytearray()
    for start in range(0, len(data), 5):
        part = data[start:start + 5]
        value = 0
        for i in range(5):
            code = places.get(part[i]) if i < len(part) else 84
            if code is None:
                return None
            value = value * 85 + code
        if value >> 32 or len(part) == 1:
            return None
        out += value.to_bytes(4, "big")[:len(part) - 1]
    return bytes(out)


def _decode(texts, alphabets):
    """Undo the own alphabets. A text that does not fit is None."""
    a64, a85 = alphabets.get(64), alphabets.get(85)
    if not (a64 and a85):
        return [_base64(t, a64) if a64 else _base85(t, a85) for t in texts]
    # with both, the first character of each text tells which one it is
    marks = [m for m, _ in collections.Counter(t[0] for t in texts if t).most_common(4)]
    best = []
    for left in marks:
        for right in [m for m in marks if m != left] or [None]:
            for one, two in ((left, right), (right, left)):
                out = [_base64(t[1:], a64) if t[:1] == bytes([one or 0]) else
                       _base85(t[1:], a85) if t[:1] == bytes([two or 0]) else None for t in texts]
                if sum(t is not None for t in out) > sum(t is not None for t in best) or not best:
                    best = out
    return best


def _turned(texts, numbers):
    """The list is stored turned by some places; the script turns it back with 1,all  1,n  n+1,all."""
    size = len(texts)
    for i, (_, value) in enumerate(numbers):
        if value != 1 or i + 1 >= len(numbers) or numbers[i + 1][1] != size:
            continue
        for j in range(i + 2, min(i + 7, len(numbers) - 1)):
            part = numbers[j + 1][1]
            if numbers[j][1] == 1 and isinstance(part, int) and 0 < part < size:
                for k in range(j + 2, min(j + 7, len(numbers) - 1)):
                    if numbers[k][1] == part + 1 and numbers[k + 1][1] == size:
                        back = texts[::-1]
                        return back[:part][::-1] + back[part:][::-1]
    return None


def _uses(tokens, texts):
    """[(place in the script, number of the text)] for every use of the list through its helper function."""
    helpers = {}
    for i in range(len(tokens) - 9):
        if tokens[i] != ("w", b"function"):
            continue
        j = i + 1
        name = None
        if tokens[j][0] == "w":
            name, j = tokens[j][1], j + 1
        elif i > 1 and tokens[i - 1] == ("p", b"=") and tokens[i - 2][0] == "w":
            name = tokens[i - 2][1]
        part = tokens[j:j + 11]
        if name is None or len(part) < 9 or part[0][1] != b"(" or part[1][0] != "w" or part[2][1] != b")" \
                or part[3][1] != b"return" or part[4][0] != "w" or part[5][1] != b"[" or part[6] != part[1]:
            continue
        if part[7][1] == b"]":
            helpers[name] = 0
        elif part[7][1] in (b"+", b"-") and part[8][0] == "n" and part[9][1] == b"]":
            helpers[name] = part[8][1] if part[7][1] == b"+" else -part[8][1]
    best = []
    for name, offset in helpers.items():
        found = []
        for i in range(len(tokens) - 3):
            if tokens[i] == ("w", name) and tokens[i + 1][1] == b"(" and tokens[i + 2][0] == "n" and tokens[i + 3][1] == b")":
                place = tokens[i + 2][1] + offset
                if isinstance(place, int) and 1 <= place <= len(texts):
                    found.append((i, place - 1))
        if len(found) > len(best):
            best = found
    return best


# --- the encryption ---------------------------------------------------------

class _Keys:
    def __init__(self, multiply, add, root):
        self.multiply, self.add, self.root = multiply, add, root

    def sums(self, data, seed):
        """The text apart from its start key, which only moves all letters by the same amount."""
        out = bytearray()
        big, small, value = seed % M45, seed % 255 + 2, 0
        for start in range(0, len(data), 4):
            big = (big * self.multiply + self.add) % M45
            small = small * self.root % 257
            while small == 1:
                small = small * self.root % 257
            turn = small % 32
            word = big >> 13 - (small - turn) // 32 & 0xFFFFFFFF
            word = (word >> turn | word << 32 - turn) & 0xFFFFFFFF
            for c, r in zip(data[start:start + 4], word.to_bytes(4, "big")):
                value = value + c + r & 255
                out.append(value)
        return bytes(out)

    def starts(self, data, seed):
        """The start keys, as bits, that make the text readable."""
        bits = -1
        for value in self.sums(data[:4], seed):
            bits &= _STARTS[value]
        if bits and len(data) > 4:
            for value in self.sums(data[:16], seed)[4:]:
                bits &= _STARTS[value]
        return bits


def _near(numbers, anchors, wanted, most, reach=60):
    """The different numbers that satisfy ``wanted`` around the anchors, closest first."""
    found = {}
    for at in anchors:
        for i in range(max(0, at - reach), min(len(numbers), at + reach + 1)):
            value = numbers[i][1]
            if isinstance(value, int) and wanted(value):
                found[value] = min(found.get(value, reach), abs(i - at))
    return sorted(found, key=found.get)[:most]


def _natural(text):
    return sum(_WEIGHT[v] for v in text) / max(1, len(text))


def _solve(numbers, sample):
    """Find the keys with which most of the sample becomes readable. sample = [(data, [possible numbers])]"""
    anchors = [i for i, (_, v) in enumerate(numbers) if v == M45][:40]
    rounds = [i for i, (_, v) in enumerate(numbers) if v == 257][:40]
    adds = _near(numbers, anchors, lambda v: v & 1 and 1 << 16 < v < M45, 12)
    multiplies = _near(numbers, anchors, lambda v: v % 4 == 1 and 0 < v < 256, 16)
    roots = _near(numbers, rounds, lambda v: v in _ROOTS, 16)
    best = (0, None, 0)
    for add in adds:
        for multiply in multiplies:
            for root in roots:
                keys = _Keys(multiply, add, root)
                votes, proof = collections.Counter(), {}
                for number, (data, seeds) in enumerate(sample):
                    bits = 0
                    for seed in seeds:
                        bits |= keys.starts(data, seed)
                    if bits:
                        for k in range(256):
                            if bits >> k & 1:
                                votes[k] += 1
                                proof[k] = proof.get(k, 0) + min(16, len(data))
                    elif number > 12 and not votes:
                        break
                for k, count in votes.most_common(8):
                    if count < min(2, len(sample)) or count < 0.4 * len(sample) or proof[k] < 8:
                        continue
                    # a start key next to the right one gives readable nonsense, so look for real words
                    clear = [max((bytes(v + k & 255 for v in keys.sums(data, seed)) for seed in seeds
                                  if keys.starts(data, seed) >> k & 1), key=_natural, default=b"") for data, seeds in sample[:20]]
                    score = proof[k] + 10 * _natural(b"".join(clear)) + 100 * _words(clear)[0]
                    if score > best[0]:
                        best = score, keys, k
                if best[1] and best[0] > 150:
                    return best[1:]
    return best[1:] if best[1] else None


# --- all together -----------------------------------------------------------

def texts(source):
    """Return None if this is not Prometheus, or
    (texts, number of texts that stay hidden, number of very short ones that stay unsure, whether text was encrypted)."""
    start = source[:4_000_000]
    plain = b"35184372088832" in start and b"257" in start
    if not plain and not _ALPHABET.search(start):
        return ([], 1, 0, True) if _APART.search(start) and re.search(rb"\blocal function \w+\(|function\(", start) else None
    code, _ = split_comments(source)
    tokens = _fold(_tokens(code))
    numbers = [(i, value) for i, (kind, value) in enumerate(tokens) if kind == "n"]
    alphabets = _alphabets(tokens)
    encrypted = any(v == M45 for _, v in numbers) and any(v == 257 for _, v in numbers)
    if not alphabets and not encrypted:
        return None

    array, damaged = [], 0
    if alphabets:
        for stored in _lists(tokens)[:5]:
            out = _decode(stored, alphabets)
            damaged = sum(t is None for t in out)
            if out and damaged <= 0.02 * len(out):
                array = [t or b"" for t in out]
                break
        else:
            # one table alone can also belong to a normal base64 function
            return ([], 1, 0, encrypted) if encrypted or len(alphabets) > 1 else None
        array = _turned(array, numbers) or array
        uses = _uses(tokens, array)
    else:
        uses = [(i, len(array) + n) for n, i in enumerate(i for i, t in enumerate(tokens) if t[0] == "s")]
        array = [tokens[i][1] for i, _ in uses]
    show = lambda items: list(dict.fromkeys(t.decode("utf-8", "replace") for t in items if t))
    if not encrypted:
        if not alphabets:
            return None
        if sum(map(readable, filter(None, array))) < 0.8 * sum(map(bool, array)):
            return None
        return show(array), damaged, 0, False

    # every encrypted text has a big number of its own, directly behind it or, in mixed order, near it
    seeds = [(i, v) for i, v in numbers if isinstance(v, int) and 1 << 18 < v < M45 and v not in (1 << 24, 1 << 32)]
    places = [i for i, _ in seeds]
    direct, loose = {}, []
    at = 0
    for use, number in sorted(uses):
        end = use + (4 if alphabets else 1)
        if end + 2 < len(tokens) and tokens[end][1] == b"," and tokens[end + 1][0] == "n" and tokens[end + 2][1] == b")" \
                and isinstance(tokens[end + 1][1], int) and 0 <= tokens[end + 1][1] <= M45:
            direct[use] = number, tokens[end + 1][1]
            continue
        while at < len(places) and places[at] < use:
            at += 1
        loose.append((use, number, at))
    if direct:
        sample = [(array[n], [seed]) for n, seed in direct.values()]
    else:
        sample = [(array[n], [v for _, v in seeds[max(0, a - 12):a + 12]]) for _, n, a in loose if not readable(array[n])]
    sample = sorted((s for s in sample if len(s[0]) > 2 and s[1]), key=lambda s: -len(s[0]))[:40]
    solved = _solve(numbers, sample) if sample else None
    if not solved and not alphabets and sum(not readable(array[n]) for n, _ in direct.values()) < 5:
        return None  # only a script with the same two numbers in it
    if not solved:
        hidden = sum(not readable(t) for t in array) or len(direct)
        return show(t for t in array if readable(t)), max(hidden, 1), 0, True
    keys, first = solved

    def clear(data, seed):
        return bytes(v + first & 255 for v in keys.sums(data, seed))

    found, used = {}, set()
    for number, seed in direct.values():
        found[number] = clear(array[number], seed)

    def pair(least, ascii_only):
        """Find the number that belongs to each remaining text in mixed order."""
        for use, number, a in loose:
            data = array[number]
            if number in found or len(data) < least:
                continue
            choices = []
            for i in range(max(0, a - 150), min(len(seeds), a + 150)):
                if i not in used and (not ascii_only or keys.starts(data, seeds[i][1]) >> first & 1):
                    text = clear(data, seeds[i][1])
                    if readable(text):
                        choices.append((_natural(text) + _words([text])[0] - 0.02 * abs(i - a), i, text))
            choices.sort(reverse=True)
            if choices and (len(data) > 3 or len(choices) == 1):
                found[number] = choices[0][2]
                used.add(choices[0][1])

    for _, number, _ in loose:
        data = array[number]
        if not data or len(data) > 3 and readable(data) and (len(data) > 7 or _natural(data) > 1.2):
            found[number] = array[number]  # was never encrypted
    # the long ones first: they prove which number is theirs, and leave fewer for the short ones
    for least in (12, 6, 4):
        pair(least, True)
    pair(4, False)  # texts in other languages
    pair(1, True)
    if alphabets:
        for number, data in enumerate(array):
            if number not in found and len(data) > 3 and readable(data):
                found[number] = data
    missing = [array[n] for n in range(len(array)) if n not in found] if alphabets else \
        [array[n] for n in {n for _, n, _ in loose} if n not in found]
    short = sum(len(data) < 4 for data in missing)
    return show(found[n] for n in sorted(found)), len(missing) - short + damaged, short, True
