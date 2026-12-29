"""Read the text of Luraph 13 and 14 files without knowing their layout.

Every string has a second key laid over it: its first byte is the start value of ``k = (a*k + c) % 256``,
and a fixed value is mixed in as well. Luraph 13 adds a first key that runs on from string to string
through the whole file; only its multiplier changes, once per function. All of these are worked out here
from the data alone.
"""
import collections
import re
import unicodedata

_TEXT = bytes([9, 10, 13, *range(32, 127)])
_ODD = _TEXT + bytes(range(9)) + b"\x0b\x0c"  # colour codes and the like
_IS_TEXT = [v in _TEXT for v in range(256)]
_MULS = range(1, 256, 4)  # with these multipliers and an odd step the key takes all 256 values
_WEIGHT = [2 if v in b"etaoinsrhldcumfpgwybvkxjqz_ " else 0 if 32 <= v < 127 else -6 for v in range(256)]


def _xor(left, right):
    size = len(left)
    return (int.from_bytes(left, "little") ^ int.from_bytes(right, "little")).to_bytes(size, "little")


def readable(data):
    if not data.translate(None, _TEXT):
        return True
    if data.isascii():
        return not data.translate(None, _ODD)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    # Cf: signs that cannot be seen, such as the direction of writing
    return all(c.isprintable() or c in "\t\r\n\a\b\f\v" or unicodedata.category(c) == "Cf" for c in text)


def letters(data):
    """How many bytes of it are text. In a search pattern like ``[\\x80-\\xbf]`` that is not all of them."""
    return len(data) if readable(data) else len(data) - len(data.translate(None, _TEXT))


class _Key:
    """All values of ``k = (mul*k + add) % 256`` in order, and where in that order each one stands."""

    def __init__(self, mul, add, mixed=0):
        order, k = [], 0
        for _ in range(256):
            order.append(k)
            k = (mul * k + add) & 255
        self.at = {v: i for i, v in enumerate(order)}
        self.values = bytes(v ^ mixed for v in order) * 3

    def lay(self, data, start):
        """Undo the key on ``data``; ``start`` is a place in the order."""
        start &= 255
        size = len(data)
        return _xor(data, (self.values[start:start + 256] * (size // 256 + 1))[:size])

    def own(self, data):
        """Undo it when the start value is the first byte."""
        return self.lay(data[1:], self.at[data[0]] + 1) if data else b""


def _mixed(tally):
    """For each of the 256 values: the sum of ``tally[v ^ value] * _WEIGHT[v]``, with a Walsh-Hadamard transform."""
    for _ in range(8):
        left, right = tally[::2], tally[1::2]
        tally = [a + b for a, b in zip(left, right)] + [a - b for a, b in zip(left, right)]
    return tally


_WEIGHTS = _mixed(_WEIGHT)
_TOP = bytes(v >> 5 for v in range(256))

MAX_WORK = 20_000_000    # places looked at when searching for lists

_all_keys = {}


def _second_keys():
    if not _all_keys:
        _all_keys.update({(a, c): _Key(a, c) for a in _MULS for c in range(1, 256, 2)})
    return _all_keys


def _narrow(samples, pairs, count, size, keep):
    """Keep the keys that leave the top three bits of the text looking like text."""
    keys, scored = _second_keys(), []
    starts = [sample[0] for sample in samples[:count]]
    data = b"".join(sample[1:size] for sample in samples[:count])
    for pair in pairs:
        at, values = keys[pair].at, keys[pair].values
        text = _xor(data, b"".join([values[at[v] + 1:at[v] + size] for v in starts])).translate(_TOP)
        tally = sorted(map(text.count, range(8)))
        scored.append((tally[-1] + tally[-2] + tally[-3] / 2, pair))
    scored.sort(reverse=True)
    return [pair for _, pair in scored[:keep]]


def _solve(samples):
    """Find the second key from raw strings. Returns (score, key); a wrong key scores below -2."""
    samples = [s for s in samples if len(s) >= 6][:30]
    if len(samples) < 3:
        return -9, None
    keys, best = _second_keys(), (-9, None)
    pairs = _narrow(samples, _narrow(samples, keys, 5, 5, 1500), 20, 6, 60)
    for pair in pairs:
        text = b"".join(keys[pair].own(s[:300]) for s in samples)
        scores = _mixed([a * b for a, b in zip(_mixed([*map(text.count, range(256))]), _WEIGHTS)])
        mixed = max(range(256), key=scores.__getitem__)
        score = scores[mixed] / 256 / len(text)
        if score > best[0]:
            best = score, (*pair, mixed)
    return best[0], _Key(*best[1])


# --- Luraph 13 --------------------------------------------------------------

_Hit = collections.namedtuple("_Hit", "pos size mul start text score")


class _Reader13:
    """Follows the first key through a file. Strings are: marker, 32-bit size, junk bytes, text."""

    def __init__(self, data, add, marker, junk):
        self.data, self.marker, self.junk = data, marker, junk
        self.keys = {mul: _Key(mul, add) for mul in _MULS}
        self.second = None

    def size(self, pos):
        """The size of the string at ``pos``, or 0 if there cannot be one."""
        d = self.data
        if pos + 5 > len(d) or d[pos] != self.marker or d[pos + 3] or d[pos + 4]:
            return 0
        size = d[pos + 1] | d[pos + 2] << 8
        return size if size >= self.junk and pos + 5 + size <= len(d) else 0

    def next(self, pos, end=None):
        return self.data.find(self.marker, pos, len(self.data) if end is None else end)

    def chain(self, pos, most=6):
        """The string at ``pos`` and those that follow it closely; numbers may stand in between."""
        out, end = [], pos
        while len(out) < most:
            at = self.next(end, end + 40)
            while at >= 0 and not self.size(at):
                at = self.next(at + 1, end + 40)
            if at < 0:
                break
            out.append((at, self.size(at)))
            end = at + 5 + self.size(at)
        return out

    def after(self, size, mul, state):
        """The key value that is left after a string of this size."""
        key = self.keys[mul]
        return key.values[(key.at[state] + size) & 255]

    def raw(self, pos, size, mul, state):
        key = self.keys[mul]
        return key.lay(self.data[pos + 5:pos + 5 + size], key.at[state])[self.junk:]

    def text(self, pos, size, mul, state):
        raw = self.raw(pos, size, mul, state)
        return self.second.own(raw) if self.second else raw

    def score(self, chain, mul, state):
        """How much readable text this key gives, up to the second string that does not fit."""
        score = misses = 0
        for pos, size in chain:
            text = self.text(pos, size, mul, state)
            state = self.after(size, mul, state)
            if readable(text):
                score += len(text) + 1
            else:
                score -= 2
                misses += 1
                if misses == 2:
                    break
        return score

    def search(self, chain):
        """Try every key on a string, for when the place in the key was lost."""
        pos, size = chain[0]
        skip = self.junk + (self.second is not None)
        if size < skip + 6:
            return None
        best, body, second = None, self.data[pos + 5:pos + 5 + size], self.second
        for mul, key in self.keys.items():
            values = key.values
            for i in range(256):
                shift = second.at[body[self.junk] ^ values[i + self.junk]] + 1 if second else 0
                for j in range(6):
                    v = body[skip + j] ^ values[i + skip + j]
                    if not _IS_TEXT[v ^ second.values[shift + j] if second else v]:
                        break
                else:
                    score = self.score(chain, mul, values[i])
                    if best is None or score > best[0]:
                        best = score, mul, values[i]
        return best if best and best[0] >= 18 else None

    def read(self, pos, states, end=None, mul=None, patience=None):
        """Read on from ``pos``. Returns the strings and the values the key may have at the end.

        Something that looks like a string but is not readable leaves two possibilities:
        it was one (binary data), or it was not a string at all. With ``patience`` it gives up after
        that many failed searches in a row, which happens where text with another key starts.
        """
        failed = 0
        hits, last = [], pos if mul else -999
        pos = self.next(pos, end)
        while pos >= 0:
            size = self.size(pos)
            if not size:
                pos = self.next(pos + 1, end)
                continue
            chain, best = self.chain(pos), None
            letters = sum(n - self.junk - (self.second is not None) for _, n in chain)
            need = min(14, max(4, letters * 0.6))
            for state in states:
                for m in ([mul] if mul else []) + [m for m in _MULS if m != mul]:
                    score = self.score(chain, m, state) + (3 if m == mul and pos - last < 600 else 0)
                    if score >= need and (best is None or score > best[0]):
                        best = score, m, state
                    if best and m == mul:
                        break
                if best:
                    break
            if not best and (len(chain) >= 3 or size >= 24) and sum(n for _, n in chain) >= 22:
                best = self.search(chain[:1] if size >= 24 else chain)
                failed += not best
                if failed == patience:
                    break
            if best:
                score, mul, state = best
                failed = 0 if score >= 17 else failed
                hits.append(_Hit(pos, size, mul, state, self.text(pos, size, mul, state), score))
                states = [self.after(size, mul, state)]
                last = pos + 5 + size
                pos = self.next(last, end)
            else:
                if mul and pos - last <= 40 and size < 4000:
                    states = list(dict.fromkeys(states + [self.after(size, mul, s) for s in states]))[-8:]
                pos = self.next(pos + 1, end)
        return hits, states

    def find_second(self, pos, states):
        """Work out the second key from the strings at ``pos``. Returns (key, first value) or None."""
        chain = self.chain(pos, 60)
        # the multiplier of a function is stored just before its constants
        near = [m for m in _MULS if m in self.data[max(0, pos - 60):pos]]
        best = (-9, None)
        for start in states:
            for mul in near:
                state, samples = start, []
                for at, size in chain:
                    if 8 <= size - self.junk < 300:
                        samples.append(self.raw(at, size, mul, state))
                    state = self.after(size, mul, state)
                score, key = _solve(samples)
                if score > best[0]:
                    best = score, key, mul, start
                if score > 0.3:
                    break
            if best[0] > 0.3:
                break
        if not best[1]:
            return None
        # only believe it when nearly all of the texts come out readable
        _, key, mul, start = best
        state, good, total = start, 0, 0
        for at, size in chain:
            if size > self.junk + 3:
                total += 1
                good += readable(key.own(self.raw(at, size, mul, state)))
            state = self.after(size, mul, state)
        return (key, start) if good >= 4 and good >= 0.8 * total else None


def _marker(data, add):
    """Find the marker byte and the likely numbers of junk bytes from strings that are long enough to be sure."""
    places, best = [], {}
    for pos in range(1, len(data) - 5):
        if data[pos + 3] or data[pos + 4] or data[pos + 2]:
            continue
        size = data[pos + 1]
        if 28 <= size <= 200 and pos + 5 + size <= len(data) and \
                len(set(data[pos + 5:pos + 5 + size])) > size * 0.45:
            places.append((pos, size))
            if len(places) == 400:
                break
    is_text = [bytes(48 + ((v ^ other) in _TEXT) for v in range(256)) for other in range(256)]
    for mul in _MULS:
        key = _Key(mul, add)
        # for each byte: the places in the order where the key makes text of it, as the bits of a number
        order = key.values[263::-1]
        good = [int(order.translate(table), 2) for table in is_text]
        for pos, size in places:
            tail = data[pos + size - 3:pos + 5 + size]
            body = data[pos + 5:pos + 5 + size]
            fits = (1 << 256) - 1
            for i, v in enumerate(tail):
                fits &= good[v] >> i
            starts = []
            while fits:
                starts.append((fits & -fits).bit_length() - 1 - size + 8 & 255)
                fits &= fits - 1
            for start in sorted(starts):
                text = key.lay(body, start)
                junk = next((j for j in range(16) if not text[j:].translate(None, _TEXT)), None)
                if junk is not None:
                    # a wrong multiplier can still give half a text, so keep the most natural one
                    score = sum(_WEIGHT[v] for v in text[junk:]) / size
                    if score > best.get(pos, (0,))[0]:
                        best[pos] = score, junk
    if not best:
        return None, []
    marker = collections.Counter(data[pos] for pos in best).most_common(1)[0][0]
    junk = collections.Counter(junk for pos, (_, junk) in best.items() if data[pos] == marker)
    # junk can look readable by accident, which makes it seem shorter, so there can be several answers
    return marker, [j for j, n in junk.most_common(3) if n >= 0.15 * sum(junk.values())]


def _wordy(text):
    return sum(_WEIGHT[v] > 0 for v in text.lower()) >= 0.8 * len(text)


def _by_function(found, gap=48):
    """Group (start, end, key, text) into functions: their strings lie together and share a key."""
    groups, last = [], None
    for start, end, key, text in found:
        if last is None or key != last[1] or start - last[0] > gap:
            groups.append([])
        groups[-1].append(text)
        last = end, key
    return groups


def texts13(data, add, offsets=()):
    """Return (texts of the protector's own program, texts of the script, whole), the first two per function.

    The second is None if it was not found. ``offsets`` are the numbers that the script subtracts somewhere; with
    the right one the size of every list is known. ``whole`` is True when that proves that no text is missing.
    """
    marker, lengths = _marker(data, add)
    readers = [_Reader13(data, add, marker, junk) for junk in lengths]
    if len(readers) > 1:
        # the right number gives the most text at the start of the file
        readers.sort(key=lambda r: -sum(len(h.text) for h in r.read(1, [data[0]], 15000, patience=8)[0]))
    best = [], None, False
    for reader in readers:
        found = _programs(reader, offsets)
        if found[1]:
            return found
        best = max(best, found, key=lambda f: len(f[0]))
    return best


def _groups13(hits):
    return _by_function((h.pos, h.pos + 5 + h.size, h.mul, h.text) for h in hits)


def _lists13(reader, hits, offsets):
    """All lists of constants in the file: [(places of its texts, multiplier, end)].

    A list is: number of items plus a fixed number, multiplier, one more byte, items. An item is a kind and its value.
    """
    data, votes = reader.data, collections.defaultdict(collections.Counter)
    for a, b in zip(hits, hits[1:]):
        end = a.pos + 5 + a.size
        if a.mul == b.mul and b.pos - end in (1, 2, 5, 9):  # one item stands between these two texts
            votes[data[end]][b.pos - end] += 1
    sizes = {kind: tally.most_common(1)[0][0] for kind, tally in votes.items() if kind != reader.marker}
    best, work = [], 0
    for offset in offsets:
        lists, pos, last = [], 1, len(data) - 6
        work += len(data)
        if work > MAX_WORK:
            return best
        # the highest byte of the number can only have a few values, so look for those
        high = range(max(0, offset + 1 >> 24), min(255, offset + len(data) // 2 >> 24) + 1)
        fits = re.compile(b"(?=...[" + b"".join(b"\\x%02x" % v for v in high) + b"])", re.S) if high else None
        while pos < last:
            match = fits.search(data, pos) if fits else None
            if not match or match.start() >= last:
                break
            pos = match.start()
            count = int.from_bytes(data[pos:pos + 4], "little") - offset
            if not 0 < count < len(data) // 2 or data[pos + 4] & 3 != 1:
                pos += 1
                continue
            at, places = pos + 6, []
            if work > MAX_WORK:
                return best
            for _ in range(count):
                if at < len(data) and data[at] == reader.marker and reader.size(at):
                    places.append(at)
                    at += 5 + reader.size(at)
                elif at < len(data) and data[at] in sizes:
                    at += sizes[data[at]]
                else:
                    at = len(data) + 1
                work += 1
                if at > len(data):
                    break
            if at <= len(data) and places:
                lists.append((places, data[pos + 4], at))
            pos += 1
        if len(lists) > len(best):
            best = lists
    return best


def _whole13(reader, hits, offsets):
    """The texts of the script per function when it is certain that they are all of them, otherwise None.

    Two things have to agree: every list has as many items as it says, and the first key runs on from list to list
    without a jump, from the first text to the last. A text that was left out would have moved the key.
    """
    first = hits[0]
    lists = [found for found in _lists13(reader, hits, offsets) if first.pos <= found[0][-1]]
    if not lists or first.pos not in lists[0][0]:
        return None

    def read(places, mul, state):
        texts = []
        for pos in places:
            size = reader.size(pos)
            texts.append(reader.text(pos, size, mul, state))
            state = reader.after(size, mul, state)
        return texts, state

    skipped = sum(reader.size(pos) for pos in lists[0][0] if pos < first.pos)
    # a few bytes can look like a short list by accident, so go both ways until a long list shows which was right
    ways = [(reader.after(-skipped, lists[0][1], first.start), 0, ())]
    proven = 0
    for places, mul, after in lists:
        size = sum(reader.size(pos) - reader.junk - 1 for pos in places)
        found = []
        for state, end, taken in ways:
            if places[0] < end:
                continue  # it lies inside the one before
            texts, following = read(places, mul, state)
            if size < 12 or sum(map(letters, texts)) >= 0.8 * size:
                found.append((following, after, (*taken, texts)))
        if size >= 12 and found:
            ways, proven = found, places[0]
        else:
            # keep one way for each value of the key, the one that leaves out the least
            ways = list({way[:2]: way for way in sorted(ways + found, key=lambda way: len(way[2]))}.values())[-64:]
    groups = list(max(ways, key=lambda way: len(way[2]))[2])
    known, sure = {t for texts in groups for t in texts}, [hit for hit in hits if len(hit.text) >= 10 and hit.score >= 17]
    whole = proven and sure and all(hit.text in known for hit in sure) and proven >= sure[-1].pos - 5000
    return groups if whole else None


def _programs(reader, offsets=()):
    data = reader.data
    own, _ = reader.read(1, [data[0]], patience=30)
    sure = [i for i, hit in enumerate(own) if hit.score >= 17 and len(hit.text) >= 6 and _wordy(hit.text)]
    if not sure:
        return [], None, False
    own = own[:sure[-1] + 1]
    last = own[-1]
    start = pos = last.pos + 5 + last.size
    first = [reader.after(last.size, last.mul, last.start)]
    tries = 0
    while tries < 12 and (pos := reader.next(pos)) >= 0:
        chain = reader.chain(pos, 60) if reader.size(pos) else ()
        if len(chain) >= 6 and sum(n for _, n in chain) >= 80 and sum(n < 400 for _, n in chain[:6]) >= 4:
            tries += 1
            between, states = reader.read(start, first, pos, last.mul)
            second = reader.find_second(pos, states)
            if second:
                own += between
                reader.second = second[0]
                hits, _ = reader.read(pos, [second[1]])
                whole = _whole13(reader, hits, offsets)
                return _groups13(own), whole or _groups13(hits), bool(whole)
        pos += 1
    return _groups13(own), None, False


# --- Luraph 14 --------------------------------------------------------------

def _varint(data, pos):
    value = shift = 0
    while pos < len(data) and shift < 21:
        c = data[pos]
        pos += 1
        value |= (c & 127) << shift
        shift += 7
        if c < 128:
            return value, pos
    return 0, pos


def texts14(data, offsets=()):
    """The strings of a Luraph 14 file: marker, size in 7-bit steps, text.

    Returns (texts per place, whole list of texts); each is None if it cannot be read. ``offsets`` are the
    numbers that the script subtracts somewhere, one of which belongs to the size of the list.
    """
    def record(pos):
        size, start = _varint(data, pos + 1)
        return start, start + size if size and start + size <= len(data) else 0

    # the marker is a byte that is often followed by a size that ends at the same byte again, twice in a row
    votes = collections.Counter()
    for pos in range(len(data) - 3):
        _, end = record(pos)
        if 4 < end - pos < 200 and end < len(data) and data[end] == data[pos]:
            _, end = record(end)
            if end and end < len(data) and data[end] == data[pos]:
                votes[data[pos]] += 1
    best = (0, None, None)
    for marker, _ in votes.most_common(6):
        samples, pos = [], 0
        while len(samples) < 400 and (pos := data.find(marker, pos)) >= 0:
            start, end = record(pos)
            if 8 <= end - start < 200 and end < len(data) and data[end] == marker:
                samples.append(data[start:end])
                pos = end
            else:
                pos += 1
        # not every sample is a real string, so try a few different handfuls
        for offset in range(0, min(len(samples), 120), 30):
            score, key = _solve(samples[offset:offset + 30])
            good = sum(readable(key.own(s)) for s in samples) if score > -2 else 0
            if good >= 0.5 * len(samples) and good > max(best[0], 9):
                best = good, marker, key
    if not best[0]:
        return None, None
    found = _all14(data, best[1], record, best[2])
    return _by_function(found), _list14(data, best[1], record, best[2], found, offsets) if found else None


def _all14(data, marker, record, key):
    found, pos, last = [], 0, -999
    while (pos := data.find(marker, pos)) >= 0:
        start, end = record(pos)
        text = key.own(data[start:end]) if end else b""
        # a short text proves little, so only trust it close to another one
        if text and readable(text) and (len(text) >= 6 or pos - last <= (200 if len(text) >= 3 else 30)):
            found.append((pos, end, 0, text))
            pos = last = end
        else:
            pos += 1
    return found


def _list14(data, marker, record, key, found, offsets):
    """The whole list of constants, or None.

    It starts with the number of its items, plus a fixed number that stands in the script. When exactly that
    many items follow and nearly all texts found before are among them, then nothing is missing.
    An item is a kind and its value: a text, a number of 8 bytes, or something short like true and false.
    """
    # numbers stand between the texts, which shows what kinds they have
    kinds = collections.Counter(data[a[1]] for a, b in zip(found, found[1:]) if b[0] - a[1] == 9)
    known = {kind: 9 for kind, n in kinds.items() if n >= 3 and kind != marker}

    def step(pos):
        if pos < len(data):
            if data[pos] == marker:
                return record(pos)[1] or (pos + 2 if data[pos + 1:pos + 2] == b"\0" else 0)
            if data[pos] in known:
                return pos + known[data[pos]]
        return 0

    def follows(pos, most):
        for _ in range(most):
            pos = step(pos)
            if not pos:
                return False
        return True

    places, tries = {pos for pos, *_ in found}, 0
    for at in range(max(0, found[0][0] - 3000), found[0][0]):
        value, start = _varint(data, at)
        for offset in offsets:
            count = value - offset
            if not len(found) <= count <= len(data) // 2:
                continue
            for first in (start, start + 1, start + 2):
                if not follows(first, 1):
                    continue
                tries += 1
                if tries > 2000:
                    return None
                pos, texts, hits = first, [], 0
                for left in range(count - 1, -1, -1):
                    end = step(pos)
                    if not end:
                        end = next((pos + n for n in (1, 2, 5, 9) if follows(pos + n, min(left, 2))), 0)
                    if not end or end > len(data):
                        break
                    if data[pos] == marker:
                        texts.append(key.own(data[slice(*record(pos))]))
                        hits += pos in places
                    pos = end
                else:
                    if hits >= 0.95 * len(places):
                        return texts
    return None
