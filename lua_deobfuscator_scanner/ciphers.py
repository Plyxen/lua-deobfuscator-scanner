"""Open data that was encrypted with a key that stands in the script. It only decrypts.

All blocks are worked on at the same time: the first bytes of all blocks are one long value, the second bytes are the next one,
and so on. That way Python opens a megabyte in well under a second.
"""
import base64
import binascii
import hashlib
import hmac
import re


class Wrong(ValueError):
    """The key, the size or the end of the data does not fit."""


# --- AES ---

def _times(a, b):
    found = 0
    while b:
        found ^= a if b & 1 else 0
        a = a << 1 ^ (0x11B if a & 0x80 else 0)
        b >>= 1
    return found


def _boxes():
    box, back, p, q = [0] * 256, [0] * 256, 1, 1
    while True:
        p = _times(p, 3)
        q = _times(q, 0xF6)  # one divided by 3
        value = 0x63
        for turn in range(5):
            value ^= (q << turn | q >> 8 - turn) & 255
        box[p], back[value] = value, p
        if p == 1:
            break
    box[0], back[0x63] = 0x63, 0
    return bytes(box), bytes(back)


_BOX, _BACK = _boxes()
_BY = {n: bytes(_times(v, n) for v in range(256)) for n in (1, 2, 3, 9, 11, 13, 14)}


def _round_keys(key):
    size = len(key) // 4
    words, step = [key[i:i + 4] for i in range(0, len(key), 4)], 1
    while len(words) < 4 * (size + 7):
        word = words[-1]
        if len(words) % size == 0:
            word = bytes([_BOX[word[1]] ^ step, _BOX[word[2]], _BOX[word[3]], _BOX[word[0]]])
            step = _times(step, 2)
        elif size > 6 and len(words) % size == 4:
            word = word.translate(_BOX)
        words.append(bytes(a ^ b for a, b in zip(words[-size], word)))
    return [b"".join(words[i:i + 4]) for i in range(0, len(words), 4)]


def _xor(a, b):
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")


def _mixed(state, factors):
    """Every column times the matrix that starts with ``factors``."""
    size, found = len(state[0]), []
    for place in range(16):
        first, row, value = place & ~3, place & 3, 0
        for i in range(4):
            value ^= int.from_bytes(state[first + i].translate(_BY[factors[i - row & 3]]), "big")
        found.append(value.to_bytes(size, "big"))
    return found


_CHANGED = [bytes(v ^ k for v in range(256)) for k in range(256)]


def _with_key(state, key, table=bytes(range(256))):
    return [part.translate(table.translate(_CHANGED[k])) for part, k in zip(state, key)]


def _aes(data, key, encrypt=False):
    """Every block of 16 bytes on its own."""
    if len(key) not in (16, 24, 32) or len(data) % 16:
        raise Wrong("size")
    if not data:
        return b""
    keys = _round_keys(key)
    state = [data[i::16] for i in range(16)]
    if encrypt:
        state = _with_key(state, keys[0])
        for number, key in enumerate(keys[1:], 1):
            state = [state[i + 4 * (i & 3) & 15].translate(_BOX) for i in range(16)]
            state = _with_key(_mixed(state, (2, 3, 1, 1)) if number < len(keys) - 1 else state, key)
    else:
        state = _with_key(state, keys[-1])
        for number in range(len(keys) - 2, -1, -1):
            state = _with_key([state[i - 4 * (i & 3) & 15] for i in range(16)], keys[number], _BACK)
            state = _mixed(state, (14, 11, 13, 9)) if number else state
    out = bytearray(len(data))
    for i, part in enumerate(state):
        out[i::16] = part
    return bytes(out)


# --- DES and Triple DES ---

def _table(text):
    return [int(n) - 1 for n in text.split()]


_PC1 = _table("57 49 41 33 25 17 9 1 58 50 42 34 26 18 10 2 59 51 43 35 27 19 11 3 60 52 44 36 "
              "63 55 47 39 31 23 15 7 62 54 46 38 30 22 14 6 61 53 45 37 29 21 13 5 28 20 12 4")
_PC2 = _table("14 17 11 24 1 5 3 28 15 6 21 10 23 19 12 4 26 8 16 7 27 20 13 2 "
              "41 52 31 37 47 55 30 40 51 45 33 48 44 49 39 56 34 53 46 42 50 36 29 32")
_FIRST = _table("58 50 42 34 26 18 10 2 60 52 44 36 28 20 12 4 62 54 46 38 30 22 14 6 64 56 48 40 32 24 16 8 "
                "57 49 41 33 25 17 9 1 59 51 43 35 27 19 11 3 61 53 45 37 29 21 13 5 63 55 47 39 31 23 15 7")
_SPREAD = _table("16 7 20 21 29 12 28 17 1 15 23 26 5 18 31 10 2 8 24 14 32 27 3 9 19 13 30 6 22 11 4 25")
_S = [bytes(int(c, 16) for c in rows) for rows in (
    "e4d12fb83a6c59070f74e2d1a6cb953841e8d62bfc973a50fc8249175b3ea06d", "f18e6b34972dc05a3d47f28ec01a69b50e7ba4d158c6932fd8a13f42b67c05e9",
    "a09e63f51dc7b428d709346a285ecbf1d6498f30b12c5ae71ad069874fe3b52c", "7de3069a1285bc4fd8b56f03472c1ae9a690cb7df13e52843f06a1d8945bc72e",
    "2c417ab6853fd0e9eb2c47d150fa3986421bad78f9c5630eb8c71e2d6f09a453", "c1af92680d34e75baf427c9561de0b389ef528c3704a1db6432c95fabe17608d",
    "4b2ef08d3c975a61d0b7491ae35c2f8614bdc37eaf6805926bd814a7950fe23c", "d2846fb1a93e50c71fd8a374c56b0e927b419ce206adf35821e74a8dfc90356b")]
#: For each box and each of its 4 bits: the bit for every value of the 6 bits that go in.
_BITS = [[bytes((box[(v & 32 | (v & 1) << 4) | v >> 1 & 15] >> 3 - bit) & 1 for v in range(64)) + bytes(192) for bit in range(4)] for box in _S]
_ONE = [bytes(v >> 7 - bit & 1 for v in range(256)) for bit in range(8)]


def _des_keys(key):
    bits = [key[i // 8] >> 7 - i % 8 & 1 for i in _PC1]
    left, right, keys = bits[:28], bits[28:], []
    for number in range(16):
        turn = 1 if number in (0, 1, 8, 15) else 2
        left, right = left[turn:] + left[:turn], right[turn:] + right[:turn]
        both = left + right
        chosen = [both[i] for i in _PC2]
        keys.append([int("".join(map(str, chosen[i:i + 6])), 2) for i in range(0, 48, 6)])
    return keys


def _des(data, key):
    """Decrypt blocks of 8 bytes with one, two or three keys. Every bit is a row of its own."""
    if len(key) not in (8, 16, 24) or len(data) % 8:
        raise Wrong("size")
    if not data:
        return b""
    size = len(data) // 8
    every = int.from_bytes(b"\1" * size, "big")
    parts = [data[i::8] for i in range(8)]
    rows = [int.from_bytes(parts[i // 8].translate(_ONE[i % 8]), "big") for i in _FIRST]
    keys = [key[i:i + 8] for i in range(0, len(key), 8)]
    order = [(keys[-1] if len(keys) == 3 else keys[0], True), (keys[1], False), (keys[0], True)] if len(keys) > 1 else [(key, True)]
    for one, back in order:
        rounds = _des_keys(one)
        left, right = rows[:32], rows[32:]
        for numbers in reversed(rounds) if back else rounds:
            made = []
            for box in range(8):
                value = 0
                for bit in range(6):
                    value = value << 1 | right[4 * box + bit - 1 & 31]
                value = (value ^ numbers[box] * every).to_bytes(size, "big")
                made += [int.from_bytes(value.translate(table), "big") for table in _BITS[box]]
            left, right = right, [a ^ made[i] for a, i in zip(left, _SPREAD)]
        rows = right + left
    out = [0] * 8
    for row, place in zip(rows, _FIRST):
        out[place // 8] |= row << 7 - place % 8
    found = bytearray(len(data))
    for i, part in enumerate(out):
        found[i::8] = part.to_bytes(size, "big")
    return bytes(found)


# --- how blocks hang together ---

def _without_end(data, size, padding):
    if padding in ("none", "zeros"):
        return data
    count = data[-1] if data else 0
    if not 1 <= count <= size or padding == "pkcs7" and data[-count:] != bytes([count]) * count:
        raise Wrong("end")
    return data[:-count]


def decrypt(sort, mode, key, iv, data, padding="pkcs7"):
    """``sort`` is "aes" or "des", which also stands for Triple DES. Raises ``Wrong`` when something does not fit."""
    key, iv, data = bytes(key), bytes(iv or b""), bytes(data)
    if mode in ("ctr", "gcm"):
        if sort != "aes" or mode == "gcm" and len(iv) != 12 or mode == "ctr" and len(iv) != 16:
            raise Wrong("size")
        start = int.from_bytes(iv + (b"\0\0\0\2" if mode == "gcm" else b""), "big")
        count = (len(data) + 15) // 16
        stream = _aes(b"".join([(start + i & (1 << 128) - 1).to_bytes(16, "big") for i in range(count)]), key, True)
        return _xor(data, stream[:len(data)])
    size, plain = (16, _aes(data, key)) if sort == "aes" else (8, _des(data, key))
    if mode == "cbc":
        if len(iv) != size:
            raise Wrong("size")
        plain = _xor(plain, (iv + data)[:len(data)])
    elif mode != "ecb":
        raise Wrong("mode")
    return _without_end(plain, size, padding)


# --- keys and whole formats ---

def key_from_password(password, salt, size):
    """How OpenSSL and CryptoJS make a key out of a password."""
    found = last = b""
    while len(found) < size:
        last = hashlib.md5(last + password + salt).digest()
        found += last
    return found[:size]


def openssl(data, password):
    """What ``openssl enc`` and ``CryptoJS.AES.encrypt(text, password)`` make."""
    if data[:8] != b"Salted__":
        raise Wrong("start")
    both = key_from_password(password, data[8:16], 48)
    return decrypt("aes", "cbc", both[:32], both[32:], data[16:])


def slow_key(sort, password, salt, rounds, size):
    """PBKDF2, unless it takes too long."""
    if not 0 < size <= 1024 or not 0 < rounds <= 1_000_000 // (size // 20 + 1):
        raise Wrong("size")
    return hashlib.pbkdf2_hmac(sort, password, salt, rounds, size)


def fernet(key, token):
    """Fernet from Python's package ``cryptography``. It has a checksum, so there is no doubt whether the key fits."""
    try:
        key, token = base64.urlsafe_b64decode(key), base64.urlsafe_b64decode(token)
    except (binascii.Error, ValueError):
        raise Wrong("text") from None
    if len(key) != 32 or len(token) < 73 or token[0] != 0x80 or not hmac.compare_digest(
            hmac.new(key[:16], token[:-32], "sha256").digest(), token[-32:]):
        raise Wrong("key")
    return decrypt("aes", "cbc", key[16:], token[9:25], token[25:-32])


_FERNET_KEY = re.compile(rb"(?<![\w-])[\w-]{43}=(?!=)")
_FERNET = re.compile(rb"(?<![\w-])gAAAA[\w-]{90,}={0,2}")


def fernets(source):
    """Everything in ``source`` that opens with a key that stands in it too."""
    tokens = list(dict.fromkeys(_FERNET.findall(source)))[:50]
    for key in list(dict.fromkeys(_FERNET_KEY.findall(source)))[:50] if tokens else []:
        for token in tokens:
            try:
                yield fernet(key, token)
            except Wrong:
                continue


_SECURE = "76492d1116743f0423413b16050a5345"


def secure_string(text, key):
    """What ``ConvertFrom-SecureString -Key`` of PowerShell writes."""
    try:
        if not text.startswith(_SECURE):
            raise ValueError
        _, iv, data = base64.b64decode(text[len(_SECURE):]).decode("utf-16-le").split("|")
        return decrypt("aes", "cbc", key, base64.b64decode(iv), bytes.fromhex(data)).decode("utf-16-le")
    except (binascii.Error, ValueError) as error:
        raise Wrong("text") from error
