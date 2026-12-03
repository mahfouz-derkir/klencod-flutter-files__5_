"""توليد قوائم الكلمات وقواعد التحويل والتخمين الذكي."""

from __future__ import annotations

import itertools
import re
import unicodedata

LEET = {"a": "4@", "e": "3", "i": "1!", "o": "0", "s": "5$", "t": "7",
        "b": "8", "g": "9", "l": "1"}

SUFFIXES = ["", "1", "12", "123", "1234", "12345", "0", "01", "2024", "2025",
            "2023", "!", "@", "#", "1!", "!!", "01!", "2024!"]

PREFIXES = ["", "1", "12", "#", "@"]

VENDOR_WORDS = [
    "admin", "password", "wifi", "internet", "home", "guest", "default",
    "changeme", "welcome", "link", "net", "network", "router", "modem",
    "telecom", "orange", "vodafone", "etisalat", "we", "stc", "mobily",
    "zain", "du", "ooredoo", "airtel", "jio", "mtn", "safaricom", "claro",
    "tim", "movistar", "tplink", "dlink", "netgear", "asus", "zyxel",
    "huawei", "zte", "mikrotik", "ubiquiti", "cisco", "arris", "technicolor",
    "sagemcom", "speedport", "fritz", "belkin", "linksys", "buffalo",
]

DEFAULT_KEYS = [
    "admin", "admin123", "adminadmin", "password", "12345678", "123456789",
    "1234567890", "0123456789", "qwertyui", "qwerty123", "iloveyou",
    "1q2w3e4r", "1qaz2wsx", "zaq12wsx", "password1", "password123",
    "changeme", "letmein", "welcome1", "default", "root", "toor",
    "administrator", "internet", "wifi1234", "home1234", "guest1234",
    "network1", "mywifi", "mypassword", "supersecret", "secretkey",
    "a1b2c3d4", "abcd1234", "abc12345", "test1234", "temp1234",
    "11223344", "12341234", "11111111", "00000000", "88888888", "99999999",
    "12344321", "87654321", "135792468", "246813579", "9876543210",
    "q1w2e3r4", "qwer1234", "asdfghjk", "zxcvbnm1", "poiuytrewq",
]

_KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm",
                  "1234567890", "!@#$%^&*()"]


# ---------------------------------------------------------------- قواعد

def capitalize_variants(word):
    yield word.lower()
    yield word.capitalize()
    yield word.upper()
    if len(word) > 1:
        yield word[0].lower() + word[1:].upper()
        yield word[0].upper() + word[1:]


def leet_variants(word, limit=4):
    positions = [i for i, ch in enumerate(word.lower()) if ch in LEET]
    if not positions:
        return
    count = 0
    for r in range(1, min(3, len(positions)) + 1):
        for combo in itertools.combinations(positions, r):
            base = list(word)
            for i in combo:
                base[i] = LEET[base[i].lower()][0]
            yield "".join(base)
            count += 1
            if count >= limit:
                return


def mutate(word, full=True):
    """يولّد تحويلات كلمة أساسية."""
    word = word.strip()
    if not word:
        return
    seen = set()

    def emit(v):
        if v and v not in seen:
            seen.add(v)
            yield v

    bases = [word, word.lower(), word.capitalize()]
    if full:
        bases = list(capitalize_variants(word))

    for base in bases:
        for suf in SUFFIXES:
            yield from emit(base + suf)
        for pre in PREFIXES[1:]:
            yield from emit(pre + base)

    if full:
        for base in bases:
            for leet in leet_variants(base):
                for suf in SUFFIXES[:6]:
                    yield from emit(leet + suf)

    yield from emit(word[::-1])


def keyboard_walks(length=8):
    for row in _KEYBOARD_ROWS:
        for i in range(len(row) - length + 1):
            yield row[i:i + length]
        yield (row * 3)[:length]


# ---------------------------------------------------------------- ذكي

def _ssid_tokens(ssid):
    if not ssid:
        return []
    plain = unicodedata.normalize("NFKD", ssid)
    plain = re.sub(r"[^\w\s.-]", "", plain)
    tokens = [t for t in re.split(r"[\s._-]+", plain) if t]
    joined = plain.replace(" ", "").replace(".", "").replace("-", "")
    if joined:
        tokens.append(joined)
    digits = re.findall(r"\d{3,}", ssid)
    return tokens, digits


def smart_candidates(ssid, extra=()):
    """قائمة مرشّحين مبنية على SSID + افتراضيات + قواعد."""
    tokens, digits = _ssid_tokens(ssid)
    out = []
    seen = set()

    def add(v):
        if v and v not in seen:
            seen.add(v)
            out.append(v)

    for v in DEFAULT_KEYS:
        add(v)
    for v in extra:
        add(v)
    for v in keyboard_walks(8):
        add(v)

    for tok in tokens:
        add(tok)
        for m in mutate(tok):
            add(m)
        for w in VENDOR_WORDS:
            add(w + tok)
            add(tok + w)

    for tok in tokens:
        for d in digits:
            add(tok + d)
            add(tok.lower() + d)
            add(d + tok)

    for w in VENDOR_WORDS:
        for m in mutate(w, full=False):
            add(m)
    return out


def write_list(path, candidates):
    seen = set()
    n = 0
    with open(path, "w", encoding="utf-8") as fh:
        for cand in candidates:
            if cand and cand not in seen:
                seen.add(cand)
                fh.write(cand + "\n")
                n += 1
    return n
