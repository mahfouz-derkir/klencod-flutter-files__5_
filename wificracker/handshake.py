"""تحليل ملفات pcap واستخراج مصافحات WPA والتحقق من MIC/PMKID."""

from __future__ import annotations

import hashlib
import hmac
import struct

LINKTYPE_IEEE802_11 = 105
LINKTYPE_IEEE802_11_RADIOTAP = 127

EAPOL_TYPE = 3
LLC_SNAP = bytes.fromhex("aaaa03000000")
EAPOL_ETHERTYPE = b"\x88\x8e"

KDE_OUI = bytes.fromhex("001fac")
KDE_PMKID = 4

MSG_M1 = 1
MSG_M2 = 2
MSG_M3 = 3
MSG_M4 = 4

_FIXED = 99


class HandshakeError(Exception):
    pass


class Handshake:
    __slots__ = ("bssid", "sta", "ssid", "anonce", "snonce", "eapol", "msg",
                 "keyver", "pmkid", "replay", "mic")

    def __init__(self):
        self.bssid = b""
        self.sta = b""
        self.ssid = b""
        self.anonce = b""
        self.snonce = b""
        self.eapol = b""
        self.msg = 0
        self.keyver = 2
        self.pmkid = b""
        self.replay = b""
        self.mic = b""

    @property
    def bssid_str(self):
        return ":".join(f"{b:02x}" for b in self.bssid).upper()

    @property
    def sta_str(self):
        return ":".join(f"{b:02x}" for b in self.sta).upper()

    @property
    def ssid_str(self):
        return self.ssid.decode("utf-8", "replace")

    @property
    def mic_alg(self):
        return "MD5" if self.keyver == 1 else "SHA1"

    def describe(self):
        return (f"BSSID={self.bssid_str} STA={self.sta_str} "
                f"SSID={self.ssid_str!r} msg=M{self.msg} keyver={self.keyver}")

    def __repr__(self):
        return f"<Handshake {self.describe()}>"


# ---------------------------------------------------------------- pcap

def _open_pcap(path):
    fh = open(path, "rb")
    hdr = fh.read(24)
    if len(hdr) < 24:
        fh.close()
        raise HandshakeError("ملف pcap قصير جداً")
    magic = hdr[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        fh.close()
        raise HandshakeError("صيغة الملف غير مدعومة (pcap فقط)")
    linktype = struct.unpack(endian + "I", hdr[20:24])[0]
    return fh, endian, linktype


def iter_packets(path):
    """يمرّر (linktype, frame) لكل حزمة."""
    fh, endian, linktype = _open_pcap(path)
    try:
        while True:
            ph = fh.read(16)
            if len(ph) < 16:
                break
            cap_len = struct.unpack(endian + "I", ph[8:12])[0]
            data = fh.read(cap_len)
            if len(data) < cap_len:
                break
            yield linktype, data
    finally:
        fh.close()


def strip_radiotap(frame):
    if len(frame) < 4:
        return b""
    length = struct.unpack("<H", frame[2:4])[0]
    if length < 8 or length > len(frame):
        return b""
    return frame[length:]


def _strip_headers(linktype, frame):
    if linktype == LINKTYPE_IEEE802_11:
        return frame
    if linktype == LINKTYPE_IEEE802_11_RADIOTAP:
        return strip_radiotap(frame)
    return b""


# ---------------------------------------------------------------- 802.11

def parse_80211(frame):
    """يعيد dict يحتوي fc وtype/subtype والعناوين وبايتات الحمولة."""
    if len(frame) < 24:
        return None
    fc = frame[0]
    ftype = (fc >> 2) & 0x3
    subtype = (fc >> 4) & 0xF
    if ftype not in (0, 2):
        return None

    tods = bool(fc & 0x01)
    fromds = bool(fc & 0x02)

    a1 = frame[4:10]
    a2 = frame[10:16]
    a3 = frame[16:22]

    off = 24
    if tods and fromds:
        off += 6
    if ftype == 2 and (subtype & 0x8):
        off += 2

    return {
        "type": ftype, "subtype": subtype, "tods": tods, "fromds": fromds,
        "a1": a1, "a2": a2, "a3": a3, "body": frame[off:],
    }


def parse_beacon_ssid(frame):
    info = parse_80211(frame)
    if not info or info["type"] != 0 or info["subtype"] != 8:
        return None
    body = info["body"]
    if len(body) < 12:
        return None
    ssid = b""
    pos = 12
    while pos + 2 <= len(body):
        tid = body[pos]
        tlen = body[pos + 1]
        pos += 2
        if pos + tlen > len(body):
            break
        if tid == 0:
            ssid = body[pos:pos + tlen]
            break
        pos += tlen
    return {"bssid": info["a3"], "ssid": ssid}


def extract_eapol(info):
    """من إطار بيانات يعيد (eapol_bytes, offset) أو None."""
    body = info["body"]
    idx = body.find(LLC_SNAP + EAPOL_ETHERTYPE)
    if idx < 0:
        return None
    start = idx + 8
    eapol = body[start:]
    if len(eapol) < 4 or eapol[1] != EAPOL_TYPE:
        return None
    length = struct.unpack(">H", eapol[2:4])[0]
    if len(eapol) < 4 + length or length < _FIXED - 4:
        return None
    return eapol[:4 + length]


def parse_eapol(eapol):
    """يعيد dict بخصائص إطار EAPOL-Key."""
    if len(eapol) < _FIXED:
        raise HandshakeError("إطار EAPOL قصير")
    key_info = struct.unpack(">H", eapol[5:7])[0]
    keyver = (key_info >> 3) & 0x7
    if keyver not in (1, 2, 3):
        raise HandshakeError(f"إصدار مفتاح غير مدعوم: {keyver}")

    key_ack = bool(key_info & 0x0080)
    key_mic = bool(key_info & 0x0100)
    key_install = bool(key_info & 0x0040)
    secure = bool(key_info & 0x0200)

    if key_ack and key_mic:
        msg = MSG_M3
    elif key_ack:
        msg = MSG_M1
    elif key_mic and secure:
        msg = MSG_M4
    elif key_mic:
        msg = MSG_M2
    else:
        msg = MSG_M1

    data_len = struct.unpack(">H", eapol[97:99])[0]
    key_data = eapol[99:99 + data_len]

    pmkid = b""
    pos = 0
    while pos + 2 <= len(key_data):
        tid = key_data[pos]
        tlen = key_data[pos + 1]
        pos += 2
        if pos + tlen > len(key_data):
            break
        if tid == 0xDD and tlen >= 4 and key_data[pos:pos + 3] == KDE_OUI:
            if key_data[pos + 3] == KDE_PMKID and tlen >= 20:
                pmkid = key_data[pos + 4:pos + 20]
        pos += tlen

    return {
        "msg": msg, "keyver": keyver, "key_info": key_info,
        "nonce": eapol[17:49], "replay": eapol[9:17],
        "mic": eapol[81:97], "key_data": key_data, "pmkid": pmkid,
    }


def _zero_mic(eapol):
    b = bytearray(eapol)
    b[81:97] = b"\x00" * 16
    return bytes(b)


# ---------------------------------------------------------------- استخراج

def scan_capture(path):
    """يجمع المصافحات وSSID من ملف التقاط."""
    ssids = {}
    hs_map = {}
    pmkids = []

    for linktype, frame in iter_packets(path):
        frame = _strip_headers(linktype, frame)
        if not frame:
            continue

        beacon = parse_beacon_ssid(frame)
        if beacon and beacon["ssid"]:
            ssids[beacon["bssid"]] = beacon["ssid"]
            continue

        info = parse_80211(frame)
        if not info or info["type"] != 2:
            continue
        eapol = extract_eapol(info)
        if not eapol:
            continue
        try:
            parsed = parse_eapol(eapol)
        except HandshakeError:
            continue

        if parsed["msg"] in (MSG_M1, MSG_M3):
            ap, sta = info["a2"], info["a1"]
        elif parsed["msg"] in (MSG_M2, MSG_M4):
            ap, sta = info["a1"], info["a2"]
        else:
            continue

        key = (ap, sta)

        if parsed["pmkid"]:
            h = Handshake()
            h.bssid, h.sta, h.pmkid = ap, sta, parsed["pmkid"]
            h.msg, h.keyver = parsed["msg"], parsed["keyver"]
            h.ssid = ssids.get(ap, b"")
            pmkids.append(h)
            continue

        h = hs_map.get(key)
        if h is None:
            h = Handshake()
            h.bssid, h.sta = ap, sta
            hs_map[key] = h
        h.keyver = parsed["keyver"]

        if parsed["msg"] in (MSG_M1, MSG_M3):
            h.anonce = parsed["nonce"]
            h.replay = parsed["replay"]
            h.msg = parsed["msg"]
        elif parsed["msg"] in (MSG_M2, MSG_M4) and not h.snonce:
            h.snonce = parsed["nonce"]
            h.mic = parsed["mic"]
            h.eapol = _zero_mic(eapol)
            h.msg = parsed["msg"]

    complete = []
    for (ap, sta), h in hs_map.items():
        h.ssid = ssids.get(ap, h.ssid)
        if h.anonce and h.snonce and h.eapol and h.mic:
            complete.append(h)

    for h in pmkids:
        h.ssid = ssids.get(h.bssid, h.ssid)
    return complete, pmkids, ssids


def load_handshake(path, bssid=None, index=0):
    """يعيد مصافحة صالحة للكسر من الملف."""
    complete, pmkids, _ = scan_capture(path)
    if bssid:
        want = bssid.lower().replace("-", ":")
        complete = [h for h in complete if h.bssid_str.lower() == want]
        pmkids = [h for h in pmkids if h.bssid_str.lower() == want]
    pool = complete or pmkids
    if not pool:
        raise HandshakeError("لا توجد مصافحة صالحة في الملف")
    if index >= len(pool):
        raise HandshakeError(f"الفهرس {index} خارج النطاق ({len(pool)} مصافحة)")
    return pool[index]


# ---------------------------------------------------------------- تعمية

def compute_pmk(password, ssid):
    if isinstance(password, str):
        password = password.encode("utf-8")
    if isinstance(ssid, str):
        ssid = ssid.encode("utf-8")
    return hashlib.pbkdf2_hmac("sha1", password, ssid, 4096, 32)


def _pmk_batch(passwords, ssid):
    return [compute_pmk(p, ssid) for p in passwords]


def compute_ptk(pmk, bssid, sta, anonce, snonce):
    if bssid < sta:
        lo, hi = bssid, sta
    else:
        lo, hi = sta, bssid
    if anonce < snonce:
        nlo, nhi = anonce, snonce
    else:
        nlo, nhi = snonce, anonce
    data = b"Pairwise key expansion" + lo + hi + nlo + nhi
    return hashlib.pbkdf2_hmac("sha1", pmk, data, 4096, 80)


def compute_pmkid(pmk, bssid, sta):
    data = b"PMK Name" + bssid + sta
    return hmac.new(pmk, data, hashlib.sha1).digest()[:16]


def verify_mic(pmk, hs):
    ptk = compute_ptk(pmk, hs.bssid, hs.sta, hs.anonce, hs.snonce)
    algo = hashlib.md5 if hs.keyver == 1 else hashlib.sha1
    calc = hmac.new(ptk[:16], hs.eapol, algo).digest()[:16]
    return hmac.compare_digest(calc, hs.mic)


# ---------------------------------------------------------------- بناء (للاختبار)

def build_eapol_key(key_info, replay, nonce, key_data=b"", mic=b""):
    body = bytearray(_FIXED - 4)
    body[0] = 2
    struct.pack_into(">H", body, 1, key_info)
    struct.pack_into(">H", body, 3, 16)
    body[5:13] = struct.pack(">Q", replay)
    body[13:45] = nonce
    body[77:93] = mic
    struct.pack_into(">H", body, 93, len(key_data))
    eapol = bytes([2, EAPOL_TYPE]) + struct.pack(">H", len(body)) + bytes(body) + key_data
    return eapol


def build_data_frame(a1, a2, a3, payload, tods=False, fromds=False):
    fc = 0x08
    if tods:
        fc |= 0x01
    if fromds:
        fc |= 0x02
    hdr = bytes([fc, 0x00]) + b"\x00\x00" + a1 + a2 + a3 + b"\x00\x00"
    return hdr + LLC_SNAP + EAPOL_ETHERTYPE + payload
