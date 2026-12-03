"""بناء مصافحة WPA صناعية — للاختبار والوضع التجريبي بدون عتاد."""

from __future__ import annotations

import os
import struct

from . import handshake as hs

SSID = b"HomeNet-5G"
PASSWORD = "Sunset#2024"
BSSID = bytes.fromhex("aabbccddeeff")
STA = bytes.fromhex("112233445566")
ANONCE = bytes.fromhex("01" * 32)
SNONCE = bytes.fromhex("02" * 32)


def _eapol_pair(ssid=SSID, password=PASSWORD, bssid=BSSID, sta=STA,
                anonce=ANONCE, snonce=SNONCE, with_pmkid=False):
    pmk = hs.compute_pmk(password, ssid)
    ptk = hs.compute_ptk(pmk, bssid, sta, anonce, snonce)

    key_data = b""
    if with_pmkid:
        pmkid = hs.compute_pmkid(pmk, bssid, sta)
        key_data = b"\xdd\x14" + hs.KDE_OUI + bytes([hs.KDE_PMKID]) + pmkid

    m1 = hs.build_eapol_key(0x008A, 1, anonce, key_data)
    m2 = bytearray(hs.build_eapol_key(0x010A, 1, snonce))
    mic = hs.hmac.new(ptk[:16], bytes(m2), hs.hashlib.sha1).digest()[:16]
    m2 = hs.build_eapol_key(0x010A, 1, snonce, b"", mic)
    return m1, m2


def write_pcap(path, with_pmkid=False, ssid=SSID, password=PASSWORD):
    m1, m2 = _eapol_pair(ssid=ssid, password=password, with_pmkid=with_pmkid)

    beacon = bytes([0x80, 0x00, 0x00, 0x00]) + b"\xff" * 6 + BSSID + BSSID + b"\x00\x00"
    beacon += b"\x00" * 8 + b"\x64\x00\x31\x04\x00\x00"
    beacon += b"\x00" + bytes([len(ssid)]) + ssid

    f1 = hs.build_data_frame(STA, BSSID, BSSID, m1, tods=False, fromds=True)
    f2 = hs.build_data_frame(BSSID, STA, BSSID, m2, tods=True, fromds=False)

    frames = [beacon, f1, f2]
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, hs.LINKTYPE_IEEE802_11))
        for fr in frames:
            fh.write(struct.pack("<IIII", 0, 0, len(fr), len(fr)))
            fh.write(fr)
    return path


def write_pmkid_pcap(path, ssid=SSID, password=PASSWORD):
    m1, _ = _eapol_pair(ssid=ssid, password=password, with_pmkid=True)
    beacon = bytes([0x80, 0x00, 0x00, 0x00]) + b"\xff" * 6 + BSSID + BSSID + b"\x00\x00"
    beacon += b"\x00" * 8 + b"\x64\x00\x31\x04\x00\x00"
    beacon += b"\x00" + bytes([len(ssid)]) + ssid
    f1 = hs.build_data_frame(STA, BSSID, BSSID, m1, tods=False, fromds=True)
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, hs.LINKTYPE_IEEE802_11))
        for fr in (beacon, f1):
            fh.write(struct.pack("<IIII", 0, 0, len(fr), len(fr)))
            fh.write(fr)
    return path


def random_pcap(path):
    """مصافحة بكلمة مرور عشوائية غير موجودة في القوائم."""
    return write_pcap(path, ssid=b"Lab-AP", password=os.urandom(8).hex())
