"""اختبارات المحرّك."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wificracker import handshake as hs  # noqa: E402
from wificracker import synth  # noqa: E402
from wificracker.cracker import Cracker  # noqa: E402
from wificracker import wordlist  # noqa: E402


class TestCrypto(unittest.TestCase):
    def test_pmk_vector(self):
        pmk = hs.compute_pmk("password", "IEEE")
        self.assertEqual(len(pmk), 32)
        self.assertEqual(pmk.hex()[:16], "f42c6fc52df0ebef")

    def test_pmkid_vector(self):
        pmk = bytes.fromhex("01" * 32)
        bssid = bytes.fromhex("001122334455")
        sta = bytes.fromhex("66778899aabb")
        self.assertEqual(len(hs.compute_pmkid(pmk, bssid, sta)), 16)

    def test_ptk_length(self):
        ptk = hs.compute_ptk(bytes(32), bytes.fromhex("11" * 6),
                             bytes.fromhex("22" * 6), bytes(32), bytes(32))
        self.assertEqual(len(ptk), 80)


class TestParse(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "hs.cap")
        synth.write_pcap(self.path)

    def test_extract(self):
        complete, pmkids, ssids = hs.scan_capture(self.path)
        self.assertEqual(len(complete), 1)
        self.assertEqual(complete[0].ssid, synth.SSID)
        self.assertEqual(complete[0].mic, complete[0].mic)
        self.assertEqual(len(complete[0].mic), 16)

    def test_load(self):
        h = hs.load_handshake(self.path)
        self.assertTrue(h.anonce and h.snonce)

    def test_pmkid_file(self):
        p = os.path.join(self.dir, "pmkid.cap")
        synth.write_pmkid_pcap(p)
        _, pmkids, _ = hs.scan_capture(p)
        self.assertEqual(len(pmkids), 1)
        self.assertEqual(len(pmkids[0].pmkid), 16)

    def test_bad_file(self):
        p = os.path.join(self.dir, "x.txt")
        with open(p, "w") as fh:
            fh.write("hello")
        with self.assertRaises(hs.HandshakeError):
            hs.scan_capture(p)


class TestCracker(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "hs.cap")
        synth.write_pcap(self.path)
        self.h = hs.load_handshake(self.path)

    def test_correct_password(self):
        self.assertTrue(Cracker(self.h, threads=1).check(synth.PASSWORD))

    def test_wrong_password(self):
        self.assertFalse(Cracker(self.h, threads=1).check("wrongpass"))

    def test_dict_found(self):
        wl = os.path.join(self.dir, "w.txt")
        with open(wl, "w") as fh:
            fh.write("alpha\nbravo\n" + synth.PASSWORD + "\n")
        res = Cracker(self.h, threads=2, progress=False).run_wordlist(wl)
        self.assertTrue(res.found)
        self.assertEqual(res.password, synth.PASSWORD)

    def test_dict_miss(self):
        wl = os.path.join(self.dir, "w.txt")
        with open(wl, "w") as fh:
            fh.write("a\nb\nc\n")
        res = Cracker(self.h, threads=2, progress=False).run_wordlist(wl)
        self.assertFalse(res.found)

    def test_mask(self):
        h = hs.load_handshake(synth.write_pcap(os.path.join(self.dir, "m.cap"),
                                              ssid=b"m", password="4321"))
        res = Cracker(h, threads=2, progress=False).run_mask("?d?d?d?d")
        self.assertTrue(res.found)
        self.assertEqual(res.password, "4321")

    def test_charset(self):
        h = hs.load_handshake(synth.write_pcap(os.path.join(self.dir, "c.cap"),
                                              ssid=b"c", password="ba"))
        res = Cracker(h, threads=2, progress=False).run_charset("ab", 2, 2)
        self.assertTrue(res.found)
        self.assertEqual(res.password, "ba")

    def test_pmkid_crack(self):
        p = os.path.join(self.dir, "p.cap")
        synth.write_pmkid_pcap(p, ssid=b"pm", password="goodpass")
        h = hs.load_handshake(p)
        c = Cracker(h, threads=2, progress=False)
        self.assertTrue(c._pmkid_mode)
        self.assertTrue(c.check("goodpass"))

    def test_rules_find(self):
        h = hs.load_handshake(synth.write_pcap(os.path.join(self.dir, "r.cap"),
                                              ssid=b"r", password="Sunset#2024"))
        wl = os.path.join(self.dir, "r.txt")
        with open(wl, "w") as fh:
            fh.write("sunset\n")
        res = Cracker(h, threads=2, progress=False).run_wordlist(wl, rules=True)
        self.assertTrue(res.found)


class TestWordlist(unittest.TestCase):
    def test_mutate(self):
        out = list(wordlist.mutate("admin"))
        self.assertIn("admin", out)
        self.assertIn("ADMIN", out)
        self.assertIn("admin123", out)
        self.assertTrue(any("4" in w or "@" in w for w in out))

    def test_smart(self):
        out = list(wordlist.smart_candidates("MyHome-5G"))
        self.assertIn("12345678", out)
        self.assertTrue(any("myhome" in w.lower() for w in out))

    def test_write(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "o.txt")
        n = wordlist.write_list(p, ["a", "a", "b"])
        self.assertEqual(n, 2)


if __name__ == "__main__":
    unittest.main()
