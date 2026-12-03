"""مسح الشبكات المحيطة وتحليل مخرجات airodump-ng."""

from __future__ import annotations

import csv
import os
import re
import signal
import subprocess
import time

from . import utils

SECURITY_ORDER = ["WPA3", "WPA2", "WPA", "WEP", "OPN"]


class Network:
    __slots__ = ("bssid", "channel", "rssi", "privacy", "cipher", "auth",
                 "ssid", "beacons", "data", "clients")

    def __init__(self):
        self.bssid = ""
        self.channel = ""
        self.rssi = -100
        self.privacy = ""
        self.cipher = ""
        self.auth = ""
        self.ssid = ""
        self.beacons = 0
        self.data = 0
        self.clients = 0

    @property
    def security(self):
        p, a = self.privacy.upper(), self.auth.upper()
        if "WPA3" in a or "SAE" in a:
            return "WPA3"
        if "WPA2" in a:
            return "WPA2"
        if "WPA" in a:
            return "WPA"
        if "WEP" in p:
            return "WEP"
        if p in ("OPN", "OPEN", ""):
            return "OPN"
        return p or "?"

    @property
    def crackable(self):
        return self.security in ("WPA", "WPA2")

    def __repr__(self):
        return f"<Network {self.bssid} {self.ssid!r} {self.security}>"


def _parse_csv(path):
    nets = {}
    section = None
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for row in csv.reader(fh):
                if not row or not row[0].strip():
                    continue
                head = row[0].strip()
                if head.startswith("BSSID"):
                    section = "ap"
                    continue
                if head.startswith("Station MAC"):
                    section = "client"
                    continue
                if section == "ap" and len(row) >= 14:
                    bssid = row[0].strip()
                    if not re.match(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$", bssid):
                        continue
                    n = nets.get(bssid) or Network()
                    n.bssid = bssid
                    n.channel = row[3].strip()
                    try:
                        n.rssi = int(row[8].strip())
                    except ValueError:
                        n.rssi = -100
                    n.privacy = row[5].strip()
                    n.cipher = row[6].strip()
                    n.auth = row[7].strip()
                    n.ssid = row[13].strip()
                    n.beacons = int(row[10] or 0) if row[10].strip().isdigit() else 0
                    n.data = int(row[11] or 0) if row[11].strip().isdigit() else 0
                    nets[bssid] = n
                elif section == "client" and len(row) >= 7:
                    ap = row[5].strip()
                    if ap in nets:
                        nets[ap].clients += 1
    except FileNotFoundError:
        pass
    return list(nets.values())


def sort_networks(nets):
    def key(n):
        try:
            rank = SECURITY_ORDER.index(n.security)
        except ValueError:
            rank = 99
        return (rank, -n.rssi)
    return sorted(nets, key=key)


def render(nets):
    if not nets:
        print(utils.c(utils.C.YEL, "  لا توجد شبكات. تأكد من وضع المراقبة والقناة."))
        return
    print(f"  {'#':>3}  {'BSSID':17}  {'CH':>2}  {'RSSI':>5}  {'SEC':<5}  "
          f"{'CL':>2}  SSID")
    print("  " + "-" * 68)
    for i, n in enumerate(nets):
        tag = utils.c(utils.C.GRN, n.security.ljust(5)) if n.crackable \
            else utils.c(utils.C.DIM, n.security.ljust(5))
        ssid = n.ssid or utils.c(utils.C.DIM, "<مخفي>")
        print(f"  {i:>3}  {n.bssid:17}  {n.channel:>2}  {n.rssi:>5}  {tag}  "
              f"{n.clients:>2}  {ssid}")


def scan(iface, seconds=20, channel=None, outdir="captures"):
    if not utils.have("airodump-ng"):
        raise RuntimeError("يلزم تثبيت aircrack-ng (airodump-ng)")
    os.makedirs(outdir, exist_ok=True)
    base = os.path.join(outdir, f"scan-{int(time.time())}")
    cmd = ["airodump-ng", "--write", base, "--output-format", "csv",
           "--write-interval", "1"]
    if channel:
        cmd += ["-c", str(channel)]
    cmd.append(iface)

    utils.info(f"مسح لمدة {seconds} ثانية على {iface}...")
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(seconds)
    finally:
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    time.sleep(0.5)
    nets = sort_networks(_parse_csv(base + "-01.csv"))
    return nets, base
