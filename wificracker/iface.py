"""إدارة الواجهات اللاسلكية ووضع المراقبة."""

from __future__ import annotations

import re

from . import utils

MONITOR_RE = re.compile(r"^(\S+)\s+(\S+)\s+.*?(\w+)\s*$")


def list_interfaces():
    """يعيد قائمة (name, phy, type)."""
    out = []
    res = utils.run(["iw", "dev"], capture=True)
    name = None
    for line in res.stdout.splitlines():
        line = line.strip()
        if line.startswith("Interface"):
            name = line.split()[-1]
            out.append([name, "", "managed"])
        elif name and line.startswith("type"):
            out[-1][2] = line.split()[-1]
        elif name and line.startswith("phy#"):
            out[-1][1] = line
    return [(a, b, c) for a, b, c in out]


def wireless_interfaces():
    res = utils.run(["iw", "dev"], capture=True)
    return re.findall(r"Interface\s+(\S+)", res.stdout)


def is_wireless(iface):
    try:
        res = utils.run(["iw", "dev", iface, "info"], capture=True)
        return res.returncode == 0
    except RuntimeError:
        return False


def has_monitor_support(iface):
    try:
        res = utils.run(["iw", "phy"], capture=True)
        return "monitor" in res.stdout
    except RuntimeError:
        return False


def set_mode(iface, mode):
    utils.run(["ip", "link", "set", iface, "down"])
    utils.run(["iw", "dev", iface, "set", "type", mode])
    utils.run(["ip", "link", "set", iface, "up"])
    return mode


def start_monitor(iface):
    if not utils.is_root():
        raise RuntimeError("يلزم صلاحيات root")
    set_mode(iface, "monitor")
    utils.ok(f"الواجهة {iface} في وضع المراقبة")
    return iface


def stop_monitor(iface):
    if not utils.is_root():
        raise RuntimeError("يلزم صلاحيات root")
    set_mode(iface, "managed")
    utils.ok(f"الواجهة {iface} عادت لوضع managed")


def create_monitor(base=None):
    """ينشئ واجهة مراقبة مستقلة عبر airmon-ng أو iw."""
    if utils.have("airmon-ng"):
        target = base or (wireless_interfaces() or [None])[0]
        if not target:
            raise RuntimeError("لا توجد واجهة لاسلكية")
        res = utils.run(["airmon-ng", "start", target], capture=True)
        match = re.search(r"monitor mode (?:vif )?enabled (?:on|for) (?:\[?)([\w.-]+)", res.stdout)
        if match:
            return match.group(1)
    return start_monitor(base or (wireless_interfaces() or [None])[0])


def stop_all_monitors():
    if utils.have("airmon-ng"):
        utils.run(["airmon-ng", "stop"])


def detect_chipset(iface):
    try:
        res = utils.run(["ethtool", "-i", iface], capture=True)
        return res.stdout.strip() or "غير معروف"
    except RuntimeError:
        return "غير معروف"


def kill_conflicts():
    """يوقف NetworkManager/wpa_supplicant مؤقتاً."""
    if utils.have("airmon-ng"):
        res = utils.run(["airmon-ng", "check"], capture=True)
        pids = re.findall(r"^\s*(\d+)\s", res.stdout, re.M)
        if pids:
            utils.run(["kill"] + pids)
            return len(pids)
    return 0
