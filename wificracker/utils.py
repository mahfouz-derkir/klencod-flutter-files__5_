"""أدوات مساعدة: ألوان، تنفيذ أوامر، تحقق من البيئة."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time


class C:
    R = "\033[0m"
    B = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    GRN = "\033[32m"
    YEL = "\033[33m"
    BLU = "\033[34m"
    MAG = "\033[35m"
    CYA = "\033[36m"
    WHT = "\033[37m"


def _color_on() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def c(code: str, text: str) -> str:
    return f"{code}{text}{C.R}" if _color_on() else text


def info(msg: str) -> None:
    print(c(C.CYA, "[*] ") + msg)


def ok(msg: str) -> None:
    print(c(C.GRN, "[+] ") + msg)


def warn(msg: str) -> None:
    print(c(C.YEL, "[!] ") + msg)


def err(msg: str) -> None:
    print(c(C.RED, "[-] ") + msg)


def step(msg: str) -> None:
    print()
    print(c(C.B + C.BLU, "== " + msg + " =="))


def banner() -> None:
    art = r"""
 __      __.__  _____ ____   _________        __
/  \    /  \__|/ ____/ ___\_/ ___\__  \ _____|  | __ ___________
\   \/\/   /  \   __\\  \___\  \___ / __ \\__  \  |/ // __ \_  __ \
 \        /|  ||  |   \___  >\___  >  ___/ __ \    <\  ___/|  | \/
  \__/\  / |__||__|   \_____/\_____/\_____/\_____\__|_\\___  >__|
       \/                                               \/
"""
    print(c(C.CYA, art))
    print(c(C.DIM, "  WPA/WPA2 audit toolkit  •  محرّك كسر أصلي بـ Python\n"))


def have(tool: str) -> bool:
    return shutil.which(tool) is not None


def is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def run(cmd, timeout=None, capture=True, check=False):
    """تشغيل أمر خارجي وإرجاع CompletedProcess."""
    try:
        return subprocess.run(
            cmd,
            shell=isinstance(cmd, str),
            timeout=timeout,
            check=check,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.PIPE if capture else None,
            text=True,
        )
    except FileNotFoundError:
        raise RuntimeError(f"الأمر غير موجود: {cmd[0] if isinstance(cmd, list) else cmd}")
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"انتهت المهلة: {exc}") from exc


def run_stream(cmd, timeout=None):
    """تشغيل أمر مع تمرير المخرجات للمستخدم."""
    try:
        return subprocess.run(cmd, timeout=timeout, check=False)
    except FileNotFoundError:
        raise RuntimeError(f"الأمر غير موجود: {cmd[0] if isinstance(cmd, list) else cmd}")


def human_time(seconds: float) -> str:
    seconds = int(max(0, seconds))
    if seconds < 60:
        return f"{seconds}ث"
    if seconds < 3600:
        return f"{seconds // 60}د {seconds % 60}ث"
    return f"{seconds // 3600}س {(seconds % 3600) // 60}د"


def human_rate(n: int, seconds: float) -> str:
    if seconds <= 0:
        return "—"
    rate = n / seconds
    if rate >= 1_000_000:
        return f"{rate / 1_000_000:.1f}M/ث"
    if rate >= 1000:
        return f"{rate / 1000:.1f}K/ث"
    return f"{rate:.0f}/ث"


def save_json(path: str, data) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)


def load_json(path: str):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


class Timer:
    def __enter__(self):
        self._t = time.time()
        return self

    def __exit__(self, *exc):
        self.elapsed = time.time() - self._t
        return False
