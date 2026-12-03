"""واجهة سطر الأوامر."""

from __future__ import annotations

import argparse
import os
import sys

from . import __version__
from . import handshake as hs
from . import utils
from .cracker import Cracker
from .wordlist import write_list, smart_candidates


def cmd_check(args):
    utils.step("فحص البيئة")
    rows = [
        ("Python", sys.version.split()[0], True),
        ("root", "نعم" if utils.is_root() else "لا", utils.is_root()),
        ("airodump-ng", "موجود" if utils.have("airodump-ng") else "مفقود", utils.have("airodump-ng")),
        ("aireplay-ng", "موجود" if utils.have("aireplay-ng") else "مفقود", utils.have("aireplay-ng")),
        ("iw", "موجود" if utils.have("iw") else "مفقود", utils.have("iw")),
        ("ip", "موجود" if utils.have("ip") else "مفقود", utils.have("ip")),
    ]
    for name, val, good in rows:
        mark = utils.c(utils.C.GRN, "✓") if good else utils.c(utils.C.RED, "✗")
        print(f"  {mark} {name:14} {val}")

    if utils.have("iw"):
        try:
            ifaces = utils.run(["iw", "dev"], capture=True).stdout
            names = [l.split()[-1] for l in ifaces.splitlines() if "Interface" in l]
            print(f"  • واجهات لاسلكية: {', '.join(names) or 'لا شيء'}")
        except RuntimeError:
            pass

    utils.step("النتيجة")
    if not utils.is_root():
        utils.warn("شغّل بـ sudo للالتقاط")
    if not utils.have("airodump-ng"):
        utils.warn("ثبّت aircrack-ng: sudo apt install aircrack-ng")
    if utils.is_root() and utils.have("airodump-ng"):
        utils.ok("جاهز للالتقاط")
    utils.info("الكسر وحده يعمل دائماً بدون عتاد")
    return 0


def cmd_interfaces(args):
    utils.step("الواجهات اللاسلكية")
    if not utils.have("iw"):
        utils.err("أداة iw غير مثبتة")
        return 1
    ifaces = utils.list_interfaces()
    if not ifaces:
        utils.warn("لا توجد واجهات")
        return 1
    for name, phy, mode in ifaces:
        print(f"  {name:12} {mode:12} {phy}")
    return 0


def cmd_monitor(args):
    if not args.stop:
        utils.step("تفعيل وضع المراقبة")
        iface = args.iface
        if not iface:
            names = utils.wireless_interfaces()
            if not names:
                utils.err("لا توجد واجهة لاسلكية")
                return 1
            iface = names[0]
        if not utils.is_wireless(iface):
            utils.err(f"{iface} ليست لاسلكية")
            return 1
        utils.kill_conflicts()
        utils.ok(f"الواجهة جاهزة: {iface}")
        utils.info("قد يغيّر airmon-ng اسم الواجهة، تحقق بـ interfaces")
        return 0
    utils.step("إيقاف وضع المراقبة")
    if args.iface:
        utils.stop_monitor(args.iface)
    else:
        utils.stop_all_monitors()
    return 0


def cmd_scan(args):
    from .scanner import scan, render
    if not utils.is_root():
        utils.err("المسح يحتاج root")
        return 1
    try:
        nets, base = scan(args.iface, args.time, args.channel)
    except RuntimeError as exc:
        utils.err(str(exc))
        return 1
    utils.step(f"نتائج المسح ({len(nets)})")
    render(nets)
    utils.info(f"محفوظ: {base}-01.csv")
    return 0


def cmd_capture(args):
    from .capture import capture
    if not utils.is_root():
        utils.err("الالتقاط يحتاج root")
        return 1
    utils.step("التقاط مصافحة")
    try:
        ok, path = capture(
            args.iface, args.bssid, args.channel,
            outdir=args.outdir, deauth=not args.no_deauth,
            deauth_count=args.deauth_count, timeout=args.timeout,
            pmkid=args.pmkid,
        )
    except RuntimeError as exc:
        utils.err(str(exc))
        return 1
    if not ok:
        utils.err("لم يتم التقاط مصافحة، جرّب زيادة المهلة أو تغيير القناة")
        return 1
    utils.step("ملخص")
    complete, pmkids, _ = hs.scan_capture(path)
    utils.ok(f"مصافحات كاملة: {len(complete)} | PMKID: {len(pmkids)}")
    utils.info(f"الملف: {path}")
    utils.info(f"للكسر: python3 main.py crack {path} -w rockyou.txt")
    return 0


def _build_cracker(args, handshake):
    threads = args.jobs or (os.cpu_count() or 2)
    return Cracker(handshake, threads=threads)


def cmd_crack(args):
    utils.step("كسر")
    try:
        handshake = hs.load_handshake(args.file, args.bssid, args.index)
    except (hs.HandshakeError, OSError) as exc:
        utils.err(str(exc))
        return 1

    utils.info(handshake.describe())
    if not handshake.ssid and not handshake.pmkid:
        utils.err("SSID مفقود — لا يمكن حساب PMK")
        return 1
    if handshake.pmkid and not handshake.eapol:
        utils.warn("وضع PMKID — لا يحتاج مصافحة كاملة")

    cracker = _build_cracker(args, handshake)

    try:
        if args.smart:
            utils.info("وضع ذكي")
            res = cracker.run_smart(args.ssid, args.extra or ())
        elif args.mask:
            res = cracker.run_mask(args.mask)
        elif args.charset:
            if args.min_len < 1 or args.max_len < args.min_len:
                utils.err("نطاق طول غير صالح")
                return 1
            res = cracker.run_charset(args.charset, args.min_len, args.max_len)
        elif args.wordlist:
            res = cracker.run_wordlist(args.wordlist, rules=args.rules, limit=args.limit)
        else:
            utils.err("حدد -w أو --mask أو --charset أو --smart")
            return 1
    except KeyboardInterrupt:
        utils.warn("أُوقف يدوياً")
        return 130
    except (OSError, ValueError) as exc:
        utils.err(str(exc))
        return 1

    utils.step("النتيجة")
    print(f"  محاولات: {res.tried:,}")
    print(f"  مدة:     {utils.human_time(res.elapsed)}")
    print(f"  سرعة:    {utils.human_rate(res.tried, res.elapsed)}")
    if res.found:
        utils.ok(f"كلمة المرور: {res.password}")
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(f"BSSID: {handshake.bssid_str}\nSSID: {handshake.ssid_str}\n"
                         f"PASSWORD: {res.password}\n")
            utils.info(f"محفوظ: {args.out}")
        return 0
    utils.err("لم يتم العثور على كلمة المرور")
    return 1


def cmd_wordlist(args):
    utils.step("توليد قائمة")
    extra = []
    if args.seeds:
        with open(args.seeds, "r", encoding="utf-8", errors="ignore") as fh:
            extra = [l.strip() for l in fh if l.strip()]
    cands = smart_candidates(args.ssid or "", extra)
    n = write_list(args.out, cands)
    utils.ok(f"{n:,} كلمة في {args.out}")
    return 0


def cmd_report(args):
    utils.step("تقرير الملف")
    try:
        complete, pmkids, ssids = hs.scan_capture(args.file)
    except (hs.HandshakeError, OSError) as exc:
        utils.err(str(exc))
        return 1
    print(f"  شبكات: {len(ssids)} | مصافحات: {len(complete)} | PMKID: {len(pmkids)}")
    for h in complete + pmkids:
        mark = utils.c(utils.C.GRN, "PMKID" if h.pmkid else "HS")
        print(f"  [{mark}] {h.describe()}")
    return 0


def cmd_demo(args):
    from . import synth
    utils.step("وضع تجريبي")
    os.makedirs(args.outdir, exist_ok=True)
    path = os.path.join(args.outdir, "demo.cap")
    synth.write_pcap(path, ssid=synth.SSID, password=synth.PASSWORD)
    utils.ok(f"مصافحة صناعية: {path}")
    utils.info(f"SSID={synth.SSID.decode()} PASSWORD={synth.PASSWORD}")
    utils.step("كسر بالقائمة الذكية")
    handshake = hs.load_handshake(path)
    cracker = Cracker(handshake, threads=os.cpu_count() or 2)
    res = cracker.run_smart(synth.SSID.decode())
    if res.found:
        utils.ok(f"تم العثور: {res.password} بعد {res.tried:,} محاولة")
        return 0
    utils.err("فشل الوضع التجريبي")
    return 1


def build_parser():
    p = argparse.ArgumentParser(
        prog="wificracker",
        description="أدوات تدقيق شبكات الواي فاي",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("-V", "--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd")

    sub.add_parser("check", help="فحص البيئة").set_defaults(func=cmd_check)
    sub.add_parser("interfaces", help="عرض الواجهات").set_defaults(func=cmd_interfaces)

    m = sub.add_parser("monitor", help="تشغيل/إيقاف وضع المراقبة")
    m.add_argument("iface", nargs="?")
    m.add_argument("--stop", action="store_true")
    m.set_defaults(func=cmd_monitor)

    s = sub.add_parser("scan", help="مسح الشبكات")
    s.add_argument("-i", "--iface", required=True)
    s.add_argument("-t", "--time", type=int, default=20)
    s.add_argument("-c", "--channel", type=int)
    s.set_defaults(func=cmd_scan)

    c = sub.add_parser("capture", help="التقاط مصافحة")
    c.add_argument("-i", "--iface", required=True)
    c.add_argument("-b", "--bssid", required=True)
    c.add_argument("-c", "--channel", type=int)
    c.add_argument("--pmkid", action="store_true")
    c.add_argument("--no-deauth", action="store_true")
    c.add_argument("--deauth-count", type=int, default=5)
    c.add_argument("--timeout", type=int, default=120)
    c.add_argument("-o", "--outdir", default="captures")
    c.set_defaults(func=cmd_capture)

    k = sub.add_parser("crack", help="كسر مصافحة")
    k.add_argument("file")
    k.add_argument("-w", "--wordlist")
    k.add_argument("--mask")
    k.add_argument("--charset")
    k.add_argument("--min-len", type=int, default=8)
    k.add_argument("--max-len", type=int, default=8)
    k.add_argument("--smart", action="store_true")
    k.add_argument("--ssid")
    k.add_argument("--extra", nargs="*")
    k.add_argument("-r", "--rules", action="store_true")
    k.add_argument("-b", "--bssid")
    k.add_argument("--index", type=int, default=0)
    k.add_argument("--limit", type=int)
    k.add_argument("-j", "--jobs", type=int)
    k.add_argument("-o", "--out")
    k.set_defaults(func=cmd_crack)

    w = sub.add_parser("wordlist", help="توليد قائمة كلمات")
    w.add_argument("-o", "--out", default="wordlist.txt")
    w.add_argument("-s", "--ssid")
    w.add_argument("--seeds")
    w.set_defaults(func=cmd_wordlist)

    r = sub.add_parser("report", help="تقرير ملف التقاط")
    r.add_argument("file")
    r.set_defaults(func=cmd_report)

    d = sub.add_parser("demo", help="دورة تجريبية")
    d.add_argument("-o", "--outdir", default="captures")
    d.set_defaults(func=cmd_demo)
    return p


def main(argv=None):
    utils.banner()
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.cmd:
        parser.print_help()
        return 0
    return args.func(args)
