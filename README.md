# WiFiCracker

أدوات تدقيق شبكات الواي فاي (WPA/WPA2) بواجهة سطر أوامر، ومحرّك كسر مكتوب بالكامل بـ Python.

المحرّك لا يحتاج `aircrack-ng` ولا `hashcat` ولا أي مكتبة خارجية: يقرأ ملفات pcap مباشرة،
يحلّل إطارات 802.11، يستخرج المصافحة، ثم يشتق PMK/PTK بنفسه ويتحقق من MIC أو PMKID.

## المتطلبات

| العنصر | إلزامي؟ | الغرض |
|---|---|---|
| Python 3.8+ | نعم | تشغيل البرنامج (stdlib فقط) |
| Linux + صلاحيات root | للعتاد | المراقبة والالتقاط |
| `aircrack-ng` (airmon-ng, airodump-ng, aireplay-ng) | اختياري | المسح والالتقاط |
| `iw`, `ip` | اختياري | إدارة الواجهات |
| كرت واي فاي يدعم monitor mode | للعتاد | الالتقاط الفعلي |

الكسر وحده يعمل على أي نظام بدون عتاد ولا صلاحيات.

## التثبيت

```bash
sudo apt install aircrack-ng iw
git clone <repo> && cd wificracker
chmod +x main.py
```

لا توجد اعتماديات بايثون.

## الاستخدام السريع

```bash
sudo python3 main.py check          # فحص البيئة
sudo python3 main.py scan           # مسح الشبكات
sudo python3 main.py capture -b AA:BB:CC:DD:EE:FF -c 6
sudo python3 main.py crack captures/hs-AABBCCDDEEFF-01.cap -w rockyou.txt -r
```

بدون عتاد إطلاقاً:

```bash
python3 main.py demo
```

## الأوامر

| الأمر | الوظيفة |
|---|---|
| `check` | فحص الأدوات والصلاحيات والواجهات |
| `interfaces` | عرض الواجهات اللاسلكية وطريقتها |
| `scan` | مسح الشبكات المحيطة وعرضها في جدول |
| `capture` | التقاط 4-way handshake بهجوم deauth |
| `capture --pmkid` | التقاط PMKID بدون عميل متصل |
| `crack` | كسر مصافحة من ملف (قاموس / قواعد / قناع / ذكي) |
| `wordlist` | توليد قائمة كلمات مشتقة من بذور وSSID |
| `report` | سرد محتوى ملف التقاط |
| `monitor` | تشغيل/إيقاف وضع المراقبة |
| `demo` | دورة كاملة بمصافحة صناعية |

## أوضاع الكسر

```bash
# قاموس
python3 main.py crack hs.cap -w rockyou.txt

# قاموس + قواعد تحويل (حروف كبيرة، leet، لواحق أرقام ورموز)
python3 main.py crack hs.cap -w words.txt -r

# قناع (8 خانات: أرقام فقط)
python3 main.py crack hs.cap --mask '?d?d?d?d?d?d?d?d'

# تخمين شامل بمجموعة محارف
python3 main.py crack hs.cap --charset '0123456789' --min-len 8 --max-len 10

# ذكي: مشتق من SSID + افتراضيات المزوّدين + قائمة مدمجة
python3 main.py crack hs.cap --smart
```

## الأداء

المحرّك متعدد الخيوط افتراضياً (`-j`). كل مرشّح يكلّف 4096 دورة PBKDF2-SHA1.
للقوائم الضخمة جداً استخدم `hashcat` على نفس الملف بعد تحويله بـ `hcxtools`.

## بنية المشروع

```
main.py                نقطة الدخول
wificracker/
  cli.py               تحليل الأوامر
  handshake.py         تحليل pcap + تعمية WPA
  cracker.py           محرّك الكسر
  wordlist.py          توليد القوائم والقواعد
  capture.py           airodump/aireplay
  scanner.py           المسح وتحليل CSV
  iface.py             إدارة الواجهات
  synth.py             مصافحات صناعية
tests/test_crack.py    اختبارات
```

## ملاحظات

- استخدم البرنامج على شبكات تملك حق تدقيقها.
- `--keep` يبقي وضع المراقبة مفعّلاً؛ أعد الوضع بـ `monitor <iface> --stop`.
- على بعض الكروت يفشل وضع المراقبة؛ جرّب كرتاً خارجياً بـ Atheros أو Ralink.
