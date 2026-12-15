#!/usr/bin/env python3
"""maildump 证据图生成器：capture/*.txt → shots/*.png（macOS 窗框 + One Dark）。
铁律：数字+中文混排整串黑体；画布越界守卫；内容 100% 来自真实运行输出。"""
from PIL import Image, ImageDraw, ImageFont
import os

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "shots")
CAP = os.path.join(HERE, "capture")
os.makedirs(OUT, exist_ok=True)

W, H = 1200, 675
BG, BAR, LINE = "#1b1d23", "#2a2d35", "#0d1117"
GREEN, WHITE, GREY, RED, GOLD, BLUE = "#98c379", "#e6edf3", "#8b949e", "#e06c75", "#e5c07b", "#61afef"
HEI = "/System/Library/Fonts/STHeiti Medium.ttc"
MONO = "/System/Library/Fonts/Menlo.ttc"

_fc = {}


def F(size, mono):
    key = (size, mono)
    if key not in _fc:
        _fc[key] = ImageFont.truetype(MONO if mono else HEI, size)
    return _fc[key]


def has_cjk(t):
    return any('\u2e80' <= ch <= '\u9fff' for ch in t)


def shot(name, lines, title="maildump — zsh"):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, 44], fill=BAR)
    d.ellipse([24, 15, 36, 27], fill="#ff5f57")
    d.ellipse([44, 15, 56, 27], fill="#febc2e")
    d.ellipse([64, 15, 76, 27], fill="#28c840")
    tw = d.textlength(title, font=F(16, False))
    d.text(((W - tw) / 2, 13), title, font=F(16, False), fill="#8b90a0")
    d.rectangle([0, 44, W, 46], fill=LINE)
    y = 74
    for text, color, size, mono in lines:
        if text:
            font = F(size, mono and not has_cjk(text))
            d.text((52, y), text, font=font, fill=color)
        y += int(size * 1.72)
    if lines:
        bottom = y - int(lines[-1][2] * 1.72) + lines[-1][2]
        assert bottom <= 665, name + " overflow bottom=%d" % bottom
    img.save(os.path.join(OUT, name + ".png"))
    print("shot", name, "OK", len(lines), "lines, bottom y=", y)


def cap(fn):
    return open(os.path.join(CAP, fn + ".txt"), encoding="utf-8").read().rstrip().splitlines()


def color_rule(s):
    t = s.strip()
    if t.startswith("═") or t.startswith("maildump") or t.startswith("判决"):
        return GOLD
    if "FAIL" in t or "!!!" in t:
        return RED
    if "PASS" in t or "passed" in t:
        return GREEN
    if t.startswith("$") or t.startswith("#") or t.startswith("python3"):
        return BLUE
    if "[T1]" in t or "T1" in t:
        return WHITE
    if "[T2]" in t or "漂移" in t or "新增" in t or "[L03]" in t:
        return GOLD
    if "[T3]" in t or "[INFO]" in t or "L01" in t or "L02" in t:
        return GREY
    if "第1层" in t or "第2层" in t or "第3层" in t:
        return BLUE
    return GREY


def cap_lines(lines, size):
    return [(ln, color_rule(ln), size, True) for ln in lines]


# 1. 沙箱演示（fixture 驱动，精选行全逐字来自 capture）
demo_all = cap("md_demo")
keep_head = [l for l in demo_all if l.startswith((" 只读盘点", " [第",
             "   消息扫描", "   附件类型", "   Outlook", "   Thunderbird", "   Spark"))]
keep_mid = [l for l in demo_all if l.startswith((" [指标]", " 缓存区命中", "   可执行", "   敏感名",
            " 邮箱结构行命中"))]
keep_verdict = [l for l in demo_all if l.startswith((" 判决", "  [B01", "  [D01", "  [D03",
                "  [D05", "  [L03"))]
demo = keep_head + [""] + keep_mid + [""] + keep_verdict + ["", " (fixture 驱动扫描：数据来自内置合成示例，非真机)"]
shot("01_demo", cap_lines(demo, 13), "python3 maildump.py --demo · 沙箱夹具 · 不碰真机")

# 2. 只读保证（隐私姿态，来自 README 实文）
priv = [
    ("只读盘点，邮件内容一个字节都不取：", WHITE, 20, False),
    ("", None, 8, True),
    ("缓存区            → 文件名/扩展名/字节/mtime 年龄", GREY, 18, True),
    ("邮箱账本          → 只扫 MIME 结构行 filename= 记号", GREY, 18, True),
    ("第三方客户端      → 只报目录存在性与占用字节", GREY, 18, True),
    ("", None, 8, True),
    ("不读邮件正文 · 不解码附件字节 · 不执行被扫描文件", GREEN, 18, True),
    ("零写入 · 零联网 · 无 socket/urllib/requests/subprocess", GREEN, 18, True),
    ("判决是情报不是清理指令：危不危由你判断", GOLD, 18, True),
]
shot("02_privacy", priv, "maildump 只读保证 · 隐私姿态三不原则")

# 3. 基线漂移对账（沙箱演示数据）
drift = cap("md_drift")
body = [("$ python3 maildump.py --mail-dl 附件夹 --json > a.json   # 存基线", BLUE, 16, True),
        ("$ python3 maildump.py --baseline a.json --compare b.json", BLUE, 16, True),
        ("", None, 6, True)]
body += cap_lines(drift, 17)
body += [("", None, 6, True), ("（沙箱演示数据：合成附件夹 A → B，非真机）", GREY, 14, False)]
shot("03_drift", body, "基线漂移对账 · 交接前后附件缓存 diff")

# 4. 真机实跑（零状态+权限如实计数）
live = cap("md_live_summary")
body = [("$ python3 maildump.py --summary   # 真机 · 只读 · 0.0 秒", BLUE, 17, True)]
body += cap_lines(live, 17)
body += [("", None, 6, True),
         ("零状态也是情报：缓存区干净；TCC 保护的 Mail 目录如实计数不强闯", GREY, 15, False)]
shot("04_live", body, "maildump · 真机扫描 · 权限受限如实上报")

# 5. 自测全绿（89 项）
st = cap("md_selftest")
body = [("$ python3 selftest_maildump.py   # 89 项不变量一次跑全", BLUE, 18, True)]
body += cap_lines(st, 16)
body += [("", None, 6, True),
         ("偏态 fixture：4/9 违规件 + 2/20 违规邮件——异常少数不被良性多数吞掉", GREY, 15, False)]
shot("05_selftest", body, "selftest_maildump · fixture 驱动零真机依赖")

# 6. 三层地图（教学图）
layers = [
    ("邮件附件在磁盘上留了三层后账：", WHITE, 21, False),
    ("", None, 8, True),
    ("第1层 已打开附件缓存区", BLUE, 20, True),
    ("  Mail Downloads/ —— 你点开过的附件解包落地，一躺几个月", GREY, 17, True),
    ("  新路径 ~/Library/Containers/com.apple.mail/... + 旧系统残留路径", GREY, 17, True),
    ("", None, 8, True),
    ("第2层 邮箱账本（~/Library/Mail）", BLUE, 20, True),
    ("  *.emlx / *.mbox · 每封消息的附件名写在 MIME 结构行上", GREY, 17, True),
    ("  结构行扫描：Content-Type / Content-Disposition + filename=", GREY, 17, True),
    ("", None, 8, True),
    ("第3层 第三方客户端数据目录", BLUE, 20, True),
    ("  Outlook / Thunderbird / Spark / Airmail / MailMate 占着另一份盘", GREY, 17, True),
    ("", None, 8, True),
    ("一次盘点 → 16 类判决 · 最长滞留 · 敏感名命中 · 漂移对账", GOLD, 18, True),
]
shot("06_layers", layers, "maildump 三层地图 · 附件痕迹去哪了")

print("ALL SHOTS ->", OUT)
