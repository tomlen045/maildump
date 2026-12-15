#!/usr/bin/env python3
"""maildump 封面 900x383 — 对话钩子形态（自研线：不晒星数，晒三层痕迹/判决/自测硬指标）"""
from PIL import Image, ImageDraw, ImageFont
import os

W, H = 900, 383
BG_TOP, BG_BOT = (11, 14, 26), (18, 15, 46)
GOLD = "#f0b429"
WHITE = "#f0f6fc"
GREY = "#8b949e"
GREEN = "#3fb950"
RED = "#f85149"

img = Image.new("RGB", (W, H), BG_TOP)
d = ImageDraw.Draw(img)
for y in range(H):
    c = (int(BG_TOP[0] + (BG_BOT[0] - BG_TOP[0]) * y / H),
         int(BG_TOP[1] + (BG_BOT[1] - BG_TOP[1]) * y / H),
         int(BG_TOP[2] + (BG_BOT[2] - BG_TOP[2]) * y / H))
    d.line([(0, y), (W, y)], fill=c)

HEI = "/System/Library/Fonts/STHeiti Medium.ttc"
MONO = "/System/Library/Fonts/Menlo.ttc"


def fcjk(sz):
    return ImageFont.truetype(HEI, sz)


def fmono(sz):
    return ImageFont.truetype(MONO, sz)


d.rectangle([28, 60, 34, 300], fill=GOLD)
label = "自研工具 · 邮件附件考古镜"
x = 52
for ch in label:
    d.text((x, 62), ch, font=fcjk(15), fill=GOLD)
    x += d.textlength(ch, font=fcjk(15)) + 3

d.text((52, 96), "「邮件附件用完就没了？」", font=fcjk(36), fill=WHITE)
d.text((52, 148), "「——点开过的都在缓存区躺着。」", font=fcjk(32), fill=GOLD)

d.text((52, 230), "3 层痕迹 · 16 类判决 · 89 项自测全绿", font=fcjk(20), fill=GREEN)
d.text((52, 274), "只看文件名与字节 · 不读正文与附件 · 零联网 · 单文件零依赖", font=fcjk(16), fill=GREY)

d.text((628, 90), "3", font=fmono(52), fill=RED)
d.text((668, 108), "层磁盘后账", font=fcjk(22), fill=GREY)
d.rectangle([634, 210, 872, 212], fill="#30363d")
d.text((641, 226), "16 类", font=fcjk(30), fill=GOLD)
d.text((731, 236), "只读判决", font=fcjk(18), fill=GREY)

d.rectangle([0, 344, W, H], fill="#010409")
d.text((52, 352), "maildump v1.0.0 · 卖机器/交接 Mac 前先把附件的三层后账翻一遍", font=fcjk(17), fill=WHITE)

out = os.path.expanduser("~/Desktop/maildump_cover.png")
img.save(out)
print("saved", out)
