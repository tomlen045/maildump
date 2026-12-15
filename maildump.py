#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
maildump · 邮件附件考古镜 (Mail Attachment Archaeology Lens)

你以为「邮件附件」只在邮箱里：其实 macOS 会把**你点开过的附件**解包缓存在
磁盘上——「已打开附件缓存区」(Mail Downloads) 里的件落地即滞留，一躺几个月
没人管；旧系统残留路径 ~/Library/Mail Downloads 可能还压着上一台机器时代的
老件；邮箱账本 (~/Library/Mail 的 *.emlx / *.mbox) 里每封消息的附件名都写在
MIME 结构行上，一眼可查；Outlook / Thunderbird / Spark 等第三方客户端的数据
目录悄悄占着另一份磁盘。卖机器、交接 Mac、安全盘点前，这三层几乎没人看过。

maildump 一次只读盘点这三层，给 **16 类判决** + 最长滞留天数 + 敏感名命中
清单指标。全程零联网、零写入、**不读邮件正文、不解码附件字节**——只看
「文件名、扩展名、字节大小、mtime 年龄、MIME 结构行上的 filename= 记号」。
第 2 层对消息只做结构行扫描（以 Content-Type: / Content-Disposition: 开头
或前导空白的行），正文与附件本体一个字节都不解析。

单文件，零依赖（纯 Python 3.8+ 标准库），拷走就能跑。macOS 为主；
Linux / 路径不存在 / 权限受限时对应采集面自动跳过，报告器照常工作。

用法:
  python3 maildump.py                  # 全量盘点，终端报告
  python3 maildump.py --json           # 机器可读输出
  python3 maildump.py --summary        # 只看顶部摘要
  python3 maildump.py --demo           # 沙箱演示（内置合成夹具，不碰真机）
  python3 maildump.py --full           # 邮箱消息全量扫描（默认抽样 800 封）
  python3 maildump.py --sample 300     # 抽样数改 300
  python3 maildump.py --no-color       # 关闭终端彩色
  python3 maildump.py --mail-dl DIR    # 缓存区路径覆盖（fixture 注入用）
  python3 maildump.py --json > a.json  # 导基线
  python3 maildump.py --baseline a.json --compare b.json   # 漂移对账

自测在配套 selftest_maildump.py（fixture 驱动，零真机依赖）。
"""

import argparse
import json
import os
import platform
import re
import sys
import tempfile
import time
from datetime import datetime

__version__ = "1.0.0"
TOOL = "maildump"

IS_MAC = (platform.system() == "Darwin")

# 测试注入：MAILDUMP_HOME 指向合成 fixture 根（真机跑永远不设它）。
ENV_HOME = "MAILDUMP_HOME"

# ---------------------------------------------------------------- 判决表
# 16 类判决，编号钉死：D=缓存区、B=邮箱账本、T=第三方客户端、L=横向/受限。

VERDICT_CODES = [
    "D01", "D02", "D03", "D04", "D05",
    "B01", "B02", "B03", "B04", "B05",
    "T01", "T02", "T03",
    "L01", "L02", "L03",
]

VERDICTS = {
    # D = Downloads（第1层 已打开附件缓存区）
    "D01": ("dl", "executable/script/macro attachment resident in Mail Downloads", "T1"),
    "D02": ("dl", "sensitive-named file resident (filename match only, content never read)", "T1"),
    "D03": ("dl", "resident attachment older than 30 days (mtime age)", "T2"),
    "D04": ("dl", "single resident file >= 100MB", "T2"),
    "D05": ("dl", "legacy ~/Library/Mail Downloads exists and is non-empty", "T2"),
    # B = Backlog（第2层 邮箱账本，MIME 结构行扫描）
    "B01": ("mailbox", "executable-named attachment in mailbox (structure-line filename=)", "T1"),
    "B02": ("mailbox", "sensitive-named attachment in mailbox (name match only)", "T1"),
    "B03": ("mailbox", "messages-with-attachment ratio (sampled)", "T3"),
    "B04": ("mailbox", "mailbox total capacity (emlx / mbox / tree bytes)", "T3"),
    "B05": ("mailbox", "attachment type top histogram (structure-line filenames)", "T3"),
    # T = Third-party（第3层 第三方客户端，只报存在性与占用）
    "T01": ("thirdparty", "Outlook data directory present", "T3"),
    "T02": ("thirdparty", "Thunderbird profile present", "T3"),
    "T03": ("thirdparty", "other mail client cache present (Spark/Airmail/MailMate)", "T3"),
    # L = Lateral / limited（横向指标与受限面）
    "L01": ("dl", "Mail Downloads path missing or empty (nothing resident)", "INFO"),
    "L02": ("misc", "permission-denied path count during scan", "T3"),
    "L03": ("dl", "oldest resident older than 365 days", "T2"),
}

VERDICT_CN = {
    "D01": "已打开缓存区驻留可执行/脚本/宏附件（.app/.dmg/.pkg/.sh/.command/.scpt/.exe/.bat/.cmd/.jar/.docm/.xlsm/.pptm）——双击即执行的件躺得比你以为的久",
    "D02": "缓存区文件名命中敏感词（身份证/银行卡/合同/简历/发票/工资/密码/凭据/护照）——只匹配文件名，从不读内容",
    "D03": "缓存区滞留超龄：附件落地已超 30 天，早忘了它还在",
    "D04": "缓存区有单文件 ≥100MB：附件本体占着磁盘",
    "D05": "旧系统残留路径（~/Library/Mail Downloads）仍存在且非空——新版邮件 App 不再用它，旧件没人清",
    "B01": "邮箱消息的 MIME 结构行上挂着可执行附件名（只看 filename= 记号，不解码附件）",
    "B02": "邮箱消息的 MIME 结构行附件名命中敏感词（只看名字，不读正文）",
    "B03": "含附件消息占比（抽样口径）：邮箱里带附件的消息比你想的多",
    "B04": "邮箱总容量：~/Library/Mail 树占用与 emlx/mbox 构成",
    "B05": "附件类型 Top：结构行 filename= 扩展名直方图",
    "T01": "Outlook 数据目录存在（只报存在性与占用字节，不解析内容）",
    "T02": "Thunderbird 配置存在（只报存在性与占用字节）",
    "T03": "其他邮件客户端缓存目录存在（Spark/Airmail/MailMate 任一）",
    "L01": "已打开缓存区路径不存在或为空：当前无附件驻留（信息级）",
    "L02": "扫描中有目录因权限进不去：只计数，不重试不强闯",
    "L03": "缓存区最老残留超过 365 天：滞留跨度比一年还长",
}

# 级别期望表（selftest 逐条对表；与规格钉死一致，不得改动）
EXPECT_TIERS = {
    "D01": "T1", "D02": "T1", "D03": "T2", "D04": "T2", "D05": "T2",
    "B01": "T1", "B02": "T1", "B03": "T3", "B04": "T3", "B05": "T3",
    "T01": "T3", "T02": "T3", "T03": "T3",
    "L01": "INFO", "L02": "T3", "L03": "T2",
}

TIER_ORDER = {"T1": 0, "T2": 1, "T3": 2, "INFO": 3}
TIER_COLOR = {"T1": "\033[31m", "T2": "\033[33m", "T3": "\033[36m",
              "INFO": "\033[90m"}
COLOR_RESET = "\033[0m"

# 可执行/脚本/宏扩展名集（判决 D01 / B01 共用，钉死 13 类）
EXEC_EXTS = {".app", ".dmg", ".pkg", ".sh", ".command", ".scpt", ".applescript",
             ".exe", ".bat", ".cmd", ".jar", ".docm", ".xlsm", ".pptm"}

# 敏感名正则：仅匹配文件名（basename），绝不读文件内容
SENSITIVE_RE = re.compile(
    r"身份证|银行卡|合同|简历|invoice|发票|工资|密码|credential|secret|护照|passport",
    re.I)

HUGE_BYTES = 100 * 1024 * 1024      # D04 阈值
OLD_DAYS = 30                       # D03 阈值
ANCIENT_DAYS = 365                  # L03 升级阈值
SAMPLE_DEFAULT = 800                # 第2层默认抽样
EMLX_MAX_LINES = 4000               # 单消息结构行扫描上限（防大文件拖死）
EMLX_MAX_LINE_LEN = 512             # 结构行长度上限（base64 长行直接跳过）
MAIL_TREE_FILE_CAP = 200000         # 第2层遍历文件数保护
THIRD_PARTY_FILE_CAP = 50000        # 第3层单目录遍历保护
ATTACH_TOP_N = 6                    # 报告里直方图展示条数

# MIME 结构行上的 filename= / filename*= 记号（RFC2045 quoted-string + token）
_FILENAME_RE = re.compile(
    r'filename\*?\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^;\s]+))', re.I)

# ---------------------------------------------------------------- utilities

def now_iso():
    return datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ")


def human_bytes(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            if unit == "B":
                return "%d B" % int(n)
            return "%.1f %s" % (n, unit)
        n /= 1024.0
    return "%.1f TB" % n


def ext_of(name):
    base = os.path.basename(name or "")
    i = base.rfind(".")
    if i <= 0:
        return ""
    return base[i:].lower()


def top_hist(hist, n=ATTACH_TOP_N):
    items = sorted(hist.items(), key=lambda kv: (-kv[1], kv[0]))[:n]
    return items


def is_exec_name(name):
    return ext_of(name) in EXEC_EXTS


def is_sensitive_name(name):
    base = os.path.basename(name or "")
    return bool(SENSITIVE_RE.search(base))


def display_path(p, home, label):
    """Path for the report: never leak the real home prefix."""
    try:
        rel = os.path.relpath(p, home)
    except ValueError:
        return "<external>"
    if rel.startswith(".."):
        return "<external>/" + os.path.basename(p)
    if rel == ".":
        return label
    return label + "/" + rel.replace(os.sep, "/")


# ---------------------------------------------------------------- collector 1
# 第1层 已打开附件缓存区：只收文件名/大小/mtime，内容一个字节不读

def scan_flat_dir(root, perm_errors):
    out = {"abspath": root, "exists": os.path.isdir(root),
           "files": [], "perm_errors": 0, "truncated": False}
    if not out["exists"]:
        return out
    cap = MAIL_TREE_FILE_CAP
    n = 0
    for dirpath, _dirnames, filenames in os.walk(root, onerror=perm_errors.append):
        for fn in filenames:
            n += 1
            if n > cap:
                out["truncated"] = True
                return out
            fp = os.path.join(dirpath, fn)
            try:
                st = os.stat(fp)
            except PermissionError:
                perm_errors.append(PermissionError(fp))
                out["perm_errors"] += 1
                continue
            except OSError:
                continue
            out["files"].append({
                "name": fn,
                "rel": os.path.relpath(fp, root).replace(os.sep, "/"),
                "size": st.st_size,
                "mtime": st.st_mtime,
            })
    return out


def summarize_dl(scan, now):
    files = scan["files"]
    hist = {}
    exec_hits, sensitive_hits = [], []
    old_count = huge_count = 0
    total_bytes = 0
    max_f = None
    oldest_age_d = None
    for f in files:
        total_bytes += f["size"]
        hist[ext_of(f["name"]) or "(无扩展名)"] = \
            hist.get(ext_of(f["name"]) or "(无扩展名)", 0) + 1
        if is_exec_name(f["name"]):
            exec_hits.append(f["name"])
        if is_sensitive_name(f["name"]):
            sensitive_hits.append(f["name"])
        age_d = max(0.0, (now - f["mtime"]) / 86400.0)
        if age_d > OLD_DAYS:
            old_count += 1
        if f["size"] >= HUGE_BYTES:
            huge_count += 1
        if oldest_age_d is None or age_d > oldest_age_d:
            oldest_age_d = age_d
        if max_f is None or f["size"] > max_f["size"]:
            max_f = f
    return {
        "files": files,
        "count": len(files),
        "bytes": total_bytes,
        "max_name": max_f["name"] if max_f else "",
        "max_size": max_f["size"] if max_f else 0,
        "oldest_age_d": oldest_age_d,
        "hist": hist,
        "exec_hits": sorted(set(exec_hits)),
        "sensitive_hits": sorted(set(sensitive_hits)),
        "old_count": old_count,
        "huge_count": huge_count,
    }


# ---------------------------------------------------------------- collector 2
# 第2层 邮箱账本：emlx/mbox 计数 + MIME 结构行扫描（只碰结构行，不碰正文）

def walk_mail_tree(root, perm_errors):
    out = {"exists": os.path.isdir(root), "n_emlx": 0, "emlx_paths": [],
           "mbox_count": 0, "mbox_bytes": 0, "tree_bytes": 0,
           "truncated": False, "perm_errors": 0}
    if not out["exists"]:
        return out
    n = 0
    for dirpath, dirnames, filenames in os.walk(root, onerror=perm_errors.append):
        rel = os.path.relpath(dirpath, root)
        in_mbox = any(part.endswith(".mbox")
                      for part in rel.split(os.sep) if part not in (".", ""))
        for dn in dirnames:
            if dn.endswith(".mbox"):
                out["mbox_count"] += 1
        for fn in filenames:
            n += 1
            if n > MAIL_TREE_FILE_CAP:
                out["truncated"] = True
                return out
            fp = os.path.join(dirpath, fn)
            try:
                sz = os.path.getsize(fp)
            except PermissionError:
                perm_errors.append(PermissionError(fp))
                out["perm_errors"] += 1
                continue
            except OSError:
                continue
            out["tree_bytes"] += sz
            if in_mbox:
                out["mbox_bytes"] += sz
            if fn.endswith(".emlx"):
                out["n_emlx"] += 1
                out["emlx_paths"].append(fp)
    return out


def sample_paths(paths, sample, full):
    paths = sorted(paths)
    if full or sample <= 0 or len(paths) <= sample:
        return paths
    step = -(-len(paths) // sample)  # ceil，等距抽样
    return paths[::step]


def extract_attachment_names(path):
    """MIME 结构行扫描：只看 Content-Type:/Content-Disposition: 开头或前导
    空白的行里的 filename= 记号。绝不读正文、绝不解码附件字节。"""
    names = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f):
                if i >= EMLX_MAX_LINES:
                    break
                if len(line) > EMLX_MAX_LINE_LEN:
                    continue
                st = line.strip()
                low = st.lower()
                if not (low.startswith("content-type:")
                        or low.startswith("content-disposition:")
                        or line[:1] in (" ", "\t")):
                    continue
                if "filename" not in low:
                    continue
                for m in _FILENAME_RE.finditer(st):
                    nm = m.group(1) if m.group(1) is not None else m.group(2)
                    nm = (nm or "").replace('\\"', '"').strip()
                    if nm:
                        names.append(nm)
    except OSError:
        pass
    return names


def summarize_mailbox(walk, sample, full):
    picked = sample_paths(walk["emlx_paths"], sample, full)
    scanned = 0
    with_attach = 0
    attach_hist = {}
    exec_names, sensitive_names = set(), set()
    attach_total = 0
    for p in picked:
        scanned += 1
        names = extract_attachment_names(p)
        uniq = sorted(set(names))
        if uniq:
            with_attach += 1
        for nm in names:
            attach_total += 1
            attach_hist[ext_of(nm) or "(无扩展名)"] = \
                attach_hist.get(ext_of(nm) or "(无扩展名)", 0) + 1
        for nm in uniq:
            if is_exec_name(nm):
                exec_names.add(nm)
            if is_sensitive_name(nm):
                sensitive_names.add(nm)
    pct = (with_attach / scanned * 100.0) if scanned else 0.0
    return {
        "sample_target": None if full else sample,
        "full": bool(full),
        "available": picked or [],
        "scanned": scanned,
        "with_attach": with_attach,
        "attach_pct": round(pct, 1),
        "attach_hist": attach_hist,
        "attach_total": attach_total,
        "exec_names": sorted(exec_names),
        "sensitive_names": sorted(sensitive_names),
    }


# ---------------------------------------------------------------- collector 3
# 第3层 第三方客户端：只报存在性与占用字节，不解析内容

def dir_size(root, perm_errors):
    out = {"files": 0, "bytes": 0, "truncated": False}
    if not os.path.isdir(root):
        return out
    for dirpath, _dirnames, filenames in os.walk(root, onerror=perm_errors.append):
        for fn in filenames:
            if out["files"] >= THIRD_PARTY_FILE_CAP:
                out["truncated"] = True
                return out
            try:
                out["bytes"] += os.path.getsize(os.path.join(dirpath, fn))
            except OSError:
                pass
            out["files"] += 1
    return out


def probe_third_party(home, perm_errors):
    """返回逐客户端探测结果（5 个客户端恒在列，缺席 exists=False）；
    Spark/Airmail 额外并入 Group Containers 通配候选。只报存在性与占用。"""
    results = []
    office = os.path.join(home, "Library", "Group Containers", "UBF8T346G9.Office")
    tb = os.path.join(home, "Library", "Thunderbird")

    def item(client, paths):
        files = nbytes = 0
        exists = False
        truncated = False
        for p in paths:
            if not os.path.isdir(p):
                continue
            exists = True
            st = dir_size(p, perm_errors)
            files += st["files"]
            nbytes += st["bytes"]
            truncated = truncated or st["truncated"]
        return {"client": client, "abspath": paths[0], "exists": exists,
                "files": files, "bytes": nbytes, "truncated": truncated}

    results.append(item("Outlook", [office]))
    results.append(item("Thunderbird", [tb]))
    as_root = os.path.join(home, "Library", "Application Support")
    gc_root = os.path.join(home, "Library", "Group Containers")
    gc_hits = {"spark": [], "airmail": []}
    try:
        for entry in os.scandir(gc_root):
            nm = entry.name.lower()
            if entry.is_dir():
                if "spark" in nm:
                    gc_hits["spark"].append(entry.path)
                elif "airmail" in nm:
                    gc_hits["airmail"].append(entry.path)
    except OSError:
        pass
    results.append(item("Spark", [os.path.join(as_root, "Spark")]
                        + gc_hits["spark"]))
    results.append(item("Airmail", [os.path.join(as_root, "Airmail")]
                        + gc_hits["airmail"]))
    results.append(item("MailMate", [os.path.join(as_root, "MailMate")]))
    return results


# ---------------------------------------------------------------- 判决与报告

def build_report(l1_paths, l1_main, l1_legacy, l2_walk, l2_stats,
                 l3_items, perm_errors, home, home_label, fixture_note,
                 dl_override=None):
    counts = {}

    def bump(code, n=1):
        if n:
            counts[code] = counts.get(code, 0) + n

    now = time.time()
    main_sum = summarize_dl(l1_main, now)
    leg_sum = summarize_dl(l1_legacy, now)

    # --- 第1层判决 ---
    bump("D01", len(main_sum["exec_hits"]) + len(leg_sum["exec_hits"]))
    bump("D02", len(main_sum["sensitive_hits"]) + len(leg_sum["sensitive_hits"]))
    bump("D03", main_sum["old_count"] + leg_sum["old_count"])
    bump("D04", main_sum["huge_count"] + leg_sum["huge_count"])
    legacy_nonempty = l1_legacy["exists"] and leg_sum["count"] > 0
    if legacy_nonempty:
        bump("D05", 1)
    empty_paths = sum(1 for s in (main_sum, leg_sum)
                      if not s["files"])
    bump("L01", empty_paths)
    all_dl = main_sum["files"] + leg_sum["files"]
    oldest = None
    for f in all_dl:
        age_d = max(0.0, (now - f["mtime"]) / 86400.0)
        if oldest is None or age_d > oldest:
            oldest = age_d
    if oldest is not None and oldest > ANCIENT_DAYS:
        bump("L03", 1)

    # --- 第2层判决 ---
    bump("B01", len(l2_stats["exec_names"]))
    bump("B02", len(l2_stats["sensitive_names"]))
    if l2_stats["scanned"] and l2_stats["with_attach"]:
        bump("B03", l2_stats["with_attach"])
    if l2_walk["n_emlx"] or l2_walk["mbox_count"]:
        bump("B04", l2_walk["n_emlx"] or l2_walk["mbox_count"])
    if l2_stats["attach_hist"]:
        bump("B05", l2_stats["attach_total"])

    # --- 第3层判决 ---
    outlook = next((x for x in l3_items if x["client"] == "Outlook"), None)
    tbd = next((x for x in l3_items if x["client"] == "Thunderbird"), None)
    other_hits = [x for x in l3_items
                  if x["client"] in ("Spark", "Airmail", "MailMate") and x["exists"]]
    if outlook and outlook["exists"]:
        bump("T01", 1)
    if tbd and tbd["exists"]:
        bump("T02", 1)
    bump("T03", len(other_hits))

    # --- 横向 ---
    bump("L02", len(perm_errors))

    items = []
    for code in VERDICT_CODES:
        c = counts.get(code, 0)
        if c:
            layer, en, tier = VERDICTS[code]
            items.append({"code": code, "layer": layer, "en": en,
                          "tier": tier, "count": c, "cn": VERDICT_CN[code]})
    items.sort(key=lambda x: (TIER_ORDER[x["tier"]], -x["count"], x["code"]))

    dl_manifest = []
    for f in sorted(all_dl, key=lambda x: x["name"]):
        dl_manifest.append({
            "name": f["name"],
            "size": f["size"],
            "age_d": int(max(0.0, (now - f["mtime"]) / 86400.0)),
        })

    oldest_int = int(oldest) if oldest is not None else None
    report = {
        "tool": TOOL,
        "version": __version__,
        "generated_at": now_iso(),
        "fixture_note": fixture_note,
        "home": home_label,
        "layer1": {
            "paths": [
                {"path": display_path(l1_paths[0], home, home_label),
                 "exists": l1_main["exists"], "files": main_sum["count"],
                 "bytes": main_sum["bytes"]},
                {"path": display_path(l1_paths[1], home, home_label),
                 "exists": l1_legacy["exists"], "files": leg_sum["count"],
                 "bytes": leg_sum["bytes"]},
            ],
            "count": main_sum["count"] + leg_sum["count"],
            "bytes": main_sum["bytes"] + leg_sum["bytes"],
            "max_name": main_sum["max_name"] or leg_sum["max_name"],
            "max_size": max(main_sum["max_size"], leg_sum["max_size"]),
            "oldest_age_d": oldest_int,
            "hist": _merge_hist(main_sum["hist"], leg_sum["hist"]),
            "exec_hits": sorted(set(main_sum["exec_hits"])
                                | set(leg_sum["exec_hits"])),
            "sensitive_hits": sorted(set(main_sum["sensitive_hits"])
                                     | set(leg_sum["sensitive_hits"])),
            "truncated": l1_main["truncated"] or l1_legacy["truncated"],
        },
        "layer2": {
            "path": display_path(l2_walk["abspath"], home, home_label)
                    if l2_walk.get("abspath") else home_label + "/Library/Mail",
            "exists": l2_walk["exists"],
            "n_emlx": l2_walk["n_emlx"],
            "mbox_count": l2_walk["mbox_count"],
            "mbox_bytes": l2_walk["mbox_bytes"],
            "tree_bytes": l2_walk["tree_bytes"],
            "sampled": l2_stats["full"] is False,
            "scanned": l2_stats["scanned"],
            "with_attach": l2_stats["with_attach"],
            "attach_pct": l2_stats["attach_pct"],
            "attach_hist": l2_stats["attach_hist"],
            "exec_names": l2_stats["exec_names"],
            "sensitive_names": l2_stats["sensitive_names"],
            "truncated": l2_walk["truncated"],
        },
        "layer3": [
            {"client": x["client"],
             "path": display_path(x["abspath"], home, home_label),
             "exists": x["exists"], "files": x["files"],
             "bytes": x["bytes"], "truncated": x["truncated"]}
            for x in l3_items
        ],
        "metrics": {
            "oldest_resident_days": oldest_int,
            "sensitive_total": len(report_sensitive(main_sum, leg_sum, l2_stats)),
            "perm_errors": len(perm_errors),
            "sample_mode": "full" if l2_stats["full"]
                           else "sample:%d" % (l2_stats["sample_target"] or 0),
        },
        "dl_manifest": dl_manifest,
        "verdicts": items,
        "verdict_kinds": len(items),
        "verdict_total": sum(i["count"] for i in items),
    }
    return report


def report_sensitive(main_sum, leg_sum, l2_stats):
    return (list(main_sum["sensitive_hits"]) + list(leg_sum["sensitive_hits"])
            + list(l2_stats["sensitive_names"]))


def _merge_hist(a, b):
    out = dict(a)
    for k, v in b.items():
        out[k] = out.get(k, 0) + v
    return out


# ---------------------------------------------------------------- rendering

def render_text(r, color=False):
    L = []
    L.append("=" * 62)
    L.append(" maildump · 邮件附件考古镜 v%s" % r["version"])
    L.append(" 只读盘点 · 零联网 · 零写入 · 不读正文与附件内容 · 报告≠清理指令")
    L.append("=" * 62)
    l1, l2 = r["layer1"], r["layer2"]

    L.append("")
    paths_txt = " · ".join(
        "%s%s(%d 件)" % (p["path"], "" if p["exists"] else " [不存在]",
                         p["files"])
        for p in l1["paths"])
    L.append(" [第1层 已打开附件缓存区] %d 件 · %s · 最大 %s (%s) · 最老 %s" % (
        l1["count"], human_bytes(l1["bytes"]),
        l1["max_name"] or "—",
        human_bytes(l1["max_size"]) if l1["max_size"] else "—",
        ("%d 天" % l1["oldest_age_d"]) if l1["oldest_age_d"] is not None else "—"))
    L.append("   路径: %s" % paths_txt)
    if l1["hist"]:
        htxt = " ".join("%s×%d" % (k, v) for k, v in top_hist(l1["hist"]))
        L.append("   扩展名 top: %s" % htxt)

    L.append("")
    if l2["exists"]:
        L.append(" [第2层 邮箱账本] %s · emlx %d · mbox %d (%s) · 树总量 %s" % (
            l2["path"], l2["n_emlx"], l2["mbox_count"],
            human_bytes(l2["mbox_bytes"]), human_bytes(l2["tree_bytes"])))
        if l2["scanned"]:
            L.append("   消息扫描: %s · 抽样 %d/%d · 含附件 %d 封 (%.1f%%)" % (
                r["metrics"]["sample_mode"], l2["scanned"], l2["n_emlx"],
                l2["with_attach"], l2["attach_pct"]))
        if l2["attach_hist"]:
            atxt = " ".join("%s×%d" % (k, v) for k, v in top_hist(l2["attach_hist"]))
            L.append("   附件类型 top: %s" % atxt)
    else:
        L.append(" [第2层 邮箱账本] %s 不存在——本机未启用「邮件」App 或路径已迁移" % l2["path"])

    L.append("")
    t3 = {x["client"]: x for x in r["layer3"]}
    L.append(" [第3层 第三方客户端]")
    for client in ("Outlook", "Thunderbird", "Spark", "Airmail", "MailMate"):
        x = t3.get(client)
        if x is None:
            continue
        if x["exists"]:
            L.append("   %-13s 存在 · %d 文件 · %s%s" % (
                client + ":", x["files"], human_bytes(x["bytes"]),
                "（遍历截断）" if x["truncated"] else ""))
        else:
            L.append("   %-13s 无" % (client + ":"))

    L.append("")
    m = r["metrics"]
    L.append(" [指标] 最长滞留 %s · 敏感名命中 %d（只列文件名） · 权限受限路径 %d" % (
        ("%d 天" % m["oldest_resident_days"])
        if m["oldest_resident_days"] is not None else "—",
        m["sensitive_total"], m["perm_errors"]))

    hits = []
    if l1["exec_hits"] or l1["sensitive_hits"]:
        hits.append(" 缓存区命中（仅文件名）:")
        if l1["exec_hits"]:
            hits.append("   可执行: " + ", ".join(l1["exec_hits"][:12])
                        + (" …共 %d" % len(l1["exec_hits"])
                           if len(l1["exec_hits"]) > 12 else ""))
        if l1["sensitive_hits"]:
            hits.append("   敏感名: " + ", ".join(l1["sensitive_hits"][:12])
                        + (" …共 %d" % len(l1["sensitive_hits"])
                           if len(l1["sensitive_hits"]) > 12 else ""))
    if l2["exec_names"] or l2["sensitive_names"]:
        hits.append(" 邮箱结构行命中（仅附件名）:")
        if l2["exec_names"]:
            hits.append("   可执行: " + ", ".join(l2["exec_names"][:12])
                        + (" …共 %d" % len(l2["exec_names"])
                           if len(l2["exec_names"]) > 12 else ""))
        if l2["sensitive_names"]:
            hits.append("   敏感名: " + ", ".join(l2["sensitive_names"][:12])
                        + (" …共 %d" % len(l2["sensitive_names"])
                           if len(l2["sensitive_names"]) > 12 else ""))
    if hits:
        L.append("")
        L.extend(hits)

    L.append("")
    if r["verdicts"]:
        L.append(" 判决 (%d 类 %d 条)：" % (r["verdict_kinds"], r["verdict_total"]))
        for it in r["verdicts"]:
            line = "  [%s][%s] %s ×%d" % (it["code"], it["tier"], it["cn"],
                                          it["count"])
            if color:
                c = TIER_COLOR.get(it["tier"], "")
                line = c + line + COLOR_RESET
            L.append(line)
    else:
        L.append(" 判决：0 条 —— 安静。")
    if r["fixture_note"]:
        L.append("")
        L.append(" (fixture 驱动扫描：数据来自内置合成示例，非真机)")
    return "\n".join(L)


def render_summary(r):
    l1, l2 = r["layer1"], r["layer2"]
    head = ("maildump: 判决 %d 类 %d 条 · 缓存区 %d 件 %s · 邮箱 emlx %d %s · "
            "最老滞留 %s") % (
        r["verdict_kinds"], r["verdict_total"],
        l1["count"], human_bytes(l1["bytes"]),
        l2["n_emlx"], human_bytes(l2["tree_bytes"]),
        ("%d 天" % r["metrics"]["oldest_resident_days"])
        if r["metrics"]["oldest_resident_days"] is not None else "—")
    lines = [head]
    for it in r["verdicts"][:3]:
        lines.append("  [%s][%s] %s ×%d" % (it["code"], it["tier"],
                                            it["cn"], it["count"]))
    return "\n".join(lines)


# ---------------------------------------------------------------- baseline

def compare_reports(baseline, current):
    bm = {m["name"]: m for m in baseline.get("dl_manifest", [])}
    cm = {m["name"]: m for m in current.get("dl_manifest", [])}
    added = sorted(set(cm) - set(bm))
    removed = sorted(set(bm) - set(cm))
    grew = []
    for name in sorted(set(bm) & set(cm)):
        if cm[name]["size"] > bm[name]["size"]:
            grew.append({"name": name, "old": bm[name]["size"],
                         "new": cm[name]["size"]})
    vb = {i["code"]: i["count"] for i in baseline.get("verdicts", [])}
    vc = {i["code"]: i["count"] for i in current.get("verdicts", [])}
    drift = []
    for code in VERDICT_CODES:
        old, new = vb.get(code, 0), vc.get(code, 0)
        if old != new:
            drift.append({"code": code, "baseline": old, "current": new,
                          "delta": new - old})
    return {
        "baseline_at": baseline.get("generated_at"),
        "current_at": current.get("generated_at"),
        "files_baseline": len(bm),
        "files_current": len(cm),
        "bytes_baseline": sum(m["size"] for m in bm.values()),
        "bytes_current": sum(m["size"] for m in cm.values()),
        "added": added,
        "removed": removed,
        "grew": grew,
        "verdict_drift": drift,
    }


def render_compare(d):
    L = ["maildump 漂移对账（缓存区附件清单，仅文件名/字节）",
         "  基线 %s · %d 件 %s → 当前 %s · %d 件 %s" % (
             d["baseline_at"] or "?", d["files_baseline"],
             human_bytes(d["bytes_baseline"]),
             d["current_at"] or "?", d["files_current"],
             human_bytes(d["bytes_current"]))]
    if not (d["added"] or d["removed"] or d["grew"]):
        L.append("  缓存区无漂移。")
    if d["added"]:
        L.append("  新增 %d：%s" % (len(d["added"]), ", ".join(d["added"][:20]))
                 + (" …共 %d" % len(d["added"]) if len(d["added"]) > 20 else ""))
    if d["removed"]:
        L.append("  消失 %d：%s" % (len(d["removed"]), ", ".join(d["removed"][:20]))
                 + (" …共 %d" % len(d["removed"]) if len(d["removed"]) > 20 else ""))
    for g in d["grew"][:20]:
        L.append("  变大：%s %s -> %s" % (g["name"], human_bytes(g["old"]),
                                         human_bytes(g["new"])))
    if len(d["grew"]) > 20:
        L.append("  …变大共 %d 件" % len(d["grew"]))
    if d["verdict_drift"]:
        L.append("  判决漂移:")
        for x in d["verdict_drift"]:
            L.append("    [%s] %d -> %d (%+d)" % (x["code"], x["baseline"],
                                                  x["current"], x["delta"]))
    else:
        L.append("  判决无漂移。")
    return "\n".join(L)


# ---------------------------------------------------------------- fixtures
# 内置演示夹具：全部显眼合成数据（Fix 前缀 / example.invalid 域名），
# 建在 tempfile 里，扫描完由 TemporaryDirectory 自动清理。唯一允许写文件的
# 函数就是它（selftest 有 AST 守卫断言）。

def _fix_write(path, text, mtime_age_s=0):
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    if mtime_age_s:
        os.utime(path, (time.time() - mtime_age_s, time.time() - mtime_age_s))


def _fix_emlx(subject, attachments):
    """合成一封 emlx：首行字节数 + 头部 + 可选附件 part（内容全是占位文本）。
    attachments: [(filename,)] —— 永远不写真实附件字节。"""
    att_parts = []
    for fn in attachments:
        att_parts.append(
            "--FixB\n"
            "Content-Type: application/octet-stream; name=\"%s\"\n"
            "Content-Disposition: attachment; filename=\"%s\"\n"
            "\n"
            "Zml4IHN5bnRoZXRpYyBwbGFjZWhvbGRlcg==\n" % (fn, fn))
    body = (
        "812\n"
        "Received: by FixHost for FixMailbox\n"
        "From: Fix Sender <fix@example.invalid>\n"
        "To: Fix Recipient <fix2@example.invalid>\n"
        "Subject: %s\n"
        "Date: Mon, 1 Dec 2026 10:00:00 +0800\n"
        "Content-Type: multipart/mixed; boundary=\"FixB\"\n"
        "\n"
        "--FixB\n"
        "Content-Type: text/plain; charset=utf-8\n"
        "\n"
        "这是合成正文占位，不含任何真实内容。\n" % subject)
    tail = "--FixB--\n"
    return body + "".join(att_parts) + tail


def build_demo_tree(root, locked=False):
    """构造合成 fixture 树（偏态分布：多数良性 + 少数违规件）。
    locked=True 时额外放一个 chmod 000 目录（供 L02 用，仅 selftest）。"""
    dlc = os.path.join(root, "Library", "Containers", "com.apple.mail",
                       "Data", "Library", "Mail Downloads")
    dll = os.path.join(root, "Library", "Mail Downloads")
    mail_root = os.path.join(root, "Library", "Mail", "V2", "Mailboxes")
    gc = os.path.join(root, "Library", "Group Containers", "UBF8T346G9.Office")
    tbp = os.path.join(root, "Library", "Thunderbird", "Profiles", "Fix.default")
    spark = os.path.join(root, "Library", "Application Support", "Spark")
    for d in (dlc, dll, os.path.join(mail_root, "FixInbox.mbox", "Messages"),
              os.path.join(mail_root, "FixArchive.mbox", "Attachments"),
              gc, tbp, spark):
        os.makedirs(d, exist_ok=True)

    day = 86400.0
    # 容器缓存区：5 良性 + 4 违规（D01/D02/D04/L03）
    benign_dl = [
        ("报告_归档.pdf", 2048, 3), ("照片集.jpg", 8192, 5),
        ("会议纪要.docx", 4096, 10), ("数据表.xlsx", 12288, 20),
        ("演示文稿.pptx", 20480, 25),
    ]
    for i, (nm, sz, d) in enumerate(benign_dl):
        _fix_write(os.path.join(dlc, nm), "Fix benign placeholder %d\n" % i,
                   mtime_age_s=d * day)
    _fix_write(os.path.join(dlc, "FixSetup.command"), "#!/bin/sh\necho Fix\n",
               mtime_age_s=45 * day)                       # D01 + D03
    _fix_write(os.path.join(dlc, "Fix身份证扫描件.png"), "Fix placeholder\n",
               mtime_age_s=12 * day)                       # D02
    big = os.path.join(dlc, "Fix巨型归档.sparse")           # D04（稀疏文件）
    with open(big, "wb") as f:
        f.seek(HUGE_BYTES)
        f.write(b"\0")
    os.utime(big, (time.time() - 8 * day, time.time() - 8 * day))
    _fix_write(os.path.join(dlc, "Fix古董排版稿.psd"), "Fix placeholder\n",
               mtime_age_s=400 * day)                      # L03 + D03
    # 旧系统残留路径：2 件（D05，其一超龄）
    _fix_write(os.path.join(dll, "Fix旧信纸.rtf"), "Fix placeholder\n",
               mtime_age_s=50 * day)
    _fix_write(os.path.join(dll, "Fix老照片.tif"), "Fix placeholder\n",
               mtime_age_s=200 * day)

    # 邮箱账本：20 封 emlx —— 15 无附件、3 良性附件、1 可执行名、1 敏感名
    # （偏态分布：违规件 2/20 = 少数，验证不被多数派吞掉）
    msgs_dir = os.path.join(mail_root, "FixInbox.mbox", "Messages")
    plans = [[] for _ in range(15)]
    plans += [["Fix手册.pdf"], ["Fix插图.png"], ["Fix数据.csv"],
              ["Fix安装器.dmg"], ["Fix简历_候选人A.pdf"]]
    for i, atts in enumerate(plans):
        _fix_write(os.path.join(msgs_dir, "%d.emlx" % i),
                   _fix_emlx("Fix 消息 #%d" % i, atts))
    _fix_write(os.path.join(mail_root, "FixArchive.mbox", "Attachments",
                            "Fix归档杂项.bin"), "Fix placeholder\n")

    # 第三方客户端
    _fix_write(os.path.join(gc, "FixOutlook数据占位.dat"), "Fix placeholder\n")
    _fix_write(os.path.join(tbp, "prefs.js"), '// Fix placeholder\n')
    _fix_write(os.path.join(spark, "FixSpark缓存占位.dat"), "Fix placeholder\n")

    if locked:
        locked_dir = os.path.join(mail_root, "FixInbox.mbox", "FixLocked")
        os.makedirs(locked_dir, exist_ok=True)
        _fix_write(os.path.join(locked_dir, "FixInside.dat"), "Fix\n")
        os.chmod(locked_dir, 0o000)
    return {"dl_container": dlc, "dl_legacy": dll}


def run_demo():
    """--demo：tempfile 里建合成树 → 扫描 → 自动清理。全程不碰真机路径。"""
    with tempfile.TemporaryDirectory(prefix="maildump_demo_") as td:
        build_demo_tree(td, locked=False)
        return scan(home=td, home_label="<fixture>", fixture_note=True)


# ---------------------------------------------------------------- scan

def _walk_with_abspath(root, perm_errors):
    walk = walk_mail_tree(root, perm_errors)
    walk["abspath"] = root
    return walk


def scan(home=None, home_label="~", dl_override=None, sample=SAMPLE_DEFAULT,
         full=False, fixture_note=False):
    home = home or os.path.expanduser("~")
    perm_errors = []
    dl_main_path = dl_override or os.path.join(
        home, "Library", "Containers", "com.apple.mail", "Data", "Library",
        "Mail Downloads")
    dl_legacy_path = os.path.join(home, "Library", "Mail Downloads")
    mail_root = os.path.join(home, "Library", "Mail")

    l1_main = scan_flat_dir(dl_main_path, perm_errors)
    l1_legacy = scan_flat_dir(dl_legacy_path, perm_errors)
    l2_walk = _walk_with_abspath(mail_root, perm_errors)
    l2_stats = summarize_mailbox(l2_walk, sample, full)
    l3_items = probe_third_party(home, perm_errors)
    return build_report((dl_main_path, dl_legacy_path), l1_main, l1_legacy,
                        l2_walk, l2_stats, l3_items, perm_errors,
                        home, home_label, fixture_note, dl_override)


# ---------------------------------------------------------------- main

def parse_args():
    ap = argparse.ArgumentParser(prog=TOOL, add_help=True)
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--summary", action="store_true", help="top summary only")
    ap.add_argument("--demo", action="store_true",
                    help="sandbox scan on built-in synthetic fixture (no live machine)")
    ap.add_argument("--full", action="store_true",
                    help="scan every emlx message instead of sampling")
    ap.add_argument("--sample", type=int, default=SAMPLE_DEFAULT, metavar="N",
                    help="emlx sample size (default %d)" % SAMPLE_DEFAULT)
    ap.add_argument("--mail-dl", metavar="DIR", dest="mail_dl",
                    help="override the container Mail Downloads path (fixture injection)")
    ap.add_argument("--baseline", metavar="A_JSON", help="baseline report for drift compare")
    ap.add_argument("--compare", metavar="B_JSON", help="current report for drift compare")
    ap.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    return ap.parse_args()


def main():
    t0 = time.time()
    args = parse_args()
    color = (not args.no_color) and sys.stdout.isatty()
    if args.baseline and args.compare:
        with open(args.baseline, encoding="utf-8") as f:
            b = json.load(f)
        with open(args.compare, encoding="utf-8") as f:
            c = json.load(f)
        print(render_compare(compare_reports(b, c)))
        return 0
    if args.demo:
        r = run_demo()
    else:
        home = os.environ.get(ENV_HOME) or os.path.expanduser("~")
        label = "<fixture>" if os.environ.get(ENV_HOME) else "~"
        r = scan(home=home, home_label=label, dl_override=args.mail_dl,
                 sample=max(0, args.sample), full=bool(args.full))
    if args.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
    elif args.summary:
        print(render_summary(r))
    else:
        print(render_text(r, color=color))
    if not args.demo and not args.json:
        print("\n(scan %.1fs · 只读元数据，未读邮件正文与附件内容)"
              % (time.time() - t0))
    return 0


if __name__ == "__main__":
    sys.exit(main())
