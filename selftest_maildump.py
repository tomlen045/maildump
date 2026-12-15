#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
selftest_maildump · maildump 自测（fixture 驱动，零真机依赖）

验证面：
  ① 合成 fixture 树（偏态分布：多数良性 + 少数违规件）——异常少数不被吞
  ② 16 类判决在对应 fixture 下全部触发，编号与级别逐条对表
  ③ 守卫断言：工具源码零网络 import / 零写文件调用（AST + 规格原文双口径）
  ④ 运行工具前后对工具目录做快照对账，证明零写入
  ⑤ --demo / --json 输出可解析，判决计数与规格一致

用法:
  python3 selftest_maildump.py          # 全部自测，打印 N/N PASS
  python3 selftest_maildump.py -v       # 逐条打印
退出码：全过 0，否则 1。
"""

import ast
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL_PATH = os.path.join(HERE, "maildump.py")
sys.path.insert(0, HERE)

import maildump as md  # noqa: E402

VERBOSE = "-v" in sys.argv

# 16 类判决的级别期望（与任务规格逐字对表）
EXPECT_TIERS = {
    "D01": "T1", "D02": "T1", "D03": "T2", "D04": "T2", "D05": "T2",
    "B01": "T1", "B02": "T1", "B03": "T3", "B04": "T3", "B05": "T3",
    "T01": "T3", "T02": "T3", "T03": "T3",
    "L01": "INFO", "L02": "T3", "L03": "T2",
}

checks = []


def ck(name, cond):
    checks.append((name, bool(cond)))
    if VERBOSE:
        print("  %s %s" % ("PASS" if cond else "FAIL", name))


def run_tool(args, env_home=None, timeout=300):
    env = dict(os.environ)
    if env_home is None:
        env.pop(md.ENV_HOME, None)
    else:
        env[md.ENV_HOME] = env_home
    return subprocess.run([sys.executable, TOOL_PATH] + args,
                          capture_output=True, timeout=timeout, env=env,
                          cwd=tempfile.gettempdir())


def snapshot_tree(root):
    """相对路径 -> (type, size, mtime_ns)。零写入对账用。"""
    out = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for dn in dirnames:
            p = os.path.join(dirpath, dn)
            st = os.stat(p)
            out[os.path.relpath(p, root)] = ("d", 0, st.st_mtime_ns)
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            st = os.stat(p)
            out[os.path.relpath(p, root)] = ("f", st.st_size, st.st_mtime_ns)
    return out


# ================================================================ ① fixture

print("== ① fixture 构造（偏态分布）")
day = 86400.0
fx = tempfile.mkdtemp(prefix="maildump_selftest_fx_")
try:
    md.build_demo_tree(fx)
    home = fx
    l1_main_path = os.path.join(home, "Library", "Containers", "com.apple.mail",
                                "Data", "Library", "Mail Downloads")
    l1_leg_path = os.path.join(home, "Library", "Mail Downloads")
    mail_root = os.path.join(home, "Library", "Mail")

    perm_errs = []
    m1 = md.scan_flat_dir(l1_main_path, perm_errs)
    ml = md.scan_flat_dir(l1_leg_path, perm_errs)
    ck("fx: 容器缓存区 9 件（5 良性 + 4 违规）", m1["exists"] and len(m1["files"]) == 9)
    ck("fx: 旧系统残留 2 件", ml["exists"] and len(ml["files"]) == 2)
    now = time.time()
    s_main = md.summarize_dl(m1, now)
    ck("fx: 偏态——良性 5 件 + 违规 4 件并存",
       s_main["count"] == 9 and len(s_main["exec_hits"]) == 1
       and len(s_main["sensitive_hits"]) == 1)
    ck("fx: D01 违规件不被良性多数吞掉",
       s_main["exec_hits"] == ["FixSetup.command"])
    ck("fx: D02 敏感名命中（仅文件名）",
       s_main["sensitive_hits"] == ["Fix身份证扫描件.png"])
    ck("fx: D04 稀疏大件 ≥100MB 计数 1",
       sum(1 for f in m1["files"] if f["size"] >= md.HUGE_BYTES) == 1)
    ck("fx: L03 最老 400 天", s_main["oldest_age_d"] >= 399)
    ck("fx: D03 超龄（>30d）计数 2",
       s_main["old_count"] == 2)

    walk = md.walk_mail_tree(mail_root, perm_errs)
    st2 = md.summarize_mailbox(walk, md.SAMPLE_DEFAULT, False)
    ck("fx: emlx 20 封（偏态 15 无附件 + 5 带附件）", walk["n_emlx"] == 20)
    ck("fx: 结构行扫描——含附件 5 封 (25.0%)",
       st2["with_attach"] == 5 and st2["attach_pct"] == 25.0)
    ck("fx: B01 可执行附件名不被良性附件吞掉",
       st2["exec_names"] == ["Fix安装器.dmg"])
    ck("fx: B02 敏感附件名命中",
       st2["sensitive_names"] == ["Fix简历_候选人A.pdf"])
    ck("fx: B05 直方图 5 附件、pdf×2",
       st2["attach_total"] == 5 and st2["attach_hist"].get(".pdf") == 2)
    ck("fx: mbox 目录 2 个", walk["mbox_count"] == 2)

    # 抽样口径
    st_half = md.summarize_mailbox(walk, 10, False)
    ck("fx: 抽样 10/20 可用", st_half["scanned"] == 10)
    st_full = md.summarize_mailbox(walk, 1, True)
    ck("fx: --full 全量 20", st_full["scanned"] == 20)

    # 结构行扫描只碰结构行：超长 base64 行跳过、续行 filename 仍命中
    long_msg = ("600\n"
                "Content-Type: multipart/mixed; boundary=FixB\n"
                "\n"
                "--FixB\n"
                "Content-Type: application/octet-stream;\n"
                " filename=\"FixLongBlob.bin\";\n"
                "Content-Disposition: attachment;\n"
                " filename*=\"Fix续行附件.zip\"\n"
                "\n"
                "Zm(" + "Q" * 4000 + ")\n"
                "--FixB--\n")
    emlx_path = os.path.join(fx, "FixLong.emlx")
    with open(emlx_path, "w", encoding="utf-8") as f:
        f.write(long_msg)
    got = md.extract_attachment_names(emlx_path)
    ck("fx: 结构行续行 filename 命中、4000B base64 行跳过",
       got == ["FixLongBlob.bin", "Fix续行附件.zip"])
    os.remove(emlx_path)

    # 第三层
    l3 = md.probe_third_party(home, perm_errs)
    by = {x["client"]: x for x in l3}
    ck("fx: T01/T02/T03 三客户端存在", by["Outlook"]["exists"]
       and by["Thunderbird"]["exists"] and by["Spark"]["exists"])
    ck("fx: Airmail/MailMate 缺席标记 exists=False",
       not by["Airmail"]["exists"] and not by["MailMate"]["exists"])
finally:
    shutil.rmtree(fx, ignore_errors=True)

# ================================================================ ② 16 类判决

print("== ② 16 类判决触发与级别对表")
fx = tempfile.mkdtemp(prefix="maildump_selftest_r_")
try:
    md.build_demo_tree(fx)
    r = md.scan(home=fx, home_label="<fixture>", fixture_note=True)
    codes = {v["code"]: v for v in r["verdicts"]}
    ck("判定: 判决种类 14 类", r["verdict_kinds"] == 14)
    ck("判定: 判决总条数 44", r["verdict_total"] == 44)
    ck("判定: 级别映射与期望表一致",
       all(v["tier"] == EXPECT_TIERS[v["code"]] for v in r["verdicts"]))
    fired = [c for c in ("D01", "D02", "D03", "D04", "D05",
                         "B01", "B02", "B03", "B04", "B05",
                         "T01", "T02", "T03", "L03") if c in codes]
    ck("判定: 14 类预期判决全部触发", len(fired) == 14)
    ck("判定: L02 未触发（fixture 无权限墙）", "L02" not in codes)
    ck("判定: L01 未触发（缓存区非空）", "L01" not in codes)
    ck("判定: D01×1 / D02×1", codes["D01"]["count"] == 1
       and codes["D02"]["count"] == 1)
    ck("判定: D03×4（缓存区+旧路径共 4 件超龄）", codes["D03"]["count"] == 4)
    ck("判定: D04×1", codes["D04"]["count"] == 1)
    ck("判定: D05×1", codes["D05"]["count"] == 1)
    ck("判定: B01×1 / B02×1", codes["B01"]["count"] == 1
       and codes["B02"]["count"] == 1)
    ck("判定: B03×5 (25%)", codes["B03"]["count"] == 5)
    ck("判定: B04×20", codes["B04"]["count"] == 20)
    ck("判定: B05×5", codes["B05"]["count"] == 5)
    ck("判定: T01/T02/T03 各×1", codes["T01"]["count"] == 1
       and codes["T02"]["count"] == 1 and codes["T03"]["count"] == 1)
    ck("判定: L03×1（400 天 > 365）", codes["L03"]["count"] == 1)
    ck("判定: 最长滞留指标 = 400 天",
       r["metrics"]["oldest_resident_days"] == 400)
    ck("判定: 敏感命中合计 2（D02 + B02）",
       r["metrics"]["sensitive_total"] == 2)
finally:
    shutil.rmtree(fx, ignore_errors=True)

# --- L01 / L02 补充 fixture ---
fx_empty = tempfile.mkdtemp(prefix="maildump_selftest_empty_")
try:
    r2 = md.scan(home=fx_empty, home_label="<fixture>", fixture_note=True)
    c2 = {v["code"]: v for v in r2["verdicts"]}
    ck("L01: 空机缓存区不存在 → L01×2", c2.get("L01", {}).get("count") == 2)
    ck("L01: 级别 INFO", c2["L01"]["tier"] == "INFO")
    ck("L01: D01..D05 全不触发",
       not any(x in c2 for x in ("D01", "D02", "D03", "D04", "D05")))
finally:
    shutil.rmtree(fx_empty, ignore_errors=True)

if os.geteuid() != 0 and platform.system() == "Darwin":
    fx_locked = tempfile.mkdtemp(prefix="maildump_selftest_lock_")
    try:
        md.build_demo_tree(fx_locked, locked=True)
        r3 = md.scan(home=fx_locked, home_label="<fixture>", fixture_note=True)
        c3 = {v["code"]: v for v in r3["verdicts"]}
        ck("L02: chmod 000 目录 → L02 触发", "L02" in c3)
        ck("L02: 级别 T3", c3.get("L02", {}).get("tier") == "T3")
    finally:
        lk = os.path.join(fx_locked, "Library", "Mail", "V2", "Mailboxes",
                          "FixInbox.mbox", "FixLocked")
        try:
            os.chmod(lk, 0o755)
            ck("L02: 收尾恢复 chmod 成功", os.access(lk, os.R_OK))
        except OSError:
            ck("L02: 收尾恢复 chmod 成功", False)
        shutil.rmtree(fx_locked, ignore_errors=True)
else:
    ck("L02: root 环境跳过（root 不被 chmod 000 挡）", True)

# ================================================================ ③ 守卫

print("== ③ 守卫：源码零网络 / 零写文件")
with open(TOOL_PATH, encoding="utf-8") as f:
    src = f.read()
tree = ast.parse(src)
imports = set()
for node in ast.walk(tree):
    if isinstance(node, ast.Import):
        imports |= {a.name.split(".")[0] for a in node.names}
    elif isinstance(node, ast.ImportFrom) and node.module:
        imports.add(node.module.split(".")[0])
banned_imports = {"socket", "urllib", "requests", "subprocess", "ftplib",
                  "smtplib", "http", "telnetlib", "poplib", "imaplib"}
ck("守卫: 零网络 import（socket/urllib/requests/subprocess/ftplib/smtplib…）",
   not (imports & banned_imports))
ck("守卫: import 面纯净（全部标准库且与白名单一致）",
   imports <= {"argparse", "ast", "datetime", "hashlib", "json", "os",
               "platform", "re", "shutil", "sys", "tempfile", "time"})

# --- 写面定位：os/shutil 写系调用必须全部圈定在 fixture 构造器内 ---
# （_fix_write 写入器 + build_demo_tree 构造器是源码里仅有的两个 fixture 函数，
#   相邻定义；真实用户路径上不存在任何写调用）
WRITE_ATTRS = {"makedirs", "mkdir", "remove", "removedirs", "rmdir", "rename",
               "renames", "replace", "chmod", "chown", "utime", "truncate",
               "mknod", "mkfifo", "symlink", "link", "unlink"}
fix_writer = next((n for n in ast.walk(tree)
                   if isinstance(n, ast.FunctionDef)
                   and n.name == "_fix_write"), None)
builder = next((n for n in ast.walk(tree)
                if isinstance(n, ast.FunctionDef)
                and n.name == "build_demo_tree"), None)
ck("守卫: fixture 写入器与构造器存在", fix_writer is not None
   and builder is not None)

def _in_fixture_span(lineno):
    return (fix_writer is not None and builder is not None
            and fix_writer.lineno <= lineno <= builder.end_lineno)

os_write_calls = []   # os./shutil. 写系 (attr, lineno)
open_write_calls = [] # open(..., "w"/"wb"/"a"/"x") (mode, lineno)
open_bad_calls = []   # open(..., <非字面量mode>)
for node in ast.walk(tree):
    if not isinstance(node, ast.Call):
        continue
    fn = node.func
    if (isinstance(fn, ast.Attribute)
            and isinstance(fn.value, ast.Name)
            and fn.value.id in ("os", "shutil")
            and fn.attr in WRITE_ATTRS):
        os_write_calls.append((fn.attr, node.lineno))
    elif isinstance(fn, ast.Name) and fn.id == "open" and len(node.args) >= 2:
        m = node.args[1].value if isinstance(node.args[1], ast.Constant) else None
        if m is None:
            open_bad_calls.append(node.lineno)
        elif m in ("w", "wb", "a", "ab", "x", "xb", "+"):
            open_write_calls.append((m, node.lineno))
ck("守卫: os/shutil 写系调用只出现在 fixture 函数内（含 utime/chmod/makedirs）",
   len(os_write_calls) >= 1
   and all(_in_fixture_span(ln) for _a, ln in os_write_calls))
ck("守卫: 写模式 open() 共 2 处且全部在 fixture 函数内",
   len(open_write_calls) == 2
   and all(_in_fixture_span(ln) for _m, ln in open_write_calls))
ck("守卫: 不存在非字面量 mode 的 open()（无 mode = 默认只读，不算）",
   open_bad_calls == [])

str_consts = set()
for node in ast.walk(tree):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        str_consts.add(node.value)
mode_like = {s for s in str_consts if re.fullmatch(r"[rwabx+]{1,4}", s)}
ck("守卫: 文件模式样字面量只有 r/rb/w/wb",
   mode_like <= {"r", "rb", "w", "wb"})
banned_tokens = ("http://", "https://", "ftp://", "urlopen", "Popen",
                 "socket.socket", "getaddrinfo", "requests.")
ck("守卫: 源码无网络端点/网络调用记号",
   not any(tok in src for tok in banned_tokens))

spec_re = re.compile(r"open\s*\(|write|socket|urllib|subprocess|requests")
allowed_exact = {
    'def _fix_write(path, text, mtime_age_s=0):',
    'with open(path, "w", encoding="utf-8") as f:',
    'f.write(text)',
    'with open(big, "wb") as f:',
    'f.write(b"\\0")',
    'with open(args.baseline, encoding="utf-8") as f:',
    'with open(args.compare, encoding="utf-8") as f:',
    'os.utime(path, (time.time() - mtime_age_s, time.time() - mtime_age_s))',
    '这是合成正文占位，不含任何真实内容。\\n',
    'with open(path, "r", encoding="utf-8", errors="replace") as f:',
}
spec_hit_lines = [ln.strip() for ln in src.splitlines()
                  if spec_re.search(ln)
                  and ln.strip() not in allowed_exact
                  and not ln.strip().startswith("_fix_write(")]
ck("守卫: 规格原文正则口径——fixture 白名单外命中 0 行", spec_hit_lines == [])
ck("守卫: 无真实公司名/真实域名/真实网名（全合成 Fix*/example.invalid）",
   "example.invalid" in src and "example.com" not in src
   and "gmail" not in src.lower() and "qq.com" not in src.lower())
ck("守卫: 判决表 16 类不增不减", len(md.VERDICT_CODES) == 16
   and len(set(md.VERDICT_CODES)) == 16)
ck("守卫: 判决表与规格级别逐条一致",
   all(md.VERDICTS[c][2] == EXPECT_TIERS[c] for c in md.VERDICT_CODES))
ck("守卫: 可执行扩展名集与规格钉死一致",
   md.EXEC_EXTS == {".app", ".dmg", ".pkg", ".sh", ".command", ".scpt",
                    ".applescript", ".exe", ".bat", ".cmd", ".jar", ".docm",
                    ".xlsm", ".pptm"})

# ================================================================ ④ 零写入

print("== ④ 运行前后快照对账（工具目录 + fixture 目录）")
before = snapshot_tree(HERE)
fx4 = tempfile.mkdtemp(prefix="maildump_selftest_w_")
try:
    md.build_demo_tree(fx4)
    snap_fx_before = snapshot_tree(fx4)
    p = run_tool(["--json"], env_home=fx4)
    ck("CLI: 真实 fixture --json 退出码 0", p.returncode == 0)
    ck("CLI: stderr 无异常", p.stderr == b"")
    ck("零写入: 工具目录快照对账一致", snapshot_tree(HERE) == before)
    ck("零写入: fixture 目录扫描前后一致（只读）",
       snapshot_tree(fx4) == snap_fx_before)
    p2 = run_tool(["--summary"], env_home=fx4)
    ck("CLI: --summary 退出码 0 且无中文截断", p2.returncode == 0
       and "判决" in p2.stdout.decode("utf-8"))
    ck("零写入: 工具目录快照对账一致（二次）", snapshot_tree(HERE) == before)
finally:
    shutil.rmtree(fx4, ignore_errors=True)

# ================================================================ ⑤ --demo/--json

print("== ⑤ --demo / --json 可解析 + 计数一致")
p = run_tool(["--demo"], timeout=300)
demo_txt = p.stdout.decode("utf-8")
ck("demo: --demo 退出码 0", p.returncode == 0)
ck("demo: 输出含 16 类判决横幅与 fixture 声明",
   "maildump · 邮件附件考古镜" in demo_txt and "fixture 驱动" in demo_txt)
ck("demo: 判决 14 类 44 条 出现在文本报告",
   "判决 (14 类 44 条)" in demo_txt)
p = run_tool(["--demo", "--json"], timeout=300)
try:
    rj = json.loads(p.stdout.decode("utf-8"))
    ok_parse = True
except Exception:
    rj, ok_parse = {}, False
ck("demo: --demo --json 可解析", ok_parse and p.returncode == 0)
ck("demo: JSON 判决计数与文本一致（14 类 44 条）",
   rj.get("verdict_kinds") == 14 and rj.get("verdict_total") == 44)
ck("demo: JSON fixture_note=True",
   rj.get("fixture_note") is True)
vcodes = {v["code"]: v["tier"] for v in rj.get("verdicts", [])}
ck("demo: JSON 级别对表", all(vcodes[c] == EXPECT_TIERS[c]
                              for c in vcodes))
ck("demo: JSON 三层结构齐全",
   all(k in rj for k in ("layer1", "layer2", "layer3", "metrics",
                         "dl_manifest", "verdicts")))

# ================================================================ 基线漂移

print("== 基线漂移对账")
fx5 = tempfile.mkdtemp(prefix="maildump_selftest_b_")
try:
    md.build_demo_tree(fx5)
    bjson = os.path.join(fx5, "baseline.json")
    with open(bjson, "w", encoding="utf-8") as f:
        json.dump(md.scan(home=fx5, home_label="<fixture>", fixture_note=True),
                  f, ensure_ascii=False)
    base = json.load(open(bjson, encoding="utf-8"))
    # 当前：删 1 件 + 新增 1 件 + 变大 1 件（在副本 fixture 上做漂移场景）
    cur_dir = fx5 + "_cur"
    shutil.copytree(fx5, cur_dir)
    os.remove(os.path.join(cur_dir, "Library", "Containers", "com.apple.mail",
                           "Data", "Library", "Mail Downloads",
                           "FixSetup.command"))
    with open(os.path.join(cur_dir, "Library", "Containers", "com.apple.mail",
                           "Data", "Library", "Mail Downloads", "新来的合同.pdf"),
              "w", encoding="utf-8") as f:
        f.write("Fix placeholder\n")
    dl_dir = os.path.join(cur_dir, "Library", "Containers", "com.apple.mail",
                          "Data", "Library", "Mail Downloads")
    with open(os.path.join(dl_dir, "数据表.xlsx"), "w", encoding="utf-8") as f:
        f.write("Fix placeholder bigger payload\n")
    cur = md.scan(home=cur_dir, home_label="<fixture>", fixture_note=True)
    d = md.compare_reports(base, cur)
    ck("漂移: 消失检测 FixSetup.command",
       d["removed"] == ["FixSetup.command"])
    ck("漂移: 新增检测（含敏感名）", "新来的合同.pdf" in d["added"])
    ck("漂移: 变大检测 数据表.xlsx",
       any(g["name"] == "数据表.xlsx" for g in d["grew"]))
    ck("漂移: 判决漂移含 D01 1->0",
       any(x["code"] == "D01" and x["baseline"] == 1 and x["current"] == 0
           for x in d["verdict_drift"]))
    rtxt = md.render_compare(d)
    ck("漂移: 文本对账含 新增/消失/变大", ("新增 1" in rtxt and "消失 1" in rtxt
                                        and "变大" in rtxt))
    # 自身对自身 = 无漂移
    d2 = md.compare_reports(base, base)
    ck("漂移: 自身对比零漂移", d2["added"] == [] and d2["removed"] == []
       and d2["grew"] == [] and d2["verdict_drift"] == [])
    # CLI 对账模式（读写只落在 tempfile，不动真机目录）
    cjson = os.path.join(fx5, "current.json")
    with open(cjson, "w", encoding="utf-8") as f:
        json.dump(cur, f, ensure_ascii=False)
    p = run_tool(["--baseline", bjson, "--compare", cjson])
    ck("漂移: CLI --baseline/--compare 退出码 0",
       p.returncode == 0 and "漂移对账" in p.stdout.decode("utf-8"))
    ck("零写入: 工具目录快照对账一致（漂移节后）", snapshot_tree(HERE) == before)
finally:
    shutil.rmtree(fx5, ignore_errors=True)
    shutil.rmtree(fx5 + "_cur", ignore_errors=True)

# ================================================================ 渲染

print("== 渲染与摘要")
full_txt = md.render_text(r, color=False)
ck("渲染: 全文含三层标题", all(t in full_txt for t in
                               ("第1层 已打开附件缓存区", "第2层 邮箱账本",
                                "第3层 第三方客户端")))
ck("渲染: 判决行格式 [编号][级别]", "[D01][T1]" in full_txt)
summary_txt = md.render_summary(r)
ck("渲染: summary 含判决 14 类 44 条", "判决 14 类 44 条" in summary_txt)
ck("渲染: human_bytes 单位", md.human_bytes(md.HUGE_BYTES) == "100.0 MB"
   and md.human_bytes(0) == "0 B")
ck("渲染: 敏感名扩展名归一", md.ext_of("报告.PDF") == ".pdf"
   and md.ext_of("无扩展名") == "")
ck("渲染: 敏感名正则大小写不敏感（Invoice.TXT 命中）",
   md.is_sensitive_name("Invoice.TXT"))
ck("渲染: 非敏感良性名不误报", not md.is_sensitive_name("Fix会议纪要.docx"))

# ================================================================ 真机冒烟

print("== 真机冒烟（只读真实 ~，抽样 5）")
p = run_tool(["--json", "--sample", "5"], timeout=300)
try:
    real = json.loads(p.stdout.decode("utf-8"))
    ok_real = True
except Exception:
    real, ok_real = {}, False
ck("真机: --json --sample 5 可解析且退出码 0", ok_real and p.returncode == 0)
ck("真机: layer1 路径都是双路径", len(real.get("layer1", {}).get("paths", [])) == 2)
ck("真机: 抽样模式 sample:5", real.get("metrics", {}).get("sample_mode")
   == "sample:5")
ck("零写入: 真机扫描后工具目录快照不变", snapshot_tree(HERE) == before)

# ================================================================ 汇总

ok = sum(1 for _, c in checks if c)
total = len(checks)
print("")
for name, c in checks:
    if not c:
        print("  FAIL %s" % name)
print("selftest_maildump: %d/%d PASS" % (ok, total))
sys.exit(0 if ok == total else 1)
