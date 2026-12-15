# maildump 更新日志

## v1.0.0 (2026-12-15)

首发版本。

### 新增

* 三层只读盘点：
  - 第 1 层 已打开附件缓存区（沙盒路径 + 旧系统残留路径，两路都查）：
    文件数/总字节/最大/最老 mtime 年龄/扩展名直方图
  - 第 2 层 邮箱账本（`~/Library/Mail` 递归）：emlx/mbox 计数与字节、
    MIME 结构行 filename= 记号扫描（默认抽样 800 封，`--full` 全量）
  - 第 3 层 第三方客户端（Outlook/Thunderbird/Spark/Airmail/MailMate）：
    只报存在性与占用字节
* 16 类判决（编号钉死）：D01–D05 / B01–B05 / T01–T03 / L01–L03，
  T1/T2/T3/INFO 四级
* 指标：最长滞留天数、敏感名命中清单（只列文件名）、权限受限路径计数
* CLI：`--json` / `--summary` / `--demo` / `--full` / `--sample N` /
  `--mail-dl PATH` / `--baseline FILE --compare FILE` / `--no-color`
* `--demo`：tempfile 内置合成夹具树（偏态分布：多数良性 + 少数违规件），
  os.utime 控制年龄，确定性输出，自动清理
* 基线漂移对账：新增/消失/变大三类 + 判决计数漂移
* 配套 `selftest_maildump.py`：89 项自测——偏态 fixture 判决触发与级别对表、
  零网络/零写入守卫（AST 写面定位 + 规格原文正则双口径）、运行前后快照对账、
  `--demo`/`--json` 可解析与计数一致性
