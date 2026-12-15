# maildump

简体中文

**邮件附件考古镜** —— 你以为「邮件附件」只在邮箱里：其实 macOS 会把**你点开过的
附件**解包缓存在磁盘上——「已打开附件缓存区」（Mail Downloads）里的件落地即滞留，
一躺几个月没人管；旧系统残留路径 `~/Library/Mail Downloads` 可能还压着上一台机器
时代的老件；邮箱账本（`~/Library/Mail` 的 `*.emlx` / `*.mbox`）里每封消息的附件名
都写在 MIME 结构行上，一眼可查；Outlook / Thunderbird / Spark 等第三方客户端的
数据目录悄悄占着另一份磁盘。

卖机器、交接 Mac、安全盘点前，这三层几乎没人看过——
可执行附件双击即执行、敏感名文件躺得比记忆久、旧路径残留没人清。

maildump 一次只读盘点这三层，给 **16 类判决** + 最长滞留天数 + 敏感名命中清单
指标。全程零联网、零写入、**不读邮件正文、不解码附件字节**——只看「文件名、
扩展名、字节大小、mtime 年龄、MIME 结构行上的 filename= 记号」。第 2 层对消息
只做结构行扫描（以 `Content-Type:` / `Content-Disposition:` 开头或前导空白的行），
正文与附件本体一个字节都不解析。

单文件，零依赖（纯 Python 3.8+ 标准库），拷走就能跑。macOS 为主；
Linux / 路径不存在 / 权限受限时对应采集面自动跳过，报告器照常工作。

## 解决什么问题

* 「邮箱里点开过的附件都去哪了」→ **第 1 层缓存区盘点**：件数/字节/最大件/
  最老 mtime 年龄/扩展名直方图，一眼出数
* 「有没有带宏的可执行件躺在缓存区」→ **D01 可执行/脚本/宏附件驻留**：
  .app/.dmg/.pkg/.sh/.command/.scpt/.exe/.bat/.cmd/.jar/.docm/.xlsm/.pptm
* 「有没有敏感文件用附件传过」→ **D02/B02 敏感名命中**：身份证/银行卡/合同/
  简历/发票/工资/密码/凭据/护照正则只扫文件名，内容永不读取
* 「这附件躺了多久了」→ **D03 超龄 + L03 一年跨度**：mtime 年龄直出，
  最长滞留天数全树可循
* 「邮箱本身有多少附件流量」→ **B03 含附件占比 + B04 容量 + B05 类型 Top**：
  抽样口径（默认 800 封，`--full` 全量）
* 「第三方客户端占了多少盘」→ **T01/T02/T03**：Outlook/Thunderbird/
  Spark/Airmail/MailMate 只报存在性与占用字节
* 「交接前后附件残留变了没」→ **漂移对账**：`--baseline/--compare` 输出
  新增/消失/变大三类

## 三层结构

| 层 | 扫什么 | 报什么 |
|---|---|---|
| 第1层 已打开附件缓存区 | `~/Library/Containers/com.apple.mail/Data/Library/Mail Downloads/` 与旧路径 `~/Library/Mail Downloads/`（两路都查） | 文件数/总字节/最大/最老 mtime 年龄/扩展名直方图 |
| 第2层 邮箱账本 | `~/Library/Mail/`（V*/** 递归） | `*.emlx` 数、`.mbox` 目录数与字节、MIME 结构行 filename= 记号（默认抽样 800 封） |
| 第3层 第三方客户端 | Outlook / Thunderbird / Spark / Airmail / MailMate 数据目录 | 只报存在性与占用字节，不解析内容 |

## 16 类判决

| 编号 | 判决 | 级别 |
|---|---|---|
| D01 | 已打开缓存区驻留可执行/脚本/宏附件 | T1 |
| D02 | 敏感名残留（仅匹配文件名，不读内容） | T1 |
| D03 | 缓存区滞留超龄（mtime 距今 >30 天） | T2 |
| D04 | 单文件超大（≥100MB） | T2 |
| D05 | 旧系统残留路径存在且非空 | T2 |
| B01 | 邮箱内可执行附件名（MIME 结构行 filename=） | T1 |
| B02 | 邮箱内敏感名附件 | T1 |
| B03 | 含附件消息占比统计（抽样口径，报百分比） | T3 |
| B04 | 邮箱总容量统计 | T3 |
| B05 | 附件类型 Top 统计 | T3 |
| T01 | Outlook 数据目录存在 | T3 |
| T02 | Thunderbird 配置存在 | T3 |
| T03 | 其他邮件客户端缓存目录存在（Spark/Airmail/MailMate 任一） | T3 |
| L01 | 已打开缓存区路径不存在或为空 | INFO |
| L02 | 权限不可读路径计数（PermissionError 汇总） | T3 |
| L03 | 最老残留年龄跨度（>365 天升 T2） | T2 |

基线漂移走独立的 diff 模式（`--baseline/--compare`），输出缓存区附件清单的
新增/消失/变大与判决计数漂移，不占判决编号。

## 快速开始

```bash
# 全量盘点（只读；邮箱层默认抽样 800 封，大库秒级）
python3 maildump.py

# 沙箱演示（内置合成夹具，tempfile 里建树，不碰真机——教学/截图/CI 友好）
python3 maildump.py --demo

# 机器可读 / 只看摘要
python3 maildump.py --json
python3 maildump.py --summary

# 邮箱消息全量扫描 / 抽样数改 300
python3 maildump.py --full
python3 maildump.py --sample 300

# 关闭终端彩色
python3 maildump.py --no-color

# 缓存区路径覆盖（fixture 注入 / 自定义扫描点）
python3 maildump.py --mail-dl /path/to/Mail\ Downloads

# 基线导出与漂移对账（只含文件名与字节，无内容本体）
python3 maildump.py --json > maildump_a.json
python3 maildump.py --json > maildump_b.json
python3 maildump.py --baseline maildump_a.json --compare maildump_b.json

# 自测（fixture 驱动，零真机依赖）
python3 selftest_maildump.py
```

## 隐私姿态（只读保证）

* 只看**文件名、扩展名、字节大小、mtime** 与 MIME 结构行上的 `filename=` 记号——
  **永不读取邮件正文，永不解码附件字节**
* 第 2 层结构行扫描只碰以 `Content-Type:` / `Content-Disposition:` 开头或前导
  空白的行，超长行（base64 长行）直接跳过，单消息扫描上限 4000 行
* 第 3 层只报目录存在性与占用字节，不解析任何客户端数据格式
* 除自身 tempfile 演示夹具外**零写入**：不写、不删、不移、不重命名、不 chmod
  任何用户文件；绝不执行任何被扫描文件；自测用快照对账证明运行前后零写入
* **零网络**：源码无 socket/urllib/requests/subprocess/ftplib/smtplib，
  守卫断言盯死 import 面
* 判决只是情报，不是清理指令：附件缓存滞留是 macOS 正常行为，危不危由你
  判断——maildump 只把这些痕迹从「没人看过」变成「一眼出数」

## 已知边界

* 邮箱层默认抽样 800 封（等距抽样），占比与类型 Top 为抽样口径；`--full` 全量
* `.mbox` 内的 `Messages/` 归档 emlx 计入消息统计；emlx 首行长度行被跳过
* 权限受限目录按 `PermissionError` 计数跳过（L02），不重试不强闯
* 沙盒化缓存区路径以 `~/Library/Containers/com.apple.mail/...` 为主；老系统
  残留路径并行检查，任一存在都计
* 附件名可被发件人伪造——B01/B02 只证明「邮箱里存在这样的附件名」，
  附件本体是否存在/可执行以第 1 层落地缓存为准

## License

MIT
