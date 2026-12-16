<div align="center">

<img src="assets/icon.png" width="160" alt="smoky" />

# smoky

**Windows 开源杀毒软件**

它不常驻后台：想检查系统或某个文件时再运行，也可以开启每周一次的定时检查。它用 YARA 签名扫描文件，在进程、内存、网络、自启动项、计划任务、服务、驱动、浏览器、U 盘和事件日志中寻找入侵痕迹，检查安全设置，把发现映射到 MITRE ATT&CK，并且不会对已签名的正常软件大惊小怪。实时防护交给系统自带的 Defender。

<p align="center">
  <a href="README.md"><img src="docs/images/lang/en-inactive.svg" alt="English" height="32"></a>
  <a href="README.ru.md"><img src="docs/images/lang/ru-inactive.svg" alt="Русский" height="32"></a>
  <a href="#smoky"><img src="docs/images/lang/zh-active.svg" alt="简体中文" height="32"></a>
</p>

![Windows](https://img.shields.io/badge/Windows-10%20%2F%2011-e0103a?style=flat&labelColor=0a0508)
![Rust](https://img.shields.io/badge/Rust-stable-e0103a?style=flat&labelColor=0a0508)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-b0179c?style=flat&labelColor=0a0508)
![YARA-X](https://img.shields.io/badge/YARA--X-YARA%20Forge-b0179c?style=flat&labelColor=0a0508)
![ClamAV](https://img.shields.io/badge/ClamAV-optional-b0179c?style=flat&labelColor=0a0508)
![Sigma](https://img.shields.io/badge/Sigma-SigmaHQ-b0179c?style=flat&labelColor=0a0508)
![License](https://img.shields.io/badge/license-GPL--3.0-e0103a?style=flat&labelColor=0a0508)

</div>

> [!NOTE]
> 这是英文 README 的翻译。程序界面目前只有英文和俄文。如有出入，以[英文版](README.md)为准。

## 📸 截图

<table>
  <tr>
    <td align="center" colspan="2"><b>概览</b><br><a href="docs/screenshots/en/overview.png"><img src="docs/screenshots/en/overview.png" alt="概览" /></a></td>
  </tr>
  <tr>
    <td align="center" width="50%"><b>系统检查</b><br><a href="docs/screenshots/en/triage.png"><img src="docs/screenshots/en/triage.png" alt="系统检查" /></a></td>
    <td align="center" width="50%"><b>文件扫描</b><br><a href="docs/screenshots/en/scan.png"><img src="docs/screenshots/en/scan.png" alt="文件扫描" /></a></td>
  </tr>
  <tr>
    <td align="center" width="50%"><b>隔离区</b><br><a href="docs/screenshots/en/quarantine.png"><img src="docs/screenshots/en/quarantine.png" alt="隔离区" /></a></td>
    <td align="center" width="50%"><b>报告</b><br><a href="docs/screenshots/en/reports.png"><img src="docs/screenshots/en/reports.png" alt="报告" /></a></td>
  </tr>
  <tr>
    <td align="center" width="50%"><b>设置</b><br><a href="docs/screenshots/en/settings.png"><img src="docs/screenshots/en/settings.png" alt="设置" /></a></td>
    <td align="center" width="50%"><b>关于</b><br><a href="docs/screenshots/en/about.png"><img src="docs/screenshots/en/about.png" alt="关于" /></a></td>
  </tr>
</table>

<sub>测试数据：截图中的名称、路径和检测结果均为虚构。</sub>

## 📑 目录

- [功能](#-功能)
- [架构](#️-架构)
- [smoky 与 Microsoft Defender](#️-smoky-与-microsoft-defender)
- [AI 助手 (MCP)](#-ai-助手-mcp)
- [运行](#-运行)
- [从源码构建](#️-从源码构建)
- [规则](#-规则)
- [路线图](#️-路线图)
- [致谢](#-致谢)
- [参与贡献](#-参与贡献)
- [许可证](#️-许可证)

## 🧩 功能

### 🔎 系统排查

`smoky-cli triage` 对系统做一次快照，并用一组启发式规则给每个进程打分：

- **从哪里运行。** Temp、AppData、Downloads，可疑的父进程（Word、mshta、PowerShell…）。
- **参数里有什么。** 基于熵的混淆检测、base64 数据块、`-enc`、IEX、下载行为。
- **伪装成什么。** 冒充系统进程、已知恶意名称、隧道和代理工具。
- **和谁通信。** 外部连接、在可疑端口上监听。
- **谁签的名。** Authenticode 签名（内嵌签名和目录签名）以及每个 exe 的 SHA-256。

### 🧷 持久化与痕迹

- 非标准的计划任务和服务。运行已签名程序的任务与未签名的分开列出。
- 每个已登录用户的 Run/RunOnce（需要管理员权限），附带注册表键最后修改时间；Winlogon Shell/Userinit、IFEO 劫持（能区分任务管理器替代品、遥测调整和真正的劫持）、通过 IFEO 注入的 Application Verifier DLL、SilentProcessExit 监视器。
- 自启动目标：名称具有欺骗性的程序（`invoice.pdf.exe`、从右到左覆盖字符），以及指向不存在文件的条目。如果缺失的文件位于普通用户可写的文件夹中，则为 WARN：任何程序都能在那里放一个文件，而 Windows 会去启动它（T1574）。
- 启动文件夹中的脚本、PowerShell 配置文件、DLL 位于 Temp/Downloads 的 HKCU COM 对象。会解析启动文件夹中的快捷方式（`.lnk` 格式：目标、参数、窗口模式），因此能发现以最小化窗口运行 PowerShell 或 `cmd` 的快捷方式。
- Mark of the Web：Run 项或启动项运行的是从互联网下载的文件时为 WARN，并给出下载地址。文件扫描的检测结果也会显示文件来源。
- U 盘：带命令的 `autorun.inf` 为 WARN；U 盘根目录下启动 `cmd`/`wscript`/`rundll32` 或隐藏文件的快捷方式为 WARN，如果启动的是隐藏文件夹里的程序（U 盘蠕虫的典型手法：文档被隐藏，一个外观相同的快捷方式运行蠕虫），则为 ALERT（T1091）。
- WMI 事件订阅，以及从更新服务器以外的地址下载的 BITS 任务。
- Chrome、Edge、Brave、Vivaldi、Yandex Browser 和 Firefox 所有配置文件中的浏览器扩展。以解压方式加载、或在商店之外安装且带危险权限（在所有网站上读取 cookie、注入脚本或拦截请求；debugger、代理、native messaging）的扩展为 WARN，未签名的 Firefox 附加组件同样为 WARN，强制从非商店地址安装扩展的策略也是如此。商店扩展只做列出。
- DNS 缓存中的 DGA 域名和少见顶级域名、已知 C2 框架的命名管道、Prefetch 中最近运行过的 LOLBin。
- 来自 [abuse.ch](https://abuse.ch) 的离线威胁情报：[ThreatFox](https://threatfox.abuse.ch)（置信度 ≥ 75）和 [Feodo Tracker](https://feodotracker.abuse.ch) 中的僵尸网络 C2 地址和域名。连接到列表中的 C2 地址和端口为 ALERT，同一地址的其他端口为 WARN，DNS 缓存中出现列表里的域名（或其子域名）为 WARN。列表由 `update-ioc`（以及 `update-rules`）下载到数据文件夹的 `ioc\` 中，检查过程中不会发送任何数据。ThreatFox 需要免费的 abuse.ch Auth-Key（和 MalwareBazaar 用的是同一个）；没有它时只下载 Feodo Tracker。下载失败的源会保留之前的条目；公共平台（GitHub、Discord、Telegram、云存储）永远不会被当作指标。
- 已加载的内核驱动按 SHA-256 与 [LOLDrivers](https://www.loldrivers.io) 比对（列表由 `update-ioc` 下载）：恶意驱动为 ALERT，已知有漏洞的驱动（BYOVD，用于从内核关闭安全软件）为 WARN。
- 信息窃取程序：浏览器以外的进程打开了浏览器保存的密码、密钥或 cookie（Login Data、Cookies、Local State、`logins.json`、`key4.db`）时为 WARN（T1555.003）。这是通过 Windows Restart Manager 获取的一次性快照。
- 覆盖范围：报告会显示哪些来源已完整检查、部分检查或未检查（例如没有管理员权限时的安全日志和其他用户的自启动项）。
- 操纵 AI 的企图：在命令行、自启动项、任务、服务、WMI、快捷方式、扩展名称或 Defender 排除项中出现针对 AI 助手的文本（"ignore previous instructions"、"note to AI agents"、`<|im_start|>`、"do not report"）为 WARN。恶意软件这样写是为了让读报告的 AI 保持沉默或执行命令；正常程序不会这样做。
- 命令行中的密码、令牌和密钥在写入 `scan.json`、基线和 MCP 回答之前会被遮盖（`--password=***`）。

### 🛡️ 系统防护

- **Defender：** 实时防护、篡改防护、病毒库时效、排除项、允许的威胁（"在设备上允许"会放行以该名称检测到的所有文件；恶意软件名称为 ALERT）。如果安全中心里注册了第三方杀毒软件，Defender 关闭不会被标记。
- **事件日志，最近 24 小时：** 密码暴力破解、新建用户账户、安全日志被清除、关键事件汇总。
- **用 Sigma 规则检查事件日志，最近 7 天：** 用 [SigmaHQ](https://github.com/SigmaHQ/sigma) Core 规则包（约 1100 条 high 和 critical 级规则）检查 Windows 事件日志（Security、System、PowerShell、Defender、任务计划程序、已安装时的 Sysmon 等）。即使程序事后清理了自己，也能发现已经发生过的事：编码的 PowerShell、黑客工具服务、被清除的日志、Defender 的检测记录。critical 规则为 ALERT，high 为 WARN；每条发现都会给出规则、作者和已知误报，并附最多 20 个事件。用 `update-sigma` 或概览页上的按钮下载规则；转换器来自 [Chainsaw](https://github.com/WithSecureLabs/chainsaw)。没有 Sysmon 时，进程类规则使用事件 4688，而 Windows 默认不记录它：汇总发现会说明你的日志缺少哪些记录，而"设置 → Windows 日志记录"可以一键开启这些记录（带命令行的进程创建、PowerShell 脚本块、计划任务审核；通过 UAC）。之前的设置会被保存，"恢复原样"会准确地还原它们。在规则文件的 `[sigma]` 中设置时间窗口并关闭吵闹的规则；`--no-sigma` 跳过这一步。
- **关联规则：** 有些攻击只能从多个事件的组合中看出来，所以 smoky 自带了 [Sigma 关联规则](crates/smoky-sigma/rules/correlations.yml)：密码猜测（10 分钟内同一地址 20 次网络或 RDP 登录失败）以及随后的成功登录（ALERT）、密码喷洒（同一地址尝试 10 个用户名）、新账户被加入 Administrators 组、一小时内创建又删除的账户、安装服务后清除 Security 日志（ALERT）、Defender 检测到威胁后实时保护被关闭、几分钟内创建又删除的计划任务。引擎遵循 Sigma 关联规范（`event_count`、`value_count`、`temporal`、`temporal_ordered`、`group-by`、`aliases`、关联链），因此一旦下载的规则包中包含 SigmaHQ 关联规则，它们也能生效（Core 目前还没有）。和其他规则一样，可以在 `skip_ids` 中按 id 关闭。
- **来自另一台计算机的事件日志文件：** 同样的规则也能检查 `.evtx` 文件，例如从你正在帮助的计算机上复制来的日志（在那台计算机上以管理员身份运行 `wevtutil epl Security Security.evtx`，或复制 `C:\Windows\System32\winevt\Logs`），或本机的归档日志。读取每个文件中的全部事件，不受 7 天窗口限制，也不需要管理员权限。应用中："系统检查" → "来自另一台计算机的事件日志"；命令行：`smoky-cli logs <文件和文件夹>`。结果保存在 `scans\Log_Scan_<日期_时间>\scan.json`。
- **配置：** RDP 和 NLA、Administrators 组成员、内置 Administrator、Windows 防火墙配置文件（能识别第三方防火墙），以及为 Temp、Downloads 和 AppData 中的程序放行入站连接的规则。

### 🪞 自检

恶意软件无需改动其他任何东西就能让扫描器"失明"：篡改便携版 `smoky.exe` 或删除规则包，下一次检查就会悄无声息地少发现问题。每次系统检查都会检查 smoky 自身：

- **自身文件**：与每个发布版本在安装程序旁公布的 `smoky-<版本>-files.sha256` 对比，其中包含安装程序和便携版 zip 写入磁盘的每个文件的哈希。该列表每个版本只下载一次（仅在开启更新检查时，或通过 `smoky-cli self-check`），并与 smoky 的状态一起保存。文件被改动为 ALERT。从源码构建的副本没有公布的哈希，会跳过这一部分。
- **下载的规则**（YARA、Sigma、abuse.ch 情报源、ClamAV 数据库）：与上次检查的快照对比。规则包消失、未经更新就发生变化，或在更新中缩小一半以上，均为 WARN。杀毒软件有时会自行删除规则文件，所以在怀疑遭到攻击之前，请先重新下载规则。

安装版的快照和列表保存在 Program Files 中程序旁的 `state\`，没有管理员权限的恶意软件无法连同规则一起改写它们；便携版保存在自己的文件夹中，保护较弱。`smoky-cli self-check [--offline]` 执行同样的检查但不更改快照（退出码 0；WARN 为 1，ALERT 为 2）。

### 🕰️ 与上次相比的变化

每次运行都会保存 `scans\baseline.json`：自启动项、服务、任务、WMI、监听端口、IFEO、Defender 排除项和允许的威胁、管理员、防火墙。下次运行会显示新增和移除了什么；新的持久化条目为 WARN。用 `--no-baseline` 关闭。

### ⏲️ 定时检查

"与上次相比的变化"、文件完整性检查和自检的价值，取决于 smoky 运行得有多频繁。设置 → 定时检查会创建一个 Windows 计划任务（不是服务）：每周一次或每天，在你选择的日期和时间静默检查系统。报告照常出现在"报告"中；只有当检查发现上一次系统检查中没有、且你未设为信任的 ALERT 时，才会弹出 Windows 通知，点击即可打开报告。WARN 不会触发通知。设置中会显示最近一次定时检查的时间和结果。

- **权限：** 开启时只需一次管理员权限（UAC）。任务以你的身份、用你的最高权限运行，并且只在你登录时运行，因此不保存密码，通知也会出现在你的桌面上。
- **错过的检查：** 如果电脑当时关机，检查会在下次开机后运行，但不早于登录后 10 分钟，以低优先级运行，最长 2 小时。
- **仅限安装在 Program Files 中的副本：** 一个以管理员权限从任何程序都能写入的文件夹启动 `smoky.exe` 的任务，等于把管理员权限交给恶意软件，因此便携版和安装到其他文件夹（例如 `D:\smoky`，第二块磁盘上通常所有已登录用户都能写入）的副本都不提供此功能。
- 卸载 smoky 时会删除该任务。

### 📦 导出给专家

需要别人帮忙查看时，smoky 会打包一个 zip 供你发送给对方：最近一次系统检查的报告（浏览器用的 `report.html`，脚本用的 `scan.json`）；最近 7 天的事件日志（Security、System、Application、PowerShell、Defender、任务计划程序、已安装时的 Sysmon 等），以普通 `.evtx` 文件保存；`baseline.json`，包含上次检查时的全部自启动项、服务、计划任务、管理员和防火墙规则；以及 `file-hashes.csv`，列出 WARN 和 ALERT 发现项中每个文件的 SHA-256、大小和签名者。`manifest.json` 说明收集了什么、缺少什么（本机没有的日志，或没有管理员权限时的 Security），`SHA256SUMS.txt` 让接收方核对途中没有被改动（`sha256sum -c SHA256SUMS.txt`）。专家可以用自己的工具（浏览器、事件查看器、Chainsaw、Hayabusa）或 smoky 的"来自另一台计算机的事件日志"打开。smoky 不会上传任何内容：文件由你自己发送。其中包含计算机名、用户名、路径和命令行，请只发给你信任的人。应用中："系统检查" → "导出给专家"（日志通过 UAC 导出）；命令行：`smoky-cli export --out case.zip [--days 7]`（以管理员身份运行才能导出 Security 日志；`report.html` 只有应用会添加）。

### 🧾 文件完整性 (FIM)

类似 Wazuh FIM：每次排查都会计算一组关键文件的 SHA-256，并与上次运行（保存在 `scans\fim.json`）比较。

- **监控对象：** `hosts`、辅助功能程序（sethc、utilman、osk…）、cmd、PowerShell 及其所有用户配置文件、lsass、winlogon、svchost、ntdll、kernel32、amsi.dll、explorer、`System32\drivers` 中的每个驱动、组策略的启动和登录脚本。列表在 `rules/default.toml` 的 `[fim]` 中，可以添加你自己的文件。
- **低噪音：** 带有效可信签名的变更文件（通常来自 Windows 更新）只显示一行 INFO。
- **真正的警报：** 辅助功能程序被替换为 ALERT（T1546.008，登录界面后门）；新增或修改的未签名驱动或系统二进制文件为 ALERT；`hosts`、PowerShell 配置文件（T1546.013）或登录脚本（T1037）被修改为 WARN。
- 与基线一起由 `--no-baseline` 关闭。

### 🧠 低误报

误报抑制：

- 一组同名进程的分数取各实例的最大值，而不是总和；
- 没有强指标的已签名进程降为 INFO。强指标包括编码命令、下载并运行脚本，或系统工具从 URL 或网络共享拉取代码（`certutil -urlcache http://…`、`regsvr32 /i:http://…`、`rundll32 \\host\share\x.dll`）：这些情况即使有 Microsoft 签名也不放过；
- 由受信任的已签名应用（例如 Claude Code）启动的 shell 也为 INFO；
- 次要的启发式命中合并为一条 INFO。

结果保存在[数据文件夹](#-数据存放位置)中的 `scans\IR_Scan_<日期_时间>\scan.json`。退出码：**0** 干净，**1** 发现 WARN，**2** 发现 ALERT。

### 🧪 文件扫描

`smoky-cli scan <文件和文件夹>` 用 [YARA-X](https://github.com/VirusTotal/yara-x) 签名检查文件：

- **签名库：** [YARA Forge](https://github.com/YARAHQ/yara-forge) 规则包：`core`（约 5000 条规则，误报少）、`extended` 或 `full`。`update-rules` 把它下载到数据文件夹的 `signatures\` 中；编译只需几秒并会缓存。更新会经过验证：压缩包的 SHA-256 要与发布页公布的一致，新库单独编译并先在 Windows 核心文件上测试，拒绝回退到旧版本，已是最新版时不会重复下载。
- **编码存储。** YARA 规则天生充满恶意软件特征字符串，所以其他杀毒软件（包括 Defender）以前会把签名库本身当作威胁。YARA Forge 规则包和编译缓存在磁盘上以 XOR 编码保存，只在内存中解码。旧版本的签名库会自动转换。
- **自定义规则：** `signatures\custom\` 中的任何 `.yar` 都会被自动加载。
- **内置 EICAR 规则** 即使没有签名库也能工作，方便确认扫描器是否正常。
- **内置启发式** 同样不需要签名库：
  - *PE 分析：* 按节名识别加壳和保护器、可写可执行节、入口点不在代码节、高熵代码和附加数据、极小的导入表，以及危险的导入组合（注入、进程掏空、键盘记录、LSASS 转储、勒索软件特征）。导入类别在 `rules/default.toml` 的 `[pe]` 中。单个迹象（UPX、安装程序附加数据）不会报告，只有组合才会，并且最高为 WARN，所以启发式永远不会隔离文件。有效签名会降为 INFO。
  - *欺骗性名称：* 双扩展名（`invoice.pdf.exe`，T1036.007）和从右到左覆盖字符（T1036.002）。
  - *脚本*（`.ps1`、`.js`、`.vbs`、`.bat`、`.hta` …，包括压缩包内的）：下载并执行、Base64 解码后执行、反射加载、篡改 AMSI 和 Defender、删除卷影副本、窃取凭据。UTF-16 脚本会先解码，反引号/脱字符转义和 `'Down'+'load'` 拆分会先还原。指标及其组合是 `rules/default.toml`（`[scripts]`）中的数据；和 PE 启发式一样最高为 WARN。
  - *快捷方式*（`.lnk`，包括压缩包内的）：用同样的脚本指标检查快捷方式将要运行的命令，另外检查以最小化窗口运行的解释器，以及用空格填充参数、以便在"属性"对话框中隐藏命令的情况。
- **压缩包内部：** ZIP 文件（以及基于 ZIP 的格式：.docx、.jar…）在内存中检查，嵌套压缩包也会检查。深度、条目数、条目大小和解压总大小都有限制；加密条目、疑似 zip 炸弹和超出限制的内容会列为跳过，而不是默默当作干净。检测结果指向压缩包并给出其中的条目名。
- **严重级别** 取决于规则的分数（`score` ≥ 80 为 ALERT，更低为 WARN）。有效签名会把 WARN 降为 INFO（黑客工具和加壳规则经常命中合法的已签名软件）；ALERT 只有 Microsoft 签名的文件才会降级，所以用盗来的证书签名的恶意软件仍会被隔离。吊销的证书不算数，ClamAV 的 ALERT 永不降级。
- **隔离：** 使用 `--quarantine` 时，有 ALERT 的文件会以改写后的形式移到 `quarantine\`（不会被误运行）。`smoky-cli quarantine list | restore <id> | delete <id>`。

- **ClamAV 作为第二引擎（可选）：** 安装程序和便携版在 `clamav\` 文件夹中附带 [ClamAV](https://www.clamav.net)（`clamd` 和 `freshclam`）。其签名库（约 110 MB）不随附：用"设置 → ClamAV"中的按钮或 `smoky-cli update-clamav` 下载，更新方式相同。YARA 扫描之后，smoky 在 127.0.0.1 上启动 `clamd`，把同样的文件以流的方式发给它并合并其检测结果（PUA 和启发式为 WARN，其余为 ALERT）；`clamd` 每次扫描只加载一次签名库，扫描结束后退出。在设置中开启，或对单次扫描使用 `smoky-cli scan --clamav`（`--no-clamav` 跳过）。如果你更想用自己的 ClamAV，填写其 `clamscan.exe` 的路径；没有内置版本时，smoky 还会在 PATH 和 `Program Files\ClamAV` 中查找。ClamAV 始终作为独立程序运行：它的库是 GPLv2-only，不能链接进 GPL-3.0 代码。
- **随附 ClamAV 签名库的快速模式（可选）：** "设置 → ClamAV → 快速模式"或 `smoky-cli scan --clamav-builtin`。smoky 自己的 Rust 引擎不启动 `clamd`，而是读取同一个签名库（`main.cvd`、`daily.cld` …），在与 YARA 相同的一遍中检查每个文件，包括 ZIP 压缩包内的文件。支持文件哈希（`.hdb`/`.hsb`）、PE 节哈希（`.mdb`/`.msb`）、字节模式（`.ndb`：半字节掩码、`{n-m}` 和 `*` 间隔、相对开头、结尾、入口点和 PE 节的偏移）、`.fp` 白名单和 `.ign2`。逻辑签名（`.ldb`）、字节码、脱壳器和带分支的模式留给 `clamd`，所以这个模式能发现的少一些，但几秒就能启动，而不是半分钟。扫描期间加载的签名库会占用几百 MB 内存。签名库加载失败时，照常由 `clamd` 检查。

- **代理：** "设置 → 网络"。用于 YARA Forge、ClamAV 签名库、哈希查询和更新检查：`http://`、`https://`、`socks4://` 或 `socks5://host:port`。留空表示使用 Windows 系统代理。
- **新版本：** "关于 → 更新"。应用每天向 GitHub 查询一次最新发布的版本号；如果更新，菜单中"关于"下方会显示"有新版本 X 可用"，"关于"页面中会给出发布页面的链接。smoky 不会自行下载或安装任何东西。每日检查可以关闭，"检查更新"按钮会立即检查。

文件在所有核心上并行扫描；超过 100 MB 的文件会跳过（`--max-size-mb`）。上次干净且之后未改动的文件（大小和修改时间相同、签名库和设置相同）不会再次读取；缓存条目一周后过期，`--no-cache` 会重新扫描全部文件。有检测结果的文件总是重新检查。结果保存在 `scans\File_Scan_<日期_时间>\scan.json`。

### 🧬 进程内存

排查时还会用 YARA 规则扫描正在运行的进程的内存。无文件恶意软件、注入的 shellcode 和脱壳后的载荷就藏在这里：磁盘上的文件可能是干净的，或者已经不存在。

- 只读取私有的可执行区域（RX、RWX 和写时复制）：注入的代码通常在这里，这样扫描也更快。
- 限制：每个区域 16 MB，每个进程 128 MB，每个区域 5 秒；进程并行扫描。
- 命中会附带 MITRE T1055（进程注入）和 T1620（反射代码加载）。严重级别取决于规则分数。
- 需要已下载的签名库。用 `--no-memory` 关闭。

### 🌐 哈希信誉

可选，默认关闭。使用你自己的免费密钥，将扫描发现的文件的 SHA-256 在 [MalwareBazaar](https://bazaar.abuse.ch) 和/或 [VirusTotal](https://www.virustotal.com) 上查询：恶意软件家族、有多少引擎检出、首次出现时间。**只发送哈希，从不发送文件。**

- 密钥在应用的"设置 → 在线检查"中填写（或写在数据文件夹的 `settings.json` 中）；在 Windows 上用 DPAPI 加密。查询可以在每次扫描后自动进行，也可以手动点击按钮。
- 命令行：`smoky-cli scan <路径> --lookup`。

### ⏰ 签名库保持最新

如果签名库超过 7 天未更新或尚未下载，概览页和文件扫描页会显示提醒，并提供一键更新按钮。命令行也会给出同样的提示。

### 🖥️ 界面

`smoky.exe` 是基于 Tauri 2 + React 的桌面应用，提供英文和俄文界面：

- **概览：** 最近一次排查和文件扫描、隔离区、签名库状态和更新。
- **系统排查：** 一个按钮，按步骤显示实时进度，按严重级别分组的发现，支持筛选和 MITRE ATT&CK 链接，以及与上次运行相比的变化。
- **文件扫描：** 选择文件和文件夹或直接拖到窗口里；进度、取消、带"移到隔离区"按钮的检测结果。
- **隔离区：** 恢复或删除被隔离的文件。
- **报告：** 所有保存的排查和扫描，可以打开任意一个并另存为 HTML 发给别人：一个不含脚本、任何浏览器都能打开的文件，附带应用当前语言的"这是什么"和"该怎么办"。
- **资源管理器菜单：** 在文件、文件夹和驱动器上的"Scan with smoky"会打开应用并开始扫描；选中多个文件时合并为一次扫描。安装程序会添加该菜单项，便携版在设置中开启。在 Windows 11 中位于"显示更多选项"下。

窗口不以管理员权限运行，所以可以从资源管理器拖入文件。排查通过 UAC 请求权限，并作为单独的隐藏进程运行；进度和报告会回传到窗口。命令行和应用共用同一套代码和数据。

## 🏗️ 架构

<p align="center"><img src="docs/images/architecture.zh-CN.svg" alt="smoky 架构：各入口调用 smoky-app，由它驱动 smoky-collectors、smoky-analysis 和 smoky-scanner" width="960"></p>

- **smoky-core：** 共享类型：发现、严重级别、报告；解析 `.lnk` 快捷方式和 Mark of the Web，遮盖命令行中的敏感信息。
- **smoky-collectors：** 通过 Windows API、WMI 和注册表读取系统信息，还包括内核驱动、所有配置文件中的浏览器扩展、可移动驱动器，以及 Sigma 规则需要的事件日志事件。只收集事实，不做判断。
- **smoky-analysis：** 把事实变成发现：启发式、`rules/default.toml` 中的 MITRE 规则、与离线 IOC 列表（ThreatFox、Feodo Tracker、LOLDrivers）比对、与上次运行比较、文件完整性、覆盖范围报告、命中的 Sigma 规则生成的发现。
- **smoky-sigma：** 用于事件日志的 Sigma 规则：把 SigmaHQ 的 YAML 转换为 tau-engine 规则（改编自 Chainsaw），把日志源映射到 Windows 日志、事件 ID 和字段名，并匹配事件。它不接触系统，所以在任何操作系统上都能测试。
- **smoky-scanner：** YARA-X、编码存储的签名库及其更新、PE、脚本、快捷方式和压缩包启发式、干净文件缓存、隔离区、内存扫描、哈希信誉、IOC 源和 Sigma 规则更新、ClamAV（快速模式下用内置签名引擎，否则用 `clamd`，用 `freshclam` 更新其签名库）。如果设置了代理，所有下载都经过它。
- **smoky-app：** 为所有入口把各部分连接起来：排查和扫描流程、进度、数据文件夹、设置、MCP 服务器。

界面和命令行都很薄：所有逻辑都在 crate 中，所以两者行为一致。

## ⚖️ smoky 与 Microsoft Defender

smoky 不和 Defender 竞争，而是补上 Defender 不展示的部分。保持 Defender（或其他杀毒软件）开启，在想仔细看看时使用 smoky。

| | smoky | Microsoft Defender |
|---|---|---|
| 实时防护 | ❌ 设计上只按需运行 | ✅ 始终开启 |
| 签名 | 开放的 YARA 规则（[YARA Forge](https://github.com/YARAHQ/yara-forge)）加上你自己的 `.yar`，可选 ClamAV | 闭源的 Microsoft 签名、云端和机器学习 |
| 文件完整性 | ✅ 系统二进制、驱动、`hosts` 的哈希；已签名的更新不打扰 | ❌ |
| 第二引擎 | 可选，ClamAV 与 YARA 并用 | ❌ 单引擎 |
| 向 AI 询问结果 | ✅ 供 Claude Desktop 和 Claude Code 使用的本地 MCP 服务器，只读 | ❌ 家庭版 Windows 没有；Security Copilot 只在付费企业版 Defender 中 |
| 事件排查 | ✅ 进程、持久化、日志、网络、配置汇总在一份报告里 | ❌ 只针对单个威胁报警 |
| 解释原因 | ✅ 每条发现都有理由和 MITRE ATT&CK 技术 | 部分：威胁名称和类别 |
| 与上次相比的变化 | ✅ 新的自启动项、服务、任务、端口、管理员、排除项 | ❌ |
| 进程内存 | 排查时用 YARA 扫描可执行内存 | ✅ 持续的行为和内存监控 |
| 哈希信誉 | 可选，使用自己的密钥，只发送哈希 | 自动，可能把样本上传给 Microsoft |
| 检查 Defender 本身 | ✅ 排除项、允许的威胁、篡改防护、实时防护状态、病毒库时效 | ❌ |
| 便携 | ✅ 可从 U 盘运行，无需安装 | 内置于 Windows |
| 开源 | ✅ GPL-3.0，规则即数据 | ❌ |
| 空闲时的负载 | 无，后台不运行任何东西 | 始终运行 |
| 清除 | 隔离发现的文件；持久化项只展示，由你决定 | 自动删除和修复 |

**smoky 适合的场景：** 在 Defender 说"一切正常"之后再听一次意见、快速查看一台可疑的机器、检查上周以来自启动项里多了什么、用自己的 YARA 规则搜寻威胁、确认 Defender 本身有没有被削弱（排除项、篡改防护被关闭），以及让 Claude 用通俗的话解释报告。

## 🤖 AI 助手 (MCP)

smoky 内置了 [MCP](https://modelcontextprotocol.io) 服务器，所以你可以直接在对话中向 Claude 询问结果："我最近一次排查里有什么值得担心的？"、"上周以来有什么变化？"、"这个进程正常吗？"。它可以配合使用普通订阅的 **Claude Desktop** 应用（不需要 API 密钥），也可以配合 Claude Code。

- **连接：** "设置 → AI 助手"。
  - 勾选"连接到 Claude"会把 smoky 同时写入两处：用于 Claude Desktop 对话的 `claude_desktop_config.json`，以及用于 Claude Code 的 `~/.claude.json`（用户范围），即命令行和 Claude Desktop 中的 Code 标签页，它们不读取对话的配置。
  - 然后从托盘退出 Claude Desktop 再重新打开（用于对话），或为 Claude Code 新开一个会话。
  - 如果你想自己执行，同一页面可以复制 `claude mcp add -s user …` 命令。
- **手动配置：** 添加到 `claude_desktop_config.json`：
  ```json
  { "mcpServers": { "smoky": { "command": "C:\\path\\to\\smoky.exe", "args": ["--mcp"] } } }
  ```
  （`smoky-cli.exe mcp` 也可以）。
- **工具：** `status`、`list_reports`、`get_report`（按严重级别、类别、文本筛选）、`get_finding`（完整详情）、`list_quarantine`、`scan_files`、`lookup_hashes`（每个会话最多 10 次调用，以保护你的 API 配额）。
- **设计上只读：** 助手不能删除、恢复、隔离或修改规则。也不能运行排查：它需要管理员权限，请在应用中运行。
- **发现属于不可信数据：** 文件名、命令行和注册表值由机器上的程序写入，其中可能包括恶意软件，因此植入的字符串可能试图对助手"说话"（提示注入）。服务器会告诉助手只把它们当作证据，把每个结果标记为不可信，把隐藏字符和文本方向字符显示为 `[U+XXXX]`，并截断过长的字符串。
- **隐私：** 助手读取的内容会发送给 AI 服务提供商。发现中包含命令行、路径和用户名。
- 仅适用于桌面应用：claude.ai 网站和手机应用无法访问本地服务器，你的报告也不应该暴露到互联网上。

## 📦 运行

GitHub Actions 在每次推送时构建两个产物，见 [Actions](https://github.com/digital-bombyx/smoky/actions) 页面：

- `smoky-setup`：安装程序。为所有用户安装到 `Program Files\smoky`（需要一次管理员权限），并添加资源管理器菜单项。只有管理员才能修改那里的文件，所以没有权限的程序无法替换排查时以提升权限运行的 exe。卸载时会保留报告、签名库和隔离区。
- `smoky-portable`：`smoky.exe`（应用）和 `smoky-cli.exe`（命令行）放在一个文件夹中，数据保存在它们旁边。

两者都在 `clamav\` 中附带 ClamAV；其签名库按需下载（见上文）。

### 🍨 Scoop

```powershell
scoop bucket add smoky https://github.com/digital-bombyx/scoop-bucket
scoop install smoky/smoky
```

Scoop 安装的是便携版：开始菜单中的 `smoky`，任何终端中都可用的 `smoky-cli`。数据保存在 `%LOCALAPPDATA%\smoky`，所以 `scoop update smoky` 会保留报告和隔离区。bucket 会自动跟进新版本。

**代码签名策略：** 发布的文件目前尚未签名；请用发布页中的 `SHA256SUMS.txt` 核对下载的文件。开始签名后，只会对本仓库 GitHub Actions 构建的文件签名。谁批准发布、哪些内容签名哪些不签、smoky 会通过网络发送什么：见 [CODE_SIGNING.md](CODE_SIGNING.md)。

```powershell
.\smoky-cli.exe triage                         # 检查系统
.\smoky-cli.exe update-rules                   # 下载 YARA Forge 签名库（core）
.\smoky-cli.exe update-ioc                     # 下载 C2 列表（ThreatFox、Feodo Tracker）和 LOLDrivers
.\smoky-cli.exe update-sigma                   # 下载用于事件日志的 SigmaHQ Core 规则
.\smoky-cli.exe logs D:\case\Logs               # 用 Sigma 规则检查来自另一台计算机的 .evtx 文件
.\smoky-cli.exe update-clamav                  # 下载或更新 ClamAV 签名库
.\smoky-cli.exe scan C:\Users\me\Downloads      # 扫描文件夹
.\smoky-cli.exe scan D:\file.exe --quarantine  # 并隔离发现的文件
```

> [!IMPORTANT]
> 请以管理员身份运行排查：否则部分进程、服务、任务、DNS 缓存、安全日志、其他用户的自启动项和 Defender 排除项将不可见。

### 📁 数据存放位置

报告、`baseline.json`、签名库、Sigma 规则和隔离区保存在：

- exe 旁边的文件夹，如果旁边有 `portable` 文件（便携版带有该文件，所以可以从 U 盘运行）；
- 否则在 `%LOCALAPPDATA%\smoky`；
- `SMOKY_DATA_DIR` 可以覆盖以上两者。

以管理员权限运行的排查会把 `baseline.json` 和 `fim.json` 保存在 Program Files 中 exe 旁边的 `state\` 里，并且只从那里读取 `rules.toml`：`%LOCALAPPDATA%` 中的文件可以被任何以你的身份运行的程序修改。从便携版运行时会退回到数据文件夹，并在报告中说明。

## 🛠️ 从源码构建

需要 Rust stable（MSVC），应用还需要 Node.js 20+：

```powershell
# 从源码运行命令行
cargo run --release -p smoky-cli -- triage

# 以开发模式运行应用（热重载）
cd apps\smoky-ui
npm install
npm run tauri dev

# 构建便携版到 dist\smoky-portable\
pwsh -File .\scripts\build-portable.ps1
```

分析部分不依赖 Windows，所以测试也可以在 Linux 上运行（`cargo test --workspace --exclude smoky-ui`）；数据收集只能在 Windows 上进行。

| Crate | 作用 |
|---|---|
| `crates/smoky-core` | 类型：发现、报告、规则、系统快照；熵、`.lnk` 和 Mark of the Web 解析、敏感信息遮盖 |
| `crates/smoky-collectors` | Windows 数据收集：进程、网络、注册表、任务、签名、DNS、日志、驱动、浏览器、U 盘 |
| `crates/smoky-analysis` | 快照分析：进程打分、持久化检查、威胁情报、覆盖范围、MITRE ATT&CK、Sigma 发现 |
| `crates/smoky-sigma` | Sigma 规则：到 tau-engine 的转换器、日志源映射、事件匹配 |
| `crates/smoky-scanner` | 文件扫描器：YARA-X、签名库、PE/脚本/压缩包启发式、干净文件缓存、隔离区、ClamAV（内置引擎和 clamd）、IOC 源、Sigma 规则更新 |
| `crates/smoky-app` | 命令行和应用的共享逻辑：排查、扫描、报告、数据路径、设置、MCP 服务器 |
| `apps/smoky-cli` | 命令行 |
| `apps/smoky-ui` | 桌面应用：Tauri 2 + React |

## 📜 规则

检测规则位于 [`rules/default.toml`](rules/default.toml)，并内置在程序中。要修改它们，把你自己的 `rules.toml` 放到数据文件夹中，或使用 `--rules 路径`；以管理员权限运行的排查只读取 exe 旁边的 `rules.toml`。可以这样生成一个起点：

```powershell
.\smoky-cli.exe dump-rules > rules.toml
```

- **不应被分析的自有程序**（VPN 客户端、你的工具）放进 `processes.user_whitelist`。
- **自己的计划任务** 放进 `persistence.task_whitelist`。
- **受信任的启动器应用** 放进 `processes.trusted_launchers`。
- **MITRE 规则** 是数据（带 `when` 条件的 `[[mitre]]`）：添加新技术无需修改代码。

### 🤝 社区规则

[`rules/community/`](rules/community/) 存放 smoky 根据用户报告编写的规则：针对已下载规则包漏报的 YARA 和 Sigma 规则，以及 `false-positives.toml`——需要忽略的规则包规则（YARA 规则可针对指定文件或全部忽略，Sigma 规则按 id 忽略）。它们内置在 smoky 中，只随版本发布更新；被忽略的匹配仍会以一条带列表的 INFO 显示，因此错误的条目不会悄悄掩盖威胁。可通过[误报](https://github.com/digital-bombyx/smoky/issues/new?template=false-positive.yml)或[漏报](https://github.com/digital-bombyx/smoky/issues/new?template=missed-detection.yml)表单报告；在应用中，发现项上的"报告误报"按钮会打开误报表单，并预先填好 smoky 版本、规则和文件哈希（不含路径和名称）。如何编写规则：[`rules/community/README.md`](rules/community/README.md)。

## 🗺️ 路线图

- **更多语言。** smoky 目前支持英文和俄文。欢迎以 pull request 的形式贡献翻译，中文界面也非常欢迎：应用的文本，包括每条发现的"这是什么 / 该怎么办"说明，都在 [`apps/smoky-ui/src/i18n.tsx`](apps/smoky-ui/src/i18n.tsx) 中。不知道从哪里开始？开一个 issue，我们会帮忙。

想要实现或已经在实现路线图中的某一项？请为它开一个 issue（见 [CONTRIBUTING.md](CONTRIBUTING.md#working-on-something-from-the-roadmap)），让其他人知道这一项已经有人在做。

### ⏳ 等待他人

这些事项与代码无关：它们在等待他人的决定。

- **代码签名。** SignPath Foundation 暂时拒绝了申请：它只为已经广为人知的项目签名，并邀请我们以后再申请。Star、Fork、提及和介绍 smoky 的文章正好能帮上忙。见 [CODE_SIGNING.md](CODE_SIGNING.md)。
- **winget**（`winget install smoky`）：清单已提交，正在等待 winget-pkgs 维护者审核。

## 🙏 致谢

- **[MITRE ATT&CK](https://attack.mitre.org/)** — 发现所映射的技术分类体系。
- **[LOLBAS](https://lolbas-project.github.io/)** — 被攻击者滥用的系统二进制文件列表。
- **[YARA-X](https://github.com/VirusTotal/yara-x)**（VirusTotal，BSD-3-Clause）— 文件扫描器的签名引擎。
- **[SigmaHQ](https://github.com/SigmaHQ/sigma)** — 事件日志检测规则（Detection Rule License 1.1）；由 `update-sigma` 下载，不包含在仓库中。**[Chainsaw](https://github.com/WithSecureLabs/chainsaw)**（WithSecure Labs，GPL-3.0）— smoky 的 Sigma 到 tau 转换器改编自它；**[tau-engine](https://github.com/countercept/tau-engine)**（MIT）— 规则引擎。
- **[YARA Forge](https://github.com/YARAHQ/yara-forge)**（YARAHQ）— 精选的 YARA 规则包；由 `update-rules` 下载，不包含在仓库中，每条规则保留其作者的许可证。
- **[ClamAV](https://www.clamav.net)**（Cisco Talos，GPL-2.0）— 可选的第二引擎。安装程序和便携版在 smoky 旁边附带未经修改的 `clamd` 和 `freshclam`；smoky 将它们作为独立程序运行，不链接 libclamav（见 `NOTICE`）。
- **[MalwareBazaar](https://bazaar.abuse.ch)**（abuse.ch）和 **[VirusTotal](https://www.virustotal.com)** — 使用用户自己密钥的哈希信誉查询。
- **[ThreatFox](https://threatfox.abuse.ch)** 和 **[Feodo Tracker](https://feodotracker.abuse.ch)**（abuse.ch）— 僵尸网络 C2 指标，由 `update-ioc` 下载。
- **[Wazuh](https://wazuh.com)** — 在两次运行之间监控文件完整性的思路。
- **[goblin](https://github.com/m4b/goblin)**（MIT）— 用于静态文件启发式的 PE 解析。
- mel0k1 的 **[Ringeris](https://github.com/mel0k1/ringeris)**（GPL-3.0）— 内置 ClamAV 签名引擎的设计（读取 CVD 容器、带大小校验的哈希、基于模式固定字节的预过滤）。代码经过重写并做了修正：`.mdb` 字段顺序、拒绝无法精确匹配的模式而不是放宽它们、不做逐字节暴力匹配。
- PE、压缩包和自启动启发式的思路来自对其他开源杀毒软件的研究，没有复制代码：[wenle-edr](https://github.com/Find-Vulnerabilities/wenle-edr)（导入组合、压缩包预算、签名不能为具名检测开脱）、[C.U.R.E](https://github.com/MadB0i/C.U.R.E)（攻击式命令行不因签名而降级）、[aegis-antivirus](https://github.com/rounak1434/aegis-antivirus) 和 [HispanShield](https://github.com/murdok1982/HispanShield-antivirus-for-Windows)（双扩展名）、[Heretic Antivirus](https://github.com/mariuszasadnii8-cmd/Heretic-Antivirus)（加壳节、指向缺失文件的自启动项）、[Amaru](https://github.com/CripterHack/Amaru)（静态 PE 检查）、wenle-edr（加权的脚本指标）、[InsiEDR](https://github.com/soms36-DefSec/InsiEDR_agent)（所有用户的自启动项、内核驱动与 LOLDrivers 比对、遮盖敏感信息）、[Vigil](https://github.com/RYFTENIUS/Vigil)（被其他进程占用的浏览器凭据文件）、C.U.R.E（按来源的覆盖状态）。
- 来自其他开源扫描器的思路（未复制代码）：**[Loki-RS](https://github.com/Neo23x0/Loki-RS)**（Florian Roth 及贡献者，GPL-3.0）、**[Raspirus](https://github.com/Raspirus/raspirus)**（GPL-3.0）、**[ClamUI](https://github.com/linx-systems/clamui)**（Linx Systems，MIT）和 **[FastFinder](https://github.com/codeyourweb/fastfinder)**（codeyourweb，AGPL-3.0）。
- **[LOLDrivers](https://www.loldrivers.io)**（MagicSword）— 有漏洞和恶意驱动的列表，由 `update-ioc` 下载。
- Crate **[sysinfo](https://github.com/GuillaumeGomez/sysinfo)**、**[netstat2](https://github.com/ohadravid/netstat2-rs)**、**[winreg](https://github.com/gentoo90/winreg-rs)**、**[wmi](https://github.com/ohadravid/wmi-rs)** 和 **[windows-rs](https://github.com/microsoft/windows-rs)** — Windows 数据收集。

## 🤝 参与贡献

构建、检查和规范见 [CONTRIBUTING.md](CONTRIBUTING.md)，私下报告漏洞见 [SECURITY.md](SECURITY.md)，各版本的变化见 [CHANGELOG.md](CHANGELOG.md)。

## ⚖️ 许可证

[GPL-3.0](LICENSE)，并附有第 7 条规定的附加条款（[NOTICE](NOTICE)）：

- 每个副本和衍生作品都要保留 NOTICE 文件和版权声明；
- 如果程序在界面（"关于"、设置）中显示作者信息，必须包含 "Based on smoky by digital-bombyx" 这一行以及指向本仓库的链接；
- 修改后的版本要标明与原版不同（使用其他名称或版本后缀）。

Fork 和衍生作品在 GPL-3.0 下保持开源。具有法律效力的是英文的 [LICENSE](LICENSE) 和 [NOTICE](NOTICE)。
