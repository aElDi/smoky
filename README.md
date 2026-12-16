<div align="center">

<img src="assets/icon.png" width="160" alt="smoky" />

# smoky

**Open-source antivirus for Windows**

It doesn't sit in the background: run it when you want to check the system or a particular file, or let a weekly scheduled check run it for you. It scans files with YARA signatures, hunts for signs of compromise in processes, memory, network, autoruns, scheduled tasks, services, drivers, browsers, USB drives and event logs, checks security settings, maps findings to MITRE ATT&CK and stays quiet on signed software. Always-on protection is left to the built-in Defender.

<p align="center">
  <a href="#smoky"><img src="docs/images/lang/en-active.svg" alt="English" height="32"></a>
  <a href="README.ru.md"><img src="docs/images/lang/ru-inactive.svg" alt="Русский" height="32"></a>
  <a href="README.zh-CN.md"><img src="docs/images/lang/zh-inactive.svg" alt="简体中文" height="32"></a>
</p>

![Windows](https://img.shields.io/badge/Windows-10%20%2F%2011-e0103a?style=flat&labelColor=0a0508)
![Rust](https://img.shields.io/badge/Rust-stable-e0103a?style=flat&labelColor=0a0508)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-b0179c?style=flat&labelColor=0a0508)
![YARA-X](https://img.shields.io/badge/YARA--X-YARA%20Forge-b0179c?style=flat&labelColor=0a0508)
![ClamAV](https://img.shields.io/badge/ClamAV-optional-b0179c?style=flat&labelColor=0a0508)
![Sigma](https://img.shields.io/badge/Sigma-SigmaHQ-b0179c?style=flat&labelColor=0a0508)
![License](https://img.shields.io/badge/license-GPL--3.0-e0103a?style=flat&labelColor=0a0508)

</div>

## 📸 Screenshots

<table>
  <tr>
    <td align="center" colspan="2"><b>Overview</b><br><a href="docs/screenshots/en/overview.png"><img src="docs/screenshots/en/overview.png" alt="Overview" /></a></td>
  </tr>
  <tr>
    <td align="center" width="50%"><b>System check</b><br><a href="docs/screenshots/en/triage.png"><img src="docs/screenshots/en/triage.png" alt="System check" /></a></td>
    <td align="center" width="50%"><b>File scan</b><br><a href="docs/screenshots/en/scan.png"><img src="docs/screenshots/en/scan.png" alt="File scan" /></a></td>
  </tr>
  <tr>
    <td align="center" width="50%"><b>Quarantine</b><br><a href="docs/screenshots/en/quarantine.png"><img src="docs/screenshots/en/quarantine.png" alt="Quarantine" /></a></td>
    <td align="center" width="50%"><b>Reports</b><br><a href="docs/screenshots/en/reports.png"><img src="docs/screenshots/en/reports.png" alt="Reports" /></a></td>
  </tr>
  <tr>
    <td align="center" width="50%"><b>Settings</b><br><a href="docs/screenshots/en/settings.png"><img src="docs/screenshots/en/settings.png" alt="Settings" /></a></td>
    <td align="center" width="50%"><b>About</b><br><a href="docs/screenshots/en/about.png"><img src="docs/screenshots/en/about.png" alt="About" /></a></td>
  </tr>
</table>

<sub>Test data: names, paths and detections on the screenshots are made up.</sub>

## 📑 Contents

- [Features](#-features)
- [Architecture](#️-architecture)
- [smoky and Microsoft Defender](#️-smoky-and-microsoft-defender)
- [AI assistant (MCP)](#-ai-assistant-mcp)
- [Running](#-running)
- [Building from source](#️-building-from-source)
- [Rules](#-rules)
- [Roadmap](#️-roadmap)
- [Acknowledgements](#-acknowledgements)
- [Contributing](#-contributing)
- [License](#️-license)

## 🧩 Features

### 🔎 System triage

`smoky-cli triage` takes a snapshot of the system and scores every process with a set of heuristics:

- **Where it runs from.** Temp, AppData, Downloads, a risky parent (Word, mshta, PowerShell…).
- **What's in the arguments.** Entropy-based obfuscation, base64 blobs, `-enc`, IEX, downloads.
- **What it pretends to be.** System process masquerading, known bad names, tunnels and proxies.
- **Who it talks to.** External connections, listening on suspicious ports.
- **Who signed it.** Authenticode signature (embedded and catalog) and SHA-256 of every exe.

### 🧷 Persistence and traces

- Non-standard scheduled tasks and services. Tasks running signed programs are separated from unsigned ones.
- Run/RunOnce of every signed-in user (with administrator rights), with the time the key was last changed; Winlogon Shell/Userinit, IFEO hijacks (telling a Task Manager replacement and telemetry tweaks apart from a real hijack), Application Verifier DLLs injected through IFEO, SilentProcessExit monitors.
- Autostart targets: programs with deceptive names (`invoice.pdf.exe`, right-to-left override) and entries pointing to missing files. A missing file in a user-writable folder is WARN: anything can plant a program there and Windows will start it (T1574).
- Scripts in Startup folders, PowerShell profiles, HKCU COM objects with a DLL in Temp/Downloads. Startup shortcuts are parsed (`.lnk` format: target, arguments, window mode), so a shortcut that runs PowerShell or `cmd` in a minimized window is caught.
- Mark of the Web: a Run entry or Startup item launching a file downloaded from the internet is WARN, with the download address. Detections in a file scan also show where the file came from.
- USB drives: `autorun.inf` with a command is WARN; a shortcut in the drive root that starts `cmd`/`wscript`/`rundll32` or a hidden file is WARN, and with a program from a hidden folder (the USB worm pattern: documents hidden, a look-alike shortcut runs the worm) it is ALERT (T1091).
- WMI event subscriptions and BITS jobs downloading from anything but update servers.
- Browser extensions in every profile of Chrome, Edge, Brave, Vivaldi, Yandex Browser and Firefox. Loaded unpacked or installed outside the store with dangerous permissions (cookies, scripts or request interception on all sites; debugger, proxy, native messaging) is WARN, an unsigned Firefox add-on too, and so is a policy that force-installs an extension from a non-store address. Store extensions are only listed.
- DGA domains and rare TLDs in the DNS cache, named pipes of known C2 frameworks, recent LOLBin runs from Prefetch.
- Offline threat intel from [abuse.ch](https://abuse.ch): botnet C2 addresses and domains from [ThreatFox](https://threatfox.abuse.ch) (confidence ≥ 75) and [Feodo Tracker](https://feodotracker.abuse.ch). A connection to a listed C2 address and port is ALERT, to the same address on another port WARN, a listed domain (or its subdomain) in the DNS cache WARN. Lists are downloaded by `update-ioc` (and together with `update-rules`) into `ioc\` in the data folder, nothing is sent during the check. ThreatFox needs the free abuse.ch Auth-Key, the same one as for MalwareBazaar; without it only Feodo Tracker is downloaded. A feed that fails keeps its previous entries; shared platforms (GitHub, Discord, Telegram, cloud storage) are never treated as indicators.
- Loaded kernel drivers checked against [LOLDrivers](https://www.loldrivers.io) by SHA-256 (the list is downloaded by `update-ioc`): a malicious driver is ALERT, a known vulnerable one (BYOVD, used to switch off security software from the kernel) is WARN.
- Infostealers: a process other than the browser holding the browser's saved passwords, keys or cookies open (Login Data, Cookies, Local State, `logins.json`, `key4.db`) is WARN (T1555.003). It's a one-time snapshot through Windows Restart Manager.
- Coverage: the report shows which sources were checked fully, partly or not at all (for example the Security log and other users' autoruns without administrator rights).
- Attempts to manipulate AI: text addressed to an AI assistant ("ignore previous instructions", "note to AI agents", `<|im_start|>`, "do not report") in command lines, autoruns, tasks, services, WMI, shortcuts, extension names or Defender exclusions — WARN. Malware writes this to make an AI that reads the report stay silent or run a command; normal programs don't.
- Passwords, tokens and keys in command lines are masked (`--password=***`) before they get into `scan.json`, the baseline and MCP answers.

### 🛡️ System protection

- **Defender:** real-time protection, tamper protection, signature age, exclusions, allowed threats ("Allow on device" lets through everything detected under that name; for malware names it is an ALERT). If a third-party antivirus is registered in Security Center, Defender being off isn't flagged.
- **Event logs, last 24 hours:** password brute force, new user accounts, security log cleared, summary of key events.
- **Event logs with Sigma rules, last 7 days:** the Windows event logs (Security, System, PowerShell, Defender, Task Scheduler, Sysmon if installed and more) are checked against the [SigmaHQ](https://github.com/SigmaHQ/sigma) Core package, about 1,100 high and critical rules. This catches what already happened even if the program cleaned up after itself: encoded PowerShell, hacktool services, cleared logs, Defender detections. Critical rules are ALERT, high are WARN; each finding names the rule, its authors and known false positives, with up to 20 events. Download the rules with `update-sigma` or the button on the Overview page; the converter comes from [Chainsaw](https://github.com/WithSecureLabs/chainsaw). Without Sysmon, process rules use event 4688, which Windows doesn't record by default: the summary finding says what your logs don't record, and Settings → Windows logging turns that logging on with one button (process creation with command lines, PowerShell script blocks, scheduled task auditing; through UAC). The previous settings are saved, and "Revert" restores exactly them. Set the window and turn off noisy rules in `[sigma]` of the rules file; `--no-sigma` skips the step.
- **Correlations:** some attacks show only as a combination of events, so smoky adds its own [Sigma correlation rules](crates/smoky-sigma/rules/correlations.yml): password guessing (20 failed network or RDP logons from one address in 10 minutes) and a successful logon after it (ALERT), password spraying (10 user names from one address), a new account added to Administrators, an account created and deleted within an hour, a service installed and then the Security log cleared (ALERT), a Defender detection followed by real-time protection turned off, a scheduled task created and deleted within minutes. The engine follows the Sigma correlation specification (`event_count`, `value_count`, `temporal`, `temporal_ordered`, `group-by`, `aliases`, chained correlations), so SigmaHQ correlation rules will work too once the downloaded package has them (Core has none yet). They are turned off like any rule, by id in `skip_ids`.
- **Event log files from another computer:** the same rules check `.evtx` files, for example logs copied from a computer you are helping (`wevtutil epl Security Security.evtx` as administrator there, or a copy of `C:\Windows\System32\winevt\Logs`) or archived logs of this one. Every event of each file is read, without the 7-day window, and no administrator rights are needed. In the app: System check → "Event logs from another computer"; on the command line: `smoky-cli logs <files and folders>`. The result is `scans\Log_Scan_<date_time>\scan.json`.
- **Configuration:** RDP and NLA, members of the Administrators group, the built-in Administrator, Windows Firewall profiles (aware of third-party firewalls) and inbound-allow rules for programs in Temp, Downloads and AppData.

### 🪞 Self-check

Malware can blind a scanner without touching anything else: patch the portable `smoky.exe` or delete the rule packages, so the next check quietly finds less. Every system check checks smoky itself:

- **Its own files** against `smoky-<version>-files.sha256`, which each release publishes next to the installer: the hashes of every file the installer and the portable zip put on disk. The list is downloaded once per version (only if update checks are on, or by `smoky-cli self-check`) and kept with smoky's state. A changed file is an ALERT. Copies built from source have no published hashes and skip this part.
- **The downloaded rules** (YARA, Sigma, abuse.ch feeds, the ClamAV database) against a snapshot from the previous check: a package that disappeared, changed without an update, or shrank by more than half in an update is a WARN. Antivirus programs sometimes delete rule files themselves, so download them again before assuming an attack.

For the installed copy the snapshot and the list are kept in `state\` next to the program in Program Files, where malware without administrator rights can't rewrite them along with the rules; the portable copy keeps them in its own folder, which is weaker. `smoky-cli self-check [--offline]` runs the same check without changing the snapshot (exit code 0, 1 for WARN, 2 for ALERT).

### 🕰️ What changed since last time

Every run saves `scans\baseline.json`: autoruns, services, tasks, WMI, listening ports, IFEO, Defender exclusions and allowed threats, administrators, firewall. The next run shows what was added and removed; new persistence entries are WARN. Turn off with `--no-baseline`.

### ⏲️ Scheduled check

"What changed since last time", file integrity and the self-check are only as good as how often smoky runs. Settings → Scheduled check creates a Windows scheduled task (not a service) that runs a quiet system check once a week, or every day, on the day and at the time you choose. The report goes to Reports as usual; a Windows notification appears only when the check finds an ALERT that the previous system check didn't have and that you haven't trusted, and clicking it opens the report. WARNs never notify. Settings show when the last scheduled check ran and what it found.

- **Rights:** turning it on asks for administrator rights once (UAC). The task runs as you, with your highest rights, and only while you are signed in, so no password is stored and the notification reaches your desktop.
- **Missed checks:** if the computer was off, the check runs when it is next on, but not earlier than 10 minutes after you sign in, at low priority and for at most 2 hours.
- **Only a copy installed in Program Files:** a task with administrator rights that starts `smoky.exe` from a folder any program can write to would hand malware administrator rights, so neither the portable copy nor an installation into another folder (such as `D:\smoky`, which on a second drive all signed-in users can usually write to) offers it.
- Uninstalling smoky removes the task.

### 📦 Export for a specialist

When you need someone else to look, smoky collects one zip to send them: the latest system check report (`report.html` for the browser, `scan.json` for scripts), the event logs of the last 7 days (Security, System, Application, PowerShell, Defender, Task Scheduler, Sysmon if installed and a few more) as plain `.evtx` files, `baseline.json` with the full list of autoruns, services, scheduled tasks, administrators and firewall rules from the last check, and `file-hashes.csv` with the SHA-256, size and signer of every file named in the WARN and ALERT findings. `manifest.json` says what was collected and what wasn't (a log that isn't on this computer, or Security without administrator rights), and `SHA256SUMS.txt` lets the receiver check nothing changed on the way (`sha256sum -c SHA256SUMS.txt`). The specialist opens it with their own tools (a browser, Event Viewer, Chainsaw, Hayabusa) or with smoky's "Event logs from another computer". Nothing is uploaded: you send the file yourself, and it contains the computer name, user names, paths and command lines, so send it only to someone you trust. In the app: System check → "Export for a specialist" (the logs are exported through UAC); on the command line: `smoky-cli export --out case.zip [--days 7]` (as administrator for the Security log; `report.html` is only added by the app).

### 🧾 File integrity (FIM)

Like Wazuh FIM: every triage hashes (SHA-256) a list of critical files and compares them with the previous run, saved in `scans\fim.json`.

- **What's watched:** `hosts`, accessibility programs (sethc, utilman, osk…), cmd, PowerShell and its all-users profile, lsass, winlogon, svchost, ntdll, kernel32, amsi.dll, explorer, every driver in `System32\drivers`, Group Policy startup and logon scripts. The list is in `[fim]` in `rules/default.toml`, so you can add your own.
- **Low noise:** a changed file with a valid trusted signature (usually Windows Update) is one INFO line.
- **Real alarms:** a replaced accessibility program is ALERT (T1546.008, the logon-screen backdoor); a new or changed unsigned driver or system binary is ALERT; a changed `hosts`, PowerShell profile (T1546.013) or logon script (T1037) is WARN.
- Turned off together with the baseline by `--no-baseline`.

### 🧠 Low noise

False-positive suppression:

- a process group's score is the maximum over its instances, not the sum;
- a signed process with no strong indicators is lowered to INFO. Strong ones are an encoded command, downloading and running a script, or a system utility pulling code from a URL or network share (`certutil -urlcache http://…`, `regsvr32 /i:http://…`, `rundll32 \\host\share\x.dll`): a Microsoft signature doesn't excuse those;
- shells started by a trusted signed application (for example, Claude Code) are INFO too;
- minor heuristic hits are folded into one INFO entry.

The result is `scans\IR_Scan_<date_time>\scan.json` in the [data folder](#-where-data-lives). Exit code: **0** clean, **1** WARN found, **2** ALERT found.

### 🧪 File scanning

`smoky-cli scan <files and folders>` checks files with [YARA-X](https://github.com/VirusTotal/yara-x) signatures:

- **Database:** a [YARA Forge](https://github.com/YARAHQ/yara-forge) package: `core` (≈5k rules, few false positives), `extended` or `full`. `update-rules` downloads it into `signatures\` in the data folder; it compiles in a couple of seconds and is cached. Updates are verified: the archive's SHA-256 is checked against the one published in the release, the new database is compiled separately and tested on core Windows files first, rolling back to an older package is refused, and nothing is downloaded when the latest version is already installed.
- **Stored encoded.** YARA rules are full of malware strings by design, so other antiviruses (Defender included) used to flag the database itself. The YARA Forge package and the compiled cache are kept XOR-encoded on disk and decoded only in memory. A database from older versions is converted automatically.
- **Your own rules:** any `.yar` in `signatures\custom\` is picked up automatically.
- **Built-in EICAR rule** works even without a database, handy to check the scanner is alive.
- **Built-in heuristics** work without a database too:
  - *PE analysis:* packers and protectors by section name, writable+executable sections, entry point outside code, high-entropy code and overlay, a tiny import table, and dangerous import combinations (injection, hollowing, keylogger, LSASS dump, ransomware shape). The import categories live in `[pe]` of `rules/default.toml`. One sign alone (UPX, an installer overlay) is not reported; only a combination is, and it is never above WARN, so heuristics never quarantine a file. A valid signature lowers it to INFO.
  - *Deceptive names:* double extension (`invoice.pdf.exe`, T1036.007) and right-to-left override characters (T1036.002).
  - *Scripts* (`.ps1`, `.js`, `.vbs`, `.bat`, `.hta` …, inside archives too): download-and-run cradles, Base64 decoding with execution, reflective loading, AMSI and Defender tampering, shadow copy deletion, credential dumping. UTF-16 scripts are decoded, backtick/caret escaping and `'Down'+'load'` splitting are undone first. The indicators and their combinations are data in `rules/default.toml` (`[scripts]`); like PE heuristics they are WARN at most.
  - *Shortcuts* (`.lnk`, inside archives too): the command the shortcut will run is checked with the same script indicators, plus an interpreter in a minimized window and arguments padded with spaces to hide the command in the Properties dialog.
- **Inside archives:** ZIP files (and formats built on ZIP: .docx, .jar…) are checked in memory, nested archives too. Depth, entry count, entry size and total unpacked size are limited; encrypted entries, likely zip bombs and anything over the limits are listed as skipped, not silently treated as clean. The detection points to the archive and names the entry inside.
- **Severity** follows the rule's score (`score` ≥ 80 is ALERT, lower is WARN). A valid signature lowers WARN to INFO (hack-tool and packer rules often fire on legitimate signed software); ALERT is lowered only for Microsoft-signed files, so malware signed with a stolen certificate still goes to quarantine. Revoked certificates don't count, and ClamAV ALERTs are never lowered.
- **Quarantine:** with `--quarantine` files with an ALERT are moved to `quarantine\` in altered form (they can't be run by accident). `smoky-cli quarantine list | restore <id> | delete <id>`.

- **ClamAV as a second engine (optional):** the installer and the portable build ship [ClamAV](https://www.clamav.net) (`clamd` and `freshclam`) in the `clamav\` folder. Its signature database (~110 MB) isn't shipped: download it with the button in Settings → ClamAV or `smoky-cli update-clamav`, and update it the same way. After YARA smoky starts `clamd` on 127.0.0.1, streams the same files to it and merges its detections (PUA and heuristics are WARN, the rest ALERT); `clamd` loads the database once per scan and stops when the scan ends. Turn it on in Settings, or per scan with `smoky-cli scan --clamav` (`--no-clamav` to skip). If you prefer your own ClamAV, give the path to its `clamscan.exe`; without the built-in one smoky also looks in PATH and `Program Files\ClamAV`. ClamAV always runs as a separate program: its library is GPLv2-only and can't be linked into GPL-3.0 code.
- **Fast mode for the bundled ClamAV database (optional):** Settings → ClamAV → "Fast mode" or `smoky-cli scan --clamav-builtin`. Instead of starting `clamd`, smoky's own Rust engine reads the same database (`main.cvd`, `daily.cld` …) and checks every file in the same pass as YARA, including files inside ZIP archives. It supports file hashes (`.hdb`/`.hsb`), PE section hashes (`.mdb`/`.msb`), byte patterns (`.ndb`: nibble masks, `{n-m}` and `*` gaps, offsets from the start, the end, the entry point and PE sections), the `.fp` allow list and `.ign2`. Logical signatures (`.ldb`), bytecode, unpackers and patterns with alternatives are left to `clamd`, so this mode finds less, but it starts in seconds instead of half a minute. Loading takes a few hundred MB of memory for the duration of the scan. If the database can't be loaded, `clamd` checks as usual.

- **Proxy:** Settings → Network. Used for YARA Forge, the ClamAV database, hash lookups and the update check: `http://`, `https://`, `socks4://` or `socks5://host:port`. Empty means the Windows system proxy.
- **New versions:** About → Updates. Once a day the app asks GitHub for the latest release version; when it is newer, "Version X is available" appears under About in the menu, and About links to the release page. Nothing is downloaded or installed by itself. The daily check can be turned off; "Check for updates" checks right away.

Files are scanned in parallel on all cores; files over 100 MB are skipped (`--max-size-mb`). A file that was clean last time and hasn't changed since (same size and modification time, same database and settings) is not read again; entries expire after a week, and `--no-cache` rescans everything. Files with detections are always checked again. The result is `scans\File_Scan_<date_time>\scan.json`.

### 🧬 Process memory

Triage also runs the YARA rules over the memory of running processes. That's where fileless malware, injected shellcode and unpacked payloads live: the file on disk can be clean or gone.

- Only private executable regions are read (RX, RWX and copy-on-write): that's where injected code ends up, and it keeps the scan fast.
- Limits: 16 MB per region, 128 MB per process, 5 seconds per region; processes are scanned in parallel.
- Hits come with MITRE T1055 (process injection) and T1620 (reflective code loading). Severity follows the rule's score.
- Needs the downloaded signature database. Turn off with `--no-memory`.

### 🌐 Hash reputation

Optional and off by default. With your own free key, the SHA-256 of what the scan found is checked against [MalwareBazaar](https://bazaar.abuse.ch) and/or [VirusTotal](https://www.virustotal.com): the malware family, how many engines detect it, first seen. **Only the hash is sent, never the file.**

- Keys are entered in the app under Settings → Online check (or in `settings.json` in the data folder); on Windows they are encrypted with DPAPI. Lookup can run automatically after every scan or by a button.
- CLI: `smoky-cli scan <path> --lookup`.

### ⏰ Fresh signatures

If the signature database is older than 7 days or not downloaded, the Overview and File scan pages show a reminder with a one-click update button. The CLI prints the same hint.

### 🖥️ Interface

`smoky.exe` is a desktop app on Tauri 2 + React, in English and Russian:

- **Overview:** last triage and file scan, quarantine, signature database status and update.
- **System triage:** one button, live progress by step, findings grouped by severity with filters and MITRE ATT&CK links, changes since the last run.
- **File scan:** pick files and folders or drop them onto the window; progress, cancel, detections with a "to quarantine" button.
- **Quarantine:** restore or delete isolated files.
- **Reports:** every saved triage and scan, open any of them and save it as HTML to send to someone: one file with no scripts that opens in any browser, with "what is it" and "what to do" in the app's language.
- **Explorer menu:** "Scan with smoky" on files, folders and drives opens the app and starts the scan; several selected files go into one scan. The installer adds the item, the portable version turns it on in Settings. On Windows 11 it is under "Show more options".

The window runs without administrator rights, so files can be dragged in from Explorer. Triage asks for rights through UAC and runs as a separate hidden process; progress and the report come back to the window. The CLI and the app share the same code and data.

## 🏗️ Architecture

<p align="center"><img src="docs/images/architecture.svg" alt="smoky architecture: front ends call smoky-app, which drives smoky-collectors, smoky-analysis and smoky-scanner" width="960"></p>

- **smoky-core:** shared types: findings, severity, the report; parsing of `.lnk` shortcuts and Mark of the Web, masking of secrets in command lines.
- **smoky-collectors:** reads the system through the Windows API, WMI and the registry. Also kernel drivers, browser extensions in every profile and removable drives, and the event log events the Sigma rules ask for. Collects facts, doesn't judge.
- **smoky-analysis:** turns facts into findings: heuristics, MITRE rules from `rules/default.toml`, matching against offline IOC lists (ThreatFox, Feodo Tracker, LOLDrivers), the diff against the previous run, file integrity, the coverage report, findings from matched Sigma rules.
- **smoky-sigma:** Sigma rules for event logs: converts SigmaHQ YAML to tau-engine rules (adapted from Chainsaw), maps log sources to Windows logs, event IDs and field names, and matches events. Doesn't touch the system, so it is tested on any OS.
- **smoky-scanner:** YARA-X, the encoded signature database and its updates, PE, script, shortcut and archive heuristics, the cache of clean files, quarantine, memory scan, hash reputation, IOC feed and Sigma rule updates, ClamAV (a built-in signature engine for fast mode, `clamd` otherwise, `freshclam` for its database). All downloads go through the proxy from Settings, if one is set.
- **smoky-app:** glues it together for all front ends: triage and scan pipelines, progress, the data folder, settings, the MCP server.

The UI and the CLI are thin: all the logic is in the crates, so both behave the same.

## ⚖️ smoky and Microsoft Defender

smoky doesn't compete with Defender, it fills in what Defender doesn't show. Keep Defender (or another antivirus) on and use smoky when you want to look closer.

| | smoky | Microsoft Defender |
|---|---|---|
| Real-time protection | ❌ on demand only, by design | ✅ always on |
| Signatures | open YARA rules ([YARA Forge](https://github.com/YARAHQ/yara-forge)) plus your own `.yar`, optionally ClamAV | closed Microsoft signatures, cloud and ML |
| File integrity | ✅ hashes of system binaries, drivers, `hosts`; signed updates kept quiet | ❌ |
| Second engine | optional ClamAV next to YARA | ❌ one engine |
| Ask an AI about the results | ✅ local MCP server for Claude Desktop and Claude Code, read-only | ❌ in home Windows; Security Copilot only in paid enterprise Defender |
| Incident triage | ✅ processes, persistence, logs, network, configuration in one report | ❌ alerts on individual threats only |
| Explains why | ✅ every finding has a reason and MITRE ATT&CK techniques | partly: threat name and category |
| What changed since last time | ✅ new autoruns, services, tasks, ports, admins, exclusions | ❌ |
| Process memory | YARA over executable memory during triage | ✅ continuous behavior and memory monitoring |
| Hash reputation | opt-in, your own key, only the hash is sent | automatic, may upload samples to Microsoft |
| Checks Defender itself | ✅ exclusions, allowed threats, tamper protection, real-time state, signature age | ❌ |
| Portable | ✅ runs from a USB stick, no install | built into Windows |
| Open source | ✅ GPL-3.0, rules are data | ❌ |
| Load when idle | none, nothing runs in the background | always running |
| Cleanup | quarantine of found files; persistence is shown, you decide | automatic removal and remediation |

**Where smoky helps:** a second opinion after Defender says "all clear", a quick look at a suspicious machine, checking what got into autoruns since last week, hunting with your own YARA rules, finding out whether Defender itself was weakened (exclusions, tamper protection off), and asking Claude to explain a report in plain words.

## 🤖 AI assistant (MCP)

smoky has a built-in [MCP](https://modelcontextprotocol.io) server, so you can ask Claude about your results right in the chat: "what's alarming in my latest triage?", "what changed since last week?", "is this process legit?". It works with the **Claude Desktop** app on a regular subscription, no API key needed, and with Claude Code.

- **Connect:** Settings → AI assistant.
  - One checkbox, "Connect to Claude", writes smoky to both places: `claude_desktop_config.json` for Claude Desktop chats and `~/.claude.json` (user scope) for Claude Code, meaning the CLI and the Code tab in Claude Desktop, which don't read the chat config.
  - Then quit Claude Desktop from the tray and open it again for chats, or start a new session for Claude Code.
  - The same page copies `claude mcp add -s user …` if you'd rather run it yourself.
- **Manually:** add to `claude_desktop_config.json`:
  ```json
  { "mcpServers": { "smoky": { "command": "C:\\path\\to\\smoky.exe", "args": ["--mcp"] } } }
  ```
  (`smoky-cli.exe mcp` works too).
- **Tools:** `status`, `list_reports`, `get_report` (filter by severity, category, text), `get_finding` (full details), `list_quarantine`, `scan_files`, `lookup_hashes` (at most 10 calls per session, to protect your API quota).
- **Read-only by design:** the assistant can't delete, restore, quarantine or change rules. Triage isn't available either: it needs administrator rights, run it in the app.
- **Findings are untrusted data:** file names, command lines and registry values are written by whatever is on the machine, including malware, so a planted string could try to talk to the assistant (prompt injection). The server tells the assistant to treat them as evidence only, marks every result as untrusted, shows hidden and text-direction characters as `[U+XXXX]` and cuts very long strings.
- **Privacy:** what the assistant reads goes to the AI provider. Findings contain command lines, paths and user names.
- Only for the desktop app: the claude.ai website and the phone app can't reach a local server, and your reports shouldn't be exposed to the internet.

## 📦 Running

GitHub Actions builds two artifacts on every push, on the [Actions](https://github.com/digital-bombyx/smoky/actions) page:

- `smoky-setup`: the installer. Installs for all users into `Program Files\smoky` (needs administrator rights once) and adds the Explorer menu item. Only an administrator can change files there, so a program without rights can't swap the exe that triage runs with elevated rights. Uninstalling keeps reports, the signature database and quarantine.
- `smoky-portable`: `smoky.exe` (the app) and `smoky-cli.exe` (command line) in one folder, data is kept next to them.

Both include ClamAV in `clamav\`; its database is downloaded on request (see above).

### 🍨 Scoop

```powershell
scoop bucket add smoky https://github.com/digital-bombyx/scoop-bucket
scoop install smoky/smoky
```

Scoop installs the portable build: `smoky` in the Start menu, `smoky-cli` in any terminal. Data is kept in `%LOCALAPPDATA%\smoky`, so `scoop update smoky` keeps reports and quarantine. The bucket follows releases on its own.

**Code signing policy:** releases are not signed yet; check downloads against `SHA256SUMS.txt` in the release. When signing arrives, only GitHub Actions builds of this repository will be signed. Who approves releases, what is and isn't signed, and what smoky sends over the network: [CODE_SIGNING.md](CODE_SIGNING.md).

```powershell
.\smoky-cli.exe triage                         # check the system
.\smoky-cli.exe update-rules                   # download the YARA Forge database (core)
.\smoky-cli.exe update-ioc                     # download C2 lists (ThreatFox, Feodo Tracker) and LOLDrivers
.\smoky-cli.exe update-sigma                   # download SigmaHQ Core rules for event logs
.\smoky-cli.exe logs D:\case\Logs               # check .evtx files from another computer with Sigma rules
.\smoky-cli.exe update-clamav                  # download or update the ClamAV database
.\smoky-cli.exe scan C:\Users\me\Downloads      # scan a folder
.\smoky-cli.exe scan D:\file.exe --quarantine  # and isolate what's found
```

> [!IMPORTANT]
> Run triage as administrator: without it some processes, services, tasks, the DNS cache, the security log, other users' autoruns and Defender exclusions aren't visible.

### 📁 Where data lives

Reports, `baseline.json`, the signature database, Sigma rules and quarantine are kept in:

- the folder next to the exe, if there is a `portable` file next to it (the portable build has one, so it works from a USB stick);
- `%LOCALAPPDATA%\smoky` otherwise;
- `SMOKY_DATA_DIR` overrides both.

Triage with administrator rights keeps `baseline.json` and `fim.json` in `state\` next to the exe in Program Files and takes `rules.toml` only from there: files in `%LOCALAPPDATA%` can be changed by any program running as you. From a portable copy it falls back to the data folder and says so in the report.

## 🛠️ Building from source

You need Rust stable (MSVC) and Node.js 20+ for the app:

```powershell
# CLI from source
cargo run --release -p smoky-cli -- triage

# the app in dev mode (hot reload)
cd apps\smoky-ui
npm install
npm run tauri dev

# portable build into dist\smoky-portable\
pwsh -File .\scripts\build-portable.ps1
```

Analysis doesn't depend on Windows, so tests also run on Linux (`cargo test --workspace --exclude smoky-ui`); data collection is Windows-only.

| Crate | What it does |
|---|---|
| `crates/smoky-core` | Types: finding, report, rules, system snapshot; entropy, `.lnk` and Mark of the Web parsing, secret masking |
| `crates/smoky-collectors` | Windows data collection: processes, network, registry, tasks, signatures, DNS, logs, drivers, browsers, USB drives |
| `crates/smoky-analysis` | Snapshot analysis: process scoring, persistence checks, threat intel, coverage, MITRE ATT&CK, Sigma findings |
| `crates/smoky-sigma` | Sigma rules: converter to tau-engine, log source mapping, matching events |
| `crates/smoky-scanner` | File scanner: YARA-X, signature databases, PE/script/archive heuristics, clean-file cache, quarantine, ClamAV (built-in engine and clamd), IOC feeds, Sigma rule updates |
| `crates/smoky-app` | Shared logic of the CLI and the app: triage, scan, reports, data paths, settings, MCP server |
| `apps/smoky-cli` | Command line |
| `apps/smoky-ui` | Desktop app: Tauri 2 + React |

## 📜 Rules

Detection rules live in [`rules/default.toml`](rules/default.toml) and are built into the binary. To change them, put your own `rules.toml` in the data folder or pass `--rules path`; triage with administrator rights only takes `rules.toml` from next to the exe. A starting point:

```powershell
.\smoky-cli.exe dump-rules > rules.toml
```

- **Your own programs** that shouldn't be analyzed (VPN client, your tools) go to `processes.user_whitelist`.
- **Your own scheduled tasks** go to `persistence.task_whitelist`.
- **Trusted launcher applications** go to `processes.trusted_launchers`.
- **MITRE rules** are data (`[[mitre]]` with `when` conditions): new techniques are added without code changes.

### 🤝 Community rules

[`rules/community/`](rules/community/) holds smoky's own rules for what users report: YARA and Sigma rules for misses of the downloaded packs, and `false-positives.toml` with the pack rules to ignore (a YARA rule for given files or everywhere, a Sigma rule by id). They are built into smoky and change only with a release; ignored matches still show up as one INFO line with the list, so a wrong entry can't hide a threat unnoticed. Report through the [false positive](https://github.com/digital-bombyx/smoky/issues/new?template=false-positive.yml) or [missed detection](https://github.com/digital-bombyx/smoky/issues/new?template=missed-detection.yml) form; in the app, "Report a false positive" on a finding opens the first one with the smoky version, the rule and the file hash filled in (no paths or names). How to write a rule: [`rules/community/README.md`](rules/community/README.md).

## 🗺️ Roadmap

- **More languages.** smoky speaks English and Russian for now. Translations are welcome as pull requests: the app's texts, including the "what is it / what to do" explanations for every finding, are in [`apps/smoky-ui/src/i18n.tsx`](apps/smoky-ui/src/i18n.tsx), and a translated README is welcome too (there is already a [Chinese one](README.zh-CN.md)). Not sure where to start? Open an issue and we'll help.

Taking on a roadmap item, or already working on one? Open an issue for it (see [CONTRIBUTING.md](CONTRIBUTING.md#working-on-something-from-the-roadmap)), so others can see it's taken.

### ⏳ Waiting on others

These don't depend on code: they wait for someone else's decision.

- **Code signing.** SignPath Foundation declined for now: it signs projects that already have wide public recognition, and invited us to apply again later. Stars, forks, mentions and articles about smoky help with exactly that. See [CODE_SIGNING.md](CODE_SIGNING.md).
- **winget** (`winget install smoky`): the manifest is submitted and waits for review by the winget-pkgs maintainers.

## 🙏 Acknowledgements

- **[MITRE ATT&CK](https://attack.mitre.org/)** — the technique taxonomy findings are mapped to.
- **[LOLBAS](https://lolbas-project.github.io/)** — the list of system binaries abused by attackers.
- **[YARA-X](https://github.com/VirusTotal/yara-x)** (VirusTotal, BSD-3-Clause) — the signature engine of the file scanner.
- **[SigmaHQ](https://github.com/SigmaHQ/sigma)** — detection rules for event logs (Detection Rule License 1.1); downloaded by `update-sigma`, not part of the repository. **[Chainsaw](https://github.com/WithSecureLabs/chainsaw)** (WithSecure Labs, GPL-3.0) — the Sigma-to-tau converter smoky's is adapted from, and **[tau-engine](https://github.com/countercept/tau-engine)** (MIT) — the rule engine.
- **[YARA Forge](https://github.com/YARAHQ/yara-forge)** (YARAHQ) — curated YARA rule packages; they are downloaded by `update-rules` and are not part of the repository, every rule keeps its author's license.
- **[ClamAV](https://www.clamav.net)** (Cisco Talos, GPL-2.0) — the optional second engine. The installer and the portable build ship its unmodified `clamd` and `freshclam` next to smoky; smoky runs them as separate programs and doesn't link libclamav (see `NOTICE`).
- **[MalwareBazaar](https://bazaar.abuse.ch)** (abuse.ch) and **[VirusTotal](https://www.virustotal.com)** — hash reputation with the user's own keys.
- **[ThreatFox](https://threatfox.abuse.ch)** and **[Feodo Tracker](https://feodotracker.abuse.ch)** (abuse.ch) — botnet C2 indicators, downloaded by `update-ioc`.
- **[Wazuh](https://wazuh.com)** — the idea of file integrity monitoring between runs.
- **[goblin](https://github.com/m4b/goblin)** (MIT) — PE parsing for the static file heuristics.
- **[Ringeris](https://github.com/mel0k1/ringeris)** by mel0k1 (GPL-3.0) — the design of the built-in ClamAV signature engine (reading CVD containers, size-checked hashes, a prefilter on fixed pattern bytes). The code was written anew with fixes: the `.mdb` field order, rejecting patterns it can't match exactly instead of loosening them, no byte-by-byte brute force.
- Ideas for the PE, archive and autorun heuristics came from reviewing other open-source antiviruses; no code was copied: [wenle-edr](https://github.com/Find-Vulnerabilities/wenle-edr) (combinations of imports, archive budgets, signatures not excusing named detections), [C.U.R.E](https://github.com/MadB0i/C.U.R.E) (no signature discount for attack-style command lines), [aegis-antivirus](https://github.com/rounak1434/aegis-antivirus) and [HispanShield](https://github.com/murdok1982/HispanShield-antivirus-for-Windows) (double extensions), [Heretic Antivirus](https://github.com/mariuszasadnii8-cmd/Heretic-Antivirus) (packer sections, autoruns pointing to missing files), [Amaru](https://github.com/CripterHack/Amaru) (static PE checks), wenle-edr (weighted script indicators), [InsiEDR](https://github.com/soms36-DefSec/InsiEDR_agent) (autoruns of all users, kernel drivers against LOLDrivers, masking secrets), [Vigil](https://github.com/RYFTENIUS/Vigil) (browser credential files held by other processes), C.U.R.E (coverage status per source).
- Ideas from other open-source scanners, no code copied: **[Loki-RS](https://github.com/Neo23x0/Loki-RS)** by Florian Roth and contributors (GPL-3.0), **[Raspirus](https://github.com/Raspirus/raspirus)** (GPL-3.0), **[ClamUI](https://github.com/linx-systems/clamui)** by Linx Systems (MIT) and **[FastFinder](https://github.com/codeyourweb/fastfinder)** by codeyourweb (AGPL-3.0).
- **[LOLDrivers](https://www.loldrivers.io)** (MagicSword) — the list of vulnerable and malicious drivers, downloaded by `update-ioc`.
- Crates **[sysinfo](https://github.com/GuillaumeGomez/sysinfo)**, **[netstat2](https://github.com/ohadravid/netstat2-rs)**, **[winreg](https://github.com/gentoo90/winreg-rs)**, **[wmi](https://github.com/ohadravid/wmi-rs)** and **[windows-rs](https://github.com/microsoft/windows-rs)** — Windows data collection.

## 🤝 Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for building, checks and guidelines, [SECURITY.md](SECURITY.md) for reporting vulnerabilities privately, and [CHANGELOG.md](CHANGELOG.md) for what changed between versions.

## ⚖️ License

[GPL-3.0](LICENSE) with additional terms under section 7 ([NOTICE](NOTICE)):

- every copy and derivative keeps the NOTICE file and the copyright;
- if the program shows author information in its UI ("About", settings), it must include the line "Based on smoky by digital-bombyx" with a link to the repository;
- modified versions are marked as different from the original (another name or a version suffix).

Forks and derivative works stay open under GPL-3.0.
