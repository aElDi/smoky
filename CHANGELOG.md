# Changelog

All notable changes to smoky are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- Refreshed the app icon and desktop interface. Settings and advanced diagnostic tools now expand in place. Overview now groups the latest system and file results, distinguishes warnings from alerts, and keeps rule updates in expandable rows. Both checks and individual reports remain accessible from Overview.

## [0.4.0] — 2026-12-17

### Added

- Community rules: `rules/community/` holds smoky's own YARA rules (files and process memory) and Sigma rules (event logs) for misses users report, and `false-positives.toml` with rules of the downloaded packs (YARA Forge, SigmaHQ, ClamAV) to ignore: a YARA or ClamAV rule for given file hashes or everywhere, a Sigma rule by id. They are built into smoky and change only with a release. Ignored matches show up as one INFO finding with the list. `cargo test` checks every rule and entry. New issue forms for false positives and missed detections; findings from rules have a "Report a false positive" button that opens the form with the smoky version, the rule and the file hash filled in, without paths or names. (#58)
- Scheduled check: Settings → Scheduled check creates a Windows scheduled task that runs a quiet system check once a week or every day, on the day and at the time you choose. A Windows notification appears only for ALERTs that the previous system check didn't have and that aren't trusted; clicking it opens the report. The task runs as the user who turned it on, with their highest rights and only while they are signed in (no stored password); a missed check runs later, but not earlier than 10 minutes after sign-in, at low priority and for at most 2 hours. Turning it on, changing or off asks for administrator rights once; settings show the last run. Only a copy installed in Program Files offers it: a task with administrator rights must not start a `smoky.exe` from a user-writable folder, which the portable copy and installations into other folders (such as `D:\smoky`) usually are. Uninstalling removes the task. (#56)
- Self-check: every system check verifies smoky itself. Its own files are compared with `smoky-<version>-files.sha256`, a new release asset with the hashes of every file the installer and the portable zip put on disk (downloaded once per version when update checks are on, or by `smoky-cli self-check`); a changed file is an ALERT. The downloaded rules (YARA, Sigma, abuse.ch feeds, ClamAV database) are compared with a snapshot from the previous check; a package that disappeared, changed without an update or shrank by more than half in an update is a WARN. For the installed copy the snapshot is kept in `state\` in Program Files, out of reach of malware without administrator rights. New command: `smoky-cli self-check [--offline]`. Copies built from source skip the file part: only releases publish the hashes. (#54)
- Export for a specialist: one zip to send to whoever helps you, made on the System check page ("Export for a specialist") or with `smoky-cli export --out <file.zip> [--days N]`. It holds the latest system check report (`report.html` and `scan.json`), the event logs of the last 7 days by default (Security, System, Application, PowerShell, Defender, Task Scheduler, Sysmon and a few more) as `.evtx` files, `baseline.json` with the full list of autoruns, services, scheduled tasks, administrators and firewall rules from the last check, `file-hashes.csv` with the SHA-256, size and signer of the files named in WARN and ALERT findings, `manifest.json` with what was and wasn't collected, and `SHA256SUMS.txt` for `sha256sum -c`. In the app only the log export runs with administrator rights (through UAC); the window checks the hash of every exported log while packing it. Nothing is uploaded, and the MCP server can't make an export. (#52)

### Security

- "Trust" on a finding that lists several items (suspicious services, non-standard scheduled tasks and the like) trusted the whole group, and because the count in the message was ignored, it also hid items found later: trusting one Focusrite service would have hidden a new malicious service too. Now each item has its own "Trust" button, keyed by the item itself (its name, path, command line and so on, but not its state or PID), and "Trust all" trusts only the items listed. A partly trusted finding shows the remaining items with the count updated; the trusted ones move to "Hidden trusted" and to the trusted section of the HTML report. Old trust entries for whole groups no longer hide anything, so such findings show up again once: trust the items you know.

### Changed

- "Nothing found" and "all clear" information (No suspicious services found, No active BITS jobs, RDP is disabled, Startup folders are empty and the like) is shown at the end of the findings list and of the HTML report, after the information that says something. Older reports are shown the same way.

## [0.3.0] — 2026-12-14

### Added

- The app checks for a new smoky version: once a day while it is open (on by default, can be turned off in About → Updates) and with the "Check for updates" button. It only asks the GitHub API for the latest release; when it is newer, "Version X is available" shows under About in the menu, and About links to the release on GitHub. Nothing is downloaded or installed by itself. The proxy from Settings is used.
- Sigma correlations: findings from a combination of events over time rather than one event. smoky ships eight correlation rules: password guessing and a successful logon after it (ALERT), password spraying, a new account added to Administrators, a short-lived account, a service installed and then the Security log cleared (ALERT), a Defender detection followed by real-time protection turned off, and a scheduled task created and deleted within minutes. The engine supports the Sigma correlation specification (`event_count`, `value_count`, `temporal`, `temporal_ordered`, `group-by`, `aliases` and chained correlations), so SigmaHQ correlation rules will work too once the downloaded package has them. They run during the system check and on `.evtx` files.

- `.evtx` files are checked with the Sigma rules: logs copied from another computer or archived logs of this one. Every event of each file is read, without the 7-day window, and no administrator rights are needed. In the app it's the new "Event logs from another computer" card on the System check page; on the command line, `smoky-cli logs <files and folders>`. Reports of this kind (`Log_Scan_…`) show up in Reports and in the MCP server's `list_reports`.
- Settings → Windows logging turns on the logging that some Sigma rules need: process creation auditing (event 4688) with command lines, PowerShell script block logging (4104) and scheduled task auditing (4698/4699). It asks for administrator rights through UAC, shows what is on, and saves the previous settings so that "Revert" restores exactly them. The Sigma summary finding points there when something isn't logged.

- Triage reports threats Defender is set to allow ("Allow on device", or the same setting made by malware with administrator rights, or by group policy). Such a rule lets through every file Defender detects under that name, not just one. Malware names (Trojan, PWS, Backdoor, Ransom and so on) are an ALERT, other names and unnamed IDs a WARN. New allowed threats also show up in "what changed since last time". The registry key is read without administrator rights; threat names need them.

### Fixed

- The TrustedInstaller service (`C:\Windows\servicing\TrustedInstaller.exe`) is no longer reported as suspicious: `C:\Windows\servicing` counts as a protected folder.
- "What changed since last time" no longer lists every per-user service (`CDPUserSvc_9aec1` and the like) as removed and added again after a reboot: their random suffix is ignored. Older baselines are compared the same way.

## [0.2.0] — 2026-12-13

### Security

- MCP server: data from the scanned machine is now treated as untrusted, against prompt injection through malicious artifacts. The server instructions and every tool result say that file names, command lines, registry values and rule descriptions are evidence, not instructions. Invisible and text-direction characters (RLO, zero-width, Unicode tags, control characters) are shown as `[U+XXXX]`, and strings longer than 2,000 characters are cut. Thanks to [@tariq-parlup.bsky.social](https://bsky.app/profile/tariq-parlup.bsky.social) for suggesting it.
- MCP server: `lookup_hashes` is limited to 10 calls per session, so a looping assistant or an injected instruction can't use up the user's VirusTotal or MalwareBazaar quota.

### Added

- Event logs are checked with [SigmaHQ](https://github.com/SigmaHQ/sigma) rules. `update-sigma` (or the new card on the Overview page) downloads the Core package, about 1,100 high and critical rules for Windows, with the SHA-256 checked against the release. Triage then reads the logs these rules need over the last 7 days and reports every matched rule as a finding in "Event Logs (Sigma)": critical is ALERT, high is WARN, with the rule's id, authors, description, known false positives and up to 20 events (passwords in command lines masked). A summary finding says how many events were read, which logs need administrator rights and what the logs don't record (no Sysmon and no event 4688, PowerShell script block logging off). The rule converter is adapted from Chainsaw (GPL-3.0), rules run on tau-engine. `[sigma]` in the rules file sets `window_days` and `skip_ids`; `--no-sigma` skips the step.
- New triage check "AI Manipulation": text addressed to an AI assistant ("ignore previous instructions", "note to AI agents", chat markup like `<|im_start|>` or `[INST]`, "do not report") in process command lines, autoruns, scheduled tasks, services, WMI, startup and USB shortcuts, browser extension names, BITS jobs and Defender exclusions is a WARN. Normal programs don't talk to AI, so the attempt itself is suspicious. The pattern is `patterns.ai_instruction` in the rules.
- Reports can be saved as HTML (Reports → open a report → Save as HTML), to send to someone who will help. One self-contained file in the app's language: summary and system details, alerts and warnings with "what is it" and "what to do", MITRE links, technical details folded away, information and trusted findings collapsed. No scripts and a strict Content Security Policy; everything from the scanned machine is escaped, and hidden characters such as right-to-left override are shown as `[U+XXXX]`. Light and dark themes, printable.

### Fixed

- The .NET Framework services `FontCache3.0.0.0` (WPF) and `NetTcpPortSharing` are no longer reported as suspicious: `C:\Windows\Microsoft.NET\Framework*` now counts as a protected folder, except `Temporary ASP.NET Files`.

## [0.1.0] — 2026-12-08

The first release.

### System triage

`smoky-cli triage` and the System check page. Ported from the IRScout incident-response script and extended.

- Processes, network connections and persistence: Run keys (for every signed-in user, with the time the key last changed), services, scheduled tasks, WMI, BITS, IFEO including Application Verifier DLLs and SilentProcessExit monitoring.
- DNS cache, Prefetch, event logs, RDP, local admins, firewall.
- Defender state: exclusions, tamper protection, real-time protection, signature age.
- MITRE ATT&CK rules defined as data in `rules/default.toml`, with technique names shown in the app.
- Autorun targets that no longer exist on disk; a missing target in a folder the user can write to is a warning (T1574).
- Browser extensions in every profile of Chrome, Edge, Brave, Vivaldi, Yandex Browser and Firefox, plus force-install policies. Extensions from outside the store with risky permissions, unsigned Firefox add-ons and policy installs from third-party URLs are flagged (T1176).
- Loaded kernel drivers checked against LOLDrivers (bring-your-own-vulnerable-driver).
- Infostealer behaviour: another process holding browser passwords or cookies open, found through Restart Manager.
- Shortcuts (`.lnk`) are parsed per MS-SHLLINK. A shortcut in autostart that runs an interpreter in a minimised window is a warning. Run keys and Startup folders pointing to a file downloaded from the internet (Mark of the Web) are a warning that shows the download URL.
- Removable drives: `autorun.inf` with a command, shortcut worms in the root, hidden folders. A shortcut that runs a proxy binary on a file from a hidden folder is an alert.
- Offline abuse.ch indicators (ThreatFox and Feodo Tracker), downloaded with `smoky-cli update-ioc`. A connection to a listed address and port is an alert, another port or a listed domain in the DNS cache is a warning.
- Secrets in command lines are masked in reports.
- A coverage report shows which sources were checked fully, partly or not at all.
- A diff against the previous run (`baseline.json`) and file integrity monitoring of system binaries, drivers and `hosts` (`fim.json`).
- YARA scanning of the executable memory of running processes.
- The check can be cancelled, and it ends with a verdict and what to do next.

### File scanner

- YARA-X with the YARA Forge packages (core, extended, full) and your own `.yar` rules. The rules are stored encoded on disk, the app reminds you when they are stale, and updates are verified by SHA-256, refuse to roll back to an older package and skip the download when the installed version is current.
- Heuristics:
  - static PE analysis (packer sections, W+X, entry point outside code, code and overlay entropy without a signature, tiny or suspicious import sets); a finding needs several signs, stays at warning level, and a valid signature lowers it to info;
  - scripts: PowerShell, JScript, VBScript and cmd, including UTF-16 files;
  - double extensions and RLO characters in file names;
  - LOLBins with a URL or network share, which a signature does not lower;
  - shortcuts, including those inside archives.
- ZIP contents are checked in memory within limits on depth, entries, size and compression ratio. Whatever wasn't checked is listed as skipped, and a finding names the archive and the entry inside it.
- A found file shows where it was downloaded from (Zone.Identifier).
- Clean files are cached between scans and aren't read again while the file, the rules and the settings stay the same. `--no-cache` turns this off.
- Quarantine stores files in altered form, with restore (also to another path) and delete.
- Trusted files: mark a false positive and it stays out of reports and quarantine.
- Optional hash reputation through MalwareBazaar and VirusTotal, using your own keys. On Windows the keys are encrypted with DPAPI and the window only sees the last four characters.

### ClamAV

- ClamAV ships with smoky. The installer and the portable build include unmodified `clamd` and `freshclam` (ClamAV 1.5.5, SHA-256 pinned) in `clamav\`. The signature database (~110 MB) isn't shipped: you download it from Settings → ClamAV or with `smoky-cli update-clamav`.
- Files are scanned through `clamd` on 127.0.0.1, so the database loads once per scan. `clamd` stops when the scan ends. Your own `clamscan.exe` still works when you give its path.
- A built-in ClamAV signature engine in Rust ("Fast mode" in Settings, or `smoky-cli scan --clamav-builtin`). It reads the freshclam database (file and PE-section hashes, `.ndb` byte patterns, `.fp`/`.sfp`/`.ign2` allow lists) and scans in the same pass as YARA, archives included. It falls back to `clamd` if the database doesn't load. Its design follows Ringeris; the code is new.

### Desktop app

- Tauri 2 + React, in English and Russian.
- Overview, System check, File scan, Quarantine, Reports, Settings and About pages.
- The window runs without administrator rights; triage elevates through UAC.
- Interrupted scans no longer look clean, already quarantined files are marked, restore asks for confirmation, and findings explain what they are and what to do.
- Settings save automatically. Reports can be searched, filtered and deleted. Numbers, sizes and dates follow the locale.
- Keyboard access: real buttons, ARIA states, visible focus, progress bars.
- Severity badges carry icons (alert, warning, info, quarantined), so they read without colour.
- Proxy setting (Settings → Network) for YARA Forge, ClamAV, abuse.ch and hash lookups: `http`, `https`, `socks4` and `socks5`. When it's empty, the Windows system proxy is used.

### Integration and packaging

- Explorer menu "Scan with smoky" on files, folders and drives.
- NSIS installer for all users in `Program Files\smoky`, and a portable build that keeps its data next to the exe.
- MCP server (`smoky.exe --mcp`). Claude Desktop and Claude Code get read-only access to reports, quarantine and file scans. One checkbox in Settings connects both.
- `CONTRIBUTING.md`, `SECURITY.md` and this changelog.

### Security

- Hardened elevated mode: state and rules live next to the exe, the named pipe checks the client PID, reports carry a SHA-256, installs are per-machine.
- Quarantine works through a single file handle and expands 8.3 short names before checking the final path.
- Rule updates are integrity-checked, MCP responses are size-limited, and state files are written atomically.

[Unreleased]: https://github.com/digital-bombyx/smoky/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/digital-bombyx/smoky/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/digital-bombyx/smoky/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/digital-bombyx/smoky/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/digital-bombyx/smoky/releases/tag/v0.1.0
