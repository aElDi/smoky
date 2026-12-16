// Локализация: русский и английский, выбор сохраняется. Здесь же перевод
// того, что приходит с бэкенда: коды ошибок, категории находок, шаги
// триажа, названия техник MITRE.
import { createContext, useContext, useState, type ReactNode } from "react";

export type Lang = "en" | "ru";

const en = {
  "nav.overview": "Overview",
  "nav.triage": "System check",
  "nav.scan": "File scan",
  "nav.quarantine": "Quarantine",
  "nav.reports": "Reports",
  "nav.settings": "Settings",
  "nav.about": "About",
  "nav.main": "Main menu",

  "admin.yes": "Administrator",

  "win.minimize": "Minimize",
  "win.maximize": "Maximize",
  "win.close": "Close",

  "sev.ALERT": "Alert",
  "sev.WARN": "Warning",
  "sev.INFO": "Info",

  "overview.title": "Overview",
  "overview.subtitle": "Check the system and files whenever you need. Always-on protection stays with Microsoft Defender.",
  "overview.triage.title": "System check",
  "overview.triage.text": "Looks for suspicious programs, unusual autostart entries and disabled protection. Takes about a minute.",
  "overview.scan.title": "File scan",
  "overview.scan.text": "Checks the files and folders you choose against a database of known malware.",
  "overview.lastTriage": "Last system check",
  "overview.lastScan": "Last file scan",
  "overview.never": "Never run",
  "overview.db": "YARA rules (YARA Forge)",
  "overview.quarantine": "Quarantine",
  "overview.open": "Open",
  "overview.run": "Run check",
  "overview.openReport": "Open report",
  "overview.statusOk": "No problems found",
  "overview.statusOkText": "The latest checks found nothing serious.",
  "overview.statusAttention": "Needs attention",
  "overview.statusAttentionText": "The latest check found threats. Open the report to see what to do.",
  "overview.statusUnknown": "Not checked yet",
  "overview.statusUnknownText": "Run a system check to see the state of this computer.",
  "overview.statusDb": "The YARA rule database is out of date: file scans may miss new threats.",

  "db.builtin": "Not downloaded: built-in rules only",
  "db.rules": "rules",
  "db.downloaded": "Downloaded {date} ({days})",
  "db.today": "today",
  "db.daysAgo": "{n} {days} ago",
  "db.staleMissing": "The YARA rule database isn't downloaded: only the built-in rules work.",
  "db.staleOld": "The YARA rule database was downloaded {n} {days} ago. YARA Forge has probably released a newer one.",
  "db.updateNow": "Update",
  "db.update": "Update YARA rules",
  "db.updating": "Updating…",
  "db.loading": "Loading database…",
  "db.package": "Rule set",
  "db.core": "core: fewer false positives",
  "db.extended": "extended: more rules",
  "db.full": "full: all rules, more noise",
  "db.sigma": "Sigma rules",
  "db.sigmaHint": "SigmaHQ Core rules for checking Windows event logs.",
  "db.sigmaNone": "Not downloaded",
  "db.sigmaFiles": "{n} rules · downloaded {date}",
  "db.sigmaUpdate": "Update",
  "db.sigmaFresh": "Already up to date.",
  "db.sigmaUpdated": "Sigma rules updated.",

  "rep.check": "Check hashes online",
  "rep.again": "Check again",
  "rep.privacy": "Only SHA-256 is sent, the files stay here.",
  "rep.noKeys": "Add a free MalwareBazaar or VirusTotal key to check the hashes of what was found online.",
  "rep.noKeysLink": "Open settings",
  "rep.clean": "no antivirus considers it malicious",
  "rep.notFound": "unknown hash",
  "rep.firstSeen": "first seen",
  "rep.open": "Open the service page",
  "rep.badKey": "{service}: the key was rejected",
  "rep.rateLimit": "{service}: request limit reached, try later",

  "triage.title": "System check",
  "triage.subtitle": "Checks running programs, autostart, network and Windows protection settings. Takes about a minute.",
  "triage.run": "Start check",
  "triage.running": "Checking…",
  "triage.cancel": "Cancel",
  "triage.cancelling": "Cancelling…",
  "triage.uac": "Windows will ask for administrator rights: without them the check can't see every process, service and the security log.",
  "triage.noBaseline": "Don't compare with the previous check",
  "triage.noBaselineHint": "Skips the report of what changed since last time, including the integrity check of system files.",
  "triage.step": "Step {step} of {total}: {what}",
  "triage.verdictClean": "No serious problems found",
  "triage.verdictBad": "Found {parts}",
  "triage.todoAlert": "What to do: open each alert below, it explains what was found and what to do. If you don't recognise a program, scan its file and check it online.",
  "triage.todoWarn": "What to do: look through the warnings below. They are not necessarily threats, but are worth checking.",
  "triage.todoClean": "Nothing to do. Informational entries below are for reference.",
  "logs.title": "Event logs from another computer",
  "logs.text": "Check .evtx files with the Sigma rules: logs copied from a computer you are helping, or archived logs of this one. All events of each file are read, without the 7-day window. Administrator rights are not needed.",
  "logs.files": "Choose .evtx files",
  "logs.folder": "Choose a folder",
  "logs.running": "Reading logs…",
  "logs.step": "File {step} of {total}: {what}",
  "logs.howto": "How to copy the logs: on that computer, as administrator, run wevtutil epl Security Security.evtx (and the same for System, Microsoft-Windows-PowerShell/Operational and others), or copy them from C:\\Windows\\System32\\winevt\\Logs.",
  "logs.done": "Saved to Reports.",

  "export.title": "Export for a specialist",
  "export.text": "Collects one zip for the person helping you: the latest system check report (HTML and JSON), event logs, and SHA-256 and signatures of the files named in the findings. Nothing is uploaded: you send the file yourself.",
  "export.privacy": "The archive contains the computer name, user names, file paths, command lines and event logs. Send it only to someone you trust.",
  "export.days": "Event logs for",
  "export.days1": "the last day",
  "export.days7": "the last 7 days",
  "export.days30": "the last 30 days",
  "export.daysAll": "all time",
  "export.run": "Create archive…",
  "export.running": "Creating archive…",
  "export.noReport": "There is no system check report yet: the archive will only have the event logs. Run the check first for a full export.",
  "export.reportFrom": "Report: system check of {date}.",
  "export.uac": "Windows will ask for administrator rights to export the Security log.",
  "export.step": "Step {step} of {total}: {what}",
  "export.stepReport": "Report",
  "export.stepHashes": "File hashes",
  "export.stepArchive": "Packing the archive",
  "export.done": "Archive saved: {path} ({size}).",
  "export.show": "Show in folder",
  "export.missing": "Not on this computer: {0}.",
  "export.denied": "Not exported, administrator rights needed: {0}.",
  "export.failed": "Couldn't export: {0}.",

  "scan.title": "File scan",
  "scan.subtitle": "Pick files or folders, or drop them onto the window.",
  "scan.addFiles": "Add files",
  "scan.addFolder": "Add folder",
  "scan.clear": "Clear",
  "scan.start": "Start scan",
  "scan.cancel": "Cancel",
  "scan.cancelling": "Cancelling…",
  "scan.quarantine": "Move files with an alert to quarantine",
  "scan.empty": "Drag files and folders here or use the buttons above",
  "scan.dropAdmin": "Windows blocks dragging from Explorer into a program running as administrator, so use the buttons.",
  "scan.drop": "Drop files here",
  "scan.dropBusy": "Wait for the scan to finish before adding files.",
  "scan.remove": "Remove from list",
  "scan.stage": "Stage {n} of {total}: {engine}",
  "scan.elapsed": "elapsed {time}",
  "scan.clamLoading": "ClamAV is loading its database…",
  "scan.scanned": "Scanned {n} {files} · {size}",
  "scan.skipped": "skipped {n}",
  "scan.skippedTitle": "Skipped files",
  "scan.cancelledTitle": "Scan interrupted",
  "scan.cancelledText": "Only part of the files was checked ({done} of {total}). The result says nothing about the rest.",
  "scan.cancelledTextNoTotal": "Only part of the files was checked. The result says nothing about the rest.",
  "scan.clean": "No threats found",
  "scan.builtinOnly": "Checked with built-in rules only: the YARA rule database isn't downloaded, so most malware won't be detected.",
  "scan.found": "Found {parts}",
  "scan.movedPart": "{n} moved to quarantine",
  "scan.warnNote": "Warnings often fire on legitimate tools (admin utilities, packers). A false positive is possible: check the hash online if unsure.",
  "scan.toQuarantine": "Quarantine",
  "scan.quarantined": "In quarantine",
  "scan.openQuarantine": "Open quarantine",
  "scan.signedBy": "Signed by",
  "scan.unsigned": "Not signed",
  "scan.fromInternet": "Downloaded from the internet",
  "scan.openFolder": "Show in folder",
  "scan.copyHash": "Copy SHA-256",
  "scan.copied": "Copied",
  "scan.score": "Rule confidence, 0–100",
  "scan.heuristic": "Heuristic",
  "scan.inArchive": "inside the archive:",
  "scan.messages": "Scan log",
  "scan.trustedSkipped": "{n} trusted file(s) were not reported.",
  "scan.movedToQ": "{path} was moved to quarantine",
  "scan.qFailed": "Couldn't quarantine {path}: {error}",

  "findings.empty": "No findings",
  "findings.filterAll": "All",
  "findings.filters": "Filter by level",
  "findings.showReport": "Show report file",
  "findings.what": "What is it",
  "findings.todo": "What to do",
  "findings.reportFp": "Report a false positive",
  "findings.reportFpHint": "Opens a form on GitHub with the smoky version, the rule and the file hash filled in. No paths or names are included; you review and send it yourself.",
  "findings.tech": "Technical details",
  "findings.trust": "Trust",
  "findings.trustHint": "Hide this finding in future checks. You can undo it in Settings → Trusted.",
  "findings.untrust": "Don't trust",
  "findings.items": "Items of this finding",
  "findings.trustItemHint": "Hide only this item in future checks. If its path or command line changes, it shows up again.",
  "findings.trustAll": "Trust all",
  "findings.untrustAll": "Don't trust any",
  "findings.trustAllHint": "Trust every item listed above. New items found later are still shown.",
  "findings.trustedHidden": "Hidden trusted: {n}",
  "findings.showTrusted": "show",
  "findings.hideTrusted": "hide",
  "findings.mitre": "MITRE ATT&CK technique",

  "q.title": "Quarantine",
  "q.subtitle": "Isolated files are stored altered so they can't be run by accident.",
  "q.loading": "Loading…",
  "q.empty": "Quarantine is empty",
  "q.restore": "Restore",
  "q.restoreAs": "Restore as…",
  "q.delete": "Delete",
  "q.restored": "Restored to {path}",
  "q.deleted": "Deleted permanently",
  "q.confirmRestoreTitle": "Restore a file smoky considers a threat?",
  "q.confirmRestoreText": "The file will return to {path} and can run again. Restore only if you are sure it is a false positive.",
  "q.confirmRestoreRules": "Detected as: {rules}",
  "q.checkVt": "Check the hash on VirusTotal",
  "q.confirmRestore": "Restore",
  "q.confirmDeleteTitle": "Delete the file permanently?",
  "q.confirmDeleteText": "{path} will be deleted. This can't be undone.",
  "q.confirmDelete": "Delete permanently",
  "q.existsTitle": "A file with this name already exists",
  "q.existsText": "{path} already exists. Choose another place to restore the file to.",

  "reports.title": "Reports",
  "reports.subtitle": "Every check is saved and can be opened later.",
  "reports.loading": "Loading…",
  "reports.empty": "No reports yet",
  "reports.triage": "System check",
  "reports.fileScan": "File scan",
  "reports.logScan": "Event log files",
  "reports.back": "Back to list",
  "reports.search": "Search reports",
  "reports.all": "All",
  "reports.delete": "Delete report",
  "reports.confirmDeleteTitle": "Delete this report?",
  "reports.confirmDeleteText": "The report file will be deleted. This can't be undone.",
  "reports.nothing": "Nothing found",
  "reports.clean": "no problems",
  "reports.saveHtml": "Save as HTML",
  "reports.saveHtmlHint": "One file that opens in any browser, easy to send. It contains the computer name, user names, paths and command lines: send it only to someone you trust.",
  "reports.savedHtml": "Saved",
  "html.title": "smoky report",
  "html.intro": "smoky is a free, open-source antivirus and system check for Windows. Findings are hints for a person to check, not verdicts: a warning means \"look at this\", not \"this is a virus\".",
  "html.date": "Date",
  "html.computer": "Computer",
  "html.windows": "Windows",
  "html.user": "User",
  "html.admin": "Administrator rights",
  "html.yes": "yes",
  "html.no": "no — part of the system was not visible",
  "html.targets": "What was scanned",
  "html.ALERT": "Alerts",
  "html.WARN": "Warnings",
  "html.INFO": "Information",
  "html.clean": "No problems found.",
  "html.trusted": "Marked as trusted by the user",
  "html.privacy": "This report contains the computer name, user names, file paths and command lines. Passwords and tokens in command lines are masked. Hidden characters are shown as [U+XXXX].",
  "html.made": "Made with smoky {v}",

  "settings.title": "Settings",
  "settings.subtitle": "Changes are saved immediately.",
  "settings.general": "General",
  "settings.online": "Online check",
  "settings.clamav": "ClamAV",
  "settings.schedule": "Scheduled check",
  "settings.scheduleHint": "A quiet system check in the background, so that \"what changed since last time\", file integrity and the self-check stay current. You get a Windows notification only when it finds a new ALERT; otherwise the report just appears in Reports. A check that was missed because the computer was off runs later, but not earlier than 10 minutes after you sign in.",
  "settings.schedulePortable": "Only the installed copy of smoky can run on a schedule: a task with administrator rights that starts smoky.exe from a folder any program can write to would let malware replace it and get administrator rights.",
  "settings.scheduleUnprotected": "smoky is installed in {dir}, outside Program Files. Programs without administrator rights can usually write to such a folder (on a second drive, for example, all signed-in users can), so a task with administrator rights that starts smoky.exe from it would let malware replace it and get administrator rights. To use the scheduled check, reinstall smoky into the default folder, C:\\Program Files\\smoky.",
  "settings.scheduleOn": "On: {when}.",
  "settings.scheduleOff": "Off.",
  "settings.scheduleWhenWeekly": "every {day} at {time}",
  "settings.scheduleWhenDaily": "every day at {time}",
  "settings.scheduleFrequency": "How often",
  "settings.scheduleWeekly": "Once a week",
  "settings.scheduleDaily": "Every day",
  "settings.scheduleDay": "Day",
  "settings.scheduleHour": "Hour",
  "settings.scheduleMinute": "Minute",
  "settings.scheduleEnable": "Turn on",
  "settings.scheduleSave": "Save schedule",
  "settings.scheduleDisable": "Turn off",
  "settings.scheduleLast": "Last scheduled check: {date}, {result}.",
  "settings.scheduleLastClean": "no new ALERTs",
  "settings.scheduleLastNew": "new ALERTs: {n}",
  "settings.scheduleLastError": "failed",
  "settings.scheduleOpen": "Open report",
  "settings.scheduleUac": "Turning it on, changing or turning it off asks for administrator rights; the checks themselves run without prompts, with administrator rights, only while you are signed in.",
  "settings.logging": "Windows logging",
  "settings.loggingHint": "By default Windows doesn't record which programs start or what PowerShell scripts do, so some Sigma rules can't match anything. smoky can turn this logging on; the previous settings are saved and \"Revert\" restores exactly them.",
  "settings.audit.process_creation": "Process creation auditing (event 4688)",
  "settings.audit.process_creationHint": "Every program start is written to the Security log.",
  "settings.audit.process_cmdline": "Command lines in event 4688",
  "settings.audit.process_cmdlineHint": "With the command line, rules can tell an ordinary start from an attack. Passwords typed on a command line end up in the log too.",
  "settings.audit.scriptblock": "PowerShell script block logging (event 4104)",
  "settings.audit.scriptblockHint": "The text of every PowerShell script, even encoded ones. Without it, only blocks PowerShell itself finds suspicious are logged.",
  "settings.audit.task_audit": "Scheduled task auditing (events 4698, 4699)",
  "settings.audit.task_auditHint": "Creating and deleting scheduled tasks, for the correlation that catches remote execution through a one-off task.",
  "settings.auditOn": "On",
  "settings.auditOff": "Off",
  "settings.auditUnknown": "Unknown",
  "settings.auditUnknownHint": "Audit policy can only be read with administrator rights: the system check shows it in the Sigma summary.",
  "settings.auditApply": "Turn on",
  "settings.auditRevert": "Revert",
  "settings.auditApplied": "Turned on by smoky on {date}.",
  "settings.auditUac": "Windows will ask for administrator rights. The Security log fills up faster: at its default 20 MB it keeps fewer days.",
  "settings.network": "Network",
  "settings.ai": "AI assistant",
  "settings.trusted": "Trusted",
  "settings.saved": "Saved",
  "settings.language": "Language",
  "settings.shell": "Explorer menu",
  "settings.shellItem": "\"Scan with smoky\" in the context menu of files and folders",
  "settings.shellOther": "The menu item launches another copy of smoky. Turn it on again to point it here.",
  "settings.shellHint": "On Windows 11 it is under \"Show more options\".",

  "settings.repHint": "Keys are free. Only SHA-256 of found files is sent. Keys are encrypted with your Windows account (DPAPI): in portable mode on another computer they need to be entered again.",
  "settings.repMb": "abuse.ch Auth-Key (MalwareBazaar, ThreatFox)",
  "settings.repVt": "VirusTotal API key",
  "settings.repGetKey": "Get a key",
  "settings.keySet": "Key set: ••••{last4}",
  "settings.keyNotSet": "Not set",
  "settings.keyShow": "Show",
  "settings.keyHide": "Hide",
  "settings.keyCheck": "Check key",
  "settings.keyChange": "Change",
  "settings.keyDelete": "Delete",
  "settings.keySave": "Save key",
  "settings.keyCancel": "Cancel",
  "settings.keyOk": "The key works",
  "settings.repAuto": "Check hashes automatically after a file scan",

  "settings.clamUse": "Also scan files with ClamAV",
  "settings.clamBuiltinEngine": "Fast mode: smoky's built-in engine instead of clamd",
  "settings.clamBuiltinEngineHint": "Checks the same files together with YARA, inside archives too, with no separate ClamAV process. Only file and PE section hashes and byte patterns are used: logical signatures, bytecode and unpackers need clamd. Uses a few hundred MB of memory during the scan.",
  "settings.clamDisabledHint": "Available once ClamAV is found.",
  "settings.clamMissing": "ClamAV not found. The installer and the portable build of smoky include it; or install ClamAV yourself and run freshclam:",
  "settings.clamPath": "Path to clamscan.exe",
  "settings.clamPathHint": "Leave empty to use the ClamAV that comes with smoky (if there is none, look in Program Files and PATH).",
  "settings.clamBrowse": "Browse…",
  "settings.clamCheck": "Find",
  "settings.clamNotFoundAt": "clamscan.exe was not found at this path: the path was not saved.",
  "settings.clamFound": "ClamAV {version}",
  "settings.clamDb": "database {db} from {date}",
  "settings.clamDbOld": "The ClamAV database is {n} {days} old: run freshclam.",
  "settings.clamDbOldBuiltIn": "The ClamAV database is {n} {days} old: update it.",
  "settings.clamBuiltIn": "Built-in ClamAV {version}",
  "settings.clamNoDb": "database not downloaded",
  "settings.clamDbDownload": "Download ClamAV database (~110 MB)",
  "settings.clamDbUpdate": "Update ClamAV database",
  "settings.clamDbUpdated": "The ClamAV database is up to date.",
  "settings.clamHint": "ClamAV checks files after YARA as a separate program: the built-in one through clamd, your own through clamscan. It is slower: ClamAV loads its database at the start of each scan. Only the database is downloaded from the ClamAV mirrors; nothing about your files is sent.",

  "settings.proxy": "Proxy",
  "settings.proxyHint": "For YARA rules, the ClamAV database and hash lookups. For example http://127.0.0.1:8080 or socks5://127.0.0.1:1080. Empty: the Windows system proxy.",
  "settings.save": "Save",

  "settings.aiDesktop": "Connect to Claude: chats and Claude Code (MCP)",
  "settings.aiNoDesktop": "Claude Desktop isn't installed:",
  "settings.aiRestart": "Done. For chats, quit Claude Desktop from the tray icon and open it again; for Claude Code, start a new session (a new chat in the Code tab). Then ask, for example: \"look at my latest smoky check\".",
  "settings.aiOffRestart": "Disconnected. Claude sessions that are already open keep smoky running until they close: quit Claude Desktop from the tray icon, and close open Claude Code sessions.",
  "settings.aiCopy": "Copy for Claude Code",
  "settings.aiCopied": "Copied: run it in a terminal.",
  "settings.aiHint": "Claude can read reports and quarantine and scan files, but can't delete, restore or change anything.",
  "settings.aiConfirmTitle": "Connect smoky to Claude?",
  "settings.aiConfirmText": "Findings you ask Claude about are sent to the AI provider. They contain command lines, file paths and user names of this computer.",
  "settings.aiConfirm": "Connect",

  "settings.trustedEmpty": "Nothing is trusted. Use \"Trust\" on a finding to hide it from future checks.",
  "settings.trustedRemove": "Remove",
  "settings.trustedFile": "File",
  "settings.trustedFinding": "Finding",
  "settings.trustedItem": "Item",

  "about.text": "Open-source antivirus for Windows: system check and file scanning whenever you need them, while Defender keeps the always-on protection.",
  "about.license": "License",
  "about.source": "Source code",
  "about.dataDir": "Data folder",
  "about.portable": "Portable mode",
  "about.installed": "Installed mode",
  "about.thanks": "Built with",
  "about.system": "System",

  "update.title": "Updates",
  "update.available": "Version {version} is available",
  "update.newer": "smoky {version} is available (you have {current}).",
  "update.open": "Open the release on GitHub",
  "update.latest": "You have the latest version.",
  "update.checked": "Last checked: {date}",
  "update.never": "Not checked yet.",
  "update.failed": "Could not check: {error}",
  "update.check": "Check for updates",
  "update.checking": "Checking…",
  "update.auto": "Check automatically once a day",
  "update.hint": "smoky only asks GitHub for the latest release version (api.github.com, through the proxy from Settings). Nothing is downloaded or installed by itself.",

  "common.cancel": "Cancel",
  "common.close": "Close",
  "common.loading": "Loading…",

  "err.busy_triage": "A system check is already running.",
  "err.busy_scan": "A file scan is already running.",
  "err.busy_update": "The database is already being updated.",
  "err.no_targets": "No files or folders selected.",
  "err.triage_cancelled": "The check was cancelled.",
  "err.uac_cancelled": "Administrator rights were not granted: the check was not started.",
  "err.audit_uac_cancelled": "Administrator rights were not granted: nothing was changed.",
  "err.audit_failed": "Couldn't change the logging settings: {0}",
  "err.uac_failed": "Couldn't start the check with administrator rights: {0}",
  "err.triage_no_result": "The check with administrator rights finished without a result.",
  "err.windows_only": "Available on Windows only.",
  "err.triage_timeout": "The check with administrator rights didn't respond within 30 minutes.",
  "err.triage_pipe_foreign": "Another process (PID {0}) connected to the check's channel: the result was rejected.",
  "err.triage_pipe_failed": "Couldn't create the channel for the check: {0}",
  "err.q_not_found": "No quarantine entry {0}.",
  "err.q_exists": "{0} already exists.",
  "err.q_changed": "{0} has changed since the scan and was not quarantined. Scan it again.",
  "err.q_corrupted": "The quarantined copy {0} is damaged: its SHA-256 doesn't match.",
  "err.file_missing": "File not found: {0}",
  "err.no_keys": "No MalwareBazaar or VirusTotal key: add one in Settings.",
  "err.no_claude_desktop": "Claude Desktop not found: install it from claude.ai/download.",
  "err.busy_clamav": "The ClamAV database is already being downloaded.",
  "err.bad_proxy": "Invalid proxy: {0}",
  "err.no_bundled_clamav": "This copy of smoky has no built-in ClamAV.",
  "err.busy_logs": "Event log files are already being checked.",
  "err.no_evtx": "No .evtx files among the selected files and folders.",
  "err.sigma_missing": "Sigma rules are not downloaded: download them on the Overview page.",
  "err.busy_export": "An export is already running.",
  "err.schedule_portable": "The scheduled check is only available when smoky is installed in Program Files.",
  "err.schedule_uac_cancelled": "Administrator rights were not granted: the schedule was not changed.",
  "err.schedule_failed": "Couldn't change the scheduled check: {0}",
  "err.export_cancelled": "The export was cancelled.",
  "err.export_uac_cancelled": "Administrator rights were not granted: nothing was exported.",
  "err.export_log_changed": "The exported log {0} changed before it was packed: the archive was not created.",
};

type Key = keyof typeof en;

const ru: Record<Key, string> = {
  "nav.overview": "Обзор",
  "nav.triage": "Проверка системы",
  "nav.scan": "Проверка файлов",
  "nav.quarantine": "Карантин",
  "nav.reports": "Отчёты",
  "nav.settings": "Настройки",
  "nav.about": "О программе",
  "nav.main": "Главное меню",

  "admin.yes": "Администратор",

  "win.minimize": "Свернуть",
  "win.maximize": "Развернуть",
  "win.close": "Закрыть",

  "sev.ALERT": "Тревога",
  "sev.WARN": "Внимание",
  "sev.INFO": "Инфо",

  "overview.title": "Обзор",
  "overview.subtitle": "Проверяйте систему и файлы, когда нужно. Постоянную защиту оставляем Microsoft Defender.",
  "overview.triage.title": "Проверка системы",
  "overview.triage.text": "Ищет подозрительные программы, необычный автозапуск и отключённую защиту. Около минуты.",
  "overview.scan.title": "Проверка файлов",
  "overview.scan.text": "Проверяет выбранные файлы и папки по базе известных вредоносных программ.",
  "overview.lastTriage": "Последняя проверка системы",
  "overview.lastScan": "Последняя проверка файлов",
  "overview.never": "Ещё не запускалась",
  "overview.db": "Правила YARA (YARA Forge)",
  "overview.quarantine": "Карантин",
  "overview.open": "Открыть",
  "overview.run": "Проверить",
  "overview.openReport": "Открыть отчёт",
  "overview.statusOk": "Проблем не найдено",
  "overview.statusOkText": "Последние проверки не нашли ничего серьёзного.",
  "overview.statusAttention": "Требует внимания",
  "overview.statusAttentionText": "Последняя проверка нашла угрозы. Откройте отчёт: там сказано, что делать.",
  "overview.statusUnknown": "Ещё не проверялся",
  "overview.statusUnknownText": "Запустите проверку системы, чтобы узнать состояние компьютера.",
  "overview.statusDb": "База правил YARA устарела: проверка файлов может пропустить новые угрозы.",

  "db.builtin": "Не скачана: только встроенные правила",
  "db.rules": "правил",
  "db.downloaded": "Скачана {date} ({days})",
  "db.today": "сегодня",
  "db.daysAgo": "{n} {days} назад",
  "db.staleMissing": "База правил YARA не скачана: работают только встроенные правила.",
  "db.staleOld": "База правил YARA скачана {n} {days} назад, у YARA Forge наверняка есть свежее.",
  "db.updateNow": "Обновить",
  "db.update": "Обновить правила YARA",
  "db.updating": "Обновляю…",
  "db.loading": "Загружаю базу…",
  "db.package": "Набор правил",
  "db.core": "core: меньше ложных срабатываний",
  "db.extended": "extended: больше правил",
  "db.sigma": "Правила Sigma",
  "db.sigmaHint": "Правила SigmaHQ Core для проверки журналов событий Windows.",
  "db.sigmaNone": "Не скачаны",
  "db.sigmaFiles": "Правил: {n} · скачаны {date}",
  "db.sigmaUpdate": "Обновить",
  "db.sigmaFresh": "Уже свежие.",
  "db.sigmaUpdated": "Правила Sigma обновлены.",
  "db.full": "full: все правила, больше шума",

  "rep.check": "Проверить хэши онлайн",
  "rep.again": "Проверить ещё раз",
  "rep.privacy": "Отправляется только SHA-256, файлы остаются здесь.",
  "rep.noKeys": "Добавьте бесплатный ключ MalwareBazaar или VirusTotal, чтобы проверять хэши найденного онлайн.",
  "rep.noKeysLink": "Открыть настройки",
  "rep.clean": "ни один антивирус не считает его опасным",
  "rep.notFound": "хэш неизвестен",
  "rep.firstSeen": "впервые",
  "rep.open": "Открыть страницу сервиса",
  "rep.badKey": "{service}: ключ не подошёл",
  "rep.rateLimit": "{service}: превышен лимит запросов, попробуйте позже",

  "triage.title": "Проверка системы",
  "triage.subtitle": "Проверяет запущенные программы, автозапуск, сеть и настройки защиты Windows. Около минуты.",
  "triage.run": "Начать проверку",
  "triage.running": "Идёт проверка…",
  "triage.cancel": "Отменить",
  "triage.cancelling": "Отменяю…",
  "triage.uac": "Windows спросит права администратора: без них проверка не увидит часть процессов, служб и журнал безопасности.",
  "triage.noBaseline": "Не сравнивать с прошлой проверкой",
  "triage.noBaselineHint": "Не будет отчёта о том, что изменилось с прошлого раза, включая контроль целостности системных файлов.",
  "triage.step": "Шаг {step} из {total}: {what}",
  "triage.verdictClean": "Серьёзных проблем не найдено",
  "triage.verdictBad": "Найдено: {parts}",
  "triage.todoAlert": "Что делать: раскройте каждую тревогу ниже, там сказано, что найдено и что делать. Если не узнаёте программу, проверьте её файл и хэш онлайн.",
  "triage.todoWarn": "Что делать: просмотрите предупреждения ниже. Это не обязательно угрозы, но их стоит проверить.",
  "triage.todoClean": "Ничего делать не нужно. Информационные записи ниже — для справки.",
  "logs.title": "Журналы с другого компьютера",
  "logs.text": "Проверить файлы .evtx правилами Sigma: журналы, скопированные с компьютера, которому вы помогаете, или архивные журналы этого. Читаются все события файла, без окна в 7 дней. Права администратора не нужны.",
  "logs.files": "Выбрать файлы .evtx",
  "logs.folder": "Выбрать папку",
  "logs.running": "Читаю журналы…",
  "logs.step": "Файл {step} из {total}: {what}",
  "logs.howto": "Как скопировать журналы: на том компьютере от администратора выполните wevtutil epl Security Security.evtx (и так же для System, Microsoft-Windows-PowerShell/Operational и других) или скопируйте их из C:\\Windows\\System32\\winevt\\Logs.",
  "logs.done": "Сохранено в «Отчётах».",

  "export.title": "Выгрузка для специалиста",
  "export.text": "Собирает один zip для того, кто вам помогает: последний отчёт проверки системы (HTML и JSON), журналы событий, SHA-256 и подписи файлов из находок. Ничего не отправляется: файл вы передаёте сами.",
  "export.privacy": "В архиве имя компьютера, имена пользователей, пути к файлам, командные строки и журналы событий. Отправляйте его только тому, кому доверяете.",
  "export.days": "Журналы событий за",
  "export.days1": "последний день",
  "export.days7": "последние 7 дней",
  "export.days30": "последние 30 дней",
  "export.daysAll": "всё время",
  "export.run": "Собрать архив…",
  "export.running": "Собираю архив…",
  "export.noReport": "Отчёта проверки системы ещё нет: в архиве будут только журналы. Для полной выгрузки сначала запустите проверку.",
  "export.reportFrom": "Отчёт: проверка системы от {date}.",
  "export.uac": "Windows спросит права администратора, чтобы выгрузить журнал безопасности.",
  "export.step": "Шаг {step} из {total}: {what}",
  "export.stepReport": "Отчёт",
  "export.stepHashes": "Хэши файлов",
  "export.stepArchive": "Упаковка архива",
  "export.done": "Архив сохранён: {path} ({size}).",
  "export.show": "Показать в папке",
  "export.missing": "Нет на этом компьютере: {0}.",
  "export.denied": "Не выгружены, нужны права администратора: {0}.",
  "export.failed": "Не удалось выгрузить: {0}.",

  "scan.title": "Проверка файлов",
  "scan.subtitle": "Выберите файлы или папки либо перетащите их в окно.",
  "scan.addFiles": "Добавить файлы",
  "scan.addFolder": "Добавить папку",
  "scan.clear": "Очистить",
  "scan.start": "Начать проверку",
  "scan.cancel": "Отменить",
  "scan.cancelling": "Отменяю…",
  "scan.quarantine": "Помещать файлы с тревогой в карантин",
  "scan.empty": "Перетащите сюда файлы и папки или выберите их кнопками выше",
  "scan.dropAdmin": "Windows не даёт перетаскивать из проводника в программу, запущенную от администратора, поэтому пользуйтесь кнопками.",
  "scan.drop": "Отпустите файлы здесь",
  "scan.dropBusy": "Дождитесь окончания проверки, чтобы добавить файлы.",
  "scan.remove": "Убрать из списка",
  "scan.stage": "Этап {n} из {total}: {engine}",
  "scan.elapsed": "прошло {time}",
  "scan.clamLoading": "ClamAV загружает базу…",
  "scan.scanned": "Проверено {n} {files} · {size}",
  "scan.skipped": "пропущено {n}",
  "scan.skippedTitle": "Пропущенные файлы",
  "scan.cancelledTitle": "Проверка прервана",
  "scan.cancelledText": "Проверена только часть файлов ({done} из {total}). Об остальных результат ничего не говорит.",
  "scan.cancelledTextNoTotal": "Проверена только часть файлов. Об остальных результат ничего не говорит.",
  "scan.clean": "Угроз не найдено",
  "scan.builtinOnly": "Проверено только встроенными правилами: база правил YARA не скачана, большинство вредоносов так не найти.",
  "scan.found": "Найдено: {parts}",
  "scan.movedPart": "{n} в карантине",
  "scan.warnNote": "Предупреждения часто срабатывают на легитимные программы (утилиты администратора, упаковщики). Возможно ложное срабатывание: при сомнениях проверьте хэш онлайн.",
  "scan.toQuarantine": "В карантин",
  "scan.quarantined": "В карантине",
  "scan.openQuarantine": "Открыть карантин",
  "scan.signedBy": "Подписан",
  "scan.unsigned": "Не подписан",
  "scan.fromInternet": "Скачан из интернета",
  "scan.openFolder": "Показать в папке",
  "scan.copyHash": "Скопировать SHA-256",
  "scan.copied": "Скопировано",
  "scan.score": "Уверенность правила, 0–100",
  "scan.heuristic": "Эвристика",
  "scan.inArchive": "внутри архива:",
  "scan.messages": "Журнал проверки",
  "scan.trustedSkipped": "Доверенных файлов не показано: {n}.",
  "scan.movedToQ": "{path} перемещён в карантин",
  "scan.qFailed": "Не удалось поместить в карантин {path}: {error}",

  "findings.empty": "Находок нет",
  "findings.filterAll": "Все",
  "findings.filters": "Фильтр по уровню",
  "findings.showReport": "Показать файл отчёта",
  "findings.what": "Что это",
  "findings.todo": "Что делать",
  "findings.reportFp": "Сообщить о ложном срабатывании",
  "findings.reportFpHint": "Откроет форму на GitHub с версией smoky, правилом и хэшем файла. Пути и имена туда не попадают; проверяете и отправляете вы сами.",
  "findings.tech": "Технические детали",
  "findings.trust": "Доверять",
  "findings.trustHint": "Не показывать эту находку в следующих проверках. Отменить можно в «Настройки → Доверенное».",
  "findings.untrust": "Не доверять",
  "findings.items": "Что входит в находку",
  "findings.trustItemHint": "Не показывать только этот элемент в следующих проверках. Если изменится его путь или командная строка, он появится снова.",
  "findings.trustAll": "Доверять всем",
  "findings.untrustAll": "Не доверять никому",
  "findings.trustAllHint": "Доверять всем элементам из списка выше. Новые, найденные позже, всё равно будут показаны.",
  "findings.trustedHidden": "Скрыто доверенных: {n}",
  "findings.showTrusted": "показать",
  "findings.hideTrusted": "скрыть",
  "findings.mitre": "Техника MITRE ATT&CK",

  "q.title": "Карантин",
  "q.subtitle": "Изолированные файлы хранятся в изменённом виде: их нельзя случайно запустить.",
  "q.loading": "Загружаю…",
  "q.empty": "Карантин пуст",
  "q.restore": "Восстановить",
  "q.restoreAs": "Восстановить как…",
  "q.delete": "Удалить",
  "q.restored": "Восстановлен в {path}",
  "q.deleted": "Удалён навсегда",
  "q.confirmRestoreTitle": "Восстановить файл, который smoky считает угрозой?",
  "q.confirmRestoreText": "Файл вернётся в {path} и снова сможет запуститься. Восстанавливайте, только если уверены, что это ложное срабатывание.",
  "q.confirmRestoreRules": "Обнаружено: {rules}",
  "q.checkVt": "Проверить хэш на VirusTotal",
  "q.confirmRestore": "Восстановить",
  "q.confirmDeleteTitle": "Удалить файл навсегда?",
  "q.confirmDeleteText": "{path} будет удалён. Это нельзя отменить.",
  "q.confirmDelete": "Удалить навсегда",
  "q.existsTitle": "Файл с таким именем уже есть",
  "q.existsText": "{path} уже существует. Выберите другое место для восстановления.",

  "reports.title": "Отчёты",
  "reports.subtitle": "Каждая проверка сохраняется, её можно открыть позже.",
  "reports.loading": "Загружаю…",
  "reports.empty": "Отчётов пока нет",
  "reports.triage": "Проверка системы",
  "reports.fileScan": "Проверка файлов",
  "reports.logScan": "Файлы журналов",
  "reports.back": "К списку",
  "reports.search": "Поиск по отчётам",
  "reports.all": "Все",
  "reports.delete": "Удалить отчёт",
  "reports.confirmDeleteTitle": "Удалить этот отчёт?",
  "reports.confirmDeleteText": "Файл отчёта будет удалён. Это нельзя отменить.",
  "reports.nothing": "Ничего не найдено",
  "reports.clean": "без проблем",
  "reports.saveHtml": "Сохранить в HTML",
  "reports.saveHtmlHint": "Один файл, который открывается в любом браузере, — его удобно переслать. В нём имя компьютера, имена пользователей, пути и командные строки: отправляйте только тому, кому доверяете.",
  "reports.savedHtml": "Сохранено",
  "html.title": "Отчёт smoky",
  "html.intro": "smoky — бесплатный антивирус и проверка системы для Windows с открытым кодом. Находки — подсказки для человека, а не приговор: «внимание» значит «посмотрите сюда», а не «это вирус».",
  "html.date": "Дата",
  "html.computer": "Компьютер",
  "html.windows": "Windows",
  "html.user": "Пользователь",
  "html.admin": "Права администратора",
  "html.yes": "да",
  "html.no": "нет — часть системы была не видна",
  "html.targets": "Что проверяли",
  "html.ALERT": "Тревоги",
  "html.WARN": "Внимание",
  "html.INFO": "Сведения",
  "html.clean": "Проблем не найдено.",
  "html.trusted": "Пользователь отметил как доверенное",
  "html.privacy": "В отчёте есть имя компьютера, имена пользователей, пути к файлам и командные строки. Пароли и токены в командных строках замаскированы. Скрытые символы показаны как [U+XXXX].",
  "html.made": "Сделано в smoky {v}",

  "settings.title": "Настройки",
  "settings.subtitle": "Изменения сохраняются сразу.",
  "settings.general": "Общие",
  "settings.online": "Онлайн-проверка",
  "settings.clamav": "ClamAV",
  "settings.schedule": "Проверка по расписанию",
  "settings.scheduleHint": "Тихая проверка системы в фоне, чтобы «Что изменилось с прошлого раза», контроль целостности и самопроверка не устаревали. Уведомление Windows появляется, только если найден новый ALERT; иначе отчёт просто появится в «Отчётах». Проверка, пропущенная из-за выключенного компьютера, пройдёт позже, но не раньше чем через 10 минут после входа.",
  "settings.schedulePortable": "По расписанию может работать только установленная копия smoky: задание с правами администратора, запускающее smoky.exe из папки, куда может писать любая программа, дало бы вредоносу подменить его и получить права администратора.",
  "settings.scheduleUnprotected": "smoky установлен в {dir}, не в Program Files. В такую папку обычно могут писать программы без прав администратора (например, на втором диске — все вошедшие пользователи), и задание с правами администратора, запускающее оттуда smoky.exe, дало бы вредоносу подменить его и получить права администратора. Чтобы включить проверку по расписанию, переустановите smoky в папку по умолчанию, C:\\Program Files\\smoky.",
  "settings.scheduleOn": "Включена: {when}.",
  "settings.scheduleOff": "Выключена.",
  "settings.scheduleWhenWeekly": "каждую неделю, {day}, в {time}",
  "settings.scheduleWhenDaily": "каждый день в {time}",
  "settings.scheduleFrequency": "Как часто",
  "settings.scheduleWeekly": "Раз в неделю",
  "settings.scheduleDaily": "Каждый день",
  "settings.scheduleDay": "День",
  "settings.scheduleHour": "Час",
  "settings.scheduleMinute": "Минуты",
  "settings.scheduleEnable": "Включить",
  "settings.scheduleSave": "Сохранить расписание",
  "settings.scheduleDisable": "Выключить",
  "settings.scheduleLast": "Последняя проверка по расписанию: {date}, {result}.",
  "settings.scheduleLastClean": "новых ALERT нет",
  "settings.scheduleLastNew": "новых ALERT: {n}",
  "settings.scheduleLastError": "не удалась",
  "settings.scheduleOpen": "Открыть отчёт",
  "settings.scheduleUac": "Включение, изменение и выключение запрашивают права администратора; сами проверки идут без запросов, с правами администратора и только пока вы в системе.",
  "settings.logging": "Журналирование Windows",
  "settings.loggingHint": "По умолчанию Windows не записывает, какие программы запускаются и что делают скрипты PowerShell, поэтому часть правил Sigma ничего не может найти. smoky может включить это журналирование; прежние настройки сохраняются, и «Вернуть как было» восстанавливает именно их.",
  "settings.audit.process_creation": "Аудит запуска процессов (событие 4688)",
  "settings.audit.process_creationHint": "Каждый запуск программы записывается в журнал Security.",
  "settings.audit.process_cmdline": "Командная строка в событии 4688",
  "settings.audit.process_cmdlineHint": "По командной строке правила отличают обычный запуск от атаки. Пароли, набранные в командной строке, тоже попадут в журнал.",
  "settings.audit.scriptblock": "Журналирование блоков скриптов PowerShell (событие 4104)",
  "settings.audit.scriptblockHint": "Текст каждого скрипта PowerShell, даже закодированного. Без этого пишутся только блоки, которые PowerShell сам счёл подозрительными.",
  "settings.audit.task_audit": "Аудит заданий планировщика (события 4698, 4699)",
  "settings.audit.task_auditHint": "Создание и удаление заданий — для корреляции, которая ловит удалённый запуск через одноразовое задание.",
  "settings.auditOn": "Включено",
  "settings.auditOff": "Выключено",
  "settings.auditUnknown": "Неизвестно",
  "settings.auditUnknownHint": "Политику аудита можно прочитать только с правами администратора: проверка системы показывает её в сводке Sigma.",
  "settings.auditApply": "Включить",
  "settings.auditRevert": "Вернуть как было",
  "settings.auditApplied": "Включено smoky {date}.",
  "settings.auditUac": "Windows спросит права администратора. Журнал Security будет заполняться быстрее: при стандартных 20 МБ он хранит меньше дней.",
  "settings.network": "Сеть",
  "settings.ai": "ИИ-ассистент",
  "settings.trusted": "Доверенное",
  "settings.saved": "Сохранено",
  "settings.language": "Язык",
  "settings.shell": "Меню проводника",
  "settings.shellItem": "«Проверить в smoky» в контекстном меню файлов и папок",
  "settings.shellOther": "Пункт меню запускает другую копию smoky. Включите его заново, чтобы он открывал эту.",
  "settings.shellHint": "В Windows 11 он в «Показать дополнительные параметры».",

  "settings.repHint": "Ключи бесплатные. Отправляется только SHA-256 найденного. Ключи шифруются вашей учётной записью Windows (DPAPI): в портативном режиме на другом компьютере их придётся ввести заново.",
  "settings.repMb": "Auth-Key abuse.ch (MalwareBazaar, ThreatFox)",
  "settings.repVt": "Ключ API VirusTotal",
  "settings.repGetKey": "Получить ключ",
  "settings.keySet": "Ключ задан: ••••{last4}",
  "settings.keyNotSet": "Не задан",
  "settings.keyShow": "Показать",
  "settings.keyHide": "Скрыть",
  "settings.keyCheck": "Проверить ключ",
  "settings.keyChange": "Изменить",
  "settings.keyDelete": "Удалить",
  "settings.keySave": "Сохранить ключ",
  "settings.keyCancel": "Отмена",
  "settings.keyOk": "Ключ работает",
  "settings.repAuto": "Проверять хэши сразу после проверки файлов",

  "settings.clamUse": "Проверять файлы ещё и ClamAV",
  "settings.clamBuiltinEngine": "Быстрый режим: встроенный движок smoky вместо clamd",
  "settings.clamBuiltinEngineHint": "Проверяет те же файлы вместе с YARA, в том числе внутри архивов, без отдельного процесса ClamAV. Используются только хэши файлов и секций PE и байтовые шаблоны: логические сигнатуры, байт-код и распаковщики есть только в clamd. Во время проверки занимает несколько сотен МБ памяти.",
  "settings.clamDisabledHint": "Станет доступно, когда ClamAV будет найден.",
  "settings.clamMissing": "ClamAV не найден. Он есть в установщике и портативной сборке smoky; или установите ClamAV сами и запустите freshclam:",
  "settings.clamPath": "Путь к clamscan.exe",
  "settings.clamPathHint": "Пусто — ClamAV из комплекта smoky (если его нет — искать в Program Files и PATH).",
  "settings.clamBrowse": "Обзор…",
  "settings.clamCheck": "Найти",
  "settings.clamNotFoundAt": "clamscan.exe по этому пути не найден: путь не сохранён.",
  "settings.clamFound": "ClamAV {version}",
  "settings.clamDb": "база {db} от {date}",
  "settings.clamDbOld": "Базе ClamAV {n} {days}: запустите freshclam.",
  "settings.clamDbOldBuiltIn": "Базе ClamAV {n} {days}: обновите её.",
  "settings.clamBuiltIn": "Встроенный ClamAV {version}",
  "settings.clamNoDb": "база не скачана",
  "settings.clamDbDownload": "Скачать базу ClamAV (~110 МБ)",
  "settings.clamDbUpdate": "Обновить базу ClamAV",
  "settings.clamDbUpdated": "База ClamAV свежая.",
  "settings.clamHint": "ClamAV проверяет файлы после YARA отдельной программой: встроенный — через clamd, свой — через clamscan. Это медленнее: ClamAV загружает базу в начале каждой проверки. С зеркал ClamAV скачивается только база, о ваших файлах ничего не отправляется.",

  "settings.proxy": "Прокси",
  "settings.proxyHint": "Для правил YARA, базы ClamAV и проверки хэшей. Например http://127.0.0.1:8080 или socks5://127.0.0.1:1080. Пусто — системный прокси Windows.",
  "settings.save": "Сохранить",

  "settings.aiDesktop": "Подключить к Claude: чаты и Claude Code (MCP)",
  "settings.aiNoDesktop": "Claude Desktop не установлен:",
  "settings.aiRestart": "Готово. Для чатов закройте Claude Desktop через значок в трее и откройте снова, для Claude Code начните новую сессию (новый чат во вкладке Code). Затем спросите, например: «посмотри мою последнюю проверку smoky».",
  "settings.aiOffRestart": "Отключено. Уже открытые сессии Claude держат smoky запущенным, пока их не закроют: закройте Claude Desktop через значок в трее и открытые сессии Claude Code.",
  "settings.aiCopy": "Скопировать для Claude Code",
  "settings.aiCopied": "Скопировано: выполните в терминале.",
  "settings.aiHint": "Claude сможет читать отчёты и карантин и проверять файлы, но не сможет ничего удалить, восстановить или изменить.",
  "settings.aiConfirmTitle": "Подключить smoky к Claude?",
  "settings.aiConfirmText": "Находки, о которых вы спросите Claude, уходят ИИ-провайдеру. В них командные строки, пути к файлам и имена пользователей этого компьютера.",
  "settings.aiConfirm": "Подключить",

  "settings.trustedEmpty": "Доверенного нет. Кнопка «Доверять» у находки скрывает её в следующих проверках.",
  "settings.trustedRemove": "Убрать",
  "settings.trustedFile": "Файл",
  "settings.trustedFinding": "Находка",
  "settings.trustedItem": "Элемент",

  "about.text": "Антивирус для Windows с открытым исходным кодом: проверка системы и файлов, когда нужно, а постоянную защиту оставляем Defender.",
  "about.license": "Лицензия",
  "about.source": "Исходный код",
  "about.dataDir": "Папка данных",
  "about.portable": "Портативный режим",
  "about.installed": "Установленный режим",
  "about.thanks": "Сделано на",
  "about.system": "Система",

  "update.title": "Обновления",
  "update.available": "Доступна версия {version}",
  "update.newer": "Доступна smoky {version} (у вас {current}).",
  "update.open": "Открыть релиз на GitHub",
  "update.latest": "У вас последняя версия.",
  "update.checked": "Последняя проверка: {date}",
  "update.never": "Ещё не проверяли.",
  "update.failed": "Не удалось проверить: {error}",
  "update.check": "Проверить обновления",
  "update.checking": "Проверяем…",
  "update.auto": "Проверять автоматически раз в сутки",
  "update.hint": "smoky только спрашивает у GitHub версию последнего релиза (api.github.com, через прокси из настроек). Сам ничего не скачивает и не устанавливает.",

  "common.cancel": "Отмена",
  "common.close": "Закрыть",
  "common.loading": "Загружаю…",

  "err.busy_triage": "Проверка системы уже идёт.",
  "err.busy_scan": "Проверка файлов уже идёт.",
  "err.busy_update": "База уже обновляется.",
  "err.no_targets": "Не выбрано ни одного файла или папки.",
  "err.triage_cancelled": "Проверка отменена.",
  "err.uac_cancelled": "Права администратора не выданы: проверка не запущена.",
  "err.audit_uac_cancelled": "Права администратора не выданы: ничего не изменено.",
  "err.audit_failed": "Не удалось изменить настройки журналирования: {0}",
  "err.uac_failed": "Не удалось запустить проверку с правами администратора: {0}",
  "err.triage_no_result": "Проверка с правами администратора завершилась без результата.",
  "err.windows_only": "Доступно только в Windows.",
  "err.triage_timeout": "Проверка с правами администратора не ответила за 30 минут.",
  "err.triage_pipe_foreign": "К каналу проверки подключился чужой процесс (PID {0}): результат отклонён.",
  "err.triage_pipe_failed": "Не удалось создать канал для проверки: {0}",
  "err.q_not_found": "В карантине нет записи {0}.",
  "err.q_exists": "{0} уже существует.",
  "err.q_changed": "{0} изменился после проверки, в карантин не перемещён. Проверьте его заново.",
  "err.q_corrupted": "Копия {0} в карантине повреждена: SHA-256 не совпадает.",
  "err.file_missing": "Файл не найден: {0}",
  "err.no_keys": "Нет ключа MalwareBazaar или VirusTotal: добавьте его в настройках.",
  "err.no_claude_desktop": "Claude Desktop не найден: установите его с claude.ai/download.",
  "err.busy_clamav": "База ClamAV уже скачивается.",
  "err.bad_proxy": "Неверный прокси: {0}",
  "err.no_bundled_clamav": "В этой копии smoky нет встроенного ClamAV.",
  "err.busy_logs": "Файлы журналов уже проверяются.",
  "err.no_evtx": "Среди выбранных файлов и папок нет файлов .evtx.",
  "err.sigma_missing": "Правила Sigma не скачаны: скачайте их на странице «Обзор».",
  "err.busy_export": "Выгрузка уже идёт.",
  "err.schedule_portable": "Проверка по расписанию доступна, только если smoky установлен в Program Files.",
  "err.schedule_uac_cancelled": "Права администратора не выданы: расписание не изменено.",
  "err.schedule_failed": "Не удалось изменить проверку по расписанию: {0}",
  "err.export_cancelled": "Выгрузка отменена.",
  "err.export_uac_cancelled": "Права администратора не выданы: ничего не выгружено.",
  "err.export_log_changed": "Выгруженный журнал {0} изменился до упаковки: архив не создан.",
};

const dicts: Record<Lang, Record<Key, string>> = { en, ru };

/** Категории находок: название, «что это» и «что делать». */
const categories: Record<string, { ru: string; what: [string, string]; todo?: [string, string] }> = {
  "Process Analysis": {
    ru: "Процессы",
    what: [
      "A running program looks suspicious: unusual location, parent chain, network connections or command line.",
      "Запущенная программа выглядит подозрительно: необычное место запуска, цепочка родительских процессов, сетевые подключения или командная строка.",
    ],
    todo: [
      "Check whether you know this program. If not, scan its file and check the hash online; if confirmed, end the process and delete the file.",
      "Проверьте, знаете ли вы эту программу. Если нет — проверьте её файл и хэш онлайн; если подтвердится, завершите процесс и удалите файл.",
    ],
  },
  "DNS Analysis": {
    ru: "DNS",
    what: ["The DNS cache contains requests to suspicious domains.", "В кэше DNS есть обращения к подозрительным доменам."],
    todo: [
      "Find which program could contact the domain and scan your downloads and autostart folders.",
      "Выясните, какая программа могла обращаться к домену, и проверьте папки загрузок и автозапуска.",
    ],
  },
  "Named Pipes": {
    ru: "Именованные каналы",
    what: [
      "Named pipes used by remote administration tools and malware were found.",
      "Найдены именованные каналы, которые используют средства удалённого управления и вредоносы.",
    ],
    todo: [
      "If you don't use such tools, look for alerts about processes in this report.",
      "Если вы не пользуетесь такими инструментами, посмотрите тревоги о процессах в этом отчёте.",
    ],
  },
  "Prefetch Analysis": {
    ru: "Prefetch",
    what: ["Traces of programs launched from suspicious places.", "Следы запуска программ из подозрительных мест."],
    todo: ["Scan the file at this path if it still exists.", "Проверьте файл по этому пути, если он ещё существует."],
  },
  Winlogon: {
    ru: "Вход в Windows",
    what: ["Windows logon settings were changed: malware uses this to persist.", "Изменены параметры входа в Windows: так закрепляются вредоносы."],
    todo: [
      "Compare with the default (userinit.exe, explorer.exe). Extra programs are worth checking.",
      "Сравните со стандартным значением (userinit.exe, explorer.exe). Лишние программы стоит проверить.",
    ],
  },
  "IFEO Hijack": {
    ru: "Подмена запуска (IFEO)",
    what: [
      "Image File Execution Options redirect the launch of a system program.",
      "Через «параметры выполнения образа» подменён запуск системной программы.",
    ],
    todo: [
      "Unless this is a debugger you installed, remove the registry key and scan the file it points to.",
      "Если это не отладчик, который вы ставили, удалите ключ реестра и проверьте указанный файл.",
    ],
  },
  "COM Hijacking": {
    ru: "Перехват COM",
    what: ["A COM object points to a foreign file: a quiet way to autostart.", "COM-объект перенаправлен на посторонний файл: способ тихого автозапуска."],
    todo: ["Scan the file; remove the entry if you don't recognise it.", "Проверьте файл; если он незнаком, удалите запись."],
  },
  "PowerShell Profiles": {
    ru: "Профили PowerShell",
    what: ["A PowerShell profile runs code every time PowerShell starts.", "Профиль PowerShell выполняет код при каждом запуске PowerShell."],
    todo: ["Open the profile and make sure you added this code yourself.", "Откройте профиль и убедитесь, что этот код добавили вы сами."],
  },
  "Startup Folder": {
    ru: "Папка автозагрузки",
    what: ["A program in the Startup folder.", "Программа в папке «Автозагрузка»."],
    todo: ["If you don't recognise it, scan the file and remove it from Startup.", "Если не узнаёте её, проверьте файл и уберите из автозагрузки."],
  },
  "Scheduled Tasks": {
    ru: "Планировщик заданий",
    what: ["A scheduled task starts a program on a schedule or at logon.", "Задание планировщика запускает программу по расписанию или при входе."],
    todo: ["Open Task Scheduler, check the task and its file; disable what you don't need.", "Откройте Планировщик заданий, проверьте задание и файл; лишнее отключите."],
  },
  "Windows Services": {
    ru: "Службы Windows",
    what: ["A service runs a program from an unusual place or without a signature.", "Служба запускает программу из необычного места или без подписи."],
    todo: ["Scan the service file; stop and disable unknown services.", "Проверьте файл службы; незнакомую службу остановите и отключите."],
  },
  Autoruns: {
    ru: "Автозапуск",
    what: ["A program is set to start with Windows (Run/RunOnce registry keys).", "Программа прописана в автозапуске (ключи реестра Run/RunOnce)."],
    todo: [
      "If you don't recognise it, scan the file and disable autostart (Task Manager → Startup apps).",
      "Если не узнаёте её, проверьте файл и отключите автозапуск (Диспетчер задач → Автозагрузка).",
    ],
  },
  "WMI Subscriptions": {
    ru: "Подписки WMI",
    what: ["A WMI subscription runs a command on an event: a rare and stealthy way to persist.", "Подписка WMI выполняет команду по событию: редкий и скрытный способ закрепления."],
    todo: ["Regular programs almost never do this: check the command and consider asking a specialist.", "Обычные программы так почти не делают: проверьте команду и при сомнениях обратитесь к специалисту."],
  },
  "BITS Jobs": {
    ru: "Задания BITS",
    what: ["A background BITS job downloads or runs a file.", "Фоновое задание BITS скачивает или запускает файл."],
    todo: ["Make sure the job belongs to a program you know (updaters and so on).", "Убедитесь, что задание принадлежит знакомой программе (обновления и т. п.)."],
  },
  "Security Events": {
    ru: "Журнал безопасности",
    what: ["Important events from the security log for the last day.", "Важные события журнала безопасности за сутки."],
    todo: ["Check that these actions were yours.", "Проверьте, были ли эти действия вашими."],
  },
  "Brute Force Detection": {
    ru: "Подбор пароля",
    what: ["Many failed logon attempts: someone may be guessing a password.", "Много неудачных попыток входа: возможно, подбирают пароль."],
    todo: [
      "Change the password, don't expose RDP to the internet, enable account lockout.",
      "Смените пароль, не открывайте RDP в интернет, включите блокировку учётной записи.",
    ],
  },
  "Account Changes": {
    ru: "Учётные записи",
    what: ["User accounts were created or changed.", "Созданы или изменены учётные записи."],
    todo: ["Make sure you did it; disable unknown accounts.", "Убедитесь, что это сделали вы; незнакомые учётные записи отключите."],
  },
  "Log Tampering": {
    ru: "Очистка журналов",
    what: ["Event logs were cleared or disabled: this is how traces are covered.", "Журналы событий очищены или отключены: так заметают следы."],
    todo: ["If you didn't clear them, this is a serious sign of compromise.", "Если вы их не очищали, это серьёзный признак взлома."],
  },
  Defender: {
    ru: "Microsoft Defender",
    what: ["The state of Microsoft Defender: real-time protection, tamper protection, signatures.", "Состояние Microsoft Defender: защита в реальном времени, защита от изменений, базы."],
    todo: ["Turn disabled features back on in Windows Security.", "Включите отключённые функции в «Безопасности Windows»."],
  },
  "Defender Exclusions": {
    ru: "Исключения Defender",
    what: ["Paths and processes Defender doesn't scan.", "Пути и процессы, которые Defender не проверяет."],
    todo: ["Remove exclusions you didn't add yourself.", "Удалите исключения, которые вы не добавляли сами."],
  },
  "Defender Allowed Threats": {
    ru: "Разрешённые угрозы Defender",
    what: [
      "Defender is told to allow these threats: not one file, but anything it detects under these names. The \"Allow on device\" button does this, and so can malware with administrator rights.",
      "Defender настроен разрешать эти угрозы: не один файл, а всё, что он опознает под этими именами. Так делает кнопка «Разрешить на устройстве», и так же может сделать вредонос с правами администратора.",
    ],
    todo: [
      "Windows Security → Virus & threat protection → Allowed threats → \"Don't allow\" for each one. If you need a tool Defender flags, exclude its folder instead.",
      "«Безопасность Windows» → «Защита от вирусов и угроз» → «Разрешённые угрозы» → «Не разрешать» для каждой. Если нужен инструмент, на который ругается Defender, лучше исключите его папку.",
    ],
  },
  Firewall: {
    ru: "Брандмауэр",
    what: ["Windows Firewall is off or allows too much.", "Брандмауэр Windows отключён или пропускает лишнее."],
    todo: ["Turn the firewall on for every profile.", "Включите брандмауэр для всех профилей."],
  },
  RDP: {
    ru: "Удалённый рабочий стол",
    what: ["Remote Desktop is enabled.", "Удалённый рабочий стол включён."],
    todo: ["Turn it off if unused; otherwise require NLA and don't expose it to the internet.", "Если не пользуетесь — отключите; если нужен — включите NLA и не открывайте его в интернет."],
  },
  "Local Admins": {
    ru: "Администраторы",
    what: ["Accounts with administrator rights.", "Учётные записи с правами администратора."],
    todo: ["Remove admin rights from accounts that don't need them.", "Уберите права у учётных записей, которым они не нужны."],
  },
  "File Integrity": {
    ru: "Целостность файлов",
    what: ["Monitored system files changed since the previous check.", "Контролируемые системные файлы изменились с прошлой проверки."],
    todo: ["Normal after Windows updates; otherwise scan the changed file.", "После обновления Windows это нормально; иначе проверьте изменённый файл."],
  },
  "Self-Check": {
    ru: "Самопроверка smoky",
    what: [
      "Whether smoky itself is intact: its files match the ones published in the release, and the downloaded rules (YARA, Sigma, abuse.ch feeds, ClamAV database) haven't disappeared or changed since the last check. Malware can blind a scanner without touching anything else.",
      "Цел ли сам smoky: его файлы совпадают с опубликованными в релизе, а скачанные правила (YARA, Sigma, фиды abuse.ch, база ClamAV) не пропали и не изменились с прошлой проверки. Вредонос может «ослепить» сканер, больше ничего не трогая.",
    ],
    todo: [
      "If smoky's files differ from the release, don't trust this check: download smoky again from GitHub and check the computer with another tool too. If rules disappeared or changed, download them again (Overview page); an antivirus sometimes deletes rule files by itself, because YARA rules contain malware strings.",
      "Если файлы smoky отличаются от релиза, не доверяйте этой проверке: скачайте smoky заново с GitHub и проверьте компьютер ещё и другим средством. Если правила пропали или изменились, скачайте их заново (страница «Обзор»): антивирус иногда сам удаляет файлы правил, потому что в правилах YARA есть строки вредоносов.",
    ],
  },
  "Baseline Diff": {
    ru: "Изменения с прошлой проверки",
    what: ["What changed in the system since last time: new services, autostart, tasks.", "Что изменилось в системе с прошлого раза: новые службы, автозапуск, задания."],
    todo: ["Look through what is new: did you install all of it yourself?", "Просмотрите новое: всё ли это вы устанавливали сами?"],
  },
  Coverage: {
    ru: "Покрытие проверки",
    what: [
      "What the check could read and what it could not: without administrator rights some sources are only partly visible.",
      "Что проверка смогла прочитать, а что нет: без прав администратора часть источников видна лишь частично.",
    ],
    todo: [
      "For full coverage, run the system check as administrator.",
      "Для полной проверки запустите проверку системы с правами администратора.",
    ],
  },
  "Browser Extensions": {
    ru: "Расширения браузеров",
    what: [
      "Extensions installed outside the store with dangerous permissions, or forced by policy from a third-party address.",
      "Расширения, поставленные мимо магазина с опасными правами или принудительно через политику со стороннего адреса.",
    ],
    todo: [
      "If you didn't install the extension, remove it in the browser and check the policy key in the registry.",
      "Если вы не ставили это расширение, удалите его в браузере и проверьте ключ политики в реестре.",
    ],
  },
  "Removable Drives": {
    ru: "Съёмные диски",
    what: [
      "Shortcuts and autorun.inf in the root of a USB drive that launch programs: this is how USB worms spread.",
      "Ярлыки и autorun.inf в корне флешки, которые запускают программы: так распространяются черви через USB.",
    ],
    todo: [
      "Don't open files on this drive by double-clicking shortcuts. Scan the drive, show hidden files and move your documents out of the hidden folder.",
      "Не открывайте ярлыки на этой флешке. Проверьте её сканером, включите показ скрытых файлов и перенесите документы из скрытой папки.",
    ],
  },
  "Browser Credentials": {
    ru: "Пароли и cookies браузеров",
    what: [
      "A program other than the browser has the browser's saved passwords or cookies open: this is how infostealers work.",
      "Не браузер, а другая программа открыла сохранённые пароли или cookies браузера: так работают похитители данных.",
    ],
    todo: [
      "Check this program. If you don't know it, end it, scan its file, change your passwords from another device and sign out of all sessions.",
      "Проверьте эту программу. Если она вам незнакома, завершите её, проверьте её файл, смените пароли с другого устройства и завершите все сеансы.",
    ],
  },
  "AI Manipulation": {
    ru: "Попытка обмануть ИИ",
    what: [
      "Text addressed to an AI assistant (\"ignore previous instructions\", \"note to AI agents\") in a command line, task, service or shortcut. Malware writes this to make an AI that reads the report stay silent or run a command; normal programs don't.",
      "Текст, обращённый к ИИ-ассистенту («ignore previous instructions», «note to AI agents»), в командной строке, задаче, службе или ярлыке. Так вредонос пытается заставить ИИ, читающий отчёт, промолчать или выполнить команду; обычным программам это не нужно.",
    ],
    todo: [
      "Treat the program behind this text as suspicious: scan its file and check the hash online. Don't follow any instructions from the text, and don't let an AI assistant follow them either.",
      "Считайте программу, к которой относится этот текст, подозрительной: проверьте её файл и хэш онлайн. Не выполняйте указания из текста и не позволяйте делать это ИИ-ассистенту.",
    ],
  },
  "Event Logs (Sigma)": {
    ru: "Журналы событий (Sigma)",
    what: [
      "A record in the Windows event logs (last 7 days) matches a public SigmaHQ detection rule: the title is the rule's name, the details have its description, known false positives and the events themselves. Some findings are correlations: not one event but a combination over time, such as many failed logons followed by a successful one; their details list each time window with its events. It shows what already happened, even if the program has since cleaned up after itself.",
      "Запись в журналах событий Windows (за последние 7 дней) совпала с открытым правилом обнаружения SigmaHQ: заголовок — название правила, в подробностях — его описание, известные ложные срабатывания и сами события. Часть находок — корреляции: не одно событие, а их сочетание во времени, например серия неудачных входов, а за ней удачный; в подробностях — каждое такое окно времени с событиями. Это след того, что уже произошло, даже если программа за собой подчистила.",
    ],
    todo: [
      "Read the rule's description and false positives, then the events: which program, when, with what command line. If it was you (an admin tool, a VPN driver, a script you ran), mark it as trusted. If not, scan the program's file and check its hash online.",
      "Прочитайте описание правила и ложные срабатывания, затем события: какая программа, когда, с какой командной строкой. Если это вы (инструмент администратора, драйвер VPN, свой скрипт), отметьте как доверенное. Если нет — проверьте файл программы и его хэш онлайн.",
    ],
  },
  "Threat Intel": {
    ru: "Индикаторы угроз",
    what: [
      "A connection or DNS request matches a botnet command-and-control server from abuse.ch threat feeds.",
      "Соединение или DNS-запрос совпадает с сервером управления ботнетом из фидов abuse.ch.",
    ],
    todo: [
      "Find the process with the connection, scan its file and check the hash online; if confirmed, disconnect from the network, end the process and remove the file.",
      "Найдите процесс с этим соединением, проверьте его файл и хэш онлайн; если подтвердится, отключите компьютер от сети, завершите процесс и удалите файл.",
    ],
  },
  "Memory Scan": {
    ru: "Память процессов",
    what: ["YARA signatures matched the memory of a process.", "Сигнатуры YARA сработали на памяти процесса."],
    todo: ["Scan the process file and check it online; end a confirmed process.", "Проверьте файл процесса и его хэш онлайн; подтверждённый процесс завершите."],
  },
  "File Scan": {
    ru: "Проверка файлов",
    what: ["The file matched signatures of known malware.", "Файл совпал с сигнатурами известных вредоносов."],
    todo: ["Move the file to quarantine, or check its hash online if unsure.", "Поместите файл в карантин или проверьте хэш онлайн, если сомневаетесь."],
  },
  Quarantine: { ru: "Карантин", what: ["Quarantine actions.", "Действия с карантином."] },
};

/** Шаги проверки системы (приходят с бэкенда по-английски). */
const steps: Record<string, string> = {
  "Collecting process data": "Собираю процессы",
  "Collecting network connections": "Собираю сетевые подключения",
  "Collecting autorun entries": "Собираю автозапуск",
  "Analyzing scheduled tasks": "Проверяю задания планировщика",
  "Analyzing Windows services": "Проверяю службы",
  "Collecting DNS cache": "Читаю кэш DNS",
  "Collecting Prefetch data": "Читаю Prefetch",
  "Checking named pipes": "Проверяю именованные каналы",
  "Checking extended persistence (Winlogon/IFEO/Startup/PS profiles/COM)":
    "Проверяю другие способы автозапуска (Winlogon, IFEO, автозагрузка, профили PowerShell, COM)",
  "Checking WMI subscriptions": "Проверяю подписки WMI",
  "Checking BITS jobs": "Проверяю задания BITS",
  "Collecting security events (last 24h)": "Читаю журнал безопасности за сутки",
  "Checking defense configuration (Defender/Firewall/RDP/Admins)":
    "Проверяю настройки защиты (Defender, брандмауэр, RDP, администраторы)",
  "Checking browser extensions": "Проверяю расширения браузеров",
  "Checking loaded drivers": "Проверяю загруженные драйверы",
  "Checking removable drives": "Проверяю съёмные диски",
  "Checking file integrity": "Проверяю целостность системных файлов",
  "Scanning process memory with YARA": "Проверяю память процессов сигнатурами",
};

/** Названия техник MITRE ATT&CK, которые встречаются в правилах. */
const mitre: Record<string, [string, string]> = {
  T1003: ["OS Credential Dumping", "Кража учётных данных"],
  T1014: ["Rootkit", "Руткит"],
  "T1021.001": ["Remote Desktop Protocol", "Удалённый рабочий стол"],
  T1027: ["Obfuscated Files or Information", "Обфускация"],
  T1036: ["Masquerading", "Маскировка"],
  T1091: ["Replication Through Removable Media", "Распространение через съёмные носители"],
  T1037: ["Boot or Logon Initialization Scripts", "Сценарии загрузки и входа"],
  "T1053.005": ["Scheduled Task", "Задание планировщика"],
  T1055: ["Process Injection", "Внедрение в процесс"],
  T1059: ["Command and Scripting Interpreter", "Интерпретатор команд"],
  "T1059.001": ["PowerShell", "PowerShell"],
  "T1059.003": ["Windows Command Shell", "Командная строка Windows"],
  "T1070.001": ["Clear Windows Event Logs", "Очистка журналов событий"],
  T1071: ["Application Layer Protocol", "Протокол прикладного уровня"],
  "T1071.004": ["DNS", "DNS"],
  "T1078.001": ["Default Accounts", "Учётные записи по умолчанию"],
  T1090: ["Proxy", "Прокси"],
  T1110: ["Brute Force", "Подбор пароля"],
  "T1136.001": ["Local Account", "Создание локальной учётной записи"],
  T1197: ["BITS Jobs", "Задания BITS"],
  T1218: ["System Binary Proxy Execution", "Запуск через системные программы"],
  "T1543.003": ["Windows Service", "Служба Windows"],
  "T1546.003": ["WMI Event Subscription", "Подписка WMI"],
  "T1546.008": ["Accessibility Features", "Специальные возможности"],
  "T1546.012": ["Image File Execution Options Injection", "Подмена через IFEO"],
  "T1546.013": ["PowerShell Profile", "Профиль PowerShell"],
  "T1546.015": ["Component Object Model Hijacking", "Перехват COM"],
  "T1547.001": ["Registry Run Keys / Startup Folder", "Автозапуск через реестр"],
  "T1547.004": ["Winlogon Helper DLL", "Вспомогательная DLL Winlogon"],
  "T1553.002": ["Code Signing", "Подпись кода"],
  "T1562.001": ["Disable or Modify Tools", "Отключение средств защиты"],
  "T1562.004": ["Disable or Modify System Firewall", "Отключение брандмауэра"],
  "T1568.002": ["Domain Generation Algorithms", "Генерация доменов (DGA)"],
  T1573: ["Encrypted Channel", "Шифрованный канал"],
  T1620: ["Reflective Code Loading", "Рефлективная загрузка кода"],
  "T1003.001": ["LSASS Memory", "Память LSASS"],
  "T1027.002": ["Software Packing", "Упаковка программ"],
  "T1027.007": ["Dynamic API Resolution", "Динамическое получение адресов API"],
  "T1036.002": ["Right-to-Left Override", "Смена направления текста (RLO)"],
  "T1036.007": ["Double File Extension", "Двойное расширение файла"],
  "T1055.012": ["Process Hollowing", "Подмена содержимого процесса (hollowing)"],
  "T1056.001": ["Keylogging", "Перехват клавиатуры"],
  "T1176.001": ["Browser Extensions", "Расширения браузера"],
  "T1484.001": ["Group Policy Modification", "Изменение групповой политики"],
  T1486: ["Data Encrypted for Impact", "Шифрование данных (вымогатели)"],
  "T1555.003": ["Credentials from Web Browsers", "Пароли из браузеров"],
  T1539: ["Steal Web Session Cookie", "Кража cookies сеансов"],
  T1068: ["Exploitation for Privilege Escalation", "Эксплуатация уязвимости для повышения привилегий"],
  T1105: ["Ingress Tool Transfer", "Загрузка инструментов извне"],
  T1140: ["Deobfuscate/Decode Files or Information", "Декодирование скрытых данных"],
  T1490: ["Inhibit System Recovery", "Блокировка восстановления системы"],
  "T1070.004": ["File Deletion", "Удаление файлов (следов)"],
  "T1204.002": ["Malicious File", "Запуск вредоносного файла пользователем"],
  "T1564.001": ["Hidden Files and Directories", "Скрытые файлы и папки"],
  "T1564.003": ["Hidden Window", "Скрытое окно"],
  T1574: ["Hijack Execution Flow", "Перехват потока выполнения"],
  T1622: ["Debugger Evasion", "Обход отладчика"],
};

type Params = Record<string, string | number>;

function fill(s: string, params?: Params): string {
  if (!params) return s;
  return s.replace(/\{(\w+)\}/g, (m, k: string) => (k in params ? String(params[k]) : m));
}

/** Русское склонение по числу: [один, два-четыре, пять]. */
function ruPlural(n: number, forms: [string, string, string]): string {
  const m10 = n % 10;
  const m100 = n % 100;
  if (m10 === 1 && m100 !== 11) return forms[0];
  if (m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14)) return forms[1];
  return forms[2];
}

const words = {
  file: { en: ["file", "files"], ru: ["файл", "файла", "файлов"] },
  day: { en: ["day", "days"], ru: ["день", "дня", "дней"] },
  threat: { en: ["threat", "threats"], ru: ["угроза", "угрозы", "угроз"] },
  warning: { en: ["warning", "warnings"], ru: ["предупреждение", "предупреждения", "предупреждений"] },
} as const;

export type Word = keyof typeof words;

/** Слово в нужной форме для числа: «3 файла», «1 file». */
export function plural(n: number, w: Word, lang: Lang): string {
  if (lang === "en") return n === 1 ? words[w].en[0] : words[w].en[1];
  return ruPlural(n, words[w].ru as unknown as [string, string, string]);
}

/** "file"/"files" in English, файл/файла/файлов in Russian. */
export function filesWord(n: number, lang: Lang): string {
  return plural(n, "file", lang);
}

function locale(lang: Lang) {
  return lang === "ru" ? "ru-RU" : "en-GB";
}

export function formatNumber(n: number, lang: Lang): string {
  return new Intl.NumberFormat(locale(lang)).format(n);
}

export function formatBytes(n: number, lang: Lang): string {
  const units = lang === "ru" ? ["Б", "КБ", "МБ", "ГБ", "ТБ"] : ["B", "KB", "MB", "GB", "TB"];
  if (n < 1024) return `${n} ${units[0]}`;
  let v = n / 1024;
  let i = 1;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  const num = new Intl.NumberFormat(locale(lang), { maximumFractionDigits: v < 10 ? 1 : 0 }).format(v);
  return `${num} ${units[i]}`;
}

export function formatDate(iso: string | null | undefined, lang: Lang): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(locale(lang), {
    day: "2-digit",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

/** Название вида отчёта. */
export function reportKindKey(kind: string): Key {
  return kind === "triage" ? "reports.triage" : kind === "file_scan" ? "reports.fileScan" : "reports.logScan";
}

/** Только дата, без времени. */
export function formatDay(iso: string | null | undefined, lang: Lang): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleDateString(locale(lang), { day: "numeric", month: "short", year: "numeric" });
}

/** Длительность «1:05» / «12:30:04». */
export function formatDuration(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = String(s % 60).padStart(2, "0");
  return h ? `${h}:${String(m).padStart(2, "0")}:${sec}` : `${m}:${sec}`;
}

function initialLang(): Lang {
  const saved = localStorage.getItem("smoky.lang");
  if (saved === "en" || saved === "ru") return saved;
  return navigator.language.toLowerCase().startsWith("ru") ? "ru" : "en";
}

export interface I18n {
  lang: Lang;
  setLang: (l: Lang) => void;
  t: (k: Key, params?: Params) => string;
  /** Текст ошибки бэкенда: коды `@код|параметр` переводятся, прочее — как есть. */
  te: (raw: string | null | undefined) => string;
  /** Название категории находки. */
  tCat: (category: string) => string;
  /** «Что это» и «что делать» для категории. */
  explain: (category: string) => { what?: string; todo?: string };
  /** Шаг проверки системы. */
  tStep: (what: string) => string;
  /** Название техники MITRE. */
  tMitre: (id: string) => string | undefined;
  num: (n: number) => string;
}

const Ctx = createContext<I18n | null>(null);

export function I18nProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(initialLang);
  const setLang = (l: Lang) => {
    localStorage.setItem("smoky.lang", l);
    document.documentElement.lang = l;
    setLangState(l);
  };
  document.documentElement.lang = lang;
  const value: I18n = { ...translator(lang), setLang };
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

/** Переводы для языка без React: для отчёта в HTML и проверок. */
export function translator(lang: Lang): Omit<I18n, "setLang"> {
  const t = (k: Key, params?: Params) => fill(dicts[lang][k] ?? en[k], params);
  const te = (raw: string | null | undefined) => {
    if (!raw) return "";
    if (!raw.startsWith("@")) return raw;
    const [code, ...rest] = raw.slice(1).split("|");
    const key = `err.${code}` as Key;
    if (!(key in en)) return raw;
    return t(key, { 0: rest.join("|") });
  };
  const li = lang === "ru" ? 1 : 0;
  return {
    lang,
    t,
    te,
    tCat: (c) => (lang === "ru" ? categories[c]?.ru ?? c : c),
    explain: (c) => ({ what: categories[c]?.what[li], todo: categories[c]?.todo?.[li] }),
    tStep: (w) => (lang === "ru" ? steps[w] ?? w : w),
    tMitre: (id) => mitre[id]?.[li],
    num: (n) => formatNumber(n, lang),
  };
}

export function useI18n(): I18n {
  const c = useContext(Ctx);
  if (!c) throw new Error("I18nProvider missing");
  return c;
}
