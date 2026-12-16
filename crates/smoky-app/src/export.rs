//! Выгрузка для специалиста: один zip, который пользователь отправляет
//! тому, кто помогает разобраться. Внутри:
//!
//! - `report.html` и `scan.json` — последний отчёт триажа (HTML собирает
//!   окно, у CLI его нет);
//! - `logs\*.evtx` — журналы событий за последние дни, выгруженные как
//!   `wevtutil epl`;
//! - `baseline.json` — полный снимок с последнего триажа с правами:
//!   автозапуск, службы, задания, администраторы, фаервол;
//! - `file-hashes.csv` — SHA-256 и подпись файлов из находок WARN и ALERT;
//! - `manifest.json` — что и откуда выгружено;
//! - `SHA256SUMS.txt` — хэши всех файлов архива для `sha256sum -c`.
//!
//! Архив предназначен для инструментов специалиста; smoky его обратно не
//! открывает. В сеть ничего не отправляется.

use crate::{AppError, Result};
use chrono::{DateTime, Local};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use smoky_core::{Report, Severity};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};

/// Журналы в выгрузке. Отсутствующие на компьютере (Sysmon и т. п.)
/// пропускаются с пометкой в `manifest.json`.
pub const CHANNELS: &[&str] = &[
    "Security",
    "System",
    "Application",
    "Microsoft-Windows-PowerShell/Operational",
    "Windows PowerShell",
    "Microsoft-Windows-Windows Defender/Operational",
    "Microsoft-Windows-TaskScheduler/Operational",
    "Microsoft-Windows-Sysmon/Operational",
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "Microsoft-Windows-WMI-Activity/Operational",
    "Microsoft-Windows-Bits-Client/Operational",
];

/// Сколько файлов из находок хэшировать, не больше.
pub const MAX_HASHED_FILES: usize = 1000;
/// Файлы больше этого не хэшируются (образы дисков, базы).
const MAX_HASH_BYTES: u64 = 512 * 1024 * 1024;
/// Формат архива: растёт, если меняется его устройство.
pub const FORMAT: u32 = 1;

pub struct ExportOptions {
    /// Куда записать zip.
    pub out: PathBuf,
    /// Журналы за последние дни; 0 — целиком.
    pub days: u32,
    /// `scan.json` триажа; `None` — последний отчёт триажа.
    pub report: Option<PathBuf>,
    /// HTML-отчёт, собранный окном.
    pub html: Option<String>,
    /// Журналы, уже выгруженные исполнителем с правами; `None` — выгрузить
    /// в этом процессе.
    pub logs: Option<PreparedLogs>,
    pub cancel: Option<Arc<AtomicBool>>,
}

/// Журналы, выгруженные заранее (исполнителем с правами администратора).
/// При упаковке хэш каждого файла сверяется с `entries`: между выгрузкой и
/// упаковкой файлы лежат в каталоге пользователя.
pub struct PreparedLogs {
    pub dir: PathBuf,
    pub entries: Vec<LogEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogStatus {
    Exported,
    /// Журнала нет на этом компьютере.
    Missing,
    /// Нужны права администратора.
    Denied,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogEntry {
    pub channel: String,
    /// Путь внутри архива.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    pub status: LogStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportRef {
    pub started: DateTime<Local>,
    pub alerts: usize,
    pub warns: usize,
    pub infos: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub format: u32,
    pub smoky_version: String,
    pub created: DateTime<Local>,
    pub computer: String,
    /// Журналы выгружены с правами администратора (иначе без Security).
    pub elevated: bool,
    /// Окно журналов в днях; 0 — журналы целиком.
    pub window_days: u32,
    /// Отчёт триажа в архиве (`scan.json`).
    pub report: Option<ReportRef>,
    /// В архиве есть `report.html`.
    pub html: bool,
    pub logs: Vec<LogEntry>,
    /// Строк в `file-hashes.csv`.
    pub file_hashes: usize,
    /// Снимок системы в архиве (`baseline.json`).
    #[serde(default)]
    pub baseline: Option<BaselineRef>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineRef {
    pub created: Option<DateTime<Local>>,
    /// Снимок сделан тем же триажем, что и отчёт в архиве.
    pub matches_report: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportResult {
    pub path: String,
    pub size: u64,
    pub manifest: Manifest,
}

/// Временный каталог, который удаляется в любом случае.
struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn io(path: &Path, e: impl std::fmt::Display) -> AppError {
    AppError::Io(format!("{}: {e}", path.display()))
}

fn cancelled_err() -> AppError {
    AppError::Io("@export_cancelled".into())
}

fn sha256_hex(path: &Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut h)?;
    Ok(hex::encode(h.finalize()))
}

/// Выгрузить журналы [`CHANNELS`] в новый каталог `dir` (его не должно
/// быть). Нужны права администратора, иначе Security пропускается.
/// `progress(номер, всего, журнал)`.
pub fn export_logs(
    dir: &Path,
    days: u32,
    cancelled: &dyn Fn() -> bool,
    progress: &mut dyn FnMut(usize, usize, &str),
) -> Result<Vec<LogEntry>> {
    std::fs::create_dir(dir).map_err(|e| io(dir, e))?;
    let window_ms = (days > 0).then(|| u64::from(days) * 24 * 60 * 60 * 1000);
    let mut logs = Vec::new();
    for (i, channel) in CHANNELS.iter().enumerate() {
        if cancelled() {
            return Err(cancelled_err());
        }
        progress(i + 1, CHANNELS.len(), channel);
        let name = smoky_collectors::events::export_file_name(channel);
        let target = dir.join(&name);
        let res = smoky_collectors::events::export_log(channel, &target, window_ms)
            .map_err(|e| match e {
                smoky_collectors::events::ExportError::Missing => (LogStatus::Missing, None),
                smoky_collectors::events::ExportError::Denied => (LogStatus::Denied, None),
                smoky_collectors::events::ExportError::Other(m) => (LogStatus::Failed, Some(m)),
            })
            .and_then(|()| {
                sha256_hex(&target).map_err(|e| (LogStatus::Failed, Some(e.to_string())))
            });
        let entry = match res {
            Ok(sha) => LogEntry {
                channel: (*channel).to_owned(),
                file: Some(format!("logs/{name}")),
                status: LogStatus::Exported,
                error: None,
                bytes: std::fs::metadata(&target).map(|m| m.len()).unwrap_or(0),
                sha256: Some(sha),
            },
            Err((status, error)) => {
                let _ = std::fs::remove_file(&target);
                LogEntry {
                    channel: (*channel).to_owned(),
                    file: None,
                    status,
                    error,
                    bytes: 0,
                    sha256: None,
                }
            }
        };
        logs.push(entry);
    }
    Ok(logs)
}

/// Собрать выгрузку. `progress(шаг, всего, что делаем)`.
pub fn export(
    opts: &ExportOptions,
    progress: &mut dyn FnMut(usize, usize, &str),
) -> Result<ExportResult> {
    let cancelled = || {
        opts.cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
    };
    let log_steps = if opts.logs.is_some() {
        0
    } else {
        CHANNELS.len()
    };
    let total = log_steps + 3;

    let tmp = TempDir(
        std::env::temp_dir().join(format!("smoky-export-{}", uuid::Uuid::new_v4().simple())),
    );
    std::fs::create_dir_all(&tmp.0).map_err(|e| io(&tmp.0, e))?;
    let mut notes = Vec::new();

    // Отчёт триажа
    progress(1, total, "Report");
    let report_path = opts.report.clone().or_else(latest_triage);
    let report = match &report_path {
        Some(p) => {
            let r = crate::reports::load(p)?;
            std::fs::copy(p, tmp.0.join("scan.json")).map_err(|e| io(p, e))?;
            Some(r)
        }
        None => {
            notes.push("No triage report: run System check before exporting.".to_owned());
            None
        }
    };
    let baseline = copy_baseline(&tmp.0, report.as_ref());
    match &baseline {
        None => notes.push(
            "No baseline.json: it is saved by a system check with administrator rights.".to_owned(),
        ),
        Some(b) if !b.matches_report && report.is_some() => {
            notes.push("baseline.json is from a different system check than scan.json.".to_owned())
        }
        _ => {}
    }
    let html = match (&opts.html, &report) {
        (Some(h), Some(_)) => {
            std::fs::write(tmp.0.join("report.html"), h)
                .map_err(|e| io(&tmp.0.join("report.html"), e))?;
            true
        }
        (None, Some(_)) => {
            notes.push(
                "report.html is made by the smoky app; this export was made by smoky-cli."
                    .to_owned(),
            );
            false
        }
        _ => false,
    };

    // Журналы
    let (logs_dir, logs, elevated) = match &opts.logs {
        Some(p) => (p.dir.clone(), p.entries.clone(), true),
        None => {
            let dir = tmp.0.join("logs");
            let logs = export_logs(&dir, opts.days, &cancelled, &mut |i, _, what| {
                progress(1 + i, total, what)
            })?;
            (dir, logs, crate::paths::elevated())
        }
    };
    if logs.iter().any(|l| l.status == LogStatus::Denied) {
        notes.push("Some logs need administrator rights and were not exported.".to_owned());
    }

    // Хэши файлов из находок
    if cancelled() {
        return Err(cancelled_err());
    }
    progress(log_steps + 2, total, "File hashes");
    let paths = report.as_ref().map(finding_paths).unwrap_or_default();
    let (csv, hashed) = hash_csv(&paths);
    std::fs::write(tmp.0.join("file-hashes.csv"), csv)
        .map_err(|e| io(&tmp.0.join("file-hashes.csv"), e))?;
    if paths.len() >= MAX_HASHED_FILES {
        notes.push(format!(
            "Only the first {MAX_HASHED_FILES} files from findings were hashed."
        ));
    }
    if report.is_some() {
        notes.push(
            "File hashes were computed at export time, not at the time of the report.".to_owned(),
        );
    }

    // Описание и упаковка
    if cancelled() {
        return Err(cancelled_err());
    }
    progress(log_steps + 3, total, "Archive");
    let computer = report
        .as_ref()
        .map(|r| r.system.computer_name.clone())
        .filter(|c| !c.is_empty())
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .unwrap_or_default();
    let manifest = Manifest {
        format: FORMAT,
        smoky_version: env!("CARGO_PKG_VERSION").to_owned(),
        created: Local::now(),
        computer,
        elevated,
        window_days: opts.days,
        report: report.as_ref().map(|r| ReportRef {
            started: r.started,
            alerts: r.count(Severity::Alert),
            warns: r.count(Severity::Warn),
            infos: r.count(Severity::Info),
        }),
        html,
        logs,
        file_hashes: hashed,
        baseline,
        notes,
    };
    let json = serde_json::to_string_pretty(&manifest).map_err(|e| AppError::Io(e.to_string()))?;
    std::fs::write(tmp.0.join("manifest.json"), json)
        .map_err(|e| io(&tmp.0.join("manifest.json"), e))?;

    let size = pack(&tmp.0, &logs_dir, &manifest.logs, &opts.out)?;
    Ok(ExportResult {
        path: opts.out.display().to_string(),
        size,
        manifest,
    })
}

/// Где лежит `baseline.json`: у установленной копии — `state\` рядом с
/// exe (его пишет триаж с правами), иначе — `scans\`.
fn baseline_path() -> PathBuf {
    let protected = crate::paths::exe_dir().join("state").join("baseline.json");
    if crate::paths::exe_dir_protected() && protected.is_file() {
        protected
    } else {
        crate::paths::scans_dir().join("baseline.json")
    }
}

/// Скопировать `baseline.json` в каталог выгрузки, если он есть и читается.
fn copy_baseline(dir: &Path, report: Option<&Report>) -> Option<BaselineRef> {
    copy_baseline_from(&baseline_path(), dir, report)
}

fn copy_baseline_from(src: &Path, dir: &Path, report: Option<&Report>) -> Option<BaselineRef> {
    let bytes = std::fs::read(src).ok()?;
    let b: smoky_analysis::baseline::Baseline = serde_json::from_slice(&bytes).ok()?;
    std::fs::write(dir.join("baseline.json"), &bytes).ok()?;
    // Снимок пишется в середине триажа: между началом и концом отчёта
    let matches_report = match (b.created, report) {
        (Some(c), Some(r)) => r.started <= c && c <= r.finished,
        _ => false,
    };
    Some(BaselineRef {
        created: b.created,
        matches_report,
    })
}

/// `scan.json` последнего триажа.
fn latest_triage() -> Option<PathBuf> {
    crate::reports::list(&crate::paths::scans_dir())
        .into_iter()
        .find(|e| e.kind == crate::reports::Kind::Triage)
        .map(|e| PathBuf::from(e.path))
}

/// Пути к файлам Windows в строке: `C:\...\x.exe` до расширения
/// исполняемого файла или скрипта.
static PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b[a-z]:\\[^"<>|*?\r\n\t]*?\.(?:exe|dll|sys|scr|com|cpl|ocx|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|msi|lnk|jar)\b"#,
    )
    .expect("regex")
});
static ENV_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"%([A-Za-z0-9_()]+)%").expect("regex"));

fn collect_strings(v: &serde_json::Value, out: &mut Vec<String>) {
    match v {
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Array(a) => a.iter().for_each(|x| collect_strings(x, out)),
        serde_json::Value::Object(o) => o.values().for_each(|x| collect_strings(x, out)),
        _ => {}
    }
}

/// Пути к файлам из находок WARN и ALERT: из данных и сообщений,
/// с раскрытыми `%SystemRoot%` и подобными. Без повторов, не больше
/// [`MAX_HASHED_FILES`].
pub fn finding_paths(report: &Report) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for f in report
        .findings
        .iter()
        .filter(|f| f.severity != Severity::Info)
    {
        let mut strings = vec![f.message.clone()];
        collect_strings(&f.data, &mut strings);
        for s in strings {
            let s = ENV_RE.replace_all(&s, |c: &regex::Captures| {
                std::env::var(&c[1]).unwrap_or_else(|_| c[0].to_owned())
            });
            for m in PATH_RE.find_iter(&s) {
                let p = m.as_str().to_owned();
                if seen.insert(p.to_lowercase()) {
                    out.push(p);
                    if out.len() >= MAX_HASHED_FILES {
                        return out;
                    }
                }
            }
        }
    }
    out
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_owned()
    }
}

/// `file-hashes.csv`: путь, SHA-256, размер, состояние подписи, подписант.
/// Возвращает текст и число строк.
fn hash_csv(paths: &[String]) -> (String, usize) {
    let mut csv = String::from("path,sha256,size,signature,signer\n");
    for p in paths {
        let (sha, size, sig, signer) = match std::fs::metadata(p) {
            Ok(m) if m.is_file() => {
                let sha = if m.len() > MAX_HASH_BYTES {
                    "too_large".to_owned()
                } else {
                    smoky_collectors::files::sha256_file(p).unwrap_or_else(|| "unreadable".into())
                };
                let s = smoky_collectors::files::verify(p);
                (sha, m.len().to_string(), s.status, s.signer)
            }
            Ok(_) => (
                String::new(),
                String::new(),
                "NotAFile".into(),
                String::new(),
            ),
            Err(_) => (
                String::new(),
                String::new(),
                "FileNotFound".into(),
                String::new(),
            ),
        };
        csv.push_str(&format!(
            "{},{},{},{},{}\n",
            csv_field(p),
            sha,
            size,
            csv_field(&sig),
            csv_field(&signer)
        ));
    }
    (csv, paths.len())
}

/// Файл архива: имя внутри, путь на диске, ожидаемый SHA-256.
type ArchiveFile = (String, PathBuf, Option<String>);

/// Файлы в порядке архива: отчёт, хэши, журналы, описание. Журналы берутся
/// только из `logs` и только с именами, которые даёт [`CHANNELS`]: чужие
/// файлы в каталоге журналов в архив не попадут.
fn archive_files(dir: &Path, logs_dir: &Path, logs: &[LogEntry]) -> Result<Vec<ArchiveFile>> {
    let mut files = Vec::new();
    for name in [
        "report.html",
        "scan.json",
        "baseline.json",
        "file-hashes.csv",
    ] {
        if dir.join(name).is_file() {
            files.push((name.to_owned(), dir.join(name), None));
        }
    }
    for l in logs.iter().filter(|l| l.status == LogStatus::Exported) {
        let name = smoky_collectors::events::export_file_name(&l.channel);
        if !CHANNELS.contains(&l.channel.as_str())
            || l.file.as_deref() != Some(format!("logs/{name}").as_str())
            || l.sha256.is_none()
        {
            return Err(AppError::Io(format!("@export_log_changed|{}", l.channel)));
        }
        files.push((
            format!("logs/{name}"),
            logs_dir.join(&name),
            l.sha256.clone(),
        ));
    }
    files.push(("manifest.json".to_owned(), dir.join("manifest.json"), None));
    Ok(files)
}

/// Упаковать в zip с `SHA256SUMS.txt`; вернуть размер архива. Хэш журнала
/// считается по тем же байтам, что пишутся в архив, и сверяется с
/// ожидаемым. Пишет во временный файл рядом и переименовывает:
/// недописанный архив не остаётся под нужным именем.
fn pack(dir: &Path, logs_dir: &Path, logs: &[LogEntry], out: &Path) -> Result<u64> {
    use zip::write::SimpleFileOptions;
    let files = archive_files(dir, logs_dir, logs)?;
    let part = out.with_extension("zip.part");
    let file = std::fs::File::create(&part).map_err(|e| io(&part, e))?;
    let mut zip = zip::ZipWriter::new(std::io::BufWriter::new(file));
    let options = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .large_file(true);
    let mut sums = String::new();
    let res = (|| -> Result<()> {
        for (name, path, expected) in files {
            zip.start_file(name.as_str(), options)
                .map_err(|e| io(&part, e))?;
            let mut f = std::fs::File::open(&path).map_err(|e| io(&path, e))?;
            let mut h = Sha256::new();
            let mut buf = vec![0u8; 1 << 16];
            loop {
                let n = f.read(&mut buf).map_err(|e| io(&path, e))?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
                zip.write_all(&buf[..n]).map_err(|e| io(&part, e))?;
            }
            let sha = hex::encode(h.finalize());
            if expected.is_some_and(|e| !e.eq_ignore_ascii_case(&sha)) {
                return Err(AppError::Io(format!("@export_log_changed|{name}")));
            }
            sums.push_str(&format!("{sha}  {name}\n"));
        }
        zip.start_file("SHA256SUMS.txt", options)
            .map_err(|e| io(&part, e))?;
        zip.write_all(sums.as_bytes()).map_err(|e| io(&part, e))?;
        let mut w = zip.finish().map_err(|e| io(&part, e))?;
        w.flush().map_err(|e| io(&part, e))?;
        Ok(())
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(&part);
        return Err(e);
    }
    let _ = std::fs::remove_file(out);
    std::fs::rename(&part, out).map_err(|e| io(out, e))?;
    Ok(std::fs::metadata(out).map(|m| m.len()).unwrap_or(0))
}

/// Описание из готового архива (после выгрузки в процессе с правами).
pub fn read_manifest(zip_path: &Path) -> Result<Manifest> {
    let file = std::fs::File::open(zip_path).map_err(|e| io(zip_path, e))?;
    let mut zip = zip::ZipArchive::new(file).map_err(|e| io(zip_path, e))?;
    let mut entry = zip.by_name("manifest.json").map_err(|e| io(zip_path, e))?;
    let mut text = String::new();
    entry
        .by_ref()
        .take(1 << 20)
        .read_to_string(&mut text)
        .map_err(|e| io(zip_path, e))?;
    serde_json::from_str(&text).map_err(|e| io(zip_path, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoky_core::Finding;

    fn report(findings: Vec<Finding>) -> Report {
        Report {
            smoky_version: "0".into(),
            started: Local::now(),
            finished: Local::now(),
            system: Default::default(),
            findings,
            targets: Vec::new(),
        }
    }

    #[test]
    fn paths_from_warn_and_alert_findings() {
        let r = report(vec![
            Finding::new("Windows Services", Severity::Warn, "Suspicious services detected (2)")
                .with_data(serde_json::json!([
                    {"name": "Focusrite", "path_name": "\"D:\\Focusrite Control\\Server\\ControlServer.exe\" service"},
                    {"name": "pg", "path_name": "\"D:\\PostgreSQL\\18\\bin\\pg_ctl.exe\" runservice -D \"D:\\PostgreSQL\\18\\data\" -w"},
                ])),
            Finding::new("Processes", Severity::Alert, "x")
                .with_data(serde_json::json!({"cmd": "powershell -f C:\\Users\\u\\AppData\\Local\\Temp\\a.ps1 & c:\\users\\U\\appdata\\local\\temp\\A.PS1"})),
            // INFO не хэшируем
            Finding::new("Scheduled Tasks", Severity::Info, "signed")
                .with_data(serde_json::json!([{"path": "C:\\Program Files\\x\\upd.exe"}])),
        ]);
        let p = finding_paths(&r);
        assert_eq!(
            p,
            vec![
                "D:\\Focusrite Control\\Server\\ControlServer.exe",
                "D:\\PostgreSQL\\18\\bin\\pg_ctl.exe",
                "C:\\Users\\u\\AppData\\Local\\Temp\\a.ps1",
            ]
        );
    }

    #[test]
    fn csv_escapes_and_marks_missing() {
        let (csv, n) = hash_csv(&["Z:\\no,such\\file.exe".to_owned()]);
        assert_eq!(n, 1);
        assert_eq!(
            csv,
            "path,sha256,size,signature,signer\n\"Z:\\no,such\\file.exe\",,,FileNotFound,\n"
        );
    }

    fn manifest(logs: Vec<LogEntry>) -> Manifest {
        Manifest {
            format: FORMAT,
            smoky_version: "0".into(),
            created: Local::now(),
            computer: "PC".into(),
            elevated: false,
            window_days: 7,
            report: None,
            html: false,
            logs,
            file_hashes: 0,
            baseline: None,
            notes: vec![],
        }
    }

    fn system_log(sha256: &str) -> LogEntry {
        LogEntry {
            channel: "System".into(),
            file: Some("logs/System.evtx".into()),
            status: LogStatus::Exported,
            error: None,
            bytes: 7,
            sha256: Some(sha256.into()),
        }
    }

    /// Каталог выгрузки: отчёт, хэши, журнал System и лишний файл в журналах.
    fn staged() -> (PathBuf, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("smoky-pack-{}", uuid::Uuid::new_v4().simple()));
        let logs = dir.join("logs");
        std::fs::create_dir_all(&logs).unwrap();
        std::fs::write(dir.join("scan.json"), b"{}").unwrap();
        std::fs::write(dir.join("file-hashes.csv"), b"path\n").unwrap();
        std::fs::write(logs.join("System.evtx"), b"ElfFile").unwrap();
        std::fs::write(logs.join("planted.exe"), b"MZ").unwrap();
        (dir, logs)
    }

    /// Хэш не важен: такие записи отбрасываются до сверки.
    const ANY_SHA: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    #[test]
    fn pack_writes_sums_and_manifest() {
        let (dir, logs_dir) = staged();
        let real = sha256_hex(&logs_dir.join("System.evtx")).unwrap();
        let logs = vec![system_log(&real)];
        std::fs::write(
            dir.join("manifest.json"),
            serde_json::to_string(&manifest(logs.clone())).unwrap(),
        )
        .unwrap();
        let out = dir.with_extension("zip");
        pack(&dir, &logs_dir, &logs, &out).unwrap();

        let mut zip = zip::ZipArchive::new(std::fs::File::open(&out).unwrap()).unwrap();
        let names: Vec<_> = (0..zip.len())
            .map(|i| zip.by_index(i).unwrap().name().unwrap().into_owned())
            .collect();
        // planted.exe не попал: журналы берутся по списку, а не из каталога
        assert_eq!(
            names,
            [
                "scan.json",
                "file-hashes.csv",
                "logs/System.evtx",
                "manifest.json",
                "SHA256SUMS.txt"
            ]
        );
        let mut sums = String::new();
        zip.by_name("SHA256SUMS.txt")
            .unwrap()
            .read_to_string(&mut sums)
            .unwrap();
        // sha256("{}")
        assert!(sums.starts_with(
            "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a  scan.json\n"
        ));
        assert!(sums.contains(&format!("{real}  logs/System.evtx\n")));
        assert_eq!(read_manifest(&out).unwrap().computer, "PC");
        assert!(!out.with_extension("zip.part").exists());

        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::remove_file(&out).unwrap();
    }

    #[test]
    fn pack_rejects_changed_or_foreign_logs() {
        let (dir, logs_dir) = staged();
        std::fs::write(dir.join("manifest.json"), b"{}").unwrap();
        let out = dir.with_extension("zip");
        let err = |logs: &[LogEntry]| pack(&dir, &logs_dir, logs, &out).unwrap_err().to_string();

        // Журнал подменили после выгрузки
        assert!(err(&[system_log(&"0".repeat(64))]).starts_with("@export_log_changed|"));
        // Чужое имя файла или канал не из списка
        let mut foreign = system_log(ANY_SHA);
        foreign.file = Some("logs/../planted.exe".into());
        assert!(err(&[foreign]).starts_with("@export_log_changed|"));
        let mut other = system_log(ANY_SHA);
        other.channel = "Custom/Log".into();
        other.file = Some("logs/Custom%4Log.evtx".into());
        assert!(err(&[other]).starts_with("@export_log_changed|"));
        // Недописанный архив убран
        assert!(!out.exists() && !out.with_extension("zip.part").exists());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn baseline_is_copied_and_matched_to_report() {
        let dir = std::env::temp_dir().join(format!("smoky-bl-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let r = report(vec![]);
        let src = dir.join("src.json");
        let mid = r.started + (r.finished - r.started) / 2;
        let write = |created: Option<DateTime<Local>>| {
            let b = smoky_analysis::baseline::Baseline {
                created,
                items: Default::default(),
            };
            std::fs::write(&src, serde_json::to_string(&b).unwrap()).unwrap();
        };

        write(Some(mid));
        let b = copy_baseline_from(&src, &dir, Some(&r)).unwrap();
        assert!(b.matches_report);
        assert!(dir.join("baseline.json").is_file());

        write(Some(r.started - chrono::Duration::days(1)));
        assert!(
            !copy_baseline_from(&src, &dir, Some(&r))
                .unwrap()
                .matches_report
        );

        // Битый или отсутствующий файл — без baseline
        std::fs::write(&src, b"not json").unwrap();
        assert!(copy_baseline_from(&src, &dir, Some(&r)).is_none());
        assert!(copy_baseline_from(&dir.join("none.json"), &dir, Some(&r)).is_none());

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
