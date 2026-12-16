//! Проверка файлов: обход каталогов, SHA-256, сигнатуры YARA-X, подпись.

use serde::Serialize;
use sha2::{Digest, Sha256};
use smoky_analysis::FileInspector;
use smoky_core::snapshot::SignatureInfo;
use smoky_core::{Finding, Severity};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::sync::{mpsc, Mutex};
use std::time::Duration;

use crate::archive::{self, ArchiveLimits};

/// Совпадение правила YARA (или встроенной эвристики smoky).
#[derive(Debug, Clone, Default, Serialize)]
pub struct RuleMatch {
    pub rule: String,
    pub namespace: String,
    pub description: String,
    pub author: String,
    /// Оценка правила из YARA Forge (0–100); без неё считаем 70.
    pub score: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reference: String,
    /// Где внутри архива сработало (`папка/файл.exe`, вложенные через
    /// `!`); пусто — сам файл.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub location: String,
}

/// Файл, на котором сработали сигнатуры.
#[derive(Debug, Clone, Serialize)]
pub struct Detection {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    /// Почему не посчитан SHA-256 (файл заблокирован и т.п.): пустой хэш
    /// не должен молча уходить в отчёт и проверку репутации.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash_error: Option<String>,
    pub severity: Severity,
    pub matches: Vec<RuleMatch>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureInfo>,
    /// Пометка «скачано из интернета»: откуда файл получен.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<smoky_core::motw::ZoneInfo>,
}

impl Detection {
    pub fn max_score(&self) -> i64 {
        self.matches.iter().map(|m| m.score).max().unwrap_or(0)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SkippedFile {
    pub path: String,
    pub reason: String,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

#[derive(Debug, Default, Serialize)]
pub struct ScanSummary {
    /// Проверку отменили — список неполный.
    pub cancelled: bool,
    pub files_scanned: usize,
    pub bytes_scanned: u64,
    /// Из них не читались: не менялись с прошлой чистой проверки.
    #[serde(skip_serializing_if = "is_zero")]
    pub files_cached: usize,
    pub detections: Vec<Detection>,
    pub skipped: Vec<SkippedFile>,
    /// Совпадения, убранные как известные ложные срабатывания
    /// (`rules/community/false-positives.toml`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub suppressed: Vec<smoky_core::community::Suppressed>,
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Файлы больше — пропускаются.
    pub max_file_size: u64,
    /// Время на один файл.
    pub timeout: Duration,
    /// Потоков сканирования (0 — по числу ядер).
    pub threads: usize,
    /// Флаг отмены: выставили — потоки доделывают текущий файл и выходят.
    pub cancel: Option<Arc<AtomicBool>>,
    /// Проверять содержимое ZIP-архивов; `None` — не заглядывать внутрь.
    pub archives: Option<ArchiveLimits>,
    /// Статический анализ PE и проверка обманчивых имён файлов.
    pub heuristics: bool,
    /// Кэш чистых файлов: неизменившиеся с прошлой проверки этой же
    /// базой не читаются повторно.
    pub cache: Option<Arc<crate::cache::ScanCache>>,
    /// Встроенный движок сигнатур ClamAV: проверяет те же байты, что и
    /// YARA, включая файлы внутри архивов.
    pub clam: Option<Arc<crate::clamsig::ClamDb>>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            max_file_size: 100 * 1024 * 1024,
            timeout: Duration::from_secs(30),
            threads: 0,
            cancel: None,
            archives: Some(ArchiveLimits::default()),
            heuristics: true,
            cache: None,
            clam: None,
        }
    }
}

/// Порог оценки правила для ALERT; ниже — WARN.
pub const ALERT_SCORE: i64 = 80;
const DEFAULT_SCORE: i64 = 70;

/// Издатели, чья подпись снимает ALERT (из встроенных правил:
/// `processes.trusted_signers`, сравнение по префиксу).
static TRUSTED_SIGNERS: std::sync::LazyLock<Vec<String>> =
    std::sync::LazyLock::new(|| smoky_core::Rules::builtin().processes.trusted_signers);

fn trusted_vendor(sig: &SignatureInfo) -> bool {
    sig.trusted
        && TRUSTED_SIGNERS
            .iter()
            .any(|t| sig.signer.to_lowercase().starts_with(&t.to_lowercase()))
}

/// Уровень находки по оценкам правил и подписи файла.
///
/// Подпись понижает уровень на ступень, но осторожно:
/// - WARN → INFO — любая валидная подпись (правила на хакерские утилиты и
///   упаковщики часто срабатывают на подписанный софт);
/// - ALERT → WARN — только подпись доверенного издателя (Microsoft):
///   вредонос, подписанный украденным сертификатом, остаётся ALERT и
///   уходит в карантин.
pub fn severity(max_score: i64, signature: Option<&SignatureInfo>) -> Severity {
    severity_with(max_score, signature, false)
}

/// То же, но `engine_alert` — ALERT второго движка (ClamAV): его сигнатуры
/// точечные, подписью не понижаются вовсе.
pub fn severity_with(
    max_score: i64,
    signature: Option<&SignatureInfo>,
    engine_alert: bool,
) -> Severity {
    let base = if max_score >= ALERT_SCORE {
        Severity::Alert
    } else {
        Severity::Warn
    };
    let trusted = signature.is_some_and(|s| s.trusted);
    let vendor = signature.is_some_and(trusted_vendor);
    match base {
        Severity::Alert if vendor && !engine_alert => Severity::Warn,
        Severity::Alert => Severity::Alert,
        Severity::Warn if trusted => Severity::Info,
        s => s,
    }
}

/// Уровень обнаружения по всем совпадениям.
pub fn detection_severity(matches: &[RuleMatch], signature: Option<&SignatureInfo>) -> Severity {
    let max = matches.iter().map(|m| m.score).max().unwrap_or(0);
    let engine_alert = matches
        .iter()
        .any(|m| m.namespace == "ClamAV" && m.score >= ALERT_SCORE);
    severity_with(max, signature, engine_alert)
}

pub(crate) fn meta_rule(rule: &yara_x::Rule<'_, '_>) -> RuleMatch {
    let mut m = RuleMatch {
        rule: rule.identifier().to_string(),
        namespace: rule.namespace().to_string(),
        description: String::new(),
        author: String::new(),
        score: DEFAULT_SCORE,
        ..Default::default()
    };
    for (key, value) in rule.metadata() {
        match (key, value) {
            ("description", yara_x::MetaValue::String(s)) => m.description = s.to_string(),
            ("author", yara_x::MetaValue::String(s)) => m.author = s.to_string(),
            ("reference", yara_x::MetaValue::String(s)) => m.reference = s.to_string(),
            ("score", yara_x::MetaValue::Integer(i)) => m.score = i,
            ("score", yara_x::MetaValue::String(s)) => {
                if let Ok(i) = s.trim().parse() {
                    m.score = i;
                }
            }
            _ => {}
        }
    }
    m
}

pub(crate) fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// Развернуть цели в список файлов. Ссылки не раскрываем — так обход не
/// уходит в циклы и за пределы выбранной папки.
pub fn collect_files(targets: &[PathBuf], skipped: &mut Vec<SkippedFile>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for t in targets {
        for entry in walkdir::WalkDir::new(t).follow_links(false) {
            match entry {
                Ok(e) if e.file_type().is_file() => {
                    if let Some(reason) = cloud_placeholder(&e) {
                        skipped.push(SkippedFile {
                            path: e.path().display().to_string(),
                            reason,
                        });
                    } else {
                        out.push(e.into_path());
                    }
                }
                // Ссылки и junction не раскрываем, но и не молчим о них:
                // иначе пропуск выглядел бы как «чисто»
                Ok(e) if e.path_is_symlink() => skipped.push(SkippedFile {
                    path: e.path().display().to_string(),
                    reason: "link not followed".into(),
                }),
                Ok(_) => {}
                Err(err) => skipped.push(SkippedFile {
                    path: err
                        .path()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| t.display().to_string()),
                    reason: err
                        .io_error()
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| err.to_string()),
                }),
            }
        }
    }
    out
}

/// Облачный файл-заглушка (OneDrive и т.п.): чтение скачало бы его
/// целиком. Такие пропускаем с причиной.
#[cfg(windows)]
fn cloud_placeholder(e: &walkdir::DirEntry) -> Option<String> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_OFFLINE: u32 = 0x1000;
    const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x40000;
    const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;
    let attrs = e.metadata().ok()?.file_attributes();
    (attrs
        & (FILE_ATTRIBUTE_OFFLINE
            | FILE_ATTRIBUTE_RECALL_ON_OPEN
            | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
        != 0)
        .then(|| "cloud file not downloaded".into())
}

#[cfg(not(windows))]
fn cloud_placeholder(_: &walkdir::DirEntry) -> Option<String> {
    None
}

/// Прогресс: (проверено, всего, текущий файл).
pub type Progress<'a> = &'a (dyn Fn(usize, usize, &Path) + Sync);

enum Outcome {
    Clean(u64),
    /// Чист по кэшу: не менялся с прошлой проверки.
    Cached(u64),
    Hit(Detection),
    Skip(SkippedFile),
    /// Файл проверен, но часть содержимого архива — нет.
    Partial(SkippedFile),
    /// Совпадение убрано как известное ложное срабатывание.
    Suppressed(smoky_core::community::Suppressed),
}

/// Встроенные правила эвристик (имена файлов, PE). Как и
/// `TRUSTED_SIGNERS`, берутся из встроенного набора.
static HEURISTIC_RULES: std::sync::LazyLock<smoky_core::Rules> =
    std::sync::LazyLock::new(smoky_core::Rules::builtin);

/// Совпадение для обманчивого имени файла (RLO, двойное расширение).
pub fn name_match(name: &str, location: &str) -> Option<RuleMatch> {
    let d = smoky_core::filename::deceptive(name, &HEURISTIC_RULES.files)?;
    let rlo = d.mitre == "T1036.002";
    Some(RuleMatch {
        rule: if rlo {
            "SMOKY_RLO_File_Name"
        } else {
            "SMOKY_Double_Extension"
        }
        .into(),
        namespace: "smoky-heuristics".into(),
        description: d.reason,
        author: "smoky".into(),
        // RLO в имени не бывает случайно; двойное расширение — почти
        // всегда приманка. Обе ниже ALERT: в карантин по имени не уходим
        score: if rlo { 75 } else { 60 },
        reference: format!("MITRE ATT&CK {}", d.mitre),
        location: location.into(),
    })
}

fn is_shortcut(name: &str) -> bool {
    name.len() > 4 && name[name.len() - 4..].eq_ignore_ascii_case(".lnk")
}

fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

fn scan_one(
    scanner: &mut yara_x::Scanner<'_>,
    path: &Path,
    opts: &ScanOptions,
    files: &(dyn FileInspector + Sync),
) -> (Outcome, Vec<Outcome>) {
    let skip = |reason: String| {
        (
            Outcome::Skip(SkippedFile {
                path: path.display().to_string(),
                reason,
            }),
            Vec::new(),
        )
    };
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) => return skip(e.to_string()),
    };
    let size = meta.len();
    if size > opts.max_file_size {
        return skip(format!("больше {} МБ", opts.max_file_size / (1024 * 1024)));
    }
    if opts.cache.as_ref().is_some_and(|c| c.is_clean(path, &meta)) {
        return (Outcome::Cached(size), Vec::new());
    }
    let mut magic = [0u8; 4];
    let magic_len = std::fs::File::open(path)
        .and_then(|mut f| f.read(&mut magic))
        .unwrap_or(0);
    let magic = &magic[..magic_len];
    let is_pe = opts.heuristics && magic.starts_with(b"MZ");
    let is_zip = opts.archives.is_some() && magic == archive::ZIP_MAGIC;
    let is_script = opts.heuristics
        && crate::script::is_script(&path.to_string_lossy(), &HEURISTIC_RULES.scripts);
    let is_lnk = opts.heuristics && is_shortcut(&path.to_string_lossy());

    // PE (и любой файл, если включён движок ClamAV) читаем в память один
    // раз: и для YARA, и для разбора заголовков и сигнатур ClamAV
    let mut pe_data = None;
    let scanned = if is_pe || is_script || is_lnk || opts.clam.is_some() {
        match std::fs::read(path) {
            Ok(d) => {
                let r = scanner.scan(&d).map(|r| {
                    r.matching_rules()
                        .map(|r| meta_rule(&r))
                        .collect::<Vec<_>>()
                });
                pe_data = Some(d);
                r
            }
            Err(e) => return skip(e.to_string()),
        }
    } else {
        scanner
            .scan_file(path)
            .map(|r| r.matching_rules().map(|r| meta_rule(&r)).collect())
    };
    let mut matches: Vec<RuleMatch> = match scanned {
        Ok(m) => m,
        Err(yara_x::ScanError::Timeout) => return skip("таймаут сканирования".into()),
        Err(e) => return skip(e.to_string()),
    };
    let p = path.display().to_string();
    if let (Some(clam), Some(d)) = (&opts.clam, &pe_data) {
        matches.extend(clam_matches(clam, d, ""));
    }
    if opts.heuristics {
        matches.extend(name_match(file_name(&p), ""));
        if let Some(d) = pe_data.as_ref().filter(|_| is_pe) {
            matches.extend(crate::pe::heuristic_match(d, &HEURISTIC_RULES.pe));
        }
        if let Some(d) = pe_data.as_ref().filter(|_| is_script) {
            matches.extend(crate::script::heuristic_match(
                d,
                &HEURISTIC_RULES.scripts,
                "",
            ));
        }
        if let Some(d) = pe_data.as_ref().filter(|_| is_lnk) {
            matches.extend(crate::script::shortcut_match(
                d,
                &HEURISTIC_RULES.scripts,
                "",
            ));
        }
    }
    drop(pe_data);

    let mut partial = Vec::new();
    if let (true, Some(limits)) = (is_zip, &opts.archives) {
        let limits = ArchiveLimits {
            max_entry_size: limits.max_entry_size.min(opts.max_file_size),
            ..limits.clone()
        };
        let mut inner = Vec::new();
        let mut timeouts = 0usize;
        let walked = std::fs::File::open(path)
            .map_err(|e| e.to_string())
            .and_then(|f| {
                archive::walk(std::io::BufReader::new(f), &limits, &mut |e| {
                    match scanner.scan(&e.data) {
                        Ok(r) => inner.extend(r.matching_rules().map(|r| RuleMatch {
                            location: e.name.clone(),
                            ..meta_rule(&r)
                        })),
                        Err(yara_x::ScanError::Timeout) => timeouts += 1,
                        Err(_) => {}
                    }
                    if let Some(clam) = &opts.clam {
                        inner.extend(clam_matches(clam, &e.data, &e.name));
                    }
                    if opts.heuristics {
                        inner.extend(name_match(file_name(&e.name), &e.name));
                        if crate::script::is_script(&e.name, &HEURISTIC_RULES.scripts) {
                            inner.extend(crate::script::heuristic_match(
                                &e.data,
                                &HEURISTIC_RULES.scripts,
                                &e.name,
                            ));
                        }
                        if is_shortcut(&e.name) {
                            inner.extend(crate::script::shortcut_match(
                                &e.data,
                                &HEURISTIC_RULES.scripts,
                                &e.name,
                            ));
                        }
                    }
                })
            });
        match walked {
            Ok(skips) => partial.extend(skips.into_iter().map(|s| SkippedFile {
                path: if s.name.is_empty() {
                    p.clone()
                } else {
                    format!("{p}!{}", s.name)
                },
                reason: format!("in archive: {}", s.reason),
            })),
            // Не ZIP, хоть и начинается как он (самораспаковщик и т.п.) —
            // сам файл уже проверен
            Err(e) => partial.push(SkippedFile {
                path: p.clone(),
                reason: format!("archive contents not checked: {e}"),
            }),
        }
        if timeouts > 0 {
            partial.push(SkippedFile {
                path: p.clone(),
                reason: format!("in archive: {timeouts} entr(ies) timed out"),
            });
        }
        matches.extend(inner);
    }

    let (hashed, suppressed) = suppress(
        &mut matches,
        &p,
        smoky_core::community::FalsePositives::builtin(),
        || sha256_file(path),
    );
    let mut extra: Vec<Outcome> = partial.into_iter().map(Outcome::Partial).collect();
    extra.extend(suppressed.into_iter().map(Outcome::Suppressed));

    if matches.is_empty() {
        // В кэш — только целиком проверенное и без убранных совпадений:
        // иначе счёт убранных пропал бы со следующей проверки
        if extra.is_empty() {
            if let Some(c) = &opts.cache {
                c.mark_clean(path, &meta);
            }
        }
        return (Outcome::Clean(size), extra);
    }
    let (sha256, hash_error) = match hashed.unwrap_or_else(|| sha256_file(path)) {
        Ok(h) => (h, None),
        Err(e) => (String::new(), Some(e.to_string())),
    };
    let signature = files.signature(&p);
    let signature = (signature.status != "NotSigned").then_some(signature);
    matches.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then(a.location.cmp(&b.location))
            .then(a.rule.cmp(&b.rule))
    });
    let zone = smoky_core::motw::read(&p);
    (
        Outcome::Hit(Detection {
            zone,
            path: p,
            size,
            sha256,
            hash_error,
            severity: detection_severity(&matches, signature.as_ref()),
            matches,
            signature,
        }),
        extra,
    )
}

/// Убрать известные ложные срабатывания. Часть записей — только для
/// файлов с определённым хэшем, поэтому хэш считается (`hash`) лишь при
/// упоминании правила; посчитанный возвращается, чтобы не считать дважды.
fn suppress(
    matches: &mut Vec<RuleMatch>,
    path: &str,
    fp: &smoky_core::community::FalsePositives,
    hash: impl FnOnce() -> std::io::Result<String>,
) -> (
    Option<std::io::Result<String>>,
    Vec<smoky_core::community::Suppressed>,
) {
    if !matches.iter().any(|m| fp.mentions(&m.rule)) {
        return (None, Vec::new());
    }
    let h = hash();
    let sha = h.as_deref().unwrap_or_default();
    let mut suppressed: Vec<smoky_core::community::Suppressed> = Vec::new();
    matches.retain(|m| match fp.yara_issue(&m.rule, sha) {
        Some(issue) => {
            if !suppressed.iter().any(|s| s.rule == m.rule) {
                suppressed.push(smoky_core::community::Suppressed {
                    path: path.to_owned(),
                    rule: m.rule.clone(),
                    issue,
                });
            }
            false
        }
        None => true,
    });
    (Some(h), suppressed)
}

/// Срабатывания встроенного движка ClamAV — в том же виде, что и от
/// `clamd`: PUA и эвристики — WARN, остальное — ALERT.
fn clam_matches(
    db: &crate::clamsig::ClamDb,
    data: &[u8],
    location: &str,
) -> impl Iterator<Item = RuleMatch> {
    let location = location.to_string();
    db.scan(data).into_iter().map(move |rule| RuleMatch {
        score: crate::clamav::score(&rule),
        rule,
        namespace: "ClamAV".into(),
        author: "ClamAV".into(),
        description: "ClamAV signature, smoky built-in engine".into(),
        location: location.clone(),
        ..Default::default()
    })
}

/// Проверить файлы и папки.
pub fn scan(
    targets: &[PathBuf],
    rules: &yara_x::Rules,
    opts: &ScanOptions,
    files: &(dyn FileInspector + Sync),
    progress: Progress<'_>,
) -> ScanSummary {
    let mut skipped = Vec::new();
    let list = collect_files(targets, &mut skipped);
    scan_list(list, skipped, rules, opts, files, progress)
}

/// Проверить готовый список файлов (`skipped` — уже пропущенные при обходе).
pub fn scan_list(
    list: Vec<PathBuf>,
    skipped: Vec<SkippedFile>,
    rules: &yara_x::Rules,
    opts: &ScanOptions,
    files: &(dyn FileInspector + Sync),
    progress: Progress<'_>,
) -> ScanSummary {
    let mut summary = ScanSummary {
        skipped,
        ..Default::default()
    };
    let total = list.len();
    let threads = match opts.threads {
        0 => std::thread::available_parallelism().map_or(4, |n| n.get()),
        n => n,
    }
    .min(total.max(1));

    let (tx, rx) = mpsc::channel::<PathBuf>();
    for p in list {
        let _ = tx.send(p);
    }
    drop(tx);
    let rx = Mutex::new(rx);
    let done = AtomicUsize::new(0);
    let results = Mutex::new(Vec::<Outcome>::new());
    let cancelled = || {
        opts.cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
    };

    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                let mut scanner = yara_x::Scanner::new(rules);
                scanner.set_timeout(opts.timeout);
                loop {
                    if cancelled() {
                        break;
                    }
                    let next = rx.lock().ok().and_then(|r| r.recv().ok());
                    let Some(path) = next else { break };
                    let (outcome, extra) = scan_one(&mut scanner, &path, opts, files);
                    let n = done.fetch_add(1, Ordering::Relaxed) + 1;
                    progress(n, total, &path);
                    if let Ok(mut r) = results.lock() {
                        r.push(outcome);
                        r.extend(extra);
                    }
                }
            });
        }
    });

    summary.cancelled = cancelled();
    for o in results.into_inner().unwrap_or_default() {
        match o {
            Outcome::Clean(size) => {
                summary.files_scanned += 1;
                summary.bytes_scanned += size;
            }
            Outcome::Cached(size) => {
                summary.files_scanned += 1;
                summary.files_cached += 1;
                summary.bytes_scanned += size;
            }
            Outcome::Hit(d) => {
                summary.files_scanned += 1;
                summary.bytes_scanned += d.size;
                summary.detections.push(d);
            }
            Outcome::Skip(s) | Outcome::Partial(s) => summary.skipped.push(s),
            Outcome::Suppressed(s) => summary.suppressed.push(s),
        }
    }
    summary
        .detections
        .sort_by(|a, b| b.severity.cmp(&a.severity).then(a.path.cmp(&b.path)));
    summary.skipped.sort_by(|a, b| a.path.cmp(&b.path));
    summary
        .suppressed
        .sort_by(|a, b| a.path.cmp(&b.path).then(a.rule.cmp(&b.rule)));
    summary
}

/// INFO о совпадениях, убранных как известные ложные срабатывания: чтобы
/// ошибочная запись в списке была заметна, а не прятала угрозу молча.
pub fn suppressed_finding(
    category: &str,
    suppressed: &[smoky_core::community::Suppressed],
) -> Option<Finding> {
    (!suppressed.is_empty()).then(|| {
        Finding::new(
            category,
            Severity::Info,
            format!(
                "{} match(es) ignored as known false positives (community list)",
                suppressed.len()
            ),
        )
        .with_data(suppressed.iter().take(200).collect::<Vec<_>>())
    })
}

/// Находки для отчёта: по одной на файл и итоговая.
pub fn findings(summary: &ScanSummary) -> Vec<Finding> {
    let mut out: Vec<Finding> = summary
        .detections
        .iter()
        .map(|d| {
            let top = &d.matches[0];
            let inside = if top.location.is_empty() {
                String::new()
            } else {
                format!(" in {}", top.location)
            };
            let more = match d.matches.len() {
                1 => String::new(),
                n => format!(" (+{} more)", n - 1),
            };
            let signed = match &d.signature {
                Some(s) if s.trusted => format!(" — signed by {}", s.signer),
                _ => String::new(),
            };
            Finding::new(
                "File Scan",
                d.severity,
                format!("{} — {}{inside}{more}{signed}", d.path, top.rule),
            )
            .with_data(d)
        })
        .collect();

    let mut msg = format!(
        "Scanned {} file(s), {:.1} MB — {} detection(s)",
        summary.files_scanned,
        summary.bytes_scanned as f64 / (1024.0 * 1024.0),
        summary.detections.len()
    );
    if !summary.skipped.is_empty() {
        msg.push_str(&format!(", {} skipped", summary.skipped.len()));
    }
    if summary.files_cached > 0 {
        msg.push_str(&format!(
            ", {} unchanged since the last clean check",
            summary.files_cached
        ));
    }
    if summary.cancelled {
        msg.push_str(" — cancelled, results are incomplete");
    }
    let mut total = Finding::new("File Scan", Severity::Info, msg);
    if !summary.skipped.is_empty() {
        total = total.with_data(summary.skipped.iter().take(200).collect::<Vec<_>>());
    }
    out.push(total);
    out.extend(suppressed_finding("File Scan", &summary.suppressed));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_false_positives_are_suppressed() {
        let h = "ab".repeat(32);
        let fp = smoky_core::community::FalsePositives::parse(&format!(
            r#"
[[yara]]
rule = "Noisy"
issue = 7
reason = "r"

[[yara]]
rule = "OneFile"
sha256 = ["{h}"]
issue = 8
reason = "r"
"#
        ))
        .unwrap();
        let m = |rule: &str| RuleMatch {
            rule: rule.into(),
            ..Default::default()
        };
        // Правила нет в списке — хэш не считается вовсе
        let mut matches = vec![m("Real")];
        let (hashed, s) = suppress(&mut matches, r"C:\x", &fp, || panic!("hashed"));
        assert!(hashed.is_none() && s.is_empty() && matches.len() == 1);

        let mut matches = vec![m("Noisy"), m("OneFile"), m("Real"), m("Noisy")];
        let (hashed, s) = suppress(&mut matches, r"C:\x", &fp, || Ok(h.clone()));
        assert_eq!(hashed.unwrap().unwrap(), h);
        let left: Vec<&str> = matches.iter().map(|m| m.rule.as_str()).collect();
        assert_eq!(left, ["Real"]);
        let gone: Vec<(&str, u32)> = s.iter().map(|s| (s.rule.as_str(), s.issue)).collect();
        assert_eq!(gone, [("Noisy", 7), ("OneFile", 8)]);

        // Другой файл: запись с хэшем не подходит
        let mut matches = vec![m("OneFile")];
        let (_, s) = suppress(&mut matches, r"C:\y", &fp, || Ok("cd".repeat(32)));
        assert!(s.is_empty() && matches.len() == 1);
    }

    struct Files(bool);
    impl FileInspector for Files {
        fn signature(&self, _path: &str) -> SignatureInfo {
            SignatureInfo {
                status: if self.0 { "Valid" } else { "NotSigned" }.into(),
                signer: if self.0 { "CN=Good Corp" } else { "" }.into(),
                trusted: self.0,
            }
        }
        fn sha256(&self, _path: &str) -> Option<String> {
            None
        }
    }

    fn rules() -> yara_x::Rules {
        yara_x::compile(
            r#"
            rule Evil_High { meta: description = "evil" score = 90 strings: $a = "EVIL-PAYLOAD" condition: $a }
            rule Packer_Low { meta: score = "60" strings: $a = "PACKED" condition: $a }
            "#,
        )
        .unwrap()
    }

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("smoky-scan-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("sub")).unwrap();
        std::fs::write(d.join("clean.txt"), "hello").unwrap();
        std::fs::write(d.join("sub").join("bad.bin"), "xx EVIL-PAYLOAD PACKED xx").unwrap();
        std::fs::write(d.join("packed.exe"), "PACKED").unwrap();
        std::fs::write(d.join("big.bin"), vec![0u8; 2048]).unwrap();
        d
    }

    #[test]
    fn scans_tree_scores_and_skips() {
        let d = dir("tree");
        let opts = ScanOptions {
            max_file_size: 1024,
            threads: 2,
            ..Default::default()
        };
        let calls = AtomicUsize::new(0);
        let s = scan(
            std::slice::from_ref(&d),
            &rules(),
            &opts,
            &Files(false),
            &|_, _, _| {
                calls.fetch_add(1, Ordering::Relaxed);
            },
        );
        assert_eq!(calls.load(Ordering::Relaxed), 4);
        assert_eq!(s.files_scanned, 3);
        assert_eq!(s.skipped.len(), 1);
        assert_eq!(s.detections.len(), 2);
        let bad = &s.detections[0];
        assert!(bad.path.ends_with("bad.bin"));
        assert_eq!(bad.severity, Severity::Alert);
        assert_eq!(bad.matches[0].rule, "Evil_High");
        assert_eq!(bad.matches[1].score, 60);
        assert_eq!(bad.sha256.len(), 64);
        assert_eq!(s.detections[1].severity, Severity::Warn);

        let f = findings(&s);
        assert_eq!(f.len(), 3);
        assert!(f[0].message.contains("Evil_High (+1 more)"));
        assert!(f[2].message.contains("2 detection(s), 1 skipped"));
    }

    #[test]
    fn cancel_stops_early() {
        let d = dir("cancel");
        let flag = Arc::new(AtomicBool::new(true));
        let opts = ScanOptions {
            cancel: Some(flag),
            ..Default::default()
        };
        let s = scan(&[d], &rules(), &opts, &Files(false), &|_, _, _| {});
        assert!(s.cancelled);
        assert_eq!(s.files_scanned, 0);
        assert!(findings(&s).last().unwrap().message.contains("cancelled"));
    }

    #[test]
    fn trusted_signature_lowers_severity() {
        let d = dir("signed");
        let s = scan(
            &[d],
            &rules(),
            &ScanOptions::default(),
            &Files(true),
            &|_, _, _| {},
        );
        // Подпись стороннего издателя ALERT не снимает, WARN → INFO
        assert_eq!(s.detections[0].severity, Severity::Alert);
        assert_eq!(s.detections[1].severity, Severity::Info);
        assert!(findings(&s)[0].message.contains("signed by CN=Good Corp"));
    }

    #[test]
    fn severity_rules_for_signatures() {
        let sig = |signer: &str, trusted: bool| SignatureInfo {
            status: if trusted { "Valid" } else { "Revoked" }.into(),
            signer: signer.into(),
            trusted,
        };
        let ms = sig("CN=Microsoft Windows", true);
        let other = sig("CN=Good Corp", true);
        let revoked = sig("", false);
        assert_eq!(severity(90, Some(&ms)), Severity::Warn);
        assert_eq!(severity(90, Some(&other)), Severity::Alert);
        assert_eq!(severity(90, Some(&revoked)), Severity::Alert);
        assert_eq!(severity(70, Some(&other)), Severity::Info);
        // ALERT ClamAV не понижается даже подписью Microsoft
        assert_eq!(severity_with(90, Some(&ms), true), Severity::Alert);
    }

    fn heur_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("smoky-heur-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn deceptive_names_are_reported() {
        let d = heur_dir("names");
        std::fs::write(d.join("invoice.pdf.exe"), "just text").unwrap();
        let rlo_path = d.join("photo\u{202E}gpj.scr");
        std::fs::write(&rlo_path, "just text").unwrap();
        std::fs::write(d.join("setup.1.2.exe"), "just text").unwrap();
        let s = scan(
            std::slice::from_ref(&d),
            &rules(),
            &ScanOptions::default(),
            &Files(false),
            &|_, _, _| {},
        );
        // Defender на машине разработчика удаляет файл с RLO в имени как
        // троян прямо во время теста: тогда проверяем только двойное расширение
        if rlo_path.exists() {
            assert_eq!(s.detections.len(), 2);
            // Одинаковый уровень — порядок по пути
            let rlo = &s.detections[1];
            assert_eq!(rlo.matches[0].rule, "SMOKY_RLO_File_Name");
            assert_eq!(rlo.severity, Severity::Warn);
        } else {
            eprintln!("файл с RLO удалён антивирусом, его проверка пропущена");
            assert!(!s.detections.is_empty());
        }
        let dbl = &s.detections[0];
        assert_eq!(dbl.matches[0].rule, "SMOKY_Double_Extension");
        assert!(dbl.matches[0].reference.contains("T1036.007"));
        assert_eq!(dbl.severity, Severity::Warn);
    }

    #[test]
    fn pe_heuristics_warn_but_never_alert() {
        let d = heur_dir("pe");
        std::fs::write(d.join("tool.exe"), crate::pe::tests::packed_injector()).unwrap();
        let s = scan(
            std::slice::from_ref(&d),
            &rules(),
            &ScanOptions::default(),
            &Files(false),
            &|_, _, _| {},
        );
        assert_eq!(s.detections.len(), 1);
        let det = &s.detections[0];
        assert_eq!(det.matches[0].rule, "SMOKY_PE_Heuristics");
        assert_eq!(det.severity, Severity::Warn);
        // Подписанный файл с теми же признаками — INFO
        let s = scan(
            std::slice::from_ref(&d),
            &rules(),
            &ScanOptions::default(),
            &Files(true),
            &|_, _, _| {},
        );
        assert_eq!(s.detections[0].severity, Severity::Info);
        // Эвристики можно выключить
        let off = ScanOptions {
            heuristics: false,
            ..Default::default()
        };
        let s = scan(&[d], &rules(), &off, &Files(false), &|_, _, _| {});
        assert!(s.detections.is_empty());
    }

    #[test]
    fn archive_contents_are_scanned() {
        use crate::archive::tests::make_zip;
        let d = heur_dir("zip");
        let inner = make_zip(&[("payload.bin", b"xx EVIL-PAYLOAD xx")]);
        let outer = make_zip(&[
            ("docs/readme.txt", b"hello"),
            ("docs/invoice.pdf.exe", b"text"),
            ("nested.zip", &inner),
        ]);
        std::fs::write(d.join("mail.zip"), &outer).unwrap();
        let s = scan(
            std::slice::from_ref(&d),
            &rules(),
            &ScanOptions::default(),
            &Files(false),
            &|_, _, _| {},
        );
        assert_eq!(s.files_scanned, 1);
        assert_eq!(s.detections.len(), 1, "{:?}", s.detections);
        let det = &s.detections[0];
        assert!(det.path.ends_with("mail.zip"));
        assert_eq!(det.severity, Severity::Alert);
        // Хэш — самого архива: карантин сверяет его с файлом на диске
        assert_eq!(det.sha256, sha256_file(&d.join("mail.zip")).unwrap());
        assert_eq!(det.matches[0].rule, "Evil_High");
        assert_eq!(det.matches[0].location, "nested.zip!payload.bin");
        assert!(det
            .matches
            .iter()
            .any(|m| m.rule == "SMOKY_Double_Extension" && m.location == "docs/invoice.pdf.exe"));
        let f = findings(&s);
        assert!(
            f[0].message.contains("in nested.zip!payload.bin"),
            "{}",
            f[0].message
        );

        // Без проверки архивов совпадений внутри нет
        let off = ScanOptions {
            archives: None,
            ..Default::default()
        };
        let s = scan(&[d], &rules(), &off, &Files(false), &|_, _, _| {});
        assert!(s.detections.is_empty());
    }

    #[test]
    fn builtin_clamav_checks_files_and_archive_entries() {
        use crate::archive::tests::make_zip;
        let d = heur_dir("clamsig");
        let payload = b"xx clamav-test-pattern xx";
        std::fs::write(d.join("plain.bin"), payload).unwrap();
        std::fs::write(d.join("pack.zip"), make_zip(&[("in/x.bin", payload)])).unwrap();
        std::fs::write(d.join("clean.txt"), b"nothing").unwrap();
        let mut db = crate::clamsig::ClamDb::default();
        db.load_text(
            "t.ndb",
            "Win.Test.Pattern-1:0:*:636c616d61762d746573742d7061747465726e\n\
             PUA.Win.Tool.Test-1:0:*:6e6f7468696e67",
        );
        db.finish();
        let opts = ScanOptions {
            clam: Some(Arc::new(db)),
            ..Default::default()
        };
        let s = scan(&[d], &rules(), &opts, &Files(false), &|_, _, _| {});
        assert_eq!(s.detections.len(), 3, "{:?}", s.detections);
        let by = |name: &str| {
            s.detections
                .iter()
                .find(|x| x.path.ends_with(name))
                .unwrap()
        };
        let m = &by("plain.bin").matches[0];
        assert_eq!(
            (m.rule.as_str(), m.namespace.as_str()),
            ("Win.Test.Pattern-1", "ClamAV")
        );
        assert_eq!(by("plain.bin").severity, Severity::Alert);
        assert_eq!(by("pack.zip").matches[0].location, "in/x.bin");
        assert_eq!(by("clean.txt").severity, Severity::Warn, "PUA is WARN");
    }

    #[test]
    fn archive_bomb_is_reported_as_skipped() {
        use crate::archive::tests::make_zip;
        let d = heur_dir("bomb");
        let zeros = vec![0u8; 8 * 1024 * 1024];
        std::fs::write(d.join("bomb.zip"), make_zip(&[("zeros.bin", &zeros)])).unwrap();
        let s = scan(
            &[d],
            &rules(),
            &ScanOptions::default(),
            &Files(false),
            &|_, _, _| {},
        );
        assert_eq!(s.files_scanned, 1);
        assert!(s.detections.is_empty());
        assert!(s.skipped[0].path.ends_with("bomb.zip!zeros.bin"));
        assert!(s.skipped[0].reason.contains("zip bomb"));
    }

    #[test]
    fn cache_skips_unchanged_clean_files_only() {
        let d = heur_dir("cache");
        std::fs::write(d.join("clean.txt"), "hello").unwrap();
        std::fs::write(d.join("bad.bin"), "EVIL-PAYLOAD").unwrap();
        let cache = Arc::new(crate::cache::ScanCache::load(&d.join("cache.bin"), "s"));
        let opts = ScanOptions {
            cache: Some(cache.clone()),
            ..Default::default()
        };
        // Каталог кэша — тот же: его файл тоже проверяется, это не мешает
        let first = scan(
            std::slice::from_ref(&d),
            &rules(),
            &opts,
            &Files(false),
            &|_, _, _| {},
        );
        assert_eq!(first.files_cached, 0);
        assert_eq!(first.detections.len(), 1);
        cache.save().unwrap();

        let second = scan(
            std::slice::from_ref(&d),
            &rules(),
            &opts,
            &Files(false),
            &|_, _, _| {},
        );
        // Чистый — из кэша, находка — снова найдена
        assert_eq!(second.files_cached, 1);
        assert_eq!(second.detections.len(), 1);
        assert_eq!(second.files_scanned, first.files_scanned + 1);
        assert!(findings(&second)
            .last()
            .unwrap()
            .message
            .contains("unchanged"));

        // Файл изменился — проверяется заново и находится
        std::fs::write(d.join("clean.txt"), "now EVIL-PAYLOAD here").unwrap();
        let third = scan(&[d], &rules(), &opts, &Files(false), &|_, _, _| {});
        assert_eq!(third.detections.len(), 2);
    }
}
