//! Общая логика приложений smoky: командной строки и интерфейса.
//!
//! - [`paths`] — где лежат данные (база, карантин, отчёты);
//! - [`triage`] — полный триаж системы с отчётом и сравнением с прошлым;
//! - [`scan_files`] — проверка файлов сигнатурами;
//! - [`scan_event_logs`] — проверка файлов `.evtx` правилами Sigma;
//! - [`reports`] — сохранение, список и чтение отчётов.

pub mod app_update;
pub mod audit;
pub mod export;
pub mod mcp;
pub mod paths;
pub mod reports;
pub mod schedule;
pub mod selfcheck;
pub mod settings;

use chrono::Local;
use smoky_analysis::baseline::{diff, Baseline};
use smoky_core::snapshot::SystemSnapshot;
use smoky_core::{Finding, Report, Rules, Severity};
use smoky_scanner::{Quarantine, ScanOptions, ScanSummary, SignatureDb};
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("правила: {0}")]
    Rules(#[from] smoky_core::rules::RulesError),
    #[error(transparent)]
    Db(#[from] smoky_scanner::signatures::DbError),
    #[error(transparent)]
    Update(#[from] smoky_scanner::update::UpdateError),
    #[error(transparent)]
    Quarantine(#[from] smoky_scanner::quarantine::QuarantineError),
    #[error("{0}")]
    Io(String),
    /// Пользователь отменил триаж. Текст — код для интерфейса.
    #[error("@triage_cancelled")]
    Cancelled,
}

pub type Result<T> = std::result::Result<T, AppError>;

/// Отсортировать находки: сначала серьёзные, внутри — по времени.
pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.time.cmp(&b.time)));
}

/// Сравнить снимок с прошлым запуском и сохранить новый `baseline.json`.
pub fn baseline_diff(path: &Path, snapshot: &SystemSnapshot) -> Finding {
    let current = Baseline::from_snapshot(snapshot);
    let finding = match std::fs::read_to_string(path) {
        Err(_) => diff(None, &current),
        Ok(text) => match serde_json::from_str::<Baseline>(&text) {
            Ok(old) => diff(Some(&old), &current),
            Err(_) => Finding::new(
                "Baseline Diff",
                Severity::Warn,
                "Baseline file unreadable — recreated. If you didn't touch it, that's odd.",
            ),
        },
    };
    if let Ok(json) = serde_json::to_string_pretty(&current) {
        let _ = smoky_scanner::store::write_atomic(path, json.as_bytes());
    }
    finding
}

/// Контроль целостности: захэшировать файлы из `[fim]`, сравнить с
/// прошлым `fim.json` и сохранить новый.
pub fn fim_diff(
    path: &Path,
    rules: &Rules,
    files: &dyn smoky_analysis::FileInspector,
) -> Vec<Finding> {
    use smoky_analysis::fim::{diff, FimState};
    let current = smoky_collectors::fim::snapshot(&rules.fim);
    let findings = match std::fs::read_to_string(path) {
        Err(_) => diff(None, &current, &rules.fim, files),
        Ok(text) => match serde_json::from_str::<FimState>(&text) {
            Ok(old) => diff(Some(&old), &current, &rules.fim, files),
            Err(_) => vec![Finding::new(
                "File Integrity",
                Severity::Warn,
                "File integrity state unreadable — recreated. If you didn't touch it, that's odd.",
            )],
        },
    };
    if let Ok(json) = serde_json::to_string_pretty(&current) {
        let _ = smoky_scanner::store::write_atomic(path, json.as_bytes());
    }
    findings
}

/// Параметры триажа.
#[derive(Debug, Clone, Default)]
pub struct TriageOptions {
    /// Свой файл правил; иначе `rules.toml` в каталоге данных или встроенные.
    pub rules: Option<PathBuf>,
    /// Каталог результатов; иначе `scans\` в каталоге данных.
    pub out_dir: Option<PathBuf>,
    /// Не сравнивать с прошлым запуском: ни `baseline.json`, ни хэши
    /// файлов (`fim.json`).
    pub no_baseline: bool,
    /// Не проверять память процессов сигнатурами.
    pub no_memory: bool,
    /// Не проверять журналы событий правилами Sigma.
    pub no_sigma: bool,
    /// Флаг отмены: проверяется между шагами.
    pub cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

impl TriageOptions {
    fn cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed))
    }
}

/// Итог триажа.
pub struct TriageResult {
    pub report: Report,
    pub report_path: PathBuf,
    pub snapshot: SystemSnapshot,
}

/// Полный триаж: сбор, анализ, сравнение с прошлым, отчёт на диске.
/// `progress(шаг, всего, что делаем)`.
pub fn triage(
    opts: &TriageOptions,
    progress: &mut dyn FnMut(usize, usize, &str),
) -> Result<TriageResult> {
    let rules_path = opts.rules.clone().unwrap_or_else(paths::rules_file);
    let rules = Rules::load_or_builtin(&rules_path)?;
    let system = smoky_collectors::system::system_info();
    let started = Local::now();

    // Сбор идёт своими шагами; хэши файлов и память процессов — ещё по
    // шагу в конце
    let extra =
        usize::from(!opts.no_memory) + usize::from(!opts.no_baseline) + usize::from(!opts.no_sigma);
    let mut last = 0;
    let snapshot = smoky_collectors::collect_cancellable(
        &rules,
        &mut |step, total, what| {
            last = total + extra;
            progress(step, total + extra, what)
        },
        &|| opts.cancelled(),
    )
    .ok_or(AppError::Cancelled)?;
    let files = smoky_collectors::files::WinFiles::new();
    let mut findings = smoky_analysis::analyze(&snapshot, &rules, &files);

    let scans = opts.out_dir.clone().unwrap_or_else(paths::scans_dir);
    std::fs::create_dir_all(&scans)
        .map_err(|e| AppError::Io(format!("{}: {e}", scans.display())))?;
    // Снимки для сравнения — в защищённом каталоге, если он есть
    let state = opts.out_dir.clone().unwrap_or_else(paths::state_dir);
    std::fs::create_dir_all(&state)
        .map_err(|e| AppError::Io(format!("{}: {e}", state.display())))?;
    findings.extend(trust_findings(&rules_path));
    findings.extend(smoky_analysis::ioc::check(
        &snapshot,
        &smoky_scanner::ioc::load(&paths::ioc_dir()),
    ));
    if opts.cancelled() {
        return Err(AppError::Cancelled);
    }
    if !opts.no_sigma {
        progress(
            last - usize::from(!opts.no_memory) - usize::from(!opts.no_baseline),
            last,
            "Checking event logs with Sigma rules",
        );
        findings.extend(sigma_findings(&rules, &|| opts.cancelled())?);
    }
    if opts.cancelled() {
        return Err(AppError::Cancelled);
    }
    if !opts.no_baseline {
        progress(
            last - usize::from(!opts.no_memory),
            last,
            "Checking file integrity",
        );
        findings.extend(fim_diff(&state.join("fim.json"), &rules, &files));
    }
    if opts.cancelled() {
        return Err(AppError::Cancelled);
    }
    if !opts.no_memory {
        progress(last, last, "Scanning process memory with YARA");
        findings.extend(memory_findings(&snapshot));
    }
    if opts.cancelled() {
        return Err(AppError::Cancelled);
    }
    if !opts.no_baseline {
        // Без прав задачи, журнал Security и исключения Defender не видны:
        // такой снимок, записанный как baseline, следующий прогон с правами
        // показал бы как «всё добавлено»
        if snapshot.is_admin {
            findings.push(baseline_diff(&state.join("baseline.json"), &snapshot));
        } else {
            findings.push(Finding::new(
                "Baseline Diff",
                Severity::Info,
                "Baseline comparison skipped — run as administrator",
            ));
        }
    }
    // Самопроверка: свои файлы и пакеты правил. Список хэшей с GitHub —
    // только если пользователь разрешил проверку обновлений
    let network = settings::Settings::load().updates.auto_check;
    findings.extend(selfcheck::triage(&state, network));
    sort_findings(&mut findings);

    let report = Report {
        smoky_version: smoky_core::VERSION.to_string(),
        started,
        finished: Local::now(),
        system,
        findings,
        targets: Vec::new(),
    };
    let report_path = reports::save(&scans, reports::Kind::Triage, &report)?;
    Ok(TriageResult {
        report,
        report_path,
        snapshot,
    })
}

/// Правила Sigma, которые не загружать: `skip_ids` пользователя и
/// известные ложные срабатывания из списка сообщества.
fn sigma_skip(rules: &Rules) -> std::collections::HashSet<String> {
    rules
        .sigma
        .skip_ids
        .iter()
        .cloned()
        .chain(
            smoky_core::community::FalsePositives::builtin()
                .sigma_ids()
                .map(str::to_owned),
        )
        .collect()
}

/// INFO о правилах Sigma, отключённых как известные ложные срабатывания:
/// ошибочная запись в списке должна быть заметна.
pub fn sigma_suppressed_finding() -> Option<Finding> {
    let list = &smoky_core::community::FalsePositives::builtin().sigma;
    (!list.is_empty()).then(|| {
        Finding::new(
            smoky_analysis::sigma::CAT,
            Severity::Info,
            format!(
                "{} Sigma rule(s) turned off as known false positives (community list)",
                list.len()
            ),
        )
        .with_data(
            list.iter()
                .map(|s| serde_json::json!({ "id": s.id, "issue": s.issue, "reason": s.reason }))
                .collect::<Vec<_>>(),
        )
    })
}

/// Журналы событий за `rules.sigma.window_days` дней через скачанный пакет
/// Sigma. Пакета нет — одна INFO-находка с подсказкой, как его скачать.
fn sigma_findings(rules: &Rules, cancelled: &dyn Fn() -> bool) -> Result<Vec<Finding>> {
    let Some(info) = sigma_status() else {
        return Ok(vec![smoky_analysis::sigma::not_installed()]);
    };
    let skip = sigma_skip(rules);
    let dir = paths::sigma_dir().join("rules").join("windows");
    let Ok(mut engine) = smoky_sigma::Engine::load_dir(&dir, &skip) else {
        return Ok(vec![smoky_analysis::sigma::not_installed()]);
    };
    engine.add_builtin(&skip);
    engine.add_community(smoky_core::community::SIGMA, &skip);
    let result = smoky_collectors::events::sigma_scan(&engine, rules.sigma.window_days, cancelled)
        .ok_or(AppError::Cancelled)?;
    let package = smoky_analysis::sigma::Package {
        name: info.package,
        tag: info.tag,
    };
    let mut out = smoky_analysis::sigma::findings(&engine, &result, &package);
    out.extend(sigma_suppressed_finding());
    Ok(out)
}

/// Предел числа файлов `.evtx` за одну проверку (папка с архивом журналов).
pub const MAX_EVTX_FILES: usize = 1000;

/// Файлы `.evtx` из списка: сами файлы и `.evtx` в папках (с подпапками).
pub fn evtx_files(paths: &[PathBuf]) -> Vec<PathBuf> {
    let is_evtx = |p: &Path| {
        p.extension()
            .is_some_and(|x| x.eq_ignore_ascii_case("evtx"))
    };
    let mut out = Vec::new();
    for p in paths {
        if p.is_dir() {
            let mut found: Vec<PathBuf> = walkdir::WalkDir::new(p)
                .follow_links(false)
                .into_iter()
                .filter_map(std::result::Result::ok)
                .filter(|e| e.file_type().is_file() && is_evtx(e.path()))
                .map(walkdir::DirEntry::into_path)
                .take(MAX_EVTX_FILES)
                .collect();
            found.sort();
            out.extend(found);
        } else if is_evtx(p) {
            out.push(p.clone());
        }
    }
    out.dedup();
    out.truncate(MAX_EVTX_FILES);
    out
}

/// Параметры проверки файлов журналов.
#[derive(Debug, Clone, Default)]
pub struct LogScanOptions {
    /// Свой файл правил (для `skip_ids`); иначе `rules.toml` в каталоге данных или встроенные.
    pub rules: Option<PathBuf>,
    /// Каталог результатов; иначе `scans\` в каталоге данных.
    pub out_dir: Option<PathBuf>,
    pub cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

/// Итог проверки файлов журналов.
pub struct LogScanResult {
    pub report: Report,
    pub report_path: PathBuf,
}

/// Проверить файлы `.evtx` (и `.evtx` в папках) правилами Sigma: журналы,
/// скопированные с другого компьютера, или архивные журналы этого.
/// `progress(номер файла, всего, путь)`.
pub fn scan_event_logs(
    paths: &[PathBuf],
    opts: &LogScanOptions,
    progress: &mut dyn FnMut(usize, usize, &str),
) -> Result<LogScanResult> {
    let cancelled = || {
        opts.cancel
            .as_ref()
            .is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed))
    };
    let files = evtx_files(paths);
    if files.is_empty() {
        return Err(AppError::Io("@no_evtx".into()));
    }
    let Some(info) = sigma_status() else {
        return Err(AppError::Io("@sigma_missing".into()));
    };
    let rules_path = opts.rules.clone().unwrap_or_else(paths::rules_file);
    let rules = Rules::load_or_builtin(&rules_path)?;
    let skip = sigma_skip(&rules);
    let dir = paths::sigma_dir().join("rules").join("windows");
    let mut engine = smoky_sigma::Engine::load_dir(&dir, &skip)
        .map_err(|_| AppError::Io("@sigma_missing".into()))?;
    engine.add_builtin(&skip);
    engine.add_community(smoky_core::community::SIGMA, &skip);
    let started = Local::now();
    let result = smoky_collectors::events::sigma_scan_files(&engine, &files, &cancelled, progress)
        .ok_or(AppError::Cancelled)?;
    let package = smoky_analysis::sigma::Package {
        name: info.package,
        tag: info.tag,
    };
    let mut findings = smoky_analysis::sigma::findings(&engine, &result, &package);
    findings.extend(sigma_suppressed_finding());
    sort_findings(&mut findings);
    let report = Report {
        smoky_version: smoky_core::VERSION.to_string(),
        started,
        finished: Local::now(),
        system: smoky_collectors::system::system_info(),
        findings,
        targets: paths.iter().map(|p| p.display().to_string()).collect(),
    };
    let scans = opts.out_dir.clone().unwrap_or_else(paths::scans_dir);
    let report_path = reports::save(&scans, reports::Kind::LogScan, &report)?;
    Ok(LogScanResult {
        report,
        report_path,
    })
}

/// Предупреждения о доверии к окружению процесса с правами.
fn trust_findings(rules_path: &Path) -> Vec<Finding> {
    let mut out = Vec::new();
    if !cfg!(windows) || !paths::elevated() {
        return out;
    }
    let user_rules = paths::data_dir().join("rules.toml");
    if user_rules.is_file() && user_rules != rules_path {
        out.push(Finding::new(
            "smoky",
            Severity::Info,
            format!(
                "User rules file {} is not applied with administrator rights — put rules.toml next to smoky.exe instead",
                user_rules.display()
            ),
        ));
    }
    // Портативная копия — штатный режим, а не находка: только справка, чтобы
    // не портить вердикт предупреждением о самом smoky
    if !paths::exe_dir_protected() {
        out.push(Finding::new(
            "smoky",
            Severity::Info,
            "Portable copy: smoky runs from a folder that programs without administrator rights can change. For the strongest protection of the check itself, use the installer (Program Files)",
        ));
    }
    out
}

/// Чтение памяти через `smoky-collectors`.
struct ProcMemory;

impl smoky_scanner::memory::MemoryReader for ProcMemory {
    fn for_each_region(
        &self,
        pid: u32,
        max_region: usize,
        f: &mut dyn FnMut(u64, &str, &[u8]) -> bool,
    ) -> std::result::Result<(), String> {
        smoky_collectors::memory::for_each_exec_region(pid, max_region, f)
    }
}

/// Процессы, память которых не читаем: псевдопроцессы ядра и сам smoky.
const MEMORY_SKIP: [&str; 5] = [
    "system",
    "registry",
    "memcompression",
    "secure system",
    "idle",
];

/// YARA по исполняемой памяти процессов. Без скачанной базы смысла нет —
/// встроенные правила ловят только EICAR.
fn memory_findings(snapshot: &SystemSnapshot) -> Vec<Finding> {
    // С правами администратора — без скомпилированного кэша: он лежит в
    // каталоге пользователя, а десериализация чужого кэша в процессе с
    // правами недопустима
    let loaded = if paths::elevated() {
        SignatureDb::load_uncached(&paths::signatures_dir()).map_err(AppError::from)
    } else {
        load_db(None)
    };
    let db = match loaded {
        Ok(db) if !db.builtin_only => db,
        Ok(_) => {
            return vec![Finding::new(
                "Memory Scan",
                Severity::Info,
                "Process memory not scanned: the signature database isn't downloaded (smoky-cli update-rules)",
            )]
        }
        Err(e) => {
            return vec![Finding::new(
                "Memory Scan",
                Severity::Info,
                format!("Process memory not scanned: {e}"),
            )]
        }
    };
    let me = std::process::id();
    let targets: Vec<smoky_scanner::memory::Target> = snapshot
        .processes
        .iter()
        .filter(|p| p.pid > 4 && p.pid != me)
        .filter(|p| !MEMORY_SKIP.contains(&p.name.to_lowercase().as_str()))
        .map(|p| smoky_scanner::memory::Target {
            pid: p.pid,
            name: p.name.clone(),
            exe: p.exe.clone(),
        })
        .collect();
    let summary = smoky_scanner::memory::scan(
        &db.rules,
        &targets,
        &ProcMemory,
        &smoky_scanner::memory::MemoryOptions::default(),
        &|_, _, _| {},
    );
    smoky_scanner::memory::findings(&summary)
}

/// Параметры проверки файлов.
#[derive(Debug, Clone, Default)]
pub struct ScanFilesOptions {
    pub scan: ScanOptions,
    /// Каталог базы; иначе `signatures\` в каталоге данных.
    pub db_dir: Option<PathBuf>,
    /// Каталог результатов; иначе `scans\` в каталоге данных.
    pub out_dir: Option<PathBuf>,
    /// Поместить файлы с ALERT в карантин.
    pub quarantine_alerts: bool,
    /// Проверить файлы ещё и ClamAV (если установлен).
    pub clamav: Option<smoky_scanner::clamav::ClamInfo>,
    /// Базу ClamAV из комплекта проверяет встроенный движок smoky вместе с
    /// YARA, а не `clamd` отдельным проходом.
    pub clamav_builtin: bool,
    /// SHA-256 файлов, которым пользователь доверяет: их обнаружения не
    /// показываются и не уходят в карантин.
    pub trusted_sha256: Vec<String>,
    /// Не перечитывать файлы, чистые с прошлой проверки этой же базой
    /// (кэш в `cache\` каталога данных).
    pub use_cache: bool,
}

/// Прогресс проверки файлов: (движок, проверено, всего, файл). Движок —
/// `"YARA"`, затем `"ClamAV"`; у ClamAV пустой файл — он ещё грузит базу.
/// Со встроенным движком ClamAV: сначала загрузка его базы (`"ClamAV"`,
/// пустой файл), затем один проход `"YARA + ClamAV"`.
pub type ScanProgress<'a> = &'a (dyn Fn(&str, usize, usize, &Path) + Sync);

/// ClamAV из настроек: включён и найден.
pub fn clamav_from_settings(s: &settings::Settings) -> Option<smoky_scanner::clamav::ClamInfo> {
    if !s.clamav.enabled {
        return None;
    }
    clamav_status(&s.clamav.path)
}

/// Какой ClamAV будет проверять файлы. Свой путь в настройках — тот
/// `clamscan`; иначе ClamAV из комплекта smoky; нет комплекта (сборка
/// разработчика) — установленный в Program Files или PATH.
pub fn clamav_status(custom: &str) -> Option<smoky_scanner::clamav::ClamInfo> {
    if !custom.trim().is_empty() {
        return smoky_scanner::clamav::detect(Some(custom));
    }
    let p = paths::clamav();
    if p.engine_present() {
        let has_db = smoky_scanner::clamd::db_ready(&p.db);
        return Some(smoky_scanner::clamav::ClamInfo {
            path: p.engine.display().to_string(),
            version: smoky_scanner::clamd::version(&p).unwrap_or_else(|| "ClamAV".into()),
            bundled: true,
            has_db,
        });
    }
    smoky_scanner::clamav::detect(None)
}

/// Скачать или обновить базу ClamAV из комплекта (через прокси из
/// настроек). `log` — строки вывода `freshclam`.
pub fn update_clamav(
    cancel: Option<&std::sync::Arc<std::sync::atomic::AtomicBool>>,
    log: &mut dyn FnMut(&str),
) -> std::result::Result<smoky_scanner::clamd::Updated, String> {
    let s = settings::Settings::load();
    let p = paths::clamav();
    if !p.engine_present() {
        return Err("@no_bundled_clamav".into());
    }
    smoky_scanner::clamd::update(&p, &s.network.proxy, cancel, log)
}

/// Скачать индикаторы abuse.ch. Ключ — тот же, что для MalwareBazaar
/// (общий Auth-Key abuse.ch); без него обновится только Feodo Tracker.
pub fn update_ioc(
    log: &mut dyn FnMut(&str),
) -> std::result::Result<smoky_core::ioc::IocSet, String> {
    let s = settings::Settings::load();
    let key = s.reputation.malwarebazaar.trim();
    smoky_scanner::ioc::update(&paths::ioc_dir(), (!key.is_empty()).then_some(key), log)
        .map_err(|e| e.to_string())
}

/// Скачать или обновить правила Sigma (пакет Core SigmaHQ, через прокси
/// из настроек).
pub fn update_sigma(
    log: &mut dyn FnMut(&str),
) -> std::result::Result<smoky_scanner::sigma_update::SigmaUpdated, String> {
    // Загрузка настроек задаёт прокси для загрузок
    let _ = settings::Settings::load();
    let dir = paths::sigma_dir();
    smoky_scanner::sigma_update::update(&dir, log).map_err(|e| e.to_string())
}

/// Установленный пакет Sigma (`version.json`); `None` — не скачан.
pub fn sigma_status() -> Option<smoky_scanner::sigma_update::SigmaInfo> {
    smoky_scanner::sigma_update::installed(&paths::sigma_dir())
}

/// Сколько файлов ClamAV проверяет одновременно.
fn clamd_threads() -> usize {
    std::thread::available_parallelism()
        .map_or(4, |n| n.get())
        .clamp(2, 8)
}

/// Итог проверки файлов.
pub struct ScanFilesResult {
    pub report: Report,
    pub report_path: PathBuf,
    pub summary: ScanSummary,
}

/// Через сколько дней база сигнатур считается устаревшей. YARA Forge
/// выпускает пакеты примерно раз в неделю.
pub const DB_STALE_DAYS: i64 = 7;

/// Сколько дней назад скачана база; `None` — базы нет.
pub fn db_age_days(db: &SignatureDb) -> Option<i64> {
    let downloaded = db.info.as_ref()?.downloaded?;
    Some((Local::now() - downloaded).num_days().max(0))
}

/// Базу пора обновить: её нет или она старше [`DB_STALE_DAYS`].
pub fn db_stale(db: &SignatureDb) -> bool {
    db_age_days(db).is_none_or(|d| d >= DB_STALE_DAYS)
}

/// Загрузить базу сигнатур (из кэша или собрать).
pub fn load_db(db_dir: Option<&Path>) -> Result<SignatureDb> {
    let dir = db_dir.map_or_else(paths::signatures_dir, Path::to_path_buf);
    Ok(SignatureDb::load(&dir)?)
}

/// Проверить список файлов ClamAV из комплекта: запустить `clamd`,
/// дождаться загрузки базы, отдать ему файлы и остановить.
fn scan_with_clamd(
    list: &[PathBuf],
    opts: &ScanFilesOptions,
    progress: ScanProgress<'_>,
) -> std::result::Result<Vec<smoky_scanner::clamav::ClamHit>, String> {
    let p = paths::clamav();
    let threads = clamd_threads();
    let cancel = opts.scan.cancel.as_ref();
    let clamd =
        match smoky_scanner::clamd::Clamd::start(&p, opts.scan.max_file_size, threads, cancel) {
            Ok(c) => c,
            // Отмена во время загрузки базы — не ошибка ClamAV
            Err(_) if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) => {
                return Ok(Vec::new())
            }
            Err(e) => return Err(e),
        };
    let out = smoky_scanner::clamd::scan(
        &clamd,
        list,
        opts.scan.max_file_size,
        threads,
        cancel,
        &|d, t, f| progress("ClamAV", d, t, f),
    )?;
    // Файлы, которые clamd не смог проверить, — не находки; их немного
    // (заблокированы, исчезли), в отчёт не выносим
    Ok(out.hits)
}

/// Проверить файлы и папки. `progress(проверено, всего, файл)`.
pub fn scan_files(
    targets: &[PathBuf],
    db: &SignatureDb,
    opts: &ScanFilesOptions,
    progress: ScanProgress<'_>,
) -> Result<ScanFilesResult> {
    let started = Local::now();
    let files = smoky_collectors::files::WinFiles::new();
    // Дерево обходим один раз: YARA и ClamAV проверяют один и тот же список
    let mut skipped = Vec::new();
    let list = smoky_scanner::scan::collect_files(targets, &mut skipped);
    let mut scan_opts = opts.scan.clone();
    let mut extra = Vec::new();
    // Встроенный движок ClamAV: база грузится один раз, проверка — в том
    // же проходе, что и YARA. Не загрузилась — проверит clamd, как обычно
    let mut clam_builtin = false;
    if let Some(clam) = opts
        .clamav
        .as_ref()
        .filter(|c| opts.clamav_builtin && c.bundled && c.has_db)
    {
        progress("ClamAV", 0, list.len(), Path::new(""));
        match smoky_scanner::clamsig::ClamDb::load_dir(&paths::clamav().db) {
            Ok(db) => {
                extra.push(
                    Finding::new(
                        "File Scan",
                        Severity::Info,
                        format!(
                            "ClamAV signatures checked by the built-in engine: {} loaded, {} not supported (logical signatures, bytecode) — {}",
                            db.stats.total(),
                            db.stats.unsupported,
                            clam.version
                        ),
                    )
                    .with_data(&db.stats),
                );
                scan_opts.clam = Some(std::sync::Arc::new(db));
                clam_builtin = true;
            }
            Err(e) => extra.push(Finding::new(
                "File Scan",
                Severity::Info,
                format!("Built-in ClamAV engine unavailable, using clamd: {e}"),
            )),
        }
    }
    let cache = opts.use_cache.then(|| {
        let stamp = smoky_scanner::cache::stamp(&db.fingerprint, &scan_opts);
        std::sync::Arc::new(smoky_scanner::cache::ScanCache::load(
            &paths::scan_cache_file(),
            &stamp,
        ))
    });
    scan_opts.cache = cache.clone();
    let mut summary = smoky_scanner::scan::scan_list(
        list.clone(),
        skipped,
        &db.rules,
        &scan_opts,
        &files,
        &|d, t, f| {
            let engine = if clam_builtin {
                "YARA + ClamAV"
            } else {
                "YARA"
            };
            progress(engine, d, t, f)
        },
    );
    if let Some(c) = cache {
        // Кэш — только ускорение: не сохранился, и ладно
        let _ = c.save();
    }

    // База движка больше не нужна, а весит сотни МБ
    scan_opts.clam = None;
    if let Some(clam) = opts
        .clamav
        .as_ref()
        .filter(|_| !summary.cancelled && !clam_builtin)
    {
        progress("ClamAV", 0, list.len(), Path::new(""));
        let result = if clam.bundled && !clam.has_db {
            Err("the ClamAV database is not downloaded yet: Settings → ClamAV → Download database (or smoky-cli update-clamav)".to_string())
        } else if clam.bundled {
            scan_with_clamd(&list, opts, progress)
        } else {
            smoky_scanner::clamav::scan(
                Path::new(&clam.path),
                &list,
                opts.scan.max_file_size,
                opts.scan.cancel.as_ref(),
                &|d, t, f| progress("ClamAV", d, t, f),
            )
        };
        match result {
            Ok(hits) => {
                let n = hits.len();
                smoky_scanner::clamav::merge(&mut summary, hits, &files);
                extra.push(Finding::new(
                    "File Scan",
                    Severity::Info,
                    format!(
                        "ClamAV also checked {} file(s): {n} detection(s) — {}",
                        list.len(),
                        clam.version
                    ),
                ));
            }
            Err(e) => extra.push(Finding::new(
                "File Scan",
                Severity::Warn,
                format!("ClamAV failed: {e}"),
            )),
        }
        summary.cancelled = opts
            .scan
            .cancel
            .as_ref()
            .is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed));
    }

    // Доверенные пользователем файлы убираем до отчёта и карантина
    let before = summary.detections.len();
    summary.detections.retain(|d| {
        !opts
            .trusted_sha256
            .iter()
            .any(|t| t.eq_ignore_ascii_case(&d.sha256))
    });
    let trusted_skipped = before - summary.detections.len();

    let mut findings = smoky_scanner::scan::findings(&summary);
    findings.extend(extra);
    if trusted_skipped > 0 {
        findings.push(
            Finding::new(
                "File Scan",
                Severity::Info,
                format!("{trusted_skipped} trusted file(s) skipped"),
            )
            .with_data(serde_json::json!({ "trusted_skipped": trusted_skipped })),
        );
    }
    if opts.quarantine_alerts {
        let q = Quarantine::new(paths::quarantine_dir());
        for d in summary
            .detections
            .iter()
            .filter(|d| d.severity == Severity::Alert)
        {
            let rules = d.matches.iter().map(|m| m.rule.clone()).collect();
            // Хэш на момент проверки: подменённый с тех пор файл не трогаем
            findings.push(
                match q.put_checked(Path::new(&d.path), rules, Some(&d.sha256)) {
                    Ok(e) => Finding::new(
                        "Quarantine",
                        Severity::Info,
                        format!(
                            "{} moved to quarantine (id {})",
                            d.path,
                            e.id.get(..8).unwrap_or(&e.id)
                        ),
                    )
                    .with_data(serde_json::json!({ "path": d.path, "quarantine_id": e.id })),
                    Err(e) => Finding::new(
                        "Quarantine",
                        Severity::Warn,
                        format!("Failed to quarantine: {e}"),
                    )
                    .with_data(serde_json::json!({ "path": d.path, "error": e.to_string() })),
                },
            );
        }
    }
    sort_findings(&mut findings);

    let report = Report {
        smoky_version: smoky_core::VERSION.to_string(),
        started,
        finished: Local::now(),
        system: smoky_collectors::system::system_info(),
        findings,
        targets: targets.iter().map(|t| t.display().to_string()).collect(),
    };
    let scans = opts.out_dir.clone().unwrap_or_else(paths::scans_dir);
    let report_path = reports::save(&scans, reports::Kind::FileScan, &report)?;
    Ok(ScanFilesResult {
        report,
        report_path,
        summary,
    })
}

#[cfg(test)]
mod community_tests {
    use std::collections::HashSet;

    #[test]
    fn community_sigma_rules_are_valid_and_unique() {
        let mut seen = HashSet::new();
        let off: HashSet<&str> = smoky_core::community::FalsePositives::builtin()
            .sigma_ids()
            .collect();
        for (name, text) in smoky_core::community::SIGMA {
            for id in smoky_sigma::Engine::check_community(name, text).unwrap() {
                assert!(
                    !off.contains(id.as_str()),
                    "{name}: {id} is in false-positives.toml"
                );
                assert!(seen.insert(id.clone()), "{name}: duplicate id {id}");
            }
        }
    }

    #[test]
    fn community_rules_load_next_to_the_builtin_ones() {
        let skip = super::sigma_skip(&smoky_core::Rules::builtin());
        let mut engine = smoky_sigma::Engine::default();
        engine.add_builtin(&skip);
        let before = engine.rules().len() + engine.correlations().len();
        engine.add_community(smoky_core::community::SIGMA, &skip);
        assert!(engine.skipped().is_empty(), "{:?}", engine.skipped());
        if !smoky_core::community::SIGMA.is_empty() {
            assert!(engine.rules().len() + engine.correlations().len() > before);
        }
    }
}
