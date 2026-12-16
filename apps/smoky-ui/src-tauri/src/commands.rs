//! Команды для фронтенда. Долгие операции (триаж, проверка, загрузка
//! базы) идут в отдельном потоке и шлют прогресс событиями.
//!
//! Ошибки, которые интерфейс переводит сам, приходят кодом:
//! `@код` или `@код|параметр` (см. `errorText` в `api.ts`). Прочие — как есть.

use serde::Serialize;
use smoky_app::{paths, reports};
use smoky_core::Report;
use smoky_scanner::{Quarantine, QuarantineEntry, ScanOptions, SignatureDb};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};

/// Состояние приложения: загруженная база и флаги занятости.
#[derive(Default)]
pub struct State {
    db: Mutex<Option<Arc<SignatureDb>>>,
    triage_busy: AtomicBool,
    scan_busy: AtomicBool,
    update_busy: AtomicBool,
    scan_cancel: Mutex<Option<Arc<AtomicBool>>>,
    triage_cancel: Mutex<Option<Arc<AtomicBool>>>,
    clamav_busy: AtomicBool,
    clamav_cancel: Mutex<Option<Arc<AtomicBool>>>,
    sigma_busy: AtomicBool,
    logs_busy: AtomicBool,
    logs_cancel: Mutex<Option<Arc<AtomicBool>>>,
    export_busy: AtomicBool,
    export_cancel: Mutex<Option<Arc<AtomicBool>>>,
}

type Res<T> = Result<T, String>;

/// Снимает флаг занятости при выходе из области видимости.
struct Busy<'a>(&'a AtomicBool);

impl<'a> Busy<'a> {
    /// `what` — код занятой операции: `triage`, `scan`, `update`.
    fn take(flag: &'a AtomicBool, what: &str) -> Res<Self> {
        if flag.swap(true, Ordering::SeqCst) {
            return Err(format!("@busy_{what}"));
        }
        Ok(Self(flag))
    }
}

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Выполнить тяжёлую работу в отдельном потоке, не блокируя окно.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Res<T> + Send + 'static) -> Res<T> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| e.to_string())?
}

#[derive(Serialize)]
pub struct AppInfo {
    version: String,
    is_admin: bool,
    portable: bool,
    data_dir: String,
    computer_name: String,
    os: String,
    user: String,
}

#[tauri::command]
pub fn app_info() -> AppInfo {
    let sys = smoky_collectors::system::system_info();
    AppInfo {
        version: smoky_core::VERSION.to_string(),
        is_admin: sys.is_admin,
        portable: paths::is_portable(),
        data_dir: paths::data_dir().display().to_string(),
        computer_name: sys.computer_name,
        os: sys.os,
        user: sys.current_user,
    }
}

#[derive(Serialize)]
pub struct DbInfo {
    builtin_only: bool,
    package: Option<String>,
    version: Option<String>,
    downloaded: Option<chrono::DateTime<chrono::Local>>,
    rule_count: usize,
    skipped_rules: usize,
    dir: String,
    /// Дней с загрузки; `None` — базы нет.
    age_days: Option<i64>,
    /// Пора обновить (нет базы или она старше недели).
    stale: bool,
}

fn db_info_of(db: &SignatureDb) -> DbInfo {
    DbInfo {
        builtin_only: db.builtin_only,
        package: db.info.as_ref().map(|i| i.package.clone()),
        version: db.info.as_ref().map(|i| i.version.clone()),
        downloaded: db.info.as_ref().and_then(|i| i.downloaded),
        rule_count: db.rule_count,
        skipped_rules: db.sources.iter().map(|s| s.errors.len()).sum(),
        dir: paths::signatures_dir().display().to_string(),
        age_days: smoky_app::db_age_days(db),
        stale: smoky_app::db_stale(db),
    }
}

#[tauri::command]
pub async fn db_info(state: tauri::State<'_, State>) -> Res<DbInfo> {
    // Первая загрузка собирает или читает кэш — это секунды, не держим окно
    let db = {
        let guard = state.db.lock().map_err(|e| e.to_string())?;
        guard.clone()
    };
    let db = match db {
        Some(db) => db,
        None => {
            let loaded = blocking(|| smoky_app::load_db(None).map_err(|e| e.to_string())).await?;
            let loaded = Arc::new(loaded);
            *state.db.lock().map_err(|e| e.to_string())? = Some(loaded.clone());
            loaded
        }
    };
    Ok(db_info_of(&db))
}

#[tauri::command]
pub async fn update_rules(
    app: AppHandle,
    state: tauri::State<'_, State>,
    package: String,
) -> Res<DbInfo> {
    let _busy = Busy::take(&state.update_busy, "update")?;
    let dir = paths::signatures_dir();
    blocking(move || {
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        smoky_scanner::update::update(&dir, &package, &mut |m| {
            let _ = app.emit("update-log", m);
        })
        .map_err(|e| e.to_string())?;
        // Индикаторы abuse.ch — заодно; их сбой не портит обновление базы
        if let Err(e) = smoky_app::update_ioc(&mut |m| {
            let _ = app.emit("update-log", m);
        }) {
            let _ = app.emit("update-log", format!("IOC: {e}"));
        }
        Ok(())
    })
    .await?;
    let state_db = {
        let db = blocking(|| smoky_app::load_db(None).map_err(|e| e.to_string())).await?;
        Arc::new(db)
    };
    *state.db.lock().map_err(|e| e.to_string())? = Some(state_db.clone());
    Ok(db_info_of(&state_db))
}

#[derive(Serialize)]
pub struct RunResult {
    report: Report,
    report_id: String,
    report_path: String,
}

fn report_id(path: &Path) -> String {
    path.parent()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

#[derive(Clone, Serialize)]
struct TriageProgress {
    step: usize,
    total: usize,
    what: String,
}

#[tauri::command]
pub async fn run_triage(
    app: AppHandle,
    state: tauri::State<'_, State>,
    no_baseline: bool,
) -> Res<RunResult> {
    let _busy = Busy::take(&state.triage_busy, "triage")?;
    let cancel = Arc::new(AtomicBool::new(false));
    *state.triage_cancel.lock().map_err(|e| e.to_string())? = Some(cancel.clone());
    let result = blocking(move || {
        let mut progress = |step: usize, total: usize, what: &str| {
            let _ = app.emit(
                "triage-progress",
                TriageProgress {
                    step,
                    total,
                    what: what.to_string(),
                },
            );
        };
        // Без прав триаж уходит в отдельный процесс через UAC
        if !smoky_collectors::system::is_admin() {
            let flag = cancel.clone();
            let v = crate::elevated::run(no_baseline, &mut progress, &move || {
                flag.load(Ordering::Relaxed)
            })?;
            return Ok(RunResult {
                report_id: report_id(&v.path),
                report_path: v.path.display().to_string(),
                report: v.report,
            });
        }
        let opts = smoky_app::TriageOptions {
            no_baseline,
            cancel: Some(cancel),
            ..Default::default()
        };
        let res = smoky_app::triage(&opts, &mut progress).map_err(|e| e.to_string())?;
        Ok(RunResult {
            report_id: report_id(&res.report_path),
            report_path: res.report_path.display().to_string(),
            report: res.report,
        })
    })
    .await;
    *state.triage_cancel.lock().map_err(|e| e.to_string())? = None;
    result
}

/// Отменить триаж: он остановится после текущего шага.
#[tauri::command]
pub fn cancel_triage(state: tauri::State<'_, State>) {
    if let Ok(guard) = state.triage_cancel.lock() {
        if let Some(c) = guard.as_ref() {
            c.store(true, Ordering::Relaxed);
        }
    }
}

/// Проверить файлы `.evtx` (и папки с ними) правилами Sigma. Ход —
/// событиями `logs-progress`: номер файла, всего, путь.
#[tauri::command]
pub async fn scan_event_logs(
    app: AppHandle,
    state: tauri::State<'_, State>,
    paths: Vec<String>,
) -> Res<RunResult> {
    let _busy = Busy::take(&state.logs_busy, "logs")?;
    let cancel = Arc::new(AtomicBool::new(false));
    *state.logs_cancel.lock().map_err(|e| e.to_string())? = Some(cancel.clone());
    let result = blocking(move || {
        let paths: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
        let opts = smoky_app::LogScanOptions {
            cancel: Some(cancel),
            ..Default::default()
        };
        let res = smoky_app::scan_event_logs(&paths, &opts, &mut |step, total, what| {
            let _ = app.emit(
                "logs-progress",
                TriageProgress {
                    step,
                    total,
                    what: what.to_string(),
                },
            );
        })
        .map_err(|e| e.to_string())?;
        Ok(RunResult {
            report_id: report_id(&res.report_path),
            report_path: res.report_path.display().to_string(),
            report: res.report,
        })
    })
    .await;
    *state.logs_cancel.lock().map_err(|e| e.to_string())? = None;
    result
}

#[tauri::command]
pub fn cancel_log_scan(state: tauri::State<'_, State>) {
    if let Ok(guard) = state.logs_cancel.lock() {
        if let Some(c) = guard.as_ref() {
            c.store(true, Ordering::Relaxed);
        }
    }
}

#[derive(Clone, Serialize)]
struct ScanProgress {
    engine: String,
    done: usize,
    total: usize,
    file: String,
}

#[derive(Serialize)]
pub struct ScanResult {
    #[serde(flatten)]
    run: RunResult,
    files_scanned: usize,
    bytes_scanned: u64,
    skipped: usize,
    cancelled: bool,
}

#[tauri::command]
pub async fn scan_paths(
    app: AppHandle,
    state: tauri::State<'_, State>,
    paths: Vec<String>,
    quarantine: bool,
) -> Res<ScanResult> {
    if paths.is_empty() {
        return Err("@no_targets".into());
    }
    let _busy = Busy::take(&state.scan_busy, "scan")?;
    let cancel = Arc::new(AtomicBool::new(false));
    *state.scan_cancel.lock().map_err(|e| e.to_string())? = Some(cancel.clone());

    let db = {
        let st: &State = &state;
        // Загрузка базы может занять секунды — тоже в фоне
        let cached = st.db.lock().map_err(|e| e.to_string())?.clone();
        match cached {
            Some(db) => db,
            None => {
                let db = Arc::new(
                    blocking(|| smoky_app::load_db(None).map_err(|e| e.to_string())).await?,
                );
                *st.db.lock().map_err(|e| e.to_string())? = Some(db.clone());
                db
            }
        }
    };

    let result = blocking(move || {
        let targets: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
        let settings = smoky_app::settings::Settings::load();
        let clamav = smoky_app::clamav_from_settings(&settings);
        let opts = smoky_app::ScanFilesOptions {
            clamav,
            clamav_builtin: settings.clamav.builtin,
            trusted_sha256: settings.trusted_sha256(),
            use_cache: true,
            scan: ScanOptions {
                cancel: Some(cancel),
                ..Default::default()
            },
            quarantine_alerts: quarantine,
            ..Default::default()
        };
        // Не чаще 10 событий в секунду: на больших папках файлов тысячи
        let last = Mutex::new(Instant::now() - Duration::from_secs(1));
        let res = smoky_app::scan_files(&targets, &db, &opts, &|engine, done, total, file| {
            let mut l = match last.lock() {
                Ok(l) => l,
                Err(_) => return,
            };
            if done == 0 || done == total || l.elapsed() >= Duration::from_millis(100) {
                *l = Instant::now();
                let _ = app.emit(
                    "scan-progress",
                    ScanProgress {
                        engine: engine.to_string(),
                        done,
                        total,
                        file: file.display().to_string(),
                    },
                );
            }
        })
        .map_err(|e| e.to_string())?;
        Ok(ScanResult {
            files_scanned: res.summary.files_scanned,
            bytes_scanned: res.summary.bytes_scanned,
            skipped: res.summary.skipped.len(),
            cancelled: res.summary.cancelled,
            run: RunResult {
                report_id: report_id(&res.report_path),
                report_path: res.report_path.display().to_string(),
                report: res.report,
            },
        })
    })
    .await;
    *state.scan_cancel.lock().map_err(|e| e.to_string())? = None;
    result
}

#[tauri::command]
pub fn cancel_scan(state: tauri::State<'_, State>) {
    if let Ok(guard) = state.scan_cancel.lock() {
        if let Some(c) = guard.as_ref() {
            c.store(true, Ordering::Relaxed);
        }
    }
}

fn quarantine() -> Quarantine {
    Quarantine::new(paths::quarantine_dir())
}

// Карантин и отчёты читают и хэшируют файлы целиком: в фоновом потоке,
// иначе синхронная команда в главном потоке замораживает окно.

/// Ошибка карантина — кодом для интерфейса.
fn q_err(e: smoky_scanner::quarantine::QuarantineError) -> String {
    use smoky_scanner::quarantine::QuarantineError as E;
    match e {
        E::NotFound(id) => format!("@q_not_found|{id}"),
        E::Exists(p) => format!("@q_exists|{}", p.display()),
        E::Corrupted(id) => format!("@q_corrupted|{id}"),
        E::Changed(p) => format!("@q_changed|{}", p.display()),
        E::Io(p, e) if e.kind() == std::io::ErrorKind::NotFound => {
            format!("@file_missing|{}", p.display())
        }
        e => e.to_string(),
    }
}

#[tauri::command]
pub async fn quarantine_list() -> Res<Vec<QuarantineEntry>> {
    blocking(|| Ok(quarantine().list())).await
}

/// `sha256` — хэш файла на момент проверки: если файл с тех пор подменили,
/// в карантин он не уйдёт (и не будет удалён).
#[tauri::command]
pub async fn quarantine_file(
    path: String,
    rules: Vec<String>,
    sha256: Option<String>,
) -> Res<QuarantineEntry> {
    blocking(move || {
        quarantine()
            .put_checked(Path::new(&path), rules, sha256.as_deref())
            .map_err(q_err)
    })
    .await
}

#[tauri::command]
pub async fn quarantine_restore(id: String, to: Option<String>) -> Res<String> {
    blocking(move || {
        quarantine()
            .restore(&id, to.as_deref().map(Path::new))
            .map(|p| p.display().to_string())
            .map_err(q_err)
    })
    .await
}

#[tauri::command]
pub async fn quarantine_delete(id: String) -> Res<()> {
    blocking(move || quarantine().delete(&id).map(|_| ()).map_err(q_err)).await
}

#[tauri::command]
pub async fn reports_list() -> Res<Vec<reports::ReportEntry>> {
    blocking(|| Ok(reports::list(&paths::scans_dir()))).await
}

#[tauri::command]
pub async fn report_delete(id: String) -> Res<()> {
    blocking(move || reports::delete_by_id(&paths::scans_dir(), &id).map_err(|e| e.to_string()))
        .await
}

#[tauri::command]
pub async fn report_load(id: String) -> Res<Report> {
    blocking(move || reports::load_by_id(&paths::scans_dir(), &id).map_err(|e| e.to_string())).await
}

/// Больше не пишем: отчёт в HTML — мегабайты, а не сотни.
const MAX_HTML_BYTES: usize = 64 * 1024 * 1024;

/// Путь подходит для сохранения отчёта в HTML: абсолютный, `.html`/`.htm`.
/// Окно передаёт путь из диалога «Сохранить», но команда не должна стать
/// записью чего угодно куда угодно.
fn html_export_path(path: &str) -> Res<PathBuf> {
    let p = PathBuf::from(path);
    let ext = p
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if !p.is_absolute() || !matches!(ext.as_str(), "html" | "htm") {
        return Err(format!("not an .html path: {path}"));
    }
    Ok(p)
}

/// Сохранить отчёт, собранный окном в HTML, в файл из диалога «Сохранить».
#[tauri::command]
pub async fn report_save_html(path: String, html: String) -> Res<()> {
    if html.len() > MAX_HTML_BYTES {
        return Err("report is too large".into());
    }
    let p = html_export_path(&path)?;
    blocking(move || {
        smoky_scanner::store::write_atomic(&p, html.as_bytes())
            .map_err(|e| format!("{}: {e}", p.display()))
    })
    .await
}

/// Путь подходит для выгрузки: абсолютный, `.zip`.
fn zip_export_path(path: &str) -> Res<PathBuf> {
    let p = PathBuf::from(path);
    let ext = p
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if !p.is_absolute() || ext != "zip" {
        return Err(format!("not a .zip path: {path}"));
    }
    Ok(p)
}

/// Каталог, который удаляется при выходе из области видимости.
struct RemoveDir(PathBuf);
impl Drop for RemoveDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Выгрузка для специалиста: zip с отчётом триажа `report_id`, HTML из
/// окна, журналами событий за `days` дней и хэшами файлов из находок.
/// Журналы выгружает исполнитель с правами (журнал Security), остальное —
/// окно. Ход — событиями `export-progress`.
#[tauri::command]
pub async fn export_for_specialist(
    app: AppHandle,
    state: tauri::State<'_, State>,
    path: String,
    days: u32,
    report_id: Option<String>,
    html: Option<String>,
) -> Res<smoky_app::export::ExportResult> {
    let out = zip_export_path(&path)?;
    if html.as_ref().is_some_and(|h| h.len() > MAX_HTML_BYTES) {
        return Err("report is too large".into());
    }
    let report = match report_id {
        Some(id) => {
            let scans = smoky_app::paths::scans_dir();
            // Проверка id (без путей и `..`) и что отчёт читается
            smoky_app::reports::load_by_id(&scans, &id).map_err(|e| e.to_string())?;
            Some(scans.join(id).join("scan.json"))
        }
        None => None,
    };
    let _busy = Busy::take(&state.export_busy, "export")?;
    let cancel = Arc::new(AtomicBool::new(false));
    *state.export_cancel.lock().map_err(|e| e.to_string())? = Some(cancel.clone());
    let result = blocking(move || {
        let mut progress = |step: usize, total: usize, what: &str| {
            let _ = app.emit(
                "export-progress",
                TriageProgress {
                    step,
                    total,
                    what: what.to_string(),
                },
            );
        };
        // Без прав журналы выгружает исполнитель через UAC во временный
        // каталог окна; хэши сверяются при упаковке
        let mut _cleanup = None;
        let logs = if smoky_collectors::system::is_admin() {
            None
        } else {
            let dir = std::env::temp_dir().join(format!(
                "smoky-export-logs-{}",
                uuid::Uuid::new_v4().simple()
            ));
            _cleanup = Some(RemoveDir(dir.clone()));
            let flag = cancel.clone();
            let entries = crate::elevated::run_export_logs(&dir, days, &mut progress, &move || {
                flag.load(Ordering::Relaxed)
            })
            .map_err(|e| {
                if e == "@uac_cancelled" {
                    "@export_uac_cancelled".to_string()
                } else {
                    e
                }
            })?;
            Some(smoky_app::export::PreparedLogs { dir, entries })
        };
        let opts = smoky_app::export::ExportOptions {
            out,
            days,
            report,
            html,
            logs,
            cancel: Some(cancel),
        };
        smoky_app::export::export(&opts, &mut progress).map_err(|e| e.to_string())
    })
    .await;
    *state.export_cancel.lock().map_err(|e| e.to_string())? = None;
    result
}

/// Отменить выгрузку: она остановится после текущего журнала.
#[tauri::command]
pub fn cancel_export(state: tauri::State<'_, State>) {
    if let Ok(guard) = state.export_cancel.lock() {
        if let Some(c) = guard.as_ref() {
            c.store(true, Ordering::Relaxed);
        }
    }
}

/// Состояние ключа без самого ключа: в окно ключи не отдаются.
#[derive(Serialize)]
pub struct KeyStatus {
    set: bool,
    /// Последние 4 символа — чтобы узнать, какой ключ задан.
    last4: String,
}

impl KeyStatus {
    fn of(key: &str) -> Self {
        let key = key.trim();
        let chars: Vec<char> = key.chars().collect();
        Self {
            set: !key.is_empty(),
            last4: chars[chars.len().saturating_sub(4)..].iter().collect(),
        }
    }
}

#[derive(Serialize)]
pub struct KeysView {
    malwarebazaar: KeyStatus,
    virustotal: KeyStatus,
}

/// Настройки для окна: ключи — только статусом.
#[derive(Serialize)]
pub struct SettingsView {
    reputation: KeysView,
    auto_lookup: bool,
    clamav: smoky_app::settings::ClamSettings,
    trusted: Vec<smoky_app::settings::Trusted>,
    network: smoky_app::settings::NetworkSettings,
    updates: smoky_app::settings::UpdateSettings,
}

fn settings_view(s: &smoky_app::settings::Settings) -> SettingsView {
    SettingsView {
        reputation: KeysView {
            malwarebazaar: KeyStatus::of(&s.reputation.malwarebazaar),
            virustotal: KeyStatus::of(&s.reputation.virustotal),
        },
        auto_lookup: s.auto_lookup,
        clamav: s.clamav.clone(),
        trusted: s.trusted.clone(),
        network: s.network.clone(),
        updates: s.updates.clone(),
    }
}

#[tauri::command]
pub fn settings_get() -> SettingsView {
    settings_view(&smoky_app::settings::Settings::load())
}

/// Изменение настроек: заданные поля заменяют сохранённые, прочие не
/// трогаются. Ключ `""` — удалить.
#[derive(Debug, Default, serde::Deserialize)]
pub struct SettingsPatch {
    malwarebazaar: Option<String>,
    virustotal: Option<String>,
    auto_lookup: Option<bool>,
    clamav: Option<smoky_app::settings::ClamSettings>,
    trusted: Option<Vec<smoky_app::settings::Trusted>>,
    proxy: Option<String>,
    update_auto_check: Option<bool>,
}

fn apply_patch(s: &mut smoky_app::settings::Settings, p: SettingsPatch) {
    if let Some(v) = p.proxy {
        s.network.proxy = v.trim().to_string();
    }
    if let Some(k) = p.malwarebazaar {
        s.reputation.malwarebazaar = k.trim().to_string();
    }
    if let Some(k) = p.virustotal {
        s.reputation.virustotal = k.trim().to_string();
    }
    if let Some(v) = p.auto_lookup {
        s.auto_lookup = v;
    }
    if let Some(c) = p.clamav {
        s.clamav = c;
    }
    if let Some(t) = p.trusted {
        s.trusted = t;
    }
    if let Some(v) = p.update_auto_check {
        s.updates.auto_check = v;
    }
}

#[tauri::command]
pub fn settings_set(patch: SettingsPatch) -> Res<SettingsView> {
    // Неверный прокси не сохраняем: иначе загрузки молча шли бы мимо него
    if let Some(p) = &patch.proxy {
        smoky_scanner::update::check_proxy(p).map_err(|e| format!("@bad_proxy|{e}"))?;
    }
    let mut s = smoky_app::settings::Settings::load();
    apply_patch(&mut s, patch);
    s.save().map_err(|e| e.to_string())?;
    Ok(settings_view(&s))
}

fn key_of(keys: &smoky_scanner::reputation::Keys, service: &str) -> Res<String> {
    match service {
        "malwarebazaar" => Ok(keys.malwarebazaar.clone()),
        "virustotal" => Ok(keys.virustotal.clone()),
        _ => Err(format!("unknown service {service}")),
    }
}

/// Показать ключ по явной просьбе пользователя (кнопка «Показать»).
#[tauri::command]
pub fn settings_reveal_key(service: String) -> Res<String> {
    key_of(&smoky_app::settings::Settings::load().reputation, &service)
}

/// SHA-256 тестового файла EICAR: его знают оба сервиса.
const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

/// Проверить ключ одним запросом с хэшем EICAR.
#[tauri::command]
pub async fn settings_check_key(service: String) -> Res<smoky_scanner::reputation::Verdict> {
    let all = smoky_app::settings::Settings::load().reputation;
    let key = key_of(&all, &service)?;
    if key.trim().is_empty() {
        return Err("@no_keys".into());
    }
    let mut keys = smoky_scanner::reputation::Keys::default();
    if service == "malwarebazaar" {
        keys.malwarebazaar = key;
    } else {
        keys.virustotal = key;
    }
    blocking(move || {
        let r = smoky_scanner::reputation::lookup(&keys, &[EICAR_SHA256.to_string()]);
        r.into_iter()
            .next()
            .and_then(|r| r.malwarebazaar.or(r.virustotal))
            .ok_or_else(|| "no answer".to_string())
    })
    .await
}

/// Репутация хэшей по ключам из настроек.
#[tauri::command]
pub async fn lookup_hashes(hashes: Vec<String>) -> Res<Vec<smoky_scanner::reputation::Reputation>> {
    let keys = smoky_app::settings::Settings::load().reputation;
    if !keys.any() {
        return Err("@no_keys".into());
    }
    blocking(move || Ok(smoky_scanner::reputation::lookup(&keys, &hashes))).await
}

/// Какой ClamAV будет проверять файлы: свой по пути из настроек или из
/// комплекта smoky (пустой путь).
#[tauri::command]
pub async fn clamav_status(path: String) -> Res<Option<smoky_scanner::clamav::ClamInfo>> {
    blocking(move || Ok(smoky_app::clamav_status(&path))).await
}

/// Скачать или обновить базу ClamAV из комплекта. Вывод `freshclam` —
/// событиями `clamav-log`. Возвращает новое состояние ClamAV.
#[tauri::command]
pub async fn clamav_update(
    app: AppHandle,
    state: tauri::State<'_, State>,
) -> Res<Option<smoky_scanner::clamav::ClamInfo>> {
    let _busy = Busy::take(&state.clamav_busy, "clamav")?;
    let cancel = Arc::new(AtomicBool::new(false));
    *state.clamav_cancel.lock().map_err(|e| e.to_string())? = Some(cancel.clone());
    let result = blocking(move || {
        smoky_app::update_clamav(Some(&cancel), &mut |line| {
            let _ = app.emit("clamav-log", line);
        })?;
        Ok(smoky_app::clamav_status(""))
    })
    .await;
    *state.clamav_cancel.lock().map_err(|e| e.to_string())? = None;
    result
}

#[tauri::command]
pub fn cancel_clamav_update(state: tauri::State<'_, State>) {
    if let Ok(guard) = state.clamav_cancel.lock() {
        if let Some(c) = guard.as_ref() {
            c.store(true, Ordering::Relaxed);
        }
    }
}

/// Установленные правила Sigma (пакет Core SigmaHQ).
#[derive(Serialize)]
pub struct SigmaStatus {
    /// Тег релиза SigmaHQ (`r2026-07-01`); `None` — правила не скачаны.
    tag: Option<String>,
    package: Option<String>,
    downloaded: Option<chrono::DateTime<chrono::Local>>,
    /// Сколько правил `.yml` установлено.
    files: usize,
    dir: String,
    /// Последнее обновление ничего не скачало: версия уже последняя.
    up_to_date: bool,
}

fn sigma_status_of(
    info: Option<smoky_scanner::sigma_update::SigmaInfo>,
    up_to_date: bool,
) -> SigmaStatus {
    SigmaStatus {
        tag: info.as_ref().map(|i| i.tag.clone()),
        package: info.as_ref().map(|i| i.package.clone()),
        downloaded: info.as_ref().and_then(|i| i.downloaded),
        files: info.as_ref().map_or(0, |i| i.files),
        dir: paths::sigma_dir().display().to_string(),
        up_to_date,
    }
}

#[tauri::command]
pub fn sigma_status() -> SigmaStatus {
    sigma_status_of(smoky_app::sigma_status(), false)
}

/// Скачать или обновить правила Sigma. Ход — событиями `sigma-log`.
#[tauri::command]
pub async fn sigma_update(app: AppHandle, state: tauri::State<'_, State>) -> Res<SigmaStatus> {
    let _busy = Busy::take(&state.sigma_busy, "update")?;
    blocking(move || {
        let u = smoky_app::update_sigma(&mut |m| {
            let _ = app.emit("sigma-log", m);
        })?;
        Ok(sigma_status_of(Some(u.info), u.up_to_date))
    })
    .await
}

/// Итог последней проверки новой версии, без запроса в сеть.
#[tauri::command]
pub fn update_status() -> smoky_app::app_update::UpdateStatus {
    smoky_app::app_update::status()
}

/// Проверить новую версию: `force` — по кнопке, иначе только если
/// автопроверка включена и прошли сутки.
#[tauri::command]
pub async fn update_check(force: bool) -> Res<smoky_app::app_update::UpdateStatus> {
    blocking(move || Ok(smoky_app::app_update::check(force))).await
}

/// Что из журналирования Windows включено (для правил Sigma).
#[tauri::command]
pub async fn audit_status() -> Res<smoky_app::audit::AuditStatus> {
    blocking(|| Ok(smoky_app::audit::status())).await
}

/// Включить журналирование для правил Sigma (через UAC, если нет прав).
#[tauri::command]
pub async fn audit_apply() -> Res<smoky_app::audit::AuditStatus> {
    blocking(|| {
        crate::elevated::run_audit("apply")?;
        Ok(smoky_app::audit::status())
    })
    .await
}

/// Вернуть журналирование как было до «Включить».
#[tauri::command]
pub async fn audit_revert() -> Res<smoky_app::audit::AuditStatus> {
    blocking(|| {
        crate::elevated::run_audit("revert")?;
        Ok(smoky_app::audit::status())
    })
    .await
}

/// Флаг запуска MCP-сервера: `smoky.exe --mcp`.
pub const MCP_FLAG: &str = "--mcp";

#[derive(Serialize)]
pub struct McpStatus {
    /// Claude Desktop установлен (есть папка его настроек).
    claude_desktop: bool,
    /// Claude Code уже запускался (есть `~/.claude.json`).
    claude_code: bool,
    /// smoky прописан во всех найденных конфигах (чаты Claude Desktop и
    /// Claude Code) и указывает на этот exe. Если хоть где-то нет —
    /// false: галочка допишет недостающее.
    connected: bool,
    /// Команда для Claude Code (если удобнее подключить вручную).
    claude_code_command: String,
}

fn this_exe() -> Res<PathBuf> {
    std::env::current_exe().map_err(|e| e.to_string())
}

fn desktop_configs() -> Vec<PathBuf> {
    smoky_app::mcp::claude_desktop::config_dirs()
        .into_iter()
        .map(|d| d.join("claude_desktop_config.json"))
        .collect()
}

#[tauri::command]
pub fn mcp_status() -> Res<McpStatus> {
    let exe = this_exe()?;
    let configs = desktop_configs();
    let code = smoky_app::mcp::claude_code::config_path();
    let desktop_ok = configs
        .iter()
        .all(|c| smoky_app::mcp::claude_desktop::is_registered(c, &exe));
    let code_ok = code
        .as_deref()
        .is_none_or(|c| smoky_app::mcp::claude_code::is_registered(c, &exe));
    Ok(McpStatus {
        claude_desktop: !configs.is_empty(),
        claude_code: code.is_some(),
        connected: (!configs.is_empty() || code.is_some()) && desktop_ok && code_ok,
        // -s user: без него сервер виден только в папке, где выполнили команду
        claude_code_command: format!(
            "claude mcp add -s user smoky -- \"{}\" {MCP_FLAG}",
            exe.display()
        ),
    })
}

/// Прописать smoky везде, где он нужен: в чаты Claude Desktop
/// (`claude_desktop_config.json`) и в Claude Code (`~/.claude.json`, область
/// user — CLI и вкладка Code в Claude Desktop). Вкладка Code не читает
/// конфиг чатов, поэтому одного файла мало.
#[tauri::command]
pub fn mcp_connect() -> Res<()> {
    let exe = this_exe()?;
    let configs = desktop_configs();
    let code = smoky_app::mcp::claude_code::config_path();
    if configs.is_empty() && code.is_none() {
        return Err("@no_claude_desktop".into());
    }
    for c in configs {
        smoky_app::mcp::claude_desktop::register(&c, &exe, &[MCP_FLAG])?;
    }
    if let Some(c) = code {
        smoky_app::mcp::claude_code::register(&c, &exe, &[MCP_FLAG])?;
    }
    Ok(())
}

/// Убрать smoky и из чатов Claude Desktop, и из Claude Code.
#[tauri::command]
pub fn mcp_disconnect() -> Res<()> {
    for c in desktop_configs() {
        smoky_app::mcp::claude_desktop::unregister(&c)?;
    }
    if let Some(c) = smoky_app::mcp::claude_code::config_path() {
        smoky_app::mcp::claude_code::unregister(&c)?;
    }
    Ok(())
}

/// Пути, с которыми smoky запустили (`--scan` из проводника).
pub struct Startup(pub Mutex<Vec<String>>);

/// Отчёт из ссылки `smoky:report/<id>`, с которой запущено окно.
pub struct StartupReport(pub Mutex<Option<String>>);

/// Отчёт, который открыть при запуске (клик по уведомлению); один раз.
#[tauri::command]
pub fn take_startup_report(startup: tauri::State<'_, StartupReport>) -> Option<String> {
    startup.0.lock().ok().and_then(|mut v| v.take())
}

/// Проверка по расписанию для окна.
#[derive(Serialize)]
pub struct ScheduleStatus {
    /// Только установленная копия (Program Files): портативной задание с
    /// правами администратора не создаётся.
    available: bool,
    /// Почему недоступна: портативная копия (`false`) или установка не в
    /// Program Files (`true`, тогда `exe_dir` — куда установлена).
    installed: bool,
    exe_dir: String,
    /// Задание есть в Планировщике.
    enabled: bool,
    plan: smoky_app::schedule::Plan,
    last: Option<smoky_app::schedule::LastRun>,
}

fn schedule_status_now() -> ScheduleStatus {
    let st = smoky_app::schedule::load_state(&smoky_app::schedule::state_file());
    ScheduleStatus {
        available: smoky_app::paths::exe_dir_protected(),
        installed: !smoky_app::paths::is_portable(),
        exe_dir: smoky_app::paths::exe_dir().display().to_string(),
        enabled: smoky_app::schedule::task_exists(),
        plan: st.plan.unwrap_or_default(),
        last: st.last,
    }
}

#[tauri::command]
pub async fn schedule_status() -> Res<ScheduleStatus> {
    blocking(|| Ok(schedule_status_now())).await
}

/// Включить проверку по расписанию или изменить его (UAC, если окно без прав).
#[tauri::command]
pub async fn schedule_apply(plan: smoky_app::schedule::Plan) -> Res<ScheduleStatus> {
    plan.validate()
        .map_err(|e| format!("@schedule_failed|{e}"))?;
    blocking(move || {
        if !smoky_app::paths::exe_dir_protected() {
            return Err("@schedule_portable".into());
        }
        crate::elevated::run_schedule(Some(&plan))?;
        // Ссылка `smoky:` для уведомления — в HKCU пользователя окна
        let _ = crate::shell::register_protocol();
        let path = smoky_app::schedule::state_file();
        let mut st = smoky_app::schedule::load_state(&path);
        st.plan = Some(plan);
        smoky_app::schedule::save_state(&path, &st);
        Ok(schedule_status_now())
    })
    .await
}

/// Выключить проверку по расписанию: удалить задание.
#[tauri::command]
pub async fn schedule_remove() -> Res<ScheduleStatus> {
    blocking(|| {
        crate::elevated::run_schedule(None)?;
        let _ = crate::shell::unregister_protocol();
        Ok(schedule_status_now())
    })
    .await
}

/// Вывести окно на передний план (второй запуск smoky).
pub fn focus_main(app: &AppHandle) {
    use tauri::Manager;
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

/// Пути из командной строки; отдаются один раз.
#[tauri::command]
pub fn take_startup_paths(startup: tauri::State<'_, Startup>) -> Vec<String> {
    startup
        .0
        .lock()
        .map(|mut v| std::mem::take(&mut *v))
        .unwrap_or_default()
}

#[tauri::command]
pub fn shell_status() -> crate::shell::Status {
    crate::shell::status()
}

#[tauri::command]
pub fn shell_register(lang: String) -> Res<()> {
    crate::shell::register(&lang).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn shell_unregister() -> Res<()> {
    crate::shell::unregister().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn busy_flag() {
        let f = AtomicBool::new(false);
        let b = Busy::take(&f, "x").unwrap();
        assert!(Busy::take(&f, "x").is_err());
        drop(b);
        assert!(Busy::take(&f, "x").is_ok());
    }

    #[test]
    fn key_status_hides_key() {
        let k = KeyStatus::of("  abcdef123456 ");
        assert!(k.set);
        assert_eq!(k.last4, "3456");
        let e = KeyStatus::of("");
        assert!(!e.set);
        assert_eq!(e.last4, "");
    }

    #[test]
    fn patch_changes_only_given_fields() {
        let mut s = smoky_app::settings::Settings::default();
        s.reputation.virustotal = "vt".into();
        s.auto_lookup = true;
        apply_patch(
            &mut s,
            SettingsPatch {
                malwarebazaar: Some(" mb ".into()),
                ..Default::default()
            },
        );
        assert_eq!(s.reputation.malwarebazaar, "mb");
        assert_eq!(s.reputation.virustotal, "vt");
        assert!(s.auto_lookup);
    }

    #[test]
    fn html_export_only_to_html_files() {
        assert!(html_export_path(r"C:\Users\a\Downloads\report.html").is_ok());
        assert!(html_export_path(r"C:\Users\a\Downloads\report.HTM").is_ok());
        assert!(html_export_path(r"C:\Users\a\Downloads\report.exe").is_err());
        assert!(html_export_path(r"C:\Users\a\report.html.lnk").is_err());
        assert!(html_export_path("report.html").is_err());
        assert!(html_export_path(r"C:\Users\a\Downloads\html").is_err());
    }

    #[test]
    fn report_id_is_dir_name() {
        let p = Path::new("/data/scans/IR_Scan_20261206_011502/scan.json");
        assert_eq!(report_id(p), "IR_Scan_20261206_011502");
    }
}
