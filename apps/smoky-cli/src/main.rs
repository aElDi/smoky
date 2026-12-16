//! smoky-cli — запуск проверок без интерфейса.
//!
//! `smoky-cli triage` — IR-триаж системы (порт IRScout): процессы, сеть,
//! автозапуск, службы, WMI, BITS, журналы, Defender, фаервол → находки с MITRE ATT&CK → `scan.json`.
//! Код выхода: 0 — чисто, 1 — есть WARN, 2 — есть ALERT.

use clap::{Parser, Subcommand};
use smoky_core::{Finding, Severity};
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "smoky-cli",
    version,
    about = "smoky — антивирус для Windows (CLI)"
)]
struct Cli {
    /// Не раскрашивать вывод
    #[arg(long, global = true)]
    no_color: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// IR-триаж системы: процессы, сеть, закрепление, журналы, защита
    Triage {
        /// Каталог для результатов (по умолчанию scans\ в каталоге данных)
        #[arg(long)]
        out_dir: Option<PathBuf>,
        /// Свой файл правил (по умолчанию rules.toml в каталоге данных, иначе встроенные)
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Не сравнивать с прошлым запуском: ни baseline.json, ни хэши
        /// важных файлов (fim.json)
        #[arg(long)]
        no_baseline: bool,
        /// Не проверять память процессов сигнатурами YARA
        #[arg(long)]
        no_memory: bool,
        /// Не проверять журналы событий правилами Sigma
        #[arg(long)]
        no_sigma: bool,
    },
    /// Проверить файлы и папки сигнатурами YARA
    Scan {
        /// Файлы и папки
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Каталог базы сигнатур (по умолчанию signatures\ в каталоге данных)
        #[arg(long)]
        db_dir: Option<PathBuf>,
        /// Пропускать файлы больше, МБ
        #[arg(long, default_value_t = 100)]
        max_size_mb: u64,
        /// Потоков сканирования (0 — по числу ядер)
        #[arg(long, default_value_t = 0)]
        threads: usize,
        /// Поместить файлы с ALERT в карантин
        #[arg(long)]
        quarantine: bool,
        /// Каталог для результатов (по умолчанию scans\ в каталоге данных)
        #[arg(long)]
        out_dir: Option<PathBuf>,
        /// Проверить хэши найденного в MalwareBazaar и VirusTotal (ключи — в
        /// settings.json каталога данных или в приложении, «О программе»)
        #[arg(long)]
        lookup: bool,
        /// Проверить ещё и ClamAV (из комплекта smoky или свой clamscan),
        /// даже если он выключен в настройках
        #[arg(long, conflicts_with = "no_clamav")]
        clamav: bool,
        /// Не использовать ClamAV, даже если он включён в настройках
        #[arg(long)]
        no_clamav: bool,
        /// ClamAV из комплекта — встроенным движком smoky (быстрее, без
        /// clamd, но без логических сигнатур и распаковщиков); включает
        /// ClamAV
        #[arg(long, conflicts_with = "no_clamav")]
        clamav_builtin: bool,
        /// Перечитать все файлы, не пропуская чистые с прошлой проверки
        #[arg(long)]
        no_cache: bool,
    },
    /// Проверить файлы журналов .evtx (например, с другого компьютера)
    /// правилами Sigma
    Logs {
        /// Файлы .evtx и папки с ними
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Каталог для результатов (по умолчанию scans\ в каталоге данных)
        #[arg(long)]
        out_dir: Option<PathBuf>,
        /// Свой файл правил (для исключений Sigma skip_ids)
        #[arg(long)]
        rules: Option<PathBuf>,
    },
    /// Выгрузка для специалиста: zip с последним отчётом триажа, журналами
    /// событий и хэшами файлов из находок. Журнал Security — только от
    /// администратора. HTML-отчёт в выгрузку добавляет только приложение.
    Export {
        /// Куда записать zip
        #[arg(long)]
        out: PathBuf,
        /// Журналы за последние N дней; 0 — целиком
        #[arg(long, default_value_t = 7)]
        days: u32,
        /// scan.json триажа (по умолчанию последний)
        #[arg(long)]
        report: Option<PathBuf>,
    },
    /// MCP-сервер по stdio: ИИ-ассистент (Claude Desktop, Claude Code)
    /// читает отчёты и карантин, проверяет файлы. Ничего не удаляет.
    Mcp,
    /// Скачать свежую базу YARA Forge
    UpdateRules {
        /// Пакет: core (меньше ложных срабатываний), extended или full
        #[arg(long, default_value = "core")]
        package: String,
        /// Каталог базы сигнатур (по умолчанию signatures\ в каталоге данных)
        #[arg(long)]
        db_dir: Option<PathBuf>,
    },
    /// Скачать индикаторы abuse.ch (ThreatFox, Feodo Tracker) для сверки
    /// соединений и DNS при проверке системы. ThreatFox — с ключом
    /// abuse.ch из настроек (тот же, что для MalwareBazaar)
    UpdateIoc,
    /// Скачать или обновить базу ClamAV из комплекта smoky (freshclam,
    /// около 110 МБ в первый раз; прокси — из настроек)
    UpdateClamav,
    /// Скачать правила Sigma (пакет Core SigmaHQ) для проверки журналов
    /// событий Windows
    UpdateSigma,
    /// Самопроверка: файлы smoky совпадают с опубликованными в релизе, пакеты
    /// правил не пропали и не изменились с прошлой проверки системы.
    /// Код выхода: 0 — всё в порядке, 1 — WARN, 2 — ALERT
    SelfCheck {
        /// Не скачивать список хэшей с GitHub (только из кэша)
        #[arg(long)]
        offline: bool,
    },
    /// Карантин: список, восстановление, удаление
    Quarantine {
        #[command(subcommand)]
        action: QuarantineAction,
        /// Каталог карантина (по умолчанию quarantine\ в каталоге данных)
        #[arg(long, global = true)]
        dir: Option<PathBuf>,
    },
    /// Вывести встроенные правила — основа для своего rules.toml
    DumpRules,
}

#[derive(Subcommand)]
enum QuarantineAction {
    /// Показать файлы в карантине
    List,
    /// Вернуть файл на место (или в --to)
    Restore {
        /// id записи или его начало
        id: String,
        #[arg(long)]
        to: Option<PathBuf>,
    },
    /// Удалить файл из карантина насовсем
    Delete {
        /// id записи или его начало
        id: String,
    },
}

struct Out {
    color: bool,
}

impl Out {
    fn paint(&self, code: &str, s: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    fn finding(&self, f: &Finding) {
        let code = match f.severity {
            Severity::Alert => "1;31",
            Severity::Warn => "33",
            Severity::Info => "90",
        };
        println!(
            "{} {} :: {}",
            self.paint(code, &format!("[{}]", f.severity)),
            f.category,
            f.message
        );
    }
}

fn triage(
    out: &Out,
    out_dir: Option<PathBuf>,
    rules: Option<PathBuf>,
    no_baseline: bool,
    no_memory: bool,
    no_sigma: bool,
) -> Result<i32, String> {
    println!(
        "{}",
        out.paint(
            "1;35",
            &format!("===== smoky v{} — IR triage =====", smoky_core::VERSION)
        )
    );
    if !smoky_collectors::system::is_admin() {
        println!(
            "{}",
            out.paint("33", "Внимание: нет прав администратора — часть данных будет недоступна. Запустите от имени администратора.")
        );
    }

    let opts = smoky_app::TriageOptions {
        rules,
        out_dir,
        no_baseline,
        no_memory,
        no_sigma,
        cancel: None,
    };
    let res = smoky_app::triage(&opts, &mut |i, n, what| {
        println!("{}", out.paint("36", &format!("[{i}/{n}] {what}...")));
    })
    .map_err(|e| e.to_string())?;
    let snapshot = &res.snapshot;
    println!(
        "Собрано: процессов {}, соединений {}, автозапусков {}, задач {}, служб {}, DNS {}, Prefetch {}, pipes {}, WMI {}, BITS {}, событий {}",
        snapshot.processes.len(),
        snapshot.connections.len(),
        snapshot.autoruns.len(),
        snapshot.tasks.len(),
        snapshot.services.len(),
        snapshot.dns.len(),
        snapshot.prefetch.len(),
        snapshot.pipes.len(),
        snapshot.wmi.filters.len() + snapshot.wmi.consumers.len() + snapshot.wmi.bindings.len(),
        snapshot.bits.len(),
        snapshot
            .events
            .as_ref()
            .map_or("нет доступа".to_string(), |e| e.len().to_string())
    );

    let report = &res.report;
    println!();
    for f in &report.findings {
        out.finding(f);
    }
    println!();
    println!("{}", out.paint("1;32", "===== Scan completed ====="));
    println!("JSON report    : {}", res.report_path.display());
    println!(
        "Total findings : {}  (ALERTS: {}  WARNS: {})",
        report.findings.len(),
        report.count(Severity::Alert),
        report.count(Severity::Warn)
    );
    Ok(report.exit_code())
}

fn logs(
    out: &Out,
    paths: Vec<PathBuf>,
    out_dir: Option<PathBuf>,
    rules: Option<PathBuf>,
) -> Result<i32, String> {
    println!(
        "{}",
        out.paint(
            "1;35",
            &format!(
                "===== smoky v{} — event log files =====",
                smoky_core::VERSION
            )
        )
    );
    let opts = smoky_app::LogScanOptions {
        rules,
        out_dir,
        cancel: None,
    };
    let res = smoky_app::scan_event_logs(&paths, &opts, &mut |i, n, file| {
        println!("{}", out.paint("36", &format!("[{i}/{n}] {file}")));
    })
    .map_err(|e| match e.to_string().as_str() {
        "@no_evtx" => "среди путей нет файлов .evtx".to_string(),
        "@sigma_missing" => {
            "правила Sigma не скачаны — скачайте: smoky-cli update-sigma".to_string()
        }
        other => other.to_string(),
    })?;
    let report = &res.report;
    println!();
    for f in &report.findings {
        out.finding(f);
    }
    println!();
    println!("{}", out.paint("1;32", "===== Scan completed ====="));
    println!("JSON report    : {}", res.report_path.display());
    println!(
        "Total findings : {}  (ALERTS: {}  WARNS: {})",
        report.findings.len(),
        report.count(Severity::Alert),
        report.count(Severity::Warn)
    );
    Ok(report.exit_code())
}

fn export(out: &Out, zip: PathBuf, days: u32, report: Option<PathBuf>) -> Result<(), String> {
    println!(
        "{}",
        out.paint(
            "1;35",
            &format!(
                "===== smoky v{} — export for a specialist =====",
                smoky_core::VERSION
            )
        )
    );
    let opts = smoky_app::export::ExportOptions {
        out: zip,
        days,
        report,
        html: None,
        logs: None,
        cancel: None,
    };
    let res = smoky_app::export::export(&opts, &mut |i, n, what| {
        println!("{}", out.paint("36", &format!("[{i}/{n}] {what}")));
    })
    .map_err(|e| e.to_string())?;
    let m = &res.manifest;
    println!();
    for l in &m.logs {
        let (color, what) = match l.status {
            smoky_app::export::LogStatus::Exported => ("32", format!("{} KB", l.bytes / 1024)),
            smoky_app::export::LogStatus::Missing => ("90", "нет на этом компьютере".into()),
            smoky_app::export::LogStatus::Denied => ("33", "нужны права администратора".into()),
            smoky_app::export::LogStatus::Failed => ("31", l.error.clone().unwrap_or_default()),
        };
        println!("  {:<70} {}", l.channel, out.paint(color, &what));
    }
    for n in &m.notes {
        println!("{}", out.paint("33", n));
    }
    println!();
    println!("{}", out.paint("1;32", "===== Export completed ====="));
    println!("Archive        : {} ({} KB)", res.path, res.size / 1024);
    println!(
        "Triage report  : {}",
        m.report
            .as_ref()
            .map(|r| r.started.format("%Y-%m-%d %H:%M").to_string())
            .unwrap_or_else(|| "нет — сначала запустите smoky-cli triage".into())
    );
    println!("Hashed files   : {}", m.file_hashes);
    println!(
        "{}",
        out.paint(
            "33",
            "В архиве имя компьютера, пользователи, пути и командные строки: отправляйте его только тому, кому доверяете."
        )
    );
    Ok(())
}

fn db_info_line(db: &smoky_scanner::SignatureDb) -> String {
    let line = db_status(db);
    match smoky_app::db_age_days(db) {
        Some(d) if smoky_app::db_stale(db) => {
            format!("{line}\nБаза скачана {d} дн. назад — обновите: smoky-cli update-rules")
        }
        None if db.builtin_only => {
            format!("{line}\nБаза не скачана — скачайте: smoky-cli update-rules")
        }
        _ => line,
    }
}

fn db_status(db: &smoky_scanner::SignatureDb) -> String {
    match &db.info {
        Some(i) => format!(
            "База: YARA Forge {} ({}), правил {}",
            i.package, i.version, db.rule_count
        ),
        None if db.builtin_only => format!("База: только встроенные правила ({})", db.rule_count),
        None => format!("База: свои правила, {} шт.", db.rule_count),
    }
}

fn scan_files(
    out: &Out,
    paths: Vec<PathBuf>,
    db_dir: Option<PathBuf>,
    opts: smoky_app::ScanFilesOptions,
    lookup: bool,
) -> Result<i32, String> {
    println!(
        "{}",
        out.paint(
            "1;35",
            &format!("===== smoky v{} — file scan =====", smoky_core::VERSION)
        )
    );
    let db = smoky_app::load_db(db_dir.as_deref()).map_err(|e| e.to_string())?;
    println!("{}", db_info_line(&db));
    for src in &db.sources {
        if !src.errors.is_empty() {
            println!(
                "{}",
                out.paint(
                    "33",
                    &format!(
                        "  {}: пропущено правил с ошибками — {}",
                        src.file,
                        src.errors.len()
                    )
                )
            );
        }
    }

    let color = out.color;
    if let Some(c) = &opts.clamav {
        println!("ClamAV: {}", c.version);
    }
    let res = smoky_app::scan_files(&paths, &db, &opts, &|engine, n, total, p| {
        if !color {
            return;
        }
        if engine == "ClamAV" && n == 0 && p.as_os_str().is_empty() {
            println!("  ClamAV загружает базу…");
        } else if n % 50 == 0 || n == total {
            print!("\r  {engine}: проверено {n} из {total}");
            if n == total {
                println!();
            }
        }
    })
    .map_err(|e| e.to_string())?;

    println!();
    for f in &res.report.findings {
        out.finding(f);
    }
    println!();
    println!("{}", out.paint("1;32", "===== Scan completed ====="));
    println!("JSON report    : {}", res.report_path.display());
    println!(
        "Detections     : {}  (ALERTS: {}  WARNS: {})",
        res.summary.detections.len(),
        res.report.count(Severity::Alert),
        res.report.count(Severity::Warn)
    );
    if lookup {
        print_reputation(out, &res.summary);
    }
    Ok(res.report.exit_code())
}

fn print_reputation(out: &Out, summary: &smoky_scanner::ScanSummary) {
    use smoky_scanner::reputation::Verdict;
    let keys = smoky_app::settings::Settings::load().reputation;
    if !keys.any() {
        println!(
            "{}",
            out.paint(
                "33",
                &format!(
                    "Для --lookup нужен ключ MalwareBazaar или VirusTotal в {}",
                    smoky_app::settings::file().display()
                )
            )
        );
        return;
    }
    let hashes: Vec<String> = summary
        .detections
        .iter()
        .map(|d| d.sha256.clone())
        .collect();
    if hashes.is_empty() {
        return;
    }
    println!();
    println!("{}", out.paint("1;35", "===== Hash reputation ====="));
    for r in smoky_scanner::reputation::lookup(&keys, &hashes) {
        println!("{}", r.sha256);
        for (name, v) in [
            ("MalwareBazaar", &r.malwarebazaar),
            ("VirusTotal", &r.virustotal),
        ] {
            let line = match v {
                None => continue,
                Some(Verdict::Known {
                    label, detections, ..
                }) => out.paint(
                    "31",
                    &format!(
                        "  {name}: {label}{}",
                        detections
                            .as_ref()
                            .map(|d| format!(" ({d})"))
                            .unwrap_or_default()
                    ),
                ),
                Some(Verdict::Clean { .. }) => out.paint("32", &format!("  {name}: не детектится")),
                Some(Verdict::NotFound) => format!("  {name}: неизвестен"),
                Some(Verdict::Error { message, .. }) => out.paint("33", &format!("  {message}")),
            };
            println!("{line}");
        }
    }
}

fn update_rules(out: &Out, package: &str, db_dir: Option<PathBuf>) -> Result<(), String> {
    let db_dir = db_dir.unwrap_or_else(smoky_app::paths::signatures_dir);
    std::fs::create_dir_all(&db_dir)
        .map_err(|e| format!("не удалось создать {}: {e}", db_dir.display()))?;
    let u = smoky_scanner::update::update(&db_dir, package, &mut |m| {
        println!("{}", out.paint("36", m));
    })
    .map_err(|e| e.to_string())?;
    let skipped: usize = u.sources.iter().map(|s| s.errors.len()).sum();
    println!(
        "{}",
        out.paint(
            "1;32",
            &format!(
                "Готово: YARA Forge {} {}, правил {} (пропущено с ошибками: {skipped}) → {}",
                u.info.package,
                u.info.version,
                u.rule_count,
                db_dir.display()
            )
        )
    );
    Ok(())
}

fn update_ioc(out: &Out) -> Result<(), String> {
    let set = smoky_app::update_ioc(&mut |m| println!("{}", out.paint("36", m)))?;
    println!(
        "{}",
        out.paint(
            "1;32",
            &format!(
                "Готово: индикаторов abuse.ch — адресов {}, доменов {} → {}",
                set.ips.len(),
                set.domains.len(),
                smoky_app::paths::ioc_dir().display()
            )
        )
    );
    Ok(())
}

fn update_sigma(out: &Out) -> Result<(), String> {
    let u = smoky_app::update_sigma(&mut |m| println!("{}", out.paint("36", m)))?;
    let what = if u.up_to_date {
        "правила Sigma уже свежие"
    } else {
        "правила Sigma обновлены"
    };
    println!(
        "{}",
        out.paint(
            "1;32",
            &format!(
                "Готово: {what} — SigmaHQ {} {}, правил {} → {}",
                u.info.package,
                u.info.tag,
                u.info.files,
                smoky_app::paths::sigma_dir().display()
            )
        )
    );
    Ok(())
}

fn update_clamav(out: &Out) -> Result<(), String> {
    let p = smoky_app::paths::clamav();
    println!("ClamAV: {} → {}", p.engine.display(), p.db.display());
    let r = smoky_app::update_clamav(None, &mut |line| {
        println!("{}", out.paint("36", line));
    })
    .map_err(|e| {
        if e == "@no_bundled_clamav" {
            format!(
                "ClamAV не найден рядом с smoky ({}): эта сборка без ClamAV",
                p.engine.display()
            )
        } else {
            e
        }
    })?;
    let what = match r {
        smoky_scanner::clamd::Updated::Downloaded => "база ClamAV обновлена",
        smoky_scanner::clamd::Updated::UpToDate => "база ClamAV уже свежая",
    };
    let parts = smoky_scanner::clamd::db_parts(&p.db)
        .iter()
        .map(|d| format!("{} {}", d.name, d.version))
        .collect::<Vec<_>>()
        .join(", ");
    println!(
        "{}",
        out.paint("1;32", &format!("Готово: {what} ({parts})"))
    );
    Ok(())
}

fn quarantine_cmd(action: QuarantineAction, dir: Option<PathBuf>) -> Result<(), String> {
    let q = smoky_scanner::Quarantine::new(dir.unwrap_or_else(smoky_app::paths::quarantine_dir));
    match action {
        QuarantineAction::List => {
            let list = q.list();
            if list.is_empty() {
                println!("Карантин пуст");
            }
            for e in list {
                println!(
                    "{}  {}  {}  [{}]",
                    e.id.get(..8).unwrap_or(&e.id),
                    e.quarantined_at.format("%Y-%m-%d %H:%M"),
                    e.original_path,
                    e.detections.join(", ")
                );
            }
        }
        QuarantineAction::Restore { id, to } => {
            let p = q.restore(&id, to.as_deref()).map_err(|e| e.to_string())?;
            println!("Восстановлен: {}", p.display());
        }
        QuarantineAction::Delete { id } => {
            let e = q.delete(&id).map_err(|e| e.to_string())?;
            println!("Удалён из карантина: {}", e.original_path);
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let out = Out {
        color: !cli.no_color && std::io::stdout().is_terminal(),
    };
    // Прокси из настроек — для всех загрузок
    smoky_app::settings::Settings::load();
    match cli.command {
        Command::Triage {
            out_dir,
            rules,
            no_baseline,
            no_memory,
            no_sigma,
        } => match triage(&out, out_dir, rules, no_baseline, no_memory, no_sigma) {
            Ok(code) => ExitCode::from(code as u8),
            Err(e) => {
                eprintln!("{}", out.paint("31", &format!("Ошибка: {e}")));
                ExitCode::from(3)
            }
        },
        Command::Scan {
            paths,
            db_dir,
            max_size_mb,
            threads,
            quarantine,
            out_dir,
            lookup,
            clamav,
            no_clamav,
            clamav_builtin,
            no_cache,
        } => {
            let mut settings = smoky_app::settings::Settings::load();
            let clamav = clamav || clamav_builtin;
            settings.clamav.enabled = (settings.clamav.enabled || clamav) && !no_clamav;
            settings.clamav.builtin |= clamav_builtin;
            let clam = smoky_app::clamav_from_settings(&settings);
            if clamav && clam.is_none() {
                eprintln!(
                    "{}",
                    out.paint(
                        "33",
                        "ClamAV не найден: в этой сборке его нет — установите ClamAV (https://www.clamav.net) или укажите путь к clamscan.exe в settings.json"
                    )
                );
            }
            let opts = smoky_app::ScanFilesOptions {
                scan: smoky_scanner::ScanOptions {
                    max_file_size: max_size_mb * 1024 * 1024,
                    threads,
                    ..Default::default()
                },
                db_dir: db_dir.clone(),
                out_dir,
                quarantine_alerts: quarantine,
                clamav: clam,
                clamav_builtin: settings.clamav.builtin,
                trusted_sha256: settings.trusted_sha256(),
                use_cache: !no_cache,
            };
            match scan_files(&out, paths, db_dir, opts, lookup) {
                Ok(code) => ExitCode::from(code as u8),
                Err(e) => {
                    eprintln!("{}", out.paint("31", &format!("Ошибка: {e}")));
                    ExitCode::from(3)
                }
            }
        }
        Command::Logs {
            paths,
            out_dir,
            rules,
        } => match logs(&out, paths, out_dir, rules) {
            Ok(code) => ExitCode::from(code as u8),
            Err(e) => {
                eprintln!("{}", out.paint("31", &format!("Ошибка: {e}")));
                ExitCode::from(3)
            }
        },
        Command::Export {
            out: zip,
            days,
            report,
        } => match export(&out, zip, days, report) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{}", out.paint("31", &format!("Ошибка: {e}")));
                ExitCode::from(3)
            }
        },
        Command::UpdateRules { package, db_dir } => match update_rules(&out, &package, db_dir) {
            Ok(()) => {
                // Индикаторы abuse.ch — заодно; их сбой не портит обновление базы
                if let Err(e) = update_ioc(&out) {
                    eprintln!("{}", out.paint("33", &format!("IOC не обновлены: {e}")));
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{}", out.paint("31", &format!("Ошибка: {e}")));
                ExitCode::from(3)
            }
        },
        Command::UpdateIoc => match update_ioc(&out) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{}", out.paint("31", &format!("Ошибка: {e}")));
                ExitCode::from(3)
            }
        },
        Command::SelfCheck { offline } => {
            let findings = smoky_app::selfcheck::on_demand(!offline);
            for f in &findings {
                out.finding(f);
            }
            let worst = findings.iter().map(|f| f.severity).max();
            ExitCode::from(match worst {
                Some(Severity::Alert) => 2,
                Some(Severity::Warn) => 1,
                _ => 0,
            })
        }
        Command::UpdateSigma => match update_sigma(&out) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{}", out.paint("31", &format!("Ошибка: {e}")));
                ExitCode::from(3)
            }
        },
        Command::UpdateClamav => match update_clamav(&out) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{}", out.paint("31", &format!("Ошибка: {e}")));
                ExitCode::from(3)
            }
        },
        Command::Quarantine { action, dir } => match quarantine_cmd(action, dir) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{}", out.paint("31", &format!("Ошибка: {e}")));
                ExitCode::from(3)
            }
        },
        Command::Mcp => match smoky_app::mcp::serve_stdio() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("smoky mcp: {e}");
                ExitCode::from(3)
            }
        },
        Command::DumpRules => {
            print!("{}", smoky_core::rules::DEFAULT_RULES);
            ExitCode::SUCCESS
        }
    }
}
