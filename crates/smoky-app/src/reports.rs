//! Отчёты на диске: `scans\<Вид>_<дата_время>\scan.json`.

use crate::{AppError, Result};
use chrono::{DateTime, Local};
use serde::Serialize;
use smoky_core::{Report, Severity};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Триаж системы.
    Triage,
    /// Проверка файлов.
    FileScan,
    /// Проверка файлов журналов `.evtx` правилами Sigma.
    LogScan,
}

impl Kind {
    pub fn prefix(self) -> &'static str {
        match self {
            Kind::Triage => "IR_Scan_",
            Kind::FileScan => "File_Scan_",
            Kind::LogScan => "Log_Scan_",
        }
    }

    fn from_dir(name: &str) -> Option<Self> {
        [Kind::Triage, Kind::FileScan, Kind::LogScan]
            .into_iter()
            .find(|k| name.starts_with(k.prefix()))
    }
}

/// Краткая сводка рядом с отчётом: список отчётов читает её, а не весь
/// `scan.json` (отчёт триажа — мегабайты JSON).
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
struct Summary {
    started: DateTime<Local>,
    #[serde(default)]
    targets: Vec<String>,
    alerts: usize,
    warns: usize,
    infos: usize,
}

impl Summary {
    fn of(r: &Report) -> Self {
        Self {
            started: r.started,
            targets: r.targets.clone(),
            alerts: r.count(Severity::Alert),
            warns: r.count(Severity::Warn),
            infos: r.count(Severity::Info),
        }
    }
}

const SUMMARY_FILE: &str = "summary.json";

/// Сохранить отчёт, вернуть путь к `scan.json`.
pub fn save(scans: &Path, kind: Kind, report: &Report) -> Result<PathBuf> {
    std::fs::create_dir_all(scans)
        .map_err(|e| AppError::Io(format!("{}: {e}", scans.display())))?;
    let base = format!(
        "{}{}",
        kind.prefix(),
        report.started.format("%Y%m%d_%H%M%S")
    );
    // Два запуска в одну секунду — не перезаписываем первый. create_dir, а
    // не проверка exists(): каталог создаётся атомарно, без гонки
    let mut n = 1;
    let dir = loop {
        let dir = if n == 1 {
            scans.join(&base)
        } else {
            scans.join(format!("{base}_{n}"))
        };
        match std::fs::create_dir(&dir) {
            Ok(()) => break dir,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 1000 => n += 1,
            Err(e) => return Err(AppError::Io(format!("{}: {e}", dir.display()))),
        }
    };
    let path = dir.join("scan.json");
    let json = serde_json::to_string_pretty(report).map_err(|e| AppError::Io(e.to_string()))?;
    smoky_scanner::store::write_atomic(&path, json.as_bytes())
        .map_err(|e| AppError::Io(format!("{}: {e}", path.display())))?;
    if let Ok(sum) = serde_json::to_string(&Summary::of(report)) {
        let _ = smoky_scanner::store::write_atomic(&dir.join(SUMMARY_FILE), sum.as_bytes());
    }
    Ok(path)
}

/// Краткие сведения об отчёте для списка.
#[derive(Debug, Clone, Serialize)]
pub struct ReportEntry {
    /// Имя каталога отчёта — по нему отчёт открывается.
    pub id: String,
    pub kind: Kind,
    pub path: String,
    pub started: DateTime<Local>,
    /// Что проверяли (для проверки файлов).
    pub targets: Vec<String>,
    pub alerts: usize,
    pub warns: usize,
    pub infos: usize,
}

/// Прочитать отчёт.
pub fn load(path: &Path) -> Result<Report> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| AppError::Io(format!("{}: {e}", path.display())))?;
    serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .map_err(|e| AppError::Io(format!("{}: {e}", path.display())))
}

/// Прочитать отчёт по id (имени каталога) внутри `scans`.
pub fn load_by_id(scans: &Path, id: &str) -> Result<Report> {
    if id.contains(['/', '\\']) || id.contains("..") || Kind::from_dir(id).is_none() {
        return Err(AppError::Io(format!("неверный id отчёта: {id}")));
    }
    load(&scans.join(id).join("scan.json"))
}

/// Удалить отчёт по id.
pub fn delete_by_id(scans: &Path, id: &str) -> Result<()> {
    if id.contains(['/', '\\']) || id.contains("..") || Kind::from_dir(id).is_none() {
        return Err(AppError::Io(format!("неверный id отчёта: {id}")));
    }
    let dir = scans.join(id);
    std::fs::remove_dir_all(&dir).map_err(|e| AppError::Io(format!("{}: {e}", dir.display())))
}

/// Все отчёты, новые первыми.
pub fn list(scans: &Path) -> Vec<ReportEntry> {
    let Ok(rd) = std::fs::read_dir(scans) else {
        return Vec::new();
    };
    let mut out: Vec<ReportEntry> = rd
        .flatten()
        .filter_map(|e| {
            let id = e.file_name().to_string_lossy().into_owned();
            let kind = Kind::from_dir(&id)?;
            let path = e.path().join("scan.json");
            if !path.is_file() {
                return None;
            }
            // Сводка, если есть; у старых отчётов — разбираем целиком и
            // сохраняем сводку на будущее
            let sum_path = e.path().join(SUMMARY_FILE);
            let sum = std::fs::read(&sum_path)
                .ok()
                .and_then(|b| serde_json::from_slice::<Summary>(&b).ok())
                .or_else(|| {
                    let sum = Summary::of(&load(&path).ok()?);
                    if let Ok(t) = serde_json::to_string(&sum) {
                        let _ = smoky_scanner::store::write_atomic(&sum_path, t.as_bytes());
                    }
                    Some(sum)
                })?;
            Some(ReportEntry {
                id,
                kind,
                path: path.display().to_string(),
                started: sum.started,
                targets: sum.targets,
                alerts: sum.alerts,
                warns: sum.warns,
                infos: sum.infos,
            })
        })
        .collect();
    out.sort_by_key(|e| std::cmp::Reverse(e.started));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoky_core::finding::SystemInfo;
    use smoky_core::Finding;

    fn report() -> Report {
        Report {
            smoky_version: "0.1.0".into(),
            started: Local::now(),
            finished: Local::now(),
            system: SystemInfo::default(),
            findings: vec![
                Finding::new("A", Severity::Alert, "a"),
                Finding::new("B", Severity::Info, "b"),
            ],
            targets: Vec::new(),
        }
    }

    #[test]
    fn save_list_load() {
        let dir = std::env::temp_dir().join(format!("smoky-rep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let r = report();
        let p1 = save(&dir, Kind::Triage, &r).unwrap();
        let p2 = save(&dir, Kind::Triage, &r).unwrap();
        assert_ne!(p1, p2);
        save(&dir, Kind::FileScan, &r).unwrap();
        std::fs::create_dir_all(dir.join("junk")).unwrap();

        let list = list(&dir);
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].alerts, 1);
        assert_eq!(list[0].infos, 1);
        let back = load_by_id(&dir, &list[0].id).unwrap();
        assert_eq!(back.findings.len(), 2);
        assert!(load_by_id(&dir, "../etc").is_err());
        assert!(load_by_id(&dir, "junk").is_err());
        assert!(delete_by_id(&dir, "../etc").is_err());
        delete_by_id(&dir, &list[0].id).unwrap();
        assert_eq!(super::list(&dir).len(), 2);
    }
}
