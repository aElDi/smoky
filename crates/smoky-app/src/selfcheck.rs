//! Самопроверка: не «ослепили» ли smoky.
//!
//! Вредонос с правами пользователя может, ничего больше не трогая, подменить
//! портативный `smoky.exe` или удалить базу YARA, и следующая проверка
//! молча найдёт меньше. Две проверки:
//!
//! - **Свои файлы.** Релиз публикует `smoky-<версия>-files.sha256` — хэши
//!   всех файлов, которые ставит установщик и которые лежат в портативной
//!   сборке. smoky скачивает список своей версии один раз, хранит его в
//!   каталоге состояния и сверяет файлы рядом с exe. Только официальная
//!   сборка (`SMOKY_OFFICIAL_BUILD` при компиляции): у сборки из исходников
//!   хэши свои.
//! - **Пакеты правил.** Каждый триаж записывает снимок пакетов (версия,
//!   число файлов, размер, хэш содержимого) в каталог состояния и
//!   сравнивает с прошлым: пакет пропал, изменился без обновления или
//!   «обновление» его резко уменьшило.
//!
//! Каталог состояния у установленной копии с правами — `state\` в Program
//! Files: вредонос без прав не перепишет снимок вместе с правилами.

use crate::paths;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use smoky_core::{Finding, Severity};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const CATEGORY: &str = "Self-Check";
const PACKAGES_FILE: &str = "packages.json";

/// Сборка из релиза GitHub: для неё опубликованы хэши файлов.
pub const OFFICIAL_BUILD: bool = option_env!("SMOKY_OFFICIAL_BUILD").is_some();

// ---------------------------------------------------------------- свои файлы

/// Список хэшей: путь относительно каталога exe (`/` между частями) →
/// допустимые SHA-256. У `smoky.exe` их два: из установщика и портативный.
pub type FileList = BTreeMap<String, BTreeSet<String>>;

/// Разобрать `smoky-<версия>-files.sha256` (`<sha256>  <путь>`). Строки с
/// абсолютным путём, `..` или неверным хэшем пропускаются.
pub fn parse_file_list(text: &str) -> FileList {
    let mut out = FileList::new();
    for line in text.lines() {
        let Some((hash, path)) = line.trim_end().split_once("  ") else {
            continue;
        };
        let hash = hash.trim().to_ascii_lowercase();
        let path = path.trim().trim_start_matches('*').replace('\\', "/");
        let safe = !path.is_empty()
            && !path.starts_with('/')
            && !path.contains(':')
            && path
                .split('/')
                .all(|c| !c.is_empty() && c != "." && c != "..");
        if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) && safe {
            out.entry(path).or_default().insert(hash);
        }
    }
    out
}

#[derive(Debug, Default, PartialEq)]
pub struct OwnFiles {
    /// Сколько файлов из списка нашлось и проверено.
    pub checked: usize,
    /// Файлы, хэш которых не совпал ни с одним из опубликованных.
    pub changed: Vec<String>,
}

fn sha256_lower(path: &Path) -> Option<String> {
    smoky_collectors::files::sha256_file(&path.display().to_string())
        .map(|h| h.to_ascii_lowercase())
}

/// Сверить файлы в `dir` со списком. Файлы из списка, которых нет (у
/// установленной копии нет `smoky-cli.exe`), пропускаются; лишние файлы
/// (`rules.toml`, данные портативной копии) не смотрятся.
pub fn check_own_files(dir: &Path, list: &FileList) -> OwnFiles {
    let mut out = OwnFiles::default();
    for (rel, hashes) in list {
        let p = rel.split('/').fold(dir.to_path_buf(), |p, c| p.join(c));
        if !p.is_file() {
            continue;
        }
        out.checked += 1;
        if !sha256_lower(&p).is_some_and(|h| hashes.contains(&h)) {
            out.changed.push(rel.clone());
        }
    }
    out
}

fn list_cache(state: &Path) -> PathBuf {
    state.join(format!("release-files-{}.sha256", smoky_core::VERSION))
}

/// Что вышло со списком хэшей.
#[derive(Debug)]
pub enum ListSource {
    Loaded(FileList),
    /// Сборка из исходников.
    NotOfficial,
    /// Списка ещё нет, а сеть не разрешена.
    NotDownloaded,
    /// В релизе этой версии списка нет.
    NotPublished,
    Failed(String),
}

/// Список хэшей своей версии: из кэша в `state`, иначе — с GitHub, если
/// `network`. Скачанный список кэшируется.
pub fn file_list(state: &Path, network: bool) -> ListSource {
    if !OFFICIAL_BUILD {
        return ListSource::NotOfficial;
    }
    let cache = list_cache(state);
    if let Ok(text) = std::fs::read_to_string(&cache) {
        let list = parse_file_list(&text);
        if !list.is_empty() {
            return ListSource::Loaded(list);
        }
    }
    if !network {
        return ListSource::NotDownloaded;
    }
    match smoky_scanner::app_update::fetch_release_files(smoky_core::VERSION) {
        Ok(Some(text)) => {
            let list = parse_file_list(&text);
            if list.is_empty() {
                return ListSource::Failed("the published list is empty".into());
            }
            let _ = std::fs::create_dir_all(state);
            let _ = smoky_scanner::store::write_atomic(&cache, text.as_bytes());
            ListSource::Loaded(list)
        }
        Ok(None) => ListSource::NotPublished,
        Err(e) => ListSource::Failed(e.to_string()),
    }
}

// ------------------------------------------------------------ пакеты правил

/// Снимок пакета правил.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PackageState {
    /// Версия и время загрузки из описания пакета: меняется при обновлении.
    pub stamp: String,
    pub files: usize,
    pub bytes: u64,
    /// SHA-256 по списку «путь, SHA-256 файла».
    pub digest: String,
}

/// Пакет: где лежит, какие файлы считать, откуда брать версию.
pub struct Package {
    pub name: &'static str,
    pub dir: PathBuf,
    /// Файл входит в снимок (путь относительно `dir`, `/` между частями).
    include: fn(&str) -> bool,
    /// Версия пакета; `None` — пакет не установлен.
    stamp: fn(&Path) -> Option<String>,
    /// Сравнивать содержимое. У баз ClamAV — нет: их подпись проверяет
    /// сам ClamAV, а обновляет freshclam без отметки smoky.
    content: bool,
}

fn json_stamp(path: &Path, keys: &[&str]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    Some(
        keys.iter()
            .map(|k| v.get(*k).map(|x| x.to_string()).unwrap_or_default())
            .collect::<Vec<_>>()
            .join("|"),
    )
}

/// Пакеты, которые скачивает smoky.
pub fn packages() -> Vec<Package> {
    vec![
        Package {
            name: "YARA rules",
            dir: paths::signatures_dir(),
            // Свои правила пользователя (`custom\`) и кэш компиляции меняются
            // без обновления пакета
            include: |rel| !rel.contains('/') && !rel.starts_with("compiled-"),
            stamp: |dir| {
                json_stamp(
                    &dir.join(smoky_scanner::signatures::INFO_FILE),
                    &["package", "version", "downloaded"],
                )
            },
            content: true,
        },
        Package {
            name: "Sigma rules",
            dir: paths::sigma_dir(),
            include: |rel| !rel.starts_with('.'),
            stamp: |dir| {
                json_stamp(
                    &dir.join(smoky_scanner::sigma_update::INFO_FILE),
                    &["tag", "downloaded"],
                )
            },
            content: true,
        },
        Package {
            name: "abuse.ch threat feeds",
            dir: paths::ioc_dir(),
            include: |rel| rel == smoky_scanner::ioc::IOC_FILE,
            stamp: |dir| json_stamp(&dir.join(smoky_scanner::ioc::IOC_FILE), &["updated"]),
            content: true,
        },
        Package {
            name: "ClamAV database",
            dir: paths::clamav().db,
            include: |rel| {
                !rel.contains('/')
                    && [".cvd", ".cld", ".cud"]
                        .iter()
                        .any(|e| rel.to_ascii_lowercase().ends_with(e))
            },
            stamp: |_| Some(String::new()),
            content: false,
        },
    ]
}

/// Снимок пакета; `None` — пакет не установлен.
pub fn snapshot(p: &Package) -> Option<PackageState> {
    let stamp = (p.stamp)(&p.dir)?;
    let mut entries: Vec<(String, PathBuf)> = walkdir::WalkDir::new(&p.dir)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .filter_map(|e| {
            let rel = e
                .path()
                .strip_prefix(&p.dir)
                .ok()?
                .to_string_lossy()
                .replace('\\', "/");
            (p.include)(&rel).then(|| (rel, e.path().to_path_buf()))
        })
        .collect();
    if entries.is_empty() {
        return None;
    }
    entries.sort();
    let mut h = Sha256::new();
    let mut bytes = 0;
    for (rel, path) in &entries {
        bytes += std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        if p.content {
            h.update(rel.as_bytes());
            h.update(b"\0");
            h.update(sha256_lower(path).unwrap_or_default().as_bytes());
            h.update(b"\n");
        }
    }
    Some(PackageState {
        stamp,
        files: entries.len(),
        bytes,
        digest: if p.content {
            hex::encode(h.finalize())
        } else {
            String::new()
        },
    })
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Problem {
    /// Был при прошлой проверке, теперь нет.
    Removed,
    /// Содержимое другое, а версия та же.
    Changed,
    /// После обновления файлов или байт меньше вдвое.
    Shrank,
}

/// Сравнить снимок пакета с прошлым.
pub fn compare(
    old: Option<&PackageState>,
    new: Option<&PackageState>,
    content: bool,
) -> Option<Problem> {
    let old = old?;
    let Some(new) = new else {
        return Some(Problem::Removed);
    };
    if content && old.stamp == new.stamp && old.digest != new.digest {
        return Some(Problem::Changed);
    }
    if new.files * 2 < old.files || new.bytes * 2 < old.bytes {
        return Some(Problem::Shrank);
    }
    None
}

type PackagesState = BTreeMap<String, PackageState>;

fn load_state(path: &Path) -> PackagesState {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Итог по пакету.
#[derive(Debug, Clone, Serialize)]
pub struct PackageResult {
    pub name: String,
    pub dir: String,
    pub problem: Option<Problem>,
    pub before: Option<PackageState>,
    pub after: Option<PackageState>,
}

/// Сравнить пакеты с прошлым снимком в `state`. `save` — записать новый
/// снимок; пакет с проблемой остаётся в нём прежним, чтобы предупреждение
/// повторялось, пока пакет не скачают заново.
pub fn check_packages(state: &Path, list: &[Package], save: bool) -> Vec<PackageResult> {
    let path = state.join(PACKAGES_FILE);
    let mut saved = load_state(&path);
    let mut out = Vec::new();
    for p in list {
        let old = saved.get(p.name).cloned();
        let new = snapshot(p);
        let problem = compare(old.as_ref(), new.as_ref(), p.content);
        if problem.is_none() {
            match &new {
                Some(n) => {
                    saved.insert(p.name.to_owned(), n.clone());
                }
                None => {
                    saved.remove(p.name);
                }
            }
        }
        out.push(PackageResult {
            name: p.name.to_owned(),
            dir: p.dir.display().to_string(),
            problem,
            before: old,
            after: new,
        });
    }
    if save {
        if let Ok(json) = serde_json::to_string_pretty(&saved) {
            let _ = std::fs::create_dir_all(state);
            let _ = smoky_scanner::store::write_atomic(&path, json.as_bytes());
        }
    }
    out
}

// ------------------------------------------------------------------ находки

/// Находки самопроверки для отчёта.
pub fn findings(
    exe_dir: &Path,
    list: ListSource,
    packages: &[PackageResult],
    protected: bool,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut own_checked = 0;
    match list {
        ListSource::Loaded(list) => {
            let r = check_own_files(exe_dir, &list);
            own_checked = r.checked;
            if !r.changed.is_empty() {
                out.push(
                    Finding::new(
                        CATEGORY,
                        Severity::Alert,
                        format!(
                            "smoky's own files differ from release v{}: {}",
                            smoky_core::VERSION,
                            r.changed.join(", ")
                        ),
                    )
                    .with_data(serde_json::json!({
                        "dir": exe_dir.display().to_string(),
                        "changed": r.changed,
                        "checked": r.checked,
                    })),
                );
            } else if r.checked == 0 {
                out.push(Finding::new(
                    CATEGORY,
                    Severity::Info,
                    "smoky's own files were not checked: none of the published files are next to the program",
                ));
            }
        }
        ListSource::NotOfficial => out.push(Finding::new(
            CATEGORY,
            Severity::Info,
            "smoky's own files were not checked: this copy is built from source, and only releases publish file hashes",
        )),
        ListSource::NotDownloaded => out.push(Finding::new(
            CATEGORY,
            Severity::Info,
            "smoky's own files were not checked: the list of published hashes isn't downloaded (turn on update checks or run smoky-cli self-check)",
        )),
        ListSource::NotPublished => out.push(Finding::new(
            CATEGORY,
            Severity::Info,
            format!(
                "smoky's own files were not checked: release v{} has no published file hashes",
                smoky_core::VERSION
            ),
        )),
        ListSource::Failed(e) => out.push(Finding::new(
            CATEGORY,
            Severity::Info,
            format!("smoky's own files were not checked: {e}"),
        )),
    }

    for p in packages {
        let Some(problem) = &p.problem else {
            continue;
        };
        let msg = match problem {
            Problem::Removed => format!("{} were removed since the last check", p.name),
            Problem::Changed => {
                format!("{} changed since the last check without an update", p.name)
            }
            Problem::Shrank => format!(
                "{} shrank by more than half in an update: {} → {} files",
                p.name,
                p.before.as_ref().map_or(0, |b| b.files),
                p.after.as_ref().map_or(0, |a| a.files),
            ),
        };
        out.push(
            Finding::new(CATEGORY, Severity::Warn, msg).with_data(serde_json::json!({
                "package": p.name,
                "dir": p.dir,
                "problem": problem,
                "before": p.before,
                "after": p.after,
                "state_protected": protected,
            })),
        );
    }

    let compared = packages.iter().filter(|p| p.before.is_some()).count();
    let bad = out.iter().any(|f| f.severity != Severity::Info);
    if !bad && (own_checked > 0 || compared > 0) {
        let msg = match (own_checked > 0, compared > 0) {
            (true, true) => {
                format!("No changes to smoky's files ({own_checked}) or rule packages ({compared})")
            }
            (true, false) => format!("No changes to smoky's files ({own_checked})"),
            _ => format!("No changes to smoky's rule packages ({compared})"),
        };
        out.push(
            Finding::new(CATEGORY, Severity::Info, msg)
                .with_data(serde_json::json!({ "state_protected": protected })),
        );
    }
    out
}

/// Каталог состояния для чтения: у установленной копии — `state\` в
/// Program Files, даже если этот процесс без прав (тогда [`paths::state_dir`]
/// указал бы на `scans\`).
pub fn read_state_dir() -> PathBuf {
    let protected = paths::exe_dir().join("state");
    if paths::exe_dir_protected() && protected.is_dir() {
        protected
    } else {
        paths::state_dir()
    }
}

/// Самопроверка по запросу (`smoky-cli self-check`): снимок пакетов не
/// меняется, чтобы не сбить сравнение для следующего триажа.
pub fn on_demand(network: bool) -> Vec<Finding> {
    crate::settings::Settings::load();
    let state = read_state_dir();
    let list = file_list(&state, network);
    let pk = check_packages(&state, &packages(), false);
    let protected = paths::exe_dir_protected() && state.starts_with(paths::exe_dir());
    findings(&paths::exe_dir(), list, &pk, protected)
}

/// Самопроверка в триаже: снимок пакетов в `state` обновляется.
/// `network` — можно скачать список хэшей с GitHub.
pub fn triage(state: &Path, network: bool) -> Vec<Finding> {
    let list = file_list(state, network);
    let pk = check_packages(state, &packages(), true);
    findings(&paths::exe_dir(), list, &pk, paths::state_trusted())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "smoky-self-{name}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn sha(s: &str) -> String {
        hex::encode(Sha256::digest(s.as_bytes()))
    }

    #[test]
    fn file_list_parsing_drops_unsafe_paths() {
        let a = "a".repeat(64);
        let b = "B".repeat(64);
        let text = format!(
            "{a}  smoky.exe\n{b}  smoky.exe\n{a}  clamav/clamd.exe\n{a}  ../evil.exe\n{a}  C:/x.exe\n{a}  /abs.exe\nzz  bad.exe\n"
        );
        let l = parse_file_list(&text);
        assert_eq!(l.len(), 2);
        assert_eq!(l["smoky.exe"].len(), 2);
        assert!(l["smoky.exe"].contains(&"b".repeat(64)));
        assert!(l.contains_key("clamav/clamd.exe"));
    }

    #[test]
    fn own_files_compared_with_any_published_hash() {
        let d = tmp("own");
        std::fs::create_dir_all(d.join("clamav")).unwrap();
        std::fs::write(d.join("smoky.exe"), "portable").unwrap();
        std::fs::write(d.join("clamav").join("clamd.exe"), "patched").unwrap();
        let list = parse_file_list(&format!(
            "{}  smoky.exe\n{}  smoky.exe\n{}  clamav/clamd.exe\n{}  smoky-cli.exe\n",
            sha("installer"),
            sha("portable"),
            sha("clamd"),
            sha("cli"),
        ));
        let r = check_own_files(&d, &list);
        // smoky-cli.exe нет — не считается; clamd.exe подменён
        assert_eq!(r.checked, 2);
        assert_eq!(r.changed, ["clamav/clamd.exe"]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    fn state(stamp: &str, files: usize, bytes: u64, digest: &str) -> PackageState {
        PackageState {
            stamp: stamp.into(),
            files,
            bytes,
            digest: digest.into(),
        }
    }

    #[test]
    fn compare_rules() {
        let old = state("v1", 100, 1000, "aa");
        assert_eq!(compare(None, Some(&old), true), None);
        assert_eq!(compare(Some(&old), None, true), Some(Problem::Removed));
        assert_eq!(compare(Some(&old), Some(&old), true), None);
        // Та же версия, другое содержимое
        assert_eq!(
            compare(Some(&old), Some(&state("v1", 100, 1000, "bb")), true),
            Some(Problem::Changed)
        );
        // Обновление — другое содержимое нормально
        assert_eq!(
            compare(Some(&old), Some(&state("v2", 105, 1100, "bb")), true),
            None
        );
        // «Обновление» оставило меньше половины
        assert_eq!(
            compare(Some(&old), Some(&state("v2", 10, 1000, "bb")), true),
            Some(Problem::Shrank)
        );
        // Без сравнения содержимого (ClamAV) — только пропажа и усыхание
        assert_eq!(
            compare(Some(&old), Some(&state("v1", 100, 1000, "")), false),
            None
        );
    }

    fn sigma_like(dir: &Path) -> Package {
        Package {
            name: "Test rules",
            dir: dir.to_path_buf(),
            include: |rel| !rel.starts_with('.'),
            stamp: |dir| json_stamp(&dir.join("version.json"), &["tag"]),
            content: true,
        }
    }

    #[test]
    fn packages_snapshot_and_state() {
        let st = tmp("state");
        let pk = tmp("pkg");
        let p = [sigma_like(&pk)];
        std::fs::create_dir_all(pk.join("rules")).unwrap();
        std::fs::write(pk.join("version.json"), r#"{"tag":"r1"}"#).unwrap();
        for i in 0..4 {
            std::fs::write(pk.join("rules").join(format!("{i}.yml")), "x").unwrap();
        }

        // Первый раз — только запомнить
        let r = check_packages(&st, &p, true);
        assert!(r[0].problem.is_none() && r[0].before.is_none());
        assert_eq!(r[0].after.as_ref().unwrap().files, 5);

        // Правило подменили без обновления
        std::fs::write(pk.join("rules").join("0.yml"), "y").unwrap();
        let r = check_packages(&st, &p, true);
        assert_eq!(r[0].problem, Some(Problem::Changed));
        // Предупреждение повторяется: снимок не перезаписан
        assert_eq!(
            check_packages(&st, &p, true)[0].problem,
            Some(Problem::Changed)
        );

        // Скачали заново — новая версия принимается
        std::fs::write(pk.join("version.json"), r#"{"tag":"r2"}"#).unwrap();
        assert!(check_packages(&st, &p, true)[0].problem.is_none());

        // Пакет удалили
        std::fs::remove_dir_all(&pk).unwrap();
        let r = check_packages(&st, &p, true);
        assert_eq!(r[0].problem, Some(Problem::Removed));
        let f = findings(&st, ListSource::NotOfficial, &r, false);
        assert!(f
            .iter()
            .any(|f| f.severity == Severity::Warn && f.message.contains("removed")));

        std::fs::remove_dir_all(&st).unwrap();
    }

    #[test]
    fn all_clear_starts_with_no() {
        let r = PackageResult {
            name: "YARA rules".into(),
            dir: String::new(),
            problem: None,
            before: Some(state("v", 1, 1, "a")),
            after: Some(state("v", 1, 1, "a")),
        };
        let f = findings(Path::new("."), ListSource::NotOfficial, &[r], true);
        assert!(f.iter().any(|f| f.message.starts_with("No changes")));
    }
}
