//! Обновление правил Sigma: пакет Core последнего релиза SigmaHQ.
//!
//! Из архива берутся только `.yml` из `rules/windows/` (с подкаталогами),
//! рядом пишется `version.json`. Новый набор собирается во временном
//! каталоге и подменяет старый целиком — оборванная загрузка не оставит
//! половину правил.

use crate::signatures::DbInfo;
use crate::update::{self, UpdateError};
use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Пакет SigmaHQ: Core — правила уровня high/critical со статусом
/// stable/testing.
pub const PACKAGE: &str = "core";
/// Имя ассета пакета Core в релизах SigmaHQ.
pub const ASSET: &str = "sigma_core.zip";
const API_LATEST: &str = "https://api.github.com/repos/SigmaHQ/sigma/releases/latest";
/// Ссылки на ассеты берём только из релизов самого SigmaHQ.
const DOWNLOAD_PREFIX: &str = "https://github.com/SigmaHQ/sigma/releases/download/";
/// Каталог правил Windows внутри архива; в каталоге правил он сохраняется.
pub const RULES_PREFIX: &str = "rules/windows/";
/// Описание установленного пакета.
pub const INFO_FILE: &str = "version.json";
/// Предел архива: Core весит около 1,5 МБ.
const MAX_ZIP: u64 = 32 * 1024 * 1024;
/// Предел одного правила после распаковки.
const MAX_RULE: u64 = 1024 * 1024;
/// Предел всех правил после распаковки (защита от zip-бомбы).
const MAX_TOTAL: u64 = 128 * 1024 * 1024;
/// Предел числа правил.
const MAX_FILES: usize = 20_000;

/// Установленный пакет Sigma (`version.json`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SigmaInfo {
    pub package: String,
    /// Тег релиза SigmaHQ как есть, например `r2026-07-01`.
    pub tag: String,
    /// Тег без префикса и дефисов (`20260701`): по нему сравниваем версии.
    pub version: String,
    pub downloaded: Option<DateTime<Local>>,
    /// SHA-256 скачанного архива.
    pub sha256: String,
    /// Сколько правил `.yml` установлено.
    pub files: usize,
}

impl SigmaInfo {
    fn as_db_info(&self) -> DbInfo {
        DbInfo {
            package: self.package.clone(),
            version: self.version.clone(),
            downloaded: self.downloaded,
            sha256: self.sha256.clone(),
        }
    }
}

/// Последний релиз SigmaHQ: тег, ссылка на ассет Core и его SHA-256.
#[derive(Debug, Clone, PartialEq)]
pub struct SigmaRelease {
    pub tag: String,
    pub version: String,
    pub url: String,
    pub digest: Option<String>,
}

/// Итог обновления.
#[derive(Debug, Clone)]
pub struct SigmaUpdated {
    pub info: SigmaInfo,
    /// Ничего не скачивали: установлена последняя версия.
    pub up_to_date: bool,
}

/// Тег SigmaHQ (`r2026-07-01`) → версия `20260701`.
pub fn version_of_tag(tag: &str) -> String {
    tag.trim()
        .trim_start_matches(['r', 'R', 'v', 'V'])
        .replace('-', "")
}

/// Разобрать ответ `releases/latest`: тег и ассет Core. `None` — нет тега
/// или ассета, либо ссылка ведёт не в релизы SigmaHQ.
pub fn parse_release(json: &[u8]) -> Option<SigmaRelease> {
    let v: serde_json::Value = serde_json::from_slice(json).ok()?;
    let tag = v.get("tag_name")?.as_str()?.trim().to_string();
    if tag.is_empty() {
        return None;
    }
    let url = v
        .get("assets")?
        .as_array()?
        .iter()
        .find(|a| a.get("name").and_then(|n| n.as_str()) == Some(ASSET))?
        .get("browser_download_url")?
        .as_str()?
        .to_string();
    if !url.starts_with(DOWNLOAD_PREFIX) {
        return None;
    }
    Some(SigmaRelease {
        version: version_of_tag(&tag),
        tag,
        url,
        digest: update::digest_from_release(json, ASSET),
    })
}

/// Установленный пакет: `version.json` и каталог правил на месте.
pub fn installed(dir: &Path) -> Option<SigmaInfo> {
    if !dir.join(RULES_PREFIX).is_dir() {
        return None;
    }
    std::fs::read_to_string(dir.join(INFO_FILE))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
}

fn read_limited(
    agent: &ureq::Agent,
    url: &str,
    accept: Option<&str>,
    limit: u64,
) -> Result<Vec<u8>, UpdateError> {
    let mut req = agent.get(url);
    if let Some(a) = accept {
        req = req.header("Accept", a);
    }
    let mut resp = req
        .call()
        .map_err(|e| UpdateError::Http(format!("{url}: {e}")))?;
    resp.body_mut()
        .with_config()
        .limit(limit)
        .read_to_vec()
        .map_err(|e| UpdateError::Http(format!("{url}: {e}")))
}

fn fetch_release(agent: &ureq::Agent) -> Result<SigmaRelease, UpdateError> {
    let body = read_limited(
        agent,
        API_LATEST,
        Some("application/vnd.github+json"),
        4 * 1024 * 1024,
    )?;
    parse_release(&body)
        .ok_or_else(|| UpdateError::Http(format!("{API_LATEST}: no {ASSET} in the latest release")))
}

/// Скачать пакет Core последнего релиза и установить его в `dir`
/// (прокси — из [`update::set_proxy`]).
pub fn update(dir: &Path, log: &mut dyn FnMut(&str)) -> Result<SigmaUpdated, UpdateError> {
    let agent = update::agent();
    update_with(
        dir,
        || fetch_release(&agent),
        |url| read_limited(&agent, url, None, MAX_ZIP),
        log,
    )
}

/// [`update`] с подставными запросами — для тестов.
pub fn update_with(
    dir: &Path,
    release: impl FnOnce() -> Result<SigmaRelease, UpdateError>,
    download: impl FnOnce(&str) -> Result<Vec<u8>, UpdateError>,
    log: &mut dyn FnMut(&str),
) -> Result<SigmaUpdated, UpdateError> {
    let rel = release()?;
    let current = installed(dir);
    let current_db = current.as_ref().map(SigmaInfo::as_db_info);
    if update::is_up_to_date(current_db.as_ref(), PACKAGE, Some(&rel.version)) {
        let info = current.expect("checked above");
        log(&format!(
            "Установлена последняя версия Sigma {} {} — скачивать нечего",
            info.package, info.tag
        ));
        return Ok(SigmaUpdated {
            info,
            up_to_date: true,
        });
    }
    // Откат на старый релиз (подмена, кэш зеркала) не ставим
    update::check_not_older(current_db.as_ref(), PACKAGE, &rel.version)?;
    // Других проверок у правил Sigma нет, поэтому без опубликованного
    // хэша пакет не ставим
    let expected = rel.digest.clone().ok_or_else(|| {
        UpdateError::Integrity(format!("{ASSET}: release {} publishes no SHA-256", rel.tag))
    })?;
    log(&format!("Скачиваю {ASSET} ({})...", rel.tag));
    let zip_bytes = download(&rel.url)?;
    if zip_bytes.len() as u64 > MAX_ZIP {
        return Err(UpdateError::Zip(format!(
            "{ASSET}: {} bytes, limit {MAX_ZIP}",
            zip_bytes.len()
        )));
    }
    let sha256 = hex::encode(Sha256::digest(&zip_bytes));
    if sha256 != expected {
        return Err(UpdateError::Integrity(format!(
            "{ASSET}: sha256 {sha256}, published {expected}"
        )));
    }
    log("SHA-256 совпадает с опубликованным в релизе");
    let info = install_zip(
        dir,
        &zip_bytes,
        SigmaInfo {
            package: PACKAGE.into(),
            tag: rel.tag,
            version: rel.version,
            downloaded: Some(Local::now()),
            sha256,
            files: 0,
        },
    )?;
    log(&format!("Установлено правил Sigma: {}", info.files));
    Ok(SigmaUpdated {
        info,
        up_to_date: false,
    })
}

/// Каталог рядом с `dir`: `.<имя>-<что>-<uuid>`.
fn sibling(dir: &Path, what: &str) -> PathBuf {
    let name = dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "sigma".into());
    let parent = dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    parent.join(format!(".{name}-{what}-{}", uuid::Uuid::new_v4().simple()))
}

/// Распаковать правила во временный каталог и подменить им `dir`.
/// `info.files` заполняется здесь.
pub fn install_zip(
    dir: &Path,
    zip_bytes: &[u8],
    mut info: SigmaInfo,
) -> Result<SigmaInfo, UpdateError> {
    let staging = sibling(dir, "staging");
    std::fs::create_dir_all(&staging).map_err(|e| UpdateError::Io(staging.clone(), e))?;
    let staged = (|| {
        info.files = extract_windows(zip_bytes, &staging)?;
        if info.files == 0 {
            return Err(UpdateError::Zip(format!("{ASSET}: no {RULES_PREFIX}*.yml")));
        }
        let json = serde_json::to_string_pretty(&info).expect("serializable");
        let path = staging.join(INFO_FILE);
        std::fs::write(&path, json).map_err(|e| UpdateError::Io(path, e))
    })();
    if let Err(e) = staged {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(e);
    }
    swap(dir, &staging)?;
    Ok(info)
}

/// Подменить `dir` готовым каталогом `staging`. Не вышло — старый набор
/// возвращается на место.
fn swap(dir: &Path, staging: &Path) -> Result<(), UpdateError> {
    let had = dir.exists();
    let old = sibling(dir, "old");
    if had {
        if let Err(e) = std::fs::rename(dir, &old) {
            let _ = std::fs::remove_dir_all(staging);
            return Err(UpdateError::Io(dir.to_path_buf(), e));
        }
    }
    if let Err(e) = std::fs::rename(staging, dir) {
        if had {
            let _ = std::fs::rename(&old, dir);
        }
        let _ = std::fs::remove_dir_all(staging);
        return Err(UpdateError::Io(dir.to_path_buf(), e));
    }
    if had {
        let _ = std::fs::remove_dir_all(&old);
    }
    Ok(())
}

/// Безопасный относительный путь из имени в архиве: только `/` как
/// разделитель, без `..`, `.`, пустых частей, дисков, потоков NTFS и имён
/// устройств Windows. `None` — имя пытается выйти за каталог (zip-slip).
pub fn safe_relative(name: &str) -> Option<PathBuf> {
    if name.contains(['\\', ':', '\0']) || name.starts_with('/') {
        return None;
    }
    let mut out = PathBuf::new();
    for part in name.split('/') {
        if part.is_empty() || part == "." || part == ".." || part.ends_with(['.', ' ']) {
            return None;
        }
        let stem = part.split('.').next().unwrap_or(part).to_ascii_uppercase();
        let device = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || ((stem.starts_with("COM") || stem.starts_with("LPT"))
                && stem.len() == 4
                && stem.as_bytes()[3].is_ascii_digit());
        if device {
            return None;
        }
        out.push(part);
    }
    Some(out)
}

/// Распаковать `.yml` из `rules/windows/` в `dest` (пути внутри архива
/// сохраняются). Подозрительное имя файла правил отклоняет весь пакет.
pub fn extract_windows(zip_bytes: &[u8], dest: &Path) -> Result<usize, UpdateError> {
    let zerr = |e: zip::result::ZipError| UpdateError::Zip(e.to_string());
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes)).map_err(zerr)?;
    let mut count = 0usize;
    let mut total = 0u64;
    for i in 0..zip.len() {
        let mut f = zip.by_index(i).map_err(zerr)?;
        let name = f.name().map_err(zerr)?.into_owned();
        if f.is_dir() || !name.starts_with(RULES_PREFIX) || !name.ends_with(".yml") {
            continue;
        }
        if f.is_symlink() {
            return Err(UpdateError::Zip(format!("{name}: symlink in the package")));
        }
        let rel = safe_relative(&name)
            .filter(|_| f.enclosed_name().is_some())
            .ok_or_else(|| UpdateError::Zip(format!("{name}: unsafe path in the package")))?;
        if f.size() > MAX_RULE {
            return Err(UpdateError::Zip(format!(
                "{name}: {} bytes unpacked, limit {MAX_RULE}",
                f.size()
            )));
        }
        // Заявленному размеру не верим: читаем не больше предела
        let mut bytes = Vec::new();
        (&mut f)
            .take(MAX_RULE + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| UpdateError::Zip(format!("{name}: {e}")))?;
        if bytes.len() as u64 > MAX_RULE {
            return Err(UpdateError::Zip(format!(
                "{name}: unpacked size over {MAX_RULE} bytes"
            )));
        }
        total += bytes.len() as u64;
        count += 1;
        if total > MAX_TOTAL || count > MAX_FILES {
            return Err(UpdateError::Zip(format!(
                "{ASSET}: over {MAX_FILES} rules or {MAX_TOTAL} bytes unpacked"
            )));
        }
        let path = dest.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| UpdateError::Io(parent.to_path_buf(), e))?;
        }
        std::fs::write(&path, &bytes).map_err(|e| UpdateError::Io(path.clone(), e))?;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn zip_of(files: &[(&str, &str)]) -> Vec<u8> {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            for (name, text) in files {
                z.start_file(*name, zip::write::SimpleFileOptions::default())
                    .unwrap();
                z.write_all(text.as_bytes()).unwrap();
            }
            z.finish().unwrap();
        }
        buf.into_inner()
    }

    fn temp_dir(what: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "smoky-sigma-{what}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    const RELEASE: &[u8] = br#"{"tag_name":"r2026-07-01","assets":[
        {"name":"sigma_all_rules.zip","digest":"sha256:00",
         "browser_download_url":"https://github.com/SigmaHQ/sigma/releases/download/r2026-07-01/sigma_all_rules.zip"},
        {"name":"sigma_core.zip","digest":"sha256:ABCD",
         "browser_download_url":"https://github.com/SigmaHQ/sigma/releases/download/r2026-07-01/sigma_core.zip"}]}"#;

    #[test]
    fn release_json_picks_core_asset() {
        let r = parse_release(RELEASE).unwrap();
        assert_eq!(r.tag, "r2026-07-01");
        assert_eq!(r.version, "20260701");
        assert!(r.url.ends_with("/r2026-07-01/sigma_core.zip"));
        assert_eq!(r.digest.as_deref(), Some("abcd"));
        // Нет ассета Core или ссылка не на SigmaHQ — релиз не годится
        assert!(parse_release(br#"{"tag_name":"r1","assets":[]}"#).is_none());
        assert!(parse_release(
            br#"{"tag_name":"r1","assets":[{"name":"sigma_core.zip",
            "browser_download_url":"https://evil.example/sigma_core.zip"}]}"#
        )
        .is_none());
        assert!(parse_release(b"oops").is_none());
    }

    #[test]
    fn extracts_only_windows_rules() {
        let z = zip_of(&[
            ("rules/windows/process_creation/a.yml", "title: a"),
            ("rules/windows/b.yml", "title: b"),
            ("rules/windows/readme.txt", "x"),
            ("rules/linux/c.yml", "title: c"),
            ("version.txt", "1"),
        ]);
        let d = temp_dir("extract");
        assert_eq!(extract_windows(&z, &d).unwrap(), 2);
        assert!(d.join("rules/windows/process_creation/a.yml").is_file());
        assert!(d.join("rules/windows/b.yml").is_file());
        assert!(!d.join("rules/linux").exists());
        assert!(!d.join("rules/windows/readme.txt").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn zip_slip_is_rejected() {
        for bad in [
            "rules/windows/../../evil.yml",
            "rules/windows/..\\..\\evil.yml",
            "rules/windows/C:/evil.yml",
            "rules/windows/a.yml:stream.yml",
            "rules/windows//a.yml",
            "rules/windows/CON.yml",
        ] {
            let root = temp_dir("slip");
            let dest = root.join("dest");
            std::fs::create_dir_all(&dest).unwrap();
            let z = zip_of(&[(bad, "title: x")]);
            assert!(extract_windows(&z, &dest).is_err(), "{bad}");
            assert!(!root.join("evil.yml").exists());
            let _ = std::fs::remove_dir_all(&root);
        }
        assert!(safe_relative("rules/windows/x/a.yml").is_some());
        assert!(safe_relative("/rules/windows/a.yml").is_none());
    }

    #[test]
    fn install_writes_version_and_replaces_atomically() {
        let root = temp_dir("install");
        let dir = root.join("sigma");
        let info = SigmaInfo {
            package: PACKAGE.into(),
            tag: "r2026-07-01".into(),
            version: "20260701".into(),
            ..Default::default()
        };
        let z = zip_of(&[
            ("rules/windows/a.yml", "title: a"),
            ("rules/linux/b.yml", "x"),
        ]);
        let got = install_zip(&dir, &z, info.clone()).unwrap();
        assert_eq!(got.files, 1);
        assert_eq!(installed(&dir).unwrap(), got);

        // Пакет без правил Windows не трогает рабочий набор
        let empty = zip_of(&[("rules/linux/b.yml", "x")]);
        assert!(install_zip(&dir, &empty, info.clone()).is_err());
        assert!(dir.join("rules/windows/a.yml").is_file());

        // Новый набор заменяет старый целиком
        let z2 = zip_of(&[("rules/windows/new/c.yml", "title: c")]);
        install_zip(&dir, &z2, info).unwrap();
        assert!(!dir.join("rules/windows/a.yml").exists());
        assert!(dir.join("rules/windows/new/c.yml").is_file());
        // Временных каталогов не осталось
        let leftovers = std::fs::read_dir(&root).unwrap().count();
        assert_eq!(leftovers, 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn second_run_of_same_release_is_up_to_date() {
        let root = temp_dir("fresh");
        let dir = root.join("sigma");
        let z = zip_of(&[("rules/windows/a.yml", "title: a")]);
        let digest = hex::encode(Sha256::digest(&z));
        let release = || SigmaRelease {
            tag: "r2026-07-01".into(),
            version: "20260701".into(),
            url: format!("{DOWNLOAD_PREFIX}r2026-07-01/{ASSET}"),
            digest: Some(digest.clone()),
        };
        let first = update_with(&dir, || Ok(release()), |_| Ok(z.clone()), &mut |_| {}).unwrap();
        assert!(!first.up_to_date);
        assert_eq!(first.info.files, 1);

        let second = update_with(
            &dir,
            || Ok(release()),
            |_| panic!("must not download the same release again"),
            &mut |_| {},
        )
        .unwrap();
        assert!(second.up_to_date);
        assert_eq!(second.info.tag, "r2026-07-01");

        // Старый релиз — отказ, подменённый архив — отказ
        let mut old = release();
        old.tag = "r2025-01-01".into();
        old.version = "20250101".into();
        assert!(matches!(
            update_with(&dir, || Ok(old), |_| Ok(z.clone()), &mut |_| {}),
            Err(UpdateError::Integrity(_))
        ));
        let mut newer = release();
        newer.tag = "r2026-08-01".into();
        newer.version = "20260801".into();
        newer.digest = Some("00".into());
        assert!(matches!(
            update_with(&dir, || Ok(newer), |_| Ok(z.clone()), &mut |_| {}),
            Err(UpdateError::Integrity(_))
        ));
        assert_eq!(installed(&dir).unwrap().tag, "r2026-07-01");
        let _ = std::fs::remove_dir_all(&root);
    }
}
