//! Новая версия smoky: последний релиз репозитория на GitHub.
//!
//! Только узнаём о новой версии и даём ссылку на страницу релиза; сами
//! ничего не скачиваем и не устанавливаем.

use crate::update::{agent, UpdateError};
use serde::{Deserialize, Serialize};

/// Страница релизов smoky. Ссылку открывает окно, поэтому другие адреса
/// из ответа API не принимаем.
pub const RELEASES: &str = "https://github.com/digital-bombyx/smoky/releases";
const API_LATEST: &str = "https://api.github.com/repos/digital-bombyx/smoky/releases/latest";

/// Последний опубликованный релиз.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LatestRelease {
    /// Версия без `v`: `0.3.0`.
    pub version: String,
    /// Страница релиза: `https://github.com/digital-bombyx/smoky/releases/tag/v0.3.0`.
    pub url: String,
    /// Когда опубликован (ISO 8601), как его отдал GitHub.
    #[serde(default)]
    pub published: Option<String>,
}

/// `X.Y.Z` (суффикс `-rc1` или `+build` отбрасывается). Другие строки — `None`.
pub fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let core = v.trim().trim_start_matches(['v', 'V']);
    let core = core.split(['-', '+']).next()?;
    let mut parts = core.split('.').map(|p| p.parse::<u64>().ok());
    let v = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(v)
}

/// `latest` новее `current`. Нераспознанная версия — не новее.
pub fn is_newer(latest: &str, current: &str) -> bool {
    match (parse_version(latest), parse_version(current)) {
        (Some(l), Some(c)) => l > c,
        _ => false,
    }
}

/// Разобрать ответ `releases/latest`. Черновик, предварительный выпуск и
/// тег, не похожий на версию, — `None`.
pub fn parse_release(json: &[u8]) -> Option<LatestRelease> {
    let v: serde_json::Value = serde_json::from_slice(json).ok()?;
    let flag = |k: &str| v.get(k).and_then(serde_json::Value::as_bool) == Some(true);
    if flag("draft") || flag("prerelease") {
        return None;
    }
    let tag = v.get("tag_name")?.as_str()?.trim();
    // Тег идёт в ссылку: только буквы, цифры, точка, дефис, плюс
    if tag.is_empty()
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b))
    {
        return None;
    }
    let (a, b, c) = parse_version(tag)?;
    Some(LatestRelease {
        version: format!("{a}.{b}.{c}"),
        url: format!("{RELEASES}/tag/{tag}"),
        published: v
            .get("published_at")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string),
    })
}

/// Спросить GitHub о последнем релизе.
pub fn fetch_latest() -> Result<LatestRelease, UpdateError> {
    let mut resp = agent()
        .get(API_LATEST)
        .header("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| UpdateError::Http(format!("{API_LATEST}: {e}")))?;
    let body = resp
        .body_mut()
        .with_config()
        .limit(1024 * 1024)
        .read_to_vec()
        .map_err(|e| UpdateError::Http(format!("{API_LATEST}: {e}")))?;
    parse_release(&body)
        .ok_or_else(|| UpdateError::Http(format!("{API_LATEST}: no release version in the answer")))
}

/// Релиз по тегу: `…/releases/tags/v0.3.0`.
const API_TAG: &str = "https://api.github.com/repos/digital-bombyx/smoky/releases/tags/v";
/// Ассеты релизов smoky скачиваются только отсюда.
const DOWNLOAD: &str = "https://github.com/digital-bombyx/smoky/releases/download/";

/// Ассет со списком хэшей файлов версии (самопроверка): `smoky-0.4.0-files.sha256`.
pub fn files_asset_name(version: &str) -> String {
    format!("smoky-{version}-files.sha256")
}

/// Ссылка на ассет `name` и его SHA-256 (поле `digest`) из ответа API
/// релиза. Ссылка — только на ассеты релизов smoky.
pub fn asset_from_release(json: &[u8], name: &str) -> Option<(String, Option<String>)> {
    let v: serde_json::Value = serde_json::from_slice(json).ok()?;
    let asset = v
        .get("assets")?
        .as_array()?
        .iter()
        .find(|a| a.get("name").and_then(serde_json::Value::as_str) == Some(name))?;
    let url = asset.get("browser_download_url")?.as_str()?;
    if !url.starts_with(DOWNLOAD) || url.contains("..") {
        return None;
    }
    let digest = asset
        .get("digest")
        .and_then(serde_json::Value::as_str)
        .and_then(|d| d.strip_prefix("sha256:"))
        .map(str::to_ascii_lowercase);
    Some((url.to_string(), digest))
}

fn get_limited(url: &str, limit: u64) -> Result<Vec<u8>, UpdateError> {
    let mut resp = agent()
        .get(url)
        .header("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| UpdateError::Http(format!("{url}: {e}")))?;
    resp.body_mut()
        .with_config()
        .limit(limit)
        .read_to_vec()
        .map_err(|e| UpdateError::Http(format!("{url}: {e}")))
}

/// Скачать список хэшей файлов версии `version` из её релиза на GitHub.
/// `Ok(None)` — в релизе такого списка нет (релизы до самопроверки).
pub fn fetch_release_files(version: &str) -> Result<Option<String>, UpdateError> {
    let (a, b, c) = parse_version(version)
        .ok_or_else(|| UpdateError::Http(format!("{version}: not a release version")))?;
    let version = format!("{a}.{b}.{c}");
    let api = format!("{API_TAG}{version}");
    let body = get_limited(&api, 4 * 1024 * 1024)?;
    let name = files_asset_name(&version);
    let Some((url, digest)) = asset_from_release(&body, &name) else {
        return Ok(None);
    };
    let bytes = get_limited(&url, 1024 * 1024)?;
    if let Some(d) = digest {
        use sha2::{Digest, Sha256};
        let got = hex::encode(Sha256::digest(&bytes));
        if got != d {
            return Err(UpdateError::Integrity(format!(
                "{name}: sha256 {got}, published {d}"
            )));
        }
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| UpdateError::Integrity(format!("{name}: not text")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_asset_url_and_digest() {
        let json = br#"{"assets":[
            {"name":"smoky-0.4.0-files.sha256","digest":"sha256:ABCD",
             "browser_download_url":"https://github.com/digital-bombyx/smoky/releases/download/v0.4.0/smoky-0.4.0-files.sha256"},
            {"name":"evil.sha256","browser_download_url":"https://example.com/evil.sha256"}]}"#;
        assert_eq!(files_asset_name("0.4.0"), "smoky-0.4.0-files.sha256");
        let (url, d) = asset_from_release(json, "smoky-0.4.0-files.sha256").unwrap();
        assert!(url.ends_with("/v0.4.0/smoky-0.4.0-files.sha256"));
        assert_eq!(d.as_deref(), Some("abcd"));
        // Ссылка не на релизы smoky — не берём
        assert!(asset_from_release(json, "evil.sha256").is_none());
        assert!(asset_from_release(json, "missing").is_none());
    }

    #[test]
    fn versions() {
        assert_eq!(parse_version("v0.2.0"), Some((0, 2, 0)));
        assert_eq!(parse_version("1.10.3-rc1"), Some((1, 10, 3)));
        assert_eq!(parse_version("0.2"), None);
        assert_eq!(parse_version("0.2.0.1"), None);
        assert_eq!(parse_version("r2026-07-01"), None);
        assert!(is_newer("0.10.0", "0.9.9"));
        assert!(is_newer("1.0.0", "0.99.0"));
        assert!(!is_newer("0.2.0", "0.2.0"));
        assert!(!is_newer("0.1.9", "0.2.0"));
        assert!(!is_newer("garbage", "0.2.0"));
    }

    #[test]
    fn release_answer() {
        let r = parse_release(
            br#"{"tag_name":"v0.3.0","html_url":"https://evil.example/x","draft":false,
                "prerelease":false,"published_at":"2026-12-20T10:00:00Z"}"#,
        )
        .unwrap();
        assert_eq!(r.version, "0.3.0");
        // Ссылка всегда на свой репозиторий, html_url из ответа не берём
        assert_eq!(r.url, format!("{RELEASES}/tag/v0.3.0"));
        assert_eq!(r.published.as_deref(), Some("2026-12-20T10:00:00Z"));

        assert!(parse_release(br#"{"tag_name":"v0.3.0","prerelease":true}"#).is_none());
        assert!(parse_release(br#"{"tag_name":"v0.3.0","draft":true}"#).is_none());
        assert!(parse_release(br#"{"tag_name":"v0.3.0/../../x"}"#).is_none());
        assert!(parse_release(br#"{"tag_name":"nightly"}"#).is_none());
        assert!(parse_release(b"not json").is_none());
    }
}
