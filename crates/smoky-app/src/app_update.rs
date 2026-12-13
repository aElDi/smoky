//! Проверка новой версии smoky: раз в сутки (если не отключено) и по
//! кнопке. Итог последней проверки лежит в `update_check.json` в каталоге
//! данных, чтобы окно сразу показывало его и не спрашивало GitHub при
//! каждом запуске.

use chrono::{DateTime, Duration, Local};
use serde::{Deserialize, Serialize};
use smoky_scanner::app_update::{self, LatestRelease};
use std::path::{Path, PathBuf};

/// Как часто проверять автоматически.
pub const INTERVAL_HOURS: i64 = 24;

/// Итог последней проверки.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CheckState {
    pub checked: Option<DateTime<Local>>,
    pub latest: Option<LatestRelease>,
    /// Последняя попытка не удалась (сеть, лимит API): текст ошибки.
    pub error: Option<String>,
}

/// Что показать в окне.
#[derive(Debug, Clone, Serialize)]
pub struct UpdateStatus {
    pub current: String,
    pub latest: Option<LatestRelease>,
    /// Последний релиз новее этой сборки.
    pub newer: bool,
    pub checked: Option<DateTime<Local>>,
    pub error: Option<String>,
    pub auto_check: bool,
}

pub const CURRENT: &str = env!("CARGO_PKG_VERSION");

fn file() -> PathBuf {
    crate::paths::data_dir().join("update_check.json")
}

fn load_from(path: &Path) -> CheckState {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn save_to(path: &Path, st: &CheckState) {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(text) = serde_json::to_string_pretty(st) {
        let _ = smoky_scanner::store::write_atomic(path, text.as_bytes());
    }
}

fn status_of(st: CheckState, current: &str, auto_check: bool) -> UpdateStatus {
    let newer = st
        .latest
        .as_ref()
        .is_some_and(|l| app_update::is_newer(&l.version, current));
    UpdateStatus {
        current: current.to_string(),
        latest: st.latest,
        newer,
        checked: st.checked,
        error: st.error,
        auto_check,
    }
}

/// Пора ли проверять автоматически: ещё не проверяли, прошли сутки или
/// часы перевели назад.
pub fn due(checked: Option<DateTime<Local>>, now: DateTime<Local>) -> bool {
    checked.is_none_or(|c| c > now || now - c >= Duration::hours(INTERVAL_HOURS))
}

/// Сохранённый итог, без запроса в сеть.
pub fn status() -> UpdateStatus {
    let auto = crate::settings::Settings::load().updates.auto_check;
    status_of(load_from(&file()), CURRENT, auto)
}

/// Проверить. `force` — по кнопке; иначе только если автопроверка
/// включена и подошёл срок. Неудача не стирает последнюю известную версию.
pub fn check(force: bool) -> UpdateStatus {
    let auto = crate::settings::Settings::load().updates.auto_check;
    let path = file();
    let mut st = load_from(&path);
    if !force && !(auto && due(st.checked, Local::now())) {
        return status_of(st, CURRENT, auto);
    }
    st.checked = Some(Local::now());
    match app_update::fetch_latest() {
        Ok(latest) => {
            st.latest = Some(latest);
            st.error = None;
        }
        Err(e) => st.error = Some(e.to_string()),
    }
    save_to(&path, &st);
    status_of(st, CURRENT, auto)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn due_rules() {
        let now = Local::now();
        assert!(due(None, now));
        assert!(!due(Some(now - Duration::hours(23)), now));
        assert!(due(Some(now - Duration::hours(24)), now));
        // Часы перевели назад — проверяем, а не ждём сутки от «будущего»
        assert!(due(Some(now + Duration::hours(2)), now));
    }

    #[test]
    fn status_and_state_file() {
        let rel = |v: &str| LatestRelease {
            version: v.into(),
            url: format!("{}/tag/v{v}", app_update::RELEASES),
            published: None,
        };
        let st = CheckState {
            checked: Some(Local::now()),
            latest: Some(rel("0.3.0")),
            error: None,
        };
        assert!(status_of(st.clone(), "0.2.0", true).newer);
        assert!(!status_of(st.clone(), "0.3.0", true).newer);
        assert!(!status_of(CheckState::default(), "0.2.0", false).newer);

        let d = std::env::temp_dir().join(format!("smoky-upd-{}", std::process::id()));
        let p = d.join("update_check.json");
        assert!(load_from(&p).checked.is_none());
        save_to(&p, &st);
        assert_eq!(load_from(&p).latest, Some(rel("0.3.0")));
        std::fs::write(&p, "{ broken").unwrap();
        assert!(load_from(&p).latest.is_none());
        let _ = std::fs::remove_dir_all(&d);
    }
}
