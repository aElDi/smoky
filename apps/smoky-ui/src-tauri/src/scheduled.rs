//! `smoky.exe --scheduled-check`: запуск из задания Планировщика.
//!
//! Без окна: подождать, пока после входа и загрузки пройдёт 10 минут,
//! выполнить триаж ([`smoky_app::schedule::run`]) и, если появились новые
//! ALERT, показать уведомление Windows. Клик по нему открывает отчёт через
//! ссылку `smoky:report/<id>` (см. [`crate::shell::register_protocol`]).

/// AppUserModelID ярлыка, который создаёт установщик: без него Windows не
/// покажет уведомление. Совпадает с `identifier` в `tauri.conf.json`.
const AUMID: &str = "dev.digitalbombyx.smoky";

pub fn run() -> i32 {
    wait_after_logon();
    let last = smoky_app::schedule::run();
    if !last.new_alerts.is_empty() {
        if let Some(id) = &last.report_id {
            let _ = notify(id, &last.new_alerts);
        }
    }
    i32::from(last.error.is_some())
}

/// Секунд с загрузки и со входа текущего пользователя.
#[cfg(windows)]
fn since_boot_and_logon() -> (u64, Option<u64>) {
    use windows::Win32::System::RemoteDesktop::{
        WTSFreeMemory, WTSQuerySessionInformationW, WTSSessionInfo, WTSINFOW,
        WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION,
    };
    use windows::Win32::System::SystemInformation::{GetSystemTimeAsFileTime, GetTickCount64};
    // SAFETY: буфер WTS освобождается WTSFreeMemory, читается только при успехе.
    unsafe {
        let boot = GetTickCount64() / 1000;
        let mut buf = windows::core::PWSTR::null();
        let mut len = 0u32;
        let logon = if WTSQuerySessionInformationW(
            Some(WTS_CURRENT_SERVER_HANDLE),
            WTS_CURRENT_SESSION,
            WTSSessionInfo,
            &mut buf,
            &mut len,
        )
        .is_ok()
            && !buf.is_null()
            && len as usize >= std::mem::size_of::<WTSINFOW>()
        {
            let info = &*(buf.0 as *const WTSINFOW);
            let logon = info.LogonTime;
            WTSFreeMemory(buf.0.cast());
            let now = GetSystemTimeAsFileTime();
            let now = (u64::from(now.dwHighDateTime) << 32) | u64::from(now.dwLowDateTime);
            (logon > 0).then(|| now.saturating_sub(logon as u64) / 10_000_000)
        } else {
            None
        };
        (boot, logon)
    }
}

/// Пропущенная проверка начинается при входе: подождать, чтобы не
/// тормозить его.
#[cfg(windows)]
fn wait_after_logon() {
    let need = smoky_app::schedule::AFTER_LOGON_SECS;
    let (boot, logon) = since_boot_and_logon();
    let since = logon.map_or(boot, |l| l.min(boot));
    if since < need {
        std::thread::sleep(std::time::Duration::from_secs(need - since));
    }
}

#[cfg(not(windows))]
fn wait_after_logon() {}

/// Язык уведомления — язык интерфейса Windows.
#[cfg(windows)]
fn russian() -> bool {
    // SAFETY: без аргументов, только читает настройку.
    let lang = unsafe { windows::Win32::Globalization::GetUserDefaultUILanguage() };
    lang & 0x3ff == 0x19
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// XML уведомления: заголовок, сколько новых ALERT, первая из них.
pub fn toast_xml(report_id: &str, new_alerts: &[String], ru: bool) -> String {
    let n = new_alerts.len();
    let (title, body) = if ru {
        (
            "smoky: найдены новые угрозы".to_owned(),
            format!("Проверка по расписанию: новых ALERT — {n}. Нажмите, чтобы открыть отчёт."),
        )
    } else {
        (
            "smoky: new threats found".to_owned(),
            format!(
                "The scheduled check found {n} new ALERT{}. Click to open the report.",
                if n == 1 { "" } else { "s" }
            ),
        )
    };
    let first = new_alerts.first().map(String::as_str).unwrap_or_default();
    format!(
        r#"<toast launch="{uri}" activationType="protocol" scenario="reminder"><visual><binding template="ToastGeneric"><text>{t}</text><text>{b}</text><text>{f}</text></binding></visual><actions><action content="{open}" arguments="{uri}" activationType="protocol"/></actions></toast>"#,
        uri = xml_escape(&format!("{}{report_id}", crate::shell::REPORT_URI)),
        t = xml_escape(&title),
        b = xml_escape(&body),
        f = xml_escape(first),
        open = if ru {
            "Открыть отчёт"
        } else {
            "Open report"
        },
    )
}

#[cfg(windows)]
fn notify(report_id: &str, new_alerts: &[String]) -> windows::core::Result<()> {
    use windows::core::HSTRING;
    use windows::Data::Xml::Dom::XmlDocument;
    use windows::Win32::System::Com::{CoInitializeEx, COINIT_MULTITHREADED};
    use windows::UI::Notifications::{ToastNotification, ToastNotificationManager};
    // SAFETY: инициализация COM для потока; повторная — не ошибка.
    let _ = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    let doc = XmlDocument::new()?;
    doc.LoadXml(&HSTRING::from(toast_xml(report_id, new_alerts, russian())))?;
    let toast = ToastNotification::CreateToastNotification(&doc)?;
    ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(AUMID))?.Show(&toast)
}

#[cfg(not(windows))]
fn notify(_report_id: &str, _new_alerts: &[String]) -> Result<(), ()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toast_escapes_and_links_report() {
        let x = toast_xml(
            "IR_Scan_20261217_120000",
            &[
                "Process <evil> & \"friends\"".to_owned(),
                "second".to_owned(),
            ],
            false,
        );
        assert!(x.contains(r#"launch="smoky:report/IR_Scan_20261217_120000""#));
        assert!(x.contains("found 2 new ALERTs"));
        assert!(x.contains("Process &lt;evil&gt; &amp; &quot;friends&quot;"));
        assert!(!x.contains("second"));
        let ru = toast_xml("IR_Scan_1", &["x".to_owned()], true);
        assert!(ru.contains("новых ALERT — 1"));
    }
}
