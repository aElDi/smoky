//! События журналов Windows.
//!
//! - [`collect`] — фиксированные ID за последние 24 часа (аналог
//!   `Get-IRSecurityEvents`). Отличие от IRScout: событие 7045 (установка
//!   службы) пишется в журнал System, а не Security, — его запрашиваем там.
//! - [`sigma_scan`] — журналы, нужные правилам Sigma, за несколько дней;
//!   события проверяются по мере чтения и в памяти не копятся.
//!
//! XPath-фильтр выполняет сама служба журналов, поэтому до нас доходят
//! только нужные события.

use regex::Regex;
use smoky_core::snapshot::SecurityEvent;
use std::collections::BTreeMap;
use std::sync::LazyLock;

/// Сколько событий брать на один ID (самые свежие). Лимит отдельный для
/// каждого ID: иначе шумные 4624/4688 вытесняли бы редкие 1102 (очистка
/// журнала) и 4720 (новая учётная запись).
pub const MAX_EVENTS_PER_ID: usize = 2000;

/// Для Sigma: самые свежие события на один ID канала.
pub const SIGMA_MAX_PER_ID: usize = 10_000;
/// Для Sigma: предел на канал, который читается целиком (правила без `EventID`).
pub const SIGMA_MAX_WHOLE_CHANNEL: usize = 20_000;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// XPath-запрос по списку ID за последние 24 часа.
pub fn xpath(ids: &[u32]) -> String {
    xpath_window(Some(ids), DAY_MS)
}

/// XPath-запрос за последние `window_ms`; `ids == None` — все события канала.
pub fn xpath_window(ids: Option<&[u32]>, window_ms: u64) -> String {
    let time = format!("TimeCreated[timediff(@SystemTime) <= {window_ms}]");
    match ids {
        Some(ids) => {
            let ids: Vec<String> = ids.iter().map(|i| format!("EventID={i}")).collect();
            format!("*[System[({}) and {time}]]", ids.join(" or "))
        }
        None => format!("*[System[{time}]]"),
    }
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#13;", "\r")
        .replace("&#10;", "\n")
        .replace("&#9;", "\t")
        .replace("&amp;", "&")
}

static RE_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<EventID[^>]*>(\d+)</EventID>").unwrap());
static RE_TIME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"<TimeCreated SystemTime=['"]([^'"]+)['"]"#).unwrap());
static RE_DATA: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"<Data Name=['"]([^'"]+)['"](?:/>|>([^<]*)</Data>)"#).unwrap());
static RE_DATA_UNNAMED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<Data>([^<]*)</Data>").unwrap());
static RE_PROVIDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"<Provider Name=['"]([^'"]+)['"]"#).unwrap());
static RE_CHANNEL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<Channel>([^<]*)</Channel>").unwrap());
static RE_RECORD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<EventRecordID>(\d+)</EventRecordID>").unwrap());
static RE_COMPUTER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<Computer>([^<]*)</Computer>").unwrap());
static RE_USERDATA: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)<UserData>(.*)</UserData>").unwrap());
/// Лист XML: `<Имя атрибуты>текст</Имя>`. Обратных ссылок в `regex` нет,
/// совпадение имён проверяем в коде.
static RE_LEAF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"<([A-Za-z_][\w.\-]*)(?:\s[^>]*)?>([^<]*)</([A-Za-z_][\w.\-]*)>").unwrap()
});

/// Разобрать XML события (`EvtRenderEventXml`).
pub fn parse_event_xml(xml: &str) -> Option<SecurityEvent> {
    let id = RE_ID.captures(xml)?[1].parse().ok()?;
    let time = RE_TIME
        .captures(xml)
        .and_then(|c| chrono::DateTime::parse_from_rfc3339(&c[1]).ok())
        .map(|t| t.with_timezone(&chrono::Local));
    let data: BTreeMap<String, String> = RE_DATA
        .captures_iter(xml)
        .map(|c| {
            let v = c.get(2).map(|m| unescape(m.as_str())).unwrap_or_default();
            (c[1].to_string(), v)
        })
        .filter(|(_, v)| !v.is_empty() && v != "-")
        .collect();
    Some(SecurityEvent { id, time, data })
}

fn capture(re: &Regex, xml: &str) -> String {
    re.captures(xml)
        .map(|c| unescape(&c[1]))
        .unwrap_or_default()
}

/// Разобрать XML события для правил Sigma: системные поля, все `Data`
/// (пустые и «-» тоже: правила их проверяют), безымянные `Data`
/// (Windows PowerShell 400/600/800) — в поле `Data` через перевод строки,
/// листья `UserData` (RDP, служба заданий) — по именам элементов.
pub fn parse_sigma_event(xml: &str) -> Option<smoky_sigma::Event> {
    let id = RE_ID.captures(xml)?[1].parse().ok()?;
    let mut fields: BTreeMap<String, String> = RE_DATA
        .captures_iter(xml)
        .map(|c| {
            let v = c.get(2).map(|m| unescape(m.as_str())).unwrap_or_default();
            (c[1].to_string(), v)
        })
        .collect();
    let unnamed: Vec<String> = RE_DATA_UNNAMED
        .captures_iter(xml)
        .map(|c| unescape(&c[1]))
        .collect();
    if !unnamed.is_empty() {
        fields
            .entry("Data".to_owned())
            .or_insert_with(|| unnamed.join("\n"));
    }
    if let Some(user) = RE_USERDATA.captures(xml) {
        for c in RE_LEAF.captures_iter(&user[1]) {
            if c[1] == c[3] {
                fields
                    .entry(c[1].to_owned())
                    .or_insert_with(|| unescape(&c[2]));
            }
        }
    }
    Some(smoky_sigma::Event {
        channel: capture(&RE_CHANNEL, xml),
        provider: capture(&RE_PROVIDER, xml),
        id,
        record_id: capture(&RE_RECORD, xml).parse().unwrap_or(0),
        time: capture(&RE_TIME, xml),
        computer: capture(&RE_COMPUTER, xml),
        fields,
    })
}

/// Почему запрос к журналу не удался.
#[derive(Debug)]
enum QueryError {
    Missing,
    Denied,
    Other(String),
}

/// Прочитать события канала по XPath (самые свежие первыми) и отдать XML
/// каждого в `f`, не больше `limit`. Возвращает (сколько отдано, упёрлись ли
/// в лимит). `cancelled` проверяется после каждой пачки.
#[cfg(windows)]
fn query_each(
    channel: &str,
    xpath: &str,
    limit: usize,
    cancelled: &dyn Fn() -> bool,
    f: &mut dyn FnMut(&str),
) -> Result<(usize, bool), QueryError> {
    query_source(channel, false, xpath, limit, cancelled, f)
}

/// Как [`query_each`], но `source` — журнал (`file: false`) или путь к
/// файлу `.evtx` (`file: true`).
#[cfg(windows)]
fn query_source(
    source: &str,
    file: bool,
    xpath: &str,
    limit: usize,
    cancelled: &dyn Fn() -> bool,
    f: &mut dyn FnMut(&str),
) -> Result<(usize, bool), QueryError> {
    use windows::core::{HRESULT, HSTRING};
    use windows::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_EVT_CHANNEL_NOT_FOUND, ERROR_FILE_NOT_FOUND,
        ERROR_PATH_NOT_FOUND,
    };
    use windows::Win32::System::EventLog::{
        EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryFilePath,
        EvtQueryReverseDirection, EvtRender, EvtRenderEventXml, EVT_HANDLE,
    };

    let kind = if file {
        EvtQueryFilePath.0
    } else {
        EvtQueryChannelPath.0
    };
    let mut count = 0usize;
    unsafe {
        let q = EvtQuery(
            None,
            &HSTRING::from(source),
            &HSTRING::from(xpath),
            kind | EvtQueryReverseDirection.0,
        )
        .map_err(|e| {
            let code = e.code();
            if [
                ERROR_EVT_CHANNEL_NOT_FOUND,
                ERROR_FILE_NOT_FOUND,
                ERROR_PATH_NOT_FOUND,
            ]
            .iter()
            .any(|c| code == HRESULT::from_win32(c.0))
            {
                QueryError::Missing
            } else if code == HRESULT::from_win32(ERROR_ACCESS_DENIED.0) {
                QueryError::Denied
            } else {
                QueryError::Other(e.message())
            }
        })?;

        let mut buf: Vec<u16> = vec![0; 16 * 1024];
        let mut truncated = false;
        'outer: loop {
            if count >= limit {
                truncated = true;
                break;
            }
            if cancelled() {
                break;
            }
            let mut handles = [0isize; 64];
            let mut got = 0u32;
            if EvtNext(q, &mut handles, 1000, 0, &mut got).is_err() || got == 0 {
                break;
            }
            let batch = &handles[..got as usize];
            for (i, &h) in batch.iter().enumerate() {
                let h = EVT_HANDLE(h);
                let mut used = 0u32;
                let mut props = 0u32;
                let mut ok = EvtRender(
                    None,
                    h,
                    EvtRenderEventXml.0,
                    (buf.len() * 2) as u32,
                    Some(buf.as_mut_ptr().cast()),
                    &mut used,
                    &mut props,
                )
                .is_ok();
                if !ok && used as usize > buf.len() * 2 {
                    buf.resize(used as usize / 2 + 1, 0);
                    ok = EvtRender(
                        None,
                        h,
                        EvtRenderEventXml.0,
                        (buf.len() * 2) as u32,
                        Some(buf.as_mut_ptr().cast()),
                        &mut used,
                        &mut props,
                    )
                    .is_ok();
                }
                if ok {
                    let len = (used as usize / 2).saturating_sub(1).min(buf.len());
                    f(&String::from_utf16_lossy(&buf[..len]));
                    count += 1;
                }
                let _ = EvtClose(h);
                if count >= limit {
                    // закрыть оставшиеся хэндлы пачки
                    for &rest in &batch[i + 1..] {
                        let _ = EvtClose(EVT_HANDLE(rest));
                    }
                    truncated = true;
                    break 'outer;
                }
            }
        }
        let _ = EvtClose(q);
        Ok((count, truncated))
    }
}

#[cfg(windows)]
fn query(channel: &str, ids: &[u32], limit: usize) -> Option<Vec<SecurityEvent>> {
    if ids.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    query_each(channel, &xpath(ids), limit, &|| false, &mut |xml| {
        if let Some(e) = parse_event_xml(xml) {
            out.push(e);
        }
    })
    .ok()?;
    Some(out)
}

/// События из `ids` за 24 часа. `None` — журнал Security не прочитать
/// (нужны права администратора).
#[cfg(windows)]
pub fn collect(ids: &[u32]) -> Option<Vec<SecurityEvent>> {
    let (system, security): (Vec<u32>, Vec<u32>) = ids.iter().partition(|&&i| i == 7045);
    let mut events = Vec::new();
    for (i, id) in security.iter().enumerate() {
        match query("Security", &[*id], MAX_EVENTS_PER_ID) {
            Some(e) => events.extend(e),
            // Первый запрос не прошёл — журнал недоступен (нет прав)
            None if i == 0 => return None,
            None => {}
        }
    }
    for id in &system {
        events.extend(query("System", &[*id], MAX_EVENTS_PER_ID).unwrap_or_default());
    }
    Some(events)
}

#[cfg(not(windows))]
pub fn collect(_ids: &[u32]) -> Option<Vec<SecurityEvent>> {
    None
}

/// Прочитать журналы по плану движка за `window_days` дней и проверить
/// каждое событие правилами. ID запрашиваются по одному: так шумный ID не
/// вытеснит редкий. `None` — проверку отменили.
#[cfg(windows)]
pub fn sigma_scan(
    engine: &smoky_sigma::Engine,
    window_days: u32,
    cancelled: &dyn Fn() -> bool,
) -> Option<smoky_sigma::ScanResult> {
    use smoky_sigma::{ChannelStat, ChannelStatus, ScanResult};

    let window_ms = u64::from(window_days.max(1)) * DAY_MS;
    let mut result = ScanResult {
        window_days,
        ..Default::default()
    };
    for (channel, ids) in engine.query_plan() {
        let queries: Vec<(Option<u32>, String, usize)> = match &ids {
            Some(ids) => ids
                .iter()
                .map(|id| {
                    let xpath = xpath_window(Some(&[*id]), window_ms);
                    (Some(*id), xpath, SIGMA_MAX_PER_ID)
                })
                .collect(),
            None => vec![(None, xpath_window(None, window_ms), SIGMA_MAX_WHOLE_CHANNEL)],
        };
        let mut read = 0usize;
        let mut truncated = false;
        let mut status = None;
        for (id, xpath, limit) in queries {
            if cancelled() {
                return None;
            }
            let outcome = query_each(channel, &xpath, limit, cancelled, &mut |xml| {
                if let Some(mut event) = parse_sigma_event(xml) {
                    if event.channel.is_empty() {
                        event.channel = channel.to_owned();
                    }
                    engine.check(&event, &mut result.hits);
                }
            });
            match outcome {
                Ok((n, t)) => {
                    read += n;
                    truncated |= t;
                    if let Some(id) = id {
                        result.id_counts.insert((channel.to_owned(), id), n);
                    }
                }
                // Нет журнала или прав — остальные ID того же канала не помогут.
                Err(QueryError::Missing) => {
                    status = Some(ChannelStatus::Missing);
                    break;
                }
                Err(QueryError::Denied) => {
                    status = Some(ChannelStatus::Denied);
                    break;
                }
                Err(QueryError::Other(message)) => {
                    status.get_or_insert(ChannelStatus::Error { message });
                }
            }
        }
        if cancelled() {
            return None;
        }
        result.events_read += read;
        result.channels.push(ChannelStat {
            channel: channel.to_owned(),
            status: match status {
                Some(ChannelStatus::Error { .. }) if read > 0 => ChannelStatus::Read {
                    events: read,
                    truncated,
                },
                Some(s) => s,
                None => ChannelStatus::Read {
                    events: read,
                    truncated,
                },
            },
        });
    }
    result.logging = logging_config();
    Some(result)
}

/// Предел событий из одного файла `.evtx`: самые свежие. Журнал Security
/// по умолчанию 20 МБ — это десятки тысяч событий; архивные бывают больше.
pub const EVTX_MAX_EVENTS: usize = 1_000_000;

/// Проверить правилами файлы `.evtx` целиком (например, скопированные с
/// другого компьютера). `progress(номер файла, всего, имя)`. `None` —
/// проверку отменили.
#[cfg(windows)]
pub fn sigma_scan_files(
    engine: &smoky_sigma::Engine,
    files: &[std::path::PathBuf],
    cancelled: &dyn Fn() -> bool,
    progress: &mut dyn FnMut(usize, usize, &str),
) -> Option<smoky_sigma::ScanResult> {
    use smoky_sigma::{ChannelStat, ChannelStatus, ScanResult};

    let mut result = ScanResult::default();
    for (i, path) in files.iter().enumerate() {
        let name = path.display().to_string();
        progress(i + 1, files.len(), &name);
        if cancelled() {
            return None;
        }
        let computers = &mut result.computers;
        let hits = &mut result.hits;
        let outcome = query_source(&name, true, "*", EVTX_MAX_EVENTS, cancelled, &mut |xml| {
            if let Some(event) = parse_sigma_event(xml) {
                if !event.computer.is_empty() && !computers.contains(&event.computer) {
                    computers.insert(event.computer.clone());
                }
                engine.check(&event, hits);
            }
        });
        if cancelled() {
            return None;
        }
        let status = match outcome {
            Ok((events, truncated)) => {
                result.events_read += events;
                ChannelStatus::Read { events, truncated }
            }
            Err(QueryError::Missing) => ChannelStatus::Missing,
            Err(QueryError::Denied) => ChannelStatus::Denied,
            Err(QueryError::Other(message)) => ChannelStatus::Error { message },
        };
        result.channels.push(ChannelStat {
            channel: name.clone(),
            status,
        });
        result.files.push(name);
    }
    Some(result)
}

#[cfg(not(windows))]
pub fn sigma_scan_files(
    _engine: &smoky_sigma::Engine,
    files: &[std::path::PathBuf],
    _cancelled: &dyn Fn() -> bool,
    _progress: &mut dyn FnMut(usize, usize, &str),
) -> Option<smoky_sigma::ScanResult> {
    Some(smoky_sigma::ScanResult {
        files: files.iter().map(|p| p.display().to_string()).collect(),
        ..Default::default()
    })
}

/// Политики журналирования, от которых зависит покрытие правил Sigma.
/// Нет значения политики — она выключена (так по умолчанию в Windows).
#[cfg(windows)]
pub fn logging_config() -> smoky_sigma::LoggingConfig {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;
    let dword = |path: &str, name: &str| -> Option<bool> {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        match hklm.open_subkey(path) {
            Ok(key) => Some(key.get_value::<u32, _>(name).is_ok_and(|v| v == 1)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
            Err(_) => None,
        }
    };
    smoky_sigma::LoggingConfig {
        cmdline_in_4688: dword(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit",
            "ProcessCreationIncludeCmdLine_Enabled",
        ),
        scriptblock_logging: dword(
            r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
            "EnableScriptBlockLogging",
        ),
    }
}

#[cfg(not(windows))]
pub fn sigma_scan(
    _engine: &smoky_sigma::Engine,
    window_days: u32,
    _cancelled: &dyn Fn() -> bool,
) -> Option<smoky_sigma::ScanResult> {
    Some(smoky_sigma::ScanResult {
        window_days,
        ..Default::default()
    })
}

/// Почему журнал не выгрузился.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportError {
    /// Журнала нет на этом компьютере (Sysmon не установлен и т. п.).
    Missing,
    /// Нужны права администратора (журнал Security).
    Denied,
    Other(String),
}

/// Имя файла для журнала, как у Windows в `winevt\Logs`: `/` → `%4`.
pub fn export_file_name(channel: &str) -> String {
    let name: String = channel
        .replace('/', "%4")
        .chars()
        .map(|c| if r#"\:*?"<>|"#.contains(c) { '_' } else { c })
        .collect();
    format!("{name}.evtx")
}

/// Выгрузить события журнала `channel` в файл `.evtx` (как `wevtutil epl`).
/// `window_ms` — только за последние миллисекунды, `None` — всё. Файл
/// `target` не должен существовать.
#[cfg(windows)]
pub fn export_log(
    channel: &str,
    target: &std::path::Path,
    window_ms: Option<u64>,
) -> Result<(), ExportError> {
    use windows::core::{HRESULT, HSTRING};
    use windows::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_EVT_CHANNEL_NOT_FOUND, ERROR_FILE_NOT_FOUND,
        ERROR_PATH_NOT_FOUND,
    };
    use windows::Win32::System::EventLog::{EvtExportLog, EvtExportLogChannelPath};

    let query = match window_ms {
        Some(ms) => xpath_window(None, ms),
        None => "*".to_owned(),
    };
    // SAFETY: строки живут до конца вызова, сессия — локальная (None).
    unsafe {
        EvtExportLog(
            None,
            &HSTRING::from(channel),
            &HSTRING::from(query.as_str()),
            &HSTRING::from(target.as_os_str()),
            EvtExportLogChannelPath.0,
        )
    }
    .map_err(|e| {
        let code = e.code();
        if [
            ERROR_EVT_CHANNEL_NOT_FOUND,
            ERROR_FILE_NOT_FOUND,
            ERROR_PATH_NOT_FOUND,
        ]
        .iter()
        .any(|c| code == HRESULT::from_win32(c.0))
        {
            ExportError::Missing
        } else if code == HRESULT::from_win32(ERROR_ACCESS_DENIED.0) {
            ExportError::Denied
        } else {
            ExportError::Other(e.message())
        }
    })
}

#[cfg(not(windows))]
pub fn export_log(
    _channel: &str,
    _target: &std::path::Path,
    _window_ms: Option<u64>,
) -> Result<(), ExportError> {
    Err(ExportError::Other("@windows_only".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_file_names() {
        assert_eq!(export_file_name("Security"), "Security.evtx");
        assert_eq!(
            export_file_name("Microsoft-Windows-PowerShell/Operational"),
            "Microsoft-Windows-PowerShell%4Operational.evtx"
        );
        assert_eq!(export_file_name("a\\b:c"), "a_b_c.evtx");
    }

    #[test]
    fn xpath_query() {
        assert_eq!(
            xpath(&[4625, 4720]),
            "*[System[(EventID=4625 or EventID=4720) and TimeCreated[timediff(@SystemTime) <= 86400000]]]"
        );
        assert_eq!(
            xpath_window(None, 7 * DAY_MS),
            "*[System[TimeCreated[timediff(@SystemTime) <= 604800000]]]"
        );
    }

    #[test]
    fn parses_event_xml() {
        let xml = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID><TimeCreated SystemTime='2026-12-05T17:58:01.1234567Z'/></System><EventData><Data Name='TargetUserName'>admin</Data><Data Name='IpAddress'>203.0.113.7</Data><Data Name='WorkstationName'>-</Data><Data Name='Empty'/><Data Name='Note'>a &amp; b</Data></EventData></Event>"#;
        let e = parse_event_xml(xml).unwrap();
        assert_eq!(e.id, 4625);
        assert!(e.time.is_some());
        assert_eq!(e.data["TargetUserName"], "admin");
        assert_eq!(e.data["IpAddress"], "203.0.113.7");
        assert_eq!(e.data["Note"], "a & b");
        assert!(!e.data.contains_key("WorkstationName"));
        assert!(!e.data.contains_key("Empty"));
    }

    #[test]
    fn parses_sigma_event_system_and_event_data() {
        let xml = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/><EventID>4688</EventID><Version>2</Version><TimeCreated SystemTime='2026-12-05T17:58:01.1234567Z'/><EventRecordID>123456</EventRecordID><Channel>Security</Channel><Computer>PC-1</Computer></System><EventData><Data Name='NewProcessName'>C:\Windows\System32\cmd.exe</Data><Data Name='CommandLine'>cmd /c "echo &lt;x&gt;"&#13;&#10;</Data><Data Name='TokenElevationType'>%%1936</Data><Data Name='SubjectDomainName'>-</Data><Data Name='Empty'/></EventData></Event>"#;
        let e = parse_sigma_event(xml).unwrap();
        assert_eq!(e.id, 4688);
        assert_eq!(e.channel, "Security");
        assert_eq!(e.provider, "Microsoft-Windows-Security-Auditing");
        assert_eq!(e.record_id, 123456);
        assert_eq!(e.computer, "PC-1");
        assert_eq!(e.time, "2026-12-05T17:58:01.1234567Z");
        assert_eq!(e.fields["NewProcessName"], r"C:\Windows\System32\cmd.exe");
        assert_eq!(e.fields["CommandLine"], "cmd /c \"echo <x>\"\r\n");
        assert_eq!(e.fields["TokenElevationType"], "%%1936");
        // В отличие от parse_event_xml, «-» и пустые значения сохраняются.
        assert_eq!(e.fields["SubjectDomainName"], "-");
        assert_eq!(e.fields["Empty"], "");
    }

    #[test]
    fn parses_sigma_event_unnamed_data_and_user_data() {
        let classic = r#"<Event><System><Provider Name='PowerShell'/><EventID Qualifiers='0'>400</EventID><Channel>Windows PowerShell</Channel></System><EventData><Data>Available</Data><Data>None</Data><Data>	HostName=ConsoleHost
	HostApplication=powershell.exe -nop -w hidden</Data></EventData></Event>"#;
        let e = parse_sigma_event(classic).unwrap();
        assert_eq!(e.id, 400);
        assert!(e.fields["Data"].contains("HostApplication=powershell.exe -nop"));
        assert!(e.fields["Data"].starts_with("Available\nNone\n"));

        let rdp = r#"<Event><System><Provider Name='Microsoft-Windows-TerminalServices-LocalSessionManager'/><EventID>21</EventID><Channel>Microsoft-Windows-TerminalServices-LocalSessionManager/Operational</Channel></System><UserData><EventXML xmlns='Event_NS'><User>PC\admin</User><SessionID>2</SessionID><Address>203.0.113.9</Address></EventXML></UserData></Event>"#;
        let e = parse_sigma_event(rdp).unwrap();
        assert_eq!(e.fields["User"], r"PC\admin");
        assert_eq!(e.fields["Address"], "203.0.113.9");
        assert_eq!(e.fields["SessionID"], "2");
        assert!(!e.fields.contains_key("EventXML"));
    }

    #[test]
    fn parsed_event_matches_sigma_rule() {
        let mut engine = smoky_sigma::Engine::default();
        engine.add(
            "svc.yml",
            r#"
title: Service Installed From AppData
id: svc
logsource: {product: windows, service: system}
detection:
    selection:
        Provider_Name: 'Service Control Manager'
        EventID: 7045
        ImagePath|contains: '\AppData\'
    condition: selection
level: high
"#,
            &Default::default(),
        );
        let xml = r#"<Event><System><Provider Name='Service Control Manager' Guid='{555908d1-a6d7-4695-8e1e-26931d2012f4}' EventSourceName='Service Control Manager'/><EventID Qualifiers='16384'>7045</EventID><Channel>System</Channel></System><EventData><Data Name='ServiceName'>upd</Data><Data Name='ImagePath'>C:\Users\u\AppData\Roaming\upd.exe</Data></EventData></Event>"#;
        let event = parse_sigma_event(xml).unwrap();
        let mut hits = smoky_sigma::Hits::default();
        assert_eq!(engine.check(&event, &mut hits), 1);
    }
}
