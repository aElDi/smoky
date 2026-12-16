//! Проверка по расписанию: задание Планировщика Windows запускает
//! `smoky.exe --scheduled-check` раз в неделю или каждый день. Тихий триаж,
//! уведомление — только о новых ALERT.
//!
//! - Задание от имени пользователя, «с наивысшими правами», только пока он
//!   вошёл в систему: пароль не хранится, уведомление видно в его сессии.
//! - Только установленная копия (Program Files): задание с правами
//!   администратора, запускающее exe из папки пользователя, дало бы
//!   вредоносу права администратора раз в неделю.
//! - XML задания строит процесс с правами сам, из проверенных параметров
//!   ([`Plan`], SID): файл, который мог подменить процесс без прав, он не
//!   читает.

use crate::reports::{self, Kind};
use crate::settings::Settings;
use chrono::{DateTime, Local};
use regex::Regex;
use serde::{Deserialize, Serialize};
use smoky_core::{Finding, Report, Severity};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// Имя задания в Планировщике.
pub const TASK_NAME: &str = r"\smoky\Scheduled check";
/// Аргумент `smoky.exe` для запуска из задания.
pub const RUN_FLAG: &str = "--scheduled-check";
/// Не начинать раньше, чем через столько после входа и после загрузки:
/// пропущенная проверка не тормозит вход в систему.
pub const AFTER_LOGON_SECS: u64 = 10 * 60;

/// Расписание, выбранное пользователем.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    /// Каждый день; иначе раз в неделю.
    #[serde(default)]
    pub daily: bool,
    /// День недели: 1 — понедельник … 7 — воскресенье.
    pub day: u8,
    /// Время `ЧЧ:ММ`.
    pub time: String,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            daily: false,
            day: 7,
            time: "12:00".into(),
        }
    }
}

impl Plan {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=7).contains(&self.day) {
            return Err(format!("bad day {}", self.day));
        }
        let ok = self.time.len() == 5
            && self.time.as_bytes()[2] == b':'
            && self.time[..2].parse::<u8>().is_ok_and(|h| h < 24)
            && self.time[3..].parse::<u8>().is_ok_and(|m| m < 60)
            && self
                .time
                .bytes()
                .enumerate()
                .all(|(i, b)| i == 2 || b.is_ascii_digit());
        if !ok {
            return Err(format!("bad time {}", self.time));
        }
        Ok(())
    }
}

/// SID пользователя: `S-1-5-21-…`, только цифры и дефисы.
pub fn valid_sid(sid: &str) -> bool {
    sid.starts_with("S-1-")
        && sid.len() < 200
        && sid[4..]
            .split('-')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

const DAYS: [&str; 7] = [
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
];

/// XML задания для `schtasks /Create /XML`.
pub fn task_xml(exe: &Path, user_sid: &str, plan: &Plan) -> Result<String, String> {
    plan.validate()?;
    if !valid_sid(user_sid) {
        return Err(format!("bad SID {user_sid}"));
    }
    let schedule = if plan.daily {
        "<ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>".to_owned()
    } else {
        format!(
            "<ScheduleByWeek><DaysOfWeek><{d} /></DaysOfWeek><WeeksInterval>1</WeeksInterval></ScheduleByWeek>",
            d = DAYS[usize::from(plan.day - 1)]
        )
    };
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>smoky</Author>
    <Description>smoky: quiet system check; notifies only about new ALERTs. Turn it off in smoky → Settings.</Description>
    <URI>{uri}</URI>
  </RegistrationInfo>
  <Triggers>
    <CalendarTrigger>
      <StartBoundary>2026-01-01T{time}:00</StartBoundary>
      <Enabled>true</Enabled>
      {schedule}
    </CalendarTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{sid}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT2H</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe}</Command>
      <Arguments>{RUN_FLAG}</Arguments>
    </Exec>
  </Actions>
</Task>
"#,
        uri = xml_escape(TASK_NAME),
        time = plan.time,
        sid = user_sid,
        exe = xml_escape(&exe.display().to_string()),
    ))
}

// ------------------------------------------------------- состояние на диске

/// Итог последнего запуска по расписанию.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LastRun {
    pub started: Option<DateTime<Local>>,
    pub finished: Option<DateTime<Local>>,
    /// Отчёт в «Отчётах».
    #[serde(default)]
    pub report_id: Option<String>,
    #[serde(default)]
    pub alerts: usize,
    /// Новые ALERT (сообщения находок): о них было уведомление.
    #[serde(default)]
    pub new_alerts: Vec<String>,
    #[serde(default)]
    pub error: Option<String>,
}

/// `schedule.json`: что выбрал пользователь и как прошёл последний запуск.
/// Само задание — в Планировщике; этот файл только для окна.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct State {
    #[serde(default)]
    pub plan: Option<Plan>,
    #[serde(default)]
    pub last: Option<LastRun>,
}

pub fn state_file() -> PathBuf {
    crate::paths::data_dir().join("schedule.json")
}

pub fn load_state(path: &Path) -> State {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub fn save_state(path: &Path, st: &State) {
    if let Some(d) = path.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    if let Ok(json) = serde_json::to_string_pretty(st) {
        let _ = smoky_scanner::store::write_atomic(path, json.as_bytes());
    }
}

// ----------------------------------------- доверие и новые ALERT (как в окне)

static DIGITS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d+").expect("regex"));

/// Поля, которые меняются сами по себе: в ключ элемента не входят. Тот же
/// список, что `VOLATILE` в `apps/smoky-ui/src/api.ts`.
const VOLATILE: &[&str] = &[
    "pid",
    "ppid",
    "parent_pid",
    "session",
    "state",
    "status",
    "time",
    "when",
    "start_time",
    "started",
    "uptime_secs",
    "record_id",
    "last_write",
    "count",
];

fn is_detection(f: &Finding) -> bool {
    f.category == "File Scan"
        && f.data.get("path").is_some_and(serde_json::Value::is_string)
        && f.data
            .get("sha256")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| !s.is_empty())
}

/// Ключ доверия находки — как `trustKey` в окне.
pub fn trust_key(f: &Finding) -> String {
    if is_detection(f) {
        let sha = f.data["sha256"].as_str().unwrap_or_default();
        return format!("sha256:{}", sha.to_lowercase());
    }
    format!(
        "finding:{}|{}",
        f.category,
        DIGITS.replace_all(&f.message, "#")
    )
}

fn group_items(f: &Finding) -> Option<&Vec<serde_json::Value>> {
    if is_detection(f) {
        return None;
    }
    f.data.as_array().filter(|a| !a.is_empty())
}

/// Объект → массив пар `[ключ, значение]` по алфавиту без изменчивых
/// полей; так же, как `stable` в окне, чтобы ключи совпадали.
fn stable(v: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match v {
        Value::Array(a) => Value::Array(a.iter().map(stable).collect()),
        Value::Object(o) => {
            let mut keys: Vec<&String> = o
                .keys()
                .filter(|k| !VOLATILE.contains(&k.as_str()))
                .collect();
            keys.sort();
            Value::Array(
                keys.into_iter()
                    .map(|k| Value::Array(vec![Value::String(k.clone()), stable(&o[k])]))
                    .collect(),
            )
        }
        other => other.clone(),
    }
}

/// Ключ доверия элемента групповой находки — как `itemTrustKey` в окне.
pub fn item_key(category: &str, item: &serde_json::Value) -> String {
    format!(
        "item:{category}|{}",
        serde_json::to_string(&stable(item)).unwrap_or_default()
    )
}

/// Ключи ALERT отчёта: у групповых находок — каждого элемента.
fn alert_keys(r: &Report) -> HashSet<String> {
    let mut out = HashSet::new();
    for f in r.findings.iter().filter(|f| f.severity == Severity::Alert) {
        match group_items(f) {
            Some(items) => out.extend(items.iter().map(|i| item_key(&f.category, i))),
            None => {
                out.insert(trust_key(f));
            }
        }
    }
    out
}

/// ALERT из `cur`, которых не было среди ALERT в `prev` и которым
/// пользователь не доверяет. У групповой находки новая — если новый хоть
/// один её элемент.
pub fn new_alerts(prev: Option<&Report>, cur: &Report, trusted: &HashSet<String>) -> Vec<String> {
    let before = prev.map(alert_keys).unwrap_or_default();
    let fresh = |k: &String| !trusted.contains(k) && !before.contains(k);
    cur.findings
        .iter()
        .filter(|f| f.severity == Severity::Alert)
        .filter(|f| match group_items(f) {
            Some(items) => items.iter().any(|i| fresh(&item_key(&f.category, i))),
            None => fresh(&trust_key(f)),
        })
        .map(|f| f.message.clone())
        .collect()
}

// ------------------------------------------------------------------- запуск

fn latest_triage(scans: &Path) -> Option<Report> {
    reports::list(scans)
        .into_iter()
        .find(|e| e.kind == Kind::Triage)
        .and_then(|e| reports::load(Path::new(&e.path)).ok())
}

/// Проверка по расписанию: триаж, сравнение ALERT с прошлым отчётом,
/// итог в `schedule.json`. Уведомление показывает вызывающий.
pub fn run() -> LastRun {
    let started = Local::now();
    let settings = Settings::load();
    let trusted: HashSet<String> = settings.trusted.iter().map(|t| t.key.clone()).collect();
    let prev = latest_triage(&crate::paths::scans_dir());
    let mut last = LastRun {
        started: Some(started),
        ..Default::default()
    };
    match crate::triage(&crate::TriageOptions::default(), &mut |_, _, _| {}) {
        Ok(r) => {
            last.report_id = r
                .report_path
                .parent()
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().into_owned());
            last.alerts = r.report.count(Severity::Alert);
            last.new_alerts = new_alerts(prev.as_ref(), &r.report, &trusted);
        }
        Err(e) => last.error = Some(e.to_string()),
    }
    last.finished = Some(Local::now());
    let path = state_file();
    let mut st = load_state(&path);
    st.last = Some(last.clone());
    save_state(&path, &st);
    last
}

// ------------------------------------------------- задание в Планировщике

/// Задание есть в Планировщике (`schtasks /Query`, права не нужны).
#[cfg(windows)]
pub fn task_exists() -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    std::process::Command::new("schtasks.exe")
        .args(["/Query", "/TN", TASK_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(not(windows))]
pub fn task_exists() -> bool {
    false
}

/// Создать или заменить задание (нужны права администратора). XML пишется
/// в защищённый каталог `state\` рядом с exe и удаляется после.
#[cfg(windows)]
pub fn install_task(user_sid: &str, plan: &Plan) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    if !crate::paths::exe_dir_protected() {
        return Err("@schedule_portable".into());
    }
    // Тот же exe, что выполняет этот код: установленный smoky.exe
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let xml = task_xml(&exe, user_sid, plan)?;
    let dir = crate::paths::exe_dir().join("state");
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let file = dir.join(format!("task-{}.xml", uuid::Uuid::new_v4().simple()));
    // schtasks читает XML в UTF-16 с BOM
    let mut bytes = vec![0xFF, 0xFE];
    bytes.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
    std::fs::write(&file, bytes).map_err(|e| format!("{}: {e}", file.display()))?;
    let out = std::process::Command::new("schtasks.exe")
        .arg("/Create")
        .arg("/TN")
        .arg(TASK_NAME)
        .arg("/XML")
        .arg(&file)
        .arg("/F")
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let _ = std::fs::remove_file(&file);
    let out = out.map_err(|e| format!("schtasks: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "schtasks: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// Удалить задание (нужны права администратора). Нет задания — не ошибка.
#[cfg(windows)]
pub fn remove_task() -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    if !task_exists() {
        return Ok(());
    }
    let out = std::process::Command::new("schtasks.exe")
        .args(["/Delete", "/TN", TASK_NAME, "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("schtasks: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "schtasks: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn install_task(_user_sid: &str, _plan: &Plan) -> Result<(), String> {
    Err("@windows_only".into())
}

#[cfg(not(windows))]
pub fn remove_task() -> Result<(), String> {
    Err("@windows_only".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn plan_validation() {
        assert!(Plan::default().validate().is_ok());
        let p = |day, time: &str| Plan {
            daily: false,
            day,
            time: time.into(),
        };
        assert!(p(1, "00:00").validate().is_ok());
        assert!(p(7, "23:59").validate().is_ok());
        assert!(p(0, "12:00").validate().is_err());
        assert!(p(8, "12:00").validate().is_err());
        assert!(p(1, "24:00").validate().is_err());
        assert!(p(1, "12:60").validate().is_err());
        assert!(p(1, "1:00").validate().is_err());
        assert!(p(1, "12:00</Arguments>").validate().is_err());
    }

    #[test]
    fn sid_validation() {
        assert!(valid_sid("S-1-5-21-1004336348-1177238915-682003330-1001"));
        assert!(!valid_sid("S-1-5-21-x"));
        assert!(!valid_sid("S-1-5--1"));
        assert!(!valid_sid("</UserId><Command>evil"));
    }

    #[test]
    fn task_xml_weekly_and_daily() {
        let exe = Path::new(r"C:\Program Files\smoky & co\smoky.exe");
        let sid = "S-1-5-21-1-2-3-1001";
        let x = task_xml(exe, sid, &Plan::default()).unwrap();
        assert!(x.contains("<Sunday />"));
        assert!(x.contains("<StartBoundary>2026-01-01T12:00:00</StartBoundary>"));
        assert!(x.contains("<UserId>S-1-5-21-1-2-3-1001</UserId>"));
        assert!(x.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(x.contains("<LogonType>InteractiveToken</LogonType>"));
        assert!(x.contains("<StartWhenAvailable>true</StartWhenAvailable>"));
        assert!(x.contains(r"<Command>C:\Program Files\smoky &amp; co\smoky.exe</Command>"));
        assert!(x.contains("<Arguments>--scheduled-check</Arguments>"));
        let d = task_xml(
            exe,
            sid,
            &Plan {
                daily: true,
                day: 3,
                time: "08:30".into(),
            },
        )
        .unwrap();
        assert!(d.contains("<DaysInterval>1</DaysInterval>"));
        assert!(!d.contains("ScheduleByWeek"));
        assert!(task_xml(exe, "evil", &Plan::default()).is_err());
    }

    fn report(findings: Vec<Finding>) -> Report {
        Report {
            smoky_version: "0".into(),
            started: Local::now(),
            finished: Local::now(),
            system: Default::default(),
            findings,
            targets: Vec::new(),
        }
    }

    #[test]
    fn keys_match_the_window() {
        let f = Finding::new("Processes", Severity::Alert, "Process 1234 on port 4444");
        assert_eq!(trust_key(&f), "finding:Processes|Process # on port #");
        // Порядок ключей не важен, изменчивые поля выброшены
        assert_eq!(
            item_key(
                "Windows Services",
                &json!({"pid": 5, "path": "C:\\a.exe", "name": "x"})
            ),
            r#"item:Windows Services|[["name","x"],["path","C:\\a.exe"]]"#
        );
    }

    #[test]
    fn only_new_untrusted_alerts() {
        let svc = |items: serde_json::Value| {
            Finding::new(
                "Windows Services",
                Severity::Alert,
                "Malicious services (n)",
            )
            .with_data(items)
        };
        let prev = report(vec![
            Finding::new(
                "Defender",
                Severity::Alert,
                "Real-time protection is DISABLED",
            ),
            svc(json!([{"name": "old", "state": "Running"}])),
        ]);
        let cur = report(vec![
            // Было и раньше
            Finding::new(
                "Defender",
                Severity::Alert,
                "Real-time protection is DISABLED",
            ),
            // Тот же элемент, другое состояние — не новое
            svc(json!([{"name": "old", "state": "Stopped"}])),
            // WARN не уведомляет
            Finding::new("Processes", Severity::Warn, "Something odd"),
            Finding::new(
                "Persistence",
                Severity::Alert,
                "IFEO debugger hijack: 2 entries",
            ),
            Finding::new("Network", Severity::Alert, "Trusted thing 5"),
        ]);
        let trusted: HashSet<String> = ["finding:Network|Trusted thing #".to_owned()].into();
        assert_eq!(
            new_alerts(Some(&prev), &cur, &trusted),
            ["IFEO debugger hijack: 2 entries"]
        );

        // В группе появился новый элемент
        let cur2 = report(vec![svc(json!([{"name": "old"}, {"name": "new"}]))]);
        assert_eq!(new_alerts(Some(&prev), &cur2, &HashSet::new()).len(), 1);

        // Первая проверка: всё недоверенное — новое
        assert_eq!(new_alerts(None, &cur, &trusted).len(), 3);
    }

    #[test]
    fn state_roundtrip() {
        let d = std::env::temp_dir().join(format!("smoky-sched-{}", uuid::Uuid::new_v4().simple()));
        let p = d.join("schedule.json");
        assert_eq!(load_state(&p), State::default());
        let st = State {
            plan: Some(Plan::default()),
            last: Some(LastRun {
                alerts: 2,
                new_alerts: vec!["x".into()],
                ..Default::default()
            }),
        };
        save_state(&p, &st);
        assert_eq!(load_state(&p), st);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
