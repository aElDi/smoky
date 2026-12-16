//! Триаж с правами администратора из окна без прав.
//!
//! Окно smoky работает без прав: иначе Windows не пускает в него
//! перетаскивание из проводника. Триажу права нужны, поэтому он запускает
//! копию `smoky.exe` в режиме исполнителя через UAC (`runas`). Исполнитель
//! ничего не показывает, а прогресс и итог пишет строками JSON в
//! именованный канал, который создало окно.
//!
//! Канал, а не файл во `%TEMP%`: в файл мог бы дописать ложный «готово»
//! любой процесс пользователя. Окно создаёт канал первым экземпляром и
//! принимает только клиента с PID запущенного исполнителя. В итоге
//! исполнитель передаёт SHA-256 отчёта, и окно сверяет его перед показом.

use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Аргумент командной строки, по которому `smoky.exe` работает исполнителем.
pub const WORKER_FLAG: &str = "--triage-worker";

/// Сколько ждать исполнителя: зависший сбор (WMI, журнал событий) не
/// должен держать окно вечно.
pub const WORKER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30 * 60);

/// Сообщение исполнителя окну.
#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Msg {
    Progress {
        step: usize,
        total: usize,
        what: String,
    },
    Done {
        report_path: String,
        /// SHA-256 файла отчёта: окно сверяет его перед показом.
        #[serde(default)]
        sha256: String,
    },
    /// Журналы для выгрузки специалисту выгружены (режим `--export-logs`).
    Logs {
        entries: Vec<smoky_app::export::LogEntry>,
    },
    Error {
        message: String,
    },
}

/// Аргументы исполнителя: `<каталог данных> <канал> [--no-baseline]
/// [--cancel-file ПУТЬ] [--user-sid SID] [--user-profile ПУТЬ]
/// [--export-logs КАТАЛОГ --days N]`. С `--export-logs` вместо триажа
/// выгружает журналы для специалиста в новый каталог. Возвращает код выхода.
pub fn worker(args: &[String]) -> i32 {
    let (Some(data_dir), Some(chan)) = (args.first(), args.get(1)) else {
        return 2;
    };
    let no_baseline = args.iter().any(|a| a == "--no-baseline");
    let opt = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    // Админская сессия может видеть другой профиль: данные — те же, что у окна.
    // Потоков ещё нет, так что менять окружение безопасно.
    std::env::set_var("SMOKY_DATA_DIR", data_dir);
    // При UAC «через плечо» исполнитель работает от другой учётной записи:
    // HKCU и профиль берём того, кто запустил окно
    if let Some(sid) = opt("--user-sid") {
        std::env::set_var("SMOKY_USER_SID", sid);
    }
    if let Some(profile) = opt("--user-profile") {
        std::env::set_var("SMOKY_USER_PROFILE", profile);
    }

    // Канал — только именованный канал этого окна
    if !chan.starts_with(PIPE_PREFIX) {
        return 3;
    }
    let Ok(mut out) = std::fs::OpenOptions::new().write(true).open(chan) else {
        return 3;
    };
    let mut send = |m: &Msg| {
        if let Ok(line) = serde_json::to_string(m) {
            let _ = writeln!(out, "{line}");
            let _ = out.flush();
        }
    };
    // Окно просит отменить, создавая файл-флаг `--cancel-file`. Исполнитель
    // его только проверяет, а удаляет окно: удаление по пути из аргументов
    // с правами администратора не нужно
    let cancel_file = opt("--cancel-file").map(PathBuf::from);
    let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

    if let Some(dir) = opt("--export-logs") {
        let days = opt("--days").and_then(|d| d.parse().ok()).unwrap_or(7);
        let cancelled = || cancel_file.as_deref().is_some_and(Path::exists);
        let res = smoky_app::export::export_logs(
            Path::new(&dir),
            days,
            &cancelled,
            &mut |step, total, what| {
                send(&Msg::Progress {
                    step,
                    total,
                    what: what.to_string(),
                })
            },
        );
        return match res {
            Ok(entries) => {
                send(&Msg::Logs { entries });
                0
            }
            Err(e) => {
                send(&Msg::Error {
                    message: e.to_string(),
                });
                1
            }
        };
    }

    let opts = smoky_app::TriageOptions {
        no_baseline,
        cancel: Some(cancel.clone()),
        ..Default::default()
    };
    let res = smoky_app::triage(&opts, &mut |step, total, what| {
        if cancel_file.as_deref().is_some_and(Path::exists) {
            cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        send(&Msg::Progress {
            step,
            total,
            what: what.to_string(),
        })
    });
    match res {
        Ok(r) => {
            send(&Msg::Done {
                report_path: r.report_path.display().to_string(),
                sha256: file_sha256(&r.report_path).unwrap_or_default(),
            });
            0
        }
        Err(e) => {
            send(&Msg::Error {
                message: e.to_string(),
            });
            1
        }
    }
}

/// Разобрать новые целые строки файла сообщений начиная с `pos`; `pos`
/// сдвигается за последнюю обработанную строку.
fn read_new(data: &[u8], pos: &mut usize) -> Vec<Msg> {
    let Some(rest) = data.get(*pos..) else {
        return Vec::new();
    };
    let Some(end) = rest.iter().rposition(|&b| b == b'\n') else {
        return Vec::new();
    };
    let chunk = &rest[..=end];
    *pos += end + 1;
    String::from_utf8_lossy(chunk)
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

/// Префикс имени канала.
const PIPE_PREFIX: &str = r"\\.\pipe\smoky-triage-";

fn file_sha256(path: &Path) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    Ok(hex::encode(Sha256::digest(std::fs::read(path)?)))
}

/// Отчёт исполнителя, сверенный с хэшем из канала.
pub struct Verified {
    pub path: PathBuf,
    pub report: smoky_core::Report,
}

/// Загрузить отчёт и проверить SHA-256: между записью исполнителем и
/// чтением окном файл в каталоге пользователя могли подменить.
pub fn load_verified(path: &Path, sha256: &str) -> Result<Verified, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    use sha2::{Digest, Sha256};
    if sha256.is_empty() || hex::encode(Sha256::digest(&bytes)) != sha256 {
        return Err(format!("{}: report changed after triage", path.display()));
    }
    let report = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    Ok(Verified {
        path: path.to_path_buf(),
        report,
    })
}

/// SID и профиль пользователя окна — для исполнителя с правами.
#[cfg(windows)]
fn current_user_sid() -> Option<String> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    // SAFETY: хэндл токена закрывается, буфер живёт до конца функции,
    // строка SID освобождается через LocalFree.
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).ok()?;
        let mut len = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut len);
        let mut buf = vec![0u8; len as usize];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            len,
            &mut len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        if !ok {
            return None;
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut s = PWSTR::null();
        ConvertSidToStringSidW(user.User.Sid, &mut s).ok()?;
        let out = s.to_string().ok();
        let _ = LocalFree(Some(HLOCAL(s.0.cast())));
        out
    }
}

/// Аргумент для командной строки Windows в кавычках. Завершающие `\`
/// убираем, иначе `\"` экранирует кавычку.
fn quote(p: &Path) -> String {
    let s = p.display().to_string();
    format!("\"{}\"", s.trim_end_matches('\\'))
}

/// Запустить триаж с правами и дождаться отчёта. `cancelled()` опрашивается
/// в цикле ожидания: при отмене исполнитель останавливается после текущего шага.
#[cfg(windows)]
pub fn run(
    no_baseline: bool,
    progress: &mut dyn FnMut(usize, usize, &str),
    cancelled: &dyn Fn() -> bool,
) -> Result<Verified, String> {
    let extra = if no_baseline { " --no-baseline" } else { "" };
    match spawn_worker(extra, progress, cancelled)? {
        Msg::Done {
            report_path,
            sha256,
        } => load_verified(Path::new(&report_path), &sha256),
        Msg::Error { message } => Err(message),
        _ => Err("@triage_no_result".into()),
    }
}

/// Выгрузить журналы для специалиста с правами в новый каталог `dir`.
/// Хэши файлов из ответа сверяются потом при упаковке.
#[cfg(windows)]
pub fn run_export_logs(
    dir: &Path,
    days: u32,
    progress: &mut dyn FnMut(usize, usize, &str),
    cancelled: &dyn Fn() -> bool,
) -> Result<Vec<smoky_app::export::LogEntry>, String> {
    let extra = format!(" --export-logs {} --days {days}", quote(dir));
    match spawn_worker(&extra, progress, cancelled)? {
        Msg::Logs { entries } => Ok(entries),
        Msg::Error { message } => Err(message),
        _ => Err("@triage_no_result".into()),
    }
}

/// Запустить копию `smoky.exe` исполнителем через UAC с аргументами `extra`
/// и слушать канал, пока она не завершится. Возвращает итоговое сообщение.
#[cfg(windows)]
fn spawn_worker(
    extra: &str,
    progress: &mut dyn FnMut(usize, usize, &str),
    cancelled: &dyn Fn() -> bool,
) -> Result<Msg, String> {
    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_BROKEN_PIPE, ERROR_CANCELLED, ERROR_NO_DATA, ERROR_PIPE_CONNECTED,
        HANDLE, WAIT_OBJECT_0,
    };
    use windows::Win32::Storage::FileSystem::{
        ReadFile, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_INBOUND,
    };
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_NOWAIT,
        PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    };
    use windows::Win32::System::Threading::{GetProcessId, WaitForSingleObject};
    use windows::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

    struct Owned(HANDLE);
    impl Drop for Owned {
        fn drop(&mut self) {
            // SAFETY: хэндл наш и закрывается один раз.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    let chan = format!("{PIPE_PREFIX}{}", uuid::Uuid::new_v4().simple());
    // SAFETY: имя живёт до конца вызова; хэндл закрывает Owned.
    let pipe = unsafe {
        CreateNamedPipeW(
            &HSTRING::from(chan.as_str()),
            PIPE_ACCESS_INBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            0,
            64 * 1024,
            0,
            None,
        )
    };
    if pipe.is_invalid() {
        return Err(format!(
            "@triage_pipe_failed|{}",
            std::io::Error::last_os_error()
        ));
    }
    let pipe = Owned(pipe);

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut params = format!(
        "{WORKER_FLAG} {} {}",
        quote(&smoky_app::paths::data_dir()),
        quote(Path::new(&chan))
    );
    params.push_str(extra);
    // Отмена — файлом-флагом во временном каталоге окна: канал односторонний
    let cancel_file =
        std::env::temp_dir().join(format!("smoky-cancel-{}", uuid::Uuid::new_v4().simple()));
    params.push_str(&format!(" --cancel-file {}", quote(&cancel_file)));
    if let Some(sid) = current_user_sid() {
        params.push_str(&format!(" --user-sid {sid}"));
    }
    if let Some(profile) = std::env::var_os("USERPROFILE").filter(|p| !p.is_empty()) {
        params.push_str(&format!(" --user-profile {}", quote(Path::new(&profile))));
    }
    let verb = HSTRING::from("runas");
    let file = HSTRING::from(exe.as_os_str());
    let params = HSTRING::from(params);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    if let Err(e) = unsafe { ShellExecuteExW(&mut info) } {
        let _ = std::fs::remove_file(&cancel_file);
        return Err(if e.code() == ERROR_CANCELLED.to_hresult() {
            "@uac_cancelled".into()
        } else {
            format!("@uac_failed|{e}")
        });
    }
    let process = Owned(info.hProcess);
    // SAFETY: хэндл процесса открыт (SEE_MASK_NOCLOSEPROCESS).
    let worker_pid = unsafe { GetProcessId(process.0) };

    let started = std::time::Instant::now();
    let mut connected = false;
    let mut data = Vec::new();
    let mut pos = 0;
    let mut result = None;
    let mut buf = vec![0u8; 16 * 1024];
    let mut cancel_sent = false;
    loop {
        if !cancel_sent && cancelled() {
            cancel_sent = std::fs::write(&cancel_file, b"").is_ok();
        }
        // SAFETY: хэндл процесса жив до конца функции.
        let finished = unsafe { WaitForSingleObject(process.0, 150) } == WAIT_OBJECT_0;
        if !connected {
            // SAFETY: канал в режиме NOWAIT — вызов не блокирует.
            let r = unsafe { ConnectNamedPipe(pipe.0, None) };
            let ok = match r {
                Ok(()) => true,
                Err(e) => e.code() == ERROR_PIPE_CONNECTED.to_hresult(),
            };
            if ok {
                let mut client = 0u32;
                // SAFETY: канал подключён, client — наш.
                let _ = unsafe { GetNamedPipeClientProcessId(pipe.0, &mut client) };
                if client != worker_pid {
                    let _ = std::fs::remove_file(&cancel_file);
                    return Err(format!("@triage_pipe_foreign|{client}"));
                }
                connected = true;
            }
        }
        if connected {
            loop {
                let mut n = 0u32;
                // SAFETY: буфер наш, канал в режиме NOWAIT.
                match unsafe { ReadFile(pipe.0, Some(&mut buf), Some(&mut n), None) } {
                    Ok(()) if n > 0 => data.extend_from_slice(&buf[..n as usize]),
                    Ok(()) => break,
                    Err(e)
                        if e.code() == ERROR_NO_DATA.to_hresult()
                            || e.code() == ERROR_BROKEN_PIPE.to_hresult() =>
                    {
                        break
                    }
                    Err(_) => break,
                }
            }
            for m in read_new(&data, &mut pos) {
                match m {
                    Msg::Progress { step, total, what } => progress(step, total, &what),
                    done => result = Some(done),
                }
            }
        }
        if finished {
            break;
        }
        if started.elapsed() > WORKER_TIMEOUT {
            let _ = std::fs::remove_file(&cancel_file);
            return Err("@triage_timeout".into());
        }
    }
    let _ = std::fs::remove_file(&cancel_file);
    result.ok_or_else(|| "@triage_no_result".into())
}

/// Аргумент, по которому `smoky.exe` включает журналирование или
/// возвращает его как было: `--audit-worker apply|revert <каталог данных>`.
pub const AUDIT_FLAG: &str = "--audit-worker";

/// Исполнитель настроек журналирования (уже с правами администратора).
pub fn audit_worker(args: &[String]) -> i32 {
    let (Some(action), Some(data_dir)) = (args.first(), args.get(1)) else {
        return 2;
    };
    // Копия прежних значений — в каталоге данных окна
    std::env::set_var("SMOKY_DATA_DIR", data_dir);
    let res = match action.as_str() {
        "apply" => smoky_app::audit::apply(),
        "revert" => smoky_app::audit::revert(),
        _ => return 2,
    };
    i32::from(res.is_err())
}

/// Запустить копию `smoky.exe` с `params` через UAC и дождаться её
/// (не дольше `timeout_ms`). Возвращает код выхода; отказ в UAC —
/// `Err(uac_cancelled)`.
#[cfg(windows)]
fn runas_wait(params: &str, timeout_ms: u32, uac_cancelled: &str) -> Result<u32, String> {
    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let verb = HSTRING::from("runas");
    let file = HSTRING::from(exe.as_os_str());
    let params = HSTRING::from(params);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    // SAFETY: строки живут до конца вызова.
    if let Err(e) = unsafe { ShellExecuteExW(&mut info) } {
        return Err(if e.code() == ERROR_CANCELLED.to_hresult() {
            uac_cancelled.into()
        } else {
            format!("@uac_failed|{e}")
        });
    }
    // SAFETY: хэндл процесса открыт (SEE_MASK_NOCLOSEPROCESS) и закрывается здесь.
    unsafe {
        let finished = WaitForSingleObject(info.hProcess, timeout_ms) == WAIT_OBJECT_0;
        let mut code = 1u32;
        let _ = GetExitCodeProcess(info.hProcess, &mut code);
        let _ = CloseHandle(info.hProcess);
        if !finished {
            return Err("timeout".into());
        }
        Ok(code)
    }
}

/// Включить журналирование (`apply`) или вернуть как было (`revert`): с
/// правами — сразу, без прав — копией `smoky.exe` через UAC.
#[cfg(windows)]
pub fn run_audit(action: &str) -> Result<(), String> {
    if smoky_collectors::system::is_admin() {
        return match action {
            "apply" => smoky_app::audit::apply(),
            _ => smoky_app::audit::revert(),
        }
        .map_err(|e| format!("@audit_failed|{e}"));
    }
    let params = format!(
        "{AUDIT_FLAG} {action} {}",
        quote(&smoky_app::paths::data_dir())
    );
    match runas_wait(&params, 120_000, "@audit_uac_cancelled") {
        Ok(0) => Ok(()),
        Ok(code) => Err(format!("@audit_failed|exit code {code}")),
        Err(e) if e.starts_with('@') => Err(e),
        Err(e) => Err(format!("@audit_failed|{e}")),
    }
}

/// Аргумент, по которому `smoky.exe` создаёт или удаляет задание проверки
/// по расписанию: `--schedule-worker apply <0|1> <день> <ЧЧ:ММ> <SID>` или
/// `--schedule-worker remove`.
pub const SCHEDULE_FLAG: &str = "--schedule-worker";

/// Исполнитель задания (уже с правами администратора). XML строится здесь
/// из проверенных аргументов; путь к exe — этого процесса.
pub fn schedule_worker(args: &[String]) -> i32 {
    let res = match args.first().map(String::as_str) {
        Some("apply") => {
            let (Some(daily), Some(day), Some(time), Some(sid)) =
                (args.get(1), args.get(2), args.get(3), args.get(4))
            else {
                return 2;
            };
            let Ok(day) = day.parse() else { return 2 };
            let plan = smoky_app::schedule::Plan {
                daily: daily == "1",
                day,
                time: time.clone(),
            };
            smoky_app::schedule::install_task(sid, &plan)
        }
        Some("remove") => smoky_app::schedule::remove_task(),
        _ => return 2,
    };
    match res {
        Ok(()) => 0,
        Err(e) if e == "@schedule_portable" => 3,
        Err(_) => 1,
    }
}

/// Создать задание (`Some(plan)`) или удалить его (`None`): с правами —
/// сразу, без прав — через UAC.
#[cfg(windows)]
pub fn run_schedule(plan: Option<&smoky_app::schedule::Plan>) -> Result<(), String> {
    let sid = current_user_sid().ok_or("@schedule_failed|no user SID")?;
    if smoky_collectors::system::is_admin() {
        return match plan {
            Some(p) => smoky_app::schedule::install_task(&sid, p),
            None => smoky_app::schedule::remove_task(),
        }
        .map_err(|e| {
            if e.starts_with('@') {
                e
            } else {
                format!("@schedule_failed|{e}")
            }
        });
    }
    let params = match plan {
        Some(p) => {
            p.validate().map_err(|e| format!("@schedule_failed|{e}"))?;
            format!(
                "{SCHEDULE_FLAG} apply {} {} {} {sid}",
                u8::from(p.daily),
                p.day,
                p.time
            )
        }
        None => format!("{SCHEDULE_FLAG} remove"),
    };
    match runas_wait(&params, 60_000, "@schedule_uac_cancelled") {
        Ok(0) => Ok(()),
        Ok(3) => Err("@schedule_portable".into()),
        Ok(code) => Err(format!("@schedule_failed|exit code {code}")),
        Err(e) if e.starts_with('@') => Err(e),
        Err(e) => Err(format!("@schedule_failed|{e}")),
    }
}

#[cfg(not(windows))]
pub fn run_schedule(_plan: Option<&smoky_app::schedule::Plan>) -> Result<(), String> {
    Err("@windows_only".into())
}

#[cfg(not(windows))]
pub fn run_audit(_action: &str) -> Result<(), String> {
    Err("@windows_only".into())
}

#[cfg(not(windows))]
pub fn run(
    _no_baseline: bool,
    _progress: &mut dyn FnMut(usize, usize, &str),
    _cancelled: &dyn Fn() -> bool,
) -> Result<Verified, String> {
    Err("@windows_only".into())
}

#[cfg(not(windows))]
pub fn run_export_logs(
    _dir: &Path,
    _days: u32,
    _progress: &mut dyn FnMut(usize, usize, &str),
    _cancelled: &dyn Fn() -> bool,
) -> Result<Vec<smoky_app::export::LogEntry>, String> {
    Err("@windows_only".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_only_complete_lines() {
        let a = serde_json::to_string(&Msg::Progress {
            step: 1,
            total: 13,
            what: "Процессы".into(),
        })
        .unwrap();
        let b = serde_json::to_string(&Msg::Done {
            report_path: "C:\\x\\scan.json".into(),
            sha256: "ab".into(),
        })
        .unwrap();
        let mut pos = 0;
        let partial = format!("{a}\n{}", &b[..5]);
        assert_eq!(read_new(partial.as_bytes(), &mut pos).len(), 1);
        let full = format!("{a}\n{b}\n");
        let rest = read_new(full.as_bytes(), &mut pos);
        assert_eq!(
            rest,
            [Msg::Done {
                report_path: "C:\\x\\scan.json".into(),
                sha256: "ab".into(),
            }]
        );
        assert!(read_new(full.as_bytes(), &mut pos).is_empty());
    }

    #[test]
    fn quote_drops_trailing_backslash() {
        assert_eq!(quote(Path::new("C:\\data\\")), "\"C:\\data\"");
    }
}
