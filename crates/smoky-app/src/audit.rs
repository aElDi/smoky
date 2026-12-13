//! Включить журналирование, без которого часть правил Sigma молчит, и
//! вернуть всё как было.
//!
//! Что включается:
//! - аудит создания процессов (событие 4688 в журнале Security);
//! - командная строка в событии 4688;
//! - журналирование блоков скриптов PowerShell (4104 для всех скриптов);
//! - аудит «других объектов» (создание и удаление заданий, 4698/4699).
//!
//! Политика аудита меняется через `auditpol` по GUID подкатегорий (так не
//! важен язык Windows), остальное — значениями реестра, как их задаёт
//! групповая политика. Прежние значения сохраняются в `audit_backup.json`:
//! «Вернуть как было» восстанавливает ровно их. Изменения требуют прав
//! администратора.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Что меняет одна настройка.
#[derive(Clone, Copy, Debug)]
enum Target {
    /// Подкатегория политики аудита: GUID.
    Audit(&'static str),
    /// Значение DWORD в HKLM: путь и имя.
    Reg(&'static str, &'static str),
}

/// Настройки, которые включает smoky: ключ для окна и что меняется.
const ITEMS: &[(&str, Target)] = &[
    (
        "process_creation",
        Target::Audit("{0CCE922B-69AE-11D9-BED3-505054503030}"),
    ),
    (
        "process_cmdline",
        Target::Reg(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit",
            "ProcessCreationIncludeCmdLine_Enabled",
        ),
    ),
    (
        "scriptblock",
        Target::Reg(
            r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
            "EnableScriptBlockLogging",
        ),
    ),
    (
        "task_audit",
        Target::Audit("{0CCE9227-69AE-11D9-BED3-505054503030}"),
    ),
];

/// Успех в настройке подкатегории аудита (`Setting Value`: 1 — успех,
/// 2 — отказ, 3 — оба).
const AUDIT_SUCCESS: u32 = 1;

/// Прежнее значение настройки.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Previous {
    /// Подкатегория аудита: биты успех/отказ (0–3).
    Audit { value: u32 },
    /// Значение реестра; `None` — его не было.
    Reg { value: Option<u32> },
}

/// Что было до «Включить».
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Backup {
    pub applied: Option<chrono::DateTime<chrono::Local>>,
    pub items: BTreeMap<String, Previous>,
}

/// Состояние одной настройки для окна.
#[derive(Clone, Debug, Serialize)]
pub struct ItemStatus {
    pub key: &'static str,
    /// `None` — не узнать без прав администратора (политика аудита).
    pub enabled: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AuditStatus {
    pub items: Vec<ItemStatus>,
    /// smoky включал настройки и может вернуть их как было.
    pub can_revert: bool,
    pub applied: Option<chrono::DateTime<chrono::Local>>,
}

/// Где хранится копия прежних значений. Рядом с exe в Program Files (туда
/// пишет только администратор), иначе в каталоге данных.
pub fn backup_file() -> PathBuf {
    if crate::paths::exe_dir_protected() {
        crate::paths::exe_dir()
            .join("state")
            .join("audit_backup.json")
    } else {
        crate::paths::data_dir().join("audit_backup.json")
    }
}

fn load_backup() -> Option<Backup> {
    load_backup_from(&backup_file())
}

fn load_backup_from(path: &std::path::Path) -> Option<Backup> {
    let text = std::fs::read_to_string(path).ok()?;
    let b: Backup = serde_json::from_str(&text).ok()?;
    // Из файла берём только известные ключи и допустимые значения
    let items = b
        .items
        .into_iter()
        .filter(|(k, v)| {
            ITEMS.iter().any(|(key, t)| {
                key == k
                    && match (t, v) {
                        (Target::Audit(_), Previous::Audit { value }) => *value <= 3,
                        (Target::Reg(..), Previous::Reg { value }) => value.is_none_or(|v| v <= 1),
                        _ => false,
                    }
            })
        })
        .collect();
    Some(Backup {
        applied: b.applied,
        items,
    })
}

/// Строка `auditpol /backup` для подкатегории → `Setting Value` (последний
/// столбец, число). Остальные столбцы на языке Windows, их не читаем.
pub fn parse_auditpol_csv(csv: &str, guid: &str) -> Option<u32> {
    csv.lines()
        .find(|l| l.to_ascii_uppercase().contains(&guid.to_ascii_uppercase()))
        .and_then(|l| l.rsplit(',').next())
        .and_then(|v| v.trim().parse().ok())
}

#[cfg(windows)]
mod sys {
    use std::os::windows::process::CommandExt;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE};
    use winreg::RegKey;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    fn auditpol() -> std::process::Command {
        let windir = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        let mut c = std::process::Command::new(
            std::path::Path::new(&windir)
                .join("System32")
                .join("auditpol.exe"),
        );
        c.creation_flags(CREATE_NO_WINDOW);
        c
    }

    /// Все подкатегории аудита (нужны права администратора).
    pub fn audit_csv() -> Result<String, String> {
        let file = std::env::temp_dir().join(format!("smoky-auditpol-{}.csv", std::process::id()));
        let _ = std::fs::remove_file(&file);
        let out = auditpol()
            .arg("/backup")
            .arg(format!("/file:{}", file.display()))
            .output()
            .map_err(|e| format!("auditpol: {e}"))?;
        let bytes = std::fs::read(&file);
        let _ = std::fs::remove_file(&file);
        if !out.status.success() {
            return Err(format!("auditpol /backup: exit {}", out.status));
        }
        bytes
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .map_err(|e| format!("auditpol /backup: {e}"))
    }

    pub fn set_audit(guid: &str, value: u32) -> Result<(), String> {
        let flag = |on: bool| if on { "enable" } else { "disable" };
        let out = auditpol()
            .arg("/set")
            .arg(format!("/subcategory:{guid}"))
            .arg(format!("/success:{}", flag(value & 1 != 0)))
            .arg(format!("/failure:{}", flag(value & 2 != 0)))
            .output()
            .map_err(|e| format!("auditpol: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!("auditpol /set {guid}: exit {}", out.status))
        }
    }

    pub fn get_reg(path: &str, name: &str) -> Option<u32> {
        RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(path, KEY_READ)
            .ok()?
            .get_value::<u32, _>(name)
            .ok()
    }

    pub fn set_reg(path: &str, name: &str, value: Option<u32>) -> Result<(), String> {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        match value {
            Some(v) => {
                let (key, _) = hklm
                    .create_subkey(path)
                    .map_err(|e| format!("{path}: {e}"))?;
                key.set_value(name, &v)
                    .map_err(|e| format!("{path}\\{name}: {e}"))
            }
            None => match hklm.open_subkey_with_flags(path, KEY_SET_VALUE) {
                Ok(key) => match key.delete_value(name) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(format!("{path}\\{name}: {e}")),
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!("{path}: {e}")),
            },
        }
    }
}

#[cfg(not(windows))]
mod sys {
    pub fn audit_csv() -> Result<String, String> {
        Err("@windows_only".into())
    }
    pub fn set_audit(_: &str, _: u32) -> Result<(), String> {
        Err("@windows_only".into())
    }
    pub fn get_reg(_: &str, _: &str) -> Option<u32> {
        None
    }
    pub fn set_reg(_: &str, _: &str, _: Option<u32>) -> Result<(), String> {
        Err("@windows_only".into())
    }
}

/// Текущее состояние. Политику аудита без прав администратора не прочитать:
/// тогда `enabled: None`, если smoky её не включал сам.
pub fn status() -> AuditStatus {
    let backup = load_backup();
    let csv = if crate::paths::elevated() {
        sys::audit_csv().ok()
    } else {
        None
    };
    let items = ITEMS
        .iter()
        .map(|(key, target)| ItemStatus {
            key,
            enabled: match target {
                Target::Reg(path, name) => Some(sys::get_reg(path, name) == Some(1)),
                Target::Audit(guid) => match &csv {
                    Some(csv) => parse_auditpol_csv(csv, guid).map(|v| v & AUDIT_SUCCESS != 0),
                    None => backup
                        .as_ref()
                        .filter(|b| b.items.contains_key(*key))
                        .map(|_| true),
                },
            },
        })
        .collect();
    AuditStatus {
        items,
        can_revert: backup.as_ref().is_some_and(|b| !b.items.is_empty()),
        applied: backup.and_then(|b| b.applied),
    }
}

fn save_backup(b: &Backup) -> Result<(), String> {
    let path = backup_file();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let text = serde_json::to_string_pretty(b).map_err(|e| e.to_string())?;
    smoky_scanner::store::write_atomic(&path, text.as_bytes())
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Включить всё (нужны права администратора). Прежние значения
/// запоминаются один раз: повторное включение их не затирает.
pub fn apply() -> Result<(), String> {
    let csv = sys::audit_csv()?;
    let mut backup = load_backup().unwrap_or_default();
    let mut errors = Vec::new();
    for (key, target) in ITEMS {
        let previous = match target {
            Target::Audit(guid) => Previous::Audit {
                value: parse_auditpol_csv(&csv, guid).unwrap_or(0),
            },
            Target::Reg(path, name) => Previous::Reg {
                value: sys::get_reg(path, name),
            },
        };
        backup
            .items
            .entry((*key).to_owned())
            .or_insert(previous.clone());
        let res = match (target, &previous) {
            (Target::Audit(guid), Previous::Audit { value }) => {
                sys::set_audit(guid, value | AUDIT_SUCCESS)
            }
            (Target::Reg(path, name), _) => sys::set_reg(path, name, Some(1)),
            _ => Ok(()),
        };
        if let Err(e) = res {
            errors.push(e);
        }
    }
    backup.applied = Some(chrono::Local::now());
    save_backup(&backup)?;
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

/// Вернуть значения, которые были до «Включить» (нужны права
/// администратора). Без сохранённой копии — ничего не меняет.
pub fn revert() -> Result<(), String> {
    let Some(backup) = load_backup() else {
        return Ok(());
    };
    let mut errors = Vec::new();
    for (key, target) in ITEMS {
        let Some(prev) = backup.items.get(*key) else {
            continue;
        };
        let res = match (target, prev) {
            (Target::Audit(guid), Previous::Audit { value }) => sys::set_audit(guid, *value),
            (Target::Reg(path, name), Previous::Reg { value }) => sys::set_reg(path, name, *value),
            _ => Ok(()),
        };
        if let Err(e) = res {
            errors.push(e);
        }
    }
    if errors.is_empty() {
        let _ = std::fs::remove_file(backup_file());
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auditpol_csv_setting_value() {
        // Столбцы на языке Windows — читаем только GUID и последнее число
        let csv = "Имя компьютера,Цель политики,Подкатегория,GUID подкатегории,Включение,Исключение,Значение\n\
                   PC,Система,Создание процесса,{0CCE922B-69AE-11D9-BED3-505054503030},Нет аудита,,0\n\
                   PC,Система,Вход в систему,{0CCE9215-69AE-11D9-BED3-505054503030},Успех и сбой,,3\n";
        assert_eq!(
            parse_auditpol_csv(csv, "{0cce922b-69ae-11d9-bed3-505054503030}"),
            Some(0)
        );
        assert_eq!(
            parse_auditpol_csv(csv, "{0CCE9215-69AE-11D9-BED3-505054503030}"),
            Some(3)
        );
        assert_eq!(
            parse_auditpol_csv(csv, "{0CCE9227-69AE-11D9-BED3-505054503030}"),
            None
        );
    }

    #[test]
    fn backup_roundtrip_and_validation() {
        let b = Backup {
            applied: None,
            items: [
                ("process_creation".to_owned(), Previous::Audit { value: 2 }),
                ("scriptblock".to_owned(), Previous::Reg { value: None }),
            ]
            .into_iter()
            .collect(),
        };
        let text = serde_json::to_string(&b).unwrap();
        let back: Backup = serde_json::from_str(&text).unwrap();
        assert_eq!(back.items, b.items);
        // Ключи и значения из файла проверяются при чтении
        let p = std::env::temp_dir().join(format!("smoky-audit-{}.json", std::process::id()));
        std::fs::write(
            &p,
            r#"{"items":{"process_creation":{"kind":"audit","value":9},
               "scriptblock":{"kind":"reg","value":0},"evil":{"kind":"reg","value":1},
               "task_audit":{"kind":"reg","value":1}}}"#,
        )
        .unwrap();
        let b = load_backup_from(&p).unwrap();
        assert_eq!(b.items.len(), 1);
        assert_eq!(b.items["scriptblock"], Previous::Reg { value: Some(0) });
        let _ = std::fs::remove_file(&p);
    }
}
