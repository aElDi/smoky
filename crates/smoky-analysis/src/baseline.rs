//! Сравнение с прошлым снимком. Порт `Baseline.ps1` из IRScout.
//!
//! Ключевые точки системы сводятся к нормализованным строкам и сохраняются
//! в `baseline.json`. Следующий запуск сравнивает и сообщает, что
//! изменилось. Чтение и запись файла — у вызывающего (CLI, UI).

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use smoky_core::snapshot::{SystemSnapshot, TcpState};
use smoky_core::{Finding, Severity};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Категории закрепления и обороны: новые записи в них — WARN.
const PERSISTENCE_CATEGORIES: &[&str] = &[
    "Autoruns",
    "ExtensionPolicies",
    "Services",
    "Tasks",
    "WMI",
    "Startup",
    "IFEO",
    "Winlogon",
    "DefenderExclusions",
    "DefenderAllowedThreats",
    "LocalAdmins",
    "FirewallProfiles",
];

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Baseline {
    pub created: Option<DateTime<Local>>,
    pub items: BTreeMap<String, BTreeSet<String>>,
}

impl Baseline {
    /// Свести снимок к строкам, стабильным между запусками.
    pub fn from_snapshot(s: &SystemSnapshot) -> Self {
        let mut items: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut put = |cat: &str, it: Box<dyn Iterator<Item = String> + '_>| {
            items.insert(cat.to_string(), it.collect());
        };

        put(
            "Autoruns",
            Box::new(
                s.autoruns
                    .iter()
                    .map(|a| format!("{}|{}|{}", a.key, a.name, a.value)),
            ),
        );
        put(
            "Services",
            Box::new(
                s.services
                    .iter()
                    .map(|v| service_key(&format!("{}|{}|{}", v.name, v.path_name, v.start_name))),
            ),
        );
        put(
            "Tasks",
            Box::new(
                s.tasks
                    .iter()
                    // С аргументами: смена `-enc …` у той же программы — изменение
                    .map(|t| format!("{}{}|{}|{}", t.path, t.name, t.actions, t.arguments)),
            ),
        );
        put(
            "WMI",
            Box::new(
                s.wmi
                    .filters
                    .iter()
                    .map(|f| format!("Filter|{}|{}", f.name, f.query))
                    // Класс и команда потребителя: подмена команды у
                    // системного имени тоже изменение
                    .chain(
                        s.wmi
                            .consumers
                            .iter()
                            .map(|c| format!("Consumer|{}|{}|{}", c.name, c.kind, c.command)),
                    ),
            ),
        );

        let names: HashMap<u32, &str> = s
            .processes
            .iter()
            .map(|p| (p.pid, p.name.as_str()))
            .collect();
        put(
            "Listening",
            Box::new(
                s.connections
                    .iter()
                    .filter(|c| c.state == TcpState::Listen)
                    .map(|c| {
                        let name = names.get(&c.pid).copied().unwrap_or("unknown");
                        format!("{}|{name}", c.local_port)
                    }),
            ),
        );

        let p = &s.persistence;
        put(
            "Startup",
            Box::new(
                p.startup
                    .iter()
                    .map(|i| format!(r"{}\{}", i.folder, i.name)),
            ),
        );
        put(
            "IFEO",
            Box::new(
                p.ifeo
                    .iter()
                    .map(|i| format!("{}|{}", i.target, i.debugger)),
            ),
        );
        put(
            "Winlogon",
            Box::new(p.winlogon.iter().flat_map(|w| {
                [
                    format!("Shell={}", w.shell),
                    format!("Userinit={}", w.userinit),
                ]
            })),
        );

        // Новое расширение — не закрепление в системе: INFO, но видно
        put(
            "BrowserExtensions",
            Box::new(s.browser_extensions.extensions.iter().map(|e| {
                format!(
                    "{}|{}|{}|{}|{}",
                    e.browser, e.user, e.profile, e.id, e.source
                )
            })),
        );
        put(
            "ExtensionPolicies",
            Box::new(
                s.browser_extensions
                    .policies
                    .iter()
                    .map(|p| format!("{}|{}|{}", p.key, p.id, p.url)),
            ),
        );

        let d = &s.defense;
        // Без прав исключения не прочитать — не считаем это изменением
        if let Some(e) = &d.exclusions {
            put(
                "DefenderExclusions",
                Box::new(
                    e.paths
                        .iter()
                        .map(|x| format!("Path|{x}"))
                        .chain(e.processes.iter().map(|x| format!("Process|{x}")))
                        .chain(e.extensions.iter().map(|x| format!("Ext|{x}"))),
                ),
            );
        }
        put(
            "DefenderAllowedThreats",
            Box::new(
                d.allowed_threats
                    .iter()
                    .map(|t| format!("{}|{}|{}", t.source, t.id, t.name)),
            ),
        );
        put("LocalAdmins", Box::new(d.local_admins.iter().cloned()));
        put(
            "FirewallProfiles",
            Box::new(
                d.firewall_profiles
                    .iter()
                    .map(|f| format!("{}={}", f.name, f.enabled)),
            ),
        );

        Self {
            created: s.collected_at,
            items,
        }
    }
}

/// Экземпляр пользовательской службы (`CDPUserSvc_9aec1`): Windows
/// создаёт его на каждый вход со случайным суффиксом и без учётной записи
/// запуска. Суффикс меняется с перезагрузкой, поэтому сравниваем по
/// шаблону `CDPUserSvc_*`. Ключ — `имя|путь|учётная запись`.
fn service_key(key: &str) -> String {
    let mut parts = key.splitn(3, '|');
    let (Some(name), Some(path), Some(account)) = (parts.next(), parts.next(), parts.next()) else {
        return key.to_string();
    };
    match name.rsplit_once('_') {
        Some((base, suffix))
            if account.is_empty()
                && !base.is_empty()
                && (4..=8).contains(&suffix.len())
                && suffix.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            format!("{base}_*|{path}|")
        }
        _ => key.to_string(),
    }
}

#[derive(Debug, Serialize)]
struct Change<'a> {
    category: &'a str,
    added: Vec<String>,
    removed: Vec<String>,
}

/// Сравнить текущий снимок с прошлым. `previous = None` — первый запуск.
pub fn diff(previous: Option<&Baseline>, current: &Baseline) -> Finding {
    const CAT: &str = "Baseline Diff";
    let Some(old) = previous else {
        return Finding::new(
            CAT,
            Severity::Info,
            "Baseline created — next scan will report what changed",
        );
    };
    let when = old
        .created
        .map(|t| t.format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_else(|| "unknown date".into());

    let mut changes = Vec::new();
    for (cat, now) in &current.items {
        // Категории не было в старом снимке (например, не было прав на
        // исключения Defender) — сравнивать не с чем
        let Some(before) = old.items.get(cat) else {
            continue;
        };
        // Старые baseline.json хранят службы с суффиксами — приводим к шаблону
        let before: BTreeSet<String> = if cat == "Services" {
            before.iter().map(|k| service_key(k)).collect()
        } else {
            before.clone()
        };
        let added: Vec<String> = now.difference(&before).cloned().collect();
        let removed: Vec<String> = before.difference(now).cloned().collect();
        if !added.is_empty() || !removed.is_empty() {
            changes.push(Change {
                category: cat,
                added,
                removed,
            });
        }
    }

    if changes.is_empty() {
        return Finding::new(
            CAT,
            Severity::Info,
            format!("No changes since last scan ({when})"),
        );
    }
    let persist: Vec<&str> = changes
        .iter()
        .filter(|c| PERSISTENCE_CATEGORIES.contains(&c.category) && !c.added.is_empty())
        .map(|c| c.category)
        .collect();
    let finding = if persist.is_empty() {
        let cats: Vec<&str> = changes.iter().map(|c| c.category).collect();
        Finding::new(
            CAT,
            Severity::Info,
            format!("Changes since last scan ({when}) in: {}", cats.join(", ")),
        )
    } else {
        Finding::new(
            CAT,
            Severity::Warn,
            format!(
                "New persistence/config items since last scan ({when}): {}",
                persist.join(", ")
            ),
        )
    };
    finding.with_data(&changes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoky_core::snapshot::{AutorunEntry, Connection, ProcessInfo};

    fn snap() -> SystemSnapshot {
        let mut s = SystemSnapshot {
            collected_at: Some(Local::now()),
            ..Default::default()
        };
        s.processes.push(ProcessInfo {
            pid: 4,
            name: "System".into(),
            ..Default::default()
        });
        s.connections.push(Connection {
            pid: 4,
            local_addr: "0.0.0.0".into(),
            local_port: 445,
            remote_addr: String::new(),
            remote_port: 0,
            state: TcpState::Listen,
        });
        s
    }

    #[test]
    fn per_user_service_suffix_ignored() {
        use smoky_core::snapshot::ServiceInfo;
        let svc = |name: &str, account: &str| ServiceInfo {
            name: name.into(),
            path_name: r"C:\WINDOWS\system32\svchost.exe -k UnistackSvcGroup".into(),
            start_name: account.into(),
            ..Default::default()
        };
        assert_eq!(
            service_key(r"CDPUserSvc_9aec1|C:\x.exe|"),
            r"CDPUserSvc_*|C:\x.exe|"
        );
        // С учётной записью или не шестнадцатеричный суффикс — как есть
        assert_eq!(
            service_key("my_beef|p|LocalSystem"),
            "my_beef|p|LocalSystem"
        );
        assert_eq!(service_key("my_svc|p|"), "my_svc|p|");

        let mut s = snap();
        s.services = vec![svc("CDPUserSvc_9aec1", "")];
        // Старый baseline.json — с суффиксом, как до исправления
        let mut old = Baseline::from_snapshot(&s);
        old.items.insert(
            "Services".into(),
            [
                r"CDPUserSvc_9aec1|C:\WINDOWS\system32\svchost.exe -k UnistackSvcGroup|"
                    .to_string(),
            ]
            .into(),
        );
        s.services = vec![svc("CDPUserSvc_9c2a4", "")];
        let f = diff(Some(&old), &Baseline::from_snapshot(&s));
        assert_eq!(f.severity, Severity::Info, "{}", f.message);

        // Новая служба с учётной записью — по-прежнему изменение
        s.services.push(svc("evil_1234", "LocalSystem"));
        let f = diff(Some(&old), &Baseline::from_snapshot(&s));
        assert_eq!(f.severity, Severity::Warn);
    }

    #[test]
    fn first_run_then_no_changes() {
        let b = Baseline::from_snapshot(&snap());
        assert!(b.items["Listening"].contains("445|System"));
        assert!(diff(None, &b).message.starts_with("Baseline created"));
        let f = diff(Some(&b), &b);
        assert!(f.message.starts_with("No changes"));
    }

    #[test]
    fn new_autorun_is_warn_new_port_is_info() {
        let old = Baseline::from_snapshot(&snap());

        let mut s = snap();
        s.connections[0].local_port = 8080;
        let f = diff(Some(&old), &Baseline::from_snapshot(&s));
        assert_eq!(f.severity, Severity::Info);
        assert!(f.message.contains("Listening"));

        s.autoruns.push(AutorunEntry {
            key: "HKCU\\Run".into(),
            name: "evil".into(),
            value: "C:\\evil.exe".into(),
            modified: None,
            ..Default::default()
        });
        let f = diff(Some(&old), &Baseline::from_snapshot(&s));
        assert_eq!(f.severity, Severity::Warn);
        assert!(f.message.ends_with("Autoruns"));
    }

    #[test]
    fn missing_category_not_compared() {
        // Старый снимок без прав (нет DefenderExclusions), новый — с правами
        let old = Baseline::from_snapshot(&snap());
        let mut s = snap();
        s.defense.exclusions = Some(smoky_core::snapshot::DefenderExclusions {
            paths: vec!["C:\\x".into()],
            ..Default::default()
        });
        let f = diff(Some(&old), &Baseline::from_snapshot(&s));
        assert!(f.message.starts_with("No changes"));
    }

    #[test]
    fn roundtrip_json() {
        let b = Baseline::from_snapshot(&snap());
        let text = serde_json::to_string(&b).unwrap();
        let back: Baseline = serde_json::from_str(&text).unwrap();
        assert_eq!(b.items, back.items);
    }
}
