//! Находки по журналам событий из правил Sigma.
//!
//! Одна находка на сработавшее правило: заголовок правила — текст находки
//! (по нему же работает «Доверять»), уровень critical → ALERT, high → WARN,
//! остальное → INFO. В данных — id и авторы правила (так требует лицензия
//! DRL 1.1 правил SigmaHQ), описание, ложные срабатывания и примеры событий.
//! Плюс сводная INFO-находка: что прочитано и чего журналы не пишут.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::{json, Value};
use smoky_core::{Finding, Severity};
use smoky_sigma::{
    ChannelStatus, Correlation, CorrelationHits, Engine, Event, Level, ScanResult, SigmaRule,
    SkipReason,
};

pub const CAT: &str = "Event Logs (Sigma)";

/// Длинные поля (ScriptBlockText до 32 КБ) режем: в отчёте хватит начала.
const MAX_FIELD_CHARS: usize = 1000;

/// Установленный пакет правил.
#[derive(Debug, Clone, Serialize)]
pub struct Package {
    pub name: String,
    pub tag: String,
}

fn severity(level: Level) -> Severity {
    match level {
        Level::Critical => Severity::Alert,
        Level::High => Severity::Warn,
        _ => Severity::Info,
    }
}

/// `attack.t1059.001` → `T1059.001`; тактики (`attack.execution`) пропускаем.
fn mitre(tags: &[String]) -> Vec<String> {
    let mut out: Vec<String> = tags
        .iter()
        .filter_map(|t| t.strip_prefix("attack."))
        .filter(|t| {
            t.len() > 1
                && t.starts_with(['t', 'T'])
                && t[1..].chars().all(|c| c.is_ascii_digit() || c == '.')
        })
        .map(str::to_uppercase)
        .collect();
    out.dedup();
    out
}

fn clip(s: &str) -> String {
    let masked = smoky_core::redact::command_line(s);
    match masked.char_indices().nth(MAX_FIELD_CHARS) {
        Some((i, _)) => format!("{}…", &masked[..i]),
        None => masked,
    }
}

fn event_json(e: &Event) -> Value {
    let fields: BTreeMap<&str, String> = e
        .fields
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| (k.as_str(), clip(v)))
        .collect();
    json!({
        "time": e.time,
        "channel": e.channel,
        "event_id": e.id,
        "record_id": e.record_id,
        "provider": e.provider,
        "fields": fields,
    })
}

fn rule_finding(rule: &SigmaRule, count: usize, events: &[Event], window_days: u32) -> Finding {
    let mut events: Vec<&Event> = events.iter().collect();
    // Время в UTC в формате ISO: строки сортируются как время.
    events.sort_by(|a, b| b.time.cmp(&a.time));
    let data = json!({
        "rule_id": rule.id,
        "rule_file": rule.file,
        "level": rule.level,
        "status": rule.status,
        "authors": rule.authors,
        "description": rule.description,
        "falsepositives": rule.falsepositives,
        "references": rule.references,
        "license": rule_license(&rule.file),
        "matches": count,
        "window_days": window_days,
        "first_seen": events.last().map(|e| e.time.clone()),
        "last_seen": events.first().map(|e| e.time.clone()),
        "events": events.iter().map(|e| event_json(e)).collect::<Vec<_>>(),
    });
    Finding::new(CAT, severity(rule.level), rule.title.clone())
        .with_mitre(mitre(&rule.tags))
        .with_data(data)
}

/// Встроенная корреляция smoky или правило из пакета.
fn rule_license(file: &str) -> &'static str {
    if file.starts_with("smoky/") {
        "GPL-3.0 (smoky)"
    } else {
        "Detection Rule License 1.1 (SigmaHQ)"
    }
}

fn correlation_finding(corr: &Correlation, hits: &CorrelationHits) -> Finding {
    let matches: Vec<Value> = hits
        .matches
        .iter()
        .rev()
        .map(|m| {
            let mut events: Vec<&Event> = m.events.iter().collect();
            events.sort_by(|a, b| b.time.cmp(&a.time));
            json!({
                "start": m.start,
                "end": m.end,
                "group": m.group,
                "count": m.count,
                "events": events.iter().map(|e| event_json(e)).collect::<Vec<_>>(),
            })
        })
        .collect();
    let data = json!({
        "rule_id": corr.id,
        "rule_file": corr.file,
        "correlation": corr.kind,
        "rules": corr.rules,
        "group_by": corr.group_by,
        "timespan_secs": corr.timespan_secs,
        "condition": corr.condition,
        "level": corr.level,
        "status": corr.status,
        "authors": corr.authors,
        "description": corr.description,
        "falsepositives": corr.falsepositives,
        "references": corr.references,
        "license": rule_license(&corr.file),
        "matches": hits.total,
        "first_seen": hits.matches.first().map(|m| m.start.clone()),
        "last_seen": hits.matches.last().map(|m| m.end.clone()),
        "windows": matches,
    });
    Finding::new(CAT, severity(corr.level), corr.title.clone())
        .with_mitre(mitre(&corr.tags))
        .with_data(data)
}

/// Чего журналы этой машины не пишут: тогда часть правил не может сработать.
fn gaps(result: &ScanResult) -> Vec<&'static str> {
    let mut out = Vec::new();
    // Файлы с другой машины: её настройки журналирования неизвестны
    if !result.files.is_empty() {
        return out;
    }
    let sysmon = matches!(
        result.channel(smoky_sigma::mapping::SYSMON),
        Some(ChannelStatus::Read { .. })
    );
    let security = matches!(
        result.channel(smoky_sigma::mapping::SECURITY),
        Some(ChannelStatus::Read { .. })
    );
    let proc_events = result
        .id_counts
        .get(&(smoky_sigma::mapping::SECURITY.to_owned(), 4688))
        .copied()
        .unwrap_or(0);
    if !sysmon {
        if security && proc_events == 0 {
            out.push("process creation (no Sysmon, and event 4688 is not audited)");
        } else if proc_events > 0 && result.logging.cmdline_in_4688 == Some(false) {
            out.push("command lines in event 4688");
        }
    }
    if result.logging.scriptblock_logging == Some(false) {
        out.push("PowerShell script blocks (only those PowerShell itself finds suspicious)");
    }
    out
}

fn summary(engine: &Engine, result: &ScanResult, package: &Package, matched: usize) -> Finding {
    let mut skipped: BTreeMap<&str, usize> = BTreeMap::new();
    for s in engine.skipped() {
        let key = match s.reason {
            SkipReason::Unsupported(_) => "unsupported",
            SkipReason::Aggregation => "aggregation",
            SkipReason::LogSource => "log_source",
            SkipReason::Disabled => "disabled",
            SkipReason::WholeChannel => "whole_channel",
        };
        *skipped.entry(key).or_default() += 1;
    }
    let read = result
        .channels
        .iter()
        .filter(|c| matches!(c.status, ChannelStatus::Read { .. }))
        .count();
    let verdict = match matched {
        0 => "no matches".to_owned(),
        1 => "1 rule matched".to_owned(),
        n => format!("{n} rules matched"),
    };
    let mut msg = if result.files.is_empty() {
        format!(
            "Checked {} events from {read} event logs over {} days with {} Sigma rules{} (SigmaHQ {} {}): {verdict}",
            result.events_read,
            result.window_days,
            engine.rules().len(),
            correlations_note(engine),
            package.name,
            package.tag,
        )
    } else {
        let mut m = format!(
            "Checked {} events from {read} of {} .evtx files with {} Sigma rules{} (SigmaHQ {} {}): {verdict}",
            result.events_read,
            result.files.len(),
            engine.rules().len(),
            correlations_note(engine),
            package.name,
            package.tag,
        );
        if !result.computers.is_empty() {
            let names: Vec<&str> = result
                .computers
                .iter()
                .map(String::as_str)
                .take(5)
                .collect();
            m.push_str(&format!("; computers: {}", names.join(", ")));
            if result.computers.len() > 5 {
                m.push_str(&format!(" and {} more", result.computers.len() - 5));
            }
        }
        m
    };
    if matches!(
        result.channel(smoky_sigma::mapping::SECURITY),
        Some(ChannelStatus::Denied)
    ) {
        msg.push_str("; the Security log needs administrator rights");
    }
    let gaps = gaps(result);
    if !gaps.is_empty() {
        msg.push_str("; not logged: ");
        msg.push_str(&gaps.join(", "));
        msg.push_str(" (the app turns this on in Settings → Windows logging)");
    }
    Finding::new(CAT, Severity::Info, msg).with_data(json!({
        "package": package,
        "rules": engine.rules().len(),
        "skipped": skipped,
        "window_days": result.window_days,
        "events_read": result.events_read,
        "channels": result.channels,
        "logging": result.logging,
        "not_logged": gaps,
        "files": result.files,
        "computers": result.computers,
    }))
}

fn correlations_note(engine: &Engine) -> String {
    match engine.correlations().len() {
        0 => String::new(),
        1 => " and 1 correlation".to_owned(),
        n => format!(" and {n} correlations"),
    }
}

/// Находки по итогу проверки журналов.
pub fn findings(engine: &Engine, result: &ScanResult, package: &Package) -> Vec<Finding> {
    let mut out: Vec<Finding> = result
        .hits
        .iter(engine)
        .map(|(rule, hits)| rule_finding(rule, hits.count, &hits.events, result.window_days))
        .collect();
    out.extend(
        engine
            .correlations()
            .iter()
            .zip(engine.correlate(&result.hits))
            .filter(|(_, h)| h.total > 0)
            .map(|(c, h)| correlation_finding(c, &h)),
    );
    out.push(summary(engine, result, package, out.len()));
    out
}

/// Правила не скачаны — журналы не проверялись.
pub fn not_installed() -> Finding {
    Finding::new(
        CAT,
        Severity::Info,
        "Sigma rules are not downloaded, event logs were not checked: download them on the Overview page or with smoky-cli update-sigma",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoky_sigma::{ChannelStat, Hits, LoggingConfig};
    use std::collections::HashSet;

    const RULE: &str = r#"
title: Service Installed From AppData
id: svc-1
author: Tester
description: test
tags:
    - attack.persistence
    - attack.t1543.003
logsource: {product: windows, service: system}
detection:
    selection:
        EventID: 7045
        ImagePath|contains: '\AppData\'
    condition: selection
level: critical
"#;

    fn setup() -> (Engine, ScanResult) {
        let mut engine = Engine::default();
        engine.add("svc.yml", RULE, &HashSet::new());
        let mut hits = Hits::default();
        for (t, path) in [
            (
                "2026-12-01T10:00:00Z",
                r"C:\Users\u\AppData\x.exe -p password=hunter2",
            ),
            ("2026-12-03T10:00:00Z", r"C:\Users\u\AppData\y.exe"),
        ] {
            let mut e = Event {
                channel: "System".into(),
                id: 7045,
                time: t.into(),
                ..Default::default()
            };
            e.fields.insert("ImagePath".into(), path.into());
            e.fields.insert("Empty".into(), String::new());
            engine.check(&e, &mut hits);
        }
        let result = ScanResult {
            hits,
            channels: vec![
                ChannelStat {
                    channel: "System".into(),
                    status: ChannelStatus::Read {
                        events: 2,
                        truncated: false,
                    },
                },
                ChannelStat {
                    channel: "Security".into(),
                    status: ChannelStatus::Denied,
                },
            ],
            events_read: 2,
            window_days: 7,
            logging: LoggingConfig {
                cmdline_in_4688: Some(false),
                scriptblock_logging: Some(false),
            },
            ..Default::default()
        };
        (engine, result)
    }

    fn pkg() -> Package {
        Package {
            name: "core".into(),
            tag: "r2026-07-01".into(),
        }
    }

    #[test]
    fn rule_hit_becomes_finding() {
        let (engine, result) = setup();
        let f = findings(&engine, &result, &pkg());
        assert_eq!(f.len(), 2);
        let hit = &f[0];
        assert_eq!(hit.category, CAT);
        assert_eq!(hit.severity, Severity::Alert);
        assert_eq!(hit.message, "Service Installed From AppData");
        assert_eq!(hit.mitre, vec!["T1543.003".to_owned()]);
        assert_eq!(hit.data["rule_id"], "svc-1");
        assert_eq!(hit.data["authors"][0], "Tester");
        assert_eq!(hit.data["matches"], 2);
        // Свежие события первыми, пустые поля опущены.
        assert_eq!(hit.data["events"][0]["time"], "2026-12-03T10:00:00Z");
        assert_eq!(hit.data["last_seen"], "2026-12-03T10:00:00Z");
        assert_eq!(hit.data["first_seen"], "2026-12-01T10:00:00Z");
        assert!(hit.data["events"][0]["fields"].get("Empty").is_none());
        // Пароль в строке замаскирован.
        let older = hit.data["events"][1]["fields"]["ImagePath"]
            .as_str()
            .unwrap();
        assert!(!older.contains("hunter2"), "{older}");
    }

    #[test]
    fn summary_reports_access_and_gaps() {
        let (engine, result) = setup();
        let f = findings(&engine, &result, &pkg());
        let s = &f[1];
        assert_eq!(s.severity, Severity::Info);
        assert!(s.message.contains("1 rule matched"), "{}", s.message);
        assert!(s.message.contains("SigmaHQ core r2026-07-01"));
        assert!(s.message.contains("needs administrator rights"));
        assert!(s.message.contains("PowerShell script blocks"));
        // Security не прочитан — о 4688 судить нельзя.
        assert!(!s.message.contains("process creation"));
    }

    #[test]
    fn process_creation_gap_when_4688_absent() {
        let (engine, mut result) = setup();
        result.channels[1].status = ChannelStatus::Read {
            events: 10,
            truncated: false,
        };
        result.logging.scriptblock_logging = Some(true);
        let f = findings(&engine, &result, &pkg());
        assert!(
            f[1].message.contains("process creation"),
            "{}",
            f[1].message
        );
        result.id_counts.insert(("Security".into(), 4688), 5);
        let f = findings(&engine, &result, &pkg());
        assert!(
            f[1].message.contains("command lines in event 4688"),
            "{}",
            f[1].message
        );
    }

    #[test]
    fn evtx_files_summary() {
        let (engine, mut result) = setup();
        result.files = vec![
            r"D:\logs\System.evtx".into(),
            r"D:\logs\Security.evtx".into(),
        ];
        result.channels = vec![ChannelStat {
            channel: r"D:\logs\System.evtx".into(),
            status: ChannelStatus::Read {
                events: 2,
                truncated: false,
            },
        }];
        result.computers.insert("VICTIM-PC".into());
        let f = findings(&engine, &result, &pkg());
        let s = &f[1].message;
        assert!(s.contains("from 1 of 2 .evtx files"), "{s}");
        assert!(s.contains("computers: VICTIM-PC"), "{s}");
        // Настройки журналирования этой машины к чужим файлам не относятся.
        assert!(!s.contains("not logged"), "{s}");
        assert!(!s.contains("over 7 days"), "{s}");
    }

    #[test]
    fn correlation_becomes_finding() {
        let mut engine = Engine::default();
        engine.add_builtin(&HashSet::new());
        let mut hits = Hits::default();
        for (t, id) in [
            ("2026-12-01T10:00:00Z", 7045),
            ("2026-12-01T10:20:00Z", 1102),
        ] {
            let e = Event {
                channel: if id == 7045 { "System" } else { "Security" }.into(),
                id,
                time: t.into(),
                ..Default::default()
            };
            engine.check(&e, &mut hits);
        }
        let result = ScanResult {
            hits,
            window_days: 7,
            ..Default::default()
        };
        let f = findings(&engine, &result, &pkg());
        // Находка корреляции и сводка; базовые правила отдельно не видны
        assert_eq!(f.len(), 2, "{f:?}");
        let c = &f[0];
        assert_eq!(c.severity, Severity::Alert);
        assert_eq!(
            c.message,
            "Service installed, then the Security log cleared"
        );
        assert_eq!(c.data["correlation"], "temporal_ordered");
        assert_eq!(c.data["license"], "GPL-3.0 (smoky)");
        assert_eq!(c.data["matches"], 1);
        assert_eq!(c.data["windows"][0]["events"].as_array().unwrap().len(), 2);
        assert!(
            f[1].message.contains("and 8 correlations"),
            "{}",
            f[1].message
        );
    }

    #[test]
    fn mitre_tags() {
        let tags: Vec<String> = [
            "attack.execution",
            "attack.t1059.001",
            "attack.T1105",
            "cve.2021-1",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(mitre(&tags), vec!["T1059.001", "T1105"]);
    }

    #[test]
    fn clip_long_fields() {
        let s = "a".repeat(MAX_FIELD_CHARS + 10);
        assert_eq!(clip(&s).chars().count(), MAX_FIELD_CHARS + 1);
    }
}
