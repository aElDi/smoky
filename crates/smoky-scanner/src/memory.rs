//! YARA по памяти запущенных процессов.
//!
//! Ловит то, чего нет на диске: внедрённый код, загруженные из сети
//! маяки (Cobalt Strike, Sliver), распакованные в памяти загрузчики.
//! Смотрим только частную исполняемую память (`MEM_PRIVATE` + `PAGE_EXECUTE_*`):
//! образы exe/dll уже лежат на диске и проверяются сканером файлов, а
//! исполняемый код, у которого нет файла, — главный признак внедрения.
//!
//! Чтение памяти — за трейтом [`MemoryReader`]: на Windows его реализует
//! `smoky-collectors`, в тестах — подставной.

use crate::scan::{meta_rule, RuleMatch, ALERT_SCORE};
use serde::Serialize;
use smoky_core::{Finding, Severity};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

/// Процесс для проверки.
#[derive(Debug, Clone)]
pub struct Target {
    pub pid: u32,
    pub name: String,
    pub exe: Option<String>,
}

/// Чтение исполняемой частной памяти процесса.
pub trait MemoryReader: Sync {
    /// Вызвать `f(адрес, защита, данные)` для каждого участка; `f` вернул
    /// `false` — остановиться. Ошибка — к процессу нет доступа.
    fn for_each_region(
        &self,
        pid: u32,
        max_region: usize,
        f: &mut dyn FnMut(u64, &str, &[u8]) -> bool,
    ) -> Result<(), String>;
}

#[derive(Debug, Clone)]
pub struct MemoryOptions {
    /// Больше с одного участка не читаем.
    pub max_region: usize,
    /// Больше с одного процесса не читаем.
    pub max_per_process: usize,
    /// Время на один участок.
    pub timeout: Duration,
    /// Потоков (0 — по числу ядер).
    pub threads: usize,
}

impl Default for MemoryOptions {
    fn default() -> Self {
        Self {
            max_region: 16 * 1024 * 1024,
            max_per_process: 128 * 1024 * 1024,
            timeout: Duration::from_secs(5),
            threads: 0,
        }
    }
}

/// Участок памяти, на котором сработали правила.
#[derive(Debug, Clone, Serialize)]
pub struct RegionHit {
    /// Адрес в шестнадцатеричном виде.
    pub base: String,
    pub size: usize,
    pub protect: String,
    pub rules: Vec<String>,
}

/// Процесс, в памяти которого сработали правила.
#[derive(Debug, Clone, Serialize)]
pub struct MemoryHit {
    pub pid: u32,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    pub severity: Severity,
    pub matches: Vec<RuleMatch>,
    pub regions: Vec<RegionHit>,
}

#[derive(Debug, Default, Serialize)]
pub struct MemorySummary {
    pub processes_scanned: usize,
    pub regions_scanned: usize,
    pub bytes_scanned: u64,
    /// Процессы, к памяти которых нет доступа (защищённые, системные).
    pub denied: usize,
    /// Участки, которые YARA не досканировал (таймаут, ошибка): их нельзя
    /// считать проверенными.
    #[serde(default)]
    pub regions_failed: usize,
    pub hits: Vec<MemoryHit>,
    /// Совпадения, убранные как известные ложные срабатывания.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suppressed: Vec<smoky_core::community::Suppressed>,
}

/// Уровень по оценке правил. Подпись exe здесь не понижает уровень:
/// внедрение в подписанный процесс — обычный приём.
fn severity(max_score: i64) -> Severity {
    if max_score >= ALERT_SCORE {
        Severity::Alert
    } else {
        Severity::Warn
    }
}

enum Outcome {
    Scanned {
        regions: usize,
        failed: usize,
        bytes: u64,
        hit: Option<MemoryHit>,
        suppressed: Vec<smoky_core::community::Suppressed>,
    },
    Denied,
}

fn scan_process(
    scanner: &mut yara_x::Scanner<'_>,
    t: &Target,
    reader: &dyn MemoryReader,
    opts: &MemoryOptions,
) -> Outcome {
    let mut regions = 0;
    let mut failed = 0;
    let mut bytes = 0u64;
    let mut matches: Vec<RuleMatch> = Vec::new();
    let mut hits = Vec::new();
    let res = reader.for_each_region(t.pid, opts.max_region, &mut |base, protect, data| {
        regions += 1;
        bytes += data.len() as u64;
        let scanned = scanner.scan(data);
        if scanned.is_err() {
            failed += 1;
        }
        if let Ok(r) = scanned {
            let found: Vec<RuleMatch> = r.matching_rules().map(|m| meta_rule(&m)).collect();
            if !found.is_empty() {
                hits.push(RegionHit {
                    base: format!("0x{base:x}"),
                    size: data.len(),
                    protect: protect.to_string(),
                    rules: found.iter().map(|m| m.rule.clone()).collect(),
                });
                for m in found {
                    if !matches
                        .iter()
                        .any(|x| x.rule == m.rule && x.namespace == m.namespace)
                    {
                        matches.push(m);
                    }
                }
            }
        }
        (bytes as usize) < opts.max_per_process
    });
    if res.is_err() {
        return Outcome::Denied;
    }
    // Известные ложные срабатывания: у памяти нет хэша файла, так что
    // подходят только записи без хэшей
    let fp = smoky_core::community::FalsePositives::builtin();
    let mut suppressed = Vec::new();
    matches.retain(|m| match fp.yara_issue(&m.rule, "") {
        Some(issue) => {
            suppressed.push(smoky_core::community::Suppressed {
                path: format!("{} (PID {})", t.name, t.pid),
                rule: m.rule.clone(),
                issue,
            });
            false
        }
        None => true,
    });
    if !suppressed.is_empty() {
        for h in &mut hits {
            h.rules.retain(|r| !suppressed.iter().any(|s| &s.rule == r));
        }
        hits.retain(|h| !h.rules.is_empty());
    }
    matches.sort_by_key(|m| std::cmp::Reverse(m.score));
    let hit = (!matches.is_empty()).then(|| MemoryHit {
        pid: t.pid,
        name: t.name.clone(),
        exe: t.exe.clone(),
        severity: severity(matches[0].score),
        matches,
        regions: hits,
    });
    Outcome::Scanned {
        regions,
        failed,
        bytes,
        hit,
        suppressed,
    }
}

/// Проверить память процессов. `progress(проверено, всего, имя)`.
pub fn scan(
    rules: &yara_x::Rules,
    targets: &[Target],
    reader: &dyn MemoryReader,
    opts: &MemoryOptions,
    progress: &(dyn Fn(usize, usize, &str) + Sync),
) -> MemorySummary {
    let total = targets.len();
    let threads = match opts.threads {
        0 => std::thread::available_parallelism().map_or(4, |n| n.get()),
        n => n,
    }
    .min(total.max(1));
    let next = AtomicUsize::new(0);
    let done = AtomicUsize::new(0);
    let results = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                let mut scanner = yara_x::Scanner::new(rules);
                scanner.set_timeout(opts.timeout);
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(t) = targets.get(i) else { break };
                    let o = scan_process(&mut scanner, t, reader, opts);
                    let n = done.fetch_add(1, Ordering::Relaxed) + 1;
                    progress(n, total, &t.name);
                    if let Ok(mut r) = results.lock() {
                        r.push(o);
                    }
                }
            });
        }
    });
    let mut summary = MemorySummary::default();
    for o in results.into_inner().unwrap_or_default() {
        match o {
            Outcome::Denied => summary.denied += 1,
            Outcome::Scanned {
                regions,
                failed,
                bytes,
                hit,
                suppressed,
            } => {
                summary.suppressed.extend(suppressed);
                summary.processes_scanned += 1;
                summary.regions_scanned += regions;
                summary.regions_failed += failed;
                summary.bytes_scanned += bytes;
                summary.hits.extend(hit);
            }
        }
    }
    summary
        .hits
        .sort_by(|a, b| b.severity.cmp(&a.severity).then(a.pid.cmp(&b.pid)));
    summary
}

/// Находки для отчёта триажа: по одной на процесс и итоговая.
pub fn findings(summary: &MemorySummary) -> Vec<Finding> {
    let mut out: Vec<Finding> = summary
        .hits
        .iter()
        .map(|h| {
            let more = match h.matches.len() {
                1 => String::new(),
                n => format!(" (+{} more)", n - 1),
            };
            Finding::new(
                "Memory Scan",
                h.severity,
                format!(
                    "{} (PID {}) — {}{more} in executable memory without a file",
                    h.name, h.pid, h.matches[0].rule
                ),
            )
            // Внедрение кода в процесс и загрузка кода в память
            .with_mitre(vec!["T1055".into(), "T1620".into()])
            .with_data(h)
        })
        .collect();
    let mut msg = format!(
        "Scanned executable memory of {} process(es), {:.1} MB — {} hit(s)",
        summary.processes_scanned,
        summary.bytes_scanned as f64 / (1024.0 * 1024.0),
        summary.hits.len()
    );
    if summary.denied > 0 {
        msg.push_str(&format!(", no access to {}", summary.denied));
    }
    if summary.regions_failed > 0 {
        msg.push_str(&format!(
            ", {} region(s) not fully scanned (timeout or error)",
            summary.regions_failed
        ));
    }
    out.push(Finding::new("Memory Scan", Severity::Info, msg));
    out.extend(crate::scan::suppressed_finding(
        "Memory Scan",
        &summary.suppressed,
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Подставная память: pid → участки; pid без записи — нет доступа.
    struct Fake(Vec<(u32, Vec<Vec<u8>>)>);

    impl MemoryReader for Fake {
        fn for_each_region(
            &self,
            pid: u32,
            max_region: usize,
            f: &mut dyn FnMut(u64, &str, &[u8]) -> bool,
        ) -> Result<(), String> {
            let (_, regions) = self
                .0
                .iter()
                .find(|(p, _)| *p == pid)
                .ok_or("access denied")?;
            for (i, r) in regions.iter().enumerate() {
                let len = r.len().min(max_region);
                if !f(0x1000 * (i as u64 + 1), "RX", &r[..len]) {
                    break;
                }
            }
            Ok(())
        }
    }

    fn rules() -> yara_x::Rules {
        yara_x::compile(
            r#"rule Beacon { meta: score = 90 strings: $a = "BEACON-MARK" condition: $a }
               rule Weak { meta: score = 50 strings: $a = "WEAK-MARK" condition: $a }"#,
        )
        .unwrap()
    }

    fn t(pid: u32, name: &str) -> Target {
        Target {
            pid,
            name: name.into(),
            exe: None,
        }
    }

    #[test]
    fn finds_injected_code_and_counts_denied() {
        let reader = Fake(vec![
            (
                10,
                vec![b"clean code".to_vec(), b"xxBEACON-MARKxx".to_vec()],
            ),
            (11, vec![b"WEAK-MARK".to_vec()]),
            (12, vec![b"nothing".to_vec()]),
        ]);
        let targets = [
            t(10, "svchost.exe"),
            t(11, "app.exe"),
            t(12, "ok.exe"),
            t(13, "lsass.exe"),
        ];
        let s = scan(
            &rules(),
            &targets,
            &reader,
            &MemoryOptions::default(),
            &|_, _, _| {},
        );
        assert_eq!(s.processes_scanned, 3);
        assert_eq!(s.denied, 1);
        assert_eq!(s.regions_scanned, 4);
        assert_eq!(s.hits.len(), 2);
        assert_eq!(s.hits[0].pid, 10);
        assert_eq!(s.hits[0].severity, Severity::Alert);
        assert_eq!(s.hits[0].regions[0].base, "0x2000");
        assert_eq!(s.hits[1].severity, Severity::Warn);

        let f = findings(&s);
        assert_eq!(f.len(), 3);
        assert!(f[0].message.contains("svchost.exe (PID 10) — Beacon"));
        assert_eq!(f[0].mitre, ["T1055", "T1620"]);
    }

    #[test]
    fn stops_at_process_budget() {
        let big = vec![b'A'; 1024];
        let reader = Fake(vec![(1, vec![big.clone(), big.clone(), big])]);
        let opts = MemoryOptions {
            max_per_process: 1500,
            ..Default::default()
        };
        let s = scan(&rules(), &[t(1, "a.exe")], &reader, &opts, &|_, _, _| {});
        assert_eq!(s.regions_scanned, 2);
    }
}
