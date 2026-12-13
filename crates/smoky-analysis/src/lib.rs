//! Анализ снимка системы. Порт `Analysis.ps1` из IRScout.
//!
//! Анализ — чистые функции над `SystemSnapshot`: никаких обращений к
//! системе, кроме проверки подписи и хэша файла, которые приходят
//! снаружи через [`FileInspector`]. Поэтому тесты идут на любой ОС.

pub mod ai_bait;
pub mod baseline;
pub mod browser;
pub mod checks;
pub mod coverage;
pub mod defense;
pub mod fim;
pub mod ioc;
pub mod process;
pub mod sigma;
pub mod usb;
pub mod winpath;

use smoky_core::snapshot::{SignatureInfo, SystemSnapshot};
use smoky_core::{Finding, Rules};

/// Доступ к файлам, нужный анализу: подпись и SHA-256.
pub trait FileInspector {
    fn signature(&self, path: &str) -> SignatureInfo;
    fn sha256(&self, path: &str) -> Option<String>;
    /// Файл есть на диске. По умолчанию — через проверку подписи;
    /// реализации переопределяют дешёвой проверкой без WinVerifyTrust.
    fn exists(&self, path: &str) -> bool {
        self.signature(path).status != "FileNotFound"
    }
}

/// Все проверки, перенесённые на текущий момент.
pub fn analyze(
    snapshot: &SystemSnapshot,
    rules: &Rules,
    files: &dyn FileInspector,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    findings.extend(process::correlate(snapshot, rules, files));
    findings.extend(checks::dns(snapshot, rules));
    findings.extend(checks::pipes(snapshot, rules));
    findings.extend(checks::prefetch(snapshot, rules));
    findings.extend(checks::tasks_services_autoruns(snapshot, rules, files));
    findings.extend(checks::autorun_targets(snapshot, rules, files));
    findings.extend(checks::winlogon(snapshot));
    findings.extend(checks::ifeo(snapshot, rules));
    findings.extend(checks::startup_profiles_com(snapshot, rules));
    findings.extend(checks::downloaded_autostart(snapshot));
    findings.extend(usb::removable(snapshot, rules));
    findings.extend(defense::wmi(snapshot, rules));
    findings.extend(defense::bits(snapshot, rules));
    findings.extend(defense::defender(snapshot, rules, files));
    findings.extend(defense::events(snapshot));
    findings.extend(defense::config(snapshot, rules));
    findings.extend(browser::extensions(snapshot));
    findings.extend(browser::credential_access(snapshot));
    findings.extend(ai_bait::instructions_to_ai(snapshot, rules));
    findings.push(coverage::report(snapshot));
    findings
}
