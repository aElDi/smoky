//! Откуда брать события для `logsource` правила Sigma.
//!
//! Таблица своя, по документации SigmaHQ о logsource для Windows. Категории
//! Sysmon работают, только если Sysmon установлен. `process_creation` без Sysmon
//! берётся из Security 4688 с переименованием полей.

use crate::convert::LogSource;

/// Один журнал, из которого правило может получить события.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source {
    /// Имя канала журнала, как его принимает EvtQuery.
    pub channel: &'static str,
    /// ID событий, нужные этой категории; пусто — ID задаёт само правило.
    pub event_ids: &'static [u32],
    /// Пары (поле Sigma, поле события) для каналов с другими именами полей.
    pub renames: &'static [(&'static str, &'static str)],
}

pub const SECURITY: &str = "Security";
pub const SYSTEM: &str = "System";
pub const SYSMON: &str = "Microsoft-Windows-Sysmon/Operational";
pub const POWERSHELL: &str = "Microsoft-Windows-PowerShell/Operational";
pub const POWERSHELL_CLASSIC: &str = "Windows PowerShell";

/// Псевдонимы полей Sysmon 1 для Security 4688.
const RENAMES_4688: &[(&str, &str)] = &[
    ("Image", "NewProcessName"),
    ("ParentImage", "ParentProcessName"),
    ("User", "SubjectUserName"),
    ("LogonId", "SubjectLogonId"),
    ("ProcessId", "NewProcessId"),
];

const fn src(channel: &'static str, event_ids: &'static [u32]) -> Source {
    Source {
        channel,
        event_ids,
        renames: &[],
    }
}

fn sysmon(ids: &'static [u32]) -> Vec<Source> {
    vec![src(SYSMON, ids)]
}

fn by_category(category: &str) -> Option<Vec<Source>> {
    let sources = match category {
        "process_creation" => vec![
            src(SYSMON, &[1]),
            Source {
                channel: SECURITY,
                event_ids: &[4688],
                renames: RENAMES_4688,
            },
        ],
        "ps_script" => vec![src(POWERSHELL, &[4104])],
        "ps_module" => vec![src(POWERSHELL, &[4103])],
        "ps_classic_start" => vec![src(POWERSHELL_CLASSIC, &[400])],
        "ps_classic_provider_start" => vec![src(POWERSHELL_CLASSIC, &[600])],
        "ps_classic_script" => vec![src(POWERSHELL_CLASSIC, &[800])],
        "network_connection" => sysmon(&[3]),
        "sysmon_status" => sysmon(&[4, 16]),
        "process_termination" => sysmon(&[5]),
        "driver_load" => sysmon(&[6]),
        "image_load" => sysmon(&[7]),
        "create_remote_thread" => sysmon(&[8]),
        "raw_access_thread" => sysmon(&[9]),
        "process_access" => sysmon(&[10]),
        "file_event" => sysmon(&[11]),
        "registry_add" | "registry_delete" => sysmon(&[12]),
        "registry_set" => sysmon(&[13]),
        "registry_rename" => sysmon(&[14]),
        "registry_event" => sysmon(&[12, 13, 14]),
        "create_stream_hash" => sysmon(&[15]),
        "pipe_created" => sysmon(&[17, 18]),
        "wmi_event" => sysmon(&[19, 20, 21]),
        "dns_query" => sysmon(&[22]),
        "file_delete" => sysmon(&[23, 26]),
        "clipboard_capture" => sysmon(&[24]),
        "process_tampering" => sysmon(&[25]),
        "file_block_executable" => sysmon(&[27]),
        "file_block_shredding" => sysmon(&[28]),
        "file_executable_detected" => sysmon(&[29]),
        "sysmon_error" => sysmon(&[255]),
        _ => return None,
    };
    Some(sources)
}

fn by_service(service: &str) -> Option<Vec<Source>> {
    let one = |c: &'static str| Some(vec![src(c, &[])]);
    match service {
        "security" => one(SECURITY),
        "system" => one(SYSTEM),
        "application" => one("Application"),
        "sysmon" => one(SYSMON),
        "powershell" => one(POWERSHELL),
        "powershell-classic" => one(POWERSHELL_CLASSIC),
        "windefend" => one("Microsoft-Windows-Windows Defender/Operational"),
        "taskscheduler" => one("Microsoft-Windows-TaskScheduler/Operational"),
        "bits-client" => one("Microsoft-Windows-Bits-Client/Operational"),
        "wmi" => one("Microsoft-Windows-WMI-Activity/Operational"),
        "terminalservices-localsessionmanager" => {
            one("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational")
        }
        "codeintegrity-operational" => one("Microsoft-Windows-CodeIntegrity/Operational"),
        "firewall-as" => one("Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"),
        "dns-client" => one("Microsoft-Windows-DNS Client Events/Operational"),
        "driver-framework" => one("Microsoft-Windows-DriverFrameworks-UserMode/Operational"),
        "ntlm" => one("Microsoft-Windows-NTLM/Operational"),
        "smbclient-security" => one("Microsoft-Windows-SmbClient/Security"),
        "smbclient-connectivity" => one("Microsoft-Windows-SmbClient/Connectivity"),
        "openssh" => one("OpenSSH/Operational"),
        "appxdeployment-server" => one("Microsoft-Windows-AppXDeploymentServer/Operational"),
        "appxpackaging-om" => one("Microsoft-Windows-AppxPackaging/Operational"),
        "appmodel-runtime" => one("Microsoft-Windows-AppModel-Runtime/Admin"),
        "lsa-server" => one("Microsoft-Windows-LSA/Operational"),
        "capi2" => one("Microsoft-Windows-CAPI2/Operational"),
        "certificateservicesclient-lifecycle-system" => {
            one("Microsoft-Windows-CertificateServicesClient-Lifecycle-System/Operational")
        }
        "diagnosis-scripted" => one("Microsoft-Windows-Diagnosis-Scripted/Operational"),
        "shell-core" => one("Microsoft-Windows-Shell-Core/Operational"),
        "vhdmp" => one("Microsoft-Windows-VHDMP-Operational"),
        "printservice-admin" => one("Microsoft-Windows-PrintService/Admin"),
        "printservice-operational" => one("Microsoft-Windows-PrintService/Operational"),
        "applocker" => Some(vec![
            src("Microsoft-Windows-AppLocker/EXE and DLL", &[]),
            src("Microsoft-Windows-AppLocker/MSI and Script", &[]),
            src("Microsoft-Windows-AppLocker/Packaged app-Deployment", &[]),
            src("Microsoft-Windows-AppLocker/Packaged app-Execution", &[]),
        ]),
        "security-mitigations" => Some(vec![
            src("Microsoft-Windows-Security-Mitigations/Kernel Mode", &[]),
            src("Microsoft-Windows-Security-Mitigations/User Mode", &[]),
        ]),
        _ => None,
    }
}

/// Журналы для `logsource`; `None` — источник не поддержан (не Windows,
/// серверная роль, ETW и т. п.).
pub fn sources(ls: &LogSource) -> Option<Vec<Source>> {
    if !ls
        .product
        .as_deref()
        .is_some_and(|p| p.eq_ignore_ascii_case("windows"))
    {
        return None;
    }
    match (ls.category.as_deref(), ls.service.as_deref()) {
        (Some(c), _) => by_category(c),
        (None, Some(s)) => by_service(s),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ls(category: Option<&str>, service: Option<&str>) -> LogSource {
        LogSource {
            category: category.map(Into::into),
            service: service.map(Into::into),
            product: Some("windows".into()),
            definition: None,
        }
    }

    #[test]
    fn process_creation_has_4688_fallback() {
        let s = sources(&ls(Some("process_creation"), None)).unwrap();
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].channel, SYSMON);
        assert_eq!(s[1].channel, SECURITY);
        assert_eq!(s[1].event_ids, &[4688]);
        assert!(s[1].renames.contains(&("Image", "NewProcessName")));
    }

    #[test]
    fn service_leaves_ids_to_rule() {
        let s = sources(&ls(None, Some("system"))).unwrap();
        assert_eq!(s, vec![src(SYSTEM, &[])]);
    }

    #[test]
    fn unknown_or_foreign_sources() {
        assert!(sources(&ls(Some("antivirus"), None)).is_none());
        assert!(sources(&ls(None, Some("msexchange-management"))).is_none());
        let mut linux = ls(Some("process_creation"), None);
        linux.product = Some("linux".into());
        assert!(sources(&linux).is_none());
    }
}
