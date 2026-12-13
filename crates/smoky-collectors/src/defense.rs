//! WMI-подписки, задания BITS и конфигурация защиты: Defender, RDP,
//! локальные администраторы, Windows Firewall. Аналог
//! `Get-IRWmiSubscriptions`, `Get-IRDefenderStatus`, BITS из
//! `Get-IRExtendedPersistence` и `Get-IRDefenseConfig` из IRScout.

use smoky_core::snapshot::{BitsJob, DefenseConfig, FirewallRule, WmiSubscriptions};

/// Разобрать правило фаервола из реестра
/// (`v2.31|Action=Allow|Active=TRUE|Dir=In|App=...|Name=...|`).
/// Возвращает только включённые разрешающие входящие правила для программы.
pub fn parse_firewall_rule(value: &str) -> Option<FirewallRule> {
    let mut action = "";
    let mut active = "";
    let mut dir = "";
    let mut app = "";
    let mut name = "";
    let mut profiles = Vec::new();
    for part in value.split('|') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        match k {
            "Action" => action = v,
            "Active" => active = v,
            "Dir" => dir = v,
            "App" => app = v,
            "Name" => name = v,
            "Profile" => profiles.push(v),
            _ => {}
        }
    }
    let ok = action.eq_ignore_ascii_case("Allow")
        && active.eq_ignore_ascii_case("TRUE")
        && dir.eq_ignore_ascii_case("In")
        && !app.is_empty();
    ok.then(|| FirewallRule {
        name: name.to_string(),
        program: crate::persistence::expand_env(app),
        profile: if profiles.is_empty() {
            "Any".into()
        } else {
            profiles.join(", ")
        },
    })
}

#[cfg(windows)]
mod imp {
    use super::*;
    use serde::Deserialize;
    use smoky_core::snapshot::{
        DefenderAllowedThreat, DefenderExclusions, DefenderStatus, FirewallProfile, RdpInfo,
        WmiBinding, WmiConsumer, WmiFilter,
    };
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;
    use wmi::WMIConnection;

    fn wmi_query<T: serde::de::DeserializeOwned>(namespace: &str, query: &str) -> Option<Vec<T>> {
        let con = WMIConnection::with_namespace_path(namespace).ok()?;
        con.raw_query(query).ok()
    }

    pub fn wmi_subscriptions() -> WmiSubscriptions {
        const NS: &str = r"ROOT\subscription";

        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Filter {
            name: Option<String>,
            query: Option<String>,
            query_language: Option<String>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct CmdConsumer {
            name: Option<String>,
            command_line_template: Option<String>,
            executable_path: Option<String>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct ScriptConsumer {
            name: Option<String>,
            script_text: Option<String>,
            script_file_name: Option<String>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Binding {
            filter: Option<String>,
            consumer: Option<String>,
        }

        let filters =
            wmi_query::<Filter>(NS, "SELECT Name, Query, QueryLanguage FROM __EventFilter")
                .unwrap_or_default()
                .into_iter()
                .map(|f| WmiFilter {
                    name: f.name.unwrap_or_default(),
                    query: f.query.unwrap_or_default(),
                    query_language: f.query_language.unwrap_or_default(),
                })
                .collect();

        let mut consumers: Vec<WmiConsumer> = wmi_query::<CmdConsumer>(
            NS,
            "SELECT Name, CommandLineTemplate, ExecutablePath FROM CommandLineEventConsumer",
        )
        .unwrap_or_default()
        .into_iter()
        .map(|c| WmiConsumer {
            name: c.name.unwrap_or_default(),
            kind: "CommandLineEventConsumer".into(),
            command: c
                .command_line_template
                .filter(|s| !s.is_empty())
                .or(c.executable_path)
                .unwrap_or_default(),
        })
        .collect();
        consumers.extend(
            wmi_query::<ScriptConsumer>(
                NS,
                "SELECT Name, ScriptText, ScriptFileName FROM ActiveScriptEventConsumer",
            )
            .unwrap_or_default()
            .into_iter()
            .map(|c| WmiConsumer {
                name: c.name.unwrap_or_default(),
                kind: "ActiveScriptEventConsumer".into(),
                command: c
                    .script_file_name
                    .filter(|s| !s.is_empty())
                    .or(c.script_text)
                    .unwrap_or_default(),
            }),
        );

        let bindings =
            wmi_query::<Binding>(NS, "SELECT Filter, Consumer FROM __FilterToConsumerBinding")
                .unwrap_or_default()
                .into_iter()
                .map(|b| WmiBinding {
                    filter: b.filter.unwrap_or_default(),
                    consumer: b.consumer.unwrap_or_default(),
                })
                .collect();

        WmiSubscriptions {
            filters,
            consumers,
            bindings,
        }
    }

    const DEFENDER_NS: &str = r"ROOT\Microsoft\Windows\Defender";

    fn defender_status() -> Option<DefenderStatus> {
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Row {
            antivirus_enabled: Option<bool>,
            real_time_protection_enabled: Option<bool>,
            is_tamper_protected: Option<bool>,
            antivirus_signature_age: Option<u32>,
        }
        let row = wmi_query::<Row>(
            DEFENDER_NS,
            "SELECT AntivirusEnabled, RealTimeProtectionEnabled, IsTamperProtected, AntivirusSignatureAge FROM MSFT_MpComputerStatus",
        )?
        .into_iter()
        .next()?;
        Some(DefenderStatus {
            antivirus_enabled: row.antivirus_enabled.unwrap_or(false),
            realtime_enabled: row.real_time_protection_enabled.unwrap_or(false),
            tamper_protected: row.is_tamper_protected.unwrap_or(false),
            // 65535 — «никогда не обновлялись»
            signature_age_days: row.antivirus_signature_age,
        })
    }

    /// Исключения Defender. Без прав администратора Defender вместо
    /// списка отдаёт строку «N/A: Must be an administrator...» — тогда `None`.
    fn defender_exclusions() -> Option<DefenderExclusions> {
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Row {
            exclusion_path: Option<Vec<String>>,
            exclusion_process: Option<Vec<String>>,
            exclusion_extension: Option<Vec<String>>,
        }
        let row = wmi_query::<Row>(
            DEFENDER_NS,
            "SELECT ExclusionPath, ExclusionProcess, ExclusionExtension FROM MSFT_MpPreference",
        )?
        .into_iter()
        .next()?;
        let lists = [
            row.exclusion_path.unwrap_or_default(),
            row.exclusion_process.unwrap_or_default(),
            row.exclusion_extension.unwrap_or_default(),
        ];
        // «N/A: Must be an administrator» приходит вместо списка целиком;
        // нет прав — не видно ни одного списка. Отдельную запись,
        // начинающуюся с N/A, среди настоящих путей не считаем отказом.
        let denied = |l: &Vec<String>| l.len() == 1 && l[0].starts_with("N/A");
        if lists.iter().any(denied) && lists.iter().all(|l| l.is_empty() || denied(l)) {
            return None;
        }
        let [paths, processes, extensions] = lists.map(|l| {
            if denied(&l) {
                Vec::new()
            } else {
                l.into_iter().filter(|s| !s.is_empty()).collect()
            }
        });
        Some(DefenderExclusions {
            paths,
            processes,
            extensions,
        })
    }

    /// Угрозы с действием «разрешить» (6) из настроек Defender и из
    /// групповой политики. В настройках значения — DWORD, в политике —
    /// строки. Имена берём из `MSFT_MpThreat`, если Defender их отдаёт.
    fn defender_allowed_threats() -> Vec<DefenderAllowedThreat> {
        const ALLOW: u32 = 6;
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let mut out: Vec<DefenderAllowedThreat> = Vec::new();
        for (path, source) in [
            (
                r"SOFTWARE\Microsoft\Windows Defender\Threats\ThreatIDDefaultAction",
                "local",
            ),
            (
                r"SOFTWARE\Policies\Microsoft\Windows Defender\Threats\ThreatIdDefaultAction",
                "policy",
            ),
        ] {
            let Ok(key) = hklm.open_subkey(path) else {
                continue;
            };
            for id in key.enum_values().flatten().map(|(name, _)| name) {
                let action = key.get_value::<u32, _>(&id).ok().or_else(|| {
                    key.get_value::<String, _>(&id)
                        .ok()
                        .and_then(|s| s.trim().parse().ok())
                });
                if action == Some(ALLOW) {
                    out.push(DefenderAllowedThreat {
                        id,
                        name: String::new(),
                        source: source.into(),
                    });
                }
            }
        }
        if out.is_empty() {
            return out;
        }

        // ThreatID — uint64, WMI отдаёт его строкой или числом
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Id {
            Num(u64),
            Text(String),
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Row {
            #[serde(rename = "ThreatID")]
            threat_id: Option<Id>,
            threat_name: Option<String>,
        }
        let names: std::collections::HashMap<String, String> = wmi_query::<Row>(
            DEFENDER_NS,
            "SELECT ThreatID, ThreatName FROM MSFT_MpThreat",
        )
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| {
            let id = match r.threat_id? {
                Id::Num(n) => n.to_string(),
                Id::Text(s) => s,
            };
            Some((id, r.threat_name?))
        })
        .collect();
        for t in &mut out {
            if let Some(n) = names.get(&t.id) {
                t.name = n.clone();
            }
        }
        out
    }

    fn security_center(class: &str) -> Vec<String> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Row {
            display_name: Option<String>,
        }
        let mut names: Vec<String> = wmi_query::<Row>(
            r"ROOT\SecurityCenter2",
            &format!("SELECT displayName FROM {class}"),
        )
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| r.display_name)
        .collect();
        names.sort();
        names.dedup();
        names
    }

    /// Пути к exe сторонних антивирусов из Центра безопасности.
    fn av_product_exes() -> Vec<String> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Row {
            display_name: Option<String>,
            path_to_signed_product_exe: Option<String>,
        }
        let mut out: Vec<String> = wmi_query::<Row>(
            r"ROOT\SecurityCenter2",
            "SELECT displayName, pathToSignedProductExe FROM AntiVirusProduct",
        )
        .unwrap_or_default()
        .into_iter()
        .filter(|r| {
            !r.display_name
                .as_deref()
                .unwrap_or_default()
                .to_lowercase()
                .contains("defender")
        })
        .filter_map(|r| r.path_to_signed_product_exe)
        // Значение бывает REG_EXPAND_SZ-подобным: `%ProgramFiles%\…`
        .map(|p| expand_env(&p))
        .collect();
        out.sort();
        out.dedup();
        out
    }

    fn expand_env(p: &str) -> String {
        let mut out = p.to_string();
        for var in [
            "ProgramFiles",
            "ProgramFiles(x86)",
            "ProgramW6432",
            "SystemRoot",
            "windir",
        ] {
            if let Ok(val) = std::env::var(var) {
                let pat = format!("%{var}%");
                if let Some(pos) = out.to_ascii_lowercase().find(&pat.to_ascii_lowercase()) {
                    out.replace_range(pos..pos + pat.len(), &val);
                }
            }
        }
        out
    }

    fn rdp() -> Option<RdpInfo> {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let ts = hklm
            .open_subkey(r"SYSTEM\CurrentControlSet\Control\Terminal Server")
            .ok()?;
        let deny: u32 = ts.get_value("fDenyTSConnections").unwrap_or(1);
        let nla: u32 = hklm
            .open_subkey(r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp")
            .and_then(|k| k.get_value("UserAuthentication"))
            .unwrap_or(0);
        Some(RdpInfo {
            enabled: deny == 0,
            nla_required: nla == 1,
        })
    }

    fn pwstr(p: windows::core::PWSTR) -> String {
        if p.is_null() {
            String::new()
        } else {
            unsafe { p.to_string().unwrap_or_default() }
        }
    }

    /// Члены группы «Администраторы» (S-1-5-32-544) — имя группы зависит от
    /// языка ОС, поэтому находим его по SID.
    fn local_admins() -> Vec<String> {
        use windows::core::{PCWSTR, PWSTR};
        use windows::Win32::NetworkManagement::NetManagement::{
            NetApiBufferFree, NetLocalGroupGetMembers, LOCALGROUP_MEMBERS_INFO_2,
            MAX_PREFERRED_LENGTH,
        };
        use windows::Win32::Security::{
            CreateWellKnownSid, LookupAccountSidW, WinBuiltinAdministratorsSid, PSID,
            SECURITY_MAX_SID_SIZE, SID_NAME_USE,
        };

        unsafe {
            let mut sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
            let mut sid_len = sid.len() as u32;
            let psid = PSID(sid.as_mut_ptr().cast());
            if CreateWellKnownSid(WinBuiltinAdministratorsSid, None, Some(psid), &mut sid_len)
                .is_err()
            {
                return Vec::new();
            }
            let mut name = [0u16; 256];
            let mut name_len = name.len() as u32;
            let mut domain = [0u16; 256];
            let mut domain_len = domain.len() as u32;
            let mut use_ = SID_NAME_USE::default();
            if LookupAccountSidW(
                PCWSTR::null(),
                psid,
                Some(PWSTR(name.as_mut_ptr())),
                &mut name_len,
                Some(PWSTR(domain.as_mut_ptr())),
                &mut domain_len,
                &mut use_,
            )
            .is_err()
            {
                return Vec::new();
            }

            let mut buf: *mut u8 = std::ptr::null_mut();
            let mut read = 0u32;
            let mut total = 0u32;
            let rc = NetLocalGroupGetMembers(
                PCWSTR::null(),
                PCWSTR(name.as_ptr()),
                2,
                &mut buf,
                MAX_PREFERRED_LENGTH,
                &mut read,
                &mut total,
                None,
            );
            if rc != 0 || buf.is_null() {
                return Vec::new();
            }
            let items =
                std::slice::from_raw_parts(buf as *const LOCALGROUP_MEMBERS_INFO_2, read as usize);
            let mut out: Vec<String> = items
                .iter()
                .map(|m| pwstr(m.lgrmi2_domainandname))
                .filter(|s| !s.is_empty())
                .collect();
            NetApiBufferFree(Some(buf as *const _));
            out.sort();
            out
        }
    }

    /// Встроенный Administrator (RID 500) включён?
    fn builtin_admin_enabled() -> bool {
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Row {
            sid: Option<String>,
            disabled: Option<bool>,
        }
        wmi_query::<Row>(
            r"ROOT\CIMV2",
            "SELECT SID, Disabled FROM Win32_UserAccount WHERE LocalAccount = TRUE",
        )
        .unwrap_or_default()
        .iter()
        .any(|r| r.sid.as_deref().is_some_and(|s| s.ends_with("-500")) && r.disabled == Some(false))
    }

    /// Состояние профилей фаервола с учётом групповых политик
    /// (`INetFwPolicy2`), при ошибке — из реестра.
    fn firewall_profiles() -> Vec<FirewallProfile> {
        use windows::Win32::NetworkManagement::WindowsFirewall::{
            INetFwPolicy2, NetFwPolicy2, NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE,
            NET_FW_PROFILE2_PUBLIC,
        };
        use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};

        const PROFILES: [(&str, &str); 3] = [
            ("Domain", "DomainProfile"),
            ("Private", "StandardProfile"),
            ("Public", "PublicProfile"),
        ];

        crate::com_init();
        let via_com = unsafe {
            CoCreateInstance::<_, INetFwPolicy2>(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)
                .ok()
                .and_then(|p| {
                    [
                        NET_FW_PROFILE2_DOMAIN,
                        NET_FW_PROFILE2_PRIVATE,
                        NET_FW_PROFILE2_PUBLIC,
                    ]
                    .iter()
                    .zip(PROFILES)
                    .map(|(t, (name, _))| {
                        p.get_FirewallEnabled(*t).ok().map(|v| FirewallProfile {
                            name: name.into(),
                            enabled: v.as_bool(),
                        })
                    })
                    .collect::<Option<Vec<_>>>()
                })
        };
        if let Some(v) = via_com {
            return v;
        }

        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        PROFILES
            .iter()
            .filter_map(|(name, key)| {
                let k = hklm
                    .open_subkey(format!(
                        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{key}"
                    ))
                    .ok()?;
                let v: u32 = k.get_value("EnableFirewall").ok()?;
                Some(FirewallProfile {
                    name: name.to_string(),
                    enabled: v == 1,
                })
            })
            .collect()
    }

    /// Разрешающие входящие правила для программ: локальные и из
    /// групповых политик.
    fn firewall_inbound_allow() -> Vec<FirewallRule> {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let mut out = Vec::new();
        for path in [
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules",
            r"SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules",
        ] {
            let Ok(key) = hklm.open_subkey(path) else {
                continue;
            };
            for (_, value) in key.enum_values().flatten() {
                if let Some(rule) = parse_firewall_rule(&value.to_string()) {
                    out.push(rule);
                }
            }
        }
        out
    }

    pub fn defense_config() -> DefenseConfig {
        DefenseConfig {
            defender: defender_status(),
            exclusions: defender_exclusions(),
            allowed_threats: defender_allowed_threats(),
            rdp: rdp(),
            local_admins: local_admins(),
            builtin_admin_enabled: builtin_admin_enabled(),
            firewall_profiles: firewall_profiles(),
            av_products: security_center("AntiVirusProduct"),
            av_product_exes: av_product_exes(),
            firewall_products: security_center("FirewallProduct"),
            firewall_inbound_allow: firewall_inbound_allow(),
        }
    }

    /// Задания BITS всех пользователей (без прав — только свои).
    pub fn bits_jobs() -> Vec<BitsJob> {
        use windows::Win32::Networking::BackgroundIntelligentTransferService::{
            BackgroundCopyManager, IBackgroundCopyManager, BG_JOB_ENUM_ALL_USERS, BG_JOB_STATE,
        };
        use windows::Win32::System::Com::{CoCreateInstance, CoTaskMemFree, CLSCTX_LOCAL_SERVER};

        fn take(p: windows::core::PWSTR) -> String {
            let s = pwstr(p);
            unsafe { CoTaskMemFree(Some(p.0 as *const _)) };
            s
        }
        fn state(s: BG_JOB_STATE) -> &'static str {
            match s.0 {
                0 => "Queued",
                1 => "Connecting",
                2 => "Transferring",
                3 => "Suspended",
                4 => "Error",
                5 => "TransientError",
                6 => "Transferred",
                7 => "Acknowledged",
                8 => "Cancelled",
                _ => "Unknown",
            }
        }

        crate::com_init();
        let mut out = Vec::new();
        unsafe {
            let Ok(mgr) = CoCreateInstance::<_, IBackgroundCopyManager>(
                &BackgroundCopyManager,
                None,
                CLSCTX_LOCAL_SERVER,
            ) else {
                return out;
            };
            let Ok(jobs) = mgr
                .EnumJobs(BG_JOB_ENUM_ALL_USERS)
                .or_else(|_| mgr.EnumJobs(0))
            else {
                return out;
            };
            loop {
                let mut one = [None];
                let mut fetched = 0u32;
                if jobs.Next(&mut one, &mut fetched).is_err() || fetched == 0 {
                    break;
                }
                let Some(job) = one[0].take() else { break };
                let name = job.GetDisplayName().map(take).unwrap_or_default();
                let st = job.GetState().map(state).unwrap_or("Unknown");
                let mut files = Vec::new();
                if let Ok(en) = job.EnumFiles() {
                    loop {
                        let mut f = [None];
                        let mut got = 0u32;
                        if en.Next(&mut f, &mut got).is_err() || got == 0 {
                            break;
                        }
                        if let Some(file) = f[0].take() {
                            if let Ok(r) = file.GetRemoteName() {
                                files.push(take(r));
                            }
                        }
                    }
                }
                out.push(BitsJob {
                    name,
                    state: st.into(),
                    files,
                });
            }
        }
        out
    }
}

#[cfg(windows)]
pub use imp::{bits_jobs, defense_config, wmi_subscriptions};

#[cfg(not(windows))]
pub fn wmi_subscriptions() -> WmiSubscriptions {
    WmiSubscriptions::default()
}

#[cfg(not(windows))]
pub fn defense_config() -> DefenseConfig {
    DefenseConfig::default()
}

#[cfg(not(windows))]
pub fn bits_jobs() -> Vec<BitsJob> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewall_rule_parsing() {
        let r = parse_firewall_rule(
            r"v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Private|Profile=Public|App=C:\Users\u\Downloads\nc.exe|Name=nc|",
        )
        .unwrap();
        assert_eq!(r.name, "nc");
        assert_eq!(r.program, r"C:\Users\u\Downloads\nc.exe");
        assert_eq!(r.profile, "Private, Public");

        // Выключенное, исходящее, блокирующее и без программы — пропускаем
        for v in [
            r"v2.31|Action=Allow|Active=FALSE|Dir=In|App=C:\a.exe|Name=x|",
            r"v2.31|Action=Allow|Active=TRUE|Dir=Out|App=C:\a.exe|Name=x|",
            r"v2.31|Action=Block|Active=TRUE|Dir=In|App=C:\a.exe|Name=x|",
            r"v2.31|Action=Allow|Active=TRUE|Dir=In|LPort=80|Name=x|",
        ] {
            assert!(parse_firewall_rule(v).is_none(), "{v}");
        }
    }
}
