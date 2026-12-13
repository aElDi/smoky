//! Снимок системы: «сырые» данные, которые собирают коллекторы
//! (`smoky-collectors`) и разбирает анализ (`smoky-analysis`).
//! Только данные, без логики — так анализ тестируется на любой ОС.

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};

pub use crate::lnk::Shortcut;
pub use crate::motw::ZoneInfo;

/// Процесс. Имя — как в Win32_Process.Name, с расширением (`svchost.exe`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,
    pub exe: Option<String>,
    pub cmdline: String,
    pub owner: Option<String>,
    /// Время запуска, секунды Unix (0 — неизвестно). Нужно, чтобы не
    /// принять за родителя процесс с переиспользованным PID.
    #[serde(default)]
    pub start_time: u64,
}

impl ProcessInfo {
    /// Имя без расширения в нижнем регистре (`svchost`).
    pub fn base_name(&self) -> String {
        let lower = self.name.to_lowercase();
        match lower.rsplit_once('.') {
            Some((stem, _)) if !stem.is_empty() => stem.to_string(),
            _ => lower,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TcpState {
    Listen,
    Established,
    Other,
}

/// TCP-соединение (только Listen и Established, как в IRScout).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Connection {
    pub pid: u32,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: TcpState,
}

/// Запись автозапуска из Run/RunOnce.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AutorunEntry {
    /// Ключ: `HKLM\…`, `HKCU\…` (проверяемый пользователь) или
    /// `HKU\S-1-5-21-…\…` (другой пользователь, вошедший в систему).
    pub key: String,
    pub name: String,
    pub value: String,
    /// Когда ключ последний раз менялся (у реестра время есть только у
    /// ключа, не у значения).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified: Option<DateTime<Local>>,
    /// Пометка «скачано из интернета» у запускаемого файла.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<ZoneInfo>,
}

/// Включённая задача планировщика (не из \Microsoft\Windows\).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScheduledTask {
    pub name: String,
    /// Папка задачи, например `\` или `\Mozilla\`
    pub path: String,
    /// Исполняемые файлы действий Exec через `; ` (как Actions.Execute)
    pub actions: String,
    /// Аргументы действий через `; `
    pub arguments: String,
    /// Типы триггеров через `; `
    pub triggers: String,
}

/// Запись DNS-кэша (только успешные ответы с TTL > 0).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsEntry {
    /// Ключ кэша — запрошенное имя
    pub entry: String,
    /// Имя записи (может отличаться при CNAME)
    pub name: String,
    pub data: String,
    pub ttl: u32,
}

/// Файл Prefetch: какой exe и когда запускался.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrefetchEntry {
    pub name: String,
    pub exe_name: String,
    pub last_write: DateTime<Local>,
    pub size_bytes: u64,
}

/// Winlogon Shell / Userinit.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WinlogonInfo {
    pub shell: String,
    pub userinit: String,
    /// `Shell` из HKCU (переопределяет системный для пользователя).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user_shell: String,
}

/// IFEO: отладчик, назначенный программе.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IfeoEntry {
    pub target: String,
    /// Отладчик; для `VerifierDlls` — список DLL, для `SilentProcessExit`
    /// — `MonitorProcess`.
    pub debugger: String,
    /// Откуда запись: пусто — `Debugger`, `SilentProcessExit`,
    /// `VerifierDlls`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    /// Для `SilentProcessExit`: в IFEO выставлен `GlobalFlag` 0x200 —
    /// монитор действительно запускается.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub active: bool,
}

/// Файл в папке автозагрузки.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StartupItem {
    pub folder: String,
    pub name: String,
    /// Расширение в нижнем регистре с точкой: `.lnk`
    pub extension: String,
    pub last_write: Option<DateTime<Local>>,
    /// Для `.lnk`: читаемые строки ярлыка (цель, аргументы) — без
    /// разбора формата, для эвристик.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub link_strings: String,
    /// Для `.lnk`: разобранный ярлык.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<Shortcut>,
    /// Пометка «скачано из интернета» у самого файла.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<ZoneInfo>,
    /// Для `.lnk`: пометка у файла, на который ведёт ярлык.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_zone: Option<ZoneInfo>,
}

/// Файл профиля PowerShell.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PsProfile {
    pub path: String,
    pub size_bytes: u64,
    pub last_write: Option<DateTime<Local>>,
}

/// COM-объект, зарегистрированный для пользователя (HKCU\Software\Classes\CLSID).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComEntry {
    pub clsid: String,
    pub dll: String,
}

/// Расширенные точки закрепления (аналог `Get-IRExtendedPersistence`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExtendedPersistence {
    pub winlogon: Option<WinlogonInfo>,
    pub ifeo: Vec<IfeoEntry>,
    pub startup: Vec<StartupItem>,
    pub ps_profiles: Vec<PsProfile>,
    pub com: Vec<ComEntry>,
}

/// Служба Windows.
/// WMI-подписка: фильтр событий (`__EventFilter`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WmiFilter {
    pub name: String,
    pub query: String,
    pub query_language: String,
}

/// WMI-потребитель: что выполняется при срабатывании фильтра.
/// `kind` — класс (`CommandLineEventConsumer`, `ActiveScriptEventConsumer`),
/// `command` — командная строка или текст скрипта.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WmiConsumer {
    pub name: String,
    pub kind: String,
    pub command: String,
}

/// Связка фильтра и потребителя (`__FilterToConsumerBinding`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WmiBinding {
    pub filter: String,
    pub consumer: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WmiSubscriptions {
    pub filters: Vec<WmiFilter>,
    pub consumers: Vec<WmiConsumer>,
    pub bindings: Vec<WmiBinding>,
}

/// Состояние Microsoft Defender (`MSFT_MpComputerStatus`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DefenderStatus {
    pub antivirus_enabled: bool,
    pub realtime_enabled: bool,
    pub tamper_protected: bool,
    /// Возраст антивирусных баз в днях.
    pub signature_age_days: Option<u32>,
}

/// Исключения Defender (`MSFT_MpPreference`). Читаются только с правами
/// администратора.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DefenderExclusions {
    pub paths: Vec<String>,
    pub processes: Vec<String>,
    pub extensions: Vec<String>,
}

impl DefenderExclusions {
    pub fn total(&self) -> usize {
        self.paths.len() + self.processes.len() + self.extensions.len()
    }
}

/// Угроза, для которой Defender настроен «разрешать»
/// (`ThreatIDDefaultAction` = 6). Так ведёт себя кнопка «Разрешить на
/// устройстве», и так же это делает вредонос с правами администратора.
/// Разрешается не файл, а всё, что Defender опознает этой угрозой.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DefenderAllowedThreat {
    pub id: String,
    /// Имя из `MSFT_MpThreat`, пусто, если Defender его не отдал.
    pub name: String,
    /// `local` — настройка Defender, `policy` — групповая политика.
    pub source: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RdpInfo {
    pub enabled: bool,
    pub nla_required: bool,
}

/// Профиль Windows Firewall (Domain / Private / Public).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FirewallProfile {
    pub name: String,
    pub enabled: bool,
}

/// Включённое правило фаервола, разрешающее входящие для программы.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FirewallRule {
    pub name: String,
    pub program: String,
    pub profile: String,
}

/// Конфигурация защиты: Defender, RDP, администраторы, фаервол.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DefenseConfig {
    /// `None` — Defender не ответил (выключен, заменён или нет WMI-класса).
    pub defender: Option<DefenderStatus>,
    /// `None` — исключения не прочитать (нет прав или нет Defender).
    pub exclusions: Option<DefenderExclusions>,
    /// Разрешённые угрозы. Раздел реестра читается и без прав.
    #[serde(default)]
    pub allowed_threats: Vec<DefenderAllowedThreat>,
    pub rdp: Option<RdpInfo>,
    /// Члены группы локальных администраторов (`DOMAIN\name`).
    pub local_admins: Vec<String>,
    /// Встроенная учётная запись Administrator (RID 500) включена.
    pub builtin_admin_enabled: bool,
    pub firewall_profiles: Vec<FirewallProfile>,
    /// Антивирусы и фаерволы, зарегистрированные в Центре безопасности.
    pub av_products: Vec<String>,
    /// `pathToSignedProductExe` сторонних антивирусов (не Defender): по
    /// ним проверяем, что регистрация не поддельная (defendnot и т.п.).
    #[serde(default)]
    pub av_product_exes: Vec<String>,
    pub firewall_products: Vec<String>,
    /// Включённые правила, разрешающие входящие для конкретной программы.
    pub firewall_inbound_allow: Vec<FirewallRule>,
}

/// Событие журнала Windows: ID, время и поля `EventData`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub id: u32,
    pub time: Option<DateTime<Local>>,
    pub data: std::collections::BTreeMap<String, String>,
}

/// Задание BITS (`Get-BitsTransfer -AllUsers`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BitsJob {
    pub name: String,
    pub state: String,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceInfo {
    pub name: String,
    pub display_name: String,
    pub path_name: String,
    pub start_name: String,
    pub start_mode: String,
    pub state: String,
}

/// Результат проверки Authenticode-подписи.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureInfo {
    /// `Valid`, `NotSigned`, `Invalid`, `FileNotFound`, `Error`
    pub status: String,
    pub signer: String,
    pub trusted: bool,
}

impl SignatureInfo {
    pub fn not_found() -> Self {
        Self {
            status: "FileNotFound".into(),
            signer: String::new(),
            trusted: false,
        }
    }
}

/// Пути окружения, нужные анализу (временные каталоги и т.п.).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EnvPaths {
    /// `C:\Windows`
    pub system_root: String,
    /// `C:\Program Files`
    pub program_files: String,
    /// TEMP, TMP, %SystemRoot%\Temp, PUBLIC, AppData\Local\Temp, AppData\Roaming
    pub temp_roots: Vec<String>,
}

/// Расширение браузера в одном профиле.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BrowserExtension {
    /// `Chrome`, `Edge`, `Brave`, `Vivaldi`, `Yandex`, `Firefox`
    pub browser: String,
    /// Папка пользователя Windows (`C:\Users\<user>`): имя.
    pub user: String,
    /// Профиль браузера (`Default`, `Profile 1`, папка профиля Firefox).
    pub profile: String,
    pub id: String,
    pub name: String,
    pub version: String,
    /// Откуда установлено: `store`, `unpacked` (режим разработчика),
    /// `policy`, `external`, `sideloaded` (без адреса магазина).
    pub source: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub update_url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
    /// Сайты, к которым есть доступ (host permissions и content scripts).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    pub enabled: bool,
    /// Firefox: подписано Mozilla. У Chromium — `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed: Option<bool>,
}

/// Принудительная установка расширения групповой политикой.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExtensionPolicy {
    pub browser: String,
    /// Ключ реестра, где нашлась запись.
    pub key: String,
    /// Id расширения (у Firefox — пусто, только адрес).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    /// Адрес обновления или установки.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BrowserExtensions {
    pub extensions: Vec<BrowserExtension>,
    pub policies: Vec<ExtensionPolicy>,
}

/// Чужой процесс держит открытым файл с паролями или cookies браузера.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BrowserFileHolder {
    pub browser: String,
    pub file: String,
    pub pid: u32,
    /// Имя приложения от Restart Manager (если процесса нет в снимке).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub app: String,
}

/// Загруженный драйвер ядра.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DriverInfo {
    pub name: String,
    pub path: String,
    /// SHA-256 файла; пусто — файл не прочитать.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
}

/// Всё, что собрали коллекторы за один проход.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemSnapshot {
    /// Время сбора: от него считаются окна вроде «за последние 24 ч»
    pub collected_at: Option<DateTime<Local>>,
    /// Снимок собран с правами администратора.
    pub is_admin: bool,
    pub self_pid: u32,
    pub parent_pid: Option<u32>,
    pub env: EnvPaths,
    pub processes: Vec<ProcessInfo>,
    pub connections: Vec<Connection>,
    pub autoruns: Vec<AutorunEntry>,
    pub tasks: Vec<ScheduledTask>,
    pub services: Vec<ServiceInfo>,
    pub dns: Vec<DnsEntry>,
    pub prefetch: Vec<PrefetchEntry>,
    /// Имена именованных каналов (без `\\.\pipe\`)
    pub pipes: Vec<String>,
    pub persistence: ExtendedPersistence,
    pub wmi: WmiSubscriptions,
    pub bits: Vec<BitsJob>,
    /// `None` — журнал безопасности не прочитать (нужны права администратора).
    pub events: Option<Vec<SecurityEvent>>,
    pub defense: DefenseConfig,
    /// Расширения браузеров всех профилей.
    #[serde(default)]
    pub browser_extensions: BrowserExtensions,
    /// Загруженные драйверы ядра.
    #[serde(default)]
    pub drivers: Vec<DriverInfo>,
    /// Кто держит открытыми файлы паролей и cookies браузеров.
    #[serde(default)]
    pub browser_file_holders: Vec<BrowserFileHolder>,
    /// Подключённые съёмные диски (флешки) и что лежит в их корне.
    #[serde(default)]
    pub removable: Vec<RemovableDrive>,
}

/// `autorun.inf` в корне съёмного диска.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutorunInf {
    /// `open=` и `shellexecute=` из `[autorun]`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<String>,
    /// Пункты контекстного меню `shell\…\command=` (подмена «Открыть»).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shell_commands: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub icon: String,
}

/// Ярлык в корне съёмного диска.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DriveShortcut {
    pub name: String,
    /// `None` — файл не разобрался как ярлык.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<Shortcut>,
}

/// Съёмный диск: корень, метка тома и подозрительное содержимое корня.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RemovableDrive {
    /// `E:\`
    pub root: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autorun: Option<AutorunInf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shortcuts: Vec<DriveShortcut>,
    /// Скрытые (или системные) папки и файлы в корне.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hidden: Vec<String>,
    /// Исполняемые файлы и скрипты в корне.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub executables: Vec<String>,
    /// Корень не прочитан (нет носителя, нет доступа).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_name() {
        let p = ProcessInfo {
            name: "SvcHost.EXE".into(),
            ..Default::default()
        };
        assert_eq!(p.base_name(), "svchost");
        let p = ProcessInfo {
            name: "System".into(),
            ..Default::default()
        };
        assert_eq!(p.base_name(), "system");
    }
}
