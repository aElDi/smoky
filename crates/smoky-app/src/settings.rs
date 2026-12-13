//! Настройки smoky: `settings.json` в каталоге данных.
//!
//! Ключи сервисов репутации в Windows шифруются DPAPI (привязка к
//! пользователю Windows): в файле они хранятся как `dpapi:<hex>`. На другой
//! машине или под другим пользователем расшифровать их нельзя — тогда ключ
//! считается незаданным. Старые ключи открытым текстом читаются и при
//! следующем сохранении шифруются.

use serde::{Deserialize, Serialize};
use smoky_scanner::reputation::Keys;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Settings {
    /// Ключи MalwareBazaar и VirusTotal.
    #[serde(default)]
    pub reputation: Keys,
    /// Проверять хэши найденного сразу после проверки файлов.
    #[serde(default)]
    pub auto_lookup: bool,
    /// ClamAV как второй движок проверки файлов.
    #[serde(default)]
    pub clamav: ClamSettings,
    /// Чему пользователь доверяет: такие находки не показываются, а файлы
    /// не уходят в карантин.
    #[serde(default)]
    pub trusted: Vec<Trusted>,
    /// Сеть: прокси для загрузок.
    #[serde(default)]
    pub network: NetworkSettings,
    /// Проверка новой версии smoky.
    #[serde(default)]
    pub updates: UpdateSettings,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateSettings {
    /// Раз в сутки спрашивать GitHub о новой версии. Включено по умолчанию.
    #[serde(default = "enabled")]
    pub auto_check: bool,
}

impl Default for UpdateSettings {
    fn default() -> Self {
        Self { auto_check: true }
    }
}

fn enabled() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkSettings {
    /// Прокси для всех загрузок smoky (база YARA Forge, база ClamAV,
    /// проверка хэшей): `http://127.0.0.1:10808`, `socks5://…`. Пусто —
    /// системный прокси Windows.
    #[serde(default)]
    pub proxy: String,
}

/// Исключение. `key` — `sha256:<хэш>` для файла или `finding:<отпечаток>`
/// для находки триажа; `label` — что показать пользователю.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Trusted {
    pub key: String,
    #[serde(default)]
    pub label: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClamSettings {
    #[serde(default)]
    pub enabled: bool,
    /// Путь к `clamscan.exe` или его папке; пусто — искать самим.
    #[serde(default)]
    pub path: String,
    /// Проверять базой ClamAV из комплекта встроенным движком smoky, а не
    /// `clamd`: быстрее и без отдельного процесса, но только часть
    /// сигнатур (хэши, хэши секций PE, байтовые шаблоны).
    #[serde(default)]
    pub builtin: bool,
}

pub fn file() -> PathBuf {
    crate::paths::data_dir().join("settings.json")
}

impl Settings {
    /// Прочитать настройки; нет файла или он битый — по умолчанию.
    ///
    /// Битый файл не затирается молча при следующем сохранении: его копия
    /// остаётся рядом как `settings.json.broken`.
    pub fn load_from(path: &Path) -> Self {
        let Ok(text) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        let mut s: Self = match serde_json::from_str(text.trim_start_matches('\u{feff}')) {
            Ok(s) => s,
            Err(_) => {
                let _ = std::fs::copy(path, path.with_extension("json.broken"));
                return Self::default();
            }
        };
        s.reputation.malwarebazaar = unprotect(&s.reputation.malwarebazaar);
        s.reputation.virustotal = unprotect(&s.reputation.virustotal);
        s
    }

    /// SHA-256 доверенных файлов.
    pub fn trusted_sha256(&self) -> Vec<String> {
        self.trusted
            .iter()
            .filter_map(|t| t.key.strip_prefix("sha256:"))
            .map(str::to_lowercase)
            .collect()
    }

    /// Прочитать настройки и применить сетевые (прокси для загрузок).
    pub fn load() -> Self {
        let s = Self::load_from(&file());
        s.apply();
        s
    }

    /// Применить настройки, которые действуют на весь процесс: прокси.
    pub fn apply(&self) {
        smoky_scanner::update::set_proxy(&self.network.proxy);
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut disk = self.clone();
        disk.reputation.malwarebazaar = protect(&self.reputation.malwarebazaar);
        disk.reputation.virustotal = protect(&self.reputation.virustotal);
        let text = serde_json::to_string_pretty(&disk).expect("serializable");
        // Атомарно: оборванная запись не оставит битый файл
        smoky_scanner::store::write_atomic(path, text.as_bytes())
    }

    pub fn save(&self) -> std::io::Result<()> {
        self.save_to(&file())?;
        self.apply();
        Ok(())
    }
}

const DPAPI: &str = "dpapi:";

/// Зашифровать ключ для файла настроек (в Windows — DPAPI).
fn protect(key: &str) -> String {
    if key.is_empty() {
        return String::new();
    }
    match dpapi::protect(key.as_bytes()) {
        Some(blob) => format!("{DPAPI}{}", hex::encode(blob)),
        None => key.to_string(),
    }
}

/// Расшифровать ключ из файла настроек; не вышло — пустой ключ.
fn unprotect(stored: &str) -> String {
    let Some(h) = stored.strip_prefix(DPAPI) else {
        return stored.to_string();
    };
    hex::decode(h)
        .ok()
        .and_then(|b| dpapi::unprotect(&b))
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default()
}

#[cfg(windows)]
mod dpapi {
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    fn run(data: &[u8], encrypt: bool) -> Option<Vec<u8>> {
        let input = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(data.len()).ok()?,
            pbData: data.as_ptr().cast_mut(),
        };
        let mut out = CRYPT_INTEGER_BLOB::default();
        // SAFETY: входной буфер жив до конца вызова; выходной освобождаем
        // LocalFree, как требует документация
        unsafe {
            let res = if encrypt {
                CryptProtectData(
                    &input,
                    None,
                    None,
                    None,
                    None,
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut out,
                )
            } else {
                CryptUnprotectData(
                    &input,
                    None,
                    None,
                    None,
                    None,
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut out,
                )
            };
            res.ok()?;
            let bytes = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
            let _ = LocalFree(Some(HLOCAL(out.pbData.cast())));
            Some(bytes)
        }
    }

    pub fn protect(data: &[u8]) -> Option<Vec<u8>> {
        run(data, true)
    }

    pub fn unprotect(data: &[u8]) -> Option<Vec<u8>> {
        run(data, false)
    }
}

/// Не в Windows шифровать нечем: ключи хранятся как есть.
#[cfg(not(windows))]
mod dpapi {
    pub fn protect(_: &[u8]) -> Option<Vec<u8>> {
        None
    }

    pub fn unprotect(_: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_defaults() {
        let d = std::env::temp_dir().join(format!("smoky-settings-{}", std::process::id()));
        let p = d.join("settings.json");
        assert!(!Settings::load_from(&p).auto_lookup);
        let s = Settings {
            reputation: Keys {
                malwarebazaar: "mb".into(),
                virustotal: String::new(),
            },
            auto_lookup: true,
            ..Default::default()
        };
        s.save_to(&p).unwrap();
        let back = Settings::load_from(&p);
        assert!(back.auto_lookup);
        assert_eq!(back.reputation.malwarebazaar, "mb");
        std::fs::write(&p, "{ broken").unwrap();
        assert!(!Settings::load_from(&p).auto_lookup);
        assert!(d.join("settings.json.broken").is_file());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn update_check_is_on_by_default() {
        assert!(Settings::default().updates.auto_check);
        // Старый settings.json без раздела updates и раздел без ключа
        let s: Settings = serde_json::from_str("{}").unwrap();
        assert!(s.updates.auto_check);
        let s: Settings = serde_json::from_str(r#"{"updates":{}}"#).unwrap();
        assert!(s.updates.auto_check);
        let s: Settings = serde_json::from_str(r#"{"updates":{"auto_check":false}}"#).unwrap();
        assert!(!s.updates.auto_check);
    }

    #[test]
    fn trusted_hashes_and_unreadable_dpapi() {
        let s = Settings {
            trusted: vec![
                Trusted {
                    key: "sha256:ABC".into(),
                    label: "x".into(),
                },
                Trusted {
                    key: "finding:y".into(),
                    label: "y".into(),
                },
            ],
            ..Default::default()
        };
        assert_eq!(s.trusted_sha256(), vec!["abc".to_string()]);
        // Ключ, который нельзя расшифровать, считается незаданным
        assert_eq!(unprotect("dpapi:zz"), "");
        assert_eq!(unprotect("plain"), "plain");
    }
}
