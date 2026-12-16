//! База сигнатур: правила YARA, собранные YARA-X.
//!
//! Каталог базы (по умолчанию `signatures\` рядом с exe):
//!
//! - `yara-forge.smk` — пакет YARA Forge, его кладёт `update-rules`;
//! - `custom\*.yar` — свои правила, подхватываются автоматически;
//! - `info.json` — откуда и когда скачан пакет;
//! - `compiled-<хэш>.smk` — скомпилированные правила. Сборка пяти тысяч
//!   правил занимает секунды, поэтому результат кэшируется и пересобирается,
//!   только если какой-то `.yar` новее кэша. В имени — хэш встроенных
//!   правил, чтобы новая версия smoky не взяла старый кэш.
//!
//! Пакет и кэш закодированы, чтобы на них не срабатывали антивирусы
//! (см. [`crate::store`]).

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const FORGE_FILE: &str = "yara-forge.smk";
/// Пакет в открытом виде от версий smoky до кодирования базы.
const LEGACY_FORGE_FILE: &str = "yara-forge.yar";
pub const INFO_FILE: &str = "info.json";
/// Встроенные правила (EICAR и т. п.): работают и без скачанной базы.
pub const BUILTIN: &str = include_str!("../../../rules/smoky.yar");
pub const BUILTIN_NAMESPACE: &str = "smoky";
pub const CUSTOM_DIR: &str = "custom";

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("{0}: {1}")]
    Io(PathBuf, std::io::Error),
    #[error("ни одно правило не собралось: {0}")]
    NoRules(String),
}

/// Откуда взят пакет YARA Forge.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DbInfo {
    pub package: String,
    /// Тег релиза YARA Forge (дата сборки пакета, например `20261129`).
    pub version: String,
    pub downloaded: Option<DateTime<Local>>,
    /// SHA-256 скачанного архива.
    pub sha256: String,
}

/// Итог компиляции одного файла правил.
#[derive(Debug, Clone, Serialize)]
pub struct SourceReport {
    pub file: String,
    /// Правил с ошибками — они пропущены, остальные из файла работают.
    pub errors: Vec<String>,
}

pub struct SignatureDb {
    pub rules: yara_x::Rules,
    pub info: Option<DbInfo>,
    /// Всего правил, включая встроенные.
    pub rule_count: usize,
    /// Базы нет — работают только встроенные правила.
    pub builtin_only: bool,
    /// Правила собраны заново (а не взяты из кэша).
    pub rebuilt: bool,
    pub sources: Vec<SourceReport>,
    /// Отпечаток исходников базы (и встроенных правил): меняется с любой
    /// правкой правил. Для кэша проверенных файлов.
    pub fingerprint: String,
}

/// Имя файла кэша для текущих встроенных правил.
pub fn compiled_file() -> String {
    use sha2::{Digest, Sha256};
    let mut d = Sha256::new();
    d.update(BUILTIN.as_bytes());
    for (name, text) in smoky_core::community::YARA {
        d.update(name.as_bytes());
        d.update([0]);
        d.update(text.as_bytes());
    }
    let h = hex::encode(d.finalize());
    format!("compiled-{}.smk", &h[..12])
}

/// Перевести базу от старых версий на закодированное хранение: открытый
/// `yara-forge.yar` кодируется, старые кэши `.yarc` удаляются.
pub fn migrate(dir: &Path) {
    let legacy = dir.join(LEGACY_FORGE_FILE);
    if legacy.is_file() {
        let forge = dir.join(FORGE_FILE);
        let moved = std::fs::read(&legacy)
            .and_then(|data| crate::store::write(&forge, &data))
            .is_ok();
        if moved {
            let _ = std::fs::remove_file(&legacy);
        }
    }
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with("compiled") && name.ends_with(".yarc") {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
}

/// SHA-256 от путей и содержимого всех исходников (по порядку).
fn sources_fingerprint(files: &[PathBuf]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(env!("CARGO_PKG_VERSION").as_bytes());
    for f in files {
        h.update(f.to_string_lossy().as_bytes());
        h.update([0]);
        match std::fs::read(f) {
            Ok(b) => {
                h.update((b.len() as u64).to_le_bytes());
                h.update(&b);
            }
            Err(_) => h.update(b"unreadable"),
        }
    }
    h.finalize().into()
}

/// Все `.yar`/`.yara` базы: пакет Forge и свои правила из `custom\`.
pub fn source_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let forge = dir.join(FORGE_FILE);
    if forge.is_file() {
        files.push(forge);
    }
    if let Ok(rd) = std::fs::read_dir(dir.join(CUSTOM_DIR)) {
        let mut custom: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.extension().and_then(|e| e.to_str()).is_some_and(|e| {
                    e.eq_ignore_ascii_case("yar") || e.eq_ignore_ascii_case("yara")
                })
            })
            .collect();
        custom.sort();
        files.extend(custom);
    }
    files
}

/// Проверка файла правил сообщества (для тестов в CI): собирается сам по
/// себе, у каждого правила в `meta` есть `author`, `description`,
/// `reference` и `score`. Возвращает имена правил.
pub fn check_community(name: &str, text: &str) -> Result<Vec<String>, String> {
    let mut c = yara_x::Compiler::new();
    c.relaxed_re_syntax(true);
    c.add_source(yara_x::SourceCode::from(text).with_origin(name))
        .map_err(|e| format!("{name}: {e}"))?;
    let rules = c.build();
    let mut names = Vec::new();
    for r in rules.iter() {
        let keys: Vec<&str> = r.metadata().map(|(k, _)| k).collect();
        if let Some(missing) = ["author", "description", "reference", "score"]
            .into_iter()
            .find(|k| !keys.contains(k))
        {
            return Err(format!("{name}: {}: no meta {missing}", r.identifier()));
        }
        names.push(r.identifier().to_string());
    }
    if names.is_empty() {
        return Err(format!("{name}: no rules"));
    }
    Ok(names)
}

/// Имя пространства имён для файла: правила из разных файлов не
/// конфликтуют по именам.
fn namespace(path: &Path) -> String {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("rules");
    stem.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

/// Собрать правила из файлов. Правило с ошибкой пропускается, остальные
/// правила того же файла остаются.
pub fn compile(files: &[PathBuf]) -> Result<(yara_x::Rules, Vec<SourceReport>), DbError> {
    let mut compiler = yara_x::Compiler::new();
    // Правила из открытых наборов иногда пишут регулярки в стиле
    // классической YARA — разрешаем такой синтаксис
    compiler.relaxed_re_syntax(true);
    compiler.new_namespace(BUILTIN_NAMESPACE);
    compiler
        .add_source(BUILTIN)
        .expect("встроенные правила собираются");
    // Правила сообщества (rules/community/yara): проверены тестами,
    // но правило с ошибкой не должно ломать остальные
    compiler.new_namespace(smoky_core::community::YARA_NAMESPACE);
    for (name, text) in smoky_core::community::YARA {
        let _ = compiler
            .add_source(yara_x::SourceCode::from(*text).with_origin(format!("community/{name}")));
    }
    let mut reports = Vec::new();
    for f in files {
        let bytes = crate::store::read(f).map_err(|e| DbError::Io(f.clone(), e))?;
        let text = String::from_utf8_lossy(&bytes);
        compiler.new_namespace(&namespace(f));
        let before = compiler.errors().len();
        let _ = compiler.add_source(
            yara_x::SourceCode::from(text.as_ref()).with_origin(f.display().to_string()),
        );
        let errors = compiler.errors()[before..]
            .iter()
            .map(|e| e.to_string().lines().next().unwrap_or_default().to_string())
            .collect();
        reports.push(SourceReport {
            file: f.display().to_string(),
            errors,
        });
    }
    let rules = compiler.build();
    let from_files = rules
        .iter()
        .filter(|r| {
            r.namespace() != BUILTIN_NAMESPACE
                && r.namespace() != smoky_core::community::YARA_NAMESPACE
        })
        .count();
    if !files.is_empty() && from_files == 0 {
        let first = reports
            .iter()
            .flat_map(|r| r.errors.first())
            .next()
            .cloned()
            .unwrap_or_else(|| "нет файлов правил".into());
        return Err(DbError::NoRules(first));
    }
    Ok((rules, reports))
}

impl SignatureDb {
    /// Загрузить базу из каталога: из кэша, если он свежий, иначе собрать
    /// заново и обновить кэш.
    pub fn load(dir: &Path) -> Result<Self, DbError> {
        Self::load_with(dir, true)
    }

    /// Собрать базу из исходников, не читая и не записывая кэш. Для
    /// процесса с правами администратора: скомпилированный кэш лежит в
    /// каталоге пользователя, и десериализовать его там, где его мог
    /// подменить процесс без прав, нельзя.
    pub fn load_uncached(dir: &Path) -> Result<Self, DbError> {
        Self::load_with(dir, false)
    }

    fn load_with(dir: &Path, use_cache: bool) -> Result<Self, DbError> {
        if use_cache {
            migrate(dir);
        }
        let files = source_files(dir);
        if files.is_empty() {
            let (rules, sources) = compile(&[])?;
            let rule_count = rules.iter().len();
            return Ok(Self {
                rules,
                info: None,
                rule_count,
                builtin_only: true,
                rebuilt: true,
                sources,
                fingerprint: compiled_file(),
            });
        }
        let info = std::fs::read_to_string(dir.join(INFO_FILE))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok());

        let cache = dir.join(compiled_file());
        // Свежесть кэша — по отпечатку содержимого и списка исходников, а не
        // по mtime: удалённый `custom\x.yar` или файл, скопированный со
        // старой датой, иначе не пересобрали бы кэш
        let key = sources_fingerprint(&files);
        if use_cache {
            if let Some(rules) = crate::store::read(&cache)
                .ok()
                .and_then(|b| b.strip_prefix(key.as_slice()).map(<[u8]>::to_vec))
                .and_then(|b| yara_x::Rules::deserialize(b).ok())
            {
                let rule_count = rules.iter().len();
                return Ok(Self {
                    rules,
                    info,
                    rule_count,
                    builtin_only: false,
                    rebuilt: false,
                    sources: Vec::new(),
                    fingerprint: format!("{}-{}", compiled_file(), hex::encode(key)),
                });
            }
        }

        let (rules, sources) = compile(&files)?;
        // Старые кэши от прошлых версий больше не нужны
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.starts_with("compiled") && e.path() != cache {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
        if use_cache {
            if let Ok(bytes) = rules.serialize() {
                // Кэш — только ускорение: не записался, и ладно
                let mut data = key.to_vec();
                data.extend_from_slice(&bytes);
                let _ = crate::store::write(&cache, &data);
            }
        }
        let rule_count = rules.iter().len();
        Ok(Self {
            rules,
            info,
            rule_count,
            builtin_only: false,
            rebuilt: true,
            sources,
            fingerprint: format!("{}-{}", compiled_file(), hex::encode(key)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn community_rules_are_valid_and_unique() {
        let builtin = check_community("smoky.yar", BUILTIN).unwrap();
        let mut seen: std::collections::HashSet<String> = builtin.into_iter().collect();
        for (name, text) in smoky_core::community::YARA {
            for rule in check_community(name, text).unwrap() {
                assert!(seen.insert(rule.clone()), "{name}: duplicate rule {rule}");
            }
        }
    }

    #[test]
    fn community_check_needs_meta() {
        let good = r#"rule Good { meta: author = "a" description = "d" reference = "https://github.com/digital-bombyx/smoky/issues/1" score = 80 condition: false }"#;
        assert_eq!(check_community("g.yar", good).unwrap(), ["Good"]);
        let no_ref =
            r#"rule NoRef { meta: author = "a" description = "d" score = 80 condition: false }"#;
        assert!(check_community("n.yar", no_ref)
            .unwrap_err()
            .contains("reference"));
        assert!(check_community("b.yar", "rule Broken { condition: nope }").is_err());
        assert!(check_community("e.yar", "// nothing").is_err());
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("smoky-sig-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join(CUSTOM_DIR)).unwrap();
        d
    }

    #[test]
    fn builtin_detects_eicar() {
        // Собираем строку по частям, чтобы исходник не был тестовым файлом
        let eicar = [
            "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
            "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
        ]
        .concat();
        let (rules, _) = compile(&[]).unwrap();
        let mut scanner = yara_x::Scanner::new(&rules);
        let hits: Vec<_> = scanner
            .scan(eicar.as_bytes())
            .unwrap()
            .matching_rules()
            .map(|r| r.identifier().to_string())
            .collect();
        assert_eq!(hits, ["EICAR_Test_File"]);
        let mut padded = b"xx".to_vec();
        padded.extend_from_slice(eicar.as_bytes());
        assert_eq!(scanner.scan(&padded).unwrap().matching_rules().count(), 0);
    }

    #[test]
    fn no_db_uses_builtin() {
        let d = tmp("missing");
        let db = SignatureDb::load(&d).unwrap();
        assert!(db.builtin_only);
        assert!(db.rule_count >= 1);
    }

    #[test]
    fn bad_rule_skipped_good_kept_and_cached() {
        let d = tmp("cache");
        std::fs::write(
            d.join(FORGE_FILE),
            "rule good { strings: $a = \"EVIL\" condition: $a }\nrule bad { condition: nonexistent_ident }\nrule good2 { condition: true }\n",
        )
        .unwrap();
        std::fs::write(
            d.join(CUSTOM_DIR).join("my rules.yar"),
            "rule good { condition: false }",
        )
        .unwrap();

        let db = SignatureDb::load(&d).unwrap();
        assert!(db.rebuilt);
        assert_eq!(db.sources[0].errors.len(), 1, "{:?}", db.sources);
        // good и good2 из Forge + good из custom в своём пространстве имён
        // + встроенные
        let builtin = SignatureDb::load(&tmp("b")).unwrap().rule_count;
        assert_eq!(db.rule_count, 3 + builtin);
        assert!(d.join(compiled_file()).is_file());

        let again = SignatureDb::load(&d).unwrap();
        assert!(!again.rebuilt);
        assert_eq!(again.rule_count, 3 + builtin);
    }

    #[test]
    fn cache_rebuilt_after_rule_file_removed() {
        let d = tmp("removed");
        std::fs::write(d.join(FORGE_FILE), "rule a { condition: true }").unwrap();
        let extra = d.join(CUSTOM_DIR).join("x.yar");
        std::fs::write(&extra, "rule x { condition: true }").unwrap();
        let first = SignatureDb::load(&d).unwrap();
        assert!(first.rules.iter().any(|r| r.identifier() == "x"));
        // Кэш новее всех исходников, но файл удалили — правило пропадает
        std::fs::remove_file(&extra).unwrap();
        let again = SignatureDb::load(&d).unwrap();
        assert!(again.rebuilt);
        assert!(!again.rules.iter().any(|r| r.identifier() == "x"));
    }

    #[test]
    fn uncached_load_ignores_cache() {
        let d = tmp("uncached");
        std::fs::write(d.join(FORGE_FILE), "rule a { condition: true }").unwrap();
        SignatureDb::load(&d).unwrap();
        let db = SignatureDb::load_uncached(&d).unwrap();
        assert!(db.rebuilt);
    }

    #[test]
    fn legacy_plain_db_is_encoded() {
        let d = tmp("legacy");
        let rule = "rule legacy { strings: $a = \"eval($_POST\" condition: $a }";
        std::fs::write(d.join(LEGACY_FORGE_FILE), rule).unwrap();
        std::fs::write(d.join("compiled-000000000000.yarc"), b"old").unwrap();

        let db = SignatureDb::load(&d).unwrap();
        assert!(!db.builtin_only);
        assert!(!d.join(LEGACY_FORGE_FILE).exists());
        assert!(!d.join("compiled-000000000000.yarc").exists());
        // Ни в пакете, ни в кэше нет открытого текста правил
        for f in [FORGE_FILE.to_string(), compiled_file()] {
            let raw = std::fs::read(d.join(&f)).unwrap();
            assert!(!raw.windows(10).any(|w| w == b"eval($_POS"), "{f}");
        }
        assert!(db.rules.iter().any(|r| r.identifier() == "legacy"));
    }
}
