//! Правила сообщества (`rules/community/`): свои правила YARA и Sigma на
//! пропуски и список ложных срабатываний скачанных пакетов, о которых
//! сообщили пользователи. Всё встроено в бинарник и меняется только с
//! релизом smoky.

use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

include!(concat!(env!("OUT_DIR"), "/community.rs"));

/// Текст `false-positives.toml`.
pub const FALSE_POSITIVES: &str = include_str!("../../../rules/community/false-positives.toml");

/// Пространство имён YARA для правил сообщества.
pub const YARA_NAMESPACE: &str = "community";
/// Префикс имён файлов Sigma для правил сообщества.
pub const SIGMA_PREFIX: &str = "community/";

/// Ложное срабатывание правила YARA (или сигнатуры ClamAV).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct YaraFp {
    pub rule: String,
    /// Только для этих файлов; пусто — везде.
    #[serde(default)]
    pub sha256: Vec<String>,
    pub issue: u32,
    pub reason: String,
}

/// Ложное срабатывание правила Sigma: правило не загружается.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigmaFp {
    pub id: String,
    pub issue: u32,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FalsePositives {
    #[serde(default)]
    pub yara: Vec<YaraFp>,
    #[serde(default)]
    pub sigma: Vec<SigmaFp>,
}

/// Совпадение, убранное как известное ложное срабатывание.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Suppressed {
    pub path: String,
    pub rule: String,
    pub issue: u32,
}

impl FalsePositives {
    pub fn parse(text: &str) -> Result<Self, String> {
        let fp: Self = toml::from_str(text).map_err(|e| e.to_string())?;
        fp.validate()?;
        Ok(fp)
    }

    /// Встроенный список. Его проверяют тесты, так что ошибка здесь — только
    /// при сборке из правленых исходников без тестов: тогда список пуст.
    pub fn builtin() -> &'static Self {
        static FP: LazyLock<FalsePositives> =
            LazyLock::new(|| FalsePositives::parse(FALSE_POSITIVES).unwrap_or_default());
        &FP
    }

    pub fn validate(&self) -> Result<(), String> {
        for y in &self.yara {
            if y.rule.trim().is_empty() {
                return Err("[[yara]]: empty rule".into());
            }
            if y.issue == 0 || y.reason.trim().is_empty() {
                return Err(format!(
                    "[[yara]] {}: issue and reason are required",
                    y.rule
                ));
            }
            if let Some(h) = y
                .sha256
                .iter()
                .find(|h| h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(format!("[[yara]] {}: bad sha256 {h}", y.rule));
            }
        }
        for s in &self.sigma {
            if s.id.trim().is_empty() {
                return Err("[[sigma]]: empty id".into());
            }
            if s.issue == 0 || s.reason.trim().is_empty() {
                return Err(format!("[[sigma]] {}: issue and reason are required", s.id));
            }
        }
        Ok(())
    }

    /// Есть ли записи для правила (тогда нужен хэш файла).
    pub fn mentions(&self, rule: &str) -> bool {
        self.yara.iter().any(|y| y.rule == rule)
    }

    /// Issue, по которому совпадение `rule` на файле `sha256` — ложное.
    /// `sha256` пустой (память процесса, хэш не посчитан) — подходят только
    /// записи без хэшей.
    pub fn yara_issue(&self, rule: &str, sha256: &str) -> Option<u32> {
        self.yara
            .iter()
            .find(|y| {
                y.rule == rule
                    && (y.sha256.is_empty()
                        || (!sha256.is_empty()
                            && y.sha256.iter().any(|h| h.eq_ignore_ascii_case(sha256))))
            })
            .map(|y| y.issue)
    }

    /// id правил Sigma, которые не загружать.
    pub fn sigma_ids(&self) -> impl Iterator<Item = &str> {
        self.sigma.iter().map(|s| s.id.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: &str = "a3f1c0d2e4b5a6978899aabbccddeeff00112233445566778899aabbccddeeff";

    #[test]
    fn builtin_list_is_valid() {
        FalsePositives::parse(FALSE_POSITIVES).unwrap();
    }

    #[test]
    fn yara_by_rule_and_hash() {
        let fp = FalsePositives::parse(&format!(
            r#"
[[yara]]
rule = "Everywhere"
issue = 1
reason = "noisy"

[[yara]]
rule = "OneFile"
sha256 = ["{}"]
issue = 2
reason = "clean installer"
"#,
            H.to_uppercase()
        ))
        .unwrap();
        assert!(fp.mentions("OneFile"));
        assert!(!fp.mentions("Other"));
        assert_eq!(fp.yara_issue("Everywhere", ""), Some(1));
        assert_eq!(fp.yara_issue("OneFile", H), Some(2));
        assert_eq!(fp.yara_issue("OneFile", &H.replace('a', "b")), None);
        assert_eq!(fp.yara_issue("OneFile", ""), None);
        assert_eq!(fp.yara_issue("Other", H), None);
    }

    #[test]
    fn entries_need_issue_reason_and_good_hashes() {
        for bad in [
            "[[yara]]\nrule = \"x\"\nissue = 1\nreason = \"\"",
            "[[yara]]\nrule = \"x\"\nissue = 0\nreason = \"r\"",
            "[[yara]]\nrule = \"x\"\nsha256 = [\"abc\"]\nissue = 1\nreason = \"r\"",
            "[[sigma]]\nid = \"x\"\nreason = \"r\"",
            "[[sigma]]\nid = \"x\"\nissue = 1\nreason = \"r\"\nfilter = \"y\"",
        ] {
            assert!(FalsePositives::parse(bad).is_err(), "{bad}");
        }
        let ok = FalsePositives::parse("[[sigma]]\nid = \"x\"\nissue = 3\nreason = \"r\"").unwrap();
        assert_eq!(ok.sigma_ids().collect::<Vec<_>>(), ["x"]);
    }
}
