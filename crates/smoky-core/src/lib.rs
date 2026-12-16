//! Общие типы smoky: находки (`Finding`), правила детектирования
//! (`Rules`), снимок системы (`snapshot`) и вспомогательные функции.
//!
//! Крейт не зависит от Windows: всё, что здесь есть, собирается и
//! тестируется на любой ОС. Сбор данных живёт в `smoky-collectors`,
//! анализ — в `smoky-analysis`.

pub mod community;
pub mod entropy;
pub mod filename;
pub mod finding;
pub mod ioc;
pub mod lnk;
pub mod motw;
pub mod redact;
pub mod rules;
pub mod snapshot;

pub use finding::{Finding, Report, Severity};
pub use rules::Rules;

/// Версия smoky (из Cargo.toml рабочего пространства).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
