//! Sigma-правила для журналов событий Windows.
//!
//! - [`convert`] — перевод Sigma YAML в правила tau-engine (перенесён из Chainsaw);
//! - [`mapping`] — какие журналы и ID событий нужны правилу по его `logsource`;
//! - [`Event`] — событие журнала, которое проверяют правила;
//! - [`Engine`] — загруженный пакет правил: план чтения журналов и проверка событий.

pub mod convert;
pub mod correlate;
mod engine;
mod event;
pub mod mapping;
mod scan;

pub use convert::LogSource;
pub use correlate::{Correlation, CorrelationHits, CorrelationMatch};
pub use engine::{Engine, Level, SigmaRule, SkipReason, Skipped};
pub use event::Event;
pub use scan::{
    ChannelStat, ChannelStatus, Hits, LoggingConfig, RuleHits, ScanResult, KEEP_EVENTS_PER_RULE,
};
