//! Файловый сканер smoky: сигнатуры YARA-X из пакетов YARA Forge и своих
//! правил, SHA-256, проверка подписи найденного и карантин.
//!
//! Сканер не зависит от Windows: подпись файла приходит снаружи через
//! [`smoky_analysis::FileInspector`], поэтому тесты идут на любой ОС.

pub mod app_update;
pub mod archive;
pub mod cache;
pub mod clamav;
pub mod clamd;
pub mod clamsig;
pub mod ioc;
pub mod memory;
pub mod pe;
pub mod quarantine;
pub mod reputation;
pub mod scan;
pub mod script;
pub mod sigma_update;
pub mod signatures;
pub mod store;
pub mod update;

pub use quarantine::{Quarantine, QuarantineEntry};
pub use scan::{scan, Detection, ScanOptions, ScanSummary};
pub use signatures::SignatureDb;
