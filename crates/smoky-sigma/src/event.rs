//! Событие журнала Windows в виде, удобном для правил Sigma.

use std::borrow::Cow;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tau_engine::{Document, Value};

/// Одно событие: поля из `System` и плоский набор полей из `EventData`/`UserData`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub channel: String,
    pub provider: String,
    pub id: u32,
    pub record_id: u64,
    /// Время создания (SystemTime из XML события, UTC).
    pub time: String,
    pub computer: String,
    pub fields: BTreeMap<String, String>,
}

impl Event {
    /// Значение поля по имени Sigma: сначала системные поля, потом точное
    /// совпадение, потом без учёта регистра.
    pub fn get(&self, key: &str) -> Option<Cow<'_, str>> {
        match key {
            "EventID" => return Some(Cow::Owned(self.id.to_string())),
            "Channel" => return Some(Cow::Borrowed(&self.channel)),
            "Provider_Name" => return Some(Cow::Borrowed(&self.provider)),
            "Computer" => return Some(Cow::Borrowed(&self.computer)),
            "EventRecordID" => return Some(Cow::Owned(self.record_id.to_string())),
            _ => {}
        }
        if let Some(v) = self.fields.get(key) {
            return Some(Cow::Borrowed(v));
        }
        self.fields
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| Cow::Borrowed(v.as_str()))
    }
}

/// Событие глазами одного источника: с переименованием полей (4688 → Sysmon).
pub(crate) struct View<'a> {
    pub event: &'a Event,
    pub renames: &'static [(&'static str, &'static str)],
}

impl Document for View<'_> {
    fn find(&self, key: &str) -> Option<Value<'_>> {
        let key = self
            .renames
            .iter()
            .find(|(sigma, _)| *sigma == key)
            .map(|(_, field)| *field)
            .unwrap_or(key);
        // Отсутствующее поле — пустая строка, а не «нет значения»: иначе tau
        // считает `not filter` ложным, когда в фильтре поле, которого у события нет,
        // и правило молчит. В Sigma такой фильтр просто не срабатывает.
        Some(Value::String(
            self.event.get(key).unwrap_or(Cow::Borrowed("")),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_fields_and_case_insensitive_lookup() {
        let mut e = Event {
            channel: "Security".into(),
            provider: "Microsoft-Windows-Security-Auditing".into(),
            id: 4688,
            ..Default::default()
        };
        e.fields.insert("NewProcessName".into(), "C:\\x.exe".into());
        assert_eq!(e.get("EventID").unwrap(), "4688");
        assert_eq!(
            e.get("Provider_Name").unwrap(),
            "Microsoft-Windows-Security-Auditing"
        );
        assert_eq!(e.get("newprocessname").unwrap(), "C:\\x.exe");
        assert!(e.get("Missing").is_none());
    }

    #[test]
    fn view_renames_and_empty_for_missing() {
        let mut e = Event::default();
        e.fields.insert("NewProcessName".into(), "C:\\x.exe".into());
        let v = View {
            event: &e,
            renames: &[("Image", "NewProcessName")],
        };
        assert_eq!(v.find("Image").unwrap().as_str(), Some("C:\\x.exe"));
        assert_eq!(v.find("Hashes").unwrap().as_str(), Some(""));
    }
}
