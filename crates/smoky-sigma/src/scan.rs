//! Итог проверки журналов: совпадения по правилам и что удалось прочитать.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::{Engine, Event, SigmaRule};

/// Сколько событий хранить на одно правило: для находки хватит примеров,
/// а шумное правило не съест память.
pub const KEEP_EVENTS_PER_RULE: usize = 20;

/// Совпадения одного правила.
#[derive(Clone, Debug, Default)]
pub struct RuleHits {
    /// Всего совпавших событий.
    pub count: usize,
    /// Первые [`KEEP_EVENTS_PER_RULE`] из них.
    pub events: Vec<Event>,
}

/// Совпадения по индексу правила в [`Engine::rules`].
#[derive(Clone, Debug, Default)]
pub struct Hits {
    rules: BTreeMap<usize, RuleHits>,
    /// Все события правил, на которые ссылаются корреляции (до
    /// [`crate::correlate::MAX_OCCURRENCES`] на правило).
    occurrences: BTreeMap<usize, Vec<Event>>,
}

impl Hits {
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Правила с совпадениями, по порядку загрузки. Правила, которые
    /// служат только частью корреляции, сюда не входят.
    pub fn iter<'a>(
        &'a self,
        engine: &'a Engine,
    ) -> impl Iterator<Item = (&'a SigmaRule, &'a RuleHits)> + 'a {
        self.rules
            .iter()
            .filter_map(|(i, h)| engine.rules().get(*i).map(|r| (r, h)))
            .filter(|(r, _)| r.generate)
    }

    pub(crate) fn occurrences(&self) -> &BTreeMap<usize, Vec<Event>> {
        &self.occurrences
    }
}

impl Engine {
    /// Проверить событие всеми правилами его канала и учесть совпадения.
    /// Возвращает число совпавших правил.
    pub fn check(&self, event: &Event, hits: &mut Hits) -> usize {
        let mut n = 0;
        for index in self.matching_indices(event) {
            let entry = hits.rules.entry(index).or_default();
            entry.count += 1;
            if entry.events.len() < KEEP_EVENTS_PER_RULE {
                entry.events.push(event.clone());
            }
            if self.is_referenced(index) {
                let occ = hits.occurrences.entry(index).or_default();
                if occ.len() < crate::correlate::MAX_OCCURRENCES {
                    occ.push(event.clone());
                }
            }
            n += 1;
        }
        n
    }
}

/// Удалось ли прочитать журнал.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum ChannelStatus {
    /// Прочитан. `truncated` — упёрлись в лимит хотя бы по одному ID
    /// (взяты самые свежие события).
    Read { events: usize, truncated: bool },
    /// Журнала нет на этой машине (например, Sysmon не установлен).
    Missing,
    /// Нет прав (Security без администратора).
    Denied,
    /// Другая ошибка службы журналов.
    Error { message: String },
}

#[derive(Clone, Debug, Serialize)]
pub struct ChannelStat {
    pub channel: String,
    pub status: ChannelStatus,
}

/// Настройки Windows, от которых зависит, что вообще попадёт в журналы.
/// `None` — прочитать не удалось.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct LoggingConfig {
    /// Командная строка в событии 4688 (политика `ProcessCreationIncludeCmdLine_Enabled`).
    pub cmdline_in_4688: Option<bool>,
    /// Журналирование блоков скриптов PowerShell (политика `EnableScriptBlockLogging`).
    /// Без неё 4104 пишется только для блоков, которые PowerShell сам счёл подозрительными.
    pub scriptblock_logging: Option<bool>,
}

/// Полный итог проверки.
#[derive(Clone, Debug, Default)]
pub struct ScanResult {
    pub hits: Hits,
    pub channels: Vec<ChannelStat>,
    /// Сколько событий прочитано по каждой паре (канал, ID).
    pub id_counts: BTreeMap<(String, u32), usize>,
    /// Сколько событий прочитано всего.
    pub events_read: usize,
    /// За сколько дней читали журналы.
    pub window_days: u32,
    pub logging: LoggingConfig,
    /// Проверялись файлы `.evtx` (например, с другого компьютера), а не
    /// журналы этой машины: их имена. Окна по времени тогда нет, а
    /// настройки журналирования этой машины к ним не относятся.
    pub files: Vec<String>,
    /// Имена компьютеров из прочитанных событий (для файлов `.evtx`).
    pub computers: BTreeSet<String>,
}

impl ScanResult {
    /// Статус канала, если его читали.
    pub fn channel(&self, name: &str) -> Option<&ChannelStatus> {
        self.channels
            .iter()
            .find(|c| c.channel.eq_ignore_ascii_case(name))
            .map(|c| &c.status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn check_counts_and_keeps_limited_examples() {
        let mut engine = Engine::default();
        engine.add(
            "r.yml",
            "title: t\nid: t\nlogsource: {product: windows, service: system}\ndetection:\n  s:\n    EventID: 7045\n  condition: s\nlevel: high\n",
            &HashSet::new(),
        );
        let ev = Event {
            channel: "System".into(),
            id: 7045,
            ..Default::default()
        };
        let mut hits = Hits::default();
        for _ in 0..(KEEP_EVENTS_PER_RULE + 5) {
            assert_eq!(engine.check(&ev, &mut hits), 1);
        }
        let other = Event {
            channel: "System".into(),
            id: 7036,
            ..Default::default()
        };
        assert_eq!(engine.check(&other, &mut hits), 0);
        let (rule, h) = hits.iter(&engine).next().unwrap();
        assert_eq!(rule.id, "t");
        assert_eq!(h.count, KEEP_EVENTS_PER_RULE + 5);
        assert_eq!(h.events.len(), KEEP_EVENTS_PER_RULE);
    }
}
