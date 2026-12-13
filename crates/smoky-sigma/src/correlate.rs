//! Корреляции Sigma (Sigma Correlation Rules, спецификация v2): находка не
//! по одному событию, а по их сочетанию во времени.
//!
//! Поддержаны типы `event_count` (не меньше N событий за окно),
//! `value_count` (не меньше N разных значений поля), `temporal` (все правила
//! сработали в окне, в любом порядке) и `temporal_ordered` (в заданном
//! порядке); `group-by`, `aliases` (одно поле под разными именами в разных
//! правилах) и цепочки, когда корреляция ссылается на другую корреляцию.
//! Совпавшие окна не перекрываются: после совпадения поиск идёт дальше.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::Serialize;
use serde_yaml::Value as Yaml;

use crate::engine::Level;
use crate::Event;

/// Сколько примеров событий хранить на одно совпадение корреляции.
pub const KEEP_EVENTS_PER_MATCH: usize = 10;
/// Сколько совпадений одной корреляции хранить (всего считаем все).
pub const KEEP_MATCHES: usize = 20;
/// Предел событий одного правила, которые запоминаются для корреляций.
pub const MAX_OCCURRENCES: usize = 50_000;
/// Самое длинное окно: дольше сочетание уже не «одно событие атаки».
const MAX_TIMESPAN_SECS: i64 = 30 * 24 * 3600;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    EventCount,
    ValueCount,
    Temporal,
    TemporalOrdered,
}

/// Граница условия: `gte: 20` и т. п. Пустое условие — «хотя бы одно».
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Condition {
    pub gt: Option<u64>,
    pub gte: Option<u64>,
    pub lt: Option<u64>,
    pub lte: Option<u64>,
    pub eq: Option<u64>,
    /// Для `value_count`: чьи разные значения считать.
    pub field: Option<String>,
}

impl Condition {
    pub fn holds(&self, n: u64) -> bool {
        let none = self.gt.is_none()
            && self.gte.is_none()
            && self.lt.is_none()
            && self.lte.is_none()
            && self.eq.is_none();
        if none {
            return n >= 1;
        }
        self.gt.is_none_or(|v| n > v)
            && self.gte.is_none_or(|v| n >= v)
            && self.lt.is_none_or(|v| n < v)
            && self.lte.is_none_or(|v| n <= v)
            && self.eq.is_none_or(|v| n == v)
    }
}

/// Правило корреляции.
#[derive(Clone, Debug)]
pub struct Correlation {
    pub id: String,
    pub name: String,
    pub title: String,
    pub description: String,
    pub level: Level,
    pub status: String,
    pub authors: Vec<String>,
    pub tags: Vec<String>,
    pub references: Vec<String>,
    pub falsepositives: Vec<String>,
    pub file: String,
    pub kind: Kind,
    /// Имена или id правил (и корреляций), на которые ссылается.
    pub rules: Vec<String>,
    pub group_by: Vec<String>,
    /// Псевдоним → (имя правила → поле в его событиях).
    pub aliases: BTreeMap<String, BTreeMap<String, String>>,
    pub timespan_secs: i64,
    pub condition: Condition,
    /// Показывать ли находки самих правил, на которые ссылается.
    pub generate: bool,
}

fn strings(map: &serde_yaml::Mapping, key: &str) -> Vec<String> {
    match map.get(key) {
        Some(Yaml::Sequence(s)) => s
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
        Some(Yaml::String(s)) => vec![s.clone()],
        _ => vec![],
    }
}

fn string(map: &serde_yaml::Mapping, key: &str) -> String {
    map.get(key)
        .and_then(Yaml::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// `30s`, `10m`, `1h`, `2d` → секунды.
pub fn parse_timespan(s: &str) -> Option<i64> {
    let s = s.trim();
    let (num, unit) = s.split_at(s.len().checked_sub(1)?);
    let n: i64 = num.trim().parse().ok()?;
    let mult = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return None,
    };
    let secs = n.checked_mul(mult)?;
    (secs > 0 && secs <= MAX_TIMESPAN_SECS).then_some(secs)
}

/// Время события (`SystemTime` из XML, ISO 8601) → миллисекунды Unix.
pub fn event_millis(time: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(time.trim())
        .ok()
        .map(|t| t.timestamp_millis())
}

fn millis_iso(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_default()
}

/// Есть ли в документе YAML раздел `correlation`.
pub fn is_correlation(doc: &Yaml) -> bool {
    doc.as_mapping()
        .is_some_and(|m| m.contains_key("correlation"))
}

/// Разобрать документ корреляции. Ошибка — текст причины.
pub fn parse(file: &str, doc: &Yaml) -> Result<Correlation, String> {
    let map = doc.as_mapping().ok_or("not a mapping")?;
    let corr = map
        .get("correlation")
        .and_then(Yaml::as_mapping)
        .ok_or("no correlation section")?;
    let kind = match corr.get("type").and_then(Yaml::as_str) {
        Some("event_count") => Kind::EventCount,
        Some("value_count") => Kind::ValueCount,
        Some("temporal") => Kind::Temporal,
        Some("temporal_ordered") => Kind::TemporalOrdered,
        other => return Err(format!("unsupported correlation type {other:?}")),
    };
    let rules = strings(corr, "rules");
    if rules.is_empty() {
        return Err("correlation without rules".into());
    }
    if matches!(kind, Kind::Temporal | Kind::TemporalOrdered) && rules.len() < 2 {
        return Err("temporal correlation needs at least two rules".into());
    }
    let timespan = corr
        .get("timespan")
        .or_else(|| corr.get("timeframe"))
        .and_then(Yaml::as_str)
        .ok_or("no timespan")?;
    let timespan_secs = parse_timespan(timespan).ok_or(format!("bad timespan {timespan}"))?;
    let mut condition = Condition::default();
    if let Some(c) = corr.get("condition").and_then(Yaml::as_mapping) {
        for (k, v) in c {
            let n = v.as_u64();
            match k.as_str() {
                Some("gt") => condition.gt = n,
                Some("gte") => condition.gte = n,
                Some("lt") => condition.lt = n,
                Some("lte") => condition.lte = n,
                Some("eq") => condition.eq = n,
                Some("field") => condition.field = v.as_str().map(str::to_owned),
                Some(other) => return Err(format!("unsupported condition {other}")),
                None => return Err("bad condition".into()),
            }
        }
    }
    if matches!(kind, Kind::EventCount | Kind::ValueCount) && corr.get("condition").is_none() {
        return Err("count correlation without condition".into());
    }
    if kind == Kind::ValueCount && condition.field.is_none() {
        return Err("value_count without condition.field".into());
    }
    let mut aliases = BTreeMap::new();
    if let Some(a) = corr.get("aliases").and_then(Yaml::as_mapping) {
        for (alias, per_rule) in a {
            let (Some(alias), Some(per_rule)) = (alias.as_str(), per_rule.as_mapping()) else {
                return Err("bad aliases".into());
            };
            let fields = per_rule
                .iter()
                .filter_map(|(r, f)| Some((r.as_str()?.to_owned(), f.as_str()?.to_owned())))
                .collect();
            aliases.insert(alias.to_owned(), fields);
        }
    }
    let authors: Vec<String> = string(map, "author")
        .split(',')
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .map(str::to_owned)
        .collect();
    let level = string(map, "level");
    Ok(Correlation {
        id: string(map, "id"),
        name: string(map, "name"),
        title: string(map, "title"),
        description: string(map, "description"),
        level: Level::parse(&level),
        status: string(map, "status"),
        authors,
        tags: strings(map, "tags"),
        references: strings(map, "references"),
        falsepositives: strings(map, "falsepositives"),
        file: file.to_owned(),
        kind,
        rules,
        group_by: strings(corr, "group-by"),
        aliases,
        timespan_secs,
        condition,
        generate: corr
            .get("generate")
            .and_then(Yaml::as_bool)
            .unwrap_or(false),
    })
}

/// Ссылка корреляции: на правило или на другую корреляцию (индексы).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ref {
    Rule(usize),
    Corr(usize),
}

/// Одно «событие» для корреляции: событие журнала или совпадение
/// вложенной корреляции.
#[derive(Clone, Debug)]
struct Occ<'a> {
    millis: i64,
    /// Номер ссылки в списке `rules` корреляции.
    pos: usize,
    group: Vec<String>,
    value: Option<String>,
    events: Vec<&'a Event>,
}

/// Совпадение корреляции: окно времени, значения `group-by` и примеры.
#[derive(Clone, Debug, Serialize)]
pub struct CorrelationMatch {
    pub start: String,
    pub end: String,
    #[serde(skip)]
    pub start_ms: i64,
    #[serde(skip)]
    pub end_ms: i64,
    pub group: BTreeMap<String, String>,
    /// Сколько событий (или разных значений для `value_count`) в окне.
    pub count: usize,
    #[serde(skip)]
    pub events: Vec<Event>,
}

/// Совпадения одной корреляции.
#[derive(Clone, Debug, Default)]
pub struct CorrelationHits {
    pub total: usize,
    /// Первые [`KEEP_MATCHES`].
    pub matches: Vec<CorrelationMatch>,
}

/// Поле события для имени из `group-by`/`field` с учётом `aliases`.
fn field_for<'a>(corr: &'a Correlation, name: &'a str, ref_name: &str) -> &'a str {
    corr.aliases
        .get(name)
        .and_then(|m| m.get(ref_name))
        .map_or(name, String::as_str)
}

pub(crate) struct Inputs<'a> {
    /// Запомненные события правил, на которые ссылаются корреляции.
    pub occurrences: &'a BTreeMap<usize, Vec<Event>>,
    /// Имена и id правил.
    pub rule_names: &'a dyn Fn(usize) -> Vec<&'a str>,
}

/// Посчитать все корреляции. `refs[i]` — разрешённые ссылки корреляции `i`
/// (`None` — не все правила нашлись).
pub(crate) fn evaluate(
    correlations: &[Correlation],
    refs: &[Option<Vec<Ref>>],
    inputs: &Inputs<'_>,
) -> Vec<CorrelationHits> {
    let mut memo: Vec<Option<CorrelationHits>> = vec![None; correlations.len()];
    for i in 0..correlations.len() {
        eval_one(i, correlations, refs, inputs, &mut memo, 0);
    }
    memo.into_iter().map(Option::unwrap_or_default).collect()
}

fn eval_one(
    i: usize,
    correlations: &[Correlation],
    refs: &[Option<Vec<Ref>>],
    inputs: &Inputs<'_>,
    memo: &mut Vec<Option<CorrelationHits>>,
    depth: usize,
) {
    if memo[i].is_some() {
        return;
    }
    // Цикл ссылок или слишком длинная цепочка — пусто
    if depth > 8 {
        memo[i] = Some(CorrelationHits::default());
        return;
    }
    let corr = &correlations[i];
    let Some(my_refs) = &refs[i] else {
        memo[i] = Some(CorrelationHits::default());
        return;
    };
    for r in my_refs {
        if let Ref::Corr(j) = r {
            eval_one(*j, correlations, refs, inputs, memo, depth + 1);
        }
    }
    // Вложенные совпадения: держим их события, пока считаем эту корреляцию
    let nested: Vec<(usize, Vec<CorrelationMatch>)> = my_refs
        .iter()
        .filter_map(|r| match r {
            Ref::Corr(j) => Some((*j, memo[*j].clone().unwrap_or_default().matches)),
            Ref::Rule(_) => None,
        })
        .collect();

    let mut occs: Vec<Occ<'_>> = Vec::new();
    for (pos, r) in my_refs.iter().enumerate() {
        let ref_name = &corr.rules[pos];
        match r {
            Ref::Rule(idx) => {
                let names = (inputs.rule_names)(*idx);
                let lookup = |name: &str| -> String {
                    // Псевдоним задан по имени правила или по его id
                    names
                        .iter()
                        .find_map(|n| {
                            corr.aliases
                                .get(name)
                                .and_then(|m| m.get(*n))
                                .map(String::as_str)
                        })
                        .unwrap_or_else(|| field_for(corr, name, ref_name))
                        .to_owned()
                };
                let group_fields: Vec<String> = corr.group_by.iter().map(|g| lookup(g)).collect();
                let value_field = corr.condition.field.as_deref().map(lookup);
                for e in inputs.occurrences.get(idx).into_iter().flatten() {
                    let Some(millis) = event_millis(&e.time) else {
                        continue;
                    };
                    let group: Option<Vec<String>> = group_fields
                        .iter()
                        .map(|f| e.get(f).map(|v| v.into_owned()))
                        .collect();
                    let Some(group) = group else { continue };
                    let value = match &value_field {
                        Some(f) => match e.get(f) {
                            Some(v) => Some(v.into_owned()),
                            None => continue,
                        },
                        None => None,
                    };
                    occs.push(Occ {
                        millis,
                        pos,
                        group,
                        value,
                        events: vec![e],
                    });
                }
            }
            Ref::Corr(j) => {
                let Some((_, matches)) = nested.iter().find(|(k, _)| k == j) else {
                    continue;
                };
                for m in matches {
                    let group: Option<Vec<String>> = corr
                        .group_by
                        .iter()
                        .map(|g| m.group.get(field_for(corr, g, ref_name)).cloned())
                        .collect();
                    let Some(group) = group else { continue };
                    occs.push(Occ {
                        millis: m.end_ms,
                        pos,
                        group,
                        value: None,
                        events: m.events.iter().collect(),
                    });
                }
            }
        }
    }

    let mut groups: BTreeMap<Vec<String>, Vec<Occ<'_>>> = BTreeMap::new();
    for o in occs {
        groups.entry(o.group.clone()).or_default().push(o);
    }
    let span = corr.timespan_secs * 1000;
    let mut hits = CorrelationHits::default();
    for (key, mut list) in groups {
        list.sort_by_key(|o| o.millis);
        let found = match corr.kind {
            Kind::EventCount | Kind::ValueCount => count_windows(corr, &list, span),
            Kind::Temporal => temporal(&list, my_refs.len(), span),
            Kind::TemporalOrdered => temporal_ordered(&list, my_refs.len(), span),
        };
        for (used, count) in found {
            hits.total += 1;
            if hits.matches.len() >= KEEP_MATCHES {
                continue;
            }
            let start_ms = used.iter().map(|&k| list[k].millis).min().unwrap_or(0);
            let end_ms = used.iter().map(|&k| list[k].millis).max().unwrap_or(0);
            // Сначала по событию от каждой части (иначе длинная серия
            // неудачных входов вытеснит сам вход), потом остальные
            let mut events: Vec<Event> = Vec::new();
            for &k in &used {
                if let Some(e) = list[k].events.last() {
                    if events.len() < KEEP_EVENTS_PER_MATCH {
                        events.push((*e).clone());
                    }
                }
            }
            for &k in &used {
                let n = list[k].events.len();
                for e in &list[k].events[..n.saturating_sub(1)] {
                    if events.len() < KEEP_EVENTS_PER_MATCH {
                        events.push((*e).clone());
                    }
                }
            }
            hits.matches.push(CorrelationMatch {
                start: millis_iso(start_ms),
                end: millis_iso(end_ms),
                start_ms,
                end_ms,
                group: corr
                    .group_by
                    .iter()
                    .cloned()
                    .zip(key.iter().cloned())
                    .collect(),
                count,
                events,
            });
        }
    }
    hits.matches.sort_by_key(|m| m.start_ms);
    memo[i] = Some(hits);
}

/// `event_count`/`value_count`: окна от каждого события; после совпадения
/// следующее окно начинается за ним.
fn count_windows(corr: &Correlation, list: &[Occ<'_>], span: i64) -> Vec<(Vec<usize>, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < list.len() {
        let mut j = i;
        while j + 1 < list.len() && list[j + 1].millis - list[i].millis <= span {
            j += 1;
        }
        let n = match corr.kind {
            Kind::ValueCount => list[i..=j]
                .iter()
                .filter_map(|o| o.value.as_deref())
                .collect::<BTreeSet<_>>()
                .len(),
            _ => j - i + 1,
        };
        if corr.condition.holds(n as u64) {
            out.push(((i..=j).collect(), n));
            i = j + 1;
        } else {
            i += 1;
        }
    }
    out
}

/// `temporal`: все правила в одном окне, порядок не важен.
fn temporal(list: &[Occ<'_>], refs: usize, span: i64) -> Vec<(Vec<usize>, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < list.len() {
        let mut first: HashMap<usize, usize> = HashMap::new();
        let mut j = i;
        while j < list.len() && list[j].millis - list[i].millis <= span {
            first.entry(list[j].pos).or_insert(j);
            if first.len() == refs {
                break;
            }
            j += 1;
        }
        if first.len() == refs {
            let mut used: Vec<usize> = first.into_values().collect();
            used.sort_unstable();
            let n = used.len();
            i = j + 1;
            out.push((used, n));
        } else {
            i += 1;
        }
    }
    out
}

/// `temporal_ordered`: правила по порядку списка, всё в одном окне от
/// первого.
fn temporal_ordered(list: &[Occ<'_>], refs: usize, span: i64) -> Vec<(Vec<usize>, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < list.len() {
        if list[i].pos != 0 {
            i += 1;
            continue;
        }
        let mut used = vec![i];
        let mut k = i + 1;
        while used.len() < refs && k < list.len() && list[k].millis - list[i].millis <= span {
            if list[k].pos == used.len() {
                used.push(k);
            }
            k += 1;
        }
        if used.len() == refs {
            let last = *used.last().unwrap_or(&i);
            let n = used.len();
            out.push((used, n));
            i = last + 1;
        } else {
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timespans_and_conditions() {
        assert_eq!(parse_timespan("30s"), Some(30));
        assert_eq!(parse_timespan("10m"), Some(600));
        assert_eq!(parse_timespan("1h"), Some(3600));
        assert_eq!(parse_timespan("2d"), Some(172_800));
        assert_eq!(parse_timespan("0m"), None);
        assert_eq!(parse_timespan("5w"), None);
        assert_eq!(parse_timespan("365d"), None);
        let c = Condition {
            gte: Some(3),
            lt: Some(5),
            ..Default::default()
        };
        assert!(!c.holds(2) && c.holds(3) && c.holds(4) && !c.holds(5));
        assert!(Condition::default().holds(1));
        assert!(!Condition::default().holds(0));
        assert_eq!(
            event_millis("2026-12-01T10:00:00.1234567Z"),
            Some(1_796_119_200_123)
        );
    }

    fn ev(channel: &str, id: u32, secs: i64, fields: &[(&str, &str)]) -> Event {
        let base = event_millis("2026-12-01T10:00:00Z").unwrap();
        Event {
            channel: channel.into(),
            id,
            time: millis_iso(base + secs * 1000),
            fields: fields
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            ..Default::default()
        }
    }

    fn titles(engine: &crate::Engine, hits: &crate::Hits) -> Vec<(String, usize)> {
        engine
            .correlations()
            .iter()
            .zip(engine.correlate(hits))
            .filter(|(_, h)| h.total > 0)
            .map(|(c, h)| (c.name.clone(), h.total))
            .collect()
    }

    #[test]
    fn builtin_rules_load() {
        let mut engine = crate::Engine::default();
        engine.add_builtin(&std::collections::HashSet::new());
        assert!(engine.skipped().is_empty(), "{:?}", engine.skipped());
        assert_eq!(engine.rules().len(), 11);
        assert_eq!(engine.correlations().len(), 8);
        assert!(engine.rules().iter().all(|r| !r.generate));
        // Базовые правила попадают в план чтения журналов
        let plan = engine.query_plan();
        let security = plan["Security"].as_ref().unwrap();
        for id in [4624, 4625, 4720, 4726, 4732, 1102, 4698, 4699] {
            assert!(security.contains(&id), "{id}");
        }
    }

    #[test]
    fn bruteforce_spray_and_new_admin() {
        let mut engine = crate::Engine::default();
        engine.add_builtin(&std::collections::HashSet::new());
        let mut hits = crate::Hits::default();
        // 25 неудачных входов по RDP с одного адреса за 5 минут, потом вход
        for i in 0..25 {
            let e = ev(
                "Security",
                4625,
                i * 12,
                &[
                    ("LogonType", "10"),
                    ("IpAddress", "203.0.113.5"),
                    ("TargetUserName", "admin"),
                ],
            );
            engine.check(&e, &mut hits);
        }
        let ok = ev(
            "Security",
            4624,
            1200,
            &[
                ("LogonType", "10"),
                ("IpAddress", "203.0.113.5"),
                ("TargetUserName", "admin"),
            ],
        );
        engine.check(&ok, &mut hits);
        // Вход с другого адреса не связан с подбором
        let other = ev(
            "Security",
            4624,
            1300,
            &[("LogonType", "3"), ("IpAddress", "198.51.100.1")],
        );
        engine.check(&other, &mut hits);
        // 12 разных имён с другого адреса: перебор по именам, но не 20 попыток
        for i in 0..12 {
            let user = format!("user{i}");
            let e = ev(
                "Security",
                4625,
                5000 + i,
                &[
                    ("LogonType", "3"),
                    ("IpAddress", "198.51.100.9"),
                    ("TargetUserName", &user),
                ],
            );
            engine.check(&e, &mut hits);
        }
        // Локальные неудачи не считаются
        for i in 0..30 {
            let e = ev(
                "Security",
                4625,
                9000 + i,
                &[("LogonType", "3"), ("IpAddress", "-")],
            );
            engine.check(&e, &mut hits);
        }
        // Создан пользователь и через 5 минут добавлен в администраторы;
        // другой пользователь добавлен без создания
        let sid = "S-1-5-21-1-2-3-1010";
        engine.check(
            &ev("Security", 4720, 20_000, &[("TargetSid", sid)]),
            &mut hits,
        );
        engine.check(
            &ev(
                "Security",
                4732,
                20_300,
                &[("TargetSid", "S-1-5-32-544"), ("MemberSid", sid)],
            ),
            &mut hits,
        );
        engine.check(
            &ev(
                "Security",
                4732,
                20_400,
                &[
                    ("TargetSid", "S-1-5-32-544"),
                    ("MemberSid", "S-1-5-21-1-2-3-500"),
                ],
            ),
            &mut hits,
        );
        let mut got = titles(&engine, &hits);
        got.sort();
        assert_eq!(
            got,
            vec![
                ("smoky_bruteforce_success".to_owned(), 1),
                ("smoky_logon_burst".to_owned(), 1),
                ("smoky_new_admin_account".to_owned(), 1),
                ("smoky_password_spray".to_owned(), 1),
            ]
        );
        // Сами базовые правила находок не дают
        assert_eq!(hits.iter(&engine).count(), 0);
        let all = engine.correlate(&hits);
        let burst = engine
            .correlations()
            .iter()
            .position(|c| c.name == "smoky_bruteforce_success")
            .unwrap();
        let m = &all[burst].matches[0];
        assert_eq!(m.group["IpAddress"], "203.0.113.5");
        assert!(m.events.iter().any(|e| e.id == 4624));
    }

    #[test]
    fn ordered_needs_order_and_window() {
        let mut engine = crate::Engine::default();
        engine.add_builtin(&std::collections::HashSet::new());
        let mut hits = crate::Hits::default();
        // Журнал очищен до установки службы — порядок не тот
        engine.check(&ev("Security", 1102, 0, &[]), &mut hits);
        engine.check(&ev("System", 7045, 60, &[("ServiceName", "x")]), &mut hits);
        // Служба и очистка через два часа — окно 1 час
        engine.check(&ev("Security", 1102, 7300, &[]), &mut hits);
        assert!(titles(&engine, &hits).is_empty());
        engine.check(
            &ev("System", 7045, 10_000, &[("ServiceName", "y")]),
            &mut hits,
        );
        engine.check(&ev("Security", 1102, 10_600, &[]), &mut hits);
        assert_eq!(
            titles(&engine, &hits),
            vec![("smoky_service_then_log_clear".to_owned(), 1)]
        );
    }

    #[test]
    fn skipped_correlation_keeps_base_rules_silent() {
        let mut engine = crate::Engine::default();
        let skip = ["82a14b10-962a-4d17-8035-af6e4e39d28d".to_owned()]
            .into_iter()
            .collect();
        engine.add_builtin(&skip);
        assert_eq!(engine.correlations().len(), 7);
        let mut hits = crate::Hits::default();
        engine.check(&ev("Security", 1102, 0, &[]), &mut hits);
        assert_eq!(hits.iter(&engine).count(), 0);
    }

    #[test]
    fn rejects_bad_correlations() {
        let bad = [
            "title: t\ncorrelation: {type: event_count, rules: [a], timespan: 5m}\n",
            "title: t\ncorrelation: {type: value_count, rules: [a], timespan: 5m, condition: {gte: 2}}\n",
            "title: t\ncorrelation: {type: temporal, rules: [a], timespan: 5m}\n",
            "title: t\ncorrelation: {type: sequence, rules: [a, b], timespan: 5m}\n",
            "title: t\ncorrelation: {type: temporal, rules: [a, b], timespan: 5x}\n",
        ];
        for b in bad {
            let doc: Yaml = serde_yaml::from_str(b).unwrap();
            assert!(parse("f.yml", &doc).is_err(), "{b}");
        }
    }
}
