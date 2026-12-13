//! Sigma YAML → правило tau-engine.
//!
//! Перенесено из Chainsaw, `src/rule/sigma.rs`
//! (<https://github.com/WithSecureLabs/chainsaw>, © WithSecure Labs, GPL-3.0).
//! Отличия от оригинала:
//! - числа и `null` в значениях становятся строками: поля событий у нас строковые,
//!   а tau сравнивает число только с числом;
//! - разбор идёт из строки, а не из файла; паники при разборе заменены ошибками;
//! - нет зависимости от `lazy_static`, синтаксис под edition 2021.

use std::collections::{HashMap, HashSet};

use anyhow::{anyhow, bail, Result};
use base64::Engine;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_yaml::{Mapping, Sequence, Value as Yaml};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Aggregate {
    pub count: String,
    pub fields: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
struct Detection {
    #[serde(default)]
    pub condition: Option<Yaml>,
    #[serde(flatten)]
    pub identifiers: Mapping,
}

#[derive(Clone, Deserialize)]
struct Header {
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub falsepositives: Option<Vec<String>>,
    #[serde(default)]
    pub id: Option<String>,
    /// Имя правила, по которому на него ссылаются корреляции.
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub logsource: Option<LogSource>,
    #[serde(default)]
    pub references: Option<Vec<String>>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct LogSource {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
}

#[derive(Clone, Deserialize)]
struct Sigma {
    #[serde(default)]
    pub detection: Option<Detection>,
    #[serde(default, flatten)]
    pub header: Option<Header>,
    #[serde(default)]
    pub level: Option<String>,
}

impl Sigma {
    fn as_base(&self) -> Option<Mapping> {
        let mut tau = Mapping::new();
        let header = self.header.clone()?;
        tau.insert("title".into(), header.title.into());
        tau.insert("description".into(), header.description.into());
        tau.insert(
            "status".into(),
            header
                .status
                .unwrap_or_else(|| "experimental".into())
                .into(),
        );
        if let Some(falsepositives) = header.falsepositives {
            tau.insert("falsepositives".into(), falsepositives.into());
        }
        if let Some(id) = header.id {
            tau.insert("id".into(), id.into());
        }
        if let Some(name) = header.name {
            tau.insert("name".into(), name.into());
        }
        if let Some(logsource) = header.logsource {
            tau.insert("logsource".into(), serde_yaml::to_value(logsource).ok()?);
        }
        if let Some(references) = header.references {
            tau.insert("references".into(), references.into());
        }
        if let Some(tags) = header.tags {
            tau.insert("tags".into(), tags.into());
        }
        let authors: Vec<&str> = match &header.author {
            Some(a) => a
                .split(',')
                .map(str::trim)
                .filter(|a| !a.is_empty())
                .collect(),
            None => vec!["unknown"],
        };
        tau.insert("authors".into(), authors.into());
        Some(tau)
    }
}

trait Condition {
    fn unsupported(&self) -> bool;
}

impl Condition for String {
    fn unsupported(&self) -> bool {
        self.contains(" | ")
            | self.contains('*')
            | self.contains(" avg ")
            | self.contains(" of ")
            | self.contains(" max ")
            | self.contains(" min ")
            | self.contains(" near ")
            | self.contains(" sum ")
    }
}

fn unescape(s: &str) -> String {
    let mut scratch = String::with_capacity(s.len());
    let mut escaped = false;
    for c in s.chars() {
        if c == '\\' && !escaped {
            escaped = true;
            continue;
        }
        if escaped && !(c == '\\' || c == '*' || c == '?') {
            scratch.push('\\');
        }
        scratch.push(c);
        escaped = false;
    }
    if escaped {
        scratch.push('\\');
    }
    scratch
}

trait Match {
    fn as_contains(&self) -> Option<String>;
    fn as_endswith(&self) -> Option<String>;
    fn as_match(&self) -> Option<String>;
    fn as_regex(&self, convert: bool) -> Option<String>;
    fn as_startswith(&self) -> Option<String>;
}

impl Match for String {
    fn as_contains(&self) -> Option<String> {
        if self.contains('*') || self.contains('?') {
            return None;
        }
        Some(format!("i*{}*", unescape(self)))
    }
    fn as_endswith(&self) -> Option<String> {
        if self.contains('*') || self.contains('?') {
            return None;
        }
        Some(format!("i*{}", unescape(self)))
    }
    fn as_match(&self) -> Option<String> {
        let len = self.len();
        if len > 1 {
            let mut start = 0;
            let mut end = len;
            if self.starts_with('*') {
                start += 1;
            }
            if self.ends_with('*') {
                let mut count = 0;
                for c in self.chars().rev().skip(1) {
                    if c == '\\' {
                        count += 1;
                    } else {
                        break;
                    }
                }
                if count % 2 == 0 {
                    end -= 1;
                }
            }
            // Вложенные шаблоны tau умеет только через regex.
            let inner = self.get(start..end)?;
            if inner.contains('*') || inner.contains('?') {
                return None;
            }
        }
        Some(format!("i{}", unescape(self)))
    }
    fn as_regex(&self, convert: bool) -> Option<String> {
        if convert {
            let mut scratch = Vec::with_capacity(self.len());
            let mut escaped = false;
            for c in self.chars() {
                match c {
                    '.' | '+' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$' | '#' | '&'
                    | '-' | '~' => {
                        if escaped {
                            scratch.push('\\');
                        }
                        scratch.push('\\');
                        escaped = false;
                    }
                    '*' => {
                        if !escaped {
                            scratch.push('.');
                        }
                        escaped = false;
                    }
                    '?' => {
                        if !escaped {
                            scratch.push('.');
                            continue;
                        }
                        escaped = false;
                    }
                    '\\' => {
                        escaped = !escaped;
                    }
                    _ => {
                        if escaped {
                            scratch.push('\\');
                        }
                        escaped = false;
                    }
                }
                scratch.push(c);
            }
            if escaped {
                scratch.push('\\');
            }
            Some(format!("i?{}", scratch.into_iter().collect::<String>()))
        } else {
            let _ = Regex::new(self).ok()?;
            Some(format!("?{}", self))
        }
    }
    fn as_startswith(&self) -> Option<String> {
        if self.contains('*') || self.contains('?') {
            return None;
        }
        Some(format!("i{}*", unescape(self)))
    }
}

/// Перечисляем поддержанные модификаторы явно, чтобы новые не терялись молча.
const SUPPORTED_MODIFIERS: [&str; 9] = [
    "all",
    "base64",
    "base64offset",
    "contains",
    "endswith",
    "startswith",
    "re",
    "i",
    "windash",
];

const MAXDASHES: usize = 5;
const WINDASHES: [char; 5] = ['-', '/', '\u{2013}', '\u{2014}', '\u{2015}'];

fn build_windash_permutations(value: &str) -> Result<Vec<String>> {
    let chars: Vec<char> = value.chars().collect();
    let positions: Vec<usize> = chars
        .iter()
        .enumerate()
        .filter(|(_, c)| WINDASHES.contains(c))
        .map(|(i, _)| i)
        .collect();
    if positions.len() > MAXDASHES {
        bail!(
            "windash value has {} dash positions, maximum supported is {}",
            positions.len(),
            MAXDASHES
        );
    }
    let mut variants = vec![chars];
    for &position in &positions {
        let mut next = Vec::with_capacity(variants.len() * WINDASHES.len());
        for variant in &variants {
            for &dash in &WINDASHES {
                let mut v = variant.clone();
                v[position] = dash;
                next.push(v);
            }
        }
        variants = next;
    }
    Ok(variants
        .into_iter()
        .map(|v| v.into_iter().collect())
        .collect())
}

/// Регулярка из шаблона с `*`/`?`; без префикса `i?`.
fn wildcard_regex(s: &String) -> String {
    let r = s.as_regex(true).unwrap_or_default();
    r.strip_prefix("i?").unwrap_or(&r).to_owned()
}

fn parse_identifier(value: &Yaml, modifiers: &HashSet<String>) -> Result<Yaml> {
    let mut unsupported: Vec<&str> = modifiers
        .iter()
        .map(String::as_str)
        .filter(|m| !SUPPORTED_MODIFIERS.contains(m))
        .collect();
    if !unsupported.is_empty() {
        unsupported.sort_unstable();
        bail!("unsupported modifiers: {}", unsupported.join(", "));
    }
    if modifiers.contains("windash") && modifiers.contains("all") {
        bail!("unsupported modifier combination: all, windash");
    }

    let v = match value {
        Yaml::Mapping(m) => {
            let mut scratch = Mapping::new();
            for (k, v) in m {
                scratch.insert(k.clone(), parse_identifier(v, modifiers)?);
            }
            Yaml::Mapping(scratch)
        }
        Yaml::Sequence(s) => {
            let mut scratch = vec![];
            for s in s {
                match parse_identifier(s, modifiers)? {
                    Yaml::Sequence(s) => scratch.extend(s),
                    value => scratch.push(value),
                }
            }
            Yaml::Sequence(scratch)
        }
        Yaml::String(s) => {
            if modifiers.contains("base64") {
                let mut remaining = modifiers.clone();
                remaining.remove("base64");
                let encoded = base64::engine::general_purpose::STANDARD.encode(s);
                parse_identifier(&Yaml::String(encoded), &remaining)?
            } else if modifiers.contains("base64offset") {
                let mut remaining = modifiers.clone();
                remaining.remove("base64offset");
                let mut scratch = Vec::with_capacity(3);
                // Сдвиг на 0, 1, 2 байта: сколько символов base64 срезать в начале и в конце.
                const E: [usize; 3] = [0, 3, 2];
                for (shift, start) in [0usize, 2, 3].into_iter().enumerate() {
                    let mut value = " ".repeat(shift);
                    value.push_str(s);
                    let encoded = base64::engine::general_purpose::STANDARD.encode(&value);
                    let len = value.len();
                    let trimmed = encoded
                        .get(start..encoded.len().saturating_sub(E[len % 3]))
                        .ok_or_else(|| anyhow!("base64offset value too short"))?
                        .to_owned();
                    scratch.push(parse_identifier(&Yaml::String(trimmed), &remaining)?);
                }
                Yaml::Sequence(scratch)
            } else if modifiers.contains("windash") {
                let mut remaining = modifiers.clone();
                remaining.remove("windash");
                let mut scratch = Vec::with_capacity(5);
                for variant in build_windash_permutations(s)? {
                    match parse_identifier(&Yaml::String(variant), &remaining)? {
                        Yaml::Sequence(s) => scratch.extend(s),
                        v => scratch.push(v),
                    }
                }
                Yaml::Sequence(scratch)
            } else if modifiers.contains("contains") {
                match s.as_contains() {
                    Some(s) => Yaml::String(s),
                    None => Yaml::String(format!("i?{}", wildcard_regex(s))),
                }
            } else if modifiers.contains("endswith") {
                match s.as_endswith() {
                    Some(s) => Yaml::String(s),
                    None => Yaml::String(format!("i?(?s){}$", wildcard_regex(s))),
                }
            } else if modifiers.contains("re") {
                let r = match s.as_regex(false) {
                    Some(r) => r,
                    None => bail!("unsupported regex: {s}"),
                };
                if modifiers.contains("i") {
                    Yaml::String(format!("i{}", r))
                } else {
                    Yaml::String(r)
                }
            } else if modifiers.contains("startswith") {
                match s.as_startswith() {
                    Some(s) => Yaml::String(s),
                    None => Yaml::String(format!("i?(?s)^{}", wildcard_regex(s))),
                }
            } else {
                match s.as_match() {
                    Some(s) => Yaml::String(s),
                    None => Yaml::String(format!("i?(?s)^{}$", wildcard_regex(s))),
                }
            }
        }
        Yaml::Bool(b) => Yaml::String(format!("i{}", b)),
        // Поля событий у нас строковые: число сравниваем как точную строку.
        Yaml::Number(n) => Yaml::String(format!("i{}", n)),
        // Sigma `null` — поле пустое или отсутствует; отсутствующее поле документ отдаёт как "".
        Yaml::Null => Yaml::String("i".to_owned()),
        _ => value.clone(),
    };
    Ok(v)
}

fn prepare_condition(condition: &str) -> Result<(String, Option<Aggregate>)> {
    let Some((condition, agg)) = condition.split_once(" | ") else {
        return Ok((condition.to_owned(), None));
    };
    let mut parts = agg.split_whitespace();
    let mut fields = vec![];
    // Поддержан только count: agg-function(agg-field) [ by group-field ] comparison-op value
    let Some(kind) = parts.next() else {
        bail!("missing agg function");
    };
    let Some(rest) = kind.strip_prefix("count(") else {
        bail!("unsupported agg function - {}", kind);
    };
    let Some(field) = rest.strip_suffix(')') else {
        bail!("invalid agg function");
    };
    if !field.is_empty() {
        fields.push(field.to_owned());
    }
    let Some(mut part) = parts.next() else {
        bail!("invalid aggregation");
    };
    if part == "by" {
        let Some(field) = parts.next() else {
            bail!("missing group field");
        };
        fields.push(field.to_owned());
        let Some(p) = parts.next() else {
            bail!("invalid aggregation");
        };
        part = p;
    }
    let Some(number) = parts.next() else {
        bail!("invalid aggregation");
    };
    Ok((
        condition.to_owned(),
        Some(Aggregate {
            count: format!("{}{}", part, number),
            fields,
        }),
    ))
}

fn prepare(
    detection: Detection,
    extra: Option<Detection>,
) -> Result<(Detection, Option<Aggregate>)> {
    let mut aggregate = None;
    let mut detection = detection;
    let condition = extra
        .as_ref()
        .and_then(|e| e.condition.clone())
        .or_else(|| detection.condition.clone());
    if let Some(c) = &condition {
        let mut conditions = vec![];
        match c {
            Yaml::String(c) => conditions.push(c),
            Yaml::Sequence(s) if s.len() == 1 => match &s[0] {
                Yaml::String(c) => conditions.push(c),
                _ => bail!("condition must be a string"),
            },
            _ => bail!("condition must be a string"),
        };
        let (condition, a) = prepare_condition(conditions[0])?;
        aggregate = a;

        let mut identifiers = detection.identifiers;
        if let Some(d) = extra {
            for (k, v) in d.identifiers {
                match identifiers.remove(&k) {
                    Some(i) => match (i, v) {
                        (Yaml::Mapping(mut m), Yaml::Mapping(v)) => {
                            for (x, y) in v {
                                m.insert(x, y);
                            }
                            identifiers.insert(k, Yaml::Mapping(m));
                        }
                        (Yaml::Sequence(s), Yaml::Mapping(v)) => {
                            let mut z = vec![];
                            for mut ss in s.into_iter() {
                                if let Some(m) = ss.as_mapping_mut() {
                                    for (x, y) in v.clone() {
                                        m.insert(x, y);
                                    }
                                }
                                z.push(ss);
                            }
                            identifiers.insert(k, Yaml::Sequence(z));
                        }
                        (_, _) => bail!("unsupported rule collection format"),
                    },
                    None => {
                        identifiers.insert(k, v);
                    }
                }
            }
        }
        detection = Detection {
            condition: Some(Yaml::String(condition)),
            identifiers,
        }
    }
    Ok((detection, aggregate))
}

/// Блок полей → набор `поле: значение`; `collect == false`, если поле повторяется
/// (тогда нужен `all(...)` по списку отдельных отображений).
fn convert_fields(mapping: &Mapping) -> Result<(bool, Vec<Mapping>)> {
    let mut collect = true;
    let mut seen = HashSet::new();
    let mut maps = vec![];
    for (f, v) in mapping {
        let Some(f) = f.as_str() else {
            bail!("keys must be strings");
        };
        let mut it = f.split('|');
        let mut f = it.next().unwrap_or_default().to_string();
        if f.is_empty() {
            bail!("keyless identifiers cannot be converted");
        }
        if !seen.insert(f.clone()) {
            collect = false;
        }
        let modifiers: HashSet<String> = it.map(|s| s.to_string()).collect();
        if modifiers.contains("all") {
            f = format!("all({})", f);
        }
        let v = parse_identifier(v, &modifiers)?;
        let mut map = Mapping::new();
        map.insert(f.into(), v);
        maps.push(map);
    }
    Ok((collect, maps))
}

fn merge(maps: Vec<Mapping>) -> Yaml {
    let mut m = Mapping::new();
    for map in maps {
        for (k, v) in map {
            m.insert(k, v);
        }
    }
    m.into()
}

fn detections_to_tau(detection: Detection) -> Result<Mapping> {
    let mut tau = Mapping::new();
    let mut det = Mapping::new();

    let condition = match detection.condition {
        Some(Yaml::String(s)) => s,
        Some(u) => bail!("unsupported condition: {:?}", u),
        None => bail!("missing condition"),
    };

    // Неэффективность не страшна: оптимизатор tau потом всё стряхнёт.
    let mut patches = HashMap::new();
    for (k, v) in detection.identifiers {
        let Some(k) = k.as_str().map(str::to_string) else {
            bail!("identifiers must be strings");
        };
        if k == "timeframe" {
            continue;
        }
        match v {
            Yaml::Sequence(sequence) => {
                let mut blocks = vec![];
                for (index, entry) in sequence.into_iter().enumerate() {
                    let Some(mapping) = entry.as_mapping() else {
                        bail!("keyless identifiers cannot be converted");
                    };
                    let (collect, maps) = convert_fields(mapping)?;
                    if collect {
                        blocks.push((format!("{}_{}", k, index), merge(maps)));
                    } else {
                        blocks.push((
                            format!("all({}_{})", k, index),
                            Yaml::Sequence(maps.into_iter().map(|m| m.into()).collect()),
                        ));
                    }
                }
                let joined = blocks
                    .iter()
                    .map(|(k, _)| k.as_str())
                    .collect::<Vec<_>>()
                    .join(" or ");
                patches.insert(k, format!("({})", joined));
                for (k, v) in blocks {
                    det.insert(k.into(), v);
                }
            }
            Yaml::Mapping(mapping) => {
                let (collect, maps) = convert_fields(&mapping)?;
                if collect {
                    det.insert(k.into(), merge(maps));
                } else {
                    det.insert(
                        Yaml::String(k.clone()),
                        Yaml::Sequence(maps.into_iter().map(|m| m.into()).collect()),
                    );
                    let ident = format!("all({})", k);
                    patches.insert(k, ident);
                }
            }
            _ => bail!("identifier blocks must be a mapping or a sequence of mappings"),
        }
    }

    let condition = condition
        .replace(" AND ", " and ")
        .replace(" NOT ", " not ")
        .replace(" OR ", " or ")
        .split_whitespace()
        .map(|ident| {
            let key = ident.trim_start_matches('(').trim_end_matches(')');
            match patches.get(key) {
                Some(v) => ident.replace(key, v),
                None => ident.to_owned(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ");

    let all_keys = |det: &Mapping| -> Vec<String> {
        det.iter()
            .filter_map(|(k, _)| k.as_str())
            .map(|key| patches.get(key).cloned().unwrap_or_else(|| key.to_owned()))
            .collect()
    };

    let condition = if condition == "all of them" {
        all_keys(&det).join(" and ")
    } else if condition == "1 of them" {
        all_keys(&det).join(" or ")
    } else {
        let mut mutated = vec![];
        let mut parts = condition.split_whitespace();
        while let Some(part) = parts.next() {
            let mut token = part;
            while let Some(tail) = token.strip_prefix('(') {
                mutated.push("(".to_owned());
                token = tail;
            }
            if token == "all" || token == "1" {
                if let Some(next) = parts.next() {
                    if next != "of" {
                        mutated.push(token.to_owned());
                        mutated.push(next.to_owned());
                        continue;
                    }
                    if let Some(next) = parts.next() {
                        let mut brackets = vec![];
                        let mut identifier = next;
                        while let Some(head) = identifier.strip_suffix(')') {
                            brackets.push(")".to_owned());
                            identifier = head;
                        }
                        if let Some(ident) = identifier.strip_suffix('*') {
                            let mut seen = HashSet::new();
                            let mut keys = vec![];
                            for (k, _) in &det {
                                let Some(key) = k.as_str() else { continue };
                                if !key.starts_with(ident) {
                                    continue;
                                }
                                let mut found = false;
                                for (x, y) in &patches {
                                    let c = y.strip_prefix('(').unwrap_or(y);
                                    let c = c.strip_suffix(')').unwrap_or(y);
                                    if c.split(' ').any(|p| p == key) {
                                        found = true;
                                        if seen.insert(x) {
                                            keys.push(y.to_owned());
                                        }
                                        break;
                                    }
                                }
                                if !found {
                                    keys.push(
                                        patches.get(key).cloned().unwrap_or_else(|| key.to_owned()),
                                    );
                                }
                            }
                            if keys.is_empty() {
                                bail!("could not find any applicable identifiers");
                            }
                            let op = if token == "all" { " and " } else { " or " };
                            mutated.push(format!("({})", keys.join(op)));
                        } else {
                            let key = patches
                                .get(identifier)
                                .map(String::as_str)
                                .unwrap_or(identifier);
                            let key = next.replace(identifier, key);
                            if part == "all" {
                                mutated.push(format!("all({})", key));
                            } else if part == "1" {
                                mutated.push(format!("of({}, 1)", key));
                            }
                        }
                        mutated.extend(brackets);
                        continue;
                    }
                }
            }
            mutated.push(token.to_owned());
        }
        mutated.join(" ").replace("( ", "(").replace(" )", ")")
    };
    if condition.unsupported() {
        bail!("unsupported condition: {condition}");
    }

    det.insert("condition".into(), condition.into());

    tau.insert("detection".into(), det.into());
    tau.insert("true_positives".into(), Sequence::new().into());
    tau.insert("true_negatives".into(), Sequence::new().into());

    Ok(tau)
}

fn level_of(level: &Option<String>) -> String {
    match level.as_deref() {
        Some(l @ ("critical" | "high" | "medium" | "low")) => l.to_owned(),
        _ => "info".to_owned(),
    }
}

fn finish(mut rule: Mapping, level: &Option<String>, tau: Mapping, agg: Option<Aggregate>) -> Yaml {
    rule.insert("level".into(), level_of(level).into());
    for (k, v) in tau {
        rule.insert(k, v);
    }
    if let Some(agg) = agg.and_then(|a| serde_yaml::to_value(a).ok()) {
        rule.insert("aggregate".into(), agg);
    }
    rule.into()
}

/// Переводит текст одного файла Sigma в одно или несколько правил tau
/// (несколько — у «коллекций» правил с `action: global`).
pub fn convert(contents: &str) -> Result<Vec<Yaml>> {
    let splitter = Regex::new(r"---\s*\n").expect("valid regex");

    let mut sigma: Vec<Sigma> = splitter
        .split(contents)
        .filter(|p| !p.trim().is_empty())
        .filter_map(|p| serde_yaml::from_str::<Sigma>(p).ok())
        .collect();

    if sigma.is_empty() {
        return Ok(vec![]);
    }

    let main = sigma.remove(0);
    let Some(base) = main.as_base() else {
        bail!("failed to parse sigma rule");
    };

    let mut rules = vec![];

    // Коллекции правил: https://github.com/SigmaHQ/sigma/wiki/Specification#rule-collections
    // Минимальная поддержка стилей, что встречаются в правилах для Windows.
    let mut single = false;
    if main
        .header
        .as_ref()
        .and_then(|m| m.action.as_ref())
        .is_some()
    {
        for sigma in sigma.into_iter() {
            if let Some(extension) = sigma.detection {
                let (detection, agg) = match &main.detection {
                    Some(d) => prepare(d.clone(), Some(extension)),
                    None => prepare(extension, None),
                }?;
                let tau = detections_to_tau(detection)?;
                rules.push(finish(base.clone(), &main.level, tau, agg));
            } else {
                single = true;
            }
        }
    } else {
        single = true;
        for sigma in sigma.into_iter() {
            let Some(rule) = sigma.as_base() else {
                bail!("failed to parse sigma rule");
            };
            if let Some(detection) = sigma.detection {
                let (detection, agg) = prepare(detection, None)?;
                let tau = detections_to_tau(detection)?;
                rules.push(finish(rule, &sigma.level, tau, agg));
            }
        }
    }

    if single {
        if let Some(detection) = main.detection {
            let (detection, agg) = prepare(detection, None)?;
            let tau = detections_to_tau(detection)?;
            rules.push(finish(base, &main.level, tau, agg));
        }
    }

    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unsupported_conditions() {
        let condition = "search_expression | aggregation_expression".to_owned();
        assert!(condition.unsupported());

        let condition = "selection*".to_owned();
        assert!(condition.unsupported());

        let condition = "1 of them".to_owned();
        assert!(condition.unsupported());
    }

    #[test]
    fn test_match_contains() {
        let x = "foobar".to_owned();
        assert_eq!(x.as_contains().unwrap(), "i*foobar*");

        let x = "\\\\foobar".to_owned();
        assert_eq!(x.as_contains().unwrap(), "i*\\foobar*");
    }

    #[test]
    fn test_match_endswith() {
        let x = "foobar".to_owned();
        assert_eq!(x.as_endswith().unwrap(), "i*foobar");

        let x = "\\\\foobar".to_owned();
        assert_eq!(x.as_endswith().unwrap(), "i*\\foobar");
    }

    #[test]
    fn test_match() {
        let x = "foobar".to_owned();
        assert_eq!(x.as_match().unwrap(), "ifoobar");

        let x = "*foobar".to_owned();
        assert_eq!(x.as_match().unwrap(), "i*foobar");

        let x = "foobar*".to_owned();
        assert_eq!(x.as_match().unwrap(), "ifoobar*");

        let x = "*foobar*".to_owned();
        assert_eq!(x.as_match().unwrap(), "i*foobar*");

        let x = "*\\\\foobar*".to_owned();
        assert_eq!(x.as_match().unwrap(), "i*\\foobar*");

        // Вложенные шаблоны требуют regex.
        let x = "foo*bar".to_owned();
        assert!(x.as_match().is_none());
        let x = "foo?bar".to_owned();
        assert!(x.as_match().is_none());
    }

    #[test]
    fn test_match_regex() {
        let x = "foobar".to_owned();
        assert_eq!(x.as_regex(false).unwrap(), "?foobar");

        let x = "foobar".to_owned();
        assert_eq!(x.as_regex(true).unwrap(), "i?foobar");

        let x = "foo*bar".to_owned();
        assert_eq!(x.as_regex(true).unwrap(), "i?foo.*bar");

        let x = "foo?bar".to_owned();
        assert_eq!(x.as_regex(true).unwrap(), "i?foo.bar");

        let x = r"foo\bar".to_owned();
        assert_eq!(x.as_regex(true).unwrap(), r"i?foo\\bar");

        let x = r"foo\\bar".to_owned();
        assert_eq!(x.as_regex(true).unwrap(), r"i?foo\\bar");

        let x = r"foo\\\\bar".to_owned();
        assert_eq!(x.as_regex(true).unwrap(), r"i?foo\\\\bar");

        let x = r"foo\\\\\?bar".to_owned();
        assert_eq!(x.as_regex(true).unwrap(), r"i?foo\\\\\?bar");

        let x = "foo.?bar".to_owned();
        assert_eq!(x.as_regex(true).unwrap(), "i?foo\\..bar");

        let x = ".+*?()|[]{}^$#&-~".to_owned();
        assert_eq!(
            x.as_regex(true).unwrap(),
            "i?\\.\\+.*.\\(\\)\\|\\[\\]\\{\\}\\^\\$\\#\\&\\-\\~"
        );

        let x = r"foobar\".to_owned();
        assert_eq!(x.as_regex(true).unwrap(), r"i?foobar\\");

        let x = r"foobar\{".to_owned();
        assert_eq!(x.as_regex(true).unwrap(), r"i?foobar\\\{");
    }

    #[test]
    fn test_match_startswith() {
        let x = "foobar".to_owned();
        assert_eq!(x.as_startswith().unwrap(), "ifoobar*");

        let x = "\\\\foobar".to_owned();
        assert_eq!(x.as_startswith().unwrap(), "i\\foobar*");
    }

    #[test]
    fn test_anchors_regex() {
        let expected: Yaml = serde_yaml::from_str(
            r#"
            array:
            - i?(?s)^a.c.*$
            - i?(?s)^.*a.c$
            - i?(?s)^a.c$
        "#,
        )
        .unwrap();
        let yaml: Yaml = serde_yaml::from_str(
            r#"
            array:
            - 'a?c*'
            - '*a?c'
            - a?c
        "#,
        )
        .unwrap();
        assert_eq!(parse_identifier(&yaml, &HashSet::new()).unwrap(), expected);

        let expected: Yaml = serde_yaml::from_str("foo:\n- i?(?s)^a.c\n").unwrap();
        let yaml: Yaml = serde_yaml::from_str("foo:\n- 'a?c'\n").unwrap();
        let mods = HashSet::from(["startswith".to_owned()]);
        assert_eq!(parse_identifier(&yaml, &mods).unwrap(), expected);

        let expected: Yaml = serde_yaml::from_str("bar:\n- i?(?s)a.c$\n").unwrap();
        let yaml: Yaml = serde_yaml::from_str("bar:\n- 'a?c'\n").unwrap();
        let mods = HashSet::from(["endswith".to_owned()]);
        assert_eq!(parse_identifier(&yaml, &mods).unwrap(), expected);
    }

    #[test]
    fn test_parse_identifier() {
        // В отличие от Chainsaw число становится строкой «i30».
        let expected: Yaml = serde_yaml::from_str(
            r#"
            array:
            - ia
            - ib
            - ic
            mapping:
                k1: iv1
                k2: iv2
            number: i30
            string: iabcd
            empty: i
        "#,
        )
        .unwrap();
        let yaml: Yaml = serde_yaml::from_str(
            r#"
            array:
            - a
            - b
            - c
            mapping:
                k1: v1
                k2: v2
            number: 30
            string: abcd
            empty: null
        "#,
        )
        .unwrap();
        assert_eq!(parse_identifier(&yaml, &HashSet::new()).unwrap(), expected);
    }

    #[test]
    fn test_parse_identifier_bool() {
        let expected: Yaml =
            serde_yaml::from_str("initiated: itrue\nsigned: ifalse\nlist:\n- itrue\n- ifalse\n")
                .unwrap();
        let yaml: Yaml =
            serde_yaml::from_str("initiated: true\nsigned: false\nlist:\n- true\n- false\n")
                .unwrap();
        assert_eq!(parse_identifier(&yaml, &HashSet::new()).unwrap(), expected);
    }

    #[test]
    fn test_windash_expansion() {
        let expected: Yaml = serde_yaml::from_str(
            "array:\n- i-a\n- i/a\n- i–a\n- i—a\n- i―a\n- i-b\n- i/b\n- i–b\n- i—b\n- i―b\n",
        )
        .unwrap();
        let yaml: Yaml = serde_yaml::from_str("array:\n- -a\n- -b\n").unwrap();
        let mods = HashSet::from(["windash".to_owned()]);
        assert_eq!(parse_identifier(&yaml, &mods).unwrap(), expected);
    }

    #[test]
    fn test_base64offset() {
        // Значения из спецификации Sigma для 'http://'.
        let yaml = Yaml::String("http://".into());
        let mods = HashSet::from(["base64offset".to_owned(), "contains".to_owned()]);
        let expected: Yaml =
            serde_yaml::from_str("- i*aHR0cDovL*\n- i*h0dHA6Ly*\n- i*odHRwOi8v*\n").unwrap();
        assert_eq!(parse_identifier(&yaml, &mods).unwrap(), expected);
    }

    #[test]
    fn test_unsupported_modifier_is_error() {
        let yaml: Yaml = serde_yaml::from_str("a: b").unwrap();
        let mods = HashSet::from(["cidr".to_owned()]);
        assert!(parse_identifier(&yaml, &mods).is_err());
    }

    #[test]
    fn test_prepare() {
        let expected: Detection =
            serde_yaml::from_str("A:\n  string: abcd\ncondition: A\n").unwrap();
        let detection: Detection =
            serde_yaml::from_str("A:\n  string: abcd\ncondition: A\n").unwrap();
        let (detection, _) = prepare(detection, None).unwrap();
        assert_eq!(detection, expected);
    }

    #[test]
    fn test_prepare_group() {
        let expected: Detection =
            serde_yaml::from_str("A:\n  string: abcd\nB:\n  string: efgh\ncondition: A and B\n")
                .unwrap();
        let base: Detection = serde_yaml::from_str("A:\n  string: abcd\ncondition: A\n").unwrap();
        let detection: Detection =
            serde_yaml::from_str("B:\n  string: efgh\ncondition: A and B\n").unwrap();
        let (detection, _) = prepare(base, Some(detection)).unwrap();
        assert_eq!(detection, expected);
    }

    #[test]
    fn test_prepare_aggregation() {
        let detection: Detection =
            serde_yaml::from_str("A:\n  x: y\ncondition: A | count() by Host > 5\n").unwrap();
        let (_, agg) = prepare(detection, None).unwrap();
        let agg = agg.unwrap();
        assert_eq!(agg.count, ">5");
        assert_eq!(agg.fields, vec!["Host".to_owned()]);
    }

    #[test]
    fn test_detection_to_tau_0() {
        let expected: Yaml = serde_yaml::from_str(
            r#"
            detection:
                A:
                    array:
                    - ia
                    - ib
                    - ic
                    mapping:
                        k1: iv1
                        k2: iv2
                    number: i30
                    string: iabcd
                B:
                    - string: i*foobar*
                    - string: i*foobar
                    - string: ?foobar
                    - string: ifoobar*
                C_0:
                    string: i*foobar*
                C_1:
                    string: i*foobar
                C_2:
                    string: ?foobar
                C_3:
                    string: ifoobar*
                condition: A and all(B) and (C_0 or C_1 or C_2 or C_3)
            true_negatives: []
            true_positives: []
        "#,
        )
        .unwrap();
        let detection: Detection = serde_yaml::from_str(
            r#"
            A:
                array:
                - a
                - b
                - c
                mapping:
                    k1: v1
                    k2: v2
                number: 30
                string: abcd
            B:
                string|contains: foobar
                string|endswith: foobar
                string|re: foobar
                string|startswith: foobar
            C:
                - string|contains: foobar
                - string|endswith: foobar
                - string|re: foobar
                - string|startswith: foobar
            condition: A and B and C
        "#,
        )
        .unwrap();
        let detection = detections_to_tau(detection).unwrap();
        assert_eq!(detection, *expected.as_mapping().unwrap());
    }

    #[test]
    fn test_detection_to_tau_all_of_them() {
        let expected: Yaml = serde_yaml::from_str(
            r#"
            detection:
                A:
                    string: iabcd
                B:
                    string: iefgh
                condition: A and B
            true_negatives: []
            true_positives: []
        "#,
        )
        .unwrap();
        let detection: Detection = serde_yaml::from_str(
            "A:\n  string: abcd\nB:\n  string: efgh\ncondition: all of them\n",
        )
        .unwrap();
        let detection = detections_to_tau(detection).unwrap();
        assert_eq!(detection, *expected.as_mapping().unwrap());
    }

    #[test]
    fn test_one_of_selection_wildcard() {
        let detection: Detection = serde_yaml::from_str(
            "selection_a:\n  x: a\nselection_b:\n  y: b\nfilter:\n  z: c\ncondition: 1 of selection_* and not filter\n",
        )
        .unwrap();
        let tau = detections_to_tau(detection).unwrap();
        let cond = tau["detection"]["condition"].as_str().unwrap();
        assert_eq!(cond, "(selection_a or selection_b) and not filter");
    }

    #[test]
    fn test_keywords_are_rejected() {
        let detection: Detection =
            serde_yaml::from_str("keywords:\n  - evil\ncondition: keywords\n").unwrap();
        assert!(detections_to_tau(detection).is_err());
    }
}
