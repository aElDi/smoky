//! Загрузка пакета правил Sigma и проверка событий.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_yaml::Value as Yaml;
use tau_engine::{Optimisations, Rule as Tau};

use crate::convert::{convert, LogSource};
use crate::correlate::{self, Correlation, CorrelationHits, Ref};
use crate::event::{Event, View};
use crate::mapping::{sources, Source};

/// Файл правила больше этого не читаем: в SigmaHQ самые большие — десятки КБ.
const MAX_RULE_FILE: u64 = 512 * 1024;
/// Предел числа файлов в пакете: в полном SigmaHQ их ~3 000 на Windows.
const MAX_RULE_FILES: usize = 20_000;
/// Журналы, которые нельзя читать целиком: правило без EventID для них пропускаем.
const HEAVY_CHANNELS: [&str; 2] = ["Security", "System"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Level {
    pub(crate) fn parse(s: &str) -> Level {
        match s {
            "critical" => Level::Critical,
            "high" => Level::High,
            "medium" => Level::Medium,
            "low" => Level::Low,
            _ => Level::Info,
        }
    }
}

/// Правило, готовое к проверке событий.
#[derive(Clone, Debug)]
pub struct SigmaRule {
    pub id: String,
    /// Имя для ссылок из корреляций (`name:`); может быть пустым.
    pub name: String,
    /// Показывать находку по самому правилу. Нет — если на него ссылается
    /// корреляция без `generate: true` (правило — только её часть).
    pub generate: bool,
    pub title: String,
    pub description: String,
    pub level: Level,
    pub status: String,
    pub authors: Vec<String>,
    pub tags: Vec<String>,
    pub references: Vec<String>,
    pub falsepositives: Vec<String>,
    pub logsource: LogSource,
    /// Путь файла относительно папки пакета.
    pub file: String,
    pub sources: Vec<Source>,
    /// ID событий из условия правила (`EventID: ...`); `None` — правило их не задаёт.
    pub event_ids: Option<Vec<u32>>,
    tau: Tau,
}

impl SigmaRule {
    /// Совпадает ли событие с правилом хотя бы через один из его источников.
    pub fn matches(&self, event: &Event) -> bool {
        self.sources.iter().any(|s| self.matches_via(s, event))
    }

    fn matches_via(&self, source: &Source, event: &Event) -> bool {
        if !source.channel.eq_ignore_ascii_case(&event.channel) {
            return false;
        }
        let ids_ok = if source.event_ids.is_empty() {
            self.event_ids
                .as_ref()
                .is_none_or(|ids| ids.contains(&event.id))
        } else {
            source.event_ids.contains(&event.id)
        };
        ids_ok
            && self.tau.matches(&View {
                event,
                renames: source.renames,
            })
    }
}

/// Почему правило не загружено.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "detail")]
pub enum SkipReason {
    /// Не разобралось: модификатор, условие, синтаксис.
    Unsupported(String),
    /// Агрегация (`| count() by ...`): нужен счёт по окну, в v1 нет.
    Aggregation,
    /// Источник не Windows или журнал нам неизвестен.
    LogSource,
    /// Отключено в настройках (`skip_ids`) или статус deprecated/unsupported.
    Disabled,
    /// Не задаёт ID событий, а журнал большой (Security, System): пришлось бы читать его весь.
    WholeChannel,
}

#[derive(Clone, Debug, Serialize)]
pub struct Skipped {
    pub file: String,
    pub reason: SkipReason,
}

/// Набор правил с индексом по каналу.
#[derive(Debug, Default)]
pub struct Engine {
    rules: Vec<SigmaRule>,
    skipped: Vec<Skipped>,
    files: usize,
    by_channel: HashMap<String, Vec<(usize, Source)>>,
    /// Имя и id правила → индекс.
    by_name: HashMap<String, usize>,
    correlations: Vec<Correlation>,
    /// Разрешённые ссылки каждой корреляции; `None` — не все нашлись.
    corr_refs: Vec<Option<Vec<Ref>>>,
    /// Правила, события которых нужны корреляциям.
    referenced: HashSet<usize>,
}

/// Папка встроенных правил в именах файлов.
const BUILTIN_PREFIX: &str = "smoky/";

/// Встроенные правила smoky: базовые правила и корреляции к ним.
const BUILTIN: &[(&str, &str)] = &[(
    "smoky/correlations.yml",
    include_str!("../rules/correlations.yml"),
)];

/// Документы YAML одного файла (разделитель — строка `---`).
fn split_docs(text: &str) -> Vec<&str> {
    static SEP: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"(?m)^---[ \t]*\r?$").expect("valid regex"));
    SEP.split(text).filter(|d| !d.trim().is_empty()).collect()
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

/// ID событий из условия: значения полей `EventID` во всех блоках.
/// `None`, если поля нет или значение не точное число.
fn event_ids(detection: &Yaml) -> Option<Vec<u32>> {
    fn walk(y: &Yaml, under: bool, out: &mut BTreeSet<u32>, exact: &mut bool) {
        match y {
            Yaml::Mapping(m) => {
                for (k, v) in m {
                    let is_id = k
                        .as_str()
                        .is_some_and(|k| k == "EventID" || k == "all(EventID)");
                    walk(v, is_id, out, exact);
                }
            }
            Yaml::Sequence(s) => s.iter().for_each(|v| walk(v, under, out, exact)),
            Yaml::String(s) if under => match s.strip_prefix('i').and_then(|n| n.parse().ok()) {
                Some(n) => {
                    out.insert(n);
                }
                None => *exact = false,
            },
            _ => {}
        }
    }
    let mut out = BTreeSet::new();
    let mut exact = true;
    walk(detection, false, &mut out, &mut exact);
    (exact && !out.is_empty()).then(|| out.into_iter().collect())
}

impl Engine {
    /// Загружает все `.yml` из папки (рекурсивно). Ошибки отдельных правил
    /// не прерывают загрузку, а попадают в `skipped`.
    pub fn load_dir(dir: &Path, skip_ids: &HashSet<String>) -> std::io::Result<Engine> {
        if !dir.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("нет папки правил Sigma: {}", dir.display()),
            ));
        }
        let mut engine = Engine::default();
        let mut paths: Vec<_> = walkdir::WalkDir::new(dir)
            .follow_links(false)
            .into_iter()
            .filter_map(Result::ok)
            .filter(|e| e.file_type().is_file())
            .filter(|e| {
                e.path().extension().is_some_and(|x| {
                    x.eq_ignore_ascii_case("yml") || x.eq_ignore_ascii_case("yaml")
                })
            })
            .take(MAX_RULE_FILES)
            .map(|e| e.into_path())
            .collect();
        paths.sort();
        for path in paths {
            let file = path
                .strip_prefix(dir)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let too_big = std::fs::metadata(&path)
                .map(|m| m.len() > MAX_RULE_FILE)
                .unwrap_or(true);
            let text = if too_big {
                Err("file too large or unreadable".to_owned())
            } else {
                std::fs::read_to_string(&path).map_err(|e| e.to_string())
            };
            match text {
                Ok(text) => engine.add(&file, &text, skip_ids),
                Err(e) => {
                    engine.files += 1;
                    engine.skipped.push(Skipped {
                        file,
                        reason: SkipReason::Unsupported(e),
                    });
                }
            }
        }
        Ok(engine)
    }

    /// Добавляет встроенные правила smoky (корреляции и их базовые
    /// правила). Каждый документ файла — отдельное правило.
    pub fn add_builtin(&mut self, skip_ids: &HashSet<String>) {
        for (file, text) in BUILTIN {
            for doc in split_docs(text) {
                self.add(file, doc, skip_ids);
                self.files -= 1;
            }
            self.files += 1;
        }
    }

    /// Проверка файла правил сообщества (для тестов в CI): файл загружается
    /// целиком, у каждого документа есть `id`, `level`, `author` и
    /// `references`. Возвращает id документов.
    pub fn check_community(name: &str, text: &str) -> Result<Vec<String>, String> {
        let mut e = Engine::default();
        e.add(&format!("community/{name}"), text, &HashSet::new());
        if let Some(s) = e.skipped.first() {
            return Err(format!("{name}: not loaded: {:?}", s.reason));
        }
        if e.rules.is_empty() && e.correlations.is_empty() {
            return Err(format!("{name}: no rules"));
        }
        let mut ids = Vec::new();
        for doc in split_docs(text) {
            let y: Yaml = serde_yaml::from_str(doc).map_err(|err| format!("{name}: {err}"))?;
            let map = y
                .as_mapping()
                .ok_or_else(|| format!("{name}: not a YAML mapping"))?;
            let id = string(map, "id");
            if id.is_empty() {
                return Err(format!("{name}: a rule without id"));
            }
            for key in ["level", "author"] {
                if string(map, key).is_empty() {
                    return Err(format!("{name}: {id}: no {key}"));
                }
            }
            if strings(map, "references").is_empty() {
                return Err(format!("{name}: {id}: no references (the issue)"));
            }
            ids.push(id);
        }
        Ok(ids)
    }

    /// Правила сообщества (`rules/community/sigma`): дают находки, как
    /// скачанные, в отличие от базовых правил встроенных корреляций.
    pub fn add_community(&mut self, files: &[(&str, &str)], skip_ids: &HashSet<String>) {
        for (name, text) in files {
            self.add(&format!("community/{name}"), text, skip_ids);
        }
    }

    /// Добавляет правила из текста одного файла.
    pub fn add(&mut self, file: &str, text: &str, skip_ids: &HashSet<String>) {
        self.files += 1;
        // Корреляции — отдельными документами; остальные документы такого
        // файла — обычные правила, каждое само по себе
        let docs = split_docs(text);
        let parsed: Vec<Option<Yaml>> = docs.iter().map(|d| serde_yaml::from_str(d).ok()).collect();
        if parsed.iter().flatten().any(correlate::is_correlation) {
            for (doc, yaml) in docs.iter().zip(parsed) {
                match yaml {
                    Some(y) if correlate::is_correlation(&y) => {
                        self.add_correlation(file, &y, skip_ids)
                    }
                    _ => {
                        self.add_rules(file, doc, skip_ids);
                    }
                }
            }
        } else {
            self.add_rules(file, text, skip_ids);
        }
        self.link();
    }

    fn add_correlation(&mut self, file: &str, doc: &Yaml, skip_ids: &HashSet<String>) {
        let skip = |reason| Skipped {
            file: file.to_owned(),
            reason,
        };
        match correlate::parse(file, doc) {
            Ok(c)
                if skip_ids.contains(&c.id)
                    || matches!(c.status.as_str(), "deprecated" | "unsupported") =>
            {
                self.skipped.push(skip(SkipReason::Disabled));
            }
            Ok(c) => {
                self.correlations.push(c);
                self.corr_refs.push(None);
            }
            Err(e) => self.skipped.push(skip(SkipReason::Unsupported(e))),
        }
    }

    /// Разрешить ссылки корреляций и отметить правила, которые им нужны.
    fn link(&mut self) {
        if self.correlations.is_empty() && self.referenced.is_empty() {
            return;
        }
        let corr_by_name: HashMap<&str, usize> = self
            .correlations
            .iter()
            .enumerate()
            .flat_map(|(i, c)| [(c.name.as_str(), i), (c.id.as_str(), i)])
            .filter(|(n, _)| !n.is_empty())
            .collect();
        self.referenced.clear();
        for r in &mut self.rules {
            r.generate = !r.file.starts_with(BUILTIN_PREFIX);
        }
        let mut silenced = Vec::new();
        for (i, c) in self.correlations.iter().enumerate() {
            let refs: Option<Vec<Ref>> = c
                .rules
                .iter()
                .map(|name| {
                    self.by_name
                        .get(name)
                        .map(|&r| Ref::Rule(r))
                        .or_else(|| corr_by_name.get(name.as_str()).map(|&k| Ref::Corr(k)))
                })
                .collect();
            if let Some(refs) = &refs {
                for r in refs {
                    if let Ref::Rule(k) = r {
                        self.referenced.insert(*k);
                        if !c.generate {
                            silenced.push(*k);
                        }
                    }
                }
            }
            self.corr_refs[i] = refs;
        }
        for k in silenced {
            self.rules[k].generate = false;
        }
    }

    /// Корреляции, загруженные вместе с правилами.
    pub fn correlations(&self) -> &[Correlation] {
        &self.correlations
    }

    /// Нужны ли события правила корреляциям.
    pub(crate) fn is_referenced(&self, index: usize) -> bool {
        self.referenced.contains(&index)
    }

    /// Посчитать корреляции по запомненным событиям. Результат — по
    /// индексу в [`Engine::correlations`].
    pub fn correlate(&self, hits: &crate::Hits) -> Vec<CorrelationHits> {
        let names = |i: usize| -> Vec<&str> {
            let r = &self.rules[i];
            [r.name.as_str(), r.id.as_str()]
                .into_iter()
                .filter(|n| !n.is_empty())
                .collect()
        };
        correlate::evaluate(
            &self.correlations,
            &self.corr_refs,
            &correlate::Inputs {
                occurrences: hits.occurrences(),
                rule_names: &names,
            },
        )
    }

    fn add_rules(&mut self, file: &str, text: &str, skip_ids: &HashSet<String>) {
        let skip = |reason| Skipped {
            file: file.to_owned(),
            reason,
        };
        let converted = match convert(text) {
            Ok(c) => c,
            Err(e) => {
                self.skipped
                    .push(skip(SkipReason::Unsupported(format!("{e:#}"))));
                return;
            }
        };
        for yaml in converted {
            match self.build(file, yaml, skip_ids) {
                Ok(rule) => self.push(rule),
                Err(reason) => self.skipped.push(skip(reason)),
            }
        }
    }

    fn build(
        &self,
        file: &str,
        yaml: Yaml,
        skip_ids: &HashSet<String>,
    ) -> Result<SigmaRule, SkipReason> {
        let Some(map) = yaml.as_mapping() else {
            return Err(SkipReason::Unsupported("not a mapping".into()));
        };
        if map.contains_key("aggregate") {
            return Err(SkipReason::Aggregation);
        }
        let id = string(map, "id");
        let status = string(map, "status");
        if skip_ids.contains(&id) || matches!(status.as_str(), "deprecated" | "unsupported") {
            return Err(SkipReason::Disabled);
        }
        let logsource: LogSource = map
            .get("logsource")
            .and_then(|l| serde_yaml::from_value(l.clone()).ok())
            .unwrap_or_default();
        let Some(sources) = sources(&logsource) else {
            return Err(SkipReason::LogSource);
        };
        let event_ids = map.get("detection").and_then(event_ids);
        let heavy = |s: &Source| {
            HEAVY_CHANNELS
                .iter()
                .any(|c| c.eq_ignore_ascii_case(s.channel))
        };
        if event_ids.is_none() && sources.iter().any(|s| s.event_ids.is_empty() && heavy(s)) {
            return Err(SkipReason::WholeChannel);
        }
        let tau = Tau::from_value(yaml.clone())
            .map_err(|e| SkipReason::Unsupported(e.to_string()))?
            .optimise(Optimisations::default());
        Ok(SigmaRule {
            name: string(map, "name"),
            // Базовые правила smoky — только части корреляций
            generate: !file.starts_with(BUILTIN_PREFIX),
            title: string(map, "title"),
            description: string(map, "description"),
            level: Level::parse(&string(map, "level")),
            status,
            authors: strings(map, "authors"),
            tags: strings(map, "tags"),
            references: strings(map, "references"),
            falsepositives: strings(map, "falsepositives"),
            logsource,
            file: file.to_owned(),
            sources,
            event_ids,
            tau,
            id,
        })
    }

    fn push(&mut self, rule: SigmaRule) {
        let index = self.rules.len();
        for n in [&rule.name, &rule.id] {
            if !n.is_empty() {
                self.by_name.entry(n.clone()).or_insert(index);
            }
        }
        for s in &rule.sources {
            self.by_channel
                .entry(s.channel.to_ascii_lowercase())
                .or_default()
                .push((index, *s));
        }
        self.rules.push(rule);
    }

    pub fn rules(&self) -> &[SigmaRule] {
        &self.rules
    }

    pub fn skipped(&self) -> &[Skipped] {
        &self.skipped
    }

    /// Сколько файлов правил прочитано.
    pub fn files(&self) -> usize {
        self.files
    }

    /// Какие журналы и ID читать: `None` в значении — все события канала.
    pub fn query_plan(&self) -> BTreeMap<&'static str, Option<BTreeSet<u32>>> {
        let mut plan: BTreeMap<&'static str, Option<BTreeSet<u32>>> = BTreeMap::new();
        for rule in &self.rules {
            for s in &rule.sources {
                let ids: Option<BTreeSet<u32>> = if !s.event_ids.is_empty() {
                    Some(s.event_ids.iter().copied().collect())
                } else {
                    rule.event_ids.as_ref().map(|v| v.iter().copied().collect())
                };
                match plan.get_mut(s.channel) {
                    None => {
                        plan.insert(s.channel, ids);
                    }
                    Some(None) => {}
                    Some(slot @ Some(_)) => match ids {
                        None => *slot = None,
                        Some(ids) => slot
                            .as_mut()
                            .into_iter()
                            .for_each(|set| set.extend(ids.iter())),
                    },
                }
            }
        }
        plan
    }

    /// Правила, с которыми совпало событие.
    pub fn matching<'a>(&'a self, event: &'a Event) -> impl Iterator<Item = &'a SigmaRule> + 'a {
        self.matching_indices(event).map(|i| &self.rules[i])
    }

    /// Индексы совпавших правил в [`Engine::rules`].
    pub(crate) fn matching_indices<'a>(
        &'a self,
        event: &'a Event,
    ) -> impl Iterator<Item = usize> + 'a {
        let entries = self
            .by_channel
            .get(&event.channel.to_ascii_lowercase())
            .map(Vec::as_slice)
            .unwrap_or_default();
        let mut last = usize::MAX;
        entries.iter().filter_map(move |(index, source)| {
            // Один и тот же канал у правила дважды не встречается, но на всякий случай.
            if *index == last {
                return None;
            }
            if self.rules[*index].matches_via(source, event) {
                last = *index;
                Some(*index)
            } else {
                None
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn community_check() {
        let good = r#"
title: Test community rule
id: 2f6d1c3e-8a4b-4c1d-9e2f-0a1b2c3d4e5f
status: experimental
description: test
author: smoky community
references:
    - https://github.com/digital-bombyx/smoky/issues/1
logsource:
    product: windows
    service: system
detection:
    selection:
        EventID: 7045
        ImagePath|contains: '\Users\Public\'
    condition: selection
level: high
"#;
        assert_eq!(
            Engine::check_community("good.yml", good).unwrap(),
            ["2f6d1c3e-8a4b-4c1d-9e2f-0a1b2c3d4e5f"]
        );
        let no_refs = good.replace(
            "references:\n    - https://github.com/digital-bombyx/smoky/issues/1\n",
            "",
        );
        assert!(Engine::check_community("r.yml", &no_refs)
            .unwrap_err()
            .contains("references"));
        let no_level = good.replace("level: high\n", "");
        assert!(Engine::check_community("l.yml", &no_level)
            .unwrap_err()
            .contains("level"));
        let linux = good.replace("product: windows\n    service: system", "product: linux");
        assert!(Engine::check_community("x.yml", &linux)
            .unwrap_err()
            .contains("not loaded"));
    }

    const PS_RULE: &str = r#"
title: Malicious PowerShell Keywords
id: ps-1
status: test
description: test
author: A, B
tags:
    - attack.execution
    - attack.t1059.001
logsource:
    product: windows
    category: ps_script
detection:
    selection:
        ScriptBlockText|contains:
            - 'Invoke-Mimikatz'
            - 'AdjustTokenPrivileges'
    condition: selection
falsepositives:
    - Unknown
level: high
"#;

    const PROC_RULE: &str = r#"
title: Suspicious Encoded PowerShell
id: proc-1
status: stable
description: test
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        Image|endswith: '\powershell.exe'
        CommandLine|contains|windash: ' -enc '
    filter_optional:
        OriginalFileName: 'legit.exe'
    filter_parent:
        ParentImage|endswith: '\trusted.exe'
    condition: selection and not 1 of filter_*
level: critical
"#;

    const SERVICE_RULE: &str = r#"
title: Service With Suspicious Path
id: svc-1
status: test
description: test
logsource:
    product: windows
    service: system
detection:
    selection:
        Provider_Name: 'Service Control Manager'
        EventID: 7045
        ImagePath|contains: '\AppData\'
    condition: selection
level: high
"#;

    const AGG_RULE: &str = r#"
title: Many Failed Logons
id: agg-1
status: test
description: test
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4625
    condition: selection | count() by TargetUserName > 10
level: medium
"#;

    fn engine(rules: &[&str]) -> Engine {
        let mut e = Engine::default();
        for (i, r) in rules.iter().enumerate() {
            e.add(&format!("r{i}.yml"), r, &HashSet::new());
        }
        e
    }

    fn ev(channel: &str, id: u32, fields: &[(&str, &str)]) -> Event {
        Event {
            channel: channel.into(),
            id,
            fields: fields
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn ps_script_rule_matches_4104() {
        let e = engine(&[PS_RULE]);
        let rule = &e.rules()[0];
        assert_eq!(rule.level, Level::High);
        assert_eq!(rule.authors, vec!["A", "B"]);
        assert!(rule.tags.contains(&"attack.t1059.001".to_owned()));
        let hit = ev(
            crate::mapping::POWERSHELL,
            4104,
            &[("ScriptBlockText", "x; invoke-mimikatz -dump")],
        );
        assert_eq!(e.matching(&hit).count(), 1);
        let other_id = ev(
            crate::mapping::POWERSHELL,
            4103,
            &[("ScriptBlockText", "Invoke-Mimikatz")],
        );
        assert_eq!(e.matching(&other_id).count(), 0);
        let clean = ev(
            crate::mapping::POWERSHELL,
            4104,
            &[("ScriptBlockText", "Get-Date")],
        );
        assert_eq!(e.matching(&clean).count(), 0);
    }

    #[test]
    fn process_creation_works_on_4688_with_aliases() {
        let e = engine(&[PROC_RULE]);
        let fields = [
            (
                "NewProcessName",
                "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            ),
            ("ParentProcessName", "C:\\Windows\\explorer.exe"),
            ("CommandLine", "powershell.exe /enc SQBFAFgA"),
        ];
        // Фильтр по OriginalFileName, которого в 4688 нет, не глушит правило.
        assert_eq!(e.matching(&ev("Security", 4688, &fields)).count(), 1);

        let mut filtered = fields;
        filtered[1] = ("ParentProcessName", "C:\\Tools\\trusted.exe");
        assert_eq!(e.matching(&ev("Security", 4688, &filtered)).count(), 0);

        // То же через Sysmon 1, с родными именами полей.
        let sysmon = ev(
            crate::mapping::SYSMON,
            1,
            &[
                ("Image", "C:\\x\\powershell.exe"),
                ("CommandLine", "powershell -enc AAAA"),
                ("OriginalFileName", "PowerShell.EXE"),
            ],
        );
        assert_eq!(e.matching(&sysmon).count(), 1);
        // Другой ID в Security не подходит.
        assert_eq!(e.matching(&ev("Security", 4689, &fields)).count(), 0);
    }

    #[test]
    fn service_rule_uses_its_own_event_id() {
        let e = engine(&[SERVICE_RULE]);
        assert_eq!(e.rules()[0].event_ids, Some(vec![7045]));
        let mut hit = ev(
            "System",
            7045,
            &[("ImagePath", "C:\\Users\\u\\AppData\\Roaming\\x.exe")],
        );
        hit.provider = "Service Control Manager".into();
        assert_eq!(e.matching(&hit).count(), 1);
        hit.id = 7036;
        assert_eq!(e.matching(&hit).count(), 0);
    }

    #[test]
    fn skips_aggregation_disabled_and_foreign() {
        let linux = PS_RULE.replace("product: windows", "product: linux");
        let mut e = engine(&[AGG_RULE, &linux, "not: [valid", "title: x\nlogsource: {product: windows, service: system}\ndetection:\n  keywords: [a]\n  condition: keywords\n"]);
        let reasons: Vec<_> = e.skipped().iter().map(|s| &s.reason).collect();
        assert_eq!(reasons[0], &SkipReason::Aggregation);
        assert_eq!(reasons[1], &SkipReason::LogSource);
        assert!(matches!(reasons[2], SkipReason::Unsupported(_)));
        assert_eq!(e.rules().len(), 0);

        e.add("ps.yml", PS_RULE, &HashSet::from(["ps-1".to_owned()]));
        assert_eq!(e.skipped().last().unwrap().reason, SkipReason::Disabled);
        assert_eq!(e.files(), 5);
    }

    #[test]
    fn query_plan_merges_ids() {
        let e = engine(&[PS_RULE, PROC_RULE, SERVICE_RULE]);
        let plan = e.query_plan();
        assert_eq!(
            plan[crate::mapping::POWERSHELL],
            Some(BTreeSet::from([4104]))
        );
        assert_eq!(plan["Security"], Some(BTreeSet::from([4688])));
        assert_eq!(plan[crate::mapping::SYSMON], Some(BTreeSet::from([1])));
        assert_eq!(plan["System"], Some(BTreeSet::from([7045])));

        let any = |service: &str| {
            format!("title: any\nid: any\nlogsource: {{product: windows, service: {service}}}\ndetection:\n  s:\n    Provider_Name: X\n  condition: s\nlevel: high\n")
        };
        let mut all = engine(&[SERVICE_RULE]);
        all.add("any.yml", &any("powershell-classic"), &HashSet::new());
        assert_eq!(all.query_plan()[crate::mapping::POWERSHELL_CLASSIC], None);
        // Security и System целиком не читаем.
        all.add("sys.yml", &any("system"), &HashSet::new());
        assert_eq!(
            all.skipped().last().unwrap().reason,
            SkipReason::WholeChannel
        );
        assert_eq!(all.query_plan()["System"], Some(BTreeSet::from([7045])));
    }

    #[test]
    fn null_means_empty_or_missing() {
        let rule = "title: n\nid: n\nlogsource: {product: windows, service: system}\ndetection:\n  s:\n    EventID: 1\n    Description: null\n  condition: s\nlevel: high\n";
        let e = engine(&[rule]);
        assert_eq!(e.matching(&ev("System", 1, &[])).count(), 1);
        assert_eq!(
            e.matching(&ev("System", 1, &[("Description", "")])).count(),
            1
        );
        assert_eq!(
            e.matching(&ev("System", 1, &[("Description", "x")]))
                .count(),
            0
        );
    }
}
