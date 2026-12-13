//! Сколько правил пакета загрузилось и почему остальные пропущены.
//! `cargo run -p smoky-sigma --example stats -- <папка rules/windows>`

use std::collections::{BTreeMap, HashSet};

use smoky_sigma::{Engine, SkipReason};

fn main() {
    let dir = std::env::args().nth(1).expect("укажите папку с правилами");
    let started = std::time::Instant::now();
    let mut engine = Engine::load_dir(dir.as_ref(), &HashSet::new()).expect("папка правил");
    engine.add_builtin(&HashSet::new());
    println!(
        "файлов {}, правил {}, пропущено {} за {:?}",
        engine.files(),
        engine.rules().len(),
        engine.skipped().len(),
        started.elapsed()
    );

    let mut by_level: BTreeMap<String, usize> = BTreeMap::new();
    for r in engine.rules() {
        *by_level.entry(format!("{:?}", r.level)).or_default() += 1;
    }
    println!("по уровню: {by_level:?}");
    println!("корреляций: {}", engine.correlations().len());

    let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
    for s in engine.skipped() {
        let key = match &s.reason {
            SkipReason::Unsupported(e) => {
                format!("unsupported: {}", e.lines().next().unwrap_or(""))
            }
            other => format!("{other:?}"),
        };
        *reasons.entry(key).or_default() += 1;
    }
    let mut reasons: Vec<_> = reasons.into_iter().collect();
    reasons.sort_by_key(|r| std::cmp::Reverse(r.1));
    for (r, n) in reasons.iter().take(25) {
        println!("{n:5}  {r}");
    }

    println!("правила без ID событий (читают весь канал):");
    for r in engine.rules() {
        if r.event_ids.is_none() && r.sources.iter().any(|s| s.event_ids.is_empty()) {
            println!("  {} — {}", r.file, r.title);
        }
    }

    println!("план чтения журналов:");
    for (channel, ids) in engine.query_plan() {
        match ids {
            Some(ids) => println!("  {channel}: {ids:?}"),
            None => println!("  {channel}: все события"),
        }
    }
}
