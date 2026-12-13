//! Прогнать журналы этого компьютера через пакет Sigma и вывести итог.
//! `cargo run --release -p smoky-collectors --example sigma_scan -- <rules/windows> [дней]`

use std::collections::HashSet;
use std::time::Instant;

use smoky_sigma::{ChannelStatus, Engine};

fn main() {
    let mut args = std::env::args().skip(1);
    let dir = args.next().expect("укажите папку с правилами");
    let days: u32 = args.next().and_then(|d| d.parse().ok()).unwrap_or(7);

    let t = Instant::now();
    let engine = Engine::load_dir(dir.as_ref(), &HashSet::new()).expect("папка правил");
    println!(
        "правил {}, пропущено {}, загрузка {:?}",
        engine.rules().len(),
        engine.skipped().len(),
        t.elapsed()
    );

    let t = Instant::now();
    let result =
        smoky_collectors::events::sigma_scan(&engine, days, &|| false).expect("не отменяли");
    println!(
        "прочитано событий {} за {} дн., проверка {:?}",
        result.events_read,
        result.window_days,
        t.elapsed()
    );
    for c in &result.channels {
        let s = match &c.status {
            ChannelStatus::Read { events, truncated } => {
                format!("{events}{}", if *truncated { " (лимит)" } else { "" })
            }
            other => format!("{other:?}"),
        };
        println!("  {:<70} {s}", c.channel);
    }
    println!("совпадения:");
    for (rule, hits) in result.hits.iter(&engine) {
        println!(
            "  [{:?}] {} — {} раз ({})",
            rule.level, rule.title, hits.count, rule.file
        );
        if let Some(e) = hits.events.first() {
            println!("      {} {} #{}", e.time, e.channel, e.id);
        }
    }
}
