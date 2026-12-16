//! smoky — интерфейс. Окно на Tauri 2, вся работа — в крейтах smoky-*
//! через [`smoky_app`]; здесь только команды для фронтенда.

// В релизе не открывать консольное окно рядом с интерфейсом
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod elevated;
mod scheduled;
mod shell;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some(elevated::WORKER_FLAG) => std::process::exit(elevated::worker(&args[1..])),
        Some(elevated::AUDIT_FLAG) => std::process::exit(elevated::audit_worker(&args[1..])),
        Some(elevated::SCHEDULE_FLAG) => std::process::exit(elevated::schedule_worker(&args[1..])),
        // Из задания Планировщика: без окна
        Some(smoky_app::schedule::RUN_FLAG) => std::process::exit(scheduled::run()),
        // Для установщика: язык пункта меню — вторым аргументом
        Some(shell::REGISTER_FLAG) => {
            let lang = args.get(1).map(String::as_str).unwrap_or("en");
            std::process::exit(i32::from(shell::register(lang).is_err()))
        }
        Some(shell::UNREGISTER_FLAG) => std::process::exit(i32::from(shell::unregister().is_err())),
        // MCP-сервер для Claude Desktop и других клиентов: stdin/stdout
        // приходят каналами от клиента, окно не открывается
        Some(commands::MCP_FLAG) => {
            std::process::exit(i32::from(smoky_app::mcp::serve_stdio().is_err()))
        }
        _ => {}
    }
    let startup = shell::scan_paths(&args);
    let startup_report = shell::report_arg(&args);
    // Прокси из настроек — для всех загрузок с самого начала
    smoky_app::settings::Settings::load();
    tauri::Builder::default()
        // Второй запуск (например, из меню проводника) отдаёт пути уже
        // открытому окну и завершается
        .plugin(tauri_plugin_single_instance::init(|app, argv, _cwd| {
            commands::focus_main(app);
            let args = argv.get(1..).unwrap_or_default();
            let paths = shell::scan_paths(args);
            if !paths.is_empty() {
                let _ = tauri::Emitter::emit(app, "open-paths", paths);
            }
            // Клик по уведомлению проверки по расписанию
            if let Some(id) = shell::report_arg(args) {
                let _ = tauri::Emitter::emit(app, "open-report", id);
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .manage(commands::State::default())
        .manage(commands::Startup(std::sync::Mutex::new(startup)))
        .manage(commands::StartupReport(std::sync::Mutex::new(
            startup_report,
        )))
        .invoke_handler(tauri::generate_handler![
            commands::app_info,
            commands::db_info,
            commands::update_rules,
            commands::run_triage,
            commands::scan_paths,
            commands::cancel_scan,
            commands::cancel_triage,
            commands::scan_event_logs,
            commands::cancel_log_scan,
            commands::quarantine_list,
            commands::quarantine_file,
            commands::quarantine_restore,
            commands::quarantine_delete,
            commands::reports_list,
            commands::report_load,
            commands::report_delete,
            commands::report_save_html,
            commands::export_for_specialist,
            commands::cancel_export,
            commands::take_startup_paths,
            commands::take_startup_report,
            commands::schedule_status,
            commands::schedule_apply,
            commands::schedule_remove,
            commands::settings_get,
            commands::settings_set,
            commands::settings_reveal_key,
            commands::settings_check_key,
            commands::lookup_hashes,
            commands::clamav_status,
            commands::clamav_update,
            commands::cancel_clamav_update,
            commands::sigma_status,
            commands::sigma_update,
            commands::update_status,
            commands::update_check,
            commands::audit_status,
            commands::audit_apply,
            commands::audit_revert,
            commands::mcp_status,
            commands::mcp_connect,
            commands::mcp_disconnect,
            commands::shell_status,
            commands::shell_register,
            commands::shell_unregister,
        ])
        .run(tauri::generate_context!())
        .expect("не удалось запустить smoky");
}
