pub mod accounts;
pub mod commands;
pub mod core;
pub mod platforms;

use commands::AppState;
use core::updater::UpdateRuntimeState;
use core::controller::{
    ensure_stopped_before_relaunch, inspect_app_state, launch_target, refresh_processes_for_inspection,
};
use core::models::RunStatus;
use core::storage::{append_diagnostic_log, load_settings};
use std::sync::Mutex;
use sysinfo::System;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Manager, WindowEvent};

pub const TRAY_ID: &str = "main-tray";
const MAIN_WINDOW_LABEL: &str = "main";
const AUTOSTART_MINIMIZED_ARG: &str = "--minimized";

fn should_start_minimized(args: &[String]) -> bool {
    args.iter().skip(1).any(|arg| arg == AUTOSTART_MINIMIZED_ARG)
}

fn should_show_on_tray_left_click(is_visible: bool, is_minimized: bool) -> bool {
    !is_visible || is_minimized
}

fn log_window_error(message: &str) {
    eprintln!("{message}");
    append_diagnostic_log(message);
}

fn show_window<R: tauri::Runtime>(window: &tauri::WebviewWindow<R>) {
    #[cfg(target_os = "macos")]
    if let Err(err) = window
        .app_handle()
        .set_activation_policy(tauri::ActivationPolicy::Regular)
    {
        log_window_error(&format!(
            "Failed to set macOS activation policy to Regular: {err}"
        ));
    }

    if let Err(err) = window.show() {
        log_window_error(&format!("Failed to show main window: {err}"));
    }
    if let Err(err) = window.unminimize() {
        log_window_error(&format!("Failed to unminimize main window: {err}"));
    }
    if let Err(err) = window.set_focus() {
        log_window_error(&format!("Failed to focus main window: {err}"));
    }
}

fn hide_window<R: tauri::Runtime>(window: &tauri::WebviewWindow<R>) {
    if let Err(err) = window.hide() {
        log_window_error(&format!("Failed to hide main window: {err}"));
    }

    #[cfg(target_os = "macos")]
    if let Err(err) = window
        .app_handle()
        .set_activation_policy(tauri::ActivationPolicy::Accessory)
    {
        log_window_error(&format!(
            "Failed to set macOS activation policy to Accessory: {err}"
        ));
    }
}

fn show_main_window<R: tauri::Runtime>(app: &tauri::AppHandle<R>) {
    let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) else {
        log_window_error(&format!("Main window '{MAIN_WINDOW_LABEL}' not found"));
        return;
    };
    show_window(&window);
}

fn hide_main_window<R: tauri::Runtime>(app: &tauri::AppHandle<R>) {
    let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) else {
        log_window_error(&format!("Main window '{MAIN_WINDOW_LABEL}' not found"));
        return;
    };
    hide_window(&window);
}

pub fn build_tray_menu<R: tauri::Runtime>(app: &tauri::AppHandle<R>, is_en: bool) -> tauri::Result<Menu<R>> {
    let show_text = if is_en { "Show Window" } else { "显示主窗口" };
    let hide_text = if is_en { "Hide to Tray" } else { "隐藏到后台" };
    let quit_text = if is_en { "Quit" } else { "彻底退出" };

    let show_i = MenuItem::with_id(app, "show", show_text, true, None::<&str>)?;
    let hide_i = MenuItem::with_id(app, "hide", hide_text, true, None::<&str>)?;
    let quit_i = MenuItem::with_id(app, "quit", quit_text, true, None::<&str>)?;
    Menu::with_items(app, &[&show_i, &hide_i, &quit_i])
}

pub fn update_tray_menu(app: &tauri::AppHandle, language: &str) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let is_en = language == "en-US";
        if let Ok(menu) = build_tray_menu(app, is_en) {
            let _ = tray.set_menu(Some(menu));
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let args: Vec<String> = std::env::args().collect();
    let mut launch_target_id: Option<String> = None;
    for i in 0..args.len() {
        if args[i] == "--launch" && i + 1 < args.len() {
            launch_target_id = Some(args[i + 1].clone());
            break;
        }
    }

    let mut initial_settings = load_settings();

    // If --launch <app_id> was requested via CLI / desktop shortcut
    if let Some(target_id) = launch_target_id {
        if let Ok(target) = commands::resolve_and_heal_target(&mut initial_settings, &target_id) {
            let is_en = initial_settings.language == "en-US";
            let app_name = if is_en && !target.name_en.is_empty() {
                &target.name_en
            } else {
                &target.name
            };
            let title = if is_en { "Local-AI-Route Launch Error" } else { "Local-AI-Route 启动失败" };

            if target.exe_path.is_empty() {
                let msg = if is_en {
                    format!("Executable path not detected for application \"{}\".\n\nPlease open the Local-AI-Route main window to configure the path.", app_name)
                } else {
                    format!("未检测到应用「{}」的可执行文件路径。\n\n请先打开 Local-AI-Route 主窗口完成路径配置。", target.name)
                };
                crate::platforms::show_native_message_box(title, &msg);
            } else {
                let skip_relaunch_kill = target.id == "gemini"
                    && crate::core::controller::is_native_macos_gemini_app(&target.exe_path);
                if !target.warn_unsaved_on_kill && !skip_relaunch_kill {
                    let mut sys = System::new();
                    refresh_processes_for_inspection(&mut sys, false);
                    let runtime = inspect_app_state(&sys, &target, &initial_settings.proxy);
                    if matches!(runtime.status, RunStatus::RestartNeeded | RunStatus::RunningUnproxied) {
                        ensure_stopped_before_relaunch(&runtime.pids, true);
                    }
                }
                if let Err(e) = launch_target(&target, &initial_settings.proxy) {
                    let msg = if is_en {
                        format!("Failed to launch target application \"{}\": {}\n\nPlease check if the path is valid or if the process is busy/blocked.", app_name, e)
                    } else {
                        format!("启动目标应用「{}」失败: {}\n\n请检查路径是否正确或文件是否被占用/拦截。", target.name, e)
                    };
                    crate::platforms::show_native_message_box(title, &msg);
                }
            }
        } else {
            let is_en = initial_settings.language == "en-US";
            let title = if is_en { "Local-AI-Route Launch Error" } else { "Local-AI-Route 启动失败" };
            let msg = if is_en {
                format!("Target application ID not found in configuration: {}\n\nPlease open the Local-AI-Route main window to verify the application list.", target_id)
            } else {
                format!("未在配置中找到目标应用 ID: {}\n\n请打开 Local-AI-Route 主窗口检查应用列表。", target_id)
            };
            crate::platforms::show_native_message_box(title, &msg);
        }
        return;
    }

    let start_minimized = should_start_minimized(&args);
    let mut initial_sys = System::new();
    refresh_processes_for_inspection(&mut initial_sys, false);

    let is_en_locale = initial_settings.language == "en-US";

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            if !should_start_minimized(&args) {
                show_main_window(app);
            }
        }))
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec![AUTOSTART_MINIMIZED_ARG]),
        ))
        .manage(AppState {
            settings: Mutex::new(initial_settings),
            sys: Mutex::new(initial_sys),
            updater: UpdateRuntimeState::default(),
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_settings,
            commands::get_effective_targets,
            commands::get_default_launch_args,
            commands::save_settings,
            commands::scan_proxy_ports,
            commands::auto_detect_target,
            commands::get_app_statuses,
            commands::launch_app,
            commands::stop_app,
            commands::run_diagnostics,
            commands::create_shortcut,
            commands::get_accounts,
            commands::import_current_account,
            commands::add_manual_account,
            commands::switch_account,
            commands::delete_account,
            commands::refresh_quota,
            commands::refresh_all_quotas,
            commands::update_account_name,
            commands::consume_chatgpt_reset_credit,
            commands::prepare_new_claude_login,
            commands::prepare_new_factory_login,
            commands::reset_app_login_state,
            commands::start_oauth_login,
            commands::poll_oauth_login,
            commands::submit_oauth_callback,
            commands::cancel_oauth_login,
            commands::open_external_url,
            commands::get_eligibility_status,
            commands::apply_eligibility_patch,
            commands::restore_eligibility_patch,
            commands::get_app_version,
            commands::save_update_settings,
            commands::should_auto_check_updates,
            commands::check_for_updates,
            commands::download_and_install_update,
            commands::cancel_update_download,
            commands::skip_update_version
        ])
        .setup(move |app| {
            #[cfg(target_os = "macos")]
            if start_minimized {
                if let Err(err) = app
                    .handle()
                    .set_activation_policy(tauri::ActivationPolicy::Accessory)
                {
                    log_window_error(&format!(
                        "Failed to set macOS activation policy to Accessory: {err}"
                    ));
                }
            }

            // Build Tray Menu
            let menu = build_tray_menu(app.handle(), is_en_locale)?;

            let _tray = TrayIconBuilder::with_id(TRAY_ID)
                .menu(&menu)
                .icon(app.default_window_icon().unwrap().clone())
                .tooltip("Local-AI-Route")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => {
                        show_main_window(app);
                    }
                    "hide" => {
                        hide_main_window(app);
                    }
                    "quit" => {
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        let app = tray.app_handle();
                        let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) else {
                            log_window_error(&format!(
                                "Main window '{MAIN_WINDOW_LABEL}' not found"
                            ));
                            return;
                        };
                        let is_visible = window.is_visible().unwrap_or(false);
                        let is_minimized = window.is_minimized().unwrap_or(false);
                        if should_show_on_tray_left_click(is_visible, is_minimized) {
                            show_window(&window);
                        } else {
                            hide_window(&window);
                        }
                    }
                })
                .build(app)?;

            if !start_minimized {
                show_main_window(app.handle());
            }

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.label() == MAIN_WINDOW_LABEL {
                    // Prevent main window from closing, hide it to tray instead
                    api.prevent_close();
                    hide_main_window(window.app_handle());
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running local-ai-route");
}

#[cfg(test)]
mod tests {
    use super::{should_show_on_tray_left_click, should_start_minimized};

    fn to_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn should_start_minimized_detects_flag_after_executable() {
        assert!(should_start_minimized(&to_args(&[
            "Local-AI-Route.exe",
            "--minimized"
        ])));
        assert!(should_start_minimized(&to_args(&[
            "/Applications/Local-AI-Route.app/Contents/MacOS/Local-AI-Route",
            "--foo",
            "--minimized"
        ])));
    }

    #[test]
    fn should_start_minimized_ignores_missing_flag_and_argv0() {
        assert!(!should_start_minimized(&to_args(&["Local-AI-Route.exe"])));
        assert!(!should_start_minimized(&to_args(&[
            "Local-AI-Route.exe",
            "--launch",
            "chatgpt"
        ])));
        assert!(!should_start_minimized(&to_args(&["--minimized"])));
        assert!(!should_start_minimized(&to_args(&[])));
    }

    #[test]
    fn should_show_on_tray_left_click_restores_hidden_and_minimized_window() {
        assert!(should_show_on_tray_left_click(false, false));
        assert!(should_show_on_tray_left_click(false, true));
        assert!(should_show_on_tray_left_click(true, true));
        assert!(!should_show_on_tray_left_click(true, false));
    }

    #[test]
    fn tauri_conf_keeps_main_window_hidden_by_default() {
        let conf: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).expect("valid tauri.conf.json");
        let windows = conf
            .pointer("/app/windows")
            .and_then(serde_json::Value::as_array)
            .expect("app.windows array must exist");
        let main_window = windows
            .iter()
            .find(|w| w.get("label").and_then(serde_json::Value::as_str) == Some(super::MAIN_WINDOW_LABEL))
            .or_else(|| windows.iter().find(|w| w.get("label").is_none()))
            .expect("main window config must exist");
        assert_eq!(
            main_window.get("visible").and_then(serde_json::Value::as_bool),
            Some(false),
            "main window should default to visible: false so autostart does not flash"
        );
    }
}
