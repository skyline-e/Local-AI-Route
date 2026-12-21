use crate::core::controller::{
    build_default_launch_args, collect_target_identities_for_force_kill,
    ensure_stopped_before_relaunch, force_stop_target, format_launch_args, graceful_stop_pids,
    inspect_app_state, is_executable_present, launch_target, refresh_processes_for_inspection,
    should_heal_builtin_path, snapshot_process_identities, sync_gemini_profile_proxy,
};
use crate::core::diagnostics::run_diagnostics as run_diag_internal;
use crate::core::models::{
    AppRuntimeState, AppSettings, DiagReport, ProxyConfig, RunStatus, TargetAppSpec, TargetOverride,
    UpdateSettings,
};
use crate::core::updater::{
    check_github_release, current_app_version, download_and_install_update as download_update_internal,
    should_auto_check_now, UpdateCheckResult, UpdateInstallResult, UpdateRuntimeState,
};
use crate::core::presets::{find_target_spec, get_effective_targets as get_effective_targets_internal};
use crate::core::proxy::scan_local_proxy_ports as scan_ports_internal;
use crate::core::storage::save_settings as save_settings_internal;
use crate::platforms::{create_desktop_shortcut, discover_target_executable, resolve_executable_for_launch};
use std::path::Path;
use std::sync::Mutex;
use sysinfo::System;
use tauri::State;

use tauri_plugin_autostart::ManagerExt;

pub struct AppState {
    pub settings: Mutex<AppSettings>,
    pub sys: Mutex<System>,
    pub updater: UpdateRuntimeState,
}

fn safe_lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[tauri::command]
pub fn get_settings(app: tauri::AppHandle, state: State<'_, AppState>) -> AppSettings {
    let mut settings = safe_lock(&state.settings);

    // Sync autostart from system registry / launch agent
    if let Ok(enabled) = app.autolaunch().is_enabled() {
        settings.autostart = enabled;
    }

    // Auto-detect built-in targets if paths are currently empty, stale, or inside versioned MSIX/Squirrel folders
    let mut updated = false;
    for preset in crate::core::presets::builtin_presets() {
        let entry = settings.targets.entry(preset.id.clone()).or_insert_with(TargetOverride::default);
        if should_heal_builtin_path(&preset.id, &entry.exe_path) {
            let candidate = discover_target_executable(&preset.id).or_else(|| {
                if !entry.exe_path.is_empty() {
                    let resolved = resolve_executable_for_launch(&entry.exe_path);
                    if resolved != entry.exe_path && is_executable_present(Path::new(&resolved)) {
                        return Some(resolved);
                    }
                }
                None
            });
            if let Some(detected) = candidate {
                if entry.exe_path != detected {
                    entry.exe_path = detected;
                    updated = true;
                }
            }
        }
    }
    for custom in &mut settings.custom_apps {
        if !custom.exe_path.is_empty() && should_heal_builtin_path(&custom.id, &custom.exe_path) {
            let resolved = resolve_executable_for_launch(&custom.exe_path);
            if resolved != custom.exe_path && is_executable_present(Path::new(&resolved)) {
                custom.exe_path = resolved;
                updated = true;
            }
        }
    }
    if updated {
        let _ = save_settings_internal(&settings);
    }

    settings.clone()
}

#[tauri::command]
pub fn get_effective_targets(state: State<'_, AppState>) -> Vec<TargetAppSpec> {
    let settings = safe_lock(&state.settings);
    get_effective_targets_internal(&settings)
}

#[tauri::command]
pub fn get_default_launch_args(state: State<'_, AppState>) -> std::collections::HashMap<String, String> {
    let settings = safe_lock(&state.settings);
    let targets = get_effective_targets_internal(&settings);
    targets
        .into_iter()
        .map(|target| {
            let formatted = format_launch_args(&build_default_launch_args(&target, &settings.proxy));
            (target.id, formatted)
        })
        .collect()
}

#[tauri::command]
pub fn save_settings(app: tauri::AppHandle, new_settings: AppSettings, state: State<'_, AppState>) -> Result<(), String> {
    save_settings_internal(&new_settings)?;
    let autolaunch = app.autolaunch();
    if new_settings.autostart {
        let _ = autolaunch.enable();
    } else {
        let _ = autolaunch.disable();
    }
    if let Some(gemini_target) = find_target_spec(&new_settings, "gemini") {
        if !crate::core::controller::is_native_macos_gemini_app(&gemini_target.exe_path) {
            sync_gemini_profile_proxy(&new_settings.proxy, gemini_target.proxy_enabled);
        }
    }
    crate::update_tray_menu(&app, &new_settings.language);
    let mut current = safe_lock(&state.settings);
    *current = new_settings;
    Ok(())
}

#[tauri::command]
pub async fn scan_proxy_ports() -> Vec<u16> {
    scan_ports_internal().await
}

#[tauri::command]
pub fn auto_detect_target(app_id: String) -> Option<String> {
    discover_target_executable(&app_id)
}

#[tauri::command]
pub fn get_app_statuses(state: State<'_, AppState>) -> Vec<AppRuntimeState> {
    let settings = safe_lock(&state.settings);
    let mut sys = safe_lock(&state.sys);
    refresh_processes_for_inspection(&mut sys, false);

    let targets = get_effective_targets_internal(&settings);
    let mut statuses = Vec::new();

    for target in targets {
        statuses.push(inspect_app_state(&sys, &target, &settings.proxy));
    }
    statuses
}

pub(crate) fn resolve_and_heal_target(settings: &mut AppSettings, app_id: &str) -> Result<TargetAppSpec, String> {
    let mut target = find_target_spec(settings, app_id)
        .ok_or_else(|| format!("Target app '{}' not found", app_id))?;

    if should_heal_builtin_path(&target.id, &target.exe_path) {
        let candidate = if target.builtin {
            discover_target_executable(&target.id)
        } else {
            None
        }
        .or_else(|| {
            if !target.exe_path.is_empty() {
                let resolved = resolve_executable_for_launch(&target.exe_path);
                if resolved != target.exe_path && is_executable_present(Path::new(&resolved)) {
                    return Some(resolved);
                }
            }
            None
        });

        if let Some(detected) = candidate {
            if target.exe_path != detected {
                target.exe_path = detected.clone();
                if target.builtin {
                    let entry = settings
                        .targets
                        .entry(target.id.clone())
                        .or_insert_with(TargetOverride::default);
                    entry.exe_path = detected;
                } else if let Some(custom) = settings.custom_apps.iter_mut().find(|c| c.id == target.id) {
                    custom.exe_path = detected;
                }
                let _ = save_settings_internal(settings);
            }
        }
    }

    Ok(target)
}

#[tauri::command]
pub async fn launch_app(
    app_id: String,
    force_restart: Option<bool>,
    state: State<'_, AppState>,
) -> Result<u32, String> {
    let (target, proxy, pids_to_restart) = {
        let mut settings = safe_lock(&state.settings);
        let target = resolve_and_heal_target(&mut settings, &app_id)?;

        let mut sys = safe_lock(&state.sys);
        refresh_processes_for_inspection(&mut sys, false);
        let runtime = inspect_app_state(&sys, &target, &settings.proxy);
        let skip_relaunch_kill =
            target.id == "gemini" && crate::core::controller::is_native_macos_gemini_app(&target.exe_path);
        let pids = if !skip_relaunch_kill
            && matches!(runtime.status, RunStatus::RestartNeeded | RunStatus::RunningUnproxied)
        {
            runtime.pids
        } else {
            vec![]
        };

        (target, settings.proxy.clone(), pids)
    };

    if !pids_to_restart.is_empty() {
        let allow_force_kill = force_restart.unwrap_or(!target.warn_unsaved_on_kill);
        let stopped = tokio::task::spawn_blocking(move || {
            ensure_stopped_before_relaunch(&pids_to_restart, allow_force_kill)
        })
        .await
        .map_err(|e| format!("Restart task error: {}", e))?;

        if !stopped {
            return Err("已向应用发送优雅关闭信号，请先在应用内确认保存文件并退出后再点击启动。".into());
        }
    }

    let child_pid = tokio::task::spawn_blocking(move || launch_target(&target, &proxy))
        .await
        .map_err(|e| format!("Launch task error: {}", e))??;
    tokio::time::sleep(std::time::Duration::from_millis(350)).await;
    Ok(child_pid)
}

#[tauri::command]
pub async fn stop_app(
    app_id: String,
    force: bool,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let (target, seed_pids, seed_identities, is_en) = {
        let settings = safe_lock(&state.settings);
        let target = find_target_spec(&settings, &app_id)
            .ok_or_else(|| format!("Target app '{}' not found", app_id))?;

        let mut sys = safe_lock(&state.sys);
        refresh_processes_for_inspection(&mut sys, false);
        let runtime = inspect_app_state(&sys, &target, &settings.proxy);
        let seed_identities = if force {
            snapshot_process_identities(&sys, &runtime.pids)
        } else {
            std::collections::HashMap::new()
        };
        let is_en = settings.language == "en-US";
        (target, runtime.pids, seed_identities, is_en)
    };

    if !force {
        tokio::task::spawn_blocking(move || graceful_stop_pids(&seed_pids))
            .await
            .map_err(|e| format!("Stop task error: {}", e))?;
        return Ok(());
    }

    tokio::task::spawn_blocking(move || force_stop_target(&target, &seed_identities, is_en))
        .await
        .map_err(|e| format!("Force stop task error: {}", e))?
}

#[tauri::command]
pub async fn run_diagnostics(app_id: String, state: State<'_, AppState>) -> Result<DiagReport, String> {
    let (target, proxy) = {
        let mut settings = safe_lock(&state.settings);
        let target = resolve_and_heal_target(&mut settings, &app_id)?;
        (target, settings.proxy.clone())
    };

    Ok(run_diag_internal(&target, &proxy).await)
}

#[tauri::command]
pub fn create_shortcut(app_id: String, state: State<'_, AppState>) -> Result<String, String> {
    let mut settings = safe_lock(&state.settings);
    let target = resolve_and_heal_target(&mut settings, &app_id)?;

    create_desktop_shortcut(&target.id, &target.name, &target.exe_path)
}

use crate::accounts::models::{AccountProfile, AccountQuota, AccountSwitchResult, ResetLoginResult};

#[tauri::command]
pub fn get_accounts(app_id: String) -> Result<Vec<AccountProfile>, String> {
    crate::accounts::list_accounts(&app_id)
}

#[tauri::command]
pub async fn import_current_account(
    app_id: String,
    custom_name: Option<String>,
    state: State<'_, AppState>,
) -> Result<AccountProfile, String> {
    let proxy = {
        let settings = safe_lock(&state.settings);
        settings.proxy.clone()
    };
    crate::accounts::import_current_account(&app_id, custom_name, Some(&proxy)).await
}

#[tauri::command]
pub async fn add_manual_account(
    app_id: String,
    name: String,
    raw_content: String,
    state: State<'_, AppState>,
) -> Result<AccountProfile, String> {
    let proxy = {
        let settings = safe_lock(&state.settings);
        settings.proxy.clone()
    };
    crate::accounts::add_account_manual(&app_id, name, raw_content, Some(&proxy)).await
}

#[tauri::command]
pub async fn switch_account(
    app_id: String,
    account_id: String,
    state: State<'_, AppState>,
) -> Result<AccountSwitchResult, String> {
    let (target_spec, proxy, pids) = {
        let mut settings = safe_lock(&state.settings);
        let target = resolve_and_heal_target(&mut settings, &app_id).ok();

        let mut sys = safe_lock(&state.sys);
        refresh_processes_for_inspection(&mut sys, false);
        let pids = if let Some(ref t) = target {
            let runtime = inspect_app_state(&sys, t, &settings.proxy);
            if matches!(
                runtime.status,
                RunStatus::RunningProxied
                    | RunStatus::RunningDirect
                    | RunStatus::RunningUnproxied
                    | RunStatus::RestartNeeded
            ) {
                runtime.pids
            } else {
                vec![]
            }
        } else {
            vec![]
        };

        (target, settings.proxy.clone(), pids)
    };

    crate::accounts::switch_account(
        &app_id,
        &account_id,
        pids,
        target_spec.as_ref(),
        Some(&proxy),
    )
    .await
}

#[tauri::command]
pub fn delete_account(app_id: String, account_id: String) -> Result<(), String> {
    crate::accounts::delete_account(&app_id, &account_id)
}

#[tauri::command]
pub async fn refresh_quota(
    app_id: String,
    account_id: Option<String>,
    state: State<'_, AppState>,
) -> Result<AccountQuota, String> {
    let proxy = {
        let settings = safe_lock(&state.settings);
        settings.proxy.clone()
    };
    crate::accounts::refresh_quota(&app_id, account_id, Some(&proxy)).await
}

#[derive(serde::Serialize)]
pub struct BatchQuotaRefreshResult {
    pub accounts: Vec<AccountProfile>,
    pub refreshed: usize,
    pub failed: usize,
    pub first_error: Option<String>,
}

#[tauri::command]
pub async fn refresh_all_quotas(
    app_id: String,
    state: State<'_, AppState>,
) -> Result<BatchQuotaRefreshResult, String> {
    let proxy = {
        let settings = safe_lock(&state.settings);
        settings.proxy.clone()
    };
    let (accounts, refreshed, failed, first_error) =
        crate::accounts::refresh_all_quotas(&app_id, Some(&proxy)).await?;
    Ok(BatchQuotaRefreshResult {
        accounts,
        refreshed,
        failed,
        first_error,
    })
}

#[tauri::command]
pub fn update_account_name(
    app_id: String,
    account_id: String,
    name: String,
) -> Result<AccountProfile, String> {
    crate::accounts::update_account_name(&app_id, &account_id, &name)
}

#[tauri::command]
pub async fn consume_chatgpt_reset_credit(
    account_id: String,
    credit_id: String,
    state: State<'_, AppState>,
) -> Result<AccountQuota, String> {
    let proxy = {
        let settings = safe_lock(&state.settings);
        settings.proxy.clone()
    };
    crate::accounts::consume_chatgpt_reset_credit(&account_id, &credit_id, Some(&proxy)).await
}

#[tauri::command]
pub fn prepare_new_claude_login() -> Result<String, String> {
    crate::accounts::prepare_new_claude_login()
}

#[tauri::command]
pub fn prepare_new_factory_login() -> Result<String, String> {
    crate::accounts::factory::prepare_new_factory_login()
}

#[tauri::command]
pub async fn reset_app_login_state(
    app_id: String,
    state: State<'_, AppState>,
) -> Result<ResetLoginResult, String> {
    let (target_spec, pids, seed_identities, running_sibling_name, is_en) = {
        let mut settings = safe_lock(&state.settings);
        let target = resolve_and_heal_target(&mut settings, &app_id).ok();
        let is_en = settings.language == "en-US";

        let sibling_id = match app_id.as_str() {
            "antigravity-app" => Some("antigravity-ide"),
            "antigravity-ide" => Some("antigravity-app"),
            _ => None,
        };
        let sibling_target = sibling_id.and_then(|sid| resolve_and_heal_target(&mut settings, sid).ok());

        let mut sys = safe_lock(&state.sys);
        refresh_processes_for_inspection(&mut sys, false);

        let running_sibling_name = sibling_target.and_then(|sib| {
            let runtime = inspect_app_state(&sys, &sib, &settings.proxy);
            let has_sibling_procs = !runtime.pids.is_empty()
                || !collect_target_identities_for_force_kill(&sys, &sib).is_empty();
            if has_sibling_procs {
                Some(if is_en && !sib.name_en.is_empty() {
                    sib.name_en
                } else {
                    sib.name
                })
            } else {
                None
            }
        });

        let (pids, seed_identities) = if let Some(ref t) = target {
            let runtime = inspect_app_state(&sys, t, &settings.proxy);
            let running_pids = if matches!(
                runtime.status,
                RunStatus::RunningProxied
                    | RunStatus::RunningDirect
                    | RunStatus::RunningUnproxied
                    | RunStatus::RestartNeeded
            ) {
                runtime.pids
            } else {
                vec![]
            };
            let mut identities = snapshot_process_identities(&sys, &running_pids);
            identities.extend(collect_target_identities_for_force_kill(&sys, t));
            (running_pids, identities)
        } else {
            (vec![], std::collections::HashMap::new())
        };

        (target, pids, seed_identities, running_sibling_name, is_en)
    };

    crate::accounts::reset_app_login_state(
        &app_id,
        target_spec,
        pids,
        seed_identities,
        running_sibling_name,
        is_en,
    )
    .await
}

use crate::accounts::oauth::{OAuthPollResponse, OAuthStartInfo};

#[tauri::command]
pub async fn start_oauth_login(
    app_id: String,
    custom_name: Option<String>,
    open_browser: Option<bool>,
    state: State<'_, AppState>,
) -> Result<OAuthStartInfo, String> {
    let proxy = {
        let settings = safe_lock(&state.settings);
        let use_proxy = find_target_spec(&settings, &app_id)
            .map(|t| t.proxy_enabled)
            .unwrap_or(true);
        if use_proxy {
            Some(settings.proxy.clone())
        } else {
            None
        }
    };
    crate::accounts::oauth::start_oauth_login(
        &app_id,
        custom_name,
        open_browser.unwrap_or(true),
        proxy,
    )
    .await
}

#[tauri::command]
pub fn poll_oauth_login(
    session_id: String,
    custom_name: Option<String>,
) -> Result<OAuthPollResponse, String> {
    crate::accounts::oauth::poll_oauth_login(&session_id, custom_name)
}

#[tauri::command]
pub async fn submit_oauth_callback(
    session_id: String,
    callback_input: String,
    custom_name: Option<String>,
) -> Result<AccountProfile, String> {
    crate::accounts::oauth::submit_oauth_callback(&session_id, &callback_input, custom_name).await
}

#[tauri::command]
pub fn cancel_oauth_login(session_id: String) -> Result<(), String> {
    crate::accounts::oauth::cancel_oauth_login(&session_id)
}

#[tauri::command]
pub fn open_external_url(url: String) -> Result<(), String> {
    crate::accounts::oauth::open_url_in_browser(&url)
}

#[derive(serde::Serialize)]
pub struct EligibilityTargetDto {
    pub kind: String,
    pub label: String,
    pub status: String,
    pub target_path: String,
    pub backup_path: String,
}

#[derive(serde::Serialize)]
pub struct EligibilityStatusDto {
    pub app_id: String,
    pub status: String,
    pub target_path: String,
    pub backup_path: String,
    pub message: String,
    pub targets: Vec<EligibilityTargetDto>,
}

fn eligibility_dto(status: crate::core::eligibility::EligibilityStatus) -> EligibilityStatusDto {
    EligibilityStatusDto {
        app_id: status.app_id,
        status: status.status.as_str().to_string(),
        target_path: status.target_path,
        backup_path: status.backup_path,
        message: status.message,
        targets: status
            .targets
            .into_iter()
            .map(|t| EligibilityTargetDto {
                kind: t.kind,
                label: t.label,
                status: t.status.as_str().to_string(),
                target_path: t.target_path,
                backup_path: t.backup_path,
            })
            .collect(),
    }
}

#[tauri::command]
pub async fn get_eligibility_status(app_id: String, state: State<'_, AppState>) -> Result<EligibilityStatusDto, String> {
    let (exe_path, is_en) = {
        let mut settings = safe_lock(&state.settings);
        let target = resolve_and_heal_target(&mut settings, &app_id)?;
        let is_en = settings.language == "en-US";
        (target.exe_path, is_en)
    };
    tokio::task::spawn_blocking(move || {
        eligibility_dto(crate::core::eligibility::inspect(&app_id, &exe_path, is_en))
    })
    .await
    .map_err(|e| format!("Eligibility inspect task error: {e}"))
}

#[tauri::command]
pub async fn apply_eligibility_patch(app_id: String, state: State<'_, AppState>) -> Result<EligibilityStatusDto, String> {
    let (exe_path, is_en) = {
        let mut settings = safe_lock(&state.settings);
        let target = resolve_and_heal_target(&mut settings, &app_id)?;
        let is_en = settings.language == "en-US";
        (target.exe_path, is_en)
    };
    let result = tokio::task::spawn_blocking(move || {
        crate::core::eligibility::apply(&app_id, &exe_path, is_en)
    })
    .await
    .map_err(|e| format!("Eligibility apply task error: {e}"))??;
    if result.success {
        Ok(eligibility_dto(result.status))
    } else {
        Err(result.status.message)
    }
}

#[tauri::command]
pub async fn restore_eligibility_patch(app_id: String, state: State<'_, AppState>) -> Result<EligibilityStatusDto, String> {
    let (exe_path, is_en) = {
        let mut settings = safe_lock(&state.settings);
        let target = resolve_and_heal_target(&mut settings, &app_id)?;
        let is_en = settings.language == "en-US";
        (target.exe_path, is_en)
    };
    let result = tokio::task::spawn_blocking(move || {
        crate::core::eligibility::restore(&app_id, &exe_path, is_en)
    })
    .await
    .map_err(|e| format!("Eligibility restore task error: {e}"))??;
    if result.success {
        Ok(eligibility_dto(result.status))
    } else {
        Err(result.status.message)
    }
}

#[tauri::command]
pub fn get_app_version() -> String {
    current_app_version().to_string()
}

#[tauri::command]
pub fn save_update_settings(
    update: UpdateSettings,
    state: State<'_, AppState>,
) -> Result<UpdateSettings, String> {
    let mut settings = safe_lock(&state.settings);
    settings.update = update.clone();
    save_settings_internal(&settings)?;
    Ok(update)
}

#[tauri::command]
pub fn should_auto_check_updates(state: State<'_, AppState>) -> bool {
    let settings = safe_lock(&state.settings);
    should_auto_check_now(&settings.update, chrono::Utc::now())
}

#[tauri::command]
pub async fn check_for_updates(
    use_proxy: Option<bool>,
    proxy_override: Option<ProxyConfig>,
    state: State<'_, AppState>,
) -> Result<UpdateCheckResult, String> {
    let (proxy, effective_use_proxy) = {
        let settings = safe_lock(&state.settings);
        let p = proxy_override.unwrap_or_else(|| settings.proxy.clone());
        let up = use_proxy.unwrap_or(settings.update.use_proxy);
        (p, up)
    };

    let result = check_github_release(&proxy, effective_use_proxy).await?;

    {
        let mut settings = safe_lock(&state.settings);
        settings.update.last_checked_at = Some(result.checked_at.clone());
        let _ = save_settings_internal(&settings);
    }

    Ok(result)
}

#[tauri::command]
pub async fn download_and_install_update(
    app: tauri::AppHandle,
    asset_url: String,
    asset_name: String,
    expected_size: Option<u64>,
    target_version: String,
    use_proxy: Option<bool>,
    proxy_override: Option<ProxyConfig>,
    state: State<'_, AppState>,
) -> Result<UpdateInstallResult, String> {
    let (proxy, effective_use_proxy) = {
        let settings = safe_lock(&state.settings);
        let p = proxy_override.unwrap_or_else(|| settings.proxy.clone());
        let up = use_proxy.unwrap_or(settings.update.use_proxy);
        (p, up)
    };

    download_update_internal(
        app,
        &state.updater,
        &proxy,
        effective_use_proxy,
        asset_url,
        asset_name,
        expected_size,
        target_version,
    )
    .await
}

#[tauri::command]
pub fn cancel_update_download(state: State<'_, AppState>) -> Result<(), String> {
    state
        .updater
        .cancel_requested
        .store(true, std::sync::atomic::Ordering::SeqCst);
    Ok(())
}

#[tauri::command]
pub fn skip_update_version(
    version: Option<String>,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let mut settings = safe_lock(&state.settings);
    settings.update.skipped_version = version;
    save_settings_internal(&settings)?;
    Ok(())
}
