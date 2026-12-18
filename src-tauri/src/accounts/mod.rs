pub mod antigravity;
pub mod chatgpt;
pub mod claude;
pub mod crypto;
pub mod factory;
pub mod gemini;
pub mod models;
pub mod oauth;
pub mod storage;

use crate::core::controller::{
    ensure_stopped_before_relaunch, force_stop_target, inspect_app_state, launch_target,
    refresh_processes_for_inspection, ProcessIdentity,
};
use crate::core::models::{ProxyConfig, TargetAppSpec};
use models::{AccountProfile, AccountQuota, AccountSwitchResult, ResetLoginResult};
use std::collections::HashMap;
use std::path::Path;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResetTarget {
    ChatGpt,
    Claude,
    Gemini,
    Antigravity,
    Factory,
}

impl ResetTarget {
    pub fn from_app_id(app_id: &str) -> Option<Self> {
        match app_id {
            "chatgpt" => Some(Self::ChatGpt),
            "claude" => Some(Self::Claude),
            "gemini" => Some(Self::Gemini),
            "antigravity-app" | "antigravity-ide" | "antigravity" => Some(Self::Antigravity),
            "factory" | "factory-app" | "factory-desktop" | "droid" => Some(Self::Factory),
            _ => None,
        }
    }
}

pub fn supports_reset_login(app_id: &str) -> bool {
    ResetTarget::from_app_id(app_id).is_some()
}

pub(crate) const WINDOWS_SHARING_RETRY_ATTEMPTS: u64 = 6;

pub(crate) fn is_windows_sharing_violation(err: &std::io::Error) -> bool {
    #[cfg(windows)]
    {
        err.raw_os_error() == Some(32)
    }
    #[cfg(not(windows))]
    {
        let _ = err;
        false
    }
}

pub(crate) fn windows_sharing_retry_delay(attempt: u64) -> std::time::Duration {
    std::time::Duration::from_millis(10 * (attempt + 1))
}

pub(crate) fn retry_io_on_windows_sharing_violation<T>(
    mut op: impl FnMut() -> std::io::Result<T>,
) -> std::io::Result<T> {
    let mut attempt = 0u64;
    loop {
        match op() {
            Ok(v) => return Ok(v),
            Err(e)
                if is_windows_sharing_violation(&e)
                    && attempt + 1 < WINDOWS_SHARING_RETRY_ATTEMPTS =>
            {
                std::thread::sleep(windows_sharing_retry_delay(attempt));
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

pub(crate) fn remove_file_strict(
    path: &Path,
    cleared: &mut Vec<String>,
    failures: &mut Vec<String>,
) {
    match retry_io_on_windows_sharing_violation(|| std::fs::remove_file(path)) {
        Ok(()) => cleared.push(path.to_string_lossy().to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => failures.push(format!("{}: {}", path.display(), e)),
    }
}

pub(crate) fn remove_dir_all_strict(
    path: &Path,
    cleared: &mut Vec<String>,
    failures: &mut Vec<String>,
) {
    match retry_io_on_windows_sharing_violation(|| std::fs::remove_dir_all(path)) {
        Ok(()) => cleared.push(path.to_string_lossy().to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => failures.push(format!("{}: {}", path.display(), e)),
    }
}

pub(crate) const COOKIE_FILES: &[&str] =
    &["Cookies", "Cookies-journal", "Cookies-wal", "Cookies-shm"];

pub(crate) fn remove_chromium_cookie_files_strict(
    dir: &Path,
    cleared: &mut Vec<String>,
    failures: &mut Vec<String>,
) {
    for base in [dir.join("Network"), dir.to_path_buf()] {
        if !base.is_dir() {
            continue;
        }
        for fname in COOKIE_FILES {
            remove_file_strict(&base.join(fname), cleared, failures);
        }
    }
}

fn sync_claude_cookies_to_storage(claude_dir: &Path, provider: &str, account_id: &str) {
    let dest_dir = storage::get_account_dir(provider, account_id);
    for f in claude::get_claude_cookie_files(claude_dir) {
        let Some(fname) = f.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if f.is_file() {
            if let Ok(bytes) = std::fs::read(&f) {
                let _ = storage::save_account_data(provider, account_id, fname, &bytes);
            }
        } else {
            // Remove stale WAL/SHM/cookie files so they cannot pair with a checkpointed DB later.
            let _ = retry_io_on_windows_sharing_violation(|| {
                std::fs::remove_file(dest_dir.join(fname))
            });
        }
    }
}

pub(crate) fn finalize_clear_result(
    cleared: Vec<String>,
    failures: Vec<String>,
) -> Result<Vec<String>, String> {
    if !failures.is_empty() {
        return Err(format!(
            "Failed to clear some login files (files may still be locked by a running process): {}",
            failures.join("; ")
        ));
    }
    Ok(cleared)
}

pub fn normalize_provider(app_id: &str) -> Option<&'static str> {
    match app_id {
        "antigravity-app" | "antigravity-ide" | "antigravity" => Some("antigravity"),
        "chatgpt" => Some("chatgpt"),
        "claude" => Some("claude"),
        "factory" | "factory-app" | "factory-desktop" | "droid" => Some("factory"),
        _ => None,
    }
}

fn is_matching_factory_account(profile: &AccountProfile, live_id: &factory::FactoryIdentity) -> bool {
    if let (Some(a), Some(b)) = (&profile.email, &live_id.email) {
        if a.eq_ignore_ascii_case(b) {
            return true;
        }
    }
    if let (Some(a), Some(b)) = (&profile.account_id, &live_id.subject) {
        if a == b {
            return true;
        }
    }
    false
}

pub fn build_http_client(proxy: Option<&ProxyConfig>, timeout_secs: u64) -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(timeout_secs));
    if let Some(p) = proxy {
        let proxy_url = p.url();
        if let Ok(reqwest_proxy) = reqwest::Proxy::all(&proxy_url) {
            builder = builder.proxy(reqwest_proxy);
        }
    }
    builder.build().unwrap_or_else(|_| reqwest::Client::new())
}

fn sync_chatgpt_active_flags_for_live_auth(
    accounts: &mut [AccountProfile],
    live_auth_opt: Option<&str>,
) -> (Option<usize>, bool) {
    let Some(live_auth) = live_auth_opt else {
        return (None, false);
    };
    let live_id = chatgpt::parse_identity_from_auth(live_auth);
    if !live_id.has_tokens {
        return (None, false);
    }
    let Some(matched_idx) = accounts
        .iter()
        .position(|a| chatgpt::is_matching_account(a, &live_id))
    else {
        // Live ~/.codex/auth.json belongs to a different, unregistered ChatGPT login:
        // clear stale `is_active` flags so UI doesn't misrepresent the active client login.
        let mut cleared_any = false;
        for a in accounts.iter_mut() {
            if a.is_active {
                a.is_active = false;
                cleared_any = true;
            }
        }
        return (None, cleared_any);
    };

    let mut changed = false;
    let matched_id = accounts[matched_idx].id.clone();
    for a in accounts.iter_mut() {
        let should_be_active = a.id == matched_id;
        if a.is_active != should_be_active {
            a.is_active = should_be_active;
            changed = true;
        }
    }
    if accounts[matched_idx].email.is_none() && live_id.email.is_some() {
        accounts[matched_idx].email = live_id.email.clone();
        changed = true;
    }
    if live_id.account_id.is_some() && accounts[matched_idx].account_id != live_id.account_id {
        accounts[matched_idx].account_id = live_id.account_id.clone();
        changed = true;
    }
    (Some(matched_idx), changed)
}

fn sync_chatgpt_active_account_from_live(accounts: &mut [AccountProfile]) -> bool {
    let live_auth_opt = chatgpt::read_current_auth_json().ok();
    let (matched_idx, changed) =
        sync_chatgpt_active_flags_for_live_auth(accounts, live_auth_opt.as_deref());
    if let (Some(idx), Some(live_auth)) = (matched_idx, live_auth_opt.as_deref()) {
        let matched_id = &accounts[idx].id;
        let stored_differs = storage::read_account_data("chatgpt", matched_id, "auth.json")
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .map(|s| s != live_auth)
            .unwrap_or(true);
        if stored_differs {
            let _ = storage::save_account_data(
                "chatgpt",
                matched_id,
                "auth.json",
                live_auth.as_bytes(),
            );
        }
    }
    changed
}

fn sync_chatgpt_live_to_storage_if_matching(account: &AccountProfile) -> bool {
    if !account.is_active {
        return false;
    }
    let Ok(live_auth) = chatgpt::read_current_auth_json() else {
        return false;
    };
    let live_id = chatgpt::parse_identity_from_auth(&live_auth);
    if !chatgpt::is_matching_account(account, &live_id) {
        return false;
    }
    let _ = storage::save_account_data("chatgpt", &account.id, "auth.json", live_auth.as_bytes());
    true
}

fn write_chatgpt_live_if_matching(account: &AccountProfile, auth_json: &str) {
    if !account.is_active {
        return;
    }
    if let Ok(live_auth) = chatgpt::read_current_auth_json() {
        let live_id = chatgpt::parse_identity_from_auth(&live_auth);
        if chatgpt::is_matching_account(account, &live_id) {
            let _ = chatgpt::write_auth_json(auth_json);
        }
    }
}

pub fn list_accounts(app_id: &str) -> Result<Vec<AccountProfile>, String> {
    let provider = normalize_provider(app_id)
        .ok_or_else(|| format!("Provider for app '{}' does not support multi-account", app_id))?;
    let mut accounts = storage::load_accounts(provider)?;
    if provider == "chatgpt" && sync_chatgpt_active_account_from_live(&mut accounts) {
        let _ = storage::save_accounts(provider, &accounts);
    }
    Ok(accounts)
}

pub async fn import_current_account(
    app_id: &str,
    custom_name: Option<String>,
    proxy: Option<&ProxyConfig>,
) -> Result<AccountProfile, String> {
    let provider = normalize_provider(app_id)
        .ok_or_else(|| format!("App '{}' is not supported for account management", app_id))?;

    let mut existing = storage::load_accounts(provider).unwrap_or_default();
    let account_id = Uuid::new_v4().to_string();
    let now_str = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();

    match provider {
        "antigravity" => {
            let mut payload = antigravity::read_current_credential_payload()?;
            let mut email = antigravity::parse_email_from_payload(&payload);
            let mut display_name = custom_name.clone().unwrap_or_else(|| {
                if let Some(ref em) = email {
                    em.split('@').next().unwrap_or("Antigravity Account").to_string()
                } else {
                    "Antigravity Account".into()
                }
            });

            // Check if already exists by email OR if existing single account has no email yet (in-place upgrade)
            let existing_pos = if let Some(ref em) = email {
                existing.iter().position(|a| a.email.as_deref() == Some(em))
                    .or_else(|| if existing.len() == 1 && existing[0].email.is_none() { Some(0) } else { None })
            } else if existing.len() == 1 && existing[0].email.is_none() {
                Some(0)
            } else {
                None
            };

            if let Some(pos) = existing_pos {
                // Update existing payload
                let existing_id = existing[pos].id.clone();
                storage::save_account_data(provider, &existing_id, "credential.json", payload.as_bytes())?;
                for a in &mut existing {
                    a.is_active = a.id == existing_id;
                }
                existing[pos].last_used_at = Some(now_str.clone());
                if email.is_some() {
                    existing[pos].email = email.clone();
                    existing[pos].account_id = email.clone();
                    if custom_name.is_none() && existing[pos].name == "Antigravity Account" {
                        if let Some(ref em) = email {
                            existing[pos].name = em.split('@').next().unwrap_or("Antigravity Account").to_string();
                        }
                    }
                }
                let mut quota = None;
                if let Ok(q) = antigravity::query_quota_with_previous(&mut payload, &existing_id, proxy, existing[pos].quota.as_ref()).await {
                    let _ = storage::save_account_data(provider, &existing_id, "credential.json", payload.as_bytes());
                    if existing[pos].email.is_none() && q.email.is_some() {
                        existing[pos].email = q.email.clone();
                        existing[pos].account_id = q.email.clone();
                        if custom_name.is_none() && existing[pos].name == "Antigravity Account" {
                            if let Some(ref em) = q.email {
                                existing[pos].name = em.split('@').next().unwrap_or("Antigravity Account").to_string();
                            }
                        }
                    }
                    if q.plan_type.is_some() {
                        existing[pos].plan_type = q.plan_type.clone();
                    }
                    quota = Some(q);
                }
                existing[pos].quota = quota;
                let _ = storage::save_accounts(provider, &existing);
                return Ok(existing[pos].clone());
            }

            // Save credential payload file
            storage::save_account_data(provider, &account_id, "credential.json", payload.as_bytes())?;

            let mut quota = None;
            if let Ok(q) = antigravity::query_quota(&mut payload, &account_id, proxy).await {
                // write back possibly refreshed payload
                let _ = storage::save_account_data(provider, &account_id, "credential.json", payload.as_bytes());
                if email.is_none() && q.email.is_some() {
                    email = q.email.clone();
                    if custom_name.is_none() {
                        if let Some(ref em) = email {
                            display_name = em.split('@').next().unwrap_or("Antigravity Account").to_string();
                        }
                    }
                }
                quota = Some(q);
            }

            // Set all others inactive
            for a in &mut existing {
                a.is_active = false;
            }

            let profile = AccountProfile {
                id: account_id,
                provider: provider.into(),
                name: display_name,
                email: email.clone(),
                account_id: email,
                plan_type: quota.as_ref().and_then(|q| q.plan_type.clone()),
                created_at: now_str.clone(),
                last_used_at: Some(now_str),
                is_active: true,
                quota,
            };

            existing.push(profile.clone());
            storage::save_accounts(provider, &existing)?;
            Ok(profile)
        }
        "chatgpt" => {
            let raw_auth = chatgpt::read_current_auth_json()?;
            let mut auth_json = chatgpt::normalize_auth_json_input(&raw_auth)
                .map(|n| n.auth_json)
                .unwrap_or(raw_auth);
            let mut identity = chatgpt::parse_identity_from_auth(&auth_json);
            if !identity.has_tokens {
                return Err("当前 ~/.codex/auth.json 不包含有效的 ChatGPT OAuth 凭据（缺少 tokens）".into());
            }

            let existing_pos = existing
                .iter()
                .position(|a| chatgpt::is_matching_account(a, &identity))
                .or_else(|| {
                    if existing.len() == 1 && existing[0].email.is_none() && existing[0].account_id.is_none() {
                        Some(0)
                    } else {
                        None
                    }
                });

            let target_id = if let Some(pos) = existing_pos {
                existing[pos].id.clone()
            } else {
                account_id.clone()
            };

            let prev_auth = auth_json.clone();
            storage::save_account_data(provider, &target_id, "auth.json", auth_json.as_bytes())?;

            let prev_quota = existing_pos.and_then(|p| existing[p].quota.clone());
            let quota = chatgpt::query_quota_with_previous(
                &mut auth_json,
                &target_id,
                proxy,
                prev_quota.as_ref(),
            )
            .await
            .ok();

            if auth_json != prev_auth {
                let _ = storage::save_account_data(provider, &target_id, "auth.json", auth_json.as_bytes());
                let _ = chatgpt::write_auth_json(&auth_json);
                identity = chatgpt::parse_identity_from_auth(&auth_json);
            }

            let custom_clean = custom_name
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let derived_name = identity
                .email
                .as_ref()
                .and_then(|em| em.split('@').next())
                .filter(|s| !s.is_empty())
                .unwrap_or("ChatGPT Account")
                .to_string();

            if let Some(pos) = existing_pos {
                for a in &mut existing {
                    a.is_active = a.id == target_id;
                }
                existing[pos].last_used_at = Some(now_str.clone());
                if let Some(custom) = custom_clean {
                    existing[pos].name = custom;
                } else if existing[pos].name.is_empty() || existing[pos].name == "ChatGPT Account" {
                    existing[pos].name = derived_name;
                }
                if identity.email.is_some() {
                    existing[pos].email = identity.email.clone();
                }
                if identity.account_id.is_some() {
                    existing[pos].account_id = identity.account_id.clone();
                }
                if let Some(ref q) = quota {
                    if q.plan_type.is_some() {
                        existing[pos].plan_type = q.plan_type.clone();
                    }
                    existing[pos].quota = Some(q.clone());
                } else if identity.plan_type.is_some() && existing[pos].plan_type.is_none() {
                    existing[pos].plan_type = identity
                        .plan_type
                        .as_deref()
                        .and_then(chatgpt::format_plan_label);
                }
                let _ = storage::save_accounts(provider, &existing);
                return Ok(existing[pos].clone());
            }

            for a in &mut existing {
                a.is_active = false;
            }

            let display_name = custom_clean.unwrap_or(derived_name);
            let profile = AccountProfile {
                id: target_id,
                provider: provider.into(),
                name: display_name,
                email: identity.email.clone(),
                account_id: identity.account_id.clone(),
                plan_type: quota
                    .as_ref()
                    .and_then(|q| q.plan_type.clone())
                    .or_else(|| {
                        identity
                            .plan_type
                            .as_deref()
                            .and_then(chatgpt::format_plan_label)
                    }),
                created_at: now_str.clone(),
                last_used_at: Some(now_str),
                is_active: true,
                quota,
            };

            existing.push(profile.clone());
            storage::save_accounts(provider, &existing)?;
            Ok(profile)
        }
        "claude" => {
            let claude_dir = claude::find_claude_data_dir()
                .ok_or_else(|| "Could not find Claude desktop data directory on this machine".to_string())?;

            claude::check_sign_in_keys_before_quit(&claude_dir)?;
            let cfg_val = claude::read_config_json(&claude_dir)?;

            let mut auth_keys = serde_json::Map::new();
            for k in claude::AUTH_KEYS {
                if let Some(v) = cfg_val.get(*k) {
                    auth_keys.insert(k.to_string(), v.clone());
                }
            }

            if auth_keys.get("oauth:tokenCacheV2").is_none() {
                return Err("Claude is not signed in (no oauth:tokenCacheV2 found)".into());
            }

            let auth_json_str = serde_json::to_string_pretty(&auth_keys).map_err(|e| e.to_string())?;

            // Save auth keys
            storage::save_account_data(provider, &account_id, "config_auth.json", auth_json_str.as_bytes())?;

            // Save cookies
            sync_claude_cookies_to_storage(&claude_dir, provider, &account_id);

            let quota = claude::query_quota(&claude_dir, &auth_json_str, &account_id, proxy).await.ok();
            let email = quota.as_ref().and_then(|q| q.email.clone());
            let display_name = custom_name.unwrap_or_else(|| {
                if let Some(ref em) = email {
                    em.split('@').next().unwrap_or("Claude Account").to_string()
                } else {
                    "Claude Account".into()
                }
            });

            if let Some(ref em) = email {
                if let Some(pos) = existing.iter().position(|a| a.email.as_deref() == Some(em)) {
                    let existing_id = existing[pos].id.clone();
                    // Synchronize auth config and fresh cookies to existing account
                    storage::save_account_data(provider, &existing_id, "config_auth.json", auth_json_str.as_bytes())?;
                    sync_claude_cookies_to_storage(&claude_dir, provider, &existing_id);
                    // Clean up temporary account_id files
                    let _ = storage::delete_account_files(provider, &account_id);

                    for a in &mut existing {
                        a.is_active = a.id == existing_id;
                    }
                    existing[pos].last_used_at = Some(now_str.clone());
                    if quota.is_some() {
                        existing[pos].quota = quota.clone();
                        if let Some(ref q) = quota {
                            if q.plan_type.is_some() {
                                existing[pos].plan_type = q.plan_type.clone();
                            }
                        }
                    }
                    let _ = storage::save_accounts(provider, &existing);
                    return Ok(existing[pos].clone());
                }
            }

            for a in &mut existing {
                a.is_active = false;
            }

            let profile = AccountProfile {
                id: account_id.clone(),
                provider: provider.into(),
                name: display_name,
                email: email.clone(),
                account_id: auth_keys.get("lastKnownAccountUuid").and_then(|v| v.as_str()).map(|s| s.to_string()),
                plan_type: quota.as_ref().and_then(|q| q.plan_type.clone()),
                created_at: now_str.clone(),
                last_used_at: Some(now_str),
                is_active: true,
                quota,
            };

            existing.push(profile.clone());
            storage::save_accounts(provider, &existing)?;
            Ok(profile)
        }
        "factory" => {
            let mut bundle = factory::read_live_auth_bundle()?;
            let prev_json = bundle.decrypted_json.clone();
            let _ = factory::refresh_bundle_token(&mut bundle, proxy, false).await;
            let mut identity = factory::parse_identity(&bundle.decrypted_json);

            // Check if account already exists by email or subject ID
            let existing_pos = existing.iter().position(|a| is_matching_factory_account(a, &identity));
            if let Some(pos) = existing_pos {
                let existing_id = existing[pos].id.clone();
                for a in &mut existing {
                    a.is_active = a.id == existing_id;
                }
                existing[pos].last_used_at = Some(now_str.clone());
                let quota = factory::query_quota(&mut bundle, &existing_id, proxy).await.ok();
                identity = factory::parse_identity(&bundle.decrypted_json);
                factory::save_bundle_to_storage(provider, &existing_id, &bundle)?;
                if bundle.decrypted_json != prev_json {
                    let _ = factory::write_bundle_to_live(&bundle);
                }
                if let Some(ref q) = quota {
                    existing[pos].quota = Some(q.clone());
                    if q.plan_type.is_some() {
                        existing[pos].plan_type = q.plan_type.clone();
                    }
                }
                if existing[pos].email.is_none() && identity.email.is_some() {
                    existing[pos].email = identity.email.clone();
                }
                let _ = storage::save_accounts(provider, &existing);
                return Ok(existing[pos].clone());
            }

            let quota = factory::query_quota(&mut bundle, &account_id, proxy).await.ok();
            // Re-parse identity in case query_quota refreshed an expired/empty access_token on 401
            identity = factory::parse_identity(&bundle.decrypted_json);
            if bundle.decrypted_json != prev_json {
                let _ = factory::write_bundle_to_live(&bundle);
            }

            // Second-pass deduplication if email/subject only became available after 401 token refresh
            if let Some(pos) = existing.iter().position(|a| is_matching_factory_account(a, &identity)) {
                let existing_id = existing[pos].id.clone();
                for a in &mut existing {
                    a.is_active = a.id == existing_id;
                }
                existing[pos].last_used_at = Some(now_str.clone());
                factory::save_bundle_to_storage(provider, &existing_id, &bundle)?;
                if let Some(mut q) = quota {
                    q.account_id = existing_id.clone();
                    if q.plan_type.is_some() {
                        existing[pos].plan_type = q.plan_type.clone();
                    }
                    existing[pos].quota = Some(q);
                }
                if existing[pos].email.is_none() && identity.email.is_some() {
                    existing[pos].email = identity.email.clone();
                }
                let _ = storage::save_accounts(provider, &existing);
                return Ok(existing[pos].clone());
            }

            factory::save_bundle_to_storage(provider, &account_id, &bundle)?;

            let display_name = custom_name.unwrap_or_else(|| {
                if let Some(ref em) = identity.email {
                    em.split('@').next().unwrap_or("Factory Account").to_string()
                } else {
                    "Factory Account".into()
                }
            });

            for a in &mut existing {
                a.is_active = false;
            }

            let profile = AccountProfile {
                id: account_id.clone(),
                provider: provider.into(),
                name: display_name,
                email: identity.email.clone(),
                account_id: identity.subject.clone().or_else(|| identity.email.clone()),
                plan_type: quota.as_ref().and_then(|q| q.plan_type.clone()).or_else(|| identity.plan_type.clone()),
                created_at: now_str.clone(),
                last_used_at: Some(now_str),
                is_active: true,
                quota,
            };

            existing.push(profile.clone());
            storage::save_accounts(provider, &existing)?;
            Ok(profile)
        }
        _ => Err("Unsupported provider".into()),
    }
}

pub async fn add_account_manual(
    app_id: &str,
    name: String,
    raw_content: String,
    proxy: Option<&ProxyConfig>,
) -> Result<AccountProfile, String> {
    let provider = normalize_provider(app_id)
        .ok_or_else(|| format!("App '{}' is not supported", app_id))?;

    let mut existing = storage::load_accounts(provider).unwrap_or_default();
    let is_first = existing.is_empty();
    let account_id = Uuid::new_v4().to_string();
    let now_str = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let raw_trimmed = raw_content.trim();

    match provider {
        "antigravity" => {
            // Support both full JSON and raw refresh_token string
            let val_result: Result<serde_json::Value, _> = serde_json::from_str(raw_trimmed);
            let mut val = match val_result {
                Ok(v) => v,
                Err(_) if !raw_trimmed.starts_with('{') => {
                    serde_json::json!({
                        "token": {
                            "refresh_token": raw_trimmed,
                            "access_token": ""
                        },
                        "auth_method": "consumer"
                    })
                }
                Err(e) => return Err(format!("Invalid JSON format for Antigravity credential: {}", e)),
            };

            // Normalize structure if user only pasted token { access_token, refresh_token }
            if val.get("token").is_none() && val.get("refresh_token").is_some() {
                val = serde_json::json!({
                    "token": val,
                    "auth_method": "consumer"
                });
            }

            let mut serialized = serde_json::to_string(&val).map_err(|e| e.to_string())?;
            let email = antigravity::parse_email_from_payload(&serialized);

            storage::save_account_data(provider, &account_id, "credential.json", serialized.as_bytes())?;

            let quota = antigravity::query_quota(&mut serialized, &account_id, proxy).await.ok();
            let _ = storage::save_account_data(provider, &account_id, "credential.json", serialized.as_bytes());

            let profile = AccountProfile {
                id: account_id,
                provider: provider.into(),
                name,
                email: email.clone(),
                account_id: email,
                plan_type: quota.as_ref().and_then(|q| q.plan_type.clone()),
                created_at: now_str.clone(),
                last_used_at: if is_first { Some(now_str) } else { None },
                is_active: is_first,
                quota,
            };

            existing.push(profile.clone());
            storage::save_accounts(provider, &existing)?;
            Ok(profile)
        }
        "chatgpt" => {
            let normalized = chatgpt::normalize_auth_json_input(raw_trimmed)?;
            let mut auth_json = normalized.auth_json;
            if normalized.needs_refresh_only {
                chatgpt::refresh_auth_tokens(&mut auth_json, proxy).await?;
            }

            let mut identity = chatgpt::parse_identity_from_auth(&auth_json);
            let existing_pos = existing
                .iter()
                .position(|a| chatgpt::is_matching_account(a, &identity));

            let target_id = if let Some(pos) = existing_pos {
                existing[pos].id.clone()
            } else {
                account_id.clone()
            };

            let prev_auth = auth_json.clone();
            storage::save_account_data(provider, &target_id, "auth.json", auth_json.as_bytes())?;

            let prev_quota = existing_pos.and_then(|p| existing[p].quota.clone());
            let quota = chatgpt::query_quota_with_previous(
                &mut auth_json,
                &target_id,
                proxy,
                prev_quota.as_ref(),
            )
            .await
            .ok();

            if auth_json != prev_auth {
                let _ = storage::save_account_data(provider, &target_id, "auth.json", auth_json.as_bytes());
                identity = chatgpt::parse_identity_from_auth(&auth_json);
            }

            let custom_clean = {
                let t = name.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t.to_string())
                }
            };
            let derived_name = identity
                .email
                .as_ref()
                .and_then(|em| em.split('@').next())
                .filter(|s| !s.is_empty())
                .unwrap_or("ChatGPT Account")
                .to_string();

            if let Some(pos) = existing_pos {
                if let Some(custom) = custom_clean {
                    existing[pos].name = custom;
                } else if existing[pos].name.is_empty() || existing[pos].name == "ChatGPT Account" {
                    existing[pos].name = derived_name;
                }
                if identity.email.is_some() {
                    existing[pos].email = identity.email.clone();
                }
                if identity.account_id.is_some() {
                    existing[pos].account_id = identity.account_id.clone();
                }
                if let Some(ref q) = quota {
                    if q.plan_type.is_some() {
                        existing[pos].plan_type = q.plan_type.clone();
                    }
                    existing[pos].quota = Some(q.clone());
                } else if identity.plan_type.is_some() && existing[pos].plan_type.is_none() {
                    existing[pos].plan_type = identity
                        .plan_type
                        .as_deref()
                        .and_then(chatgpt::format_plan_label);
                }
                write_chatgpt_live_if_matching(&existing[pos], &auth_json);
                storage::save_accounts(provider, &existing)?;
                return Ok(existing[pos].clone());
            }

            let live_identity_opt = chatgpt::read_current_auth_json()
                .ok()
                .map(|s| chatgpt::parse_identity_from_auth(&s))
                .filter(|id| id.has_tokens);
            let live_has_valid_tokens = live_identity_opt.is_some();
            let live_matches_new = live_identity_opt
                .as_ref()
                .map(|live_id| {
                    let temp_profile = AccountProfile {
                        id: target_id.clone(),
                        provider: provider.into(),
                        name: String::new(),
                        email: identity.email.clone(),
                        account_id: identity.account_id.clone(),
                        plan_type: None,
                        created_at: String::new(),
                        last_used_at: None,
                        is_active: false,
                        quota: None,
                    };
                    chatgpt::is_matching_account(&temp_profile, live_id)
                })
                .unwrap_or(false);

            // Only mark as active if it matches the live ~/.codex/auth.json,
            // or if it is the first account and no other valid live login exists.
            let should_be_active = live_matches_new || (is_first && !live_has_valid_tokens);
            if live_matches_new {
                for a in &mut existing {
                    a.is_active = false;
                }
            }

            let display_name = custom_clean.unwrap_or(derived_name);
            let profile = AccountProfile {
                id: target_id,
                provider: provider.into(),
                name: display_name,
                email: identity.email.clone(),
                account_id: identity.account_id.clone(),
                plan_type: quota
                    .as_ref()
                    .and_then(|q| q.plan_type.clone())
                    .or_else(|| {
                        identity
                            .plan_type
                            .as_deref()
                            .and_then(chatgpt::format_plan_label)
                    }),
                created_at: now_str.clone(),
                last_used_at: if should_be_active { Some(now_str) } else { None },
                is_active: should_be_active,
                quota,
            };

            existing.push(profile.clone());
            storage::save_accounts(provider, &existing)?;
            Ok(profile)
        }
        "claude" => {
            // Claude requires config_auth.json or raw token cache
            let val_result: Result<serde_json::Value, _> = serde_json::from_str(raw_trimmed);
            let val = match val_result {
                Ok(v) => v,
                Err(_) if !raw_trimmed.starts_with('{') => {
                    serde_json::json!({
                        "oauth:tokenCacheV2": raw_trimmed
                    })
                }
                Err(e) => return Err(format!("Invalid JSON format for Claude config: {}", e)),
            };

            let serialized = serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?;
            storage::save_account_data(provider, &account_id, "config_auth.json", serialized.as_bytes())?;

            let mut quota = None;
            if let Some(claude_dir) = claude::find_claude_data_dir() {
                quota = claude::query_quota(&claude_dir, &serialized, &account_id, proxy).await.ok();
            }

            let profile = AccountProfile {
                id: account_id.clone(),
                provider: provider.into(),
                name,
                email: quota.as_ref().and_then(|q| q.email.clone()),
                account_id: val.get("lastKnownAccountUuid").and_then(|v| v.as_str()).map(|s| s.to_string()),
                plan_type: quota.as_ref().and_then(|q| q.plan_type.clone()),
                created_at: now_str.clone(),
                last_used_at: if is_first { Some(now_str) } else { None },
                is_active: is_first,
                quota,
            };

            existing.push(profile.clone());
            storage::save_accounts(provider, &existing)?;
            Ok(profile)
        }
        "factory" => {
            let mut bundle = factory::create_bundle_from_raw(raw_trimmed)?;
            let quota = factory::query_quota(&mut bundle, &account_id, proxy).await.ok();
            let identity = factory::parse_identity(&bundle.decrypted_json);
            factory::save_bundle_to_storage(provider, &account_id, &bundle)?;

            let profile = AccountProfile {
                id: account_id.clone(),
                provider: provider.into(),
                name,
                email: identity.email.clone(),
                account_id: identity.subject.clone().or_else(|| identity.email.clone()),
                plan_type: identity.plan_type.clone().or_else(|| quota.as_ref().and_then(|q| q.plan_type.clone())),
                created_at: now_str.clone(),
                last_used_at: if is_first { Some(now_str) } else { None },
                is_active: is_first,
                quota,
            };

            existing.push(profile.clone());
            storage::save_accounts(provider, &existing)?;
            Ok(profile)
        }
        _ => Err("Unsupported provider".into()),
    }
}

pub async fn switch_account(
    app_id: &str,
    account_id: &str,
    pids_to_restart: Vec<u32>,
    target_spec: Option<&TargetAppSpec>,
    proxy: Option<&ProxyConfig>,
) -> Result<AccountSwitchResult, String> {
    let provider = normalize_provider(app_id)
        .ok_or_else(|| format!("App '{}' is not supported for account switching", app_id))?;

    let mut accounts = storage::load_accounts(provider)?;
    let target_idx = accounts
        .iter()
        .position(|a| a.id == account_id)
        .ok_or_else(|| format!("Target account '{}' not found", account_id))?;

    if provider == "claude" {
        if let Some(claude_dir) = claude::find_claude_data_dir() {
            claude::check_sign_in_keys_before_quit(&claude_dir)?;
        }
    }

    let had_running_processes = !pids_to_restart.is_empty();

    // 1. Stop running processes safely before swapping credentials
    if had_running_processes {
        let stopped = tokio::task::spawn_blocking(move || {
            ensure_stopped_before_relaunch(&pids_to_restart, true)
        })
        .await
        .map_err(|e| format!("Failed to stop running application: {}", e))?;

        if !stopped {
            return Err("无法关闭当前运行的应用进程，请先退出应用后再切换账号。".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }

    // 2. Perform credential swap
    match provider {
        "antigravity" => {
            // Save active credential of previously active account if one exists
            if let Some(active_account) = accounts.iter().find(|a| a.is_active && a.id != account_id) {
                if let Ok(active_payload) = antigravity::read_current_credential_payload() {
                    let _ = storage::save_account_data(provider, &active_account.id, "credential.json", active_payload.as_bytes());
                }
            }

            let data = storage::read_account_data(provider, account_id, "credential.json")?;
            let payload = String::from_utf8(data)
                .map_err(|e| format!("Invalid utf-8 in saved credential: {}", e))?;

            antigravity::write_credential_payload(&payload)?;
        }
        "chatgpt" => {
            // Save live auth.json back ONLY to the profile it actually matches (matching SwitchService.swift)
            let previous_live_auth = chatgpt::read_current_auth_json().ok();
            if let Some(ref live_auth) = previous_live_auth {
                let live_id = chatgpt::parse_identity_from_auth(live_auth);
                if let Some(active_account) = accounts.iter().find(|a| a.is_active && a.id != account_id) {
                    if chatgpt::is_matching_account(active_account, &live_id) {
                        let _ = storage::save_account_data(provider, &active_account.id, "auth.json", live_auth.as_bytes());
                    } else if let Some(matched_other) = accounts.iter().find(|a| a.id != account_id && chatgpt::is_matching_account(a, &live_id)) {
                        let _ = storage::save_account_data(provider, &matched_other.id, "auth.json", live_auth.as_bytes());
                    }
                } else if let Some(matched_other) = accounts.iter().find(|a| a.id != account_id && chatgpt::is_matching_account(a, &live_id)) {
                    let _ = storage::save_account_data(provider, &matched_other.id, "auth.json", live_auth.as_bytes());
                }
            }

            let target_data = storage::read_account_data(provider, account_id, "auth.json")?;
            let target_auth = String::from_utf8(target_data)
                .map_err(|e| format!("Invalid utf-8 in saved auth.json: {}", e))?;

            chatgpt::write_auth_json(&target_auth)?;

            // Verify newly installed active credential identity; rollback on mismatch
            let target_profile = &accounts[target_idx];
            if target_profile.account_id.is_some() || target_profile.email.is_some() {
                let verification = chatgpt::read_current_auth_json()
                    .map(|s| chatgpt::parse_identity_from_auth(&s));
                let verified_ok = verification
                    .as_ref()
                    .map(|id| chatgpt::is_matching_account(target_profile, id))
                    .unwrap_or(false);
                if !verified_ok {
                    if let Some(ref prev) = previous_live_auth {
                        let _ = chatgpt::write_auth_json(prev);
                    } else {
                        let _ = std::fs::remove_file(chatgpt::get_active_auth_path());
                    }
                    return Err("切换后校验目标账号 auth.json 身份失败，已自动回滚原账号凭据。".into());
                }
            }
        }
        "claude" => {
            let active_id = accounts
                .iter()
                .find(|a| a.is_active && a.id != account_id)
                .map(|a| a.id.clone());
            let target_id = account_id.to_string();
            let spec_owned = target_spec.cloned();
            let probe_proxy = proxy.cloned().unwrap_or_default();

            tokio::task::spawn_blocking(move || -> Result<(), String> {
                let claude_dir = claude::find_claude_data_dir()
                    .ok_or_else(|| "Could not locate Claude data directory".to_string())?;

                let is_claude_closed = || -> bool {
                    let Some(ref spec) = spec_owned else {
                        return true;
                    };
                    let mut sys = sysinfo::System::new();
                    refresh_processes_for_inspection(&mut sys, false);
                    inspect_app_state(&sys, spec, &probe_proxy).pids.is_empty()
                };

                let snapshot = claude::snapshot_live_files(&claude_dir)?;
                if let Err(e) = claude::settle_journal_with_guard(&claude_dir, is_claude_closed) {
                    if e.applied && !e.settings_changed {
                        if let Err((re, kept)) = snapshot.restore_or_keep() {
                            return Err(format!(
                                "{}；且回滚 Claude 文件失败（{}），已中止且未重启 Claude。切换前备份已保留在：{}",
                                e.message,
                                re,
                                kept.display()
                            ));
                        }
                    }
                    return Err(e.message);
                }

                let mut skip_restore_on_err = false;
                let swap_res: Result<(), String> = (|| {
                    claude::check_sign_in_keys(&claude_dir)?;

                    // Re-check even when there was no config.json.journal so we do not touch
                    // archived account files or live config if Claude was reopened.
                    if !is_claude_closed() {
                        skip_restore_on_err = true;
                        return Err("切换期间检测到 Claude 被重新启动，已中止切换，请稍后重试。".into());
                    }

                    // Save active state of previously active account
                    if let Some(ref prev_id) = active_id {
                        if let Ok(cfg_val) = claude::read_config_json(&claude_dir) {
                            let mut auth_keys = storage::read_account_data(provider, prev_id, "config_auth.json")
                                .ok()
                                .and_then(|bytes| serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(&bytes).ok())
                                .unwrap_or_default();
                            for k in claude::AUTH_KEYS {
                                if let Some(v) = cfg_val.get(*k) {
                                    auth_keys.insert(k.to_string(), v.clone());
                                }
                            }
                            if let Ok(ser) = serde_json::to_string_pretty(&auth_keys) {
                                let _ = storage::save_account_data(provider, prev_id, "config_auth.json", ser.as_bytes());
                            }
                        }
                        sync_claude_cookies_to_storage(&claude_dir, provider, prev_id);
                    }

                    // Restore target auth config
                    let target_auth_data = storage::read_account_data(provider, &target_id, "config_auth.json")?;
                    let target_auth_val: serde_json::Value = serde_json::from_slice(&target_auth_data)
                        .map_err(|e| format!("Failed to parse target Claude config: {}", e))?;

                    let cfg_path = claude_dir.join("config.json");
                    let mut main_cfg: serde_json::Value = if cfg_path.is_file() {
                        claude::read_config_json(&claude_dir)?
                    } else {
                        serde_json::json!({})
                    };

                    let Some(main_obj) = main_cfg.as_object_mut() else {
                        return Err(format!("Claude config.json is not a JSON object: {}", cfg_path.display()));
                    };
                    for k in claude::AUTH_KEYS {
                        main_obj.remove(*k);
                    }
                    if let Some(target_obj) = target_auth_val.as_object() {
                        for (k, v) in target_obj {
                            if !k.starts_with("oauth_") {
                                main_obj.insert(k.clone(), v.clone());
                            }
                        }
                    }

                    if !is_claude_closed() {
                        skip_restore_on_err = true;
                        return Err("切换期间检测到 Claude 被重新启动，已中止写入，请稍后重试。".into());
                    }

                    let new_cfg_str = serde_json::to_string_pretty(&main_cfg).map_err(|e| e.to_string())?;
                    claude::write_file_atomic(&cfg_path, new_cfg_str.as_bytes())?;

                    // Restore cookies (including SQLite WAL files)
                    let acct_dir = storage::get_account_dir(provider, &target_id);
                    let mut cookie_target_dirs = Vec::new();
                    let net_dir = claude_dir.join("Network");
                    if net_dir.is_dir() {
                        cookie_target_dirs.push(net_dir);
                    }
                    if claude_dir.is_dir() {
                        cookie_target_dirs.push(claude_dir.clone());
                    }
                    for cookie_name in COOKIE_FILES {
                        let saved_file = acct_dir.join(cookie_name);
                        if saved_file.is_file() {
                            for target_dir in &cookie_target_dirs {
                                let dest = target_dir.join(cookie_name);
                                retry_io_on_windows_sharing_violation(|| {
                                    std::fs::copy(&saved_file, &dest).map(|_| ())
                                })
                                .map_err(|e| format!("Failed to restore {}: {}", dest.display(), e))?;
                            }
                        } else {
                            for target_dir in &cookie_target_dirs {
                                let dest = target_dir.join(cookie_name);
                                match retry_io_on_windows_sharing_violation(|| std::fs::remove_file(&dest)) {
                                    Ok(()) => {}
                                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                                    Err(e) => {
                                        return Err(format!(
                                            "Failed to remove stale cookie {}: {}",
                                            dest.display(),
                                            e
                                        ));
                                    }
                                }
                            }
                        }
                    }
                    Ok(())
                })();

                if let Err(err) = swap_res {
                    if !skip_restore_on_err {
                        if let Err((re, kept)) = snapshot.restore_or_keep() {
                            return Err(format!(
                                "{}；且回滚 Claude 文件失败（{}），已中止且未重启 Claude。切换前备份已保留在：{}",
                                err,
                                re,
                                kept.display()
                            ));
                        }
                    }
                    return Err(err);
                }
                Ok(())
            })
            .await
            .map_err(|e| format!("Claude account switch task failed: {}", e))??;
        }
        "factory" => {
            // Save active files of previously active account only if live ~/.factory still belongs to it
            if let Some(active_account) = accounts.iter().find(|a| a.is_active && a.id != account_id) {
                if let Ok(live_bundle) = factory::read_live_auth_bundle() {
                    let live_id = factory::parse_identity(&live_bundle.decrypted_json);
                    if is_matching_factory_account(active_account, &live_id) {
                        let _ = factory::save_bundle_to_storage(provider, &active_account.id, &live_bundle);
                    }
                }
            }

            // Restore target account files to ~/.factory
            factory::restore_bundle_to_live(provider, account_id)?;
        }
        _ => return Err("Unsupported provider".into()),
    }

    // 3. Update accounts list state
    let now_str = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    for a in &mut accounts {
        a.is_active = a.id == account_id;
    }
    accounts[target_idx].last_used_at = Some(now_str);
    storage::save_accounts(provider, &accounts)?;

    // 4. Restart target app if it was running and configuration was passed
    let mut restarted = false;
    if had_running_processes {
        if let (Some(target), Some(p)) = (target_spec.cloned(), proxy.cloned()) {
            tokio::time::sleep(std::time::Duration::from_millis(800)).await;
            match tokio::task::spawn_blocking(move || launch_target(&target, &p)).await {
                Ok(Ok(_)) => {
                    restarted = true;
                }
                Ok(Err(e)) => {
                    eprintln!("[WARN] Failed to relaunch target app after account switch: {}", e);
                }
                Err(e) => {
                    eprintln!("[WARN] Relaunch task failed after account switch: {}", e);
                }
            }
        }
    }

    Ok(AccountSwitchResult {
        success: true,
        restarted_app: restarted,
        message: format!("账号已成功切换至 {}", accounts[target_idx].name),
    })
}

pub(crate) fn delete_account_in_dir(provider_dir: &Path, account_id: &str) -> Result<(), String> {
    let mut accounts = storage::load_accounts_in_dir(provider_dir)?;
    let pos = accounts
        .iter()
        .position(|a| a.id == account_id)
        .ok_or_else(|| format!("Account '{}' not found", account_id))?;

    storage::delete_account_files_in_dir(provider_dir, account_id)?;
    accounts.remove(pos);
    storage::save_accounts_in_dir(provider_dir, &accounts)?;
    Ok(())
}

pub fn delete_account(app_id: &str, account_id: &str) -> Result<(), String> {
    let provider = normalize_provider(app_id)
        .ok_or_else(|| format!("App '{}' is not supported", app_id))?;
    let provider_dir = storage::get_provider_accounts_dir(provider);
    delete_account_in_dir(&provider_dir, account_id)
}

pub(crate) fn clear_active_account_flags(provider: &str) {
    if let Ok(mut accounts) = storage::load_accounts(provider) {
        let mut changed = false;
        for acct in &mut accounts {
            if acct.is_active {
                acct.is_active = false;
                changed = true;
            }
        }
        if changed {
            let _ = storage::save_accounts(provider, &accounts);
        }
    }
}

struct SingleQuotaRefreshOutcome {
    quota: AccountQuota,
    discovered_email: Option<String>,
    discovered_account_id: Option<String>,
}

async fn refresh_single_account_quota(
    provider: &str,
    account: &AccountProfile,
    proxy: Option<&ProxyConfig>,
) -> Result<SingleQuotaRefreshOutcome, String> {
    let target_id = account.id.as_str();
    match provider {
        "antigravity" => {
            let data = storage::read_account_data(provider, target_id, "credential.json")?;
            let mut payload = String::from_utf8(data).map_err(|e| e.to_string())?;
            let q = antigravity::query_quota_with_previous(
                &mut payload,
                target_id,
                proxy,
                account.quota.as_ref(),
            )
            .await?;
            let _ = storage::save_account_data(provider, target_id, "credential.json", payload.as_bytes());
            Ok(SingleQuotaRefreshOutcome {
                discovered_email: q.email.clone(),
                discovered_account_id: None,
                quota: q,
            })
        }
        "chatgpt" => {
            let live_matches_target = sync_chatgpt_live_to_storage_if_matching(account);
            let data = storage::read_account_data(provider, target_id, "auth.json")?;
            let mut auth_json = String::from_utf8(data).map_err(|e| e.to_string())?;
            let prev_auth = auth_json.clone();
            let q = chatgpt::query_quota_with_previous(
                &mut auth_json,
                target_id,
                proxy,
                account.quota.as_ref(),
            )
            .await?;
            if auth_json != prev_auth {
                let _ = storage::save_account_data(provider, target_id, "auth.json", auth_json.as_bytes());
                if live_matches_target {
                    let _ = chatgpt::write_auth_json(&auth_json);
                }
            }
            let identity = chatgpt::parse_identity_from_auth(&auth_json);
            Ok(SingleQuotaRefreshOutcome {
                discovered_email: identity.email.or_else(|| q.email.clone()),
                discovered_account_id: identity.account_id,
                quota: q,
            })
        }
        "claude" => {
            let claude_dir = claude::find_claude_data_dir()
                .unwrap_or_else(|| std::path::PathBuf::from("."));
            let data = storage::read_account_data(provider, target_id, "config_auth.json")?;
            let auth_cfg = String::from_utf8(data).map_err(|e| e.to_string())?;
            let q = claude::query_quota(&claude_dir, &auth_cfg, target_id, proxy).await?;
            Ok(SingleQuotaRefreshOutcome {
                discovered_email: q.email.clone(),
                discovered_account_id: None,
                quota: q,
            })
        }
        "factory" => {
            let mut live_matches_target = false;
            if account.is_active {
                if let Ok(live_bundle) = factory::read_live_auth_bundle() {
                    let live_id = factory::parse_identity(&live_bundle.decrypted_json);
                    if is_matching_factory_account(account, &live_id) {
                        live_matches_target = true;
                        let _ = factory::save_bundle_to_storage(provider, target_id, &live_bundle);
                    }
                }
            }
            let mut bundle = factory::load_bundle_from_storage(provider, target_id)?;
            let prev_json = bundle.decrypted_json.clone();
            let q = factory::query_quota(&mut bundle, target_id, proxy).await?;
            if bundle.decrypted_json != prev_json {
                let _ = factory::save_bundle_to_storage(provider, target_id, &bundle);
                if account.is_active && live_matches_target {
                    let _ = factory::write_bundle_to_live(&bundle);
                }
            }
            Ok(SingleQuotaRefreshOutcome {
                discovered_email: q.email.clone(),
                discovered_account_id: None,
                quota: q,
            })
        }
        _ => Err("Unsupported provider".into()),
    }
}

fn apply_refresh_outcome(
    account: &mut AccountProfile,
    provider: &str,
    outcome: SingleQuotaRefreshOutcome,
) {
    let quota = outcome.quota;
    if account.email.is_none() {
        account.email = outcome.discovered_email.or_else(|| quota.email.clone());
    }
    if account.account_id.is_none() {
        if let Some(aid) = outcome.discovered_account_id {
            account.account_id = Some(aid);
        } else if provider != "chatgpt" {
            if let Some(ref em) = account.email {
                account.account_id = Some(em.clone());
            }
        }
    }
    if matches!(
        account.name.as_str(),
        "Antigravity Account" | "Factory Account" | "ChatGPT Account"
    ) {
        if let Some(ref em) = account.email {
            let default_label = account.name.as_str();
            account.name = em.split('@').next().unwrap_or(default_label).to_string();
        }
    }
    if quota.plan_type.is_some() {
        account.plan_type = quota.plan_type.clone();
    }
    account.quota = Some(quota);
}

pub async fn refresh_quota(
    app_id: &str,
    account_id: Option<String>,
    proxy: Option<&ProxyConfig>,
) -> Result<AccountQuota, String> {
    let provider = normalize_provider(app_id)
        .ok_or_else(|| format!("App '{}' is not supported", app_id))?;

    let mut accounts = storage::load_accounts(provider)?;
    let target_idx = if let Some(ref aid) = account_id {
        accounts.iter().position(|a| a.id == *aid)
    } else {
        accounts.iter().position(|a| a.is_active).or_else(|| if !accounts.is_empty() { Some(0) } else { None })
    };

    let idx = target_idx.ok_or_else(|| "No account found to refresh quota".to_string())?;
    let snapshot = accounts[idx].clone();
    let outcome = refresh_single_account_quota(provider, &snapshot, proxy).await?;
    apply_refresh_outcome(&mut accounts[idx], provider, outcome);
    let quota = accounts[idx].quota.clone().unwrap();
    let _ = storage::save_accounts(provider, &accounts);

    Ok(quota)
}

pub async fn refresh_all_quotas(
    app_id: &str,
    proxy: Option<&ProxyConfig>,
) -> Result<(Vec<AccountProfile>, usize, usize, Option<String>), String> {
    use std::sync::Arc;
    use tokio::sync::Semaphore;

    let provider = normalize_provider(app_id)
        .ok_or_else(|| format!("App '{}' is not supported", app_id))?;
    let snapshot = list_accounts(app_id)?;
    if snapshot.is_empty() {
        return Ok((snapshot, 0, 0, None));
    }

    let semaphore = Arc::new(Semaphore::new(4));
    let mut join_set = tokio::task::JoinSet::new();

    for acct in snapshot {
        let permit = semaphore.clone();
        let prov = provider.to_string();
        let proxy_owned = proxy.cloned();
        join_set.spawn(async move {
            let _acquired = permit.acquire_owned().await;
            let res = refresh_single_account_quota(&prov, &acct, proxy_owned.as_ref()).await;
            (acct.id, res)
        });
    }

    let mut refreshed = 0usize;
    let mut failed = 0usize;
    let mut first_error: Option<String> = None;
    let mut outcomes: HashMap<String, SingleQuotaRefreshOutcome> = HashMap::new();

    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok((id, Ok(outcome))) => {
                if outcome
                    .quota
                    .extra_info
                    .get("quota_summary_stale")
                    .map(|s| s.as_str())
                    == Some("true")
                {
                    failed += 1;
                    if first_error.is_none() {
                        first_error = outcome.quota.extra_info.get("quota_error_message").cloned();
                    }
                } else {
                    refreshed += 1;
                }
                outcomes.insert(id, outcome);
            }
            Ok((_, Err(e))) => {
                failed += 1;
                if first_error.is_none() {
                    first_error = Some(e);
                }
            }
            Err(e) => {
                failed += 1;
                if first_error.is_none() {
                    first_error = Some(format!("Refresh task failed: {}", e));
                }
            }
        }
    }

    let mut latest = storage::load_accounts(provider)?;
    if !outcomes.is_empty() {
        for acct in &mut latest {
            if let Some(outcome) = outcomes.remove(&acct.id) {
                apply_refresh_outcome(acct, provider, outcome);
            }
        }
        if provider == "chatgpt" {
            sync_chatgpt_active_account_from_live(&mut latest);
        }
        storage::save_accounts(provider, &latest)?;
    }

    Ok((latest, refreshed, failed, first_error))
}

pub fn update_account_name(
    app_id: &str,
    account_id: &str,
    new_name: &str,
) -> Result<AccountProfile, String> {
    let provider = normalize_provider(app_id)
        .ok_or_else(|| format!("App '{}' is not supported", app_id))?;
    let mut accounts = storage::load_accounts(provider)?;
    let idx = accounts
        .iter()
        .position(|a| a.id == account_id)
        .ok_or_else(|| format!("Account '{}' not found", account_id))?;

    let trimmed = new_name.trim();
    let resolved = if !trimmed.is_empty() {
        trimmed.to_string()
    } else if let Some(ref em) = accounts[idx].email {
        em.split('@')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("Account")
            .to_string()
    } else {
        match provider {
            "chatgpt" => "ChatGPT Account".into(),
            "antigravity" => "Antigravity Account".into(),
            "claude" => "Claude Account".into(),
            "factory" => "Factory Account".into(),
            _ => "Account".into(),
        }
    };

    accounts[idx].name = resolved;
    storage::save_accounts(provider, &accounts)?;
    Ok(accounts[idx].clone())
}

pub async fn consume_chatgpt_reset_credit(
    account_id: &str,
    credit_id: &str,
    proxy: Option<&ProxyConfig>,
) -> Result<AccountQuota, String> {
    let accounts = storage::load_accounts("chatgpt")?;
    let idx = accounts
        .iter()
        .position(|a| a.id == account_id)
        .ok_or_else(|| format!("Account '{}' not found", account_id))?;

    let live_matches_target = sync_chatgpt_live_to_storage_if_matching(&accounts[idx]);
    let data = storage::read_account_data("chatgpt", account_id, "auth.json")?;
    let mut auth_json = String::from_utf8(data).map_err(|e| e.to_string())?;
    let prev_auth = auth_json.clone();

    let idempotency_key = Uuid::new_v4().to_string();
    let outcome = chatgpt::consume_reset_credit_via_codex_cli(
        &mut auth_json,
        credit_id,
        &idempotency_key,
        proxy,
    )
    .await?;

    if auth_json != prev_auth {
        let _ = storage::save_account_data("chatgpt", account_id, "auth.json", auth_json.as_bytes());
        if live_matches_target {
            write_chatgpt_live_if_matching(&accounts[idx], &auth_json);
        }
    }

    let mut q = refresh_quota("chatgpt", Some(account_id.to_string()), proxy).await?;
    q.extra_info.insert("last_reset_credit_outcome".into(), outcome);
    Ok(q)
}

pub async fn reset_app_login_state(
    app_id: &str,
    target_spec: Option<TargetAppSpec>,
    pids_to_stop: Vec<u32>,
    seed_identities: HashMap<u32, ProcessIdentity>,
    running_sibling_name: Option<String>,
    is_en: bool,
) -> Result<ResetLoginResult, String> {
    let reset_target = ResetTarget::from_app_id(app_id).ok_or_else(|| {
        if is_en {
            format!("Application '{}' does not support login state reset", app_id)
        } else {
            format!("应用 '{}' 不支持重置登录状态", app_id)
        }
    })?;

    if let Some(sibling_name) = running_sibling_name {
        return Err(if is_en {
            format!(
                "\"{}\" is still running and shares OAuth credentials with this app. Please close \"{}\" first before resetting login state.",
                sibling_name, sibling_name
            )
        } else {
            format!(
                "检测到「{}」仍在运行，且与当前应用共用本机 OAuth 凭据。请先关闭「{}」后再重置登录状态，以避免凭据被写回或丢失未保存内容。",
                sibling_name, sibling_name
            )
        });
    }

    let had_running_processes = !pids_to_stop.is_empty() || !seed_identities.is_empty();
    let mut stopped_app = false;

    if had_running_processes {
        let spec_clone = target_spec.clone();
        tokio::task::spawn_blocking(move || -> Result<(), String> {
            if !pids_to_stop.is_empty() {
                let _ = ensure_stopped_before_relaunch(&pids_to_stop, true);
            }
            if let Some(ref spec) = spec_clone {
                force_stop_target(spec, &seed_identities, is_en)?;
            }
            Ok(())
        })
        .await
        .map_err(|e| format!("Failed to stop running application: {}", e))??;

        stopped_app = true;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }

    let cleared_items = match reset_target {
        ResetTarget::ChatGpt => chatgpt::clear_live_credentials()?,
        ResetTarget::Claude => claude::clear_live_credentials()?,
        ResetTarget::Gemini => gemini::clear_live_credentials()?,
        ResetTarget::Antigravity => antigravity::clear_live_credentials(app_id)?,
        ResetTarget::Factory => factory::clear_live_credentials()?,
    };

    if let Some(provider) = normalize_provider(app_id) {
        clear_active_account_flags(provider);
    }

    let app_display = target_spec
        .as_ref()
        .map(|spec| {
            if is_en && !spec.name_en.is_empty() {
                spec.name_en.clone()
            } else {
                spec.name.clone()
            }
        })
        .unwrap_or_else(|| app_id.to_string());

    let message = if is_en {
        if normalize_provider(app_id).is_some() {
            format!(
                "Login state for {} has been reset. You can relaunch the app to sign in with a new account, or switch back to any saved account.",
                app_display
            )
        } else {
            format!(
                "Login state for {} has been reset. You can relaunch the app to sign in with a new account.",
                app_display
            )
        }
    } else if normalize_provider(app_id).is_some() {
        format!(
            "已重置「{}」的客户端登录状态。您可以重新启动应用登录新账号，或随时切换回已保存的账号。",
            app_display
        )
    } else {
        format!(
            "已重置「{}」的客户端登录状态。您可以重新启动应用登录新账号。",
            app_display
        )
    };

    Ok(ResetLoginResult {
        success: true,
        stopped_app,
        cleared_items,
        message,
    })
}

pub fn prepare_new_claude_login() -> Result<String, String> {
    let _ = claude::clear_live_credentials()?;
    clear_active_account_flags("claude");
    Ok("已重置 Claude 桌面端当前会话，您可以重新启动 Claude 登录新账号，登录完成后点击「从当前客户端导入」即可保存。".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_provider() {
        assert_eq!(normalize_provider("antigravity-app"), Some("antigravity"));
        assert_eq!(normalize_provider("antigravity-ide"), Some("antigravity"));
        assert_eq!(normalize_provider("chatgpt"), Some("chatgpt"));
        assert_eq!(normalize_provider("claude"), Some("claude"));
        assert_eq!(normalize_provider("factory"), Some("factory"));
        assert_eq!(normalize_provider("factory-app"), Some("factory"));
        assert_eq!(normalize_provider("factory-desktop"), Some("factory"));
        assert_eq!(normalize_provider("droid"), Some("factory"));
        assert_eq!(normalize_provider("gemini"), None);
        assert_eq!(normalize_provider("unknown_app"), None);
    }

    #[test]
    fn test_supports_reset_login() {
        assert_eq!(ResetTarget::from_app_id("chatgpt"), Some(ResetTarget::ChatGpt));
        assert_eq!(ResetTarget::from_app_id("claude"), Some(ResetTarget::Claude));
        assert_eq!(ResetTarget::from_app_id("gemini"), Some(ResetTarget::Gemini));
        assert_eq!(ResetTarget::from_app_id("antigravity-app"), Some(ResetTarget::Antigravity));
        assert_eq!(ResetTarget::from_app_id("antigravity-ide"), Some(ResetTarget::Antigravity));
        assert_eq!(ResetTarget::from_app_id("factory"), Some(ResetTarget::Factory));
        assert_eq!(ResetTarget::from_app_id("droid"), Some(ResetTarget::Factory));
        assert_eq!(ResetTarget::from_app_id("custom-12345"), None);
        assert!(!supports_reset_login("custom-12345"));
        assert!(!supports_reset_login("unknown_app"));
    }

    #[test]
    fn test_remove_chromium_cookie_files_strict() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        let net = root.join("Network");
        std::fs::create_dir_all(&net).unwrap();

        std::fs::write(net.join("Cookies"), b"c1").unwrap();
        std::fs::write(net.join("Cookies-wal"), b"c2").unwrap();
        std::fs::write(root.join("Cookies"), b"c3").unwrap();
        std::fs::write(root.join("Preferences"), b"{}").unwrap();

        let mut cleared = Vec::new();
        let mut failures = Vec::new();
        remove_chromium_cookie_files_strict(root, &mut cleared, &mut failures);
        assert!(failures.is_empty());
        assert_eq!(cleared.len(), 3);
        assert!(!net.join("Cookies").exists());
        assert!(!net.join("Cookies-wal").exists());
        assert!(!root.join("Cookies").exists());
        assert!(root.join("Preferences").is_file());
    }

    #[test]
    fn test_clear_claude_login_state_in_dir_preserves_other_settings() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        let cfg = root.join("config.json");
        std::fs::write(
            &cfg,
            r#"{
                "theme": "dark",
                "oauth:tokenCache": "old1",
                "oauth:tokenCacheV2": "old2",
                "lastKnownAccountUuid": "uuid-123"
            }"#,
        )
        .unwrap();
        let net = root.join("Network");
        std::fs::create_dir_all(&net).unwrap();
        std::fs::write(net.join("Cookies"), b"cookie").unwrap();

        let cleared = claude::clear_claude_login_state_in_dir(root).expect("clear ok");
        assert!(cleared.len() >= 2);
        assert!(!net.join("Cookies").exists());

        let updated: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&cfg).unwrap()).unwrap();
        assert_eq!(updated.get("theme").and_then(|v| v.as_str()), Some("dark"));
        assert!(updated.get("oauth:tokenCache").is_none());
        assert!(updated.get("oauth:tokenCacheV2").is_none());
        assert!(updated.get("lastKnownAccountUuid").is_none());
    }

    #[test]
    fn test_clear_claude_login_state_rejects_corrupt_config() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        std::fs::write(root.join("config.json"), "{ invalid json").unwrap();
        let err = claude::clear_claude_login_state_in_dir(root).unwrap_err();
        assert!(err.contains("Failed to parse"));
    }

    #[test]
    fn test_delete_account_in_dir_allows_active_single_and_multi() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path();

        let make_profile = |id: &str, name: &str, is_active: bool| AccountProfile {
            id: id.into(),
            provider: "chatgpt".into(),
            name: name.into(),
            email: Some(format!("{}@example.com", name)),
            account_id: Some(id.into()),
            plan_type: Some("Plus".into()),
            created_at: "2026-11-21 10:00:00".into(),
            last_used_at: None,
            is_active,
            quota: None,
        };

        // Setup 2 accounts: acc1 (active), acc2 (inactive)
        storage::save_accounts_in_dir(
            dir,
            &[
                make_profile("acc1", "alice", true),
                make_profile("acc2", "bob", false),
            ],
        )
        .unwrap();
        std::fs::create_dir_all(dir.join("acc1")).unwrap();
        std::fs::write(dir.join("acc1").join("auth.json"), "{}").unwrap();
        std::fs::create_dir_all(dir.join("acc2")).unwrap();
        std::fs::write(dir.join("acc2").join("auth.json"), "{}").unwrap();

        // 1. Delete active account when multiple accounts exist
        delete_account_in_dir(dir, "acc1").expect("deleting active account should succeed");
        assert!(!dir.join("acc1").exists());
        let remaining = storage::load_accounts_in_dir(dir).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].id, "acc2");
        assert!(!remaining[0].is_active, "remaining account should stay inactive");

        // 2. Delete the last remaining account
        delete_account_in_dir(dir, "acc2").expect("deleting last account should succeed");
        assert!(!dir.join("acc2").exists());
        assert!(storage::load_accounts_in_dir(dir).unwrap().is_empty());

        // 3. Deleting a non-existent account returns Err
        assert!(delete_account_in_dir(dir, "missing").is_err());
    }

    #[test]
    fn test_clear_chatgpt_credentials_in_paths() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let auth_path = tmp.path().join(".codex").join("auth.json");
        std::fs::create_dir_all(auth_path.parent().unwrap()).unwrap();
        std::fs::write(&auth_path, r#"{"tokens":{}}"#).unwrap();

        let profile = tmp.path().join("Codex");
        std::fs::create_dir_all(profile.join("Network")).unwrap();
        std::fs::create_dir_all(profile.join("Local Storage")).unwrap();
        std::fs::write(profile.join("Network").join("Cookies"), b"c").unwrap();
        std::fs::write(profile.join("Local Storage").join("000003.log"), b"ls").unwrap();
        std::fs::write(profile.join("Preferences"), b"{}").unwrap();

        let cleared = chatgpt::clear_live_credentials_in_paths(&auth_path, &[profile.clone()])
            .expect("clear ok");
        assert_eq!(cleared.len(), 3);
        assert!(!auth_path.exists());
        assert!(!profile.join("Network").join("Cookies").exists());
        assert!(!profile.join("Local Storage").exists());
        assert!(profile.join("Preferences").is_file());
    }

    #[test]
    fn test_clear_factory_credentials_in_dir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path();
        std::fs::write(dir.join("auth.v2.file"), b"enc").unwrap();
        std::fs::write(dir.join("auth.v2.key"), b"key").unwrap();
        std::fs::write(dir.join("session.json"), b"{}").unwrap();
        std::fs::write(dir.join("settings.json"), b"{}").unwrap();

        let cleared = factory::clear_live_credentials_in_dir(dir, false).expect("clear ok");
        assert_eq!(cleared.len(), 3);
        assert!(!dir.join("auth.v2.file").exists());
        assert!(!dir.join("auth.v2.key").exists());
        assert!(!dir.join("session.json").exists());
        assert!(dir.join("settings.json").is_file());
    }

    #[test]
    fn test_clear_antigravity_credentials_in_paths() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let tok1 = tmp.path().join("antigravity-oauth-token");
        std::fs::write(&tok1, b"tok").unwrap();

        let profile = tmp.path().join("Antigravity IDE");
        std::fs::create_dir_all(profile.join("Network")).unwrap();
        std::fs::create_dir_all(profile.join("User").join("globalStorage")).unwrap();
        std::fs::write(profile.join("Network").join("Cookies"), b"c").unwrap();
        std::fs::write(
            profile.join("User").join("globalStorage").join("state.vscdb"),
            b"db",
        )
        .unwrap();

        let cleared = antigravity::clear_live_credentials_in_paths(&[tok1.clone()], &[profile.clone()], false)
            .expect("clear ok");
        assert_eq!(cleared.len(), 2);
        assert!(!tok1.exists());
        assert!(!profile.join("Network").join("Cookies").exists());
        assert!(profile
            .join("User")
            .join("globalStorage")
            .join("state.vscdb")
            .is_file());
    }

    #[test]
    fn test_sync_chatgpt_active_flags_clears_stale_when_live_is_unregistered() {
        let make_acct = |id: &str, aid: &str, email: &str, active: bool| AccountProfile {
            id: id.into(),
            provider: "chatgpt".into(),
            name: id.into(),
            email: Some(email.into()),
            account_id: Some(aid.into()),
            plan_type: Some("Plus".into()),
            created_at: "".into(),
            last_used_at: None,
            is_active: active,
            quota: None,
        };

        let mut accounts = vec![
            make_acct("a1", "org-1", "a1@example.com", true),
            make_acct("a2", "org-2", "a2@example.com", false),
        ];

        // 1. Switching live auth to a2 updates active flag to a2
        let live_a2 = r#"{"tokens":{"account_id":"org-2","access_token":"tok2"}}"#;
        let (matched, changed) = sync_chatgpt_active_flags_for_live_auth(&mut accounts, Some(live_a2));
        assert_eq!(matched, Some(1));
        assert!(changed);
        assert!(!accounts[0].is_active);
        assert!(accounts[1].is_active);

        // 2. Switching live auth to an unregistered account clears all active flags
        let live_ext = r#"{"tokens":{"account_id":"org-external","access_token":"tokExt"}}"#;
        let (matched2, changed2) = sync_chatgpt_active_flags_for_live_auth(&mut accounts, Some(live_ext));
        assert_eq!(matched2, None);
        assert!(changed2);
        assert!(!accounts[0].is_active);
        assert!(!accounts[1].is_active);
    }
}

