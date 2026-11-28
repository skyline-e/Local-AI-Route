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
    ensure_stopped_before_relaunch, force_stop_target, launch_target, ProcessIdentity,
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

pub(crate) fn remove_file_strict(
    path: &Path,
    cleared: &mut Vec<String>,
    failures: &mut Vec<String>,
) {
    match std::fs::remove_file(path) {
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
    match std::fs::remove_dir_all(path) {
        Ok(()) => cleared.push(path.to_string_lossy().to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => failures.push(format!("{}: {}", path.display(), e)),
    }
}

pub(crate) fn remove_chromium_cookie_files_strict(
    dir: &Path,
    cleared: &mut Vec<String>,
    failures: &mut Vec<String>,
) {
    const COOKIE_FILES: &[&str] = &["Cookies", "Cookies-journal", "Cookies-wal", "Cookies-shm"];
    for base in [dir.join("Network"), dir.to_path_buf()] {
        if !base.is_dir() {
            continue;
        }
        for fname in COOKIE_FILES {
            remove_file_strict(&base.join(fname), cleared, failures);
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

pub fn list_accounts(app_id: &str) -> Result<Vec<AccountProfile>, String> {
    let provider = normalize_provider(app_id)
        .ok_or_else(|| format!("Provider for app '{}' does not support multi-account", app_id))?;
    storage::load_accounts(provider)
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
            let auth_json = chatgpt::read_current_auth_json()?;
            let identity = chatgpt::parse_identity_from_auth(&auth_json);
            let display_name = custom_name.unwrap_or_else(|| {
                if let Some(ref em) = identity.email {
                    em.split('@').next().unwrap_or("ChatGPT Account").to_string()
                } else {
                    "ChatGPT Account".into()
                }
            });

            if let Some(ref em) = identity.email {
                if let Some(pos) = existing.iter().position(|a| a.email.as_deref() == Some(em)) {
                    let existing_id = existing[pos].id.clone();
                    storage::save_account_data(provider, &existing_id, "auth.json", auth_json.as_bytes())?;
                    for a in &mut existing {
                        a.is_active = a.id == existing_id;
                    }
                    existing[pos].last_used_at = Some(now_str.clone());
                    let _ = storage::save_accounts(provider, &existing);
                    return Ok(existing[pos].clone());
                }
            }

            storage::save_account_data(provider, &account_id, "auth.json", auth_json.as_bytes())?;

            let quota = chatgpt::query_quota(&auth_json, &account_id, proxy).await.ok();

            for a in &mut existing {
                a.is_active = false;
            }

            let profile = AccountProfile {
                id: account_id.clone(),
                provider: provider.into(),
                name: display_name,
                email: identity.email.clone(),
                account_id: identity.account_id.clone().or(identity.email.clone()),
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
        "claude" => {
            let claude_dir = claude::find_claude_data_dir()
                .ok_or_else(|| "Could not find Claude desktop data directory on this machine".to_string())?;

            let cfg_path = claude_dir.join("config.json");
            let cfg_raw = std::fs::read_to_string(&cfg_path)
                .map_err(|e| format!("Failed to read Claude config.json: {}", e))?;

            let cfg_val: serde_json::Value = serde_json::from_str(&cfg_raw)
                .map_err(|e| format!("Failed to parse Claude config.json: {}", e))?;

            let mut auth_keys = serde_json::Map::new();
            for k in &["oauth:tokenCache", "oauth:tokenCacheV2", "lastKnownAccountUuid"] {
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
            for f in claude::get_claude_cookie_files(&claude_dir) {
                if f.is_file() {
                    if let Ok(bytes) = std::fs::read(&f) {
                        if let Some(fname) = f.file_name().and_then(|n| n.to_str()) {
                            let _ = storage::save_account_data(provider, &account_id, fname, &bytes);
                        }
                    }
                }
            }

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
                    for f in claude::get_claude_cookie_files(&claude_dir) {
                        if f.is_file() {
                            if let Ok(bytes) = std::fs::read(&f) {
                                if let Some(fname) = f.file_name().and_then(|n| n.to_str()) {
                                    let _ = storage::save_account_data(provider, &existing_id, fname, &bytes);
                                }
                            }
                        }
                    }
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
            // Support both auth.json and raw JWT / access token string
            let val_result: Result<serde_json::Value, _> = serde_json::from_str(raw_trimmed);
            let val = match val_result {
                Ok(v) => v,
                Err(_) if !raw_trimmed.starts_with('{') => {
                    serde_json::json!({
                        "tokens": {
                            "access_token": raw_trimmed,
                            "id_token": raw_trimmed
                        }
                    })
                }
                Err(e) => return Err(format!("Invalid JSON format for ChatGPT auth.json: {}", e)),
            };

            let serialized = serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?;
            let identity = chatgpt::parse_identity_from_auth(&serialized);

            storage::save_account_data(provider, &account_id, "auth.json", serialized.as_bytes())?;
            let quota = chatgpt::query_quota(&serialized, &account_id, proxy).await.ok();

            let profile = AccountProfile {
                id: account_id.clone(),
                provider: provider.into(),
                name,
                email: identity.email.clone(),
                account_id: identity.account_id.clone().or(identity.email.clone()),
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
            // Save active auth to currently active account if one exists
            if let Some(active_account) = accounts.iter().find(|a| a.is_active && a.id != account_id) {
                if let Ok(active_auth) = chatgpt::read_current_auth_json() {
                    let _ = storage::save_account_data(provider, &active_account.id, "auth.json", active_auth.as_bytes());
                }
            }

            let target_data = storage::read_account_data(provider, account_id, "auth.json")?;
            let target_auth = String::from_utf8(target_data)
                .map_err(|e| format!("Invalid utf-8 in saved auth.json: {}", e))?;

            chatgpt::write_auth_json(&target_auth)?;
        }
        "claude" => {
            let claude_dir = claude::find_claude_data_dir()
                .ok_or_else(|| "Could not locate Claude data directory".to_string())?;

            // Save active state of previously active account
            if let Some(active_account) = accounts.iter().find(|a| a.is_active && a.id != account_id) {
                let cfg_path = claude_dir.join("config.json");
                if let Ok(cfg_raw) = std::fs::read_to_string(&cfg_path) {
                    if let Ok(cfg_val) = serde_json::from_str::<serde_json::Value>(&cfg_raw) {
                        let mut auth_keys = storage::read_account_data(provider, &active_account.id, "config_auth.json")
                            .ok()
                            .and_then(|bytes| serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(&bytes).ok())
                            .unwrap_or_default();
                        for k in &["oauth:tokenCache", "oauth:tokenCacheV2", "lastKnownAccountUuid"] {
                            if let Some(v) = cfg_val.get(*k) {
                                auth_keys.insert(k.to_string(), v.clone());
                            }
                        }
                        if let Ok(ser) = serde_json::to_string_pretty(&auth_keys) {
                            let _ = storage::save_account_data(provider, &active_account.id, "config_auth.json", ser.as_bytes());
                        }
                    }
                }
                for f in claude::get_claude_cookie_files(&claude_dir) {
                    if f.is_file() {
                        if let Ok(bytes) = std::fs::read(&f) {
                            if let Some(fname) = f.file_name().and_then(|n| n.to_str()) {
                                let _ = storage::save_account_data(provider, &active_account.id, fname, &bytes);
                            }
                        }
                    }
                }
            }

            // Restore target auth config
            let target_auth_data = storage::read_account_data(provider, account_id, "config_auth.json")?;
            let target_auth_val: serde_json::Value = serde_json::from_slice(&target_auth_data)
                .map_err(|e| format!("Failed to parse target Claude config: {}", e))?;

            let cfg_path = claude_dir.join("config.json");
            let mut main_cfg: serde_json::Value = if cfg_path.is_file() {
                let raw = std::fs::read_to_string(&cfg_path).unwrap_or_default();
                serde_json::from_str(&raw).unwrap_or(serde_json::json!({}))
            } else {
                serde_json::json!({})
            };

            if let Some(main_obj) = main_cfg.as_object_mut() {
                if let Some(target_obj) = target_auth_val.as_object() {
                    for (k, v) in target_obj {
                        if !k.starts_with("oauth_") {
                            main_obj.insert(k.clone(), v.clone());
                        }
                    }
                }
            }

            let new_cfg_str = serde_json::to_string_pretty(&main_cfg).map_err(|e| e.to_string())?;
            std::fs::write(&cfg_path, new_cfg_str).map_err(|e| format!("Failed to write Claude config.json: {}", e))?;

            // Restore cookies (including SQLite WAL files)
            let acct_dir = storage::get_account_dir(provider, account_id);
            for cookie_name in &["Cookies", "Cookies-journal", "Cookies-wal", "Cookies-shm"] {
                let saved_file = acct_dir.join(cookie_name);
                if saved_file.is_file() {
                    for target_dir in &[claude_dir.join("Network"), claude_dir.clone()] {
                        if target_dir.is_dir() {
                            let _ = std::fs::copy(&saved_file, target_dir.join(cookie_name));
                        }
                    }
                }
            }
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
    let target_id = accounts[idx].id.clone();

    let quota = match provider {
        "antigravity" => {
            let data = storage::read_account_data(provider, &target_id, "credential.json")?;
            let mut payload = String::from_utf8(data).map_err(|e| e.to_string())?;
            let q = antigravity::query_quota_with_previous(
                &mut payload,
                &target_id,
                proxy,
                accounts[idx].quota.as_ref(),
            )
            .await?;
            let _ = storage::save_account_data(provider, &target_id, "credential.json", payload.as_bytes());
            q
        }
        "chatgpt" => {
            let data = storage::read_account_data(provider, &target_id, "auth.json")?;
            let auth_json = String::from_utf8(data).map_err(|e| e.to_string())?;
            chatgpt::query_quota(&auth_json, &target_id, proxy).await?
        }
        "claude" => {
            let claude_dir = claude::find_claude_data_dir()
                .unwrap_or_else(|| std::path::PathBuf::from("."));
            let data = storage::read_account_data(provider, &target_id, "config_auth.json")?;
            let auth_cfg = String::from_utf8(data).map_err(|e| e.to_string())?;
            claude::query_quota(&claude_dir, &auth_cfg, &target_id, proxy).await?
        }
        "factory" => {
            // If the target account is currently active, sync live files from ~/.factory back to storage
            // only if the live session still belongs to this account
            let mut live_matches_target = false;
            if accounts[idx].is_active {
                if let Ok(live_bundle) = factory::read_live_auth_bundle() {
                    let live_id = factory::parse_identity(&live_bundle.decrypted_json);
                    if is_matching_factory_account(&accounts[idx], &live_id) {
                        live_matches_target = true;
                        let _ = factory::save_bundle_to_storage(provider, &target_id, &live_bundle);
                    }
                }
            }
            let mut bundle = factory::load_bundle_from_storage(provider, &target_id)?;
            let prev_json = bundle.decrypted_json.clone();
            let q = factory::query_quota(&mut bundle, &target_id, proxy).await?;
            if bundle.decrypted_json != prev_json {
                let _ = factory::save_bundle_to_storage(provider, &target_id, &bundle);
                if accounts[idx].is_active && live_matches_target {
                    let _ = factory::write_bundle_to_live(&bundle);
                }
            }
            q
        }
        _ => return Err("Unsupported provider".into()),
    };

    accounts[idx].quota = Some(quota.clone());
    if quota.plan_type.is_some() {
        accounts[idx].plan_type = quota.plan_type.clone();
    }
    if accounts[idx].email.is_none() && quota.email.is_some() {
        accounts[idx].email = quota.email.clone();
        if accounts[idx].account_id.is_none() {
            accounts[idx].account_id = quota.email.clone();
        }
        if accounts[idx].name == "Antigravity Account" || accounts[idx].name == "Factory Account" {
            if let Some(ref em) = quota.email {
                let default_label = accounts[idx].name.as_str();
                accounts[idx].name = em.split('@').next().unwrap_or(default_label).to_string();
            }
        }
    }
    let _ = storage::save_accounts(provider, &accounts);

    Ok(quota)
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
}

