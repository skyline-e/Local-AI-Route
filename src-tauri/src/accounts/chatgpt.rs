use super::models::{AccountProfile, AccountQuota, QuotaWindow};
use crate::core::models::ProxyConfig;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const CHATGPT_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
const CHATGPT_TOKEN_URL: &str = "https://auth.openai.com/oauth/token";
const CHATGPT_WHAM_USAGE_URL: &str = "https://chatgpt.com/backend-api/wham/usage";
const CHATGPT_SUBSCRIPTIONS_URL: &str = "https://chatgpt.com/backend-api/subscriptions";
const CHATGPT_SUBSCRIPTION_USER_AGENT: &str = "codex-account-switcher/0.2.5";
const MAX_CREDENTIAL_BYTES: usize = 1_048_576;
const MAX_RESPONSE_BYTES: usize = 1_048_576;
const FIVE_HOUR_SECONDS: i64 = 5 * 3600;
const MINIMUM_WEEKLY_SECONDS: i64 = 6 * 24 * 3600;
const MAXIMUM_WEEKLY_SECONDS: i64 = 8 * 24 * 3600;

pub fn get_active_codex_home() -> PathBuf {
    if let Ok(dir) = std::env::var("CODEX_HOME") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    if let Some(home) = dirs::home_dir() {
        return home.join(".codex");
    }
    PathBuf::from(".codex")
}

pub fn get_active_auth_path() -> PathBuf {
    get_active_codex_home().join("auth.json")
}

fn open_auth_file_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
    }
    #[cfg(not(unix))]
    {
        std::fs::File::open(path)
    }
}

pub(crate) fn read_auth_json_from_path(path: &Path) -> Result<String, String> {
    let file = open_auth_file_nonblocking(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            format!("ChatGPT/Codex active auth file not found at: {}", path.display())
        } else {
            format!("Failed to open auth.json: {}", e)
        }
    })?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed to inspect auth.json metadata: {}", e))?;
    if !meta.is_file() {
        return Err(format!("ChatGPT/Codex active auth path is not a regular file: {}", path.display()));
    }
    if meta.len() > MAX_CREDENTIAL_BYTES as u64 {
        return Err("ChatGPT/Codex auth.json exceeds maximum allowed size (1 MiB)".into());
    }

    let mut bytes = Vec::with_capacity((meta.len() as usize).min(MAX_CREDENTIAL_BYTES));
    file.take((MAX_CREDENTIAL_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Failed to read auth.json: {}", e))?;
    if bytes.len() > MAX_CREDENTIAL_BYTES {
        return Err("ChatGPT/Codex auth.json exceeds maximum allowed size (1 MiB)".into());
    }
    String::from_utf8(bytes).map_err(|e| format!("auth.json is not valid UTF-8: {}", e))
}

pub fn read_current_auth_json() -> Result<String, String> {
    let path = get_active_auth_path();
    read_auth_json_from_path(&path)
}

pub fn write_auth_json_to_path(path: &Path, content: &str) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| format!("Failed to create auth.json directory: {}", e))?;

    let mut temp = tempfile::Builder::new()
        .prefix(".auth.")
        .suffix(".tmp")
        .tempfile_in(parent)
        .map_err(|e| format!("Failed to create temporary auth.json: {}", e))?;

    temp.write_all(content.as_bytes())
        .map_err(|e| format!("Failed to write temporary auth.json: {}", e))?;
    temp.as_file()
        .sync_all()
        .map_err(|e| format!("Failed to sync temporary auth.json: {}", e))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o600));
    }

    let mut pending = temp;
    let mut attempt = 0u64;
    loop {
        match pending.persist(path) {
            Ok(_) => return Ok(()),
            Err(err)
                if super::is_windows_sharing_violation(&err.error)
                    && attempt + 1 < super::WINDOWS_SHARING_RETRY_ATTEMPTS =>
            {
                pending = err.file;
                std::thread::sleep(super::windows_sharing_retry_delay(attempt));
                attempt += 1;
            }
            Err(err) => {
                return Err(format!("Failed to persist auth.json: {}", err.error));
            }
        }
    }
}

pub fn write_auth_json(content: &str) -> Result<(), String> {
    let path = get_active_auth_path();
    write_auth_json_to_path(&path, content)
}

fn collect_codex_web_profiles(roaming_root: &Path, dirs_list: &mut Vec<PathBuf>) {
    let codex_web = roaming_root.join("Codex").join("web");
    if let Ok(entries) = std::fs::read_dir(&codex_web) {
        for entry in entries.flatten() {
            let web_profile = entry.path();
            if web_profile.is_dir() {
                if !dirs_list.contains(&web_profile) {
                    dirs_list.push(web_profile.clone());
                }
                let default_dir = web_profile.join("Default");
                if default_dir.is_dir() && !dirs_list.contains(&default_dir) {
                    dirs_list.push(default_dir);
                }
            }
        }
    }
}

fn candidate_chatgpt_profile_dirs() -> Vec<PathBuf> {
    let mut dirs_list = Vec::new();

    if let Some(config_dir) = dirs::config_dir() {
        for sub in &["Codex", "ChatGPT", "chatgpt-desktop", "com.openai.chat"] {
            let p = config_dir.join(sub);
            if p.is_dir() && !dirs_list.contains(&p) {
                dirs_list.push(p);
            }
        }

        // OpenAI Codex / ChatGPT Owl webview user-data directories under %APPDATA%\Codex\web\*
        collect_codex_web_profiles(&config_dir, &mut dirs_list);
    }

    #[cfg(target_os = "windows")]
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let packages = PathBuf::from(local).join("Packages");
        if let Ok(entries) = std::fs::read_dir(&packages) {
            for entry in entries.flatten() {
                let fname = entry.file_name().to_string_lossy().to_lowercase();
                if fname.starts_with("openai.") {
                    let roaming = entry.path().join("LocalCache").join("Roaming");
                    for sub in &["Codex", "ChatGPT"] {
                        let p = roaming.join(sub);
                        if p.is_dir() && !dirs_list.contains(&p) {
                            dirs_list.push(p);
                        }
                    }
                    collect_codex_web_profiles(&roaming, &mut dirs_list);
                }
            }
        }
    }

    dirs_list
}

pub(crate) fn clear_live_credentials_in_paths(
    auth_path: &Path,
    profile_dirs: &[PathBuf],
) -> Result<Vec<String>, String> {
    let mut cleared = Vec::new();
    let mut failures = Vec::new();

    // 1. Delete ~/.codex/auth.json (or $CODEX_HOME/auth.json)
    super::remove_file_strict(auth_path, &mut cleared, &mut failures);

    // 2. Clear ChatGPT / Codex desktop Chromium cookies & web storage (preserving Preferences & history)
    for profile_dir in profile_dirs {
        super::remove_chromium_cookie_files_strict(profile_dir, &mut cleared, &mut failures);
        for storage_dir_name in &["Local Storage", "Session Storage"] {
            super::remove_dir_all_strict(
                &profile_dir.join(storage_dir_name),
                &mut cleared,
                &mut failures,
            );
        }
    }

    super::finalize_clear_result(cleared, failures)
}

pub fn clear_live_credentials() -> Result<Vec<String>, String> {
    let auth_path = get_active_auth_path();
    let profile_dirs = candidate_chatgpt_profile_dirs();
    clear_live_credentials_in_paths(&auth_path, &profile_dirs)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DecodedJwtIdentity {
    pub email: Option<String>,
    pub account_id: Option<String>,
    pub selected_account_id: Option<String>,
    pub token_account_id: Option<String>,
    pub plan_type: Option<String>,
    pub active_until: Option<String>,
    pub last_checked: Option<String>,
    pub access_token_exp: Option<i64>,
    pub has_tokens: bool,
}

#[derive(Debug, Clone)]
pub struct NormalizedAuthInput {
    pub auth_json: String,
    pub needs_refresh_only: bool,
}

fn nonempty(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn json_nonempty_str(obj: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(s) = obj.get(*key).and_then(|v| v.as_str()) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

pub fn is_valid_header_value(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b > 32 && b < 127)
}

pub fn decode_jwt_claims(jwt: &str) -> Option<Value> {
    use base64::Engine;
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() < 2 {
        return None;
    }
    let payload = parts[1];
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .or_else(|_| {
            let mut s = payload.replace('-', "+").replace('_', "/");
            let pad = (4 - (s.len() % 4)) % 4;
            s.push_str(&"=".repeat(pad));
            base64::engine::general_purpose::STANDARD.decode(s)
        })
        .ok()?;
    serde_json::from_slice(&decoded).ok()
}

fn extract_email_from_claims(claims: &Value) -> Option<String> {
    nonempty(claims.get("email").and_then(|v| v.as_str())).or_else(|| {
        nonempty(
            claims
                .get("https://api.openai.com/profile")
                .and_then(|p| p.get("email"))
                .and_then(|v| v.as_str()),
        )
    })
}

pub fn parse_identity_from_auth(auth_json: &str) -> DecodedJwtIdentity {
    let mut identity = DecodedJwtIdentity::default();

    let val: Value = match serde_json::from_str(auth_json) {
        Ok(v) => v,
        Err(_) => return identity,
    };

    let tokens_obj = val.get("tokens").filter(|v| v.is_object()).unwrap_or(&val);

    let access_token = json_nonempty_str(tokens_obj, &["access_token", "accessToken"]);
    let id_token = json_nonempty_str(tokens_obj, &["id_token", "idToken"]);
    let refresh_token = json_nonempty_str(tokens_obj, &["refresh_token", "refreshToken"]);

    identity.has_tokens = access_token.is_some() || id_token.is_some() || refresh_token.is_some();

    identity.selected_account_id = json_nonempty_str(
        tokens_obj,
        &["account_id", "accountId", "chatgpt_account_id", "chatgptAccountId"],
    )
    .or_else(|| {
        json_nonempty_str(
            &val,
            &["account_id", "accountId", "chatgpt_account_id", "chatgptAccountId"],
        )
    });

    if let Some(ref id_tok) = id_token {
        if let Some(claims) = decode_jwt_claims(id_tok) {
            identity.email = extract_email_from_claims(&claims);
            if let Some(auth_claim) = claims.get("https://api.openai.com/auth") {
                identity.token_account_id =
                    json_nonempty_str(auth_claim, &["chatgpt_account_id", "account_id"]);
                identity.plan_type = json_nonempty_str(auth_claim, &["chatgpt_plan_type"]);
                identity.active_until =
                    json_nonempty_str(auth_claim, &["chatgpt_subscription_active_until"]);
                identity.last_checked =
                    json_nonempty_str(auth_claim, &["chatgpt_subscription_last_checked"]);
            }
        }
    }

    if let Some(ref acc_tok) = access_token {
        if let Some(claims) = decode_jwt_claims(acc_tok) {
            identity.access_token_exp = claims.get("exp").and_then(|v| v.as_i64());
            if identity.email.is_none() {
                identity.email = extract_email_from_claims(&claims);
            }
            if let Some(auth_claim) = claims.get("https://api.openai.com/auth") {
                if identity.token_account_id.is_none() {
                    identity.token_account_id =
                        json_nonempty_str(auth_claim, &["chatgpt_account_id", "account_id"]);
                }
                if identity.plan_type.is_none() {
                    identity.plan_type = json_nonempty_str(auth_claim, &["chatgpt_plan_type"]);
                }
                if identity.active_until.is_none() {
                    identity.active_until =
                        json_nonempty_str(auth_claim, &["chatgpt_subscription_active_until"]);
                }
                if identity.last_checked.is_none() {
                    identity.last_checked =
                        json_nonempty_str(auth_claim, &["chatgpt_subscription_last_checked"]);
                }
            }
        }
    }

    if identity.email.is_none() {
        identity.email = json_nonempty_str(&val, &["email"]);
    }

    identity.account_id = identity
        .selected_account_id
        .clone()
        .or_else(|| identity.token_account_id.clone());

    identity
}

/// Workspace-safe profile matching following `codex-account-switcher`'s `AccountIdentity.matches`:
/// - When both have workspace/account IDs, both `account_id` and `email` (if present) must match.
/// - Known workspace IDs never collapse with an email-only profile.
/// - Legacy profiles whose `account_id` was stored equal to their `email` fallback are treated as email-only.
pub fn is_matching_account(profile: &AccountProfile, identity: &DecodedJwtIdentity) -> bool {
    let profile_aid = profile
        .account_id
        .as_deref()
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && profile
                    .email
                    .as_deref()
                    .map(|em| !s.eq_ignore_ascii_case(em))
                    .unwrap_or(true)
        });
    let actual_aid = identity
        .account_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    match (profile_aid, actual_aid) {
        (Some(expected), Some(actual)) => {
            if expected != actual {
                return false;
            }
            if let (Some(pe), Some(ae)) = (profile.email.as_deref(), identity.email.as_deref()) {
                return pe.eq_ignore_ascii_case(ae);
            }
            true
        }
        (Some(_), None) => false,
        (None, Some(_)) => false,
        (None, None) => {
            if let (Some(pe), Some(ae)) = (profile.email.as_deref(), identity.email.as_deref()) {
                return pe.eq_ignore_ascii_case(ae);
            }
            false
        }
    }
}

fn strip_markdown_fences_and_bom(raw: &str) -> String {
    let trimmed = raw.trim().trim_start_matches('\u{FEFF}').trim();
    if trimmed.starts_with("```") {
        let mut lines: Vec<&str> = trimmed.lines().collect();
        if !lines.is_empty() && lines[0].trim_start().starts_with("```") {
            lines.remove(0);
        }
        if !lines.is_empty() && lines.last().map(|l| l.trim() == "```").unwrap_or(false) {
            lines.pop();
        }
        return lines.join("\n").trim().to_string();
    }
    trimmed.to_string()
}

fn find_token_object<'a>(val: &'a Value) -> Option<&'a Value> {
    if let Some(tokens) = val.get("tokens").filter(|v| v.is_object()) {
        return Some(tokens);
    }
    for wrapper in &[
        "auth_json",
        "authJson",
        "auth",
        "credential",
        "credentials",
        "token",
        "chatgptAuthTokens",
    ] {
        if let Some(inner) = val.get(*wrapper).filter(|v| v.is_object()) {
            if let Some(nested_tokens) = inner.get("tokens").filter(|v| v.is_object()) {
                return Some(nested_tokens);
            }
            return Some(inner);
        }
    }
    if json_nonempty_str(
        val,
        &[
            "access_token",
            "accessToken",
            "refresh_token",
            "refreshToken",
            "id_token",
            "idToken",
        ],
    )
    .is_some()
    {
        return Some(val);
    }
    None
}

/// Normalizes pasted or file-imported ChatGPT/Codex credentials into canonical `auth.json` format.
/// Supports:
/// - Standard `~/.codex/auth.json` (`{ "tokens": { ... } }`)
/// - Flat token JSON (`{ "access_token", "id_token", "refresh_token", "account_id" }` or camelCase)
/// - Wrapped payloads (`auth`, `credential`, `credentials`, `token`, `auth_json`, `chatgptAuthTokens`)
/// - Single-element JSON array `[ { ... } ]`
/// - Raw JWT (`eyJ...`) or raw refresh token (`rt_...`)
pub fn normalize_auth_json_input(raw_content: &str) -> Result<NormalizedAuthInput, String> {
    let cleaned = strip_markdown_fences_and_bom(raw_content);
    if cleaned.is_empty() {
        return Err("凭据内容不能为空".into());
    }
    if cleaned.len() > MAX_CREDENTIAL_BYTES {
        return Err("凭据内容过大（超过 1 MiB 上限）".into());
    }

    if cleaned.starts_with('{') || cleaned.starts_with('[') {
        let mut val: Value = serde_json::from_str(&cleaned)
            .map_err(|e| format!("ChatGPT 凭据 JSON 格式无效: {}", e))?;

        if let Some(arr) = val.as_array() {
            if arr.len() == 1 && arr[0].is_object() {
                val = arr[0].clone();
            } else if arr.is_empty() {
                return Err("凭据 JSON 数组为空".into());
            } else {
                return Err("暂不支持在单条导入中一次粘贴多个 JSON 账号对象，请逐个导入或仅保留一个账号对象".into());
            }
        }

        let token_obj = find_token_object(&val).ok_or_else(|| {
            if json_nonempty_str(&val, &["OPENAI_API_KEY", "openai_api_key"]).is_some() {
                "检测到该 JSON 仅包含 OPENAI_API_KEY，不包含 ChatGPT OAuth 登录凭据（tokens.access_token / refresh_token），无法用于 ChatGPT 账号切换与配额查询".to_string()
            } else {
                "未在 JSON 中找到有效的 ChatGPT/Codex 凭据字段（需要 tokens 对象或 access_token / refresh_token）".to_string()
            }
        })?;

        let access_token = json_nonempty_str(token_obj, &["access_token", "accessToken"]);
        let id_token = json_nonempty_str(token_obj, &["id_token", "idToken"]);
        let refresh_token = json_nonempty_str(token_obj, &["refresh_token", "refreshToken"]);
        let explicit_account_id = json_nonempty_str(
            token_obj,
            &["account_id", "accountId", "chatgpt_account_id", "chatgptAccountId"],
        )
        .or_else(|| {
            json_nonempty_str(
                &val,
                &["account_id", "accountId", "chatgpt_account_id", "chatgptAccountId"],
            )
        });

        if access_token.is_none() && refresh_token.is_none() {
            return Err("凭据 JSON 缺少有效的 access_token 或 refresh_token".into());
        }

        for (label, tok_opt) in [
            ("access_token", &access_token),
            ("id_token", &id_token),
            ("refresh_token", &refresh_token),
            ("account_id", &explicit_account_id),
        ] {
            if let Some(v) = tok_opt {
                if !is_valid_header_value(v) {
                    return Err(format!("凭据字段 {} 包含非法空白或控制字符", label));
                }
            }
        }

        let mut tokens_map = serde_json::Map::new();
        if let Some(ref v) = id_token {
            tokens_map.insert("id_token".into(), Value::String(v.clone()));
        }
        if let Some(ref v) = access_token {
            tokens_map.insert("access_token".into(), Value::String(v.clone()));
        }
        if let Some(ref v) = refresh_token {
            tokens_map.insert("refresh_token".into(), Value::String(v.clone()));
        }
        if let Some(ref v) = explicit_account_id {
            tokens_map.insert("account_id".into(), Value::String(v.clone()));
        }

        let mut root_map = serde_json::Map::new();
        if let Some(obj) = val.as_object() {
            for (k, v) in obj {
                if matches!(
                    k.as_str(),
                    "auth_mode" | "OPENAI_API_KEY" | "last_refresh"
                ) {
                    root_map.insert(k.clone(), v.clone());
                }
            }
        }
        root_map
            .entry("auth_mode".to_string())
            .or_insert_with(|| Value::String("chatgpt".into()));
        root_map
            .entry("OPENAI_API_KEY".to_string())
            .or_insert(Value::Null);
        root_map.insert("tokens".into(), Value::Object(tokens_map));
        root_map
            .entry("last_refresh".to_string())
            .or_insert_with(|| Value::String(Utc::now().to_rfc3339()));

        let mut canonical = serde_json::to_string_pretty(&Value::Object(root_map))
            .map_err(|e| format!("序列化 auth.json 失败: {}", e))?;

        // Fill account_id from JWT claims if omitted in tokens
        let identity = parse_identity_from_auth(&canonical);
        if explicit_account_id.is_none() {
            if let Some(ref aid) = identity.account_id {
                if let Ok(mut parsed_val) = serde_json::from_str::<Value>(&canonical) {
                    if let Some(t) = parsed_val.get_mut("tokens").and_then(|v| v.as_object_mut()) {
                        t.insert("account_id".into(), Value::String(aid.clone()));
                        if let Ok(updated) = serde_json::to_string_pretty(&parsed_val) {
                            canonical = updated;
                        }
                    }
                }
            }
        }

        let needs_refresh_only = access_token.is_none() && refresh_token.is_some();
        return Ok(NormalizedAuthInput {
            auth_json: canonical,
            needs_refresh_only,
        });
    }

    // Raw token paste (non-JSON)
    if !is_valid_header_value(&cleaned) {
        return Err("粘贴的凭据包含空白或无效字符；若输入 JSON 请确保格式完整".into());
    }

    if cleaned.split('.').count() == 3 && cleaned.starts_with("eyJ") {
        let Some(claims) = decode_jwt_claims(&cleaned) else {
            return Err("粘贴的 JWT 凭据无法解码，请检查是否完整".into());
        };
        let has_openai_claim = claims.get("https://api.openai.com/auth").is_some()
            || claims
                .get("iss")
                .and_then(|v| v.as_str())
                .map(|s| s.contains("openai.com"))
                .unwrap_or(false);
        if !has_openai_claim && claims.get("email").is_none() {
            return Err("粘贴的 JWT 不包含 OpenAI / ChatGPT 认证声明".into());
        }

        let mut tokens_map = serde_json::Map::new();
        tokens_map.insert("access_token".into(), Value::String(cleaned.clone()));
        // If it carries id_token-style email/auth claims, also store as id_token so local identity works
        if claims.get("email").is_some() || claims.get("https://api.openai.com/auth").is_some() {
            tokens_map.insert("id_token".into(), Value::String(cleaned));
        }
        let mut root = json!({
            "auth_mode": "chatgpt",
            "OPENAI_API_KEY": null,
            "tokens": Value::Object(tokens_map),
            "last_refresh": Utc::now().to_rfc3339()
        });
        let identity = parse_identity_from_auth(&root.to_string());
        if let Some(ref aid) = identity.account_id {
            if let Some(t) = root.get_mut("tokens").and_then(|v| v.as_object_mut()) {
                t.insert("account_id".into(), Value::String(aid.clone()));
            }
        }
        let canonical = serde_json::to_string_pretty(&root).map_err(|e| e.to_string())?;
        return Ok(NormalizedAuthInput {
            auth_json: canonical,
            needs_refresh_only: false,
        });
    }

    // Raw refresh token (e.g. rt_...)
    let root = json!({
        "auth_mode": "chatgpt",
        "OPENAI_API_KEY": null,
        "tokens": {
            "refresh_token": cleaned
        },
        "last_refresh": Utc::now().to_rfc3339()
    });
    Ok(NormalizedAuthInput {
        auth_json: serde_json::to_string_pretty(&root).map_err(|e| e.to_string())?,
        needs_refresh_only: true,
    })
}

/// Refreshes OpenAI OAuth tokens in `auth_json` using `tokens.refresh_token`.
pub async fn refresh_auth_tokens(
    auth_json: &mut String,
    proxy: Option<&ProxyConfig>,
) -> Result<bool, String> {
    let mut val: Value = serde_json::from_str(auth_json)
        .map_err(|e| format!("Failed to parse auth.json for refresh: {}", e))?;

    let refresh_token = val
        .get("tokens")
        .and_then(|t| json_nonempty_str(t, &["refresh_token", "refreshToken"]))
        .or_else(|| json_nonempty_str(&val, &["refresh_token", "refreshToken"]))
        .ok_or_else(|| "缺少 refresh_token，无法自动续期，请重新登录或重新导入凭据".to_string())?;

    let client = super::build_http_client(proxy, 15);
    let params = [
        ("grant_type", "refresh_token"),
        ("client_id", CHATGPT_CLIENT_ID),
        ("refresh_token", refresh_token.as_str()),
    ];

    let resp = client
        .post(CHATGPT_TOKEN_URL)
        .form(&params)
        .send()
        .await
        .map_err(|e| format!("OpenAI token 续期请求失败: {}", e))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("OpenAI token 续期失败 (HTTP {}): {}", status.as_u16(), body));
    }

    let token_data: Value = resp
        .json()
        .await
        .map_err(|e| format!("解析 OpenAI token 续期响应失败: {}", e))?;

    let new_access = token_data
        .get("access_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "OpenAI token 续期响应缺少 access_token".to_string())?
        .to_string();

    if val.get("tokens").and_then(|v| v.as_object()).is_none() {
        val["tokens"] = json!({});
    }
    if let Some(tokens_obj) = val.get_mut("tokens").and_then(|v| v.as_object_mut()) {
        tokens_obj.insert("access_token".into(), Value::String(new_access));
        if let Some(new_id) = token_data
            .get("id_token")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            tokens_obj.insert("id_token".into(), Value::String(new_id.to_string()));
        }
        if let Some(new_rt) = token_data
            .get("refresh_token")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            tokens_obj.insert("refresh_token".into(), Value::String(new_rt.to_string()));
        }
    }
    val["last_refresh"] = Value::String(Utc::now().to_rfc3339());

    // Fill account_id if still missing after refresh
    let temp = serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?;
    let refreshed_identity = parse_identity_from_auth(&temp);
    if let Some(ref aid) = refreshed_identity.account_id {
        if let Some(tokens_obj) = val.get_mut("tokens").and_then(|v| v.as_object_mut()) {
            let has_aid = tokens_obj
                .get("account_id")
                .and_then(|v| v.as_str())
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            if !has_aid {
                tokens_obj.insert("account_id".into(), Value::String(aid.clone()));
            }
        }
    }

    *auth_json = serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?;
    Ok(true)
}

#[derive(Debug, Clone)]
struct LiveSubscriptionData {
    plan_type: String,
    active_until: Option<DateTime<Utc>>,
    is_active: bool,
    will_renew: Option<bool>,
    is_delinquent: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BankedResetCredit {
    pub id: String,
    pub status: String,
    #[serde(rename = "resetType")]
    pub reset_type: String,
    #[serde(rename = "expiresAt")]
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone)]
struct ParsedUsageResponse {
    windows: Vec<QuotaWindow>,
    plan_type: Option<String>,
    reset_credits_remaining: Option<i64>,
    reset_credits: Vec<BankedResetCredit>,
    credits_has_credits: Option<bool>,
    credits_unlimited: Option<bool>,
    credits_balance: Option<String>,
}

fn access_token_from_auth(auth_json: &str) -> String {
    let val: Value = serde_json::from_str(auth_json).unwrap_or(Value::Null);
    val.get("tokens")
        .and_then(|t| json_nonempty_str(t, &["access_token", "accessToken"]))
        .or_else(|| json_nonempty_str(&val, &["access_token", "accessToken"]))
        .unwrap_or_default()
}

fn has_refresh_token_in_auth(auth_json: &str) -> bool {
    let val: Value = serde_json::from_str(auth_json).unwrap_or(Value::Null);
    val.get("tokens")
        .and_then(|t| json_nonempty_str(t, &["refresh_token", "refreshToken"]))
        .or_else(|| json_nonempty_str(&val, &["refresh_token", "refreshToken"]))
        .is_some()
}

fn is_token_expired_or_missing(identity: &DecodedJwtIdentity, access_token: &str) -> bool {
    if access_token.is_empty() {
        return true;
    }
    if let Some(exp) = identity.access_token_exp {
        return Utc::now().timestamp() + 60 >= exp;
    }
    false
}

pub fn format_plan_label(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = match trimmed.to_lowercase().as_str() {
        "free" => "Free".to_string(),
        "plus" => "Plus".to_string(),
        "pro" => "Pro".to_string(),
        "team" => "Team".to_string(),
        "business" => "Business".to_string(),
        "enterprise" => "Enterprise".to_string(),
        "edu" => "Edu".to_string(),
        "go" => "Go".to_string(),
        _ => trimmed.to_string(),
    };
    Some(normalized)
}

#[derive(Debug)]
enum UsageFetchError {
    Unauthorized(String),
    ForbiddenOrBlocked(String),
    RateLimited(String),
    Other(String),
}

impl UsageFetchError {
    fn code(&self) -> &'static str {
        match self {
            Self::Unauthorized(_) => "unauthenticated",
            Self::ForbiddenOrBlocked(_) => "forbidden",
            Self::RateLimited(_) => "rate_limited",
            Self::Other(_) => "request_failed",
        }
    }

    fn message(&self) -> &str {
        match self {
            Self::Unauthorized(m)
            | Self::ForbiddenOrBlocked(m)
            | Self::RateLimited(m)
            | Self::Other(m) => m,
        }
    }
}

/// Shared ephemeral HTTP client pool (zero-cookie, no redirects) keyed by `(proxy_url, timeout_secs)`
/// so concurrent multi-account quota/subscription refreshes reuse keep-alive connections.
fn shared_chatgpt_http_client(
    proxy: Option<&ProxyConfig>,
    timeout_secs: u64,
) -> Result<reqwest::Client, String> {
    static POOL: OnceLock<Mutex<HashMap<(Option<String>, u64), reqwest::Client>>> = OnceLock::new();
    let key = (proxy.map(|p| p.url()), timeout_secs);
    let pool = POOL.get_or_init(|| Mutex::new(HashMap::new()));

    if let Ok(guard) = pool.lock() {
        if let Some(client) = guard.get(&key) {
            return Ok(client.clone());
        }
    }

    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(reqwest::redirect::Policy::none());
    if let Some(ref proxy_url) = key.0 {
        let reqwest_proxy = reqwest::Proxy::all(proxy_url)
            .map_err(|e| format!("代理配置无效: {}", e))?;
        builder = builder.proxy(reqwest_proxy);
    }
    let client = builder
        .build()
        .map_err(|e| format!("构建 HTTP 客户端失败: {}", e))?;

    if let Ok(mut guard) = pool.lock() {
        if guard.len() >= 8 {
            guard.clear();
        }
        guard.insert(key, client.clone());
    }
    Ok(client)
}

#[derive(Debug)]
enum BoundedReadError {
    TooLarge,
    Read(reqwest::Error),
    InvalidUtf8,
}

async fn read_bounded_response_text(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<String, BoundedReadError> {
    let mut initial_cap = 0usize;
    if let Some(expected_len) = resp.content_length() {
        if expected_len > max_bytes as u64 {
            return Err(BoundedReadError::TooLarge);
        }
        initial_cap = (expected_len as usize).min(64 * 1024);
    }
    let mut buf = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp.chunk().await.map_err(BoundedReadError::Read)? {
        if chunk.len() > max_bytes.saturating_sub(buf.len()) {
            return Err(BoundedReadError::TooLarge);
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf).map_err(|_| BoundedReadError::InvalidUtf8)
}

async fn fetch_wham_usage_http(
    access_token: &str,
    account_id: Option<&str>,
    proxy: Option<&ProxyConfig>,
) -> Result<Value, UsageFetchError> {
    if !is_valid_header_value(access_token) {
        return Err(UsageFetchError::Unauthorized(
            "凭据缺少有效的 access_token".into(),
        ));
    }

    let client = shared_chatgpt_http_client(proxy, 15).map_err(UsageFetchError::Other)?;
    let mut req = client
        .get(CHATGPT_WHAM_USAGE_URL)
        .header(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {}", access_token),
        )
        .header(reqwest::header::ACCEPT, "application/json")
        .header("OpenAI-Beta", "codex-1")
        .header("Originator", "codex_cli_rs")
        .header(reqwest::header::USER_AGENT, "codex_cli_rs/0.114.0");

    if let Some(aid) = account_id.filter(|s| is_valid_header_value(s)) {
        req = req.header("ChatGPT-Account-ID", aid);
    }

    let resp = req
        .send()
        .await
        .map_err(|e| UsageFetchError::Other(format!("请求 ChatGPT 用量接口失败: {}", e)))?;

    let status = resp.status();

    if status.is_redirection() {
        return Err(UsageFetchError::ForbiddenOrBlocked(format!(
            "ChatGPT 用量接口返回意外重定向 (HTTP {})，可能被安全拦截",
            status.as_u16()
        )));
    }
    if status.as_u16() == 401 {
        return Err(UsageFetchError::Unauthorized(
            "ChatGPT 登录凭据已过期 (401)，请刷新或重新登录".into(),
        ));
    }
    if status.as_u16() == 403 {
        return Err(UsageFetchError::ForbiddenOrBlocked(
            "ChatGPT 用量接口拒绝访问或触发安全拦截 (403)".into(),
        ));
    }
    if status.as_u16() == 429 {
        return Err(UsageFetchError::RateLimited(
            "ChatGPT 用量查询请求过于频繁 (429)，请稍后再试".into(),
        ));
    }
    if !status.is_success() {
        return Err(UsageFetchError::Other(format!(
            "ChatGPT 用量接口返回错误 (HTTP {})",
            status.as_u16()
        )));
    }

    let body = read_bounded_response_text(resp, MAX_RESPONSE_BYTES)
        .await
        .map_err(|err| match err {
            BoundedReadError::TooLarge => {
                UsageFetchError::Other("ChatGPT 用量接口响应体积过大".into())
            }
            BoundedReadError::Read(e) => {
                UsageFetchError::Other(format!("读取 ChatGPT 用量响应失败: {}", e))
            }
            BoundedReadError::InvalidUtf8 => {
                UsageFetchError::ForbiddenOrBlocked("ChatGPT 用量接口返回了非 UTF-8 响应".into())
            }
        })?;

    serde_json::from_str::<Value>(&body)
        .map_err(|_| UsageFetchError::ForbiddenOrBlocked("ChatGPT 用量接口返回了非 JSON 响应（可能被 Cloudflare 拦截）".into()))
}

async fn fetch_live_subscription_http(
    access_token: &str,
    account_id: &str,
    proxy: Option<&ProxyConfig>,
) -> Result<LiveSubscriptionData, (u16, String)> {
    if !is_valid_header_value(access_token) || !is_valid_header_value(account_id) {
        return Err((400, "缺少有效的 account_id 或 access_token".into()));
    }

    let client = shared_chatgpt_http_client(proxy, 20).map_err(|e| (0, e))?;
    let url = format!(
        "{}?account_id={}",
        CHATGPT_SUBSCRIPTIONS_URL,
        super::oauth::url_encode(account_id)
    );
    let resp = client
        .get(&url)
        .header(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {}", access_token),
        )
        .header(reqwest::header::ACCEPT, "application/json")
        .header("ChatGPT-Account-ID", account_id)
        .header("OpenAI-Beta", "codex-1")
        .header("Originator", "codex-account-switcher")
        .header(reqwest::header::USER_AGENT, CHATGPT_SUBSCRIPTION_USER_AGENT)
        .send()
        .await
        .map_err(|e| (0, format!("订阅服务请求失败: {}", e)))?;

    let status = resp.status().as_u16();
    if resp.status().is_redirection() {
        return Err((status, format!("订阅服务返回意外重定向 ({})", status)));
    }
    if status != 200 {
        let msg = match status {
            401 => "订阅服务需要重新登录 (401)".to_string(),
            403 => "订阅服务拒绝查询该账号 (403)".to_string(),
            429 => "订阅服务限流 (429)".to_string(),
            500..=599 => format!("订阅服务暂不可用 ({})", status),
            _ => format!("订阅服务返回错误 ({})", status),
        };
        return Err((status, msg));
    }

    let body = read_bounded_response_text(resp, MAX_RESPONSE_BYTES)
        .await
        .map_err(|err| match err {
            BoundedReadError::TooLarge => (0, "订阅服务响应体积过大".into()),
            BoundedReadError::Read(e) => (0, format!("读取订阅响应失败: {}", e)),
            BoundedReadError::InvalidUtf8 => (0, "订阅服务返回非 UTF-8 响应".into()),
        })?;
    let data: Value =
        serde_json::from_str(&body).map_err(|_| (0, "订阅服务返回无效 JSON".to_string()))?;

    let plan_type = data
        .get("plan_type")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (0, "订阅响应缺少 plan_type".to_string()))?
        .to_string();

    let is_active = data
        .get("is_active")
        .and_then(|v| v.as_bool())
        .ok_or_else(|| (0, "订阅响应缺少 is_active".to_string()))?;

    let active_until = match data.get("active_until") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let dt = DateTime::parse_from_rfc3339(s)
                .map_err(|_| (0, "订阅响应中的 active_until 格式无效".to_string()))?;
            Some(dt.with_timezone(&Utc))
        }
        _ => return Err((0, "订阅响应中的 active_until 类型无效".into())),
    };

    if is_active && !plan_type.eq_ignore_ascii_case("free") && active_until.is_none() {
        return Err((0, "付费生效订阅缺少 active_until".into()));
    }

    let will_renew = data.get("will_renew").and_then(|v| v.as_bool());
    let is_delinquent = data.get("is_delinquent").and_then(|v| v.as_bool());

    Ok(LiveSubscriptionData {
        plan_type,
        active_until,
        is_active,
        will_renew,
        is_delinquent,
    })
}

#[derive(Debug, Clone)]
struct RawRateWindow {
    used_percent: f64,
    duration_seconds: i64,
    resets_at: Option<i64>,
}

fn parse_raw_rate_window(win: &Value) -> Option<RawRateWindow> {
    let used_raw = win
        .get("used_percent")
        .or_else(|| win.get("usedPercent"))
        .and_then(|v| v.as_f64())?;
    let used_percent = if used_raw.is_finite() {
        used_raw.clamp(0.0, 100.0)
    } else if used_raw.is_sign_positive() {
        100.0
    } else {
        0.0
    };

    let duration_seconds = win
        .get("limit_window_seconds")
        .or_else(|| win.get("limitWindowSeconds"))
        .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f.round() as i64)))
        .or_else(|| {
            win.get("windowDurationMins")
                .or_else(|| win.get("durationMinutes"))
                .or_else(|| win.get("window_duration_mins"))
                .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f.round() as i64)))
                .map(|m| m * 60)
        })
        .unwrap_or(0);

    let resets_at = win
        .get("reset_at")
        .or_else(|| win.get("resetsAt"))
        .or_else(|| win.get("resets_at"))
        .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f.round() as i64)))
        .or_else(|| {
            win.get("reset_after_seconds")
                .or_else(|| win.get("resetAfterSeconds"))
                .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f.round() as i64)))
                .map(|s| Utc::now().timestamp() + s)
        });

    Some(RawRateWindow {
        used_percent,
        duration_seconds,
        resets_at,
    })
}

fn make_quota_window(
    name: String,
    window_key: String,
    detail: String,
    raw: &RawRateWindow,
) -> QuotaWindow {
    let used = (raw.used_percent * 10.0).round() / 10.0;
    let remaining = ((100.0 - raw.used_percent).clamp(0.0, 100.0) * 10.0).round() / 10.0;
    let (formatted, sec, iso) = format_ts_full(raw.resets_at);
    QuotaWindow {
        name,
        used_percent: Some(used),
        remaining_percent: Some(remaining),
        resets_at: formatted,
        reset_in_seconds: sec,
        detail: Some(detail),
        window_key: Some(window_key),
        window_kind: Some("bucket".into()),
        reset_time_iso: iso,
        ..Default::default()
    }
}

/// Normalizes rate-limit windows from either `wham/usage` or `codex app-server` `account/rateLimits/read`.
/// Follows `WeeklyUsageNormalizer` semantics: classifies 5-hour (~300m) and weekly (6-8 days) windows
/// strictly by duration regardless of whether the server put weekly in `primary` or `secondary`.
fn parse_usage_payload(data: &Value, fallback_plan: Option<&str>) -> ParsedUsageResponse {
    let rate_limits_opt = data
        .get("rateLimitsByLimitId")
        .and_then(|m| m.get("codex"))
        .or_else(|| data.get("rate_limit"))
        .or_else(|| data.get("rateLimits"));

    let plan_raw = data
        .get("plan_type")
        .or_else(|| data.get("planType"))
        .or_else(|| rate_limits_opt.and_then(|r| r.get("planType").or_else(|| r.get("plan_type"))))
        .and_then(|v| v.as_str())
        .and_then(format_plan_label);

    let effective_plan = plan_raw
        .as_deref()
        .or(fallback_plan)
        .unwrap_or("ChatGPT");

    let mut raw_windows = Vec::new();
    if let Some(rl) = rate_limits_opt {
        if let Some(p) = rl.get("primary_window").or_else(|| rl.get("primary")) {
            if let Some(parsed) = parse_raw_rate_window(p) {
                raw_windows.push((0usize, parsed));
            }
        }
        if let Some(s) = rl.get("secondary_window").or_else(|| rl.get("secondary")) {
            if let Some(parsed) = parse_raw_rate_window(s) {
                raw_windows.push((1usize, parsed));
            }
        }
    }

    let mut windows = Vec::new();

    // 1. Find exact 5-hour window (~5h: 4.5h..=5.5h)
    let five_hour_idx = raw_windows
        .iter()
        .position(|(_, w)| (FIVE_HOUR_SECONDS - 1800..=FIVE_HOUR_SECONDS + 1800).contains(&w.duration_seconds))
        .or_else(|| {
            // Legacy fallback if duration was omitted on primary slot
            raw_windows
                .iter()
                .position(|(slot, w)| *slot == 0 && w.duration_seconds == 0)
        });

    if let Some(idx) = five_hour_idx {
        let (_, ref w) = raw_windows[idx];
        windows.push(make_quota_window(
            "5小时速率限制".into(),
            "chatgpt:5h".into(),
            format!("ChatGPT {} · 5小时滚动速率用量限制", effective_plan),
            w,
        ));
    }

    // 2. Find weekly window (6..=8 days, selecting longest if multiple)
    let weekly_idx = raw_windows
        .iter()
        .enumerate()
        .filter(|(i, (slot, w))| {
            Some(*i) != five_hour_idx
                && ((MINIMUM_WEEKLY_SECONDS..=MAXIMUM_WEEKLY_SECONDS).contains(&w.duration_seconds)
                    || (*slot == 1 && w.duration_seconds == 0))
        })
        .max_by_key(|(_, (_, w))| w.duration_seconds)
        .map(|(i, _)| i);

    if let Some(idx) = weekly_idx {
        let (_, ref w) = raw_windows[idx];
        let days = if w.duration_seconds > 0 {
            ((w.duration_seconds + 43200) / 86400).max(1)
        } else {
            7
        };
        windows.push(make_quota_window(
            "周用量限制".into(),
            "chatgpt:weekly".into(),
            format!("ChatGPT 每周总用量限制 ({}天滚动重置)", days),
            w,
        ));
    }

    // 3. Any remaining custom window durations
    for (i, (_, w)) in raw_windows.iter().enumerate() {
        if Some(i) == five_hour_idx || Some(i) == weekly_idx {
            continue;
        }
        let secs = w.duration_seconds.max(3600);
        let (title, detail) = if secs >= 86400 {
            let days = ((secs + 43200) / 86400).max(1);
            (
                format!("{}天速率限制", days),
                format!("ChatGPT {} · {}天滚动速率用量限制", effective_plan, days),
            )
        } else {
            let hours = ((secs + 1800) / 3600).max(1);
            (
                format!("{}小时速率限制", hours),
                format!("ChatGPT {} · {}小时滚动速率用量限制", effective_plan, hours),
            )
        };
        windows.push(make_quota_window(
            title,
            format!("chatgpt:window_{}", secs),
            detail,
            w,
        ));
    }

    // 4. Parse banked reset credits (`rateLimitResetCredits` from codex app-server or wham/usage)
    let credits_node = data
        .get("rateLimitResetCredits")
        .or_else(|| data.get("rate_limit_reset_credits"));
    let reset_credits_remaining = credits_node
        .and_then(|c| c.get("availableCount").or_else(|| c.get("available_count")))
        .and_then(|v| v.as_i64())
        .filter(|&n| n >= 0);

    let mut reset_credits = Vec::new();
    if let Some(rows) = credits_node
        .and_then(|c| c.get("credits"))
        .and_then(|v| v.as_array())
    {
        for row in rows {
            let id = row.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
            let status = row
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let reset_type = row
                .get("resetType")
                .or_else(|| row.get("reset_type"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if id.is_empty() || status.is_empty() {
                continue;
            }
            let expires_at = row
                .get("expiresAt")
                .or_else(|| row.get("expires_at"))
                .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f.round() as i64)));
            reset_credits.push(BankedResetCredit {
                id: id.to_string(),
                status: status.to_string(),
                reset_type: reset_type.to_string(),
                expires_at,
            });
        }
    }

    // 5. Parse extra monetary credits (`credits` block in wham/usage or rateLimits)
    let credits_obj = data
        .get("credits")
        .or_else(|| rate_limits_opt.and_then(|r| r.get("credits")));
    let credits_has_credits = credits_obj
        .and_then(|c| c.get("has_credits").or_else(|| c.get("hasCredits")))
        .and_then(|v| v.as_bool());
    let credits_unlimited = credits_obj
        .and_then(|c| c.get("unlimited"))
        .and_then(|v| v.as_bool());
    let credits_balance = credits_obj.and_then(|c| c.get("balance")).and_then(|v| {
        v.as_str()
            .map(|s| s.trim().to_string())
            .or_else(|| v.as_f64().map(|f| format!("{:.2}", f)))
    });

    ParsedUsageResponse {
        windows,
        plan_type: plan_raw,
        reset_credits_remaining,
        reset_credits,
        credits_has_credits,
        credits_unlimited,
        credits_balance,
    }
}

// =========================================================================
// `codex app-server` Local JSON-RPC Transport (matches CodexClient.swift)
// =========================================================================

const QUOTA_MODEL_CATALOG_JSON: &str = r#"{"models":[{"slug":"switcher-quota-only","display_name":"Quota only","base_instructions":"","supported_reasoning_levels":[],"shell_type":"disabled","visibility":"hide","supported_in_api":false,"priority":0,"supports_reasoning_summaries":false,"support_verbosity":false,"truncation_policy":{"mode":"tokens","limit":1},"supports_parallel_tool_calls":false,"experimental_supported_tools":[]}]}"#;

pub fn locate_codex_executable() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("CODEX_CLI_PATH") {
        let p = PathBuf::from(explicit.trim());
        if p.is_file() {
            return unwrap_codex_launcher(&p).or(Some(p));
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(path_var) = std::env::var("PATH") {
            for dir in path_var.split(';') {
                let d = Path::new(dir);
                let exe = d.join("codex.exe");
                if exe.is_file() {
                    return Some(exe);
                }
                let cmd = d.join("codex.cmd");
                if cmd.is_file() {
                    let npm_script = d
                        .join("node_modules")
                        .join("@openai")
                        .join("codex")
                        .join("bin")
                        .join("codex.js");
                    if let Some(native) = unwrap_codex_npm_launcher(&npm_script) {
                        return Some(native);
                    }
                }
            }
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            let bin_dir = PathBuf::from(local).join("OpenAI").join("Codex").join("bin");
            if let Ok(entries) = std::fs::read_dir(&bin_dir) {
                let mut candidates: Vec<(std::time::SystemTime, PathBuf)> = entries
                    .flatten()
                    .filter_map(|e| {
                        let exe = e.path().join("codex.exe");
                        if exe.is_file() {
                            let mtime = e
                                .metadata()
                                .and_then(|m| m.modified())
                                .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                            Some((mtime, exe))
                        } else {
                            None
                        }
                    })
                    .collect();
                candidates.sort_by(|a, b| b.0.cmp(&a.0));
                if let Some((_, newest)) = candidates.into_iter().next() {
                    return Some(newest);
                }
            }
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        if let Ok(path_var) = std::env::var("PATH") {
            for dir in path_var.split(':') {
                if !dir.starts_with('/') {
                    continue;
                }
                let cand = Path::new(dir).join("codex");
                if cand.is_file() {
                    return unwrap_codex_launcher(&cand).or(Some(cand));
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            for app in ["/Applications/Codex.app", "/Applications/ChatGPT.app"] {
                for rel in [
                    "Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex",
                    "Contents/Resources/codex",
                ] {
                    let cand = Path::new(app).join(rel);
                    if cand.is_file() {
                        return Some(cand);
                    }
                }
            }
        }
    }

    None
}

fn unwrap_codex_launcher(path: &Path) -> Option<PathBuf> {
    let resolved = std::fs::canonicalize(path).ok()?;
    if resolved.file_name().and_then(|s| s.to_str()) == Some("codex")
        && resolved.parent().and_then(|p| p.file_name()).and_then(|s| s.to_str()) == Some("bin")
        && resolved
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            == Some("codex-cli")
    {
        let bundled = resolved
            .parent()?
            .parent()?
            .join("CodexCLI.app/Contents/MacOS/codex");
        if bundled.is_file() {
            return Some(bundled);
        }
    }
    unwrap_codex_npm_launcher(&resolved)
}

fn unwrap_codex_npm_launcher(script_path: &Path) -> Option<PathBuf> {
    let resolved = std::fs::canonicalize(script_path).ok()?;
    if resolved.file_name().and_then(|s| s.to_str()) != Some("codex.js") {
        return None;
    }
    let root = resolved.parent()?.parent()?;
    let (pkg, triple, bin_name) = if cfg!(target_os = "windows") {
        let cpu = if cfg!(target_arch = "aarch64") { "arm64" } else { "x64" };
        let machine = if cfg!(target_arch = "aarch64") { "aarch64" } else { "x86_64" };
        (format!("@openai/codex-win32-{}", cpu), format!("{}-pc-windows-msvc", machine), "codex.exe")
    } else if cfg!(target_os = "macos") {
        let cpu = if cfg!(target_arch = "aarch64") { "arm64" } else { "x64" };
        let machine = if cfg!(target_arch = "aarch64") { "aarch64" } else { "x86_64" };
        (format!("@openai/codex-darwin-{}", cpu), format!("{}-apple-darwin", machine), "codex")
    } else {
        let cpu = if cfg!(target_arch = "aarch64") { "arm64" } else { "x64" };
        let machine = if cfg!(target_arch = "aarch64") { "aarch64" } else { "x86_64" };
        (format!("@openai/codex-linux-{}", cpu), format!("{}-unknown-linux-musl", machine), "codex")
    };

    let mut vendor = root.join("vendor");
    let mut dir = Some(root);
    for _ in 0..32 {
        if let Some(d) = dir {
            if d.file_name().and_then(|s| s.to_str()) != Some("node_modules") {
                let dep = d.join("node_modules").join(&pkg);
                if dep.join("package.json").is_file() {
                    vendor = dep.join("vendor");
                    break;
                }
            }
            dir = d.parent();
        } else {
            break;
        }
    }

    for folder in ["bin", "codex"] {
        let native = vendor.join(&triple).join(folder).join(bin_name);
        if native.is_file() {
            return Some(native);
        }
    }
    None
}

fn build_isolated_codex_cmd(
    executable: &Path,
    temp_home: &Path,
    catalog_path: Option<&Path>,
    proxy: Option<&ProxyConfig>,
) -> Command {
    let mut cmd = Command::new(executable);
    cmd.args([
        "app-server",
        "-c",
        "cli_auth_credentials_store=\"file\"",
        "-c",
        "features.plugins=false",
        "-c",
        "features.remote_plugin=false",
        "-c",
        "features.apps=false",
        "-c",
        "features.shell_snapshot=false",
    ]);
    if let Some(cat) = catalog_path {
        let escaped = serde_json::to_string(&cat.to_string_lossy().to_string())
            .unwrap_or_else(|_| format!("\"{}\"", cat.display()));
        cmd.args(["-c", &format!("model_catalog_json={}", escaped)]);
    }

    for key in [
        "CODEX_API_KEY",
        "CODEX_ACCESS_TOKEN",
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "OPENAI_FEDERATION_RULE_ID",
        "OPENAI_IDENTITY_TOKEN_FILE",
        "CODEX_SQLITE_HOME",
        "CODEX_REFRESH_TOKEN_URL_OVERRIDE",
        "CODEX_REVOKE_TOKEN_URL_OVERRIDE",
    ] {
        cmd.env_remove(key);
    }

    cmd.env("CODEX_HOME", temp_home);
    if let Some(p) = proxy {
        let proxy_url = p.url();
        cmd.env("HTTP_PROXY", &proxy_url);
        cmd.env("HTTPS_PROXY", &proxy_url);
        cmd.env("ALL_PROXY", &proxy_url);
        if !p.no_proxy.trim().is_empty() {
            cmd.env("NO_PROXY", &p.no_proxy);
        }
    }

    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    cmd
}

fn spawn_stderr_tail_drain(stderr: std::process::ChildStderr) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        use std::io::Read;
        const MAX_TAIL_BYTES: usize = 4096;
        let mut reader = stderr;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() > MAX_TAIL_BYTES {
                        let excess = buf.len() - MAX_TAIL_BYTES;
                        buf.drain(..excess);
                    }
                }
            }
        }
        String::from_utf8_lossy(&buf).trim().to_string()
    })
}

fn should_retry_without_model_catalog(err: &str) -> bool {
    let lower = err.to_lowercase();
    lower.contains("model_catalog_json")
        || lower.contains("switcher-quota-model-catalog.json")
        || lower.contains("failed to parse")
        || lower.contains("must contain at least one model")
        || lower.contains("unknown field")
        || lower.contains("connection")
        || err.contains("未返回结果")
        || err.contains("意外关闭")
}

fn run_codex_rpc_blocking(
    executable: &Path,
    auth_json: &str,
    method: &str,
    params: Value,
    proxy: Option<&ProxyConfig>,
) -> Result<(Value, Option<String>), String> {
    let temp_dir = tempfile::tempdir().map_err(|e| format!("Failed to create temp CODEX_HOME: {}", e))?;
    let temp_auth = temp_dir.path().join("auth.json");
    write_auth_json_to_path(&temp_auth, auth_json)?;
    let catalog_path = temp_dir.path().join("switcher-quota-model-catalog.json");
    let _ = std::fs::write(&catalog_path, QUOTA_MODEL_CATALOG_JSON);

    let run_once = |use_catalog: bool| -> Result<Value, String> {
        let mut cmd = build_isolated_codex_cmd(
            executable,
            temp_dir.path(),
            if use_catalog { Some(catalog_path.as_path()) } else { None },
            proxy,
        );
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("启动 codex app-server 失败: {}", e))?;

        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| "无法打开 codex app-server stdin".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "无法打开 codex app-server stdout".to_string())?;
        let stderr_handle = child.stderr.take().map(spawn_stderr_tail_drain);

        let finish_with_stderr = |child: &mut std::process::Child,
                                  stderr_handle: Option<std::thread::JoinHandle<String>>,
                                  base_msg: String| -> String {
            let _ = child.kill();
            let _ = child.wait();
            let stderr_tail = stderr_handle
                .and_then(|h| h.join().ok())
                .unwrap_or_default();
            if stderr_tail.is_empty() {
                base_msg
            } else {
                format!("{}: {}", base_msg, stderr_tail)
            }
        };

        let init_req = json!({
            "method": "initialize",
            "id": 0,
            "params": {
                "clientInfo": {
                    "name": "local_ai_route",
                    "title": "Local-AI-Route",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        });
        let initialized_notif = json!({"method": "initialized", "params": {}});
        let call_req = json!({"method": method, "id": 1, "params": params});

        if let Err(e) = writeln!(stdin, "{}", init_req) {
            return Err(finish_with_stderr(
                &mut child,
                stderr_handle,
                format!("写入 initialize 失败: {}", e),
            ));
        }
        stdin.flush().ok();

        let (tx, rx) = std::sync::mpsc::channel::<Result<String, String>>();
        std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                match line {
                    Ok(l) => {
                        if tx.send(Ok(l)).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e.to_string()));
                        break;
                    }
                }
            }
        });

        let deadline = Instant::now() + Duration::from_secs(18);
        let mut initialized = false;
        let mut result_val: Option<Value> = None;

        while Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(rem) {
                Ok(Ok(line)) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let Ok(env) = serde_json::from_str::<Value>(trimmed) else {
                        continue;
                    };
                    let id = env.get("id").and_then(|v| v.as_i64());
                    if id == Some(0) && !initialized {
                        if let Some(err) = env.get("error") {
                            let msg = err.get("message").and_then(|m| m.as_str()).unwrap_or("initialize failed");
                            return Err(finish_with_stderr(
                                &mut child,
                                stderr_handle,
                                format!("codex app-server error: {}", msg),
                            ));
                        }
                        initialized = true;
                        if let Err(e) = writeln!(stdin, "{}", initialized_notif) {
                            return Err(finish_with_stderr(
                                &mut child,
                                stderr_handle,
                                format!("写入 initialized 失败: {}", e),
                            ));
                        }
                        if let Err(e) = writeln!(stdin, "{}", call_req) {
                            return Err(finish_with_stderr(
                                &mut child,
                                stderr_handle,
                                format!("写入 {} 失败: {}", method, e),
                            ));
                        }
                        stdin.flush().ok();
                    } else if id == Some(1) {
                        if let Some(err) = env.get("error") {
                            let msg = err.get("message").and_then(|m| m.as_str()).unwrap_or("RPC error");
                            return Err(finish_with_stderr(
                                &mut child,
                                stderr_handle,
                                format!("codex app-server error: {}", msg),
                            ));
                        }
                        if let Some(res) = env.get("result") {
                            result_val = Some(res.clone());
                            break;
                        }
                    }
                }
                Ok(Err(e)) => {
                    return Err(finish_with_stderr(
                        &mut child,
                        stderr_handle,
                        format!("读取 codex app-server 输出失败: {}", e),
                    ));
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    return Err(finish_with_stderr(
                        &mut child,
                        stderr_handle,
                        "codex app-server 响应超时".to_string(),
                    ));
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(finish_with_stderr(
                        &mut child,
                        stderr_handle,
                        "codex app-server 连接意外关闭".to_string(),
                    ));
                }
            }
        }

        drop(stdin);
        if let Some(res) = result_val {
            let _ = child.kill();
            let _ = child.wait();
            if let Some(h) = stderr_handle {
                let _ = h.join();
            }
            Ok(res)
        } else {
            Err(finish_with_stderr(
                &mut child,
                stderr_handle,
                "codex app-server 未返回结果".to_string(),
            ))
        }
    };

    let res = match run_once(true) {
        Ok(v) => v,
        Err(ref first_err) if should_retry_without_model_catalog(first_err) => {
            run_once(false)?
        }
        Err(e) => return Err(e),
    };

    let updated_auth = std::fs::read_to_string(&temp_auth)
        .ok()
        .filter(|s| !s.trim().is_empty() && s != auth_json);

    Ok((res, updated_auth))
}

pub async fn query_rate_limits_via_codex_cli(
    auth_json: &mut String,
    proxy: Option<&ProxyConfig>,
) -> Result<Value, String> {
    let executable = locate_codex_executable()
        .ok_or_else(|| "未在本机找到 codex CLI 可执行文件".to_string())?;
    let auth_clone = auth_json.clone();
    let proxy_clone = proxy.cloned();
    let (res, updated_auth) = tokio::task::spawn_blocking(move || {
        run_codex_rpc_blocking(
            &executable,
            &auth_clone,
            "account/rateLimits/read",
            json!({}),
            proxy_clone.as_ref(),
        )
    })
    .await
    .map_err(|e| format!("codex CLI task failed: {}", e))??;

    if let Some(updated) = updated_auth {
        *auth_json = updated;
    }
    Ok(res)
}

pub async fn consume_reset_credit_via_codex_cli(
    auth_json: &mut String,
    credit_id: &str,
    idempotency_key: &str,
    proxy: Option<&ProxyConfig>,
) -> Result<String, String> {
    let executable = locate_codex_executable()
        .ok_or_else(|| "未在本机找到 codex CLI 可执行文件（需要 codex CLI 才能消费 Reset 额度）".to_string())?;
    let auth_clone = auth_json.clone();
    let cid = credit_id.to_string();
    let ikey = idempotency_key.to_string();
    let proxy_clone = proxy.cloned();
    let (res, updated_auth) = tokio::task::spawn_blocking(move || {
        run_codex_rpc_blocking(
            &executable,
            &auth_clone,
            "account/rateLimitResetCredit/consume",
            json!({
                "creditId": cid,
                "idempotencyKey": ikey
            }),
            proxy_clone.as_ref(),
        )
    })
    .await
    .map_err(|e| format!("codex CLI task failed: {}", e))??;

    if let Some(updated) = updated_auth {
        *auth_json = updated;
    }
    Ok(res
        .get("outcome")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string())
}

fn has_real_quota_windows(quota: &AccountQuota) -> bool {
    quota
        .windows
        .iter()
        .any(|w| w.remaining_percent.is_some() || w.used_percent.is_some())
}

fn insert_subscription_expiry_fields(
    extra_info: &mut HashMap<String, String>,
    until: DateTime<Utc>,
) -> String {
    let diff = until - Utc::now();
    let sec = diff.num_seconds().max(0);
    let local_time = until.with_timezone(&chrono::Local);
    let formatted = local_time.format("%Y-%m-%d %H:%M:%S").to_string();
    extra_info.insert("subscription_expires_at".into(), formatted.clone());
    extra_info.insert("subscription_expires_iso".into(), until.to_rfc3339());
    extra_info.insert("subscription_sec_remaining".into(), sec.to_string());
    extra_info.insert(
        "subscription_is_expired".into(),
        if sec == 0 { "true" } else { "false" }.into(),
    );
    formatted
}

fn populate_subscription_extra_info(
    extra_info: &mut HashMap<String, String>,
    identity: &DecodedJwtIdentity,
    live_sub: Option<&Result<LiveSubscriptionData, (u16, String)>>,
    previous: Option<&AccountQuota>,
) -> Option<String> {
    let mut resolved_plan: Option<String> = None;

    // 1. Live subscription service result
    if let Some(Ok(sub)) = live_sub {
        resolved_plan = format_plan_label(&sub.plan_type);
        extra_info.insert("subscription_source".into(), "live".into());
        extra_info.insert(
            "subscription_is_active".into(),
            if sub.is_active { "true" } else { "false" }.into(),
        );
        if let Some(renew) = sub.will_renew {
            extra_info.insert(
                "subscription_will_renew".into(),
                if renew { "true" } else { "false" }.into(),
            );
        }
        if let Some(delinquent) = sub.is_delinquent {
            extra_info.insert(
                "subscription_is_delinquent".into(),
                if delinquent { "true" } else { "false" }.into(),
            );
        }
        if let Some(until) = sub.active_until {
            insert_subscription_expiry_fields(extra_info, until);
        }
        return resolved_plan;
    }

    // 2. Preserve previous live subscription as stale if current live call failed
    if let Some(Err((_, err_msg))) = live_sub {
        extra_info.insert("subscription_refresh_error".into(), err_msg.clone());
        if let Some(prev) = previous {
            if prev.extra_info.get("subscription_source").map(|s| s.as_str()) == Some("live") {
                for key in [
                    "subscription_source",
                    "subscription_is_active",
                    "subscription_will_renew",
                    "subscription_is_delinquent",
                    "subscription_expires_at",
                    "subscription_expires_iso",
                    "subscription_sec_remaining",
                    "subscription_is_expired",
                ] {
                    if let Some(val) = prev.extra_info.get(key) {
                        extra_info.insert(key.into(), val.clone());
                    }
                }
                extra_info.insert("subscription_stale".into(), "true".into());
            }
        }
    }

    // 3. Historical JWT snapshot (isolated to matching token_account_id; skip free tier)
    let is_free = identity
        .plan_type
        .as_deref()
        .map(|p| p.eq_ignore_ascii_case("free"))
        .unwrap_or(false);
    let account_matches_claim = match (&identity.selected_account_id, &identity.token_account_id) {
        (Some(sel), Some(tok)) => sel == tok,
        (Some(_), None) => false,
        (None, _) => true,
    };

    if !is_free && account_matches_claim {
        if let Some(ref until_str) = identity.active_until {
            if let Ok(dt) = DateTime::parse_from_rfc3339(until_str) {
                let utc_dt = dt.with_timezone(&Utc);
                let local_formatted = utc_dt
                    .with_timezone(&chrono::Local)
                    .format("%Y-%m-%d %H:%M:%S")
                    .to_string();
                extra_info.insert("subscription_history_active_until".into(), local_formatted);
                if !extra_info.contains_key("subscription_expires_at") {
                    extra_info.insert("subscription_source".into(), "snapshot".into());
                    insert_subscription_expiry_fields(extra_info, utc_dt);
                }
            }
        }
        if let Some(ref checked_str) = identity.last_checked {
            if let Ok(dt) = DateTime::parse_from_rfc3339(checked_str) {
                let local_time = dt.with_timezone(&chrono::Local);
                extra_info.insert(
                    "subscription_history_last_checked".into(),
                    local_time.format("%Y-%m-%d %H:%M:%S").to_string(),
                );
            }
        }
    }

    resolved_plan
}

pub async fn query_quota_with_previous(
    auth_json: &mut String,
    account_id: &str,
    proxy: Option<&ProxyConfig>,
    previous: Option<&AccountQuota>,
) -> Result<AccountQuota, String> {
    let mut identity = parse_identity_from_auth(auth_json);
    let mut access_token = access_token_from_auth(auth_json);
    let mut refreshed_already = false;

    if is_token_expired_or_missing(&identity, &access_token) && has_refresh_token_in_auth(auth_json) {
        if refresh_auth_tokens(auth_json, proxy).await.is_ok() {
            refreshed_already = true;
            identity = parse_identity_from_auth(auth_json);
            access_token = access_token_from_auth(auth_json);
        }
    }

    if access_token.is_empty() {
        return Err("ChatGPT 凭据缺少有效 access_token，请重新登录或重新导入凭据".into());
    }

    // 1. Query usage rate limits (direct wham/usage with 401 refresh, then codex app-server fallback)
    let mut usage_err: Option<UsageFetchError> = None;
    let mut usage_json: Option<Value> = None;

    match fetch_wham_usage_http(&access_token, identity.account_id.as_deref(), proxy).await {
        Ok(data) => usage_json = Some(data),
        Err(UsageFetchError::Unauthorized(msg)) => {
            if !refreshed_already && has_refresh_token_in_auth(auth_json) {
                if refresh_auth_tokens(auth_json, proxy).await.is_ok() {
                    refreshed_already = true;
                    identity = parse_identity_from_auth(auth_json);
                    access_token = access_token_from_auth(auth_json);
                    match fetch_wham_usage_http(
                        &access_token,
                        identity.account_id.as_deref(),
                        proxy,
                    )
                    .await
                    {
                        Ok(data) => usage_json = Some(data),
                        Err(e) => usage_err = Some(e),
                    }
                } else {
                    usage_err = Some(UsageFetchError::Unauthorized(msg));
                }
            } else {
                usage_err = Some(UsageFetchError::Unauthorized(msg));
            }
        }
        Err(e) => usage_err = Some(e),
    }

    if usage_json.is_none() && locate_codex_executable().is_some() {
        if let Ok(cli_data) = query_rate_limits_via_codex_cli(auth_json, proxy).await {
            identity = parse_identity_from_auth(auth_json);
            access_token = access_token_from_auth(auth_json);
            usage_json = Some(cli_data);
            usage_err = None;
        }
    }

    // 2. Query live subscription status if account_id is available
    let live_sub = if let Some(ref aid) = identity.account_id {
        if is_valid_header_value(aid) && is_valid_header_value(&access_token) {
            let mut res = fetch_live_subscription_http(&access_token, aid, proxy).await;
            if let Err((401, _)) = res {
                if !refreshed_already && has_refresh_token_in_auth(auth_json) {
                    if refresh_auth_tokens(auth_json, proxy).await.is_ok() {
                        identity = parse_identity_from_auth(auth_json);
                        access_token = access_token_from_auth(auth_json);
                        if let Some(ref aid2) = identity.account_id {
                            res = fetch_live_subscription_http(&access_token, aid2, proxy).await;
                        }
                    }
                }
            }
            Some(res)
        } else {
            None
        }
    } else {
        None
    };

    let mut extra_info = HashMap::new();
    let sub_plan = populate_subscription_extra_info(
        &mut extra_info,
        &identity,
        live_sub.as_ref(),
        previous,
    );

    if let Some(ref aid) = identity.account_id {
        extra_info.insert("account_id".into(), aid.clone());
    }
    if let Some(ref em) = identity.email {
        extra_info.insert("email".into(), em.clone());
    }

    let jwt_plan = identity.plan_type.as_deref().and_then(format_plan_label);

    if let Some(data) = usage_json {
        let parsed = parse_usage_payload(&data, sub_plan.as_deref().or(jwt_plan.as_deref()));

        if let Some(count) = parsed.reset_credits_remaining {
            extra_info.insert("reset_credits_remaining".into(), count.to_string());
        }
        if !parsed.reset_credits.is_empty() {
            if let Ok(json_str) = serde_json::to_string(&parsed.reset_credits) {
                extra_info.insert("reset_credits_json".into(), json_str);
            }
        }
        if let Some(has_c) = parsed.credits_has_credits {
            extra_info.insert(
                "credits_has_credits".into(),
                if has_c { "true" } else { "false" }.into(),
            );
        }
        if let Some(unlim) = parsed.credits_unlimited {
            extra_info.insert(
                "credits_unlimited".into(),
                if unlim { "true" } else { "false" }.into(),
            );
        }
        if let Some(ref bal) = parsed.credits_balance {
            extra_info.insert("credits_balance".into(), bal.clone());
        }

        let final_plan = sub_plan.or(parsed.plan_type).or(jwt_plan);
        if let Some(ref plan) = final_plan {
            extra_info.insert("plan_type".into(), plan.clone());
        }

        return Ok(AccountQuota {
            provider: "chatgpt".into(),
            account_id: account_id.to_string(),
            email: identity.email,
            plan_type: final_plan,
            fetched_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            windows: parsed.windows,
            extra_info,
        });
    }

    let err = usage_err.unwrap_or_else(|| UsageFetchError::Other("无法获取 ChatGPT 配额数据".into()));

    if let Some(prev) = previous {
        if has_real_quota_windows(prev) {
            let mut stale_windows = prev.windows.clone();
            for w in &mut stale_windows {
                w.stale = Some(true);
            }
            for key in [
                "reset_credits_remaining",
                "reset_credits_json",
                "credits_has_credits",
                "credits_unlimited",
                "credits_balance",
            ] {
                if let Some(v) = prev.extra_info.get(key) {
                    extra_info.insert(key.into(), v.clone());
                }
            }
            extra_info.insert("quota_summary_stale".into(), "true".into());
            extra_info.insert("quota_error_code".into(), err.code().into());
            extra_info.insert("quota_error_message".into(), err.message().into());

            let final_plan = sub_plan
                .or(jwt_plan)
                .or_else(|| prev.plan_type.clone());
            if let Some(ref plan) = final_plan {
                extra_info.insert("plan_type".into(), plan.clone());
            }

            return Ok(AccountQuota {
                provider: "chatgpt".into(),
                account_id: account_id.to_string(),
                email: identity.email.or_else(|| prev.email.clone()),
                plan_type: final_plan,
                fetched_at: prev.fetched_at.clone(),
                windows: stale_windows,
                extra_info,
            });
        }
    }

    Err(err.message().to_string())
}

pub async fn query_quota(
    auth_json: &str,
    account_id: &str,
    proxy: Option<&ProxyConfig>,
) -> Result<AccountQuota, String> {
    let mut copy = auth_json.to_string();
    query_quota_with_previous(&mut copy, account_id, proxy, None).await
}

fn format_ts_full(ts: Option<i64>) -> (Option<String>, Option<i64>, Option<String>) {
    if let Some(sec_ts) = ts {
        if let Some(dt) = DateTime::from_timestamp(sec_ts, 0) {
            let diff = dt - Utc::now();
            let sec = diff.num_seconds().max(0);
            let local_time = dt.with_timezone(&chrono::Local);
            return (
                Some(local_time.format("%Y-%m-%d %H:%M:%S").to_string()),
                Some(sec),
                Some(dt.to_rfc3339()),
            );
        }
    }
    (None, None, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    fn make_jwt(claims: Value) -> String {
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#);
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&claims).unwrap());
        format!("{}.{}.sig", header, payload)
    }

    #[test]
    fn test_parse_identity_from_auth_and_workspace_precedence() {
        let id_tok = make_jwt(json!({
            "email": "user@example.com",
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "personal-acct",
                "chatgpt_plan_type": "plus",
                "chatgpt_subscription_active_until": "2026-12-20T12:00:00Z",
                "chatgpt_subscription_last_checked": "2026-12-01T12:00:00Z"
            }
        }));
        let auth_json = json!({
            "tokens": {
                "account_id": "workspace-team-1",
                "id_token": id_tok,
                "access_token": "eyTestAccessToken"
            }
        })
        .to_string();

        let id = parse_identity_from_auth(&auth_json);
        assert_eq!(id.email.as_deref(), Some("user@example.com"));
        assert_eq!(id.selected_account_id.as_deref(), Some("workspace-team-1"));
        assert_eq!(id.token_account_id.as_deref(), Some("personal-acct"));
        assert_eq!(id.account_id.as_deref(), Some("workspace-team-1"));
        assert_eq!(id.plan_type.as_deref(), Some("plus"));

        // Personal historical subscription snapshot must NOT leak to workspace-team-1
        let mut extra = HashMap::new();
        populate_subscription_extra_info(&mut extra, &id, None, None);
        assert!(extra.get("subscription_expires_at").is_none());
    }

    #[test]
    fn test_normalize_auth_json_variants() {
        let id_tok = make_jwt(json!({
            "email": "alice@example.com",
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "acct-alice",
                "chatgpt_plan_type": "pro"
            }
        }));

        // 1. Flat camelCase JSON with markdown fences
        let flat = format!(
            "```json\n{{\n  \"accessToken\": \"acc_123\",\n  \"idToken\": \"{}\",\n  \"refreshToken\": \"rt_123\"\n}}\n```",
            id_tok
        );
        let norm = normalize_auth_json_input(&flat).unwrap();
        assert!(!norm.needs_refresh_only);
        let parsed = parse_identity_from_auth(&norm.auth_json);
        assert_eq!(parsed.email.as_deref(), Some("alice@example.com"));
        assert_eq!(parsed.account_id.as_deref(), Some("acct-alice"));
        assert_eq!(parsed.plan_type.as_deref(), Some("pro"));

        // 2. API key only must be rejected cleanly
        let api_only = r#"{"OPENAI_API_KEY": "sk-proj-123", "tokens": null}"#;
        assert!(normalize_auth_json_input(api_only).is_err());

        // 3. Raw refresh token accepted and marked needs_refresh_only
        let raw_rt = normalize_auth_json_input("rt_abc123").unwrap();
        assert!(raw_rt.needs_refresh_only);

        // 4. Empty or arbitrary JSON rejected
        assert!(normalize_auth_json_input("{}").is_err());
        assert!(normalize_auth_json_input(r#"{"foo":"bar"}"#).is_err());
    }

    #[test]
    fn test_is_matching_account_isolates_workspaces() {
        let p_personal = AccountProfile {
            id: "1".into(),
            provider: "chatgpt".into(),
            name: "personal".into(),
            email: Some("dev@example.com".into()),
            account_id: Some("org-personal".into()),
            plan_type: Some("Plus".into()),
            created_at: "".into(),
            last_used_at: None,
            is_active: true,
            quota: None,
        };
        let id_team = DecodedJwtIdentity {
            email: Some("DEV@EXAMPLE.COM".into()),
            account_id: Some("org-team".into()),
            ..Default::default()
        };
        assert!(!is_matching_account(&p_personal, &id_team));

        let id_personal = DecodedJwtIdentity {
            email: Some("DEV@EXAMPLE.COM".into()),
            account_id: Some("org-personal".into()),
            ..Default::default()
        };
        assert!(is_matching_account(&p_personal, &id_personal));
    }

    #[test]
    fn test_parse_usage_payload_classifies_windows_by_duration_and_clamps() {
        // Put weekly (10080 mins) in primary and 5h (300 mins) in secondary to ensure duration-based classification
        let payload = json!({
            "rateLimitsByLimitId": {
                "codex": {
                    "primary": {
                        "usedPercent": 125.0,
                        "windowDurationMins": 10080,
                        "resetsAt": 1750400000
                    },
                    "secondary": {
                        "usedPercent": -5.0,
                        "windowDurationMins": 300,
                        "resetsAt": 1750000000
                    },
                    "planType": "team"
                }
            },
            "rateLimitResetCredits": {
                "availableCount": 2,
                "credits": [
                    { "id": "cred-1", "status": "available", "resetType": "codexRateLimits", "expiresAt": 1750500000 }
                ]
            }
        });

        let parsed = parse_usage_payload(&payload, None);
        assert_eq!(parsed.plan_type.as_deref(), Some("Team"));
        assert_eq!(parsed.windows.len(), 2);
        assert_eq!(parsed.windows[0].window_key.as_deref(), Some("chatgpt:5h"));
        assert_eq!(parsed.windows[0].remaining_percent, Some(100.0));
        assert_eq!(parsed.windows[0].used_percent, Some(0.0));
        assert_eq!(parsed.windows[1].window_key.as_deref(), Some("chatgpt:weekly"));
        assert_eq!(parsed.windows[1].remaining_percent, Some(0.0));
        assert_eq!(parsed.windows[1].used_percent, Some(100.0));
        assert_eq!(parsed.reset_credits_remaining, Some(2));
        assert_eq!(parsed.reset_credits.len(), 1);
    }

    #[test]
    fn test_should_retry_without_model_catalog_matches_stderr_reasons() {
        assert!(should_retry_without_model_catalog(
            "codex app-server 连接意外关闭: failed to parse model_catalog_json"
        ));
        assert!(should_retry_without_model_catalog(
            "codex app-server 连接意外关闭: unknown field `visibility`"
        ));
        assert!(should_retry_without_model_catalog(
            "codex app-server 连接意外关闭: model catalog must contain at least one model"
        ));
        assert!(!should_retry_without_model_catalog("codex app-server 响应超时"));
    }

    #[test]
    fn test_read_auth_json_from_path_enforces_size_limit_and_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let auth_path = dir.path().join("auth.json");

        // Missing file
        assert!(read_auth_json_from_path(&auth_path).is_err());

        // Directory rejected
        assert!(read_auth_json_from_path(dir.path()).is_err());

        // Valid write + read roundtrip + atomic overwrite
        let payload1 = r#"{"tokens":{"access_token":"tok_1"}}"#;
        write_auth_json_to_path(&auth_path, payload1).unwrap();
        assert_eq!(read_auth_json_from_path(&auth_path).unwrap(), payload1);

        let payload2 = r#"{"tokens":{"access_token":"tok_2"}}"#;
        write_auth_json_to_path(&auth_path, payload2).unwrap();
        assert_eq!(read_auth_json_from_path(&auth_path).unwrap(), payload2);

        // Oversized (> 1 MiB) rejected before full read
        let oversized = vec![b'a'; MAX_CREDENTIAL_BYTES + 1];
        std::fs::write(&auth_path, oversized).unwrap();
        let err = read_auth_json_from_path(&auth_path).unwrap_err();
        assert!(err.contains("1 MiB"), "unexpected error: {}", err);
    }

    async fn spawn_mock_http_server(raw_response: Vec<u8>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = socket.read(&mut req_buf).await;
                let _ = socket.write_all(&raw_response).await;
                let _ = socket.shutdown().await;
            }
        });
        format!("http://{}", addr)
    }

    #[tokio::test]
    async fn test_shared_client_blocks_redirects_and_bounded_reader_enforces_limit() {
        let client = shared_chatgpt_http_client(None, 10).unwrap();

        // 1. 302 redirect must NOT be followed
        let redirect_url = spawn_mock_http_server(
            b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/never\r\nContent-Length: 0\r\n\r\n"
                .to_vec(),
        )
        .await;
        let resp = client.get(&redirect_url).send().await.unwrap();
        assert!(resp.status().is_redirection());
        assert_eq!(resp.status().as_u16(), 302);

        // 2. Content-Length exceeding max_bytes rejected immediately
        let cl_oversized_url = spawn_mock_http_server(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2048\r\n\r\nhello".to_vec(),
        )
        .await;
        let resp = client.get(&cl_oversized_url).send().await.unwrap();
        assert!(matches!(
            read_bounded_response_text(resp, 64).await,
            Err(BoundedReadError::TooLarge)
        ));

        // 3. Chunked response exceeding max_bytes rejected during streaming
        let chunked_oversized_url = spawn_mock_http_server(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n20\r\n0123456789abcdef0123456789abcdef\r\n20\r\n0123456789abcdef0123456789abcdef\r\n0\r\n\r\n"
                .to_vec(),
        )
        .await;
        let resp = client.get(&chunked_oversized_url).send().await.unwrap();
        assert!(matches!(
            read_bounded_response_text(resp, 32).await,
            Err(BoundedReadError::TooLarge)
        ));

        // 4. Valid UTF-8 response within limit succeeds
        let ok_url = spawn_mock_http_server(
            b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n{\"ok\":true}\n ".to_vec(),
        )
        .await;
        let resp = client.get(&ok_url).send().await.unwrap();
        let text = read_bounded_response_text(resp, 64).await.unwrap();
        assert_eq!(text, "{\"ok\":true}\n ");
    }
}
