use super::models::{AccountQuota, QuotaWindow};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

const API_BASE: &str = "https://api.anthropic.com";
const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];
pub(crate) const AUTH_KEYS: &[&str] = &["oauth:tokenCache", "oauth:tokenCacheV2", "lastKnownAccountUuid"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct JournalSettleError {
    pub(crate) applied: bool,
    pub(crate) settings_changed: bool,
    pub(crate) message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenCacheError {
    SignedOut,
    Expired { expired_at_ms: i64 },
    Other(String),
}

impl TokenCacheError {
    fn into_message(self) -> String {
        match self {
            TokenCacheError::SignedOut => {
                "Claude 账号已退出登录（缓存中未找到该账号的令牌），请重新添加账号。".into()
            }
            TokenCacheError::Expired { expired_at_ms } => {
                if expired_at_ms > 0 {
                    let ts = DateTime::from_timestamp_millis(expired_at_ms)
                        .map(|dt| dt.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string())
                        .unwrap_or_else(|| expired_at_ms.to_string());
                    format!(
                        "该账号保存的登录令牌已过期（{}），并非已退出登录，切换到该账号并启动 Claude 后会自动续期。",
                        ts
                    )
                } else {
                    "该账号保存的登录令牌已过期（时间未知），并非已退出登录，切换到该账号并启动 Claude 后会自动续期。".into()
                }
            }
            TokenCacheError::Other(msg) => msg,
        }
    }
}

pub(crate) struct ClaudeSnapshot {
    tempdir: tempfile::TempDir,
    entries: Vec<(PathBuf, Option<PathBuf>)>,
}

impl ClaudeSnapshot {
    /// Restores every snapshotted file, continuing even if one fails so as much state as possible is recovered.
    /// On partial failure, preserves the backup directory on disk (with a manifest.txt mapping) and returns its path.
    pub(crate) fn restore_or_keep(self) -> Result<(), (String, PathBuf)> {
        let mut failed = Vec::new();
        for (orig, backup) in &self.entries {
            match backup {
                Some(bak) => {
                    if let Err(e) = super::retry_io_on_windows_sharing_violation(|| {
                        std::fs::copy(bak, orig).map(|_| ())
                    }) {
                        failed.push(format!("{}: {}", orig.display(), e));
                    }
                }
                None => {
                    match super::retry_io_on_windows_sharing_violation(|| std::fs::remove_file(orig)) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => failed.push(format!("{}: {}", orig.display(), e)),
                    }
                }
            }
        }
        if !failed.is_empty() {
            let mut manifest = String::new();
            for (orig, backup) in &self.entries {
                match backup {
                    Some(bak) => {
                        let name = bak.file_name().and_then(|n| n.to_str()).unwrap_or("?");
                        manifest.push_str(&format!("{} -> {}\n", name, orig.display()));
                    }
                    None => {
                        manifest.push_str(&format!("(absent) -> {}\n", orig.display()));
                    }
                }
            }
            let _ = std::fs::write(self.tempdir.path().join("manifest.txt"), manifest);
            let kept_dir = self.tempdir.keep();
            return Err((failed.join("; "), kept_dir));
        }
        Ok(())
    }
}

fn strip_utf8_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(UTF8_BOM).unwrap_or(bytes)
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = super::crypto::sha256(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn journal_path(claude_dir: &Path) -> PathBuf {
    claude_dir.join("config.json.journal")
}

pub(crate) fn read_config_json(claude_dir: &Path) -> Result<Value, String> {
    let cfg_path = claude_dir.join("config.json");
    let raw = std::fs::read(&cfg_path)
        .map_err(|e| format!("Failed to read {}: {}", cfg_path.display(), e))?;
    let trimmed = strip_utf8_bom(&raw);
    serde_json::from_slice::<Value>(trimmed)
        .map_err(|e| format!("Failed to parse {}: {}", cfg_path.display(), e))
}

pub(crate) fn write_file_atomic(target: &Path, data: &[u8]) -> Result<(), String> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let prefix = target
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| format!(".{}.", n))
        .unwrap_or_else(|| ".tmp.".to_string());
    let mut temp = tempfile::Builder::new()
        .prefix(&prefix)
        .suffix(".tmp")
        .tempfile_in(parent)
        .map_err(|e| format!("Failed to create temp file in {}: {}", parent.display(), e))?;
    temp.write_all(data)
        .map_err(|e| format!("Failed to write temp file: {}", e))?;
    temp.as_file()
        .sync_all()
        .map_err(|e| format!("Failed to sync temp file: {}", e))?;

    let mut pending = temp;
    let mut attempt = 0u64;
    loop {
        match pending.persist(target) {
            Ok(_) => return Ok(()),
            Err(pe)
                if super::is_windows_sharing_violation(&pe.error)
                    && attempt + 1 < super::WINDOWS_SHARING_RETRY_ATTEMPTS =>
            {
                pending = pe.file;
                std::thread::sleep(super::windows_sharing_retry_delay(attempt));
                attempt += 1;
            }
            Err(pe) => {
                return Err(format!("Failed to replace {}: {}", target.display(), pe.error));
            }
        }
    }
}

fn known_journal(j: &[u8]) -> bool {
    let Some(nl) = j.iter().position(|&b| b == b'\n') else {
        return false;
    };
    let Ok(head) = std::str::from_utf8(&j[..nl]) else {
        return false;
    };
    let fields: Vec<&str> = head.split(' ').collect();
    if fields.len() < 2 || !is_sha256_hex(fields[0]) {
        return false;
    }
    fields[1..]
        .iter()
        .all(|&f| f == "-" || f == "." || is_sha256_hex(f))
}

fn journal_fits<'a>(j: &'a [u8], cfg: Option<&[u8]>) -> Option<&'a [u8]> {
    let nl = j.iter().position(|&b| b == b'\n')?;
    let head = std::str::from_utf8(&j[..nl]).ok()?;
    let data = &j[nl + 1..];
    let fields: Vec<&str> = head.split(' ').collect();
    if fields.len() < 2 || !fields[0].eq_ignore_ascii_case(&sha256_hex(data)) {
        return None;
    }
    if serde_json::from_slice::<Value>(strip_utf8_bom(data)).is_err() {
        return None;
    }
    let cur = match cfg {
        Some(c) => sha256_hex(c),
        None => "-".to_string(),
    };
    if fields[1..].iter().any(|&f| f.eq_ignore_ascii_case(&cur)) {
        Some(data)
    } else {
        None
    }
}

fn same_file_opt(path: &Path, expected: Option<&[u8]>) -> bool {
    match (std::fs::read(path), expected) {
        (Err(e), None) if e.kind() == std::io::ErrorKind::NotFound => true,
        (Ok(now), Some(exp)) => now.as_slice() == exp,
        _ => false,
    }
}

fn settings_changed_error(applied: bool) -> JournalSettleError {
    JournalSettleError {
        applied,
        settings_changed: true,
        message: "操作期间检测到 Claude 重新启动或配置文件被外部修改，已中止操作，请稍后重试。".into(),
    }
}

#[cfg(test)]
pub(crate) fn settle_journal(claude_dir: &Path) -> Result<bool, JournalSettleError> {
    settle_journal_with_guard(claude_dir, || true)
}

/// Applies a leftover `config.json.journal` when it matches the current `config.json`,
/// or removes a torn/stale journal. Returns `Err` without modifying anything if the
/// journal header is an unknown format, or if `is_closed()` becomes false / files change.
pub(crate) fn settle_journal_with_guard(
    claude_dir: &Path,
    is_closed: impl Fn() -> bool,
) -> Result<bool, JournalSettleError> {
    let j_path = journal_path(claude_dir);
    let j = match std::fs::read(&j_path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(JournalSettleError {
                applied: false,
                settings_changed: false,
                message: format!("Failed to read {}: {}", j_path.display(), e),
            });
        }
    };

    let cfg_path = claude_dir.join("config.json");
    let cfg = match std::fs::read(&cfg_path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(JournalSettleError {
                applied: false,
                settings_changed: false,
                message: format!("Failed to read {}: {}", cfg_path.display(), e),
            });
        }
    };

    let torn = !j.contains(&b'\n');
    if !torn && !known_journal(&j) {
        return Err(JournalSettleError {
            applied: false,
            settings_changed: false,
            message: "Claude 的设置日志（config.json.journal）不是当前支持的格式，已中止操作且未改动任何文件。请先启动 Claude 让其自行应用后再重试，或更新本程序。".into(),
        });
    }

    let as_read = |expected_cfg: Option<&[u8]>| {
        is_closed() && same_file_opt(&j_path, Some(&j)) && same_file_opt(&cfg_path, expected_cfg)
    };

    let fit_data = journal_fits(&j, cfg.as_deref());
    if !as_read(cfg.as_deref()) {
        return Err(settings_changed_error(false));
    }

    let mut applied = false;
    if let Some(data) = fit_data {
        write_file_atomic(&cfg_path, data).map_err(|message| JournalSettleError {
            applied: false,
            settings_changed: false,
            message,
        })?;
        applied = true;
        if !as_read(Some(data)) {
            return Err(settings_changed_error(true));
        }
    }

    match super::retry_io_on_windows_sharing_violation(|| std::fs::remove_file(&j_path)) {
        Ok(()) => Ok(applied),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(applied),
        Err(e) => Err(JournalSettleError {
            applied,
            settings_changed: false,
            message: format!("Failed to remove {}: {}", j_path.display(), e),
        }),
    }
}

fn journal_keys(claude_dir: &Path) -> Result<Vec<String>, String> {
    let j_path = journal_path(claude_dir);
    let j = match std::fs::read(&j_path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("Failed to read {}: {}", j_path.display(), e)),
    };
    let Some(nl) = j.iter().position(|&b| b == b'\n') else {
        return Ok(Vec::new());
    };
    let data = strip_utf8_bom(&j[nl + 1..]);
    let Ok(saved) = serde_json::from_slice::<Map<String, Value>>(data) else {
        return Ok(Vec::new());
    };
    let mut keys: Vec<String> = saved.into_iter().map(|(k, _)| k).collect();
    keys.sort();
    Ok(keys)
}

fn find_unknown_sign_in_keys(claude_dir: &Path, ignore_read_errors: bool) -> Result<Vec<String>, String> {
    let mut unknown = Vec::new();
    let mut collect = |keys: Vec<String>| {
        for k in keys {
            if k.starts_with("oauth:tokenCache")
                && !AUTH_KEYS.contains(&k.as_str())
                && !unknown.contains(&k)
            {
                unknown.push(k);
            }
        }
    };

    let cfg_path = claude_dir.join("config.json");
    match std::fs::read(&cfg_path) {
        Ok(raw) => {
            let trimmed = strip_utf8_bom(&raw);
            if !trimmed.iter().all(|b| b.is_ascii_whitespace()) {
                match serde_json::from_slice::<Value>(trimmed) {
                    Ok(val) => {
                        if let Some(obj) = val.as_object() {
                            collect(obj.keys().cloned().collect());
                        }
                    }
                    Err(e) if !ignore_read_errors => {
                        return Err(format!("Failed to parse {}: {}", cfg_path.display(), e));
                    }
                    Err(_) => {}
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) if !ignore_read_errors => {
            return Err(format!("Failed to read {}: {}", cfg_path.display(), e));
        }
        Err(_) => {}
    }

    match journal_keys(claude_dir) {
        Ok(keys) => collect(keys),
        Err(e) if !ignore_read_errors => return Err(e),
        Err(_) => {}
    }

    unknown.sort();
    Ok(unknown)
}

fn format_unknown_sign_in_error(unknown: &[String]) -> String {
    format!(
        "检测到不支持的 Claude 登录凭据格式（{}），为避免损坏登录态已中止操作，请更新本程序。",
        unknown.join(", ")
    )
}

pub(crate) fn check_sign_in_keys(claude_dir: &Path) -> Result<(), String> {
    let unknown = find_unknown_sign_in_keys(claude_dir, false)?;
    if !unknown.is_empty() {
        return Err(format_unknown_sign_in_error(&unknown));
    }
    Ok(())
}

/// Checks for unknown `oauth:tokenCache*` keys while Claude may still be running.
/// Transient read/parse errors are ignored until the post-quit check.
pub(crate) fn check_sign_in_keys_before_quit(claude_dir: &Path) -> Result<(), String> {
    let unknown = find_unknown_sign_in_keys(claude_dir, true)?;
    if !unknown.is_empty() {
        return Err(format_unknown_sign_in_error(&unknown));
    }
    Ok(())
}

fn snapshot_backup_name(idx: usize, claude_dir: &Path, path: &Path) -> String {
    let rel = path
        .strip_prefix(claude_dir)
        .unwrap_or(path)
        .to_string_lossy()
        .replace(['\\', '/', ':'], "_");
    format!("{}_{}", idx, rel)
}

pub(crate) fn snapshot_live_files(claude_dir: &Path) -> Result<ClaudeSnapshot, String> {
    let tempdir = tempfile::Builder::new()
        .prefix("claude-switch-backup-")
        .tempdir()
        .map_err(|e| format!("Failed to create Claude backup directory: {}", e))?;

    let mut targets = vec![claude_dir.join("config.json"), journal_path(claude_dir)];
    for base in [claude_dir.join("Network"), claude_dir.to_path_buf()] {
        if base.is_dir() {
            for fname in super::COOKIE_FILES {
                let p = base.join(fname);
                if !targets.contains(&p) {
                    targets.push(p);
                }
            }
        }
    }

    let mut entries = Vec::with_capacity(targets.len());
    for (idx, path) in targets.into_iter().enumerate() {
        if path.is_file() {
            let dest = tempdir.path().join(snapshot_backup_name(idx, claude_dir, &path));
            super::retry_io_on_windows_sharing_violation(|| std::fs::copy(&path, &dest).map(|_| ()))
                .map_err(|e| format!("Failed to backup {}: {}", path.display(), e))?;
            entries.push((path, Some(dest)));
        } else {
            entries.push((path, None));
        }
    }

    Ok(ClaudeSnapshot { tempdir, entries })
}

pub fn find_all_claude_data_dirs() -> Vec<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();

    #[cfg(target_os = "windows")]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            let local_p = Path::new(&local);
            // 1. Check %LOCALAPPDATA%\Claude-Data\*
            let claude_data = local_p.join("Claude-Data");
            if let Ok(entries) = std::fs::read_dir(&claude_data) {
                for e in entries.flatten() {
                    candidates.push(e.path());
                }
            }

            // 2. Check Store packages: %LOCALAPPDATA%\Packages\Claude_*\LocalCache\Roaming\Claude
            let packages = local_p.join("Packages");
            if let Ok(entries) = std::fs::read_dir(&packages) {
                for e in entries.flatten() {
                    let fname = e.file_name().to_string_lossy().to_string();
                    if fname.to_lowercase().starts_with("claude_") {
                        let c = e.path().join("LocalCache").join("Roaming").join("Claude");
                        candidates.push(c);
                    }
                }
            }
        }

        if let Ok(appdata) = std::env::var("APPDATA") {
            candidates.push(Path::new(&appdata).join("Claude"));
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = dirs::home_dir() {
            candidates.push(home.join("Library/Application Support/Claude"));
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(config_dir) = dirs::config_dir() {
            candidates.push(config_dir.join("Claude"));
            candidates.push(config_dir.join("claude-desktop"));
        }
        if let Some(home) = dirs::home_dir() {
            candidates.push(home.join(".config").join("Claude"));
            candidates.push(home.join(".config").join("claude-desktop"));
        }
    }

    let mut unique = Vec::new();
    for dir in candidates {
        if dir.is_dir() && !unique.contains(&dir) {
            unique.push(dir);
        }
    }
    unique
}

pub fn find_claude_data_dir() -> Option<PathBuf> {
    let candidates = find_all_claude_data_dirs();

    // Pick candidate with newest config.json
    let mut best: Option<PathBuf> = None;
    let mut newest_time = std::time::SystemTime::UNIX_EPOCH;

    for dir in candidates {
        let cfg = dir.join("config.json");
        if let Ok(meta) = std::fs::metadata(&cfg) {
            if let Ok(mod_time) = meta.modified() {
                if mod_time >= newest_time {
                    newest_time = mod_time;
                    best = Some(dir);
                }
            }
        }
    }

    best
}

fn clear_claude_dir_collect(
    claude_dir: &Path,
    cleared: &mut Vec<String>,
    failures: &mut Vec<String>,
) {
    // Validate unknown sign-in keys before settling journal so no files are mutated on rejection.
    if let Err(e) = check_sign_in_keys(claude_dir) {
        failures.push(e);
        return;
    }

    let snapshot = match snapshot_live_files(claude_dir) {
        Ok(s) => s,
        Err(e) => {
            failures.push(e);
            return;
        }
    };

    let journal_applied = match settle_journal_with_guard(claude_dir, || true) {
        Ok(applied) => applied,
        Err(e) => {
            let mut msg = e.message;
            if e.applied && !e.settings_changed {
                if let Err((re, kept)) = snapshot.restore_or_keep() {
                    msg = format!("{}；且回滚失败（{}），备份已保留在 {}", msg, re, kept.display());
                }
            }
            failures.push(msg);
            return;
        }
    };

    let cfg_path = claude_dir.join("config.json");
    let cfg_err: Option<String> = if cfg_path.is_file() {
        match std::fs::read(&cfg_path) {
            Err(e) => Some(format!("Failed to read {}: {}", cfg_path.display(), e)),
            Ok(raw) if !strip_utf8_bom(&raw).iter().all(|b| b.is_ascii_whitespace()) => {
                match serde_json::from_slice::<Value>(strip_utf8_bom(&raw)) {
                    Err(e) => Some(format!("Failed to parse {}: {}", cfg_path.display(), e)),
                    Ok(mut val) => {
                        let mut removed_any = false;
                        if let Some(obj) = val.as_object_mut() {
                            for key in AUTH_KEYS {
                                if obj.remove(*key).is_some() {
                                    removed_any = true;
                                }
                            }
                        }
                        if removed_any {
                            match serde_json::to_string_pretty(&val) {
                                Err(e) => Some(e.to_string()),
                                Ok(cleaned) => match write_file_atomic(&cfg_path, cleaned.as_bytes()) {
                                    Ok(()) => {
                                        cleared.push(format!("{} (auth keys)", cfg_path.display()));
                                        None
                                    }
                                    Err(e) => Some(e),
                                },
                            }
                        } else {
                            None
                        }
                    }
                }
            }
            Ok(_) => None,
        }
    } else {
        None
    };

    if let Some(mut msg) = cfg_err {
        if journal_applied {
            if let Err((re, kept)) = snapshot.restore_or_keep() {
                msg = format!("{}；且回滚失败（{}），备份已保留在 {}", msg, re, kept.display());
            }
        }
        failures.push(msg);
        return;
    }

    super::remove_chromium_cookie_files_strict(claude_dir, cleared, failures);
}

#[cfg(test)]
pub(crate) fn clear_claude_login_state_in_dir(claude_dir: &Path) -> Result<Vec<String>, String> {
    let mut cleared = Vec::new();
    let mut failures = Vec::new();
    clear_claude_dir_collect(claude_dir, &mut cleared, &mut failures);
    super::finalize_clear_result(cleared, failures)
}

pub fn clear_live_credentials() -> Result<Vec<String>, String> {
    let dirs_list = find_all_claude_data_dirs();
    if dirs_list.is_empty() {
        return Ok(Vec::new());
    }

    let mut cleared = Vec::new();
    let mut failures = Vec::new();
    for dir in dirs_list {
        clear_claude_dir_collect(&dir, &mut cleared, &mut failures);
    }
    super::finalize_clear_result(cleared, failures)
}

pub fn get_claude_cookie_files(claude_dir: &Path) -> Vec<PathBuf> {
    let mut base = claude_dir.to_path_buf();
    let net = claude_dir.join("Network");
    if net.is_dir() {
        base = net;
    }
    super::COOKIE_FILES.iter().map(|f| base.join(f)).collect()
}

#[allow(unused_variables)]
pub fn load_claude_app_key(claude_dir: &Path) -> Result<Vec<u8>, String> {
    #[cfg(target_os = "windows")]
    {
        use base64::Engine;
        let local_state_path = claude_dir.join("Local State");
        if !local_state_path.is_file() {
            return Err("Claude Local State file not found".into());
        }

        let content = std::fs::read_to_string(&local_state_path)
            .map_err(|e| format!("Failed to read Local State: {}", e))?;
        let val: Value = serde_json::from_str(&content)
            .map_err(|e| format!("Failed to parse Local State JSON: {}", e))?;

        let b64_key = val
            .get("os_crypt")
            .and_then(|o| o.get("encrypted_key"))
            .and_then(|k| k.as_str())
            .ok_or_else(|| "No os_crypt.encrypted_key in Local State".to_string())?;

        let raw_blob = base64::engine::general_purpose::STANDARD
            .decode(b64_key)
            .map_err(|e| format!("Base64 decode failed for encrypted_key: {}", e))?;

        if raw_blob.len() < 5 || &raw_blob[..5] != b"DPAPI" {
            return Err("Expected DPAPI prefix in encrypted_key".into());
        }

        super::crypto::dpapi::unprotect_data(&raw_blob[5..])
    }

    #[cfg(not(target_os = "windows"))]
    {
        Err("Key extraction currently implemented for Windows".into())
    }
}

fn pick_access_token_from_cache(
    cache: &HashMap<String, Value>,
    target_account_id: Option<&str>,
    now_ms: i64,
) -> Result<String, TokenCacheError> {
    let mut best_token = String::new();
    let mut best_exp = i64::MIN;

    for (k, v) in cache {
        if let Some(target_id) = target_account_id {
            if !target_id.is_empty() && !k.contains(target_id) {
                continue;
            }
        }
        if !k.contains("user:profile") && !k.contains("user:inference") {
            continue;
        }

        let token = v.get("token").and_then(|t| t.as_str()).unwrap_or("");
        if token.is_empty() {
            continue;
        }
        let exp = v.get("expiresAt").and_then(|e| e.as_i64()).unwrap_or(0);

        if exp > best_exp {
            best_token = token.to_string();
            best_exp = exp;
        }
    }

    if best_token.is_empty() {
        Err(TokenCacheError::SignedOut)
    } else if best_exp <= now_ms {
        Err(TokenCacheError::Expired {
            expired_at_ms: best_exp,
        })
    } else {
        Ok(best_token)
    }
}

fn resolve_access_token_from_cache(
    cache: &HashMap<String, Value>,
    target_account_id: Option<&str>,
    now_ms: i64,
) -> Result<String, TokenCacheError> {
    match pick_access_token_from_cache(cache, target_account_id, now_ms) {
        Ok(tok) => Ok(tok),
        Err(TokenCacheError::SignedOut) if target_account_id.is_some_and(|id| !id.is_empty()) => {
            // Only fall back to an unscoped lookup when no entry matched target_account_id at all.
            // Never fall back on Expired, which would risk returning another account's unexpired token.
            pick_access_token_from_cache(cache, None, now_ms)
        }
        Err(e) => Err(e),
    }
}

fn decode_token_cache(
    claude_dir: &Path,
    token_cache_v2_b64: &str,
) -> Result<HashMap<String, Value>, TokenCacheError> {
    use base64::Engine;
    let key = load_claude_app_key(claude_dir).map_err(TokenCacheError::Other)?;
    let encrypted_bytes = base64::engine::general_purpose::STANDARD
        .decode(token_cache_v2_b64)
        .map_err(|e| TokenCacheError::Other(format!("Base64 decode error for tokenCache: {}", e)))?;

    let decrypted =
        super::crypto::decrypt_chromium_v10(&key, &encrypted_bytes).map_err(TokenCacheError::Other)?;
    serde_json::from_slice(&decrypted)
        .map_err(|e| TokenCacheError::Other(format!("Failed to parse decrypted tokenCache JSON: {}", e)))
}

pub fn extract_access_token_from_token_cache(
    claude_dir: &Path,
    token_cache_v2_b64: &str,
    target_account_id: Option<&str>,
) -> Result<String, String> {
    let cache = decode_token_cache(claude_dir, token_cache_v2_b64)
        .map_err(TokenCacheError::into_message)?;
    pick_access_token_from_cache(&cache, target_account_id, Utc::now().timestamp_millis())
        .map_err(TokenCacheError::into_message)
}

#[derive(Debug, Deserialize)]
struct ClaudeProfileResponse {
    account: Option<ClaudeAccountInfo>,
    organization: Option<ClaudeOrgInfo>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct ClaudeAccountInfo {
    uuid: Option<String>,
    display_name: Option<String>,
    email: Option<String>,
    has_claude_max: Option<bool>,
    has_claude_pro: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct ClaudeOrgInfo {
    organization_type: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ClaudeUsageResponse {
    five_hour: Option<ClaudeUsageWindow>,
    seven_day: Option<ClaudeUsageWindow>,
}

#[derive(Debug, Deserialize)]
struct ClaudeUsageWindow {
    utilization: Option<f64>,
    resets_at: Option<Value>,
}

const CLAUDE_OAUTH_CLIENT_ID: &str = "9d1c250a-e61b-44d9-88ed-5944d1962f5e";
const CLAUDE_OAUTH_TOKEN_URL: &str = "https://console.anthropic.com/v1/oauth/token";

pub fn encode_token_cache_v2(
    claude_dir: &Path,
    access_token: &str,
    expires_at_ms: i64,
    account_uuid: Option<&str>,
) -> Result<String, String> {
    use base64::Engine;
    let key = load_claude_app_key(claude_dir)?;
    let uuid_part = account_uuid.unwrap_or("default");
    let cache_json = serde_json::json!({
        format!("{}:user:profile", uuid_part): {
            "token": access_token,
            "expiresAt": expires_at_ms
        },
        format!("{}:user:inference", uuid_part): {
            "token": access_token,
            "expiresAt": expires_at_ms
        }
    });
    let pt_bytes = serde_json::to_vec(&cache_json).map_err(|e| e.to_string())?;
    let encrypted = super::crypto::encrypt_chromium_v10(&key, &pt_bytes)?;
    Ok(base64::engine::general_purpose::STANDARD.encode(encrypted))
}

async fn refresh_claude_oauth_token(
    refresh_token: &str,
    proxy: Option<&crate::core::models::ProxyConfig>,
) -> Result<(String, Option<String>, i64), String> {
    let client = super::build_http_client(proxy, 15);
    let body = serde_json::json!({
        "grant_type": "refresh_token",
        "client_id": CLAUDE_OAUTH_CLIENT_ID,
        "refresh_token": refresh_token,
    });

    let resp = client
        .post(CLAUDE_OAUTH_TOKEN_URL)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("Claude token refresh request failed: {}", e))?;

    if !resp.status().is_success() {
        let err_text = resp.text().await.unwrap_or_default();
        return Err(format!("Claude token refresh failed: {}", err_text));
    }

    let data: Value = resp
        .json()
        .await
        .map_err(|e| format!("Invalid JSON in Claude token refresh response: {}", e))?;

    let new_access = data
        .get("access_token")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Claude refresh response missing access_token".to_string())?
        .to_string();
    let new_refresh = data
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let expires_in = data.get("expires_in").and_then(|v| v.as_i64()).unwrap_or(28800);
    let expires_at_ms = (Utc::now() + chrono::Duration::seconds(expires_in)).timestamp_millis();

    Ok((new_access, new_refresh, expires_at_ms))
}

pub async fn query_quota(
    claude_dir: &Path,
    auth_config_json: &str,
    account_id: &str,
    proxy: Option<&crate::core::models::ProxyConfig>,
) -> Result<AccountQuota, String> {
    let mut auth_val: Value = serde_json::from_str(auth_config_json)
        .map_err(|e| format!("Failed to parse Claude auth config: {}", e))?;

    let uuid_val = auth_val
        .get("lastKnownAccountUuid")
        .and_then(|v| v.as_str())
        .unwrap_or(account_id)
        .to_string();

    let mut oauth_access = auth_val
        .get("oauth_access_token")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let oauth_refresh = auth_val
        .get("oauth_refresh_token")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut oauth_expires_at = auth_val
        .get("oauth_expires_at")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);

    let now_ms = Utc::now().timestamp_millis();
    // Proactively refresh if OAuth token is expired or within 3 minutes of expiry
    if !oauth_refresh.is_empty() && (oauth_access.is_empty() || (oauth_expires_at > 0 && now_ms + 180_000 >= oauth_expires_at)) {
        if let Ok((new_at, new_rt_opt, new_exp_ms)) = refresh_claude_oauth_token(&oauth_refresh, proxy).await {
            oauth_access = new_at.clone();
            oauth_expires_at = new_exp_ms;
            if let Some(obj) = auth_val.as_object_mut() {
                obj.insert("oauth_access_token".to_string(), Value::String(new_at.clone()));
                if let Some(new_rt) = new_rt_opt {
                    obj.insert("oauth_refresh_token".to_string(), Value::String(new_rt));
                }
                obj.insert("oauth_expires_at".to_string(), Value::Number(new_exp_ms.into()));
                if let Ok(encoded_v2) = encode_token_cache_v2(claude_dir, &new_at, new_exp_ms, Some(&uuid_val)) {
                    obj.insert("oauth:tokenCacheV2".to_string(), Value::String(encoded_v2));
                } else {
                    obj.insert("oauth:tokenCacheV2".to_string(), Value::String(new_at));
                }
            }
            if let Ok(updated_str) = serde_json::to_string_pretty(&auth_val) {
                let _ = super::storage::save_account_data("claude", account_id, "config_auth.json", updated_str.as_bytes());
            }
        }
    }

    let token_cache_v2 = auth_val
        .get("oauth:tokenCacheV2")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let oauth_access_unexpired = !oauth_access.is_empty() && (oauth_expires_at == 0 || now_ms < oauth_expires_at);

    let access_token = if oauth_access_unexpired {
        oauth_access.trim_start_matches("Bearer ").trim().to_string()
    } else if token_cache_v2.starts_with("sk-ant-") || token_cache_v2.starts_with("Bearer ") {
        token_cache_v2.trim_start_matches("Bearer ").trim().to_string()
    } else if !token_cache_v2.is_empty() {
        let extracted = decode_token_cache(claude_dir, token_cache_v2)
            .and_then(|cache| resolve_access_token_from_cache(&cache, Some(&uuid_val), now_ms));
        match extracted {
            Ok(tok) => tok,
            Err(e @ TokenCacheError::Expired { .. }) => return Err(e.into_message()),
            Err(e) => {
                // oauth_access is guaranteed expired if non-empty here (oauth_access_unexpired was false).
                if !oauth_access.is_empty() {
                    return Err(TokenCacheError::Expired {
                        expired_at_ms: oauth_expires_at,
                    }
                    .into_message());
                }
                return Err(e.into_message());
            }
        }
    } else if !oauth_access.is_empty() {
        // Reached only when oauth_access_unexpired was false, so the cached OAuth token is expired.
        return Err(TokenCacheError::Expired {
            expired_at_ms: oauth_expires_at,
        }
        .into_message());
    } else {
        return Err("Missing oauth:tokenCacheV2 in Claude auth config".to_string());
    };

    let client = super::build_http_client(proxy, 15);

    let mut email = None;
    let mut plan_type = None;
    let mut display_name = None;

    // 1. Fetch Profile
    let prof_res = client
        .get(format!("{}/api/oauth/profile", API_BASE))
        .header(reqwest::header::AUTHORIZATION, format!("Bearer {}", access_token))
        .header("anthropic-beta", "oauth-2025-04-20")
        .header(reqwest::header::USER_AGENT, "claude-account-switcher/1.0")
        .send()
        .await;

    let mut profile_unauthorized = false;
    if let Ok(res) = prof_res {
        if res.status() == reqwest::StatusCode::UNAUTHORIZED {
            profile_unauthorized = true;
        } else if res.status().is_success() {
            if let Ok(prof) = res.json::<ClaudeProfileResponse>().await {
                if let Some(acct) = prof.account {
                    email = acct.email;
                    display_name = acct.display_name;
                    if acct.has_claude_max == Some(true) {
                        plan_type = Some("Max".into());
                    } else if acct.has_claude_pro == Some(true) {
                        plan_type = Some("Pro".into());
                    }
                }
                if let Some(org) = prof.organization {
                    if let Some(org_t) = org.organization_type {
                        let trimmed = org_t.trim_start_matches("claude_");
                        if !trimmed.is_empty() {
                            let mut chars = trimmed.chars();
                            let capitalized = match chars.next() {
                                None => String::new(),
                                Some(f) => f.to_uppercase().collect::<String>() + chars.as_str(),
                            };
                            plan_type = Some(capitalized);
                        }
                    }
                }
            }
        }
    }

    // 2. Fetch Usage
    let mut windows = Vec::new();
    let usage_res = client
        .get(format!("{}/api/oauth/usage", API_BASE))
        .header(reqwest::header::AUTHORIZATION, format!("Bearer {}", access_token))
        .header("anthropic-beta", "oauth-2025-04-20")
        .header(reqwest::header::USER_AGENT, "claude-account-switcher/1.0")
        .send()
        .await;

    let mut usage_unauthorized = false;
    let mut usage_ok = false;
    if let Ok(res) = usage_res {
        if res.status() == reqwest::StatusCode::UNAUTHORIZED {
            usage_unauthorized = true;
        } else if res.status().is_success() {
            usage_ok = true;
            if let Ok(usage) = res.json::<ClaudeUsageResponse>().await {
                windows = build_usage_windows(usage, Utc::now());
            }
        }
    }

    if usage_unauthorized || (profile_unauthorized && !usage_ok) {
        return Err("Claude 账号已退出登录（接口返回 401 Unauthorized），请重新添加账号。".into());
    }

    let mut extra = HashMap::new();
    if let Some(name) = display_name {
        extra.insert("display_name".into(), name);
    }

    Ok(AccountQuota {
        provider: "claude".into(),
        account_id: account_id.to_string(),
        email,
        plan_type: plan_type.or(Some("Claude Pro".into())),
        fetched_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        windows,
        extra_info: extra,
    })
}

fn build_usage_windows(usage: ClaudeUsageResponse, now: DateTime<Utc>) -> Vec<QuotaWindow> {
    let mut windows = Vec::new();
    let specs = [
        (usage.five_hour, "5小时速率限制", "滚动5小时会话限制 (Rolling 5h window)"),
        (usage.seven_day, "周用量限制", "7天套餐额度限制 (7-day plan limit)"),
    ];
    for (window_opt, name, detail) in specs {
        let Some(w) = window_opt else {
            continue;
        };
        // A null/missing utilization means the server does not report this limit for the account.
        let Some(used) = w.utilization.filter(|u| u.is_finite()) else {
            continue;
        };
        let rem = (100.0 - used).clamp(0.0, 100.0);
        let (formatted, sec) = parse_reset_time(w.resets_at.as_ref(), now);
        windows.push(QuotaWindow {
            name: name.into(),
            used_percent: Some((used * 10.0).round() / 10.0),
            remaining_percent: Some((rem * 10.0).round() / 10.0),
            resets_at: formatted,
            reset_in_seconds: sec,
            detail: Some(detail.into()),
            ..Default::default()
        });
    }
    windows
}

fn parse_reset_time(raw: Option<&Value>, now: DateTime<Utc>) -> (Option<String>, Option<i64>) {
    let dt_utc = match raw {
        Some(Value::String(s)) => DateTime::parse_from_rfc3339(s.trim())
            .ok()
            .map(|dt| dt.with_timezone(&Utc)),
        Some(Value::Number(n)) => n
            .as_f64()
            .filter(|&secs| secs.is_finite() && secs > 0.0 && secs < 1e11)
            .and_then(|secs| {
                let whole = secs.floor();
                let nanos = ((secs - whole) * 1e9).round().clamp(0.0, 999_999_999.0) as u32;
                DateTime::from_timestamp(whole as i64, nanos)
            }),
        _ => None,
    };

    if let Some(dt) = dt_utc {
        let sec = (dt - now).num_seconds().max(0);
        let local_time = dt.with_timezone(&chrono::Local);
        return (Some(local_time.format("%Y-%m-%d %H:%M:%S").to_string()), Some(sec));
    }
    (None, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_journal(data: &[u8], base_digest: &str) -> Vec<u8> {
        let mut out = format!("{} {} .\n", sha256_hex(data), base_digest).into_bytes();
        out.extend_from_slice(data);
        out
    }

    #[test]
    fn test_settle_journal_applies_matching_and_strips_bom_on_read() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let old_cfg = br#"{"theme":"light"}"#;
        let mut new_cfg = UTF8_BOM.to_vec();
        new_cfg.extend_from_slice(br#"{"theme":"dark","oauth:tokenCacheV2":"tok"}"#);
        std::fs::write(dir.join("config.json"), old_cfg).unwrap();
        std::fs::write(journal_path(dir), make_journal(&new_cfg, &sha256_hex(old_cfg))).unwrap();

        let applied = settle_journal(dir).expect("settle ok");
        assert!(applied);
        assert!(!journal_path(dir).exists());

        let parsed = read_config_json(dir).expect("read after settle");
        assert_eq!(parsed.get("theme").and_then(Value::as_str), Some("dark"));
    }

    #[test]
    fn test_settle_journal_removes_stale_and_torn_journals() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let cfg = br#"{"theme":"current"}"#;
        std::fs::write(dir.join("config.json"), cfg).unwrap();

        // Stale base digest
        let other = br#"{"theme":"stale"}"#;
        std::fs::write(journal_path(dir), make_journal(other, &sha256_hex(b"different"))).unwrap();
        assert!(!settle_journal(dir).unwrap());
        assert!(!journal_path(dir).exists());
        assert_eq!(std::fs::read(dir.join("config.json")).unwrap(), cfg);

        // Torn journal without newline
        std::fs::write(journal_path(dir), b"partial-header").unwrap();
        assert!(!settle_journal(dir).unwrap());
        assert!(!journal_path(dir).exists());
    }

    #[test]
    fn test_settle_journal_rejects_unknown_format() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        std::fs::write(dir.join("config.json"), b"{}").unwrap();
        std::fs::write(journal_path(dir), b"v2-unknown-header\n{}").unwrap();

        let err = settle_journal(dir).unwrap_err();
        assert!(!err.applied);
        assert!(journal_path(dir).exists());
    }

    #[test]
    fn test_check_sign_in_keys_detects_unknown_in_config_and_journal() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        std::fs::write(
            dir.join("config.json"),
            br#"{"oauth:tokenCacheV2":"ok","oauth:otherState":"ignored"}"#,
        )
        .unwrap();
        assert!(check_sign_in_keys(dir).is_ok());

        let j_data = br#"{"oauth:tokenCacheV3":"new"}"#;
        std::fs::write(journal_path(dir), make_journal(j_data, "-")).unwrap();
        let err = check_sign_in_keys(dir).unwrap_err();
        assert!(err.contains("oauth:tokenCacheV3"));
    }

    #[test]
    fn test_snapshot_restore_recovers_files_and_removes_new_ones() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        std::fs::write(dir.join("config.json"), b"orig").unwrap();
        let net = dir.join("Network");
        std::fs::create_dir_all(&net).unwrap();
        std::fs::write(net.join("Cookies"), b"c1").unwrap();

        let snap = snapshot_live_files(dir).unwrap();
        std::fs::write(dir.join("config.json"), b"mutated").unwrap();
        std::fs::write(net.join("Cookies"), b"c2").unwrap();
        std::fs::write(net.join("Cookies-wal"), b"new-wal").unwrap();

        snap.restore_or_keep().unwrap();
        assert_eq!(std::fs::read(dir.join("config.json")).unwrap(), b"orig");
        assert_eq!(std::fs::read(net.join("Cookies")).unwrap(), b"c1");
        assert!(!net.join("Cookies-wal").exists());
    }

    #[test]
    fn test_snapshot_restore_or_keep_preserves_backup_on_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        std::fs::write(dir.join("config.json"), b"orig-config").unwrap();
        let snap = snapshot_live_files(dir).unwrap();

        // Replace config.json with a directory so restoring the file fails.
        std::fs::remove_file(dir.join("config.json")).unwrap();
        std::fs::create_dir(dir.join("config.json")).unwrap();

        let (err_msg, kept_dir) = snap.restore_or_keep().expect_err("restore should fail");
        assert!(err_msg.contains("config.json"));
        assert!(kept_dir.is_dir());
        assert_eq!(std::fs::read(kept_dir.join("0_config.json")).unwrap(), b"orig-config");
        let manifest = std::fs::read_to_string(kept_dir.join("manifest.txt")).unwrap();
        assert!(manifest.contains("0_config.json ->"));

        let _ = std::fs::remove_dir_all(&kept_dir);
    }

    #[test]
    fn test_build_usage_windows_skips_null_utilization_and_parses_numeric_reset() {
        let now = DateTime::parse_from_rfc3339("2026-12-18T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let raw = serde_json::json!({
            "five_hour": { "utilization": null, "resets_at": null },
            "seven_day": { "utilization": 42.5, "resets_at": now.timestamp() + 3600 }
        });
        let resp: ClaudeUsageResponse = serde_json::from_value(raw).unwrap();
        let windows = build_usage_windows(resp, now);
        assert_eq!(windows.len(), 1);
        assert_eq!(windows[0].name, "周用量限制");
        assert_eq!(windows[0].used_percent, Some(42.5));
        assert_eq!(windows[0].remaining_percent, Some(57.5));
        assert_eq!(windows[0].reset_in_seconds, Some(3600));

        // Milliseconds (>= 1e11) are rejected as invalid reset time
        let ms_val = Value::from((now.timestamp() + 3600) * 1000);
        assert_eq!(parse_reset_time(Some(&ms_val), now), (None, None));
    }

    #[test]
    fn test_pick_access_token_distinguishes_signed_out_and_expired() {
        let mut cache = HashMap::new();
        assert_eq!(
            pick_access_token_from_cache(&cache, Some("acct-1"), 2000),
            Err(TokenCacheError::SignedOut)
        );

        cache.insert(
            "acct:acct-1|user:profile".into(),
            serde_json::json!({"token": "old-tok", "expiresAt": 1000}),
        );
        assert_eq!(
            pick_access_token_from_cache(&cache, Some("acct-1"), 2000),
            Err(TokenCacheError::Expired { expired_at_ms: 1000 })
        );
        assert_eq!(
            pick_access_token_from_cache(&cache, Some("acct-1"), 500),
            Ok("old-tok".into())
        );

        // Expired target account must NOT fall back to another account's unexpired token
        cache.insert(
            "acct:acct-2|user:profile".into(),
            serde_json::json!({"token": "other-tok", "expiresAt": 9999}),
        );
        assert_eq!(
            resolve_access_token_from_cache(&cache, Some("acct-1"), 2000),
            Err(TokenCacheError::Expired { expired_at_ms: 1000 })
        );
        // Unknown target account falls back for legacy compatibility
        assert_eq!(
            resolve_access_token_from_cache(&cache, Some("acct-missing"), 2000),
            Ok("other-tok".into())
        );

        // Missing/zero expiresAt does not format as 1970
        let msg = TokenCacheError::Expired { expired_at_ms: 0 }.into_message();
        assert!(msg.contains("时间未知"));
        assert!(!msg.contains("1970"));
    }

    #[test]
    fn test_settle_journal_uppercase_hex_and_toctou_guard() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let old_cfg = br#"{"a":1}"#;
        let new_cfg = br#"{"a":2}"#;
        std::fs::write(dir.join("config.json"), old_cfg).unwrap();
        let header = format!(
            "{} {} .\n",
            sha256_hex(new_cfg).to_uppercase(),
            sha256_hex(old_cfg).to_uppercase()
        );
        let mut j = header.into_bytes();
        j.extend_from_slice(new_cfg);
        std::fs::write(journal_path(dir), &j).unwrap();

        // Guard reports app reopened -> abort without modifying files
        let err = settle_journal_with_guard(dir, || false).unwrap_err();
        assert!(err.settings_changed);
        assert!(!err.applied);
        assert_eq!(std::fs::read(dir.join("config.json")).unwrap(), old_cfg);
        assert!(journal_path(dir).exists());

        // Guard reports app closed -> applies uppercase hex journal
        assert!(settle_journal_with_guard(dir, || true).unwrap());
        assert_eq!(std::fs::read(dir.join("config.json")).unwrap(), new_cfg);
        assert!(!journal_path(dir).exists());
    }

    #[test]
    fn test_clear_claude_checks_unknown_keys_before_settling_journal() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let old_cfg = br#"{"theme":"light"}"#;
        let new_cfg = br#"{"theme":"dark","oauth:tokenCacheV3":"future"}"#;
        std::fs::write(dir.join("config.json"), old_cfg).unwrap();
        std::fs::write(journal_path(dir), make_journal(new_cfg, &sha256_hex(old_cfg))).unwrap();

        let err = clear_claude_login_state_in_dir(dir).unwrap_err();
        assert!(err.contains("oauth:tokenCacheV3"));
        // Neither config.json nor config.json.journal should have been mutated
        assert_eq!(std::fs::read(dir.join("config.json")).unwrap(), old_cfg);
        assert!(journal_path(dir).exists());
    }
}
