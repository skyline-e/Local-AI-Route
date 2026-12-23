use super::models::AppSettings;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub fn resolve_data_dir() -> (PathBuf, bool) {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let portable_data = parent.join("data");
            let portable_flag = parent.join("portable.flag");
            if portable_data.is_dir() || portable_flag.is_file() {
                return (portable_data, true);
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(base) = dirs::data_local_dir() {
            return (base.join("Local-AI-Route"), false);
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(base) = dirs::data_dir() {
            return (base.join("Local-AI-Route"), false);
        }
    }

    if let Some(base) = dirs::config_dir() {
        (base.join("local-ai-route"), false)
    } else {
        (PathBuf::from("data"), true)
    }
}

pub fn get_settings_file_path() -> PathBuf {
    let (data_dir, _) = resolve_data_dir();
    data_dir.join("settings.json")
}

pub(crate) fn get_app_log_file_path() -> PathBuf {
    let (data_dir, _) = resolve_data_dir();
    data_dir.join("app.log")
}

const MAX_APP_LOG_BYTES: u64 = 256 * 1024;
static APP_LOG_MUTEX: Mutex<()> = Mutex::new(());

fn rotate_log_file(path: &Path) -> bool {
    let backup_path = path.with_extension("log.old");
    let _ = fs::remove_file(&backup_path);
    fs::rename(path, &backup_path).is_ok()
}

fn append_log_line(path: &Path, message: &str, max_bytes: u64) {
    let _guard = APP_LOG_MUTEX
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    let timestamp = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let sanitized = message.replace(['\r', '\n'], " ");
    let line = format!("[{timestamp}] {sanitized}\n");
    let exceed_limit = fs::metadata(path)
        .map(|m| m.len().saturating_add(line.len() as u64) > max_bytes)
        .unwrap_or(false);
    let rotated = if exceed_limit {
        rotate_log_file(path)
    } else {
        false
    };
    let open_res = if exceed_limit && !rotated {
        fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)
    } else {
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
    };
    if let Ok(mut file) = open_res {
        let _ = file.write_all(line.as_bytes());
    }
}

pub(crate) fn append_diagnostic_log(message: &str) {
    let path = get_app_log_file_path();
    append_log_line(&path, message, MAX_APP_LOG_BYTES);
}

pub fn load_settings() -> AppSettings {
    let path = get_settings_file_path();
    if path.is_file() {
        if let Ok(data) = fs::read_to_string(&path) {
            if let Ok(mut settings) = serde_json::from_str::<AppSettings>(&data) {
                if settings.language.is_empty() {
                    settings.language = crate::core::models::detect_default_language();
                }
                return settings;
            }
        }
    }
    AppSettings::default()
}

pub fn save_settings(settings: &AppSettings) -> Result<(), String> {
    let path = get_settings_file_path();
    let parent = path.parent().ok_or_else(|| "Failed to resolve settings parent directory".to_string())?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let serialized = serde_json::to_string_pretty(settings).map_err(|e| e.to_string())?;
    
    // Atomic persistence using uniquely named temporary file
    let mut temp = tempfile::Builder::new()
        .prefix(".settings.")
        .suffix(".tmp")
        .tempfile_in(parent)
        .map_err(|e| e.to_string())?;

    temp.write_all(serialized.as_bytes()).map_err(|e| e.to_string())?;
    temp.as_file().sync_all().map_err(|e| e.to_string())?;
    temp.persist(&path).map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::append_log_line;
    use std::fs;

    #[test]
    fn append_log_line_normalizes_newlines_and_rotates_single_backup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("app.log");
        let backup_path = dir.path().join("app.log.old");

        append_log_line(&log_path, "first\nline\r\nhere", 200);
        let first = fs::read_to_string(&log_path).expect("read first log");
        assert!(first.contains("first line  here"));
        assert_eq!(first.lines().count(), 1);

        let long_msg = "x".repeat(120);
        append_log_line(&log_path, &long_msg, 150);
        let after_rotate = fs::read_to_string(&log_path).expect("read rotated log");
        let backup = fs::read_to_string(&backup_path).expect("read backup log");
        assert!(!after_rotate.contains("first line  here"));
        assert!(after_rotate.contains(&long_msg));
        assert!(backup.contains("first line  here"));
    }
}
