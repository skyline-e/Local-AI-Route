use super::models::{ProxyConfig, UpdateCheckFrequency, UpdateSettings};
use super::storage::resolve_data_dir;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::time::{Duration, Instant};
use tauri::Emitter;
use tokio::io::AsyncWriteExt;

pub const GITHUB_OWNER: &str = "skyline-e";
pub const GITHUB_REPO: &str = "Local-AI-Route";
pub const GITHUB_LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/skyline-e/Local-AI-Route/releases/latest";
pub const GITHUB_RELEASES_PAGE: &str =
    "https://github.com/skyline-e/Local-AI-Route/releases";
pub const ALLOWED_RELEASE_ASSET_PREFIX: &str =
    "https://github.com/skyline-e/Local-AI-Route/releases/download/";

pub const UPDATE_PROGRESS_EVENT: &str = "update-progress";

pub struct UpdateRuntimeState {
    pub is_downloading: AtomicBool,
    pub cancel_requested: AtomicBool,
}

impl Default for UpdateRuntimeState {
    fn default() -> Self {
        Self {
            is_downloading: AtomicBool::new(false),
            cancel_requested: AtomicBool::new(false),
        }
    }
}

struct DownloadActiveGuard<'a> {
    state: &'a UpdateRuntimeState,
}

impl<'a> Drop for DownloadActiveGuard<'a> {
    fn drop(&mut self) {
        self.state.is_downloading.store(false, AtomicOrdering::SeqCst);
        self.state.cancel_requested.store(false, AtomicOrdering::SeqCst);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallMode {
    WindowsPortable,
    WindowsNsis,
    MacosApp,
    LinuxAppImage,
    ManualDownload,
}

impl InstallMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            InstallMode::WindowsPortable => "windows_portable",
            InstallMode::WindowsNsis => "windows_nsis",
            InstallMode::MacosApp => "macos_app",
            InstallMode::LinuxAppImage => "linux_appimage",
            InstallMode::ManualDownload => "manual",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseAssetInfo {
    pub name: String,
    pub download_url: String,
    pub size: u64,
    pub content_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub tag_name: String,
    pub release_name: String,
    pub release_notes: String,
    pub html_url: String,
    pub published_at: Option<String>,
    pub has_update: bool,
    pub checked_via_proxy: bool,
    pub proxy_url: Option<String>,
    pub checked_at: String,
    pub install_mode: String,
    pub can_auto_update: bool,
    pub asset: Option<ReleaseAssetInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateProgressEvent {
    pub stage: String,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub percent: f64,
    pub speed_bytes_per_sec: u64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateInstallResult {
    pub restarted: bool,
    pub manual_action_required: bool,
    pub downloaded_path: String,
    pub message: String,
}

#[derive(Debug, Deserialize)]
struct GitHubReleaseDto {
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    assets: Vec<GitHubAssetDto>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct GitHubAssetDto {
    pub name: String,
    pub browser_download_url: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub content_type: String,
}

pub fn current_app_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

pub fn normalize_version_str(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_v = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    without_v.split('+').next().unwrap_or(without_v).trim().to_string()
}

fn parse_semver_parts(raw: &str) -> Option<(Vec<u64>, Option<String>)> {
    let clean = normalize_version_str(raw);
    if clean.is_empty() {
        return None;
    }
    let (core, pre) = match clean.split_once('-') {
        Some((c, p)) => (c, Some(p.to_string())),
        None => (clean.as_str(), None),
    };
    let mut nums = Vec::new();
    for seg in core.split('.') {
        if seg.is_empty() {
            return None;
        }
        nums.push(seg.parse::<u64>().ok()?);
    }
    if nums.is_empty() {
        return None;
    }
    Some((nums, pre))
}

fn compare_prerelease(a: &str, b: &str) -> Ordering {
    let a_parts: Vec<&str> = a.split('.').collect();
    let b_parts: Vec<&str> = b.split('.').collect();
    let max_len = a_parts.len().max(b_parts.len());

    for i in 0..max_len {
        match (a_parts.get(i), b_parts.get(i)) {
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(pa), Some(pb)) => {
                if pa == pb {
                    continue;
                }
                match (pa.parse::<u64>(), pb.parse::<u64>()) {
                    (Ok(na), Ok(nb)) => return na.cmp(&nb),
                    (Ok(_), Err(_)) => return Ordering::Less,
                    (Err(_), Ok(_)) => return Ordering::Greater,
                    (Err(_), Err(_)) => return pa.cmp(pb),
                }
            }
            (None, None) => break,
        }
    }
    Ordering::Equal
}

pub fn compare_versions(a: &str, b: &str) -> Ordering {
    match (parse_semver_parts(a), parse_semver_parts(b)) {
        (Some((nums_a, pre_a)), Some((nums_b, pre_b))) => {
            let max_len = nums_a.len().max(nums_b.len());
            for i in 0..max_len {
                let va = *nums_a.get(i).unwrap_or(&0);
                let vb = *nums_b.get(i).unwrap_or(&0);
                match va.cmp(&vb) {
                    Ordering::Equal => continue,
                    non_eq => return non_eq,
                }
            }
            match (pre_a, pre_b) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(pa), Some(pb)) => compare_prerelease(&pa, &pb),
            }
        }
        _ => normalize_version_str(a).cmp(&normalize_version_str(b)),
    }
}

pub fn is_newer_version(latest: &str, current: &str) -> bool {
    compare_versions(latest, current) == Ordering::Greater
}

pub fn frequency_interval(freq: &UpdateCheckFrequency) -> Option<ChronoDuration> {
    match freq {
        UpdateCheckFrequency::Daily => Some(ChronoDuration::hours(24)),
        UpdateCheckFrequency::Weekly => Some(ChronoDuration::days(7)),
        UpdateCheckFrequency::Monthly => Some(ChronoDuration::days(30)),
        UpdateCheckFrequency::Manual => None,
    }
}

pub fn should_auto_check_now(settings: &UpdateSettings, now: DateTime<Utc>) -> bool {
    let Some(interval) = frequency_interval(&settings.frequency) else {
        return false;
    };
    let Some(raw_last) = settings.last_checked_at.as_deref() else {
        return true;
    };
    let Ok(last_dt) = DateTime::parse_from_rfc3339(raw_last) else {
        return true;
    };
    now.signed_duration_since(last_dt.with_timezone(&Utc)) >= interval
}

pub fn detect_install_mode() -> InstallMode {
    #[cfg(target_os = "windows")]
    {
        let (_, is_portable) = resolve_data_dir();
        if !is_portable {
            if let Ok(exe) = std::env::current_exe() {
                if let Some(dir) = exe.parent() {
                    let has_uninstall = dir.join("uninstall.exe").is_file()
                        || dir.join("Uninstall Local-AI-Route.exe").is_file();
                    if has_uninstall {
                        return InstallMode::WindowsNsis;
                    }
                }
            }
        }
        return InstallMode::WindowsPortable;
    }

    #[cfg(target_os = "macos")]
    {
        if find_current_macos_app_bundle().is_some() {
            return InstallMode::MacosApp;
        }
        return InstallMode::ManualDownload;
    }

    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("APPIMAGE")
            .filter(|v| !v.is_empty())
            .is_some()
        {
            return InstallMode::LinuxAppImage;
        }
        return InstallMode::ManualDownload;
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        InstallMode::ManualDownload
    }
}

#[cfg(any(target_os = "macos", test))]
fn find_macos_app_bundle_from_exe(exe: &Path) -> Option<PathBuf> {
    // Expecting .../Local-AI-Route.app/Contents/MacOS/local-ai-route
    let macos_dir = exe.parent()?;
    if macos_dir.file_name()?.to_str()? != "MacOS" {
        return None;
    }
    let contents_dir = macos_dir.parent()?;
    if contents_dir.file_name()?.to_str()? != "Contents" {
        return None;
    }
    let app_dir = contents_dir.parent()?;
    let app_name = app_dir.file_name()?.to_str()?;
    if app_name.to_lowercase().ends_with(".app") {
        Some(app_dir.to_path_buf())
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn find_current_macos_app_bundle() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    find_macos_app_bundle_from_exe(&exe)
}

pub(crate) fn select_asset_for_platform(
    assets: &[GitHubAssetDto],
    mode: InstallMode,
    target_os: &str,
    arch: &str,
) -> Option<ReleaseAssetInfo> {
    let to_info = |a: &GitHubAssetDto| ReleaseAssetInfo {
        name: a.name.clone(),
        download_url: a.browser_download_url.clone(),
        size: a.size,
        content_type: a.content_type.clone(),
    };

    let valid_assets: Vec<&GitHubAssetDto> = assets
        .iter()
        .filter(|a| {
            let low = a.name.to_lowercase();
            !low.ends_with(".sig")
                && !low.ends_with(".sha256")
                && !low.ends_with(".zsync")
                && !low.ends_with(".blockmap")
        })
        .collect();

    let matches_arch = |name_low: &str| -> bool {
        match arch {
            "x86_64" => {
                name_low.contains("x64")
                    || name_low.contains("x86_64")
                    || name_low.contains("amd64")
                    || name_low.contains("universal")
            }
            "aarch64" => {
                name_low.contains("arm64")
                    || name_low.contains("aarch64")
                    || name_low.contains("universal")
            }
            _ => true,
        }
    };

    match target_os {
        "windows" => {
            let find_portable_zip = || {
                valid_assets
                    .iter()
                    .find(|a| {
                        let low = a.name.to_lowercase();
                        low.ends_with(".zip")
                            && low.contains("windows")
                            && low.contains("portable")
                            && matches_arch(&low)
                    })
                    .or_else(|| {
                        valid_assets.iter().find(|a| {
                            let low = a.name.to_lowercase();
                            low.ends_with(".zip")
                                && low.contains("windows")
                                && low.contains("portable")
                        })
                    })
                    .or_else(|| {
                        valid_assets.iter().find(|a| {
                            let low = a.name.to_lowercase();
                            low.ends_with(".zip") && low.contains("windows")
                        })
                    })
                    .copied()
            };

            let find_nsis_installer = || {
                valid_assets
                    .iter()
                    .find(|a| {
                        let low = a.name.to_lowercase();
                        low.ends_with("-setup.exe") && matches_arch(&low)
                    })
                    .or_else(|| {
                        valid_assets.iter().find(|a| {
                            let low = a.name.to_lowercase();
                            low.ends_with(".exe") && low.contains("setup")
                        })
                    })
                    .or_else(|| {
                        valid_assets.iter().find(|a| {
                            let low = a.name.to_lowercase();
                            low.ends_with(".msi") && matches_arch(&low)
                        })
                    })
                    .copied()
            };

            let chosen = match mode {
                InstallMode::WindowsNsis => find_nsis_installer().or_else(find_portable_zip),
                _ => find_portable_zip().or_else(find_nsis_installer),
            };
            chosen.map(to_info)
        }
        "macos" => {
            let find_tar_gz = || {
                valid_assets
                    .iter()
                    .find(|a| {
                        let low = a.name.to_lowercase();
                        low.ends_with(".app.tar.gz") && low.contains("universal")
                    })
                    .or_else(|| {
                        valid_assets.iter().find(|a| {
                            let low = a.name.to_lowercase();
                            low.ends_with(".app.tar.gz") && matches_arch(&low)
                        })
                    })
                    .or_else(|| {
                        valid_assets
                            .iter()
                            .find(|a| a.name.to_lowercase().ends_with(".app.tar.gz"))
                    })
                    .copied()
            };
            let find_dmg = || {
                valid_assets
                    .iter()
                    .find(|a| {
                        let low = a.name.to_lowercase();
                        low.ends_with(".dmg") && low.contains("universal")
                    })
                    .or_else(|| {
                        valid_assets.iter().find(|a| {
                            let low = a.name.to_lowercase();
                            low.ends_with(".dmg") && matches_arch(&low)
                        })
                    })
                    .or_else(|| {
                        valid_assets
                            .iter()
                            .find(|a| a.name.to_lowercase().ends_with(".dmg"))
                    })
                    .copied()
            };

            find_tar_gz().or_else(find_dmg).map(to_info)
        }
        "linux" => {
            let find_appimage = || {
                valid_assets
                    .iter()
                    .find(|a| {
                        let low = a.name.to_lowercase();
                        low.ends_with(".appimage") && matches_arch(&low)
                    })
                    .or_else(|| {
                        valid_assets
                            .iter()
                            .find(|a| a.name.to_lowercase().ends_with(".appimage"))
                    })
                    .copied()
            };
            let find_deb = || {
                valid_assets
                    .iter()
                    .find(|a| {
                        let low = a.name.to_lowercase();
                        low.ends_with(".deb") && matches_arch(&low)
                    })
                    .or_else(|| {
                        valid_assets
                            .iter()
                            .find(|a| a.name.to_lowercase().ends_with(".deb"))
                    })
                    .copied()
            };

            let chosen = match mode {
                InstallMode::LinuxAppImage => find_appimage().or_else(find_deb),
                _ => find_appimage().or_else(find_deb),
            };
            chosen.map(to_info)
        }
        _ => None,
    }
}

fn build_update_http_client(
    proxy: &ProxyConfig,
    use_proxy: bool,
    total_timeout: Option<Duration>,
) -> Result<(reqwest::Client, Option<String>), String> {
    let user_agent = format!("Local-AI-Route/{}", current_app_version());
    let mut builder = reqwest::Client::builder()
        .user_agent(user_agent)
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(30));

    if let Some(t) = total_timeout {
        builder = builder.timeout(t);
    }

    let used_proxy_url = if use_proxy {
        let proxy_url = proxy.url();
        let req_proxy = reqwest::Proxy::all(&proxy_url)
            .map_err(|e| format!("Invalid proxy configuration ({}): {}", proxy_url, e))?;
        builder = builder.proxy(req_proxy);
        Some(proxy_url)
    } else {
        builder = builder.no_proxy();
        None
    };

    let client = builder
        .build()
        .map_err(|e| format!("Failed to initialize HTTP client: {}", e))?;
    Ok((client, used_proxy_url))
}

pub async fn check_github_release(
    proxy: &ProxyConfig,
    use_proxy: bool,
) -> Result<UpdateCheckResult, String> {
    let (client, used_proxy_url) =
        build_update_http_client(proxy, use_proxy, Some(Duration::from_secs(25)))?;

    let resp = client
        .get(GITHUB_LATEST_RELEASE_URL)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| {
            if let Some(ref purl) = used_proxy_url {
                format!("Failed to check updates via proxy ({}): {}", purl, e)
            } else {
                format!("Failed to check updates (direct): {}", e)
            }
        })?;

    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        let snippet: String = body.chars().take(240).collect();
        return match status.as_u16() {
            404 => Err("No published releases found on GitHub repository.".into()),
            403 | 429 => Err(format!(
                "GitHub API rate limit or access denied (HTTP {}). Please retry later.",
                status.as_u16()
            )),
            _ => Err(format!("GitHub API returned HTTP {}: {}", status, snippet)),
        };
    }

    let release: GitHubReleaseDto = resp
        .json()
        .await
        .map_err(|e| format!("Failed to parse GitHub release response: {}", e))?;

    let current_ver = normalize_version_str(current_app_version());
    let latest_ver = normalize_version_str(&release.tag_name);
    let has_update = is_newer_version(&latest_ver, &current_ver);

    let mode = detect_install_mode();
    let asset = select_asset_for_platform(
        &release.assets,
        mode,
        std::env::consts::OS,
        std::env::consts::ARCH,
    );

    let can_auto_update = asset.is_some()
        && !matches!(mode, InstallMode::ManualDownload);

    let html_url = release
        .html_url
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| GITHUB_RELEASES_PAGE.to_string());

    Ok(UpdateCheckResult {
        current_version: current_ver,
        latest_version: latest_ver.clone(),
        tag_name: release.tag_name,
        release_name: release.name.unwrap_or_else(|| format!("v{}", latest_ver)),
        release_notes: release.body.unwrap_or_default(),
        html_url,
        published_at: release.published_at,
        has_update,
        checked_via_proxy: use_proxy,
        proxy_url: used_proxy_url,
        checked_at: Utc::now().to_rfc3339(),
        install_mode: mode.as_str().to_string(),
        can_auto_update,
        asset,
    })
}

fn emit_progress(
    app: &tauri::AppHandle,
    stage: &str,
    downloaded_bytes: u64,
    total_bytes: u64,
    speed_bytes_per_sec: u64,
    message: &str,
) {
    let percent = if total_bytes > 0 {
        ((downloaded_bytes as f64 / total_bytes as f64) * 100.0).min(100.0)
    } else {
        0.0
    };
    let payload = UpdateProgressEvent {
        stage: stage.to_string(),
        downloaded_bytes,
        total_bytes,
        percent,
        speed_bytes_per_sec,
        message: message.to_string(),
    };
    let _ = app.emit(UPDATE_PROGRESS_EVENT, payload);
}

fn sanitize_asset_filename(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
        || trimmed.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|', '\0'])
    {
        return Err("Unsafe asset filename".into());
    }
    Ok(trimmed.to_string())
}

fn validate_release_asset_url(url: &str) -> Result<(), String> {
    if !url.starts_with(ALLOWED_RELEASE_ASSET_PREFIX) {
        return Err(
            "Only HTTPS release assets from skyline-e/Local-AI-Route are permitted".into(),
        );
    }
    Ok(())
}

fn create_private_update_dir() -> Result<PathBuf, String> {
    let base = dirs::cache_dir()
        .unwrap_or_else(|| resolve_data_dir().0)
        .join("Local-AI-Route")
        .join("updates");
    std::fs::create_dir_all(&base)
        .map_err(|e| format!("Failed to create update cache directory: {}", e))?;

    // Best-effort cleanup of stale job-* directories older than 24 hours
    if let Ok(entries) = std::fs::read_dir(&base) {
        let cutoff = std::time::SystemTime::now()
            .checked_sub(Duration::from_secs(24 * 3600));
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .map_or(false, |n| n.starts_with("job-"))
            {
                if let (Some(cutoff_time), Ok(meta)) = (cutoff, entry.metadata()) {
                    if let Ok(modified) = meta.modified() {
                        if modified < cutoff_time {
                            let _ = std::fs::remove_dir_all(&p);
                        }
                    }
                }
            }
        }
    }

    let job_dir = tempfile::Builder::new()
        .prefix("job-")
        .tempdir_in(&base)
        .map_err(|e| format!("Failed to create isolated update directory: {}", e))?;
    Ok(job_dir.keep())
}

struct DownloadProgressSnapshot {
    downloaded_bytes: u64,
    total_bytes: u64,
}

const CANCELLED_ERROR_MSG: &str = "Update download cancelled by user";

pub async fn download_and_install_update(
    app: tauri::AppHandle,
    runtime: &UpdateRuntimeState,
    proxy: &ProxyConfig,
    use_proxy: bool,
    asset_url: String,
    asset_name: String,
    expected_size: Option<u64>,
    target_version: String,
) -> Result<UpdateInstallResult, String> {
    validate_release_asset_url(&asset_url)?;

    let safe_name = sanitize_asset_filename(&asset_name)?;

    if runtime
        .is_downloading
        .compare_exchange(false, true, AtomicOrdering::SeqCst, AtomicOrdering::SeqCst)
        .is_err()
    {
        return Err("An update download is already in progress".into());
    }
    runtime.cancel_requested.store(false, AtomicOrdering::SeqCst);
    let _guard = DownloadActiveGuard { state: runtime };

    let mut snapshot = DownloadProgressSnapshot {
        downloaded_bytes: 0,
        total_bytes: expected_size.unwrap_or(0),
    };

    let result = download_and_install_inner(
        &app,
        runtime,
        proxy,
        use_proxy,
        &asset_url,
        &safe_name,
        expected_size,
        &target_version,
        &mut snapshot,
    )
    .await;

    if let Err(ref msg) = result {
        if msg != CANCELLED_ERROR_MSG {
            emit_progress(
                &app,
                "error",
                snapshot.downloaded_bytes,
                snapshot.total_bytes,
                0,
                msg,
            );
        }
    }

    result
}

async fn download_and_install_inner(
    app: &tauri::AppHandle,
    runtime: &UpdateRuntimeState,
    proxy: &ProxyConfig,
    use_proxy: bool,
    asset_url: &str,
    safe_name: &str,
    expected_size: Option<u64>,
    target_version: &str,
    snapshot: &mut DownloadProgressSnapshot,
) -> Result<UpdateInstallResult, String> {
    let update_dir = create_private_update_dir()?;

    let final_path = update_dir.join(safe_name);
    let part_path = update_dir.join(format!("{}.part", safe_name));
    let _ = std::fs::remove_file(&part_path);

    let (client, used_proxy_url) = build_update_http_client(proxy, use_proxy, None)?;

    emit_progress(
        app,
        "downloading",
        0,
        snapshot.total_bytes,
        0,
        "Connecting to download server...",
    );

    let mut resp = client.get(asset_url).send().await.map_err(|e| {
        if let Some(ref purl) = used_proxy_url {
            format!("Download failed via proxy ({}): {}", purl, e)
        } else {
            format!("Download failed: {}", e)
        }
    })?;

    if !resp.status().is_success() {
        return Err(format!("Download failed with HTTP {}", resp.status()));
    }

    let total_bytes = resp.content_length().or(expected_size).unwrap_or(0);
    snapshot.total_bytes = total_bytes;

    let mut file = tokio::fs::File::create(&part_path)
        .await
        .map_err(|e| format!("Failed to create temporary update file: {}", e))?;

    let mut downloaded: u64 = 0;
    let start_time = Instant::now();
    let mut last_emit = Instant::now();
    let mut last_bytes_snapshot: u64 = 0;
    let mut current_speed: u64 = 0;

    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        let _ = std::fs::remove_file(&part_path);
        format!("Stream error while downloading update: {}", e)
    })? {
        if runtime.cancel_requested.load(AtomicOrdering::SeqCst) {
            drop(file);
            let _ = std::fs::remove_file(&part_path);
            emit_progress(
                app,
                "cancelled",
                downloaded,
                total_bytes,
                0,
                "Download cancelled",
            );
            return Err(CANCELLED_ERROR_MSG.into());
        }

        file.write_all(&chunk)
            .await
            .map_err(|e| format!("Failed to write update file: {}", e))?;

        downloaded += chunk.len() as u64;
        snapshot.downloaded_bytes = downloaded;
        let elapsed_since_emit = last_emit.elapsed();
        if elapsed_since_emit >= Duration::from_millis(120) {
            let secs = elapsed_since_emit.as_secs_f64();
            if secs > 0.0 {
                current_speed = ((downloaded - last_bytes_snapshot) as f64 / secs) as u64;
            }
            last_emit = Instant::now();
            last_bytes_snapshot = downloaded;
            emit_progress(
                app,
                "downloading",
                downloaded,
                total_bytes,
                current_speed,
                "Downloading update package...",
            );
        }
    }

    file.flush()
        .await
        .map_err(|e| format!("Failed to flush downloaded file: {}", e))?;
    drop(file);

    let total_secs = start_time.elapsed().as_secs_f64().max(0.001);
    let avg_speed = (downloaded as f64 / total_secs) as u64;
    let resolved_total = if total_bytes > 0 { total_bytes } else { downloaded };
    snapshot.total_bytes = resolved_total;
    emit_progress(
        app,
        "verifying",
        downloaded,
        resolved_total,
        avg_speed,
        "Verifying downloaded package...",
    );

    if downloaded == 0 || (total_bytes > 0 && downloaded != total_bytes) {
        let _ = std::fs::remove_file(&part_path);
        return Err(format!(
            "Downloaded file size mismatch (got {} bytes, expected {} bytes)",
            downloaded, total_bytes
        ));
    }

    if final_path.exists() {
        let _ = std::fs::remove_file(&final_path);
    }
    std::fs::rename(&part_path, &final_path)
        .map_err(|e| format!("Failed to finalize downloaded file: {}", e))?;

    if cfg!(debug_assertions) {
        let msg = format!(
            "Debug build: downloaded v{} package to {}",
            target_version,
            final_path.display()
        );
        emit_progress(
            app,
            "completed_dev",
            downloaded,
            resolved_total,
            avg_speed,
            &msg,
        );
        return Ok(UpdateInstallResult {
            restarted: false,
            manual_action_required: true,
            downloaded_path: final_path.to_string_lossy().to_string(),
            message: msg,
        });
    }

    let app_clone = app.clone();
    let final_path_clone = final_path.clone();
    let safe_name_owned = safe_name.to_string();
    let target_version_owned = target_version.to_string();
    tokio::task::spawn_blocking(move || {
        apply_downloaded_update(
            &app_clone,
            &final_path_clone,
            &safe_name_owned,
            &target_version_owned,
            downloaded,
            resolved_total,
        )
    })
    .await
    .map_err(|e| format!("Update installer task panicked: {}", e))?
}

fn apply_downloaded_update(
    app: &tauri::AppHandle,
    archive_path: &Path,
    asset_name: &str,
    target_version: &str,
    downloaded_bytes: u64,
    total_bytes: u64,
) -> Result<UpdateInstallResult, String> {
    let lower_name = asset_name.to_lowercase();

    #[cfg(target_os = "windows")]
    {
        return apply_windows_update(
            app,
            archive_path,
            &lower_name,
            target_version,
            downloaded_bytes,
            total_bytes,
        );
    }

    #[cfg(target_os = "macos")]
    {
        let mode = detect_install_mode();
        return apply_macos_update(
            app,
            archive_path,
            &lower_name,
            mode,
            downloaded_bytes,
            total_bytes,
        );
    }

    #[cfg(target_os = "linux")]
    {
        let mode = detect_install_mode();
        return apply_linux_update(
            app,
            archive_path,
            &lower_name,
            mode,
            downloaded_bytes,
            total_bytes,
        );
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = (app, lower_name, target_version, downloaded_bytes, total_bytes);
        Ok(UpdateInstallResult {
            restarted: false,
            manual_action_required: true,
            downloaded_path: archive_path.to_string_lossy().to_string(),
            message: "Downloaded update package; please install manually.".into(),
        })
    }
}

#[cfg(any(target_os = "windows", test))]
fn ps_single_quote(s: &str) -> String {
    s.replace('\'', "''")
}

#[cfg(any(target_os = "windows", test))]
fn build_windows_elevate_command(script_path: &Path) -> String {
    let quoted_path = format!("\"{}\"", ps_single_quote(&script_path.to_string_lossy()));
    format!(
        "try {{ Start-Process -FilePath 'powershell.exe' -Verb RunAs -WindowStyle Hidden -ErrorAction Stop -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-WindowStyle','Hidden','-File','{}') }} catch {{ exit 1 }}",
        quoted_path
    )
}

#[cfg(target_os = "windows")]
fn write_utf8_bom_file(path: &Path, content: &str) -> Result<(), String> {
    let mut bytes = Vec::with_capacity(3 + content.len());
    bytes.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    bytes.extend_from_slice(content.as_bytes());
    std::fs::write(path, bytes).map_err(|e| format!("Failed to write updater script: {}", e))
}

#[cfg(target_os = "windows")]
fn find_file_recursive(root: &Path, target_lower_names: &[&str], max_depth: usize) -> Option<PathBuf> {
    if max_depth == 0 {
        return None;
    }
    let entries = std::fs::read_dir(root).ok()?;
    let mut subdirs = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() {
            if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                let low = name.to_lowercase();
                if target_lower_names.iter().any(|t| *t == low) {
                    return Some(p);
                }
            }
        } else if p.is_dir() {
            subdirs.push(p);
        }
    }
    for sub in subdirs {
        if let Some(found) = find_file_recursive(&sub, target_lower_names, max_depth - 1) {
            return Some(found);
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn is_dir_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".lar_write_probe_{}.tmp", std::process::id()));
    if std::fs::write(&probe, b"ok").is_ok() {
        let _ = std::fs::remove_file(&probe);
        true
    } else {
        false
    }
}

#[cfg(target_os = "windows")]
fn apply_windows_update(
    app: &tauri::AppHandle,
    archive_path: &Path,
    lower_name: &str,
    target_version: &str,
    downloaded_bytes: u64,
    total_bytes: u64,
) -> Result<UpdateInstallResult, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;

    let current_exe = std::env::current_exe()
        .map_err(|e| format!("Failed to locate current executable: {}", e))?;
    let exe_dir = current_exe
        .parent()
        .ok_or_else(|| "Failed to resolve executable directory".to_string())?;
    let update_dir = archive_path
        .parent()
        .ok_or_else(|| "Failed to resolve update staging directory".to_string())?;

    if lower_name.ends_with(".zip") {
        emit_progress(
            app,
            "extracting",
            downloaded_bytes,
            total_bytes,
            0,
            "Extracting update archive...",
        );

        let staging_dir = update_dir.join(format!("extracted_{}", normalize_version_str(target_version)));
        if staging_dir.exists() {
            let _ = std::fs::remove_dir_all(&staging_dir);
        }
        std::fs::create_dir_all(&staging_dir)
            .map_err(|e| format!("Failed to create extraction directory: {}", e))?;

        let expand_cmd = format!(
            "Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
            ps_single_quote(&archive_path.to_string_lossy()),
            ps_single_quote(&staging_dir.to_string_lossy())
        );

        let output = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &expand_cmd])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Failed to launch PowerShell for extraction: {}", e))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("Failed to extract update ZIP: {}", stderr.trim()));
        }

        let extracted_exe = find_file_recursive(
            &staging_dir,
            &["local-ai-route.exe"],
            3,
        )
        .ok_or_else(|| "Extracted update archive does not contain Local-AI-Route.exe".to_string())?;

        let meta = std::fs::metadata(&extracted_exe)
            .map_err(|e| format!("Failed to verify extracted executable: {}", e))?;
        if meta.len() < 100 * 1024 {
            return Err("Extracted executable appears invalid or truncated".into());
        }

        let extracted_dll = extracted_exe
            .parent()
            .and_then(|p| find_file_recursive(p, &["webview2loader.dll"], 1));
        let dst_dll = exe_dir.join("WebView2Loader.dll");
        let needs_elevation = !is_dir_writable(exe_dir);

        emit_progress(
            app,
            "installing",
            downloaded_bytes,
            total_bytes,
            0,
            "Applying update and restarting...",
        );

        let ps_script_path = update_dir.join("apply_update.ps1");
        let src_dll_str = extracted_dll
            .as_ref()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();

        let script = format!(
            r#"$ErrorActionPreference = 'Stop'
$pidToWait = {pid}
try {{ Wait-Process -Id $pidToWait -Timeout 25 -ErrorAction SilentlyContinue }} catch {{}}
Start-Sleep -Milliseconds 350
$srcExe = '{src_exe}'
$dstExe = '{dst_exe}'
$srcDll = '{src_dll}'
$dstDll = '{dst_dll}'
$dstDir = '{dst_dir}'
$updateDir = '{update_dir}'

$copied = $false
for ($i = 0; $i -lt 25; $i++) {{
    try {{
        Copy-Item -LiteralPath $srcExe -Destination $dstExe -Force
        $copied = $true
        break
    }} catch {{
        Start-Sleep -Milliseconds 300
    }}
}}

if ($copied) {{
    if ($srcDll -ne '' -and (Test-Path -LiteralPath $srcDll)) {{
        try {{ Copy-Item -LiteralPath $srcDll -Destination $dstDll -Force }} catch {{}}
    }}
    Start-Process -FilePath $dstExe -WorkingDirectory $dstDir
}}

try {{ Remove-Item -LiteralPath $updateDir -Recurse -Force -ErrorAction SilentlyContinue }} catch {{}}
"#,
            pid = std::process::id(),
            src_exe = ps_single_quote(&extracted_exe.to_string_lossy()),
            dst_exe = ps_single_quote(&current_exe.to_string_lossy()),
            src_dll = ps_single_quote(&src_dll_str),
            dst_dll = ps_single_quote(&dst_dll.to_string_lossy()),
            dst_dir = ps_single_quote(&exe_dir.to_string_lossy()),
            update_dir = ps_single_quote(&update_dir.to_string_lossy()),
        );

        write_utf8_bom_file(&ps_script_path, &script)?;

        if needs_elevation {
            let elevate_cmd = build_windows_elevate_command(&ps_script_path);
            let elevated = std::process::Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", &elevate_cmd])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            let elevated_ok = elevated.map_or(false, |o| o.status.success());
            if !elevated_ok {
                let _ = std::fs::remove_file(&ps_script_path);
                let msg = format!(
                    "Installation directory requires administrator permission ({}). Please replace manually from {}",
                    exe_dir.display(),
                    staging_dir.display()
                );
                emit_progress(app, "manual_ready", downloaded_bytes, total_bytes, 0, &msg);
                let _ = std::process::Command::new("explorer.exe")
                    .arg(&staging_dir)
                    .creation_flags(CREATE_NO_WINDOW)
                    .spawn();
                return Ok(UpdateInstallResult {
                    restarted: false,
                    manual_action_required: true,
                    downloaded_path: staging_dir.to_string_lossy().to_string(),
                    message: msg,
                });
            }
        } else {
            std::process::Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-WindowStyle",
                    "Hidden",
                    "-File",
                    &ps_script_path.to_string_lossy(),
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .map_err(|e| format!("Failed to spawn updater helper: {}", e))?;
        }

        emit_progress(
            app,
            "restarting",
            downloaded_bytes,
            total_bytes,
            0,
            "Restarting Local-AI-Route...",
        );

        let app_handle = app.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_millis(250)).await;
            app_handle.exit(0);
        });

        return Ok(UpdateInstallResult {
            restarted: true,
            manual_action_required: false,
            downloaded_path: archive_path.to_string_lossy().to_string(),
            message: "Update staged; restarting application...".into(),
        });
    }

    if lower_name.ends_with(".exe") {
        emit_progress(
            app,
            "installing",
            downloaded_bytes,
            total_bytes,
            0,
            "Launching installer and restarting...",
        );

        let ps_script_path = update_dir.join("apply_nsis_update.ps1");
        let fallback_exe = dirs::data_local_dir()
            .map(|d| d.join("Local-AI-Route").join("Local-AI-Route.exe"))
            .unwrap_or_else(|| current_exe.clone());

        let script = format!(
            r#"$ErrorActionPreference = 'SilentlyContinue'
$pidToWait = {pid}
Wait-Process -Id $pidToWait -Timeout 25 -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 350
$installer = '{installer}'
$dstExe = '{dst_exe}'
$fallbackExe = '{fallback_exe}'
$updateDir = '{update_dir}'
$proc = Start-Process -FilePath $installer -ArgumentList '/S' -Wait -PassThru
if ($proc -and $proc.ExitCode -ne 0) {{
    Start-Process -FilePath $installer -Wait
}}
if (Test-Path -LiteralPath $dstExe) {{
    Start-Process -FilePath $dstExe
}} elseif (Test-Path -LiteralPath $fallbackExe) {{
    Start-Process -FilePath $fallbackExe
}}
Remove-Item -LiteralPath $updateDir -Recurse -Force -ErrorAction SilentlyContinue
"#,
            pid = std::process::id(),
            installer = ps_single_quote(&archive_path.to_string_lossy()),
            dst_exe = ps_single_quote(&current_exe.to_string_lossy()),
            fallback_exe = ps_single_quote(&fallback_exe.to_string_lossy()),
            update_dir = ps_single_quote(&update_dir.to_string_lossy()),
        );

        write_utf8_bom_file(&ps_script_path, &script)?;

        std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-WindowStyle",
                "Hidden",
                "-File",
                &ps_script_path.to_string_lossy(),
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("Failed to spawn NSIS updater helper: {}", e))?;

        emit_progress(
            app,
            "restarting",
            downloaded_bytes,
            total_bytes,
            0,
            "Installing update and restarting...",
        );

        let app_handle = app.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_millis(250)).await;
            app_handle.exit(0);
        });

        return Ok(UpdateInstallResult {
            restarted: true,
            manual_action_required: false,
            downloaded_path: archive_path.to_string_lossy().to_string(),
            message: "Installer started; application is closing to finish update...".into(),
        });
    }

    // Fallback: open containing folder / installer
    let _ = std::process::Command::new("rundll32.exe")
        .args(["url.dll,FileProtocolHandler", &archive_path.to_string_lossy()])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();

    Ok(UpdateInstallResult {
        restarted: false,
        manual_action_required: true,
        downloaded_path: archive_path.to_string_lossy().to_string(),
        message: "Downloaded update installer; please follow the installer prompts.".into(),
    })
}

#[cfg(target_os = "macos")]
fn sh_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(target_os = "macos")]
fn spawn_macos_bundle_swap(
    app: &tauri::AppHandle,
    src_app: &Path,
    current_app: &Path,
    archive_path: &Path,
    mount_point: Option<&Path>,
    staging_dir: Option<&Path>,
    downloaded_bytes: u64,
    total_bytes: u64,
) -> Result<UpdateInstallResult, String> {
    emit_progress(
        app,
        "installing",
        downloaded_bytes,
        total_bytes,
        0,
        "Replacing application bundle and restarting...",
    );

    let pid = std::process::id();
    let detach_cmd = mount_point
        .map(|m| format!("hdiutil detach {} -quiet || true; ", sh_single_quote(&m.to_string_lossy())))
        .unwrap_or_default();
    let mut cleanup_targets = Vec::new();
    if let Some(u) = archive_path.parent() {
        cleanup_targets.push(sh_single_quote(&u.to_string_lossy()));
    } else {
        cleanup_targets.push(sh_single_quote(&archive_path.to_string_lossy()));
    }
    if let Some(m) = mount_point {
        cleanup_targets.push(sh_single_quote(&m.to_string_lossy()));
    }
    if let Some(s) = staging_dir {
        cleanup_targets.push(sh_single_quote(&s.to_string_lossy()));
    }

    let script = format!(
        "while kill -0 {pid} 2>/dev/null; do sleep 0.2; done; \
         rm -rf {bak}; \
         cp -R {src} {new_app} && mv {dst} {bak} && mv {new_app} {dst} && rm -rf {bak}; \
         {detach}\
         rm -rf {clean}; \
         open -n {dst}",
        pid = pid,
        src = sh_single_quote(&src_app.to_string_lossy()),
        dst = sh_single_quote(&current_app.to_string_lossy()),
        new_app = sh_single_quote(&format!("{}.new", current_app.to_string_lossy())),
        bak = sh_single_quote(&format!("{}.bak", current_app.to_string_lossy())),
        detach = detach_cmd,
        clean = cleanup_targets.join(" "),
    );

    std::process::Command::new("sh")
        .args(["-c", &script])
        .spawn()
        .map_err(|e| format!("Failed to spawn macOS updater script: {}", e))?;

    emit_progress(
        app,
        "restarting",
        downloaded_bytes,
        total_bytes,
        0,
        "Restarting Local-AI-Route...",
    );
    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(250)).await;
        app_handle.exit(0);
    });

    Ok(UpdateInstallResult {
        restarted: true,
        manual_action_required: false,
        downloaded_path: archive_path.to_string_lossy().to_string(),
        message: "Replacing .app bundle and restarting...".into(),
    })
}

#[cfg(target_os = "macos")]
fn apply_macos_update(
    app: &tauri::AppHandle,
    archive_path: &Path,
    lower_name: &str,
    mode: InstallMode,
    downloaded_bytes: u64,
    total_bytes: u64,
) -> Result<UpdateInstallResult, String> {
    if mode != InstallMode::MacosApp {
        let _ = std::process::Command::new("open").arg(archive_path).spawn();
        return Ok(UpdateInstallResult {
            restarted: false,
            manual_action_required: true,
            downloaded_path: archive_path.to_string_lossy().to_string(),
            message: "Downloaded macOS update package.".into(),
        });
    }

    let current_app = find_current_macos_app_bundle()
        .ok_or_else(|| "Failed to locate current .app bundle".to_string())?;
    let update_dir = archive_path
        .parent()
        .ok_or_else(|| "Missing update dir".to_string())?;

    if lower_name.ends_with(".dmg") {
        emit_progress(
            app,
            "extracting",
            downloaded_bytes,
            total_bytes,
            0,
            "Mounting disk image...",
        );
        let mount_point = update_dir.join(format!("mnt_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&mount_point);

        let attach_out = std::process::Command::new("hdiutil")
            .args([
                "attach",
                &archive_path.to_string_lossy(),
                "-nobrowse",
                "-readonly",
                "-mountpoint",
                &mount_point.to_string_lossy(),
            ])
            .output()
            .map_err(|e| format!("Failed to run hdiutil: {}", e))?;

        if !attach_out.status.success() {
            let _ = std::process::Command::new("open").arg(archive_path).spawn();
            return Ok(UpdateInstallResult {
                restarted: false,
                manual_action_required: true,
                downloaded_path: archive_path.to_string_lossy().to_string(),
                message: "Opened DMG manually; please drag to Applications.".into(),
            });
        }

        let mounted_app = std::fs::read_dir(&mount_point)
            .ok()
            .and_then(|entries| {
                entries
                    .flatten()
                    .map(|e| e.path())
                    .find(|p| p.extension().map_or(false, |ext| ext.eq_ignore_ascii_case("app")))
            });

        let Some(src_app) = mounted_app else {
            let _ = std::process::Command::new("hdiutil")
                .args(["detach", &mount_point.to_string_lossy(), "-quiet"])
                .status();
            return Err("No .app bundle found inside downloaded DMG".into());
        };

        return spawn_macos_bundle_swap(
            app,
            &src_app,
            &current_app,
            archive_path,
            Some(&mount_point),
            None,
            downloaded_bytes,
            total_bytes,
        );
    }

    if lower_name.ends_with(".app.tar.gz") || lower_name.ends_with(".tar.gz") {
        emit_progress(
            app,
            "extracting",
            downloaded_bytes,
            total_bytes,
            0,
            "Extracting macOS application archive...",
        );
        let staging_dir = update_dir.join(format!("extracted_mac_{}", std::process::id()));
        if staging_dir.exists() {
            let _ = std::fs::remove_dir_all(&staging_dir);
        }
        std::fs::create_dir_all(&staging_dir)
            .map_err(|e| format!("Failed to create macOS staging dir: {}", e))?;

        let tar_out = std::process::Command::new("tar")
            .args([
                "-xzf",
                &archive_path.to_string_lossy(),
                "-C",
                &staging_dir.to_string_lossy(),
            ])
            .output()
            .map_err(|e| format!("Failed to run tar: {}", e))?;

        if tar_out.status.success() {
            let extracted_app = std::fs::read_dir(&staging_dir)
                .ok()
                .and_then(|entries| {
                    entries
                        .flatten()
                        .map(|e| e.path())
                        .find(|p| p.extension().map_or(false, |ext| ext.eq_ignore_ascii_case("app")))
                });
            if let Some(src_app) = extracted_app {
                return spawn_macos_bundle_swap(
                    app,
                    &src_app,
                    &current_app,
                    archive_path,
                    None,
                    Some(&staging_dir),
                    downloaded_bytes,
                    total_bytes,
                );
            }
        }
    }

    let _ = std::process::Command::new("open").arg(archive_path).spawn();
    Ok(UpdateInstallResult {
        restarted: false,
        manual_action_required: true,
        downloaded_path: archive_path.to_string_lossy().to_string(),
        message: "Downloaded macOS update package; please install manually.".into(),
    })
}

#[cfg(target_os = "linux")]
fn sh_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(target_os = "linux")]
fn apply_linux_update(
    app: &tauri::AppHandle,
    archive_path: &Path,
    lower_name: &str,
    mode: InstallMode,
    downloaded_bytes: u64,
    total_bytes: u64,
) -> Result<UpdateInstallResult, String> {
    use std::os::unix::fs::PermissionsExt;

    if mode == InstallMode::LinuxAppImage && lower_name.ends_with(".appimage") {
        if let Ok(appimage_path) = std::env::var("APPIMAGE") {
            let mut perms = std::fs::metadata(archive_path)
                .map_err(|e| e.to_string())?
                .permissions();
            perms.set_mode(0o755);
            let _ = std::fs::set_permissions(archive_path, perms);

            emit_progress(
                app,
                "installing",
                downloaded_bytes,
                total_bytes,
                0,
                "Replacing AppImage and restarting...",
            );

            let pid = std::process::id();
            let job_dir_cleanup = archive_path
                .parent()
                .map(|p| format!("rm -rf {}; ", sh_single_quote(&p.to_string_lossy())))
                .unwrap_or_default();
            let script = format!(
                "while kill -0 {pid} 2>/dev/null; do sleep 0.2; done; \
                 mv -f {src} {dst} && chmod +x {dst} && {cleanup}nohup {dst} >/dev/null 2>&1 &",
                pid = pid,
                src = sh_single_quote(&archive_path.to_string_lossy()),
                dst = sh_single_quote(&appimage_path),
                cleanup = job_dir_cleanup,
            );
            std::process::Command::new("sh")
                .args(["-c", &script])
                .spawn()
                .map_err(|e| format!("Failed to spawn AppImage updater: {}", e))?;

            emit_progress(
                app,
                "restarting",
                downloaded_bytes,
                total_bytes,
                0,
                "Restarting Local-AI-Route...",
            );
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(Duration::from_millis(250)).await;
                app_handle.exit(0);
            });

            return Ok(UpdateInstallResult {
                restarted: true,
                manual_action_required: false,
                downloaded_path: archive_path.to_string_lossy().to_string(),
                message: "Replacing AppImage and restarting...".into(),
            });
        }
    }

    if let Some(parent) = archive_path.parent() {
        let _ = std::process::Command::new("xdg-open").arg(parent).spawn();
    }
    Ok(UpdateInstallResult {
        restarted: false,
        manual_action_required: true,
        downloaded_path: archive_path.to_string_lossy().to_string(),
        message: "Update package downloaded; please install manually.".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semver_versions_accurately() {
        assert!(is_newer_version("v0.3.3", "0.3.2"));
        assert!(is_newer_version("0.4.0", "0.3.9"));
        assert!(is_newer_version("1.0.0", "0.9.99"));
        assert!(!is_newer_version("v0.3.2", "0.3.2"));
        assert!(!is_newer_version("0.3.1", "0.3.2"));
        assert!(is_newer_version("0.3.3", "0.3.3-beta.1"));
        assert!(is_newer_version("0.3.3-beta.2", "0.3.3-beta.1"));
        assert!(!is_newer_version("0.3.3-alpha", "0.3.3"));
    }

    #[test]
    fn evaluates_update_check_frequencies() {
        let now = DateTime::parse_from_rfc3339("2026-12-06T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        let never_checked = UpdateSettings {
            frequency: UpdateCheckFrequency::Daily,
            use_proxy: true,
            last_checked_at: None,
            skipped_version: None,
        };
        assert!(should_auto_check_now(&never_checked, now));

        let manual = UpdateSettings {
            frequency: UpdateCheckFrequency::Manual,
            ..never_checked.clone()
        };
        assert!(!should_auto_check_now(&manual, now));

        let daily_recent = UpdateSettings {
            frequency: UpdateCheckFrequency::Daily,
            last_checked_at: Some("2026-12-05T13:00:00Z".into()),
            ..never_checked.clone()
        };
        assert!(!should_auto_check_now(&daily_recent, now));

        let daily_due = UpdateSettings {
            frequency: UpdateCheckFrequency::Daily,
            last_checked_at: Some("2026-12-05T12:00:00Z".into()),
            ..never_checked.clone()
        };
        assert!(should_auto_check_now(&daily_due, now));

        let weekly_recent = UpdateSettings {
            frequency: UpdateCheckFrequency::Weekly,
            last_checked_at: Some("2026-11-30T12:00:00Z".into()),
            ..never_checked.clone()
        };
        assert!(!should_auto_check_now(&weekly_recent, now));

        let weekly_due = UpdateSettings {
            frequency: UpdateCheckFrequency::Weekly,
            last_checked_at: Some("2026-11-29T12:00:00Z".into()),
            ..never_checked.clone()
        };
        assert!(should_auto_check_now(&weekly_due, now));

        let monthly_recent = UpdateSettings {
            frequency: UpdateCheckFrequency::Monthly,
            last_checked_at: Some("2026-11-10T12:00:00Z".into()),
            ..never_checked.clone()
        };
        assert!(!should_auto_check_now(&monthly_recent, now));

        let monthly_due = UpdateSettings {
            frequency: UpdateCheckFrequency::Monthly,
            last_checked_at: Some("2026-11-06T12:00:00Z".into()),
            ..never_checked
        };
        assert!(should_auto_check_now(&monthly_due, now));
    }

    #[test]
    fn selects_correct_asset_for_each_platform_and_mode() {
        let assets = vec![
            GitHubAssetDto {
                name: "Local-AI-Route_0.3.3_x64-setup.exe".into(),
                browser_download_url: "https://example.com/setup.exe".into(),
                size: 1000,
                content_type: "application/octet-stream".into(),
            },
            GitHubAssetDto {
                name: "Local-AI-Route-v0.3.3-windows-x64-portable.zip".into(),
                browser_download_url: "https://example.com/portable.zip".into(),
                size: 900,
                content_type: "application/zip".into(),
            },
            GitHubAssetDto {
                name: "Local-AI-Route_0.3.3_universal.dmg".into(),
                browser_download_url: "https://example.com/app.dmg".into(),
                size: 1200,
                content_type: "application/x-apple-diskimage".into(),
            },
            GitHubAssetDto {
                name: "Local-AI-Route_0.3.3_amd64.AppImage".into(),
                browser_download_url: "https://example.com/app.AppImage".into(),
                size: 1100,
                content_type: "application/octet-stream".into(),
            },
            GitHubAssetDto {
                name: "Local-AI-Route_0.3.3_amd64.deb".into(),
                browser_download_url: "https://example.com/app.deb".into(),
                size: 800,
                content_type: "application/vnd.debian.binary-package".into(),
            },
        ];

        let win_portable = select_asset_for_platform(
            &assets,
            InstallMode::WindowsPortable,
            "windows",
            "x86_64",
        )
        .unwrap();
        assert_eq!(win_portable.name, "Local-AI-Route-v0.3.3-windows-x64-portable.zip");

        let win_nsis = select_asset_for_platform(
            &assets,
            InstallMode::WindowsNsis,
            "windows",
            "x86_64",
        )
        .unwrap();
        assert_eq!(win_nsis.name, "Local-AI-Route_0.3.3_x64-setup.exe");

        let mac = select_asset_for_platform(
            &assets,
            InstallMode::MacosApp,
            "macos",
            "aarch64",
        )
        .unwrap();
        assert_eq!(mac.name, "Local-AI-Route_0.3.3_universal.dmg");

        let linux = select_asset_for_platform(
            &assets,
            InstallMode::LinuxAppImage,
            "linux",
            "x86_64",
        )
        .unwrap();
        assert_eq!(linux.name, "Local-AI-Route_0.3.3_amd64.AppImage");
    }

    #[test]
    fn rejects_unsafe_asset_filenames() {
        assert!(sanitize_asset_filename("../evil.exe").is_err());
        assert!(sanitize_asset_filename("a/b.zip").is_err());
        assert!(sanitize_asset_filename("Local-AI-Route-v0.3.3-windows-x64-portable.zip").is_ok());
    }

    #[test]
    fn parses_macos_app_bundle_path_from_exe() {
        let exe = Path::new("/Applications/Local-AI-Route.app/Contents/MacOS/local-ai-route");
        let app = find_macos_app_bundle_from_exe(exe).unwrap();
        assert_eq!(app, Path::new("/Applications/Local-AI-Route.app"));
        assert!(find_macos_app_bundle_from_exe(Path::new("/usr/local/bin/local-ai-route")).is_none());
    }

    #[test]
    fn restricts_download_urls_to_project_releases() {
        assert!(validate_release_asset_url(
            "https://github.com/skyline-e/Local-AI-Route/releases/download/v0.3.3/Local-AI-Route-v0.3.3-windows-x64-portable.zip"
        ).is_ok());
        assert!(validate_release_asset_url(
            "https://github.com/other/repo/releases/download/v1.0.0/evil.exe"
        ).is_err());
        assert!(validate_release_asset_url(
            "http://github.com/skyline-e/Local-AI-Route/releases/download/v0.3.3/app.zip"
        ).is_err());
    }

    #[test]
    fn builds_safe_windows_elevate_command_for_paths_with_spaces() {
        let script = Path::new(r"C:\Users\John O'Brien\AppData\Local\Local-AI-Route\updates\job-1\apply_update.ps1");
        let cmd = build_windows_elevate_command(script);
        assert!(cmd.contains("-ErrorAction Stop"));
        assert!(cmd.contains("catch { exit 1 }"));
        assert!(cmd.contains(r#"'-File','"C:\Users\John O''Brien\AppData\Local\Local-AI-Route\updates\job-1\apply_update.ps1"'"#));
    }
}
