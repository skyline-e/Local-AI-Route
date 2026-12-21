use std::fs;
use std::path::{Path, PathBuf};

#[cfg(target_os = "macos")]
use std::collections::HashSet;
#[cfg(target_os = "macos")]
use std::ffi::{c_char, c_int, CString};
#[cfg(target_os = "macos")]
use std::os::unix::ffi::OsStrExt;
#[cfg(target_os = "macos")]
use std::os::unix::fs::PermissionsExt;
#[cfg(target_os = "macos")]
use std::process::Command;

fn is_app_bundle_dir(path: &Path) -> bool {
    path.is_dir()
        && (path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
            || path.join("Contents").join("MacOS").is_dir())
}

/// Fallback/cross-platform test parser for XML `Info.plist`.
/// On macOS, `resolve_bundle_main_executable_from_bundle` queries `NSBundle` first,
/// which natively handles binary plists and XML entities.
fn extract_plist_string_value_with_re(plist_content: &str, re: &regex::Regex) -> Option<String> {
    re.captures(plist_content)
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str().trim().to_string())
        .filter(|s| !s.is_empty())
}

fn extract_cf_bundle_executable_from_xml(plist_content: &str) -> Option<String> {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(r"<key>CFBundleExecutable</key>\s*<string>([^<]+)</string>")
            .expect("valid regex")
    });
    extract_plist_string_value_with_re(plist_content, re)
}

fn extract_cf_bundle_identifier_from_xml(plist_content: &str) -> Option<String> {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(r"<key>CFBundleIdentifier</key>\s*<string>([^<]+)</string>")
            .expect("valid regex")
    });
    extract_plist_string_value_with_re(plist_content, re)
}

/// Reads `CFBundleIdentifier` from a `.app` bundle path or an executable inside `Contents/MacOS/`.
/// On macOS, queries `NSBundle` first to support binary `Info.plist` files.
pub fn get_bundle_identifier(path_str: &str) -> Option<String> {
    let p = Path::new(path_str);
    let bundle = if is_app_bundle_dir(p) {
        p.to_path_buf()
    } else {
        let resolved = resolve_executable_for_launch(path_str);
        resolve_app_bundle_for_launch(path_str, &resolved)?
    };

    #[cfg(target_os = "macos")]
    {
        use objc2::rc::autoreleasepool;
        use objc2_foundation::{NSBundle, NSURL};

        let ns_id = autoreleasepool(|_| {
            let url = NSURL::from_directory_path(&bundle)?;
            let ns_bundle = NSBundle::bundleWithURL(&url)?;
            ns_bundle.bundleIdentifier().map(|s| s.to_string())
        });
        if let Some(id) = ns_id.filter(|s| !s.is_empty()) {
            return Some(id);
        }
    }

    let plist_path = bundle.join("Contents").join("Info.plist");
    let content = fs::read_to_string(&plist_path).ok()?;
    extract_cf_bundle_identifier_from_xml(&content)
}

fn resolve_bundle_main_executable_from_bundle(bundle: &Path) -> Option<PathBuf> {
    // 1. On macOS, query NSBundle first so both XML and binary Info.plist files are supported.
    #[cfg(target_os = "macos")]
    {
        use objc2::rc::autoreleasepool;
        use objc2_foundation::{NSBundle, NSURL};

        let ns_exe = autoreleasepool(|_| {
            let url = NSURL::from_directory_path(bundle)?;
            let ns_bundle = NSBundle::bundleWithURL(&url)?;
            let exe_url = ns_bundle.executableURL()?;
            exe_url.to_file_path()
        });
        if let Some(exe) = ns_exe {
            if exe.is_file() {
                return Some(exe);
            }
        }
    }

    // 2. Parse CFBundleExecutable from XML Info.plist
    let plist_path = bundle.join("Contents").join("Info.plist");
    if let Ok(content) = fs::read_to_string(&plist_path) {
        if let Some(exe_name) = extract_cf_bundle_executable_from_xml(&content) {
            let exe = bundle.join("Contents").join("MacOS").join(exe_name);
            if exe.is_file() {
                return Some(exe);
            }
        }
    }

    None
}

pub fn resolve_executable_for_launch(path_str: &str) -> String {
    let p = Path::new(path_str);
    if is_app_bundle_dir(p) {
        if let Some(exe) = resolve_bundle_main_executable_from_bundle(p) {
            return exe.to_string_lossy().to_string();
        }

        // Fallback: take the first regular file in Contents/MacOS
        let macos_dir = p.join("Contents").join("MacOS");
        if let Ok(entries) = fs::read_dir(&macos_dir) {
            for entry in entries.filter_map(|e| e.ok()) {
                let candidate = entry.path();
                if candidate.is_file() {
                    return candidate.to_string_lossy().to_string();
                }
            }
        }
    }
    path_str.to_string()
}

fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn extract_enclosing_app_bundle_for_main_exe(exe_path: &Path) -> Option<PathBuf> {
    let macos_dir = exe_path.parent()?;
    if !macos_dir
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("MacOS"))
    {
        return None;
    }
    let contents_dir = macos_dir.parent()?;
    if !contents_dir
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("Contents"))
    {
        return None;
    }
    let bundle_dir = contents_dir.parent()?;
    if !bundle_dir.is_dir()
        || !bundle_dir
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
    {
        return None;
    }

    // Only treat this path as a GUI .app bundle launch if it matches the bundle's main executable,
    // so auxiliary CLI tools placed inside Contents/MacOS/ still run directly as executables.
    if let Some(main_exe) = resolve_bundle_main_executable_from_bundle(bundle_dir) {
        if paths_refer_to_same_file(&main_exe, exe_path) {
            return Some(bundle_dir.to_path_buf());
        }
        return None;
    }

    let fallback_resolved = resolve_executable_for_launch(&bundle_dir.to_string_lossy());
    if paths_refer_to_same_file(Path::new(&fallback_resolved), exe_path) {
        return Some(bundle_dir.to_path_buf());
    }

    None
}

/// Resolves the macOS `.app` bundle directory to pass to `NSWorkspace.openApplication`,
/// or `None` if the target is a standalone CLI / non-bundle executable or auxiliary helper binary.
pub fn resolve_app_bundle_for_launch(original_exe: &str, resolved_exe: &str) -> Option<PathBuf> {
    let orig_path = Path::new(original_exe);
    if orig_path.is_dir()
        && orig_path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
        && orig_path.join("Contents").join("MacOS").is_dir()
    {
        return Some(orig_path.to_path_buf());
    }

    let resolved_path = Path::new(resolved_exe);
    if let Some(bundle) = extract_enclosing_app_bundle_for_main_exe(resolved_path) {
        return Some(bundle);
    }

    if let Ok(canon) = fs::canonicalize(resolved_path) {
        if canon != resolved_path {
            if let Some(bundle) = extract_enclosing_app_bundle_for_main_exe(&canon) {
                return Some(bundle);
            }
        }
    }

    None
}

/// Builds the environment overrides dictionary for `NSWorkspaceOpenConfiguration.environment`.
///
/// - In proxy mode: injects the configured proxy variables (`HTTP_PROXY`, `HTTPS_PROXY`, etc.).
/// - In direct mode: keeps the dictionary empty when no proxy variables are present in
///   `launchd`, and only overrides inherited `launchd` proxy keys to `""` so
///   LaunchServices neutralizes stale proxy settings without polluting clean environments.
pub fn build_nsworkspace_environment(
    proxy_enabled: bool,
    proxy_env_vars: &[(String, String)],
    inherited_proxy_keys: &[String],
) -> Vec<(String, String)> {
    if proxy_enabled {
        return proxy_env_vars.to_vec();
    }

    let mut seen = std::collections::HashSet::new();
    let mut overrides = Vec::new();
    for key in inherited_proxy_keys {
        if seen.insert(key.as_str()) {
            overrides.push((key.clone(), String::new()));
        }
    }
    overrides
}

/// Builds raw `KEY=VALUE` byte entries for non-`.app` executables spawned via `posix_spawn`.
/// Removes all `PROXY_ENV_KEYS` from `base_env` (preserving arbitrary non-UTF8 Unix values),
/// then appends `proxy_env_vars` when `proxy_enabled` is true.
pub fn build_disclaimed_env_bytes(
    base_env: &[(Vec<u8>, Vec<u8>)],
    proxy_env_vars: &[(String, String)],
    proxy_enabled: bool,
) -> Vec<Vec<u8>> {
    let mut entries = Vec::with_capacity(base_env.len() + proxy_env_vars.len());
    for (k, v) in base_env {
        if crate::core::proxy::PROXY_ENV_KEYS
            .iter()
            .any(|proxy_key| proxy_key.as_bytes() == k.as_slice())
        {
            continue;
        }
        let mut entry = Vec::with_capacity(k.len() + 1 + v.len());
        entry.extend_from_slice(k);
        entry.push(b'=');
        entry.extend_from_slice(v);
        entries.push(entry);
    }

    if proxy_enabled {
        for (k, v) in proxy_env_vars {
            let mut entry = Vec::with_capacity(k.len() + 1 + v.len());
            entry.extend_from_slice(k.as_bytes());
            entry.push(b'=');
            entry.extend_from_slice(v.as_bytes());
            entries.push(entry);
        }
    }

    entries
}

/// Queries the user's `launchd` GUI session for any non-empty proxy variables.
///
/// Only checks `launchd` (via `launchctl getenv`) rather than `std::env`, because apps launched
/// through `NSWorkspace` inherit the `launchd` user-session environment, not the launcher's
/// transient shell/terminal environment.
#[cfg(target_os = "macos")]
fn detect_launchd_proxy_env_keys() -> Vec<String> {
    let mut inherited = Vec::new();
    for &key in crate::core::proxy::PROXY_ENV_KEYS {
        let in_launchd = Command::new("/bin/launchctl")
            .args(["getenv", key])
            .output()
            .ok()
            .filter(|out| out.status.success())
            .map(|out| !String::from_utf8_lossy(&out.stdout).trim().is_empty())
            .unwrap_or(false);
        if in_launchd {
            inherited.push(key.to_string());
        }
    }
    inherited
}

#[cfg(target_os = "macos")]
fn launch_app_bundle_via_nsworkspace(
    bundle_path: &Path,
    cli_args: &[String],
    env_overrides: &[(String, String)],
) -> Result<u32, String> {
    use block2::RcBlock;
    use objc2::rc::autoreleasepool;
    use objc2_app_kit::{NSRunningApplication, NSWorkspace, NSWorkspaceOpenConfiguration};
    use objc2_foundation::{NSArray, NSDictionary, NSError, NSString, NSURL};
    use std::sync::{mpsc, Arc, Mutex};
    use std::time::Duration;

    let (tx, rx) = mpsc::channel::<Result<u32, String>>();
    let tx = Arc::new(Mutex::new(Some(tx)));

    let completion: RcBlock<dyn Fn(*mut NSRunningApplication, *mut NSError)> =
        RcBlock::new(move |app: *mut NSRunningApplication, err: *mut NSError| {
            let result = if !err.is_null() {
                let err_ref = unsafe { &*err };
                Err(format!("NSWorkspace launch failed: {}", err_ref))
            } else if !app.is_null() {
                let app_ref = unsafe { &*app };
                let pid = app_ref.processIdentifier();
                if pid > 0 {
                    Ok(pid as u32)
                } else {
                    Err(format!(
                        "NSWorkspace launched app but returned invalid PID: {} (terminated={})",
                        pid,
                        app_ref.isTerminated()
                    ))
                }
            } else {
                Err("NSWorkspace launch returned neither application nor error".to_string())
            };

            if let Ok(mut guard) = tx.lock() {
                if let Some(sender) = guard.take() {
                    let _ = sender.send(result);
                }
            }
        });

    autoreleasepool(|_| -> Result<(), String> {
        let app_url = NSURL::from_directory_path(bundle_path)
            .ok_or_else(|| format!("Invalid macOS app bundle path: {}", bundle_path.display()))?;

        let config = NSWorkspaceOpenConfiguration::configuration();
        config.setActivates(true);
        config.setCreatesNewApplicationInstance(false);
        config.setAllowsRunningApplicationSubstitution(false);

        if !cli_args.is_empty() {
            let ns_args: Vec<_> = cli_args.iter().map(|arg| NSString::from_str(arg)).collect();
            let args_array = NSArray::from_retained_slice(&ns_args);
            config.setArguments(&args_array);
        }

        if !env_overrides.is_empty() {
            let ns_keys: Vec<_> = env_overrides
                .iter()
                .map(|(k, _)| NSString::from_str(k))
                .collect();
            let ns_vals: Vec<_> = env_overrides
                .iter()
                .map(|(_, v)| NSString::from_str(v))
                .collect();
            let key_refs: Vec<&NSString> = ns_keys.iter().map(|s| &**s).collect();
            let val_refs: Vec<&NSString> = ns_vals.iter().map(|s| &**s).collect();
            let env_dict = NSDictionary::from_slices(&key_refs, &val_refs);
            config.setEnvironment(&env_dict);
        }

        let workspace = NSWorkspace::sharedWorkspace();
        workspace.openApplicationAtURL_configuration_completionHandler(
            &app_url,
            &config,
            Some(&*completion),
        );

        Ok(())
    })?;

    rx.recv_timeout(Duration::from_secs(30)).map_err(|e| {
        format!(
            "Timed out waiting for NSWorkspace to launch app (the app may still be verifying or starting in the background): {}",
            e
        )
    })?
}

#[cfg(target_os = "macos")]
fn spawn_disclaimed_process(
    resolved_exe: &str,
    cli_args: &[String],
    work_dir: Option<&Path>,
    proxy_env_vars: &[(String, String)],
    proxy_enabled: bool,
) -> Result<u32, String> {
    type SetDisclaimFn = unsafe extern "C" fn(*mut libc::posix_spawnattr_t, c_int) -> c_int;
    type AddChdirNpFn =
        unsafe extern "C" fn(*mut libc::posix_spawn_file_actions_t, *const c_char) -> c_int;

    struct SpawnAttrGuard(libc::posix_spawnattr_t);
    impl Drop for SpawnAttrGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = libc::posix_spawnattr_destroy(&mut self.0);
            }
        }
    }

    struct FileActionsGuard(libc::posix_spawn_file_actions_t);
    impl Drop for FileActionsGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = libc::posix_spawn_file_actions_destroy(&mut self.0);
            }
        }
    }

    let sym_name = CString::new("responsibility_spawnattrs_setdisclaim")
        .map_err(|e| format!("Invalid symbol name: {}", e))?;
    let sym_ptr = unsafe { libc::dlsym(libc::RTLD_DEFAULT, sym_name.as_ptr()) };
    if sym_ptr.is_null() {
        return Err("responsibility_spawnattrs_setdisclaim unavailable".to_string());
    }
    let set_disclaim: SetDisclaimFn = unsafe { std::mem::transmute(sym_ptr) };

    let mut raw_attr: libc::posix_spawnattr_t = std::ptr::null_mut();
    let rc = unsafe { libc::posix_spawnattr_init(&mut raw_attr) };
    if rc != 0 {
        return Err(format!("posix_spawnattr_init failed: {}", rc));
    }
    let mut attr = SpawnAttrGuard(raw_attr);

    let rc = unsafe { set_disclaim(&mut attr.0, 1) };
    if rc != 0 {
        return Err(format!("responsibility_spawnattrs_setdisclaim failed: {}", rc));
    }

    // Restore SIGPIPE to SIG_DFL so spawned CLI binaries do not inherit Rust's SIG_IGN.
    let mut sigdefault: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        if libc::sigemptyset(&mut sigdefault) == 0
            && libc::sigaddset(&mut sigdefault, libc::SIGPIPE) == 0
            && libc::posix_spawnattr_setsigdefault(&mut attr.0, &sigdefault) == 0
        {
            let mut flags: libc::c_short = 0;
            if libc::posix_spawnattr_getflags(&attr.0, &mut flags) == 0 {
                let _ = libc::posix_spawnattr_setflags(
                    &mut attr.0,
                    flags | (libc::POSIX_SPAWN_SETSIGDEF as libc::c_short),
                );
            }
        }
    }

    let mut file_actions_guard: Option<FileActionsGuard> = None;
    if let Some(dir) = work_dir {
        if let Ok(chdir_sym) = CString::new("posix_spawn_file_actions_addchdir_np") {
            let chdir_ptr = unsafe { libc::dlsym(libc::RTLD_DEFAULT, chdir_sym.as_ptr()) };
            if !chdir_ptr.is_null() {
                let addchdir_np: AddChdirNpFn = unsafe { std::mem::transmute(chdir_ptr) };
                let mut raw_actions: libc::posix_spawn_file_actions_t = std::ptr::null_mut();
                if unsafe { libc::posix_spawn_file_actions_init(&mut raw_actions) } == 0 {
                    let mut guard = FileActionsGuard(raw_actions);
                    if let Ok(dir_cstr) = CString::new(dir.as_os_str().as_bytes()) {
                        if unsafe { addchdir_np(&mut guard.0, dir_cstr.as_ptr()) } == 0 {
                            file_actions_guard = Some(guard);
                        }
                    }
                }
            }
        }
    }

    let exe_cstr = CString::new(Path::new(resolved_exe).as_os_str().as_bytes())
        .map_err(|e| format!("Invalid executable path: {}", e))?;

    let mut argv_storage = Vec::with_capacity(cli_args.len() + 1);
    argv_storage.push(exe_cstr.clone());
    for arg in cli_args {
        argv_storage.push(
            CString::new(arg.as_bytes()).map_err(|e| format!("Invalid CLI argument: {}", e))?,
        );
    }
    let mut argv_ptrs: Vec<*mut c_char> = argv_storage
        .iter()
        .map(|s| s.as_ptr().cast_mut())
        .collect();
    argv_ptrs.push(std::ptr::null_mut());

    let base_env: Vec<(Vec<u8>, Vec<u8>)> = std::env::vars_os()
        .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
        .collect();
    let env_storage: Vec<CString> =
        build_disclaimed_env_bytes(&base_env, proxy_env_vars, proxy_enabled)
            .into_iter()
            .filter_map(|entry| CString::new(entry).ok())
            .collect();
    let mut envp_ptrs: Vec<*mut c_char> = env_storage
        .iter()
        .map(|s| s.as_ptr().cast_mut())
        .collect();
    envp_ptrs.push(std::ptr::null_mut());

    let file_actions_ptr = file_actions_guard
        .as_ref()
        .map(|g| &g.0 as *const libc::posix_spawn_file_actions_t)
        .unwrap_or(std::ptr::null());

    let mut pid: libc::pid_t = 0;
    let spawn_rc = unsafe {
        libc::posix_spawn(
            &mut pid,
            exe_cstr.as_ptr(),
            file_actions_ptr,
            &attr.0,
            argv_ptrs.as_ptr(),
            envp_ptrs.as_ptr(),
        )
    };

    if spawn_rc == 0 && pid > 0 {
        // Reap the child process asynchronously after exit to avoid accumulating zombies.
        let _ = std::thread::Builder::new()
            .name(format!("reap-{}", pid))
            .spawn(move || {
                let mut status: c_int = 0;
                loop {
                    let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
                    if waited == -1
                        && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
                    {
                        continue;
                    }
                    break;
                }
            });
        Ok(pid as u32)
    } else {
        Err(format!(
            "posix_spawn failed: {}",
            std::io::Error::from_raw_os_error(spawn_rc)
        ))
    }
}

/// Launches a target application on macOS while preserving the target app's own TCC identity.
///
/// - GUI `.app` bundles are launched through `NSWorkspace.openApplicationAtURL:configuration:completionHandler:`
///   so LaunchServices/launchd starts the app as its own responsible process with proxy args and env.
/// - Non-`.app` binaries (CLI tools or auxiliary executables) are spawned via `posix_spawn` with
///   `responsibility_spawnattrs_setdisclaim`, falling back to `std::process::Command::spawn()`.
#[cfg(target_os = "macos")]
pub fn launch_target_process(
    original_exe: &str,
    resolved_exe: &str,
    cli_args: &[String],
    proxy_env_vars: &[(String, String)],
    proxy_enabled: bool,
) -> Result<u32, String> {
    if let Some(bundle_path) = resolve_app_bundle_for_launch(original_exe, resolved_exe) {
        let inherited_keys = if proxy_enabled {
            Vec::new()
        } else {
            detect_launchd_proxy_env_keys()
        };
        let env_overrides =
            build_nsworkspace_environment(proxy_enabled, proxy_env_vars, &inherited_keys);
        return launch_app_bundle_via_nsworkspace(&bundle_path, cli_args, &env_overrides);
    }

    let work_dir = Path::new(resolved_exe).parent().filter(|p| p.is_dir());
    match spawn_disclaimed_process(
        resolved_exe,
        cli_args,
        work_dir,
        proxy_env_vars,
        proxy_enabled,
    ) {
        Ok(pid) => return Ok(pid),
        Err(e) => {
            eprintln!(
                "[WARN] Disclaimed posix_spawn failed ({}), falling back to Command::spawn",
                e
            );
        }
    }

    let mut cmd = Command::new(resolved_exe);
    if let Some(parent) = work_dir {
        cmd.current_dir(parent);
    }
    if !cli_args.is_empty() {
        cmd.args(cli_args);
    }
    if proxy_enabled {
        for (k, v) in proxy_env_vars {
            cmd.env(k, v);
        }
    } else {
        for &k in crate::core::proxy::PROXY_ENV_KEYS {
            cmd.env_remove(k);
        }
    }

    cmd.spawn()
        .map(|child| child.id())
        .map_err(|e| format!("Failed to spawn process: {}", e))
}

#[cfg(target_os = "macos")]
pub fn discover_target_executable(app_id: &str) -> Option<String> {
    let bundle_candidates: &[&str] = match app_id {
        "chatgpt" => &["ChatGPT.app", "Codex.app"],
        "claude" => &["Claude.app", "Claude Desktop.app"],
        "gemini" => &["Gemini.app", "Google Gemini.app"],
        "antigravity-app" => &["Antigravity.app"],
        "antigravity-ide" => &["Antigravity IDE.app", "AntigravityIDE.app"],
        "factory" => &["Factory.app", "Factory Desktop.app"],
        _ => return None,
    };

    let home = std::env::var("HOME").unwrap_or_default();
    let mut roots = vec![
        PathBuf::from("/Applications"),
        PathBuf::from("/System/Applications"),
    ];
    if !home.is_empty() {
        roots.push(PathBuf::from(&home).join("Applications"));
    }

    for root in &roots {
        for &bundle_name in bundle_candidates {
            let bundle = root.join(bundle_name);
            if bundle.is_dir() {
                let resolved = resolve_executable_for_launch(&bundle.to_string_lossy());
                if Path::new(&resolved).is_file() {
                    return Some(resolved);
                }
            }
        }
    }

    // Fallback: search via macOS Spotlight mdfind
    for &bundle_name in bundle_candidates {
        if let Ok(output) = Command::new("mdfind").args(["-name", bundle_name]).output() {
            if output.status.success() {
                let out_str = String::from_utf8_lossy(&output.stdout);
                for line in out_str.lines() {
                    let trimmed = line.trim();
                    if trimmed.ends_with(bundle_name) && Path::new(trimmed).is_dir() {
                        let resolved = resolve_executable_for_launch(trimmed);
                        if Path::new(&resolved).is_file() {
                            return Some(resolved);
                        }
                    }
                }
            }
        }
    }

    None
}

#[cfg(target_os = "macos")]
pub fn request_graceful_close(pids: &[u32]) -> bool {
    let mut sent = false;
    for &pid in pids {
        if super::is_protected_pid(pid) {
            continue;
        }
        let Ok(raw_pid) = i32::try_from(pid) else {
            continue;
        };
        unsafe {
            if libc::kill(raw_pid, libc::SIGTERM) == 0 {
                sent = true;
            }
        }
    }
    sent
}

#[cfg(target_os = "macos")]
pub fn force_kill_pid(pid: u32) -> bool {
    if super::is_protected_pid(pid) {
        return false;
    }
    let Ok(raw_pid) = i32::try_from(pid) else {
        return false;
    };
    unsafe { libc::kill(raw_pid, libc::SIGKILL) == 0 }
}

#[cfg(target_os = "macos")]
pub fn get_process_tcp_connections(pids: &HashSet<u32>, proxy_port: u16) -> Vec<String> {
    if pids.is_empty() {
        return Vec::new();
    }

    let pid_csv = pids
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",");

    let output = match Command::new("lsof")
        .args(["-n", "-P", "-iTCP", "-sTCP:ESTABLISHED", "-a", "-p", &pid_csv])
        .output()
    {
        Ok(out) => out,
        Err(_) => return Vec::new(),
    };

    if !output.status.success() {
        return Vec::new();
    }

    let text = String::from_utf8_lossy(&output.stdout);
    let mut records = Vec::new();

    for line in text.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        // lsof output format: COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME
        if parts.len() < 8 {
            continue;
        }

        // Connection endpoint string is in the last column
        let name = match parts.last() {
            Some(&n) if n.contains("->") => n,
            _ => continue,
        };

        let (local, remote) = match name.split_once("->") {
            Some((l, r)) => (l, r),
            None => continue,
        };

        // Locate PID token belonging to our target pids set (robust against process names with spaces)
        let pid = match parts.iter().find_map(|s| s.parse::<u32>().ok().filter(|p| pids.contains(p))) {
            Some(p) => p,
            None => continue,
        };

        let is_proxy = remote.ends_with(&format!(":{}", proxy_port));
        let proxy_tag = if is_proxy { " [指向代理端口]" } else { "" };

        records.push(format!(
            "PID: {:<5} | TCP {:>21} -> {:>21} [ESTABLISHED]{}",
            pid, local, remote, proxy_tag
        ));
    }

    records
}

#[cfg(target_os = "macos")]
pub fn create_desktop_shortcut(
    app_id: &str,
    app_name: &str,
    target_icon_exe: &str,
) -> Result<String, String> {
    let desktop = dirs::desktop_dir().ok_or_else(|| "无法获取桌面目录路径".to_string())?;
    let current_exe = std::env::current_exe().map_err(|e| format!("获取当前程序路径失败: {}", e))?;

    let app_bundle_name = format!("{} (代理).app", app_name);
    let target_app_path = desktop.join(&app_bundle_name);

    if target_app_path.exists() {
        let _ = fs::remove_dir_all(&target_app_path);
    }

    let exe_escaped = current_exe
        .to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let app_escaped = app_id.replace('\\', "\\\\").replace('"', "\\\"");

    let script = format!(
        "do shell script quoted form of \"{}\" & \" --launch \" & quoted form of \"{}\" & \" > /dev/null 2>&1 &\"",
        exe_escaped, app_escaped
    );

    let osacompile_res = Command::new("osacompile")
        .args(["-e", &script, "-o", &target_app_path.to_string_lossy()])
        .output();

    if let Ok(out) = osacompile_res {
        if out.status.success() {
            if !target_icon_exe.is_empty() {
                let target_path = Path::new(target_icon_exe);
                let bundle_dir = if target_path.to_string_lossy().contains(".app") {
                    let mut curr = target_path;
                    while let Some(parent) = curr.parent() {
                        if curr.extension().map_or(false, |ext| ext.eq_ignore_ascii_case("app")) {
                            break;
                        }
                        curr = parent;
                    }
                    Some(curr)
                } else {
                    None
                };

                if let Some(bundle) = bundle_dir {
                    let res_dir = bundle.join("Contents").join("Resources");
                    if let Ok(entries) = fs::read_dir(res_dir) {
                        for entry in entries.filter_map(|e| e.ok()) {
                            let p = entry.path();
                            if p.extension().map_or(false, |ext| ext.eq_ignore_ascii_case("icns")) {
                                let dest_icon = target_app_path.join("Contents/Resources/applet.icns");
                                let _ = fs::copy(&p, dest_icon);
                                break;
                            }
                        }
                    }
                }
            }
            return Ok(target_app_path.to_string_lossy().to_string());
        }
    }

    // Fallback: generate a .command executable shell script
    let cmd_name = format!("{} (代理).command", app_name);
    let cmd_path = desktop.join(cmd_name);
    let script_content = format!(
        "#!/bin/bash\nexec \"{}\" --launch \"{}\" >/dev/null 2>&1 &\n",
        current_exe.to_string_lossy(),
        app_id
    );

    fs::write(&cmd_path, script_content).map_err(|e| format!("写入快捷方式脚本失败: {}", e))?;

    let mut perms = fs::metadata(&cmd_path).map_err(|e| e.to_string())?.permissions();
    perms.set_mode(0o755);
    let _ = fs::set_permissions(&cmd_path, perms);

    Ok(cmd_path.to_string_lossy().to_string())
}

#[cfg(target_os = "macos")]
pub fn show_native_message_box(title: &str, message: &str) {
    if Command::new("osascript")
        .args([
            "-e",
            "on run {alertTitle, alertMessage}",
            "-e",
            "display alert alertTitle message alertMessage as critical buttons {\"好\"} default button \"好\"",
            "-e",
            "end run",
            "--",
            title,
            message,
        ])
        .spawn()
        .is_ok()
    {
        return;
    }

    eprintln!("{}: {}", title, message);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::models::ProxyConfig;
    use crate::core::proxy::build_proxy_env_vars;

    fn create_mock_app_bundle(
        root: &Path,
        bundle_name: &str,
        exe_name: &str,
        write_plist: bool,
    ) -> (PathBuf, PathBuf) {
        let bundle = root.join(bundle_name);
        let macos_dir = bundle.join("Contents").join("MacOS");
        fs::create_dir_all(&macos_dir).expect("create Contents/MacOS");

        if write_plist {
            let plist = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                 <plist version=\"1.0\"><dict>\n\
                 <key>CFBundleExecutable</key>\n\
                 <string>{}</string>\n\
                 </dict></plist>",
                exe_name
            );
            fs::write(bundle.join("Contents").join("Info.plist"), plist).expect("write Info.plist");
        }

        let exe = macos_dir.join(exe_name);
        fs::write(&exe, b"#!/bin/sh\n").expect("write mock exe");
        (bundle, exe)
    }

    #[test]
    fn test_resolve_app_bundle_for_launch_all_gui_apps() {
        let tmp = tempfile::tempdir().expect("tempdir");
        for (bundle_name, exe_name) in [
            ("Antigravity.app", "Antigravity"),
            ("Antigravity IDE.app", "Electron"),
            ("ChatGPT.app", "ChatGPT"),
            ("Claude.app", "Claude"),
            ("Gemini.app", "Gemini"),
            ("Factory.app", "Factory"),
        ] {
            let (bundle, exe) = create_mock_app_bundle(tmp.path(), bundle_name, exe_name, true);
            let bundle_str = bundle.to_string_lossy().to_string();
            let exe_str = exe.to_string_lossy().to_string();

            // Resolved from .app directory
            let resolved_from_bundle = resolve_executable_for_launch(&bundle_str);
            assert_eq!(Path::new(&resolved_from_bundle), exe.as_path());
            assert_eq!(
                resolve_app_bundle_for_launch(&bundle_str, &resolved_from_bundle),
                Some(bundle.clone())
            );

            // Resolved from inner Contents/MacOS/<exe> (as stored by discover_target_executable)
            let resolved_from_exe = resolve_executable_for_launch(&exe_str);
            assert_eq!(Path::new(&resolved_from_exe), exe.as_path());
            assert_eq!(
                resolve_app_bundle_for_launch(&exe_str, &resolved_from_exe),
                Some(bundle)
            );
        }
    }

    #[test]
    fn test_resolve_app_bundle_rejects_auxiliary_and_cli_binaries() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (bundle, main_exe) =
            create_mock_app_bundle(tmp.path(), "Antigravity.app", "Antigravity", true);

        let aux_cli = bundle.join("Contents").join("MacOS").join("cli-helper");
        fs::write(&aux_cli, b"helper").expect("write aux cli");

        let sidecar_dir = bundle.join("Contents").join("Resources").join("bin");
        fs::create_dir_all(&sidecar_dir).expect("create sidecar dir");
        let sidecar = sidecar_dir.join("language_server");
        fs::write(&sidecar, b"sidecar").expect("write sidecar");

        let standalone_cli = tmp.path().join("droid");
        fs::write(&standalone_cli, b"cli").expect("write standalone cli");

        assert_eq!(
            resolve_app_bundle_for_launch(
                &main_exe.to_string_lossy(),
                &main_exe.to_string_lossy()
            ),
            Some(bundle)
        );
        assert_eq!(
            resolve_app_bundle_for_launch(
                &aux_cli.to_string_lossy(),
                &aux_cli.to_string_lossy()
            ),
            None
        );
        assert_eq!(
            resolve_app_bundle_for_launch(
                &sidecar.to_string_lossy(),
                &sidecar.to_string_lossy()
            ),
            None
        );
        assert_eq!(
            resolve_app_bundle_for_launch(
                &standalone_cli.to_string_lossy(),
                &standalone_cli.to_string_lossy()
            ),
            None
        );
    }

    #[test]
    fn test_resolve_app_bundle_fallback_without_info_plist() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (bundle, exe) = create_mock_app_bundle(tmp.path(), "CustomTool.app", "CustomTool", false);
        let exe_str = exe.to_string_lossy().to_string();

        assert_eq!(
            resolve_app_bundle_for_launch(&exe_str, &exe_str),
            Some(bundle)
        );
    }

    #[test]
    fn test_get_bundle_identifier_from_bundle_and_exe() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (bundle, exe) = create_mock_app_bundle(tmp.path(), "Gemini.app", "Gemini", false);
        let plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>Gemini</string>
  <key>CFBundleIdentifier</key><string>com.google.GeminiMacOS</string>
</dict></plist>"#;
        fs::write(bundle.join("Contents").join("Info.plist"), plist).expect("write Info.plist");

        assert_eq!(
            get_bundle_identifier(&bundle.to_string_lossy()),
            Some("com.google.GeminiMacOS".to_string())
        );
        assert_eq!(
            get_bundle_identifier(&exe.to_string_lossy()),
            Some("com.google.GeminiMacOS".to_string())
        );
        assert_eq!(
            get_bundle_identifier(&tmp.path().join("standalone").to_string_lossy()),
            None
        );
    }

    #[test]
    fn test_build_nsworkspace_environment_proxy_and_direct_modes() {
        let proxy = ProxyConfig::default();
        let proxy_vars = build_proxy_env_vars(&proxy);

        // Proxy enabled: passes all proxy env vars including NODE_USE_ENV_PROXY=1
        let enabled_env = build_nsworkspace_environment(true, &proxy_vars, &[]);
        assert_eq!(enabled_env, proxy_vars);
        assert!(enabled_env
            .iter()
            .any(|(k, v)| k == "HTTPS_PROXY" && v == "http://127.0.0.1:7890"));
        assert!(enabled_env
            .iter()
            .any(|(k, v)| k == "NODE_USE_ENV_PROXY" && v == "1"));

        // Direct mode with clean launchd/process env: no overrides needed
        let clean_direct_env = build_nsworkspace_environment(false, &proxy_vars, &[]);
        assert!(clean_direct_env.is_empty());

        // Direct mode with inherited launchd proxy env: explicitly neutralizes inherited keys
        let inherited = vec![
            "HTTPS_PROXY".to_string(),
            "HTTP_PROXY".to_string(),
            "HTTPS_PROXY".to_string(),
            "NODE_USE_ENV_PROXY".to_string(),
        ];
        let cleared_direct_env = build_nsworkspace_environment(false, &proxy_vars, &inherited);
        assert_eq!(
            cleared_direct_env,
            vec![
                ("HTTPS_PROXY".to_string(), String::new()),
                ("HTTP_PROXY".to_string(), String::new()),
                ("NODE_USE_ENV_PROXY".to_string(), String::new()),
            ]
        );
    }

    #[test]
    fn test_build_disclaimed_env_bytes_strips_and_replaces_proxy_keys() {
        let proxy = ProxyConfig::default();
        let proxy_vars = build_proxy_env_vars(&proxy);
        let base_env: Vec<(Vec<u8>, Vec<u8>)> = vec![
            (b"HOME".to_vec(), b"/Users/tester".to_vec()),
            (b"HTTPS_PROXY".to_vec(), b"http://127.0.0.1:9999".to_vec()),
            (b"http_proxy".to_vec(), b"http://127.0.0.1:9999".to_vec()),
            (b"NODE_USE_ENV_PROXY".to_vec(), b"1".to_vec()),
            (b"RAW_BYTES".to_vec(), vec![0xff, 0xfe]),
        ];

        // Direct mode removes all proxy keys and preserves unrelated vars (including non-UTF8 values)
        let direct = build_disclaimed_env_bytes(&base_env, &proxy_vars, false);
        assert_eq!(
            direct,
            vec![
                b"HOME=/Users/tester".to_vec(),
                [b"RAW_BYTES=".as_slice(), &[0xff, 0xfe]].concat(),
            ]
        );

        // Proxy mode replaces old proxy keys with current proxy config
        let proxied = build_disclaimed_env_bytes(&base_env, &proxy_vars, true);
        assert!(proxied.contains(&b"HOME=/Users/tester".to_vec()));
        assert!(proxied.contains(&[b"RAW_BYTES=".as_slice(), &[0xff, 0xfe]].concat()));
        assert!(!proxied.contains(&b"HTTPS_PROXY=http://127.0.0.1:9999".to_vec()));
        assert!(proxied.contains(&b"HTTPS_PROXY=http://127.0.0.1:7890".to_vec()));
        assert!(proxied.contains(&b"NODE_USE_ENV_PROXY=1".to_vec()));
    }

    #[cfg(target_os = "macos")]
    mod macos_integration_tests {
        use super::*;
        use std::sync::Mutex;
        use std::time::{Duration, Instant};

        static MACOS_LAUNCH_TEST_LOCK: Mutex<()> = Mutex::new(());

        struct KillPidGuard(u32);
        impl Drop for KillPidGuard {
            fn drop(&mut self) {
                let _ = force_kill_pid(self.0);
            }
        }

        struct LaunchdEnvGuard {
            key: String,
            previous: Option<String>,
        }

        impl LaunchdEnvGuard {
            fn set(key: &str, value: &str) -> Self {
                let previous = Command::new("/bin/launchctl")
                    .args(["getenv", key])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .filter(|s| !s.is_empty());

                let status = Command::new("/bin/launchctl")
                    .args(["setenv", key, value])
                    .status()
                    .expect("launchctl setenv");
                assert!(status.success(), "launchctl setenv failed for {}", key);

                Self {
                    key: key.to_string(),
                    previous,
                }
            }
        }

        impl Drop for LaunchdEnvGuard {
            fn drop(&mut self) {
                match &self.previous {
                    Some(prev) => {
                        let _ = Command::new("/bin/launchctl")
                            .args(["setenv", &self.key, prev])
                            .status();
                    }
                    None => {
                        let _ = Command::new("/bin/launchctl")
                            .args(["unsetenv", &self.key])
                            .status();
                    }
                }
            }
        }

        fn query_responsible_pid(pid: u32) -> Option<u32> {
            type GetRespFn = unsafe extern "C" fn(libc::pid_t) -> libc::pid_t;
            let sym = CString::new("responsibility_get_pid_responsible_for_pid").ok()?;
            let ptr = unsafe { libc::dlsym(libc::RTLD_DEFAULT, sym.as_ptr()) };
            if ptr.is_null() {
                return None;
            }
            let func: GetRespFn = unsafe { std::mem::transmute(ptr) };
            let resp = unsafe { func(pid as libc::pid_t) };
            if resp > 0 {
                Some(resp as u32)
            } else {
                None
            }
        }

        fn compile_probe_binary(
            src_dir: &Path,
            out_bin: &Path,
            report_path: &Path,
            use_appkit: bool,
        ) {
            let report_escaped = report_path
                .to_string_lossy()
                .replace('\\', "\\\\")
                .replace('"', "\\\"");
            let tmp_report_escaped = format!("{}.tmp", report_escaped);

            let cocoa_import = if use_appkit {
                "#import <Cocoa/Cocoa.h>\n"
            } else {
                ""
            };
            let wait_body = if use_appkit {
                r#"    @autoreleasepool {
        NSApplication *app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        [app finishLaunching];
        [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:15.0]];
    }"#
            } else {
                "    sleep(15);"
            };

            let source = format!(
                r#"{cocoa_import}#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static void dump_env(FILE *f, const char *name) {{
    const char *val = getenv(name);
    if (val == NULL) {{
        fprintf(f, "ENV:%s=__UNSET__\n", name);
    }} else {{
        fprintf(f, "ENV:%s=%s\n", name, val);
    }}
}}

int main(int argc, char **argv) {{
    void (*prev_sigpipe)(int) = signal(SIGPIPE, SIG_IGN);
    FILE *f = fopen("{tmp}", "w");
    if (f) {{
        fprintf(f, "PID=%d\n", (int)getpid());
        fprintf(f, "PPID=%d\n", (int)getppid());
        fprintf(f, "SIGPIPE_WAS_DEFAULT=%d\n", prev_sigpipe == SIG_DFL ? 1 : 0);
        for (int i = 1; i < argc; i++) {{
            fprintf(f, "ARG=%s\n", argv[i]);
        }}
        dump_env(f, "HTTP_PROXY");
        dump_env(f, "HTTPS_PROXY");
        dump_env(f, "ALL_PROXY");
        dump_env(f, "NO_PROXY");
        dump_env(f, "NODE_USE_ENV_PROXY");
        dump_env(f, "HOME");
        dump_env(f, "PATH");
        fclose(f);
        rename("{tmp}", "{final_path}");
    }}
{wait_body}
    return 0;
}}
"#,
                cocoa_import = cocoa_import,
                tmp = tmp_report_escaped,
                final_path = report_escaped,
                wait_body = wait_body,
            );

            let src_file = src_dir.join(if use_appkit { "probe.m" } else { "probe.c" });
            fs::write(&src_file, source).expect("write probe source");

            let mut cmd = Command::new("clang");
            cmd.arg("-O2");
            if use_appkit {
                cmd.args(["-fobjc-arc", "-framework", "Cocoa"]);
            }
            let output = cmd
                .args([
                    &src_file.to_string_lossy(),
                    "-o",
                    &out_bin.to_string_lossy(),
                ])
                .output()
                .expect("run clang");
            assert!(
                output.status.success(),
                "clang failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        fn create_real_test_app_bundle(
            root: &Path,
            bundle_name: &str,
            bundle_id: &str,
            exe_name: &str,
            binary_plist: bool,
            report_path: &Path,
        ) -> (PathBuf, PathBuf) {
            let bundle = root.join(bundle_name);
            let contents = bundle.join("Contents");
            let macos_dir = contents.join("MacOS");
            fs::create_dir_all(&macos_dir).expect("create bundle dirs");

            let exe_path = macos_dir.join(exe_name);
            compile_probe_binary(root, &exe_path, report_path, true);

            let plist = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>{exe}</string>
    <key>CFBundleIdentifier</key>
    <string>{id}</string>
    <key>CFBundleName</key>
    <string>{exe}</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleVersion</key>
    <string>1.0</string>
    <key>LSUIElement</key>
    <true/>
</dict>
</plist>"#,
                exe = exe_name,
                id = bundle_id,
            );
            let plist_path = contents.join("Info.plist");
            fs::write(&plist_path, plist).expect("write Info.plist");

            if binary_plist {
                let status = Command::new("plutil")
                    .args(["-convert", "binary1", &plist_path.to_string_lossy()])
                    .status()
                    .expect("plutil -convert binary1");
                assert!(status.success(), "plutil binary1 conversion failed");
            }

            let sign = Command::new("codesign")
                .args(["--force", "--sign", "-", "--deep", &bundle.to_string_lossy()])
                .output()
                .expect("codesign test bundle");
            assert!(
                sign.status.success(),
                "codesign failed: {}",
                String::from_utf8_lossy(&sign.stderr)
            );

            (bundle, exe_path)
        }

        fn wait_for_report(path: &Path, timeout: Duration) -> String {
            let start = Instant::now();
            while start.elapsed() < timeout {
                if path.is_file() {
                    if let Ok(text) = fs::read_to_string(path) {
                        if !text.is_empty() {
                            return text;
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            panic!("Timed out waiting for probe report at {}", path.display());
        }

        #[test]
        fn test_macos_nsworkspace_launch_proxy_binary_plist_and_responsibility() {
            let _lock = MACOS_LAUNCH_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let tmp = tempfile::tempdir().expect("tempdir");
            let report_path = tmp.path().join("report_proxy.txt");

            let (bundle, exe) = create_real_test_app_bundle(
                tmp.path(),
                "LarProxyProbe.app",
                "io.localairoute.test.proxyprobe",
                "LarProxyProbe",
                true, // binary Info.plist
                &report_path,
            );

            // Verify NSBundle resolves binary Info.plist properly
            let resolved_from_bundle = resolve_executable_for_launch(&bundle.to_string_lossy());
            assert!(paths_refer_to_same_file(Path::new(&resolved_from_bundle), &exe));
            assert_eq!(
                resolve_app_bundle_for_launch(&exe.to_string_lossy(), &exe.to_string_lossy()),
                Some(bundle.clone())
            );

            let proxy = ProxyConfig::default();
            let proxy_env = build_proxy_env_vars(&proxy);
            let cli_args = vec![
                "--proxy-server=http://127.0.0.1:7890".to_string(),
                "--proxy-bypass-list=localhost;<local>".to_string(),
                "--disable-quic".to_string(),
            ];

            // Invoke on a background thread (matching tokio::task::spawn_blocking in launch_app)
            let exe_str = exe.to_string_lossy().to_string();
            let args_clone = cli_args.clone();
            let env_clone = proxy_env.clone();
            let pid = std::thread::spawn(move || {
                launch_target_process(&exe_str, &exe_str, &args_clone, &env_clone, true)
            })
            .join()
            .expect("worker thread join")
            .expect("NSWorkspace proxy launch should succeed");
            let _kill_guard = KillPidGuard(pid);

            let report = wait_for_report(&report_path, Duration::from_secs(10));
            assert!(report.contains(&format!("PID={}", pid)), "report:\n{}", report);
            assert!(report.contains("PPID=1\n"), "expected launchd PPID=1, report:\n{}", report);
            assert!(
                report.contains("ARG=--proxy-server=http://127.0.0.1:7890\n"),
                "missing --proxy-server, report:\n{}",
                report
            );
            assert!(
                report.contains("ARG=--proxy-bypass-list=localhost;<local>\n"),
                "missing --proxy-bypass-list, report:\n{}",
                report
            );
            assert!(
                report.contains("ARG=--disable-quic\n"),
                "missing --disable-quic, report:\n{}",
                report
            );
            assert!(
                report.contains("ENV:HTTPS_PROXY=http://127.0.0.1:7890\n"),
                "missing HTTPS_PROXY, report:\n{}",
                report
            );
            assert!(
                report.contains("ENV:HTTP_PROXY=http://127.0.0.1:7890\n"),
                "missing HTTP_PROXY, report:\n{}",
                report
            );
            assert!(
                report.contains("ENV:NODE_USE_ENV_PROXY=1\n"),
                "missing NODE_USE_ENV_PROXY, report:\n{}",
                report
            );
            // Verify launchd base environment (HOME & PATH) is preserved (overlay, not wiped)
            assert!(
                !report.contains("ENV:HOME=__UNSET__\n") && !report.contains("ENV:HOME=\n"),
                "HOME was lost! report:\n{}",
                report
            );
            assert!(
                !report.contains("ENV:PATH=__UNSET__\n") && !report.contains("ENV:PATH=\n"),
                "PATH was lost! report:\n{}",
                report
            );

            if let Some(resp_pid) = query_responsible_pid(pid) {
                assert_eq!(
                    resp_pid, pid,
                    "App launched via NSWorkspace must be its own TCC responsible process"
                );
                assert_ne!(resp_pid, std::process::id());
            }
        }

        #[test]
        fn test_macos_nsworkspace_direct_mode_and_launchd_cleanup() {
            let _lock = MACOS_LAUNCH_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let tmp = tempfile::tempdir().expect("tempdir");

            // Case A: Direct mode with clean launchd -> no HTTPS_PROXY injected
            let report_clean = tmp.path().join("report_direct_clean.txt");
            let (_bundle_a, exe_a) = create_real_test_app_bundle(
                tmp.path(),
                "LarDirectClean.app",
                "io.localairoute.test.directclean",
                "LarDirectClean",
                false,
                &report_clean,
            );
            let exe_a_str = exe_a.to_string_lossy().to_string();
            // Run directly on the calling thread (simulating --launch CLI without NSApplication)
            let pid_a = launch_target_process(&exe_a_str, &exe_a_str, &[], &[], false)
                .expect("NSWorkspace direct launch should succeed");
            let _guard_a = KillPidGuard(pid_a);

            let report_a = wait_for_report(&report_clean, Duration::from_secs(10));
            assert!(report_a.contains("PPID=1\n"), "report:\n{}", report_a);
            if detect_launchd_proxy_env_keys().is_empty() {
                assert!(
                    report_a.contains("ENV:HTTPS_PROXY=__UNSET__\n"),
                    "clean direct launch should not pollute HTTPS_PROXY, report:\n{}",
                    report_a
                );
            }

            // Case B: Direct mode when launchd has stale HTTPS_PROXY -> overridden to empty string
            let _launchd_guard = LaunchdEnvGuard::set("HTTPS_PROXY", "http://127.0.0.1:19999");
            let report_cleared = tmp.path().join("report_direct_cleared.txt");
            let (_bundle_b, exe_b) = create_real_test_app_bundle(
                tmp.path(),
                "LarDirectCleared.app",
                "io.localairoute.test.directcleared",
                "LarDirectCleared",
                false,
                &report_cleared,
            );
            let exe_b_str = exe_b.to_string_lossy().to_string();
            let pid_b = launch_target_process(&exe_b_str, &exe_b_str, &[], &[], false)
                .expect("NSWorkspace direct launch with launchd cleanup should succeed");
            let _guard_b = KillPidGuard(pid_b);

            let report_b = wait_for_report(&report_cleared, Duration::from_secs(10));
            assert!(
                report_b.contains("ENV:HTTPS_PROXY=\n"),
                "direct mode must clear inherited launchd HTTPS_PROXY, report:\n{}",
                report_b
            );
        }

        #[test]
        fn test_macos_disclaimed_cli_spawn_sigpipe_and_responsibility() {
            let _lock = MACOS_LAUNCH_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let tmp = tempfile::tempdir().expect("tempdir");
            let report_path = tmp.path().join("report_cli.txt");
            let cli_bin = tmp.path().join("lar_cli_probe");
            compile_probe_binary(tmp.path(), &cli_bin, &report_path, false);

            let cli_str = cli_bin.to_string_lossy().to_string();
            assert_eq!(resolve_app_bundle_for_launch(&cli_str, &cli_str), None);

            let proxy = ProxyConfig::default();
            let proxy_env = build_proxy_env_vars(&proxy);
            let cli_args = vec!["--disable-quic".to_string()];

            let pid = launch_target_process(&cli_str, &cli_str, &cli_args, &proxy_env, true)
                .expect("disclaimed CLI launch should succeed");
            let _kill_guard = KillPidGuard(pid);

            let report = wait_for_report(&report_path, Duration::from_secs(10));
            assert!(report.contains(&format!("PID={}", pid)), "report:\n{}", report);
            assert!(
                report.contains("SIGPIPE_WAS_DEFAULT=1\n"),
                "spawned CLI must have SIGPIPE reset to SIG_DFL, report:\n{}",
                report
            );
            assert!(
                report.contains("ARG=--disable-quic\n"),
                "missing CLI arg, report:\n{}",
                report
            );
            assert!(
                report.contains("ENV:HTTPS_PROXY=http://127.0.0.1:7890\n"),
                "missing HTTPS_PROXY, report:\n{}",
                report
            );

            if let Some(resp_pid) = query_responsible_pid(pid) {
                assert_eq!(
                    resp_pid, pid,
                    "CLI binary launched via disclaimed posix_spawn must be its own TCC responsible process"
                );
                assert_ne!(resp_pid, std::process::id());
            }
        }
    }
}
