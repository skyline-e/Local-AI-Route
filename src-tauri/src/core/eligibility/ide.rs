use regex::bytes::Regex;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use super::{msg, BinaryInspectionErr, PatchStatus, TargetInspection};

fn ide_original_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?-u)(resetIsTierGCPTos\(\)\s*,\s*)(?:this\.)?[A-Za-z_$0-9.]*isGoogleInternal\b")
            .expect("ide original signature")
    })
}

fn ide_patched_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?-u)resetIsTierGCPTos\(\)\s*,\s*true\b").expect("ide patched signature")
    })
}

fn unique_regex_match(pattern: &Regex, data: &[u8], is_en: bool) -> Result<Option<usize>, String> {
    let mut hits = pattern.find_iter(data);
    let first = hits.next().map(|hit| hit.start());
    if hits.next().is_some() {
        return Err(msg(
            is_en,
            "签名不唯一，已拒绝修改。",
            "Signature is not unique; modification refused.",
        ));
    }
    Ok(first)
}

pub(super) fn inspect_ide(
    data: &[u8],
    is_en: bool,
) -> Result<(PatchStatus, Option<usize>), BinaryInspectionErr> {
    let original = ide_original_re();
    let patched = ide_patched_re();
    let original_hit = unique_regex_match(original, data, is_en)
        .map_err(BinaryInspectionErr::Conflict)?;
    let patched_hit = unique_regex_match(patched, data, is_en)
        .map_err(BinaryInspectionErr::Conflict)?;
    match (original_hit, patched_hit) {
        (Some(_), Some(_)) => Err(BinaryInspectionErr::Conflict(msg(
            is_en,
            "IDE 同时存在原始和已修改签名，已拒绝修改。",
            "Both original and patched IDE signatures were found; modification refused.",
        ))),
        (Some(offset), None) => Ok((PatchStatus::Unpatched, Some(offset))),
        (None, Some(_)) => Ok((PatchStatus::Patched, None)),
        (None, None) => Err(BinaryInspectionErr::NotFound(msg(
            is_en,
            "未找到 IDE 地区限制签名（可能是不支持的版本）。文件未修改。",
            "IDE location-restriction signature not found (possibly an unsupported version). File was not modified.",
        ))),
    }
}

pub(super) fn replace_ide_gate(data: &[u8], is_en: bool) -> Result<Vec<u8>, String> {
    let re = ide_original_re();
    let mut hits = re.find_iter(data);
    let Some(hit) = hits.next() else {
        return Err(msg(
            is_en,
            "未找到 IDE 地区限制签名。",
            "IDE location-restriction signature not found.",
        ));
    };
    if hits.next().is_some() {
        return Err(msg(
            is_en,
            "IDE 签名不唯一，已拒绝修改。",
            "IDE signature is not unique; modification refused.",
        ));
    }
    let caps = re
        .captures(data)
        .ok_or_else(|| msg(is_en, "IDE 签名解析失败", "Failed to parse IDE signature."))?;
    let prefix = caps
        .get(1)
        .ok_or_else(|| msg(is_en, "IDE 签名缺少前缀", "IDE signature is missing prefix."))?;
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(&data[..hit.start()]);
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(b"true");
    out.extend_from_slice(&data[hit.end()..]);
    Ok(out)
}

// Exact-length replacements inside Electron app.asar so ASAR header byte offsets stay intact.
pub(super) const ASAR_CONSOLE_TARGET: &[u8] = b"format: DEFAULT_FORMAT,\n    level: 'silly',";
pub(super) const ASAR_CONSOLE_PATCHED: &[u8] = b"format: DEFAULT_FORMAT,\n    level: false,  ";
pub(super) const ASAR_WRITE_FN_TARGET: &[u8] = b"    writeFn({ message }) {\n      const consoleLogFn = consoleMethods[message.level] || consoleMethods.info;\n      consoleLogFn(...message.data);\n    },";
pub(super) const ASAR_WRITE_FN_PATCHED: &[u8] = b"    writeFn({ message }) {\n      try { (consoleMethods[message.level] || consoleMethods.info)(...message.data); } catch (_) {}\n                      },";

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn replace_all_exact_subslice(data: &mut [u8], target: &[u8], replacement: &[u8]) -> usize {
    debug_assert_eq!(target.len(), replacement.len());
    if target.is_empty() || data.len() < target.len() {
        return 0;
    }
    let mut count = 0;
    let mut pos = 0;
    while pos + target.len() <= data.len() {
        if let Some(rel) = find_subslice(&data[pos..], target) {
            let abs = pos + rel;
            data[abs..abs + replacement.len()].copy_from_slice(replacement);
            count += 1;
            pos = abs + replacement.len();
        } else {
            break;
        }
    }
    count
}

pub(super) fn inspect_asar_zero_log(data: &[u8]) -> TargetInspection {
    let has_unpatched = find_subslice(data, ASAR_CONSOLE_TARGET).is_some()
        || find_subslice(data, ASAR_WRITE_FN_TARGET).is_some();
    if has_unpatched {
        return TargetInspection::Applicable(PatchStatus::Unpatched);
    }
    let has_patched = find_subslice(data, ASAR_CONSOLE_PATCHED).is_some()
        || find_subslice(data, ASAR_WRITE_FN_PATCHED).is_some();
    if has_patched {
        TargetInspection::Applicable(PatchStatus::Patched)
    } else {
        TargetInspection::NotApplicable
    }
}

pub(super) fn patch_asar_zero_log_bytes(original: &[u8], is_en: bool) -> Result<Vec<u8>, String> {
    let mut out = original.to_vec();
    let c1 = replace_all_exact_subslice(&mut out, ASAR_CONSOLE_TARGET, ASAR_CONSOLE_PATCHED);
    let c2 = replace_all_exact_subslice(&mut out, ASAR_WRITE_FN_TARGET, ASAR_WRITE_FN_PATCHED);
    if c1 + c2 == 0 {
        return Err(msg(
            is_en,
            "未在 app.asar 中找到 Zero-Log 签名。",
            "Zero-Log target signature not found in app.asar.",
        ));
    }
    Ok(out)
}

const VSCODE_CHANNEL_PATCHED: &[u8] = b"const isChannelChanged = false; /*patched:channel_lock*/";
const VSCODE_CHANNEL_MARKER: &[u8] = b"/*patched:channel_lock*/";
const VSCODE_DOWNLOAD_GUARD_MARKER: &[u8] = b"Skipping version check and re-download";
// Uses captured channel identifier ($2) so minified/renamed logger variables still resolve cleanly.
const VSCODE_DOWNLOAD_GUARD_REPLACEMENT: &[u8] = br#"$1
{const __primary=options.targetPathOverride||getInstalledTargetPath(); const __candidates=[__primary, (0,path_1.join)((0,path_1.dirname)(__primary),'antigravity'+((0,path_1.extname)(__primary)||''))]; for(const __p of __candidates){if(__p&&await pathExists(__p)){ $2.appendLine('[INSTALL] Existing binary found at '+__p+'. Skipping version check and re-download.');return __p;}}}"#;

fn vscode_channel_classic_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?-u)const\s+isChannelChanged\s*=\s*manifestFetched\s*&&\s*lastInstalledUrl\s*!==\s*releaseBaseUrl;",
        )
        .expect("vscode classic channel regex")
    })
}

fn vscode_channel_minified_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?-u)let\s+([a-zA-Z0-9_$]+)\s*=\s*[^;\n]+;(\s*[a-zA-Z0-9_$]+\s*&&.{0,400}?\[INSTALL\]\s*Release channel change detected)",
        )
        .expect("vscode minified channel regex")
    })
}

fn vscode_download_guard_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?-u)(([a-zA-Z0-9_$]+)\.appendLine\(\s*['"]\[INSTALL\]\s*Checking Antigravity releases\.\.\.['"]\s*\);)"#,
        )
        .expect("vscode download guard regex")
    })
}

fn needs_vscode_download_guard(data: &[u8]) -> bool {
    find_subslice(data, VSCODE_DOWNLOAD_GUARD_MARKER).is_none()
        && find_subslice(data, b"options.targetPathOverride").is_some()
        && vscode_download_guard_re().is_match(data)
}

pub(super) fn inspect_vscode_extension(data: &[u8]) -> TargetInspection {
    let has_channel_marker = find_subslice(data, VSCODE_CHANNEL_MARKER).is_some();
    let needs_channel = !has_channel_marker
        && (vscode_channel_classic_re().is_match(data)
            || vscode_channel_minified_re().is_match(data));
    let needs_guard = needs_vscode_download_guard(data);

    if needs_channel || needs_guard {
        TargetInspection::Applicable(PatchStatus::Unpatched)
    } else if has_channel_marker || find_subslice(data, VSCODE_DOWNLOAD_GUARD_MARKER).is_some() {
        TargetInspection::Applicable(PatchStatus::Patched)
    } else {
        TargetInspection::NotApplicable
    }
}

pub(super) fn patch_vscode_extension_bytes(
    original: &[u8],
    is_en: bool,
) -> Result<Vec<u8>, String> {
    let mut current = original.to_vec();
    let mut changed = false;

    if find_subslice(&current, VSCODE_CHANNEL_MARKER).is_none() {
        if vscode_channel_classic_re().is_match(&current) {
            current = vscode_channel_classic_re()
                .replace_all(&current, VSCODE_CHANNEL_PATCHED)
                .into_owned();
            changed = true;
        } else if vscode_channel_minified_re().is_match(&current) {
            current = vscode_channel_minified_re()
                .replace_all(&current, b"let $1 = false; /*patched:channel_lock*/$2".as_slice())
                .into_owned();
            changed = true;
        }
    }

    if needs_vscode_download_guard(&current) {
        current = vscode_download_guard_re()
            .replace_all(&current, VSCODE_DOWNLOAD_GUARD_REPLACEMENT)
            .into_owned();
        changed = true;
    }

    if !changed {
        return Err(msg(
            is_en,
            "未在 extension.js 中找到可补丁的签名。",
            "No patchable signature found in extension.js.",
        ));
    }
    Ok(current)
}

pub(super) fn clear_ide_bytecode_cache() {
    for base in ide_user_data_dirs() {
        clear_bytecode_cache_in_dir(&base);
    }
}

pub(super) fn clear_bytecode_cache_in_dir(base: &Path) {
    remove_dir_quiet(&base.join("CachedData"));
    remove_dir_quiet(&base.join("Code Cache"));
    let partitions = base.join("Partitions");
    if let Ok(entries) = fs::read_dir(&partitions) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                remove_dir_quiet(&p.join("Code Cache"));
                remove_dir_quiet(&p.join("CachedData"));
            }
        }
    }
}

fn ide_user_data_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut seen = HashSet::new();
    let mut add = |p: PathBuf| {
        if seen.insert(p.clone()) {
            dirs.push(p);
        }
    };

    let mut parent_roots = Vec::new();
    if let Some(roaming) = std::env::var_os("APPDATA") {
        parent_roots.push(PathBuf::from(roaming));
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        parent_roots.push(PathBuf::from(local));
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        parent_roots.push(PathBuf::from(xdg));
    }
    if let Some(home) = dirs::home_dir() {
        parent_roots.push(home.join(".config"));
        parent_roots.push(home.join("Library").join("Application Support"));
        parent_roots.push(home.join("Library").join("Caches"));

        add(home
            .join("Library")
            .join("Caches")
            .join("com.google.antigravity"));
        add(home
            .join("Library")
            .join("Caches")
            .join("com.google.antigravity.helper"));
    }
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        let profile = PathBuf::from(profile);
        for app in ["antigravity-ide", "antigravity"] {
            add(profile
                .join("scoop")
                .join("persist")
                .join(app)
                .join("data")
                .join("user-data"));
        }
    }

    for parent in parent_roots {
        if let Ok(entries) = fs::read_dir(&parent) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir()
                    && path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.to_ascii_lowercase().contains("antigravity"))
                {
                    add(path);
                }
            }
        }
    }

    dirs
}

fn remove_dir_quiet(path: &Path) {
    if path.is_dir() {
        let _ = fs::remove_dir_all(path);
    }
}
