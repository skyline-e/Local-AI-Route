use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use super::binary::is_executable_magic;
use super::{arch_affinity_score, canonical_or_clean, is_backup_or_temp_name, msg, TargetKind};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DiscoveredTarget {
    pub kind: TargetKind,
    pub path: PathBuf,
    pub shared_scope: bool,
}

pub(super) fn discover_targets(
    app_id: &str,
    exe_path: &str,
    is_en: bool,
    include_user_scope: bool,
) -> Result<Vec<DiscoveredTarget>, String> {
    if !matches!(app_id, "antigravity-app" | "antigravity-ide") {
        return Err(msg(
            is_en,
            "地区限制补丁仅支持 Antigravity 桌面版与 Antigravity IDE",
            "Location-restriction patch only supports Antigravity Desktop and Antigravity IDE.",
        ));
    }

    let exe = exe_path.trim();
    if exe.is_empty() {
        return Err(msg(
            is_en,
            "未配置应用路径，请先自动检测或手动指定。",
            "Application path is not configured. Please auto-detect or specify it manually.",
        ));
    }
    let exe_buf = PathBuf::from(exe);
    if !exe_buf.is_file() {
        return Err(if is_en {
            format!("Application path does not exist: {}", exe_buf.display())
        } else {
            format!("应用路径不存在: {}", exe_buf.display())
        });
    }

    let roots = candidate_roots(&exe_buf);
    let mut results = Vec::new();
    let mut seen = HashSet::new();

    for path in find_language_servers(&roots) {
        push_unique(&mut results, &mut seen, TargetKind::LanguageServer, path, false);
    }

    for path in find_main_js_files(&roots) {
        push_unique(&mut results, &mut seen, TargetKind::IdeMainJs, path, false);
    }

    for (path, shared) in find_agy_binaries(&roots, include_user_scope) {
        push_unique(&mut results, &mut seen, TargetKind::AgyCli, path, shared);
    }

    for path in find_asar_files(&roots) {
        push_unique(&mut results, &mut seen, TargetKind::AsarZeroLog, path, false);
    }

    let include_external_exts = include_user_scope && app_id == "antigravity-ide";
    for (path, shared) in find_vscode_extensions(&roots, include_external_exts) {
        push_unique(
            &mut results,
            &mut seen,
            TargetKind::VscodeExtension,
            path,
            shared,
        );
    }

    if results.is_empty() {
        return Err(msg(
            is_en,
            "未在安装目录中找到 language_server 或 main.js。请确认这是 Antigravity 安装目录。",
            "Could not find language_server or main.js in the installation directory. Please verify this is an Antigravity installation.",
        ));
    }

    Ok(results)
}

fn push_unique(
    out: &mut Vec<DiscoveredTarget>,
    seen: &mut HashSet<PathBuf>,
    kind: TargetKind,
    path: PathBuf,
    shared_scope: bool,
) {
    let key = canonical_or_clean(&path);
    if seen.insert(key) {
        out.push(DiscoveredTarget {
            kind,
            path,
            shared_scope,
        });
    }
}

fn candidate_roots(exe: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut seen = HashSet::new();

    let mut add_from_exe = |p: &Path| {
        let root = install_root(p);
        if seen.insert(root.clone()) {
            roots.push(root.clone());
        }
        if let Some(dir) = p.parent() {
            if dir
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("bin"))
            {
                if let Some(parent) = dir.parent() {
                    if seen.insert(parent.to_path_buf()) {
                        roots.push(parent.to_path_buf());
                    }
                }
            }
        }
    };

    add_from_exe(exe);
    if let Ok(real) = fs::canonicalize(exe) {
        let clean = strip_windows_verbatim(real);
        if clean != exe {
            add_from_exe(&clean);
        }
    }
    roots
}

fn strip_windows_verbatim(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(stripped);
        }
    }
    path
}

fn install_root(exe: &Path) -> PathBuf {
    let mut cursor = exe.to_path_buf();
    if cursor.is_file() {
        if let Some(parent) = cursor.parent() {
            cursor = parent.to_path_buf();
        }
    }
    // macOS: .../App.app/Contents/MacOS/Executable -> App.app
    if cursor.file_name().and_then(|n| n.to_str()) == Some("MacOS") {
        if let Some(contents) = cursor.parent() {
            if contents.file_name().and_then(|n| n.to_str()) == Some("Contents") {
                if let Some(bundle) = contents.parent() {
                    return bundle.to_path_buf();
                }
            }
        }
    }
    cursor
}

fn find_language_servers(roots: &[PathBuf]) -> Vec<PathBuf> {
    let subdirs = [
        "resources/bin",
        "resources/app/bin",
        "resources/app/extensions/antigravity/bin",
        "resources/app/extensions/agy/bin",
        "Contents/Resources/bin",
        "Contents/Resources/app/bin",
        "Contents/Resources/app/extensions/antigravity/bin",
        "Contents/Resources/app/extensions/agy/bin",
        "Resources/bin",
        "Resources/app/bin",
        "Resources/app/extensions/antigravity/bin",
        "Resources/app/extensions/agy/bin",
        "bin",
    ];
    let ext_roots = [
        "resources/app/extensions",
        "Contents/Resources/app/extensions",
        "Resources/app/extensions",
    ];

    let mut dirs = Vec::new();
    let mut seen_dirs = HashSet::new();
    for root in roots {
        for sub in subdirs {
            let d = root.join(sub);
            if d.is_dir() && seen_dirs.insert(canonical_or_clean(&d)) {
                dirs.push(d);
            }
        }
        for ext_rel in ext_roots {
            let ext_dir = root.join(ext_rel);
            if let Ok(entries) = fs::read_dir(&ext_dir) {
                for entry in entries.flatten() {
                    let bin_dir = entry.path().join("bin");
                    if bin_dir.is_dir() && seen_dirs.insert(canonical_or_clean(&bin_dir)) {
                        dirs.push(bin_dir);
                    }
                }
            }
        }
    }

    let mut found = Vec::new();
    let mut seen_files = HashSet::new();
    for dir in dirs {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.to_ascii_lowercase().starts_with("language_server")
                || is_backup_or_temp_name(name)
            {
                continue;
            }
            let key = canonical_or_clean(&path);
            if seen_files.insert(key) {
                found.push(path);
            }
        }
    }

    // Skip compiled wrapper binaries when their real sibling `.bin` / `.bin.exe` target exists
    // and is a valid executable; also ignore invalid/non-executable `.bin` / `.bin.exe` sidecars.
    let valid_bin_keys: HashSet<PathBuf> = found
        .iter()
        .filter(|p| {
            let lower = p
                .file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.to_ascii_lowercase())
                .unwrap_or_default();
            (lower.ends_with(".bin") || lower.ends_with(".bin.exe")) && is_valid_executable_file(p)
        })
        .map(|p| canonical_or_clean(p))
        .collect();
    found.retain(|p| {
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            return true;
        };
        let lower = name.to_ascii_lowercase();
        let key = canonical_or_clean(p);
        if lower.ends_with(".bin") || lower.ends_with(".bin.exe") {
            return valid_bin_keys.contains(&key);
        }
        let Some(parent) = p.parent() else {
            return true;
        };
        let bin_sibling = parent.join(format!("{name}.bin"));
        if valid_bin_keys.contains(&canonical_or_clean(&bin_sibling)) {
            return false;
        }
        if lower.ends_with(".exe") {
            let stem = &name[..name.len() - 4];
            let bin_exe = parent.join(format!("{stem}.bin.exe"));
            if valid_bin_keys.contains(&canonical_or_clean(&bin_exe)) {
                return false;
            }
        }
        true
    });

    found.sort_by_key(|p| {
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let mtime = fs::metadata(p).ok().and_then(|m| m.modified().ok());
        (
            std::cmp::Reverse(arch_affinity_score(name)),
            std::cmp::Reverse(mtime),
            name.to_string(),
        )
    });
    found
}

fn is_valid_executable_file(path: &Path) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic).is_ok() && is_executable_magic(&magic)
}

fn find_main_js_files(roots: &[PathBuf]) -> Vec<PathBuf> {
    let rels = [
        "resources/app/out/main.js",
        "resources/app/main.js",
        "resources/app/dist/main.js",
        "Contents/Resources/app/out/main.js",
        "Contents/Resources/app/main.js",
        "Contents/Resources/app/dist/main.js",
        "Resources/app/out/main.js",
        "Resources/app/main.js",
        "Resources/app/dist/main.js",
    ];
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for root in roots {
        for rel in rels {
            let path = root.join(rel);
            if path.is_file() && seen.insert(canonical_or_clean(&path)) {
                out.push(path);
            }
        }
    }
    out
}

fn find_agy_binaries(roots: &[PathBuf], include_user_scope: bool) -> Vec<(PathBuf, bool)> {
    let rels = [
        "resources/app/bin/agy.exe",
        "resources/app/bin/agy",
        "resources/app/extensions/antigravity/bin/agy.exe",
        "resources/app/extensions/antigravity/bin/agy",
        "resources/app/extensions/agy/bin/agy.exe",
        "resources/app/extensions/agy/bin/agy",
        "Contents/Resources/app/bin/agy.exe",
        "Contents/Resources/app/bin/agy",
        "Resources/app/bin/agy.exe",
        "Resources/app/bin/agy",
        "bin/agy.exe",
        "bin/agy",
    ];
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for root in roots {
        for rel in rels {
            let path = root.join(rel);
            if path.is_file() && seen.insert(canonical_or_clean(&path)) {
                out.push((path, false));
            }
        }
    }

    if include_user_scope {
        if let Some(home) = dirs::home_dir() {
            for sub in [".gemini/bin", ".antigravity/bin", ".local/bin"] {
                for bin_name in ["agy.exe", "agy"] {
                    let path = home.join(sub).join(bin_name);
                    if path.is_file() && seen.insert(canonical_or_clean(&path)) {
                        out.push((path, true));
                    }
                }
            }
        }
    }
    out
}

fn find_asar_files(roots: &[PathBuf]) -> Vec<PathBuf> {
    let rels = [
        "resources/app.asar",
        "Contents/Resources/app.asar",
        "Resources/app.asar",
    ];
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for root in roots {
        for rel in rels {
            let path = root.join(rel);
            if path.is_file() && seen.insert(canonical_or_clean(&path)) {
                out.push(path);
            }
        }
    }
    out
}

fn find_vscode_extensions(roots: &[PathBuf], include_external: bool) -> Vec<(PathBuf, bool)> {
    let mut parent_dirs = Vec::new();
    for root in roots {
        for rel in [
            "resources/app/extensions",
            "Contents/Resources/app/extensions",
            "Resources/app/extensions",
        ] {
            let d = root.join(rel);
            if d.is_dir() {
                parent_dirs.push((d, false));
            }
        }
    }

    if include_external {
        if let Some(home) = dirs::home_dir() {
            for rel in [
                ".vscode/extensions",
                ".vscode-insiders/extensions",
                ".vscode-oss/extensions",
                ".cursor/extensions",
                ".windsurf/extensions",
                ".vscodium/extensions",
                ".antigravity-ide/extensions",
                ".antigravity/extensions",
            ] {
                let d = home.join(rel);
                if d.is_dir() {
                    parent_dirs.push((d, true));
                }
            }
        }
    }

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let entry_subpaths = ["vscode/extension.js", "dist/extension.js", "extension.js"];

    for (dir, shared) in parent_dirs {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let matches_ext = name.eq_ignore_ascii_case("agy")
                || name.starts_with("google.google-antigravity-")
                || name.starts_with("google.antigravity-")
                || name.starts_with("antigravity-")
                || name.starts_with("agy-");
            if !matches_ext {
                continue;
            }
            for sub in entry_subpaths {
                let ext_js = path.join(sub);
                if ext_js.is_file() && seen.insert(canonical_or_clean(&ext_js)) {
                    out.push((ext_js, shared));
                }
            }
        }
    }

    out
}
