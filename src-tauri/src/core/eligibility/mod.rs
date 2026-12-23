//! Client-side Antigravity location-restriction and runtime stability patches.
//!
//! Incorporates signatures and multi-target patching strategies from:
//! - https://github.com/QNIX-Dev/eligibility-antigravity-patcher (MIT)
//! - https://github.com/dalroot/antigravity-cleaner (Apache-2.0)
//!
//! Changes only adjust local client checks, extension channel guards, and console EIO
//! logging behavior. Server authentication, entitlements, and paid features are unchanged.

mod binary;
mod discovery;
mod freetier;
mod gopclntab;
mod ide;
mod pe_checksum;
mod plugin_proxy;

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

#[cfg(target_os = "macos")]
use binary::is_macho;
use binary::{
    apply_binary_sites, cli_gates, executable_info, inspect_binary_multi, inspect_binary_unique,
    is_executable_magic, is_script_wrapper, manager_gates,
};
use discovery::{discover_targets, DiscoveredTarget};
use freetier::{
    analyze_free_tier_slices, patch_free_tier_bytes, patch_free_tier_bytes_with_slices,
    FreeTierPatchError, FreeTierStatus,
};
use gopclntab::{inspect_binary_slices, BinarySlice, LANGUAGE_SERVER_FUNC_SUFFIXES};
use ide::{
    clear_ide_bytecode_cache, inspect_asar_zero_log, inspect_ide, inspect_vscode_extension,
    patch_asar_zero_log_bytes, patch_vscode_extension_bytes, replace_ide_gate,
};
use pe_checksum::fixup_pe_checksum;
use plugin_proxy::{
    inspect_safe_dial_loopback_in_slices, patch_safe_dial_loopback_bytes_with_slices,
    PluginProxyState,
};

const BACKUP_SUFFIX: &str = ".larbak";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchStatus {
    Unpatched,
    Patched,
    Unknown,
    Missing,
    Locked,
}

impl PatchStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unpatched => "unpatched",
            Self::Patched => "patched",
            Self::Unknown => "unknown",
            Self::Missing => "missing",
            Self::Locked => "locked",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    LanguageServer,
    AgyCli,
    IdeMainJs,
    AsarZeroLog,
    VscodeExtension,
}

impl TargetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LanguageServer => "language_server",
            Self::AgyCli => "agy_cli",
            Self::IdeMainJs => "ide_main_js",
            Self::AsarZeroLog => "asar_zero_log",
            Self::VscodeExtension => "vscode_extension",
        }
    }

    fn label(self, shared_scope: bool, is_en: bool) -> &'static str {
        match self {
            Self::LanguageServer => "language_server",
            Self::AgyCli => match (shared_scope, is_en) {
                (true, true) => "agy CLI (Shared)",
                (true, false) => "agy CLI (共享)",
                (false, _) => "agy CLI",
            },
            Self::IdeMainJs => "main.js",
            Self::AsarZeroLog => {
                if is_en {
                    "app.asar (Zero-Log)"
                } else {
                    "app.asar (防 EIO 日志屏蔽)"
                }
            }
            Self::VscodeExtension => match (shared_scope, is_en) {
                (true, true) => "extension.js (External)",
                (true, false) => "extension.js (外部扩展)",
                (false, true) => "extension.js (Channel Lock)",
                (false, false) => "extension.js (防重下锁定)",
            },
        }
    }

    fn is_core(self) -> bool {
        matches!(self, Self::LanguageServer | Self::IdeMainJs | Self::AgyCli)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EligibilityTargetStatus {
    pub kind: String,
    pub label: String,
    pub status: PatchStatus,
    pub target_path: String,
    pub backup_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EligibilityStatus {
    pub app_id: String,
    pub status: PatchStatus,
    pub target_path: String,
    pub backup_path: String,
    pub message: String,
    pub targets: Vec<EligibilityTargetStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EligibilityResult {
    pub success: bool,
    pub status: EligibilityStatus,
}

#[derive(Debug, Clone, Copy)]
enum TargetInspection {
    Applicable(PatchStatus),
    NotApplicable,
    Error,
}

enum BinaryInspectionErr {
    NotFound(String),
    Conflict(String),
}

struct InspectedTarget {
    kind: TargetKind,
    path: PathBuf,
    shared_scope: bool,
    inspection: TargetInspection,
    error_msg: Option<String>,
}

struct PendingWrite {
    kind: TargetKind,
    shared_scope: bool,
    path: PathBuf,
    original: Vec<u8>,
    patched: Vec<u8>,
    had_backup: bool,
}

struct PreparedRestore {
    kind: TargetKind,
    path: PathBuf,
    backup_bytes: Vec<u8>,
    current_bytes: Vec<u8>,
}

#[derive(Clone)]
struct CachedInspection {
    len: u64,
    modified: Option<SystemTime>,
    inspection: TargetInspection,
    error_msg: Option<String>,
}

fn inspect_cache() -> &'static Mutex<HashMap<(PathBuf, &'static str, bool), CachedInspection>> {
    static CACHE: OnceLock<Mutex<HashMap<(PathBuf, &'static str, bool), CachedInspection>>> =
        OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn invalidate_inspect_cache(path: &Path) {
    if let Ok(mut guard) = inspect_cache().lock() {
        let key_clean = canonical_or_clean(path);
        guard.retain(|(p, _, _), _| p != path && p != &key_clean);
    }
}

fn msg(is_en: bool, zh: &str, en: &str) -> String {
    if is_en {
        en.to_string()
    } else {
        zh.to_string()
    }
}

pub fn inspect(app_id: &str, exe_path: &str, is_en: bool) -> EligibilityStatus {
    inspect_with_scope(app_id, exe_path, is_en, true, true)
}

fn inspect_with_scope(
    app_id: &str,
    exe_path: &str,
    is_en: bool,
    include_user_scope: bool,
    use_cache: bool,
) -> EligibilityStatus {
    let candidates = match discover_targets(app_id, exe_path, is_en, include_user_scope) {
        Ok(list) => list,
        Err(message) => {
            return EligibilityStatus {
                app_id: app_id.to_string(),
                status: if exe_path.trim().is_empty() {
                    PatchStatus::Missing
                } else {
                    PatchStatus::Unknown
                },
                target_path: String::new(),
                backup_path: String::new(),
                message,
                targets: Vec::new(),
            };
        }
    };

    let inspected = inspect_all_targets(&candidates, is_en, use_cache);
    summarize_inspection(app_id, &inspected, is_en)
}

pub fn apply(app_id: &str, exe_path: &str, is_en: bool) -> Result<EligibilityResult, String> {
    apply_with_scope(app_id, exe_path, is_en, true)
}

fn apply_with_scope(
    app_id: &str,
    exe_path: &str,
    is_en: bool,
    include_user_scope: bool,
) -> Result<EligibilityResult, String> {
    let candidates = discover_targets(app_id, exe_path, is_en, include_user_scope)?;
    let inspected = inspect_all_targets(&candidates, is_en, false);
    let summary = summarize_inspection(app_id, &inspected, is_en);

    if summary.status == PatchStatus::Locked {
        return Ok(EligibilityResult {
            success: false,
            status: summary,
        });
    }
    if summary.status == PatchStatus::Patched {
        return Ok(EligibilityResult {
            success: true,
            status: EligibilityStatus {
                message: msg(
                    is_en,
                    "本地地区限制与辅助补丁均已生效，无需重复修改。",
                    "Local location restriction and companion patches are already active; no changes needed.",
                ),
                ..summary
            },
        });
    }
    if summary.status == PatchStatus::Missing || summary.status == PatchStatus::Unknown {
        return Err(summary.message);
    }

    let to_patch: Vec<&InspectedTarget> = inspected
        .iter()
        .filter(|t| matches!(t.inspection, TargetInspection::Applicable(PatchStatus::Unpatched)))
        .collect();

    if to_patch.is_empty() {
        return Err(msg(
            is_en,
            "未找到可应用补丁的目标组件。",
            "No patchable target components found.",
        ));
    }

    for item in &to_patch {
        if is_write_locked(&item.path) {
            return Ok(EligibilityResult {
                success: false,
                status: locked_status(app_id, &item.path, is_en, summary.targets),
            });
        }
    }

    let mut pending = Vec::with_capacity(to_patch.len());
    for item in &to_patch {
        let original = fs::read(&item.path).map_err(|e| {
            if is_en {
                format!("Failed to read {}: {e}", item.path.display())
            } else {
                format!("读取 {} 失败: {e}", item.path.display())
            }
        })?;
        let patched = build_patched_bytes(item.kind, &original, Some(&item.path), is_en)?;
        let had_backup = backup_path(&item.path).is_file();
        pending.push(PendingWrite {
            kind: item.kind,
            shared_scope: item.shared_scope,
            path: item.path.clone(),
            original,
            patched,
            had_backup,
        });
    }

    let mut applied_indices: Vec<usize> = Vec::new();
    let mut touched_ide_js = false;
    let mut touched_bundles = Vec::new();

    for (idx, item) in pending.iter().enumerate() {
        if let Err(err) = ensure_backup(&item.path, &item.original, is_en) {
            rollback_pending(&pending, &applied_indices, is_en);
            return Err(err);
        }
        if let Err(err) = write_verified(&item.path, &item.patched, is_en) {
            rollback_one(item, is_en);
            rollback_pending(&pending, &applied_indices, is_en);
            return Err(if is_en {
                format!(
                    "Failed to write patch to {} (rolled back): {err}",
                    item.path.display()
                )
            } else {
                format!("写入补丁到 {} 失败，已回滚: {err}", item.path.display())
            });
        }

        if let Err(err) = verify_patched_target(item.kind, &item.path, &item.patched, is_en) {
            rollback_one(item, is_en);
            rollback_pending(&pending, &applied_indices, is_en);
            return Err(err);
        }

        if matches!(item.kind, TargetKind::LanguageServer | TargetKind::AgyCli) {
            if let Err(err) = resign_macho_if_needed(&item.path, &item.patched, is_en) {
                rollback_one(item, is_en);
                rollback_pending(&pending, &applied_indices, is_en);
                return Err(err);
            }
            // Re-signing a Universal Mach-O binary can shift subsequent slice offsets,
            // so re-verify signature state after codesign.
            if let Err(err) = verify_patched_target_after_resign(item.kind, &item.path, is_en) {
                rollback_one(item, is_en);
                rollback_pending(&pending, &applied_indices, is_en);
                return Err(err);
            }
        }

        if matches!(
            item.kind,
            TargetKind::IdeMainJs | TargetKind::AsarZeroLog | TargetKind::VscodeExtension
        ) {
            touched_ide_js = true;
        }
        if let Some(bundle) = find_enclosing_app_bundle(&item.path) {
            if !touched_bundles.contains(&bundle) {
                touched_bundles.push(bundle);
            }
        }
        applied_indices.push(idx);
    }

    for bundle in &touched_bundles {
        resign_app_bundle_best_effort(bundle);
    }

    if app_id == "antigravity-ide" || touched_ide_js {
        clear_ide_bytecode_cache();
    }

    let after = inspect_with_scope(app_id, exe_path, is_en, include_user_scope, false);
    if after.status != PatchStatus::Patched {
        rollback_pending(&pending, &applied_indices, is_en);
        return Err(msg(
            is_en,
            "补丁应用后整体校验未通过，已回滚修改。",
            "Post-apply verification failed; changes were rolled back.",
        ));
    }

    let message = build_apply_success_message(app_id, &pending, touched_ide_js, is_en);
    Ok(EligibilityResult {
        success: true,
        status: EligibilityStatus { message, ..after },
    })
}

pub fn restore(app_id: &str, exe_path: &str, is_en: bool) -> Result<EligibilityResult, String> {
    restore_with_scope(app_id, exe_path, is_en, true)
}

fn restore_with_scope(
    app_id: &str,
    exe_path: &str,
    is_en: bool,
    include_user_scope: bool,
) -> Result<EligibilityResult, String> {
    let candidates = discover_targets(app_id, exe_path, is_en, include_user_scope)?;
    let with_backups: Vec<&DiscoveredTarget> = candidates
        .iter()
        .filter(|t| backup_path(&t.path).is_file())
        .collect();

    if with_backups.is_empty() {
        let current = inspect_with_scope(app_id, exe_path, is_en, include_user_scope, false);
        return Ok(EligibilityResult {
            success: false,
            status: EligibilityStatus {
                message: msg(
                    is_en,
                    "没有可还原的备份。更新应用后需要重新解除限制。",
                    "No backup available to restore. Reapply the patch after updating the app.",
                ),
                ..current
            },
        });
    }

    for item in &with_backups {
        if is_write_locked(&item.path) {
            let current = inspect_with_scope(app_id, exe_path, is_en, include_user_scope, false);
            return Ok(EligibilityResult {
                success: false,
                status: locked_status(app_id, &item.path, is_en, current.targets),
            });
        }
    }

    let mut prepared: Vec<PreparedRestore> = Vec::with_capacity(with_backups.len());
    for item in &with_backups {
        let backup = backup_path(&item.path);
        let backup_bytes = fs::read(&backup).map_err(|e| {
            if is_en {
                format!("Failed to read backup {}: {e}", backup.display())
            } else {
                format!("读取备份 {} 失败: {e}", backup.display())
            }
        })?;
        match inspect_target_bytes(item.kind, &backup_bytes, Some(&backup), is_en).0 {
            TargetInspection::Applicable(PatchStatus::Unpatched) => {}
            _ => {
                return Err(if is_en {
                    format!(
                        "Backup {} is not a recognized original file; restore refused.",
                        backup.display()
                    )
                } else {
                    format!(
                        "备份 {} 不是已识别的原始文件，已拒绝还原。",
                        backup.display()
                    )
                });
            }
        }
        let current_bytes = fs::read(&item.path).map_err(|e| {
            if is_en {
                format!("Failed to read {}: {e}", item.path.display())
            } else {
                format!("读取 {} 失败: {e}", item.path.display())
            }
        })?;
        prepared.push(PreparedRestore {
            kind: item.kind,
            path: item.path.clone(),
            backup_bytes,
            current_bytes,
        });
    }

    let mut restored_indices: Vec<usize> = Vec::new();
    let mut touched_ide_js = false;
    let mut touched_bundles = Vec::new();

    for (idx, item) in prepared.iter().enumerate() {
        if let Err(err) = write_verified(&item.path, &item.backup_bytes, is_en) {
            for &prev in restored_indices.iter().rev() {
                let prev_item = &prepared[prev];
                if write_verified(&prev_item.path, &prev_item.current_bytes, is_en).is_ok()
                    && matches!(prev_item.kind, TargetKind::LanguageServer | TargetKind::AgyCli)
                {
                    let _ = resign_macho_if_needed(&prev_item.path, &prev_item.current_bytes, is_en);
                }
            }
            return Err(err);
        }
        if matches!(item.kind, TargetKind::LanguageServer | TargetKind::AgyCli) {
            let _ = resign_macho_if_needed(&item.path, &item.backup_bytes, is_en);
        }
        if matches!(
            item.kind,
            TargetKind::IdeMainJs | TargetKind::AsarZeroLog | TargetKind::VscodeExtension
        ) {
            touched_ide_js = true;
        }
        if let Some(bundle) = find_enclosing_app_bundle(&item.path) {
            if !touched_bundles.contains(&bundle) {
                touched_bundles.push(bundle);
            }
        }
        restored_indices.push(idx);
    }

    for bundle in &touched_bundles {
        resign_app_bundle_best_effort(bundle);
    }

    if app_id == "antigravity-ide" || touched_ide_js {
        clear_ide_bytecode_cache();
    }

    let after = inspect_with_scope(app_id, exe_path, is_en, include_user_scope, false);
    if after.status == PatchStatus::Patched {
        return Err(msg(
            is_en,
            "还原后校验失败，请手动用备份覆盖目标文件。",
            "Post-restore verification failed. Please overwrite the target file with the backup manually.",
        ));
    }

    Ok(EligibilityResult {
        success: true,
        status: EligibilityStatus {
            message: if is_en {
                format!("Restored {} original file(s) from backup.", prepared.len())
            } else {
                format!("已从备份还原 {} 个原始文件。", prepared.len())
            },
            ..after
        },
    })
}

fn rollback_one(item: &PendingWrite, is_en: bool) {
    if write_verified(&item.path, &item.original, is_en).is_ok() {
        if matches!(item.kind, TargetKind::LanguageServer | TargetKind::AgyCli) {
            let _ = resign_macho_if_needed(&item.path, &item.original, is_en);
        }
        if !item.had_backup {
            let _ = fs::remove_file(backup_path(&item.path));
        }
    }
}

fn rollback_pending(pending: &[PendingWrite], applied_indices: &[usize], is_en: bool) {
    for &idx in applied_indices.iter().rev() {
        rollback_one(&pending[idx], is_en);
    }
}

fn build_apply_success_message(
    app_id: &str,
    pending: &[PendingWrite],
    touched_ide_js: bool,
    is_en: bool,
) -> String {
    let mut names: Vec<&str> = Vec::new();
    for p in pending {
        let label = p.kind.label(p.shared_scope, is_en);
        if !names.contains(&label) {
            names.push(label);
        }
    }
    let summary = names.join(", ");
    match (app_id, touched_ide_js) {
        ("antigravity-ide", true) | (_, true) => {
            if is_en {
                format!(
                    "Patched {summary} and cleared V8 bytecode cache. Please restart Antigravity. Model availability is still decided by the server."
                )
            } else {
                format!(
                    "已更新 {summary} 并清理字节码缓存。请重新启动 Antigravity。模型是否可用仍由服务端决定。"
                )
            }
        }
        _ => {
            if is_en {
                format!(
                    "Removed local restriction on {summary}. Please restart Antigravity. Model availability is still decided by the server."
                )
            } else {
                format!(
                    "已解除 {summary} 的本地地区限制。请重新启动 Antigravity。模型是否可用仍由服务端决定。"
                )
            }
        }
    }
}

fn inspect_all_targets(
    candidates: &[DiscoveredTarget],
    is_en: bool,
    use_cache: bool,
) -> Vec<InspectedTarget> {
    candidates
        .iter()
        .map(|target| {
            if is_write_locked(&target.path) {
                return InspectedTarget {
                    kind: target.kind,
                    path: target.path.clone(),
                    shared_scope: target.shared_scope,
                    inspection: TargetInspection::Applicable(PatchStatus::Locked),
                    error_msg: Some(status_message(target.kind, PatchStatus::Locked, is_en)),
                };
            }

            let meta = fs::metadata(&target.path).ok();
            let cache_key = (canonical_or_clean(&target.path), target.kind.as_str(), is_en);
            if use_cache {
                if let Some(ref m) = meta {
                    let mtime = m.modified().ok();
                    if let Ok(guard) = inspect_cache().lock() {
                        if let Some(entry) = guard.get(&cache_key) {
                            if entry.len == m.len() && entry.modified == mtime {
                                return InspectedTarget {
                                    kind: target.kind,
                                    path: target.path.clone(),
                                    shared_scope: target.shared_scope,
                                    inspection: entry.inspection,
                                    error_msg: entry.error_msg.clone(),
                                };
                            }
                        }
                    }
                }
            }

            match fs::read(&target.path) {
                Ok(data) => {
                    let (inspection, error_msg) =
                        inspect_target_bytes(target.kind, &data, Some(&target.path), is_en);
                    if let Some(ref m) = meta {
                        if let Ok(mut guard) = inspect_cache().lock() {
                            guard.insert(
                                cache_key,
                                CachedInspection {
                                    len: m.len(),
                                    modified: m.modified().ok(),
                                    inspection,
                                    error_msg: error_msg.clone(),
                                },
                            );
                        }
                    }
                    InspectedTarget {
                        kind: target.kind,
                        path: target.path.clone(),
                        shared_scope: target.shared_scope,
                        inspection,
                        error_msg,
                    }
                }
                Err(err) => InspectedTarget {
                    kind: target.kind,
                    path: target.path.clone(),
                    shared_scope: target.shared_scope,
                    inspection: TargetInspection::Error,
                    error_msg: Some(if is_en {
                        format!("Failed to read {}: {err}", target.path.display())
                    } else {
                        format!("读取 {} 失败: {err}", target.path.display())
                    }),
                },
            }
        })
        .collect()
}

fn summarize_inspection(
    app_id: &str,
    inspected: &[InspectedTarget],
    is_en: bool,
) -> EligibilityStatus {
    let mut targets_dto = Vec::new();
    let mut core_applicable = 0usize;
    let mut any_locked = false;
    let mut any_unpatched = false;
    let mut any_patched = false;
    let mut any_core_conflict = false;
    let mut core_found_count = 0usize;
    let mut first_core_conflict: Option<String> = None;
    let mut first_core_not_found: Option<String> = None;

    for item in inspected {
        if item.kind.is_core() {
            core_found_count += 1;
        }
        match item.inspection {
            TargetInspection::Applicable(status) => {
                if item.kind.is_core() {
                    core_applicable += 1;
                }
                match status {
                    PatchStatus::Locked => any_locked = true,
                    PatchStatus::Unpatched => any_unpatched = true,
                    PatchStatus::Patched => any_patched = true,
                    _ => {}
                }
                targets_dto.push(EligibilityTargetStatus {
                    kind: item.kind.as_str().to_string(),
                    label: item.kind.label(item.shared_scope, is_en).to_string(),
                    status,
                    target_path: item.path.display().to_string(),
                    backup_path: existing_backup(&item.path),
                });
            }
            TargetInspection::NotApplicable => {
                if item.kind.is_core() && first_core_not_found.is_none() {
                    first_core_not_found = item
                        .error_msg
                        .clone()
                        .or_else(|| Some(status_message(item.kind, PatchStatus::Unknown, is_en)));
                }
            }
            TargetInspection::Error => {
                if item.kind.is_core() {
                    any_core_conflict = true;
                    if first_core_conflict.is_none() {
                        first_core_conflict = item.error_msg.clone();
                    }
                    targets_dto.push(EligibilityTargetStatus {
                        kind: item.kind.as_str().to_string(),
                        label: item.kind.label(item.shared_scope, is_en).to_string(),
                        status: PatchStatus::Unknown,
                        target_path: item.path.display().to_string(),
                        backup_path: existing_backup(&item.path),
                    });
                }
            }
        }
    }

    let primary_target = targets_dto
        .first()
        .map(|t| t.target_path.clone())
        .or_else(|| inspected.first().map(|t| t.path.display().to_string()))
        .unwrap_or_default();
    let primary_backup = targets_dto
        .iter()
        .find(|t| !t.backup_path.is_empty())
        .map(|t| t.backup_path.clone())
        .or_else(|| {
            inspected
                .iter()
                .map(|t| existing_backup(&t.path))
                .find(|b| !b.is_empty())
        })
        .unwrap_or_default();

    let overall_status = if any_locked {
        PatchStatus::Locked
    } else if any_core_conflict {
        PatchStatus::Unknown
    } else if core_applicable == 0 {
        if core_found_count == 0 {
            PatchStatus::Missing
        } else {
            PatchStatus::Unknown
        }
    } else if any_unpatched {
        PatchStatus::Unpatched
    } else if any_patched {
        PatchStatus::Patched
    } else {
        PatchStatus::Unknown
    };

    let message = match overall_status {
        PatchStatus::Locked => msg(
            is_en,
            "目标文件正在使用或没有写入权限。请先完全退出 Antigravity 后再试。",
            "Target file is in use or not writable. Quit Antigravity completely and try again.",
        ),
        PatchStatus::Missing => msg(
            is_en,
            "未找到可修改的安装文件（language_server 或 main.js）。",
            "Target installation files (language_server or main.js) not found.",
        ),
        PatchStatus::Unknown => first_core_conflict
            .or(first_core_not_found)
            .unwrap_or_else(|| {
                msg(
                    is_en,
                    "未识别当前版本的本地限制签名，文件未修改。请先更新到最新版本。",
                    "Unrecognized local restriction signature for this version; file was not modified.",
                )
            }),
        PatchStatus::Unpatched => {
            let pending_labels: Vec<&str> = targets_dto
                .iter()
                .filter(|t| t.status == PatchStatus::Unpatched)
                .map(|t| t.label.as_str())
                .collect();
            if is_en {
                format!(
                    "Local restriction / stability patches available for: {}. Restart after applying; model availability is still decided by the server.",
                    pending_labels.join(", ")
                )
            } else {
                format!(
                    "检测到可处理的本地限制/稳定性目标（{}）。解除后需重启应用；模型可用性仍由服务端决定。",
                    pending_labels.join("、")
                )
            }
        }
        PatchStatus::Patched => {
            let patched_labels: Vec<&str> = targets_dto
                .iter()
                .filter(|t| t.status == PatchStatus::Patched)
                .map(|t| t.label.as_str())
                .collect();
            if is_en {
                format!(
                    "Local restriction removed ({}). Reapply after updating the app.",
                    patched_labels.join(", ")
                )
            } else {
                format!(
                    "本地地区限制与相关补丁已生效（{}）。应用更新后需要重新解除。",
                    patched_labels.join("、")
                )
            }
        }
    };

    EligibilityStatus {
        app_id: app_id.to_string(),
        status: overall_status,
        target_path: primary_target,
        backup_path: primary_backup,
        message,
        targets: targets_dto,
    }
}

fn status_message(kind: TargetKind, status: PatchStatus, is_en: bool) -> String {
    match (kind, status) {
        (_, PatchStatus::Locked) => msg(
            is_en,
            "目标文件正在使用，请先完全退出应用后再试。",
            "Target file is currently in use. Quit the app completely and try again.",
        ),
        (TargetKind::LanguageServer, PatchStatus::Unknown) => msg(
            is_en,
            "未找到 language_server 地区限制签名（可能是不支持的版本）。文件未修改。",
            "language_server location-restriction signature not found (possibly an unsupported version). File was not modified.",
        ),
        (TargetKind::IdeMainJs, PatchStatus::Unknown) => msg(
            is_en,
            "未找到 IDE main.js 地区限制签名（可能是不支持的版本）。文件未修改。",
            "IDE main.js location-restriction signature not found (possibly an unsupported version). File was not modified.",
        ),
        (_, PatchStatus::Unknown) => msg(
            is_en,
            "未识别当前版本的本地限制签名，文件未修改。请先更新到最新版本。",
            "Unrecognized local restriction signature for this version; file was not modified.",
        ),
        _ => String::new(),
    }
}

fn locked_status(
    app_id: &str,
    target: &Path,
    is_en: bool,
    targets: Vec<EligibilityTargetStatus>,
) -> EligibilityStatus {
    EligibilityStatus {
        app_id: app_id.to_string(),
        status: PatchStatus::Locked,
        target_path: target.display().to_string(),
        backup_path: existing_backup(target),
        message: msg(
            is_en,
            "目标文件正在使用或没有写入权限。请先完全退出 Antigravity 后再试。",
            "Target file is in use or not writable. Quit Antigravity completely and try again.",
        ),
        targets,
    }
}

fn inspect_free_tier_summary(data: &[u8], is_en: bool) -> Result<Option<PatchStatus>, String> {
    let Ok(slices) = inspect_binary_slices(data, gopclntab::REGION_FUNC_SUFFIXES) else {
        return Ok(None);
    };
    inspect_free_tier_summary_in_slices(data, &slices, is_en)
}

fn inspect_free_tier_summary_in_slices(
    data: &[u8],
    slices: &[BinarySlice],
    is_en: bool,
) -> Result<Option<PatchStatus>, String> {
    let analyses = analyze_free_tier_slices(data, slices);
    let mut has_unpatched = false;
    let mut has_patched = false;
    for a in &analyses {
        match a.status {
            FreeTierStatus::Ambiguous | FreeTierStatus::CorruptedAllowedTiers => {
                return Err(msg(
                    is_en,
                    "free-tier 地区限制签名不唯一或状态异常，已拒绝修改。",
                    "Free-tier region gate signature is ambiguous or corrupted; modification refused.",
                ));
            }
            FreeTierStatus::Unpatched => has_unpatched = true,
            FreeTierStatus::Patched => has_patched = true,
            FreeTierStatus::PatternMissing => {}
        }
    }
    if has_unpatched {
        Ok(Some(PatchStatus::Unpatched))
    } else if has_patched {
        Ok(Some(PatchStatus::Patched))
    } else {
        Ok(None)
    }
}

fn plugin_proxy_status_from_slices(data: &[u8], slices: &[BinarySlice]) -> Option<PatchStatus> {
    match inspect_safe_dial_loopback_in_slices(data, slices) {
        PluginProxyState::Unpatched => Some(PatchStatus::Unpatched),
        PluginProxyState::Patched => Some(PatchStatus::Patched),
        PluginProxyState::NotApplicable => None,
    }
}

fn combine_patch_status(a: Option<PatchStatus>, b: Option<PatchStatus>) -> Option<PatchStatus> {
    match (a, b) {
        (Some(PatchStatus::Unpatched), _) | (_, Some(PatchStatus::Unpatched)) => {
            Some(PatchStatus::Unpatched)
        }
        (Some(PatchStatus::Patched), _) | (_, Some(PatchStatus::Patched)) => {
            Some(PatchStatus::Patched)
        }
        _ => None,
    }
}

fn inspect_target_bytes(
    kind: TargetKind,
    data: &[u8],
    path_for_binary: Option<&Path>,
    is_en: bool,
) -> (TargetInspection, Option<String>) {
    match kind {
        TargetKind::LanguageServer => {
            if is_script_wrapper(data) || !is_executable_magic(data) {
                return (TargetInspection::NotApplicable, None);
            }
            let slices = match executable_info(data, path_for_binary, is_en) {
                Ok(s) => s,
                Err(err) => return (TargetInspection::Error, Some(err)),
            };
            let legacy_res = inspect_binary_unique(data, &slices, manager_gates(), is_en);
            let go_slices = inspect_binary_slices(data, LANGUAGE_SERVER_FUNC_SUFFIXES).ok();
            let ft_res = match go_slices.as_deref() {
                Some(gs) => inspect_free_tier_summary_in_slices(data, gs, is_en),
                None => Ok(None),
            };
            let pp_opt = go_slices
                .as_deref()
                .and_then(|gs| plugin_proxy_status_from_slices(data, gs));

            match (legacy_res, ft_res) {
                (Err(BinaryInspectionErr::Conflict(err)), _) | (_, Err(err)) => {
                    (TargetInspection::Error, Some(err))
                }
                (Ok((legacy_st, _)), Ok(ft_opt)) => {
                    let base = combine_patch_status(Some(legacy_st), ft_opt)
                        .unwrap_or(legacy_st);
                    let combined = combine_patch_status(Some(base), pp_opt).unwrap_or(base);
                    (TargetInspection::Applicable(combined), None)
                }
                (Err(BinaryInspectionErr::NotFound(_)), Ok(Some(ft_st))) => {
                    let combined = combine_patch_status(Some(ft_st), pp_opt).unwrap_or(ft_st);
                    (TargetInspection::Applicable(combined), None)
                }
                (Err(BinaryInspectionErr::NotFound(err)), Ok(None)) => {
                    (TargetInspection::NotApplicable, Some(err))
                }
            }
        }
        TargetKind::AgyCli => {
            if is_script_wrapper(data) {
                return (TargetInspection::NotApplicable, None);
            }
            let Ok(slices) = executable_info(data, path_for_binary, is_en) else {
                return (TargetInspection::NotApplicable, None);
            };
            let legacy_st = inspect_binary_multi(data, &slices, cli_gates()).map(|(st, _)| st);
            let ft_res = inspect_free_tier_summary(data, is_en);
            match ft_res {
                Err(err) => (TargetInspection::Error, Some(err)),
                Ok(ft_opt) => match combine_patch_status(legacy_st, ft_opt) {
                    Some(st) => (TargetInspection::Applicable(st), None),
                    None => (TargetInspection::NotApplicable, None),
                },
            }
        }
        TargetKind::IdeMainJs => match inspect_ide(data, is_en) {
            Ok((status, _)) => (TargetInspection::Applicable(status), None),
            Err(BinaryInspectionErr::NotFound(err)) => {
                (TargetInspection::NotApplicable, Some(err))
            }
            Err(BinaryInspectionErr::Conflict(err)) => (TargetInspection::Error, Some(err)),
        },
        TargetKind::AsarZeroLog => (inspect_asar_zero_log(data), None),
        TargetKind::VscodeExtension => (inspect_vscode_extension(data), None),
    }
}

fn build_patched_bytes(
    kind: TargetKind,
    original: &[u8],
    path_for_binary: Option<&Path>,
    is_en: bool,
) -> Result<Vec<u8>, String> {
    match kind {
        TargetKind::LanguageServer => {
            let slices = executable_info(original, path_for_binary, is_en)?;
            let mut out = original.to_vec();
            let mut changed = false;
            let mut found_any = false;

            match inspect_binary_unique(original, &slices, manager_gates(), is_en) {
                Ok((status, sites)) => {
                    found_any = true;
                    if status == PatchStatus::Unpatched {
                        out = apply_binary_sites(&out, &sites, manager_gates(), is_en)?;
                        changed = true;
                    }
                }
                Err(BinaryInspectionErr::Conflict(m)) => return Err(m),
                Err(BinaryInspectionErr::NotFound(_)) => {}
            }

            // Parse `.gopclntab` once and reuse slices across free-tier and plugin_proxy passes
            // (all edits are fixed-length or inside existing `.text` caves, keeping offsets stable).
            let go_slices = inspect_binary_slices(&out, LANGUAGE_SERVER_FUNC_SUFFIXES).ok();
            let ft_result = match go_slices.as_deref() {
                Some(gs) => patch_free_tier_bytes_with_slices(&out, gs),
                None => Err(FreeTierPatchError::NotApplicable),
            };

            match ft_result {
                Ok((Some(ft_out), _)) => {
                    found_any = true;
                    out = ft_out;
                    changed = true;
                }
                Ok((None, _)) => {
                    found_any = true;
                }
                Err(FreeTierPatchError::NotApplicable) => {}
                Err(FreeTierPatchError::Conflict(err)) => {
                    return Err(msg(
                        is_en,
                        "free-tier 地区限制签名不唯一或状态异常，已拒绝修改。",
                        &format!("Free-tier region gate signature conflict ({err}); modification refused."),
                    ));
                }
                Err(FreeTierPatchError::OutOfBounds(err)) => {
                    return Err(msg(
                        is_en,
                        "free-tier 补丁写入范围超出文件，已拒绝修改。",
                        &format!("Free-tier patch write out of bounds ({err}); modification refused."),
                    ));
                }
            }

            // Additive & fail-closed: allow loopback 127.0.0.1 (any port) in
            // sandbox/proxy.safeDialControl so embedded plugins work with local proxies without TUN.
            if found_any {
                if let Some(gs) = go_slices.as_deref() {
                    if let Some(pp_out) = patch_safe_dial_loopback_bytes_with_slices(&out, gs) {
                        out = pp_out;
                        changed = true;
                    }
                }
            }

            if !found_any {
                return Err(msg(
                    is_en,
                    "未找到桌面版地区限制签名（可能是不支持的版本）。文件未修改。",
                    "Desktop location-restriction signature not found (possibly an unsupported version). File was not modified.",
                ));
            }
            if changed && out.starts_with(b"MZ") {
                fixup_pe_checksum(&mut out);
            }
            Ok(out)
        }
        TargetKind::AgyCli => {
            let slices = executable_info(original, path_for_binary, is_en)?;
            let mut out = original.to_vec();
            let mut changed = false;
            let mut found_any = false;

            if let Some((status, sites)) = inspect_binary_multi(original, &slices, cli_gates()) {
                found_any = true;
                if status == PatchStatus::Unpatched {
                    let unpatched: Vec<_> = sites.into_iter().filter(|s| !s.patched).collect();
                    out = apply_binary_sites(&out, &unpatched, cli_gates(), is_en)?;
                    changed = true;
                }
            }

            match patch_free_tier_bytes(&out) {
                Ok((Some(ft_out), _)) => {
                    found_any = true;
                    out = ft_out;
                    changed = true;
                }
                Ok((None, _)) => {
                    found_any = true;
                }
                Err(FreeTierPatchError::NotApplicable) => {}
                Err(FreeTierPatchError::Conflict(err)) => {
                    return Err(msg(
                        is_en,
                        "free-tier 地区限制签名不唯一或状态异常，已拒绝修改。",
                        &format!("Free-tier region gate signature conflict ({err}); modification refused."),
                    ));
                }
                Err(FreeTierPatchError::OutOfBounds(err)) => {
                    return Err(msg(
                        is_en,
                        "free-tier 补丁写入范围超出文件，已拒绝修改。",
                        &format!("Free-tier patch write out of bounds ({err}); modification refused."),
                    ));
                }
            }

            if !found_any {
                return Err(msg(
                    is_en,
                    "未找到 agy CLI 补丁签名",
                    "agy CLI patch signature not found.",
                ));
            }
            if changed && out.starts_with(b"MZ") {
                fixup_pe_checksum(&mut out);
            }
            Ok(out)
        }
        TargetKind::IdeMainJs => replace_ide_gate(original, is_en),
        TargetKind::AsarZeroLog => patch_asar_zero_log_bytes(original, is_en),
        TargetKind::VscodeExtension => patch_vscode_extension_bytes(original, is_en),
    }
}

fn verify_patched_target(
    kind: TargetKind,
    path: &Path,
    expected: &[u8],
    is_en: bool,
) -> Result<(), String> {
    let current = fs::read(path).map_err(|e| {
        if is_en {
            format!("Failed to read back {}: {e}", path.display())
        } else {
            format!("回读 {} 失败: {e}", path.display())
        }
    })?;
    if current != expected {
        return Err(msg(
            is_en,
            "目标文件写入后内容不一致，已回滚。",
            "Target file contents did not match after write; rolled back.",
        ));
    }
    match inspect_target_bytes(kind, &current, Some(path), is_en).0 {
        TargetInspection::Applicable(PatchStatus::Patched) => Ok(()),
        _ => Err(msg(
            is_en,
            "补丁写入后签名校验失败，已回滚。",
            "Post-write signature verification failed; changes were rolled back.",
        )),
    }
}

fn verify_patched_target_after_resign(
    kind: TargetKind,
    path: &Path,
    is_en: bool,
) -> Result<(), String> {
    let current = fs::read(path).map_err(|e| {
        if is_en {
            format!("Failed to read back {}: {e}", path.display())
        } else {
            format!("重签名后回读 {} 失败: {e}", path.display())
        }
    })?;
    match inspect_target_bytes(kind, &current, Some(path), is_en).0 {
        TargetInspection::Applicable(PatchStatus::Patched) => Ok(()),
        _ => Err(msg(
            is_en,
            "重签名后补丁校验失败，已回滚。",
            "Post-resign verification failed; changes were rolled back.",
        )),
    }
}

fn canonical_or_clean(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn is_backup_or_temp_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    let suffixes = [
        BACKUP_SUFFIX,
        ".agybak",
        ".bak",
        ".tmp",
        ".old",
        ".orig",
        ".pdb",
        ".json",
        ".txt",
        ".md",
        ".sha256",
        ".sig",
        ".asc",
        ".log",
        ".map",
        ".yml",
        ".yaml",
        ".toml",
        ".lock",
        ".plist",
        ".xml",
        ".js",
        ".ts",
        ".dll",
        ".so",
        ".dylib",
    ];
    if suffixes.iter().any(|s| low.ends_with(s)) {
        return true;
    }
    let extra_bin_dot = if let Some(prefix) = low.strip_suffix(".bin.exe") {
        prefix.contains(".bin.")
    } else {
        low.contains(".bin.")
    };
    low.contains(".lar-tmp") || low.contains(".before-update") || extra_bin_dot
}

fn arch_affinity_score(name: &str) -> i32 {
    let low = name.to_ascii_lowercase();
    if cfg!(target_arch = "aarch64") {
        if low.contains("arm64") || low.contains("aarch64") {
            return 100;
        }
        if low.contains("arm") {
            return 95;
        }
    } else if low.contains("x64") || low.contains("amd64") || low.contains("x86_64") {
        return 100;
    }
    if low == "language_server" || low == "language_server.exe" {
        return 50;
    }
    10
}

fn ensure_backup(target: &Path, original: &[u8], is_en: bool) -> Result<Vec<u8>, String> {
    let backup = backup_path(target);
    if backup.is_file() {
        let saved = fs::read(&backup).map_err(|e| {
            if is_en {
                format!("Failed to read existing backup: {e}")
            } else {
                format!("读取已有备份失败: {e}")
            }
        })?;
        if saved == original {
            return Ok(saved);
        }
        // An app update replaced the target with a new unpatched file.
        // Archive the previous backup aside (overwriting any older archived copy
        // so repeated updates work on Windows where rename fails if destination exists).
        let parent = target.parent().unwrap_or_else(|| Path::new("."));
        let stale = parent.join(format!(
            "{}.before-update{}",
            target.file_name().and_then(|n| n.to_str()).unwrap_or("target"),
            BACKUP_SUFFIX
        ));
        if stale.exists() {
            let _ = fs::remove_file(&stale);
        }
        fs::rename(&backup, &stale).map_err(|e| {
            if is_en {
                format!("Failed to archive previous backup: {e}")
            } else {
                format!("归档旧备份失败: {e}")
            }
        })?;
    }
    fs::write(&backup, original).map_err(|e| {
        if is_en {
            format!("Failed to create backup: {e}")
        } else {
            format!("创建备份失败: {e}")
        }
    })?;
    let saved = fs::read(&backup).map_err(|e| {
        if is_en {
            format!("Failed to verify backup: {e}")
        } else {
            format!("校验备份失败: {e}")
        }
    })?;
    if saved != original {
        return Err(msg(
            is_en,
            "备份校验失败，已中止修改。",
            "Backup verification failed; modification aborted.",
        ));
    }
    Ok(saved)
}

fn write_verified(path: &Path, bytes: &[u8], is_en: bool) -> Result<(), String> {
    invalidate_inspect_cache(path);
    let original_perms = fs::metadata(path).ok().map(|m| m.permissions());
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut tmp = parent.join(format!(
        ".{}.lar-tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("target")
    ));
    if tmp.exists() {
        tmp.set_extension(format!("lar-tmp-{}", std::process::id()));
    }
    {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)
            .map_err(|e| {
                if is_en {
                    format!("Failed to create temp file: {e}")
                } else {
                    format!("创建临时文件失败: {e}")
                }
            })?;
        file.write_all(bytes).map_err(|e| {
            if is_en {
                format!("Failed to write temp file: {e}")
            } else {
                format!("写入临时文件失败: {e}")
            }
        })?;
        file.flush().map_err(|e| {
            if is_en {
                format!("Failed to flush temp file: {e}")
            } else {
                format!("刷新临时文件失败: {e}")
            }
        })?;
        let _ = file.sync_all();
    }
    if let Some(perms) = original_perms {
        let _ = fs::set_permissions(&tmp, perms);
    }
    let written = fs::read(&tmp).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        if is_en {
            format!("Failed to read back temp file: {e}")
        } else {
            format!("回读临时文件失败: {e}")
        }
    })?;
    if written != bytes {
        let _ = fs::remove_file(&tmp);
        return Err(msg(is_en, "临时文件校验失败", "Temp file verification failed."));
    }
    if let Err(rename_err) = fs::rename(&tmp, path) {
        let copy_res = fs::copy(&tmp, path);
        let _ = fs::remove_file(&tmp);
        if let Err(copy_err) = copy_res {
            return Err(if is_en {
                format!("Failed to replace target file: {rename_err}; {copy_err}")
            } else {
                format!("替换目标文件失败: {rename_err}; {copy_err}")
            });
        }
    }
    let current = fs::read(path).map_err(|e| {
        if is_en {
            format!("Failed to read back target file: {e}")
        } else {
            format!("回读目标文件失败: {e}")
        }
    })?;
    if current != bytes {
        return Err(msg(
            is_en,
            "目标文件写入后内容不一致",
            "Target file contents did not match after write.",
        ));
    }
    invalidate_inspect_cache(path);
    Ok(())
}

fn find_enclosing_app_bundle(path: &Path) -> Option<PathBuf> {
    let mut cur = path;
    while let Some(parent) = cur.parent() {
        if parent
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".app"))
            && parent.join("Contents").join("Info.plist").is_file()
        {
            return Some(parent.to_path_buf());
        }
        cur = parent;
    }
    None
}

#[cfg(target_os = "macos")]
fn resign_macho_if_needed(path: &Path, data: &[u8], is_en: bool) -> Result<(), String> {
    if !is_macho(data) {
        return Ok(());
    }
    let _ = std::process::Command::new("xattr")
        .args(["-dr", "com.apple.quarantine"])
        .arg(path)
        .output();
    let output = std::process::Command::new("codesign")
        .args(["--force", "--sign", "-"])
        .arg(path)
        .output()
        .map_err(|e| {
            if is_en {
                format!("Failed to run codesign after patching (rolled back): {e}")
            } else {
                format!("补丁写入后执行 codesign 重签名失败，已回滚: {e}")
            }
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(if is_en {
            format!("codesign ad-hoc re-signing failed (rolled back): {stderr}")
        } else {
            format!("codesign 重签名失败，已回滚: {stderr}")
        });
    }
    invalidate_inspect_cache(path);
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn resign_macho_if_needed(_path: &Path, _data: &[u8], _is_en: bool) -> Result<(), String> {
    Ok(())
}

#[cfg(target_os = "macos")]
fn resign_app_bundle_best_effort(bundle: &Path) {
    let verify_ok = std::process::Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(bundle)
        .output()
        .is_ok_and(|o| o.status.success());
    if verify_ok {
        return;
    }
    let _ = std::process::Command::new("/usr/bin/xattr")
        .args(["-dr", "com.apple.quarantine"])
        .arg(bundle)
        .output();
    match std::process::Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-", "--preserve-metadata=entitlements"])
        .arg(bundle)
        .output()
    {
        Ok(out) if out.status.success() => {
            if let Ok(ver) = std::process::Command::new("/usr/bin/codesign")
                .args(["--verify", "--deep", "--strict"])
                .arg(bundle)
                .output()
            {
                if !ver.status.success() {
                    let stderr = String::from_utf8_lossy(&ver.stderr);
                    eprintln!(
                        "[eligibility] macOS bundle re-sign verification failed for {}: {}",
                        bundle.display(),
                        stderr.trim()
                    );
                }
            }
        }
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            eprintln!(
                "[eligibility] macOS bundle re-sign failed for {}: {}",
                bundle.display(),
                stderr.trim()
            );
        }
        Err(err) => {
            eprintln!(
                "[eligibility] failed to invoke codesign for {}: {err}",
                bundle.display()
            );
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn resign_app_bundle_best_effort(_bundle: &Path) {}

fn backup_path(target: &Path) -> PathBuf {
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("target");
    target.with_file_name(format!("{name}{BACKUP_SUFFIX}"))
}

fn existing_backup(target: &Path) -> String {
    let path = backup_path(target);
    if path.is_file() {
        path.display().to_string()
    } else {
        String::new()
    }
}

fn is_write_locked(path: &Path) -> bool {
    if !path.exists() {
        return false;
    }
    OpenOptions::new().read(true).write(true).open(path).is_err()
}

#[cfg(test)]
mod tests {
    use super::ide::*;
    use super::*;

    fn pe_with_section(code: &[u8]) -> Vec<u8> {
        let mut data = vec![0u8; 0x200];
        data[0] = b'M';
        data[1] = b'Z';
        data[0x3c] = 0x80;
        data[0x80..0x84].copy_from_slice(b"PE\0\0");
        data[0x84] = 0x64;
        data[0x85] = 0x86;
        data[0x86] = 1;
        data[0x94] = 0x10;
        let section = 0x80 + 24 + 0x10;
        data[section + 16..section + 20].copy_from_slice(&(code.len() as u32).to_le_bytes());
        data[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
        data[section + 36..section + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
        data.extend_from_slice(code);
        data
    }

    fn x64_gate(patched: bool) -> Vec<u8> {
        let mut bytes = vec![
            0x80, 0x78, 0x08, 0x00, 0x74, 0x12, 0x48, 0x8b, 0x54, 0x24, 0x70, 0x48, 0x89, 0x50,
            0x60,
        ];
        if patched {
            bytes[..6].copy_from_slice(&[0xc6, 0x40, 0x08, 0x01, 0x90, 0x90]);
        }
        bytes
    }

    fn x64_gate_variant() -> Vec<u8> {
        vec![
            0x80, 0x78, 0x08, 0x00, 0x74, 0x0a, 0x48, 0x8b, 0x4c, 0x24, 0x0a, 0x48, 0x89, 0x48,
            0x60,
        ]
    }

    fn arm64_gate(patched: bool) -> Vec<u8> {
        let mut bytes = vec![
            0x03, 0x20, 0x40, 0x39, 0x43, 0x02, 0x03, 0x36, 0xe3, 0x13, 0x48, 0xa9, 0x03, 0x10,
            0x06, 0xa9,
        ];
        if patched {
            bytes[..8].copy_from_slice(&[0x23, 0x00, 0x80, 0x52, 0x03, 0x20, 0x00, 0x39]);
        }
        bytes
    }

    fn agy_x64_gate(patched: bool) -> Vec<u8> {
        let mut bytes = vec![
            0x48, 0x85, 0xc0, 0x0f, 0x84, 0x10, 0x00, 0x00, 0x00, 0x80, 0x78, 0x08, 0x00, 0x0f,
            0x85, 0x20, 0x00, 0x00, 0x00,
        ];
        if patched {
            bytes[9..13].copy_from_slice(&[0x48, 0x85, 0xc0, 0x90]);
        }
        bytes
    }

    fn agy_arm64_gates() -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&[
            0x20, 0x01, 0x00, 0xb5, 0x40, 0x02, 0x00, 0xb4, 0x01, 0x20, 0x40, 0x39, 0x61, 0x00,
            0x00, 0x37,
        ]);
        bytes.extend_from_slice(&[
            0x80, 0x00, 0x00, 0xb4, 0x04, 0x20, 0x40, 0x39, 0x44, 0x00, 0x00, 0x37, 0x04, 0x94,
            0x44, 0xa9,
        ]);
        bytes.extend_from_slice(&[
            0x20, 0x01, 0x00, 0xb5, 0x40, 0x02, 0x00, 0xb4, 0x02, 0x20, 0x40, 0x39, 0x62, 0x00,
            0x00, 0x37,
        ]);
        bytes
    }

    fn thin_macho(cputype: u32, code: &[u8]) -> Vec<u8> {
        let code_off = 0x100usize;
        let mut buf = vec![0u8; code_off];
        buf[0..4].copy_from_slice(b"\xcf\xfa\xed\xfe");
        buf[4..8].copy_from_slice(&cputype.to_le_bytes());
        buf[16..20].copy_from_slice(&1u32.to_le_bytes());
        let cmd_pos = 32;
        buf[cmd_pos..cmd_pos + 4].copy_from_slice(&0x19u32.to_le_bytes());
        buf[cmd_pos + 4..cmd_pos + 8].copy_from_slice(&152u32.to_le_bytes());
        buf[cmd_pos + 64..cmd_pos + 68].copy_from_slice(&1u32.to_le_bytes());
        let sec = cmd_pos + 72;
        buf[sec..sec + 7].copy_from_slice(b"__text\0");
        buf[sec + 16..sec + 23].copy_from_slice(b"__TEXT\0");
        buf[sec + 40..sec + 48].copy_from_slice(&(code.len() as u64).to_le_bytes());
        buf[sec + 48..sec + 52].copy_from_slice(&(code_off as u32).to_le_bytes());
        buf.extend_from_slice(code);
        buf
    }

    fn fat_macho(slices: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let header_size = 8 + slices.len() * 20;
        let mut out = vec![0u8; header_size];
        out[0..4].copy_from_slice(b"\xca\xfe\xba\xbe");
        out[4..8].copy_from_slice(&(slices.len() as u32).to_be_bytes());
        for (i, (cputype, slice_bytes)) in slices.iter().enumerate() {
            let offset = out.len() as u32;
            let size = slice_bytes.len() as u32;
            let entry = 8 + i * 20;
            out[entry..entry + 4].copy_from_slice(&cputype.to_be_bytes());
            out[entry + 8..entry + 12].copy_from_slice(&offset.to_be_bytes());
            out[entry + 12..entry + 16].copy_from_slice(&size.to_be_bytes());
            out.extend_from_slice(slice_bytes);
        }
        out
    }

    #[test]
    fn detects_and_patches_only_the_x64_gate() {
        let file = pe_with_section(&x64_gate(false));
        let slices = executable_info(&file, None, false).unwrap();
        let (status, sites) = inspect_binary_unique(&file, &slices, manager_gates(), false)
            .ok()
            .unwrap();
        assert_eq!(status, PatchStatus::Unpatched);
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].offset, 0x200);

        let patched = apply_binary_sites(&file, &sites, manager_gates(), false).unwrap();
        let (status, _) = inspect_binary_unique(&patched, &slices, manager_gates(), false)
            .ok()
            .unwrap();
        assert_eq!(status, PatchStatus::Patched);
    }

    #[test]
    fn supports_wildcarded_x64_register_and_newline_bytes() {
        let file = pe_with_section(&x64_gate_variant());
        let slices = executable_info(&file, None, false).unwrap();
        let (status, sites) = inspect_binary_unique(&file, &slices, manager_gates(), false)
            .ok()
            .unwrap();
        assert_eq!(status, PatchStatus::Unpatched);
        let patched = apply_binary_sites(&file, &sites, manager_gates(), false).unwrap();
        let (status, _) = inspect_binary_unique(&patched, &slices, manager_gates(), false)
            .ok()
            .unwrap();
        assert_eq!(status, PatchStatus::Patched);
    }

    #[test]
    fn detects_and_patches_x64_disp32_gate_v242() {
        // Antigravity 2.42+ enlarged stack frame: mov rdx, [rsp+disp32]
        let sig = [
            0x80, 0x78, 0x08, 0x00, 0x74, 0x47,
            0x48, 0x8b, 0x94, 0x24, 0x88, 0x00, 0x00, 0x00,
            0x48, 0x89, 0x50, 0x60,
        ];
        let file = pe_with_section(&sig);
        let slices = executable_info(&file, None, false).unwrap();
        let (status, sites) = inspect_binary_unique(&file, &slices, manager_gates(), false)
            .ok()
            .unwrap();
        assert_eq!(status, PatchStatus::Unpatched);
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].offset, 0x200);

        let patched = apply_binary_sites(&file, &sites, manager_gates(), false).unwrap();
        let (status2, _) = inspect_binary_unique(&patched, &slices, manager_gates(), false)
            .ok()
            .unwrap();
        assert_eq!(status2, PatchStatus::Patched);
    }

    #[test]
    fn supports_universal_macho_fat_binary() {
        let x64_slice = thin_macho(0x0100_0007, &x64_gate(false));
        let arm_slice = thin_macho(0x0100_000c, &arm64_gate(false));
        let fat = fat_macho(&[(0x0100_0007, x64_slice), (0x0100_000c, arm_slice)]);

        let slices = executable_info(&fat, None, false).unwrap();
        assert_eq!(slices.len(), 2);
        let (status, sites) = inspect_binary_unique(&fat, &slices, manager_gates(), false)
            .ok()
            .unwrap();
        assert_eq!(status, PatchStatus::Unpatched);
        assert_eq!(sites.len(), 2);

        let patched = apply_binary_sites(&fat, &sites, manager_gates(), false).unwrap();
        let (status, verified) = inspect_binary_unique(&patched, &slices, manager_gates(), false)
            .ok()
            .unwrap();
        assert_eq!(status, PatchStatus::Patched);
        assert_eq!(verified.len(), 2);
    }

    #[test]
    fn refuses_duplicate_binary_signatures() {
        let mut code = x64_gate(false);
        code.extend_from_slice(&x64_gate(false));
        let file = pe_with_section(&code);
        let slices = executable_info(&file, None, false).unwrap();
        match inspect_binary_unique(&file, &slices, manager_gates(), false) {
            Err(BinaryInspectionErr::Conflict(msg)) => assert!(msg.contains("不唯一")),
            _ => panic!("expected Conflict error"),
        }
    }

    #[test]
    fn surfaces_core_conflict_even_when_other_core_target_is_unpatched() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let exe = root.join("Antigravity IDE.exe");
        fs::write(&exe, b"stub").unwrap();

        let ls_dir = root.join("resources/app/extensions/antigravity/bin");
        fs::create_dir_all(&ls_dir).unwrap();
        fs::write(
            ls_dir.join("language_server_windows_x64.exe"),
            pe_with_section(&x64_gate(false)),
        )
        .unwrap();

        let main_dir = root.join("resources/app/out");
        fs::create_dir_all(&main_dir).unwrap();
        fs::write(
            main_dir.join("main.js"),
            b"resetIsTierGCPTos(),this.a.isGoogleInternal resetIsTierGCPTos(),this.b.isGoogleInternal",
        )
        .unwrap();

        let status = inspect_with_scope(
            "antigravity-ide",
            &exe.to_string_lossy(),
            false,
            false,
            false,
        );
        assert_eq!(status.status, PatchStatus::Unknown);
        assert!(status.message.contains("不唯一"));
    }

    #[test]
    fn handles_malformed_overflow_headers_without_panic() {
        let mut bad_pe = vec![0u8; 0x100];
        bad_pe[0..2].copy_from_slice(b"MZ");
        bad_pe[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(executable_info(&bad_pe, None, true).is_err());
    }

    #[test]
    fn ensure_backup_handles_repeated_updates() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("language_server.exe");
        let v1 = pe_with_section(&x64_gate(false));
        let mut v2 = pe_with_section(&x64_gate(false));
        v2.push(0x90);
        let mut v3 = pe_with_section(&x64_gate(false));
        v3.extend_from_slice(&[0x90, 0x90]);

        fs::write(&target, &v1).unwrap();
        ensure_backup(&target, &v1, false).unwrap();
        fs::write(&target, &v2).unwrap();
        ensure_backup(&target, &v2, false).unwrap();
        fs::write(&target, &v3).unwrap();
        let saved = ensure_backup(&target, &v3, false).unwrap();
        assert_eq!(saved, v3);
    }

    #[test]
    fn patches_ide_gate_without_touching_other_text() {
        let source = b"prefix resetIsTierGCPTos(),this.abc.isGoogleInternal suffix";
        let patched = replace_ide_gate(source, false).unwrap();
        assert_eq!(patched, b"prefix resetIsTierGCPTos(),true suffix");
        assert_eq!(
            inspect_ide(&patched, false).ok().unwrap().0,
            PatchStatus::Patched
        );

        let minified = b"prefix resetIsTierGCPTos(), e.isGoogleInternal suffix";
        let patched_min = replace_ide_gate(minified, false).unwrap();
        assert_eq!(patched_min, b"prefix resetIsTierGCPTos(), true suffix");
        assert_eq!(
            inspect_ide(&patched_min, false).ok().unwrap().0,
            PatchStatus::Patched
        );
    }

    #[test]
    fn refuses_missing_or_duplicate_ide_gate() {
        assert!(matches!(
            inspect_ide(b"no gate here", false),
            Err(BinaryInspectionErr::NotFound(_))
        ));
        let duplicated =
            b"resetIsTierGCPTos(),this.a.isGoogleInternal resetIsTierGCPTos(),this.b.isGoogleInternal";
        assert!(replace_ide_gate(duplicated, false).is_err());
    }

    #[test]
    fn asar_zero_log_preserves_exact_byte_lengths() {
        assert_eq!(ASAR_CONSOLE_TARGET.len(), ASAR_CONSOLE_PATCHED.len());
        assert_eq!(ASAR_WRITE_FN_TARGET.len(), ASAR_WRITE_FN_PATCHED.len());

        let mut blob = Vec::new();
        blob.extend_from_slice(b"header");
        blob.extend_from_slice(ASAR_CONSOLE_TARGET);
        blob.extend_from_slice(b"\n");
        blob.extend_from_slice(ASAR_WRITE_FN_TARGET);
        blob.extend_from_slice(b"footer");

        assert!(matches!(
            inspect_asar_zero_log(&blob),
            TargetInspection::Applicable(PatchStatus::Unpatched)
        ));
        let patched = patch_asar_zero_log_bytes(&blob, false).unwrap();
        assert_eq!(patched.len(), blob.len());
        assert!(matches!(
            inspect_asar_zero_log(&patched),
            TargetInspection::Applicable(PatchStatus::Patched)
        ));
    }

    #[test]
    fn patches_vscode_extension_variants_and_dynamic_download_guard() {
        let classic = br#"
const isChannelChanged = manifestFetched && lastInstalledUrl !== releaseBaseUrl;
logCh.appendLine('[INSTALL] Checking Antigravity releases...');
const target = options.targetPathOverride;
"#;
        assert!(matches!(
            inspect_vscode_extension(classic),
            TargetInspection::Applicable(PatchStatus::Unpatched)
        ));
        let classic_patched = patch_vscode_extension_bytes(classic, false).unwrap();
        let classic_text = String::from_utf8_lossy(&classic_patched);
        assert!(classic_text.contains("logCh.appendLine('[INSTALL] Existing binary found at '"));
        assert!(!classic_text.contains("outputChannel.appendLine"));
        assert!(matches!(
            inspect_vscode_extension(&classic_patched),
            TargetInspection::Applicable(PatchStatus::Patched)
        ));

        let v114 = br#"let rh=sa&&Ud&&a&&!Mi&&!g;rh&&(Ld&&ii&&m.appendLine(`[INSTALL] Custom release URL override active ('${Cj}' -> '${kb}'); allowing downgrade from v${Ic} to v${ac}.`),m.appendLine(`[INSTALL] Release channel change detected (last installed URL: '${Cj}', target URL: '${kb}'). Forcing backend binary re-download.`));"#;
        let v114_patched = patch_vscode_extension_bytes(v114, false).unwrap();
        assert!(String::from_utf8_lossy(&v114_patched)
            .contains("let rh = false; /*patched:channel_lock*/"));
        assert!(matches!(
            inspect_vscode_extension(&v114_patched),
            TargetInspection::Applicable(PatchStatus::Patched)
        ));
    }

    #[test]
    fn patches_agy_cli_multi_gate_x64_and_arm64() {
        let mut x64_code = agy_x64_gate(false);
        x64_code.extend_from_slice(&x64_gate_variant());
        // agy v1.5.25+ handleAuthResult.func1 gate
        x64_code.extend_from_slice(&[
            0x48, 0x85, 0xc9, 0x0f, 0x84, 0x10, 0x00, 0x00, 0x00, 0x80, 0x79, 0x08, 0x00, 0x0f,
            0x85, 0x20, 0x00, 0x00, 0x00,
        ]);
        let pe = pe_with_section(&x64_code);
        let slices = executable_info(&pe, None, false).unwrap();
        let (status, sites) = inspect_binary_multi(&pe, &slices, cli_gates()).unwrap();
        assert_eq!(status, PatchStatus::Unpatched);
        assert_eq!(sites.len(), 3);
        let patched = apply_binary_sites(&pe, &sites, cli_gates(), false).unwrap();
        let (status, _) = inspect_binary_multi(&patched, &slices, cli_gates()).unwrap();
        assert_eq!(status, PatchStatus::Patched);

        let arm_macho = thin_macho(0x0100_000c, &agy_arm64_gates());
        let arm_slices = executable_info(&arm_macho, None, false).unwrap();
        let (arm_status, arm_sites) =
            inspect_binary_multi(&arm_macho, &arm_slices, cli_gates()).unwrap();
        assert_eq!(arm_status, PatchStatus::Unpatched);
        assert_eq!(arm_sites.len(), 3);
        let arm_patched = apply_binary_sites(&arm_macho, &arm_sites, cli_gates(), false).unwrap();
        let (arm_status_after, _) =
            inspect_binary_multi(&arm_patched, &arm_slices, cli_gates()).unwrap();
        assert_eq!(arm_status_after, PatchStatus::Patched);
    }

    #[test]
    fn end_to_end_multi_target_ide_apply_and_restore() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let exe = root.join("Antigravity IDE.exe");
        fs::write(&exe, b"stub").unwrap();

        let ls_dir = root.join("resources/app/extensions/antigravity/bin");
        fs::create_dir_all(&ls_dir).unwrap();
        let ls = ls_dir.join("language_server_windows_x64.exe");
        fs::write(&ls, pe_with_section(&x64_gate(false))).unwrap();

        let agy_dir = root.join("resources/app/bin");
        fs::create_dir_all(&agy_dir).unwrap();
        let agy = agy_dir.join("agy.exe");
        fs::write(&agy, pe_with_section(&agy_x64_gate(false))).unwrap();

        let main_dir = root.join("resources/app/out");
        fs::create_dir_all(&main_dir).unwrap();
        let main_js = main_dir.join("main.js");
        fs::write(&main_js, b"resetIsTierGCPTos(),e.isGoogleInternal").unwrap();

        let asar = root.join("resources/app.asar");
        let mut asar_bytes = Vec::new();
        asar_bytes.extend_from_slice(ASAR_CONSOLE_TARGET);
        asar_bytes.extend_from_slice(ASAR_WRITE_FN_TARGET);
        fs::write(&asar, &asar_bytes).unwrap();

        let ext_dir = root.join("resources/app/extensions/agy");
        fs::create_dir_all(&ext_dir).unwrap();
        let ext_js = ext_dir.join("extension.js");
        fs::write(
            &ext_js,
            b"const isChannelChanged = manifestFetched && lastInstalledUrl !== releaseBaseUrl;",
        )
        .unwrap();

        let exe_str = exe.to_string_lossy().to_string();
        let before = inspect_with_scope("antigravity-ide", &exe_str, false, false, true);
        assert_eq!(before.status, PatchStatus::Unpatched);
        assert_eq!(before.targets.len(), 5);

        let applied = apply_with_scope("antigravity-ide", &exe_str, false, false).unwrap();
        assert!(applied.success);
        assert_eq!(applied.status.status, PatchStatus::Patched);
        assert!(!applied.status.backup_path.is_empty());

        let restored = restore_with_scope("antigravity-ide", &exe_str, false, false).unwrap();
        assert!(restored.success);
        assert_eq!(restored.status.status, PatchStatus::Unpatched);
        assert_eq!(fs::read(&asar).unwrap(), asar_bytes);
    }

    #[test]
    fn clear_bytecode_cache_preserves_partition_cookies() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        fs::create_dir_all(base.join("CachedData")).unwrap();
        fs::create_dir_all(base.join("Code Cache/js")).unwrap();
        fs::create_dir_all(base.join("Partitions/default/Code Cache/js")).unwrap();
        fs::create_dir_all(base.join("Partitions/default/Network")).unwrap();
        fs::write(base.join("Partitions/default/Network/Cookies"), b"keep").unwrap();

        clear_bytecode_cache_in_dir(base);

        assert!(!base.join("CachedData").exists());
        assert!(!base.join("Code Cache").exists());
        assert!(!base.join("Partitions/default/Code Cache").exists());
        assert_eq!(
            fs::read(base.join("Partitions/default/Network/Cookies")).unwrap(),
            b"keep"
        );
    }

    #[test]
    fn ignores_non_executable_language_server_sidecar_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let exe = root.join("Antigravity.exe");
        fs::write(&exe, b"stub").unwrap();

        let bin_dir = root.join("resources/bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(bin_dir.join("language_server_windows_x64.exe"), pe_with_section(&x64_gate(false))).unwrap();
        fs::write(bin_dir.join("language_server.sha256"), b"deadbeef").unwrap();
        fs::write(bin_dir.join("language_server_manifest.json"), b"{}").unwrap();
        fs::write(bin_dir.join("language_server.custom"), b"not an executable").unwrap();

        let exe_str = exe.to_string_lossy().to_string();
        let status = inspect_with_scope("antigravity-app", &exe_str, false, false, false);
        assert_eq!(status.status, PatchStatus::Unpatched);
        assert_eq!(status.targets.len(), 1);

        let applied = apply_with_scope("antigravity-app", &exe_str, false, false).unwrap();
        assert!(applied.success);
        assert_eq!(applied.status.status, PatchStatus::Patched);
    }

    #[test]
    fn end_to_end_gopclntab_free_tier_language_server_apply_and_restore() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let exe = root.join("Antigravity.exe");
        fs::write(&exe, b"stub").unwrap();

        let bin_dir = root.join("resources/bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let ls = bin_dir.join("language_server_linux_x64");

        // Build a synthetic ELF64 binary containing only the Antigravity 2.40.0+ .gopclntab free-tier gate
        let text_off = 0x1000usize;
        let text_va = 0x40_1000u64;
        let text_size = 0x200usize;
        let rodata_off = 0x1200usize;
        let rodata_va = 0x40_2000u64;
        let rodata_sz = 0x200usize;
        let shstr_off = 0x1400usize;
        let shstr = b"\0.text\0.rodata\0.shstrtab\0";
        let shoff = shstr_off + ((shstr.len() + 15) & !15);
        let mut elf = vec![0u8; shoff + 4 * 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&2u16.to_le_bytes());
        elf[18..20].copy_from_slice(&62u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        elf[60..62].copy_from_slice(&4u16.to_le_bytes());
        elf[62..64].copy_from_slice(&3u16.to_le_bytes());
        // Add PT_LOAD RX program header at offset 0x40 so legacy executable_info also parses ELF cleanly
        elf[32..40].copy_from_slice(&0x40u64.to_le_bytes()); // e_phoff
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        elf[0x40..0x44].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        elf[0x44..0x48].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
        elf[0x48..0x50].copy_from_slice(&(text_off as u64).to_le_bytes());
        elf[0x60..0x68].copy_from_slice(&(text_size as u64).to_le_bytes());

        let fn_entry = 0x10u32;
        let fn_off_file = text_off + fn_entry as usize;
        elf[fn_off_file] = 0x48;
        elf[fn_off_file + 1] = 0x39;
        elf[fn_off_file + 2] = 0xd8;
        elf[fn_off_file + 3] = 0x72;
        elf[fn_off_file + 4] = 0x5b;
        elf[fn_off_file + 0x10] = 0x49;
        elf[fn_off_file + 0x11] = 0x83;
        elf[fn_off_file + 0x12] = 0xf9;
        elf[fn_off_file + 0x13] = 0x09;
        elf[fn_off_file + 0x14] = 0x75;
        elf[fn_off_file + 0x15] = 0x32;
        elf[fn_off_file + 0x16] = 0x49;
        elf[fn_off_file + 0x17] = 0xb9;
        elf[fn_off_file + 0x18..fn_off_file + 0x20].copy_from_slice(b"free-tie");
        elf[fn_off_file + 0x24] = 0x75;
        elf[fn_off_file + 0x25] = 0x22;
        elf[fn_off_file + 0x30] = 0x80;
        elf[fn_off_file + 0x31] = 0x78;
        elf[fn_off_file + 0x32] = 0x08;
        elf[fn_off_file + 0x33] = 0x72;
        elf[fn_off_file + 0x34] = 0x74;
        elf[fn_off_file + 0x35] = 0xca;
        elf[fn_off_file + 0x48] = 0x90;
        elf[fn_off_file + 0x49] = 0xeb;
        elf[fn_off_file + 0x4a] = 0xb5;

        let fn_name_rel = 0x80u64;
        let pcln_rel = 0x100u64;
        elf[rodata_off..rodata_off + 4].copy_from_slice(&0xffff_fff1u32.to_le_bytes());
        elf[rodata_off + 6] = 1;
        elf[rodata_off + 7] = 8;
        elf[rodata_off + 8..rodata_off + 16].copy_from_slice(&1u64.to_le_bytes());
        elf[rodata_off + 24..rodata_off + 32].copy_from_slice(&text_va.to_le_bytes());
        elf[rodata_off + 32..rodata_off + 40].copy_from_slice(&fn_name_rel.to_le_bytes());
        elf[rodata_off + 64..rodata_off + 72].copy_from_slice(&pcln_rel.to_le_bytes());
        let name = b"google3/authclient.checkFreeTierEligibility\0";
        elf[rodata_off + fn_name_rel as usize..rodata_off + fn_name_rel as usize + name.len()]
            .copy_from_slice(name);
        let functab = rodata_off + pcln_rel as usize;
        elf[functab..functab + 4].copy_from_slice(&fn_entry.to_le_bytes());
        elf[functab + 4..functab + 8].copy_from_slice(&0x10u32.to_le_bytes());
        elf[functab + 8..functab + 12].copy_from_slice(&(fn_entry + 0x80).to_le_bytes());
        elf[functab + 0x10..functab + 0x14].copy_from_slice(&fn_entry.to_le_bytes());
        elf[shstr_off..shstr_off + shstr.len()].copy_from_slice(shstr);
        for (idx, name_off, addr, off, size) in [
            (1usize, 1u32, text_va, text_off, text_size),
            (2usize, 7u32, rodata_va, rodata_off, rodata_sz),
        ] {
            let p = shoff + idx * 64;
            elf[p..p + 4].copy_from_slice(&name_off.to_le_bytes());
            elf[p + 4..p + 8].copy_from_slice(&1u32.to_le_bytes());
            elf[p + 16..p + 24].copy_from_slice(&addr.to_le_bytes());
            elf[p + 24..p + 32].copy_from_slice(&(off as u64).to_le_bytes());
            elf[p + 32..p + 40].copy_from_slice(&(size as u64).to_le_bytes());
        }
        let p3 = shoff + 3 * 64;
        elf[p3..p3 + 4].copy_from_slice(&15u32.to_le_bytes());
        elf[p3 + 4..p3 + 8].copy_from_slice(&3u32.to_le_bytes());
        elf[p3 + 24..p3 + 32].copy_from_slice(&(shstr_off as u64).to_le_bytes());
        elf[p3 + 32..p3 + 40].copy_from_slice(&(shstr.len() as u64).to_le_bytes());

        fs::write(&ls, &elf).unwrap();

        let exe_str = exe.to_string_lossy().to_string();
        let before = inspect_with_scope("antigravity-app", &exe_str, false, false, false);
        assert_eq!(before.status, PatchStatus::Unpatched);

        let applied = apply_with_scope("antigravity-app", &exe_str, false, false).unwrap();
        assert!(applied.success);
        assert_eq!(applied.status.status, PatchStatus::Patched);
        assert_eq!(fs::read(&ls).unwrap()[fn_off_file + 0x14], 0xeb);

        let restored = restore_with_scope("antigravity-app", &exe_str, false, false).unwrap();
        assert!(restored.success);
        assert_eq!(restored.status.status, PatchStatus::Unpatched);
        assert_eq!(fs::read(&ls).unwrap(), elf);
    }

    #[test]
    fn discovery_skips_wrapper_only_when_sibling_bin_is_valid_executable() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let exe = root.join("Antigravity.exe");
        fs::write(&exe, b"stub").unwrap();
        let bin_dir = root.join("resources").join("bin");
        fs::create_dir_all(&bin_dir).unwrap();

        // Case 1: valid PE `.bin.exe` hides mixed-case wrapper `.Exe`.
        let wrapper_exe = bin_dir.join("language_server.Exe");
        let real_bin_exe = bin_dir.join("language_server.bin.exe");
        let pe = pe_with_section(&x64_gate(false));
        fs::write(&wrapper_exe, &pe).unwrap();
        fs::write(&real_bin_exe, &pe).unwrap();

        let targets = discover_targets("antigravity-app", &exe.to_string_lossy(), false, false)
            .unwrap();
        let ls_names: Vec<_> = targets
            .iter()
            .filter(|t| t.kind == TargetKind::LanguageServer)
            .filter_map(|t| t.path.file_name().and_then(|n| n.to_str()))
            .collect();
        assert_eq!(ls_names, vec!["language_server.bin.exe"]);

        // Case 2: empty/non-executable `.bin.exe` must NOT hide the real wrapper/binary.
        fs::write(&real_bin_exe, b"empty-corrupt").unwrap();
        let targets2 = discover_targets("antigravity-app", &exe.to_string_lossy(), false, false)
            .unwrap();
        let ls_names2: Vec<_> = targets2
            .iter()
            .filter(|t| t.kind == TargetKind::LanguageServer)
            .filter_map(|t| t.path.file_name().and_then(|n| n.to_str()))
            .collect();
        assert!(ls_names2.contains(&"language_server.Exe"));
    }
}
