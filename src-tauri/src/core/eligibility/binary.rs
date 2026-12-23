use regex::bytes::Regex;
use std::path::Path;
use std::sync::OnceLock;

use super::{msg, BinaryInspectionErr, PatchStatus};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Arch {
    X64,
    Arm64,
}

pub(super) struct BinaryGate {
    pub arch: Arch,
    pub original: Regex,
    pub patched: Regex,
    pub fix: &'static [u8],
    pub fix_offset: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SliceInfo {
    pub arch: Option<Arch>,
    pub ranges: Vec<(usize, usize)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MatchSite {
    pub offset: usize,
    pub gate_index: usize,
    pub patched: bool,
}

pub(super) fn manager_gates() -> &'static [BinaryGate] {
    static GATES: OnceLock<Vec<BinaryGate>> = OnceLock::new();
    GATES.get_or_init(|| {
        vec![
            BinaryGate {
                arch: Arch::X64,
                // cmp byte ptr [rax+8],0 ; je rel8 ; mov reg,[rsp+disp8] ; mov [rax+0x60],reg
                original: Regex::new(
                    r"(?s-u)\x80\x78\x08\x00\x74.\x48\x8b.\x24.\x48\x89.\x60",
                )
                .expect("x64 original signature"),
                patched: Regex::new(
                    r"(?s-u)\xc6\x40\x08\x01\x90\x90\x48\x8b.\x24.\x48\x89.\x60",
                )
                .expect("x64 patched signature"),
                // mov byte ptr [rax+8],1 ; nop ; nop
                fix: &[0xc6, 0x40, 0x08, 0x01, 0x90, 0x90],
                fix_offset: 0,
            },
            BinaryGate {
                arch: Arch::X64,
                // Antigravity 2.42+ enlarged stack frame:
                // cmp byte ptr [rax+8],0 ; je rel8 ; mov rdx,[rsp+disp32] ; mov [rax+0x60],rdx
                original: Regex::new(
                    r"(?s-u)\x80\x78\x08\x00\x74.\x48\x8b\x94\x24....\x48\x89\x50\x60",
                )
                .expect("x64 disp32 original signature"),
                patched: Regex::new(
                    r"(?s-u)\xc6\x40\x08\x01\x90\x90\x48\x8b\x94\x24....\x48\x89\x50\x60",
                )
                .expect("x64 disp32 patched signature"),
                // mov byte ptr [rax+8],1 ; nop ; nop
                fix: &[0xc6, 0x40, 0x08, 0x01, 0x90, 0x90],
                fix_offset: 0,
            },
            BinaryGate {
                arch: Arch::Arm64,
                // ldrb w3,[x0,#8] ; tbz w3,#0,skip ; ldp ... ; stp x3,x4,[x0,#0x60]
                original: Regex::new(
                    r"(?s-u)\x03\x20\x40\x39...\x36....\x03\x10\x06\xa9",
                )
                .expect("arm64 original signature"),
                patched: Regex::new(
                    r"(?s-u)\x23\x00\x80\x52\x03\x20\x00\x39....\x03\x10\x06\xa9",
                )
                .expect("arm64 patched signature"),
                // mov w3,#1 ; strb w3,[x0,#8]
                fix: &[0x23, 0x00, 0x80, 0x52, 0x03, 0x20, 0x00, 0x39],
                fix_offset: 0,
            },
        ]
    })
}

pub(super) fn cli_gates() -> &'static [BinaryGate] {
    static GATES: OnceLock<Vec<BinaryGate>> = OnceLock::new();
    GATES.get_or_init(|| {
        vec![
            BinaryGate {
                arch: Arch::X64,
                // test rax,rax ; jz rel32 ; cmp byte ptr [rax+8],0 ; jnz rel32
                original: Regex::new(
                    r"(?s-u)\x48\x85\xc0\x0f\x84....\x80\x78\x08\x00\x0f\x85....",
                )
                .expect("cli x64 original"),
                patched: Regex::new(
                    r"(?s-u)\x48\x85\xc0\x0f\x84....\x48\x85\xc0\x90\x0f\x85....",
                )
                .expect("cli x64 patched"),
                // test rax,rax ; nop
                fix: &[0x48, 0x85, 0xc0, 0x90],
                fix_offset: 9,
            },
            BinaryGate {
                arch: Arch::X64,
                original: Regex::new(
                    r"(?s-u)\x80\x78\x08\x00\x74.\x48\x8b.\x24.\x48\x89.\x60",
                )
                .expect("cli x64 auth original"),
                patched: Regex::new(
                    r"(?s-u)\xc6\x40\x08\x01\x90\x90\x48\x8b.\x24.\x48\x89.\x60",
                )
                .expect("cli x64 auth patched"),
                fix: &[0xc6, 0x40, 0x08, 0x01, 0x90, 0x90],
                fix_offset: 0,
            },
            BinaryGate {
                arch: Arch::X64,
                // agy v1.5.25+: backend.(*ServerBackend).handleAuthResult.func1
                // test rcx,rcx ; jz rel32 ; cmp byte ptr [rcx+8],0 ; jnz rel32
                original: Regex::new(
                    r"(?s-u)\x48\x85\xc9\x0f\x84....\x80\x79\x08\x00\x0f\x85....",
                )
                .expect("cli x64 handleAuthResult original"),
                patched: Regex::new(
                    r"(?s-u)\x48\x85\xc9\x0f\x84....\x48\x85\xc9\x90\x0f\x85....",
                )
                .expect("cli x64 handleAuthResult patched"),
                // test rcx,rcx ; nop
                fix: &[0x48, 0x85, 0xc9, 0x90],
                fix_offset: 9,
            },
            BinaryGate {
                arch: Arch::Arm64,
                // cbnz ... ; cbz ... ; ldrb w1,[x0,#8] ; tbnz ...
                original: Regex::new(r"(?s-u)...\xb5...\xb4\x01\x20\x40\x39...\x37")
                    .expect("cli arm64 w1 original"),
                patched: Regex::new(r"(?s-u)...\xb5...\xb4\x21\x00\x80\x52...\x37")
                    .expect("cli arm64 w1 patched"),
                fix: &[0x21, 0x00, 0x80, 0x52],
                fix_offset: 8,
            },
            BinaryGate {
                arch: Arch::Arm64,
                // cbz ... ; ldrb w4,[x0,#8] ; tbnz ... ; ldp x4,x5,[sp,#0x48]
                original: Regex::new(r"(?s-u)...\xb4\x04\x20\x40\x39...\x37\x04\x94\x44\xa9")
                    .expect("cli arm64 w4 original"),
                patched: Regex::new(r"(?s-u)...\xb4\x24\x00\x80\x52...\x37\x04\x94\x44\xa9")
                    .expect("cli arm64 w4 patched"),
                fix: &[0x24, 0x00, 0x80, 0x52],
                fix_offset: 4,
            },
            BinaryGate {
                arch: Arch::Arm64,
                // cbnz ... ; cbz ... ; ldrb w2,[x0,#8] ; tbnz ...
                original: Regex::new(r"(?s-u)...\xb5...\xb4\x02\x20\x40\x39...\x37")
                    .expect("cli arm64 w2 original"),
                patched: Regex::new(r"(?s-u)...\xb5...\xb4\x22\x00\x80\x52...\x37")
                    .expect("cli arm64 w2 patched"),
                fix: &[0x22, 0x00, 0x80, 0x52],
                fix_offset: 8,
            },
            BinaryGate {
                arch: Arch::Arm64,
                original: Regex::new(
                    r"(?s-u)\x03\x20\x40\x39...\x36....\x03\x10\x06\xa9",
                )
                .expect("cli arm64 auth original"),
                patched: Regex::new(
                    r"(?s-u)\x23\x00\x80\x52\x03\x20\x00\x39....\x03\x10\x06\xa9",
                )
                .expect("cli arm64 auth patched"),
                fix: &[0x23, 0x00, 0x80, 0x52, 0x03, 0x20, 0x00, 0x39],
                fix_offset: 0,
            },
        ]
    })
}

pub(super) fn is_script_wrapper(data: &[u8]) -> bool {
    data.len() < 4096 && (data.starts_with(b"#!") || data.starts_with(b"@echo"))
}

pub(super) fn inspect_binary_unique(
    data: &[u8],
    slices: &[SliceInfo],
    gates: &[BinaryGate],
    is_en: bool,
) -> Result<(PatchStatus, Vec<MatchSite>), BinaryInspectionErr> {
    let mut sites = Vec::new();

    for slice in slices {
        let mut slice_found: Option<MatchSite> = None;
        for (gate_index, gate) in gates.iter().enumerate() {
            if slice.arch.is_some_and(|expected| expected != gate.arch) {
                continue;
            }
            for (patched, pattern) in [(false, &gate.original), (true, &gate.patched)] {
                if let Some(offset) =
                    unique_match(pattern, data, &slice.ranges, gate.arch, is_en)
                        .map_err(BinaryInspectionErr::Conflict)?
                {
                    if slice_found.is_some() {
                        return Err(BinaryInspectionErr::Conflict(msg(
                            is_en,
                            "签名不唯一，已拒绝修改。",
                            "Signature is not unique; modification refused.",
                        )));
                    }
                    slice_found = Some(MatchSite {
                        offset,
                        gate_index,
                        patched,
                    });
                }
            }
        }
        if let Some(site) = slice_found {
            sites.push(site);
        }
    }

    if sites.is_empty() {
        return Err(BinaryInspectionErr::NotFound(msg(
            is_en,
            "未找到桌面版地区限制签名（可能是不支持的版本）。文件未修改。",
            "Desktop location-restriction signature not found (possibly an unsupported version). File was not modified.",
        )));
    }

    let all_patched = sites.iter().all(|s| s.patched);
    let all_unpatched = sites.iter().all(|s| !s.patched);
    if all_patched {
        Ok((PatchStatus::Patched, sites))
    } else if all_unpatched {
        Ok((PatchStatus::Unpatched, sites))
    } else {
        Err(BinaryInspectionErr::Conflict(msg(
            is_en,
            "多架构二进制中存在不一致的补丁状态，已拒绝修改。",
            "Inconsistent patch state across binary slices; modification refused.",
        )))
    }
}

pub(super) fn inspect_binary_multi(
    data: &[u8],
    slices: &[SliceInfo],
    gates: &[BinaryGate],
) -> Option<(PatchStatus, Vec<MatchSite>)> {
    let mut sites = Vec::new();
    let mut occupied_ranges: Vec<(usize, usize)> = Vec::new();

    for slice in slices {
        for (gate_index, gate) in gates.iter().enumerate() {
            if slice.arch.is_some_and(|expected| expected != gate.arch) {
                continue;
            }
            for (patched, pattern) in [(false, &gate.original), (true, &gate.patched)] {
                for offset in all_matches(pattern, data, &slice.ranges, gate.arch) {
                    let write_start = offset.saturating_add(gate.fix_offset);
                    let write_end = write_start.saturating_add(gate.fix.len());
                    if occupied_ranges
                        .iter()
                        .any(|&(s, e)| write_start < e && s < write_end)
                    {
                        continue;
                    }
                    occupied_ranges.push((write_start, write_end));
                    sites.push(MatchSite {
                        offset,
                        gate_index,
                        patched,
                    });
                }
            }
        }
    }

    if sites.is_empty() {
        return None;
    }
    let status = if sites.iter().any(|s| !s.patched) {
        PatchStatus::Unpatched
    } else {
        PatchStatus::Patched
    };
    Some((status, sites))
}

pub(super) fn apply_binary_sites(
    original: &[u8],
    sites: &[MatchSite],
    gates: &[BinaryGate],
    is_en: bool,
) -> Result<Vec<u8>, String> {
    if sites.is_empty() {
        return Err(msg(
            is_en,
            "未找到可补丁的签名",
            "No patchable signature found.",
        ));
    }
    let mut patched = original.to_vec();
    for site in sites {
        let gate = &gates[site.gate_index];
        let write_start = site
            .offset
            .checked_add(gate.fix_offset)
            .ok_or_else(|| msg(is_en, "补丁偏移溢出", "Patch write offset overflow."))?;
        let write_end = write_start
            .checked_add(gate.fix.len())
            .ok_or_else(|| msg(is_en, "补丁写入范围溢出", "Patch write range overflow."))?;
        if write_end > patched.len() {
            return Err(msg(
                is_en,
                "补丁写入范围超出文件",
                "Patch write range exceeds file size.",
            ));
        }
        patched[write_start..write_end].copy_from_slice(gate.fix);
    }
    Ok(patched)
}

fn unique_match(
    pattern: &Regex,
    data: &[u8],
    ranges: &[(usize, usize)],
    arch: Arch,
    is_en: bool,
) -> Result<Option<usize>, String> {
    let mut found = None;
    for &(start, end) in ranges {
        let end = end.min(data.len());
        if start >= end {
            continue;
        }
        let mut pos = start;
        while pos < end {
            let Some(hit) = pattern.find(&data[pos..end]) else {
                break;
            };
            let abs = pos + hit.start();
            if arch == Arch::Arm64 && (abs - start) % 4 != 0 {
                pos = abs + 1;
                continue;
            }
            if found.is_some() {
                return Err(msg(
                    is_en,
                    "签名不唯一，已拒绝修改。",
                    "Signature is not unique; modification refused.",
                ));
            }
            found = Some(abs);
            pos += hit.end();
        }
    }
    Ok(found)
}

fn all_matches(
    pattern: &Regex,
    data: &[u8],
    ranges: &[(usize, usize)],
    arch: Arch,
) -> Vec<usize> {
    let mut out = Vec::new();
    for &(start, end) in ranges {
        let end = end.min(data.len());
        if start >= end {
            continue;
        }
        let mut pos = start;
        while pos < end {
            let Some(hit) = pattern.find(&data[pos..end]) else {
                break;
            };
            let abs = pos + hit.start();
            if arch == Arch::Arm64 && (abs - start) % 4 != 0 {
                pos = abs + 1;
                continue;
            }
            out.push(abs);
            pos += hit.end().max(1);
        }
    }
    out
}

pub(super) fn is_macho(data: &[u8]) -> bool {
    data.len() >= 4
        && (data.starts_with(b"\xcf\xfa\xed\xfe")
            || data.starts_with(b"\xfe\xed\xfa\xcf")
            || data.starts_with(b"\xca\xfe\xba\xbe")
            || data.starts_with(b"\xbe\xba\xfe\xca")
            || data.starts_with(b"\xca\xfe\xba\xbf")
            || data.starts_with(b"\xbf\xba\xfe\xca"))
}

pub(super) fn is_executable_magic(data: &[u8]) -> bool {
    (data.len() >= 2 && &data[..2] == b"MZ")
        || (data.len() >= 4 && &data[..4] == b"\x7fELF")
        || is_macho(data)
}

pub(super) fn executable_info(
    data: &[u8],
    path: Option<&Path>,
    is_en: bool,
) -> Result<Vec<SliceInfo>, String> {
    if data.len() >= 2 && &data[..2] == b"MZ" {
        return pe_executable_info(data, is_en).map(|slice| vec![slice]);
    }
    if data.len() >= 4 && &data[..4] == b"\x7fELF" {
        return elf_executable_info(data, is_en).map(|slice| vec![slice]);
    }
    if is_macho(data) {
        return macho_executable_info(data, is_en);
    }
    let label = path
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "binary".into());
    Err(if is_en {
        format!("{label} is not a recognized PE/ELF/Mach-O executable.")
    } else {
        format!("{label} 不是可识别的 PE/ELF/Mach-O 可执行文件")
    })
}

fn checked_add(a: usize, b: usize, is_en: bool) -> Result<usize, String> {
    a.checked_add(b)
        .ok_or_else(|| msg(is_en, "二进制头偏移溢出", "Binary header offset overflow."))
}

fn checked_mul(a: usize, b: usize, is_en: bool) -> Result<usize, String> {
    a.checked_mul(b)
        .ok_or_else(|| msg(is_en, "二进制头大小溢出", "Binary header size overflow."))
}

fn pe_executable_info(data: &[u8], is_en: bool) -> Result<SliceInfo, String> {
    let pe = read_u32(data, 0x3c, is_en)? as usize;
    if read_bytes(data, pe, 4, is_en)? != b"PE\0\0" {
        return Err(msg(is_en, "无效的 PE 文件", "Invalid PE file."));
    }
    let coff = checked_add(pe, 4, is_en)?;
    let machine = read_u16(data, coff, is_en)?;
    let section_count = read_u16(data, checked_add(coff, 2, is_en)?, is_en)? as usize;
    let optional_size = read_u16(data, checked_add(coff, 16, is_en)?, is_en)? as usize;
    let section_table = checked_add(checked_add(pe, 24, is_en)?, optional_size, is_en)?;
    let mut ranges = Vec::new();
    for i in 0..section_count {
        let section = checked_add(section_table, checked_mul(i, 40, is_en)?, is_en)?;
        let raw_size = read_u32(data, checked_add(section, 16, is_en)?, is_en)? as usize;
        let raw_offset = read_u32(data, checked_add(section, 20, is_en)?, is_en)? as usize;
        let characteristics = read_u32(data, checked_add(section, 36, is_en)?, is_en)?;
        if characteristics & 0x2000_0000 != 0 && raw_size > 0 {
            ranges.push((raw_offset, raw_offset.saturating_add(raw_size)));
        }
    }
    Ok(SliceInfo {
        arch: machine_arch(machine as u64),
        ranges: normalize_ranges(ranges, data.len()),
    })
}

fn elf_executable_info(data: &[u8], is_en: bool) -> Result<SliceInfo, String> {
    if data.len() < 64 {
        return Err(msg(is_en, "ELF 文件过短", "ELF file is too short."));
    }
    let class = data[4];
    let little = match data[5] {
        1 => true,
        2 => false,
        _ => return Err(msg(is_en, "未知的 ELF 字节序", "Unknown ELF endianness.")),
    };
    let machine = read_int(data, 18, 2, little, is_en)?;
    let (phoff, phentsize, phnum, flags_off, file_off, size_off, wide) = if class == 2 {
        (
            read_int(data, 32, 8, little, is_en)? as usize,
            read_int(data, 54, 2, little, is_en)? as usize,
            read_int(data, 56, 2, little, is_en)? as usize,
            4usize,
            8usize,
            32usize,
            true,
        )
    } else if class == 1 {
        (
            read_int(data, 28, 4, little, is_en)? as usize,
            read_int(data, 42, 2, little, is_en)? as usize,
            read_int(data, 44, 2, little, is_en)? as usize,
            24usize,
            4usize,
            16usize,
            false,
        )
    } else {
        return Err(msg(is_en, "未知的 ELF class", "Unknown ELF class."));
    };
    let mut ranges = Vec::new();
    for i in 0..phnum {
        let entry = checked_add(phoff, checked_mul(i, phentsize, is_en)?, is_en)?;
        let p_type = read_int(data, entry, 4, little, is_en)?;
        let flags = read_int(data, checked_add(entry, flags_off, is_en)?, 4, little, is_en)?;
        let width = if wide { 8 } else { 4 };
        let offset = read_int(data, checked_add(entry, file_off, is_en)?, width, little, is_en)?
            as usize;
        let size = read_int(data, checked_add(entry, size_off, is_en)?, width, little, is_en)?
            as usize;
        if p_type == 1 && flags & 1 != 0 && size > 0 {
            ranges.push((offset, offset.saturating_add(size)));
        }
    }
    Ok(SliceInfo {
        arch: machine_arch(machine),
        ranges: normalize_ranges(ranges, data.len()),
    })
}

fn macho_executable_info(data: &[u8], is_en: bool) -> Result<Vec<SliceInfo>, String> {
    let magic = read_bytes(data, 0, 4, is_en)?;
    if magic == b"\xcf\xfa\xed\xfe" || magic == b"\xfe\xed\xfa\xcf" {
        return Ok(vec![macho_slice_info(data, 0, data.len(), is_en)?]);
    }
    let (little, is_64) = match magic {
        b"\xca\xfe\xba\xbe" => (false, false),
        b"\xbe\xba\xfe\xca" => (true, false),
        b"\xca\xfe\xba\xbf" => (false, true),
        b"\xbf\xba\xfe\xca" => (true, true),
        _ => return Err(msg(is_en, "不支持的 Mach-O 头", "Unsupported Mach-O header.")),
    };
    let count = read_int(data, 4, 4, little, is_en)? as usize;
    let entry_size = if is_64 { 32 } else { 20 };
    let mut slices = Vec::with_capacity(count.min(16));
    for i in 0..count {
        let entry = checked_add(8, checked_mul(i, entry_size, is_en)?, is_en)?;
        let (offset, size) = if is_64 {
            (
                read_int(data, checked_add(entry, 8, is_en)?, 8, little, is_en)? as usize,
                read_int(data, checked_add(entry, 16, is_en)?, 8, little, is_en)? as usize,
            )
        } else {
            (
                read_int(data, checked_add(entry, 8, is_en)?, 4, little, is_en)? as usize,
                read_int(data, checked_add(entry, 12, is_en)?, 4, little, is_en)? as usize,
            )
        };
        slices.push(macho_slice_info(data, offset, size, is_en)?);
    }
    if slices.is_empty() {
        return Err(msg(
            is_en,
            "Mach-O 中没有可用架构切片",
            "No architecture slices found in Mach-O binary.",
        ));
    }
    Ok(slices)
}

fn macho_slice_info(
    data: &[u8],
    base: usize,
    slice_size: usize,
    is_en: bool,
) -> Result<SliceInfo, String> {
    let magic = read_bytes(data, base, 4, is_en)?;
    let little = match magic {
        b"\xcf\xfa\xed\xfe" => true,
        b"\xfe\xed\xfa\xcf" => false,
        _ => {
            return Err(msg(
                is_en,
                "不支持的 Mach-O slice",
                "Unsupported Mach-O slice.",
            ))
        }
    };
    let arch = machine_arch(read_int(data, checked_add(base, 4, is_en)?, 4, little, is_en)?);
    let command_count = read_int(data, checked_add(base, 16, is_en)?, 4, little, is_en)? as usize;
    let mut pos = checked_add(base, 32, is_en)?;
    let slice_end = base.saturating_add(slice_size).min(data.len());
    let mut ranges = Vec::new();
    for _ in 0..command_count {
        let command = read_int(data, pos, 4, little, is_en)?;
        let command_size = read_int(data, checked_add(pos, 4, is_en)?, 4, little, is_en)? as usize;
        let next_pos = checked_add(pos, command_size, is_en)?;
        if command_size < 8 || next_pos > slice_end {
            return Err(msg(
                is_en,
                "无效的 Mach-O load command",
                "Invalid Mach-O load command.",
            ));
        }
        if command == 0x19 {
            let segment = read_bytes(data, pos, command_size, is_en)?;
            let section_count = read_int(segment, 64, 4, little, is_en)? as usize;
            let table_end = checked_add(72, checked_mul(section_count, 80, is_en)?, is_en)?;
            if table_end > command_size {
                return Err(msg(
                    is_en,
                    "无效的 Mach-O section table",
                    "Invalid Mach-O section table.",
                ));
            }
            for index in 0..section_count {
                let sec_start = 72 + index * 80;
                let section = &segment[sec_start..sec_start + 80];
                let section_name = &section[..16];
                let segment_name = &section[16..32];
                let size = read_int(section, 40, 8, little, is_en)? as usize;
                let offset = read_int(section, 48, 4, little, is_en)? as usize;
                let is_text =
                    segment_name.starts_with(b"__TEXT\0") && section_name.starts_with(b"__text\0");
                if is_text && size > 0 {
                    let range_start = checked_add(base, offset, is_en)?;
                    let range_end = range_start.saturating_add(size).min(slice_end);
                    ranges.push((range_start, range_end));
                }
            }
        }
        pos = next_pos;
    }
    if ranges.is_empty() {
        return Err(msg(
            is_en,
            "Mach-O 中没有可执行代码段",
            "No executable code section found in Mach-O binary.",
        ));
    }
    Ok(SliceInfo {
        arch,
        ranges: normalize_ranges(ranges, data.len()),
    })
}

fn machine_arch(machine: u64) -> Option<Arch> {
    match machine {
        0x8664 | 0x3e | 0x0100_0007 => Some(Arch::X64),
        0xaa64 | 0xb7 | 0x0100_000c => Some(Arch::Arm64),
        _ => None,
    }
}

fn normalize_ranges(mut ranges: Vec<(usize, usize)>, file_size: usize) -> Vec<(usize, usize)> {
    ranges.retain(|(start, end)| *start < *end && *start < file_size);
    for range in &mut ranges {
        range.1 = range.1.min(file_size);
    }
    ranges.sort_unstable();
    let mut out: Vec<(usize, usize)> = Vec::new();
    for (start, end) in ranges {
        if let Some(last) = out.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        out.push((start, end));
    }
    out
}

fn read_u16(data: &[u8], offset: usize, is_en: bool) -> Result<u16, String> {
    read_int(data, offset, 2, true, is_en).map(|v| v as u16)
}

fn read_u32(data: &[u8], offset: usize, is_en: bool) -> Result<u32, String> {
    read_int(data, offset, 4, true, is_en).map(|v| v as u32)
}

fn read_int(
    data: &[u8],
    offset: usize,
    size: usize,
    little: bool,
    is_en: bool,
) -> Result<u64, String> {
    let bytes = read_bytes(data, offset, size, is_en)?;
    let mut value = 0u64;
    if little {
        for (i, byte) in bytes.iter().enumerate() {
            value |= (*byte as u64) << (8 * i);
        }
    } else {
        for byte in bytes {
            value = (value << 8) | (*byte as u64);
        }
    }
    Ok(value)
}

fn read_bytes<'a>(
    data: &'a [u8],
    offset: usize,
    size: usize,
    is_en: bool,
) -> Result<&'a [u8], String> {
    let end = checked_add(offset, size, is_en)?;
    data.get(offset..end)
        .ok_or_else(|| msg(is_en, "读取超出文件范围", "Read out of file bounds."))
}
