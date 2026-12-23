use std::collections::HashSet;

use super::gopclntab::{
    inspect_binary_slices, BinaryArch, BinaryFormat, BinarySlice, FuncRange, REGION_FUNC_SUFFIXES,
};

const FREE_TIE_LITERAL: &[u8] = b"free-tie";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FreeTierStatus {
    Unpatched,
    Patched,
    PatternMissing,
    Ambiguous,
    CorruptedAllowedTiers,
}

impl FreeTierStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unpatched => "unpatched",
            Self::Patched => "patched",
            Self::PatternMissing => "pattern_missing",
            Self::Ambiguous => "ambiguous",
            Self::CorruptedAllowedTiers => "corrupted_allowed_tiers",
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct FreeTierAnalysis {
    pub format: BinaryFormat,
    pub arch: BinaryArch,
    pub status: FreeTierStatus,
    pub branch_offset: usize,
    pub after_bytes: Vec<u8>,
}

/// Performs read-only `.gopclntab` + instruction-pattern analysis on pre-parsed slices.
pub(super) fn analyze_free_tier_slices(data: &[u8], slices: &[BinarySlice]) -> Vec<FreeTierAnalysis> {
    let mut results = Vec::with_capacity(slices.len());
    for s in slices {
        results.push(analyze_free_tier_slice(data, s));
    }
    results
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum FreeTierPatchError {
    NotApplicable,
    Conflict(String),
    OutOfBounds(String),
}

/// Applies the free-tier region-check bypass to all applicable slices of a binary in memory.
/// Fail-closed on ambiguous or corrupted matches. PE checksum fixup is left to the caller so
/// multi-gate patches compute it only once.
pub(super) fn patch_free_tier_bytes(
    data: &[u8],
) -> Result<(Option<Vec<u8>>, Vec<FreeTierAnalysis>), FreeTierPatchError> {
    let slices =
        inspect_binary_slices(data, REGION_FUNC_SUFFIXES).map_err(|_| FreeTierPatchError::NotApplicable)?;
    patch_free_tier_bytes_with_slices(data, &slices)
}

/// Applies the free-tier region-check bypass using pre-parsed `.gopclntab` slices.
pub(super) fn patch_free_tier_bytes_with_slices(
    data: &[u8],
    slices: &[BinarySlice],
) -> Result<(Option<Vec<u8>>, Vec<FreeTierAnalysis>), FreeTierPatchError> {
    let analyses = analyze_free_tier_slices(data, slices);
    let mut out: Option<Vec<u8>> = None;
    let mut found_any = false;

    for a in &analyses {
        match a.status {
            FreeTierStatus::Patched => {
                found_any = true;
            }
            FreeTierStatus::Unpatched => {
                found_any = true;
                let end = a
                    .branch_offset
                    .checked_add(a.after_bytes.len())
                    .ok_or_else(|| {
                        FreeTierPatchError::OutOfBounds(format!(
                            "branch offset 0x{:x} overflow",
                            a.branch_offset
                        ))
                    })?;
                if end > data.len() {
                    return Err(FreeTierPatchError::OutOfBounds(format!(
                        "branch offset 0x{:x} out of bounds",
                        a.branch_offset
                    )));
                }
                let buf = out.get_or_insert_with(|| data.to_vec());
                buf[a.branch_offset..end].copy_from_slice(&a.after_bytes);
            }
            FreeTierStatus::Ambiguous | FreeTierStatus::CorruptedAllowedTiers => {
                return Err(FreeTierPatchError::Conflict(format!(
                    "free-tier gate {} ({}/{})",
                    a.status.as_str(),
                    a.format.as_str(),
                    a.arch.as_str()
                )));
            }
            FreeTierStatus::PatternMissing => {}
        }
    }

    if !found_any {
        return Err(FreeTierPatchError::NotApplicable);
    }

    Ok((out, analyses))
}

fn analyze_free_tier_slice(buf: &[u8], s: &BinarySlice) -> FreeTierAnalysis {
    let mut hits = Vec::new();
    for &suf in REGION_FUNC_SUFFIXES {
        let Some(fn_range) = s.funcs.get(suf) else {
            continue;
        };
        let res = match s.arch {
            BinaryArch::Amd64 => analyze_x64_free_tier_in_range(buf, s.format, fn_range),
            BinaryArch::Arm64 => analyze_arm64_free_tier_in_range(buf, s.format, fn_range),
        };
        if matches!(
            res.status,
            FreeTierStatus::Ambiguous | FreeTierStatus::CorruptedAllowedTiers
        ) {
            return res;
        }
        if matches!(res.status, FreeTierStatus::Unpatched | FreeTierStatus::Patched) {
            hits.push(res);
        }
    }

    if hits.len() == 1 {
        return hits.into_iter().next().unwrap();
    }
    if hits.len() > 1 {
        return FreeTierAnalysis {
            format: s.format,
            arch: s.arch,
            status: FreeTierStatus::Ambiguous,
            branch_offset: 0,
            after_bytes: Vec::new(),
        };
    }

    // Fallback: 1.5.28+ selected-tier convergence gate in authclient.checkFreeTierEligibility.
    if let Some(fn_range) = s.funcs.get("authclient.checkFreeTierEligibility") {
        return match s.arch {
            BinaryArch::Amd64 => analyze_x64_selected_tier_gate(buf, s.format, fn_range),
            BinaryArch::Arm64 => analyze_arm64_selected_tier_gate(buf, s.format, fn_range),
        };
    }

    FreeTierAnalysis {
        format: s.format,
        arch: s.arch,
        status: FreeTierStatus::PatternMissing,
        branch_offset: 0,
        after_bytes: Vec::new(),
    }
}

// --- x86-64 Adaptive Analyzer ---

struct X64Branch {
    length: usize,
    state: FreeTierStatus,
    target: isize,
    patched: Vec<u8>,
}

fn decode_x64_jne_or_jmp(buf: &[u8], off: usize, fn_end: usize) -> Option<X64Branch> {
    if off + 2 > fn_end {
        return None;
    }
    let b0 = buf[off];
    let b1 = buf[off + 1];
    if b0 == 0x0f && b1 == 0x85 && off + 6 <= fn_end {
        let rel32 = i32::from_le_bytes(buf[off + 2..off + 6].try_into().ok()?) as isize;
        let mut patched = vec![0x90, 0xe9, 0, 0, 0, 0];
        patched[2..6].copy_from_slice(&(rel32 as i32).to_le_bytes());
        return Some(X64Branch {
            length: 6,
            state: FreeTierStatus::Unpatched,
            target: off as isize + 6 + rel32,
            patched,
        });
    }
    if b0 == 0x90 && b1 == 0xe9 && off + 6 <= fn_end {
        let rel32 = i32::from_le_bytes(buf[off + 2..off + 6].try_into().ok()?) as isize;
        return Some(X64Branch {
            length: 6,
            state: FreeTierStatus::Patched,
            target: off as isize + 6 + rel32,
            patched: buf[off..off + 6].to_vec(),
        });
    }
    if b0 == 0xe9 && off + 6 <= fn_end && buf[off + 5] == 0x90 {
        let rel32 = i32::from_le_bytes(buf[off + 1..off + 5].try_into().ok()?) as isize;
        return Some(X64Branch {
            length: 6,
            state: FreeTierStatus::Patched,
            target: off as isize + 5 + rel32,
            patched: buf[off..off + 6].to_vec(),
        });
    }
    if b0 == 0x75 {
        let rel8 = (buf[off + 1] as i8) as isize;
        return Some(X64Branch {
            length: 2,
            state: FreeTierStatus::Unpatched,
            target: off as isize + 2 + rel8,
            patched: vec![0xeb, buf[off + 1]],
        });
    }
    if b0 == 0xeb {
        let rel8 = (buf[off + 1] as i8) as isize;
        return Some(X64Branch {
            length: 2,
            state: FreeTierStatus::Patched,
            target: off as isize + 2 + rel8,
            patched: buf[off..off + 2].to_vec(),
        });
    }
    None
}

fn x64_modrm_len(buf: &[u8], off: usize, end: usize) -> Option<usize> {
    if off >= end {
        return None;
    }
    let modrm = buf[off];
    let md = (modrm >> 6) & 3;
    let rm = modrm & 7;
    if md == 3 {
        return Some(1);
    }
    let mut l = 1usize;
    let mut base = rm;
    if rm == 4 {
        if off + 1 >= end {
            return None;
        }
        base = buf[off + 1] & 7;
        l += 1;
    }
    match md {
        0 => {
            if base == 5 {
                l += 4;
            }
        }
        1 => l += 1,
        2 => l += 4,
        _ => {}
    }
    if off + l > end {
        None
    } else {
        Some(l)
    }
}

fn is_x64_early_return_nil(buf: &[u8], pos: isize, fn_end: usize) -> bool {
    if pos < 0 || (pos as usize) >= fn_end {
        return false;
    }
    let mut cur = pos as usize;
    let mut has_zero_eax = false;
    let mut jumps = 0usize;

    for _ in 0..16 {
        if cur >= fn_end {
            return false;
        }
        let mut p = cur;
        if buf[p] == 0x66 && p + 1 < fn_end {
            p += 1;
        }
        let mut rex = 0u8;
        if (0x40..=0x4f).contains(&buf[p]) {
            rex = buf[p];
            p += 1;
            if p >= fn_end {
                return false;
            }
        }
        let op = buf[p];
        if op == 0xc3 && rex == 0 {
            return has_zero_eax;
        }
        if op == 0x90 || op == 0xc9 || (0x58..=0x5f).contains(&op) {
            cur = p + 1;
            continue;
        }
        if op == 0x0f && p + 1 < fn_end && buf[p + 1] == 0x1f {
            let Some(ml) = x64_modrm_len(buf, p + 2, fn_end) else {
                return false;
            };
            cur = p + 2 + ml;
            continue;
        }
        if op == 0xe8 {
            return false;
        }
        if op == 0xeb && rex == 0 && p + 2 <= fn_end && jumps < 2 {
            let target = p as isize + 2 + (buf[p + 1] as i8) as isize;
            if target < 0 || (target as usize) >= fn_end {
                return false;
            }
            jumps += 1;
            cur = target as usize;
            continue;
        }
        if op == 0xe9 && rex == 0 && p + 5 <= fn_end && jumps < 2 {
            let rel = i32::from_le_bytes(buf[p + 1..p + 5].try_into().unwrap()) as isize;
            let target = p as isize + 5 + rel;
            if target < 0 || (target as usize) >= fn_end {
                return false;
            }
            jumps += 1;
            cur = target as usize;
            continue;
        }
        if (op == 0x31 || op == 0x33) && p + 1 < fn_end {
            let m = buf[p + 1];
            let Some(ml) = x64_modrm_len(buf, p + 1, fn_end) else {
                return false;
            };
            if ((m >> 6) & 3) == 3 {
                let mut reg = (m >> 3) & 7;
                if rex & 4 != 0 {
                    reg |= 8;
                }
                let mut rm = m & 7;
                if rex & 1 != 0 {
                    rm |= 8;
                }
                if reg == 0 && rm == 0 {
                    has_zero_eax = true;
                }
            }
            cur = p + 1 + ml;
            continue;
        }
        if (0xb8..=0xbf).contains(&op) {
            let imm_len = if rex & 8 != 0 { 8 } else { 4 };
            if p + 1 + imm_len > fn_end {
                return false;
            }
            let mut reg = op - 0xb8;
            if rex & 1 != 0 {
                reg |= 8;
            }
            if reg == 0 {
                has_zero_eax = buf[p + 1..p + 1 + imm_len].iter().all(|&b| b == 0);
            }
            cur = p + 1 + imm_len;
            continue;
        }
        if op == 0xc7 && p + 1 < fn_end && ((buf[p + 1] >> 3) & 7) == 0 {
            let m = buf[p + 1];
            let Some(ml) = x64_modrm_len(buf, p + 1, fn_end) else {
                return false;
            };
            if p + 1 + ml + 4 > fn_end {
                return false;
            }
            let mut rm = m & 7;
            if rex & 1 != 0 {
                rm |= 8;
            }
            if ((m >> 6) & 3) == 3 && rm == 0 {
                has_zero_eax = buf[p + 1 + ml..p + 1 + ml + 4] == [0, 0, 0, 0];
            }
            cur = p + 1 + ml + 4;
            continue;
        }
        if op == 0x83 {
            let Some(ml) = x64_modrm_len(buf, p + 1, fn_end) else {
                return false;
            };
            if p + 1 + ml + 1 > fn_end {
                return false;
            }
            cur = p + 1 + ml + 1;
            continue;
        }
        if op == 0x81 {
            let Some(ml) = x64_modrm_len(buf, p + 1, fn_end) else {
                return false;
            };
            if p + 1 + ml + 4 > fn_end {
                return false;
            }
            cur = p + 1 + ml + 4;
            continue;
        }
        if op == 0x89 || op == 0x8b || op == 0x8d {
            let Some(ml) = x64_modrm_len(buf, p + 1, fn_end) else {
                return false;
            };
            cur = p + 1 + ml;
            continue;
        }
        return false;
    }
    false
}

fn skip_x64_nops(buf: &[u8], off: usize, limit: usize) -> usize {
    let mut cur = off;
    while cur < limit {
        if buf[cur] == 0x90 {
            cur += 1;
            continue;
        }
        if buf[cur] == 0x66 && cur + 1 < limit && buf[cur + 1] == 0x90 {
            cur += 2;
            continue;
        }
        let mut p_nop = cur;
        if buf[p_nop] == 0x66 && p_nop + 1 < limit {
            p_nop += 1;
        }
        if buf[p_nop] == 0x0f && p_nop + 1 < limit && buf[p_nop + 1] == 0x1f {
            if let Some(ml) = x64_modrm_len(buf, p_nop + 2, limit) {
                cur = p_nop + 2 + ml;
                continue;
            }
        }
        break;
    }
    cur
}

fn find_x64_mismatch_trampoline_end(
    buf: &[u8],
    start_off: isize,
    expected_loop_top: isize,
    fn_end: usize,
) -> Option<usize> {
    if start_off < 0 || (start_off as usize) >= fn_end {
        return None;
    }
    let start = start_off as usize;
    let mut cur = start;
    let limit = fn_end.min(start + 0x20);

    for _ in 0..8 {
        if cur < start || cur >= limit {
            return None;
        }
        let mut ptr = cur;
        if buf[ptr] == 0x66 && ptr + 1 < limit {
            ptr += 1;
        }
        let mut rex = 0u8;
        if (0x40..=0x4f).contains(&buf[ptr]) {
            rex = buf[ptr];
            ptr += 1;
            if ptr >= limit {
                return None;
            }
        }
        let op = buf[ptr];
        if op == 0x90 {
            cur = ptr + 1;
            continue;
        }
        if op == 0x0f && ptr + 1 < limit && buf[ptr + 1] == 0x1f {
            let ml = x64_modrm_len(buf, ptr + 2, limit)?;
            cur = ptr + 2 + ml;
            continue;
        }
        if op == 0xeb && rex == 0 && ptr + 2 <= fn_end {
            let dst = ptr as isize + 2 + (buf[ptr + 1] as i8) as isize;
            return if dst == expected_loop_top {
                Some(ptr + 2)
            } else {
                None
            };
        }
        if op == 0xe9 && rex == 0 && ptr + 5 <= fn_end {
            let rel = i32::from_le_bytes(buf[ptr + 1..ptr + 5].try_into().unwrap()) as isize;
            let dst = ptr as isize + 5 + rel;
            return if dst == expected_loop_top {
                Some(ptr + 5)
            } else {
                None
            };
        }
        if matches!(op, 0x89 | 0x8b | 0x8d | 0x31 | 0x33) {
            let ml = x64_modrm_len(buf, ptr + 1, limit)?;
            cur = ptr + 1 + ml;
            continue;
        }
        if (0xb8..=0xbf).contains(&op) {
            let imm_len = if rex & 8 != 0 { 8 } else { 4 };
            if ptr + 1 + imm_len > limit {
                return None;
            }
            cur = ptr + 1 + imm_len;
            continue;
        }
        if op == 0xc7 && ptr + 1 < limit && ((buf[ptr + 1] >> 3) & 7) == 0 {
            let ml = x64_modrm_len(buf, ptr + 1, limit)?;
            if ptr + 1 + ml + 4 > limit {
                return None;
            }
            cur = ptr + 1 + ml + 4;
            continue;
        }
        return None;
    }
    None
}

struct Candidate {
    j_off: usize,
    state: FreeTierStatus,
    patched: Vec<u8>,
    has_match_body: bool,
    is_allowed_exit: bool,
}

fn analyze_x64_free_tier_in_range(
    buf: &[u8],
    format: BinaryFormat,
    fn_range: &FuncRange,
) -> FreeTierAnalysis {
    let fn_start = fn_range.start;
    let fn_end = fn_range.end;
    let mut candidates = Vec::new();
    let mut seen_j_off = HashSet::new();

    if fn_end <= fn_start + 24 {
        return FreeTierAnalysis {
            format,
            arch: BinaryArch::Amd64,
            status: FreeTierStatus::PatternMissing,
            branch_offset: 0,
            after_bytes: Vec::new(),
        };
    }

    for p in fn_start..fn_end - 24 {
        let cmp_len = if (buf[p] == 0x48 || buf[p] == 0x49)
            && buf[p + 1] == 0x83
            && (buf[p + 2] & 0xf8) == 0xf8
            && buf[p + 3] == 0x09
        {
            4
        } else if buf[p] == 0x83
            && (buf[p + 1] & 0xf8) == 0xf8
            && buf[p + 2] == 0x09
            && !(p > fn_start && (buf[p - 1] == 0x48 || buf[p - 1] == 0x49))
        {
            3
        } else {
            continue;
        };

        let j_off = p + cmp_len;
        if seen_j_off.contains(&j_off) {
            continue;
        }
        let Some(br) = decode_x64_jne_or_jmp(buf, j_off, fn_end) else {
            continue;
        };

        let after_br = j_off + br.length;
        let search_end = (after_br + 24).min(fn_end);
        let Some(rel_free) = buf[after_br..search_end]
            .windows(FREE_TIE_LITERAL.len())
            .position(|w| w == FREE_TIE_LITERAL)
        else {
            continue;
        };
        if rel_free > 16 {
            continue;
        }
        let free_idx = after_br + rel_free;

        let mut tail_end = None;
        let mut loop_top = None;
        let mut tail_is_je = false;
        let mut tail_cmp_pos = None;
        let tail_scan_end = (free_idx + 0x30).min(fn_end.saturating_sub(6));

        for q in (free_idx + 8)..tail_scan_end {
            let next_q = if buf[q] == 0x80 && (buf[q + 1] & 0xf8) == 0x78 && buf[q + 2] == 0x08 && buf[q + 3] == 0x72 {
                Some(q + 4)
            } else if buf[q] == 0x80 && buf[q + 1] == 0x7c && buf[q + 3] == 0x08 && buf[q + 4] == 0x72 {
                Some(q + 5)
            } else {
                None
            };
            let Some(nq) = next_q else {
                continue;
            };
            if nq + 2 > fn_end {
                continue;
            }
            let lim = (nq + 16).min(fn_end);
            let br_q = skip_x64_nops(buf, nq, lim);
            if br_q + 2 > fn_end {
                continue;
            }

            let mut t_target: Option<isize> = None;
            let mut t_end = 0usize;
            let mut is_je = false;
            if buf[br_q] == 0x0f && buf[br_q + 1] == 0x85 && br_q + 6 <= fn_end {
                let rel = i32::from_le_bytes(buf[br_q + 2..br_q + 6].try_into().unwrap()) as isize;
                t_target = Some(br_q as isize + 6 + rel);
                t_end = br_q + 6;
            } else if buf[br_q] == 0x75 {
                let rel = (buf[br_q + 1] as i8) as isize;
                t_target = Some(br_q as isize + 2 + rel);
                t_end = br_q + 2;
            } else if buf[br_q] == 0x0f && buf[br_q + 1] == 0x84 && br_q + 6 <= fn_end {
                let rel = i32::from_le_bytes(buf[br_q + 2..br_q + 6].try_into().unwrap()) as isize;
                t_target = Some(br_q as isize + 6 + rel);
                t_end = br_q + 6;
                is_je = true;
            } else if buf[br_q] == 0x74 {
                let rel = (buf[br_q + 1] as i8) as isize;
                t_target = Some(br_q as isize + 2 + rel);
                t_end = br_q + 2;
                is_je = true;
            }

            if let Some(tt) = t_target {
                if tt >= fn_start as isize && tt < p as isize {
                    loop_top = Some(tt as usize);
                    tail_end = Some(t_end);
                    tail_is_je = is_je;
                    tail_cmp_pos = Some(q);
                    break;
                }
            }
        }

        let (Some(tail_end), Some(loop_top), Some(tail_cmp_pos)) = (tail_end, loop_top, tail_cmp_pos) else {
            continue;
        };

        let mut is_allowed_exit = false;
        let mut has_match_body = false;

        if tail_is_je {
            let tramp_lim = (tail_end + 0x20).min(fn_end);
            if br.target < tail_end as isize || br.target >= tramp_lim as isize {
                continue;
            }
            let mut has_inter_jne = false;
            for m in (free_idx + 8)..tail_cmp_pos {
                if buf[m] == 0x75
                    && m + 2 <= tail_cmp_pos
                    && m as isize + 2 + (buf[m + 1] as i8) as isize == br.target
                {
                    has_inter_jne = true;
                    break;
                }
                if buf[m] == 0x0f
                    && buf[m + 1] == 0x85
                    && m + 6 <= tail_cmp_pos
                    && m as isize + 6 + i32::from_le_bytes(buf[m + 2..m + 6].try_into().unwrap()) as isize
                        == br.target
                {
                    has_inter_jne = true;
                    break;
                }
            }
            if !has_inter_jne {
                continue;
            }
            let Some(trampoline_end) =
                find_x64_mismatch_trampoline_end(buf, br.target, loop_top as isize, fn_end)
            else {
                continue;
            };
            let loop_scan_end = (loop_top + 0x48).min(p);
            let mut has_exit = false;
            for r in loop_top..loop_scan_end.saturating_sub(2) {
                let mut dest: Option<isize> = None;
                if buf[r] == 0x0f && (0x80..=0x8f).contains(&buf[r + 1]) && r + 6 <= fn_end {
                    let rel = i32::from_le_bytes(buf[r + 2..r + 6].try_into().unwrap()) as isize;
                    dest = Some(r as isize + 6 + rel);
                } else if (0x70..=0x7f).contains(&buf[r]) {
                    dest = Some(r as isize + 2 + (buf[r + 1] as i8) as isize);
                }
                if let Some(d) = dest {
                    if d >= trampoline_end as isize && d < fn_end as isize {
                        has_exit = true;
                        break;
                    }
                }
            }
            if !has_exit || is_x64_early_return_nil(buf, br.target, fn_end) {
                continue;
            }
            has_match_body = true;
        } else {
            let loop_scan_end = (loop_top + 0x48).min(p);
            let mut exit_dests = Vec::new();
            for r in loop_top..loop_scan_end.saturating_sub(2) {
                let mut dest: Option<isize> = None;
                if buf[r] == 0x0f && (0x80..=0x8f).contains(&buf[r + 1]) && r + 6 <= fn_end {
                    let rel = i32::from_le_bytes(buf[r + 2..r + 6].try_into().unwrap()) as isize;
                    dest = Some(r as isize + 6 + rel);
                } else if (0x70..=0x7f).contains(&buf[r]) {
                    dest = Some(r as isize + 2 + (buf[r + 1] as i8) as isize);
                }
                if let Some(d) = dest {
                    if d >= tail_end as isize && d < fn_end as isize {
                        exit_dests.push(d);
                    }
                }
            }
            if exit_dests.is_empty() {
                continue;
            }
            let imm_break = if tail_end + 2 <= fn_end && buf[tail_end] == 0xeb {
                Some(tail_end as isize + 2 + (buf[tail_end + 1] as i8) as isize)
            } else if tail_end + 5 <= fn_end && buf[tail_end] == 0xe9 {
                let rel =
                    i32::from_le_bytes(buf[tail_end + 1..tail_end + 5].try_into().unwrap()) as isize;
                Some(tail_end as isize + 5 + rel)
            } else {
                None
            };
            let is_break_only = imm_break.is_some_and(|ib| exit_dests.contains(&ib));
            let check_pos = imm_break.unwrap_or(tail_end as isize);
            let is_early_ret = !is_break_only && is_x64_early_return_nil(buf, check_pos, fn_end);
            is_allowed_exit = is_break_only || is_early_ret;
            if !is_allowed_exit && br.target == loop_top as isize {
                for &d in &exit_dests {
                    if d > (tail_end + 0x10) as isize {
                        has_match_body = true;
                        break;
                    }
                }
            }
        }

        seen_j_off.insert(j_off);
        candidates.push(Candidate {
            j_off,
            state: br.state,
            patched: br.patched,
            has_match_body,
            is_allowed_exit,
        });
    }

    finalize_free_tier_candidates(format, BinaryArch::Amd64, &candidates)
}

fn finalize_free_tier_candidates(
    format: BinaryFormat,
    arch: BinaryArch,
    candidates: &[Candidate],
) -> FreeTierAnalysis {
    let mut ineligible = Vec::new();
    let mut allowed = Vec::new();
    for c in candidates {
        if c.has_match_body {
            ineligible.push(c);
        } else if c.is_allowed_exit {
            allowed.push(c);
        }
    }
    if ineligible.is_empty() {
        return FreeTierAnalysis {
            format,
            arch,
            status: FreeTierStatus::PatternMissing,
            branch_offset: 0,
            after_bytes: Vec::new(),
        };
    }
    if ineligible.len() > 1 {
        return FreeTierAnalysis {
            format,
            arch,
            status: FreeTierStatus::Ambiguous,
            branch_offset: 0,
            after_bytes: Vec::new(),
        };
    }
    for a in allowed {
        if a.state != FreeTierStatus::Unpatched {
            return FreeTierAnalysis {
                format,
                arch,
                status: FreeTierStatus::CorruptedAllowedTiers,
                branch_offset: 0,
                after_bytes: Vec::new(),
            };
        }
    }
    let hit = ineligible[0];
    FreeTierAnalysis {
        format,
        arch,
        status: hit.state,
        branch_offset: hit.j_off,
        after_bytes: hit.patched.clone(),
    }
}

// --- ARM64 Adaptive Analyzer ---

fn sign_extend_32(val: u32, bits: u32) -> isize {
    let shift = 32 - bits;
    (((val << shift) as i32) >> shift) as isize
}

fn decode_arm64_bne_target(w: u32, instr_off: usize) -> Option<isize> {
    if (w & 0xff00_001f) != 0x5400_0001 {
        return None;
    }
    let imm19 = sign_extend_32((w >> 5) & 0x7_ffff, 19);
    Some(instr_off as isize + imm19 * 4)
}

fn decode_arm64_cond_branch_target(w: u32, instr_off: usize) -> Option<isize> {
    if (w & 0xff00_0010) != 0x5400_0000 {
        return None;
    }
    let imm19 = sign_extend_32((w >> 5) & 0x7_ffff, 19);
    Some(instr_off as isize + imm19 * 4)
}

fn decode_arm64_uncond_branch_target(w: u32, instr_off: usize) -> Option<isize> {
    if (w & 0xfc00_0000) != 0x1400_0000 {
        return None;
    }
    let imm26 = sign_extend_32(w & 0x03ff_ffff, 26);
    Some(instr_off as isize + imm26 * 4)
}

fn is_arm64_early_return_nil(buf: &[u8], start_off: usize, fn_end: usize) -> bool {
    if start_off + 4 > fn_end {
        return false;
    }
    let mut pos = start_off;
    let w_start = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap());
    if let Some(jt) = decode_arm64_uncond_branch_target(w_start, pos) {
        if jt >= 0 && (jt as usize) + 4 <= fn_end {
            pos = jt as usize;
        }
    }
    let limit = (pos + 0x28).min(fn_end);
    let mut has_zero_x0 = false;
    let mut off = pos;
    while off + 4 <= limit {
        let w = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
        if (w & 0xfc00_0000) == 0x9400_0000 || (w & 0xffff_fc1f) == 0xd63f_0000 {
            return false;
        }
        if w == 0xaa1f_03e0 || w == 0x2a1f_03e0 || w == 0xd280_0000 || w == 0x5280_0000 {
            has_zero_x0 = true;
        }
        if w == 0xd65f_03c0 {
            return has_zero_x0;
        }
        off += 4;
    }
    false
}

fn analyze_arm64_free_tier_in_range(
    buf: &[u8],
    format: BinaryFormat,
    fn_range: &FuncRange,
) -> FreeTierAnalysis {
    let fn_start = fn_range.start;
    let fn_end = fn_range.end;
    let mut candidates = Vec::new();

    if fn_end < fn_start + 20 {
        return FreeTierAnalysis {
            format,
            arch: BinaryArch::Arm64,
            status: FreeTierStatus::PatternMissing,
            branch_offset: 0,
            after_bytes: Vec::new(),
        };
    }

    let mut p = fn_start;
    while p <= fn_end - 20 {
        let w0 = u32::from_le_bytes(buf[p..p + 4].try_into().unwrap());
        if (w0 & 0x7fff_fc1f) != 0x7100_241f {
            p += 4;
            continue;
        }
        let w1 = u32::from_le_bytes(buf[p + 4..p + 8].try_into().unwrap());
        let (state, target) = if let Some(t) = decode_arm64_bne_target(w1, p + 4) {
            (FreeTierStatus::Unpatched, t)
        } else if let Some(t) = decode_arm64_uncond_branch_target(w1, p + 4) {
            (FreeTierStatus::Patched, t)
        } else {
            p += 4;
            continue;
        };

        let delta = target - (p as isize + 4);
        let off26 = delta / 4;
        if delta % 4 != 0 || off26 < -(1 << 25) || off26 >= (1 << 25) {
            p += 4;
            continue;
        }
        let patched_word = 0x1400_0000u32 | ((off26 as u32) & 0x03ff_ffff);
        let patched_bytes = patched_word.to_le_bytes().to_vec();

        if target >= fn_start as isize && target < p as isize {
            let target_u = target as usize;
            let mut tail_end = None;
            let mut inter_bne = 0usize;
            let lim = (p + 0x48).min(fn_end.saturating_sub(8));
            let mut q = p + 8;
            while q <= lim {
                let wq0 = u32::from_le_bytes(buf[q..q + 4].try_into().unwrap());
                let wq1 = u32::from_le_bytes(buf[q + 4..q + 8].try_into().unwrap());
                if (wq0 & 0x7fff_fc1f) == 0x7101_c81f {
                    if let Some(qt) = decode_arm64_bne_target(wq1, q + 4) {
                        if qt == target {
                            tail_end = Some(q + 8);
                            break;
                        }
                    }
                }
                if let Some(qt) = decode_arm64_bne_target(wq0, q) {
                    if qt == target {
                        inter_bne += 1;
                    }
                }
                q += 4;
            }
            let Some(tail_end) = tail_end else {
                p += 4;
                continue;
            };
            if inter_bne < 1 {
                p += 4;
                continue;
            }

            let mut exit_dests = Vec::new();
            let scan_end = (target_u + 0x30).min(p);
            let mut r = target_u;
            while r < scan_end {
                let wr = u32::from_le_bytes(buf[r..r + 4].try_into().unwrap());
                if let Some(dest) = decode_arm64_cond_branch_target(wr, r) {
                    if dest >= tail_end as isize {
                        exit_dests.push(dest);
                    }
                }
                r += 4;
            }
            if exit_dests.is_empty() {
                p += 4;
                continue;
            }
            let is_break_only = exit_dests.iter().all(|&d| d == tail_end as isize);
            let is_early_ret = !is_break_only && is_arm64_early_return_nil(buf, tail_end, fn_end);
            let is_allowed = is_break_only || is_early_ret;
            let has_match = if !is_allowed {
                exit_dests.iter().any(|&d| d > tail_end as isize)
            } else {
                false
            };
            candidates.push(Candidate {
                j_off: p + 4,
                state,
                patched: patched_bytes,
                has_match_body: has_match,
                is_allowed_exit: is_allowed,
            });
            p += 4;
            continue;
        }

        // Continue-capture trampoline layout (agy >= 1.5.28 / 2.40.0)
        let tramp_max = (p + 0x50).min(fn_end);
        if target <= p as isize + 4 || target >= tramp_max as isize {
            p += 4;
            continue;
        }
        let target_u = target as usize;
        let mut tail_end = None;
        let mut loop_top = None;
        let mut inter_bne = 0usize;
        let lim = (p + 0x48).min(fn_end.saturating_sub(8));
        let mut q = p + 8;
        while q <= lim {
            let wq0 = u32::from_le_bytes(buf[q..q + 4].try_into().unwrap());
            let wq1 = u32::from_le_bytes(buf[q + 4..q + 8].try_into().unwrap());
            if (wq0 & 0x7fff_fc1f) == 0x7101_c81f && (wq1 & 0xff00_001f) == 0x5400_0000 {
                let beq_target = q as isize + 4 + sign_extend_32((wq1 >> 5) & 0x7_ffff, 19) * 4;
                if beq_target >= fn_start as isize && beq_target < p as isize {
                    loop_top = Some(beq_target as usize);
                    tail_end = Some(q + 8);
                    break;
                }
            }
            if let Some(qt) = decode_arm64_bne_target(wq0, q) {
                if qt == target {
                    inter_bne += 1;
                }
            }
            q += 4;
        }
        let (Some(tail_end), Some(loop_top)) = (tail_end, loop_top) else {
            p += 4;
            continue;
        };
        if inter_bne < 1 {
            p += 4;
            continue;
        }
        let tail_lim = (tail_end + 0x18).min(fn_end);
        if target_u < tail_end || target_u >= tail_lim {
            p += 4;
            continue;
        }
        let mut trampoline_end = None;
        let t_lim = (target_u + 0x18).min(fn_end.saturating_sub(4));
        let mut off = target_u;
        while off <= t_lim {
            let wt = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
            if (wt & 0xfc00_0000) == 0x9400_0000
                || (wt & 0xffff_fc1f) == 0xd63f_0000
                || wt == 0xd65f_03c0
            {
                break;
            }
            if let Some(dst) = decode_arm64_uncond_branch_target(wt, off) {
                if dst == loop_top as isize {
                    trampoline_end = Some(off + 4);
                    break;
                }
            }
            off += 4;
        }
        let Some(trampoline_end) = trampoline_end else {
            p += 4;
            continue;
        };
        let scan_end = (loop_top + 0x48).min(p);
        let mut has_exit = false;
        let mut r = loop_top;
        while r < scan_end {
            let wr = u32::from_le_bytes(buf[r..r + 4].try_into().unwrap());
            if let Some(dest) = decode_arm64_cond_branch_target(wr, r) {
                if dest >= trampoline_end as isize && dest < fn_end as isize {
                    has_exit = true;
                    break;
                }
            }
            r += 4;
        }
        if !has_exit {
            p += 4;
            continue;
        }
        candidates.push(Candidate {
            j_off: p + 4,
            state,
            patched: patched_bytes,
            has_match_body: true,
            is_allowed_exit: false,
        });
        p += 4;
    }

    finalize_free_tier_candidates(format, BinaryArch::Arm64, &candidates)
}

// --- 1.5.28+ Selected-Tier Convergence Gate Fallback ---

fn analyze_x64_selected_tier_gate(
    buf: &[u8],
    format: BinaryFormat,
    fn_range: &FuncRange,
) -> FreeTierAnalysis {
    let mut hits: Vec<(usize, FreeTierStatus, Vec<u8>)> = Vec::new();
    let mut p = fn_range.start;
    while p.saturating_add(6) <= fn_range.end {
        let (target, status, patched) = if buf[p] == 0x0f && buf[p + 1] == 0x84 {
            let rel32 = i32::from_le_bytes(buf[p + 2..p + 6].try_into().unwrap()) as isize;
            let t = p as isize + 6 + rel32;
            (
                t,
                FreeTierStatus::Unpatched,
                vec![0x90, 0xe9, buf[p + 2], buf[p + 3], buf[p + 4], buf[p + 5]],
            )
        } else if buf[p] == 0x90 && buf[p + 1] == 0xe9 {
            let rel32 = i32::from_le_bytes(buf[p + 2..p + 6].try_into().unwrap()) as isize;
            let t = p as isize + 6 + rel32;
            (t, FreeTierStatus::Patched, buf[p..p + 6].to_vec())
        } else if buf[p] == 0xe9 && buf[p + 5] == 0x90 {
            let rel32 = i32::from_le_bytes(buf[p + 1..p + 5].try_into().unwrap()) as isize;
            let t = p as isize + 5 + rel32;
            (t, FreeTierStatus::Patched, buf[p..p + 6].to_vec())
        } else {
            p += 1;
            continue;
        };

        if target > (p + 6) as isize
            && target < fn_range.end as isize
            && is_x64_early_return_nil(buf, target, fn_range.end)
        {
            hits.push((p, status, patched));
            p += 6;
            continue;
        }
        p += 1;
    }

    if hits.is_empty() {
        return FreeTierAnalysis {
            format,
            arch: BinaryArch::Amd64,
            status: FreeTierStatus::PatternMissing,
            branch_offset: 0,
            after_bytes: Vec::new(),
        };
    }
    if hits.len() > 1 {
        return FreeTierAnalysis {
            format,
            arch: BinaryArch::Amd64,
            status: FreeTierStatus::Ambiguous,
            branch_offset: 0,
            after_bytes: Vec::new(),
        };
    }
    let (branch_offset, status, after_bytes) = hits.into_iter().next().unwrap();
    FreeTierAnalysis {
        format,
        arch: BinaryArch::Amd64,
        status,
        branch_offset,
        after_bytes,
    }
}

fn analyze_arm64_selected_tier_gate(
    buf: &[u8],
    format: BinaryFormat,
    fn_range: &FuncRange,
) -> FreeTierAnalysis {
    let mut cbz_hits = Vec::new();
    let mut b_hits = Vec::new();
    let mut p = fn_range.start;
    while p.saturating_add(4) <= fn_range.end {
        let w = u32::from_le_bytes(buf[p..p + 4].try_into().unwrap());
        if (w & 0x7f00_0000) == 0x3400_0000 {
            let imm19 = sign_extend_32((w >> 5) & 0x7_ffff, 19);
            let target = p as isize + imm19 * 4;
            if target > p as isize
                && target < fn_range.end as isize
                && is_arm64_early_return_nil(buf, target as usize, fn_range.end)
            {
                let delta = target - p as isize;
                let off26 = delta / 4;
                if delta % 4 == 0 && (-(1 << 25)..(1 << 25)).contains(&off26) {
                    let patched_word = 0x1400_0000u32 | ((off26 as u32) & 0x03ff_ffff);
                    cbz_hits.push(FreeTierAnalysis {
                        format,
                        arch: BinaryArch::Arm64,
                        status: FreeTierStatus::Unpatched,
                        branch_offset: p,
                        after_bytes: patched_word.to_le_bytes().to_vec(),
                    });
                }
            }
            p += 4;
            continue;
        }
        if let Some(target) = decode_arm64_uncond_branch_target(w, p) {
            if target > p as isize
                && target < fn_range.end as isize
                && is_arm64_early_return_nil(buf, target as usize, fn_range.end)
            {
                b_hits.push(FreeTierAnalysis {
                    format,
                    arch: BinaryArch::Arm64,
                    status: FreeTierStatus::Patched,
                    branch_offset: p,
                    after_bytes: buf[p..p + 4].to_vec(),
                });
            }
        }
        p += 4;
    }

    if cbz_hits.len() > 1 {
        return FreeTierAnalysis {
            format,
            arch: BinaryArch::Arm64,
            status: FreeTierStatus::Ambiguous,
            branch_offset: 0,
            after_bytes: Vec::new(),
        };
    }
    if let Some(hit) = cbz_hits.into_iter().next() {
        return hit;
    }
    if b_hits.len() > 1 {
        return FreeTierAnalysis {
            format,
            arch: BinaryArch::Arm64,
            status: FreeTierStatus::Ambiguous,
            branch_offset: 0,
            after_bytes: Vec::new(),
        };
    }
    if let Some(hit) = b_hits.into_iter().next() {
        return hit;
    }
    FreeTierAnalysis {
        format,
        arch: BinaryArch::Arm64,
        status: FreeTierStatus::PatternMissing,
        branch_offset: 0,
        after_bytes: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyzes_and_patches_x64_continue_capture_layout() {
        let mut fn_buf = vec![0u8; 0x100];
        // loopTop at 0x00: cmp rax, rbx; jb 0x60
        fn_buf[0x00] = 0x48;
        fn_buf[0x01] = 0x39;
        fn_buf[0x02] = 0xd8;
        fn_buf[0x03] = 0x72;
        fn_buf[0x04] = 0x5b;

        // 0x10: cmp r9, 9; jne 0x48
        fn_buf[0x10] = 0x49;
        fn_buf[0x11] = 0x83;
        fn_buf[0x12] = 0xf9;
        fn_buf[0x13] = 0x09;
        fn_buf[0x14] = 0x75;
        fn_buf[0x15] = 0x32;

        // 0x16: mov r9, "free-tie"
        fn_buf[0x16] = 0x49;
        fn_buf[0x17] = 0xb9;
        fn_buf[0x18..0x20].copy_from_slice(b"free-tie");

        // 0x24: intermediate jne 0x48
        fn_buf[0x24] = 0x75;
        fn_buf[0x25] = 0x22;

        // 0x30: cmp byte ptr [rax+8], 'r'; je loopTop
        fn_buf[0x30] = 0x80;
        fn_buf[0x31] = 0x78;
        fn_buf[0x32] = 0x08;
        fn_buf[0x33] = 0x72;
        fn_buf[0x34] = 0x74;
        fn_buf[0x35] = 0xca;

        // 0x48: trampoline: nop; jmp loopTop
        fn_buf[0x48] = 0x90;
        fn_buf[0x49] = 0xeb;
        fn_buf[0x4a] = 0xb5;

        let res = analyze_x64_free_tier_in_range(
            &fn_buf,
            BinaryFormat::Elf64,
            &FuncRange {
                start: 0,
                end: fn_buf.len(),
            },
        );
        assert_eq!(res.status, FreeTierStatus::Unpatched);
        assert_eq!(res.branch_offset, 0x14);
        assert_eq!(res.after_bytes, vec![0xeb, 0x32]);

        fn_buf[res.branch_offset..res.branch_offset + res.after_bytes.len()]
            .copy_from_slice(&res.after_bytes);
        let res2 = analyze_x64_free_tier_in_range(
            &fn_buf,
            BinaryFormat::Elf64,
            &FuncRange {
                start: 0,
                end: fn_buf.len(),
            },
        );
        assert_eq!(res2.status, FreeTierStatus::Patched);
    }

    #[test]
    fn analyzes_and_patches_arm64_classic_layout() {
        let mut fn_buf = vec![0u8; 0x80];
        let mut put = |off: usize, w: u32| {
            fn_buf[off..off + 4].copy_from_slice(&w.to_le_bytes());
        };
        let imm19 = |v: i32| -> u32 { (v as u32) & 0x7_ffff };
        put(0x00, 0x5400_0000 | (imm19(20) << 5));
        put(0x10, 0x7100_243f);
        put(0x14, 0x5400_0001 | (imm19(-5) << 5));
        put(0x18, 0x5400_0001 | (imm19(-6) << 5));
        put(0x20, 0x7101_c85f);
        put(0x24, 0x5400_0001 | (imm19(-9) << 5));

        let res = analyze_arm64_free_tier_in_range(
            &fn_buf,
            BinaryFormat::MachO,
            &FuncRange {
                start: 0,
                end: fn_buf.len(),
            },
        );
        assert_eq!(res.status, FreeTierStatus::Unpatched);
        assert_eq!(res.branch_offset, 0x14);

        fn_buf[res.branch_offset..res.branch_offset + res.after_bytes.len()]
            .copy_from_slice(&res.after_bytes);
        let res2 = analyze_arm64_free_tier_in_range(
            &fn_buf,
            BinaryFormat::MachO,
            &FuncRange {
                start: 0,
                end: fn_buf.len(),
            },
        );
        assert_eq!(res2.status, FreeTierStatus::Patched);
    }

    #[test]
    fn elf64_gopclntab_roundtrip_and_pe_checksum_patch() {
        // Build a synthetic ELF64 with .text and .rodata (.gopclntab)
        let text_off = 0x1000usize;
        let text_va = 0x40_1000u64;
        let text_size = 0x200usize;
        let rodata_off = 0x1200usize;
        let rodata_va = 0x40_2000u64;
        let rodata_sz = 0x200usize;
        let shstr_off = 0x1400usize;
        let shstr = b"\0.text\0.rodata\0.shstrtab\0";
        let shoff = shstr_off + ((shstr.len() + 15) & !15);
        let total = shoff + 4 * 64;
        let mut elf = vec![0u8; total];

        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // LSB
        elf[6] = 1;
        elf[16..18].copy_from_slice(&2u16.to_le_bytes());
        elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        elf[60..62].copy_from_slice(&4u16.to_le_bytes());
        elf[62..64].copy_from_slice(&3u16.to_le_bytes());

        // Function body at text_off + 0x10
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

        // .gopclntab at rodata_off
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
        let mut write_shdr = |idx: usize, name_off: u32, addr: u64, off: usize, size: usize| {
            let p = shoff + idx * 64;
            elf[p..p + 4].copy_from_slice(&name_off.to_le_bytes());
            elf[p + 4..p + 8].copy_from_slice(&1u32.to_le_bytes());
            elf[p + 16..p + 24].copy_from_slice(&addr.to_le_bytes());
            elf[p + 24..p + 32].copy_from_slice(&(off as u64).to_le_bytes());
            elf[p + 32..p + 40].copy_from_slice(&(size as u64).to_le_bytes());
        };
        write_shdr(1, 1, text_va, text_off, text_size);
        write_shdr(2, 7, rodata_va, rodata_off, rodata_sz);
        let p3 = shoff + 3 * 64;
        elf[p3..p3 + 4].copy_from_slice(&15u32.to_le_bytes());
        elf[p3 + 4..p3 + 8].copy_from_slice(&3u32.to_le_bytes());
        elf[p3 + 24..p3 + 32].copy_from_slice(&(shstr_off as u64).to_le_bytes());
        elf[p3 + 32..p3 + 40].copy_from_slice(&(shstr.len() as u64).to_le_bytes());

        let (patched_opt, analyses) = patch_free_tier_bytes(&elf).unwrap();
        let patched = patched_opt.expect("expected patched bytes");
        assert_eq!(analyses.len(), 1);
        assert_eq!(analyses[0].status, FreeTierStatus::Unpatched);
        assert_eq!(analyses[0].branch_offset, fn_off_file + 0x14);

        let (patched_opt2, analyses2) = patch_free_tier_bytes(&patched).unwrap();
        assert!(patched_opt2.is_none());
        assert_eq!(analyses2[0].status, FreeTierStatus::Patched);
    }

    #[test]
    fn pe32_plus_gopclntab_roundtrip_resolves_and_patches() {
        let pe_off = 0x80usize;
        let opt_size = 0xf0usize;
        let opt_off = pe_off + 24;
        let sec_table = opt_off + opt_size;
        let text_off = 0x400usize;
        let text_rva = 0x1000u32;
        let text_size = 0x200usize;
        let rdata_off = 0x600usize;
        let rdata_rva = 0x2000u32;
        let rdata_size = 0x200usize;
        let image_base = 0x1_4000_0000u64;

        let mut pe = vec![0u8; rdata_off + rdata_size];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
        pe[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        pe[pe_off + 4..pe_off + 6].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[pe_off + 6..pe_off + 8].copy_from_slice(&2u16.to_le_bytes());
        pe[pe_off + 20..pe_off + 22].copy_from_slice(&(opt_size as u16).to_le_bytes());
        pe[opt_off..opt_off + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        pe[opt_off + 24..opt_off + 32].copy_from_slice(&image_base.to_le_bytes());

        // Section 0: .text
        pe[sec_table..sec_table + 5].copy_from_slice(b".text");
        pe[sec_table + 12..sec_table + 16].copy_from_slice(&text_rva.to_le_bytes());
        pe[sec_table + 16..sec_table + 20].copy_from_slice(&(text_size as u32).to_le_bytes());
        pe[sec_table + 20..sec_table + 24].copy_from_slice(&(text_off as u32).to_le_bytes());
        pe[sec_table + 36..sec_table + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

        // Section 1: .rdata
        let s1 = sec_table + 40;
        pe[s1..s1 + 6].copy_from_slice(b".rdata");
        pe[s1 + 12..s1 + 16].copy_from_slice(&rdata_rva.to_le_bytes());
        pe[s1 + 16..s1 + 20].copy_from_slice(&(rdata_size as u32).to_le_bytes());
        pe[s1 + 20..s1 + 24].copy_from_slice(&(rdata_off as u32).to_le_bytes());

        let fn_entry = 0x10u32;
        let f = text_off + fn_entry as usize;
        pe[f] = 0x48;
        pe[f + 1] = 0x39;
        pe[f + 2] = 0xd8;
        pe[f + 3] = 0x72;
        pe[f + 4] = 0x5b;
        pe[f + 0x10] = 0x49;
        pe[f + 0x11] = 0x83;
        pe[f + 0x12] = 0xf9;
        pe[f + 0x13] = 0x09;
        pe[f + 0x14] = 0x75;
        pe[f + 0x15] = 0x32;
        pe[f + 0x16] = 0x49;
        pe[f + 0x17] = 0xb9;
        pe[f + 0x18..f + 0x20].copy_from_slice(b"free-tie");
        pe[f + 0x24] = 0x75;
        pe[f + 0x25] = 0x22;
        pe[f + 0x30] = 0x80;
        pe[f + 0x31] = 0x78;
        pe[f + 0x32] = 0x08;
        pe[f + 0x33] = 0x72;
        pe[f + 0x34] = 0x74;
        pe[f + 0x35] = 0xca;
        pe[f + 0x48] = 0x90;
        pe[f + 0x49] = 0xeb;
        pe[f + 0x4a] = 0xb5;

        let fn_name_rel = 0x80u64;
        let pcln_rel = 0x100u64;
        pe[rdata_off..rdata_off + 4].copy_from_slice(&0xffff_fff1u32.to_le_bytes());
        pe[rdata_off + 6] = 1;
        pe[rdata_off + 7] = 8;
        pe[rdata_off + 8..rdata_off + 16].copy_from_slice(&1u64.to_le_bytes());
        pe[rdata_off + 24..rdata_off + 32]
            .copy_from_slice(&(image_base + text_rva as u64).to_le_bytes());
        pe[rdata_off + 32..rdata_off + 40].copy_from_slice(&fn_name_rel.to_le_bytes());
        pe[rdata_off + 64..rdata_off + 72].copy_from_slice(&pcln_rel.to_le_bytes());
        let name = b"google3/authclient.ValidateAndOnboardAccount\0";
        pe[rdata_off + fn_name_rel as usize..rdata_off + fn_name_rel as usize + name.len()]
            .copy_from_slice(name);
        let functab = rdata_off + pcln_rel as usize;
        pe[functab..functab + 4].copy_from_slice(&fn_entry.to_le_bytes());
        pe[functab + 4..functab + 8].copy_from_slice(&0x10u32.to_le_bytes());
        pe[functab + 8..functab + 12].copy_from_slice(&(fn_entry + 0x80).to_le_bytes());
        pe[functab + 0x10..functab + 0x14].copy_from_slice(&fn_entry.to_le_bytes());

        let (patched_opt, analyses) = patch_free_tier_bytes(&pe).unwrap();
        let patched = patched_opt.expect("expected patched PE bytes");
        assert_eq!(analyses[0].format, BinaryFormat::Pe32Plus);
        assert_eq!(analyses[0].status, FreeTierStatus::Unpatched);
        assert_eq!(patched[f + 0x14], 0xeb);

        let (patched_opt2, analyses2) = patch_free_tier_bytes(&patched).unwrap();
        assert!(patched_opt2.is_none());
        assert_eq!(analyses2[0].status, FreeTierStatus::Patched);
    }

    #[test]
    fn refuses_ambiguous_free_tier_candidates_fail_closed() {
        let mut fn_buf = vec![0u8; 0x180];
        for base in [0x00usize, 0x80usize] {
            fn_buf[base] = 0x48;
            fn_buf[base + 1] = 0x39;
            fn_buf[base + 2] = 0xd8;
            fn_buf[base + 3] = 0x72;
            fn_buf[base + 4] = 0x5b;
            fn_buf[base + 0x10] = 0x49;
            fn_buf[base + 0x11] = 0x83;
            fn_buf[base + 0x12] = 0xf9;
            fn_buf[base + 0x13] = 0x09;
            fn_buf[base + 0x14] = 0x75;
            fn_buf[base + 0x15] = 0x32;
            fn_buf[base + 0x16] = 0x49;
            fn_buf[base + 0x17] = 0xb9;
            fn_buf[base + 0x18..base + 0x20].copy_from_slice(b"free-tie");
            fn_buf[base + 0x24] = 0x75;
            fn_buf[base + 0x25] = 0x22;
            fn_buf[base + 0x30] = 0x80;
            fn_buf[base + 0x31] = 0x78;
            fn_buf[base + 0x32] = 0x08;
            fn_buf[base + 0x33] = 0x72;
            fn_buf[base + 0x34] = 0x74;
            fn_buf[base + 0x35] = 0xca;
            fn_buf[base + 0x48] = 0x90;
            fn_buf[base + 0x49] = 0xeb;
            fn_buf[base + 0x4a] = 0xb5;
        }
        let res = analyze_x64_free_tier_in_range(
            &fn_buf,
            BinaryFormat::Elf64,
            &FuncRange {
                start: 0,
                end: fn_buf.len(),
            },
        );
        assert_eq!(res.status, FreeTierStatus::Ambiguous);
    }

    fn build_synthetic_elf64_with_moduledata(machine: u16, fn_body: &[u8]) -> (Vec<u8>, usize) {
        const TEXT_OFF: usize = 0x1000;
        const TEXT_VA: u64 = 0x40_1000;
        const TEXT_SIZE: usize = 0x200;
        const MD_TEXT_VA: u64 = 0x40_1040;
        const FN_ENTRY: u32 = 0x10;
        const RODATA_OFF: usize = 0x1200;
        const RODATA_VA: u64 = 0x40_2000;
        const RODATA_SZ: usize = 0x200;
        const DATA_OFF: usize = 0x1400;
        const DATA_VA: u64 = 0x40_3000;
        const DATA_SZ: usize = 0x100;
        const SHSTR_OFF: usize = 0x1500;

        let shstr = b"\0.text\0.rodata\0.data\0.shstrtab\0";
        let shoff = SHSTR_OFF + ((shstr.len() + 15) & !15);
        let mut buf = vec![0u8; shoff + 5 * 64];

        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&2u16.to_le_bytes());
        buf[18..20].copy_from_slice(&machine.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());
        buf[60..62].copy_from_slice(&5u16.to_le_bytes());
        buf[62..64].copy_from_slice(&4u16.to_le_bytes());

        let fn_file_off = TEXT_OFF + (MD_TEXT_VA - TEXT_VA) as usize + FN_ENTRY as usize;
        buf[fn_file_off..fn_file_off + fn_body.len()].copy_from_slice(fn_body);

        const FN_OFF: u64 = 0x80;
        const PCLN_OFF: u64 = 0x100;
        buf[RODATA_OFF..RODATA_OFF + 4].copy_from_slice(&0xffff_fff1u32.to_le_bytes());
        buf[RODATA_OFF + 6] = 1;
        buf[RODATA_OFF + 7] = 8;
        buf[RODATA_OFF + 8..RODATA_OFF + 16].copy_from_slice(&1u64.to_le_bytes());
        buf[RODATA_OFF + 24..RODATA_OFF + 32].copy_from_slice(&0u64.to_le_bytes()); // textStart == 0
        buf[RODATA_OFF + 32..RODATA_OFF + 40].copy_from_slice(&FN_OFF.to_le_bytes());
        buf[RODATA_OFF + 64..RODATA_OFF + 72].copy_from_slice(&PCLN_OFF.to_le_bytes());

        let name = b"google3/authclient.checkFreeTierEligibility\0";
        buf[RODATA_OFF + FN_OFF as usize..RODATA_OFF + FN_OFF as usize + name.len()]
            .copy_from_slice(name);

        let functab = RODATA_OFF + PCLN_OFF as usize;
        buf[functab..functab + 4].copy_from_slice(&FN_ENTRY.to_le_bytes());
        buf[functab + 4..functab + 8].copy_from_slice(&0x10u32.to_le_bytes());
        buf[functab + 8..functab + 12]
            .copy_from_slice(&(FN_ENTRY + fn_body.len() as u32).to_le_bytes());
        buf[functab + 0x10..functab + 0x14].copy_from_slice(&FN_ENTRY.to_le_bytes());
        buf[functab + 0x14..functab + 0x18].copy_from_slice(&0u32.to_le_bytes());

        // runtime.firstmoduledata
        buf[DATA_OFF..DATA_OFF + 8].copy_from_slice(&RODATA_VA.to_le_bytes());
        buf[DATA_OFF + 8..DATA_OFF + 16].copy_from_slice(&(RODATA_VA + FN_OFF).to_le_bytes());
        buf[DATA_OFF + 176..DATA_OFF + 184].copy_from_slice(&MD_TEXT_VA.to_le_bytes());
        buf[DATA_OFF + 184..DATA_OFF + 192].copy_from_slice(&(TEXT_VA + 0x200).to_le_bytes());

        buf[SHSTR_OFF..SHSTR_OFF + shstr.len()].copy_from_slice(shstr);

        let mut write_shdr =
            |idx: usize, name_off: u32, sh_type: u32, flags: u64, addr: u64, off: usize, size: usize| {
                let p = shoff + idx * 64;
                buf[p..p + 4].copy_from_slice(&name_off.to_le_bytes());
                buf[p + 4..p + 8].copy_from_slice(&sh_type.to_le_bytes());
                buf[p + 8..p + 16].copy_from_slice(&flags.to_le_bytes());
                buf[p + 16..p + 24].copy_from_slice(&addr.to_le_bytes());
                buf[p + 24..p + 32].copy_from_slice(&(off as u64).to_le_bytes());
                buf[p + 32..p + 40].copy_from_slice(&(size as u64).to_le_bytes());
                buf[p + 48..p + 56].copy_from_slice(&8u64.to_le_bytes());
            };
        write_shdr(1, 1, 1, 6, TEXT_VA, TEXT_OFF, TEXT_SIZE);
        write_shdr(2, 7, 1, 2, RODATA_VA, RODATA_OFF, RODATA_SZ);
        write_shdr(3, 15, 1, 3, DATA_VA, DATA_OFF, DATA_SZ);
        write_shdr(4, 21, 3, 0, 0, SHSTR_OFF, shstr.len());

        (buf, fn_file_off)
    }

    #[test]
    fn gopclntab_first_moduledata_and_x64_selected_tier_gate() {
        let mut fn_body = vec![0u8; 0x40];
        fn_body[0x00..0x04].copy_from_slice(&[0x84, 0xc0, 0x0f, 0x84]);
        fn_body[0x04..0x08].copy_from_slice(&0x10u32.to_le_bytes());
        fn_body[0x18..0x1b].copy_from_slice(&[0x31, 0xc0, 0xc3]);

        let (elf, fn_off) = build_synthetic_elf64_with_moduledata(62, &fn_body);
        let (patched_opt, analyses) = patch_free_tier_bytes(&elf).unwrap();
        let patched = patched_opt.expect("expected x64 selected-tier patch");
        assert_eq!(analyses.len(), 1);
        assert_eq!(analyses[0].status, FreeTierStatus::Unpatched);
        assert_eq!(analyses[0].branch_offset, fn_off + 0x02);
        assert_eq!(&patched[fn_off + 0x02..fn_off + 0x08], &[0x90, 0xe9, 0x10, 0x00, 0x00, 0x00]);

        let (patched_opt2, analyses2) = patch_free_tier_bytes(&patched).unwrap();
        assert!(patched_opt2.is_none());
        assert_eq!(analyses2[0].status, FreeTierStatus::Patched);
    }

    #[test]
    fn arm64_selected_tier_gate_roundtrip() {
        let mut fn_body = vec![0u8; 0x30];
        let cbz: u32 = 0x3400_0000 | (5u32 << 5);
        fn_body[0x04..0x08].copy_from_slice(&cbz.to_le_bytes());
        fn_body[0x18..0x1c].copy_from_slice(&0xaa1f_03e0u32.to_le_bytes());
        fn_body[0x1c..0x20].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());

        let (elf, fn_off) = build_synthetic_elf64_with_moduledata(183, &fn_body);
        let (patched_opt, analyses) = patch_free_tier_bytes(&elf).unwrap();
        let patched = patched_opt.expect("expected arm64 selected-tier patch");
        assert_eq!(analyses[0].status, FreeTierStatus::Unpatched);
        assert_eq!(analyses[0].branch_offset, fn_off + 0x04);
        assert_eq!(
            u32::from_le_bytes(patched[fn_off + 0x04..fn_off + 0x08].try_into().unwrap()),
            0x1400_0005
        );

        let (patched_opt2, analyses2) = patch_free_tier_bytes(&patched).unwrap();
        assert!(patched_opt2.is_none());
        assert_eq!(analyses2[0].status, FreeTierStatus::Patched);
    }

    #[test]
    fn selected_tier_gate_ambiguous_fails_closed() {
        let mut fn_body = vec![0u8; 0x40];
        fn_body[0x00..0x02].copy_from_slice(&[0x0f, 0x84]);
        fn_body[0x02..0x06].copy_from_slice(&0x1au32.to_le_bytes());
        fn_body[0x08..0x0a].copy_from_slice(&[0x0f, 0x84]);
        fn_body[0x0a..0x0e].copy_from_slice(&0x12u32.to_le_bytes());
        fn_body[0x20..0x23].copy_from_slice(&[0x31, 0xc0, 0xc3]);

        let res = analyze_x64_selected_tier_gate(
            &fn_body,
            BinaryFormat::Elf64,
            &FuncRange {
                start: 0,
                end: fn_body.len(),
            },
        );
        assert_eq!(res.status, FreeTierStatus::Ambiguous);
    }
}
