//! Additive, fail-closed loopback proxy allowance for Antigravity v2.42+ embedded plugins.
//!
//! Ported from `dalroot/antigravity-cleaner` (`pkg/patcher/plugin_proxy.go`, Apache-2.0):
//! redirects `sandbox/proxy.safeDialControl`'s call to `sandbox/proxy.isBlockedIP` through a
//! 28-byte x86-64 trampoline stub that allows `::ffff:127.0.0.1` on any port while chaining
//! every other address (cloud metadata, LAN ranges, etc.) into the original `isBlockedIP`.

use super::gopclntab::{inspect_binary_slices, BinaryArch, BinarySlice};

/// `netip.Addr` representation of IPv4-mapped `127.0.0.1` (`::ffff:127.0.0.1`).
pub(super) const LOOPBACK_V4_MAPPED: u64 = 0x0000_ffff_7f00_0001;
/// Exact byte length of the x86-64 loopback-allow trampoline stub.
pub(super) const LOOPBACK_DIAL_STUB_LEN: usize = 28;

const PLUGIN_PROXY_FUNC_SUFFIXES: &[&str] = &[
    "sandbox/proxy.safeDialControl",
    "sandbox/proxy.isBlockedIP",
    "net/netip.ParseAddrPort",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PluginProxyState {
    NotApplicable,
    Unpatched,
    Patched,
}

/// Builds a 28-byte x86-64 trampoline stub allowing `::ffff:127.0.0.1` on any port and
/// tail-jumping all other addresses straight to `is_blocked_ip_va`.
pub(super) fn loopback_dial_stub(
    cave_va: u64,
    is_blocked_ip_va: u64,
) -> Result<[u8; LOOPBACK_DIAL_STUB_LEN], String> {
    const ORIG_OFF: u64 = 23;
    let rel = (is_blocked_ip_va as i128) - (cave_va.wrapping_add(ORIG_OFF + 5) as i128);
    if rel < i32::MIN as i128 || rel > i32::MAX as i128 {
        return Err(format!(
            "isBlockedIP target out of rel32 range from cave 0x{cave_va:x}"
        ));
    }

    let mut stub = [0u8; LOOPBACK_DIAL_STUB_LEN];
    // 0..3: test rax, rax
    stub[0..3].copy_from_slice(&[0x48, 0x85, 0xc0]);
    // 3..5: jne orig (skip 18 bytes -> offset 23)
    stub[3..5].copy_from_slice(&[0x75, 0x12]);
    // 5..15: movabs r8, 0x0000ffff7f000001 (::ffff:127.0.0.1)
    stub[5..7].copy_from_slice(&[0x49, 0xb8]);
    stub[7..15].copy_from_slice(&LOOPBACK_V4_MAPPED.to_le_bytes());
    // 15..18: cmp r8, rbx
    stub[15..18].copy_from_slice(&[0x49, 0x39, 0xd8]);
    // 18..20: jne orig (skip 3 bytes -> offset 23)
    stub[18..20].copy_from_slice(&[0x75, 0x03]);
    // 20..22: xor eax, eax (return false = not blocked)
    stub[20..22].copy_from_slice(&[0x31, 0xc0]);
    // 22..23: ret
    stub[22] = 0xc3;
    // 23..28: jmp isBlockedIP
    stub[23] = 0xe9;
    stub[24..28].copy_from_slice(&(rel as i32).to_le_bytes());
    Ok(stub)
}

/// Searches `[search_start, search_end)` for a contiguous run of `0xcc` padding bytes.
pub(super) fn find_text_code_cave(
    buf: &[u8],
    search_start: usize,
    search_end: usize,
    min_len: usize,
) -> Option<usize> {
    let end = search_end.min(buf.len());
    if search_start >= end || min_len == 0 {
        return None;
    }
    let mut run = 0usize;
    let mut start = search_start;
    for (i, &b) in buf[search_start..end].iter().enumerate() {
        if b == 0xcc {
            if run == 0 {
                start = search_start + i;
            }
            run += 1;
            if run >= min_len {
                return Some(start);
            }
        } else {
            run = 0;
        }
    }
    None
}

fn is_stub_prefix(data: &[u8], dest: usize, expected_is_blocked_ip: usize) -> bool {
    let Some(slice) = data.get(dest..dest.saturating_add(LOOPBACK_DIAL_STUB_LEN)) else {
        return false;
    };
    if slice[0..7] != [0x48, 0x85, 0xc0, 0x75, 0x12, 0x49, 0xb8]
        || u64::from_le_bytes(slice[7..15].try_into().unwrap()) != LOOPBACK_V4_MAPPED
        || slice[15..24] != [0x49, 0x39, 0xd8, 0x75, 0x03, 0x31, 0xc0, 0xc3, 0xe9]
    {
        return false;
    }
    let rel = i32::from_le_bytes(slice[24..28].try_into().unwrap()) as i128;
    let tail_dest = (dest as i128) + 23 + 5 + rel;
    let shift = tail_dest - (expected_is_blocked_ip as i128);
    (-0x2000..=0x2000).contains(&shift)
}

/// Read-only inspection for the `sandbox/proxy.safeDialControl` loopback allowance.
#[cfg(test)]
pub(super) fn inspect_safe_dial_loopback(data: &[u8]) -> PluginProxyState {
    let Ok(slices) = inspect_binary_slices(data, PLUGIN_PROXY_FUNC_SUFFIXES) else {
        return PluginProxyState::NotApplicable;
    };
    inspect_safe_dial_loopback_in_slices(data, &slices)
}

/// Read-only inspection using pre-parsed `.gopclntab` slices.
pub(super) fn inspect_safe_dial_loopback_in_slices(
    data: &[u8],
    slices: &[BinarySlice],
) -> PluginProxyState {
    apply_or_inspect_safe_dial_in_slices(data, slices, false).0
}

/// Applies the additive, fail-closed loopback allowance in memory.
/// Returns `Ok(Some(patched))` when modified, `Ok(None)` when already patched or not applicable
/// (including when no `.text` code cave or reachable `rel32` jump exists).
#[cfg(test)]
pub(super) fn patch_safe_dial_loopback_bytes(data: &[u8]) -> Option<Vec<u8>> {
    let slices = inspect_binary_slices(data, PLUGIN_PROXY_FUNC_SUFFIXES).ok()?;
    patch_safe_dial_loopback_bytes_with_slices(data, &slices)
}

/// Applies the additive, fail-closed loopback allowance using pre-parsed `.gopclntab` slices.
pub(super) fn patch_safe_dial_loopback_bytes_with_slices(
    data: &[u8],
    slices: &[BinarySlice],
) -> Option<Vec<u8>> {
    apply_or_inspect_safe_dial_in_slices(data, slices, true).1
}

fn apply_or_inspect_safe_dial_in_slices(
    data: &[u8],
    slices: &[BinarySlice],
    write: bool,
) -> (PluginProxyState, Option<Vec<u8>>) {
    for s in slices {
        if s.arch != BinaryArch::Amd64 {
            continue;
        }
        let (Some(sd), Some(ib), Some(pa)) = (
            s.funcs.get("sandbox/proxy.safeDialControl"),
            s.funcs.get("sandbox/proxy.isBlockedIP"),
            s.funcs.get("net/netip.ParseAddrPort"),
        ) else {
            continue;
        };
        if sd.end <= sd.start || sd.end > data.len() {
            continue;
        }

        // Delta-invariant target distance between isBlockedIP and ParseAddrPort.
        let want_delta = (ib.start as i128) - (pa.start as i128);
        // Extend 0x200 bytes past sd.end (clamped to `.text`) to absorb Go 1.26+
        // firstmoduledata base-shift offsets (e.g. +0x80 on v2.42.0), matching upstream.
        let win_end = sd.end.saturating_add(0x200).min(s.text_range.1).min(data.len());
        if win_end <= sd.start {
            continue;
        }
        let fn_bytes = &data[sd.start..win_end];
        let fn_va = sd.start as u64;

        let mut calls: Vec<(usize, u64)> = Vec::new();
        for i in 0..fn_bytes.len().saturating_sub(4) {
            if fn_bytes[i] != 0xe8 {
                continue;
            }
            let disp = i32::from_le_bytes(fn_bytes[i + 1..i + 5].try_into().unwrap()) as i128;
            let dest = (fn_va as i128) + (i as i128) + 5 + disp;
            if dest > 0 && dest < data.len() as i128 {
                calls.push((i, dest as u64));
            }
        }

        // 1. Check unpatched: parseCall < blockCall with exact delta and trailing `test al, al`.
        for a in 0..calls.len() {
            for b in (a + 1)..calls.len() {
                let (b_pos, b_dest) = calls[b];
                if fn_bytes.get(b_pos + 5..b_pos + 7) != Some(&[0x84, 0xc0]) {
                    continue;
                }
                if (b_dest as i128) - (calls[a].1 as i128) != want_delta {
                    continue;
                }
                let shift = (b_dest as i128) - (ib.start as i128);
                if !(-0x2000..=0x2000).contains(&shift) {
                    continue;
                }

                // Always validate cave availability and rel32 reachability in both inspect and
                // patch modes so status reporting can never disagree with write/verify.
                // Start strictly after `win_end` so the stub can never overlap a base-shifted
                // `safeDialControl` tail inside the extended +0x200 window.
                let cave_start = win_end.max(s.text_range.0);
                let cave_end = sd
                    .end
                    .saturating_add(0x200_000)
                    .min(s.text_range.1)
                    .min(data.len());
                let Some(cave_off) =
                    find_text_code_cave(data, cave_start, cave_end, LOOPBACK_DIAL_STUB_LEN)
                else {
                    return (PluginProxyState::NotApplicable, None);
                };

                let cave_va = cave_off as u64;
                let Ok(stub) = loopback_dial_stub(cave_va, b_dest) else {
                    return (PluginProxyState::NotApplicable, None);
                };
                let rel = (cave_va as i128) - (fn_va.wrapping_add(b_pos as u64 + 5) as i128);
                if rel < i32::MIN as i128 || rel > i32::MAX as i128 {
                    return (PluginProxyState::NotApplicable, None);
                }

                if !write {
                    return (PluginProxyState::Unpatched, None);
                }

                let mut out = data.to_vec();
                out[cave_off..cave_off + LOOPBACK_DIAL_STUB_LEN].copy_from_slice(&stub);
                let call_abs = sd.start + b_pos;
                out[call_abs + 1..call_abs + 5].copy_from_slice(&(rel as i32).to_le_bytes());
                return (PluginProxyState::Unpatched, Some(out));
            }
        }

        // 2. Check already patched: call rel32 followed by `test al, al` targeting our stub
        //    whose tail jmp chains back near `isBlockedIP`.
        for (pos, dest) in calls {
            if fn_bytes.get(pos + 5..pos + 7) != Some(&[0x84, 0xc0]) {
                continue;
            }
            if is_stub_prefix(data, dest as usize, ib.start) {
                return (PluginProxyState::Patched, None);
            }
        }
    }

    (PluginProxyState::NotApplicable, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_dial_stub_layout_matches_upstream() {
        const CAVE_VA: u64 = 0x773_aaa4;
        const IS_BLOCKED_VA: u64 = 0x773_7700;

        let stub = loopback_dial_stub(CAVE_VA, IS_BLOCKED_VA).unwrap();
        assert_eq!(stub.len(), LOOPBACK_DIAL_STUB_LEN);
        assert_eq!(stub[3], 0x75);
        assert_eq!(5 + usize::from(stub[4]), 23);
        assert_eq!(stub[18], 0x75);
        assert_eq!(20 + usize::from(stub[19]), 23);
        assert_eq!(
            u64::from_le_bytes(stub[7..15].try_into().unwrap()),
            LOOPBACK_V4_MAPPED
        );
        assert_eq!(&stub[20..23], &[0x31, 0xc0, 0xc3]);
        assert_eq!(stub[23], 0xe9);
        let rel = i32::from_le_bytes(stub[24..28].try_into().unwrap()) as i64;
        assert_eq!((CAVE_VA as i64 + 23 + 5 + rel) as u64, IS_BLOCKED_VA);
        let stub2 = loopback_dial_stub(0x200, 0x300).unwrap();
        let mut buf = vec![0u8; 0x310];
        buf[0x200..0x200 + LOOPBACK_DIAL_STUB_LEN].copy_from_slice(&stub2);
        assert!(is_stub_prefix(&buf, 0x200, 0x300));
        assert!(!is_stub_prefix(&buf, 0x200, 0x5000));
    }

    fn build_synthetic_elf64_plugin_proxy(with_code_cave: bool) -> (Vec<u8>, usize, usize) {
        const TEXT_OFF: usize = 0x1000;
        const TEXT_VA: u64 = 0x40_1000;
        const TEXT_SIZE: usize = 0x400;
        const RODATA_OFF: usize = 0x1400;
        const RODATA_VA: u64 = 0x40_2000;
        const RODATA_SZ: usize = 0x200;
        const SHSTR_OFF: usize = 0x1600;

        const PA_ENTRY: u32 = 0x00;
        const IB_ENTRY: u32 = 0x20;
        const SD_ENTRY: u32 = 0x40;
        const SD_LEN: u32 = 0x30;
        // Placed strictly past `win_end` (SD_ENTRY + SD_LEN + 0x200 = 0x270).
        const CAVE_REL: usize = 0x280;

        let shstr = b"\0.text\0.rodata\0.shstrtab\0";
        let shoff = SHSTR_OFF + ((shstr.len() + 15) & !15);
        let mut buf = vec![0u8; shoff + 4 * 64];

        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&2u16.to_le_bytes());
        buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());
        buf[60..62].copy_from_slice(&4u16.to_le_bytes());
        buf[62..64].copy_from_slice(&3u16.to_le_bytes());

        // Function bodies inside .text
        let pa_off = TEXT_OFF + PA_ENTRY as usize;
        let ib_off = TEXT_OFF + IB_ENTRY as usize;
        let sd_off = TEXT_OFF + SD_ENTRY as usize;
        buf[pa_off] = 0xc3; // ret
        buf[ib_off] = 0xc3; // ret

        // safeDialControl:
        // +0x04: call ParseAddrPort
        // +0x10: call isBlockedIP ; test al, al
        let pa_call_off = sd_off + 0x04;
        let pa_rel = (pa_off as i32) - (pa_call_off as i32 + 5);
        buf[pa_call_off] = 0xe8;
        buf[pa_call_off + 1..pa_call_off + 5].copy_from_slice(&pa_rel.to_le_bytes());

        let ib_call_off = sd_off + 0x10;
        let ib_rel = (ib_off as i32) - (ib_call_off as i32 + 5);
        buf[ib_call_off] = 0xe8;
        buf[ib_call_off + 1..ib_call_off + 5].copy_from_slice(&ib_rel.to_le_bytes());
        buf[ib_call_off + 5..ib_call_off + 7].copy_from_slice(&[0x84, 0xc0]); // test al, al

        if with_code_cave {
            let cave_abs = TEXT_OFF + CAVE_REL;
            buf[cave_abs..cave_abs + LOOPBACK_DIAL_STUB_LEN].fill(0xcc);
        }

        // .gopclntab header (Go 1.20+, textStart == TEXT_VA)
        const FN_OFF: u64 = 0x60;
        const PCLN_OFF: u64 = 0x100;
        buf[RODATA_OFF..RODATA_OFF + 4].copy_from_slice(&0xffff_fff1u32.to_le_bytes());
        buf[RODATA_OFF + 6] = 1;
        buf[RODATA_OFF + 7] = 8;
        buf[RODATA_OFF + 8..RODATA_OFF + 16].copy_from_slice(&3u64.to_le_bytes());
        buf[RODATA_OFF + 24..RODATA_OFF + 32].copy_from_slice(&TEXT_VA.to_le_bytes());
        buf[RODATA_OFF + 32..RODATA_OFF + 40].copy_from_slice(&FN_OFF.to_le_bytes());
        buf[RODATA_OFF + 64..RODATA_OFF + 72].copy_from_slice(&PCLN_OFF.to_le_bytes());

        let names: [(&[u8], u32, u32); 3] = [
            (b"net/netip.ParseAddrPort\0", PA_ENTRY, IB_ENTRY),
            (b"google3/devtools/ai/sandbox/proxy.isBlockedIP\0", IB_ENTRY, SD_ENTRY),
            (b"google3/devtools/ai/sandbox/proxy.safeDialControl\0", SD_ENTRY, SD_ENTRY + SD_LEN),
        ];
        let functab = RODATA_OFF + PCLN_OFF as usize;
        let mut name_cursor = 0usize;
        for (idx, (name, entry, next_entry)) in names.iter().enumerate() {
            let name_abs = RODATA_OFF + FN_OFF as usize + name_cursor;
            buf[name_abs..name_abs + name.len()].copy_from_slice(name);
            let ftab_entry = functab + idx * 8;
            let func_rel = 32 + idx * 8;
            buf[ftab_entry..ftab_entry + 4].copy_from_slice(&entry.to_le_bytes());
            buf[ftab_entry + 4..ftab_entry + 8].copy_from_slice(&(func_rel as u32).to_le_bytes());
            let fo = functab + func_rel;
            buf[fo..fo + 4].copy_from_slice(&entry.to_le_bytes());
            buf[fo + 4..fo + 8].copy_from_slice(&(name_cursor as u32).to_le_bytes());
            if idx == names.len() - 1 {
                let end_entry = functab + names.len() * 8;
                buf[end_entry..end_entry + 4].copy_from_slice(&next_entry.to_le_bytes());
            }
            name_cursor += name.len();
        }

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
        write_shdr(3, 15, 3, 0, 0, SHSTR_OFF, shstr.len());

        (buf, ib_call_off, ib_off)
    }

    #[test]
    fn end_to_end_safe_dial_loopback_patch_and_idempotency() {
        let (elf, ib_call_off, ib_off) = build_synthetic_elf64_plugin_proxy(true);
        assert_eq!(inspect_safe_dial_loopback(&elf), PluginProxyState::Unpatched);

        let patched = patch_safe_dial_loopback_bytes(&elf).expect("expected loopback patch");
        assert_eq!(
            inspect_safe_dial_loopback(&patched),
            PluginProxyState::Patched
        );
        // Second call is idempotent.
        assert_eq!(patch_safe_dial_loopback_bytes(&patched), None);

        // Verify call site now targets the stub inside `.text` and stub tail-jumps to isBlockedIP.
        let rel = i32::from_le_bytes(patched[ib_call_off + 1..ib_call_off + 5].try_into().unwrap())
            as isize;
        let stub_off = (ib_call_off as isize + 5 + rel) as usize;
        assert!(is_stub_prefix(&patched, stub_off, ib_off));
        let tail_rel = i32::from_le_bytes(patched[stub_off + 24..stub_off + 28].try_into().unwrap())
            as isize;
        assert_eq!((stub_off as isize + 23 + 5 + tail_rel) as usize, ib_off);

        // Corrupt tail-jump target far away from isBlockedIP -> must NOT be reported as Patched.
        let mut bad_tail = patched.clone();
        bad_tail[stub_off + 24..stub_off + 28].copy_from_slice(&0x10_0000i32.to_le_bytes());
        assert_eq!(
            inspect_safe_dial_loopback(&bad_tail),
            PluginProxyState::NotApplicable
        );
    }

    #[test]
    fn missing_code_cave_degrades_consistently_in_inspect_and_patch() {
        let (elf, _, _) = build_synthetic_elf64_plugin_proxy(false);
        assert_eq!(
            inspect_safe_dial_loopback(&elf),
            PluginProxyState::NotApplicable
        );
        assert_eq!(patch_safe_dial_loopback_bytes(&elf), None);
    }

    #[test]
    fn find_text_code_cave_respects_bounds_and_min_len() {
        let mut buf = vec![0u8; 128];
        buf[50..80].fill(0xcc);
        assert_eq!(
            find_text_code_cave(&buf, 0, buf.len(), LOOPBACK_DIAL_STUB_LEN),
            Some(50)
        );
        assert_eq!(find_text_code_cave(&buf, 0, 70, LOOPBACK_DIAL_STUB_LEN), None);
        assert_eq!(find_text_code_cave(&buf, 0, buf.len(), 31), None);
    }

    #[test]
    fn patch_safe_dial_loopback_fails_closed_on_legacy() {
        let legacy = b"not-a-go-binary-without-safedialcontrol";
        assert_eq!(
            inspect_safe_dial_loopback(legacy),
            PluginProxyState::NotApplicable
        );
        assert_eq!(patch_safe_dial_loopback_bytes(legacy), None);
    }
}
