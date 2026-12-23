use std::collections::HashMap;

/// Target Go function suffixes for the free-tier / region eligibility gate.
pub(super) const REGION_FUNC_SUFFIXES: &[&str] = &[
    "authclient.checkFreeTierEligibility",
    "authclient.ValidateAndOnboardAccount",
];

/// Combined function suffixes scanned in a single `.gopclntab` pass for `language_server`.
pub(super) const LANGUAGE_SERVER_FUNC_SUFFIXES: &[&str] = &[
    "authclient.checkFreeTierEligibility",
    "authclient.ValidateAndOnboardAccount",
    "sandbox/proxy.safeDialControl",
    "sandbox/proxy.isBlockedIP",
    "net/netip.ParseAddrPort",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BinaryArch {
    Amd64,
    Arm64,
}

impl BinaryArch {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Amd64 => "amd64",
            Self::Arm64 => "arm64",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BinaryFormat {
    Elf64,
    Pe32Plus,
    MachO,
}

impl BinaryFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Elf64 => "ELF64",
            Self::Pe32Plus => "PE32+",
            Self::MachO => "Mach-O",
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct FuncRange {
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone)]
pub(super) struct BinarySlice {
    pub format: BinaryFormat,
    pub arch: BinaryArch,
    pub text_range: (usize, usize),
    pub funcs: HashMap<String, FuncRange>,
}

struct SectionMapping {
    name: String,
    off: usize,
    size: usize,
    va: u64,
}

struct TextMapping {
    format: BinaryFormat,
    arch: BinaryArch,
    offset: usize,
    size: usize,
    text_off: usize,
    text_size: usize,
    text_va: u64,
    sections: Vec<SectionMapping>,
}

/// Parses ELF64, PE32+, or Mach-O (including Universal2 Fat binaries)
/// and resolves file-offset ranges of target Go functions via `.gopclntab`.
pub(super) fn inspect_binary_slices(
    data: &[u8],
    suffixes: &[&str],
) -> Result<Vec<BinarySlice>, String> {
    if data.len() < 64 {
        return Err(format!("file too small ({} bytes)", data.len()));
    }

    let mappings = resolve_container_slices(data)?;
    let mut slices = Vec::new();

    for m in mappings {
        let Some(slice_end) = m.offset.checked_add(m.size) else {
            continue;
        };
        if slice_end > data.len() || m.offset >= slice_end || m.text_off < m.offset {
            continue;
        }
        let slice_buf = &data[m.offset..slice_end];
        let rel_text_off = m.text_off - m.offset;
        let funcs = scan_gopclntab_in_slice(
            slice_buf,
            rel_text_off,
            m.text_va,
            &m.sections,
            suffixes,
        );

        let mut abs_funcs = HashMap::with_capacity(funcs.len());
        for (k, fn_range) in funcs {
            abs_funcs.insert(
                k,
                FuncRange {
                    start: m.offset + fn_range.start,
                    end: m.offset + fn_range.end,
                },
            );
        }

        let text_end = m.text_off.saturating_add(m.text_size).min(slice_end);
        slices.push(BinarySlice {
            format: m.format,
            arch: m.arch,
            text_range: (m.text_off, text_end),
            funcs: abs_funcs,
        });
    }

    if slices.is_empty() {
        return Err("no supported 64-bit slices found".to_string());
    }
    Ok(slices)
}

fn resolve_container_slices(data: &[u8]) -> Result<Vec<TextMapping>, String> {
    if data.starts_with(b"\x7fELF") {
        return resolve_elf64(data).map(|m| vec![m]);
    }
    if data.len() >= 2 && &data[..2] == b"MZ" {
        return resolve_pe32_plus(data).map(|m| vec![m]);
    }
    if data.len() >= 4 {
        let magic = &data[..4];
        if matches!(
            magic,
            b"\xca\xfe\xba\xbe" | b"\xbe\xba\xfe\xca" | b"\xca\xfe\xba\xbf" | b"\xbf\xba\xfe\xca"
        ) {
            return resolve_macho_fat(data);
        }
        if matches!(magic, b"\xcf\xfa\xed\xfe" | b"\xfe\xed\xfa\xcf") {
            return resolve_macho_thin(data, 0, data.len()).map(|m| vec![m]);
        }
    }
    Err("unsupported binary format (not ELF64, PE32+, or Mach-O)".to_string())
}

fn resolve_elf64(data: &[u8]) -> Result<TextMapping, String> {
    if data.len() < 64 {
        return Err("ELF too short".to_string());
    }
    if data[4] != 2 {
        return Err(format!("unsupported ELF class: {}", data[4]));
    }
    let little = match data[5] {
        1 => true,
        2 => false,
        other => return Err(format!("unsupported ELF endianness: {other}")),
    };
    let machine = read_int(data, 18, 2, little)? as u16;
    let arch = match machine {
        0x3e => BinaryArch::Amd64,
        0xb7 => BinaryArch::Arm64,
        other => return Err(format!("unsupported ELF machine: 0x{other:x}")),
    };

    let shoff = read_int(data, 40, 8, little)? as usize;
    let shentsize = read_int(data, 58, 2, little)? as usize;
    let shnum = read_int(data, 60, 2, little)? as usize;
    let shstrndx = read_int(data, 62, 2, little)? as usize;
    if shentsize < 64 || shnum == 0 || shstrndx >= shnum {
        return Err("ELF section table unavailable".to_string());
    }
    let table_end = shoff
        .checked_add(shnum.checked_mul(shentsize).ok_or("ELF shnum overflow")?)
        .ok_or("ELF shoff overflow")?;
    if table_end > data.len() {
        return Err("ELF section table out of bounds".to_string());
    }

    let str_hdr = shoff + shstrndx * shentsize;
    let str_off = read_int(data, str_hdr + 24, 8, little)? as usize;
    let str_size = read_int(data, str_hdr + 32, 8, little)? as usize;
    let str_end = str_off.checked_add(str_size).ok_or("ELF strtab overflow")?;
    if str_end > data.len() {
        return Err("ELF .shstrtab out of bounds".to_string());
    }

    let mut text_info: Option<(usize, usize, u64)> = None;
    let mut sections = Vec::new();
    for i in 0..shnum {
        let hdr = shoff + i * shentsize;
        let name_off = read_int(data, hdr, 4, little)? as usize;
        if name_off >= str_size {
            continue;
        }
        let name = read_c_string_at(data, str_off + name_off, str_size - name_off);
        let sh_type = read_int(data, hdr + 4, 4, little)?;
        let sh_addr = read_int(data, hdr + 16, 8, little)?;
        let sh_offset = read_int(data, hdr + 24, 8, little)? as usize;
        let sh_size = read_int(data, hdr + 32, 8, little)? as usize;
        if sh_type != 8 /* SHT_NOBITS */ && sh_size > 0 {
            if name == ".text" && text_info.is_none() {
                text_info = Some((sh_offset, sh_size, sh_addr));
            }
            sections.push(SectionMapping {
                name,
                off: sh_offset,
                size: sh_size,
                va: sh_addr,
            });
        }
    }

    if let Some((text_off, text_size, text_va)) = text_info {
        return Ok(TextMapping {
            format: BinaryFormat::Elf64,
            arch,
            offset: 0,
            size: data.len(),
            text_off,
            text_size,
            text_va,
            sections,
        });
    }

    Err("ELF .text section not found".to_string())
}

fn resolve_pe32_plus(data: &[u8]) -> Result<TextMapping, String> {
    let pe = read_u32_le(data, 0x3c)? as usize;
    if data.get(pe..pe + 4) != Some(b"PE\0\0") {
        return Err("invalid PE header".to_string());
    }
    let coff = pe.checked_add(4).ok_or("PE coff overflow")?;
    let machine = read_u16_le(data, coff)?;
    let arch = match machine {
        0x8664 => BinaryArch::Amd64,
        0xaa64 => BinaryArch::Arm64,
        other => return Err(format!("unsupported PE machine: 0x{other:x}")),
    };
    let num_sections = read_u16_le(data, coff + 2)? as usize;
    let opt_size = read_u16_le(data, coff + 16)? as usize;
    let opt_off = pe.checked_add(24).ok_or("PE opt overflow")?;
    if opt_size < 32 || opt_off.saturating_add(opt_size) > data.len() {
        return Err("invalid PE optional header".to_string());
    }
    let magic = read_u16_le(data, opt_off)?;
    let image_base = if magic == 0x20b {
        read_u64_le(data, opt_off + 24)?
    } else {
        return Err(format!("unsupported PE optional magic: 0x{magic:x}"));
    };

    let sec_table = opt_off + opt_size;
    let table_end = sec_table
        .checked_add(num_sections.checked_mul(40).ok_or("PE section overflow")?)
        .ok_or("PE section table overflow")?;
    if table_end > data.len() {
        return Err("PE section table out of bounds".to_string());
    }

    let mut text_info: Option<(usize, usize, u64)> = None;
    let mut sections = Vec::new();
    for i in 0..num_sections {
        let sec = sec_table + i * 40;
        let name_bytes = &data[sec..sec + 8];
        let name_raw = name_bytes.split(|&b| b == 0).next().unwrap_or(&[]);
        let virtual_addr = read_u32_le(data, sec + 12)? as u64;
        let raw_size = read_u32_le(data, sec + 16)? as usize;
        let raw_off = read_u32_le(data, sec + 20)? as usize;
        if raw_size > 0 {
            let va = image_base.saturating_add(virtual_addr);
            if name_raw == b".text" && text_info.is_none() {
                text_info = Some((raw_off, raw_size, va));
            }
            sections.push(SectionMapping {
                name: String::from_utf8_lossy(name_raw).into_owned(),
                off: raw_off,
                size: raw_size,
                va,
            });
        }
    }

    if let Some((text_off, text_size, text_va)) = text_info {
        return Ok(TextMapping {
            format: BinaryFormat::Pe32Plus,
            arch,
            offset: 0,
            size: data.len(),
            text_off,
            text_size,
            text_va,
            sections,
        });
    }

    Err("PE .text section not found".to_string())
}

fn resolve_macho_fat(data: &[u8]) -> Result<Vec<TextMapping>, String> {
    let magic = &data[..4];
    let (little, is_64) = match magic {
        b"\xca\xfe\xba\xbe" => (false, false),
        b"\xbe\xba\xfe\xca" => (true, false),
        b"\xca\xfe\xba\xbf" => (false, true),
        b"\xbf\xba\xfe\xca" => (true, true),
        _ => return Err("not a Mach-O fat binary".to_string()),
    };
    let count = read_int(data, 4, 4, little)? as usize;
    let entry_size = if is_64 { 32 } else { 20 };
    if 8usize.saturating_add(count.saturating_mul(entry_size)) > data.len() {
        return Err("Mach-O fat header out of bounds".to_string());
    }
    let mut out = Vec::new();
    for i in 0..count {
        let entry = 8 + i * entry_size;
        let (offset, size) = if is_64 {
            (
                read_int(data, entry + 8, 8, little)? as usize,
                read_int(data, entry + 16, 8, little)? as usize,
            )
        } else {
            (
                read_int(data, entry + 8, 4, little)? as usize,
                read_int(data, entry + 12, 4, little)? as usize,
            )
        };
        if let Ok(mapping) = resolve_macho_thin(data, offset, size) {
            out.push(mapping);
        }
    }
    if out.is_empty() {
        return Err("no supported 64-bit Mach-O fat slices found".to_string());
    }
    Ok(out)
}

fn resolve_macho_thin(data: &[u8], base: usize, slice_size: usize) -> Result<TextMapping, String> {
    let slice_end = base.checked_add(slice_size).ok_or("Mach-O slice overflow")?;
    if slice_end > data.len() || slice_size < 32 {
        return Err("Mach-O slice out of bounds".to_string());
    }
    let magic = &data[base..base + 4];
    let little = match magic {
        b"\xcf\xfa\xed\xfe" => true,
        b"\xfe\xed\xfa\xcf" => false,
        _ => return Err("unsupported Mach-O magic".to_string()),
    };
    let cpu = read_int(data, base + 4, 4, little)?;
    let arch = match cpu {
        0x0100_0007 => BinaryArch::Amd64,
        0x0100_000c => BinaryArch::Arm64,
        other => return Err(format!("unsupported Mach-O CPU: 0x{other:x}")),
    };
    let ncmds = read_int(data, base + 16, 4, little)? as usize;
    let mut pos = base + 32;
    let mut text_info: Option<(usize, usize, u64)> = None;
    let mut sections = Vec::new();
    for _ in 0..ncmds {
        if pos + 8 > slice_end {
            return Err("Mach-O load command out of bounds".to_string());
        }
        let cmd = read_int(data, pos, 4, little)?;
        let cmdsize = read_int(data, pos + 4, 4, little)? as usize;
        let next_pos = pos.checked_add(cmdsize).ok_or("Mach-O cmdsize overflow")?;
        if cmdsize < 8 || next_pos > slice_end {
            return Err("invalid Mach-O load command".to_string());
        }
        if cmd == 0x19 && cmdsize >= 72 {
            let nsects = read_int(data, pos + 64, 4, little)? as usize;
            let table_end = pos
                .checked_add(72)
                .and_then(|p| p.checked_add(nsects.saturating_mul(80)))
                .ok_or("Mach-O section overflow")?;
            if table_end > next_pos {
                return Err("invalid Mach-O section table".to_string());
            }
            for idx in 0..nsects {
                let sec = pos + 72 + idx * 80;
                let sectname = &data[sec..sec + 16];
                let segname = &data[sec + 16..sec + 32];
                let addr = read_int(data, sec + 32, 8, little)?;
                let sec_size = read_int(data, sec + 40, 8, little)? as usize;
                let offset = read_int(data, sec + 48, 4, little)? as usize;
                if sec_size > 0 {
                    if segname.starts_with(b"__TEXT\0")
                        && sectname.starts_with(b"__text\0")
                        && text_info.is_none()
                    {
                        let text_off = base
                            .checked_add(offset)
                            .ok_or("Mach-O __text offset overflow")?;
                        text_info = Some((text_off, sec_size, addr));
                    }
                    let name_raw = sectname.split(|&b| b == 0).next().unwrap_or(&[]);
                    sections.push(SectionMapping {
                        name: String::from_utf8_lossy(name_raw).into_owned(),
                        off: offset,
                        size: sec_size,
                        va: addr,
                    });
                }
            }
        }
        pos = next_pos;
    }
    if let Some((text_off, text_size, text_va)) = text_info {
        return Ok(TextMapping {
            format: BinaryFormat::MachO,
            arch,
            offset: base,
            size: slice_size,
            text_off,
            text_size,
            text_va,
            sections,
        });
    }
    Err("Mach-O __text section not found".to_string())
}

/// Scans a binary slice for Go 1.18+ (`0xFFFFFFF0`) or Go 1.20+ (`0xFFFFFFF1`)
/// `.gopclntab` headers and extracts `[start, end)` offsets relative to `buf`.
fn scan_gopclntab_in_slice(
    buf: &[u8],
    text_off: usize,
    text_va: u64,
    sections: &[SectionMapping],
    suffixes: &[&str],
) -> HashMap<String, FuncRange> {
    const MAGICS: &[[u8; 6]] = &[
        [0xf1, 0xff, 0xff, 0xff, 0x00, 0x00], // Go 1.20+
        [0xf0, 0xff, 0xff, 0xff, 0x00, 0x00], // Go 1.18+
    ];

    for magic in MAGICS {
        let mut pos = 0usize;
        while pos + 72 <= buf.len() {
            let Some(rel) = buf[pos..].windows(magic.len()).position(|w| w == magic) else {
                break;
            };
            let i = pos + rel;
            pos = i + 4;
            if i + 72 > buf.len() {
                continue;
            }

            let min_lc = buf[i + 6];
            let ptr_size = buf[i + 7];
            if !matches!(min_lc, 1 | 2 | 4) || ptr_size != 8 {
                continue;
            }

            let nfunc = read_u64_le(buf, i + 8).unwrap_or(0);
            let header_text_start = read_u64_le(buf, i + 24).unwrap_or(0);
            let fn_off = read_u64_le(buf, i + 32).unwrap_or(0);
            let pcln_off = read_u64_le(buf, i + 64).unwrap_or(0);

            if !(1..5_000_000).contains(&nfunc) || pcln_off == 0 || fn_off == 0 {
                continue;
            }
            let avail = (buf.len() - i) as u64;
            if pcln_off > avail || fn_off > avail {
                continue;
            }
            let functab = i + pcln_off as usize;
            let fnname = i + fn_off as usize;
            let nfunc_usize = nfunc as usize;
            let Some(functab_end) = nfunc_usize
                .checked_add(1)
                .and_then(|n| n.checked_mul(8))
                .and_then(|bytes| functab.checked_add(bytes))
            else {
                continue;
            };
            if functab_end > buf.len() || fnname >= buf.len() {
                continue;
            }

            // For newer Go binaries (e.g. Go 1.26+), pcHeader.textStart is 0, so resolve via
            // runtime.firstmoduledata in data sections.
            let resolved_text_start = if header_text_start == 0 {
                resolve_first_moduledata_text_start(buf, sections, i, fn_off, pcln_off)
            } else {
                header_text_start
            };
            let mut go_text_off = text_off;
            if resolved_text_start != 0 && text_va != 0 && resolved_text_start != text_va {
                let diff = resolved_text_start as i128 - text_va as i128;
                let candidate = text_off as i128 + diff;
                if candidate >= 0 && candidate < buf.len() as i128 {
                    go_text_off = candidate as usize;
                }
            }

            let mut found = HashMap::new();
            for k in 0..nfunc_usize {
                let entry_off = read_u32_le(buf, functab + k * 8).unwrap_or(0);
                let func_off = read_u32_le(buf, functab + k * 8 + 4).unwrap_or(0);
                let Some(fo) = functab.checked_add(func_off as usize) else {
                    continue;
                };
                if fo.checked_add(8).is_none_or(|end| end > buf.len()) {
                    continue;
                }
                let name_off = read_u32_le(buf, fo + 4).unwrap_or(0) as i32;
                if name_off < 0 {
                    continue;
                }
                let Some(name_start) = fnname.checked_add(name_off as usize) else {
                    continue;
                };
                if name_start >= buf.len() {
                    continue;
                }
                let name_bytes = read_c_bytes_at(buf, name_start, 2048);

                for &suf in suffixes {
                    if found.contains_key(suf) {
                        continue;
                    }
                    if matches_func_suffix(name_bytes, suf.as_bytes()) {
                        let next_entry_off =
                            read_u32_le(buf, functab + (k + 1) * 8).unwrap_or(0);
                        let fn_start = go_text_off.saturating_add(entry_off as usize);
                        let fn_end = go_text_off.saturating_add(next_entry_off as usize);
                        if fn_end > fn_start && fn_end <= buf.len() {
                            found.insert(
                                suf.to_string(),
                                FuncRange {
                                    start: fn_start,
                                    end: fn_end,
                                },
                            );
                        }
                    }
                }
                if found.len() >= suffixes.len() {
                    return found;
                }
            }

            if !found.is_empty() {
                return found;
            }
        }
    }

    HashMap::new()
}

/// Locates `runtime.firstmoduledata` in data sections when `pcHeader.textStart == 0`
/// and returns its `moduledata.text` virtual address.
fn resolve_first_moduledata_text_start(
    buf: &[u8],
    sections: &[SectionMapping],
    pc_header_off: usize,
    fn_off: u64,
    pcln_off: u64,
) -> u64 {
    let mut pc_header_va = 0u64;
    for s in sections {
        let Some(end) = s.off.checked_add(s.size) else {
            continue;
        };
        if pc_header_off >= s.off && pc_header_off < end {
            pc_header_va = s.va.saturating_add((pc_header_off - s.off) as u64);
            break;
        }
    }
    if pc_header_va == 0 {
        return 0;
    }

    const PRIORITIES: &[&[&str]] = &[
        &[".data", "__data"],
        &[".noptrdata", "__noptrdata", ".data.rel.ro", "__const", ".rdata"],
    ];
    for names in PRIORITIES {
        for s in sections {
            if !names.contains(&s.name.as_str()) || s.size < 192 {
                continue;
            }
            let sec_end = s.off.saturating_add(s.size).min(buf.len());
            // Real ELF/PE/Mach-O data sections are pointer-aligned; stepping by 8 from `s.off`
            // also preserves alignment for synthetic section buffers.
            let mut off = s.off;
            while off.saturating_add(192) <= sec_end {
                if read_u64_le(buf, off).ok() == Some(pc_header_va) {
                    let funcname_ptr = read_u64_le(buf, off + 8).unwrap_or(0);
                    let pcln_ptr = read_u64_le(buf, off + 104).unwrap_or(0);
                    let ftab_ptr = read_u64_le(buf, off + 128).unwrap_or(0);
                    if funcname_ptr == pc_header_va.wrapping_add(fn_off)
                        || pcln_ptr == pc_header_va.wrapping_add(pcln_off)
                        || ftab_ptr == pc_header_va.wrapping_add(pcln_off)
                    {
                        let text = read_u64_le(buf, off + 176).unwrap_or(0);
                        let etext = read_u64_le(buf, off + 184).unwrap_or(0);
                        if text != 0 && etext > text {
                            return text;
                        }
                    }
                }
                off += 8;
            }
        }
    }
    0
}

fn read_c_bytes_at(buf: &[u8], start: usize, max_len: usize) -> &[u8] {
    if start >= buf.len() {
        return &[];
    }
    let limit = buf.len().min(start.saturating_add(max_len));
    let slice = &buf[start..limit];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    &slice[..end]
}

fn matches_func_suffix(name: &[u8], suffix: &[u8]) -> bool {
    if name == suffix {
        return true;
    }
    name.len() > suffix.len()
        && name.ends_with(suffix)
        && matches!(name[name.len() - suffix.len() - 1], b'/' | b'.')
}

fn read_c_string_at(buf: &[u8], start: usize, max_len: usize) -> String {
    String::from_utf8_lossy(read_c_bytes_at(buf, start, max_len)).into_owned()
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, String> {
    let b = buf.get(off..off + 2).ok_or("read_u16 out of bounds")?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, String> {
    let b = buf.get(off..off + 4).ok_or("read_u32 out of bounds")?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, String> {
    let b = buf.get(off..off + 8).ok_or("read_u64 out of bounds")?;
    Ok(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn read_int(buf: &[u8], off: usize, size: usize, little: bool) -> Result<u64, String> {
    let end = off.checked_add(size).ok_or("read_int overflow")?;
    let bytes = buf.get(off..end).ok_or("read_int out of bounds")?;
    let mut val = 0u64;
    if little {
        for (i, &b) in bytes.iter().enumerate() {
            val |= u64::from(b) << (8 * i);
        }
    } else {
        for &b in bytes {
            val = (val << 8) | u64::from(b);
        }
    }
    Ok(val)
}
