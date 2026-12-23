const IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY: u16 = 0x0080;

/// Clears any stale Authenticode Certificate Table entry (`DataDirectory[4]`),
/// strips the invalidated Authenticode certificate table when located at EOF after all sections,
/// clears `IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY` (`0x0080`) if set, and recalculates the
/// standard PE32/PE32+ CheckSum in the Optional Header.
pub(super) fn fixup_pe_checksum(buf: &mut Vec<u8>) {
    if buf.len() < 0x40 || buf[0] != b'M' || buf[1] != b'Z' {
        return;
    }
    let pe_off = u32::from_le_bytes([buf[0x3c], buf[0x3d], buf[0x3e], buf[0x3f]]) as usize;
    if pe_off == 0 || pe_off.saturating_add(24) > buf.len() {
        return;
    }
    if &buf[pe_off..pe_off + 4] != b"PE\0\0" {
        return;
    }

    let num_sections = u16::from_le_bytes([buf[pe_off + 6], buf[pe_off + 7]]) as usize;
    let opt_size = u16::from_le_bytes([buf[pe_off + 20], buf[pe_off + 21]]) as usize;
    let opt_off = pe_off + 24;
    if opt_size < 72 || opt_off.saturating_add(72) > buf.len() {
        return;
    }

    let magic = u16::from_le_bytes([buf[opt_off], buf[opt_off + 1]]);
    // PE32: DataDirectory starts at opt_off + 96 -> entry 4 at opt_off + 128
    // PE32+: DataDirectory starts at opt_off + 112 -> entry 4 at opt_off + 144
    let sec_dir_rel = match magic {
        0x10b => 128,
        0x20b => 144,
        _ => return,
    };

    // Clear IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY (0x0080) if set.
    let dll_chars_off = opt_off + 70;
    let dll_chars = u16::from_le_bytes([buf[dll_chars_off], buf[dll_chars_off + 1]]);
    if dll_chars & IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY != 0 {
        buf[dll_chars_off..dll_chars_off + 2]
            .copy_from_slice(&(dll_chars & !IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY).to_le_bytes());
    }

    if opt_size >= sec_dir_rel + 8 && opt_off.saturating_add(sec_dir_rel + 8) <= buf.len() {
        let sec_dir_off = opt_off + sec_dir_rel;
        let cert_off = u32::from_le_bytes([
            buf[sec_dir_off],
            buf[sec_dir_off + 1],
            buf[sec_dir_off + 2],
            buf[sec_dir_off + 3],
        ]) as usize;
        let cert_size = u32::from_le_bytes([
            buf[sec_dir_off + 4],
            buf[sec_dir_off + 5],
            buf[sec_dir_off + 6],
            buf[sec_dir_off + 7],
        ]) as usize;

        buf[sec_dir_off..sec_dir_off + 8].fill(0);

        // Strip invalidated Authenticode certificate table only when located at EOF after all sections.
        if cert_off > 0 && cert_size > 0 && cert_off.saturating_add(cert_size) == buf.len() {
            let mut max_section_end = opt_off.saturating_add(opt_size);
            if opt_size > 0 && num_sections > 0 {
                let sec_table_off = opt_off.saturating_add(opt_size);
                max_section_end = max_section_end
                    .max(sec_table_off.saturating_add(num_sections.saturating_mul(40)));
                for i in 0..num_sections {
                    let sh_off = sec_table_off.saturating_add(i.saturating_mul(40));
                    if sh_off.saturating_add(40) > buf.len() {
                        break;
                    }
                    let raw_size = u32::from_le_bytes([
                        buf[sh_off + 16],
                        buf[sh_off + 17],
                        buf[sh_off + 18],
                        buf[sh_off + 19],
                    ]) as usize;
                    let raw_ptr = u32::from_le_bytes([
                        buf[sh_off + 20],
                        buf[sh_off + 21],
                        buf[sh_off + 22],
                        buf[sh_off + 23],
                    ]) as usize;
                    if raw_size > 0 {
                        max_section_end = max_section_end.max(raw_ptr.saturating_add(raw_size));
                    }
                }
            }
            if cert_off >= max_section_end {
                buf.truncate(cert_off);
            }
        }
    }

    // Zero CheckSum field (opt_off + 64) before computing PE checksum.
    let csum_off = opt_off + 64;
    buf[csum_off..csum_off + 4].fill(0);

    let csum = compute_pe_checksum(buf);
    buf[csum_off..csum_off + 4].copy_from_slice(&csum.to_le_bytes());
}

/// Standard Windows `MapFileAndCheckSum` algorithm:
/// 16-bit one's complement sum with carry folding, plus file length.
pub(super) fn compute_pe_checksum(buf: &[u8]) -> u32 {
    let mut sum: u64 = 0;
    let mut chunks = buf.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u64::from(u16::from_le_bytes([chunk[0], chunk[1]]));
        sum = (sum & 0xffff) + (sum >> 16);
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u64::from(rem);
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum = (sum & 0xffff) + (sum >> 16);
    (sum as u32).wrapping_add(buf.len() as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixup_clears_security_directory_and_updates_checksum() {
        let mut pe = vec![0u8; 0x300];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        let opt_size: u16 = 0xf0;
        pe[0x80 + 20..0x80 + 22].copy_from_slice(&opt_size.to_le_bytes());
        let opt_off = 0x80 + 24;
        pe[opt_off..opt_off + 2].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+
        pe[opt_off + 64..opt_off + 68].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        pe[opt_off + 144..opt_off + 152]
            .copy_from_slice(&[0x10, 0x20, 0x30, 0x40, 0x50, 0x00, 0x00, 0x00]);
        pe[0x200] = 0x90;

        fixup_pe_checksum(&mut pe);

        assert_eq!(&pe[opt_off + 144..opt_off + 152], &[0u8; 8]);
        let stored = u32::from_le_bytes(pe[opt_off + 64..opt_off + 68].try_into().unwrap());
        let mut zeroed = pe.clone();
        zeroed[opt_off + 64..opt_off + 68].fill(0);
        assert_eq!(stored, compute_pe_checksum(&zeroed));
        assert_ne!(stored, 0);
    }

    #[test]
    fn fixup_clears_force_integrity_and_strips_eof_authenticode_cert() {
        let mut pe = vec![0u8; 0x380];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x80 + 6..0x80 + 8].copy_from_slice(&1u16.to_le_bytes()); // numSections = 1
        let opt_size: u16 = 0xf0;
        pe[0x80 + 20..0x80 + 22].copy_from_slice(&opt_size.to_le_bytes());
        let opt_off = 0x80 + 24;
        pe[opt_off..opt_off + 2].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+
        pe[opt_off + 70..opt_off + 72]
            .copy_from_slice(&(IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY | 0x0100).to_le_bytes());
        // Security directory points to EOF cert at 0x300..0x380
        pe[opt_off + 144..opt_off + 148].copy_from_slice(&0x300u32.to_le_bytes());
        pe[opt_off + 148..opt_off + 152].copy_from_slice(&0x80u32.to_le_bytes());
        // One section ending at 0x300
        let sec = opt_off + usize::from(opt_size);
        pe[sec..sec + 5].copy_from_slice(b".text");
        pe[sec + 16..sec + 20].copy_from_slice(&0x100u32.to_le_bytes());
        pe[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        pe[0x300..0x380].fill(0xaa);

        fixup_pe_checksum(&mut pe);

        assert_eq!(pe.len(), 0x300);
        let dll_chars = u16::from_le_bytes([pe[opt_off + 70], pe[opt_off + 71]]);
        assert_eq!(dll_chars, 0x0100);
        assert_eq!(&pe[opt_off + 144..opt_off + 152], &[0u8; 8]);
        let stored = u32::from_le_bytes(pe[opt_off + 64..opt_off + 68].try_into().unwrap());
        let mut zeroed = pe.clone();
        zeroed[opt_off + 64..opt_off + 68].fill(0);
        assert_eq!(stored, compute_pe_checksum(&zeroed));
    }

    #[test]
    fn fixup_preserves_non_eof_overlay_after_cert_directory() {
        let mut pe = vec![0u8; 0x3c0];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x80 + 6..0x80 + 8].copy_from_slice(&1u16.to_le_bytes());
        let opt_size: u16 = 0xf0;
        pe[0x80 + 20..0x80 + 22].copy_from_slice(&opt_size.to_le_bytes());
        let opt_off = 0x80 + 24;
        pe[opt_off..opt_off + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        // Cert directory does NOT end at EOF (0x300..0x380 < 0x3c0).
        pe[opt_off + 144..opt_off + 148].copy_from_slice(&0x300u32.to_le_bytes());
        pe[opt_off + 148..opt_off + 152].copy_from_slice(&0x80u32.to_le_bytes());
        let sec = opt_off + usize::from(opt_size);
        pe[sec..sec + 5].copy_from_slice(b".text");
        pe[sec + 16..sec + 20].copy_from_slice(&0x100u32.to_le_bytes());
        pe[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        pe[0x380..0x3c0].fill(0x55);

        fixup_pe_checksum(&mut pe);

        assert_eq!(pe.len(), 0x3c0);
        assert_eq!(&pe[0x380..0x3c0], &[0x55; 0x40]);
        assert_eq!(&pe[opt_off + 144..opt_off + 152], &[0u8; 8]);
        let stored = u32::from_le_bytes(pe[opt_off + 64..opt_off + 68].try_into().unwrap());
        let mut zeroed = pe.clone();
        zeroed[opt_off + 64..opt_off + 68].fill(0);
        assert_eq!(stored, compute_pe_checksum(&zeroed));
    }

    #[test]
    fn fixup_ignores_minimal_synthetic_pe_headers() {
        let mut pe = vec![0u8; 0x220];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x80 + 20..0x80 + 22].copy_from_slice(&0x10u16.to_le_bytes());
        let before = pe.clone();
        fixup_pe_checksum(&mut pe);
        assert_eq!(pe, before);
    }
}
