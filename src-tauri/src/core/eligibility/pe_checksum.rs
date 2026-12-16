/// Clears any stale Authenticode Certificate Table entry (`DataDirectory[4]`)
/// and recalculates the standard PE32/PE32+ CheckSum in the Optional Header.
pub(super) fn fixup_pe_checksum(buf: &mut [u8]) {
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

    let opt_size = u16::from_le_bytes([buf[pe_off + 20], buf[pe_off + 21]]) as usize;
    let opt_off = pe_off + 24;
    if opt_size < 68 || opt_off.saturating_add(68) > buf.len() {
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

    if opt_size >= sec_dir_rel + 8 && opt_off.saturating_add(sec_dir_rel + 8) <= buf.len() {
        let sec_dir_off = opt_off + sec_dir_rel;
        buf[sec_dir_off..sec_dir_off + 8].fill(0);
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
