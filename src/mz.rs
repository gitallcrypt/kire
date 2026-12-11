//! A DOS MZ executable (16-bit real mode) read as a file without code:
//! its header with the relocations, its load module (what DOS loads: the
//! program's code and data, not disassembled), and what follows (a
//! self-extractor's archive), so its bytes, strings and overlay can be
//! looked at and `unpack` reaches an archive after it.

use crate::lx::FilePart;

/// The header's numbers.
pub struct Mz {
    /// Bytes of header (relocations included): where the load module
    /// starts in the file.
    pub header: u64,
    /// Where the load module ends in the file (`e_cp`, `e_cblp`).
    pub load_end: u64,
    /// The entry point, `CS:IP`, relative to the load module.
    pub cs: u16,
    pub ip: u16,
    pub relocs: u16,
}

/// A DOS program and nothing more: `MZ` without a new executable (PE,
/// NE, LE, LX) after it.
pub fn parse(data: &[u8]) -> Option<Mz> {
    let w = |o: usize| data.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    if data.get(0..2) != Some(b"MZ") && data.get(0..2) != Some(b"ZM") {
        return None;
    }
    if crate::model::what_it_is(data) != Some(crate::model::DOS_MZ) {
        return None;
    }
    let cblp = w(2)? as u64;
    let cp = w(4)? as u64;
    let relocs = w(6)?;
    let header = w(8)? as u64 * 16;
    let len = data.len() as u64;
    if cp == 0 || header < 0x1c || header > len {
        return None;
    }
    let mut load_end = cp * 512;
    if cblp != 0 {
        load_end = load_end.checked_sub(512 - cblp.min(511))?;
    }
    let load_end = load_end.clamp(header, len);
    Some(Mz {
        header,
        load_end,
        cs: w(0x16)?,
        ip: w(0x14)?,
        relocs,
    })
}

/// The file's parts (start, end, what, the load module's offset of its
/// first byte), and where what follows the program starts.
pub fn file_layout(data: &[u8]) -> Option<(Vec<FilePart>, u64)> {
    let m = parse(data)?;
    let mut parts = vec![(
        0,
        m.header,
        format!("MZ header ({} relocations)", m.relocs),
        None,
    )];
    if m.load_end > m.header {
        parts.push((
            m.header,
            m.load_end,
            format!(
                "load module (16-bit code and data, entry {:04x}:{:04x})",
                m.cs, m.ip
            ),
            Some(0),
        ));
    }
    let len = data.len() as u64;
    if m.load_end < len {
        parts.push((
            m.load_end,
            len,
            "overlay (past the program: not loaded)".into(),
            None,
        ));
    }
    Some((parts, m.load_end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dos_program_parts() {
        // 2 pages, 0x40 bytes in the last; 4 paragraphs of header; entry
        // 0010:0004; then 16 bytes past the program.
        let mut d = vec![0u8; 512 + 0x40 + 16];
        d[0..2].copy_from_slice(b"MZ");
        d[2..4].copy_from_slice(&0x40u16.to_le_bytes());
        d[4..6].copy_from_slice(&2u16.to_le_bytes());
        d[8..10].copy_from_slice(&4u16.to_le_bytes());
        d[0x14..0x16].copy_from_slice(&4u16.to_le_bytes());
        d[0x16..0x18].copy_from_slice(&0x10u16.to_le_bytes());
        d[0x18..0x1a].copy_from_slice(&0x1cu16.to_le_bytes());
        let (parts, past) = file_layout(&d).unwrap();
        assert_eq!(past, 0x240);
        assert_eq!(parts[1].0, 0x40);
        assert!(parts[1].2.contains("0010:0004"));
        assert_eq!(
            parts[2],
            (
                0x240,
                0x250,
                "overlay (past the program: not loaded)".into(),
                None
            )
        );
        // A PE's stub is not this.
        d[0x18..0x1a].copy_from_slice(&0x40u16.to_le_bytes());
        d[0x3c..0x40].copy_from_slice(&0x100u32.to_le_bytes());
        d[0x100..0x104].copy_from_slice(b"PE\0\0");
        assert!(parse(&d).is_none());
    }
}
