//! Minimal ZIP / JAR reader for extracting `.class` files and `META-INF/MANIFEST.MF`
//! using `flate2` (supports Stored method 0 and Deflate method 8 via the ZIP central directory).

use std::io::{Read, Write};

/// An extracted entry from a `.jar` archive.
#[derive(Clone, Debug)]
pub struct JarEntry {
    pub path: String,
    pub data: Vec<u8>,
}

/// Parsed `.jar` archive contents.
#[derive(Clone, Debug)]
pub struct JarArchive {
    pub manifest: Option<String>,
    pub classes: Vec<JarEntry>,
}

/// Returns `true` if `data` starts with a ZIP local file header (`PK\x03\x04`).
pub fn is_zip(data: &[u8]) -> bool {
    data.len() >= 22 && data[0..4] == [0x50, 0x4B, 0x03, 0x04]
}

fn u16_le(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}

fn u32_le(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

/// Parse a `.jar` (ZIP) archive and extract all `.class` files (and `META-INF/MANIFEST.MF`).
/// Returns `None` if `data` is not a ZIP archive or contains no `.class` entries.
pub fn extract_jar(data: &[u8]) -> Option<JarArchive> {
    if !is_zip(data) {
        return None;
    }
    // Locate End of Central Directory record (`PK\x05\x06`) scanning backwards from EOF.
    let search_start = data.len().saturating_sub(65536 + 22);
    let mut eocd = None;
    let mut i = data.len().saturating_sub(22);
    loop {
        if data.get(i..i + 4) == Some(&[0x50, 0x4B, 0x05, 0x06]) {
            eocd = Some(i);
            break;
        }
        if i <= search_start {
            break;
        }
        i -= 1;
    }
    let eocd = eocd?;
    let total_entries = u16_le(data, eocd + 10)? as usize;
    let cd_size = u32_le(data, eocd + 12)? as usize;
    let cd_off = u32_le(data, eocd + 16)? as usize;
    if cd_off.checked_add(cd_size)? > data.len() {
        return None;
    }

    let mut manifest = None;
    let mut classes = Vec::new();
    let mut pos = cd_off;
    for _ in 0..total_entries {
        if pos + 46 > cd_off + cd_size {
            break;
        }
        if data.get(pos..pos + 4) != Some(&[0x50, 0x4B, 0x01, 0x02]) {
            break;
        }
        let method = u16_le(data, pos + 10)?;
        let comp_size = u32_le(data, pos + 20)? as usize;
        let name_len = u16_le(data, pos + 28)? as usize;
        let extra_len = u16_le(data, pos + 30)? as usize;
        let comment_len = u16_le(data, pos + 32)? as usize;
        let local_off = u32_le(data, pos + 42)? as usize;
        let name_bytes = data.get(pos + 46..pos + 46 + name_len)?;
        let path = String::from_utf8_lossy(name_bytes).into_owned();
        pos += 46 + name_len + extra_len + comment_len;

        let want_class = path.ends_with(".class") && !path.ends_with('/');
        let want_manifest = path.eq_ignore_ascii_case("META-INF/MANIFEST.MF");
        if !want_class && !want_manifest {
            continue;
        }
        if data.get(local_off..local_off + 4) != Some(&[0x50, 0x4B, 0x03, 0x04]) {
            continue;
        }
        let l_name_len = u16_le(data, local_off + 26)? as usize;
        let l_extra_len = u16_le(data, local_off + 28)? as usize;
        let data_off = local_off + 30 + l_name_len + l_extra_len;
        let comp = data.get(data_off..data_off.checked_add(comp_size)?)?;
        let raw = match method {
            0 => comp.to_vec(),
            8 => {
                let mut dec = flate2::read::DeflateDecoder::new(comp);
                let mut buf = Vec::new();
                if dec.read_to_end(&mut buf).is_err() {
                    continue;
                }
                buf
            }
            _ => continue,
        };
        if want_manifest {
            manifest = Some(String::from_utf8_lossy(&raw).into_owned());
        } else if super::is_class_file(&raw) {
            classes.push(JarEntry { path, data: raw });
        }
    }

    if classes.is_empty() {
        None
    } else {
        Some(JarArchive { manifest, classes })
    }
}

/// Write a standard ZIP archive (Deflate-compressed, with CRC32) from `(path, bytes)` entries.
pub fn write_zip(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    let mut count = 0u16;

    for (path, raw) in entries {
        let norm_path = path.replace('\\', "/");
        let name_bytes = norm_path.as_bytes();
        let local_off = out.len() as u32;

        let mut crc = flate2::Crc::new();
        crc.update(raw);
        let crc32 = crc.sum();

        let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        let (method, payload) = if enc.write_all(raw).is_ok()
            && let Ok(comp) = enc.finish()
            && comp.len() < raw.len()
        {
            (8u16, comp)
        } else {
            (0u16, raw.clone())
        };

        let comp_len = payload.len() as u32;
        let uncomp_len = raw.len() as u32;
        let name_len = name_bytes.len() as u16;

        // Local file header (`PK\x03\x04`)
        out.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc32.to_le_bytes());
        out.extend_from_slice(&comp_len.to_le_bytes());
        out.extend_from_slice(&uncomp_len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&payload);

        // Central directory header (`PK\x01\x02`)
        central.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central.extend_from_slice(&0u16.to_le_bytes()); // flags
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc32.to_le_bytes());
        central.extend_from_slice(&comp_len.to_le_bytes());
        central.extend_from_slice(&uncomp_len.to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central.extend_from_slice(&0u16.to_le_bytes()); // disk number
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central.extend_from_slice(&local_off.to_le_bytes());
        central.extend_from_slice(name_bytes);

        count = count.saturating_add(1);
    }

    let cd_off = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);

    // End of Central Directory record (`PK\x05\x06`)
    out.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    out
}

/// Extract the source `.jar` name from a carved path like `.../demo.jar.extracted/demo/Item.class`.
pub fn jar_name_from_path(path: &str) -> Option<String> {
    let norm = path.replace('\\', "/");
    for seg in norm.split('/') {
        if let Some(jar) = seg.strip_suffix(".extracted")
            && jar.ends_with(".jar")
        {
            return Some(jar.to_string());
        }
    }
    None
}
