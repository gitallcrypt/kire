//! Vendor router firmware container parsers:
//! - Netgear `CHK` (`*#$^` / `0x2A23245E`)
//! - D-Link `SEAMA` (`0x5EA3A417`)
//! - Broadcom `CFE` tag (`6` + `"Broadcom Corporatio"` at offset `0x04`)
//! - TP-Link v1/v2/v3 headers and SafeLoader (`SPMH` / `partition-table`)

/// Netgear CHK magic (`*#$^`, `0x2A23245E`).
pub const NETGEAR_CHK_MAGIC: [u8; 4] = *b"*#$^";
/// D-Link SEAMA magic (`0x5EA3A417`, big-endian).
pub const SEAMA_MAGIC: [u8; 4] = [0x5e, 0xa3, 0xa4, 0x17];
/// Broadcom CFE tag signature at offset `0x04`.
pub const BROADCOM_CFE_SIG: &[u8; 19] = b"Broadcom Corporatio";

fn be32(b: &[u8], off: usize) -> Option<u32> {
    let arr: [u8; 4] = b.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(arr))
}

fn cstr_trimmed(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).trim().to_string()
}

/// Parsed Netgear `CHK` firmware header.
#[derive(Debug, Clone)]
pub struct NetgearChk {
    pub header_len: usize,
    pub kernel_len: usize,
    pub rootfs_len: usize,
    pub board_id: String,
}

impl NetgearChk {
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < 40 || data[0..4] != NETGEAR_CHK_MAGIC {
            return None;
        }
        let header_len = be32(data, 4)? as usize;
        let kernel_len = be32(data, 20)? as usize;
        let rootfs_len = be32(data, 24)? as usize;
        if header_len < 40 || header_len > data.len() || header_len > 4096 {
            return None;
        }
        let board_id = cstr_trimmed(&data[40..header_len]);
        if kernel_len == 0 && rootfs_len == 0 {
            return None;
        }
        Some(Self {
            header_len,
            kernel_len,
            rootfs_len,
            board_id,
        })
    }

    pub fn extract(&self, data: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        let k_start = self.header_len;
        let k_end = k_start.saturating_add(self.kernel_len).min(data.len());
        if self.kernel_len > 0 && k_end > k_start {
            out.push(("kernel.bin".to_string(), data[k_start..k_end].to_vec()));
        }
        let r_start = k_end;
        let r_end = r_start.saturating_add(self.rootfs_len).min(data.len());
        if self.rootfs_len > 0 && r_end > r_start {
            out.push(("rootfs.bin".to_string(), data[r_start..r_end].to_vec()));
        } else if out.is_empty() && self.header_len < data.len() {
            out.push(("payload.bin".to_string(), data[self.header_len..].to_vec()));
        }
        out
    }
}

/// Parsed D-Link `SEAMA` firmware container.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct DlinkSeama {
    pub meta_size: usize,
    pub image_size: usize,
    pub meta_tags: Vec<String>,
    pub payload_offset: usize,
}

impl DlinkSeama {
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < 28 || data[0..4] != SEAMA_MAGIC {
            return None;
        }
        let meta_size = u16::from_be_bytes([data[6], data[7]]) as usize;
        let image_size = be32(data, 8)? as usize;
        // Standard SEAMA entity header: 12 bytes + 16-byte MD5 = 28 bytes, then meta_size bytes
        let payload_offset = 28usize.checked_add(meta_size)?;
        let payload_end = payload_offset.checked_add(image_size)?;
        if image_size == 0 || payload_end > data.len() {
            return None;
        }
        let meta_bytes = &data[28..payload_offset];
        let meta_tags: Vec<String> = meta_bytes
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect();
        Some(Self {
            meta_size,
            image_size,
            meta_tags,
            payload_offset,
        })
    }

    pub fn extract(&self, data: &[u8]) -> Vec<(String, Vec<u8>)> {
        let end = self.payload_offset.saturating_add(self.image_size).min(data.len());
        if self.payload_offset >= end {
            return Vec::new();
        }
        vec![("seama_payload.bin".to_string(), data[self.payload_offset..end].to_vec())]
    }
}

/// Parsed Broadcom `CFE` 256-byte `bcm_tag` header.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct BroadcomCfeTag {
    pub tag_version: String,
    pub board_id: String,
    pub chip_id: String,
    pub rootfs_len: usize,
    pub kernel_len: usize,
}

impl BroadcomCfeTag {
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < 256 || &data[4..23] != BROADCOM_CFE_SIG {
            return None;
        }
        let tag_version = cstr_trimmed(&data[0..4]);
        let chip_id = cstr_trimmed(&data[38..44]);
        let board_id = cstr_trimmed(&data[44..60]);
        let parse_dec = |slice: &[u8]| -> usize {
            cstr_trimmed(slice).parse::<usize>().unwrap_or(0)
        };
        // Standard bcm_tag offsets:
        // 0x5c..0x66 (10): rootfs_len (ASCII decimal)
        // 0x70..0x7a (10): kernel_len (ASCII decimal)
        let rootfs_len = parse_dec(&data[0x5c..0x66]);
        let kernel_len = parse_dec(&data[0x70..0x7a]);
        Some(Self {
            tag_version,
            board_id,
            chip_id,
            rootfs_len,
            kernel_len,
        })
    }

    pub fn extract(&self, data: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        let mut pos = 256usize;
        if self.rootfs_len > 0
            && let Some(end) = pos.checked_add(self.rootfs_len)
            && end <= data.len()
        {
            out.push(("rootfs.bin".to_string(), data[pos..end].to_vec()));
            pos = end;
        }
        if self.kernel_len > 0
            && let Some(end) = pos.checked_add(self.kernel_len)
            && end <= data.len()
        {
            out.push(("kernel.bin".to_string(), data[pos..end].to_vec()));
        }
        out
    }
}

/// Parsed TP-Link legacy v1/v2/v3 firmware header (512 bytes).
#[derive(Debug, Clone)]
pub struct TpLinkHeader {
    pub version: u32,
    pub vendor: String,
    pub fw_version: String,
    pub kernel_offset: usize,
    pub kernel_len: usize,
    pub rootfs_offset: usize,
    pub rootfs_len: usize,
}

impl TpLinkHeader {
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < 512 {
            return None;
        }
        let ver = be32(data, 0)?;
        if !matches!(ver, 0x0100_0000 | 0x0200_0000 | 0x0300_0000) {
            return None;
        }
        let vendor = cstr_trimmed(&data[4..28]);
        let fw_version = cstr_trimmed(&data[28..64]);
        if !vendor.to_ascii_uppercase().contains("TP-LINK")
            && !vendor.to_ascii_uppercase().contains("OPENWRT")
            && !vendor.to_ascii_uppercase().contains("LEDE")
        {
            return None;
        }
        let kernel_offset = be32(data, 0x7c)? as usize;
        let kernel_len = be32(data, 0x80)? as usize;
        let rootfs_offset = be32(data, 0x84)? as usize;
        let rootfs_len = be32(data, 0x88)? as usize;
        if kernel_len == 0 && rootfs_len == 0 {
            return None;
        }
        Some(Self {
            version: ver >> 24,
            vendor,
            fw_version,
            kernel_offset,
            kernel_len,
            rootfs_offset,
            rootfs_len,
        })
    }

    pub fn extract(&self, data: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        if self.kernel_len > 0
            && let Some(end) = self.kernel_offset.checked_add(self.kernel_len)
            && end <= data.len()
        {
            out.push((
                "kernel.bin".to_string(),
                data[self.kernel_offset..end].to_vec(),
            ));
        }
        if self.rootfs_len > 0
            && let Some(end) = self.rootfs_offset.checked_add(self.rootfs_len)
            && end <= data.len()
        {
            out.push((
                "rootfs.bin".to_string(),
                data[self.rootfs_offset..end].to_vec(),
            ));
        }
        out
    }
}
