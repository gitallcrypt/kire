//! Embedded ARM / MIPS router firmware containers, pure-Rust LZMA1 decoder,
//! SquashFS v4 extractor, and ARM Cortex-M vector table detection.

pub mod fit;
pub mod fs;
pub mod lzma;
pub mod rtos;
pub mod squashfs;
pub mod ubi;
pub mod vendor;

use crate::util::left_out;
use crate::util::limits::{TRX_PART, UIMAGE_PAYLOAD};
use std::io::Read;

/// U-Boot legacy `uImage` magic (big-endian `0x27051956`).
pub const UIMAGE_MAGIC: [u8; 4] = [0x27, 0x05, 0x19, 0x56];
/// Broadcom `TRX` magic (`"HDR0"`).
pub const TRX_MAGIC: [u8; 4] = *b"HDR0";
/// SquashFS v4 little-endian magic (`"hsqs"`).
pub const SQUASHFS_LE_MAGIC: [u8; 4] = *b"hsqs";

#[derive(Debug, Clone)]
pub struct UImageHeader {
    pub data_size: u32,
    pub load_addr: u32,
    pub entry_point: u32,
    pub arch: u8,
    pub comp: u8,
    pub name: String,
}

impl UImageHeader {
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < 64 || data[..4] != UIMAGE_MAGIC {
            return None;
        }
        let data_size = u32::from_be_bytes(data[12..16].try_into().ok()?);
        let load_addr = u32::from_be_bytes(data[16..20].try_into().ok()?);
        let entry_point = u32::from_be_bytes(data[20..24].try_into().ok()?);
        let arch = data[29];
        let comp = data[31];
        let name_end = data[32..64].iter().position(|&b| b == 0).unwrap_or(32);
        let name = String::from_utf8_lossy(&data[32..32 + name_end]).trim().to_string();
        if data_size == 0 || (data_size as usize) > data.len().saturating_sub(64) {
            // Still allow truncated images if reasonable, but reject bogus sizes > 512 MiB
            if data_size > 512 * 1024 * 1024 {
                return None;
            }
        }
        Some(Self {
            data_size,
            load_addr,
            entry_point,
            arch,
            comp,
            name,
        })
    }

    pub fn arch_name(&self) -> &'static str {
        match self.arch {
            2 => "arm",
            3 => "x86",
            5 => "mips",
            6 => "mips64",
            7 => "powerpc",
            22 => "aarch64",
            26 => "riscv",
            _ => "unknown",
        }
    }

    pub fn comp_name(&self) -> &'static str {
        match self.comp {
            0 => "none",
            1 => "gzip",
            2 => "bzip2",
            3 => "lzma",
            4 => "lzo",
            5 => "lz4",
            6 => "zstd",
            _ => "unknown",
        }
    }

    pub fn describe(&self) -> String {
        format!(
            "U-Boot uImage \"{}\" (arch={}, comp={}, load={:#x}, entry={:#x}, {} bytes)",
            self.name,
            self.arch_name(),
            self.comp_name(),
            self.load_addr,
            self.entry_point,
            self.data_size
        )
    }

    /// Extract (and decompress if gzip/lzma) the payload following the 64-byte header.
    pub fn extract_payload(&self, data: &[u8]) -> Result<Vec<u8>, String> {
        let end = (64 + self.data_size as usize).min(data.len());
        if end <= 64 {
            return Err("uImage payload is empty".into());
        }
        let raw = &data[64..end];
        let most = UIMAGE_PAYLOAD.bytes();
        match self.comp {
            0 => Ok(raw.to_vec()),
            1 => {
                let dec = flate2::read::GzDecoder::new(raw);
                let mut out = Vec::new();
                dec.take(most as u64 + 1)
                    .read_to_end(&mut out)
                    .map_err(|e| format!("uImage gzip error: {e}"))?;
                // (Not the first of it as if it were all.)
                if out.len() > most {
                    return Err(format!("uImage payload is {}", UIMAGE_PAYLOAD.over()));
                }
                Ok(out)
            }
            3 => lzma::decompress_lzma_alone(raw, most).map_err(|e| UIMAGE_PAYLOAD.named(e)),
            _ => Ok(raw.to_vec()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct TrxHeader {
    pub total_len: u32,
    pub version: u16,
    pub offsets: Vec<u32>,
}

impl TrxHeader {
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < 28 || data[..4] != TRX_MAGIC {
            return None;
        }
        let total_len = u32::from_le_bytes(data[4..8].try_into().ok()?);
        let version = u16::from_le_bytes(data[14..16].try_into().ok()?);
        if total_len < 28 || (version != 1 && version != 2) {
            return None;
        }
        let mut offsets = Vec::new();
        for i in 0..3 {
            let off = u32::from_le_bytes(data[16 + i * 4..20 + i * 4].try_into().ok()?);
            if off >= 28 && (off as usize) < data.len() {
                offsets.push(off);
            }
        }
        if offsets.is_empty() {
            return None;
        }
        Some(Self {
            total_len,
            version,
            offsets,
        })
    }

    pub fn describe(&self) -> String {
        format!(
            "Broadcom TRX v{} ({} bytes, {} partition(s))",
            self.version,
            self.total_len,
            self.offsets.len()
        )
    }
}

#[derive(Debug, Clone)]
pub struct CortexMVectors {
    pub initial_sp: u32,
    pub reset_handler: u32,
    /// Named exception / IRQ handlers discovered in the vector table
    /// (addresses keep the Thumb bit 0 set for ELF `.symtab` `STT_FUNC`).
    pub handlers: Vec<(String, u64)>,
}

/// Heuristic check for an ARM Cortex-M vector table at offset 0 of a raw blob:
/// `[initial_sp (in SRAM 0x1000_0000..0x3000_0000), reset_handler (Thumb bit 0 set), ...]`.
pub fn detect_cortex_m_vectors(data: &[u8]) -> Option<CortexMVectors> {
    if data.len() < 16 {
        return None;
    }
    let sp = u32::from_le_bytes(data[0..4].try_into().ok()?);
    let reset = u32::from_le_bytes(data[4..8].try_into().ok()?);
    let nmi = u32::from_le_bytes(data[8..12].try_into().ok()?);
    let hf = u32::from_le_bytes(data[12..16].try_into().ok()?);

    // Initial SP must be 4-byte aligned in typical Cortex-M SRAM (0x1000_0000..0x3000_0000)
    if sp & 3 != 0 || !(0x1000_0000..0x3000_0000).contains(&sp) {
        return None;
    }
    // Reset, NMI, and HardFault handlers must have the Thumb bit (bit 0) set and be non-zero
    if (reset & 1) == 0 || (nmi & 1) == 0 || (hf & 1) == 0 {
        return None;
    }
    // Vectors should point to the same flash region (top 8 bits match)
    let flash_hi = reset >> 24;
    if (nmi >> 24) != flash_hi || (hf >> 24) != flash_hi {
        return None;
    }

    const CORE_NAMES: &[&str] = &[
        "",
        "Reset_Handler",
        "NMI_Handler",
        "HardFault_Handler",
        "MemManage_Handler",
        "BusFault_Handler",
        "UsageFault_Handler",
        "",
        "",
        "",
        "",
        "SVC_Handler",
        "DebugMon_Handler",
        "",
        "PendSV_Handler",
        "SysTick_Handler",
    ];
    let mut handlers: Vec<(String, u64)> = Vec::new();
    let mut seen_addrs = std::collections::HashSet::new();
    let max_entries = (data.len() / 4).min(64);
    for idx in 1..max_entries {
        let v = u32::from_le_bytes(data[idx * 4..idx * 4 + 4].try_into().ok()?);
        if v == 0 || (v & 1) == 0 || (v >> 24) != flash_hi {
            continue;
        }
        let name = if idx < CORE_NAMES.len() && !CORE_NAMES[idx].is_empty() {
            CORE_NAMES[idx].to_string()
        } else if idx >= 16 {
            format!("IRQ{}_Handler", idx - 16)
        } else {
            continue;
        };
        if seen_addrs.insert(v) {
            handlers.push((name, v as u64));
        }
    }

    Some(CortexMVectors {
        initial_sp: sp,
        reset_handler: reset & !1,
        handlers,
    })
}

/// Result of unpacking a firmware container (`uImage`, `TRX`, or `SquashFS`).
pub struct FirmwareExtracted {
    pub summary: String,
    pub files: Vec<(String, Vec<u8>)>,
}

/// Attempt to extract files from a firmware container (`uImage`, `TRX`, or
/// `SquashFS` v4) at offset 0 or embedded inside a raw firmware image. What
/// is left out is said in the summary, or in the error.
pub fn extract_firmware(data: &[u8]) -> Option<Result<FirmwareExtracted, String>> {
    let (r, left) = crate::util::left_out::during(|| extract_container(data));
    let Some(left) = left else { return r };
    Some(match r? {
        Ok(mut x) => {
            x.summary.push_str(&format!("; {left}"));
            Ok(x)
        }
        Err(e) => Err(format!("{e}; {left}")),
    })
}

fn extract_container(data: &[u8]) -> Option<Result<FirmwareExtracted, String>> {
    // 1. Standalone U-Boot uImage
    if let Some(hdr) = UImageHeader::parse(data) {
        return Some(hdr.extract_payload(data).map(|payload| {
            let safe = if hdr.name.is_empty() {
                "uimage_payload".to_string()
            } else {
                hdr.name
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' { c } else { '_' })
                    .collect()
            };
            let mut files = vec![(format!("{safe}.bin"), payload)];
            // Also check if a SquashFS rootfs follows the uImage payload
            let after = 64 + hdr.data_size as usize;
            if after + 96 <= data.len()
                && let Some(sq_off) = find_magic(&data[after..], &SQUASHFS_LE_MAGIC)
                && let Ok((_, sq_files)) = squashfs::extract_all(&data[after + sq_off..])
            {
                for f in sq_files {
                    files.push((format!("rootfs/{}", f.path), f.data));
                }
            }
            FirmwareExtracted {
                summary: hdr.describe(),
                files,
            }
        }));
    }

    // 2. Broadcom TRX
    if let Some(trx) = TrxHeader::parse(data) {
        let mut files = Vec::new();
        for (i, &off) in trx.offsets.iter().enumerate() {
            let start = off as usize;
            let end = trx
                .offsets
                .get(i + 1)
                .map(|&n| (n as usize).min(data.len()))
                .unwrap_or_else(|| (trx.total_len as usize).min(data.len()));
            if end <= start {
                continue;
            }
            let slice = &data[start..end];
            if slice.starts_with(&SQUASHFS_LE_MAGIC)
                && let Ok((_, sq_files)) = squashfs::extract_all(slice)
            {
                for f in sq_files {
                    files.push((format!("rootfs/{}", f.path), f.data));
                }
                continue;
            }
            // Try LZMA decompression if partition looks like LZMA alone
            if slice.len() >= 13
                && slice[0] == 0x5d
                && let Some(dec) = lzma::decompress_lzma_alone(slice, TRX_PART.bytes())
                    .inspect_err(|e| {
                        if e.contains(" cap ") {
                            left_out::note(&format!("trx_part{i}, decompressed"), &TRX_PART.over());
                        }
                    })
                    .ok()
            {
                files.push((format!("trx_part{i}.unpacked.bin"), dec));
            } else {
                files.push((format!("trx_part{i}.bin"), slice.to_vec()));
            }
        }
        return Some(Ok(FirmwareExtracted {
            summary: trx.describe(),
            files,
        }));
    }

    // 2b. U-Boot FIT (Flattened Image Tree, `0xD00DFEED`)
    if let Some(fit_arc) = fit::parse_fit(data) {
        let mut files = Vec::new();
        for img in &fit_arc.images {
            let safe: String = img
                .name
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' { c } else { '_' })
                .collect();
            if img.data.starts_with(&SQUASHFS_LE_MAGIC)
                && let Ok((_, sq_files)) = squashfs::extract_all(&img.data)
            {
                for f in sq_files {
                    files.push((format!("{safe}/{}", f.path), f.data));
                }
            } else if let Ok(cpio_files) = fs::extract_cpio_newc(&img.data) {
                for (p, b) in cpio_files {
                    files.push((format!("{safe}/{p}"), b));
                }
            } else {
                let ext = match img.kind.as_str() {
                    "flat_dt" => "dtb",
                    _ => "bin",
                };
                files.push((format!("{safe}.{ext}"), img.data.clone()));
            }
        }
        let names: Vec<&str> = fit_arc.images.iter().map(|i| i.name.as_str()).collect();
        return Some(Ok(FirmwareExtracted {
            summary: format!(
                "U-Boot FIT image{} ({} image(s): {})",
                if fit_arc.description.is_empty() {
                    String::new()
                } else {
                    format!(" \"{}\"", fit_arc.description)
                },
                fit_arc.images.len(),
                names.join(", ")
            ),
            files,
        }));
    }

    // 2c. Vendor headers: Netgear CHK, D-Link SEAMA, TP-Link v1/v2/v3, Broadcom CFE
    if let Some(chk) = vendor::NetgearChk::parse(data) {
        let files = expand_vendor_parts(chk.extract(data));
        return Some(Ok(FirmwareExtracted {
            summary: format!(
                "Netgear CHK firmware (board={}, kernel={} bytes, rootfs={} bytes)",
                chk.board_id, chk.kernel_len, chk.rootfs_len
            ),
            files,
        }));
    }
    if let Some(seama) = vendor::DlinkSeama::parse(data) {
        let files = expand_vendor_parts(seama.extract(data));
        return Some(Ok(FirmwareExtracted {
            summary: format!(
                "D-Link SEAMA firmware ({} bytes, meta: {})",
                seama.image_size,
                seama.meta_tags.join(", ")
            ),
            files,
        }));
    }
    if let Some(tp) = vendor::TpLinkHeader::parse(data) {
        let files = expand_vendor_parts(tp.extract(data));
        return Some(Ok(FirmwareExtracted {
            summary: format!(
                "TP-Link v{} firmware ({} {}, kernel={} bytes, rootfs={} bytes)",
                tp.version, tp.vendor, tp.fw_version, tp.kernel_len, tp.rootfs_len
            ),
            files,
        }));
    }
    if let Some(cfe) = vendor::BroadcomCfeTag::parse(data) {
        let parts = cfe.extract(data);
        if !parts.is_empty() {
            let files = expand_vendor_parts(parts);
            return Some(Ok(FirmwareExtracted {
                summary: format!(
                    "Broadcom CFE firmware (board={}, chip={}, rootfs={} bytes, kernel={} bytes)",
                    cfe.board_id, cfe.chip_id, cfe.rootfs_len, cfe.kernel_len
                ),
                files,
            }));
        }
    }

    // 3. Standalone SquashFS v4
    if data.starts_with(&SQUASHFS_LE_MAGIC) {
        return Some(squashfs::extract_all(data).map(|(sup, sq_files)| FirmwareExtracted {
            summary: format!(
                "SquashFS v4 ({}, {} inodes, {} files extracted)",
                sup.compression_name(),
                sup.inodes,
                sq_files.len()
            ),
            files: sq_files.into_iter().map(|f| (f.path, f.data)).collect(),
        }));
    }

    // 3b. Standalone CPIO newc (initramfs) or JFFS2
    if data.len() >= 110
        && (&data[0..6] == fs::CPIO_NEWC_MAGIC || &data[0..6] == fs::CPIO_CRC_MAGIC)
    {
        return Some(fs::extract_cpio_newc(data).map(|files| FirmwareExtracted {
            summary: format!("CPIO newc initramfs ({} files extracted)", files.len()),
            files,
        }));
    }
    if fs::detect_jffs2(data).is_some() {
        return Some(fs::extract_jffs2(data).map(|(be, files)| FirmwareExtracted {
            summary: format!(
                "JFFS2 filesystem ({}-endian, {} files extracted)",
                if be { "big" } else { "little" },
                files.len()
            ),
            files,
        }));
    }

    // 4. Embedded SquashFS v4 inside a vendor/CFE firmware image (e.g. OpenWrt CFE)
    if let Some(sq_off) = find_magic(data, &SQUASHFS_LE_MAGIC)
        && sq_off > 0
        && squashfs::SquashSuper::parse(&data[sq_off..]).is_ok()
    {
        return Some(
            squashfs::extract_all(&data[sq_off..]).map(|(sup, sq_files)| FirmwareExtracted {
                summary: format!(
                    "embedded SquashFS v4 at 0x{sq_off:x} ({}, {} inodes, {} files extracted)",
                    sup.compression_name(),
                    sup.inodes,
                    sq_files.len()
                ),
                files: sq_files
                    .into_iter()
                    .map(|f| (format!("rootfs/{}", f.path), f.data))
                    .collect(),
            }),
        );
    }

    // 5. Standalone or embedded UBI (`UBI#`) NAND image
    if let Some(ubi_off) = find_magic(data, &ubi::UBI_EC_MAGIC)
        && ubi::inspect(&data[ubi_off..]).is_some()
    {
        return Some(ubi::extract_volumes(&data[ubi_off..]).map(|(info, vols)| {
            let mut files = Vec::new();
            for v in vols {
                let safe: String = v
                    .name
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
                    .collect();
                if v.data.starts_with(&SQUASHFS_LE_MAGIC)
                    && let Ok((_, sq_files)) = squashfs::extract_all(&v.data)
                {
                    for f in sq_files {
                        files.push((format!("{safe}/{}", f.path), f.data));
                    }
                } else {
                    let ext = if v.data.starts_with(b"\x31\x18\x10\x06") {
                        "ubifs"
                    } else {
                        "bin"
                    };
                    files.push((format!("{safe}.{ext}"), v.data));
                }
            }
            FirmwareExtracted {
                summary: format!(
                    "UBI image at 0x{ubi_off:x} ({} PEBs, PEB={} KiB, volumes: {})",
                    info.peb_count,
                    info.peb_size / 1024,
                    info.volume_names.join(", ")
                ),
                files,
            }
        }));
    }

    None
}

fn expand_vendor_parts(parts: Vec<(String, Vec<u8>)>) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for (name, bytes) in parts {
        if bytes.starts_with(&SQUASHFS_LE_MAGIC)
            && let Ok((_, sq_files)) = squashfs::extract_all(&bytes)
        {
            for f in sq_files {
                out.push((format!("rootfs/{}", f.path), f.data));
            }
            continue;
        }
        if fs::detect_jffs2(&bytes).is_some()
            && let Ok((_, jfiles)) = fs::extract_jffs2(&bytes)
        {
            for (p, b) in jfiles {
                out.push((format!("rootfs/{p}"), b));
            }
            continue;
        }
        if bytes.len() >= 110
            && (&bytes[0..6] == fs::CPIO_NEWC_MAGIC || &bytes[0..6] == fs::CPIO_CRC_MAGIC)
            && let Ok(cfiles) = fs::extract_cpio_newc(&bytes)
        {
            for (p, b) in cfiles {
                out.push((format!("initramfs/{p}"), b));
            }
            continue;
        }
        out.push((name, bytes));
    }
    out
}

fn find_magic(haystack: &[u8], needle: &[u8; 4]) -> Option<usize> {
    haystack.windows(4).position(|w| w == needle)
}

/// Target architecture + endianness for wrapping raw firmware blobs as ELF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawArchSpec {
    pub arch: crate::model::Arch,
    pub big_endian: bool,
    pub name: &'static str,
}

pub fn parse_raw_arch(s: &str) -> Result<RawArchSpec, String> {
    use crate::model::Arch;
    match s.trim().to_ascii_lowercase().as_str() {
        "x86_64" | "x86-64" | "x64" | "amd64" | "i386:x86-64" => Ok(RawArchSpec {
            arch: Arch::X86_64,
            big_endian: false,
            name: "x86_64",
        }),
        "x86" | "i386" | "i686" => Ok(RawArchSpec {
            arch: Arch::X86,
            big_endian: false,
            name: "x86",
        }),
        "aarch64" | "arm64" => Ok(RawArchSpec {
            arch: Arch::Aarch64,
            big_endian: false,
            name: "aarch64",
        }),
        "arm" | "armel" | "armv7" | "thumb" | "cortex-m" => Ok(RawArchSpec {
            arch: Arch::Arm,
            big_endian: false,
            name: "arm",
        }),
        "armeb" | "armbe" => Ok(RawArchSpec {
            arch: Arch::Arm,
            big_endian: true,
            name: "armeb",
        }),
        "mips" | "mipsel" | "mips32" | "mips:isa32r2" => Ok(RawArchSpec {
            arch: Arch::Mips,
            big_endian: false,
            name: "mipsel",
        }),
        "mipsbe" | "mipseb" => Ok(RawArchSpec {
            arch: Arch::Mips,
            big_endian: true,
            name: "mipsbe",
        }),
        "rv32" | "riscv32" | "riscv:rv32" => Ok(RawArchSpec {
            arch: Arch::RiscV32,
            big_endian: false,
            name: "riscv32",
        }),
        "rv64" | "riscv64" | "riscv:rv64" | "riscv" => Ok(RawArchSpec {
            arch: Arch::RiscV64,
            big_endian: false,
            name: "riscv64",
        }),
        other => Err(format!(
            "unknown raw architecture `{other}` (expected x86_64, x86, aarch64, arm, armeb, mips, mipsbe, rv32, rv64)"
        )),
    }
}

/// Wrap raw firmware machine code into a minimal valid ELF32 or ELF64 file at
/// `base` with entry `entry` and optional `.symtab` symbols so every Kire
/// subsystem (disasm, functions, decompile, run, serve, MCP) handles it natively.
pub fn wrap_raw_as_elf(
    code: &[u8],
    spec: RawArchSpec,
    base: u64,
    entry: u64,
    symbols: &[(&str, u64)],
) -> Vec<u8> {
    use crate::model::Arch;
    let is_64 = matches!(spec.arch, Arch::X86_64 | Arch::Aarch64 | Arch::RiscV64);
    let be = spec.big_endian;

    let e_machine: u16 = match spec.arch {
        Arch::X86 => 3,       // EM_386
        Arch::Mips => 8,      // EM_MIPS
        Arch::Arm => 40,      // EM_ARM
        Arch::X86_64 => 62,   // EM_X86_64
        Arch::Aarch64 => 183, // EM_AARCH64
        Arch::RiscV32 | Arch::RiscV64 => 243, // EM_RISCV
        _ => 0,
    };
    let e_flags: u32 = match spec.arch {
        Arch::Mips => 0x7000_0001, // EF_MIPS_ARCH_32R2 | EF_MIPS_NOREORDER
        Arch::Arm => 0x0500_0000,  // EF_ARM_EABI_VER5
        Arch::RiscV32 | Arch::RiscV64 => 0x1, // EF_RISCV_RVC
        _ => 0,
    };

    let put16 = |buf: &mut Vec<u8>, v: u16| {
        if be {
            buf.extend_from_slice(&v.to_be_bytes());
        } else {
            buf.extend_from_slice(&v.to_le_bytes());
        }
    };
    let put32 = |buf: &mut Vec<u8>, v: u32| {
        if be {
            buf.extend_from_slice(&v.to_be_bytes());
        } else {
            buf.extend_from_slice(&v.to_le_bytes());
        }
    };
    let put64 = |buf: &mut Vec<u8>, v: u64| {
        if be {
            buf.extend_from_slice(&v.to_be_bytes());
        } else {
            buf.extend_from_slice(&v.to_le_bytes());
        }
    };

    // Build .shstrtab
    let mut shstrtab = vec![0u8];
    let sh_text_name = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".text\0");
    let sh_symtab_name = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".symtab\0");
    let sh_strtab_name = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".strtab\0");
    let sh_shstrtab_name = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".shstrtab\0");

    // Build .strtab and .symtab
    let mut strtab = vec![0u8];
    let mut sym_entries: Vec<(u32, u64)> = Vec::new();
    for &(name, addr) in symbols {
        let off = strtab.len() as u32;
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        sym_entries.push((off, addr));
    }

    let mut symtab = Vec::new();
    if is_64 {
        symtab.extend_from_slice(&[0u8; 24]); // STN_UNDEF
        for &(name_off, addr) in &sym_entries {
            put32(&mut symtab, name_off);
            symtab.push((1 << 4) | 2); // STB_GLOBAL | STT_FUNC
            symtab.push(0);
            put16(&mut symtab, 1); // .text section index
            put64(&mut symtab, addr);
            put64(&mut symtab, 0);
        }
    } else {
        symtab.extend_from_slice(&[0u8; 16]); // STN_UNDEF
        for &(name_off, addr) in &sym_entries {
            put32(&mut symtab, name_off);
            put32(&mut symtab, addr as u32);
            put32(&mut symtab, 0);
            symtab.push((1 << 4) | 2); // STB_GLOBAL | STT_FUNC
            symtab.push(0);
            put16(&mut symtab, 1); // .text section index
        }
    }

    let ehdr_size: usize = if is_64 { 64 } else { 52 };
    let phdr_size: usize = if is_64 { 56 } else { 32 };
    let shdr_size: usize = if is_64 { 64 } else { 40 };

    let text_off = (ehdr_size + phdr_size).next_multiple_of(16);
    let symtab_off = (text_off + code.len()).next_multiple_of(8);
    let strtab_off = symtab_off + symtab.len();
    let shstrtab_off = strtab_off + strtab.len();
    let shoff = (shstrtab_off + shstrtab.len()).next_multiple_of(8);

    let mut out = Vec::with_capacity(shoff + 5 * shdr_size);

    // ELF Header
    out.extend_from_slice(&[
        0x7f, b'E', b'L', b'F',
        if is_64 { 2 } else { 1 }, // EI_CLASS
        if be { 2 } else { 1 },    // EI_DATA
        1,                         // EI_VERSION
        0,                         // EI_OSABI
        0, 0, 0, 0, 0, 0, 0, 0,
    ]);
    put16(&mut out, 2); // ET_EXEC
    put16(&mut out, e_machine);
    put32(&mut out, 1); // EV_CURRENT
    if is_64 {
        put64(&mut out, entry);
        put64(&mut out, ehdr_size as u64);
        put64(&mut out, shoff as u64);
    } else {
        put32(&mut out, entry as u32);
        put32(&mut out, ehdr_size as u32);
        put32(&mut out, shoff as u32);
    }
    put32(&mut out, e_flags);
    put16(&mut out, ehdr_size as u16);
    put16(&mut out, phdr_size as u16);
    put16(&mut out, 1); // e_phnum
    put16(&mut out, shdr_size as u16);
    put16(&mut out, 5); // e_shnum: null, .text, .symtab, .strtab, .shstrtab
    put16(&mut out, 4); // e_shstrndx

    // Program Header (PT_LOAD, R|W|X)
    if is_64 {
        put32(&mut out, 1); // PT_LOAD
        put32(&mut out, 7); // PF_R | PF_W | PF_X
        put64(&mut out, text_off as u64);
        put64(&mut out, base);
        put64(&mut out, base);
        put64(&mut out, code.len() as u64);
        put64(&mut out, code.len() as u64);
        put64(&mut out, 0x1000);
    } else {
        put32(&mut out, 1); // PT_LOAD
        put32(&mut out, text_off as u32);
        put32(&mut out, base as u32);
        put32(&mut out, base as u32);
        put32(&mut out, code.len() as u32);
        put32(&mut out, code.len() as u32);
        put32(&mut out, 7); // PF_R | PF_W | PF_X
        put32(&mut out, 0x1000);
    }

    // .text, .symtab, .strtab, .shstrtab
    out.resize(text_off, 0);
    out.extend_from_slice(code);
    out.resize(symtab_off, 0);
    out.extend_from_slice(&symtab);
    out.extend_from_slice(&strtab);
    out.extend_from_slice(&shstrtab);
    out.resize(shoff, 0);

    // Helper to append one section header
    let emit_sh = |out: &mut Vec<u8>,
                   name: u32,
                   ty: u32,
                   flags: u64,
                   addr: u64,
                   off: usize,
                   size: usize,
                   link: u32,
                   info: u32,
                   align: u64,
                   entsize: u64| {
        put32(out, name);
        put32(out, ty);
        if is_64 {
            put64(out, flags);
            put64(out, addr);
            put64(out, off as u64);
            put64(out, size as u64);
            put32(out, link);
            put32(out, info);
            put64(out, align);
            put64(out, entsize);
        } else {
            put32(out, flags as u32);
            put32(out, addr as u32);
            put32(out, off as u32);
            put32(out, size as u32);
            put32(out, link);
            put32(out, info);
            put32(out, align as u32);
            put32(out, entsize as u32);
        }
    };

    // 0: SHT_NULL
    emit_sh(&mut out, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    // 1: .text (SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR|SHF_WRITE)
    emit_sh(&mut out, sh_text_name, 1, 7, base, text_off, code.len(), 0, 0, 4, 0);
    // 2: .symtab (SHT_SYMTAB, link=.strtab(3), info=1 (first global))
    emit_sh(
        &mut out,
        sh_symtab_name,
        2,
        0,
        0,
        symtab_off,
        symtab.len(),
        3,
        1,
        8,
        if is_64 { 24 } else { 16 },
    );
    // 3: .strtab (SHT_STRTAB)
    emit_sh(&mut out, sh_strtab_name, 3, 0, 0, strtab_off, strtab.len(), 0, 0, 1, 0);
    // 4: .shstrtab (SHT_STRTAB)
    emit_sh(&mut out, sh_shstrtab_name, 3, 0, 0, shstrtab_off, shstrtab.len(), 0, 0, 1, 0);

    out
}

/// Prepare a raw firmware file (or U-Boot `uImage` / ARM Cortex-M blob) as a
/// wrapped ELF image, auto-detecting arch/base/entry when possible.
pub fn prepare_raw_firmware_elf(
    data: &[u8],
    arch_override: Option<&str>,
    base_override: Option<u64>,
    entry_override: Option<u64>,
) -> Result<(Vec<u8>, String), String> {
    // Auto-detect U-Boot uImage
    if let Some(hdr) = UImageHeader::parse(data) {
        let payload = hdr.extract_payload(data)?;
        let spec = if let Some(a) = arch_override {
            parse_raw_arch(a)?
        } else {
            parse_raw_arch(hdr.arch_name())?
        };
        let base = base_override.unwrap_or(hdr.load_addr as u64);
        let entry = entry_override.unwrap_or(hdr.entry_point as u64);
        let mut extra = rtos::scan_vxworks_symtab(&payload, base, spec.big_endian);
        let uboot = rtos::scan_uboot_cmd_table(&payload, base, spec.big_endian);
        extra.extend(uboot);
        let mut syms: Vec<(&str, u64)> = vec![("_start", entry)];
        for (n, a) in &extra {
            syms.push((n.as_str(), *a));
        }
        let elf = wrap_raw_as_elf(&payload, spec, base, entry, &syms);
        let extra_note = if extra.is_empty() {
            String::new()
        } else {
            format!(", {} RTOS/U-Boot symbol(s)", extra.len())
        };
        let note = format!(
            "uImage \"{}\" wrapped as ELF ({}, base={:#x}, entry={:#x}, {} bytes{extra_note})",
            hdr.name,
            spec.name,
            base,
            entry,
            payload.len()
        );
        return Ok((elf, note));
    }

    // Auto-detect ARM Cortex-M vector table
    if let Some(cm) = detect_cortex_m_vectors(data) {
        let spec = if let Some(a) = arch_override {
            parse_raw_arch(a)?
        } else {
            parse_raw_arch("arm")?
        };
        let guessed_base = (cm.reset_handler & !0xffff) as u64;
        let base = base_override.unwrap_or(guessed_base);
        let entry = entry_override.unwrap_or((cm.reset_handler | 1) as u64);
        let syms: Vec<(&str, u64)> = cm
            .handlers
            .iter()
            .map(|(n, a)| (n.as_str(), *a))
            .collect();
        let elf = wrap_raw_as_elf(data, spec, base, entry, &syms);
        let note = format!(
            "ARM Cortex-M firmware wrapped as ELF (base={:#x}, SP={:#x}, Reset_Handler={:#x}, {} vector handler(s), {} bytes)",
            base,
            cm.initial_sp,
            cm.reset_handler,
            syms.len(),
            data.len()
        );
        return Ok((elf, note));
    }

    let arch_s = arch_override.ok_or(
        "raw firmware blob requires `--arch <x86_64|x86|aarch64|arm|armeb|mips|mipsbe>` (could not auto-detect uImage or Cortex-M header)",
    )?;
    let spec = parse_raw_arch(arch_s)?;
    let base = base_override.unwrap_or(0);
    let entry = entry_override.unwrap_or(base);
    let mut extra = rtos::scan_vxworks_symtab(data, base, spec.big_endian);
    extra.extend(rtos::scan_uboot_cmd_table(data, base, spec.big_endian));
    let mut syms: Vec<(&str, u64)> = vec![("_start", entry)];
    for (n, a) in &extra {
        syms.push((n.as_str(), *a));
    }
    let elf = wrap_raw_as_elf(data, spec, base, entry, &syms);
    let extra_note = if extra.is_empty() {
        String::new()
    } else {
        format!(", {} RTOS/U-Boot symbol(s)", extra.len())
    };
    let note = format!(
        "raw {} firmware wrapped as ELF (base={:#x}, entry={:#x}, {} bytes{extra_note})",
        spec.name,
        base,
        entry,
        data.len()
    );
    Ok((elf, note))
}

/// Heuristic base-address finder for stripped raw firmware blobs.
///
/// Collects null-terminated printable ASCII string offsets and scores 64 KiB-
/// aligned candidate bases by how many 32-bit/64-bit aligned words in `data`
/// point directly to a string start (`base + offset`). Returns up to 5 top
/// `(base_address, pointer_hits)` candidates sorted by descending hit count.
pub fn find_base_address(data: &[u8], big_endian: bool, bits64: bool) -> Vec<(u64, usize)> {
    use std::collections::{HashMap, HashSet};

    // 1. Collect offsets of null-terminated printable ASCII strings (>= 6 chars)
    let mut str_offsets = HashSet::new();
    let mut i = 0usize;
    while i < data.len() {
        if (0x20..0x7f).contains(&data[i]) && (i == 0 || data[i - 1] == 0) {
            let start = i;
            while i < data.len() && (0x20..0x7f).contains(&data[i]) {
                i += 1;
            }
            if i < data.len() && data[i] == 0 && i - start >= 6 {
                str_offsets.insert(start as u64);
            }
        }
        i += 1;
    }
    if str_offsets.is_empty() {
        return Vec::new();
    }

    // 2. Gather aligned pointer words from `data`
    let step = if bits64 { 8 } else { 4 };
    let mut words = Vec::with_capacity(data.len() / step);
    for chunk in data.chunks_exact(step) {
        let w = if bits64 {
            let a: [u8; 8] = chunk.try_into().unwrap();
            if big_endian { u64::from_be_bytes(a) } else { u64::from_le_bytes(a) }
        } else {
            let a: [u8; 4] = chunk.try_into().unwrap();
            (if big_endian { u32::from_be_bytes(a) } else { u32::from_le_bytes(a) }) as u64
        };
        if w != 0 && w != u32::MAX as u64 && w != u64::MAX {
            words.push(w);
        }
    }

    // 3. Vote for 4 KiB-aligned candidate bases via `base = word - str_off`
    let mut votes: HashMap<u64, usize> = HashMap::new();
    let file_len = data.len() as u64;
    // Sample up to 256 strings to keep runtime O(N) and fast on multi-MB blobs
    let sample_strs: Vec<u64> = str_offsets.iter().copied().take(256).collect();
    for &w in &words {
        for &so in &sample_strs {
            if w >= so {
                let cand = w - so;
                if cand & 0xfff == 0 && cand <= 0xffff_f000_0000_0000 {
                    *votes.entry(cand).or_insert(0) += 1;
                }
            }
        }
    }

    // 4. Re-score top 16 candidates against ALL string offsets
    let mut top: Vec<(u64, usize)> = votes.into_iter().filter(|&(_, c)| c >= 2).collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    top.truncate(16);

    let mut verified: Vec<(u64, usize)> = top
        .into_iter()
        .map(|(base, _)| {
            let hits = words
                .iter()
                .filter(|&&w| w >= base && w - base < file_len && str_offsets.contains(&(w - base)))
                .count();
            (base, hits)
        })
        .filter(|&(_, hits)| hits >= 2)
        .collect();
    verified.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    verified.truncate(5);
    verified
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lzma_alone_decodes_python_stream() {
        let compressed: &[u8] = &[
            93, 0, 0, 128, 0, 255, 255, 255, 255, 255, 255, 255, 255, 0, 36, 25, 73, 152, 111, 16,
            14, 200, 84, 77, 195, 250, 82, 181, 32, 11, 30, 120, 43, 30, 215, 253, 58, 106, 0, 27,
            252, 14, 230, 254, 32, 8, 184, 198, 144, 57, 239, 253, 207, 48, 55, 63, 95, 86, 149,
            134, 33, 14, 180, 32, 195, 17, 47, 207, 19, 156, 81, 255, 254, 51, 152, 0,
        ];
        let out = lzma::decompress_lzma_alone(compressed, 1024 * 1024).unwrap();
        let mut expected = Vec::new();
        for _ in 0..8 {
            expected.extend_from_slice(b"Hello Kire Router Firmware! ");
        }
        expected.extend_from_slice(b"MIPS32 ARM64 SquashFS");
        assert_eq!(out, expected);
    }

    #[test]
    fn uimage_lzma_and_cortex_m_detection() {
        let lzma_payload: &[u8] = &[
            93, 0, 0, 128, 0, 255, 255, 255, 255, 255, 255, 255, 255, 0, 36, 25, 73, 152, 111, 16,
            14, 200, 84, 77, 195, 250, 82, 181, 32, 11, 30, 120, 43, 30, 215, 253, 58, 106, 0, 27,
            252, 14, 230, 254, 32, 8, 184, 198, 144, 57, 239, 253, 207, 48, 55, 63, 95, 86, 149,
            134, 33, 14, 180, 32, 195, 17, 47, 207, 19, 156, 81, 255, 254, 51, 152, 0,
        ];
        let mut img = vec![0u8; 64];
        img[..4].copy_from_slice(&UIMAGE_MAGIC);
        img[12..16].copy_from_slice(&(lzma_payload.len() as u32).to_be_bytes());
        img[16..20].copy_from_slice(&0x8000_0000u32.to_be_bytes());
        img[20..24].copy_from_slice(&0x8000_0400u32.to_be_bytes());
        img[28] = 5; // Linux
        img[29] = 5; // MIPS
        img[30] = 2; // Kernel
        img[31] = 3; // LZMA
        img[32..44].copy_from_slice(b"OpenWrt-MIPS");
        img.extend_from_slice(lzma_payload);

        let hdr = UImageHeader::parse(&img).unwrap();
        assert_eq!(hdr.arch_name(), "mips");
        assert_eq!(hdr.comp_name(), "lzma");
        assert_eq!(hdr.load_addr, 0x8000_0000);
        let extracted = extract_firmware(&img).unwrap().unwrap();
        assert_eq!(extracted.files.len(), 1);
        assert!(extracted.files[0].1.starts_with(b"Hello Kire Router Firmware!"));

        // Cortex-M vector table
        let mut cm = Vec::new();
        cm.extend_from_slice(&0x2001_0000u32.to_le_bytes()); // SP
        cm.extend_from_slice(&0x0800_0101u32.to_le_bytes()); // Reset (Thumb)
        cm.extend_from_slice(&0x0800_0121u32.to_le_bytes()); // NMI
        cm.extend_from_slice(&0x0800_0141u32.to_le_bytes()); // HardFault
        let vecs = detect_cortex_m_vectors(&cm).unwrap();
        assert_eq!(vecs.initial_sp, 0x2001_0000);
        assert_eq!(vecs.reset_handler, 0x0800_0100);
    }

    #[test]
    fn trx_header_parses_and_extracts() {
        let mut trx = vec![0u8; 28 + 16];
        trx[..4].copy_from_slice(&TRX_MAGIC);
        let total_len = trx.len() as u32;
        trx[4..8].copy_from_slice(&total_len.to_le_bytes());
        trx[14..16].copy_from_slice(&1u16.to_le_bytes()); // version 1
        trx[16..20].copy_from_slice(&28u32.to_le_bytes()); // part 0 at 28
        trx[28..44].copy_from_slice(b"0123456789abcdef");

        let hdr = TrxHeader::parse(&trx).unwrap();
        assert_eq!(hdr.version, 1);
        assert_eq!(hdr.offsets, vec![28]);
        let res = extract_firmware(&trx).unwrap().unwrap();
        assert_eq!(res.files.len(), 1);
        assert_eq!(res.files[0].1, b"0123456789abcdef");
    }

    #[test]
    fn raw_firmware_wraps_as_valid_elf_for_arm_and_mips() {
        // Big-endian MIPS raw blob wrapped at 0x8000_0000
        let mips_code = [0x03, 0xe0, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00]; // jr ra; nop
        let (elf, note) =
            prepare_raw_firmware_elf(&mips_code, Some("mipsbe"), Some(0x8000_0000), None).unwrap();
        assert!(note.contains("mipsbe"));
        let obj = crate::model::Obj::parse("fw.elf", &elf).unwrap();
        assert_eq!(obj.arch, crate::model::Arch::Mips);
        assert!(obj.sections.iter().any(|s| s.name == ".text" && s.vma == 0x8000_0000));

        // ARM Cortex-M auto-detected vector table
        let mut cm = Vec::new();
        cm.extend_from_slice(&0x2001_0000u32.to_le_bytes());
        cm.extend_from_slice(&0x0800_0101u32.to_le_bytes());
        cm.extend_from_slice(&0x0800_0121u32.to_le_bytes());
        cm.extend_from_slice(&0x0800_0141u32.to_le_bytes());
        cm.resize(0x200, 0);
        let (cm_elf, cm_note) = prepare_raw_firmware_elf(&cm, None, None, None).unwrap();
        assert!(cm_note.contains("Cortex-M") && cm_note.contains("3 vector handler(s)"));
        let cm_obj = crate::model::Obj::parse("cm.elf", &cm_elf).unwrap();
        assert_eq!(cm_obj.arch, crate::model::Arch::Arm);
        assert!(cm_obj.sections.iter().any(|s| s.name == ".text" && s.vma == 0x0800_0000));
        use object::{Object, ObjectSymbol};
        let names: Vec<String> = cm_obj
            .file
            .as_ref()
            .unwrap()
            .symbols()
            .filter_map(|s| s.name().ok().map(str::to_string))
            .collect();
        assert!(names.iter().any(|n| n == "Reset_Handler"));
        assert!(names.iter().any(|n| n == "NMI_Handler"));
        assert!(names.iter().any(|n| n == "HardFault_Handler"));
    }

    #[test]
    fn find_base_address_recovers_link_base() {
        let base = 0x8001_0000u32;
        let mut blob = vec![0u8; 0x200];
        let s1 = 0x100usize;
        let s2 = 0x120usize;
        let s3 = 0x140usize;
        blob[s1..s1 + 12].copy_from_slice(b"OpenWrtBoot\0");
        blob[s2..s2 + 12].copy_from_slice(b"nvram_get()\0");
        blob[s3..s3 + 12].copy_from_slice(b"httpd_start\0");
        // Put 3 big-endian pointers to those strings in the first 16 bytes
        blob[0..4].copy_from_slice(&(base + s1 as u32).to_be_bytes());
        blob[4..8].copy_from_slice(&(base + s2 as u32).to_be_bytes());
        blob[8..12].copy_from_slice(&(base + s3 as u32).to_be_bytes());

        let cands = find_base_address(&blob, true, false);
        assert!(!cands.is_empty());
        assert_eq!(cands[0], (base as u64, 3));
    }

    #[test]
    fn openwrt_real_squashfs_xz_firmware_extracts_when_present() {
        let p = std::path::Path::new("target/openwrt-25.12.6-bmips-bcm6368-actiontec_r1000h-squashfs-cfe.bin");
        if !p.exists() {
            return;
        }
        let data = std::fs::read(p).unwrap();
        let fw = extract_firmware(&data).expect("firmware detected").unwrap();
        assert!(fw.files.len() > 100, "expected >100 files, got {}", fw.files.len());
        let elfs: Vec<&(String, Vec<u8>)> = fw
            .files
            .iter()
            .filter(|(_, b)| b.starts_with(b"\x7fELF"))
            .collect();
        eprintln!(
            "OpenWrt real test: {} -> {} total files, {} ELF binaries (e.g. {:?})",
            fw.summary,
            fw.files.len(),
            elfs.len(),
            elfs.iter().take(8).map(|(n, _)| n.as_str()).collect::<Vec<_>>()
        );
        assert!(!elfs.is_empty(), "expected ELF binaries in OpenWrt rootfs");
        // Verify Kire parses an extracted big-endian MIPS ELF cleanly!
        let (sample_name, sample_bytes) = elfs
            .iter()
            .find(|(n, _)| n.ends_with("busybox"))
            .copied()
            .unwrap_or(elfs[0]);
        let obj = crate::model::Obj::parse(sample_name, sample_bytes).unwrap();
        assert_eq!(obj.arch, crate::model::Arch::Mips);
    }

    #[test]
    fn vxworks_symtab_and_uboot_cmd_table_recovery() {
        // 1. Synthetic VxWorks 5.x big-endian symTbl (8 entries, 16 bytes each)
        let base = 0x8001_0000u32;
        let mut vx = vec![0u8; 0x400];
        let names = [
            "taskSpawn", "taskDelay", "usrInit", "sysClkRateGet",
            "netInit", "httpdStart", "nvramRead", "nvramWrite",
        ];
        let mut str_off = 0x200usize;
        for (idx, name) in names.iter().enumerate() {
            let entry = 0x40 + idx * 16;
            let name_vma = base + str_off as u32;
            vx[str_off..str_off + name.len()].copy_from_slice(name.as_bytes());
            str_off += name.len() + 1;
            let fn_vma = base + 0x10 + (idx as u32) * 4;
            // [hash_next=0, name_ptr, value_ptr, type=0x05 (SYM_TEXT|SYM_GLOBAL)]
            vx[entry..entry + 4].copy_from_slice(&0u32.to_be_bytes());
            vx[entry + 4..entry + 8].copy_from_slice(&name_vma.to_be_bytes());
            vx[entry + 8..entry + 12].copy_from_slice(&fn_vma.to_be_bytes());
            vx[entry + 12..entry + 16].copy_from_slice(&0x0500_0000u32.to_be_bytes());
        }
        let recovered = rtos::scan_vxworks_symtab(&vx, base as u64, true);
        assert_eq!(recovered.len(), 8);
        assert_eq!(recovered[0], ("taskSpawn".to_string(), (base + 0x10) as u64));
        assert_eq!(recovered[7], ("nvramWrite".to_string(), (base + 0x2c) as u64));

        // 2. Synthetic U-Boot little-endian cmd_tbl_s (4 entries, 24 bytes each)
        let ubase = 0x1000_0000u32;
        let mut ub = vec![0u8; 0x400];
        let cmds = [
            ("bootm", "boot application image"),
            ("printenv", "print environment variables"),
            ("setenv", "set environment variables"),
            ("tftpboot", "boot image via TFTP"),
        ];
        let mut soff = 0x200usize;
        for (idx, (cmd, usage)) in cmds.iter().enumerate() {
            let entry = 0x40 + idx * 24;
            let name_vma = ubase + soff as u32;
            ub[soff..soff + cmd.len()].copy_from_slice(cmd.as_bytes());
            soff += cmd.len() + 1;
            let usage_vma = ubase + soff as u32;
            ub[soff..soff + usage.len()].copy_from_slice(usage.as_bytes());
            soff += usage.len() + 1;
            let fn_vma = ubase + 0x10 + (idx as u32) * 4;
            ub[entry..entry + 4].copy_from_slice(&name_vma.to_le_bytes());
            ub[entry + 4..entry + 8].copy_from_slice(&4u32.to_le_bytes()); // maxargs
            ub[entry + 8..entry + 12].copy_from_slice(&1u32.to_le_bytes()); // repeatable
            ub[entry + 12..entry + 16].copy_from_slice(&fn_vma.to_le_bytes());
            ub[entry + 16..entry + 20].copy_from_slice(&usage_vma.to_le_bytes());
            ub[entry + 20..entry + 24].copy_from_slice(&0u32.to_le_bytes());
        }
        let uboot_syms = rtos::scan_uboot_cmd_table(&ub, ubase as u64, false);
        assert_eq!(uboot_syms.len(), 4);
        assert_eq!(uboot_syms[0], ("do_bootm".to_string(), (ubase + 0x10) as u64));
        assert_eq!(uboot_syms[3], ("do_tftpboot".to_string(), (ubase + 0x1c) as u64));

        // Verify prepare_raw_firmware_elf emits the recovered symbols into .symtab
        let (elf, note) = prepare_raw_firmware_elf(&ub, Some("arm"), Some(ubase as u64), Some(ubase as u64)).unwrap();
        assert!(note.contains("4 RTOS/U-Boot symbol(s)"), "note was: {note}");
        use object::{Object, ObjectSymbol};
        let obj = crate::model::Obj::parse("uboot.elf", &elf).unwrap();
        let file = obj.file.as_ref().unwrap();
        assert!(file.symbols().any(|s| s.name() == Ok("do_bootm")));
        assert!(file.symbols().any(|s| s.name() == Ok("do_tftpboot")));
    }

    #[test]
    fn phase5_fit_vendor_cpio_and_jffs2_extraction() {
        use std::io::Write;

        // 1. Synthetic U-Boot FIT (`0xD00DFEED`) with a gzip-compressed kernel image
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"LINUX_KERNEL_PAYLOAD_FIT").unwrap();
        let gz_bytes = gz.finish().unwrap();

        let mut strings = Vec::new();
        let mut add_str = |s: &str| -> u32 {
            let off = strings.len() as u32;
            strings.extend_from_slice(s.as_bytes());
            strings.push(0);
            off
        };
        let s_desc = add_str("description");
        let s_type = add_str("type");
        let s_comp = add_str("compression");
        let s_data = add_str("data");

        let mut st = Vec::new();
        let push_be32 = |v: &mut Vec<u8>, x: u32| v.extend_from_slice(&x.to_be_bytes());
        let push_node = |v: &mut Vec<u8>, name: &str| {
            push_be32(v, 1); // FDT_BEGIN_NODE
            v.extend_from_slice(name.as_bytes());
            v.push(0);
            while !v.len().is_multiple_of(4) {
                v.push(0);
            }
        };
        let push_prop = |v: &mut Vec<u8>, nameoff: u32, val: &[u8]| {
            push_be32(v, 3); // FDT_PROP
            push_be32(v, val.len() as u32);
            push_be32(v, nameoff);
            v.extend_from_slice(val);
            while !v.len().is_multiple_of(4) {
                v.push(0);
            }
        };
        push_node(&mut st, "");
        push_prop(&mut st, s_desc, b"OpenWrt FIT\0");
        push_node(&mut st, "images");
        push_node(&mut st, "kernel-1");
        push_prop(&mut st, s_type, b"kernel\0");
        push_prop(&mut st, s_comp, b"gzip\0");
        push_prop(&mut st, s_data, &gz_bytes);
        push_be32(&mut st, 2); // end kernel-1
        push_be32(&mut st, 2); // end images
        push_be32(&mut st, 2); // end root
        push_be32(&mut st, 9); // FDT_END

        let off_struct = 40u32;
        let off_strings = off_struct + st.len() as u32;
        let totalsize = off_strings + strings.len() as u32;
        let mut fdt = Vec::new();
        fdt.extend_from_slice(&fit::FDT_MAGIC);
        push_be32(&mut fdt, totalsize);
        push_be32(&mut fdt, off_struct);
        push_be32(&mut fdt, off_strings);
        push_be32(&mut fdt, 40); // off_mem_rsvmap
        push_be32(&mut fdt, 17); // version
        push_be32(&mut fdt, 16); // last_comp_version
        push_be32(&mut fdt, 0);  // boot_cpuid_phys
        push_be32(&mut fdt, strings.len() as u32);
        push_be32(&mut fdt, st.len() as u32);
        fdt.extend_from_slice(&st);
        fdt.extend_from_slice(&strings);

        let fit_res = extract_firmware(&fdt).unwrap().unwrap();
        assert!(fit_res.summary.contains("OpenWrt FIT"));
        assert_eq!(fit_res.files.len(), 1);
        assert_eq!(fit_res.files[0].0, "kernel-1.bin");
        assert_eq!(fit_res.files[0].1, b"LINUX_KERNEL_PAYLOAD_FIT");

        // 2. Netgear CHK + D-Link SEAMA + TP-Link v1
        let mut chk = vec![0u8; 58 + 8 + 6];
        chk[0..4].copy_from_slice(&vendor::NETGEAR_CHK_MAGIC);
        chk[4..8].copy_from_slice(&58u32.to_be_bytes());
        chk[20..24].copy_from_slice(&8u32.to_be_bytes());
        chk[24..28].copy_from_slice(&6u32.to_be_bytes());
        chk[40..49].copy_from_slice(b"U12H270T0");
        chk[58..66].copy_from_slice(b"KERN_CHK");
        chk[66..72].copy_from_slice(b"ROOTFS");
        let chk_res = extract_firmware(&chk).unwrap().unwrap();
        assert!(chk_res.summary.contains("U12H270T0"));
        assert_eq!(chk_res.files.len(), 2);

        let mut seama = vec![0u8; 28 + 12 + 5];
        seama[0..4].copy_from_slice(&vendor::SEAMA_MAGIC);
        seama[6..8].copy_from_slice(&12u16.to_be_bytes());
        seama[8..12].copy_from_slice(&5u32.to_be_bytes());
        seama[28..40].copy_from_slice(b"dev=/dev/mt\0");
        seama[40..45].copy_from_slice(b"HELLO");
        let seama_res = extract_firmware(&seama).unwrap().unwrap();
        assert!(seama_res.summary.contains("D-Link SEAMA"));
        assert_eq!(seama_res.files[0].1, b"HELLO");

        let mut tpl = vec![0u8; 512 + 10];
        tpl[0..4].copy_from_slice(&0x0100_0000u32.to_be_bytes());
        tpl[4..11].copy_from_slice(b"TP-LINK");
        tpl[0x7c..0x80].copy_from_slice(&512u32.to_be_bytes());
        tpl[0x80..0x84].copy_from_slice(&10u32.to_be_bytes());
        tpl[512..522].copy_from_slice(b"TPL_KERNEL");
        let tpl_res = extract_firmware(&tpl).unwrap().unwrap();
        assert!(tpl_res.summary.contains("TP-Link v1"));
        assert_eq!(tpl_res.files[0].1, b"TPL_KERNEL");

        // 3. CPIO newc initramfs
        let mut cpio = Vec::new();
        let mut push_cpio = |name: &str, mode: u32, payload: &[u8]| {
            let namesize = name.len() + 1;
            let hdr = format!(
                "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
                1, mode, 0, 0, 1, 0, payload.len(), 0, 0, 0, 0, namesize, 0
            );
            cpio.extend_from_slice(hdr.as_bytes());
            cpio.extend_from_slice(name.as_bytes());
            cpio.push(0);
            while !cpio.len().is_multiple_of(4) {
                cpio.push(0);
            }
            cpio.extend_from_slice(payload);
            while !cpio.len().is_multiple_of(4) {
                cpio.push(0);
            }
        };
        push_cpio("etc/init.sh", 0o100755, b"#!/bin/sh\necho hi\n");
        push_cpio("TRAILER!!!", 0, b"");
        let cpio_res = extract_firmware(&cpio).unwrap().unwrap();
        assert!(cpio_res.summary.contains("CPIO newc"));
        assert_eq!(cpio_res.files[0].0, "etc/init.sh");
        assert_eq!(cpio_res.files[0].1, b"#!/bin/sh\necho hi\n");

        // 4. JFFS2 (little-endian, dirent + zlib-compressed inode)
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(b"jffs2_config_value=1\n").unwrap();
        let zdata = z.finish().unwrap();

        let mut jffs2 = Vec::new();
        // Dirent: pino=1, version=1, ino=2, name="cfg.txt", dtype=8 (DT_REG)
        let dname = b"cfg.txt";
        let dtot = (40 + dname.len()) as u32;
        jffs2.extend_from_slice(&0x1985u16.to_le_bytes());
        jffs2.extend_from_slice(&0xe001u16.to_le_bytes());
        jffs2.extend_from_slice(&dtot.to_le_bytes());
        jffs2.extend_from_slice(&0u32.to_le_bytes()); // hdr_crc
        jffs2.extend_from_slice(&1u32.to_le_bytes()); // pino
        jffs2.extend_from_slice(&1u32.to_le_bytes()); // version
        jffs2.extend_from_slice(&2u32.to_le_bytes()); // ino
        jffs2.extend_from_slice(&0u32.to_le_bytes()); // mctime
        jffs2.push(dname.len() as u8);
        jffs2.push(8); // DT_REG
        jffs2.extend_from_slice(&0u16.to_le_bytes()); // unused
        jffs2.extend_from_slice(&0u32.to_le_bytes()); // node_crc
        jffs2.extend_from_slice(&0u32.to_le_bytes()); // name_crc
        jffs2.extend_from_slice(dname);
        while !jffs2.len().is_multiple_of(4) {
            jffs2.push(0xff);
        }
        // Inode: ino=2, version=1, offset=0, csize=zdata.len(), dsize=21, compr=6 (ZLIB)
        let itot = (68 + zdata.len()) as u32;
        let start = jffs2.len();
        jffs2.resize(start + 68, 0);
        jffs2[start..start + 2].copy_from_slice(&0x1985u16.to_le_bytes());
        jffs2[start + 2..start + 4].copy_from_slice(&0xe002u16.to_le_bytes());
        jffs2[start + 4..start + 8].copy_from_slice(&itot.to_le_bytes());
        jffs2[start + 12..start + 16].copy_from_slice(&2u32.to_le_bytes()); // ino
        jffs2[start + 16..start + 20].copy_from_slice(&1u32.to_le_bytes()); // version
        jffs2[start + 44..start + 48].copy_from_slice(&0u32.to_le_bytes()); // offset
        jffs2[start + 48..start + 52].copy_from_slice(&(zdata.len() as u32).to_le_bytes());
        jffs2[start + 52..start + 56].copy_from_slice(&21u32.to_le_bytes());
        jffs2[start + 56] = 6; // JFFS2_COMPR_ZLIB
        jffs2.extend_from_slice(&zdata);
        while !jffs2.len().is_multiple_of(4) {
            jffs2.push(0xff);
        }

        let jffs2_res = extract_firmware(&jffs2).unwrap().unwrap();
        assert!(jffs2_res.summary.contains("JFFS2 filesystem"));
        assert_eq!(jffs2_res.files[0].0, "cfg.txt");
        assert_eq!(jffs2_res.files[0].1, b"jffs2_config_value=1\n");
    }
}
