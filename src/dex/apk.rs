//! Android `.apk` (ZIP) unpacker and binary `AndroidManifest.xml` (AXML) parser.
//!
//! Extracts multi-DEX payloads (`classes.dex`, `classes2.dex`, ...), native JNI
//! libraries (`lib/<abi>/*.so`), PKCS#7 signing blocks (`META-INF/*.RSA`/`.DSA`/`.EC`),
//! and decodes Android's binary `ResXMLTree` manifest format without external dependencies.

use std::fmt::Write as _;
use std::io::Read as _;

use crate::util::bytes;
use crate::util::left_out;
use crate::util::limits::JAR_ENTRY;

/// One extracted file from an `.apk` archive.
#[derive(Clone, Debug)]
pub struct ApkEntry {
    pub path: String,
    pub data: Vec<u8>,
}

/// Decoded metadata from `AndroidManifest.xml`.
#[derive(Clone, Debug, Default)]
pub struct ApkManifest {
    pub package: Option<String>,
    pub version_name: Option<String>,
    pub version_code: Option<i64>,
    pub min_sdk: Option<i64>,
    pub target_sdk: Option<i64>,
    pub debuggable: Option<bool>,
    pub allow_backup: Option<bool>,
    pub permissions: Vec<String>,
    pub activities: Vec<String>,
    pub services: Vec<String>,
    pub receivers: Vec<String>,
    pub providers: Vec<String>,
    /// Reconstructed human-readable XML text.
    pub xml: String,
}

/// One X.509 signer extracted from APK Signature Scheme v1, v2, v3, or v3.1.
#[derive(Clone, Debug)]
pub struct ApkSigner {
    pub scheme: String,
    pub cert: crate::codesign::Cert,
}

/// One decoded binary XML resource file extracted from `res/**/*.xml` inside an `.apk`.
#[derive(Clone, Debug)]
pub struct DecodedXmlResource {
    pub path: String,
    pub resource_name: Option<String>,
    pub xml: String,
}

/// Parsed `.apk` archive contents.
#[derive(Clone, Debug)]
pub struct ApkArchive {
    pub manifest: Option<ApkManifest>,
    pub resources: Option<super::arsc::ResourceTable>,
    pub resources_raw: Option<Vec<u8>>,
    pub xml_resources: Vec<DecodedXmlResource>,
    pub dex_files: Vec<ApkEntry>,
    pub native_libs: Vec<ApkEntry>,
    pub certs: Vec<ApkEntry>,
    pub signers: Vec<ApkSigner>,
}

impl ApkArchive {
    /// Human-readable one-screen summary of the APK's manifest, DEX files, native libs, and signer.
    pub fn summary(&self, path: &str) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "In APK {path} ({} DEX file{}, {} native lib{}):",
            self.dex_files.len(),
            if self.dex_files.len() == 1 { "" } else { "s" },
            self.native_libs.len(),
            if self.native_libs.len() == 1 { "" } else { "s" },
        );
        if let Some(m) = &self.manifest {
            if let Some(pkg) = &m.package {
                let _ = write!(out, "  package: {pkg}");
                if let Some(vn) = &m.version_name {
                    let _ = write!(out, "  versionName={vn}");
                }
                if let Some(vc) = m.version_code {
                    let _ = write!(out, "  versionCode={vc}");
                }
                out.push('\n');
            }
            if m.min_sdk.is_some() || m.target_sdk.is_some() || m.debuggable.is_some() {
                let mut parts = Vec::new();
                if let Some(v) = m.min_sdk {
                    parts.push(format!("minSdk={v}"));
                }
                if let Some(v) = m.target_sdk {
                    parts.push(format!("targetSdk={v}"));
                }
                if let Some(d) = m.debuggable {
                    parts.push(format!("debuggable={d}"));
                }
                if let Some(b) = m.allow_backup {
                    parts.push(format!("allowBackup={b}"));
                }
                let _ = writeln!(out, "  sdk/flags: {}", parts.join(", "));
            }
            if !m.permissions.is_empty() {
                let _ = writeln!(out, "  permissions ({}): {}", m.permissions.len(), m.permissions.join(", "));
            }
            for (label, list) in [
                ("activities", &m.activities),
                ("services", &m.services),
                ("receivers", &m.receivers),
                ("providers", &m.providers),
            ] {
                if !list.is_empty() {
                    let _ = writeln!(out, "  {label} ({}): {}", list.len(), list.join(", "));
                }
            }
        }
        if let Some(rt) = &self.resources {
            let _ = writeln!(out, "  resources.arsc: {} entries", rt.entries.len());
        }
        if !self.xml_resources.is_empty() {
            let _ = writeln!(out, "  res/*.xml: {} decoded", self.xml_resources.len());
        }
        if !self.native_libs.is_empty() {
            let names: Vec<&str> = self.native_libs.iter().map(|e| e.path.as_str()).collect();
            let _ = writeln!(out, "  native libs: {}", names.join(", "));
        }
        for s in &self.signers {
            let key = if s.cert.key.is_empty() {
                String::new()
            } else {
                format!(", {}", s.cert.key)
            };
            let _ = writeln!(
                out,
                "  signer ({}{key}): {} (issuer: {})",
                s.scheme, s.cert.subject, s.cert.issuer
            );
        }
        out
    }
}

/// Extract DEX files, `AndroidManifest.xml`, native `.so` libraries, and signing blocks from an `.apk`
/// (or a split-APK bundle such as `.xapk` / `.apks` containing nested `base.apk` + `config.*.apk` files).
/// Returns `None` if `data` is not a ZIP archive or contains neither valid `.dex` files nor `AndroidManifest.xml`.
pub fn extract_apk(data: &[u8]) -> Option<ApkArchive> {
    extract_apk_inner(data, 0)
}

fn extract_apk_inner(data: &[u8], depth: u8) -> Option<ApkArchive> {
    if !crate::jvm::jar::is_zip(data) {
        return None;
    }
    let search_start = data.len().saturating_sub(65_536 + 22);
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
    let total_entries = bytes::u16_le(data, eocd + 10)? as usize;
    let cd_size = bytes::u32_le(data, eocd + 12)? as usize;
    let cd_off = bytes::u32_le(data, eocd + 16)? as usize;
    if cd_off.checked_add(cd_size)? > data.len() {
        return None;
    }

    let mut manifest_raw: Option<Vec<u8>> = None;
    let mut resources_raw: Option<Vec<u8>> = None;
    let mut raw_xml_res: Vec<ApkEntry> = Vec::new();
    let mut dex_files: Vec<ApkEntry> = Vec::new();
    let mut native_libs: Vec<ApkEntry> = Vec::new();
    let mut certs: Vec<ApkEntry> = Vec::new();
    let mut nested_apks: Vec<ApkEntry> = Vec::new();
    let most = JAR_ENTRY.bytes().max(256 << 20);
    let mut pos = cd_off;

    for _ in 0..total_entries {
        if pos + 46 > cd_off + cd_size {
            break;
        }
        if data.get(pos..pos + 4) != Some(&[0x50, 0x4B, 0x01, 0x02]) {
            break;
        }
        let method = bytes::u16_le(data, pos + 10)?;
        let comp_size = bytes::u32_le(data, pos + 20)? as usize;
        let name_len = bytes::u16_le(data, pos + 28)? as usize;
        let extra_len = bytes::u16_le(data, pos + 30)? as usize;
        let comment_len = bytes::u16_le(data, pos + 32)? as usize;
        let local_off = bytes::u32_le(data, pos + 42)? as usize;
        let name_bytes = data.get(pos + 46..pos + 46 + name_len)?;
        let path = String::from_utf8_lossy(name_bytes).into_owned();
        pos += 46 + name_len + extra_len + comment_len;

        if path.ends_with('/') || path.starts_with('/') || path.contains("..") {
            continue;
        }
        let lower = path.to_ascii_lowercase();
        let want_dex = lower.ends_with(".dex");
        let want_manifest = path == "AndroidManifest.xml";
        let want_arsc = path == "resources.arsc";
        let want_res_xml =
            lower.starts_with("res/") && lower.ends_with(".xml") && raw_xml_res.len() < 512;
        let want_so = lower.starts_with("lib/") && lower.ends_with(".so");
        let want_cert = lower.starts_with("meta-inf/")
            && (lower.ends_with(".rsa") || lower.ends_with(".dsa") || lower.ends_with(".ec"));
        let want_nested_apk = depth == 0 && lower.ends_with(".apk") && nested_apks.len() < 32;
        if !want_dex
            && !want_manifest
            && !want_arsc
            && !want_res_xml
            && !want_so
            && !want_cert
            && !want_nested_apk
        {
            continue;
        }
        if data.get(local_off..local_off + 4) != Some(&[0x50, 0x4B, 0x03, 0x04]) {
            continue;
        }
        let l_name_len = bytes::u16_le(data, local_off.checked_add(26)?)? as usize;
        let l_extra_len = bytes::u16_le(data, local_off.checked_add(28)?)? as usize;
        let data_off = local_off
            .checked_add(30)?
            .checked_add(l_name_len)?
            .checked_add(l_extra_len)?;
        let comp = data.get(data_off..data_off.checked_add(comp_size)?)?;
        let raw = match method {
            0 => comp.to_vec(),
            8 => {
                let dec = flate2::read::DeflateDecoder::new(comp);
                let mut buf = Vec::new();
                if let Err(e) = dec.take(most as u64 + 1).read_to_end(&mut buf) {
                    left_out::note(&path, &e.to_string());
                    continue;
                }
                if buf.len() > most {
                    left_out::note(&path, &JAR_ENTRY.over());
                    continue;
                }
                buf
            }
            _ => continue,
        };

        if want_manifest {
            manifest_raw = Some(raw);
        } else if want_arsc {
            resources_raw = Some(raw);
        } else if want_res_xml && raw.len() <= (1 << 20) && raw.get(0..2) == Some(&[0x03, 0x00]) {
            raw_xml_res.push(ApkEntry { path, data: raw });
        } else if want_dex && super::is_dex_file(&raw) {
            dex_files.push(ApkEntry { path, data: raw });
        } else if want_so && raw.starts_with(b"\x7fELF") {
            native_libs.push(ApkEntry { path, data: raw });
        } else if want_cert {
            certs.push(ApkEntry { path, data: raw });
        } else if want_nested_apk && crate::jvm::jar::is_zip(&raw) {
            nested_apks.push(ApkEntry { path, data: raw });
        }
    }

    let resources = resources_raw.as_deref().and_then(super::arsc::parse_arsc);
    let manifest = manifest_raw
        .as_deref()
        .and_then(|raw| parse_axml_with_resources(raw, resources.as_ref()));
    let mut xml_resources: Vec<DecodedXmlResource> = Vec::new();
    for entry in raw_xml_res {
        if let Some(xml) = decode_binary_xml(&entry.data, resources.as_ref())
            && !xml.is_empty()
        {
            let resource_name = resources
                .as_ref()
                .and_then(|rt| rt.resource_name_for_path(&entry.path));
            xml_resources.push(DecodedXmlResource {
                path: entry.path,
                resource_name,
                xml,
            });
        }
    }
    xml_resources.sort_by(|a, b| a.path.cmp(&b.path));

    // Split APK bundle (`.xapk` / `.apks` / `.apkm`): top-level ZIP contains
    // nested `base.apk` + `config.<abi>.apk` splits rather than top-level DEX/manifest.
    if dex_files.is_empty() && manifest.is_none() {
        if depth == 0 && !nested_apks.is_empty() {
            return merge_split_apks(nested_apks);
        }
        // Inside a split bundle, an ABI-only or resource-only split APK may have
        // only `lib/<abi>/*.so` or `resources.arsc` without DEX or manifest.
        if depth == 0
            || (native_libs.is_empty() && resources.is_none() && xml_resources.is_empty())
        {
            return None;
        }
    }

    // Collect signers from APK Signing Block (v2/v3/v3.1) and v1 META-INF/*.RSA
    let mut signers = parse_apk_signing_block(data, cd_off);
    for cert in &certs {
        for c in crate::codesign::parse_cms_certs(&cert.data) {
            signers.push(ApkSigner {
                scheme: format!("v1 {}", cert.path),
                cert: c,
            });
        }
    }

    // Sort DEX files in natural multi-DEX order: `classes.dex`, `classes2.dex`, `classes3.dex`, ...
    dex_files.sort_by(|a, b| dex_sort_key(&a.path).cmp(&dex_sort_key(&b.path)));
    native_libs.sort_by(|a, b| a.path.cmp(&b.path));

    Some(ApkArchive {
        manifest,
        resources,
        resources_raw,
        xml_resources,
        dex_files,
        native_libs,
        certs,
        signers,
    })
}

/// Merge nested `.apk` splits from an `.xapk` / `.apks` bundle into one unified `ApkArchive`.
fn merge_split_apks(mut nested: Vec<ApkEntry>) -> Option<ApkArchive> {
    // Process `base.apk` / `base-*.apk` splits first so base manifest, resources,
    // and `classes.dex` take canonical names and priority.
    nested.sort_by(|a, b| {
        let rank = |p: &str| -> (u8, String) {
            let base = p.rsplit('/').next().unwrap_or(p).to_ascii_lowercase();
            let prio = if base == "base.apk" {
                0
            } else if base.starts_with("base") {
                1
            } else if !base.starts_with("config.") && !base.starts_with("split_config.") {
                2
            } else {
                3
            };
            (prio, base)
        };
        rank(&a.path).cmp(&rank(&b.path))
    });

    let mut manifest: Option<ApkManifest> = None;
    let mut manifest_from_dex = false;
    let mut resources: Option<super::arsc::ResourceTable> = None;
    let mut resources_raw: Option<Vec<u8>> = None;
    let mut xml_resources: Vec<DecodedXmlResource> = Vec::new();
    let mut dex_files: Vec<ApkEntry> = Vec::new();
    let mut native_libs: Vec<ApkEntry> = Vec::new();
    let mut certs: Vec<ApkEntry> = Vec::new();
    let mut signers: Vec<ApkSigner> = Vec::new();

    let mut seen_dex: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut seen_so: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut seen_xml: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut seen_cert: std::collections::HashSet<String> = std::collections::HashSet::new();

    for entry in nested {
        let Some(sub) = extract_apk_inner(&entry.data, 1) else {
            continue;
        };
        let split_stem = entry
            .path
            .rsplit('/')
            .next()
            .unwrap_or(&entry.path)
            .strip_suffix(".apk")
            .unwrap_or(&entry.path)
            .to_string();
        let has_dex = !sub.dex_files.is_empty();
        if let Some(m) = sub.manifest
            && (manifest.is_none() || (has_dex && !manifest_from_dex))
        {
            manifest = Some(m);
            manifest_from_dex = has_dex;
        }
        if let Some(rt) = sub.resources {
            let replace = resources
                .as_ref()
                .is_none_or(|cur| rt.entries.len() > cur.entries.len());
            if replace {
                resources = Some(rt);
                resources_raw = sub.resources_raw;
            }
        }
        for mut d in sub.dex_files {
            if !seen_dex.insert(d.path.clone()) {
                let prefixed = format!("{split_stem}_{}", d.path);
                if !seen_dex.insert(prefixed.clone()) {
                    continue;
                }
                d.path = prefixed;
            }
            dex_files.push(d);
        }
        for lib in sub.native_libs {
            if seen_so.insert(lib.path.clone()) {
                native_libs.push(lib);
            }
        }
        for xr in sub.xml_resources {
            if seen_xml.insert(xr.path.clone()) {
                xml_resources.push(xr);
            }
        }
        for c in sub.certs {
            if seen_cert.insert(c.path.clone()) {
                certs.push(c);
            }
        }
        if signers.is_empty() && !sub.signers.is_empty() {
            signers = sub.signers;
        }
    }

    if dex_files.is_empty() && manifest.is_none() {
        return None;
    }

    dex_files.sort_by(|a, b| dex_sort_key(&a.path).cmp(&dex_sort_key(&b.path)));
    native_libs.sort_by(|a, b| a.path.cmp(&b.path));
    xml_resources.sort_by(|a, b| a.path.cmp(&b.path));

    Some(ApkArchive {
        manifest,
        resources,
        resources_raw,
        xml_resources,
        dex_files,
        native_libs,
        certs,
        signers,
    })
}

/// Parse Android APK Signing Block (`"APK Sig Block 42"`) immediately preceding the ZIP Central Directory.
/// Supports APK Signature Scheme v2 (`0x7109871a`), v3 (`0xf05368c0`), and v3.1 (`0x1b93ad61`).
pub fn parse_apk_signing_block(data: &[u8], cd_off: usize) -> Vec<ApkSigner> {
    const MAGIC: &[u8; 16] = b"APK Sig Block 42";
    const APK_SIG_V2: u32 = 0x7109_871a;
    const APK_SIG_V3: u32 = 0xf053_68c0;
    const APK_SIG_V31: u32 = 0x1b93_ad61;

    let mut out = Vec::new();
    if cd_off < 32 || cd_off > data.len() {
        return out;
    }
    if data.get(cd_off - 16..cd_off) != Some(MAGIC.as_slice()) {
        return out;
    }
    let Some(block_size) = bytes::u64_le(data, cd_off - 24) else {
        return out;
    };
    if block_size < 24 || block_size > (cd_off as u64).saturating_sub(8) {
        return out;
    }
    let block_start = cd_off - (block_size as usize) - 8;
    if bytes::u64_le(data, block_start) != Some(block_size) {
        return out;
    }
    let pairs_end = cd_off - 24;
    let mut pos = block_start + 8;
    while pos + 12 <= pairs_end {
        let Some(pair_len) = bytes::u64_le(data, pos) else {
            break;
        };
        if pair_len < 4 || pair_len > (pairs_end - pos - 8) as u64 {
            break;
        }
        let Some(pair_id) = bytes::u32_le(data, pos + 8) else {
            break;
        };
        let val_start = pos + 12;
        let val_end = pos + 8 + pair_len as usize;
        let val = &data[val_start..val_end];
        let scheme = match pair_id {
            APK_SIG_V2 => Some("v2"),
            APK_SIG_V3 => Some("v3"),
            APK_SIG_V31 => Some("v3.1"),
            _ => None,
        };
        if let Some(scheme) = scheme {
            extract_v2_v3_certs(val, scheme, &mut out);
        }
        pos = val_end;
    }
    out
}

fn read_lp_slice<'a>(buf: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let len = bytes::u32_le(buf, *pos)? as usize;
    let start = pos.checked_add(4)?;
    let end = start.checked_add(len)?;
    let slice = buf.get(start..end)?;
    *pos = end;
    Some(slice)
}

fn extract_v2_v3_certs(block: &[u8], scheme: &str, out: &mut Vec<ApkSigner>) {
    let mut p = 0usize;
    let Some(signers) = read_lp_slice(block, &mut p) else {
        return;
    };
    let mut sp = 0usize;
    while sp < signers.len() {
        let Some(signer) = read_lp_slice(signers, &mut sp) else {
            break;
        };
        let mut sdp = 0usize;
        let Some(signed_data) = read_lp_slice(signer, &mut sdp) else {
            continue;
        };
        // signed_data: lp(digests), lp(certificates), lp(additional_attributes)...
        let mut inner = 0usize;
        if read_lp_slice(signed_data, &mut inner).is_none() {
            continue;
        }
        let Some(certs_blob) = read_lp_slice(signed_data, &mut inner) else {
            continue;
        };
        let mut cp = 0usize;
        while cp < certs_blob.len() {
            let Some(der_cert) = read_lp_slice(certs_blob, &mut cp) else {
                break;
            };
            if let Some(cert) = crate::codesign::parse_x509_cert(der_cert) {
                out.push(ApkSigner {
                    scheme: scheme.to_string(),
                    cert,
                });
            }
        }
    }
}

fn dex_sort_key(path: &str) -> (u8, u32, &str) {
    if path == "classes.dex" {
        return (0, 1, path);
    }
    if let Some(rest) = path
        .strip_prefix("classes")
        .and_then(|s| s.strip_suffix(".dex"))
        && let Ok(n) = rest.parse::<u32>()
    {
        return (0, n, path);
    }
    (1, u32::MAX, path)
}

// ---------------------------------------------------------------------------
// Android Binary XML (AXML / ResXMLTree) decoder
// ---------------------------------------------------------------------------

const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_XML_TYPE: u16 = 0x0003;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;
const UTF8_FLAG: u32 = 1 << 8;

/// Parse an Android binary `AndroidManifest.xml` (AXML `ResXMLTree`) into `ApkManifest`.
pub fn parse_axml(data: &[u8]) -> Option<ApkManifest> {
    parse_axml_with_resources(data, None)
}

/// Decode any binary Android XML file (such as `res/layout/*.xml`, `res/xml/*.xml`,
/// or `res/menu/*.xml`) into readable indented XML, resolving `@0x7f...` references
/// against `resources.arsc` when available.
pub fn decode_binary_xml(
    data: &[u8],
    resources: Option<&super::arsc::ResourceTable>,
) -> Option<String> {
    parse_axml_with_resources(data, resources).map(|m| m.xml)
}

/// Parse binary AXML with optional `resources.arsc` resolution for `@0x7f...` references.
pub fn parse_axml_with_resources(
    data: &[u8],
    resources: Option<&super::arsc::ResourceTable>,
) -> Option<ApkManifest> {
    if data.len() < 8 {
        return None;
    }
    let root_type = bytes::u16_le(data, 0)?;
    if root_type != RES_XML_TYPE {
        return None;
    }
    let root_hdr_size = bytes::u16_le(data, 2)? as usize;
    let root_size = (bytes::u32_le(data, 4)? as usize).min(data.len());
    if root_hdr_size < 8 || root_hdr_size > root_size {
        return None;
    }

    let mut strings: Vec<String> = Vec::new();
    let mut ns_prefixes: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut manifest = ApkManifest::default();
    let mut xml = String::new();
    let mut depth = 0usize;
    let mut pos = root_hdr_size;

    while pos + 8 <= root_size {
        let ctype = bytes::u16_le(data, pos)?;
        let chdr_size = bytes::u16_le(data, pos + 2)? as usize;
        let csize = bytes::u32_le(data, pos + 4)? as usize;
        if csize < 8 || pos.checked_add(csize)? > root_size {
            break;
        }
        let chunk = &data[pos..pos + csize];
        match ctype {
            RES_STRING_POOL_TYPE => {
                strings = parse_string_pool(chunk);
            }
            0x0100 => {
                // RES_XML_START_NAMESPACE_TYPE: prefix_idx (u32), uri_idx (u32)
                if chdr_size + 8 <= chunk.len() {
                    let ext = &chunk[chdr_size..];
                    let prefix_idx = bytes::u32_le(ext, 0)? as usize;
                    let uri_idx = bytes::u32_le(ext, 4)? as usize;
                    if let (Some(prefix), Some(uri)) =
                        (strings.get(prefix_idx), strings.get(uri_idx))
                        && !prefix.is_empty()
                        && !uri.is_empty()
                    {
                        ns_prefixes.insert(uri.clone(), prefix.clone());
                    }
                }
            }
            RES_XML_START_ELEMENT_TYPE => {
                if chdr_size + 20 <= chunk.len() {
                    let ext = &chunk[chdr_size..];
                    let name_idx = bytes::u32_le(ext, 4)? as usize;
                    let attr_start = bytes::u16_le(ext, 8)? as usize;
                    let attr_size = (bytes::u16_le(ext, 10)? as usize).max(20);
                    let attr_count = (bytes::u16_le(ext, 12)? as usize).min(512);
                    let tag = strings.get(name_idx).map(String::as_str).unwrap_or("");
                    let indent = "  ".repeat(depth.min(16));
                    let _ = write!(xml, "{indent}<{tag}");

                    let mut elem_name: Option<String> = None;
                    for ai in 0..attr_count {
                        let aoff = attr_start.checked_add(ai.checked_mul(attr_size)?)?;
                        if aoff + 20 > ext.len() {
                            break;
                        }
                        let a = &ext[aoff..aoff + 20];
                        let ns_idx = bytes::u32_le(a, 0)?;
                        let aname_idx = bytes::u32_le(a, 4)? as usize;
                        let raw_val_idx = bytes::u32_le(a, 8)?;
                        let val_type = a[15];
                        let val_data = bytes::u32_le(a, 16)?;
                        let aname = strings.get(aname_idx).map(String::as_str).unwrap_or("");
                        let val_str =
                            format_axml_value(&strings, raw_val_idx, val_type, val_data, resources);
                        let ns_prefix = (ns_idx != u32::MAX)
                            .then(|| strings.get(ns_idx as usize))
                            .flatten()
                            .and_then(|uri| ns_prefixes.get(uri));
                        if let Some(pfx) = ns_prefix {
                            let _ = write!(xml, " {pfx}:{aname}=\"{val_str}\"");
                        } else {
                            let _ = write!(xml, " {aname}=\"{val_str}\"");
                        }

                        match (tag, aname) {
                            ("manifest", "package") => manifest.package = Some(val_str.clone()),
                            ("manifest", "versionName") => {
                                manifest.version_name = Some(val_str.clone())
                            }
                            ("manifest", "versionCode") => {
                                manifest.version_code = Some(val_data as i32 as i64)
                            }
                            ("uses-sdk", "minSdkVersion") => {
                                manifest.min_sdk = Some(val_data as i32 as i64)
                            }
                            ("uses-sdk", "targetSdkVersion") => {
                                manifest.target_sdk = Some(val_data as i32 as i64)
                            }
                            ("application", "debuggable") => {
                                manifest.debuggable = Some(val_data != 0)
                            }
                            ("application", "allowBackup") => {
                                manifest.allow_backup = Some(val_data != 0)
                            }
                            ("uses-permission" | "uses-permission-sdk-23", "name") => {
                                if !val_str.is_empty() && !manifest.permissions.contains(&val_str) {
                                    manifest.permissions.push(val_str.clone());
                                }
                            }
                            ("activity" | "activity-alias" | "service" | "receiver" | "provider", "name") => {
                                elem_name = Some(val_str.clone());
                            }
                            _ => {}
                        }
                    }
                    xml.push_str(">\n");
                    if let Some(cname) = elem_name {
                        match tag {
                            "activity" | "activity-alias" => manifest.activities.push(cname),
                            "service" => manifest.services.push(cname),
                            "receiver" => manifest.receivers.push(cname),
                            "provider" => manifest.providers.push(cname),
                            _ => {}
                        }
                    }
                    depth = depth.saturating_add(1);
                }
            }
            RES_XML_END_ELEMENT_TYPE => {
                depth = depth.saturating_sub(1);
                if chdr_size + 8 <= chunk.len() {
                    let name_idx = bytes::u32_le(&chunk[chdr_size..], 4)? as usize;
                    let tag = strings.get(name_idx).map(String::as_str).unwrap_or("");
                    let indent = "  ".repeat(depth.min(16));
                    let _ = writeln!(xml, "{indent}</{tag}>");
                }
            }
            _ => {}
        }
        pos += csize;
    }

    manifest.xml = xml;
    Some(manifest)
}

fn format_axml_value(
    strings: &[String],
    raw_idx: u32,
    val_type: u8,
    val_data: u32,
    resources: Option<&super::arsc::ResourceTable>,
) -> String {
    if raw_idx != u32::MAX
        && let Some(s) = strings.get(raw_idx as usize)
    {
        return s.clone();
    }
    match val_type {
        0x03 => strings
            .get(val_data as usize)
            .cloned()
            .unwrap_or_else(|| format!("@str/{val_data}")),
        0x01 => resources
            .and_then(|rt| rt.format_xml_ref(val_data))
            .unwrap_or_else(|| format!("@0x{val_data:08x}")),
        0x10 => format!("{}", val_data as i32),
        0x11 => format!("0x{val_data:x}"),
        0x12 => if val_data != 0 { "true" } else { "false" }.to_string(),
        0x04 => format!("{}", f32::from_bits(val_data)),
        _ => format!("0x{val_data:x}"),
    }
}

pub(super) fn parse_string_pool(chunk: &[u8]) -> Vec<String> {
    if chunk.len() < 28 {
        return Vec::new();
    }
    let string_count = (bytes::u32_le(chunk, 8).unwrap_or(0) as usize).min(200_000);
    let flags = bytes::u32_le(chunk, 16).unwrap_or(0);
    let strings_start = bytes::u32_le(chunk, 20).unwrap_or(0) as usize;
    let is_utf8 = (flags & UTF8_FLAG) != 0;

    let mut out = Vec::with_capacity(string_count.min(4096));
    for i in 0..string_count {
        let Some(off_pos) = 28usize.checked_add(i * 4) else {
            break;
        };
        let Some(rel) = bytes::u32_le(chunk, off_pos).map(|v| v as usize) else {
            break;
        };
        let Some(spos) = strings_start.checked_add(rel) else {
            out.push(String::new());
            continue;
        };
        if spos >= chunk.len() {
            out.push(String::new());
            continue;
        }
        let s = if is_utf8 {
            read_pool_utf8(&chunk[spos..])
        } else {
            read_pool_utf16(&chunk[spos..])
        };
        out.push(s);
    }
    out
}

fn read_pool_utf8(slice: &[u8]) -> String {
    let mut p = 0usize;
    // Skip UTF-16 character length (1 or 2 bytes)
    let Some(&b0) = slice.get(p) else {
        return String::new();
    };
    p += if (b0 & 0x80) != 0 { 2 } else { 1 };
    // Read UTF-8 byte length (1 or 2 bytes)
    let Some(&l0) = slice.get(p) else {
        return String::new();
    };
    let byte_len = if (l0 & 0x80) != 0 {
        let Some(&l1) = slice.get(p + 1) else {
            return String::new();
        };
        p += 2;
        (((l0 & 0x7f) as usize) << 8) | (l1 as usize)
    } else {
        p += 1;
        l0 as usize
    };
    let end = p.saturating_add(byte_len).min(slice.len());
    String::from_utf8_lossy(&slice[p..end]).into_owned()
}

fn read_pool_utf16(slice: &[u8]) -> String {
    let mut p = 0usize;
    let Some(u0) = bytes::u16_le(slice, p) else {
        return String::new();
    };
    let char_len = if (u0 & 0x8000) != 0 {
        let Some(u1) = bytes::u16_le(slice, p + 2) else {
            return String::new();
        };
        p += 4;
        (((u0 & 0x7fff) as usize) << 16) | (u1 as usize)
    } else {
        p += 2;
        u0 as usize
    };
    let max_chars = char_len.min((slice.len().saturating_sub(p)) / 2).min(65_536);
    let mut units = Vec::with_capacity(max_chars);
    for i in 0..max_chars {
        if let Some(u) = bytes::u16_le(slice, p + i * 2) {
            units.push(u);
        }
    }
    String::from_utf16_lossy(&units)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_axml() -> Vec<u8> {
        let strs = [
            "manifest",
            "package",
            "com.example.demo",
            "versionCode",
            "uses-sdk",
            "minSdkVersion",
            "uses-permission",
            "name",
            "android.permission.INTERNET",
            "activity",
            ".MainActivity",
        ];
        // Build UTF-8 string pool chunk
        let mut sdata = Vec::new();
        let mut offsets = Vec::new();
        for s in &strs {
            offsets.push(sdata.len() as u32);
            sdata.push(s.len() as u8); // utf16 len
            sdata.push(s.len() as u8); // utf8 len
            sdata.extend_from_slice(s.as_bytes());
            sdata.push(0);
        }
        while !sdata.len().is_multiple_of(4) {
            sdata.push(0);
        }
        let strings_start = 28 + strs.len() * 4;
        let pool_size = strings_start + sdata.len();
        let mut pool = Vec::new();
        pool.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
        pool.extend_from_slice(&28u16.to_le_bytes());
        pool.extend_from_slice(&(pool_size as u32).to_le_bytes());
        pool.extend_from_slice(&(strs.len() as u32).to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes()); // styleCount
        pool.extend_from_slice(&UTF8_FLAG.to_le_bytes());
        pool.extend_from_slice(&(strings_start as u32).to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes()); // stylesStart
        for o in offsets {
            pool.extend_from_slice(&o.to_le_bytes());
        }
        pool.extend_from_slice(&sdata);

        let start_elem = |tag: u32, attrs: &[(u32, u32, u8, u32)]| -> Vec<u8> {
            let size = 16 + 20 + attrs.len() * 20;
            let mut c = Vec::new();
            c.extend_from_slice(&RES_XML_START_ELEMENT_TYPE.to_le_bytes());
            c.extend_from_slice(&16u16.to_le_bytes());
            c.extend_from_slice(&(size as u32).to_le_bytes());
            c.extend_from_slice(&1u32.to_le_bytes()); // line
            c.extend_from_slice(&u32::MAX.to_le_bytes()); // comment
            // ext: ns, name, attrStart(20), attrSize(20), attrCount, idIdx, classIdx, styleIdx
            c.extend_from_slice(&u32::MAX.to_le_bytes());
            c.extend_from_slice(&tag.to_le_bytes());
            c.extend_from_slice(&20u16.to_le_bytes());
            c.extend_from_slice(&20u16.to_le_bytes());
            c.extend_from_slice(&(attrs.len() as u16).to_le_bytes());
            c.extend_from_slice(&0u16.to_le_bytes());
            c.extend_from_slice(&0u16.to_le_bytes());
            c.extend_from_slice(&0u16.to_le_bytes());
            for &(aname, raw, vtype, vdata) in attrs {
                c.extend_from_slice(&u32::MAX.to_le_bytes()); // ns
                c.extend_from_slice(&aname.to_le_bytes());
                c.extend_from_slice(&raw.to_le_bytes());
                c.extend_from_slice(&8u16.to_le_bytes()); // Res_value size
                c.push(0); // res0
                c.push(vtype);
                c.extend_from_slice(&vdata.to_le_bytes());
            }
            c
        };
        let end_elem = |tag: u32| -> Vec<u8> {
            let mut c = Vec::new();
            c.extend_from_slice(&RES_XML_END_ELEMENT_TYPE.to_le_bytes());
            c.extend_from_slice(&16u16.to_le_bytes());
            c.extend_from_slice(&24u32.to_le_bytes());
            c.extend_from_slice(&1u32.to_le_bytes());
            c.extend_from_slice(&u32::MAX.to_le_bytes());
            c.extend_from_slice(&u32::MAX.to_le_bytes());
            c.extend_from_slice(&tag.to_le_bytes());
            c
        };

        let mut body = Vec::new();
        body.extend_from_slice(&pool);
        body.extend_from_slice(&start_elem(0, &[(1, 2, 0x03, 2), (3, u32::MAX, 0x10, 42)]));
        body.extend_from_slice(&start_elem(4, &[(5, u32::MAX, 0x10, 24)]));
        body.extend_from_slice(&end_elem(4));
        body.extend_from_slice(&start_elem(6, &[(7, 8, 0x03, 8)]));
        body.extend_from_slice(&end_elem(6));
        body.extend_from_slice(&start_elem(9, &[(7, 10, 0x03, 10)]));
        body.extend_from_slice(&end_elem(9));
        body.extend_from_slice(&end_elem(0));

        let mut root = Vec::new();
        root.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
        root.extend_from_slice(&8u16.to_le_bytes());
        root.extend_from_slice(&((8 + body.len()) as u32).to_le_bytes());
        root.extend_from_slice(&body);
        root
    }

    #[test]
    fn unpacks_synthetic_apk_with_axml_and_multidex() {
        let axml = build_synthetic_axml();
        let mut dex1 = vec![0u8; 112];
        dex1[0..8].copy_from_slice(b"dex\n035\0");
        dex1[36..40].copy_from_slice(&112u32.to_le_bytes());
        dex1[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        let mut dex2 = dex1.clone();
        dex2[4..7].copy_from_slice(b"039");
        let fake_so = b"\x7fELF\x02\x01\x01\x00".to_vec();

        let zip = crate::jvm::jar::write_zip(&[
            ("AndroidManifest.xml".into(), axml),
            ("classes2.dex".into(), dex2),
            ("classes.dex".into(), dex1),
            ("lib/arm64-v8a/libnative.so".into(), fake_so),
        ]);

        let apk = extract_apk(&zip).expect("extract synthetic apk");
        assert_eq!(apk.dex_files.len(), 2);
        assert_eq!(apk.dex_files[0].path, "classes.dex");
        assert_eq!(apk.dex_files[1].path, "classes2.dex");
        assert_eq!(apk.native_libs.len(), 1);
        let m = apk.manifest.as_ref().expect("manifest");
        assert_eq!(m.package.as_deref(), Some("com.example.demo"));
        assert_eq!(m.version_code, Some(42));
        assert_eq!(m.min_sdk, Some(24));
        assert_eq!(m.permissions, vec!["android.permission.INTERNET"]);
        assert_eq!(m.activities, vec![".MainActivity"]);
        assert!(apk.summary("demo.apk").contains("com.example.demo"));
    }

    #[test]
    fn adds_synthetic_apk_into_kire_db_project_and_extracts_methods_types_strings() {
        use crate::dex::test_builder::{SynthDex, SynthMethod};
        use crate::dex::{ACC_PUBLIC, ACC_STATIC};

        let strings: Vec<String> = [
            "Lcom/example/Greeter;",
            "Ljava/lang/Object;",
            "Ljava/lang/String;",
            "L",
            "hello",
            "Welcome from DEX!",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        // Types: 0=Greeter, 1=Object, 2=String
        let types = vec![0, 1, 2];
        // Proto 0: ()Ljava/lang/String;
        let protos = vec![(3, 2, vec![])];
        // Method 0: static String hello() { return "Welcome from DEX!"; }
        // 0: const-string v0, 5 [0x001a, 5]
        // 2: return-object v0   [0x0011]
        let hello = SynthMethod {
            class_idx: 0,
            proto_idx: 0,
            name_idx: 4,
            access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false,
            registers_size: 1,
            ins_size: 0,
            outs_size: 0,
            insns: vec![0x001a, 5, 0x0011],
            tries: Vec::new(),
            param_names: Vec::new(),
        };
        let dex_bytes = SynthDex {
            strings,
            types,
            protos,
            fields: Vec::new(),
            methods: vec![hello],
            class_idx: 0,
            class_access: ACC_PUBLIC,
            super_idx: 1,
            source_file_idx: None,
        }
        .build();

        let apk_bytes = crate::jvm::jar::write_zip(&[
            ("AndroidManifest.xml".into(), build_synthetic_axml()),
            ("classes.dex".into(), dex_bytes),
        ]);

        let tmp = std::env::temp_dir().join(format!(
            "kire-apk-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let apk_path = tmp.join("demo.apk");
        let proj_path = tmp.join("demo.kire");
        std::fs::write(&apk_path, &apk_bytes).expect("write apk");

        let mut conn = crate::db::open(&proj_path, true).expect("open project");
        let log = crate::db::add_paths(
            &mut conn,
            std::slice::from_ref(&apk_path),
            false,
            false,
            crate::db::SystemLibs::Exports,
            crate::db::Embed::Added,
            false,
        )
        .expect("add apk");
        assert!(log.contains("extracted 1 DEX file"), "{log}");
        assert!(log.contains("com.example.demo"), "{log}");

        // Verify functions, types, and referenced DEX strings were indexed in SQLite
        let fn_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM functions", [], |r| r.get(0))
            .expect("fn count");
        assert_eq!(fn_count, 1);
        let ty_name: String = conn
            .query_row("SELECT name FROM types LIMIT 1", [], |r| r.get(0))
            .expect("type name");
        assert_eq!(ty_name, "com.example.Greeter");
        let str_text: String = conn
            .query_row(
                "SELECT text FROM strings WHERE origin = 'dex-const' LIMIT 1",
                [],
                |r| r.get(0),
            )
            .expect("dex string");
        assert_eq!(str_text, "Welcome from DEX!");

        // Verify the carved DEX file on disk decompiles & disassembles cleanly
        let dex_path: String = conn
            .query_row("SELECT path FROM binaries LIMIT 1", [], |r| r.get(0))
            .expect("binary path");
        let carved_bytes = std::fs::read(&dex_path).expect("read carved dex");
        let dec = crate::decompile_bytes(&dex_path, &carved_bytes).expect("decompile carved dex");
        assert!(dec.contains("Welcome from DEX!"), "{dec}");
        let dis = crate::disassemble_bytes(&dex_path, &carved_bytes).expect("disasm carved dex");
        assert!(dis.contains("const-string"), "{dis}");
        // Also verify `AndroidManifest.xml` was decoded next to the carved DEX
        let manifest_path = std::path::Path::new(&dex_path)
            .parent()
            .expect("parent")
            .join("AndroidManifest.xml");
        let manifest_xml = std::fs::read_to_string(&manifest_path).expect("read manifest xml");
        assert!(manifest_xml.contains("com.example.demo"), "{manifest_xml}");

        drop(conn);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parses_apk_signing_block_v2_and_extracts_signer_cert() {
        fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if body.len() < 128 {
                out.push(body.len() as u8);
            } else {
                out.push(0x81);
                out.push(body.len() as u8);
            }
            out.extend_from_slice(body);
            out
        }
        fn lp(b: &[u8]) -> Vec<u8> {
            let mut out = (b.len() as u32).to_le_bytes().to_vec();
            out.extend_from_slice(b);
            out
        }

        // Minimal DER X.509 cert with CN=Kire Test
        let oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]); // 2.5.4.3
        let cn_val = der_tlv(0x0c, b"Kire Test");
        let atv = der_tlv(0x30, &[oid_cn, cn_val].concat());
        let rdn = der_tlv(0x31, &atv);
        let name = der_tlv(0x30, &rdn);
        let serial = der_tlv(0x02, &[0x01]);
        let alg_id = der_tlv(0x30, &der_tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]));
        let t1 = der_tlv(0x17, b"260101000000Z");
        let t2 = der_tlv(0x17, b"360101000000Z");
        let validity = der_tlv(0x30, &[t1, t2].concat());
        let spki_alg = der_tlv(0x30, &der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]));
        let spki_bits = der_tlv(0x03, &[0x00, 0x04, 0x01, 0x02]);
        let spki = der_tlv(0x30, &[spki_alg, spki_bits].concat());
        let tbs = der_tlv(
            0x30,
            &[serial, alg_id.clone(), name.clone(), validity, name, spki].concat(),
        );
        let sig_bits = der_tlv(0x03, &[0x00, 0xde, 0xad]);
        let cert_der = der_tlv(0x30, &[tbs, alg_id, sig_bits].concat());

        // Wrap in APK Sig Block v2 (id 0x7109871a):
        // signers = lp(signer), signer = lp(signed_data), signed_data = lp(digests) + lp(lp(cert))
        let signed_data = [lp(&[]), lp(&lp(&cert_der)), lp(&[])].concat();
        let signer = lp(&signed_data);
        let signers_seq = lp(&signer);
        let v2_val = lp(&signers_seq);

        let mut pair = Vec::new();
        pair.extend_from_slice(&((4 + v2_val.len()) as u64).to_le_bytes());
        pair.extend_from_slice(&0x7109_871au32.to_le_bytes());
        pair.extend_from_slice(&v2_val);

        let block_size = (pair.len() + 24) as u64;
        let mut fake_apk = vec![0u8; 16]; // pretend local file entries
        fake_apk.extend_from_slice(&block_size.to_le_bytes());
        fake_apk.extend_from_slice(&pair);
        fake_apk.extend_from_slice(&block_size.to_le_bytes());
        fake_apk.extend_from_slice(b"APK Sig Block 42");
        let cd_off = fake_apk.len();

        let signers = parse_apk_signing_block(&fake_apk, cd_off);
        assert_eq!(signers.len(), 1);
        assert_eq!(signers[0].scheme, "v2");
        assert_eq!(signers[0].cert.subject, "CN=Kire Test");
    }

    #[test]
    fn unpacks_split_xapk_bundle_with_base_abi_and_feature_splits() {
        let axml = build_synthetic_axml();
        let mut base_dex = vec![0u8; 112];
        base_dex[0..8].copy_from_slice(b"dex\n035\0");
        base_dex[36..40].copy_from_slice(&112u32.to_le_bytes());
        base_dex[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        let mut feature_dex = base_dex.clone();
        feature_dex[4..7].copy_from_slice(b"039");
        let fake_so = b"\x7fELF\x02\x01\x01\x00".to_vec();

        let base_apk = crate::jvm::jar::write_zip(&[
            ("AndroidManifest.xml".into(), axml),
            ("classes.dex".into(), base_dex),
        ]);
        let abi_apk = crate::jvm::jar::write_zip(&[(
            "lib/arm64-v8a/libnative.so".into(),
            fake_so,
        )]);
        let feature_apk =
            crate::jvm::jar::write_zip(&[("classes.dex".into(), feature_dex)]);

        let xapk = crate::jvm::jar::write_zip(&[
            ("manifest.json".into(), br#"{"xapk_version":2}"#.to_vec()),
            ("config.arm64_v8a.apk".into(), abi_apk),
            ("feature.apk".into(), feature_apk),
            ("base.apk".into(), base_apk),
        ]);

        let apk = extract_apk(&xapk).expect("extract split xapk bundle");
        assert_eq!(apk.dex_files.len(), 2);
        assert_eq!(apk.dex_files[0].path, "classes.dex");
        assert_eq!(apk.dex_files[1].path, "feature_classes.dex");
        assert_eq!(apk.native_libs.len(), 1);
        assert_eq!(apk.native_libs[0].path, "lib/arm64-v8a/libnative.so");
        let m = apk.manifest.as_ref().expect("merged manifest");
        assert_eq!(m.package.as_deref(), Some("com.example.demo"));
    }
}
