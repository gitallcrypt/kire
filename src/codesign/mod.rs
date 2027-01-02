//! Code signatures: whether a signed binary is still the bytes that were
//! signed, and who signed it, as embedded. Nothing here decides trust
//! (no certificate store, no revocation): the person checks the signer
//! where the binary is meant to run.
//!
//! - PE: Authenticode (the certificate table: PKCS #7 SignedData over the
//!   file's hash without its checksum and the table), nested signatures.
//! - Mach-O: the code signature's CodeDirectory (each page's hash, the
//!   requirements and entitlements), and its CMS signature, if any.
//! - ELF: Linux kernel modules' appended signature; a `.signature`
//!   section (bsign, DigSig) is noted.

mod cms;
mod crypto;
mod der;

use crypto::{Alg, hex};
use serde_json::{Value, json};

pub use cms::Cert;

/// Parse X.509 certificates embedded in a raw CMS / PKCS #7 SignedData block
/// (e.g. Android APK `META-INF/*.RSA`, `.DSA`, `.EC`).
pub fn parse_cms_certs(raw: &[u8]) -> Vec<Cert> {
    cms::signed(raw).map(|s| s.certs).unwrap_or_default()
}

/// Parse a single DER-encoded X.509 certificate (e.g. from APK Signature Scheme v2/v3).
pub fn parse_x509_cert(raw: &[u8]) -> Option<Cert> {
    cms::cert(raw)
}

/// One signature found in a binary.
#[derive(Debug, Default)]
pub struct Signature {
    /// `Authenticode`, `Apple code signature`, `Linux module signature`.
    pub kind: String,
    /// The bytes are the ones signed: Some(true), Some(false) (modified),
    /// None (couldn't tell).
    pub intact: Option<bool>,
    /// The signer's signature over what was signed holds (RSA checked;
    /// None: not checked, an EC key or no certificate).
    pub signature_valid: Option<bool>,
    pub digest: String,
    pub signer: Option<Cert>,
    /// The other certificates embedded (the chain, as given).
    pub chain: Vec<Cert>,
    pub signing_time: Option<String>,
    pub timestamp: Option<String>,
    /// What was checked and what was found (`page 3 changed`).
    pub notes: Vec<String>,
    /// Format-specific facts (Apple's identifier, team, flags,
    /// entitlements).
    pub facts: Vec<(String, String)>,
}

/// What a binary's signatures show.
#[derive(Debug, Default)]
pub struct Report {
    pub signatures: Vec<Signature>,
    pub notes: Vec<String>,
}

/// The signatures in a file's bytes (a whole file: a fat Mach-O's
/// slices each).
pub fn report(data: &[u8]) -> Report {
    let mut r = Report::default();
    if data.starts_with(b"MZ") {
        pe(data, &mut r);
    } else if data.len() >= 8
        && (&data[..4] == b"\xca\xfe\xba\xbe" || &data[..4] == b"\xbe\xba\xfe\xca")
    {
        // Fat: each slice.
        let be = data[0] == 0xca;
        let rd = |o: usize| -> u32 {
            let b: [u8; 4] = data
                .get(o..o + 4)
                .and_then(|s| s.try_into().ok())
                .unwrap_or([0; 4]);
            if be {
                u32::from_be_bytes(b)
            } else {
                u32::from_le_bytes(b)
            }
        };
        let n = rd(4).min(32) as usize;
        for i in 0..n {
            let at = 8 + i * 20;
            let (off, size) = (rd(at + 8) as usize, rd(at + 12) as usize);
            if let Some(slice) = data.get(off..off.saturating_add(size)) {
                let mut sub = Report::default();
                macho(slice, &mut sub);
                for mut s in sub.signatures {
                    s.notes.insert(0, format!("slice {} at {off:#x}", i + 1));
                    r.signatures.push(s);
                }
            }
        }
    } else if data.len() >= 4 && matches!(&data[..4], b"\xcf\xfa\xed\xfe" | b"\xce\xfa\xed\xfe") {
        macho(data, &mut r);
    } else if data.starts_with(b"\x7fELF") {
        elf(data, &mut r);
    }
    if r.signatures.is_empty() && r.notes.is_empty() {
        r.notes.push("not signed".into());
    }
    r
}

fn u16le(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(o..o + 2)?.try_into().ok()?))
}
fn u32le(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(o..o + 4)?.try_into().ok()?))
}
fn u32be(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(d.get(o..o + 4)?.try_into().ok()?))
}

/// A SignedData's first signer as a `Signature`: certificates, times,
/// the signer's signature checked against `content_digest` when it has
/// no signed attributes.
fn from_signed(
    kind: &str,
    sd: &cms::Signed,
    content_digest: Option<&[u8]>,
) -> (Signature, Option<cms::Signer>) {
    let mut s = Signature {
        kind: kind.into(),
        ..Default::default()
    };
    let Some(mut first) = sd.signers.first().map(|x| cms::Signer {
        digest_alg: x.digest_alg,
        message_digest: x.message_digest.clone(),
        valid: None,
        cert: x.cert,
        signing_time: x.signing_time.clone(),
        timestamp: x.timestamp.clone(),
        nested: x.nested.clone(),
        sid: x.sid.clone(),
        has_signed_attrs: x.has_signed_attrs,
        signature: x.signature.clone(),
        signed_attrs_der: x.signed_attrs_der.clone(),
    }) else {
        s.notes.push("no signer".into());
        return (s, None);
    };
    cms::check(&mut first, &sd.certs, content_digest);
    s.signature_valid = first.valid;
    if first.valid.is_none() {
        s.notes.push(match first.cert.and_then(|i| sd.certs.get(i)) {
            Some(c) if c.rsa.is_none() => format!("the signer's {} signature not checked", c.key),
            Some(_) => "the signer's signature not checked".into(),
            None => match &first.sid {
                Some((iss, ser)) => format!(
                    "signed with the key of the certificate issued by {iss}, serial {ser}, which isn't embedded: signature not checked"
                ),
                None => "the signer's certificate isn't embedded: signature not checked".into(),
            },
        });
    }
    s.signer = first.cert.and_then(|i| sd.certs.get(i)).cloned();
    s.chain = sd
        .certs
        .iter()
        .enumerate()
        .filter(|(i, _)| Some(*i) != first.cert)
        .map(|(_, c)| c.clone())
        .collect();
    s.signing_time = first.signing_time.clone();
    s.timestamp = first.timestamp.clone();
    s.digest = first
        .digest_alg
        .map(|a| a.name().to_string())
        .unwrap_or_default();
    (s, Some(first))
}

/// PE: the certificate table's Authenticode signatures.
fn pe(d: &[u8], r: &mut Report) {
    let Some(pe_off) = u32le(d, 0x3c).map(|v| v as usize) else {
        return;
    };
    if d.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return;
    }
    let opt = pe_off + 24;
    let Some(magic) = u16le(d, opt) else { return };
    let dirs = match magic {
        0x10b => opt + 96,
        0x20b => opt + 112,
        _ => return,
    };
    let checksum = opt + 64;
    let secdir = dirs + 4 * 8;
    let (Some(off), Some(size)) = (u32le(d, secdir), u32le(d, secdir + 4)) else {
        return;
    };
    let (off, size) = (off as usize, size as usize);
    if off == 0 || size == 0 {
        return;
    }
    if off.checked_add(size).is_none_or(|e| e > d.len()) {
        r.notes
            .push("the certificate table runs past the end of the file".into());
        return;
    }
    // The file's Authenticode hash: everything but the checksum, the
    // certificate table's directory entry and the table.
    let file_hash = |alg: Alg| {
        alg.digest(&[
            &d[..checksum],
            &d[checksum + 4..secdir],
            &d[secdir + 8..off],
            &d[off + size..],
        ])
    };
    let mut at = off;
    while at + 8 <= off + size {
        let len = u32le(d, at).unwrap_or(0) as usize;
        let kind = u16le(d, at + 6).unwrap_or(0);
        if len < 8 || at + len > off + size {
            break;
        }
        if kind == 2 {
            authenticode(&d[at + 8..at + len], &file_hash, "Authenticode", r);
        } else {
            r.notes
                .push(format!("a certificate of type {kind:#x} not read"));
        }
        at += (len + 7) & !7;
    }
}

fn authenticode(blob: &[u8], file_hash: &dyn Fn(Alg) -> Vec<u8>, kind: &str, r: &mut Report) {
    let Some(sd) = cms::signed(blob) else {
        r.notes.push(format!("{kind}: unreadable PKCS #7"));
        return;
    };
    let (mut s, first) = from_signed(kind, &sd, None);
    if sd.content_type != "1.3.6.1.4.1.311.2.1.4" {
        s.notes.push(format!(
            "content of type {} (not SpcIndirectDataContent)",
            sd.content_type
        ));
    }
    // SpcIndirectDataContent: { data, DigestInfo { alg, digest } }
    let indirect = sd
        .content
        .as_deref()
        .and_then(|c| der::read(c).map(|x| x.0));
    let digest_info = indirect.and_then(|t| der::children(&t).get(1).copied());
    let (alg, signed_hash) = match digest_info {
        Some(di) => {
            let p = der::children(&di);
            (
                p.first()
                    .and_then(|a| der::children(a).first().map(|o| der::oid(o.value)))
                    .and_then(|o| Alg::from_oid(&o)),
                p.get(1).map(|o| o.value.to_vec()),
            )
        }
        None => (None, None),
    };
    match (alg, signed_hash) {
        (Some(alg), Some(want)) => {
            let got = file_hash(alg);
            s.intact = Some(got == want);
            s.notes.push(format!(
                "file's {} {} the signed one ({})",
                alg.name(),
                if got == want {
                    "matches"
                } else {
                    "differs from"
                },
                hex(&want)
            ));
            s.digest = alg.name().into();
        }
        _ => s.notes.push("the signed file digest isn't readable".into()),
    }
    // The signed content's own digest (the messageDigest attribute).
    if let (Some(f), Some(v)) = (&first, &sd.content_value)
        && let (Some(a), Some(md)) = (f.digest_alg, &f.message_digest)
        && a.digest(&[v]) != *md
    {
        s.intact = Some(false);
        s.notes
            .push("the signed content's digest doesn't match its messageDigest".into());
    }
    let nested = first.map(|f| f.nested).unwrap_or_default();
    r.signatures.push(s);
    for n in nested {
        authenticode(&n, file_hash, "Authenticode (nested)", r);
    }
}

/// Mach-O: LC_CODE_SIGNATURE's superblob.
fn macho(d: &[u8], r: &mut Report) {
    let is64 = d.starts_with(b"\xcf\xfa\xed\xfe");
    let (Some(ncmds), Some(_)) = (u32le(d, 16), u32le(d, 20)) else {
        return;
    };
    let mut at = if is64 { 32 } else { 28 };
    let mut sig = None;
    for _ in 0..ncmds.min(4096) {
        let (Some(cmd), Some(size)) = (u32le(d, at), u32le(d, at + 4)) else {
            break;
        };
        if cmd == 0x1d {
            sig = Some((
                u32le(d, at + 8).unwrap_or(0) as usize,
                u32le(d, at + 12).unwrap_or(0) as usize,
            ));
        }
        if size < 8 {
            break;
        }
        at += size as usize;
    }
    let Some((off, size)) = sig else { return };
    let Some(blob) = d.get(off..off + size) else {
        r.notes
            .push("the code signature runs past the end of the file".into());
        return;
    };
    if u32be(blob, 0) != Some(0xfade0cc0) {
        r.notes
            .push("the code signature isn't an embedded signature superblob".into());
        return;
    }
    let count = u32be(blob, 8).unwrap_or(0).min(64) as usize;
    let mut slots: Vec<(u32, &[u8])> = Vec::new();
    for i in 0..count {
        let (Some(t), Some(o)) = (u32be(blob, 12 + i * 8), u32be(blob, 16 + i * 8)) else {
            break;
        };
        let o = o as usize;
        let Some(len) = u32be(blob, o + 4) else {
            continue;
        };
        if let Some(b) = blob.get(o..o + len as usize) {
            slots.push((t, b));
        }
    }
    let slot = |t: u32| slots.iter().find(|s| s.0 == t).map(|s| s.1);
    let Some(cd) = slot(0) else {
        r.notes.push("no code directory".into());
        return;
    };
    let mut s = Signature {
        kind: "Apple code signature".into(),
        ..Default::default()
    };
    let version = u32be(cd, 8).unwrap_or(0);
    let flags = u32be(cd, 12).unwrap_or(0);
    let hash_off = u32be(cd, 16).unwrap_or(0) as usize;
    let ident_off = u32be(cd, 20).unwrap_or(0) as usize;
    let n_special = u32be(cd, 24).unwrap_or(0) as usize;
    let n_code = u32be(cd, 28).unwrap_or(0) as usize;
    let code_limit = u32be(cd, 32).unwrap_or(0) as usize;
    let hash_size = *cd.get(36).unwrap_or(&0) as usize;
    let hash_type = *cd.get(37).unwrap_or(&0);
    let page = 1usize << (*cd.get(39).unwrap_or(&12)).min(24);
    let cstr = |o: usize| -> Option<String> {
        let b = cd.get(o..)?;
        let end = b.iter().position(|&c| c == 0)?;
        Some(String::from_utf8_lossy(&b[..end]).into_owned())
    };
    if let Some(id) = cstr(ident_off) {
        s.facts.push(("identifier".into(), id));
    }
    if version >= 0x20200
        && let Some(t) = u32be(cd, 48).filter(|&t| t != 0)
        && let Some(team) = cstr(t as usize)
    {
        s.facts.push(("team".into(), team));
    }
    let mut fl = Vec::new();
    for (bit, name) in [
        (0x2, "ad hoc"),
        (0x100, "hard"),
        (0x200, "kill"),
        (0x800, "restrict"),
        (0x1000, "enforcement"),
        (0x2000, "library validation"),
        (0x10000, "hardened runtime"),
        (0x20000, "linker-signed"),
    ] {
        if flags & bit != 0 {
            fl.push(name);
        }
    }
    s.facts.push((
        "flags".into(),
        if fl.is_empty() {
            "none".into()
        } else {
            fl.join(", ")
        },
    ));
    let alg = match hash_type {
        1 => Some(Alg::Sha1),
        2 | 3 => Some(Alg::Sha256),
        4 => Some(Alg::Sha384),
        _ => None,
    };
    let Some(alg) = alg else {
        s.notes.push(format!("hash type {hash_type} not checked"));
        r.signatures.push(s);
        return;
    };
    s.digest = alg.name().into();
    // Each page's hash.
    let mut changed = Vec::new();
    for i in 0..n_code {
        let start = i * page;
        let end = ((i + 1) * page).min(code_limit);
        let (Some(data), Some(want)) = (
            d.get(start..end),
            cd.get(hash_off + i * hash_size..hash_off + (i + 1) * hash_size),
        ) else {
            changed.push(i);
            continue;
        };
        if alg.digest(&[data])[..hash_size] != *want {
            changed.push(i);
        }
    }
    // The special slots: requirements (2), entitlements (5), DER
    // entitlements (7).
    for (k, t, what) in [
        (2usize, 2u32, "requirements"),
        (5, 5, "entitlements"),
        (7, 7, "DER entitlements"),
    ] {
        if k > n_special || hash_off < k * hash_size {
            continue;
        }
        let Some(want) = cd.get(hash_off - k * hash_size..hash_off - (k - 1) * hash_size) else {
            continue;
        };
        if want.iter().all(|&b| b == 0) {
            continue;
        }
        match slot(t) {
            Some(b) if alg.digest(&[b])[..hash_size] == *want => {}
            _ => s.notes.push(format!("the {what} don't match their hash")),
        }
    }
    if let Some(e) = slot(5) {
        let text = String::from_utf8_lossy(e.get(8..).unwrap_or(&[])).into_owned();
        let keys: Vec<&str> = text
            .split("<key>")
            .skip(1)
            .filter_map(|k| k.split("</key>").next())
            .collect();
        if !keys.is_empty() {
            s.facts.push(("entitlements".into(), keys.join(", ")));
        }
    }
    let special_ok = !s.notes.iter().any(|n| n.contains("don't match"));
    s.intact = Some(changed.is_empty() && special_ok);
    s.notes.push(if changed.is_empty() {
        format!("all {n_code} pages match their {} hashes", alg.name())
    } else {
        format!(
            "{} of {n_code} pages changed (page {})",
            changed.len(),
            changed
                .iter()
                .take(8)
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )
    });
    // The CMS signature over the code directory.
    match slot(0x10000).filter(|b| b.len() > 8) {
        Some(w) => match cms::signed(&w[8..]) {
            Some(sd) => {
                let (mut cms_sig, first) = from_signed("Apple code signature", &sd, None);
                if let Some(f) = first
                    && let (Some(a), Some(md)) = (f.digest_alg, &f.message_digest)
                    && a.digest(&[cd]) != *md
                {
                    s.intact = Some(false);
                    s.notes
                        .push("the code directory isn't the one signed".into());
                }
                s.signature_valid = cms_sig.signature_valid;
                s.signer = cms_sig.signer.take();
                s.chain = std::mem::take(&mut cms_sig.chain);
                s.signing_time = cms_sig.signing_time.take();
                s.timestamp = cms_sig.timestamp.take();
                s.notes.extend(cms_sig.notes);
            }
            None => s.notes.push("the CMS signature isn't readable".into()),
        },
        None => s.notes.push("no signer (ad hoc: the hashes only)".into()),
    }
    r.signatures.push(s);
}

/// ELF: a Linux kernel module's appended signature; a `.signature`
/// section.
fn elf(d: &[u8], r: &mut Report) {
    const MAGIC: &[u8] = b"~Module signature appended~\n";
    if d.ends_with(MAGIC) && d.len() >= MAGIC.len() + 12 {
        let info = d.len() - MAGIC.len() - 12;
        let id_type = d[info + 2];
        let sig_len = u32be(d, info + 8).unwrap_or(0) as usize;
        let mut s = Signature {
            kind: "Linux module signature".into(),
            ..Default::default()
        };
        let Some(sig_start) = info.checked_sub(sig_len) else {
            s.notes
                .push("the signature's length runs past the start of the file".into());
            r.signatures.push(s);
            return;
        };
        if id_type != 2 {
            s.notes.push(format!(
                "signature of id type {id_type} not read (PKCS #7 is 2)"
            ));
            r.signatures.push(s);
            return;
        }
        let content = &d[..sig_start];
        match cms::signed(&d[sig_start..info]) {
            Some(sd) => {
                let alg = sd.signers.first().and_then(|f| f.digest_alg);
                let digest = alg.map(|a| a.digest(&[content]));
                let (mut m, first) = from_signed("Linux module signature", &sd, digest.as_deref());
                // With signed attributes, the content's digest is in them.
                if let (Some(f), Some(dg)) = (&first, &digest) {
                    if let Some(md) = &f.message_digest {
                        m.intact = Some(md == dg);
                    } else if let Some(v) = m.signature_valid {
                        // Signed straight over the digest: the
                        // signature holding is the bytes being the same.
                        m.intact = Some(v);
                    }
                }
                m.notes.push(format!("{} bytes signed", content.len()));
                r.signatures.push(m);
            }
            None => {
                s.notes.push("the PKCS #7 isn't readable".into());
                r.signatures.push(s);
            }
        }
        return;
    }
    if let Ok(f) = object::File::parse(d) {
        use object::{Object, ObjectSection};
        if f.sections().any(|s| s.name() == Ok(".signature")) {
            r.notes.push(
                "a .signature section (bsign / DigSig, checked by the kernel when run): not read"
                    .into(),
            );
        }
    }
}

fn cert_json(c: &Cert) -> Value {
    json!({
        "subject": c.subject, "issuer": c.issuer, "serial": c.serial,
        "not_before": c.not_before, "not_after": c.not_after,
        "sha1": c.sha1, "sha256": c.sha256, "key": c.key,
        "issued_by_next": c.issued_by_next,
    })
}

impl Report {
    pub fn to_json(&self) -> Value {
        json!({
            "signatures": self.signatures.iter().map(|s| json!({
                "kind": s.kind, "intact": s.intact, "signature_valid": s.signature_valid,
                "digest": s.digest, "signer": s.signer.as_ref().map(cert_json),
                "chain": s.chain.iter().map(cert_json).collect::<Vec<_>>(),
                "signing_time": s.signing_time, "timestamp": s.timestamp,
                "notes": s.notes,
                "facts": s.facts.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "notes": self.notes,
        })
    }

    /// As `--code-signature` prints it.
    pub fn text(&self) -> String {
        use std::fmt::Write as _;
        let mut o = String::new();
        let yn = |v: Option<bool>, y: &str, n: &str| match v {
            Some(true) => y.to_string(),
            Some(false) => n.to_string(),
            None => "not known".to_string(),
        };
        for s in &self.signatures {
            let _ = writeln!(o, "{}:", s.kind);
            let _ = writeln!(
                o,
                "  bytes:      {}",
                yn(s.intact, "unmodified (as signed)", "MODIFIED since signed")
            );
            let sig = if s.signer.is_none()
                && s.signature_valid.is_none()
                && s.notes.iter().any(|n| n.contains("ad hoc"))
            {
                "none (ad hoc)".to_string()
            } else {
                yn(s.signature_valid, "valid (the signer's key)", "INVALID")
            };
            let _ = writeln!(o, "  signature:  {sig}");
            if !s.digest.is_empty() {
                let _ = writeln!(o, "  digest:     {}", s.digest);
            }
            for (k, v) in &s.facts {
                let _ = writeln!(o, "  {:<11} {v}", format!("{k}:"));
            }
            match &s.signer {
                Some(c) => {
                    let _ = writeln!(o, "  signed by:  {}", c.subject);
                    let _ = writeln!(o, "    issuer:   {}", c.issuer);
                    let _ = writeln!(o, "    serial:   {}", c.serial);
                    let _ = writeln!(o, "    valid:    {} to {}", c.not_before, c.not_after);
                    let _ = writeln!(o, "    key:      {}", c.key);
                    if let Some(v) = c.issued_by_next {
                        let _ = writeln!(
                            o,
                            "    issuer:   {}",
                            if v {
                                "its signature on this certificate holds"
                            } else {
                                "its signature on this certificate DOESN'T hold"
                            }
                        );
                    }
                    let _ = writeln!(o, "    sha1:     {}", c.sha1);
                    let _ = writeln!(o, "    sha256:   {}", c.sha256);
                }
                None => {
                    let _ = writeln!(o, "  signed by:  (no certificate)");
                }
            }
            if let Some(t) = &s.signing_time {
                let _ = writeln!(o, "  signed at:  {t} (the signer's clock)");
            }
            if let Some(t) = &s.timestamp {
                let _ = writeln!(o, "  timestamp:  {t}");
            }
            for c in &s.chain {
                let _ = writeln!(
                    o,
                    "  chain:      {}{}",
                    c.subject,
                    match c.issued_by_next {
                        Some(true) => "  (its issuer's signature holds)",
                        Some(false) => "  (its issuer's signature DOESN'T hold)",
                        None => "",
                    }
                );
            }
            for n in &s.notes {
                let _ = writeln!(o, "  note:       {n}");
            }
        }
        for n in &self.notes {
            let _ = writeln!(o, "{n}");
        }
        o
    }
}
