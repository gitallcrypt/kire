//! CMS SignedData (PKCS #7) and the X.509 certificates in it: who
//! signed, what was signed, and whether the signer's signature holds.

use super::crypto::{Alg, EcCurve, ecdsa_verify, hex, rsa_verify};
use super::der::{self, Tlv, children};

/// A certificate as embedded.
#[derive(Clone, Debug, Default)]
pub struct Cert {
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub not_before: String,
    pub not_after: String,
    pub sha1: String,
    pub sha256: String,
    /// `RSA 2048`, `EC P-256`.
    pub key: String,
    /// Its signature checked with the key of the certificate that issued
    /// it (when that one is embedded too and RSA).
    pub issued_by_next: Option<bool>,
    // For checking.
    pub(crate) rsa: Option<(Vec<u8>, Vec<u8>)>,
    pub(crate) ec: Option<(EcCurve, Vec<u8>)>,
    pub(crate) issuer_raw: Vec<u8>,
    pub(crate) subject_raw: Vec<u8>,
    pub(crate) serial_raw: Vec<u8>,
    pub(crate) tbs: Vec<u8>,
    pub(crate) sig_alg: String,
    pub(crate) sig: Vec<u8>,
}

/// `CN=Example, O=Example Ltd, C=US`.
pub fn name(t: &Tlv) -> String {
    let mut parts = Vec::new();
    for rdn in children(t) {
        for atv in children(&rdn) {
            let c = children(&atv);
            let (Some(o), Some(v)) = (c.first(), c.get(1)) else {
                continue;
            };
            let key = match der::oid(o.value).as_str() {
                "2.5.4.3" => "CN".to_string(),
                "2.5.4.6" => "C".to_string(),
                "2.5.4.7" => "L".to_string(),
                "2.5.4.8" => "ST".to_string(),
                "2.5.4.10" => "O".to_string(),
                "2.5.4.11" => "OU".to_string(),
                "2.5.4.5" => "serialNumber".to_string(),
                "1.2.840.113549.1.9.1" => "emailAddress".to_string(),
                "0.9.2342.19200300.100.1.1" => "UID".to_string(),
                o => o.to_string(),
            };
            parts.push(format!("{key}={}", der::text(v)));
        }
    }
    parts.join(", ")
}

pub fn cert(raw: &[u8]) -> Option<Cert> {
    let (c, _) = der::read(raw)?;
    let top = children(&c);
    let tbs = top.first()?;
    let alg = top
        .get(1)
        .and_then(|a| children(a).first().map(|o| der::oid(o.value)));
    let sig = top.get(2)?;
    let f = children(tbs);
    // (version [0] is optional.)
    let i0 = usize::from(f.first()?.tag == 0xa0);
    let serial = f.get(i0)?;
    let issuer = f.get(i0 + 2)?;
    let validity = children(f.get(i0 + 3)?);
    let subject = f.get(i0 + 4)?;
    let spki = children(f.get(i0 + 5)?);
    let key_alg = spki.first().map(|a| children(a)).unwrap_or_default();
    let key_oid = key_alg
        .first()
        .map(|o| der::oid(o.value))
        .unwrap_or_default();
    let mut rsa = None;
    let mut ec = None;
    let key = match key_oid.as_str() {
        "1.2.840.113549.1.1.1" => {
            let bits = spki.get(1)?;
            let inner = bits.value.get(1..)?;
            let (seq, _) = der::read(inner)?;
            let ne = children(&seq);
            let n = ne.first()?.value.to_vec();
            let e = ne.get(1)?.value.to_vec();
            let nbits = n.iter().skip_while(|&&b| b == 0).count() * 8;
            rsa = Some((n, e));
            format!("RSA {nbits}")
        }
        "1.2.840.10045.2.1" => {
            let curve = key_alg
                .get(1)
                .map(|o| der::oid(o.value))
                .unwrap_or_default();
            let pub_bytes = spki.get(1).and_then(|b| b.value.get(1..)).map(|b| b.to_vec());
            match curve.as_str() {
                "1.2.840.10045.3.1.7" => {
                    if let Some(pb) = pub_bytes {
                        ec = Some((EcCurve::P256, pb));
                    }
                    "EC P-256".into()
                }
                "1.3.132.0.34" => {
                    if let Some(pb) = pub_bytes {
                        ec = Some((EcCurve::P384, pb));
                    }
                    "EC P-384".into()
                }
                "1.3.132.0.35" => "EC P-521".into(),
                c => format!("EC {c}"),
            }
        }
        o => o.to_string(),
    };
    Some(Cert {
        subject: name(subject),
        issuer: name(issuer),
        serial: der::hex_integer(serial.value),
        not_before: validity.first().map(der::time).unwrap_or_default(),
        not_after: validity.get(1).map(der::time).unwrap_or_default(),
        sha1: hex(&Alg::Sha1.digest(&[c.raw])),
        sha256: hex(&Alg::Sha256.digest(&[c.raw])),
        key,
        issued_by_next: None,
        rsa,
        ec,
        issuer_raw: issuer.raw.to_vec(),
        subject_raw: subject.raw.to_vec(),
        serial_raw: serial.value.to_vec(),
        tbs: tbs.raw.to_vec(),
        sig_alg: alg.unwrap_or_default(),
        sig: sig.value.get(1..).unwrap_or(&[]).to_vec(),
    })
}

/// One signer of a SignedData.
#[derive(Debug, Default)]
pub struct Signer {
    pub digest_alg: Option<Alg>,
    /// The messageDigest attribute (what the signed content hashes to).
    pub message_digest: Option<Vec<u8>>,
    /// The signer's signature checked: Some(true) holds, Some(false)
    /// doesn't, None not checked (not RSA, no certificate).
    pub valid: Option<bool>,
    pub cert: Option<usize>,
    pub signing_time: Option<String>,
    /// Countersignature or RFC 3161 timestamp: when.
    pub timestamp: Option<String>,
    /// Signatures nested in this one (Authenticode's dual signing).
    pub nested: Vec<Vec<u8>>,
    /// Who signed, as the signer names its certificate (issuer, serial):
    /// for when that certificate isn't embedded (a kernel module's).
    pub sid: Option<(String, String)>,
    pub(crate) has_signed_attrs: bool,
    pub(crate) signature: Vec<u8>,
    pub(crate) signed_attrs_der: Vec<u8>,
}

/// A SignedData: the encapsulated content (if not detached), its type,
/// the certificates and the signers.
#[derive(Debug, Default)]
pub struct Signed {
    pub content_type: String,
    pub content: Option<Vec<u8>>,
    /// The content's value bytes (without its outer tag and length):
    /// what Authenticode's messageDigest is over.
    pub content_value: Option<Vec<u8>>,
    pub certs: Vec<Cert>,
    pub signers: Vec<Signer>,
}

/// A ContentInfo holding SignedData.
pub fn signed(raw: &[u8]) -> Option<Signed> {
    let (ci, _) = der::read(raw)?;
    let c = children(&ci);
    if der::oid(c.first()?.value) != "1.2.840.113549.1.7.2" {
        return None;
    }
    let explicit = c.get(1)?;
    let (sd, _) = der::read(explicit.value)?;
    let f = children(&sd);
    let encap = children(f.get(2)?);
    let content_type = encap.first().map(|o| der::oid(o.value)).unwrap_or_default();
    let (content, content_value) = match encap.get(1) {
        Some(e) => {
            let inner = der::read(e.value).map(|x| x.0);
            (
                inner.map(|t| t.raw.to_vec()),
                inner.map(|t| {
                    // An OCTET STRING holds the content as it is (CMS); a
                    // SEQUENCE (Authenticode's SpcIndirectDataContent) is
                    // hashed without its tag and length.
                    t.value.to_vec()
                }),
            )
        }
        None => (None, None),
    };
    let mut out = Signed {
        content_type,
        content,
        content_value,
        ..Default::default()
    };
    let mut rest_i = 3;
    if let Some(t) = f.get(rest_i)
        && t.tag == 0xa0
    {
        for c in children(t) {
            if c.tag == der::SEQUENCE
                && let Some(x) = cert(c.raw)
            {
                out.certs.push(x);
            }
        }
        rest_i += 1;
    }
    if f.get(rest_i).is_some_and(|t| t.tag == 0xa1) {
        rest_i += 1;
    }
    for si in children(f.get(rest_i)?) {
        out.signers.push(signer(&si, &out.certs));
    }
    // The chain: each certificate checked with its issuer's key (RSA or ECDSA).
    let n = out.certs.len();
    for i in 0..n {
        let issuer =
            (0..n).find(|&j| j != i && out.certs[j].subject_raw == out.certs[i].issuer_raw);
        if let Some(j) = issuer
            && let Some(alg) = Alg::from_oid(&out.certs[i].sig_alg)
        {
            let d = alg.digest(&[&out.certs[i].tbs]);
            if let Some((m, e)) = out.certs[j].rsa.clone() {
                out.certs[i].issued_by_next = rsa_verify(&m, &e, &out.certs[i].sig, &d);
            } else if let Some((curve, pb)) = out.certs[j].ec.clone() {
                out.certs[i].issued_by_next = ecdsa_verify(curve, &pb, &out.certs[i].sig, &d);
            }
        }
    }
    Some(out)
}

fn signer(si: &Tlv, certs: &[Cert]) -> Signer {
    let f = children(si);
    let mut s = Signer::default();
    let Some(sid) = f.get(1) else { return s };
    // IssuerAndSerialNumber, or [0] subjectKeyIdentifier (not matched).
    if sid.tag == der::SEQUENCE {
        let p = children(sid);
        if let (Some(iss), Some(ser)) = (p.first(), p.get(1)) {
            s.sid = Some((name(iss), der::hex_integer(ser.value)));
            s.cert = certs
                .iter()
                .position(|c| c.issuer_raw == iss.raw && c.serial_raw == ser.value);
        }
    }
    s.digest_alg = f
        .get(2)
        .and_then(|a| children(a).first().map(|o| der::oid(o.value)))
        .and_then(|o| Alg::from_oid(&o));
    let mut i = 3;
    if let Some(sa) = f.get(i)
        && sa.tag == 0xa0
    {
        s.has_signed_attrs = true;
        // Signed as a SET (tag 0x31), not as the [0] it is stored as.
        let mut d = sa.raw.to_vec();
        d[0] = der::SET;
        s.signed_attrs_der = d;
        for (oid, vals) in attrs(sa) {
            match oid.as_str() {
                "1.2.840.113549.1.9.4" => {
                    s.message_digest = vals.first().map(|v| v.value.to_vec());
                }
                "1.2.840.113549.1.9.5" => s.signing_time = vals.first().map(der::time),
                _ => {}
            }
        }
        i += 1;
    }
    // signatureAlgorithm, signature
    let sig_alg = f
        .get(i)
        .and_then(|a| children(a).first().map(|o| der::oid(o.value)))
        .unwrap_or_default();
    s.signature = f.get(i + 1).map(|t| t.value.to_vec()).unwrap_or_default();
    if let Some(ua) = f.get(i + 2)
        && ua.tag == 0xa1
    {
        for (oid, vals) in attrs(ua) {
            match oid.as_str() {
                // A countersignature: a SignerInfo; its signing time.
                "1.2.840.113549.1.9.6" => {
                    if let Some(v) = vals.first() {
                        let cs = signer(v, certs);
                        s.timestamp = cs.signing_time;
                    }
                }
                // An RFC 3161 timestamp token (Microsoft's attribute and
                // the standard one): its TSTInfo's genTime.
                "1.3.6.1.4.1.311.3.3.1" | "1.2.840.113549.1.9.16.2.14" => {
                    if let Some(v) = vals.first()
                        && let Some(t) = signed(v.raw)
                        && let Some(c) = &t.content_value
                        && let Some((info, _)) = der::read(c)
                    {
                        let p = children(&info);
                        s.timestamp = p.get(4).map(der::time);
                    }
                }
                // Authenticode's nested signature.
                "1.3.6.1.4.1.311.2.4.1" => {
                    for v in vals {
                        s.nested.push(v.raw.to_vec());
                    }
                }
                _ => {}
            }
        }
    }
    let _ = sig_alg;
    s
}

fn attrs<'a>(t: &Tlv<'a>) -> Vec<(String, Vec<Tlv<'a>>)> {
    children(t)
        .iter()
        .filter_map(|a| {
            let p = children(a);
            Some((der::oid(p.first()?.value), children(p.get(1)?)))
        })
        .collect()
}

/// Check signer `s`'s signature: over its signed attributes (the usual
/// case), or straight over `content_digest` (no attributes: a Linux
/// kernel module's). Fills in `s.valid`.
pub fn check(s: &mut Signer, certs: &[Cert], content_digest: Option<&[u8]>) {
    let (Some(ci), Some(alg)) = (s.cert, s.digest_alg) else {
        return;
    };
    let Some(c) = certs.get(ci) else {
        return;
    };
    let digest = if s.has_signed_attrs {
        alg.digest(&[&s.signed_attrs_der])
    } else {
        match content_digest {
            Some(d) => d.to_vec(),
            None => return,
        }
    };
    if let Some((n, e)) = c.rsa.as_ref() {
        s.valid = rsa_verify(n, e, &s.signature, &digest);
    } else if let Some((curve, pb)) = c.ec.as_ref() {
        s.valid = ecdsa_verify(*curve, pb, &s.signature, &digest);
    }
}
