//! End-to-end integration tests for Android APK / DEX support:
//! - CLI `--decompile` and `--disasm` (Smali with expanded payloads, `resources.arsc`
//!   annotations including `R.id.*` dummy-boolean suppression, JNI annotations, array
//!   class descriptor formatting, `try`/`catch` merge, boolean XOR).
//! - Project DB (`kire db add`, `calls`, `capabilities`): multi-ABI DEX-to-ELF JNI
//!   linking (`arm64-v8a`, `x86_64`, `armeabi-v7a` with Thumb bit), ELF `-fPIC`
//!   same-library PLT stub resolution, DEX virtual dispatch (`vcalls`), and Android API
//!   capabilities.
//! - Web viewer (`kire db serve`): APK binary list & dependency graph multi-ABI edges,
//!   Smali disassembly endpoint, Java decompile endpoint, `vcallers` in function detail,
//!   and ARM32 Thumb-bit export `used_by` counts.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use kire::dex::{ACC_ABSTRACT, ACC_NATIVE, ACC_PUBLIC, ACC_STATIC};
use kire::jvm::jar::write_zip;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_kire")
}

fn kire_cmd() -> Command {
    let mut c = Command::new(bin());
    if std::env::var_os("KIRE_THREADS").is_none() {
        c.env("KIRE_THREADS", "2");
    }
    c
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("kire-apk-it-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Server {
    child: Child,
    port: u16,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_serve(db: &Path) -> Server {
    let mut child = kire_cmd()
        .args(["db", db.to_str().unwrap(), "serve", "--port", "0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kire db serve");
    let mut first = String::new();
    BufReader::new(child.stdout.take().expect("stdout"))
        .read_line(&mut first)
        .expect("read serve banner");
    let port = first
        .trim()
        .trim_end_matches('/')
        .rsplit(':')
        .next()
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("unexpected serve banner: {first:?}"));
    Server { child, port }
}

fn http_get_json(port: u16, path: &str) -> serde_json::Value {
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect to serve");
    s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("malformed HTTP response for {path}: {text}"));
    assert!(
        head.starts_with("HTTP/1.1 200"),
        "expected 200 for {path}, got {head}\n{body}"
    );
    serde_json::from_str(body)
        .unwrap_or_else(|e| panic!("invalid JSON for {path}: {e}\n{body}"))
}

fn http_put_json(port: u16, path: &str, body: &str) -> serde_json::Value {
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect to serve");
    s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    write!(
        s,
        "PUT {path} HTTP/1.1\r\nHost: localhost:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw);
    let (head, resp) = text
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("malformed HTTP response for PUT {path}: {text}"));
    assert!(
        head.starts_with("HTTP/1.1 200"),
        "expected 200 for PUT {path}, got {head}\n{resp}"
    );
    serde_json::from_str(resp)
        .unwrap_or_else(|e| panic!("invalid JSON for PUT {path}: {e}\n{resp}"))
}

// ---------------------------------------------------------------------------
// Synthetic DEX (multi-class), AXML, ARSC, and ELF `.so` builders
// ---------------------------------------------------------------------------

fn write_uleb128(out: &mut Vec<u8>, mut v: u32) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn write_sleb128(out: &mut Vec<u8>, mut v: i32) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
        if !done {
            b |= 0x80;
        }
        out.push(b);
        if done {
            break;
        }
    }
}

type DexTry = (u32, u16, Vec<(u32, u32)>, Option<u32>);

struct DexMethod {
    class_idx: u16,
    proto_idx: u16,
    name_idx: u32,
    access_flags: u32,
    is_virtual: bool,
    registers_size: u16,
    ins_size: u16,
    outs_size: u16,
    insns: Vec<u16>,
    tries: Vec<DexTry>,
}

struct DexClass {
    class_idx: u32,
    access_flags: u32,
    super_idx: u32,
}

struct DexField {
    class_idx: u16,
    type_idx: u16,
    name_idx: u32,
    access_flags: u32,
    is_static: bool,
}

fn build_multi_class_dex(
    strings: &[&str],
    types: &[u32],
    protos: &[(u32, u32, &[u32])],
    fields: &[DexField],
    methods: &[DexMethod],
    classes: &[DexClass],
) -> Vec<u8> {
    let mut buf = vec![0u8; 112];
    buf[0..8].copy_from_slice(b"dex\n035\0");
    buf[36..40].copy_from_slice(&112u32.to_le_bytes());
    buf[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());

    let str_ids_off = buf.len() as u32;
    buf.resize(buf.len() + strings.len() * 4, 0);

    let type_ids_off = buf.len() as u32;
    for &t in types {
        buf.extend_from_slice(&t.to_le_bytes());
    }

    let proto_ids_off = buf.len() as u32;
    let proto_table_start = buf.len();
    buf.resize(buf.len() + protos.len() * 12, 0);

    let field_ids_off = buf.len() as u32;
    for f in fields {
        buf.extend_from_slice(&f.class_idx.to_le_bytes());
        buf.extend_from_slice(&f.type_idx.to_le_bytes());
        buf.extend_from_slice(&f.name_idx.to_le_bytes());
    }

    let method_ids_off = buf.len() as u32;
    for m in methods {
        buf.extend_from_slice(&m.class_idx.to_le_bytes());
        buf.extend_from_slice(&m.proto_idx.to_le_bytes());
        buf.extend_from_slice(&m.name_idx.to_le_bytes());
    }

    let class_defs_off = buf.len() as u32;
    let class_defs_start = buf.len();
    buf.resize(buf.len() + classes.len() * 32, 0);

    let data_off = buf.len() as u32;

    for (i, s) in strings.iter().enumerate() {
        let off = buf.len() as u32;
        let p = str_ids_off as usize + i * 4;
        buf[p..p + 4].copy_from_slice(&off.to_le_bytes());
        write_uleb128(&mut buf, s.encode_utf16().count() as u32);
        buf.extend_from_slice(s.as_bytes());
        buf.push(0);
    }

    for (i, &(shorty, ret, params)) in protos.iter().enumerate() {
        let params_off = if params.is_empty() {
            0u32
        } else {
            while !buf.len().is_multiple_of(4) {
                buf.push(0);
            }
            let o = buf.len() as u32;
            buf.extend_from_slice(&(params.len() as u32).to_le_bytes());
            for &pt in params {
                buf.extend_from_slice(&(pt as u16).to_le_bytes());
            }
            o
        };
        let p = proto_table_start + i * 12;
        buf[p..p + 4].copy_from_slice(&shorty.to_le_bytes());
        buf[p + 4..p + 8].copy_from_slice(&ret.to_le_bytes());
        buf[p + 8..p + 12].copy_from_slice(&params_off.to_le_bytes());
    }

    let mut code_offs = Vec::with_capacity(methods.len());
    for m in methods {
        if m.insns.is_empty() {
            code_offs.push(0u32);
            continue;
        }
        while !buf.len().is_multiple_of(4) {
            buf.push(0);
        }
        let coff = buf.len() as u32;
        code_offs.push(coff);
        buf.extend_from_slice(&m.registers_size.to_le_bytes());
        buf.extend_from_slice(&m.ins_size.to_le_bytes());
        buf.extend_from_slice(&m.outs_size.to_le_bytes());
        buf.extend_from_slice(&(m.tries.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // debug_info_off
        buf.extend_from_slice(&(m.insns.len() as u32).to_le_bytes());
        for &u in &m.insns {
            buf.extend_from_slice(&u.to_le_bytes());
        }
        if !m.tries.is_empty() {
            if !m.insns.len().is_multiple_of(2) {
                buf.extend_from_slice(&0u16.to_le_bytes());
            }
            let mut hblob = Vec::new();
            write_uleb128(&mut hblob, m.tries.len() as u32);
            let mut hoffs = Vec::new();
            for (_, _, pairs, catch_all) in &m.tries {
                hoffs.push(hblob.len() as u16);
                let sz = if catch_all.is_some() {
                    -(pairs.len() as i32)
                } else {
                    pairs.len() as i32
                };
                write_sleb128(&mut hblob, sz);
                for &(tidx, addr) in pairs {
                    write_uleb128(&mut hblob, tidx);
                    write_uleb128(&mut hblob, addr);
                }
                if let Some(ca) = catch_all {
                    write_uleb128(&mut hblob, *ca);
                }
            }
            for (ti, (start, cnt, _, _)) in m.tries.iter().enumerate() {
                buf.extend_from_slice(&start.to_le_bytes());
                buf.extend_from_slice(&cnt.to_le_bytes());
                buf.extend_from_slice(&hoffs[ti].to_le_bytes());
            }
            buf.extend_from_slice(&hblob);
        }
    }

    for (ci, cls) in classes.iter().enumerate() {
        let class_data_off = buf.len() as u32;
        let sf: Vec<usize> = fields
            .iter()
            .enumerate()
            .filter(|(_, f)| f.class_idx as u32 == cls.class_idx && f.is_static)
            .map(|(i, _)| i)
            .collect();
        let inf: Vec<usize> = fields
            .iter()
            .enumerate()
            .filter(|(_, f)| f.class_idx as u32 == cls.class_idx && !f.is_static)
            .map(|(i, _)| i)
            .collect();
        let dm: Vec<usize> = methods
            .iter()
            .enumerate()
            .filter(|(_, m)| m.class_idx as u32 == cls.class_idx && !m.is_virtual)
            .map(|(i, _)| i)
            .collect();
        let vm: Vec<usize> = methods
            .iter()
            .enumerate()
            .filter(|(_, m)| m.class_idx as u32 == cls.class_idx && m.is_virtual)
            .map(|(i, _)| i)
            .collect();

        write_uleb128(&mut buf, sf.len() as u32);
        write_uleb128(&mut buf, inf.len() as u32);
        write_uleb128(&mut buf, dm.len() as u32);
        write_uleb128(&mut buf, vm.len() as u32);
        for list in [&sf, &inf] {
            let mut prev = 0usize;
            for &idx in list {
                write_uleb128(&mut buf, (idx - prev) as u32);
                write_uleb128(&mut buf, fields[idx].access_flags);
                prev = idx;
            }
        }
        for list in [&dm, &vm] {
            let mut prev = 0usize;
            for &idx in list {
                write_uleb128(&mut buf, (idx - prev) as u32);
                write_uleb128(&mut buf, methods[idx].access_flags);
                write_uleb128(&mut buf, code_offs[idx]);
                prev = idx;
            }
        }

        let pos = class_defs_start + ci * 32;
        buf[pos..pos + 4].copy_from_slice(&cls.class_idx.to_le_bytes());
        buf[pos + 4..pos + 8].copy_from_slice(&cls.access_flags.to_le_bytes());
        buf[pos + 8..pos + 12].copy_from_slice(&cls.super_idx.to_le_bytes());
        buf[pos + 16..pos + 20].copy_from_slice(&u32::MAX.to_le_bytes());
        buf[pos + 24..pos + 28].copy_from_slice(&class_data_off.to_le_bytes());
    }

    let file_size = buf.len() as u32;
    let data_size = file_size - data_off;
    buf[32..36].copy_from_slice(&file_size.to_le_bytes());
    buf[56..60].copy_from_slice(&(strings.len() as u32).to_le_bytes());
    buf[60..64].copy_from_slice(&str_ids_off.to_le_bytes());
    buf[64..68].copy_from_slice(&(types.len() as u32).to_le_bytes());
    buf[68..72].copy_from_slice(&type_ids_off.to_le_bytes());
    buf[72..76].copy_from_slice(&(protos.len() as u32).to_le_bytes());
    buf[76..80].copy_from_slice(&proto_ids_off.to_le_bytes());
    buf[80..84].copy_from_slice(&(fields.len() as u32).to_le_bytes());
    buf[84..88].copy_from_slice(&field_ids_off.to_le_bytes());
    buf[88..92].copy_from_slice(&(methods.len() as u32).to_le_bytes());
    buf[92..96].copy_from_slice(&method_ids_off.to_le_bytes());
    buf[96..100].copy_from_slice(&(classes.len() as u32).to_le_bytes());
    buf[100..104].copy_from_slice(&class_defs_off.to_le_bytes());
    buf[104..108].copy_from_slice(&data_size.to_le_bytes());
    buf[108..112].copy_from_slice(&data_off.to_le_bytes());
    buf
}

fn build_utf8_string_pool(items: &[&str]) -> Vec<u8> {
    let mut offsets = Vec::new();
    let mut data = Vec::new();
    for s in items {
        offsets.push(data.len() as u32);
        data.push(s.chars().count() as u8);
        data.push(s.len() as u8);
        data.extend_from_slice(s.as_bytes());
        data.push(0);
    }
    while !data.len().is_multiple_of(4) {
        data.push(0);
    }
    let header_size = 28u16;
    let strings_start = header_size as u32 + (items.len() as u32) * 4;
    let chunk_size = strings_start + data.len() as u32;
    let mut out = Vec::new();
    out.extend_from_slice(&0x0001u16.to_le_bytes()); // RES_STRING_POOL_TYPE
    out.extend_from_slice(&header_size.to_le_bytes());
    out.extend_from_slice(&chunk_size.to_le_bytes());
    out.extend_from_slice(&(items.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0x0100u32.to_le_bytes()); // UTF8_FLAG
    out.extend_from_slice(&strings_start.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    for o in offsets {
        out.extend_from_slice(&o.to_le_bytes());
    }
    out.extend_from_slice(&data);
    out
}

fn build_synthetic_axml() -> Vec<u8> {
    let pool_strings = [
        "manifest",                        // 0
        "package",                         // 1
        "com.example.vault",               // 2
        "versionCode",                     // 3
        "uses-sdk",                        // 4
        "minSdkVersion",                   // 5
        "uses-permission",                 // 6
        "name",                            // 7
        "android.permission.USE_BIOMETRIC",// 8
        "application",                     // 9
        "activity",                        // 10
        ".MainActivity",                   // 11
    ];
    let sp = build_utf8_string_pool(&pool_strings);
    let mut body = Vec::new();
    body.extend_from_slice(&sp);

    let push_start = |b: &mut Vec<u8>, name_idx: u32, attrs: &[(u32, u32, u8, u32)]| {
        let size = 36 + attrs.len() * 20;
        b.extend_from_slice(&0x0102u16.to_le_bytes());
        b.extend_from_slice(&16u16.to_le_bytes());
        b.extend_from_slice(&(size as u32).to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&u32::MAX.to_le_bytes());
        b.extend_from_slice(&u32::MAX.to_le_bytes());
        b.extend_from_slice(&name_idx.to_le_bytes());
        b.extend_from_slice(&20u16.to_le_bytes());
        b.extend_from_slice(&20u16.to_le_bytes());
        b.extend_from_slice(&(attrs.len() as u16).to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        for &(aname, raw, vtype, vdata) in attrs {
            b.extend_from_slice(&u32::MAX.to_le_bytes());
            b.extend_from_slice(&aname.to_le_bytes());
            b.extend_from_slice(&raw.to_le_bytes());
            b.extend_from_slice(&8u16.to_le_bytes());
            b.push(0);
            b.push(vtype);
            b.extend_from_slice(&vdata.to_le_bytes());
        }
    };
    let push_end = |b: &mut Vec<u8>, name_idx: u32| {
        b.extend_from_slice(&0x0103u16.to_le_bytes());
        b.extend_from_slice(&16u16.to_le_bytes());
        b.extend_from_slice(&24u32.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&u32::MAX.to_le_bytes());
        b.extend_from_slice(&u32::MAX.to_le_bytes());
        b.extend_from_slice(&name_idx.to_le_bytes());
    };

    push_start(&mut body, 0, &[(1, 2, 0x03, 2), (3, u32::MAX, 0x10, 7)]);
    push_start(&mut body, 4, &[(5, u32::MAX, 0x10, 26)]);
    push_end(&mut body, 4);
    push_start(&mut body, 6, &[(7, 8, 0x03, 8)]);
    push_end(&mut body, 6);
    push_start(&mut body, 9, &[]);
    push_start(&mut body, 10, &[(7, 11, 0x03, 11)]);
    push_end(&mut body, 10);
    push_end(&mut body, 9);
    push_end(&mut body, 0);

    let total = (8 + body.len()) as u32;
    let mut root = Vec::new();
    root.extend_from_slice(&0x0003u16.to_le_bytes());
    root.extend_from_slice(&8u16.to_le_bytes());
    root.extend_from_slice(&total.to_le_bytes());
    root.extend_from_slice(&body);
    root
}

/// Build a synthetic `resources.arsc` with:
/// - `0x7f010000`: `R.string.app_name = "VaultApp"`
/// - `0x7f020000`: `R.id.btn_ok` with dummy `aapt2` boolean `false` (type `0x12`, data `0`)
/// - `0x7f030000`: `R.layout.activity_main = "res/3O.xml"` (R8-shrunk layout path)
fn build_synthetic_arsc() -> Vec<u8> {
    let global_pool = build_utf8_string_pool(&["VaultApp", "res/3O.xml"]);
    let type_pool = build_utf8_string_pool(&["string", "id", "layout"]);
    let key_pool = build_utf8_string_pool(&["app_name", "btn_ok", "activity_main"]);

    let make_type_chunk = |type_id: u8, key_idx: u32, val_type: u8, val_data: u32| -> Vec<u8> {
        let hdr = 40u16;
        let entries_start = hdr as u32 + 4;
        let mut body = Vec::new();
        body.extend_from_slice(&0u32.to_le_bytes()); // offset[0] = 0
        body.extend_from_slice(&8u16.to_le_bytes()); // entry.size
        body.extend_from_slice(&0u16.to_le_bytes()); // entry.flags
        body.extend_from_slice(&key_idx.to_le_bytes());
        body.extend_from_slice(&8u16.to_le_bytes()); // Res_value.size
        body.push(0);
        body.push(val_type);
        body.extend_from_slice(&val_data.to_le_bytes());
        let size = hdr as u32 + body.len() as u32;
        let mut t = Vec::new();
        t.extend_from_slice(&0x0201u16.to_le_bytes()); // RES_TABLE_TYPE_TYPE
        t.extend_from_slice(&hdr.to_le_bytes());
        t.extend_from_slice(&size.to_le_bytes());
        t.push(type_id);
        t.push(0);
        t.extend_from_slice(&0u16.to_le_bytes());
        t.extend_from_slice(&1u32.to_le_bytes()); // entryCount
        t.extend_from_slice(&entries_start.to_le_bytes());
        t.resize(hdr as usize, 0);
        t.extend_from_slice(&body);
        t
    };

    let t1 = make_type_chunk(1, 0, 0x03, 0); // string: app_name = "VaultApp"
    let t2 = make_type_chunk(2, 1, 0x12, 0); // id: btn_ok = false (dummy aapt2 bool)
    let t3 = make_type_chunk(3, 2, 0x03, 1); // layout: activity_main = "res/3O.xml"

    let pkg_hdr = 288u16;
    let type_off = pkg_hdr as u32;
    let key_off = type_off + type_pool.len() as u32;
    let pkg_size = key_off + key_pool.len() as u32 + t1.len() as u32 + t2.len() as u32 + t3.len() as u32;
    let mut pkg = vec![0u8; pkg_hdr as usize];
    pkg[0..2].copy_from_slice(&0x0200u16.to_le_bytes()); // RES_TABLE_PACKAGE_TYPE
    pkg[2..4].copy_from_slice(&pkg_hdr.to_le_bytes());
    pkg[4..8].copy_from_slice(&pkg_size.to_le_bytes());
    pkg[8..12].copy_from_slice(&0x7fu32.to_le_bytes());
    for (i, u) in "com.example.vault".encode_utf16().enumerate() {
        pkg[12 + i * 2..14 + i * 2].copy_from_slice(&u.to_le_bytes());
    }
    pkg[268..272].copy_from_slice(&type_off.to_le_bytes());
    pkg[276..280].copy_from_slice(&key_off.to_le_bytes());
    pkg.extend_from_slice(&type_pool);
    pkg.extend_from_slice(&key_pool);
    pkg.extend_from_slice(&t1);
    pkg.extend_from_slice(&t2);
    pkg.extend_from_slice(&t3);

    let root_size = (12 + global_pool.len() + pkg.len()) as u32;
    let mut arsc = Vec::new();
    arsc.extend_from_slice(&0x0002u16.to_le_bytes()); // RES_TABLE_TYPE
    arsc.extend_from_slice(&12u16.to_le_bytes());
    arsc.extend_from_slice(&root_size.to_le_bytes());
    arsc.extend_from_slice(&1u32.to_le_bytes());
    arsc.extend_from_slice(&global_pool);
    arsc.extend_from_slice(&pkg);
    arsc
}

/// Build a synthetic binary XML layout (`res/3O.xml`) with `android:` namespace and
/// `@0x7f020000` (`@id/btn_ok`) + `@0x7f010000` (`@string/app_name`) references.
fn build_synthetic_layout_xml() -> Vec<u8> {
    let pool = build_utf8_string_pool(&[
        "android",                                      // 0
        "http://schemas.android.com/apk/res/android",   // 1
        "LinearLayout",                                 // 2
        "Button",                                       // 3
        "id",                                           // 4
        "text",                                         // 5
    ]);
    let mut body = Vec::new();
    body.extend_from_slice(&pool);

    // RES_XML_START_NAMESPACE_TYPE (0x0100): hdr=16, size=24, prefix=0, uri=1
    body.extend_from_slice(&0x0100u16.to_le_bytes());
    body.extend_from_slice(&16u16.to_le_bytes());
    body.extend_from_slice(&24u32.to_le_bytes());
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(&u32::MAX.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes()); // prefix "android"
    body.extend_from_slice(&1u32.to_le_bytes()); // uri

    let push_start = |b: &mut Vec<u8>, name_idx: u32, attrs: &[(u32, u32, u32, u8, u32)]| {
        let size = 36 + attrs.len() * 20;
        b.extend_from_slice(&0x0102u16.to_le_bytes());
        b.extend_from_slice(&16u16.to_le_bytes());
        b.extend_from_slice(&(size as u32).to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&u32::MAX.to_le_bytes());
        b.extend_from_slice(&u32::MAX.to_le_bytes());
        b.extend_from_slice(&name_idx.to_le_bytes());
        b.extend_from_slice(&20u16.to_le_bytes());
        b.extend_from_slice(&20u16.to_le_bytes());
        b.extend_from_slice(&(attrs.len() as u16).to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        for &(ns, aname, raw, vtype, vdata) in attrs {
            b.extend_from_slice(&ns.to_le_bytes());
            b.extend_from_slice(&aname.to_le_bytes());
            b.extend_from_slice(&raw.to_le_bytes());
            b.extend_from_slice(&8u16.to_le_bytes());
            b.push(0);
            b.push(vtype);
            b.extend_from_slice(&vdata.to_le_bytes());
        }
    };
    let push_end = |b: &mut Vec<u8>, name_idx: u32| {
        b.extend_from_slice(&0x0103u16.to_le_bytes());
        b.extend_from_slice(&16u16.to_le_bytes());
        b.extend_from_slice(&24u32.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&u32::MAX.to_le_bytes());
        b.extend_from_slice(&u32::MAX.to_le_bytes());
        b.extend_from_slice(&name_idx.to_le_bytes());
    };

    push_start(&mut body, 2, &[]); // <LinearLayout>
    push_start(
        &mut body,
        3,
        &[
            (1, 4, u32::MAX, 0x01, 0x7f02_0000), // android:id="@id/btn_ok"
            (1, 5, u32::MAX, 0x01, 0x7f01_0000), // android:text="@string/app_name"
        ],
    );
    push_end(&mut body, 3); // </Button>
    push_end(&mut body, 2); // </LinearLayout>

    let total = (8 + body.len()) as u32;
    let mut root = Vec::new();
    root.extend_from_slice(&0x0003u16.to_le_bytes());
    root.extend_from_slice(&8u16.to_le_bytes());
    root.extend_from_slice(&total.to_le_bytes());
    root.extend_from_slice(&body);
    root
}

/// Build a minimal valid ELF64 shared library (`ET_DYN`) with `.text`, `.dynsym`,
/// `.dynstr`, `.dynamic`, optional `.plt` + `.got.plt` + `.rela.plt` (`-fPIC` same-lib
/// PLT resolution), and optional `.rodata` + `.data.rel.ro` + `.rela.dyn` (`R_X86_64_RELATIVE`)
/// containing a `JNINativeMethod` table for `JNI_OnLoad` / `RegisterNatives` discovery.
fn build_elf64_so(
    e_machine: u16,
    text: &[u8],
    exports: &[(&str, u64, u64)], // (name, offset_in_text, size)
    x86_plt_target_sym_idx: Option<u32>,
    dyn_jni_entry: Option<(&str, &str, u64)>, // (method_name, jni_sig, fn_offset_in_text)
) -> Vec<u8> {
    const TEXT_VMA: u64 = 0x1000;
    const PLT_VMA: u64 = 0x1100;
    const GOT_VMA: u64 = 0x2000;

    // Build .dynstr
    let mut dynstr = vec![0u8];
    let soname_off = dynstr.len() as u64;
    dynstr.extend_from_slice(b"libvault.so\0");
    let mut sym_name_offs = Vec::new();
    for &(name, _, _) in exports {
        sym_name_offs.push(dynstr.len() as u32);
        dynstr.extend_from_slice(name.as_bytes());
        dynstr.push(0);
    }

    // Build .dynsym (24 bytes per Elf64_Sym)
    let mut dynsym = vec![0u8; 24]; // STN_UNDEF
    for (i, &(_, off, size)) in exports.iter().enumerate() {
        dynsym.extend_from_slice(&sym_name_offs[i].to_le_bytes());
        dynsym.push((1u8 << 4) | 2u8); // STB_GLOBAL | STT_FUNC
        dynsym.push(0);
        dynsym.extend_from_slice(&1u16.to_le_bytes()); // shndx = 1 (.text)
        dynsym.extend_from_slice(&(TEXT_VMA + off).to_le_bytes());
        dynsym.extend_from_slice(&size.to_le_bytes());
    }

    // Optional .plt / .got.plt / .rela.plt for x86_64 `-fPIC` same-library PLT call
    let has_plt = x86_plt_target_sym_idx.is_some();
    let plt_bytes: Vec<u8> = if has_plt {
        // jmp qword ptr [rip + (GOT_VMA - (PLT_VMA + 6))]
        let disp = (GOT_VMA as i64 - (PLT_VMA as i64 + 6)) as i32;
        let mut b = vec![0xff, 0x25];
        b.extend_from_slice(&disp.to_le_bytes());
        b
    } else {
        Vec::new()
    };
    let got_bytes = if has_plt { vec![0u8; 8] } else { Vec::new() };
    let rela_plt_bytes = if let Some(sym_idx) = x86_plt_target_sym_idx {
        // Elf64_Rela: r_offset, r_info = (sym_idx << 32) | R_X86_64_JUMP_SLOT(7), r_addend=0
        let mut r = Vec::new();
        r.extend_from_slice(&GOT_VMA.to_le_bytes());
        let r_info = ((sym_idx as u64) << 32) | 7u64;
        r.extend_from_slice(&r_info.to_le_bytes());
        r.extend_from_slice(&0i64.to_le_bytes());
        r
    } else {
        Vec::new()
    };

    // Build .shstrtab
    let mut shstrtab = vec![0u8];
    let mut add_shname = |s: &str| -> u32 {
        let o = shstrtab.len() as u32;
        shstrtab.extend_from_slice(s.as_bytes());
        shstrtab.push(0);
        o
    };
    let sh_text = add_shname(".text");
    let sh_dynsym = add_shname(".dynsym");
    let sh_dynstr = add_shname(".dynstr");
    let sh_dynamic = add_shname(".dynamic");
    let sh_plt = add_shname(".plt");
    let sh_got = add_shname(".got.plt");
    let sh_rela = add_shname(".rela.plt");
    let sh_rodata = add_shname(".rodata");
    let sh_data_rel_ro = add_shname(".data.rel.ro");
    let sh_rela_dyn = add_shname(".rela.dyn");
    let sh_shstrtab = add_shname(".shstrtab");

    // Layout: ELF header (64) + 2 PHDRs (112) -> pad to 0x1000 (.text), 0x1100 (.plt),
    // 0x2000 (.got.plt + metadata + .dynamic + shdrs).
    let mut buf = vec![0u8; 0x2100];
    buf[TEXT_VMA as usize..TEXT_VMA as usize + text.len()].copy_from_slice(text);
    if has_plt {
        buf[PLT_VMA as usize..PLT_VMA as usize + plt_bytes.len()].copy_from_slice(&plt_bytes);
        buf[GOT_VMA as usize..GOT_VMA as usize + got_bytes.len()].copy_from_slice(&got_bytes);
    }

    let push_aligned = |b: &mut Vec<u8>, data: &[u8], align: usize| -> u64 {
        while !b.len().is_multiple_of(align) {
            b.push(0);
        }
        let off = b.len() as u64;
        b.extend_from_slice(data);
        off
    };

    let dynsym_off = push_aligned(&mut buf, &dynsym, 8);
    let dynstr_off = push_aligned(&mut buf, &dynstr, 8);
    let rela_off = if has_plt {
        push_aligned(&mut buf, &rela_plt_bytes, 8)
    } else {
        0
    };

    // Optional `.rodata` + `.data.rel.ro` + `.rela.dyn` (`R_X86_64_RELATIVE` = 8)
    // encoding one 24-byte `JNINativeMethod { name, signature, fnPtr }` entry.
    let (rodata_off, rodata_len, relro_off, rela_dyn_off, rela_dyn_len) =
        if let Some((jname, jsig, fn_off)) = dyn_jni_entry {
            let mut ro = Vec::new();
            let name_rel = ro.len() as u64;
            ro.extend_from_slice(jname.as_bytes());
            ro.push(0);
            let sig_rel = ro.len() as u64;
            ro.extend_from_slice(jsig.as_bytes());
            ro.push(0);
            let ro_off = push_aligned(&mut buf, &ro, 8);
            // `.data.rel.ro`: 24 zero bytes (filled at load time by R_X86_64_RELATIVE!)
            let rr_off = push_aligned(&mut buf, &[0u8; 24], 8);
            let mut rd = Vec::new();
            for (slot_off, target_va) in [
                (rr_off, ro_off + name_rel),
                (rr_off + 8, ro_off + sig_rel),
                (rr_off + 16, TEXT_VMA + fn_off),
            ] {
                rd.extend_from_slice(&slot_off.to_le_bytes());
                rd.extend_from_slice(&8u64.to_le_bytes()); // R_X86_64_RELATIVE
                rd.extend_from_slice(&(target_va as i64).to_le_bytes());
            }
            let rd_off = push_aligned(&mut buf, &rd, 8);
            (ro_off, ro.len() as u64, rr_off, rd_off, rd.len() as u64)
        } else {
            (0, 0, 0, 0, 0)
        };

    // Build .dynamic entries (16 bytes each)
    let mut dynamic = Vec::new();
    let push_dyn = |d: &mut Vec<u8>, tag: i64, val: u64| {
        d.extend_from_slice(&tag.to_le_bytes());
        d.extend_from_slice(&val.to_le_bytes());
    };
    push_dyn(&mut dynamic, 14, soname_off); // DT_SONAME
    push_dyn(&mut dynamic, 5, dynstr_off); // DT_STRTAB
    push_dyn(&mut dynamic, 10, dynstr.len() as u64); // DT_STRSZ
    push_dyn(&mut dynamic, 6, dynsym_off); // DT_SYMTAB
    push_dyn(&mut dynamic, 11, 24); // DT_SYMENT
    if has_plt {
        push_dyn(&mut dynamic, 23, rela_off); // DT_JMPREL
        push_dyn(&mut dynamic, 2, rela_plt_bytes.len() as u64); // DT_PLTRELSZ
        push_dyn(&mut dynamic, 20, 7); // DT_PLTREL = DT_RELA
    }
    if rela_dyn_len > 0 {
        push_dyn(&mut dynamic, 7, rela_dyn_off); // DT_RELA
        push_dyn(&mut dynamic, 8, rela_dyn_len); // DT_RELASZ
        push_dyn(&mut dynamic, 9, 24); // DT_RELAENT
    }
    push_dyn(&mut dynamic, 0, 0); // DT_NULL
    let dynamic_off = push_aligned(&mut buf, &dynamic, 8);
    let shstrtab_off = push_aligned(&mut buf, &shstrtab, 8);
    let load_end = buf.len() as u64;

    while !buf.len().is_multiple_of(8) {
        buf.push(0);
    }
    let shoff = buf.len() as u64;

    let push_shdr64 = |b: &mut Vec<u8>,
                       name: u32,
                       sh_type: u32,
                       flags: u64,
                       addr: u64,
                       off: u64,
                       size: u64,
                       link: u32,
                       info: u32,
                       align: u64,
                       entsize: u64| {
        b.extend_from_slice(&name.to_le_bytes());
        b.extend_from_slice(&sh_type.to_le_bytes());
        b.extend_from_slice(&flags.to_le_bytes());
        b.extend_from_slice(&addr.to_le_bytes());
        b.extend_from_slice(&off.to_le_bytes());
        b.extend_from_slice(&size.to_le_bytes());
        b.extend_from_slice(&link.to_le_bytes());
        b.extend_from_slice(&info.to_le_bytes());
        b.extend_from_slice(&align.to_le_bytes());
        b.extend_from_slice(&entsize.to_le_bytes());
    };

    // 0: SHT_NULL
    push_shdr64(&mut buf, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    // 1: .text
    push_shdr64(&mut buf, sh_text, 1, 0x6, TEXT_VMA, TEXT_VMA, text.len() as u64, 0, 0, 16, 0);
    // 2: .dynsym (link -> 3 .dynstr)
    push_shdr64(&mut buf, sh_dynsym, 11, 0x2, dynsym_off, dynsym_off, dynsym.len() as u64, 3, 1, 8, 24);
    // 3: .dynstr
    push_shdr64(&mut buf, sh_dynstr, 3, 0x2, dynstr_off, dynstr_off, dynstr.len() as u64, 0, 0, 1, 0);
    // 4: .dynamic (link -> 3 .dynstr)
    push_shdr64(&mut buf, sh_dynamic, 6, 0x3, dynamic_off, dynamic_off, dynamic.len() as u64, 3, 0, 8, 16);
    let mut next_sh: u16 = 5;
    if has_plt {
        push_shdr64(&mut buf, sh_plt, 1, 0x6, PLT_VMA, PLT_VMA, plt_bytes.len() as u64, 0, 0, 16, 0);
        push_shdr64(&mut buf, sh_got, 1, 0x3, GOT_VMA, GOT_VMA, got_bytes.len() as u64, 0, 0, 8, 8);
        push_shdr64(&mut buf, sh_rela, 4, 0x2, rela_off, rela_off, rela_plt_bytes.len() as u64, 2, (next_sh + 1) as u32, 8, 24);
        next_sh += 3;
    }
    if rela_dyn_len > 0 {
        push_shdr64(&mut buf, sh_rodata, 1, 0x2, rodata_off, rodata_off, rodata_len, 0, 0, 8, 0);
        push_shdr64(&mut buf, sh_data_rel_ro, 1, 0x3, relro_off, relro_off, 24, 0, 0, 8, 0);
        push_shdr64(&mut buf, sh_rela_dyn, 4, 0x2, rela_dyn_off, rela_dyn_off, rela_dyn_len, 2, 0, 8, 24);
        next_sh += 3;
    }
    push_shdr64(&mut buf, sh_shstrtab, 3, 0, 0, shstrtab_off, shstrtab.len() as u64, 0, 0, 1, 0);
    let shstrndx = next_sh;
    let shnum = shstrndx + 1;

    // Write Elf64_Ehdr
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    buf[40..48].copy_from_slice(&shoff.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
    buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    buf[60..62].copy_from_slice(&shnum.to_le_bytes());
    buf[62..64].copy_from_slice(&shstrndx.to_le_bytes());

    // PHDR 0: PT_LOAD covering [0..load_end]
    let p0 = 64usize;
    buf[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    buf[p0 + 4..p0 + 8].copy_from_slice(&7u32.to_le_bytes()); // PF_R|PF_W|PF_X
    buf[p0 + 32..p0 + 40].copy_from_slice(&load_end.to_le_bytes());
    buf[p0 + 40..p0 + 48].copy_from_slice(&load_end.to_le_bytes());
    buf[p0 + 48..p0 + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    // PHDR 1: PT_DYNAMIC
    let p1 = p0 + 56;
    buf[p1..p1 + 4].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC
    buf[p1 + 4..p1 + 8].copy_from_slice(&6u32.to_le_bytes());
    buf[p1 + 8..p1 + 16].copy_from_slice(&dynamic_off.to_le_bytes());
    buf[p1 + 16..p1 + 24].copy_from_slice(&dynamic_off.to_le_bytes());
    buf[p1 + 24..p1 + 32].copy_from_slice(&dynamic_off.to_le_bytes());
    buf[p1 + 32..p1 + 40].copy_from_slice(&(dynamic.len() as u64).to_le_bytes());
    buf[p1 + 40..p1 + 48].copy_from_slice(&(dynamic.len() as u64).to_le_bytes());
    buf[p1 + 48..p1 + 56].copy_from_slice(&8u64.to_le_bytes());

    buf
}

/// Build a minimal valid ELF32 ARM shared library (`ET_DYN`, `EM_ARM = 40`) with
/// a Thumb-bit exported symbol (`st_value = 0x1001`, code at `0x1000`).
fn build_elf32_arm_thumb_so(export_name: &str) -> Vec<u8> {
    const TEXT_VMA: u32 = 0x1000;
    // Thumb-2: movs r0, #42 (2a 20); bx lr (70 47)
    let text: &[u8] = &[0x2a, 0x20, 0x70, 0x47];

    let mut dynstr = vec![0u8];
    let soname_off = dynstr.len() as u32;
    dynstr.extend_from_slice(b"libvault.so\0");
    let sym_name_off = dynstr.len() as u32;
    dynstr.extend_from_slice(export_name.as_bytes());
    dynstr.push(0);

    // Elf32_Sym: 16 bytes each
    let mut dynsym = vec![0u8; 16]; // STN_UNDEF
    dynsym.extend_from_slice(&sym_name_off.to_le_bytes());
    dynsym.extend_from_slice(&(TEXT_VMA | 1).to_le_bytes()); // Thumb bit set!
    dynsym.extend_from_slice(&(text.len() as u32).to_le_bytes());
    dynsym.push((1u8 << 4) | 2u8); // STB_GLOBAL | STT_FUNC
    dynsym.push(0);
    dynsym.extend_from_slice(&1u16.to_le_bytes()); // shndx = 1 (.text)

    let mut shstrtab = vec![0u8];
    let mut add_sh = |s: &str| -> u32 {
        let o = shstrtab.len() as u32;
        shstrtab.extend_from_slice(s.as_bytes());
        shstrtab.push(0);
        o
    };
    let sh_text = add_sh(".text");
    let sh_dynsym = add_sh(".dynsym");
    let sh_dynstr = add_sh(".dynstr");
    let sh_dynamic = add_sh(".dynamic");
    let sh_shstrtab = add_sh(".shstrtab");

    let mut buf = vec![0u8; 0x1100];
    buf[TEXT_VMA as usize..TEXT_VMA as usize + text.len()].copy_from_slice(text);

    let push_aligned = |b: &mut Vec<u8>, data: &[u8], align: usize| -> u32 {
        while !b.len().is_multiple_of(align) {
            b.push(0);
        }
        let off = b.len() as u32;
        b.extend_from_slice(data);
        off
    };

    let dynsym_off = push_aligned(&mut buf, &dynsym, 4);
    let dynstr_off = push_aligned(&mut buf, &dynstr, 4);

    let mut dynamic = Vec::new();
    let push_dyn = |d: &mut Vec<u8>, tag: i32, val: u32| {
        d.extend_from_slice(&tag.to_le_bytes());
        d.extend_from_slice(&val.to_le_bytes());
    };
    push_dyn(&mut dynamic, 14, soname_off);
    push_dyn(&mut dynamic, 5, dynstr_off);
    push_dyn(&mut dynamic, 10, dynstr.len() as u32);
    push_dyn(&mut dynamic, 6, dynsym_off);
    push_dyn(&mut dynamic, 11, 16);
    push_dyn(&mut dynamic, 0, 0);
    let dynamic_off = push_aligned(&mut buf, &dynamic, 4);
    let shstrtab_off = push_aligned(&mut buf, &shstrtab, 4);
    let load_end = buf.len() as u32;

    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
    let shoff = buf.len() as u32;
    let push_shdr32 = |b: &mut Vec<u8>,
                       name: u32,
                       sh_type: u32,
                       flags: u32,
                       addr: u32,
                       off: u32,
                       size: u32,
                       link: u32,
                       info: u32,
                       align: u32,
                       entsize: u32| {
        b.extend_from_slice(&name.to_le_bytes());
        b.extend_from_slice(&sh_type.to_le_bytes());
        b.extend_from_slice(&flags.to_le_bytes());
        b.extend_from_slice(&addr.to_le_bytes());
        b.extend_from_slice(&off.to_le_bytes());
        b.extend_from_slice(&size.to_le_bytes());
        b.extend_from_slice(&link.to_le_bytes());
        b.extend_from_slice(&info.to_le_bytes());
        b.extend_from_slice(&align.to_le_bytes());
        b.extend_from_slice(&entsize.to_le_bytes());
    };

    push_shdr32(&mut buf, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    push_shdr32(&mut buf, sh_text, 1, 0x6, TEXT_VMA, TEXT_VMA, text.len() as u32, 0, 0, 4, 0);
    push_shdr32(&mut buf, sh_dynsym, 11, 0x2, dynsym_off, dynsym_off, dynsym.len() as u32, 3, 1, 4, 16);
    push_shdr32(&mut buf, sh_dynstr, 3, 0x2, dynstr_off, dynstr_off, dynstr.len() as u32, 0, 0, 1, 0);
    push_shdr32(&mut buf, sh_dynamic, 6, 0x3, dynamic_off, dynamic_off, dynamic.len() as u32, 3, 0, 4, 8);
    push_shdr32(&mut buf, sh_shstrtab, 3, 0, 0, shstrtab_off, shstrtab.len() as u32, 0, 0, 1, 0);

    // Elf32_Ehdr (52 bytes)
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 1; // ELFCLASS32
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    buf[18..20].copy_from_slice(&40u16.to_le_bytes()); // EM_ARM
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[28..32].copy_from_slice(&52u32.to_le_bytes()); // e_phoff
    buf[32..36].copy_from_slice(&shoff.to_le_bytes());
    buf[36..40].copy_from_slice(&0x0500_0400u32.to_le_bytes()); // EF_ARM_EABI_VER5 | hard-float
    buf[40..42].copy_from_slice(&52u16.to_le_bytes()); // e_ehsize
    buf[42..44].copy_from_slice(&32u16.to_le_bytes()); // e_phentsize
    buf[44..46].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
    buf[46..48].copy_from_slice(&40u16.to_le_bytes()); // e_shentsize
    buf[48..50].copy_from_slice(&6u16.to_le_bytes()); // e_shnum
    buf[50..52].copy_from_slice(&5u16.to_le_bytes()); // e_shstrndx

    // Elf32_Phdr 0: PT_LOAD (32 bytes)
    let p0 = 52usize;
    buf[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[p0 + 16..p0 + 20].copy_from_slice(&load_end.to_le_bytes());
    buf[p0 + 20..p0 + 24].copy_from_slice(&load_end.to_le_bytes());
    buf[p0 + 24..p0 + 28].copy_from_slice(&7u32.to_le_bytes());
    buf[p0 + 28..p0 + 32].copy_from_slice(&0x1000u32.to_le_bytes());
    // Elf32_Phdr 1: PT_DYNAMIC
    let p1 = p0 + 32;
    buf[p1..p1 + 4].copy_from_slice(&2u32.to_le_bytes());
    buf[p1 + 4..p1 + 8].copy_from_slice(&dynamic_off.to_le_bytes());
    buf[p1 + 8..p1 + 12].copy_from_slice(&dynamic_off.to_le_bytes());
    buf[p1 + 12..p1 + 16].copy_from_slice(&dynamic_off.to_le_bytes());
    buf[p1 + 16..p1 + 20].copy_from_slice(&(dynamic.len() as u32).to_le_bytes());
    buf[p1 + 20..p1 + 24].copy_from_slice(&(dynamic.len() as u32).to_le_bytes());
    buf[p1 + 24..p1 + 28].copy_from_slice(&6u32.to_le_bytes());
    buf[p1 + 28..p1 + 32].copy_from_slice(&4u32.to_le_bytes());

    buf
}

/// Build our complete synthetic multi-ABI APK (`vault.apk`).
fn build_synthetic_vault_apk() -> Vec<u8> {
    let strings = [
        "Lcom/example/Kdf;",                // 0
        "Lcom/example/Argon2Kdf;",          // 1
        "Lcom/example/MainActivity;",       // 2
        "Ljava/lang/Object;",               // 3
        "Ljava/lang/String;",               // 4
        "Ljava/lang/System;",               // 5
        "Ljava/lang/Exception;",            // 6
        "Ljavax/crypto/Cipher;",            // 7
        "Landroidx/biometric/BiometricPrompt;", // 8
        "Landroid/content/ClipboardManager;",   // 9
        "[[Landroid/graphics/Rect;",        // 10
        "[B",                               // 11
        "I",                                // 12
        "V",                                // 13
        "Z",                                // 14
        "VL",                               // 15
        "LL",                               // 16
        "ILLZL",                            // 17
        "<clinit>",                         // 18
        "derive",                           // 19
        "hash",                             // 20
        "inspect",                          // 21
        "loadLibrary",                      // 22
        "getInstance",                      // 23
        "authenticate",                     // 24
        "setPrimaryClip",                   // 25
        "clone",                            // 26
        "vault",                            // 27
        "AES/GCM/NoPadding",                // 28
        "UUID",                             // 29
        "Lcom/example/AesKdf;",             // 30
        "secretOp",                         // 31
    ];
    // Types:
    //  0: Kdf, 1: Argon2Kdf, 2: MainActivity, 3: Object, 4: String, 5: System,
    //  6: Exception, 7: Cipher, 8: BiometricPrompt, 9: ClipboardManager,
    // 10: [[Rect, 11: [B, 12: I, 13: V, 14: Z, 15: AesKdf
    let types = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 30];
    // Protos:
    // 0: ()V
    // 1: (String)V
    // 2: ([B)[B
    // 3: (String)Cipher
    // 4: ()Object
    // 5: (Kdf, [B, boolean, Rect[][])int
    let protos: &[(u32, u32, &[u32])] = &[
        (13, 13, &[]),
        (15, 13, &[4]),
        (16, 11, &[11]),
        (16, 7, &[4]),
        (16, 3, &[]),
        (17, 12, &[0, 11, 14, 10]),
    ];

    let fields = [DexField {
        class_idx: 1, // Argon2Kdf.UUID : [B
        type_idx: 11,
        name_idx: 29,
        access_flags: ACC_PUBLIC | ACC_STATIC,
        is_static: true,
    }];

    // Method IDs (ordered by class for clean class_data deltas):
    //  0: System.loadLibrary(String)V              (external)
    //  1: Cipher.getInstance(String)Cipher         (external)
    //  2: BiometricPrompt.authenticate()V          (external)
    //  3: ClipboardManager.setPrimaryClip()V       (external)
    //  4: [[Landroid/graphics/Rect;.clone()Object  (external)
    //  5: Kdf.derive([B)[B                         (virtual, abstract)
    //  6: Argon2Kdf.<clinit>()V                    (direct, fill-array-data 16 bytes)
    //  7: Argon2Kdf.derive([B)[B                   (virtual override, calls MainActivity.hash)
    //  8: MainActivity.<clinit>()V                 (direct, System.loadLibrary("vault"))
    //  9: MainActivity.hash([B)[B                  (direct, native JNI)
    // 10: MainActivity.inspect(Kdf,[B,Z,[[Rect)I   (direct, exercises vcalls/resources/APIs/try/xor)
    let methods = [
        DexMethod {
            class_idx: 5, proto_idx: 1, name_idx: 22, access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false, registers_size: 0, ins_size: 0, outs_size: 0,
            insns: vec![], tries: vec![],
        },
        DexMethod {
            class_idx: 7, proto_idx: 3, name_idx: 23, access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false, registers_size: 0, ins_size: 0, outs_size: 0,
            insns: vec![], tries: vec![],
        },
        DexMethod {
            class_idx: 8, proto_idx: 0, name_idx: 24, access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false, registers_size: 0, ins_size: 0, outs_size: 0,
            insns: vec![], tries: vec![],
        },
        DexMethod {
            class_idx: 9, proto_idx: 0, name_idx: 25, access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false, registers_size: 0, ins_size: 0, outs_size: 0,
            insns: vec![], tries: vec![],
        },
        DexMethod {
            class_idx: 10, proto_idx: 4, name_idx: 26, access_flags: ACC_PUBLIC,
            is_virtual: true, registers_size: 0, ins_size: 0, outs_size: 0,
            insns: vec![], tries: vec![],
        },
        // 5: Kdf.derive([B)[B
        DexMethod {
            class_idx: 0, proto_idx: 2, name_idx: 19, access_flags: ACC_PUBLIC | ACC_ABSTRACT,
            is_virtual: true, registers_size: 0, ins_size: 0, outs_size: 0,
            insns: vec![], tries: vec![],
        },
        // 6: Argon2Kdf.<clinit>()V — fills UUID with 16-byte Argon2d UUID via `.array-data 1`
        //   0: const/16 v0, 16               [0x0013, 16]
        //   2: new-array v0, v0, [B (11)     [0x0023, 11]
        //   4: fill-array-data v0, +6 (pc10) [0x0026, 6, 0]
        //   7: sput-object v0, field@0       [0x0069, 0]
        //   9: return-void                   [0x000e]
        //  10: array-data-payload (ident=0x0300, width=1, size=16, 16 bytes)
        DexMethod {
            class_idx: 1, proto_idx: 0, name_idx: 18, access_flags: ACC_STATIC,
            is_virtual: false, registers_size: 1, ins_size: 0, outs_size: 0,
            insns: vec![
                0x0013, 16,
                0x0023, 11,
                0x0026, 6, 0,
                0x0069, 0,
                0x000e,
                0x0300, 1, 16, 0,
                0x63ef, 0xdf6d, 0x298c, 0x4b44,
                0xf791, 0xa4a9, 0xe303, 0x0ca0,
            ],
            tries: vec![],
        },
        // 7: Argon2Kdf.derive([B)[B — registers=2, ins=2 (v0=this, v1=input)
        //   0: invoke-static {v1}, method@9 (MainActivity.hash)  [0x1071, 9, 0x0001]
        //   3: move-result-object v0                             [0x000c]
        //   4: return-object v0                                  [0x0011]
        DexMethod {
            class_idx: 1, proto_idx: 2, name_idx: 19, access_flags: ACC_PUBLIC,
            is_virtual: true, registers_size: 2, ins_size: 2, outs_size: 1,
            insns: vec![0x1071, 9, 0x0001, 0x000c, 0x0011],
            tries: vec![],
        },
        // 8: MainActivity.<clinit>()V — System.loadLibrary("vault")
        //   0: const-string v0, "vault" (27)         [0x001a, 27]
        //   2: invoke-static {v0}, method@0          [0x1071, 0, 0x0000]
        //   5: return-void                           [0x000e]
        DexMethod {
            class_idx: 2, proto_idx: 0, name_idx: 18, access_flags: ACC_STATIC,
            is_virtual: false, registers_size: 1, ins_size: 0, outs_size: 1,
            insns: vec![0x001a, 27, 0x1071, 0, 0x0000, 0x000e],
            tries: vec![],
        },
        // 9: MainActivity.hash([B)[B — static JNI method
        DexMethod {
            class_idx: 2, proto_idx: 2, name_idx: 20,
            access_flags: ACC_PUBLIC | ACC_STATIC | ACC_NATIVE,
            is_virtual: false, registers_size: 0, ins_size: 0, outs_size: 0,
            insns: vec![], tries: vec![],
        },
        // 10: MainActivity.inspect(Kdf v4, byte[] v5, boolean v6, Rect[][] v7) -> int
        //   registers=8, ins=4, outs=2
        //   0: const v0, 0x7f010000                  [0x0014, 0x0000, 0x7f01]
        //   3: const v1, 0x7f020000                  [0x0114, 0x0000, 0x7f02]
        //   6: add-int v0, v0, v1                    [0x0090, 0x0100]
        //   8: invoke-virtual {v4, v5}, Kdf.derive(5)[0x206e, 5, 0x0054]
        //  11: const-string v2, "AES/GCM/NoPadding"  [0x021a, 28]
        //  13: invoke-static {v2}, Cipher.getInst(1) [0x1071, 1, 0x0002]
        //  16: invoke-static {}, Biometric(2)        [0x0071, 2, 0x0000]
        //  19: invoke-static {}, Clipboard(3)        [0x0071, 3, 0x0000]
        //  22: invoke-virtual {v7}, [[Rect.clone(4)  [0x106e, 4, 0x0007]
        //  25: xor-int/lit8 v3, v6, 1                [0x03df, 0x0106]
        //  27: if-eqz v3, +4 (pc 31)                 [0x0338, 4]
        //  29: const/4 v2, 0                         [0x0212]
        //  30: throw v2                              [0x0227]  -> `throw null;`
        //  31: invoke-static {v5}, MainActivity.hash [0x1071, 9, 0x0005]  (try 31..34, catch Exception -> 34)
        //  34: invoke-static {v5}, secretOp (11)     [0x1071, 11, 0x0005] (dynamic RegisterNatives JNI!)
        //  37: return v0                             [0x000f]
        DexMethod {
            class_idx: 2, proto_idx: 5, name_idx: 21, access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false, registers_size: 8, ins_size: 4, outs_size: 2,
            insns: vec![
                0x0014, 0x0000, 0x7f01,
                0x0114, 0x0000, 0x7f02,
                0x0090, 0x0100,
                0x206e, 5, 0x0054,
                0x021a, 28,
                0x1071, 1, 0x0002,
                0x0071, 2, 0x0000,
                0x0071, 3, 0x0000,
                0x106e, 4, 0x0007,
                0x03df, 0x0106,
                0x0338, 4,
                0x0212,
                0x0227,
                0x1071, 9, 0x0005,
                0x1071, 11, 0x0005,
                0x000f,
            ],
            tries: vec![(31, 3, vec![(6, 34)], None)],
        },
        // 11: MainActivity.secretOp([B)[B — dynamically registered via `JNI_OnLoad` / `RegisterNatives`
        DexMethod {
            class_idx: 2, proto_idx: 2, name_idx: 31,
            access_flags: ACC_PUBLIC | ACC_STATIC | ACC_NATIVE,
            is_virtual: false, registers_size: 0, ins_size: 0, outs_size: 0,
            insns: vec![], tries: vec![],
        },
        // 12: AesKdf.derive([B)[B — second concrete subclass so `Kdf.derive` is polymorphic (`vcalls`)
        //   registers=2, ins=2 (v0=this, v1=input): return input
        DexMethod {
            class_idx: 15, proto_idx: 2, name_idx: 19, access_flags: ACC_PUBLIC,
            is_virtual: true, registers_size: 2, ins_size: 2, outs_size: 0,
            insns: vec![0x0111],
            tries: vec![],
        },
    ];

    let classes = [
        DexClass { class_idx: 0, access_flags: ACC_PUBLIC | ACC_ABSTRACT, super_idx: 3 },
        DexClass { class_idx: 1, access_flags: ACC_PUBLIC, super_idx: 0 },
        DexClass { class_idx: 2, access_flags: ACC_PUBLIC, super_idx: 3 },
        DexClass { class_idx: 15, access_flags: ACC_PUBLIC, super_idx: 0 },
    ];

    let dex_bytes = build_multi_class_dex(&strings, &types, protos, &fields, &methods, &classes);

    // Build 3 native `.so` libraries across 3 Android ABIs:
    // 1. arm64-v8a: mov w0, #42; ret
    let arm64_text: &[u8] = &[0x40, 0x05, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6];
    let arm64_so = build_elf64_so(
        183, // EM_AARCH64
        arm64_text,
        &[("Java_com_example_MainActivity_hash", 0, arm64_text.len() as u64)],
        None,
        None,
    );

    // 2. x86_64:
    //    - Java_com_example_MainActivity_hash @ 0x1000 calls helper@plt @ 0x1100
    //    - helper @ 0x1010 returns 42
    //    - stripped hidden_secret_impl @ 0x1020 returns 99 (registered ONLY via JNI_OnLoad + JNINativeMethod!)
    //    - JNI_OnLoad @ 0x1030 returns JNI_VERSION_1_6 (0x10006)
    let mut x86_text = vec![0x90u8; 0x36];
    // 0x1000: call rel32 to 0x1100 (rel32 = 0x1100 - 0x1005 = 0xfb); ret
    x86_text[0] = 0xe8;
    x86_text[1..5].copy_from_slice(&0x0000_00fbi32.to_le_bytes());
    x86_text[5] = 0xc3;
    // 0x1010: mov eax, 42; ret
    x86_text[0x10..0x16].copy_from_slice(&[0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3]);
    // 0x1020: mov eax, 99; ret (NOT in .dynsym — only referenced by JNINativeMethod!)
    x86_text[0x20..0x26].copy_from_slice(&[0xb8, 0x63, 0x00, 0x00, 0x00, 0xc3]);
    // 0x1030: mov eax, 0x10006; ret (JNI_OnLoad)
    x86_text[0x30..0x36].copy_from_slice(&[0xb8, 0x06, 0x00, 0x01, 0x00, 0xc3]);
    let x86_so = build_elf64_so(
        62, // EM_X86_64
        &x86_text,
        &[
            ("Java_com_example_MainActivity_hash", 0, 6),
            ("helper", 0x10, 6),
            ("JNI_OnLoad", 0x30, 6),
        ],
        Some(2), // sym idx 2 = `helper`
        Some(("secretOp", "([B)[B", 0x20)),
    );

    // 3. armeabi-v7a: Thumb-bit exported symbol (st_value = 0x1001, code at 0x1000)
    let arm32_so = build_elf32_arm_thumb_so("Java_com_example_MainActivity_hash");

    write_zip(&[
        ("AndroidManifest.xml".into(), build_synthetic_axml()),
        ("resources.arsc".into(), build_synthetic_arsc()),
        ("res/3O.xml".into(), build_synthetic_layout_xml()),
        ("classes.dex".into(), dex_bytes),
        ("lib/arm64-v8a/libvault.so".into(), arm64_so),
        ("lib/x86_64/libvault.so".into(), x86_so),
        ("lib/armeabi-v7a/libvault.so".into(), arm32_so),
    ])
}

// ---------------------------------------------------------------------------
// Integration tests
// ---------------------------------------------------------------------------

#[test]
fn apk_cli_decompile_and_disasm_smali_resources_and_jni() {
    let dir = TempDir::new("cli");
    let apk_path = dir.path().join("vault.apk");
    std::fs::write(&apk_path, build_synthetic_vault_apk()).expect("write apk");

    // 1. `--decompile` on APK
    let dec_out = kire_cmd()
        .args(["--decompile", apk_path.to_str().unwrap()])
        .output()
        .expect("run kire --decompile");
    assert!(
        dec_out.status.success(),
        "decompile failed: {}",
        String::from_utf8_lossy(&dec_out.stderr)
    );
    let java = String::from_utf8_lossy(&dec_out.stdout);
    assert!(java.contains("com.example.vault"), "APK manifest missing:\n{java}");
    assert!(java.contains("USE_BIOMETRIC"), "permission missing:\n{java}");
    assert!(
        java.contains("/* R.string.app_name = \"VaultApp\" */"),
        "string resource comment missing:\n{java}"
    );
    assert!(
        java.contains("/* R.id.btn_ok */"),
        "id resource comment missing:\n{java}"
    );
    assert!(
        !java.contains("R.id.btn_ok = false"),
        "dummy aapt2 boolean should be suppressed for R.id.*:\n{java}"
    );
    assert!(
        java.contains("// JNI: Java_com_example_MainActivity_hash"),
        "JNI annotation missing:\n{java}"
    );
    assert!(
        java.contains("Rect[][]"),
        "array descriptor should format cleanly as Rect[][]:\n{java}"
    );
    assert!(
        !java.contains("[[Landroid.graphics.Rect;"),
        "mangled array descriptor should not appear:\n{java}"
    );
    assert!(
        java.contains("if (!arg2)"),
        "boolean xor-int/lit8 with 1 should fold to !arg2:\n{java}"
    );
    assert!(java.contains("throw null;"), "throw 0 should be throw null:\n{java}");
    assert!(
        java.contains("} catch (Exception e) {\n        }\n        secretOp("),
        "empty catch should merge into post-try secretOp call:\n{java}"
    );

    // 1b. Targeted `--decompile=MainActivity` on APK also resolves resources.arsc
    let targeted_out = kire_cmd()
        .args(["--decompile=MainActivity", apk_path.to_str().unwrap()])
        .output()
        .expect("run kire --decompile=MainActivity");
    assert!(
        targeted_out.status.success(),
        "targeted decompile failed: {}",
        String::from_utf8_lossy(&targeted_out.stderr)
    );
    let targeted_java = String::from_utf8_lossy(&targeted_out.stdout);
    assert!(
        targeted_java.contains("/* R.string.app_name = \"VaultApp\" */")
            && targeted_java.contains("/* R.id.btn_ok */")
            && !targeted_java.contains("class Argon2Kdf"),
        "targeted CLI --decompile=MainActivity should resolve resources and filter classes:\n{targeted_java}"
    );

    // 2. `--disassemble` on APK (Smali with expanded `.array-data` payload)
    let dis_out = kire_cmd()
        .args(["--disassemble", apk_path.to_str().unwrap()])
        .output()
        .expect("run kire --disassemble");
    assert!(
        dis_out.status.success(),
        "disasm failed: {}",
        String::from_utf8_lossy(&dis_out.stderr)
    );
    let smali = String::from_utf8_lossy(&dis_out.stdout);
    assert!(smali.contains(".method"), "Smali .method header missing:\n{smali}");
    assert!(smali.contains(".array-data 1"), "Smali .array-data payload missing:\n{smali}");
    assert!(smali.contains("0xeft"), "Argon2d UUID byte 0xef missing:\n{smali}");
    assert!(smali.contains("0x0ct"), "Argon2d UUID byte 0x0c missing:\n{smali}");
}

#[test]
fn apk_db_multi_abi_jni_plt_vcalls_and_capabilities() {
    let dir = TempDir::new("db");
    let apk_path = dir.path().join("vault.apk");
    let proj_path = dir.path().join("vault.kire");
    std::fs::write(&apk_path, build_synthetic_vault_apk()).expect("write apk");

    // 1. Add APK to a Kire project DB
    let add_out = kire_cmd()
        .args([
            "db",
            proj_path.to_str().unwrap(),
            "add",
            apk_path.to_str().unwrap(),
        ])
        .output()
        .expect("run kire db add");
    assert!(
        add_out.status.success(),
        "db add failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );

    // 2. `kire db capabilities classes.dex` should detect Android/Java APIs
    let cap_out = kire_cmd()
        .args([
            "db",
            proj_path.to_str().unwrap(),
            "capabilities",
            "classes.dex",
        ])
        .output()
        .expect("run kire db capabilities");
    assert!(
        cap_out.status.success(),
        "capabilities failed: {}",
        String::from_utf8_lossy(&cap_out.stderr)
    );
    let caps = String::from_utf8_lossy(&cap_out.stdout);
    for expected in ["crypto", "biometric", "clipboard", "dynamic-load"] {
        assert!(caps.contains(expected), "expected capability `{expected}`:\n{caps}");
    }

    // 3. `kire db calls classes.dex Argon2Kdf.derive` -> virtual caller MainActivity.inspect + JNI callee
    let derive_calls_out = kire_cmd()
        .args([
            "db",
            proj_path.to_str().unwrap(),
            "calls",
            "classes.dex",
            "Argon2Kdf.derive",
        ])
        .output()
        .expect("run kire db calls Argon2Kdf.derive");
    assert!(
        derive_calls_out.status.success(),
        "calls failed: {}",
        String::from_utf8_lossy(&derive_calls_out.stderr)
    );
    let derive_calls = String::from_utf8_lossy(&derive_calls_out.stdout);
    assert!(
        derive_calls.contains("Called virtually by (1):") && derive_calls.contains("MainActivity.inspect"),
        "expected virtual caller MainActivity.inspect:\n{derive_calls}"
    );
    assert!(
        derive_calls.contains("Java_com_example_MainActivity_hash"),
        "expected JNI target Java_com_example_MainActivity_hash:\n{derive_calls}"
    );

    // 4. `kire db calls classes.dex MainActivity.inspect` -> Virtual callee Argon2Kdf.derive & clean Rect[][]
    let inspect_calls_out = kire_cmd()
        .args([
            "db",
            proj_path.to_str().unwrap(),
            "calls",
            "classes.dex",
            "MainActivity.inspect",
        ])
        .output()
        .expect("run kire db calls MainActivity.inspect");
    assert!(inspect_calls_out.status.success());
    let inspect_calls = String::from_utf8_lossy(&inspect_calls_out.stdout);
    assert!(
        inspect_calls.contains("Virtual / interface calls (2):")
            && inspect_calls.contains("Argon2Kdf.derive")
            && inspect_calls.contains("AesKdf.derive"),
        "expected polymorphic virtual callees Argon2Kdf.derive & AesKdf.derive:\n{inspect_calls}"
    );
    assert!(
        inspect_calls.contains("Rect[][].clone") && !inspect_calls.contains("[[Landroid.graphics.Rect;"),
        "expected clean Rect[][].clone call target:\n{inspect_calls}"
    );

    // 5. Inspect SQLite directly for multi-ABI `dep_targets`/`import_targets` and verify
    //    multi-ABI JNI callers + x86_64 `-fPIC` PLT -> `helper` through `kire db calls`.
    let conn = rusqlite::Connection::open(&proj_path).expect("open project db");

    // All 3 ABIs should be linked in `dep_targets` and `import_targets`
    let dep_target_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM dep_targets", [], |r| r.get(0))
        .expect("dep_targets count");
    assert_eq!(dep_target_count, 3, "classes.dex should link to all 3 ABI libvault.so files");

    let imp_target_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM import_targets", [], |r| r.get(0))
        .expect("import_targets count");
    assert_eq!(
        imp_target_count, 4,
        "expected 3 static JNI ABI targets (hash) + 1 dynamic RegisterNatives target (secretOp)"
    );

    // Every ABI's `Java_com_example_MainActivity_hash` (including ARM32 Thumb-bit!) must have DEX callers
    let mut stmt = conn
        .prepare(
            "SELECT b.id, b.arch, b.path FROM functions f
             JOIN binaries b ON b.id = f.binary_id
             WHERE f.name = 'Java_com_example_MainActivity_hash'",
        )
        .unwrap();
    let jni_bins: Vec<(i64, String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(jni_bins.len(), 3, "expected JNI export in all 3 ABIs: {jni_bins:?}");
    let mut x86_path = None;
    for (_bid, arch, path) in &jni_bins {
        let out = kire_cmd()
            .args([
                "db",
                proj_path.to_str().unwrap(),
                "calls",
                path,
                "Java_com_example_MainActivity_hash",
            ])
            .output()
            .expect("run kire db calls on JNI export");
        assert!(
            out.status.success(),
            "calls failed for {arch}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains("Called by (") && text.contains("classes.dex"),
            "ABI {arch} ({path}) JNI export should have caller in classes.dex:\n{text}"
        );
        if path.contains("x86_64") {
            x86_path = Some(path.clone());
        }
    }

    // In x86_64/libvault.so, `Java_com_example_MainActivity_hash` calls `helper@plt`,
    // which must resolve to local `helper` (same-library `-fPIC` PLT stub resolution).
    let x86_path = x86_path.expect("x86_64 libvault.so path");
    let helper_out = kire_cmd()
        .args([
            "db",
            proj_path.to_str().unwrap(),
            "calls",
            &x86_path,
            "helper",
        ])
        .output()
        .expect("run kire db calls helper");
    assert!(
        helper_out.status.success(),
        "calls helper failed: {}",
        String::from_utf8_lossy(&helper_out.stderr)
    );
    let helper_text = String::from_utf8_lossy(&helper_out.stdout);
    assert!(
        helper_text.contains("Java_com_example_MainActivity_hash"),
        "x86_64 -fPIC PLT call should link Java_com_example_MainActivity_hash -> helper:\n{helper_text}"
    );

    // Dynamic JNI (`JNI_OnLoad` + `JNINativeMethod` via R_X86_64_RELATIVE in `.data.rel.ro`):
    // stripped function `jni_secretOp` @ 0x1020 must be discovered and called by `classes.dex`!
    let secret_out = kire_cmd()
        .args([
            "db",
            proj_path.to_str().unwrap(),
            "calls",
            &x86_path,
            "jni_secretOp",
        ])
        .output()
        .expect("run kire db calls jni_secretOp");
    assert!(
        secret_out.status.success(),
        "calls jni_secretOp failed: {}",
        String::from_utf8_lossy(&secret_out.stderr)
    );
    let secret_text = String::from_utf8_lossy(&secret_out.stdout);
    assert!(
        secret_text.contains("Called by (")
            && secret_text.contains("classes.dex")
            && secret_text.contains("MainActivity.inspect"),
        "dynamic JNI RegisterNatives target jni_secretOp @ 0x1020 should be called by MainActivity.inspect:\n{secret_text}"
    );
}

#[test]
fn apk_serve_multi_abi_graph_smali_vcalls_and_thumb_exports() {
    let dir = TempDir::new("serve");
    let apk_path = dir.path().join("vault.apk");
    let proj_path = dir.path().join("vault.kire");
    std::fs::write(&apk_path, build_synthetic_vault_apk()).expect("write apk");

    let add_out = kire_cmd()
        .args([
            "db",
            proj_path.to_str().unwrap(),
            "add",
            apk_path.to_str().unwrap(),
        ])
        .output()
        .expect("run kire db add");
    assert!(
        add_out.status.success(),
        "db add failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );

    let srv = start_serve(&proj_path);

    // 1. `/api/binaries`: 1 DEX + 3 ABI `.so` libs, all 3 `.so` report `used_by >= 1`
    let bins = http_get_json(srv.port, "/api/binaries");
    let arr = bins.as_array().expect("binaries array");
    assert_eq!(arr.len(), 4, "expected 4 binaries (1 dex + 3 so): {bins}");
    let dex = arr
        .iter()
        .find(|b| b["name"] == "classes.dex")
        .expect("classes.dex in /api/binaries");
    let dex_id = dex["id"].as_i64().unwrap();
    assert!(
        dex["deps_linked"].as_i64().unwrap_or(0) >= 1,
        "classes.dex should link libvault.so: {dex}"
    );
    let mut arm32_so_id = None;
    for b in arr.iter().filter(|b| b["name"] == "libvault.so") {
        assert!(
            b["used_by"].as_i64().unwrap_or(0) >= 1,
            "every ABI libvault.so should have used_by >= 1: {b}"
        );
        if b["path"].as_str().unwrap_or("").contains("armeabi-v7a") {
            arm32_so_id = b["id"].as_i64();
        }
    }
    let arm32_so_id = arm32_so_id.expect("armeabi-v7a libvault.so");

    // 2. `/api/graph`: 3 dependency edges from classes.dex -> each ABI libvault.so
    let graph = http_get_json(srv.port, "/api/graph");
    let dex_edges = graph["edges"]
        .as_array()
        .expect("graph edges")
        .iter()
        .filter(|e| e["source"].as_i64() == Some(dex_id) && e["target"].is_i64())
        .count();
    assert_eq!(dex_edges, 3, "expected 3 multi-ABI edges from classes.dex: {graph}");

    // 3. `/api/binary/<arm32>/exports`: Thumb-bit export `Java_com_example_MainActivity_hash` has used_by >= 1
    let arm32_exports = http_get_json(srv.port, &format!("/api/binary/{arm32_so_id}/exports"));
    let jni_exp = arm32_exports["rows"]
        .as_array()
        .expect("exports rows")
        .iter()
        .find(|r| r["name"] == "Java_com_example_MainActivity_hash")
        .expect("JNI export in armeabi-v7a");
    assert!(
        jni_exp["users"].as_i64().unwrap_or(0) >= 1,
        "ARM32 Thumb-bit export should report users >= 1: {jni_exp}"
    );

    // 4. `/api/binary/<dex_id>/functions` + `/api/function/<id>` (`vcallers`), `/disasm` (Smali), `/decompile` (Java)
    let funcs = http_get_json(srv.port, &format!("/api/binary/{dex_id}/functions"));
    let frows = funcs["rows"].as_array().expect("functions rows");
    let derive_row = frows
        .iter()
        .find(|r| r["name"] == "Argon2Kdf.derive")
        .expect("Argon2Kdf.derive row");
    assert!(
        derive_row["callers"].as_i64().unwrap_or(0) >= 1,
        "Argon2Kdf.derive should count virtual callers in functions table: {derive_row}"
    );
    let derive_id = derive_row["id"].as_i64().unwrap();
    let derive_detail = http_get_json(srv.port, &format!("/api/function/{derive_id}"));
    assert!(
        derive_detail["vcallers"].as_array().is_some_and(|v| {
            v.iter().any(|c| {
                c["function"]["label"] == "MainActivity.inspect" && c["via"] == "Kdf.derive"
            })
        }),
        "expected MainActivity.inspect via Kdf.derive in vcallers: {derive_detail}"
    );
    let remote_abis = derive_detail["calls"]
        .as_array()
        .expect("calls array")
        .iter()
        .filter(|c| c["remote"]["label"] == "Java_com_example_MainActivity_hash")
        .count();
    assert_eq!(
        remote_abis, 3,
        "Argon2Kdf.derive should show JNI calls to all 3 ABIs: {derive_detail}"
    );

    let clinit_id = frows
        .iter()
        .find(|r| r["name"] == "Argon2Kdf.<clinit>")
        .and_then(|r| r["id"].as_i64())
        .expect("Argon2Kdf.<clinit>");
    let dis = http_get_json(srv.port, &format!("/api/function/{clinit_id}/disasm"));
    let dis_text = dis["text"].as_str().unwrap_or("");
    assert!(
        dis_text.contains("fill-array-data") && dis_text.contains(".array-data 1"),
        "serve /disasm should return Smali with decoded .array-data:\n{dis_text}"
    );

    let inspect_id = frows
        .iter()
        .find(|r| r["name"] == "MainActivity.inspect")
        .and_then(|r| r["id"].as_i64())
        .expect("MainActivity.inspect");
    let dec = http_get_json(srv.port, &format!("/api/function/{inspect_id}/decompile"));
    let dec_text = dec["text"].as_str().unwrap_or("");
    assert!(
        dec_text.contains("R.string.app_name = \"VaultApp\"")
            && dec_text.contains("/* R.id.btn_ok */")
            && !dec_text.contains("R.id.btn_ok = false"),
        "serve /decompile should include resources.arsc annotations without R.id = false:\n{dec_text}"
    );

    // 5. Interactive DEX rename via `PUT /api/function/<derive_id>/name` propagates into decompile
    let _ = http_put_json(
        srv.port,
        &format!("/api/function/{derive_id}/name"),
        r#"{"name":"Argon2Kdf.deriveMasterKey"}"#,
    );
    let renamed_dec = http_get_json(srv.port, &format!("/api/function/{derive_id}/decompile"));
    let renamed_text = renamed_dec["text"].as_str().unwrap_or("");
    assert!(
        renamed_text.contains("byte[] deriveMasterKey("),
        "renamed DEX method should reflect deriveMasterKey in /decompile:\n{renamed_text}"
    );

    // 6. `/api/binary/<dex_id>/resources` exposes decoded `AndroidManifest.xml` and `res/*.xml` layouts
    let rsrc = http_get_json(srv.port, &format!("/api/binary/{dex_id}/resources"));
    let rrows = rsrc["rows"].as_array().expect("resources rows");
    assert!(
        rrows.iter().any(|r| r["origin"] == "AndroidManifest.xml"),
        "expected AndroidManifest.xml in /resources: {rsrc}"
    );
    let layout = rrows
        .iter()
        .find(|r| r["origin"] == "R.layout.activity_main (res/3O.xml)")
        .unwrap_or_else(|| panic!("expected R.layout.activity_main (res/3O.xml) in /resources: {rsrc}"));
    let layout_xml = layout["text"].as_str().unwrap_or("");
    assert!(
        layout_xml.contains("<LinearLayout>")
            && layout_xml.contains("android:id=\"@id/btn_ok\"")
            && layout_xml.contains("android:text=\"@string/app_name (\"VaultApp\")\""),
        "decoded layout XML should resolve namespaces and resources.arsc refs:\n{layout_xml}"
    );

    // 7. `/api/export-java?jar=vault.apk` returns ZIP named `vault-src.zip` with renamed method + decoded res/3O.xml
    let mut stream =
        TcpStream::connect(("127.0.0.1", srv.port)).expect("connect for export-java");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let req = format!(
        "GET /api/export-java?jar=vault.apk HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        srv.port
    );
    stream.write_all(req.as_bytes()).expect("write export-java");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read export-java");
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let headers = String::from_utf8_lossy(&raw[..split]);
    assert!(
        headers.contains("200 OK") && headers.contains("filename=\"vault-src.zip\""),
        "export-java should strip .apk into vault-src.zip:\n{headers}"
    );
    let zip_bytes = &raw[split + 4..];
    let entries = unzip_entries(zip_bytes);
    let argon2_java = entries
        .get("com/example/Argon2Kdf.java")
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();
    let res_xml = entries
        .get("res/3O.xml")
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();
    assert!(
        argon2_java.contains("deriveMasterKey"),
        "export-java Argon2Kdf.java should reflect user rename:\n{argon2_java}"
    );
    assert!(
        res_xml.contains("<LinearLayout>") && res_xml.contains("android:id=\"@id/btn_ok\""),
        "export-java ZIP should include decoded res/3O.xml:\n{res_xml}"
    );
}

fn unzip_entries(data: &[u8]) -> std::collections::HashMap<String, Vec<u8>> {
    let mut out = std::collections::HashMap::new();
    let mut pos = 0usize;
    while pos + 30 <= data.len() && &data[pos..pos + 4] == b"PK\x03\x04" {
        let method = u16::from_le_bytes([data[pos + 8], data[pos + 9]]);
        let comp_size = u32::from_le_bytes([
            data[pos + 18],
            data[pos + 19],
            data[pos + 20],
            data[pos + 21],
        ]) as usize;
        let name_len = u16::from_le_bytes([data[pos + 26], data[pos + 27]]) as usize;
        let extra_len = u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;
        let name_start = pos + 30;
        let data_start = name_start + name_len + extra_len;
        let Some(comp) = data.get(data_start..data_start + comp_size) else {
            break;
        };
        let name = String::from_utf8_lossy(&data[name_start..name_start + name_len]).into_owned();
        let raw = match method {
            0 => comp.to_vec(),
            8 => {
                let mut dec = flate2::read::DeflateDecoder::new(comp);
                let mut buf = Vec::new();
                let _ = dec.read_to_end(&mut buf);
                buf
            }
            _ => Vec::new(),
        };
        out.insert(name, raw);
        pos = data_start + comp_size;
    }
    out
}

fn url_encode_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Build an x86-64 `.so` whose `JNI_OnLoad` dynamically builds a `JNINativeMethod`
/// struct ON THE STACK (no static `.data.rel.ro` table!) and calls `(*vm)->GetEnv`,
/// `(*env)->FindClass("com/example/Crypto")`, and `(*env)->RegisterNatives`, plus
/// a `Java_com_example_Crypto_echoStr` function that calls `GetArrayLength` and
/// `NewStringUTF("from-native")`.
fn build_emulatable_jni_x86_64_so() -> Vec<u8> {
    const TEXT_VMA: u64 = 0x1000;
    const RODATA_VMA: u64 = 0x1800;

    let mut rodata = Vec::new();
    let mut add_str = |s: &str| -> u64 {
        let va = RODATA_VMA + rodata.len() as u64;
        rodata.extend_from_slice(s.as_bytes());
        rodata.push(0);
        va
    };
    let va_from_native = add_str("from-native");
    let va_cls = add_str("com/example/Crypto");
    let va_name = add_str("dynHidden");
    let va_sig = add_str("([B)[B");

    let mut text = vec![0x90u8; 0x120];
    let emit_lea_rip = |t: &mut [u8], pos: &mut usize, reg_modrm: u8, target_va: u64| {
        let next_ip = TEXT_VMA + (*pos as u64) + 7;
        let disp = (target_va as i64 - next_ip as i64) as i32;
        t[*pos] = 0x48;
        t[*pos + 1] = 0x8d;
        t[*pos + 2] = reg_modrm;
        t[*pos + 3..*pos + 7].copy_from_slice(&disp.to_le_bytes());
        *pos += 7;
    };

    // 1. Java_com_example_Crypto_echoStr @ 0x1000
    let mut p = 0x00usize;
    let put = |t: &mut [u8], pos: &mut usize, bytes: &[u8]| {
        t[*pos..*pos + bytes.len()].copy_from_slice(bytes);
        *pos += bytes.len();
    };
    put(&mut text, &mut p, &[0x53]); // push rbx
    put(&mut text, &mut p, &[0x48, 0x89, 0xfb]); // mov rbx, rdi (env)
    put(&mut text, &mut p, &[0x48, 0x8b, 0x03]); // mov rax, [rbx]
    put(&mut text, &mut p, &[0x48, 0x89, 0xd6]); // mov rsi, rdx (arr)
    put(&mut text, &mut p, &[0xff, 0x90, 0x58, 0x05, 0x00, 0x00]); // call [rax+0x558] GetArrayLength
    put(&mut text, &mut p, &[0x48, 0x89, 0xdf]); // mov rdi, rbx
    emit_lea_rip(&mut text, &mut p, 0x35, va_from_native); // lea rsi, [rip + "from-native"]
    put(&mut text, &mut p, &[0x48, 0x8b, 0x03]); // mov rax, [rbx]
    put(&mut text, &mut p, &[0xff, 0x90, 0x38, 0x05, 0x00, 0x00]); // call [rax+0x538] NewStringUTF
    put(&mut text, &mut p, &[0x5b, 0xc3]); // pop rbx; ret
    let echo_size = p as u64;

    // 2. Stripped hidden target @ 0x1030: mov eax, 77; ret
    let hidden_va = TEXT_VMA + 0x30;
    text[0x30..0x36].copy_from_slice(&[0xb8, 0x4d, 0x00, 0x00, 0x00, 0xc3]);

    // 3. JNI_OnLoad @ 0x1040: GetEnv -> FindClass -> stack JNINativeMethod -> RegisterNatives
    let mut q = 0x40usize;
    put(&mut text, &mut q, &[0x53, 0x48, 0x83, 0xec, 0x30]); // push rbx; sub rsp, 0x30
    put(&mut text, &mut q, &[0x48, 0x8b, 0x07]); // mov rax, [rdi]
    put(&mut text, &mut q, &[0x48, 0x89, 0xe6]); // mov rsi, rsp
    put(&mut text, &mut q, &[0xba, 0x06, 0x00, 0x01, 0x00]); // mov edx, 0x10006
    put(&mut text, &mut q, &[0xff, 0x50, 0x30]); // call [rax+0x30] GetEnv
    put(&mut text, &mut q, &[0x48, 0x8b, 0x1c, 0x24]); // mov rbx, [rsp]
    put(&mut text, &mut q, &[0x48, 0x89, 0xdf]); // mov rdi, rbx
    emit_lea_rip(&mut text, &mut q, 0x35, va_cls); // lea rsi, [rip + "com/example/Crypto"]
    put(&mut text, &mut q, &[0x48, 0x8b, 0x03]); // mov rax, [rbx]
    put(&mut text, &mut q, &[0xff, 0x50, 0x30]); // call [rax+0x30] FindClass
    put(&mut text, &mut q, &[0x48, 0x89, 0xc6]); // mov rsi, rax
    emit_lea_rip(&mut text, &mut q, 0x15, va_name); // lea rdx, [rip + "dynHidden"]
    put(&mut text, &mut q, &[0x48, 0x89, 0x54, 0x24, 0x08]); // mov [rsp+8], rdx
    emit_lea_rip(&mut text, &mut q, 0x15, va_sig); // lea rdx, [rip + "([B)[B"]
    put(&mut text, &mut q, &[0x48, 0x89, 0x54, 0x24, 0x10]); // mov [rsp+16], rdx
    emit_lea_rip(&mut text, &mut q, 0x15, hidden_va); // lea rdx, [rip + hidden_va]
    put(&mut text, &mut q, &[0x48, 0x89, 0x54, 0x24, 0x18]); // mov [rsp+24], rdx
    put(&mut text, &mut q, &[0x48, 0x89, 0xdf]); // mov rdi, rbx
    put(&mut text, &mut q, &[0x48, 0x8d, 0x54, 0x24, 0x08]); // lea rdx, [rsp+8]
    put(&mut text, &mut q, &[0xb9, 0x01, 0x00, 0x00, 0x00]); // mov ecx, 1
    put(&mut text, &mut q, &[0x48, 0x8b, 0x03]); // mov rax, [rbx]
    put(&mut text, &mut q, &[0xff, 0x90, 0xb8, 0x06, 0x00, 0x00]); // call [rax+0x6b8] RegisterNatives
    put(&mut text, &mut q, &[0xb8, 0x06, 0x00, 0x01, 0x00]); // mov eax, 0x10006
    put(&mut text, &mut q, &[0x48, 0x83, 0xc4, 0x30, 0x5b, 0xc3]); // add rsp, 0x30; pop rbx; ret
    let onload_size = (q - 0x40) as u64;

    // Build minimal ELF64 with .text @ 0x1000, .rodata @ 0x1800, .dynsym, .dynstr, .dynamic
    let mut dynstr = vec![0u8];
    let soname_off = dynstr.len() as u64;
    dynstr.extend_from_slice(b"libcrypto_emu.so\0");
    let exports: &[(&str, u64, u64)] = &[
        ("Java_com_example_Crypto_echoStr", 0, echo_size),
        ("JNI_OnLoad", 0x40, onload_size),
    ];
    let mut name_offs = Vec::new();
    for &(n, _, _) in exports {
        name_offs.push(dynstr.len() as u32);
        dynstr.extend_from_slice(n.as_bytes());
        dynstr.push(0);
    }
    let mut dynsym = vec![0u8; 24];
    for (i, &(_, off, sz)) in exports.iter().enumerate() {
        dynsym.extend_from_slice(&name_offs[i].to_le_bytes());
        dynsym.push((1u8 << 4) | 2u8);
        dynsym.push(0);
        dynsym.extend_from_slice(&1u16.to_le_bytes());
        dynsym.extend_from_slice(&(TEXT_VMA + off).to_le_bytes());
        dynsym.extend_from_slice(&sz.to_le_bytes());
    }

    let mut shstrtab = vec![0u8];
    let mut add_sh = |s: &str| -> u32 {
        let o = shstrtab.len() as u32;
        shstrtab.extend_from_slice(s.as_bytes());
        shstrtab.push(0);
        o
    };
    let sh_text = add_sh(".text");
    let sh_rodata = add_sh(".rodata");
    let sh_dynsym = add_sh(".dynsym");
    let sh_dynstr = add_sh(".dynstr");
    let sh_dynamic = add_sh(".dynamic");
    let sh_shstrtab = add_sh(".shstrtab");

    let mut buf = vec![0u8; 0x2000];
    buf[TEXT_VMA as usize..TEXT_VMA as usize + text.len()].copy_from_slice(&text);
    buf[RODATA_VMA as usize..RODATA_VMA as usize + rodata.len()].copy_from_slice(&rodata);

    let push_aligned = |b: &mut Vec<u8>, data: &[u8], align: usize| -> u64 {
        while !b.len().is_multiple_of(align) {
            b.push(0);
        }
        let off = b.len() as u64;
        b.extend_from_slice(data);
        off
    };
    let dynsym_off = push_aligned(&mut buf, &dynsym, 8);
    let dynstr_off = push_aligned(&mut buf, &dynstr, 8);
    let mut dynamic = Vec::new();
    for (tag, val) in [
        (14i64, soname_off),
        (5, dynstr_off),
        (10, dynstr.len() as u64),
        (6, dynsym_off),
        (11, 24u64),
        (0, 0),
    ] {
        dynamic.extend_from_slice(&tag.to_le_bytes());
        dynamic.extend_from_slice(&val.to_le_bytes());
    }
    let dynamic_off = push_aligned(&mut buf, &dynamic, 8);
    let shstrtab_off = push_aligned(&mut buf, &shstrtab, 8);
    let load_end = buf.len() as u64;
    while !buf.len().is_multiple_of(8) {
        buf.push(0);
    }
    let shoff = buf.len() as u64;
    let push_sh = |b: &mut Vec<u8>, name: u32, ty: u32, flags: u64, addr: u64, off: u64, sz: u64, link: u32, info: u32, align: u64, ent: u64| {
        b.extend_from_slice(&name.to_le_bytes());
        b.extend_from_slice(&ty.to_le_bytes());
        b.extend_from_slice(&flags.to_le_bytes());
        b.extend_from_slice(&addr.to_le_bytes());
        b.extend_from_slice(&off.to_le_bytes());
        b.extend_from_slice(&sz.to_le_bytes());
        b.extend_from_slice(&link.to_le_bytes());
        b.extend_from_slice(&info.to_le_bytes());
        b.extend_from_slice(&align.to_le_bytes());
        b.extend_from_slice(&ent.to_le_bytes());
    };
    push_sh(&mut buf, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    push_sh(&mut buf, sh_text, 1, 0x6, TEXT_VMA, TEXT_VMA, text.len() as u64, 0, 0, 16, 0);
    push_sh(&mut buf, sh_rodata, 1, 0x2, RODATA_VMA, RODATA_VMA, rodata.len() as u64, 0, 0, 8, 0);
    push_sh(&mut buf, sh_dynsym, 11, 0x2, dynsym_off, dynsym_off, dynsym.len() as u64, 4, 1, 8, 24);
    push_sh(&mut buf, sh_dynstr, 3, 0x2, dynstr_off, dynstr_off, dynstr.len() as u64, 0, 0, 1, 0);
    push_sh(&mut buf, sh_dynamic, 6, 0x3, dynamic_off, dynamic_off, dynamic.len() as u64, 4, 0, 8, 16);
    push_sh(&mut buf, sh_shstrtab, 3, 0, 0, shstrtab_off, shstrtab.len() as u64, 0, 0, 1, 0);

    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[32..40].copy_from_slice(&64u64.to_le_bytes());
    buf[40..48].copy_from_slice(&shoff.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[54..56].copy_from_slice(&56u16.to_le_bytes());
    buf[56..58].copy_from_slice(&2u16.to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes());
    buf[60..62].copy_from_slice(&7u16.to_le_bytes());
    buf[62..64].copy_from_slice(&6u16.to_le_bytes());
    let p0 = 64usize;
    buf[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[p0 + 4..p0 + 8].copy_from_slice(&7u32.to_le_bytes());
    buf[p0 + 32..p0 + 40].copy_from_slice(&load_end.to_le_bytes());
    buf[p0 + 40..p0 + 48].copy_from_slice(&load_end.to_le_bytes());
    buf[p0 + 48..p0 + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    let p1 = p0 + 56;
    buf[p1..p1 + 4].copy_from_slice(&2u32.to_le_bytes());
    buf[p1 + 4..p1 + 8].copy_from_slice(&6u32.to_le_bytes());
    buf[p1 + 8..p1 + 16].copy_from_slice(&dynamic_off.to_le_bytes());
    buf[p1 + 16..p1 + 24].copy_from_slice(&dynamic_off.to_le_bytes());
    buf[p1 + 24..p1 + 32].copy_from_slice(&dynamic_off.to_le_bytes());
    buf[p1 + 32..p1 + 40].copy_from_slice(&(dynamic.len() as u64).to_le_bytes());
    buf[p1 + 40..p1 + 48].copy_from_slice(&(dynamic.len() as u64).to_le_bytes());
    buf[p1 + 48..p1 + 56].copy_from_slice(&8u64.to_le_bytes());
    buf
}

#[test]
fn apk_emulate_native_jni_and_dalvik_methods() {
    let dir = TempDir::new("emu");
    // Build a DEX with:
    // - Crypto.dynHidden([B)[B (native, registered ONLY via emulated JNI_OnLoad on stack!)
    // - Crypto.decodeB64(String)String (pure Dalvik calling Base64.decode + new String)
    let strings = [
        "Lcom/example/Crypto;",    // 0
        "Ljava/lang/Object;",      // 1
        "Ljava/lang/String;",      // 2
        "Landroid/util/Base64;",   // 3
        "Ljava/lang/System;",      // 4
        "[B",                      // 5
        "I",                       // 6
        "V",                       // 7
        "VL",                      // 8
        "LL",                      // 9
        "LLI",                     // 10
        "<init>",                  // 11
        "<clinit>",                // 12
        "loadLibrary",             // 13
        "decode",                  // 14
        "dynHidden",               // 15
        "decodeB64",               // 16
        "callHidden",              // 17
        "crypto_emu",              // 18
    ];
    let types = [0, 1, 2, 3, 4, 5, 6, 7];
    let protos: &[(u32, u32, &[u32])] = &[
        (7, 7, &[]),       // 0: ()V
        (8, 7, &[2]),      // 1: (String)V
        (8, 7, &[5]),      // 2: ([B)V
        (9, 5, &[5]),      // 3: ([B)[B
        (10, 5, &[2, 6]),  // 4: (String, I)[B
        (9, 2, &[2]),      // 5: (String)String
    ];
    let methods = [
        // 0: System.loadLibrary(String)V
        DexMethod {
            class_idx: 4, proto_idx: 1, name_idx: 13, access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false, registers_size: 0, ins_size: 0, outs_size: 0,
            insns: vec![], tries: vec![],
        },
        // 1: String.<init>([B)V
        DexMethod {
            class_idx: 2, proto_idx: 2, name_idx: 11, access_flags: ACC_PUBLIC,
            is_virtual: false, registers_size: 0, ins_size: 0, outs_size: 0,
            insns: vec![], tries: vec![],
        },
        // 2: Base64.decode(String, int)[B
        DexMethod {
            class_idx: 3, proto_idx: 4, name_idx: 14, access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false, registers_size: 0, ins_size: 0, outs_size: 0,
            insns: vec![], tries: vec![],
        },
        // 3: Crypto.<clinit>()V -> System.loadLibrary("crypto_emu")
        DexMethod {
            class_idx: 0, proto_idx: 0, name_idx: 12, access_flags: ACC_STATIC,
            is_virtual: false, registers_size: 1, ins_size: 0, outs_size: 1,
            insns: vec![0x001a, 18, 0x1071, 0, 0x0000, 0x000e], tries: vec![],
        },
        // 4: Crypto.dynHidden([B)[B (native, registered at runtime by JNI_OnLoad)
        DexMethod {
            class_idx: 0, proto_idx: 3, name_idx: 15,
            access_flags: ACC_PUBLIC | ACC_STATIC | ACC_NATIVE,
            is_virtual: false, registers_size: 0, ins_size: 0, outs_size: 0,
            insns: vec![], tries: vec![],
        },
        // 5: Crypto.decodeB64(String v2) -> String
        DexMethod {
            class_idx: 0, proto_idx: 5, name_idx: 16, access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false, registers_size: 3, ins_size: 1, outs_size: 2,
            insns: vec![
                0x0012,
                0x2071, 2, 0x0002,
                0x010c,
                0x0022, 2,
                0x2070, 1, 0x0010,
                0x0011,
            ],
            tries: vec![],
        },
        // 6: Crypto.callHidden([B v1) -> [B (calls dynHidden)
        DexMethod {
            class_idx: 0, proto_idx: 3, name_idx: 17, access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false, registers_size: 2, ins_size: 1, outs_size: 1,
            insns: vec![0x1071, 4, 0x0001, 0x000c, 0x0011],
            tries: vec![],
        },
    ];
    let classes = [DexClass {
        class_idx: 0,
        access_flags: ACC_PUBLIC,
        super_idx: 1,
    }];
    let dex_bytes = build_multi_class_dex(&strings, &types, protos, &[], &methods, &classes);
    let so_bytes = build_emulatable_jni_x86_64_so();
    let apk_bytes = write_zip(&[
        ("AndroidManifest.xml".into(), build_synthetic_axml()),
        ("classes.dex".into(), dex_bytes),
        ("lib/x86_64/libcrypto_emu.so".into(), so_bytes),
    ]);

    let apk_path = dir.path().join("emu.apk");
    let proj_path = dir.path().join("emu.kire");
    std::fs::write(&apk_path, &apk_bytes).expect("write emu.apk");

    let add_out = kire_cmd()
        .args(["db", proj_path.to_str().unwrap(), "add", apk_path.to_str().unwrap()])
        .output()
        .expect("run kire db add");
    assert!(
        add_out.status.success(),
        "db add failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );

    // 1. Verify runtime JNI_OnLoad emulation during `db add` discovered stack-built
    //    `dynHidden` @ 0x1030 AND linked `Crypto.callHidden` -> `jni_dynHidden`!
    let calls_out = kire_cmd()
        .args([
            "db",
            proj_path.to_str().unwrap(),
            "calls",
            "libcrypto_emu.so",
            "jni_dynHidden",
        ])
        .output()
        .expect("run kire db calls jni_dynHidden");
    assert!(
        calls_out.status.success(),
        "calls jni_dynHidden failed: {}",
        String::from_utf8_lossy(&calls_out.stderr)
    );
    let calls_text = String::from_utf8_lossy(&calls_out.stdout);
    assert!(
        calls_text.contains("Crypto.callHidden"),
        "emulated JNI_OnLoad RegisterNatives target should be called by Crypto.callHidden:\n{calls_text}"
    );

    let srv = start_serve(&proj_path);
    let bins = http_get_json(srv.port, "/api/binaries");
    let arr = bins.as_array().expect("binaries");
    let dex_id = arr
        .iter()
        .find(|b| b["name"] == "classes.dex")
        .and_then(|b| b["id"].as_i64())
        .expect("classes.dex");
    let so_id = arr
        .iter()
        .find(|b| b["name"] == "libcrypto_emu.so")
        .and_then(|b| b["id"].as_i64())
        .expect("libcrypto_emu.so");

    // 2. Emulate native JNI function `Java_com_example_Crypto_echoStr` + `JNI_OnLoad` via `/api/binary/<so_id>/run`
    let native_spec = serde_json::json!({
        "calls": [
            {
                "function": "Java_com_example_Crypto_echoStr",
                "args": [
                    {"jni_env": true},
                    {"jclass": "com/example/Crypto"},
                    {"jbytearray_utf8": "secret"}
                ]
            },
            {
                "function": "JNI_OnLoad",
                "args": [{"jni_vm": true}, 0]
            }
        ]
    })
    .to_string();
    let run_so = http_get_json(
        srv.port,
        &format!("/api/binary/{so_id}/run?spec={}", url_encode_query(&native_spec)),
    );
    assert_eq!(
        run_so["results"][0]["returned"]["jni"]["text"],
        "from-native",
        "native JNI echoStr should return NewStringUTF(\"from-native\"): {run_so}"
    );
    assert_eq!(
        run_so["results"][1]["returned"]["int32"], 0x10006,
        "JNI_OnLoad should return JNI_VERSION_1_6: {run_so}"
    );
    assert!(
        run_so["jni_registered_natives"]
            .as_array()
            .is_some_and(|v| v.iter().any(|rn| rn["class"] == "com/example/Crypto"
                && rn["name"] == "dynHidden"
                && rn["signature"] == "([B)[B"
                && rn["address"] == "1030")),
        "emulated JNI_OnLoad should capture RegisterNatives entry: {run_so}"
    );

    // 3. Emulate pure Dalvik method `Crypto.decodeB64` via `/api/binary/<dex_id>/run`
    let dex_spec = serde_json::json!({
        "calls": [
            {
                "function": "Crypto.decodeB64",
                "args": [{"string": "SGVsbG8gS2lyZSE="}]
            }
        ]
    })
    .to_string();
    let run_dex = http_get_json(
        srv.port,
        &format!("/api/binary/{dex_id}/run?spec={}", url_encode_query(&dex_spec)),
    );
    assert_eq!(
        run_dex["results"][0]["returned"]["string"],
        "Hello Kire!",
        "Dalvik emulator should decode Base64 string: {run_dex}"
    );
}

/// Build an x86-64 ELF `.so` that calls `pthread_create`, `pthread_exit`, and `pthread_join`
/// via `.plt` stubs: `worker(int *p)` stores `0x1337` into `*p` and exits with `0x42`, and
/// `run_threaded()` creates the thread, joins it, and returns `*p + (int)retval = 0x1379`.
fn build_pthread_x86_64_so() -> Vec<u8> {
    const TEXT_VMA: u64 = 0x1000;
    const PLT_VMA: u64 = 0x1100;
    const GOT_VMA: u64 = 0x2000;

    let mut text = vec![0x90u8; 0x80];
    // worker(int *arg) @ 0x1000:
    //   mov dword ptr [rdi], 0x1337
    //   mov edi, 0x42
    //   call pthread_exit@plt (0x1120)
    //   ret
    let mut p = 0usize;
    let put = |buf: &mut [u8], pos: &mut usize, bytes: &[u8]| {
        buf[*pos..*pos + bytes.len()].copy_from_slice(bytes);
        *pos += bytes.len();
    };
    put(&mut text, &mut p, &[0xc7, 0x07, 0x37, 0x13, 0x00, 0x00]); // mov dword [rdi], 0x1337
    put(&mut text, &mut p, &[0xbf, 0x42, 0x00, 0x00, 0x00]); // mov edi, 0x42
    let call_exit_next = TEXT_VMA + (p as u64) + 5;
    let rel_exit = ((PLT_VMA + 0x20) as i64 - call_exit_next as i64) as i32;
    put(&mut text, &mut p, &[0xe8]);
    put(&mut text, &mut p, &rel_exit.to_le_bytes());
    put(&mut text, &mut p, &[0xc3]);
    let worker_size = p as u64;

    // run_threaded() @ 0x1020:
    let mut q = 0x20usize;
    put(&mut text, &mut q, &[0x48, 0x83, 0xec, 0x28]); // sub rsp, 0x28
    put(&mut text, &mut q, &[0xc7, 0x44, 0x24, 0x08, 0x00, 0x00, 0x00, 0x00]); // mov dword [rsp+8], 0
    put(&mut text, &mut q, &[0x48, 0x8d, 0x3c, 0x24]); // lea rdi, [rsp]
    put(&mut text, &mut q, &[0x31, 0xf6]); // xor esi, esi
    let lea_next = TEXT_VMA + (q as u64) + 7;
    let rel_worker = (TEXT_VMA as i64 - lea_next as i64) as i32;
    put(&mut text, &mut q, &[0x48, 0x8d, 0x15]); // lea rdx, [rip + rel_worker]
    put(&mut text, &mut q, &rel_worker.to_le_bytes());
    put(&mut text, &mut q, &[0x48, 0x8d, 0x4c, 0x24, 0x08]); // lea rcx, [rsp+8]
    let call_create_next = TEXT_VMA + (q as u64) + 5;
    let rel_create = (PLT_VMA as i64 - call_create_next as i64) as i32;
    put(&mut text, &mut q, &[0xe8]); // call pthread_create@plt (0x1100)
    put(&mut text, &mut q, &rel_create.to_le_bytes());
    put(&mut text, &mut q, &[0x48, 0x8b, 0x3c, 0x24]); // mov rdi, [rsp]
    put(&mut text, &mut q, &[0x48, 0x8d, 0x74, 0x24, 0x10]); // lea rsi, [rsp+16]
    let call_join_next = TEXT_VMA + (q as u64) + 5;
    let rel_join = ((PLT_VMA + 0x10) as i64 - call_join_next as i64) as i32;
    put(&mut text, &mut q, &[0xe8]); // call pthread_join@plt (0x1110)
    put(&mut text, &mut q, &rel_join.to_le_bytes());
    put(&mut text, &mut q, &[0x8b, 0x44, 0x24, 0x08]); // mov eax, [rsp+8]
    put(&mut text, &mut q, &[0x03, 0x44, 0x24, 0x10]); // add eax, [rsp+16]
    put(&mut text, &mut q, &[0x48, 0x83, 0xc4, 0x28, 0xc3]); // add rsp, 0x28; ret
    let run_size = (q - 0x20) as u64;

    // 3 PLT stubs at 0x1100, 0x1110, 0x1120 -> GOT slots at 0x2000, 0x2008, 0x2010
    let mut plt = vec![0x90u8; 0x30];
    for i in 0..3u64 {
        let stub_va = PLT_VMA + i * 0x10;
        let got_va = GOT_VMA + i * 8;
        let disp = (got_va as i64 - (stub_va as i64 + 6)) as i32;
        let off = (i * 0x10) as usize;
        plt[off] = 0xff;
        plt[off + 1] = 0x25;
        plt[off + 2..off + 6].copy_from_slice(&disp.to_le_bytes());
    }

    let mut dynstr = vec![0u8];
    let soname_off = dynstr.len() as u64;
    dynstr.extend_from_slice(b"libworker.so\0");
    let mut add_ds = |s: &str| -> u32 {
        let o = dynstr.len() as u32;
        dynstr.extend_from_slice(s.as_bytes());
        dynstr.push(0);
        o
    };
    let s_worker = add_ds("worker");
    let s_run = add_ds("run_threaded");
    let s_pcreate = add_ds("pthread_create");
    let s_pjoin = add_ds("pthread_join");
    let s_pexit = add_ds("pthread_exit");

    // .dynsym: 0=UNDEF, 1=worker, 2=run_threaded, 3=pthread_create(UNDEF), 4=pthread_join(UNDEF), 5=pthread_exit(UNDEF)
    let mut dynsym = vec![0u8; 24];
    let push_sym = |b: &mut Vec<u8>, name: u32, shndx: u16, val: u64, sz: u64| {
        b.extend_from_slice(&name.to_le_bytes());
        b.push((1u8 << 4) | 2u8); // STB_GLOBAL | STT_FUNC
        b.push(0);
        b.extend_from_slice(&shndx.to_le_bytes());
        b.extend_from_slice(&val.to_le_bytes());
        b.extend_from_slice(&sz.to_le_bytes());
    };
    push_sym(&mut dynsym, s_worker, 1, TEXT_VMA, worker_size);
    push_sym(&mut dynsym, s_run, 1, TEXT_VMA + 0x20, run_size);
    push_sym(&mut dynsym, s_pcreate, 0, 0, 0);
    push_sym(&mut dynsym, s_pjoin, 0, 0, 0);
    push_sym(&mut dynsym, s_pexit, 0, 0, 0);

    let mut rela_plt = Vec::new();
    for (slot, sym_idx) in [(0u64, 3u64), (1, 4), (2, 5)] {
        rela_plt.extend_from_slice(&(GOT_VMA + slot * 8).to_le_bytes());
        rela_plt.extend_from_slice(&((sym_idx << 32) | 7u64).to_le_bytes());
        rela_plt.extend_from_slice(&0i64.to_le_bytes());
    }

    let mut shstrtab = vec![0u8];
    let mut add_sh = |s: &str| -> u32 {
        let o = shstrtab.len() as u32;
        shstrtab.extend_from_slice(s.as_bytes());
        shstrtab.push(0);
        o
    };
    let sh_text = add_sh(".text");
    let sh_plt = add_sh(".plt");
    let sh_got = add_sh(".got.plt");
    let sh_dynsym = add_sh(".dynsym");
    let sh_dynstr = add_sh(".dynstr");
    let sh_rela = add_sh(".rela.plt");
    let sh_dynamic = add_sh(".dynamic");
    let sh_shstrtab = add_sh(".shstrtab");

    let mut buf = vec![0u8; 0x2100];
    buf[TEXT_VMA as usize..TEXT_VMA as usize + text.len()].copy_from_slice(&text);
    buf[PLT_VMA as usize..PLT_VMA as usize + plt.len()].copy_from_slice(&plt);
    let push_aligned = |b: &mut Vec<u8>, data: &[u8], align: usize| -> u64 {
        while !b.len().is_multiple_of(align) {
            b.push(0);
        }
        let off = b.len() as u64;
        b.extend_from_slice(data);
        off
    };
    let dynsym_off = push_aligned(&mut buf, &dynsym, 8);
    let dynstr_off = push_aligned(&mut buf, &dynstr, 8);
    let rela_off = push_aligned(&mut buf, &rela_plt, 8);
    let mut dynamic = Vec::new();
    for (tag, val) in [
        (14i64, soname_off),
        (5, dynstr_off),
        (10, dynstr.len() as u64),
        (6, dynsym_off),
        (11, 24u64),
        (23, rela_off),
        (2, rela_plt.len() as u64),
        (20, 7u64),
        (0, 0),
    ] {
        dynamic.extend_from_slice(&tag.to_le_bytes());
        dynamic.extend_from_slice(&val.to_le_bytes());
    }
    let dynamic_off = push_aligned(&mut buf, &dynamic, 8);
    let shstrtab_off = push_aligned(&mut buf, &shstrtab, 8);
    let load_end = buf.len() as u64;
    while !buf.len().is_multiple_of(8) {
        buf.push(0);
    }
    let shoff = buf.len() as u64;
    let push_sh = |b: &mut Vec<u8>, name: u32, ty: u32, flags: u64, addr: u64, off: u64, sz: u64, link: u32, info: u32, align: u64, ent: u64| {
        b.extend_from_slice(&name.to_le_bytes());
        b.extend_from_slice(&ty.to_le_bytes());
        b.extend_from_slice(&flags.to_le_bytes());
        b.extend_from_slice(&addr.to_le_bytes());
        b.extend_from_slice(&off.to_le_bytes());
        b.extend_from_slice(&sz.to_le_bytes());
        b.extend_from_slice(&link.to_le_bytes());
        b.extend_from_slice(&info.to_le_bytes());
        b.extend_from_slice(&align.to_le_bytes());
        b.extend_from_slice(&ent.to_le_bytes());
    };
    push_sh(&mut buf, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    push_sh(&mut buf, sh_text, 1, 0x6, TEXT_VMA, TEXT_VMA, text.len() as u64, 0, 0, 16, 0);
    push_sh(&mut buf, sh_plt, 1, 0x6, PLT_VMA, PLT_VMA, plt.len() as u64, 0, 0, 16, 16);
    push_sh(&mut buf, sh_got, 1, 0x3, GOT_VMA, GOT_VMA, 24, 0, 0, 8, 8);
    push_sh(&mut buf, sh_dynsym, 11, 0x2, dynsym_off, dynsym_off, dynsym.len() as u64, 5, 1, 8, 24);
    push_sh(&mut buf, sh_dynstr, 3, 0x2, dynstr_off, dynstr_off, dynstr.len() as u64, 0, 0, 1, 0);
    push_sh(&mut buf, sh_rela, 4, 0x2, rela_off, rela_off, rela_plt.len() as u64, 4, 2, 8, 24);
    push_sh(&mut buf, sh_dynamic, 6, 0x3, dynamic_off, dynamic_off, dynamic.len() as u64, 5, 0, 8, 16);
    push_sh(&mut buf, sh_shstrtab, 3, 0, 0, shstrtab_off, shstrtab.len() as u64, 0, 0, 1, 0);

    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[32..40].copy_from_slice(&64u64.to_le_bytes());
    buf[40..48].copy_from_slice(&shoff.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[54..56].copy_from_slice(&56u16.to_le_bytes());
    buf[56..58].copy_from_slice(&2u16.to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes());
    buf[60..62].copy_from_slice(&9u16.to_le_bytes());
    buf[62..64].copy_from_slice(&8u16.to_le_bytes());
    let p0 = 64usize;
    buf[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[p0 + 4..p0 + 8].copy_from_slice(&7u32.to_le_bytes());
    buf[p0 + 32..p0 + 40].copy_from_slice(&load_end.to_le_bytes());
    buf[p0 + 40..p0 + 48].copy_from_slice(&load_end.to_le_bytes());
    buf[p0 + 48..p0 + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    let p1 = p0 + 56;
    buf[p1..p1 + 4].copy_from_slice(&2u32.to_le_bytes());
    buf[p1 + 4..p1 + 8].copy_from_slice(&6u32.to_le_bytes());
    buf[p1 + 8..p1 + 16].copy_from_slice(&dynamic_off.to_le_bytes());
    buf[p1 + 16..p1 + 24].copy_from_slice(&dynamic_off.to_le_bytes());
    buf[p1 + 24..p1 + 32].copy_from_slice(&dynamic_off.to_le_bytes());
    buf[p1 + 32..p1 + 40].copy_from_slice(&(dynamic.len() as u64).to_le_bytes());
    buf[p1 + 40..p1 + 48].copy_from_slice(&(dynamic.len() as u64).to_le_bytes());
    buf[p1 + 48..p1 + 56].copy_from_slice(&8u64.to_le_bytes());
    buf
}

#[test]
fn apk_multidex_linking_vcalls_split_xapk_and_pthread_emulation() {
    let dir = TempDir::new("xapk_multidex");

    // DEX 1 (classes.dex):
    //   abstract class Task { abstract void work(); }
    //   class Main { static void run(Task t) { Extra.helper(); t.work(); } }
    let d1_strings = [
        "Lcom/example/Task;",  // 0
        "Lcom/example/Main;",  // 1
        "Lcom/example/Extra;", // 2
        "Ljava/lang/Object;",  // 3
        "V",                   // 4
        "VL",                  // 5
        "work",                // 6
        "helper",              // 7
        "run",                 // 8
    ];
    let d1_types = [0, 1, 2, 3, 4];
    let d1_protos: &[(u32, u32, &[u32])] = &[(4, 4, &[]), (5, 4, &[0])];
    let d1_methods = [
        // 0: Task.work()V (abstract)
        DexMethod {
            class_idx: 0, proto_idx: 0, name_idx: 6, access_flags: ACC_PUBLIC | ACC_ABSTRACT,
            is_virtual: true, registers_size: 0, ins_size: 0, outs_size: 0,
            insns: vec![], tries: vec![],
        },
        // 1: Extra.helper()V (external — lives in classes2.dex!)
        DexMethod {
            class_idx: 2, proto_idx: 0, name_idx: 7, access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false, registers_size: 0, ins_size: 0, outs_size: 0,
            insns: vec![], tries: vec![],
        },
        // 2: Main.run(Task v0)V -> Extra.helper(); v0.work();
        DexMethod {
            class_idx: 1, proto_idx: 1, name_idx: 8, access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false, registers_size: 1, ins_size: 1, outs_size: 1,
            insns: vec![0x0071, 1, 0x0000, 0x106e, 0, 0x0000, 0x000e],
            tries: vec![],
        },
    ];
    let d1_classes = [
        DexClass { class_idx: 0, access_flags: ACC_PUBLIC | ACC_ABSTRACT, super_idx: 3 },
        DexClass { class_idx: 1, access_flags: ACC_PUBLIC, super_idx: 3 },
    ];
    let dex1 = build_multi_class_dex(&d1_strings, &d1_types, d1_protos, &[], &d1_methods, &d1_classes);

    // DEX 2 (classes2.dex):
    //   class Extra { static void helper() {} }
    //   class TaskA extends Task { void work() {} }
    //   class TaskB extends Task { void work() {} }
    let d2_strings = [
        "Lcom/example/Extra;", // 0
        "Lcom/example/TaskA;", // 1
        "Lcom/example/TaskB;", // 2
        "Lcom/example/Task;",  // 3
        "Ljava/lang/Object;",  // 4
        "V",                   // 5
        "helper",              // 6
        "work",                // 7
    ];
    let d2_types = [0, 1, 2, 3, 4, 5];
    let d2_protos: &[(u32, u32, &[u32])] = &[(5, 5, &[])];
    let d2_methods = [
        DexMethod {
            class_idx: 0, proto_idx: 0, name_idx: 6, access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false, registers_size: 0, ins_size: 0, outs_size: 0,
            insns: vec![0x000e], tries: vec![],
        },
        DexMethod {
            class_idx: 1, proto_idx: 0, name_idx: 7, access_flags: ACC_PUBLIC,
            is_virtual: true, registers_size: 1, ins_size: 1, outs_size: 0,
            insns: vec![0x000e], tries: vec![],
        },
        DexMethod {
            class_idx: 2, proto_idx: 0, name_idx: 7, access_flags: ACC_PUBLIC,
            is_virtual: true, registers_size: 1, ins_size: 1, outs_size: 0,
            insns: vec![0x000e], tries: vec![],
        },
    ];
    let d2_classes = [
        DexClass { class_idx: 0, access_flags: ACC_PUBLIC, super_idx: 4 },
        DexClass { class_idx: 1, access_flags: ACC_PUBLIC, super_idx: 3 },
        DexClass { class_idx: 2, access_flags: ACC_PUBLIC, super_idx: 3 },
    ];
    let dex2 = build_multi_class_dex(&d2_strings, &d2_types, d2_protos, &[], &d2_methods, &d2_classes);

    let base_apk = write_zip(&[
        ("AndroidManifest.xml".into(), build_synthetic_axml()),
        ("classes.dex".into(), dex1),
        ("classes2.dex".into(), dex2),
    ]);
    let abi_apk = write_zip(&[(
        "lib/x86_64/libworker.so".into(),
        build_pthread_x86_64_so(),
    )]);
    let xapk_bytes = write_zip(&[
        ("manifest.json".into(), br#"{"xapk_version":2}"#.to_vec()),
        ("config.x86_64.apk".into(), abi_apk),
        ("base.apk".into(), base_apk),
    ]);

    let xapk_path = dir.path().join("bundle.xapk");
    let proj_path = dir.path().join("bundle.kire");
    std::fs::write(&xapk_path, &xapk_bytes).expect("write bundle.xapk");

    let add_out = kire_cmd()
        .args(["db", proj_path.to_str().unwrap(), "add", xapk_path.to_str().unwrap()])
        .output()
        .expect("run kire db add bundle.xapk");
    assert!(
        add_out.status.success(),
        "db add bundle.xapk failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );

    // 1. Multi-DEX direct call linking: classes2.dex `Extra.helper` is called by `Main.run` in classes.dex
    let helper_calls = kire_cmd()
        .args(["db", proj_path.to_str().unwrap(), "calls", "classes2.dex", "Extra.helper"])
        .output()
        .expect("run kire db calls Extra.helper");
    assert!(helper_calls.status.success());
    let helper_txt = String::from_utf8_lossy(&helper_calls.stdout);
    assert!(
        helper_txt.contains("Called by (") && helper_txt.contains("Main.run"),
        "classes2.dex Extra.helper should be linked as called by classes.dex Main.run:\n{helper_txt}"
    );

    // 2. Multi-DEX cross-file polymorphic vcalls: `Main.run` calls `TaskA.work` and `TaskB.work` in classes2.dex
    let main_calls = kire_cmd()
        .args(["db", proj_path.to_str().unwrap(), "calls", "classes.dex", "Main.run"])
        .output()
        .expect("run kire db calls Main.run");
    assert!(main_calls.status.success());
    let main_txt = String::from_utf8_lossy(&main_calls.stdout);
    assert!(
        main_txt.contains("Virtual / interface calls")
            && main_txt.contains("TaskA.work")
            && main_txt.contains("TaskB.work"),
        "Main.run should resolve cross-DEX vcalls to TaskA.work and TaskB.work:\n{main_txt}"
    );

    // 3. Emulate `libworker.so` (from config.x86_64.apk) running pthread_create + pthread_exit + pthread_join
    let run_out = kire_cmd()
        .args([
            "db",
            proj_path.to_str().unwrap(),
            "run",
            "libworker.so",
            "--spec",
            r#"{"calls":[{"function":"run_threaded","args":[]}]}"#,
            "--json",
        ])
        .output()
        .expect("run kire db run libworker.so");
    assert!(
        run_out.status.success(),
        "db run libworker.so failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let run_json: serde_json::Value =
        serde_json::from_slice(&run_out.stdout).expect("parse db run json");
    assert_eq!(
        run_json["results"][0]["returned"]["int32"],
        0x1337 + 0x42,
        "pthread_create + pthread_exit + pthread_join should return 0x1379: {run_json}"
    );
}
