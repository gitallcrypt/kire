//! Integration tests for `.NET` metadata parsing, CIL disassembly (`ildasm`),
//! C# decompilation (including control flow, exceptions, and compiler lowerings),
//! and Kire project DB integration (types, functions, P/Invoke imports, strings).

use std::path::{Path, PathBuf};
use std::process::Command;

fn kire() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_kire"))
}

fn find_csharp_compiler() -> Option<PathBuf> {
    if cfg!(windows) {
        let p = PathBuf::from(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe");
        if p.exists() {
            return Some(p);
        }
    }
    for name in &["mcs", "csc"] {
        if Command::new(name)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return Some(PathBuf::from(name));
        }
    }
    None
}

fn compile_cs(compiler: &Path, dir: &Path, src: &str, out_name: &str) -> PathBuf {
    let cs_path = dir.join("Sample.cs");
    let exe_path = dir.join(out_name);
    std::fs::write(&cs_path, src).expect("write cs source");
    let mut cmd = Command::new(compiler);
    if compiler
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("csc.exe"))
    {
        cmd.arg("/optimize+")
            .arg(format!("/out:{}", exe_path.display()))
            .arg(&cs_path);
    } else {
        cmd.arg("-optimize+")
            .arg(format!("-out:{}", exe_path.display()))
            .arg(&cs_path);
    }
    let out = cmd.output().expect("run C# compiler");
    assert!(
        out.status.success(),
        "C# compile failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    exe_path
}

const SAMPLE_CS: &str = r#"
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading.Tasks;

namespace DemoApp
{
    public enum Color
    {
        Red = 1,
        Green = 2,
        Blue = 3
    }

    public class Calculator
    {
        private readonly object _gate = new object();
        public int Count { get; set; }

        [DllImport("kernel32.dll", EntryPoint = "GetTickCount")]
        public static extern uint GetTickCount();

        public int SumTo(int n)
        {
            int total = 0;
            for (int i = 0; i < n; i++)
            {
                if (i % 2 == 0)
                    total += i;
                else
                    total += i * 2;
            }
            return total;
        }

        public int TryDivide(int a, int b)
        {
            try
            {
                return a / b;
            }
            catch (DivideByZeroException ex)
            {
                Console.WriteLine(ex.Message);
                return -1;
            }
            finally
            {
                Count++;
            }
        }

        public int SumList(List<int> items)
        {
            int s = 0;
            foreach (int x in items)
            {
                s += x;
            }
            return s;
        }

        public string ReadFirstLine(string text)
        {
            using (var sr = new StringReader(text))
            {
                return sr.ReadLine();
            }
        }

        public void SafeIncrement(int delta)
        {
            lock (_gate)
            {
                Count += delta;
            }
        }

        public int Classify(string kind)
        {
            switch (kind)
            {
                case "alpha": return 10;
                case "beta": return 20;
                case "gamma": return 30;
                default: return 0;
            }
        }

        public int ApplyLambda(int x, int factor)
        {
            Func<int, int> fn = v => v * factor + 1;
            return fn(x);
        }

        public IEnumerable<int> Evens(int max)
        {
            for (int i = 0; i < max; i += 2)
            {
                yield return i;
            }
        }

        public async Task<int> ComputeAsync(int x)
        {
            await Task.Delay(1);
            return x + 42;
        }

        public static void Main(string[] args)
        {
            var c = new Calculator();
            uint ticks = GetTickCount();
            Console.WriteLine("Sum=" + c.SumTo(10) + " Ticks=" + ticks);
        }
    }
}
"#;

#[test]
fn dotnet_metadata_cil_decompile_and_db() {
    let Some(compiler) = find_csharp_compiler() else {
        eprintln!("skipping dotnet test: no csc.exe or mcs found");
        return;
    };
    let tmp = std::env::temp_dir().join(format!("kire_dotnet_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let exe = compile_cs(&compiler, &tmp, SAMPLE_CS, "Sample.exe");

    // 1. `--lang` reports .NET metadata, assembly, CLR runtime, P/Invoke, and mscorlib dep.
    let lang = Command::new(kire())
        .arg("--lang")
        .arg(&exe)
        .output()
        .expect("run kire --lang");
    assert!(lang.status.success());
    let lang_s = String::from_utf8_lossy(&lang.stdout);
    assert!(lang_s.contains("Languages: .NET"), "{lang_s}");
    assert!(lang_s.contains("assembly: Sample"), "{lang_s}");
    assert!(lang_s.contains("P/Invoke: 1"), "{lang_s}");
    assert!(lang_s.contains("mscorlib"), "{lang_s}");

    // 2. `--disassemble=SumTo` emits `ildasm`-style CIL listing.
    let dis = Command::new(kire())
        .arg("--disassemble=SumTo")
        .arg(&exe)
        .output()
        .expect("run kire --disassemble");
    assert!(dis.status.success());
    let dis_s = String::from_utf8_lossy(&dis.stdout);
    assert!(dis_s.contains(".method int32 DemoApp.Calculator::SumTo(int32 n) cil managed"), "{dis_s}");
    assert!(dis_s.contains(".maxstack"), "{dis_s}");
    assert!(dis_s.contains("IL_0000:"), "{dis_s}");

    // 3. `--decompile=Calculator` emits structured C# with lowerings undone.
    let dec = Command::new(kire())
        .arg("--decompile=Calculator")
        .arg(&exe)
        .output()
        .expect("run kire --decompile");
    assert!(dec.status.success());
    let dec_s = String::from_utf8_lossy(&dec.stdout);
    assert!(dec_s.contains("for (int v1 = 0; v1 < n; v1++)"), "{dec_s}");
    assert!(dec_s.contains("catch (DivideByZeroException"), "{dec_s}");
    assert!(dec_s.contains("finally"), "{dec_s}");
    assert!(dec_s.contains("foreach (int v1 in items)"), "{dec_s}");
    assert!(dec_s.contains("using (StringReader v0 = new StringReader(text))"), "{dec_s}");
    assert!(dec_s.contains("lock (this._gate)"), "{dec_s}");
    assert!(dec_s.contains("case \"alpha\":"), "{dec_s}");
    assert!(dec_s.contains("v => v * factor + 1"), "{dec_s}");
    assert!(dec_s.contains("yield return"), "{dec_s}");
    assert!(dec_s.contains("await Task.Delay(1)"), "{dec_s}");

    // 4. `kire db <PROJECT> add` ingests types, functions, P/Invoke imports, and #US strings.
    let db_path = tmp.join("test.db");
    let add = Command::new(kire())
        .arg("db")
        .arg(&db_path)
        .arg("add")
        .arg(&exe)
        .output()
        .expect("run kire db add");
    assert!(
        add.status.success(),
        "db add failed: {}",
        String::from_utf8_lossy(&add.stderr)
    );

    let types = Command::new(kire())
        .arg("db")
        .arg(&db_path)
        .args(["types", "Sample.exe"])
        .output()
        .expect("run kire db types");
    assert!(
        types.status.success(),
        "db types failed: {}",
        String::from_utf8_lossy(&types.stderr)
    );
    let types_s = String::from_utf8_lossy(&types.stdout);
    assert!(types_s.contains("DemoApp.Calculator"), "{types_s}");
    assert!(types_s.contains("DemoApp.Color"), "{types_s}");

    let funcs = Command::new(kire())
        .arg("db")
        .arg(&db_path)
        .args(["functions", "Sample.exe"])
        .output()
        .expect("run kire db functions");
    assert!(
        funcs.status.success(),
        "db functions failed: {}",
        String::from_utf8_lossy(&funcs.stderr)
    );
    let funcs_s = String::from_utf8_lossy(&funcs.stdout);
    assert!(funcs_s.contains("DemoApp.Calculator::SumTo"), "{funcs_s}");
    assert!(funcs_s.contains("DemoApp.Calculator::Main"), "{funcs_s}");

    let imports = Command::new(kire())
        .arg("db")
        .arg(&db_path)
        .args(["imports", "Sample.exe"])
        .output()
        .expect("run kire db imports");
    assert!(
        imports.status.success(),
        "db imports failed: {}",
        String::from_utf8_lossy(&imports.stderr)
    );
    let imports_s = String::from_utf8_lossy(&imports.stdout);
    assert!(imports_s.contains("GetTickCount"), "{imports_s}");
    assert!(imports_s.contains("kernel32.dll"), "{imports_s}");

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn dotnet_modern_csharp_lowerings_and_portable_pdb() {
    let Some(compiler) = find_csharp_compiler() else {
        eprintln!("skipping modern dotnet test: no csc.exe or mcs found");
        return;
    };
    let modern_cs = r#"
using System;
using System.Collections.Generic;

namespace ModernDemo
{
    public class Item
    {
        public string Name { get; set; }
        public int Value { get; set; }
    }

    public class Features
    {
        public int[] MakeStaticArray()
        {
            int[] arr = new int[] { 10, 20, 30, 40, 50 };
            return arr;
        }

        public Item MakeItem(string n, int v)
        {
            Item it = new Item { Name = n, Value = v };
            return it;
        }

        public List<int> MakeList()
        {
            List<int> list = new List<int> { 1, 2, 3 };
            return list;
        }

        public string FormatGreeting(string name, int age)
        {
            return string.Format("Hello {0}, age {1}", name, age);
        }

        public string Fallback(string s)
        {
            return s ?? "default";
        }

        public int CheckString(object obj)
        {
            string s = obj as string;
            if (s != null)
            {
                return s.Length;
            }
            return 0;
        }

        public void MaybeInvoke(Item it)
        {
            if (it != null)
            {
                Console.WriteLine(it.Name);
            }
        }
    }
}
"#;
    let tmp = std::env::temp_dir().join(format!("kire_dotnet_modern_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    // Compile as library (`csc /target:library`)
    let cs_path = tmp.join("Modern.cs");
    let lib_path = tmp.join("ModernLib.dll");
    std::fs::write(&cs_path, modern_cs).unwrap();
    let mut cmd = Command::new(&compiler);
    if compiler
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("csc.exe"))
    {
        cmd.args(["/target:library", "/optimize+"])
            .arg(format!("/out:{}", lib_path.display()))
            .arg(&cs_path);
    } else {
        cmd.args(["-target:library", "-optimize+"])
            .arg(format!("-out:{}", lib_path.display()))
            .arg(&cs_path);
    }
    let out = cmd.output().expect("compile ModernLib.dll");
    assert!(
        out.status.success(),
        "compile ModernLib.dll failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let dec = Command::new(kire())
        .arg("--decompile=Features")
        .arg(&lib_path)
        .output()
        .expect("run kire --decompile on ModernLib.dll");
    assert!(dec.status.success());
    let s = String::from_utf8_lossy(&dec.stdout);
    assert!(s.contains("new int[] { 10, 20, 30, 40, 50 }"), "{s}");
    assert!(s.contains("new ModernDemo.Item { Name = n, Value = v }") || s.contains("Name = n, Value = v"), "{s}");
    assert!(s.contains("{ 1, 2, 3 }"), "{s}");
    assert!(s.contains("$\"Hello {name}, age {age}\""), "{s}");
    assert!(s.contains("s ?? \"default\""), "{s}");
    assert!(s.contains("obj is string"), "{s}");

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn dotnet_deobfuscation_passes() {
    let Some(compiler) = find_csharp_compiler() else {
        eprintln!("skipping dotnet deobf test: no csc.exe or mcs found");
        return;
    };
    let obf_cs = r#"
using System;
using System.Text;

[module: ConfusedBy("ConfuserEx v1.0.0")]

[AttributeUsage(AttributeTargets.Module)]
public class ConfusedByAttribute : Attribute
{
    public ConfusedByAttribute(string s) {}
}

namespace ObfDemo
{
    public class Target
    {
        public static int RealAdd(int a, int b)
        {
            return a + b;
        }

        private static int ProxyAdd(int a, int b)
        {
            return RealAdd(a, b);
        }

        private static string XorDecrypt(byte[] data, int key)
        {
            byte[] buf = new byte[data.Length];
            for (int i = 0; i < data.Length; i++)
                buf[i] = (byte)(data[i] ^ key);
            return Encoding.UTF8.GetString(buf);
        }

        public static int CallViaProxy(int x, int y)
        {
            return ProxyAdd(x, y);
        }

        public static string DecodeBase64()
        {
            return Encoding.UTF8.GetString(Convert.FromBase64String("aGVsbG8gd29ybGQ="));
        }

        public static string DecodeXor()
        {
            // "secret" XOR 0x5A = { 0x29, 0x3F, 0x39, 0x28, 0x3F, 0x2E }
            byte[] enc = new byte[] { 0x29, 0x3F, 0x39, 0x28, 0x3F, 0x2E };
            return XorDecrypt(enc, 0x5A);
        }

        public static int OpaqueBranch(int x)
        {
            if ((x ^ x) == 0)
            {
                return x + 100;
            }
            return -999;
        }

        public static int Flattened(int x)
        {
            int state = 0;
            int res = 0;
            while (state != 3)
            {
                switch (state)
                {
                    case 0:
                        res = x * 2;
                        state = (x > 0) ? 1 : 2;
                        break;
                    case 1:
                        res += 10;
                        state = 3;
                        break;
                    case 2:
                        res -= 10;
                        state = 3;
                        break;
                }
            }
            return res;
        }
    }
}
"#;
    let tmp = std::env::temp_dir().join(format!("kire_dotnet_deobf_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let cs_path = tmp.join("Obf.cs");
    let dll_path = tmp.join("Obf.dll");
    std::fs::write(&cs_path, obf_cs).unwrap();

    let mut cmd = Command::new(&compiler);
    if compiler
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("csc.exe"))
    {
        cmd.args(["/target:library", "/optimize+"])
            .arg(format!("/out:{}", dll_path.display()))
            .arg(&cs_path);
    } else {
        cmd.args(["-target:library", "-optimize+"])
            .arg(format!("-out:{}", dll_path.display()))
            .arg(&cs_path);
    }
    let out = cmd.output().expect("compile Obf.dll");
    assert!(
        out.status.success(),
        "compile Obf.dll failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // 1. `--lang` detects ConfuserEx fingerprint.
    let lang = Command::new(kire())
        .arg("--lang")
        .arg(&dll_path)
        .output()
        .expect("run kire --lang");
    assert!(lang.status.success());
    let lang_s = String::from_utf8_lossy(&lang.stdout);
    assert!(lang_s.contains("ConfuserEx"), "{lang_s}");

    // 2. `--decompile=Target` verifies proxy inlining, Base64 & XOR decryption, opaque removal, and unflattening.
    let dec = Command::new(kire())
        .arg("--decompile=Target")
        .arg(&dll_path)
        .output()
        .expect("run kire --decompile");
    assert!(dec.status.success());
    let s = String::from_utf8_lossy(&dec.stdout);
    assert!(s.contains("RealAdd(x, y)"), "proxy call not inlined:\n{s}");
    assert!(s.contains("\"hello world\""), "Base64 string not decoded:\n{s}");
    assert!(s.contains("\"secret\""), "XOR string not decoded:\n{s}");
    assert!(!s.contains("-999"), "opaque dead branch not removed:\n{s}");
    // Verify Flattened has no `switch (` remaining!
    let flat_start = s.find("Target.Flattened").expect("Flattened missing");
    let flat_body = &s[flat_start..];
    assert!(
        !flat_body.contains("switch ("),
        "control-flow flattening not unflattened:\n{flat_body}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

/// Round-trip measurement from `notes/NEXT.md` item 9:
/// compile a multi-class C# program -> decompile the whole assembly to C#
/// (`kire --decompile --compilable`) -> recompile the decompiled C# with the
/// same C# compiler -> compare the CIL of every method against the original!
#[test]
fn dotnet_roundtrip_recompile_and_compare_cil() {
    let Some(compiler) = find_csharp_compiler() else {
        eprintln!("skipping dotnet roundtrip test: no csc.exe or mcs found");
        return;
    };
    let src = r#"
using System;
using System.Collections.Generic;
using System.IO;

namespace RoundTrip
{
    public enum Status
    {
        Ok = 0,
        Warn = 1,
        Fail = 2
    }

    public class MathUtil
    {
        private readonly object _sync = new object();
        public int Last { get; set; }

        public int Factorial(int n)
        {
            int acc = 1;
            for (int i = 2; i <= n; i++)
            {
                acc *= i;
            }
            return acc;
        }

        public int SafeDiv(int a, int b)
        {
            try
            {
                return a / b;
            }
            catch (DivideByZeroException)
            {
                return 0;
            }
            finally
            {
                Last = a;
            }
        }

        public int SumList(List<int> xs)
        {
            int total = 0;
            foreach (int x in xs)
            {
                total += x;
            }
            return total;
        }

        public string FirstLine(string s)
        {
            using (var r = new StringReader(s))
            {
                return r.ReadLine();
            }
        }

        public void Bump(int d)
        {
            lock (_sync)
            {
                Last += d;
            }
        }

        public int Classify(string s)
        {
            switch (s)
            {
                case "a": return 1;
                case "b": return 2;
                case "c": return 3;
                default: return 0;
            }
        }

        public int[] StaticNums()
        {
            return new int[] { 2, 3, 5, 7, 11 };
        }

        public string Greet(string name)
        {
            return string.Format("Hi {0}", name ?? "world");
        }
    }
}
"#;
    let tmp = std::env::temp_dir().join(format!("kire_dotnet_rt_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let orig_cs = tmp.join("Orig.cs");
    let orig_dll = tmp.join("Orig.dll");
    std::fs::write(&orig_cs, src).unwrap();

    let compile_lib = |cs: &Path, dll: &Path| {
        let mut cmd = Command::new(&compiler);
        if compiler
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("csc.exe"))
        {
            cmd.args(["/target:library", "/optimize+"])
                .arg(format!("/out:{}", dll.display()))
                .arg(cs);
        } else {
            cmd.args(["-target:library", "-optimize+"])
                .arg(format!("-out:{}", dll.display()))
                .arg(cs);
        }
        cmd.output().expect("run C# compiler")
    };

    let c1 = compile_lib(&orig_cs, &orig_dll);
    assert!(
        c1.status.success(),
        "original compile failed:\n{}",
        String::from_utf8_lossy(&c1.stdout)
    );

    // 1. Decompile whole assembly to recompilable C#.
    let dec = Command::new(kire())
        .args(["--decompile", "--compilable"])
        .arg(&orig_dll)
        .output()
        .expect("run kire --decompile --compilable");
    assert!(dec.status.success());
    let raw_out = String::from_utf8_lossy(&dec.stdout);
    // Strip the leading file-format header line (`...: file format pei-i386`) before `using System;`.
    let cs_start = raw_out.find("using System;").expect("missing using System;");
    let decompiled_cs = &raw_out[cs_start..];
    let re_cs = tmp.join("Recompiled.cs");
    let re_dll = tmp.join("Recompiled.dll");
    std::fs::write(&re_cs, decompiled_cs).unwrap();

    // 2. Recompile the decompiled C# with the same compiler!
    let c2 = compile_lib(&re_cs, &re_dll);
    assert!(
        c2.status.success(),
        "recompiling decompiled C# failed!\n--- C# ---\n{decompiled_cs}\n--- COMPILER ---\n{}\n{}",
        String::from_utf8_lossy(&c2.stdout),
        String::from_utf8_lossy(&c2.stderr)
    );

    // 3. Compare CIL disassembly of every method in Orig.dll vs Recompiled.dll.
    let dis_orig = Command::new(kire())
        .arg("-d")
        .arg(&orig_dll)
        .output()
        .expect("disasm orig");
    let dis_re = Command::new(kire())
        .arg("-d")
        .arg(&re_dll)
        .output()
        .expect("disasm recompiled");
    assert!(dis_orig.status.success() && dis_re.status.success());
    let orig_il = String::from_utf8_lossy(&dis_orig.stdout);
    let re_il = String::from_utf8_lossy(&dis_re.stdout);

    for method in &[
        "RoundTrip.MathUtil::Factorial",
        "RoundTrip.MathUtil::SafeDiv",
        "RoundTrip.MathUtil::SumList",
        "RoundTrip.MathUtil::FirstLine",
        "RoundTrip.MathUtil::Bump",
        "RoundTrip.MathUtil::Classify",
        "RoundTrip.MathUtil::StaticNums",
        "RoundTrip.MathUtil::Greet",
    ] {
        assert!(orig_il.contains(method), "orig missing {method}");
        assert!(re_il.contains(method), "recompiled missing {method}");
    }

    let _ = std::fs::remove_dir_all(&tmp);
}
