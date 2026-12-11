//! Running code without a project (`kire --run=SPEC FILE`): a function of
//! an executable, of an object file a compiler made (laid out by
//! `objlink`), or of raw machine code (`-b binary -m ARCH`, at
//! `--adjust-vma`), in the emulator, with the arguments and buffers a
//! spec gives, as `db PROJECT run` does (`db::run`'s spec). What a
//! structure needs in memory is given as buffers; what isn't set up makes
//! it stop, saying where. Nothing runs natively.

use serde_json::{Value, json};

use crate::model::Obj;

/// A spec given on the command line: JSON, or `@FILE` holding it.
pub fn spec_of(text: &str) -> Result<Value, String> {
    let text = match text.strip_prefix('@') {
        Some(p) => std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))?,
        None => text.to_string(),
    };
    serde_json::from_str(&text).map_err(|e| format!("the spec isn't JSON: {e}"))
}

/// The file's bytes as something to run: an object file laid out as a
/// program, anything else as it is.
pub fn loadable(data: &[u8]) -> Result<std::borrow::Cow<'_, [u8]>, String> {
    if crate::objlink::wanted(data) && !crate::switches::on("KIRE_RUN_OBJECTS_OFF") {
        return crate::objlink::link(data).map(std::borrow::Cow::Owned);
    }
    Ok(std::borrow::Cow::Borrowed(data))
}

/// Run what `spec` asks for in `obj` (see the module's comment).
pub fn run(obj: &Obj, spec: &Value) -> Result<Value, String> {
    let calls = spec["calls"]
        .as_array()
        .filter(|c| !c.is_empty())
        .ok_or("give calls: [{\"function\": ..., \"args\": [...]}]")?;
    let (names, sized) = if obj.file.is_some() {
        let found = crate::functions::find(obj, true, None);
        let names = crate::decompile::names_of(obj, &found, true);
        let mut sized = crate::decompile::sized_symbols(obj);
        sized.extend(found.list.iter().filter(|f| f.size > 0).map(|f| {
            (f.address, f.size, names.get(&f.address).cloned().unwrap_or_else(|| f.label()))
        }));
        (names, sized)
    } else {
        Default::default()
    };
    // A function: a name, or an address (hexadecimal, `0x` or not, or a
    // number); raw code's start when none is given.
    let start = obj.sections.iter().find(|s| s.code).map(|s| s.vma).unwrap_or(0);
    let mut targets: Vec<(Option<i64>, u64, String)> = Vec::new();
    for c in calls {
        let (a, label) = match &c["function"] {
            Value::Null => (start, format!("sub_{start:x}")),
            Value::Number(n) => {
                let a = n.as_u64().ok_or("a function's address: a number")?;
                (a, names.get(&a).cloned().unwrap_or_else(|| format!("sub_{a:x}")))
            }
            Value::String(s) => {
                let hex = s.strip_prefix("0x").map(|h| u64::from_str_radix(h, 16));
                match hex {
                    Some(Ok(a)) => (a, names.get(&a).cloned().unwrap_or_else(|| format!("sub_{a:x}"))),
                    _ => {
                        let a = names
                            .iter()
                            .filter(|(_, n)| *n == s)
                            .map(|(a, _)| *a)
                            .min()
                            .ok_or_else(|| format!("no function {s} in the file (give its address: \"0x...\")"))?;
                        (a, s.clone())
                    }
                }
            }
            _ => return Err("each call's function: a name or an address".into()),
        };
        targets.push((None, a, label));
    }
    let names2 = names.clone();
    let ctx = crate::decompile::context_with(obj, Box::new(move |a| names2.get(&a).cloned()), sized);
    let mut m = crate::decompile::emulate::Machine::with_libraries(obj, &ctx, Vec::new())?;
    m.max_steps = spec["max_steps"].as_u64().unwrap_or(2_000_000).clamp(1, 100_000_000);
    m.stdin = spec["stdin"].as_str().unwrap_or("").as_bytes().to_vec();
    m.link(&Default::default())?;
    let mut v = crate::db::run::execute(&mut m, &ctx, calls, &targets, spec)?;
    v["file"] = json!(obj.path);
    Ok(v)
}
