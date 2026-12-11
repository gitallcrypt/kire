//! `db PROJECT mcp --install APP`: register the project's MCP server with
//! an AI app, by writing the app's configuration (or, for Claude Code,
//! through its `claude mcp` command).
//!
//! Each app keeps its MCP servers in its own file and format:
//!
//! | app | file | servers under |
//! |---|---|---|
//! | Claude Desktop | `claude_desktop_config.json` (macOS: `~/Library/Application Support/Claude`, Windows: `%APPDATA%\Claude`, or the Microsoft Store app's `%LOCALAPPDATA%\Claude-Data\claude_...` (newer versions) or `%LOCALAPPDATA%\Packages\Claude_...\LocalCache\Roaming\Claude`: the first of these whose file holds something, Linux: `~/.config/Claude`) | `mcpServers` |
//! | Claude Code | `claude mcp add-json --scope user`, or `~/.claude.json` | `mcpServers` |
//! | Cursor | `~/.cursor/mcp.json` | `mcpServers` |
//! | VS Code | `mcp.json` in the user settings folder (`Code/User`) | `servers` (`type: stdio`) |
//! | Windsurf | `~/.codeium/windsurf/mcp_config.json` | `mcpServers` |
//! | Codex | `~/.codex/config.toml` | `[mcp_servers.NAME]` |
//! | Gemini CLI | `~/.gemini/settings.json` | `mcpServers` |
//! | opencode | `~/.config/opencode/opencode.json` | `mcp` (`type: local`, command as a list) |
//!
//! Run from WSL, the apps that run on Windows (Claude Desktop, Cursor, VS
//! Code, Windsurf) get their Windows configuration, and start the server
//! through `wsl.exe`.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Map, Value, json};

pub const APPS: &[(&str, &str)] = &[
    ("claude-desktop", "Claude Desktop"),
    ("claude-code", "Claude Code"),
    ("cursor", "Cursor"),
    ("vscode", "VS Code"),
    ("windsurf", "Windsurf"),
    ("codex", "Codex"),
    ("gemini", "Gemini CLI"),
    ("opencode", "opencode"),
];

/// How the app starts the server.
struct Launch {
    command: String,
    args: Vec<String>,
}

/// Running inside WSL: the distribution's name.
fn wsl_distro() -> Option<String> {
    if let Ok(d) = std::env::var("WSL_DISTRO_NAME")
        && !d.is_empty()
    {
        return Some(d);
    }
    None
}

/// A Windows folder (`%APPDATA%`, `%USERPROFILE%`) as a WSL path.
fn windows_dir(var: &str) -> Option<PathBuf> {
    let out = Command::new("cmd.exe")
        .args(["/c", &format!("echo %{var}%")])
        .current_dir("/mnt/c")
        .output()
        .ok()?;
    let win = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if win.is_empty() || win.contains('%') {
        return None;
    }
    let out = Command::new("wslpath").args(["-u", &win]).output().ok()?;
    let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!p.is_empty()).then(|| PathBuf::from(p))
}

fn home() -> Result<PathBuf, String> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .ok_or_else(|| "can't tell the home folder (HOME is not set)".into())
}

/// Apps that run on Windows (and so, from WSL, on the Windows side).
fn windows_app(app: &str) -> bool {
    matches!(app, "claude-desktop" | "cursor" | "vscode" | "windsurf")
}

/// The configuration file of an app, and whether it is on the Windows side
/// of WSL.
fn config_path(app: &str) -> Result<(PathBuf, bool), String> {
    let wsl = wsl_distro().is_some() && windows_app(app);
    let home = if wsl {
        windows_dir("USERPROFILE")
            .ok_or("can't find the Windows user folder from WSL (cmd.exe and wslpath)")?
    } else {
        home()?
    };
    let windows = wsl || cfg!(windows);
    let appdata = || -> Result<PathBuf, String> {
        if wsl {
            windows_dir("APPDATA").ok_or_else(|| "can't find %APPDATA% from WSL".to_string())
        } else {
            std::env::var_os("APPDATA")
                .map(PathBuf::from)
                .ok_or_else(|| "APPDATA is not set".to_string())
        }
    };
    let user_settings = |product: &str| -> Result<PathBuf, String> {
        Ok(if windows {
            appdata()?.join(product).join("User")
        } else if cfg!(target_os = "macos") {
            home.join("Library/Application Support")
                .join(product)
                .join("User")
        } else {
            home.join(".config").join(product).join("User")
        })
    };
    let p = match app {
        "claude-desktop" => {
            if windows {
                // (The Microsoft Store app keeps its files in its package's
                // folder, `%LOCALAPPDATA%\Packages\Claude_...\LocalCache\
                // Roaming\Claude`, and doesn't read `%APPDATA%\Claude`.)
                let local = if wsl {
                    windows_dir("LOCALAPPDATA")
                } else {
                    std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
                };
                // (A folder under `dir` named `prefix...`, then `tail`.)
                let find = |dir: PathBuf, prefix: &str, tail: &[&str]| -> Option<PathBuf> {
                    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
                        .ok()?
                        .flatten()
                        .filter(|e| e.file_name().to_string_lossy().starts_with(prefix))
                        .map(|e| tail.iter().fold(e.path(), |p, t| p.join(t)))
                        .filter(|p| p.is_dir())
                        .collect();
                    v.sort();
                    v.into_iter().next()
                };
                let store = local.as_ref().and_then(|l| {
                    find(
                        l.join("Packages"),
                        "Claude_",
                        &["LocalCache", "Roaming", "Claude"],
                    )
                });
                // (Newer versions of the Store app: `%LOCALAPPDATA%\Claude-
                // Data\claude_<package id>`.)
                let data = local
                    .as_ref()
                    .and_then(|l| find(l.join("Claude-Data"), "claude_", &[]));
                // (Which one the app reads has changed between versions of
                // the Store app: the one whose file is there and holds
                // something, `%APPDATA%`'s first; then the one whose folder
                // is there.)
                let roaming = appdata()?.join("Claude");
                let held = |d: &PathBuf| {
                    std::fs::metadata(d.join("claude_desktop_config.json"))
                        .is_ok_and(|m| m.len() > 2)
                };
                match (data, store) {
                    (Some(d), _) if held(&d) => d,
                    _ if held(&roaming) => roaming,
                    (_, Some(p)) if held(&p) => p,
                    (Some(d), _) => d,
                    _ if roaming.is_dir() => roaming,
                    (_, Some(p)) => p,
                    (None, None) => roaming,
                }
            } else if cfg!(target_os = "macos") {
                home.join("Library/Application Support/Claude")
            } else {
                home.join(".config/Claude")
            }
        }
        .join("claude_desktop_config.json"),
        "claude-code" => home.join(".claude.json"),
        "cursor" => home.join(".cursor").join("mcp.json"),
        "vscode" => user_settings("Code")?.join("mcp.json"),
        "windsurf" => home
            .join(".codeium")
            .join("windsurf")
            .join("mcp_config.json"),
        "codex" => home.join(".codex").join("config.toml"),
        "gemini" => home.join(".gemini").join("settings.json"),
        "opencode" => home.join(".config").join("opencode").join("opencode.json"),
        _ => return Err(unknown(app)),
    };
    Ok((p, wsl))
}

fn unknown(app: &str) -> String {
    format!(
        "unknown app {app:?}; one of: {}, all",
        APPS.iter().map(|a| a.0).collect::<Vec<_>>().join(", ")
    )
}

/// The command line the app runs.
fn launch(project: &Path, read_only: bool, through_wsl: bool) -> Result<Launch, String> {
    let exe = std::env::current_exe().map_err(|e| format!("can't find Kire itself: {e}"))?;
    let exe = crate::util::canonical(&exe);
    let project =
        std::path::absolute(project).map_err(|e| format!("{}: {e}", project.display()))?;
    let mut args = vec![
        "db".to_string(),
        project.to_string_lossy().into_owned(),
        "mcp".to_string(),
    ];
    if read_only {
        args.push("--read-only".into());
    }
    if through_wsl {
        let distro = wsl_distro().unwrap_or_default();
        let mut a = vec![
            "-d".to_string(),
            distro,
            "--".to_string(),
            exe.to_string_lossy().into_owned(),
        ];
        a.extend(args);
        return Ok(Launch {
            command: "wsl.exe".into(),
            args: a,
        });
    }
    Ok(Launch {
        command: exe.to_string_lossy().into_owned(),
        args,
    })
}

/// The server's entry in an app's JSON configuration.
fn entry(app: &str, l: &Launch) -> Value {
    match app {
        "vscode" => json!({ "type": "stdio", "command": l.command, "args": l.args }),
        "opencode" => {
            let mut cmd = vec![l.command.clone()];
            cmd.extend(l.args.iter().cloned());
            json!({ "type": "local", "command": cmd, "enabled": true })
        }
        "claude-code" => json!({ "type": "stdio", "command": l.command, "args": l.args }),
        _ => json!({ "command": l.command, "args": l.args }),
    }
}

/// The object holding the servers in an app's JSON configuration.
fn servers_key(app: &str) -> &'static str {
    match app {
        "vscode" => "servers",
        "opencode" => "mcp",
        _ => "mcpServers",
    }
}

/// The TOML for Codex.
fn codex_section(name: &str, l: &Launch) -> String {
    let q = |s: &str| {
        // A literal string keeps Windows backslashes as they are.
        if s.contains('\'') {
            format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
        } else {
            format!("'{s}'")
        }
    };
    format!(
        "[mcp_servers.{name}]\ncommand = {}\nargs = [{}]\n",
        q(&l.command),
        l.args.iter().map(|a| q(a)).collect::<Vec<_>>().join(", ")
    )
}

/// `[mcp_servers.NAME]` (and its sub-tables) removed from a TOML text.
fn without_codex_section(text: &str, name: &str) -> String {
    let head = format!("[mcp_servers.{name}]");
    let sub = format!("[mcp_servers.{name}.");
    let mut out = String::new();
    let mut skipping = false;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            skipping = t == head || t.starts_with(&sub);
        }
        if !skipping {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// A file's text, if it exists.
fn read(path: &Path) -> Result<Option<String>, String> {
    match std::fs::read_to_string(path) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Write a file, keeping the old one as FILE.bak.
fn write(path: &Path, text: &str, old: Option<&str>) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    if let Some(o) = old {
        let mut bak = path.as_os_str().to_owned();
        bak.push(".bak");
        std::fs::write(&bak, o).map_err(|e| format!("{}: {e}", PathBuf::from(bak).display()))?;
    }
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

/// What a JSON configuration becomes with the server added (or removed).
fn update_json(
    old: Option<&str>,
    app: &str,
    name: &str,
    value: Option<Value>,
) -> Result<String, String> {
    let mut root: Value = match old {
        Some(t) if !t.trim().is_empty() => serde_json::from_str(t).map_err(|e| {
            format!(
                "it isn't plain JSON ({e}); comments aren't supported, so add the server by hand"
            )
        })?,
        _ => Value::Object(Map::new()),
    };
    let obj = root
        .as_object_mut()
        .ok_or("the configuration isn't a JSON object")?;
    if app == "opencode" && !obj.contains_key("$schema") {
        obj.insert("$schema".into(), json!("https://opencode.ai/config.json"));
    }
    let key = servers_key(app);
    let servers = obj.entry(key).or_insert_with(|| Value::Object(Map::new()));
    let servers = servers
        .as_object_mut()
        .ok_or_else(|| format!("\"{key}\" isn't a JSON object"))?;
    match value {
        Some(v) => {
            servers.insert(name.to_string(), v);
        }
        None => {
            servers.remove(name);
        }
    }
    let mut text = serde_json::to_string_pretty(&root).map_err(|e| e.to_string())?;
    text.push('\n');
    Ok(text)
}

/// The server's name in the apps: `kire-PROJECT`.
pub fn default_name(project: &Path) -> String {
    let stem = project
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "project".into());
    let clean: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    format!("kire-{clean}")
}

/// Install (or with `remove`, uninstall) the server in `app` ("all": every
/// app whose configuration folder exists). With `print`, only show what
/// would be written.
pub fn run(
    project: &Path,
    apps: &[String],
    name: Option<&str>,
    read_only: bool,
    remove: bool,
    print: bool,
) -> Result<String, String> {
    // A project that doesn't exist yet is made, empty, so that the
    // assistant can add the first binaries (`add_binaries`).
    let mut made = false;
    if !project.exists() {
        if read_only || remove {
            return Err(format!("{}: no such project", project.display()));
        }
        if !print {
            drop(super::open(project, true)?);
            made = true;
        }
    }
    let name = name
        .map(str::to_string)
        .unwrap_or_else(|| default_name(project));
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!(
            "{name:?}: use letters, digits, '-' and '_' in the server name"
        ));
    }
    let mut list: Vec<String> = Vec::new();
    for a in apps {
        if a == "all" {
            for (app, _) in APPS {
                if let Ok((p, _)) = config_path(app)
                    && p.parent().is_some_and(Path::exists)
                    && !list.iter().any(|x| x == app)
                {
                    list.push(app.to_string());
                }
            }
        } else if APPS.iter().any(|x| x.0 == a) {
            list.push(a.clone());
        } else {
            return Err(unknown(a));
        }
    }
    if list.is_empty() {
        return Err("none of the apps' configuration folders exist here".into());
    }
    let mut out = String::new();
    if made {
        out.push_str(&format!(
            "{}: made, empty (add binaries with `db {} add FILE`, or the assistant's add_binaries)\n",
            project.display(),
            project.display()
        ));
    }
    for app in &list {
        let title = APPS.iter().find(|x| x.0 == app).map(|x| x.1).unwrap_or(app);
        match one(project, app, &name, read_only, remove, print) {
            Ok(msg) => out.push_str(&format!("{title}: {msg}\n")),
            Err(e) => out.push_str(&format!("{title}: not done: {e}\n")),
        }
    }
    if !print && !remove {
        out.push_str("Restart the apps (or reload their MCP servers) to use it.\n");
    }
    Ok(out)
}

fn one(
    project: &Path,
    app: &str,
    name: &str,
    read_only: bool,
    remove: bool,
    print: bool,
) -> Result<String, String> {
    let (path, wsl) = config_path(app)?;
    let l = launch(project, read_only, wsl)?;
    // Claude Code: its own command keeps its configuration consistent.
    if app == "claude-code" && !print && which("claude") {
        let _ = Command::new("claude")
            .args(["mcp", "remove", "--scope", "user", name])
            .output();
        if remove {
            return Ok(format!("removed {name} (claude mcp remove)"));
        }
        let cfg = entry(app, &l).to_string();
        let o = Command::new("claude")
            .args(["mcp", "add-json", "--scope", "user", name, &cfg])
            .output()
            .map_err(|e| format!("claude: {e}"))?;
        if !o.status.success() {
            return Err(format!(
                "claude mcp add-json failed: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            ));
        }
        return Ok(format!(
            "added {name} for all your projects (claude mcp add-json --scope user)"
        ));
    }
    let old = read(&path)?;
    let text = if app == "codex" {
        let mut t = without_codex_section(old.as_deref().unwrap_or(""), name);
        if !remove {
            if !t.is_empty() && !t.ends_with("\n\n") {
                t.push('\n');
            }
            t.push_str(&codex_section(name, &l));
        }
        t
    } else {
        update_json(old.as_deref(), app, name, (!remove).then(|| entry(app, &l)))?
    };
    if print {
        return Ok(format!(
            "{} would become:\n{}",
            path.display(),
            text.lines()
                .map(|l| format!("  {l}"))
                .collect::<Vec<_>>()
                .join("\n")
        ));
    }
    write(&path, &text, old.as_deref())?;
    Ok(format!(
        "{} {name} in {}{}{}",
        if remove { "removed" } else { "added" },
        path.display(),
        if old.is_some() {
            " (the old file is kept as .bak)"
        } else {
            ""
        },
        if wsl {
            "; it starts the server through wsl.exe"
        } else {
            ""
        }
    ))
}

fn which(cmd: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|paths| {
        std::env::split_paths(&paths)
            .any(|d| d.join(cmd).is_file() || d.join(format!("{cmd}.exe")).is_file())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_and_toml() {
        let l = Launch {
            command: "/usr/bin/kire".into(),
            args: vec!["db".into(), "/p/app.db".into(), "mcp".into()],
        };
        let t = update_json(
            Some(r#"{"other": 1, "mcpServers": {"x": {}}}"#),
            "cursor",
            "rs",
            Some(entry("cursor", &l)),
        )
        .unwrap();
        let v: Value = serde_json::from_str(&t).unwrap();
        assert_eq!(v["other"], 1);
        assert_eq!(v["mcpServers"]["rs"]["args"][1], "/p/app.db");
        assert!(v["mcpServers"]["x"].is_object());
        let t = update_json(None, "opencode", "rs", Some(entry("opencode", &l))).unwrap();
        let v: Value = serde_json::from_str(&t).unwrap();
        assert_eq!(v["mcp"]["rs"]["command"][3], "mcp");
        assert_eq!(v["mcp"]["rs"]["type"], "local");
        let t = update_json(None, "vscode", "rs", Some(entry("vscode", &l))).unwrap();
        assert!(t.contains("\"servers\"") && t.contains("\"stdio\""));
        let toml = "model = 'x'\n\n[mcp_servers.rs]\ncommand = 'old'\n\n[mcp_servers.rs.env]\nA = '1'\n\n[other]\nb = 2\n";
        let t = without_codex_section(toml, "rs");
        assert!(
            !t.contains("old") && !t.contains("A = ") && t.contains("[other]"),
            "{t}"
        );
        assert_eq!(
            codex_section("rs", &l),
            "[mcp_servers.rs]\ncommand = '/usr/bin/kire'\nargs = ['db', '/p/app.db', 'mcp']\n"
        );
    }
}
