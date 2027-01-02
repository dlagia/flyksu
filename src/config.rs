use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use crate::guard::GuardConfig;
use crate::json::{JsonArr, JsonVal};
use crate::sys::{
    atomic_write, is_safe_kv_value, is_valid_module_id, parse_kv_file, read_tail_lines,
    write_kv_file, RuntimeConfig,
};

const SELF_MODULE_ID: &str = "flyksu";
const BACKUP_HEADER: &str = "# flyksu-backup-v1";
const BACKUP_SECTIONS: &[&str] = &["flyksu.conf", "guard.conf", "props.conf", "profiles.conf"];
const MAX_BACKUP_BYTES: u64 = 64 * 1024;
const MAX_B64_LEN: usize = 90_000;

#[derive(Clone, Debug)]
pub struct RuntimePrefs {
    pub auto_props_sync: bool,
    pub auto_kernel_harden: bool,
    pub service_avc_interval: u32,
}

impl Default for RuntimePrefs {
    fn default() -> Self {
        Self {
            auto_props_sync: false,
            auto_kernel_harden: false,
            service_avc_interval: 120,
        }
    }
}

impl RuntimePrefs {
    pub fn load(state_dir: &Path) -> Self {
        let mut prefs = Self::default();
        let kv = parse_kv_file(&state_dir.join("flyksu.conf"));
        if let Some(v) = kv.get("auto_props_sync") {
            prefs.auto_props_sync = v == "1" || v.eq_ignore_ascii_case("true");
        }
        if let Some(v) = kv.get("auto_kernel_harden") {
            prefs.auto_kernel_harden = v == "1" || v.eq_ignore_ascii_case("true");
        }
        if let Some(v) = kv.get("service_avc_interval").and_then(|s| s.parse().ok()) {
            if (30..=86400).contains(&v) {
                prefs.service_avc_interval = v;
            }
        }
        prefs
    }
}

fn parse_bool(val: &str) -> Result<bool, String> {
    match val.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(format!("invalid boolean '{val}' (expected true|false)")),
    }
}

/// Validate and update a single allowlisted FlyKSU setting.
pub fn set_config_value(
    state_dir: &Path,
    key: &str,
    val: &str,
    dry_run: bool,
) -> Result<(String, String), String> {
    let trimmed = val.trim();
    match key {
        "auto_props_sync" | "auto_kernel_harden" => {
            let b = parse_bool(trimmed)?;
            let norm = if b { "true" } else { "false" }.to_string();
            let path = state_dir.join("flyksu.conf");
            let mut kv = parse_kv_file(&path);
            kv.insert(key.into(), norm.clone());
            if !dry_run {
                write_kv_file(&path, &kv)?;
            }
            Ok((key.into(), norm))
        }
        "service_avc_interval" => {
            let n: u32 = trimmed
                .parse()
                .map_err(|_| "service_avc_interval must be an integer (30..=86400)".to_string())?;
            if !(30..=86400).contains(&n) {
                return Err("service_avc_interval out of range (30..=86400)".into());
            }
            let norm = n.to_string();
            let path = state_dir.join("flyksu.conf");
            let mut kv = parse_kv_file(&path);
            kv.insert(key.into(), norm.clone());
            if !dry_run {
                write_kv_file(&path, &kv)?;
            }
            Ok((key.into(), norm))
        }
        "max_boot_failures" => {
            let n: u32 = trimmed
                .parse()
                .map_err(|_| "max_boot_failures must be an integer (1..=10)".to_string())?;
            if !(1..=10).contains(&n) {
                return Err("max_boot_failures out of range (1..=10)".into());
            }
            let norm = n.to_string();
            let path = state_dir.join("guard.conf");
            let mut kv = parse_kv_file(&path);
            kv.insert(key.into(), norm.clone());
            if !dry_run {
                write_kv_file(&path, &kv)?;
            }
            Ok((key.into(), norm))
        }
        "avc_threshold" => {
            let n: u32 = trimmed
                .parse()
                .map_err(|_| "avc_threshold must be an integer (5..=10000)".to_string())?;
            if !(5..=10000).contains(&n) {
                return Err("avc_threshold out of range (5..=10000)".into());
            }
            let norm = n.to_string();
            let path = state_dir.join("guard.conf");
            let mut kv = parse_kv_file(&path);
            kv.insert(key.into(), norm.clone());
            if !dry_run {
                write_kv_file(&path, &kv)?;
            }
            Ok((key.into(), norm))
        }
        "rescue_mode" => {
            if trimmed != "smart" && trimmed != "all" {
                return Err("rescue_mode must be 'smart' or 'all'".into());
            }
            let norm = trimmed.to_string();
            let path = state_dir.join("guard.conf");
            let mut kv = parse_kv_file(&path);
            kv.insert(key.into(), norm.clone());
            if !dry_run {
                write_kv_file(&path, &kv)?;
            }
            Ok((key.into(), norm))
        }
        "auto_disable_on_avc" => {
            let b = parse_bool(trimmed)?;
            let norm = if b { "true" } else { "false" }.to_string();
            let path = state_dir.join("guard.conf");
            let mut kv = parse_kv_file(&path);
            kv.insert(key.into(), norm.clone());
            if !dry_run {
                write_kv_file(&path, &kv)?;
            }
            Ok((key.into(), norm))
        }
        "protected_modules" => {
            let mut set = BTreeSet::new();
            set.insert(SELF_MODULE_ID.to_string());
            for raw_id in trimmed.split(',') {
                let id = raw_id.trim();
                if id.is_empty() {
                    continue;
                }
                if !is_valid_module_id(id) {
                    return Err(format!("invalid module id '{id}' in protected_modules"));
                }
                set.insert(id.to_string());
            }
            let norm = set.into_iter().collect::<Vec<_>>().join(",");
            let path = state_dir.join("guard.conf");
            let mut kv = parse_kv_file(&path);
            kv.insert(key.into(), norm.clone());
            if !dry_run {
                write_kv_file(&path, &kv)?;
            }
            Ok((key.into(), norm))
        }
        other => Err(format!(
            "unknown config key '{other}' (allowed: auto_props_sync, auto_kernel_harden, service_avc_interval, max_boot_failures, avc_threshold, rescue_mode, auto_disable_on_avc, protected_modules)"
        )),
    }
}

fn validate_backup_path(p: &Path) -> Result<(), String> {
    if p.as_os_str().is_empty() {
        return Err("backup path cannot be empty".into());
    }
    if p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("backup path must not contain '..'".into());
    }
    let s = p.to_string_lossy();
    for blocked in ["/proc/", "/sys/", "/dev/"] {
        if s.starts_with(blocked) {
            return Err(format!("refusing backup path inside {blocked}"));
        }
    }
    Ok(())
}

fn is_valid_prop_key(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= 96
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Strict pure-Rust RFC 4648 Base64 decoder (zero external crates).
pub fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() {
        return Err("base64 backup payload is empty".into());
    }
    if cleaned.len() > MAX_B64_LEN {
        return Err(format!("base64 payload too large (max {MAX_B64_LEN} chars)"));
    }
    if cleaned.len() % 4 != 0 {
        return Err("invalid base64 length".into());
    }

    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    let chunks = cleaned.chunks_exact(4);
    let total_chunks = chunks.len();
    for (idx, chunk) in chunks.enumerate() {
        let is_last = idx + 1 == total_chunks;
        let a = val(chunk[0]).ok_or("invalid base64 character")?;
        let b = val(chunk[1]).ok_or("invalid base64 character")?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if (pad2 || pad3) && !is_last {
            return Err("invalid base64 padding position".into());
        }
        if pad2 && !pad3 {
            return Err("invalid base64 padding".into());
        }
        out.push((a << 2) | (b >> 4));
        if !pad2 {
            let c = val(chunk[2]).ok_or("invalid base64 character")?;
            out.push((b << 4) | (c >> 2));
            if !pad3 {
                let d = val(chunk[3]).ok_or("invalid base64 character")?;
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

pub fn build_config_bundle_string(state_dir: &Path) -> (String, usize) {
    let mut buf = String::from(BACKUP_HEADER);
    buf.push('\n');
    let mut entries = 0usize;

    let prefs = RuntimePrefs::load(state_dir);
    let gcfg = GuardConfig::load(state_dir);
    let protected: Vec<String> = gcfg.protected_modules.into_iter().collect();

    buf.push_str("[flyksu.conf]\n");
    buf.push_str(&format!("auto_props_sync={}\n", prefs.auto_props_sync));
    buf.push_str(&format!("auto_kernel_harden={}\n", prefs.auto_kernel_harden));
    buf.push_str(&format!("service_avc_interval={}\n", prefs.service_avc_interval));
    entries += 3;

    buf.push_str("[guard.conf]\n");
    buf.push_str(&format!("max_boot_failures={}\n", gcfg.max_boot_failures));
    buf.push_str(&format!("avc_threshold={}\n", gcfg.avc_threshold));
    buf.push_str(&format!("rescue_mode={}\n", gcfg.rescue_mode));
    buf.push_str(&format!("auto_disable_on_avc={}\n", gcfg.auto_disable_on_avc));
    buf.push_str(&format!("protected_modules={}\n", protected.join(",")));
    entries += 5;

    for sec in ["props.conf", "profiles.conf"] {
        buf.push_str(&format!("[{sec}]\n"));
        let kv = parse_kv_file(&state_dir.join(sec));
        for (k, v) in kv {
            if is_safe_kv_value(&k) && is_safe_kv_value(&v) {
                buf.push_str(&format!("{k}={v}\n"));
                entries += 1;
            }
        }
    }
    (buf, entries)
}

pub fn export_config_bundle(state_dir: &Path, out_path: &Path, dry_run: bool) -> Result<usize, String> {
    validate_backup_path(out_path)?;
    let (buf, entries) = build_config_bundle_string(state_dir);

    if !dry_run {
        if out_path.starts_with(state_dir) {
            atomic_write(out_path, buf.as_bytes())?;
        } else {
            if let Some(parent) = out_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("failed to create dir {}: {e}", parent.display()))?;
                }
            }
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(out_path)
                .map_err(|e| format!("failed to create backup {}: {e}", out_path.display()))?;
            let _ = fs::set_permissions(out_path, fs::Permissions::from_mode(0o600));
            f.write_all(buf.as_bytes())
                .map_err(|e| format!("failed to write backup {}: {e}", out_path.display()))?;
            let _ = f.sync_all();
        }
    }
    Ok(entries)
}

pub fn import_config_str(state_dir: &Path, raw: &str, dry_run: bool) -> Result<usize, String> {
    if (raw.len() as u64) > MAX_BACKUP_BYTES {
        return Err(format!(
            "backup content too large ({} bytes, max {MAX_BACKUP_BYTES})",
            raw.len()
        ));
    }

    let mut section: Option<&str> = None;
    let mut staged_settings: Vec<(String, String)> = Vec::new();
    let mut props_map = BTreeMap::new();
    let mut profiles_map = BTreeMap::new();
    let mut has_props_sec = false;
    let mut has_profiles_sec = false;
    let mut restored = 0usize;

    // Pass 1: validate every single line before writing anything (all-or-nothing).
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if let Some(&sec) = BACKUP_SECTIONS.iter().find(|&&s| s == inner) {
                section = Some(sec);
                if sec == "props.conf" {
                    has_props_sec = true;
                } else if sec == "profiles.conf" {
                    has_profiles_sec = true;
                }
                continue;
            }
            return Err(format!("unknown backup section '[{inner}]'"));
        }
        let Some((raw_k, raw_v)) = trimmed.split_once('=') else {
            return Err(format!("malformed backup line: '{trimmed}'"));
        };
        let k = raw_k.trim();
        let v = raw_v.trim();
        match section {
            Some("flyksu.conf") | Some("guard.conf") => {
                set_config_value(state_dir, k, v, true)?;
                staged_settings.push((k.to_string(), v.to_string()));
                restored += 1;
            }
            Some("props.conf") => {
                if !is_valid_prop_key(k) || !is_safe_kv_value(v) {
                    return Err(format!("invalid props.conf entry '{k}'"));
                }
                props_map.insert(k.to_string(), v.to_string());
                restored += 1;
            }
            Some("profiles.conf") => {
                if !is_valid_module_id(k) {
                    return Err(format!("invalid profile name '{k}'"));
                }
                let mut valid_ids = Vec::new();
                for id in v.split(',') {
                    let id = id.trim();
                    if id.is_empty() {
                        continue;
                    }
                    if !is_valid_module_id(id) {
                        return Err(format!("invalid module id '{id}' in profile '{k}'"));
                    }
                    valid_ids.push(id.to_string());
                }
                profiles_map.insert(k.to_string(), valid_ids.join(","));
                restored += 1;
            }
            _ => return Err("config entry appeared before a valid [section] header".into()),
        }
    }

    if restored == 0 && !has_props_sec && !has_profiles_sec {
        return Err("backup contains no valid FlyKSU configuration entries".into());
    }

    // Pass 2: commit all validated entries atomically.
    if !dry_run {
        for (k, v) in &staged_settings {
            set_config_value(state_dir, k, v, false)?;
        }
        if has_props_sec {
            write_kv_file(&state_dir.join("props.conf"), &props_map)?;
        }
        if has_profiles_sec {
            write_kv_file(&state_dir.join("profiles.conf"), &profiles_map)?;
        }
    }
    Ok(restored)
}

pub fn import_config_bundle(state_dir: &Path, in_path: &Path, dry_run: bool) -> Result<usize, String> {
    validate_backup_path(in_path)?;
    let meta = fs::metadata(in_path)
        .map_err(|e| format!("failed to stat backup {}: {e}", in_path.display()))?;
    if meta.len() > MAX_BACKUP_BYTES {
        return Err(format!(
            "backup file too large ({} bytes, max {MAX_BACKUP_BYTES})",
            meta.len()
        ));
    }
    let raw = fs::read_to_string(in_path)
        .map_err(|e| format!("failed to read backup {}: {e}", in_path.display()))?;
    import_config_str(state_dir, &raw, dry_run)
}

pub fn import_config_b64(state_dir: &Path, b64: &str, dry_run: bool) -> Result<usize, String> {
    let bytes = decode_base64(b64)?;
    let raw = String::from_utf8(bytes).map_err(|_| "backup payload is not valid UTF-8".to_string())?;
    import_config_str(state_dir, &raw, dry_run)
}

pub fn handle_config(cfg: &RuntimeConfig, args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("get");
    match sub {
        "get" => {
            let prefs = RuntimePrefs::load(&cfg.state_dir);
            let gcfg = GuardConfig::load(&cfg.state_dir);
            let protected: Vec<String> = gcfg.protected_modules.into_iter().collect();

            if cfg.json {
                let out = JsonVal::obj()
                    .bool("auto_props_sync", prefs.auto_props_sync)
                    .bool("auto_kernel_harden", prefs.auto_kernel_harden)
                    .uint("service_avc_interval", prefs.service_avc_interval as u64)
                    .uint("max_boot_failures", gcfg.max_boot_failures as u64)
                    .uint("avc_threshold", gcfg.avc_threshold as u64)
                    .str("rescue_mode", &gcfg.rescue_mode)
                    .bool("auto_disable_on_avc", gcfg.auto_disable_on_avc)
                    .field("protected_modules", JsonArr::from_strings(&protected))
                    .build();
                println!("{}", out.to_json_string());
            } else {
                println!("auto_props_sync={}", prefs.auto_props_sync);
                println!("auto_kernel_harden={}", prefs.auto_kernel_harden);
                println!("service_avc_interval={}", prefs.service_avc_interval);
                println!("max_boot_failures={}", gcfg.max_boot_failures);
                println!("avc_threshold={}", gcfg.avc_threshold);
                println!("rescue_mode={}", gcfg.rescue_mode);
                println!("auto_disable_on_avc={}", gcfg.auto_disable_on_avc);
                println!("protected_modules={}", protected.join(","));
            }
            Ok(())
        }
        "set" => {
            let key = args
                .get(1)
                .ok_or("usage: flyksu config set <key> <value>")?;
            let val = args
                .get(2)
                .ok_or("usage: flyksu config set <key> <value>")?;
            let (k, v) = set_config_value(&cfg.state_dir, key, val, cfg.dry_run)?;
            if cfg.json {
                let out = JsonVal::obj()
                    .str("action", "config-set")
                    .str("key", &k)
                    .str("value", &v)
                    .bool("dry_run", cfg.dry_run)
                    .build();
                println!("{}", out.to_json_string());
            } else {
                println!("Updated {k}={v}");
            }
            Ok(())
        }
        "export" => {
            let mut out_path = cfg.state_dir.join("backup.conf");
            let mut to_stdout = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--stdout" => to_stdout = true,
                    "--out" => {
                        i += 1;
                        let p = args.get(i).ok_or("--out requires a file path")?;
                        out_path = PathBuf::from(p);
                    }
                    other => return Err(format!("unknown config export option '{other}'")),
                }
                i += 1;
            }
            if to_stdout {
                let (content, count) = build_config_bundle_string(&cfg.state_dir);
                if cfg.json {
                    let out = JsonVal::obj()
                        .str("action", "config-export")
                        .uint("entries", count as u64)
                        .str("content", &content)
                        .build();
                    println!("{}", out.to_json_string());
                } else {
                    print!("{content}");
                }
                return Ok(());
            }
            let count = export_config_bundle(&cfg.state_dir, &out_path, cfg.dry_run)?;
            if cfg.json {
                let out = JsonVal::obj()
                    .str("action", "config-export")
                    .str("path", out_path.display().to_string())
                    .uint("entries", count as u64)
                    .bool("dry_run", cfg.dry_run)
                    .build();
                println!("{}", out.to_json_string());
            } else {
                println!("Exported {count} config entries to {}", out_path.display());
            }
            Ok(())
        }
        "import" => {
            let mut in_path = cfg.state_dir.join("backup.conf");
            let mut b64_arg: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--in" => {
                        i += 1;
                        let p = args.get(i).ok_or("--in requires a file path")?;
                        in_path = PathBuf::from(p);
                    }
                    "--b64" => {
                        i += 1;
                        let s = args.get(i).ok_or("--b64 requires a base64 payload")?;
                        b64_arg = Some(s.clone());
                    }
                    other => return Err(format!("unknown config import option '{other}'")),
                }
                i += 1;
            }
            let (count, source_label) = if let Some(ref b64) = b64_arg {
                (import_config_b64(&cfg.state_dir, b64, cfg.dry_run)?, "inline-b64".to_string())
            } else {
                (
                    import_config_bundle(&cfg.state_dir, &in_path, cfg.dry_run)?,
                    in_path.display().to_string(),
                )
            };
            if cfg.json {
                let out = JsonVal::obj()
                    .str("action", "config-import")
                    .str("path", source_label)
                    .uint("entries", count as u64)
                    .bool("dry_run", cfg.dry_run)
                    .build();
                println!("{}", out.to_json_string());
            } else {
                println!("Restored {count} config entries from {source_label}");
            }
            Ok(())
        }
        other => Err(format!(
            "unknown config subcommand '{other}' (expected: get | set <key> <value> | export [--stdout|--out <path>] | import [--in <path>|--b64 <b64>])"
        )),
    }
}

pub fn handle_logs(cfg: &RuntimeConfig, args: &[String]) -> Result<(), String> {
    let mut source = "guard";
    let mut tail: usize = 40;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--source" => {
                i += 1;
                source = args
                    .get(i)
                    .map(String::as_str)
                    .ok_or("--source requires guard or watch")?;
            }
            "--tail" => {
                i += 1;
                tail = args
                    .get(i)
                    .ok_or("--tail requires a number")?
                    .parse()
                    .map_err(|_| "invalid --tail value")?;
                tail = tail.clamp(1, 200);
            }
            other => {
                return Err(format!(
                    "unknown logs option '{other}' (use --source guard|watch --tail N)"
                ));
            }
        }
        i += 1;
    }

    let filename = match source {
        "guard" => "guard.log",
        "watch" => "watch.jsonl",
        other => return Err(format!("unknown log source '{other}' (expected: guard | watch)")),
    };
    let path = cfg.state_dir.join(filename);
    let lines = read_tail_lines(&path, tail);

    if cfg.json {
        let out = JsonVal::obj()
            .str("source", source)
            .str("path", path.display().to_string())
            .uint("count", lines.len() as u64)
            .field("lines", JsonArr::from_strings(&lines))
            .build();
        println!("{}", out.to_json_string());
    } else if lines.is_empty() {
        println!("No log entries yet in {}", path.display());
    } else {
        for l in lines {
            println!("{l}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_config_keys_and_preserves_flyksu_protection() {
        let tmp = std::env::temp_dir().join(format!("flyksu_cfg_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);

        let (_, v) = set_config_value(&tmp, "protected_modules", "zygisk, susfs4ksu", false).unwrap();
        assert!(v.contains("flyksu"));
        assert!(v.contains("zygisk"));
        assert!(v.contains("susfs4ksu"));

        assert!(set_config_value(&tmp, "protected_modules", "../bad", false).is_err());
        assert!(set_config_value(&tmp, "max_boot_failures", "0", false).is_err());
        assert!(set_config_value(&tmp, "rescue_mode", "chaos", false).is_err());
        assert!(set_config_value(&tmp, "unknown_key", "1", false).is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn exports_and_imports_config_bundle_safely() {
        let src = std::env::temp_dir().join(format!("flyksu_bk_src_{}", std::process::id()));
        let dst = std::env::temp_dir().join(format!("flyksu_bk_dst_{}", std::process::id()));
        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&dst);

        set_config_value(&src, "auto_props_sync", "true", false).unwrap();
        set_config_value(&src, "auto_kernel_harden", "true", false).unwrap();
        set_config_value(&src, "max_boot_failures", "4", false).unwrap();
        set_config_value(&src, "protected_modules", "rezygisk", false).unwrap();

        let bundle = src.join("backup.conf");
        let n = export_config_bundle(&src, &bundle, false).unwrap();
        assert!(n >= 8);

        let restored = import_config_bundle(&dst, &bundle, false).unwrap();
        assert_eq!(restored, n);
        let prefs = RuntimePrefs::load(&dst);
        let gcfg = GuardConfig::load(&dst);
        assert!(prefs.auto_props_sync && prefs.auto_kernel_harden);
        assert_eq!(gcfg.max_boot_failures, 4);
        assert!(gcfg.protected_modules.contains("flyksu"));
        assert!(gcfg.protected_modules.contains("rezygisk"));

        // Reject traversal paths, unknown sections, and ensure failed import leaves dst untouched
        assert!(export_config_bundle(&src, Path::new("../evil.conf"), false).is_err());
        let bad = src.join("bad.conf");
        fs::write(&bad, "[guard.conf]\nmax_boot_failures=9\n[evil.conf]\nx=1\n").unwrap();
        assert!(import_config_bundle(&dst, &bad, false).is_err());
        assert_eq!(GuardConfig::load(&dst).max_boot_failures, 4);

        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&dst);
    }

    #[test]
    fn decodes_base64_and_imports_atomically() {
        assert_eq!(decode_base64("Zmx5a3N1").unwrap(), b"flyksu");
        assert_eq!(decode_base64("YWJjZA==").unwrap(), b"abcd");
        assert_eq!(decode_base64("YWJjZGU=").unwrap(), b"abcde");
        assert!(decode_base64("bad!char").is_err());
        assert!(decode_base64("abc").is_err());

        // "[flyksu.conf]\nauto_props_sync=true\n" in base64:
        let b64 = "W2ZseWtzdS5jb25mXQphdXRvX3Byb3BzX3N5bmM9dHJ1ZQo=";
        let dst = std::env::temp_dir().join(format!("flyksu_b64_dst_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dst);
        let n = import_config_b64(&dst, b64, false).unwrap();
        assert_eq!(n, 1);
        assert!(RuntimePrefs::load(&dst).auto_props_sync);
        let _ = fs::remove_dir_all(&dst);
    }
}
