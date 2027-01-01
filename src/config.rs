use std::collections::BTreeSet;
use std::path::Path;

use crate::guard::GuardConfig;
use crate::json::{JsonArr, JsonVal};
use crate::sys::{
    is_valid_module_id, parse_kv_file, read_tail_lines, write_kv_file, RuntimeConfig,
};

const SELF_MODULE_ID: &str = "flyksu";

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
        other => Err(format!(
            "unknown config subcommand '{other}' (expected: get | set <key> <value>)"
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
}
