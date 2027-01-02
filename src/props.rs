use std::collections::BTreeMap;
use std::path::Path;

use crate::json::{JsonArr, JsonVal};
use crate::sys::{
    find_resetprop, is_safe_kv_value, load_all_props, parse_kv_file, run_cmd, write_kv_file,
    RuntimeConfig,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PropMismatch {
    pub key: String,
    pub group: String,
    pub severity: &'static str, // "HIGH" (safe auto-sync) | "INFO" (OEM cross-partition diff)
    pub reason_id: &'static str,
    pub current: String,
    pub expected: String,
    pub reason: String,
}

#[derive(Clone, Debug)]
pub struct PropsReport {
    pub total_props: usize,
    pub resetprop_bin: Option<String>,
    pub mismatches: Vec<PropMismatch>,
}

const FINGERPRINT_KEYS: &[&str] = &[
    "ro.build.fingerprint",
    "ro.system.build.fingerprint",
    "ro.system_ext.build.fingerprint",
    "ro.product.build.fingerprint",
    "ro.vendor.build.fingerprint",
    "ro.odm.build.fingerprint",
    "ro.bootimage.build.fingerprint",
];

const LEAKED_FP_MARKERS: &[&str] = &[
    "twrp",
    "orangefox",
    "pbrp",
    "shrp",
    ":eng/",
    ":userdebug/",
    "/test-keys",
    "/dev-keys",
];

const IDENTITY_GROUPS: &[(&str, &[&str])] = &[
    (
        "model",
        &[
            "ro.product.model",
            "ro.product.system.model",
            "ro.product.product.model",
            "ro.product.vendor.model",
            "ro.product.odm.model",
        ],
    ),
    (
        "brand",
        &[
            "ro.product.brand",
            "ro.product.system.brand",
            "ro.product.product.brand",
            "ro.product.vendor.brand",
            "ro.product.odm.brand",
        ],
    ),
    (
        "device",
        &[
            "ro.product.device",
            "ro.product.system.device",
            "ro.product.product.device",
            "ro.product.vendor.device",
            "ro.product.odm.device",
        ],
    ),
    (
        "manufacturer",
        &[
            "ro.product.manufacturer",
            "ro.product.system.manufacturer",
            "ro.product.product.manufacturer",
            "ro.product.vendor.manufacturer",
            "ro.product.odm.manufacturer",
        ],
    ),
];

const SECURITY_DEFAULTS: &[(&str, &str, &str, &str)] = &[
    ("ro.build.type", "user", "sec_build_type", "Build type should be user"),
    ("ro.build.tags", "release-keys", "sec_build_tags", "Build tags should be release-keys"),
    ("ro.debuggable", "0", "sec_debuggable", "Debuggable flag should be 0"),
    ("ro.secure", "1", "sec_secure", "Secure flag should be 1"),
    (
        "ro.boot.verifiedbootstate",
        "green",
        "sec_verifiedboot",
        "Verified boot state should be green",
    ),
    (
        "ro.boot.flash.locked",
        "1",
        "sec_flash_locked",
        "Bootloader flash lock state should be 1",
    ),
    (
        "ro.boot.vbmeta.device_state",
        "locked",
        "sec_vbmeta_state",
        "vbmeta device_state should be locked",
    ),
    ("ro.boot.warranty_bit", "0", "sec_warranty_bit", "Warranty bit should be 0"),
    ("ro.warranty_bit", "0", "sec_warranty_bit", "Warranty bit should be 0"),
    ("sys.oem_unlock_allowed", "0", "sec_oem_unlock", "OEM unlock flag should be 0"),
];

pub fn has_leaked_fp_marker(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    LEAKED_FP_MARKERS.iter().any(|m| lower.contains(m))
}

pub fn find_leaked_fingerprints(props: &BTreeMap<String, String>) -> Vec<String> {
    let mut hits = Vec::new();
    for &key in FINGERPRINT_KEYS {
        if let Some(val) = props.get(key) {
            if !val.is_empty() && has_leaked_fp_marker(val) {
                hits.push(format!("{key}={val}"));
            }
        }
    }
    hits
}

/// Evaluate cross-partition property consistency and user overrides.
/// High-severity items (leaked recovery/debug fingerprints, security props, custom overrides)
/// are synced by default; OEM cross-partition differences are marked INFO (sync only with `--all`).
pub fn analyze_props(
    props: &BTreeMap<String, String>,
    overrides: &BTreeMap<String, String>,
) -> Vec<PropMismatch> {
    let mut mismatches = Vec::new();

    // 1. Fingerprint alignment against canonical `ro.build.fingerprint` (or override)
    let canonical_fp = overrides
        .get("ro.build.fingerprint")
        .or_else(|| props.get("ro.build.fingerprint"))
        .filter(|v| !v.is_empty())
        .cloned();
    if let Some(target_fp) = canonical_fp {
        for &key in FINGERPRINT_KEYS {
            if let Some(cur) = props.get(key) {
                if !cur.is_empty() && cur != &target_fp {
                    let leaked = has_leaked_fp_marker(cur);
                    mismatches.push(PropMismatch {
                        key: key.into(),
                        group: "fingerprint".into(),
                        severity: if leaked { "HIGH" } else { "INFO" },
                        reason_id: if leaked { "fp_leaked" } else { "fp_oem_diff" },
                        current: cur.clone(),
                        expected: target_fp.clone(),
                        reason: if leaked {
                            "Partition fingerprint exposes custom recovery/debug tags (safe to sync)"
                                .into()
                        } else {
                            "OEM partition fingerprint differs from ro.build.fingerprint (optional; sync with --all)"
                                .into()
                        },
                    });
                }
            }
        }
    }

    // 2. Partition identity alignment (model/brand/device/manufacturer) -> INFO (OEM-specific)
    for (group_name, keys) in IDENTITY_GROUPS {
        let canonical = overrides
            .get(keys[0])
            .or_else(|| props.get(keys[0]))
            .filter(|v| !v.is_empty())
            .cloned();
        if let Some(want) = canonical {
            for &key in *keys {
                if let Some(cur) = props.get(key) {
                    if !cur.is_empty() && cur != &want {
                        mismatches.push(PropMismatch {
                            key: key.into(),
                            group: (*group_name).into(),
                            severity: "INFO",
                            reason_id: "oem_identity_diff",
                            current: cur.clone(),
                            expected: want.clone(),
                            reason: format!(
                                "OEM partition {group_name} differs from {} (optional; sync with --all)",
                                keys[0]
                            ),
                        });
                    }
                }
            }
        }
    }

    // 3. Security patch alignment (system vs vendor) -> INFO
    if let (Some(sys_patch), Some(ven_patch)) = (
        props.get("ro.build.version.security_patch"),
        props.get("ro.vendor.build.security_patch"),
    ) {
        if !sys_patch.is_empty() && !ven_patch.is_empty() && sys_patch != ven_patch {
            mismatches.push(PropMismatch {
                key: "ro.vendor.build.security_patch".into(),
                group: "security_patch".into(),
                severity: "INFO",
                reason_id: "vendor_patch_diff",
                current: ven_patch.clone(),
                expected: sys_patch.clone(),
                reason: "Vendor security patch differs from system security patch".into(),
            });
        }
    }

    // 4. Security / verified boot consistency -> HIGH
    for (key, default_want, reason_id, reason) in SECURITY_DEFAULTS {
        let want = overrides
            .get(*key)
            .map(String::as_str)
            .unwrap_or(*default_want);
        if let Some(cur) = props.get(*key) {
            if !cur.is_empty() && cur != want {
                mismatches.push(PropMismatch {
                    key: (*key).into(),
                    group: "security".into(),
                    severity: "HIGH",
                    reason_id,
                    current: cur.clone(),
                    expected: want.into(),
                    reason: (*reason).into(),
                });
            }
        }
    }

    // 5. Explicit user custom overrides in props.conf -> HIGH
    for (k, want) in overrides {
        if mismatches.iter().any(|m| m.key == *k) {
            continue;
        }
        let cur = props.get(k).cloned().unwrap_or_default();
        if cur != *want {
            mismatches.push(PropMismatch {
                key: k.clone(),
                group: "custom".into(),
                severity: "HIGH",
                reason_id: "custom_rule",
                current: cur,
                expected: want.clone(),
                reason: "Custom rule from props.conf".into(),
            });
        }
    }

    // Sort HIGH findings before INFO so real leaks appear first in CLI & WebUI.
    mismatches.sort_by_key(|m| if m.severity == "HIGH" { 0 } else { 1 });
    mismatches
}

impl PropsReport {
    pub fn to_json(&self, applied: Option<&[(String, bool, String)]>) -> JsonVal {
        let mut arr = JsonArr::new();
        for m in &self.mismatches {
            arr.push(
                JsonVal::obj()
                    .str("key", &m.key)
                    .str("group", &m.group)
                    .str("severity", m.severity)
                    .str("reason_id", m.reason_id)
                    .str("current", &m.current)
                    .str("expected", &m.expected)
                    .str("reason", &m.reason)
                    .build(),
            );
        }
        let high_count = self
            .mismatches
            .iter()
            .filter(|m| m.severity == "HIGH")
            .count() as u64;
        let mut obj = JsonVal::obj()
            .uint("total_props", self.total_props as u64)
            .opt_str("resetprop", self.resetprop_bin.clone())
            .uint("mismatch_count", self.mismatches.len() as u64)
            .uint("high_mismatch_count", high_count)
            .field("mismatches", arr.build());
        if let Some(results) = applied {
            let mut res_arr = JsonArr::new();
            for (k, ok, msg) in results {
                res_arr.push(
                    JsonVal::obj()
                        .str("key", k)
                        .bool("ok", *ok)
                        .str("message", msg)
                        .build(),
                );
            }
            obj = obj.field("applied", res_arr.build());
        }
        obj.build()
    }
}

pub fn is_valid_prop_key(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= 96
        && k.as_bytes()
            .first()
            .map(|b| b.is_ascii_alphabetic())
            .unwrap_or(false)
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Apply HIGH-priority property fixes safely (returns `(needed, applied_ok)`).
pub fn apply_high_props(state_dir: &Path, apply: bool) -> Result<(u64, u64), String> {
    let overrides = parse_kv_file(&state_dir.join("props.conf"));
    let props = load_all_props();
    let mismatches = analyze_props(&props, &overrides);
    let targets: Vec<&PropMismatch> = mismatches
        .iter()
        .filter(|m| m.severity == "HIGH")
        .collect();
    let needed = targets.len() as u64;
    if needed == 0 || !apply {
        return Ok((needed, 0));
    }
    let bin = find_resetprop().ok_or_else(|| {
        "resetprop binary not found in /data/adb/ksu/bin or PATH".to_string()
    })?;
    let mut applied = 0u64;
    for m in &targets {
        if let Ok((0, _, _)) = run_cmd(&bin, &["-n", &m.key, &m.expected]) {
            applied += 1;
        }
    }
    Ok((needed, applied))
}

pub fn handle_props(cfg: &RuntimeConfig, args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("check");
    let overrides_path = cfg.state_dir.join("props.conf");

    if sub == "custom" {
        let action = args.get(1).map(String::as_str).unwrap_or("list");
        let mut kv = parse_kv_file(&overrides_path);
        match action {
            "list" => {
                if cfg.json {
                    let mut arr = JsonArr::new();
                    for (k, v) in &kv {
                        arr.push(JsonVal::obj().str("key", k).str("value", v).build());
                    }
                    let out = JsonVal::obj()
                        .uint("count", kv.len() as u64)
                        .field("rules", arr.build())
                        .build();
                    println!("{}", out.to_json_string());
                } else if kv.is_empty() {
                    println!("No custom rules in {}", overrides_path.display());
                } else {
                    println!("Custom Props Rules ({}):", kv.len());
                    for (k, v) in &kv {
                        println!("  {k}={v}");
                    }
                }
                return Ok(());
            }
            "set" => {
                let key = args
                    .get(2)
                    .ok_or("usage: flyksu props custom set <key> <value>")?
                    .trim();
                let val = args
                    .get(3)
                    .ok_or("usage: flyksu props custom set <key> <value>")?
                    .trim();
                if !is_valid_prop_key(key) {
                    return Err(format!("invalid property key '{key}'"));
                }
                if val.len() > 256 || !is_safe_kv_value(val) {
                    return Err("invalid property value (max 256 chars, no control chars)".into());
                }
                kv.insert(key.to_string(), val.to_string());
                if !cfg.dry_run {
                    write_kv_file(&overrides_path, &kv)?;
                }
                if cfg.json {
                    let out = JsonVal::obj()
                        .str("action", "custom-set")
                        .str("key", key)
                        .str("value", val)
                        .bool("dry_run", cfg.dry_run)
                        .build();
                    println!("{}", out.to_json_string());
                } else {
                    println!("Saved custom prop rule: {key}={val}");
                }
                return Ok(());
            }
            "del" => {
                let key = args
                    .get(2)
                    .ok_or("usage: flyksu props custom del <key>")?
                    .trim();
                if !is_valid_prop_key(key) {
                    return Err(format!("invalid property key '{key}'"));
                }
                let removed = kv.remove(key).is_some();
                if removed && !cfg.dry_run {
                    write_kv_file(&overrides_path, &kv)?;
                }
                if cfg.json {
                    let out = JsonVal::obj()
                        .str("action", "custom-del")
                        .str("key", key)
                        .bool("removed", removed)
                        .bool("dry_run", cfg.dry_run)
                        .build();
                    println!("{}", out.to_json_string());
                } else {
                    println!("Custom prop rule '{key}' removed={removed}");
                }
                return Ok(());
            }
            other => {
                return Err(format!(
                    "unknown props custom action '{other}' (expected: list | set <key> <value> | del <key>)"
                ));
            }
        }
    }

    let apply_flag = args.iter().any(|a| a == "--apply") && !cfg.dry_run;
    let include_all = args.iter().any(|a| a == "--all");

    let overrides = parse_kv_file(&overrides_path);
    let props = load_all_props();
    let mismatches = analyze_props(&props, &overrides);
    let report = PropsReport {
        total_props: props.len(),
        resetprop_bin: find_resetprop(),
        mismatches,
    };

    match sub {
        "check" => {
            if cfg.json {
                println!("{}", report.to_json(None).to_json_string());
                return Ok(());
            }
            let high = report
                .mismatches
                .iter()
                .filter(|m| m.severity == "HIGH")
                .count();
            println!(
                "FlyKSU Props Check | Scanned: {} | High: {} | Total diffs: {} | resetprop: {}",
                report.total_props,
                high,
                report.mismatches.len(),
                report.resetprop_bin.as_deref().unwrap_or("not found")
            );
            if report.mismatches.is_empty() {
                println!("All checked partition and security properties are consistent.");
            } else {
                for m in &report.mismatches {
                    println!(
                        "[{}|{}] {}\n  current : {}\n  expected: {}\n  reason  : {}",
                        m.severity, m.group, m.key, m.current, m.expected, m.reason
                    );
                }
            }
            Ok(())
        }
        "sync" => {
            let targets: Vec<&PropMismatch> = report
                .mismatches
                .iter()
                .filter(|m| include_all || m.severity == "HIGH")
                .collect();

            if !apply_flag {
                if cfg.json {
                    println!("{}", report.to_json(Some(&[])).to_json_string());
                    return Ok(());
                }
                println!(
                    "FlyKSU Props Sync (DRY-RUN, mode={}) | {} change(s) planned (pass --apply to execute)",
                    if include_all { "all" } else { "safe-high-only" },
                    targets.len()
                );
                for m in &targets {
                    println!("  resetprop -n {} \"{}\"", m.key, m.expected);
                }
                return Ok(());
            }

            let bin = report.resetprop_bin.as_deref().ok_or_else(|| {
                "resetprop binary not found in /data/adb/ksu/bin or PATH".to_string()
            })?;
            let mut results = Vec::new();
            for m in &targets {
                match run_cmd(bin, &["-n", &m.key, &m.expected]) {
                    Ok((0, _, _)) => results.push((m.key.clone(), true, "synced".into())),
                    Ok((code, _, err)) => results.push((
                        m.key.clone(),
                        false,
                        format!("exit {code}: {}", err.trim()),
                    )),
                    Err(e) => results.push((m.key.clone(), false, e)),
                }
            }
            if cfg.json {
                println!("{}", report.to_json(Some(&results)).to_json_string());
            } else {
                let ok_count = results.iter().filter(|r| r.1).count();
                println!(
                    "FlyKSU Props Sync (mode={}) | Applied {ok_count}/{} changes",
                    if include_all { "all" } else { "safe-high-only" },
                    results.len()
                );
                for (k, ok, msg) in &results {
                    println!("  [{}] {} -> {}", if *ok { "OK" } else { "ERR" }, k, msg);
                }
            }
            Ok(())
        }
        other => Err(format!(
            "unknown props subcommand '{other}' (expected: check | sync [--apply] [--all] | custom <list|set|del>)"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_leaked_recovery_fp_as_high_and_oem_diff_as_info() {
        let mut props = BTreeMap::new();
        props.insert(
            "ro.build.fingerprint".into(),
            "Redmi/rosemary_global/rosemary:13/TP1A/1:user/release-keys".into(),
        );
        props.insert(
            "ro.bootimage.build.fingerprint".into(),
            "Xiaomi/twrp_rosemary/rosemary:15/SP2A/1:eng/test-keys".into(),
        );
        props.insert(
            "ro.system.build.fingerprint".into(),
            "Xiaomi/missi/missi:13/TP1A/1:user/release-keys".into(),
        );
        props.insert("ro.boot.flash.locked".into(), "0".into());

        let m = analyze_props(&props, &BTreeMap::new());
        let boot = m
            .iter()
            .find(|x| x.key == "ro.bootimage.build.fingerprint")
            .unwrap();
        let sys = m
            .iter()
            .find(|x| x.key == "ro.system.build.fingerprint")
            .unwrap();
        let lock = m.iter().find(|x| x.key == "ro.boot.flash.locked").unwrap();

        assert_eq!(boot.severity, "HIGH");
        assert_eq!(lock.severity, "HIGH");
        assert_eq!(sys.severity, "INFO");
    }

    #[test]
    fn respects_custom_overrides_as_high() {
        let mut props = BTreeMap::new();
        props.insert("ro.build.type".into(), "user".into());
        let mut overrides = BTreeMap::new();
        overrides.insert("ro.custom.test".into(), "ok".into());

        let m = analyze_props(&props, &overrides);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].key, "ro.custom.test");
        assert_eq!(m[0].severity, "HIGH");
    }

    #[test]
    fn validates_custom_prop_keys() {
        assert!(is_valid_prop_key("ro.boot.verifiedbootstate"));
        assert!(is_valid_prop_key("persist.sys.custom_1-a"));
        assert!(!is_valid_prop_key(""));
        assert!(!is_valid_prop_key("1bad.key"));
        assert!(!is_valid_prop_key("ro.bad key"));
        assert!(!is_valid_prop_key("ro.bad/key"));
    }
}
