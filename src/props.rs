use std::collections::BTreeMap;

use crate::json::{JsonArr, JsonVal};
use crate::sys::{find_resetprop, load_all_props, parse_kv_file, run_cmd, RuntimeConfig};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PropMismatch {
    pub key: String,
    pub group: String,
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

const SECURITY_DEFAULTS: &[(&str, &str, &str)] = &[
    ("ro.build.type", "user", "Build type should be user"),
    ("ro.build.tags", "release-keys", "Build tags should be release-keys"),
    ("ro.debuggable", "0", "Debuggable flag should be 0"),
    ("ro.secure", "1", "Secure flag should be 1"),
    (
        "ro.boot.verifiedbootstate",
        "green",
        "Verified boot state should be green",
    ),
    (
        "ro.boot.flash.locked",
        "1",
        "Bootloader flash lock state should be 1",
    ),
    (
        "ro.boot.vbmeta.device_state",
        "locked",
        "vbmeta device_state should be locked",
    ),
    ("ro.boot.warranty_bit", "0", "Warranty bit should be 0"),
    ("ro.warranty_bit", "0", "Warranty bit should be 0"),
    ("sys.oem_unlock_allowed", "0", "OEM unlock flag should be 0"),
];

/// Evaluate cross-partition property consistency and user overrides.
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
                    mismatches.push(PropMismatch {
                        key: key.into(),
                        group: "fingerprint".into(),
                        current: cur.clone(),
                        expected: target_fp.clone(),
                        reason: "Partition fingerprint differs from ro.build.fingerprint".into(),
                    });
                }
            }
        }
    }

    // 2. Partition identity alignment (model/brand/device/manufacturer)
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
                            current: cur.clone(),
                            expected: want.clone(),
                            reason: format!("Partition {group_name} differs from {}", keys[0]),
                        });
                    }
                }
            }
        }
    }

    // 3. Security patch alignment (system vs vendor)
    if let (Some(sys_patch), Some(ven_patch)) = (
        props.get("ro.build.version.security_patch"),
        props.get("ro.vendor.build.security_patch"),
    ) {
        if !sys_patch.is_empty() && !ven_patch.is_empty() && sys_patch != ven_patch {
            mismatches.push(PropMismatch {
                key: "ro.vendor.build.security_patch".into(),
                group: "security_patch".into(),
                current: ven_patch.clone(),
                expected: sys_patch.clone(),
                reason: "Vendor security patch differs from system security patch".into(),
            });
        }
    }

    // 4. Security / verified boot consistency
    for (key, default_want, reason) in SECURITY_DEFAULTS {
        let want = overrides
            .get(*key)
            .map(String::as_str)
            .unwrap_or(*default_want);
        if let Some(cur) = props.get(*key) {
            if !cur.is_empty() && cur != want {
                mismatches.push(PropMismatch {
                    key: (*key).into(),
                    group: "security".into(),
                    current: cur.clone(),
                    expected: want.into(),
                    reason: (*reason).into(),
                });
            }
        }
    }

    // 5. Explicit user custom overrides in props.conf not already covered
    for (k, want) in overrides {
        let already = mismatches.iter().any(|m| m.key == *k);
        if already {
            continue;
        }
        let cur = props.get(k).cloned().unwrap_or_default();
        if cur != *want {
            mismatches.push(PropMismatch {
                key: k.clone(),
                group: "custom".into(),
                current: cur,
                expected: want.clone(),
                reason: "Custom rule from props.conf".into(),
            });
        }
    }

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
                    .str("current", &m.current)
                    .str("expected", &m.expected)
                    .str("reason", &m.reason)
                    .build(),
            );
        }
        let mut obj = JsonVal::obj()
            .uint("total_props", self.total_props as u64)
            .opt_str("resetprop", self.resetprop_bin.clone())
            .uint("mismatch_count", self.mismatches.len() as u64)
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

pub fn handle_props(cfg: &RuntimeConfig, args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("check");
    let apply_flag = args.iter().any(|a| a == "--apply") && !cfg.dry_run;

    let overrides_path = cfg.state_dir.join("props.conf");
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
            println!(
                "FlyKSU Props Check | Scanned: {} | Mismatches: {} | resetprop: {}",
                report.total_props,
                report.mismatches.len(),
                report.resetprop_bin.as_deref().unwrap_or("not found")
            );
            if report.mismatches.is_empty() {
                println!("All checked partition and security properties are consistent.");
            } else {
                for m in &report.mismatches {
                    println!(
                        "[{}] {}\n  current : {}\n  expected: {}\n  reason  : {}",
                        m.group, m.key, m.current, m.expected, m.reason
                    );
                }
            }
            Ok(())
        }
        "sync" => {
            if !apply_flag {
                if cfg.json {
                    println!("{}", report.to_json(Some(&[])).to_json_string());
                    return Ok(());
                }
                println!(
                    "FlyKSU Props Sync (DRY-RUN) | {} change(s) planned (pass --apply to execute)",
                    report.mismatches.len()
                );
                for m in &report.mismatches {
                    println!("  resetprop -n {} \"{}\"", m.key, m.expected);
                }
                return Ok(());
            }

            let bin = report
                .resetprop_bin
                .as_deref()
                .ok_or_else(|| "resetprop binary not found in /data/adb/ksu/bin or PATH".to_string())?;
            let mut results = Vec::new();
            for m in &report.mismatches {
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
                println!("FlyKSU Props Sync | Applied {ok_count}/{} changes", results.len());
                for (k, ok, msg) in &results {
                    println!("  [{}] {} -> {}", if *ok { "OK" } else { "ERR" }, k, msg);
                }
            }
            Ok(())
        }
        other => Err(format!(
            "unknown props subcommand '{other}' (expected: check | sync [--apply])"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_cross_partition_fingerprint_and_model_mismatch() {
        let mut props = BTreeMap::new();
        props.insert("ro.build.fingerprint".into(), "brand/dev/dev:13/A/1:user/release-keys".into());
        props.insert("ro.vendor.build.fingerprint".into(), "brand/old/old:12/B/2:user/test-keys".into());
        props.insert("ro.product.model".into(), "Pixel 7".into());
        props.insert("ro.product.vendor.model".into(), "Generic".into());
        props.insert("ro.boot.flash.locked".into(), "0".into());

        let m = analyze_props(&props, &BTreeMap::new());
        assert_eq!(m.len(), 3);
        assert!(m.iter().any(|x| x.key == "ro.vendor.build.fingerprint"));
        assert!(m.iter().any(|x| x.key == "ro.product.vendor.model"));
        assert!(m.iter().any(|x| x.key == "ro.boot.flash.locked" && x.expected == "1"));
    }

    #[test]
    fn respects_custom_overrides() {
        let mut props = BTreeMap::new();
        props.insert("ro.build.type".into(), "user".into());
        let mut overrides = BTreeMap::new();
        overrides.insert("ro.custom.test".into(), "ok".into());

        let m = analyze_props(&props, &overrides);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].key, "ro.custom.test");
        assert_eq!(m[0].expected, "ok");
    }
}
