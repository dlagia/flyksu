use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use crate::json::{JsonArr, JsonVal};
use crate::sys::{read_trimmed, RuntimeConfig};

#[derive(Clone, Debug)]
struct HardenItem {
    id: &'static str,
    target_path: &'static str,
    current: String,
    expected: &'static str,
    needed: bool,
    applied: bool,
    ok: bool,
    message: String,
}

pub fn needs_sysctl_update(current: Option<&str>, expected: &str) -> bool {
    match current {
        Some(v) => v.trim() != expected,
        None => false,
    }
}

fn check_sysctl(
    id: &'static str,
    path: &'static str,
    expected: &'static str,
    apply: bool,
) -> HardenItem {
    let cur_opt = read_trimmed(path);
    let current = cur_opt.clone().unwrap_or_else(|| "unavailable".into());
    let needed = needs_sysctl_update(cur_opt.as_deref(), expected);
    if !needed {
        return HardenItem {
            id,
            target_path: path,
            current,
            expected,
            needed: false,
            applied: false,
            ok: true,
            message: if cur_opt.is_some() {
                "already hardened".into()
            } else {
                "node unavailable".into()
            },
        };
    }
    if !apply {
        return HardenItem {
            id,
            target_path: path,
            current,
            expected,
            needed: true,
            applied: false,
            ok: true,
            message: "planned (dry-run)".into(),
        };
    }
    match fs::write(path, format!("{expected}\n")) {
        Ok(()) => HardenItem {
            id,
            target_path: path,
            current,
            expected,
            needed: true,
            applied: true,
            ok: true,
            message: "applied".into(),
        },
        Err(e) => HardenItem {
            id,
            target_path: path,
            current,
            expected,
            needed: true,
            applied: false,
            ok: false,
            message: e.to_string(),
        },
    }
}

fn check_data_adb_perms(apply: bool) -> HardenItem {
    let path = "/data/adb";
    let Ok(meta) = fs::metadata(path) else {
        return HardenItem {
            id: "data_adb_0700",
            target_path: path,
            current: "unavailable".into(),
            expected: "0700",
            needed: false,
            applied: false,
            ok: true,
            message: "path unavailable".into(),
        };
    };
    let mode = meta.mode() & 0o777;
    let current = format!("0{:o}", mode);
    let needed = (mode & 0o077) != 0;
    if !needed {
        return HardenItem {
            id: "data_adb_0700",
            target_path: path,
            current,
            expected: "0700",
            needed: false,
            applied: false,
            ok: true,
            message: "already hardened".into(),
        };
    }
    if !apply {
        return HardenItem {
            id: "data_adb_0700",
            target_path: path,
            current,
            expected: "0700",
            needed: true,
            applied: false,
            ok: true,
            message: "planned (dry-run)".into(),
        };
    }
    match fs::set_permissions(Path::new(path), fs::Permissions::from_mode(0o700)) {
        Ok(()) => HardenItem {
            id: "data_adb_0700",
            target_path: path,
            current,
            expected: "0700",
            needed: true,
            applied: true,
            ok: true,
            message: "applied".into(),
        },
        Err(e) => HardenItem {
            id: "data_adb_0700",
            target_path: path,
            current,
            expected: "0700",
            needed: true,
            applied: false,
            ok: false,
            message: e.to_string(),
        },
    }
}

pub fn handle_harden(cfg: &RuntimeConfig, args: &[String]) -> Result<(), String> {
    let apply = args.iter().any(|a| a == "--apply") && !cfg.dry_run;
    for a in args {
        if a != "--apply" && a != "check" {
            return Err(format!("unknown harden option '{a}' (expected: [--apply])"));
        }
    }

    let items = vec![
        check_sysctl(
            "dmesg_restrict",
            "/proc/sys/kernel/dmesg_restrict",
            "1",
            apply,
        ),
        check_sysctl(
            "kptr_restrict",
            "/proc/sys/kernel/kptr_restrict",
            "2",
            apply,
        ),
        check_data_adb_perms(apply),
    ];

    let needed_count = items.iter().filter(|x| x.needed).count() as u64;
    let applied_count = items.iter().filter(|x| x.applied && x.ok).count() as u64;

    if cfg.json {
        let mut arr = JsonArr::new();
        for it in &items {
            arr.push(
                JsonVal::obj()
                    .str("id", it.id)
                    .str("path", it.target_path)
                    .str("current", &it.current)
                    .str("expected", it.expected)
                    .bool("needed", it.needed)
                    .bool("applied", it.applied)
                    .bool("ok", it.ok)
                    .str("message", &it.message)
                    .build(),
            );
        }
        let out = JsonVal::obj()
            .bool("apply", apply)
            .uint("needed_count", needed_count)
            .uint("applied_count", applied_count)
            .field("items", arr.build())
            .build();
        println!("{}", out.to_json_string());
        return Ok(());
    }

    println!(
        "FlyKSU Harden ({}) | Needed: {} | Applied: {}",
        if apply { "APPLY" } else { "DRY-RUN" },
        needed_count,
        applied_count
    );
    for it in &items {
        println!(
            "  [{:4}] {} ({} -> {}) {}",
            if it.ok { "OK" } else { "ERR" },
            it.id,
            it.current,
            it.expected,
            it.message
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_sysctl_update_need() {
        assert!(needs_sysctl_update(Some("0"), "1"));
        assert!(!needs_sysctl_update(Some("1"), "1"));
        assert!(!needs_sysctl_update(None, "1"));
    }
}
