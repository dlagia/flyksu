use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use crate::audit;
use crate::json::{JsonArr, JsonVal};
use crate::props;
use crate::sys::{read_trimmed, RuntimeConfig};
use crate::watch::probe_tracefs;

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

fn collect_harden_items(apply: bool) -> Vec<HardenItem> {
    vec![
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
    ]
}

fn disable_active_tracefs(apply: bool) -> (u64, u64) {
    let (Some(root), _) = probe_tracefs() else {
        return (0, 0);
    };
    let toggle = root.join("tracing_on");
    if read_trimmed(&toggle).as_deref() != Some("1") {
        return (0, 0);
    }
    if !apply {
        return (1, 0);
    }
    if fs::write(&toggle, b"0\n").is_ok() {
        (1, 1)
    } else {
        (1, 0)
    }
}

pub fn handle_fix(cfg: &RuntimeConfig, args: &[String]) -> Result<(), String> {
    for a in args {
        if a != "--apply" && a != "check" {
            return Err(format!("unknown fix option '{a}' (expected: [--apply])"));
        }
    }
    let apply = !cfg.dry_run && !args.iter().any(|a| a == "check");
    let before = audit::run_audit(&cfg.modules_dir);

    let (props_needed, props_applied) = props::apply_high_props(&cfg.state_dir, apply)?;
    let harden_items = collect_harden_items(apply);
    let harden_needed = harden_items.iter().filter(|x| x.needed).count() as u64;
    let harden_applied = harden_items.iter().filter(|x| x.applied && x.ok).count() as u64;
    let (tracefs_needed, tracefs_applied) = disable_active_tracefs(apply);

    let total_needed = props_needed + harden_needed + tracefs_needed;
    let total_applied = props_applied + harden_applied + tracefs_applied;
    let after = if apply && total_applied > 0 {
        audit::run_audit(&cfg.modules_dir)
    } else {
        before.clone()
    };

    if cfg.json {
        let out = JsonVal::obj()
            .bool("apply", apply)
            .uint("before_score", before.score as u64)
            .str("before_grade", before.grade)
            .uint("after_score", after.score as u64)
            .str("after_grade", after.grade)
            .uint("props_needed", props_needed)
            .uint("props_applied", props_applied)
            .uint("harden_needed", harden_needed)
            .uint("harden_applied", harden_applied)
            .uint("tracefs_needed", tracefs_needed)
            .uint("tracefs_applied", tracefs_applied)
            .uint("total_needed", total_needed)
            .uint("total_applied", total_applied)
            .build();
        println!("{}", out.to_json_string());
        return Ok(());
    }

    println!(
        "FlyKSU Quick Fix ({}) | Score: {}/100 ({}) -> {}/100 ({})",
        if apply { "APPLY" } else { "DRY-RUN" },
        before.score,
        before.grade,
        after.score,
        after.grade
    );
    println!(
        "  Props (HIGH): {}/{} | Harden: {}/{} | Tracefs off: {}/{}",
        props_applied,
        props_needed,
        harden_applied,
        harden_needed,
        tracefs_applied,
        tracefs_needed
    );
    Ok(())
}

pub fn handle_harden(cfg: &RuntimeConfig, args: &[String]) -> Result<(), String> {
    let apply = args.iter().any(|a| a == "--apply") && !cfg.dry_run;
    for a in args {
        if a != "--apply" && a != "check" {
            return Err(format!("unknown harden option '{a}' (expected: [--apply])"));
        }
    }

    let items = collect_harden_items(apply);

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
