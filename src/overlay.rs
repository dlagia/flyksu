use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::json::{JsonArr, JsonVal};
use crate::sys::{is_valid_module_id, parse_kv_file, write_kv_file, RuntimeConfig};

const MOUNT_PARTITIONS: &[&str] = &["system", "vendor", "product", "system_ext", "odm"];
const SELF_MODULE_ID: &str = "flyksu";

#[derive(Clone, Debug)]
pub struct ModuleMountInfo {
    pub id: String,
    pub name: String,
    pub disabled: bool,
    pub skip_mount: bool,
    pub partitions: Vec<String>,
    pub file_count: usize,
    pub rel_files: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountConflict {
    pub target_path: String,
    pub modules: Vec<String>,
}

fn collect_rel_files(base: &Path, prefix: &str, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(base) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let Some(name) = entry.file_name().to_str().map(ToOwned::to_owned) else {
            continue;
        };
        let rel = format!("{prefix}/{name}");
        // Do not follow symlinks (prevents symlink loops and out-of-tree traversal).
        if ft.is_dir() {
            collect_rel_files(&entry.path(), &rel, out);
        } else {
            out.push(rel);
        }
    }
}

pub fn scan_modules(modules_dir: &Path) -> Vec<ModuleMountInfo> {
    let mut mods = Vec::new();
    let Ok(entries) = fs::read_dir(modules_dir) else {
        return mods;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() {
            continue;
        }
        let path = entry.path();
        let Some(id) = entry.file_name().to_str().map(ToOwned::to_owned) else {
            continue;
        };
        if !is_valid_module_id(&id) {
            continue;
        }
        let prop = parse_kv_file(&path.join("module.prop"));
        let name = prop.get("name").cloned().unwrap_or_else(|| id.clone());
        let disabled = path.join("disable").exists() || path.join("remove").exists();
        let skip_mount = path.join("skip_mount").exists();

        let mut partitions = Vec::new();
        let mut rel_files = Vec::new();
        for part in MOUNT_PARTITIONS {
            let pdir = path.join(part);
            // Do not follow symlinks on top-level partition dirs (e.g. vendor -> /vendor).
            if fs::symlink_metadata(&pdir)
                .map(|m| m.file_type().is_dir())
                .unwrap_or(false)
            {
                partitions.push((*part).to_string());
                collect_rel_files(&pdir, &format!("/{part}"), &mut rel_files);
            }
        }
        rel_files.sort();
        let file_count = rel_files.len();

        mods.push(ModuleMountInfo {
            id,
            name,
            disabled,
            skip_mount,
            partitions,
            file_count,
            rel_files,
        });
    }
    mods.sort_by(|a, b| a.id.cmp(&b.id));
    mods
}

/// Detect overlapping target file paths mounted by 2 or more active (non-disabled, non-skip_mount) modules.
pub fn detect_conflicts(modules: &[ModuleMountInfo]) -> Vec<MountConflict> {
    let mut owners: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for m in modules {
        if m.disabled || m.skip_mount || m.file_count == 0 {
            continue;
        }
        for rel in &m.rel_files {
            owners.entry(rel.clone()).or_default().push(m.id.clone());
        }
    }
    owners
        .into_iter()
        .filter(|(_, list)| list.len() > 1)
        .map(|(target_path, modules)| MountConflict {
            target_path,
            modules,
        })
        .collect()
}

fn set_skip_mount(modules_dir: &Path, id: &str, skip: bool, dry_run: bool) -> Result<bool, String> {
    if !is_valid_module_id(id) {
        return Err(format!("invalid module id '{id}'"));
    }
    if id == SELF_MODULE_ID {
        return Err("refusing to alter skip_mount on flyksu itself".into());
    }
    let dir = modules_dir.join(id);
    if !dir.is_dir() {
        return Err(format!("module '{id}' not found in {}", modules_dir.display()));
    }
    let marker = dir.join("skip_mount");
    let currently_skipped = marker.exists();
    if currently_skipped == skip {
        return Ok(false);
    }
    if !dry_run {
        if skip {
            fs::write(&marker, b"")
                .map_err(|e| format!("failed to create {}: {e}", marker.display()))?;
        } else {
            fs::remove_file(&marker)
                .map_err(|e| format!("failed to remove {}: {e}", marker.display()))?;
        }
    }
    Ok(true)
}

fn load_profiles(state_dir: &Path) -> BTreeMap<String, BTreeSet<String>> {
    let kv = parse_kv_file(&state_dir.join("profiles.conf"));
    let mut profiles = BTreeMap::new();
    for (name, csv) in kv {
        let mut set = BTreeSet::new();
        for item in csv.split(',') {
            let id = item.trim();
            if is_valid_module_id(id) {
                set.insert(id.to_string());
            }
        }
        profiles.insert(name, set);
    }
    profiles
}

pub fn handle_overlay(cfg: &RuntimeConfig, args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("list");
    match sub {
        "list" | "plan" => {
            let modules = scan_modules(&cfg.modules_dir);
            let conflicts = detect_conflicts(&modules);
            if cfg.json {
                let mut marr = JsonArr::new();
                for m in &modules {
                    let state = if m.disabled {
                        "disabled"
                    } else if m.file_count == 0 {
                        "no-mount"
                    } else if m.skip_mount {
                        "skip_mount"
                    } else {
                        "active"
                    };
                    marr.push(
                        JsonVal::obj()
                            .str("id", &m.id)
                            .str("name", &m.name)
                            .str("state", state)
                            .bool("disabled", m.disabled)
                            .bool("skip_mount", m.skip_mount)
                            .uint("file_count", m.file_count as u64)
                            .field("partitions", JsonArr::from_strings(&m.partitions))
                            .build(),
                    );
                }
                let mut carr = JsonArr::new();
                for c in &conflicts {
                    carr.push(
                        JsonVal::obj()
                            .str("path", &c.target_path)
                            .field("modules", JsonArr::from_strings(&c.modules))
                            .build(),
                    );
                }
                let out = JsonVal::obj()
                    .uint("module_count", modules.len() as u64)
                    .uint("conflict_count", conflicts.len() as u64)
                    .field("modules", marr.build())
                    .field("conflicts", carr.build())
                    .build();
                println!("{}", out.to_json_string());
                return Ok(());
            }

            println!(
                "FlyKSU Overlay Manager | Modules: {} | Mount conflicts: {}",
                modules.len(),
                conflicts.len()
            );
            for m in &modules {
                let state = if m.disabled {
                    "DISABLED"
                } else if m.file_count == 0 {
                    "NO-MOUNT"
                } else if m.skip_mount {
                    "SKIP_MNT"
                } else {
                    "ACTIVE  "
                };
                println!(
                    "  [{state}] {:20} files={:4} parts=[{}]",
                    m.id,
                    m.file_count,
                    m.partitions.join(",")
                );
            }
            if !conflicts.is_empty() {
                println!("Conflicts (multiple active modules overlay same path):");
                for c in &conflicts {
                    println!("  {} <- [{}]", c.target_path, c.modules.join(", "));
                }
            }
            Ok(())
        }
        "toggle" => {
            let id = args
                .get(1)
                .ok_or("usage: flyksu overlay toggle <module_id> --skip-mount | --mount")?;
            let mode = args
                .get(2)
                .ok_or("usage: flyksu overlay toggle <module_id> --skip-mount | --mount")?;
            let skip = match mode.as_str() {
                "--skip-mount" | "skip" => true,
                "--mount" | "mount" => false,
                other => return Err(format!("invalid toggle mode '{other}' (use --skip-mount or --mount)")),
            };
            let changed = set_skip_mount(&cfg.modules_dir, id, skip, cfg.dry_run)?;
            if cfg.json {
                let out = JsonVal::obj()
                    .str("action", "toggle")
                    .str("module", id)
                    .bool("skip_mount", skip)
                    .bool("changed", changed)
                    .bool("dry_run", cfg.dry_run)
                    .build();
                println!("{}", out.to_json_string());
            } else {
                println!(
                    "FlyKSU Overlay | module={} skip_mount={} changed={} (reboot required for mount changes)",
                    id, skip, changed
                );
            }
            Ok(())
        }
        "profile" => {
            let action = args
                .get(1)
                .map(String::as_str)
                .ok_or("usage: flyksu overlay profile <list|save|apply> [name]")?;
            match action {
                "list" => {
                    let profiles = load_profiles(&cfg.state_dir);
                    if cfg.json {
                        let mut arr = JsonArr::new();
                        for (k, v) in &profiles {
                            let list: Vec<String> = v.iter().cloned().collect();
                            arr.push(
                                JsonVal::obj()
                                    .str("name", k)
                                    .field("active_modules", JsonArr::from_strings(&list))
                                    .build(),
                            );
                        }
                        println!(
                            "{}",
                            JsonVal::obj()
                                .field("builtin", JsonArr::from_strings(&["stealth".into(), "full".into()]))
                                .field("saved", arr.build())
                                .build()
                                .to_json_string()
                        );
                    } else {
                        println!("Built-in profiles: stealth (skip_mount all system overlays), full (mount all enabled)");
                        for (k, v) in &profiles {
                            let list: Vec<String> = v.iter().cloned().collect();
                            println!("Saved profile '{k}': active=[{}]", list.join(", "));
                        }
                    }
                    Ok(())
                }
                "save" => {
                    let name = args.get(2).ok_or("usage: flyksu overlay profile save <name>")?;
                    if !is_valid_module_id(name) {
                        return Err(format!("invalid profile name '{name}'"));
                    }
                    let modules = scan_modules(&cfg.modules_dir);
                    let active: Vec<String> = modules
                        .iter()
                        .filter(|m| m.id != SELF_MODULE_ID && !m.disabled && !m.skip_mount && m.file_count > 0)
                        .map(|m| m.id.clone())
                        .collect();
                    let mut kv = parse_kv_file(&cfg.state_dir.join("profiles.conf"));
                    kv.insert(name.clone(), active.join(","));
                    if !cfg.dry_run {
                        write_kv_file(&cfg.state_dir.join("profiles.conf"), &kv)?;
                    }
                    if cfg.json {
                        let out = JsonVal::obj()
                            .str("action", "profile-save")
                            .str("name", name)
                            .field("active_modules", JsonArr::from_strings(&active))
                            .build();
                        println!("{}", out.to_json_string());
                    } else {
                        println!("Saved overlay profile '{name}' with {} active mount module(s).", active.len());
                    }
                    Ok(())
                }
                "apply" => {
                    let name = args.get(2).ok_or("usage: flyksu overlay profile apply <stealth|full|saved_name>")?;
                    let modules = scan_modules(&cfg.modules_dir);
                    let profiles = load_profiles(&cfg.state_dir);

                    let mut changes = Vec::new();
                    for m in &modules {
                        if m.id == SELF_MODULE_ID || m.disabled || m.file_count == 0 {
                            continue;
                        }
                        let want_skip = match name.as_str() {
                            "stealth" => true,
                            "full" => false,
                            custom => {
                                let set = profiles
                                    .get(custom)
                                    .ok_or_else(|| format!("profile '{custom}' not found"))?;
                                !set.contains(&m.id)
                            }
                        };
                        if set_skip_mount(&cfg.modules_dir, &m.id, want_skip, cfg.dry_run)? {
                            changes.push(format!(
                                "{}:{}",
                                m.id,
                                if want_skip { "skip_mount" } else { "mount" }
                            ));
                        }
                    }

                    if cfg.json {
                        let out = JsonVal::obj()
                            .str("action", "profile-apply")
                            .str("name", name)
                            .field("changes", JsonArr::from_strings(&changes))
                            .bool("dry_run", cfg.dry_run)
                            .build();
                        println!("{}", out.to_json_string());
                    } else {
                        println!(
                            "Applied overlay profile '{name}' | {} change(s): {}",
                            changes.len(),
                            if changes.is_empty() {
                                "none".into()
                            } else {
                                changes.join(", ")
                            }
                        );
                    }
                    Ok(())
                }
                other => Err(format!("unknown profile action '{other}' (use list|save|apply)")),
            }
        }
        other => Err(format!(
            "unknown overlay subcommand '{other}' (expected: list | plan | toggle | profile)"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_overlapping_module_mounts() {
        let m1 = ModuleMountInfo {
            id: "mod_a".into(),
            name: "A".into(),
            disabled: false,
            skip_mount: false,
            partitions: vec!["system".into()],
            file_count: 2,
            rel_files: vec!["/system/etc/hosts".into(), "/system/bin/foo".into()],
        };
        let m2 = ModuleMountInfo {
            id: "mod_b".into(),
            name: "B".into(),
            disabled: false,
            skip_mount: false,
            partitions: vec!["system".into()],
            file_count: 1,
            rel_files: vec!["/system/etc/hosts".into()],
        };
        let m3 = ModuleMountInfo {
            id: "mod_skipped".into(),
            name: "C".into(),
            disabled: false,
            skip_mount: true,
            partitions: vec!["system".into()],
            file_count: 1,
            rel_files: vec!["/system/etc/hosts".into()],
        };

        let conflicts = detect_conflicts(&[m1, m2, m3]);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].target_path, "/system/etc/hosts");
        assert_eq!(conflicts[0].modules, vec!["mod_a", "mod_b"]);
    }

    #[test]
    fn skips_symlinked_partition_dirs_and_marks_remove_as_disabled() {
        use std::os::unix::fs::symlink;
        let tmp = std::env::temp_dir().join(format!("flyksu_ovl_sym_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let outside = tmp.join("outside_vendor");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.so"), b"x").unwrap();

        let mods_dir = tmp.join("modules");
        let m1 = mods_dir.join("sym_mod");
        fs::create_dir_all(&m1).unwrap();
        symlink(&outside, m1.join("vendor")).unwrap();

        let m2 = mods_dir.join("rem_mod");
        fs::create_dir_all(m2.join("system")).unwrap();
        fs::write(m2.join("system").join("a"), b"1").unwrap();
        fs::write(m2.join("remove"), b"").unwrap();

        let scanned = scan_modules(&mods_dir);
        let sym_mod = scanned.iter().find(|m| m.id == "sym_mod").unwrap();
        assert_eq!(sym_mod.file_count, 0);
        assert!(sym_mod.partitions.is_empty());

        let rem_mod = scanned.iter().find(|m| m.id == "rem_mod").unwrap();
        assert!(rem_mod.disabled);
        let _ = fs::remove_dir_all(&tmp);
    }
}
