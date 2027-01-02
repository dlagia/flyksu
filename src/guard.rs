use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::json::{JsonArr, JsonVal};
use crate::sys::{
    append_bounded_log, atomic_write, is_valid_module_id, now_unix, parse_kv_file, write_kv_file,
    RuntimeConfig,
};
use crate::watch::{collect_avc_events_from_text, read_recent_kernel_logs};

const GUARD_LOG_MAX_BYTES: u64 = 256 * 1024;
const SELF_MODULE_ID: &str = "flyksu";

#[derive(Clone, Debug)]
pub struct GuardConfig {
    pub max_boot_failures: u32,
    pub avc_threshold: u32,
    pub rescue_mode: String, // "smart" | "all"
    pub auto_disable_on_avc: bool,
    pub protected_modules: BTreeSet<String>,
}

impl Default for GuardConfig {
    fn default() -> Self {
        let mut protected = BTreeSet::new();
        protected.insert(SELF_MODULE_ID.to_string());
        Self {
            max_boot_failures: 3,
            avc_threshold: 60,
            rescue_mode: "smart".into(),
            auto_disable_on_avc: false,
            protected_modules: protected,
        }
    }
}

impl GuardConfig {
    pub fn load(state_dir: &Path) -> Self {
        let mut cfg = Self::default();
        let kv = parse_kv_file(&state_dir.join("guard.conf"));
        if let Some(v) = kv.get("max_boot_failures").and_then(|s| s.parse().ok()) {
            if (1..=10).contains(&v) {
                cfg.max_boot_failures = v;
            }
        }
        if let Some(v) = kv.get("avc_threshold").and_then(|s| s.parse().ok()) {
            if v >= 5 {
                cfg.avc_threshold = v;
            }
        }
        if let Some(v) = kv.get("rescue_mode") {
            if v == "smart" || v == "all" {
                cfg.rescue_mode = v.clone();
            }
        }
        if let Some(v) = kv.get("auto_disable_on_avc") {
            cfg.auto_disable_on_avc = v == "1" || v.eq_ignore_ascii_case("true");
        }
        if let Some(list) = kv.get("protected_modules") {
            for item in list.split(',') {
                let id = item.trim();
                if is_valid_module_id(id) {
                    cfg.protected_modules.insert(id.to_string());
                }
            }
        }
        cfg.protected_modules.insert(SELF_MODULE_ID.to_string());
        cfg
    }
}

#[derive(Clone, Debug, Default)]
pub struct GuardState {
    pub boot_count: u32,
    pub consecutive_rescues: u32,
    pub rescue_triggers: u32,
    pub last_boot_start: u64,
    pub last_good_boot: u64,
    pub last_avc_count: u64,
    pub last_avc_delta: u64,
    pub last_rescue_at: u64,
}

impl GuardState {
    pub fn load(state_dir: &Path) -> Self {
        let kv = parse_kv_file(&state_dir.join("guard.state"));
        Self {
            boot_count: kv
                .get("boot_count")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
            consecutive_rescues: kv
                .get("consecutive_rescues")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
            rescue_triggers: kv
                .get("rescue_triggers")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
            last_boot_start: kv
                .get("last_boot_start")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
            last_good_boot: kv
                .get("last_good_boot")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
            last_avc_count: kv
                .get("last_avc_count")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
            last_avc_delta: kv
                .get("last_avc_delta")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
            last_rescue_at: kv
                .get("last_rescue_at")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
        }
    }

    pub fn save(&self, state_dir: &Path) -> Result<(), String> {
        let mut map = BTreeMap::new();
        map.insert("boot_count".into(), self.boot_count.to_string());
        map.insert(
            "consecutive_rescues".into(),
            self.consecutive_rescues.to_string(),
        );
        map.insert("rescue_triggers".into(), self.rescue_triggers.to_string());
        map.insert("last_boot_start".into(), self.last_boot_start.to_string());
        map.insert("last_good_boot".into(), self.last_good_boot.to_string());
        map.insert("last_avc_count".into(), self.last_avc_count.to_string());
        map.insert("last_avc_delta".into(), self.last_avc_delta.to_string());
        map.insert("last_rescue_at".into(), self.last_rescue_at.to_string());
        write_kv_file(&state_dir.join("guard.state"), &map)
    }
}

const MAX_HASH_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Streaming 64-bit FNV-1a file digest (`<size>:<16-hex>`) for zero-crate module integrity checks.
/// Files larger than 16 MiB fall back to size+mtime metadata to guarantee fast execution.
fn hash_file_fnv1a(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.len() > MAX_HASH_FILE_BYTES {
        return Some(format!("large:{}:{}", meta.len(), meta.mtime()));
    }
    let f = File::open(path).ok()?;
    let mut reader = BufReader::new(f);
    let mut hash: u64 = 0xcbf29ce484222325;
    let mut total: u64 = 0;
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        for &b in &buf[..n] {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
    }
    Some(format!("{total}:{hash:016x}"))
}

/// Snapshot digests of key scripts/manifests/binaries across all KSU modules (symlink-safe).
pub fn snapshot_module_integrity(modules_dir: &Path) -> BTreeMap<String, String> {
    const WATCHED_FILES: &[&str] = &[
        "module.prop",
        "post-fs-data.sh",
        "service.sh",
        "boot-completed.sh",
        "action.sh",
        "customize.sh",
        "uninstall.sh",
        "sepolicy.rule",
    ];
    let mut map = BTreeMap::new();
    let Ok(entries) = fs::read_dir(modules_dir) else {
        return map;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() {
            continue;
        }
        let Some(mod_id) = entry.file_name().to_str().map(ToOwned::to_owned) else {
            continue;
        };
        if !is_valid_module_id(&mod_id) {
            continue;
        }
        let mod_path = entry.path();
        for rel in WATCHED_FILES {
            let p = mod_path.join(rel);
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if meta.file_type().is_file() {
                    if let Some(digest) = hash_file_fnv1a(&p) {
                        map.insert(format!("{mod_id}/{rel}"), digest);
                    }
                }
            }
        }
        let bin_dir = mod_path.join("bin");
        if let Ok(bin_entries) = fs::read_dir(&bin_dir) {
            for be in bin_entries.flatten() {
                let Ok(bft) = be.file_type() else {
                    continue;
                };
                if !bft.is_file() {
                    continue;
                }
                let Some(bname) = be.file_name().to_str().map(ToOwned::to_owned) else {
                    continue;
                };
                if is_valid_module_id(&bname) {
                    if let Some(digest) = hash_file_fnv1a(&be.path()) {
                        map.insert(format!("{mod_id}/bin/{bname}"), digest);
                    }
                }
            }
        }
    }
    map
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntegrityDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub modified: Vec<String>,
}

pub fn diff_module_integrity(
    baseline: &BTreeMap<String, String>,
    current: &BTreeMap<String, String>,
) -> IntegrityDiff {
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut modified = Vec::new();
    for (k, v) in current {
        match baseline.get(k) {
            None => added.push(k.clone()),
            Some(old) if old != v => modified.push(k.clone()),
            _ => {}
        }
    }
    for k in baseline.keys() {
        if !current.contains_key(k) {
            removed.push(k.clone());
        }
    }
    IntegrityDiff {
        added,
        removed,
        modified,
    }
}

/// Snapshot enabled modules and their mtimes so rescue mode can prioritize newly modified modules.
pub fn snapshot_enabled_modules(modules_dir: &Path) -> BTreeMap<String, String> {
    let mut snap = BTreeMap::new();
    let Ok(entries) = fs::read_dir(modules_dir) else {
        return snap;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() {
            continue;
        }
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(ToOwned::to_owned) else {
            continue;
        };
        if !is_valid_module_id(&name)
            || path.join("disable").exists()
            || path.join("remove").exists()
        {
            continue;
        }
        let mtime = fs::metadata(path.join("module.prop"))
            .or_else(|_| fs::metadata(&path))
            .map(|m| m.mtime())
            .unwrap_or(0);
        snap.insert(name, mtime.to_string());
    }
    snap
}

/// Choose modules to disable during Rescue Mode.
/// Wave 1 (`consecutive_rescues == 1`) in "smart" mode disables newly added/modified modules.
/// Wave 2+ (`force_all == true`) escalates to disabling all non-protected enabled modules.
pub fn select_rescue_targets(
    current: &BTreeMap<String, String>,
    last_good: &BTreeMap<String, String>,
    gcfg: &GuardConfig,
    force_all: bool,
) -> Vec<String> {
    let candidates: Vec<String> = current
        .keys()
        .filter(|id| !gcfg.protected_modules.contains(*id))
        .cloned()
        .collect();

    if force_all || gcfg.rescue_mode == "all" || last_good.is_empty() {
        return candidates;
    }

    let changed: Vec<String> = candidates
        .iter()
        .filter(|id| last_good.get(*id) != current.get(*id))
        .cloned()
        .collect();

    if changed.is_empty() {
        candidates
    } else {
        changed
    }
}

fn read_rescue_disabled_list(state_dir: &Path) -> Vec<String> {
    let path = state_dir.join("rescue_disabled.list");
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|s| is_valid_module_id(s))
        .map(ToOwned::to_owned)
        .collect()
}

fn write_rescue_disabled_list(state_dir: &Path, ids: &[String]) -> Result<(), String> {
    let mut set = BTreeSet::new();
    for id in ids {
        if is_valid_module_id(id) {
            set.insert(id.clone());
        }
    }
    let body = set.into_iter().collect::<Vec<_>>().join("\n");
    let content = if body.is_empty() {
        String::new()
    } else {
        format!("{body}\n")
    };
    atomic_write(&state_dir.join("rescue_disabled.list"), content.as_bytes())
}

fn disable_modules(
    modules_dir: &Path,
    state_dir: &Path,
    targets: &[String],
    dry_run: bool,
) -> Result<Vec<String>, String> {
    let mut disabled = Vec::new();
    for id in targets {
        if !is_valid_module_id(id) || id == SELF_MODULE_ID {
            continue;
        }
        let mod_dir = modules_dir.join(id);
        if !mod_dir.is_dir() {
            continue;
        }
        if !dry_run {
            let marker = mod_dir.join("disable");
            fs::write(&marker, b"")
                .map_err(|e| format!("failed to disable module {id}: {e}"))?;
        }
        disabled.push(id.clone());
    }
    if !dry_run && !disabled.is_empty() {
        let mut prev = read_rescue_disabled_list(state_dir);
        prev.extend(disabled.iter().cloned());
        write_rescue_disabled_list(state_dir, &prev)?;
    }
    Ok(disabled)
}

/// Compute new AVC denials since the last check (handles kernel ring-buffer wrap).
pub fn compute_avc_delta(prev_total: u64, curr_total: u64) -> u64 {
    if curr_total >= prev_total {
        curr_total - prev_total
    } else {
        curr_total
    }
}

pub fn handle_guard(cfg: &RuntimeConfig, args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    let gcfg = GuardConfig::load(&cfg.state_dir);
    let mut state = GuardState::load(&cfg.state_dir);

    match sub {
        "boot-start" => {
            state.boot_count = state.boot_count.saturating_add(1);
            state.last_boot_start = now_unix();
            state.last_avc_count = 0;
            state.last_avc_delta = 0;
            let mut rescue_triggered = false;
            let mut disabled = Vec::new();
            let mut effective_mode = gcfg.rescue_mode.as_str();

            if state.boot_count > gcfg.max_boot_failures {
                rescue_triggered = true;
                state.consecutive_rescues = state.consecutive_rescues.saturating_add(1);
                state.rescue_triggers = state.rescue_triggers.saturating_add(1);
                state.last_rescue_at = now_unix();
                let current = snapshot_enabled_modules(&cfg.modules_dir);
                let last_good = parse_kv_file(&cfg.state_dir.join("last_good_modules.state"));
                let force_all = state.consecutive_rescues >= 2;
                if force_all {
                    effective_mode = "all-escalated";
                }
                let targets = select_rescue_targets(&current, &last_good, &gcfg, force_all);
                disabled = disable_modules(&cfg.modules_dir, &cfg.state_dir, &targets, cfg.dry_run)?;
                state.boot_count = 0;

                if !cfg.dry_run {
                    let _ = append_bounded_log(
                        &cfg.state_dir.join("guard.log"),
                        &format!(
                            "[{}] RESCUE triggered (wave={} mode={}): disabled=[{}]",
                            now_unix(),
                            state.consecutive_rescues,
                            effective_mode,
                            disabled.join(",")
                        ),
                        GUARD_LOG_MAX_BYTES,
                    );
                }
            }

            if !cfg.dry_run {
                state.save(&cfg.state_dir)?;
            }

            if cfg.json {
                let out = JsonVal::obj()
                    .str("action", "boot-start")
                    .uint("boot_count", state.boot_count as u64)
                    .uint("max_boot_failures", gcfg.max_boot_failures as u64)
                    .uint("consecutive_rescues", state.consecutive_rescues as u64)
                    .bool("rescue_triggered", rescue_triggered)
                    .str("effective_mode", effective_mode)
                    .field("disabled_modules", JsonArr::from_strings(&disabled))
                    .build();
                println!("{}", out.to_json_string());
            } else if rescue_triggered {
                println!(
                    "FlyKSU Guard RESCUE triggered (wave={}, mode={}) | Disabled {} module(s): {}",
                    state.consecutive_rescues,
                    effective_mode,
                    disabled.len(),
                    if disabled.is_empty() {
                        "none".into()
                    } else {
                        disabled.join(", ")
                    }
                );
            } else {
                println!(
                    "FlyKSU Guard boot-start | boot_count={}/{}",
                    state.boot_count, gcfg.max_boot_failures
                );
            }
            Ok(())
        }
        "boot-ok" => {
            state.boot_count = 0;
            state.consecutive_rescues = 0;
            state.last_good_boot = now_unix();
            let snap = snapshot_enabled_modules(&cfg.modules_dir);
            let integrity_path = cfg.state_dir.join("module_integrity.state");
            if !cfg.dry_run {
                state.save(&cfg.state_dir)?;
                write_kv_file(&cfg.state_dir.join("last_good_modules.state"), &snap)?;
                if !integrity_path.exists() {
                    let integ = snapshot_module_integrity(&cfg.modules_dir);
                    let _ = write_kv_file(&integrity_path, &integ);
                }
            }
            if cfg.json {
                let out = JsonVal::obj()
                    .str("action", "boot-ok")
                    .uint("boot_count", 0)
                    .uint("consecutive_rescues", 0)
                    .uint("last_good_boot", state.last_good_boot)
                    .uint("tracked_modules", snap.len() as u64)
                    .build();
                println!("{}", out.to_json_string());
            } else {
                println!(
                    "FlyKSU Guard boot-ok | Counter reset; snapshotted {} active module(s).",
                    snap.len()
                );
            }
            Ok(())
        }
        "avc-check" => {
            let (source, raw) = read_recent_kernel_logs();
            let events = collect_avc_events_from_text(&raw);
            let count = events.len() as u64;
            let delta = compute_avc_delta(state.last_avc_count, count);
            let spike = delta >= gcfg.avc_threshold as u64;
            state.last_avc_count = count;
            state.last_avc_delta = delta;
            let mut disabled = Vec::new();

            if spike && gcfg.auto_disable_on_avc {
                let current = snapshot_enabled_modules(&cfg.modules_dir);
                let last_good = parse_kv_file(&cfg.state_dir.join("last_good_modules.state"));
                let targets = select_rescue_targets(&current, &last_good, &gcfg, false);
                disabled = disable_modules(&cfg.modules_dir, &cfg.state_dir, &targets, cfg.dry_run)?;
            }

            if !cfg.dry_run {
                state.save(&cfg.state_dir)?;
                if spike {
                    let _ = append_bounded_log(
                        &cfg.state_dir.join("guard.log"),
                        &format!(
                            "[{}] AVC_SPIKE delta={} total={} threshold={} source={} auto_disabled=[{}]",
                            now_unix(),
                            delta,
                            count,
                            gcfg.avc_threshold,
                            source,
                            disabled.join(",")
                        ),
                        GUARD_LOG_MAX_BYTES,
                    );
                }
            }

            if cfg.json {
                let out = JsonVal::obj()
                    .str("action", "avc-check")
                    .str("source", &source)
                    .uint("avc_count", count)
                    .uint("avc_delta", delta)
                    .uint("threshold", gcfg.avc_threshold as u64)
                    .bool("spike", spike)
                    .field("auto_disabled", JsonArr::from_strings(&disabled))
                    .build();
                println!("{}", out.to_json_string());
            } else {
                println!(
                    "FlyKSU Guard AVC Check | delta={delta} total={count} threshold={} spike={} (via {source})",
                    gcfg.avc_threshold, spike
                );
            }
            Ok(())
        }
        "reset" => {
            state.boot_count = 0;
            state.consecutive_rescues = 0;
            if !cfg.dry_run {
                state.save(&cfg.state_dir)?;
            }
            if cfg.json {
                let out = JsonVal::obj()
                    .str("action", "reset")
                    .uint("boot_count", 0)
                    .uint("consecutive_rescues", 0)
                    .build();
                println!("{}", out.to_json_string());
            } else {
                println!("FlyKSU Guard | boot_count and rescue wave reset to 0.");
            }
            Ok(())
        }
        "recover" => {
            let list = read_rescue_disabled_list(&cfg.state_dir);
            let mut recovered = Vec::new();
            for id in &list {
                let marker = cfg.modules_dir.join(id).join("disable");
                if marker.exists() {
                    if !cfg.dry_run {
                        fs::remove_file(&marker)
                            .map_err(|e| format!("failed to re-enable {id}: {e}"))?;
                    }
                    recovered.push(id.clone());
                }
            }
            if !cfg.dry_run {
                write_rescue_disabled_list(&cfg.state_dir, &[])?;
            }
            if cfg.json {
                let out = JsonVal::obj()
                    .str("action", "recover")
                    .field("recovered_modules", JsonArr::from_strings(&recovered))
                    .build();
                println!("{}", out.to_json_string());
            } else {
                println!(
                    "FlyKSU Guard Recover | Re-enabled {} module(s): {}",
                    recovered.len(),
                    if recovered.is_empty() {
                        "none".into()
                    } else {
                        recovered.join(", ")
                    }
                );
            }
            Ok(())
        }
        "status" => {
            let rescue_list = read_rescue_disabled_list(&cfg.state_dir);
            let protected: Vec<String> = gcfg.protected_modules.iter().cloned().collect();
            if cfg.json {
                let out = JsonVal::obj()
                    .uint("boot_count", state.boot_count as u64)
                    .uint("max_boot_failures", gcfg.max_boot_failures as u64)
                    .uint("consecutive_rescues", state.consecutive_rescues as u64)
                    .str("rescue_mode", &gcfg.rescue_mode)
                    .uint("rescue_triggers", state.rescue_triggers as u64)
                    .uint("last_boot_start", state.last_boot_start)
                    .uint("last_good_boot", state.last_good_boot)
                    .uint("last_rescue_at", state.last_rescue_at)
                    .uint("last_avc_count", state.last_avc_count)
                    .uint("last_avc_delta", state.last_avc_delta)
                    .uint("avc_threshold", gcfg.avc_threshold as u64)
                    .bool("auto_disable_on_avc", gcfg.auto_disable_on_avc)
                    .field("protected_modules", JsonArr::from_strings(&protected))
                    .field("rescue_disabled", JsonArr::from_strings(&rescue_list))
                    .build();
                println!("{}", out.to_json_string());
            } else {
                println!(
                    "FlyKSU Guard Status | boot_count={}/{} | wave={} | mode={} | rescues={} | avc_delta={}/{} (total={})",
                    state.boot_count,
                    gcfg.max_boot_failures,
                    state.consecutive_rescues,
                    gcfg.rescue_mode,
                    state.rescue_triggers,
                    state.last_avc_delta,
                    gcfg.avc_threshold,
                    state.last_avc_count
                );
                println!("  protected      : {}", protected.join(", "));
                println!(
                    "  rescue_disabled: {}",
                    if rescue_list.is_empty() {
                        "none".into()
                    } else {
                        rescue_list.join(", ")
                    }
                );
            }
            Ok(())
        }
        "verify" => {
            let update_flag = args.iter().any(|a| a == "--update");
            let baseline_path = cfg.state_dir.join("module_integrity.state");
            let current = snapshot_module_integrity(&cfg.modules_dir);
            let has_baseline = baseline_path.exists();

            if update_flag || !has_baseline {
                if !cfg.dry_run {
                    write_kv_file(&baseline_path, &current)?;
                }
                if cfg.json {
                    let out = JsonVal::obj()
                        .str("action", "verify-update")
                        .bool("baseline_initialized", true)
                        .uint("tracked_files", current.len() as u64)
                        .field("added", JsonArr::from_strings(&[]))
                        .field("modified", JsonArr::from_strings(&[]))
                        .field("removed", JsonArr::from_strings(&[]))
                        .bool("clean", true)
                        .build();
                    println!("{}", out.to_json_string());
                } else {
                    println!(
                        "FlyKSU Guard Verify | Baseline saved ({} watched module files).",
                        current.len()
                    );
                }
                return Ok(());
            }

            let baseline = parse_kv_file(&baseline_path);
            let diff = diff_module_integrity(&baseline, &current);
            let clean = diff.added.is_empty() && diff.modified.is_empty() && diff.removed.is_empty();

            if cfg.json {
                let out = JsonVal::obj()
                    .str("action", "verify")
                    .bool("baseline_initialized", true)
                    .uint("tracked_files", current.len() as u64)
                    .field("added", JsonArr::from_strings(&diff.added))
                    .field("modified", JsonArr::from_strings(&diff.modified))
                    .field("removed", JsonArr::from_strings(&diff.removed))
                    .bool("clean", clean)
                    .build();
                println!("{}", out.to_json_string());
            } else if clean {
                println!(
                    "FlyKSU Guard Verify | CLEAN ({} watched module files unchanged).",
                    current.len()
                );
            } else {
                println!(
                    "FlyKSU Guard Verify | CHANGES DETECTED (+{} added, ~{} modified, -{} removed):",
                    diff.added.len(),
                    diff.modified.len(),
                    diff.removed.len()
                );
                for x in &diff.added {
                    println!("  [ADD] {x}");
                }
                for x in &diff.modified {
                    println!("  [MOD] {x}");
                }
                for x in &diff.removed {
                    println!("  [DEL] {x}");
                }
            }
            Ok(())
        }
        other => Err(format!(
            "unknown guard subcommand '{other}' (expected: status | boot-start | boot-ok | avc-check | reset | recover | verify [--update])"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smart_rescue_targets_only_new_or_changed_modules() {
        let mut last_good = BTreeMap::new();
        last_good.insert("stable_mod".into(), "100".into());
        last_good.insert("flyksu".into(), "100".into());

        let mut current = last_good.clone();
        current.insert("new_risky_mod".into(), "200".into());

        let gcfg = GuardConfig::default();
        let targets = select_rescue_targets(&current, &last_good, &gcfg, false);
        assert_eq!(targets, vec!["new_risky_mod".to_string()]);
    }

    #[test]
    fn second_wave_escalates_to_all_non_protected_modules() {
        let mut last_good = BTreeMap::new();
        last_good.insert("stable_mod".into(), "100".into());
        last_good.insert("flyksu".into(), "100".into());

        let mut current = last_good.clone();
        current.insert("new_risky_mod".into(), "200".into());

        let gcfg = GuardConfig::default();
        let escalated = select_rescue_targets(&current, &last_good, &gcfg, true);
        assert_eq!(
            escalated,
            vec!["new_risky_mod".to_string(), "stable_mod".to_string()]
        );
    }

    #[test]
    fn protected_modules_are_never_selected() {
        let mut current = BTreeMap::new();
        current.insert("flyksu".into(), "1".into());
        current.insert("zygisk".into(), "1".into());
        current.insert("noisy".into(), "1".into());

        let mut gcfg = GuardConfig::default();
        gcfg.protected_modules.insert("zygisk".into());

        let targets = select_rescue_targets(&current, &BTreeMap::new(), &gcfg, true);
        assert_eq!(targets, vec!["noisy".to_string()]);
    }

    #[test]
    fn avc_delta_handles_steady_growth_and_ring_wrap() {
        assert_eq!(compute_avc_delta(10, 15), 5);
        assert_eq!(compute_avc_delta(15, 15), 0);
        assert_eq!(compute_avc_delta(50, 4), 4);
    }

    #[test]
    fn detects_added_removed_and_modified_module_scripts() {
        let tmp = std::env::temp_dir().join(format!("flyksu_integ_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("mod_a")).unwrap();
        fs::write(tmp.join("mod_a/service.sh"), b"echo v1\n").unwrap();
        fs::write(tmp.join("mod_a/module.prop"), b"id=mod_a\n").unwrap();

        let base = snapshot_module_integrity(&tmp);
        assert_eq!(base.len(), 2);

        fs::write(tmp.join("mod_a/service.sh"), b"echo v2_tampered\n").unwrap();
        fs::create_dir_all(tmp.join("mod_b")).unwrap();
        fs::write(tmp.join("mod_b/post-fs-data.sh"), b"echo new\n").unwrap();
        fs::remove_file(tmp.join("mod_a/module.prop")).unwrap();

        let curr = snapshot_module_integrity(&tmp);
        let diff = diff_module_integrity(&base, &curr);
        assert_eq!(diff.modified, vec!["mod_a/service.sh"]);
        assert_eq!(diff.added, vec!["mod_b/post-fs-data.sh"]);
        assert_eq!(diff.removed, vec!["mod_a/module.prop"]);

        let _ = fs::remove_dir_all(&tmp);
    }
}
