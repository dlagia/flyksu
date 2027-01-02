use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::json::{JsonArr, JsonVal};
use crate::sys::{append_bounded_log, now_unix, read_trimmed, run_cmd, RuntimeConfig};

const WATCH_LOG_MAX_BYTES: u64 = 512 * 1024;
const MAX_TRACEFS_DURATION_SECS: u64 = 60;
const MAX_LOG_LINES_SCANNED: usize = 500;

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" {
    fn signal(sig: i32, handler: usize) -> usize;
}

extern "C" fn handle_stop_signal(_sig: i32) {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

fn install_stop_handlers() {
    STOP_REQUESTED.store(false, Ordering::SeqCst);
    const SIGINT: i32 = 2;
    const SIGTERM: i32 = 15;
    unsafe {
        signal(SIGINT, handle_stop_signal as *const () as usize);
        signal(SIGTERM, handle_stop_signal as *const () as usize);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvcEvent {
    pub scontext: String,
    pub tcontext: String,
    pub tclass: String,
    pub raw: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

/// Extract `key=value` fields from an `avc: denied` kernel/logcat line.
pub fn parse_avc_line(line: &str) -> Option<AvcEvent> {
    if !line.contains("avc:") || !line.contains("denied") {
        return None;
    }
    let mut scontext = String::new();
    let mut tcontext = String::new();
    let mut tclass = String::new();
    for tok in line.split_whitespace() {
        if let Some(v) = tok.strip_prefix("scontext=") {
            scontext = v.to_string();
        } else if let Some(v) = tok.strip_prefix("tcontext=") {
            tcontext = v.to_string();
        } else if let Some(v) = tok.strip_prefix("tclass=") {
            tclass = v.to_string();
        }
    }
    Some(AvcEvent {
        scontext,
        tcontext,
        tclass,
        raw: line.trim().to_string(),
    })
}

pub fn collect_avc_events_from_text(text: &str) -> Vec<AvcEvent> {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(MAX_LOG_LINES_SCANNED);
    lines[start..].iter().filter_map(|l| parse_avc_line(l)).collect()
}

pub fn read_recent_kernel_logs() -> (String, String) {
    if let Ok((0, out, _)) = run_cmd("dmesg", &[]) {
        if !out.is_empty() {
            return ("dmesg".into(), out);
        }
    }
    if let Ok((0, out, _)) = run_cmd("logcat", &["-b", "kernel", "-d", "-t", "300"]) {
        if !out.is_empty() {
            return ("logcat-kernel".into(), out);
        }
    }
    if let Ok((0, out, _)) = run_cmd("logcat", &["-d", "-t", "300"]) {
        return ("logcat".into(), out);
    }
    ("unavailable".into(), String::new())
}

pub fn read_mount_set(pid: Option<u32>) -> Result<BTreeSet<String>, String> {
    let path = match pid {
        Some(p) => format!("/proc/{p}/mountinfo"),
        None => "/proc/self/mountinfo".into(),
    };
    let raw = fs::read_to_string(&path).map_err(|e| format!("failed to read {path}: {e}"))?;
    Ok(parse_mountinfo_entries(&raw))
}

pub fn parse_mountinfo_entries(raw: &str) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for line in raw.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let lparts: Vec<&str> = left.split_whitespace().collect();
        let rparts: Vec<&str> = right.split_whitespace().collect();
        if lparts.len() >= 5 && rparts.len() >= 2 {
            let mount_point = lparts[4];
            let fstype = rparts[0];
            let src = rparts[1];
            set.insert(format!("{fstype} {src} -> {mount_point}"));
        }
    }
    set
}

pub fn diff_mounts(prev: &BTreeSet<String>, curr: &BTreeSet<String>) -> MountDiff {
    let added = curr.difference(prev).cloned().collect();
    let removed = prev.difference(curr).cloned().collect();
    MountDiff { added, removed }
}

/// Detect Linux 4.14-compatible tracefs root and available syscall tracepoints.
pub fn probe_tracefs() -> (Option<PathBuf>, Vec<String>) {
    let roots = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"];
    let mut found_root = None;
    for r in roots {
        let p = Path::new(r);
        if p.join("tracing_on").exists() {
            found_root = Some(p.to_path_buf());
            break;
        }
    }
    let mut events = Vec::new();
    if let Some(ref root) = found_root {
        let candidates = [
            "syscalls/sys_enter_openat",
            "syscalls/sys_enter_faccessat",
            "syscalls/sys_enter_newfstatat",
            "syscalls/sys_enter_statfs",
        ];
        for ev in candidates {
            if root.join("events").join(ev).join("enable").exists() {
                events.push(ev.to_string());
            }
        }
    }
    (found_root, events)
}

/// RAII guard that restores tracefs state on drop (including after SIGINT/SIGTERM).
struct TracefsGuard {
    root: PathBuf,
    prev_tracing_on: String,
    enabled_events: Vec<PathBuf>,
}

impl TracefsGuard {
    fn start(root: &Path, events: &[String], pid: Option<u32>) -> Result<Self, String> {
        let prev_tracing_on = read_trimmed(root.join("tracing_on")).unwrap_or_else(|| "0".into());
        let mut enabled_events = Vec::new();

        let _ = fs::write(root.join("tracing_on"), "0");
        let _ = fs::write(root.join("trace"), "");
        if let Some(p) = pid {
            let _ = fs::write(root.join("set_event_pid"), format!("{p}\n"));
        }
        for ev in events {
            let en = root.join("events").join(ev).join("enable");
            if fs::write(&en, "1").is_ok() {
                enabled_events.push(en);
            }
        }
        if let Err(e) = fs::write(root.join("tracing_on"), "1") {
            for en in &enabled_events {
                let _ = fs::write(en, "0");
            }
            let _ = fs::write(root.join("set_event_pid"), "");
            let _ = fs::write(root.join("tracing_on"), &prev_tracing_on);
            return Err(format!("failed to enable tracefs: {e}"));
        }

        Ok(Self {
            root: root.to_path_buf(),
            prev_tracing_on,
            enabled_events,
        })
    }

    fn read_matching_lines(&self, limit: usize) -> Vec<String> {
        let raw = fs::read_to_string(self.root.join("trace")).unwrap_or_default();
        raw.lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .take(limit)
            .map(ToOwned::to_owned)
            .collect()
    }
}

impl Drop for TracefsGuard {
    fn drop(&mut self) {
        let _ = fs::write(self.root.join("tracing_on"), "0");
        for en in &self.enabled_events {
            let _ = fs::write(en, "0");
        }
        let _ = fs::write(self.root.join("set_event_pid"), "");
        let _ = fs::write(self.root.join("tracing_on"), &self.prev_tracing_on);
    }
}

fn summarize_avc_groups(events: &[AvcEvent]) -> Vec<(String, u64)> {
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    for ev in events {
        let key = format!("{} -> {} ({})", ev.scontext, ev.tcontext, ev.tclass);
        *counts.entry(key).or_insert(0) += 1;
    }
    let mut pairs: Vec<(String, u64)> = counts.into_iter().collect();
    pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    pairs
}

pub fn handle_watch(cfg: &RuntimeConfig, args: &[String]) -> Result<(), String> {
    let mut duration_secs: u64 = 0; // 0 = single snapshot
    let mut interval_secs: u64 = 2;
    let mut pid: Option<u32> = None;
    let mut enable_tracefs = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--duration" => {
                i += 1;
                duration_secs = args
                    .get(i)
                    .ok_or("--duration requires seconds")?
                    .parse()
                    .map_err(|_| "invalid --duration value")?;
            }
            "--interval" => {
                i += 1;
                interval_secs = args
                    .get(i)
                    .ok_or("--interval requires seconds")?
                    .parse()
                    .map_err(|_| "invalid --interval value")?;
                if interval_secs == 0 {
                    interval_secs = 1;
                }
            }
            "--pid" => {
                i += 1;
                pid = Some(
                    args.get(i)
                        .ok_or("--pid requires a numeric PID")?
                        .parse()
                        .map_err(|_| "invalid --pid value")?,
                );
            }
            "--enable-tracefs" => {
                enable_tracefs = true;
            }
            "--once" | "snapshot" => {
                duration_secs = 0;
            }
            other => {
                return Err(format!(
                    "unknown watch argument '{other}' (supported: --once, --duration <sec>, --interval <sec>, --pid <pid>, --enable-tracefs)"
                ));
            }
        }
        i += 1;
    }

    if enable_tracefs && duration_secs > MAX_TRACEFS_DURATION_SECS {
        return Err(format!(
            "--enable-tracefs duration capped at {MAX_TRACEFS_DURATION_SECS}s for safety"
        ));
    }

    let (trace_root, trace_events) = probe_tracefs();
    let baseline_mounts = read_mount_set(pid)?;

    let mut trace_lines = Vec::new();
    let mut mount_diffs_total: Vec<MountDiff> = Vec::new();

    if duration_secs > 0 {
        install_stop_handlers();
        let _trace_guard = if enable_tracefs {
            if let Some(ref root) = trace_root {
                Some(TracefsGuard::start(root, &trace_events, pid)?)
            } else {
                None
            }
        } else {
            None
        };

        let start = Instant::now();
        let mut prev_mounts = baseline_mounts.clone();
        while start.elapsed() < Duration::from_secs(duration_secs)
            && !STOP_REQUESTED.load(Ordering::SeqCst)
        {
            for _ in 0..interval_secs {
                if STOP_REQUESTED.load(Ordering::SeqCst)
                    || start.elapsed() >= Duration::from_secs(duration_secs)
                {
                    break;
                }
                thread::sleep(Duration::from_secs(1));
            }
            if STOP_REQUESTED.load(Ordering::SeqCst) {
                break;
            }
            if let Ok(curr) = read_mount_set(pid) {
                let d = diff_mounts(&prev_mounts, &curr);
                if !d.added.is_empty() || !d.removed.is_empty() {
                    mount_diffs_total.push(d);
                }
                prev_mounts = curr;
            }
        }
        if let Some(ref guard) = _trace_guard {
            trace_lines = guard.read_matching_lines(50);
        }
    }

    let (log_source, raw_logs) = read_recent_kernel_logs();
    let avc_events = collect_avc_events_from_text(&raw_logs);
    let top_avc = summarize_avc_groups(&avc_events);

    let mut avc_arr = JsonArr::new();
    for (sig, count) in top_avc.iter().take(15) {
        avc_arr.push(
            JsonVal::obj()
                .str("signature", sig)
                .uint("count", *count)
                .build(),
        );
    }

    let mut added_all = Vec::new();
    let mut removed_all = Vec::new();
    for d in &mount_diffs_total {
        added_all.extend(d.added.iter().cloned());
        removed_all.extend(d.removed.iter().cloned());
    }

    let payload = JsonVal::obj()
        .uint("timestamp", now_unix())
        .str("log_source", &log_source)
        .uint("mount_count", baseline_mounts.len() as u64)
        .uint("avc_total", avc_events.len() as u64)
        .field("avc_top", avc_arr.build())
        .field("mounts_added", JsonArr::from_strings(&added_all))
        .field("mounts_removed", JsonArr::from_strings(&removed_all))
        .opt_str(
            "tracefs_root",
            trace_root.as_ref().map(|p| p.display().to_string()),
        )
        .field("tracefs_events", JsonArr::from_strings(&trace_events))
        .field("trace_sample", JsonArr::from_strings(&trace_lines))
        .build();

    if !cfg.dry_run {
        let log_path = cfg.state_dir.join("watch.jsonl");
        let _ = append_bounded_log(&log_path, &payload.to_json_string(), WATCH_LOG_MAX_BYTES);
    }

    if cfg.json {
        println!("{}", payload.to_json_string());
        return Ok(());
    }

    println!(
        "FlyKSU Watch | Mounts: {} | AVC denials: {} (via {}) | Tracefs: {}",
        baseline_mounts.len(),
        avc_events.len(),
        log_source,
        trace_root
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "unavailable".into())
    );
    if !trace_events.is_empty() {
        println!("  4.14 tracepoints available: {}", trace_events.join(", "));
    }
    if !added_all.is_empty() || !removed_all.is_empty() {
        println!(
            "  mount changes: +{} / -{}",
            added_all.len(),
            removed_all.len()
        );
    }
    for (sig, count) in top_avc.iter().take(8) {
        println!("  avc [{count:3}x] {sig}");
    }
    if !trace_lines.is_empty() {
        println!("  trace sample ({} lines):", trace_lines.len());
        for l in trace_lines.iter().take(5) {
            println!("    {l}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_avc_denial_fields() {
        let line = "[ 12.34] type=1400 audit(1:2): avc: denied { read } for pid=123 comm=\"app\" scontext=u:r:untrusted_app:s0 tcontext=u:object_r:adb_data_file:s0 tclass=dir permissive=0";
        let ev = parse_avc_line(line).expect("should parse avc");
        assert_eq!(ev.scontext, "u:r:untrusted_app:s0");
        assert_eq!(ev.tcontext, "u:object_r:adb_data_file:s0");
        assert_eq!(ev.tclass, "dir");
    }

    #[test]
    fn parses_and_diffs_mountinfo() {
        let a = "12 1 0:1 / /system ro - ext4 /dev/block/dm-0 ro\n";
        let b = "12 1 0:1 / /system ro - ext4 /dev/block/dm-0 ro\n99 12 0:2 / /vendor/etc ro - overlay KSU ro\n";
        let sa = parse_mountinfo_entries(a);
        let sb = parse_mountinfo_entries(b);
        let diff = diff_mounts(&sa, &sb);
        assert_eq!(diff.added.len(), 1);
        assert!(diff.added[0].contains("overlay KSU -> /vendor/etc"));
        assert!(diff.removed.is_empty());
    }
}
