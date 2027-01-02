use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

use crate::json::{JsonArr, JsonVal};
use crate::props::find_leaked_fingerprints;
use crate::sys::{
    load_all_props, now_unix, parse_kv_file, read_trimmed, run_cmd, write_kv_file, RuntimeConfig,
};
use crate::watch::probe_tracefs;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Pass,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Pass => "PASS",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }

    pub fn penalty(self) -> u32 {
        match self {
            Severity::Pass => 0,
            Severity::Low => 4,
            Severity::Medium => 10,
            Severity::High => 18,
            Severity::Critical => 25,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub id: String,
    pub category: String,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    pub hint: String,
}

#[derive(Clone, Debug)]
pub struct AuditReport {
    pub timestamp: u64,
    pub kernel: String,
    pub score: u32,
    pub grade: &'static str,
    pub findings: Vec<Finding>,
}

impl AuditReport {
    pub fn from_findings(kernel: String, findings: Vec<Finding>) -> Self {
        let total_penalty: u32 = findings.iter().map(|f| f.severity.penalty()).sum();
        let score = 100u32.saturating_sub(total_penalty);
        let grade = match score {
            90..=100 => "A",
            75..=89 => "B",
            60..=74 => "C",
            40..=59 => "D",
            _ => "F",
        };
        Self {
            timestamp: now_unix(),
            kernel,
            score,
            grade,
            findings,
        }
    }
}

impl JsonArr {
    pub fn new() -> Self {
        JsonVal::arr()
    }
}

pub fn is_stock_oem_ro_overlay(src: &str, opts: &str) -> bool {
    if src != "overlay" && src != "overlayfs" {
        return false;
    }
    let mut lowerdir_val: Option<&str> = None;
    let mut is_ro = false;
    for opt in opts.split(',') {
        if opt == "ro" {
            is_ro = true;
        } else if opt.starts_with("upperdir=") || opt.starts_with("workdir=") {
            return false;
        } else if let Some(val) = opt.strip_prefix("lowerdir=") {
            lowerdir_val = Some(val);
        }
    }
    if !is_ro {
        return false;
    }
    let Some(lower) = lowerdir_val else {
        return false;
    };
    if lower.is_empty() {
        return false;
    }
    // Every lowerdir layer must reside on a stock read-only OEM/GKI partition.
    const STOCK_PREFIXES: &[&str] = &[
        "/system/",
        "/vendor/",
        "/product/",
        "/system_ext/",
        "/odm/",
        "/system_dlkm/",
        "/vendor_dlkm/",
        "/odm_dlkm/",
        "/apex/",
        "/mnt/vendor/mi_ext/",
        "/mi_ext/",
        "/my_",
        "/prism/",
        "/optics/",
        "/oem/",
        "product/",
        "system/",
        "vendor/",
    ];
    lower
        .split(':')
        .all(|dir| !dir.is_empty() && STOCK_PREFIXES.iter().any(|p| dir.starts_with(p)))
}

pub fn scan_mounts_text(mounts: &str) -> Vec<String> {
    let mut hits = Vec::new();
    let suspicious_tokens = [
        "magisk",
        "ksu",
        "apatch",
        "debug_ramdisk",
        "/data/adb",
        "/data/local",
        "worker/upper",
        "zygisk",
    ];
    let sensitive_targets = ["/system", "/vendor", "/product", "/system_ext", "/odm"];

    for line in mounts.lines() {
        let lower = line.to_ascii_lowercase();
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let src = parts[0];
        let target = parts[1];
        let fstype = parts[2];
        let opts = parts.get(3).copied().unwrap_or("");

        let token_hit = suspicious_tokens.iter().any(|t| lower.contains(t));
        let overlay_on_sys = fstype == "overlay"
            && sensitive_targets
                .iter()
                .any(|p| target == *p || target.starts_with(&format!("{p}/")))
            && !is_stock_oem_ro_overlay(src, opts);
        let tmpfs_on_bin = fstype == "tmpfs"
            && (target.starts_with("/system/bin") || target.starts_with("/system/xbin"));

        if token_hit || overlay_on_sys || tmpfs_on_bin {
            hits.push(format!("{fstype} {src} -> {target}"));
        }
    }
    hits
}

pub fn scan_cmdline_text(cmdline: &str) -> Vec<String> {
    let mut flags = Vec::new();
    for token in cmdline.split_whitespace() {
        if let Some((k, v)) = token.split_once('=') {
            match k {
                "androidboot.verifiedbootstate" if v != "green" => {
                    flags.push(format!("{k}={v}"));
                }
                "androidboot.flash.locked" if v != "1" => {
                    flags.push(format!("{k}={v}"));
                }
                "androidboot.vbmeta.device_state" if v != "locked" => {
                    flags.push(format!("{k}={v}"));
                }
                "androidboot.selinux" if v == "permissive" => {
                    flags.push(format!("{k}={v}"));
                }
                _ => {}
            }
        }
    }
    flags
}

/// Parse `/proc/bootconfig` lines formatted as `key = "value"` (Android 12+ / GKI 5.10+).
pub fn scan_bootconfig_text(bootconfig: &str) -> Vec<String> {
    let mut flags = Vec::new();
    for line in bootconfig.lines() {
        let Some((raw_k, raw_v)) = line.split_once('=') else {
            continue;
        };
        let k = raw_k.trim();
        let v = raw_v
            .trim()
            .trim_matches(|c| c == '"' || c == '\'')
            .trim();
        match k {
            "androidboot.verifiedbootstate" if !v.is_empty() && v != "green" => {
                flags.push(format!("{k}={v}"));
            }
            "androidboot.flash.locked" if !v.is_empty() && v != "1" => {
                flags.push(format!("{k}={v}"));
            }
            "androidboot.vbmeta.device_state" if !v.is_empty() && v != "locked" => {
                flags.push(format!("{k}={v}"));
            }
            "androidboot.selinux" if v == "permissive" => {
                flags.push(format!("{k}={v}"));
            }
            _ => {}
        }
    }
    flags
}

pub fn scan_props_quick(props: &BTreeMap<String, String>) -> Vec<String> {
    let expected = [
        ("ro.debuggable", "0"),
        ("ro.secure", "1"),
        ("ro.boot.verifiedbootstate", "green"),
        ("ro.boot.flash.locked", "1"),
        ("ro.boot.vbmeta.device_state", "locked"),
        ("service.adb.root", "0"),
    ];
    let mut bad = Vec::new();
    for (k, want) in expected {
        if let Some(val) = props.get(k) {
            if !val.is_empty() && val != want {
                bad.push(format!("{k}={val} (want {want})"));
            }
        }
    }
    bad
}

pub fn is_adbd_active(props: &BTreeMap<String, String>) -> Option<String> {
    if props.get("init.svc.adbd").map(String::as_str) == Some("running") {
        return Some("init.svc.adbd=running".into());
    }
    if let Some(usb) = props.get("sys.usb.state") {
        if usb.split(',').any(|tok| tok.trim() == "adb") {
            return Some(format!("sys.usb.state={usb}"));
        }
    }
    None
}

pub fn scan_tmp_artifact_names<I, S>(names: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    const EXACT: &[&str] = &["su", "ksud", "busybox", "strace", "gdbserver"];
    const PREFIXES: &[&str] = &["magisk", "frida", "ksud", "rezygisk", "zygisk"];
    let mut hits = Vec::new();
    for raw in names {
        let name = raw.as_ref();
        let lower = name.to_ascii_lowercase();
        if EXACT.iter().any(|e| lower == *e) || PREFIXES.iter().any(|p| lower.starts_with(p)) {
            hits.push(name.to_string());
        }
    }
    hits.sort();
    hits
}

pub fn detect_susfs(kernel: &str) -> Option<String> {
    if kernel.to_ascii_lowercase().contains("susfs") {
        return Some(format!("kernel={kernel}"));
    }
    let markers = [
        "/data/adb/ksu/bin/ksu_susfs",
        "/data/adb/modules/susfs4ksu",
        "/data/adb/susfs4ksu",
    ];
    for m in markers {
        if Path::new(m).exists() {
            return Some(format!("marker={m}"));
        }
    }
    None
}

pub fn detect_zygisk_implementations(modules_dir: &Path) -> Vec<String> {
    const ZYGISK_IMPLS: &[&str] = &["rezygisk", "zygisksu", "zygisk_next", "neozygisk"];
    let mut active = Vec::new();
    let Ok(entries) = fs::read_dir(modules_dir) else {
        return active;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() {
            continue;
        }
        let path = entry.path();
        if path.join("disable").exists() || path.join("remove").exists() {
            continue;
        }
        let Some(id) = entry.file_name().to_str().map(ToOwned::to_owned) else {
            continue;
        };
        let lower = id.to_ascii_lowercase();
        if ZYGISK_IMPLS.iter().any(|z| lower == *z) {
            active.push(id);
        }
    }
    active.sort();
    active
}

/// Detect active Play Integrity / PIF module implementations (passive, read-only).
pub fn detect_pif_implementations(modules_dir: &Path) -> Vec<String> {
    const PIF_IMPLS: &[&str] = &[
        "playintegrityfix",
        "playintegrityfork",
        "playintegritynext",
        "pif_inject",
        "autopif2",
        "pif",
    ];
    let mut active = Vec::new();
    let Ok(entries) = fs::read_dir(modules_dir) else {
        return active;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() {
            continue;
        }
        let path = entry.path();
        if path.join("disable").exists() || path.join("remove").exists() {
            continue;
        }
        let Some(id) = entry.file_name().to_str().map(ToOwned::to_owned) else {
            continue;
        };
        let lower = id.to_ascii_lowercase();
        if PIF_IMPLS.iter().any(|p| lower == *p) {
            active.push(id);
        }
    }
    active.sort();
    active
}

const UNPRIV_PROBE_SCRIPT: &str = "\
if [ -e /system/bin/su ]; then
  if [ /system/bin/su -ef /system/bin/sh ]; then
    echo su=ksu_virtual
  else
    echo su=exposed
  fi
else
  echo su=hidden
fi
if ls /data/adb >/dev/null 2>&1; then echo data_adb=exposed; else echo data_adb=blocked; fi
if CMD=$(cat /proc/cmdline 2>/dev/null); then
  printf 'cmdline_raw=%s\\n' \"$CMD\"
else
  echo cmdline=blocked
fi
if BC=$(cat /proc/bootconfig 2>/dev/null); then
  echo bootconfig_begin
  printf '%s\\n' \"$BC\"
  echo bootconfig_end
elif [ -e /proc/bootconfig ]; then
  echo bootconfig=blocked
else
  echo bootconfig=absent
fi
if [ -n \"$(dmesg 2>/dev/null | head -c 64)\" ]; then echo dmesg=exposed; else echo dmesg=blocked; fi";

pub fn parse_unpriv_probe_output(raw: &str, in_ksu_root: bool) -> (Vec<String>, Vec<String>) {
    let mut summary = Vec::new();
    let mut leaks = Vec::new();
    let mut in_bootconfig = false;
    let mut bc_lines: Vec<&str> = Vec::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed == "bootconfig_begin" {
            in_bootconfig = true;
            bc_lines.clear();
            continue;
        }
        if trimmed == "bootconfig_end" {
            in_bootconfig = false;
            let bc_text = bc_lines.join("\n");
            let state = if scan_bootconfig_text(&bc_text).is_empty() {
                "clean"
            } else {
                "exposed"
            };
            summary.push(format!("bootconfig={state}"));
            if state == "exposed" {
                leaks.push("bootconfig=exposed".into());
            }
            continue;
        }
        if in_bootconfig {
            bc_lines.push(line);
            continue;
        }
        if let Some(cmd_raw) = trimmed.strip_prefix("cmdline_raw=") {
            let state = if scan_cmdline_text(cmd_raw).is_empty() {
                "clean"
            } else {
                "exposed"
            };
            summary.push(format!("cmdline={state}"));
            if state == "exposed" {
                leaks.push("cmdline=exposed".into());
            }
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        if !matches!(k, "su" | "data_adb" | "cmdline" | "bootconfig" | "dmesg") || v == "absent" {
            continue;
        }
        if k == "su" && v == "ksu_virtual" {
            if in_ksu_root {
                summary.push("su=ksu_virtual".into());
            } else {
                summary.push("su=exposed".into());
                leaks.push("su=exposed".into());
            }
            continue;
        }
        summary.push(format!("{k}={v}"));
        if v == "exposed" {
            leaks.push(format!("{k}=exposed"));
        }
    }
    (summary, leaks)
}

extern "C" {
    fn setgroups(size: usize, list: *const u32) -> i32;
    fn setgid(gid: u32) -> i32;
    fn setuid(uid: u32) -> i32;
}

fn run_empirical_unpriv_probe(in_ksu_root: bool) -> Option<(Vec<String>, Vec<String>)> {
    // Only spawn uid=65534 probe when running as root (uid=0) on Android (/system/bin/sh).
    let my_uid = fs::metadata("/proc/self").ok().map(|m| m.uid())?;
    if my_uid != 0 || !Path::new("/system/bin/sh").exists() {
        return None;
    }
    let mut cmd = Command::new("/system/bin/sh");
    cmd.env_clear()
        .env("PATH", "/system/bin:/vendor/bin")
        .args(["-c", UNPRIV_PROBE_SCRIPT]);
    // Drop supplementary groups, gid, then uid in strict POSIX order before execve.
    unsafe {
        cmd.pre_exec(|| {
            if setgroups(0, std::ptr::null()) != 0
                || setgid(65534) != 0
                || setuid(65534) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let parsed = parse_unpriv_probe_output(&text, in_ksu_root);
    if parsed.0.is_empty() {
        None
    } else {
        Some(parsed)
    }
}

pub fn run_audit(modules_dir: &Path) -> AuditReport {
    let mut findings = Vec::new();
    let kernel = read_trimmed("/proc/sys/kernel/osrelease")
        .or_else(|| {
            run_cmd("uname", &["-r"])
                .ok()
                .filter(|(c, out, _)| *c == 0 && !out.trim().is_empty())
                .map(|(_, out, _)| out.trim().to_string())
        })
        .unwrap_or_else(|| "unknown".into());

    let selinux_ctx = read_trimmed("/proc/self/attr/current").unwrap_or_else(|| "unknown".into());
    let in_ksu_root = selinux_ctx.contains("u:r:ksu:") || selinux_ctx.contains("u:r:magisk:");

    let susfs = detect_susfs(&kernel);
    if let Some(ref info) = susfs {
        findings.push(Finding {
            id: "susfs_detected".into(),
            category: "kernel".into(),
            severity: Severity::Pass,
            title: "SUSFS kernel layer detected".into(),
            detail: info.clone(),
            hint: "Kernel-level SUSFS assists hiding mounts/maps from non-root apps.".into(),
        });
    }

    // 1. Mount surface check
    match fs::read_to_string("/proc/mounts") {
        Ok(mounts) => {
            let hits = scan_mounts_text(&mounts);
            if hits.is_empty() {
                findings.push(Finding {
                    id: "mounts_clean".into(),
                    category: "mounts".into(),
                    severity: Severity::Pass,
                    title: "Mount table looks clean".into(),
                    detail: "No suspicious overlay/root mount signatures in /proc/mounts".into(),
                    hint: "Keep KSU umount-by-default enabled for non-root apps.".into(),
                });
            } else {
                let sev = if susfs.is_some() {
                    Severity::Low
                } else if hits.len() >= 4 {
                    Severity::High
                } else {
                    Severity::Medium
                };
                let preview = hits.iter().take(5).cloned().collect::<Vec<_>>().join("; ");
                let hint = if susfs.is_some() {
                    "Visible in root namespace; verify SUSFS mount-hide covers non-root apps and minimize overlays via `flyksu overlay list`."
                } else {
                    "Use `flyksu overlay list` to inspect noisy modules and enable skip_mount where unneeded."
                };
                findings.push(Finding {
                    id: if susfs.is_some() {
                        "mounts_exposed_susfs".into()
                    } else {
                        "mounts_exposed".into()
                    },
                    category: "mounts".into(),
                    severity: sev,
                    title: format!("{} mount overlay entries observed", hits.len()),
                    detail: preview,
                    hint: hint.into(),
                });
            }
        }
        Err(e) => {
            findings.push(Finding {
                id: "mounts_unreadable".into(),
                category: "mounts".into(),
                severity: Severity::Low,
                title: "Unable to inspect /proc/mounts".into(),
                detail: e.to_string(),
                hint: "Run as root via KernelSU shell or WebUI.".into(),
            });
        }
    }

    // 2. SELinux enforce & context check
    match read_trimmed("/sys/fs/selinux/enforce") {
        Some(v) if v == "1" => {
            findings.push(Finding {
                id: "selinux_enforcing".into(),
                category: "selinux".into(),
                severity: Severity::Pass,
                title: "SELinux is Enforcing".into(),
                detail: format!("context={selinux_ctx}"),
                hint: "Maintain Enforcing mode; avoid global setenforce 0.".into(),
            });
        }
        Some(v) => {
            findings.push(Finding {
                id: "selinux_permissive".into(),
                category: "selinux".into(),
                severity: Severity::Critical,
                title: "SELinux is Permissive".into(),
                detail: format!("/sys/fs/selinux/enforce={v}"),
                hint: "Switch SELinux back to Enforcing and fix module sepolicy rules instead.".into(),
            });
        }
        None => {
            findings.push(Finding {
                id: "selinux_hidden".into(),
                category: "selinux".into(),
                severity: Severity::Pass,
                title: "SELinux enforce node restricted".into(),
                detail: "/sys/fs/selinux/enforce unreadable in current context".into(),
                hint: "Expected for unprivileged processes; run as root for full check.".into(),
            });
        }
    }

    // 3. Filesystem root binary / path traces (context-aware for KernelSU virtual /system/bin/su)
    let su_paths = [
        "/su",
        "/sbin/su",
        "/system/bin/su",
        "/system/xbin/su",
        "/vendor/bin/su",
        "/data/local/tmp/ksud",
        "/dev/.magisk",
    ];
    let found_paths: Vec<String> = su_paths
        .iter()
        .filter(|p| Path::new(p).exists())
        .map(|s| (*s).to_string())
        .collect();
    if found_paths.is_empty() {
        findings.push(Finding {
            id: "fs_su_clean".into(),
            category: "filesystem".into(),
            severity: Severity::Pass,
            title: "No standard su/root path traces found".into(),
            detail: "Checked common /su, /sbin/su, /system/*/su, /dev/.magisk paths".into(),
            hint: "Keep KSU grant list minimal.".into(),
        });
    } else if in_ksu_root && found_paths.len() == 1 && found_paths[0] == "/system/bin/su" {
        findings.push(Finding {
            id: "fs_su_ksu_virtual".into(),
            category: "filesystem".into(),
            severity: Severity::Pass,
            title: "Only KernelSU virtual /system/bin/su visible in root context".into(),
            detail: format!("context={selinux_ctx}; non-root apps do not see virtual KSU su"),
            hint: "Keep KSU allowlist minimal so only trusted apps receive root.".into(),
        });
    } else {
        findings.push(Finding {
            id: "fs_su_exposed".into(),
            category: "filesystem".into(),
            severity: Severity::High,
            title: format!("{} visible root path trace(s)", found_paths.len()),
            detail: found_paths.join(", "),
            hint: "Remove stray binaries in /data/local/tmp and avoid legacy su symlinks.".into(),
        });
    }

    // 4. /data/adb permissions check
    if let Ok(meta) = fs::metadata("/data/adb") {
        let mode = meta.mode() & 0o777;
        if mode & 0o007 != 0 {
            findings.push(Finding {
                id: "data_adb_world".into(),
                category: "filesystem".into(),
                severity: Severity::High,
                title: "/data/adb is world-accessible".into(),
                detail: format!("mode=0{:o}", mode),
                hint: "Restrict /data/adb to chmod 0700.".into(),
            });
        } else {
            findings.push(Finding {
                id: "data_adb_perms".into(),
                category: "filesystem".into(),
                severity: Severity::Pass,
                title: "/data/adb permissions restricted".into(),
                detail: format!("mode=0{:o}", mode),
                hint: "Mode 0700 prevents unprivileged traversal.".into(),
            });
        }
    }

    // 5. Environment variable leak check (context-aware for root shell PATH)
    let mut env_leaks = Vec::new();
    let mut has_ld_preload = false;
    for key in ["LD_PRELOAD", "MAGISKTMP", "KSU", "KSU_VER", "KSU_KERNEL_VER_CODE"] {
        if let Ok(v) = env::var(key) {
            if !v.is_empty() {
                if key == "LD_PRELOAD" {
                    has_ld_preload = true;
                }
                env_leaks.push(format!("{key}={v}"));
            }
        }
    }
    if let Ok(path) = env::var("PATH") {
        if path.contains("/data/adb") || path.contains("magisk") {
            env_leaks.push("PATH contains /data/adb or magisk".into());
        }
    }
    if env_leaks.is_empty() {
        findings.push(Finding {
            id: "env_clean".into(),
            category: "environment".into(),
            severity: Severity::Pass,
            title: "Environment variables clean".into(),
            detail: "No root/injection env markers exported".into(),
            hint: "Avoid exporting LD_PRELOAD or /data/adb in global init scripts.".into(),
        });
    } else if in_ksu_root && !has_ld_preload {
        findings.push(Finding {
            id: "env_ksu_root".into(),
            category: "environment".into(),
            severity: Severity::Pass,
            title: "Root shell environment markers normal for KSU shell".into(),
            detail: env_leaks.join("; "),
            hint: "Expected inside root shell; no LD_PRELOAD detected.".into(),
        });
    } else {
        findings.push(Finding {
            id: "env_leaked".into(),
            category: "environment".into(),
            severity: if has_ld_preload { Severity::High } else { Severity::Low },
            title: format!("{} environment marker(s) present", env_leaks.len()),
            detail: env_leaks.join("; "),
            hint: "Avoid exporting LD_PRELOAD or /data/adb in global init scripts.".into(),
        });
    }

    // 6. Boot & security properties + leaked recovery/debug fingerprint check
    let props = load_all_props();
    let prop_issues = scan_props_quick(&props);
    if prop_issues.is_empty() {
        findings.push(Finding {
            id: "props_security_ok".into(),
            category: "props".into(),
            severity: Severity::Pass,
            title: "Core security/boot properties look consistent".into(),
            detail: format!("Checked {} total props", props.len()),
            hint: "Run `flyksu props check` for full cross-partition alignment.".into(),
        });
    } else {
        findings.push(Finding {
            id: "props_security_mismatch".into(),
            category: "props".into(),
            severity: Severity::High,
            title: format!("{} boot/security prop anomaly(ies)", prop_issues.len()),
            detail: prop_issues.join("; "),
            hint: "Run `flyksu props check` and `flyksu props sync --apply` to align.".into(),
        });
    }

    let leaked_fps = find_leaked_fingerprints(&props);
    if leaked_fps.is_empty() {
        findings.push(Finding {
            id: "props_fp_clean".into(),
            category: "props".into(),
            severity: Severity::Pass,
            title: "Partition fingerprints free of recovery/debug tags".into(),
            detail: "No twrp/eng/userdebug/test-keys markers in partition fingerprints".into(),
            hint: "Keep bootimage/system fingerprints aligned to release-keys.".into(),
        });
    } else {
        findings.push(Finding {
            id: "props_fp_leaked".into(),
            category: "props".into(),
            severity: Severity::High,
            title: format!("{} partition fingerprint(s) expose recovery/debug tags", leaked_fps.len()),
            detail: leaked_fps.join("; "),
            hint: "Run `flyksu props sync --apply` (safe mode) to align leaked fingerprints without altering stock OEM props.".into(),
        });
    }

    if let Some(adb_detail) = is_adbd_active(&props) {
        findings.push(Finding {
            id: "adb_active".into(),
            category: "props".into(),
            severity: Severity::Low,
            title: "USB Debugging (adbd) is active".into(),
            detail: adb_detail,
            hint: "Disable USB Debugging in Developer Options when not actively debugging.".into(),
        });
    } else if !props.is_empty() {
        findings.push(Finding {
            id: "adb_inactive".into(),
            category: "props".into(),
            severity: Severity::Pass,
            title: "USB Debugging (adbd) is off".into(),
            detail: "init.svc.adbd is stopped".into(),
            hint: "Keep USB Debugging disabled during daily use.".into(),
        });
    }

    // 7. Kernel hardening & cmdline check (permission-aware for 0440 /proc/cmdline)
    if let Some(cmdline) = read_trimmed("/proc/cmdline") {
        let bad_cmd = scan_cmdline_text(&cmdline);
        if !bad_cmd.is_empty() {
            let cmd_mode = fs::metadata("/proc/cmdline")
                .map(|m| m.mode() & 0o777)
                .unwrap_or(0o444);
            let world_readable = (cmd_mode & 0o004) != 0;
            if !world_readable {
                findings.push(Finding {
                    id: "cmdline_restricted".into(),
                    category: "kernel".into(),
                    severity: Severity::Pass,
                    title: "/proc/cmdline is restricted from non-root apps".into(),
                    detail: format!("mode=0{:o}; root sees {}", cmd_mode, bad_cmd.join(", ")),
                    hint: "Non-root apps cannot read /proc/cmdline directly.".into(),
                });
            } else if susfs.is_some() {
                findings.push(Finding {
                    id: "cmdline_unlocked_susfs".into(),
                    category: "kernel".into(),
                    severity: Severity::Low,
                    title: "Bootloader state visible to root in /proc/cmdline".into(),
                    detail: format!("mode=0{:o}; {}", cmd_mode, bad_cmd.join(", ")),
                    hint: "Verify SUSFS cmdline spoof masks verifiedbootstate for non-root apps.".into(),
                });
            } else {
                findings.push(Finding {
                    id: "cmdline_unlocked".into(),
                    category: "kernel".into(),
                    severity: Severity::Medium,
                    title: "Bootloader/verifiedboot state visible in /proc/cmdline".into(),
                    detail: format!("mode=0{:o}; {}", cmd_mode, bad_cmd.join(", ")),
                    hint: "Restrict /proc/cmdline permissions or spoof via SUSFS/KSU patch.".into(),
                });
            }
        }
    }
    // 7b. Android 12+ / GKI 5.10+ /proc/bootconfig check (permission-aware)
    if let Some(bootconfig) = read_trimmed("/proc/bootconfig") {
        let bad_bc = scan_bootconfig_text(&bootconfig);
        if !bad_bc.is_empty() {
            let bc_mode = fs::metadata("/proc/bootconfig")
                .map(|m| m.mode() & 0o777)
                .unwrap_or(0o444);
            let world_readable = (bc_mode & 0o004) != 0;
            if !world_readable {
                findings.push(Finding {
                    id: "bootconfig_restricted".into(),
                    category: "kernel".into(),
                    severity: Severity::Pass,
                    title: "/proc/bootconfig is restricted from non-root apps".into(),
                    detail: format!("mode=0{:o}; root sees {}", bc_mode, bad_bc.join(", ")),
                    hint: "Non-root apps cannot read /proc/bootconfig directly.".into(),
                });
            } else if susfs.is_some() {
                findings.push(Finding {
                    id: "bootconfig_unlocked_susfs".into(),
                    category: "kernel".into(),
                    severity: Severity::Low,
                    title: "Bootloader state visible to root in /proc/bootconfig".into(),
                    detail: format!("mode=0{:o}; {}", bc_mode, bad_bc.join(", ")),
                    hint: "Verify SUSFS bootconfig spoof masks verifiedbootstate for non-root apps.".into(),
                });
            } else {
                findings.push(Finding {
                    id: "bootconfig_unlocked".into(),
                    category: "kernel".into(),
                    severity: Severity::Medium,
                    title: "Bootloader/verifiedboot state visible in /proc/bootconfig".into(),
                    detail: format!("mode=0{:o}; {}", bc_mode, bad_bc.join(", ")),
                    hint: "Restrict /proc/bootconfig permissions or spoof via SUSFS/KSU patch.".into(),
                });
            }
        }
    }

    if let Some(kptr) = read_trimmed("/proc/sys/kernel/kptr_restrict") {
        if kptr == "0" {
            findings.push(Finding {
                id: "kptr_exposed".into(),
                category: "kernel".into(),
                severity: Severity::Low,
                title: "kernel.kptr_restrict is 0".into(),
                detail: "Kernel symbol addresses may be visible in /proc/kallsyms".into(),
                hint: "Set kernel.kptr_restrict=2 for stronger kernel surface hygiene.".into(),
            });
        }
    }
    if let Some(dmesg_r) = read_trimmed("/proc/sys/kernel/dmesg_restrict") {
        if dmesg_r == "0" {
            findings.push(Finding {
                id: "dmesg_unrestricted".into(),
                category: "kernel".into(),
                severity: Severity::Low,
                title: "kernel.dmesg_restrict is 0".into(),
                detail: "Non-root processes may be able to read kernel log buffer".into(),
                hint: "Set kernel.dmesg_restrict=1 to block unprivileged dmesg reads.".into(),
            });
        } else {
            findings.push(Finding {
                id: "dmesg_restricted".into(),
                category: "kernel".into(),
                severity: Severity::Pass,
                title: "kernel.dmesg_restrict is enabled".into(),
                detail: format!("dmesg_restrict={dmesg_r}"),
                hint: "Unprivileged apps cannot read kernel ring buffer logs.".into(),
            });
        }
    }
    if let (Some(trace_root), _) = probe_tracefs() {
        if read_trimmed(trace_root.join("tracing_on")).as_deref() == Some("1") {
            findings.push(Finding {
                id: "tracefs_active".into(),
                category: "kernel".into(),
                severity: Severity::Low,
                title: "Kernel tracefs recording is active".into(),
                detail: format!("{}/tracing_on=1", trace_root.display()),
                hint: "Disable tracing_on=0 when not debugging to avoid trace leaks and battery drain.".into(),
            });
        }
    }

    // 8. Stray root/debug artifact scan in /data/local/tmp
    if let Ok(entries) = fs::read_dir("/data/local/tmp") {
        let names: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(ToOwned::to_owned))
            .collect();
        let hits = scan_tmp_artifact_names(names);
        if hits.is_empty() {
            findings.push(Finding {
                id: "tmp_artifacts_clean".into(),
                category: "filesystem".into(),
                severity: Severity::Pass,
                title: "/data/local/tmp free of stray root/debug binaries".into(),
                detail: "Checked for su, ksud, magisk*, frida*, strace, gdbserver".into(),
                hint: "Keep /data/local/tmp clean after debugging.".into(),
            });
        } else {
            let preview = hits.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
            findings.push(Finding {
                id: "tmp_artifacts_found".into(),
                category: "filesystem".into(),
                severity: Severity::Medium,
                title: format!("{} stray root/debug artifact(s) in /data/local/tmp", hits.len()),
                detail: preview,
                hint: "Remove leftover binaries from /data/local/tmp when no longer needed.".into(),
            });
        }
    }

    // 9. Duplicate Zygisk implementation conflict check (passive)
    let zygisks = detect_zygisk_implementations(modules_dir);
    if zygisks.len() == 1 {
        findings.push(Finding {
            id: "zygisk_single".into(),
            category: "mounts".into(),
            severity: Severity::Pass,
            title: "Single Zygisk implementation active".into(),
            detail: format!("active={}", zygisks[0]),
            hint: "Keep only one Zygisk implementation enabled and restrict LSPosed scope.".into(),
        });
    } else if zygisks.len() > 1 {
        findings.push(Finding {
            id: "zygisk_conflict".into(),
            category: "mounts".into(),
            severity: Severity::High,
            title: format!("{} Zygisk implementations active simultaneously", zygisks.len()),
            detail: zygisks.join(", "),
            hint: "Disable duplicate Zygisk modules so only one implementation runs at a time.".into(),
        });
    }

    // 9b. Duplicate Play Integrity / PIF implementation conflict check (passive)
    let pifs = detect_pif_implementations(modules_dir);
    if pifs.len() == 1 {
        findings.push(Finding {
            id: "pif_single".into(),
            category: "props".into(),
            severity: Severity::Pass,
            title: "Single Play Integrity module active".into(),
            detail: format!("active={}", pifs[0]),
            hint: "Keep only one Play Integrity module active to avoid conflicting hooks/props.".into(),
        });
    } else if pifs.len() > 1 {
        findings.push(Finding {
            id: "pif_conflict".into(),
            category: "props".into(),
            severity: Severity::High,
            title: format!("{} Play Integrity modules active simultaneously", pifs.len()),
            detail: pifs.join(", "),
            hint: "Disable duplicate Play Integrity modules so only one implementation runs at a time.".into(),
        });
    }

    // 10. Empirical unprivileged (uid=65534) visibility probe
    if let Some((summary, leaks)) = run_empirical_unpriv_probe(in_ksu_root) {
        if leaks.is_empty() {
            findings.push(Finding {
                id: "unpriv_probe_clean".into(),
                category: "kernel".into(),
                severity: Severity::Pass,
                title: "Empirical non-root probe (uid=65534) verified clean".into(),
                detail: summary.join(", "),
                hint: "Confirmed directly from an unprivileged process with capabilities dropped.".into(),
            });
        } else {
            findings.push(Finding {
                id: "unpriv_probe_leaked".into(),
                category: "kernel".into(),
                severity: Severity::High,
                title: format!(
                    "{} leak(s) visible to unprivileged probe (uid=65534)",
                    leaks.len()
                ),
                detail: summary.join(", "),
                hint: "Run `flyksu harden --apply` and verify KSU/SUSFS hiding for unprivileged UIDs.".into(),
            });
        }
    }

    AuditReport::from_findings(kernel, findings)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditDiff {
    pub saved_at: u64,
    pub baseline_score: u32,
    pub baseline_grade: String,
    pub score_delta: i64,
    pub new_issues: Vec<String>,
    pub resolved_issues: Vec<String>,
}

fn non_pass_ids(report: &AuditReport) -> BTreeSet<String> {
    report
        .findings
        .iter()
        .filter(|f| f.severity != Severity::Pass)
        .map(|f| f.id.clone())
        .collect()
}

pub fn save_audit_baseline(state_dir: &Path, report: &AuditReport) -> Result<(), String> {
    let ids: Vec<String> = non_pass_ids(report).into_iter().collect();
    let mut kv = BTreeMap::new();
    kv.insert("saved_at".into(), report.timestamp.to_string());
    kv.insert("score".into(), report.score.to_string());
    kv.insert("grade".into(), report.grade.to_string());
    kv.insert("issues".into(), ids.join(","));
    write_kv_file(&state_dir.join("audit_baseline.state"), &kv)
}

pub fn diff_audit_baseline(state_dir: &Path, report: &AuditReport) -> Option<AuditDiff> {
    let kv = parse_kv_file(&state_dir.join("audit_baseline.state"));
    let base_score: u32 = kv.get("score")?.parse().ok()?;
    let saved_at: u64 = kv.get("saved_at").and_then(|s| s.parse().ok()).unwrap_or(0);
    let baseline_grade = kv.get("grade").cloned().unwrap_or_else(|| "?".into());
    let base_ids: BTreeSet<String> = kv
        .get("issues")
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let curr_ids = non_pass_ids(report);

    let new_issues: Vec<String> = curr_ids.difference(&base_ids).cloned().collect();
    let resolved_issues: Vec<String> = base_ids.difference(&curr_ids).cloned().collect();
    let score_delta = report.score as i64 - base_score as i64;

    Some(AuditDiff {
        saved_at,
        baseline_score: base_score,
        baseline_grade,
        score_delta,
        new_issues,
        resolved_issues,
    })
}

fn baseline_to_json(diff: Option<&AuditDiff>, baseline_saved: bool) -> JsonVal {
    match diff {
        Some(d) => JsonVal::obj()
            .bool("has_baseline", true)
            .bool("baseline_saved", baseline_saved)
            .uint("saved_at", d.saved_at)
            .uint("score", d.baseline_score as u64)
            .str("grade", &d.baseline_grade)
            .int("score_delta", d.score_delta)
            .field("new_issues", JsonArr::from_strings(&d.new_issues))
            .field("resolved_issues", JsonArr::from_strings(&d.resolved_issues))
            .build(),
        None => JsonVal::obj()
            .bool("has_baseline", false)
            .bool("baseline_saved", baseline_saved)
            .build(),
    }
}

pub fn handle_audit(cfg: &RuntimeConfig, args: &[String]) -> Result<(), String> {
    let mut save_baseline = false;
    for a in args {
        match a.as_str() {
            "--save-baseline" => save_baseline = true,
            other => return Err(format!("unknown audit flag '{other}' (expected --save-baseline)")),
        }
    }

    let report = run_audit(&cfg.modules_dir);
    let mut saved_now = false;
    if save_baseline && !cfg.dry_run {
        save_audit_baseline(&cfg.state_dir, &report)?;
        saved_now = true;
    }
    let diff = diff_audit_baseline(&cfg.state_dir, &report);

    if cfg.json {
        let mut arr = JsonArr::new();
        for f in &report.findings {
            arr.push(
                JsonVal::obj()
                    .str("id", &f.id)
                    .str("category", &f.category)
                    .str("severity", f.severity.as_str())
                    .str("title", &f.title)
                    .str("detail", &f.detail)
                    .str("hint", &f.hint)
                    .build(),
            );
        }
        let issues = report
            .findings
            .iter()
            .filter(|f| f.severity != Severity::Pass)
            .count() as u64;
        let out = JsonVal::obj()
            .uint("timestamp", report.timestamp)
            .str("kernel", &report.kernel)
            .uint("score", report.score as u64)
            .str("grade", report.grade)
            .uint("issues", issues)
            .field("baseline", baseline_to_json(diff.as_ref(), saved_now))
            .field("findings", arr.build())
            .build();
        println!("{}", out.to_json_string());
        return Ok(());
    }
    println!(
        "FlyKSU Audit | Score: {}/100 (Grade {}) | Kernel: {}",
        report.score, report.grade, report.kernel
    );
    if let Some(ref d) = diff {
        let sign = if d.score_delta >= 0 { "+" } else { "" };
        println!(
            "Baseline: {}/100 ({}) | Delta: {}{} | +NEW: {} | -FIXED: {}",
            d.baseline_score,
            d.baseline_grade,
            sign,
            d.score_delta,
            if d.new_issues.is_empty() {
                "none".into()
            } else {
                d.new_issues.join(", ")
            },
            if d.resolved_issues.is_empty() {
                "none".into()
            } else {
                d.resolved_issues.join(", ")
            }
        );
    }
    if saved_now {
        println!("Saved current audit as baseline.");
    }
    println!("{}", "-".repeat(64));
    for f in &report.findings {
        println!("[{:8}] ({}) {}", f.severity.as_str(), f.category, f.title);
        println!("           detail: {}", f.detail);
        if f.severity != Severity::Pass {
            println!("           hint  : {}", f.hint);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_suspicious_mounts_and_ignores_stock_oem_ro_overlays() {
        let sample = "\
/dev/block/dm-0 / ext4 ro 0 0\n\
overlay /product/overlay overlay ro,seclabel,relatime,lowerdir=/mnt/vendor/mi_ext/product/overlay/:/product/overlay 0 0\n\
overlay /system/app overlay ro,seclabel,lowerdir=/mnt/vendor/mi_ext/system/app/:/product/pangu/system/app/:/system/app 0 0\n\
KSU /system/bin overlay ro,lowerdir=/data/adb/modules/x/system/bin:/system/bin 0 0\n\
overlay /vendor/etc overlay ro,lowerdir=/data/sneaky:/vendor/etc 0 0\n\
overlay /vendor/lib overlay rw,lowerdir=/vendor/lib,upperdir=/mnt/u,workdir=/mnt/w 0 0\n\
tmpfs /dev tmpfs rw 0 0\n\
overlay /vendor overlay ro 0 0\n";
        let hits = scan_mounts_text(sample);
        assert_eq!(hits.len(), 4, "hits={hits:?}");
        assert!(hits[0].contains("KSU"));
        assert!(hits[1].contains("/vendor/etc"));
        assert!(hits[2].contains("/vendor/lib"));
        assert!(hits[3].contains("-> /vendor"));
    }

    #[test]
    fn detects_cmdline_and_prop_anomalies() {
        let cmd = "console=tty0 androidboot.verifiedbootstate=orange androidboot.flash.locked=0";
        let c = scan_cmdline_text(cmd);
        assert_eq!(c.len(), 2);

        let mut props = BTreeMap::new();
        props.insert("ro.debuggable".into(), "1".into());
        props.insert("ro.secure".into(), "1".into());
        let p = scan_props_quick(&props);
        assert_eq!(p.len(), 1);
        assert!(p[0].contains("ro.debuggable=1"));
    }

    #[test]
    fn computes_score_and_grade() {
        let findings = vec![
            Finding {
                id: "1".into(),
                category: "mounts".into(),
                severity: Severity::Pass,
                title: "ok".into(),
                detail: "ok".into(),
                hint: "".into(),
            },
            Finding {
                id: "2".into(),
                category: "props".into(),
                severity: Severity::High,
                title: "bad".into(),
                detail: "bad".into(),
                hint: "fix".into(),
            },
        ];
        let rep = AuditReport::from_findings("4.14.186".into(), findings);
        assert_eq!(rep.score, 82);
        assert_eq!(rep.grade, "B");
    }

    #[test]
    fn detects_stray_tmp_artifacts() {
        let hits = scan_tmp_artifact_names(["normal.log", "frida-server-16", "ksud", "my_note.txt"]);
        assert_eq!(hits, vec!["frida-server-16", "ksud"]);
    }

    #[test]
    fn detects_active_adbd() {
        let mut p = BTreeMap::new();
        assert!(is_adbd_active(&p).is_none());
        p.insert("sys.usb.state".into(), "mtp,adb".into());
        assert!(is_adbd_active(&p).is_some());
        p.clear();
        p.insert("init.svc.adbd".into(), "running".into());
        assert_eq!(is_adbd_active(&p).as_deref(), Some("init.svc.adbd=running"));
    }

    #[test]
    fn detects_bootconfig_anomalies() {
        let bc = "\
androidboot.verifiedbootstate = \"orange\"\n\
androidboot.flash.locked = \"0\"\n\
androidboot.vbmeta.device_state = \"locked\"\n";
        let hits = scan_bootconfig_text(bc);
        assert_eq!(
            hits,
            vec![
                "androidboot.verifiedbootstate=orange",
                "androidboot.flash.locked=0"
            ]
        );
    }

    #[test]
    fn detects_single_vs_duplicate_zygisk_implementations() {
        let tmp = std::env::temp_dir().join(format!("flyksu_zyg_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("rezygisk")).unwrap();
        fs::create_dir_all(tmp.join("zygisk_lsposed")).unwrap();
        fs::create_dir_all(tmp.join("hma_oss_zygisk")).unwrap();
        assert_eq!(detect_zygisk_implementations(&tmp), vec!["rezygisk"]);

        fs::create_dir_all(tmp.join("zygisksu")).unwrap();
        assert_eq!(
            detect_zygisk_implementations(&tmp),
            vec!["rezygisk", "zygisksu"]
        );

        fs::write(tmp.join("zygisksu").join("disable"), b"").unwrap();
        assert_eq!(detect_zygisk_implementations(&tmp), vec!["rezygisk"]);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn detects_single_vs_duplicate_pif_implementations() {
        let tmp = std::env::temp_dir().join(format!("flyksu_pif_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("playintegrityfix")).unwrap();
        fs::create_dir_all(tmp.join("tricky_store")).unwrap();
        assert_eq!(detect_pif_implementations(&tmp), vec!["playintegrityfix"]);

        fs::create_dir_all(tmp.join("playintegrityfork")).unwrap();
        assert_eq!(
            detect_pif_implementations(&tmp),
            vec!["playintegrityfix", "playintegrityfork"]
        );

        fs::write(tmp.join("playintegrityfork").join("disable"), b"").unwrap();
        assert_eq!(detect_pif_implementations(&tmp), vec!["playintegrityfix"]);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parses_unpriv_probe_results() {
        let clean = "su=ksu_virtual\ndata_adb=blocked\ncmdline_raw=console=tty0 androidboot.verifiedbootstate=green\nbootconfig=absent\ndmesg=blocked\n";
        let (sum, leaks) = parse_unpriv_probe_output(clean, true);
        assert_eq!(sum, vec!["su=ksu_virtual", "data_adb=blocked", "cmdline=clean", "dmesg=blocked"]);
        assert!(leaks.is_empty());

        let (_, leaks_non_ksu) = parse_unpriv_probe_output(clean, false);
        assert_eq!(leaks_non_ksu, vec!["su=exposed"]);

        let bad = "su=exposed\ndata_adb=blocked\ncmdline_raw=androidboot.verifiedbootstate=orange\nbootconfig_begin\nandroidboot.flash.locked = \"0\"\nbootconfig_end\ndmesg=exposed\n";
        let (_, leaks2) = parse_unpriv_probe_output(bad, true);
        assert_eq!(
            leaks2,
            vec!["su=exposed", "cmdline=exposed", "bootconfig=exposed", "dmesg=exposed"]
        );
    }

    #[test]
    fn tracks_audit_baseline_regressions_and_fixes() {
        let tmp = std::env::temp_dir().join(format!("flyksu_audit_diff_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let base_rep = AuditReport::from_findings(
            "4.14".into(),
            vec![
                Finding {
                    id: "props_fp_leaked".into(),
                    category: "props".into(),
                    severity: Severity::High,
                    title: "leaked".into(),
                    detail: "".into(),
                    hint: "".into(),
                },
                Finding {
                    id: "selinux_enforcing".into(),
                    category: "selinux".into(),
                    severity: Severity::Pass,
                    title: "ok".into(),
                    detail: "".into(),
                    hint: "".into(),
                },
            ],
        );
        save_audit_baseline(&tmp, &base_rep).unwrap();

        let next_rep = AuditReport::from_findings(
            "4.14".into(),
            vec![
                Finding {
                    id: "adb_active".into(),
                    category: "props".into(),
                    severity: Severity::Low,
                    title: "adb".into(),
                    detail: "".into(),
                    hint: "".into(),
                },
                Finding {
                    id: "selinux_enforcing".into(),
                    category: "selinux".into(),
                    severity: Severity::Pass,
                    title: "ok".into(),
                    detail: "".into(),
                    hint: "".into(),
                },
            ],
        );
        let diff = diff_audit_baseline(&tmp, &next_rep).unwrap();
        assert_eq!(diff.baseline_score, 82);
        assert_eq!(diff.score_delta, 14);
        assert_eq!(diff.new_issues, vec!["adb_active"]);
        assert_eq!(diff.resolved_issues, vec!["props_fp_leaked"]);
        let _ = fs::remove_dir_all(&tmp);
    }
}
