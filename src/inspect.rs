use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::Path;

use crate::audit::{is_stock_oem_ro_overlay, AuditReport, Finding, Severity};
use crate::json::{JsonArr, JsonVal};
use crate::sys::{now_unix, parse_kv_file, read_trimmed, write_kv_file, RuntimeConfig};

const MAX_APPS_LISTED: usize = 150;
const MAX_MAPS_LINES: usize = 50_000;

#[derive(Clone, Debug)]
pub struct RunningApp {
    pub pid: u32,
    pub uid: u32,
    pub package: String,
}

pub fn is_valid_target_arg(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
}

pub fn parse_status_uid_and_tracer(status_text: &str) -> (u32, u32) {
    let mut uid = 0u32;
    let mut tracer = 0u32;
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            if let Some(first) = rest.split_whitespace().next() {
                uid = first.parse().unwrap_or(0);
            }
        } else if let Some(rest) = line.strip_prefix("TracerPid:") {
            if let Some(first) = rest.split_whitespace().next() {
                tracer = first.parse().unwrap_or(0);
            }
        }
    }
    (uid, tracer)
}

/// Inspect `/proc/<pid>/mountinfo` for root/module/writable overlays visible inside target app's mnt ns.
pub fn scan_app_mountinfo(raw: &str) -> Vec<String> {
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
    let mut hits = Vec::new();

    for line in raw.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let lparts: Vec<&str> = left.split_whitespace().collect();
        let rparts: Vec<&str> = right.split_whitespace().collect();
        if lparts.len() < 6 || rparts.len() < 2 {
            continue;
        }
        let target = lparts[4];
        let fstype = rparts[0];
        let src = rparts[1];
        let super_opts = rparts.get(2).copied().unwrap_or("");
        let lower = line.to_ascii_lowercase();

        let token_hit = suspicious_tokens.iter().any(|t| lower.contains(t));
        let overlay_on_sys = fstype == "overlay"
            && sensitive_targets
                .iter()
                .any(|p| target == *p || target.starts_with(&format!("{p}/")))
            && !is_stock_oem_ro_overlay(src, super_opts);
        let tmpfs_on_bin = fstype == "tmpfs"
            && (target.starts_with("/system/bin") || target.starts_with("/system/xbin"));

        if token_hit || overlay_on_sys || tmpfs_on_bin {
            hits.push(format!("{fstype} {src} -> {target}"));
        }
    }
    hits
}

/// Inspect `/proc/<pid>/maps` lines for root/hook/injection traces while ignoring standard ART JIT memfds.
pub fn scan_app_maps_line(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    const PATTERNS: &[&str] = &[
        "zygisk",
        "rezygisk",
        "lsposed",
        "edxposed",
        "liblspd",
        "frida",
        "magisk",
        "/data/adb",
        "shamiko",
        "libriru",
        "xposed",
    ];
    for pat in PATTERNS {
        if lower.contains(pat) {
            let path = line.split_whitespace().last().unwrap_or(pat);
            return Some(path.to_string());
        }
    }
    if lower.contains("memfd:")
        && lower.contains(" r-xp ")
        && !lower.contains("jit-cache")
        && !lower.contains("jit-zygote-cache")
    {
        let path = line.split_whitespace().last().unwrap_or("memfd:r-xp");
        return Some(path.to_string());
    }
    None
}

/// Classify detected `/proc/<pid>/maps` entries by their actual source so hints stay accurate.
pub fn classify_maps_hits(hits: &[String]) -> (&'static str, String, &'static str) {
    let n = hits.len();
    let has_frida = hits.iter().any(|h| h.to_ascii_lowercase().contains("frida"));
    if has_frida {
        return (
            "app_maps_frida",
            format!("{n} Frida/instrumentation map entry(ies) visible"),
            "Stop active Frida server/gadget sessions attached to this app.",
        );
    }
    let is_lsposed = |h: &str| {
        let l = h.to_ascii_lowercase();
        l.contains("lsposed")
            || l.contains("edxposed")
            || l.contains("liblspd")
            || l.contains("xposed")
    };
    if hits.iter().all(|h| is_lsposed(h)) {
        return (
            "app_maps_lsposed",
            format!("{n} LSPosed/Xposed map entry(ies) visible"),
            "Uncheck this app in LSPosed module scope unless you intentionally hook it.",
        );
    }
    let is_zygisk_mod = |h: &str| {
        let l = h.to_ascii_lowercase();
        !is_lsposed(h)
            && !l.contains("magisk")
            && !l.contains("shamiko")
            && !l.contains("libriru")
            && !l.contains("memfd:")
            && (l.contains("/zygisk/") || l.contains("zygisk"))
    };
    if hits.iter().all(|h| is_zygisk_mod(h)) {
        return (
            "app_maps_zygisk_mod",
            format!("{n} Zygisk module library(ies) loaded in process"),
            "Loaded by a Zygisk module (not LSPosed). Normal if intentional (e.g. Play Integrity/KeyMint); otherwise add app to denylist/umount or disable that module.",
        );
    }
    (
        "app_maps_leaked",
        format!("{n} suspicious memory map entry(ies) visible"),
        "Inspect the listed path(s), remove unintended module/hook injection, and check denylist/SUSFS.",
    )
}

/// Inspect NUL-separated `/proc/<pid>/environ` bytes for root/injection leak keys only (never dumps values/secrets).
pub fn scan_app_environ_bytes(raw: &[u8]) -> Vec<String> {
    let mut leaks = Vec::new();
    for entry in raw.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let s = String::from_utf8_lossy(entry);
        let Some((k, v)) = s.split_once('=') else {
            continue;
        };
        if matches!(
            k,
            "LD_PRELOAD" | "MAGISKTMP" | "KSU" | "KSU_VER" | "KSU_KERNEL_VER_CODE"
        ) && !v.is_empty()
        {
            leaks.push(k.to_string());
        } else if k == "PATH" && (v.contains("/data/adb") || v.contains("magisk")) {
            leaks.push("PATH(/data/adb)".into());
        }
    }
    leaks.sort();
    leaks.dedup();
    leaks
}

pub fn list_running_apps() -> Vec<RunningApp> {
    let mut apps = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return apps;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(ToOwned::to_owned) else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let proc_dir = entry.path();
        let Ok(cmd_bytes) = fs::read(proc_dir.join("cmdline")) else {
            continue;
        };
        let Some(first) = cmd_bytes.split(|&b| b == 0).next() else {
            continue;
        };
        let pkg = String::from_utf8_lossy(first).trim().to_string();
        if pkg.is_empty() || !pkg.contains('.') || pkg.starts_with('/') {
            continue;
        }
        let status = fs::read_to_string(proc_dir.join("status")).unwrap_or_default();
        let (uid, _) = parse_status_uid_and_tracer(&status);
        if uid < 10000 {
            continue;
        }
        apps.push(RunningApp {
            pid,
            uid,
            package: pkg,
        });
    }
    apps.sort_by(|a, b| a.package.cmp(&b.package).then_with(|| a.pid.cmp(&b.pid)));
    apps.truncate(MAX_APPS_LISTED);
    apps
}

fn resolve_target_pid(target: &str) -> Result<(u32, String), String> {
    if !is_valid_target_arg(target) {
        return Err(format!("invalid inspect target '{target}'"));
    }
    if let Ok(pid) = target.parse::<u32>() {
        let proc_dir = Path::new("/proc").join(pid.to_string());
        if !proc_dir.is_dir() {
            return Err(format!("process PID {pid} is not running"));
        }
        let cmd = fs::read(proc_dir.join("cmdline"))
            .ok()
            .and_then(|b| {
                b.split(|&x| x == 0)
                    .next()
                    .map(|s| String::from_utf8_lossy(s).trim().to_string())
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("pid:{pid}"));
        return Ok((pid, cmd));
    }

    let apps = list_running_apps();
    if let Some(exact) = apps.iter().find(|a| a.package == target) {
        return Ok((exact.pid, exact.package.clone()));
    }
    if let Some(prefix) = apps
        .iter()
        .find(|a| a.package.starts_with(&format!("{target}:")))
    {
        return Ok((prefix.pid, prefix.package.clone()));
    }
    Err(format!(
        "running app '{target}' not found (launch the app first, or pass a running PID)"
    ))
}

pub fn inspect_process(pid: u32, package: &str) -> Result<(u32, AuditReport), String> {
    let proc_dir = Path::new("/proc").join(pid.to_string());
    if !proc_dir.is_dir() {
        return Err(format!("process PID {pid} exited before inspection"));
    }

    let mut findings = Vec::new();
    let status_text = fs::read_to_string(proc_dir.join("status")).unwrap_or_default();
    let (uid, tracer_pid) = parse_status_uid_and_tracer(&status_text);

    // 1. Mount namespace view of the target app
    match fs::read_to_string(proc_dir.join("mountinfo")) {
        Ok(raw) => {
            let hits = scan_app_mountinfo(&raw);
            if hits.is_empty() {
                findings.push(Finding {
                    id: "app_mounts_clean".into(),
                    category: "mounts".into(),
                    severity: Severity::Pass,
                    title: "App mount namespace is clean".into(),
                    detail: "No root/module overlays visible in /proc/<pid>/mountinfo".into(),
                    hint: "KSU umount / SUSFS mount hiding is effective for this process.".into(),
                });
            } else {
                let preview = hits.iter().take(5).cloned().collect::<Vec<_>>().join("; ");
                findings.push(Finding {
                    id: "app_mounts_leaked".into(),
                    category: "mounts".into(),
                    severity: Severity::High,
                    title: format!("{} root/module mount(s) visible to app", hits.len()),
                    detail: preview,
                    hint: "Enable KSU Unmount by default for this app and verify SUSFS mount-hide.".into(),
                });
            }
        }
        Err(e) => {
            findings.push(Finding {
                id: "app_mounts_unreadable".into(),
                category: "mounts".into(),
                severity: Severity::Low,
                title: "Unable to read app mountinfo".into(),
                detail: e.to_string(),
                hint: "Run as root via KernelSU or ensure the target app is still running.".into(),
            });
        }
    }

    // 2. Memory maps scan (bounded streaming read)
    match File::open(proc_dir.join("maps")) {
        Ok(file) => {
            let reader = BufReader::new(file);
            let mut hits_set = BTreeSet::new();
            for line in reader.lines().take(MAX_MAPS_LINES).flatten() {
                if let Some(hit) = scan_app_maps_line(&line) {
                    hits_set.insert(hit);
                    if hits_set.len() >= 10 {
                        break;
                    }
                }
            }
            if hits_set.is_empty() {
                findings.push(Finding {
                    id: "app_maps_clean".into(),
                    category: "kernel".into(),
                    severity: Severity::Pass,
                    title: "App memory maps free of root/hook traces".into(),
                    detail: "No zygisk/lsposed/frida/magisk entries in /proc/<pid>/maps".into(),
                    hint: "Keep module scopes restricted away from sensitive apps.".into(),
                });
            } else {
                let hits: Vec<String> = hits_set.into_iter().collect();
                let (id, title, hint) = classify_maps_hits(&hits);
                findings.push(Finding {
                    id: id.into(),
                    category: "kernel".into(),
                    severity: Severity::High,
                    title,
                    detail: hits.iter().take(5).cloned().collect::<Vec<_>>().join(", "),
                    hint: hint.into(),
                });
            }
        }
        Err(_) => {}
    }

    // 3. Process environment leak check (keys only, never values)
    if let Ok(env_bytes) = fs::read(proc_dir.join("environ")) {
        let leaks = scan_app_environ_bytes(&env_bytes);
        if leaks.is_empty() {
            findings.push(Finding {
                id: "app_env_clean".into(),
                category: "environment".into(),
                severity: Severity::Pass,
                title: "App environment variables clean".into(),
                detail: "No LD_PRELOAD, KSU, or /data/adb PATH markers".into(),
                hint: "Environment isolation is clean.".into(),
            });
        } else {
            findings.push(Finding {
                id: "app_env_leaked".into(),
                category: "environment".into(),
                severity: Severity::High,
                title: format!("{} root/injection env marker(s) in app", leaks.len()),
                detail: leaks.join(", "),
                hint: "Remove global LD_PRELOAD or /data/adb PATH exports.".into(),
            });
        }
    }

    // 4. TracerPid check
    if tracer_pid == 0 {
        findings.push(Finding {
            id: "app_tracer_clean".into(),
            category: "kernel".into(),
            severity: Severity::Pass,
            title: "No ptrace debugger attached to app".into(),
            detail: "TracerPid=0".into(),
            hint: "Process is not being traced.".into(),
        });
    } else {
        findings.push(Finding {
            id: "app_tracer_attached".into(),
            category: "kernel".into(),
            severity: Severity::Medium,
            title: "Debugger/ptrace attached to app".into(),
            detail: format!("TracerPid={tracer_pid}"),
            hint: "Stop active debugging/strace/frida sessions on this app.".into(),
        });
    }

    // 5. SELinux context check
    let ctx = read_trimmed(proc_dir.join("attr/current")).unwrap_or_else(|| "unknown".into());
    if ctx.contains("u:r:ksu:") || ctx.contains("u:r:su:") || ctx.contains("u:r:magisk:") {
        findings.push(Finding {
            id: "app_ctx_root".into(),
            category: "selinux".into(),
            severity: Severity::High,
            title: "App is running in a root SELinux domain".into(),
            detail: format!("context={ctx} uid={uid}"),
            hint: "Revoke root access for this app in KernelSU Manager if not required.".into(),
        });
    } else {
        findings.push(Finding {
            id: "app_ctx_ok".into(),
            category: "selinux".into(),
            severity: Severity::Pass,
            title: "App running in normal non-root SELinux context".into(),
            detail: format!("context={ctx} uid={uid}"),
            hint: "Expected non-root app domain.".into(),
        });
    }

    Ok((uid, AuditReport::from_findings(package.to_string(), findings)))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectDiff {
    pub saved_at: u64,
    pub baseline_leaked_count: u64,
    pub new_leaked: Vec<String>,
    pub resolved: Vec<String>,
}

pub fn save_inspect_baseline(state_dir: &Path, leaked_pkgs: &BTreeSet<String>) -> Result<(), String> {
    let list: Vec<String> = leaked_pkgs.iter().cloned().collect();
    let mut kv = BTreeMap::new();
    kv.insert("saved_at".into(), now_unix().to_string());
    kv.insert("leaked_count".into(), list.len().to_string());
    kv.insert("leaked_pkgs".into(), list.join(","));
    write_kv_file(&state_dir.join("inspect_baseline.state"), &kv)
}

pub fn diff_inspect_baseline(
    state_dir: &Path,
    current_leaked: &BTreeSet<String>,
    current_clean: &BTreeSet<String>,
) -> Option<InspectDiff> {
    let kv = parse_kv_file(&state_dir.join("inspect_baseline.state"));
    let baseline_leaked_count: u64 = kv.get("leaked_count")?.parse().ok()?;
    let saved_at: u64 = kv.get("saved_at").and_then(|s| s.parse().ok()).unwrap_or(0);
    let base_leaked: BTreeSet<String> = kv
        .get("leaked_pkgs")
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let new_leaked: Vec<String> = current_leaked.difference(&base_leaked).cloned().collect();
    // Only mark an app resolved if it is currently running and verified 100/100 clean.
    let resolved: Vec<String> = base_leaked
        .intersection(current_clean)
        .filter(|pkg| !current_leaked.contains(*pkg))
        .cloned()
        .collect();

    Some(InspectDiff {
        saved_at,
        baseline_leaked_count,
        new_leaked,
        resolved,
    })
}

fn inspect_baseline_json(diff: Option<&InspectDiff>, saved_now: bool) -> JsonVal {
    match diff {
        Some(d) => JsonVal::obj()
            .bool("has_baseline", true)
            .bool("baseline_saved", saved_now)
            .uint("saved_at", d.saved_at)
            .uint("leaked_count", d.baseline_leaked_count)
            .field("new_leaked", JsonArr::from_strings(&d.new_leaked))
            .field("resolved", JsonArr::from_strings(&d.resolved))
            .build(),
        None => JsonVal::obj()
            .bool("has_baseline", false)
            .bool("baseline_saved", saved_now)
            .build(),
    }
}

pub fn handle_inspect(cfg: &RuntimeConfig, args: &[String]) -> Result<(), String> {
    let first = args.first().map(String::as_str).unwrap_or("--list");
    if first == "--all" || first == "all" {
        let save_baseline = args[1..].iter().any(|a| a == "--save-baseline");
        let apps = list_running_apps();
        let mut results: Vec<(u32, u32, String, u32, &'static str, u64, Vec<String>)> = Vec::new();
        let mut current_leaked = BTreeSet::new();
        let mut current_clean = BTreeSet::new();
        for a in &apps {
            let Ok((uid, rep)) = inspect_process(a.pid, &a.package) else {
                continue;
            };
            let leak_ids: Vec<String> = rep
                .findings
                .iter()
                .filter(|f| f.severity != Severity::Pass)
                .map(|f| f.id.clone())
                .collect();
            let issues = leak_ids.len() as u64;
            if issues > 0 {
                current_leaked.insert(a.package.clone());
            } else {
                current_clean.insert(a.package.clone());
            }
            results.push((
                a.pid,
                uid,
                a.package.clone(),
                rep.score,
                rep.grade,
                issues,
                leak_ids,
            ));
        }
        // Sort lowest score (most leaks) first, then alphabetically by package.
        results.sort_by(|a, b| a.3.cmp(&b.3).then_with(|| a.2.cmp(&b.2)));
        let leaked_count = results.iter().filter(|r| r.5 > 0).count() as u64;
        let clean_count = (results.len() as u64).saturating_sub(leaked_count);

        let mut saved_now = false;
        if save_baseline && !cfg.dry_run {
            save_inspect_baseline(&cfg.state_dir, &current_leaked)?;
            saved_now = true;
        }
        let diff = diff_inspect_baseline(&cfg.state_dir, &current_leaked, &current_clean);

        if cfg.json {
            let mut arr = JsonArr::new();
            for (pid, uid, pkg, score, grade, issues, leak_ids) in &results {
                arr.push(
                    JsonVal::obj()
                        .uint("pid", *pid as u64)
                        .uint("uid", *uid as u64)
                        .str("package", pkg)
                        .uint("score", *score as u64)
                        .str("grade", *grade)
                        .uint("issues", *issues)
                        .field("leaks", JsonArr::from_strings(leak_ids))
                        .build(),
                );
            }
            let out = JsonVal::obj()
                .str("mode", "all")
                .uint("scanned", results.len() as u64)
                .uint("leaked", leaked_count)
                .uint("clean", clean_count)
                .field("baseline", inspect_baseline_json(diff.as_ref(), saved_now))
                .field("results", arr.build())
                .build();
            println!("{}", out.to_json_string());
        } else {
            println!(
                "FlyKSU Batch App Inspect | Scanned: {} | Leaked: {} | Clean: {}",
                results.len(),
                leaked_count,
                clean_count
            );
            if let Some(ref d) = diff {
                println!(
                    "Baseline: leaked={} | +NEW: {} | -FIXED: {}",
                    d.baseline_leaked_count,
                    if d.new_leaked.is_empty() {
                        "none".into()
                    } else {
                        d.new_leaked.join(", ")
                    },
                    if d.resolved.is_empty() {
                        "none".into()
                    } else {
                        d.resolved.join(", ")
                    }
                );
            }
            if saved_now {
                println!("Saved current batch scan as baseline.");
            }
            for (pid, _, pkg, score, grade, issues, leak_ids) in &results {
                if *issues > 0 {
                    println!(
                        "  [LEAK {:3}/100 {}] pid={:<6} {} -> [{}]",
                        score,
                        grade,
                        pid,
                        pkg,
                        leak_ids.join(", ")
                    );
                }
            }
            if leaked_count == 0 {
                println!("  All {} running user app(s) passed 100/100.", results.len());
            }
        }
        return Ok(());
    }

    if first == "--list" || first == "list" {
        let apps = list_running_apps();
        if cfg.json {
            let mut arr = JsonArr::new();
            for a in &apps {
                arr.push(
                    JsonVal::obj()
                        .uint("pid", a.pid as u64)
                        .uint("uid", a.uid as u64)
                        .str("package", &a.package)
                        .build(),
                );
            }
            let out = JsonVal::obj()
                .uint("count", apps.len() as u64)
                .field("apps", arr.build())
                .build();
            println!("{}", out.to_json_string());
        } else {
            println!("Running User Apps ({}):", apps.len());
            for a in &apps {
                println!("  pid={:<6} uid={:<6} {}", a.pid, a.uid, a.package);
            }
        }
        return Ok(());
    }

    let (pid, pkg) = resolve_target_pid(first)?;
    let (uid, report) = inspect_process(pid, &pkg)?;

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
            .uint("pid", pid as u64)
            .uint("uid", uid as u64)
            .str("package", &pkg)
            .uint("score", report.score as u64)
            .str("grade", report.grade)
            .uint("issues", issues)
            .field("findings", arr.build())
            .build();
        println!("{}", out.to_json_string());
        return Ok(());
    }

    println!(
        "FlyKSU App Inspect | {} (pid={}, uid={}) | Score: {}/100 (Grade {})",
        pkg, pid, uid, report.score, report.grade
    );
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
    fn scans_app_maps_and_ignores_art_jit_memfd() {
        let art = "7000-8000 r-xp 0000 00:01 123 /memfd:jit-cache (deleted)";
        let bad_memfd = "7000-8000 r-xp 0000 00:01 124 /memfd:custom_inject";
        let lsposed = "7100-8100 r-xp 0000 00:01 125 /data/adb/modules/zygisk_lsposed/liblspd.so";
        assert!(scan_app_maps_line(art).is_none());
        assert!(scan_app_maps_line(bad_memfd).is_some());
        assert!(scan_app_maps_line(lsposed).is_some());

        let (id_lsp, _, _) = classify_maps_hits(&[
            "/data/adb/modules/zygisk_lsposed/zygisk/arm64-v8a.so".into(),
        ]);
        assert_eq!(id_lsp, "app_maps_lsposed");

        let (id_zyg, _, _) = classify_maps_hits(&[
            "/data/adb/modules/oh_my_keymint/zygisk/arm64-v8a.so".into(),
        ]);
        assert_eq!(id_zyg, "app_maps_zygisk_mod");

        let (id_fri, _, _) = classify_maps_hits(&["/data/local/tmp/frida-agent.so".into()]);
        assert_eq!(id_fri, "app_maps_frida");
    }

    #[test]
    fn scans_app_environ_without_leaking_secrets() {
        let raw = b"SECRET_TOKEN=supersecret\0LD_PRELOAD=/data/x.so\0PATH=/system/bin:/data/adb/ksu/bin\0";
        let leaks = scan_app_environ_bytes(raw);
        assert_eq!(leaks, vec!["LD_PRELOAD", "PATH(/data/adb)"]);
        assert!(!leaks.iter().any(|s| s.contains("supersecret")));
    }

    #[test]
    fn parses_tracer_pid_and_uid() {
        let st = "Name:\tapp\nTracerPid:\t42\nUid:\t10261\t10261\t10261\t10261\n";
        assert_eq!(parse_status_uid_and_tracer(st), (10261, 42));
    }

    #[test]
    fn tracks_inspect_batch_baseline_without_false_resolves() {
        let tmp = std::env::temp_dir().join(format!("flyksu_insp_diff_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let base: BTreeSet<String> = ["com.old.fixed".into(), "com.closed.app".into()].into();
        save_inspect_baseline(&tmp, &base).unwrap();

        let cur_leaked: BTreeSet<String> = ["com.new.leak".into()].into();
        let cur_clean: BTreeSet<String> = ["com.old.fixed".into(), "com.other.clean".into()].into();
        let diff = diff_inspect_baseline(&tmp, &cur_leaked, &cur_clean).unwrap();

        assert_eq!(diff.baseline_leaked_count, 2);
        assert_eq!(diff.new_leaked, vec!["com.new.leak"]);
        // com.closed.app is not running, so only com.old.fixed counts as resolved.
        assert_eq!(diff.resolved, vec!["com.old.fixed"]);
        let _ = fs::remove_dir_all(&tmp);
    }
}
