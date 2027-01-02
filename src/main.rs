mod audit;
mod config;
mod guard;
mod harden;
mod inspect;
mod json;
mod overlay;
mod props;
mod sys;
mod watch;

use std::env;
use std::path::PathBuf;
use std::process;

use json::JsonVal;
use sys::RuntimeConfig;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn print_help() {
    println!(
        "\
flyksu v{VERSION} - KernelSU Stealth Auditor, Prop Sync, 4.14 Watcher, Boot Guard & Overlay Manager

USAGE:
  flyksu [GLOBAL OPTIONS] <COMMAND> [ARGS...]

GLOBAL OPTIONS:
  --json                  Output structured JSON (used by KSU WebUI)
  --dry-run               Preview mutations without writing files or props
  --state-dir <path>      Override state dir (default: /data/adb/flyksu)
  --modules-dir <path>    Override KSU modules dir (default: /data/adb/modules)
  -v, --version           Print version
  -h, --help              Print help

COMMANDS:
  status                  Quick combined summary (audit score + guard + overlay + props)
  audit [--save-baseline] Scan mounts, SELinux, fs, env, props, cmdline, empirical probe + baseline diff
  fix [--apply|check]     One-step safe fix: sync HIGH props + harden kernel + stop stray tracefs
  inspect <--list|--all [--save-baseline]|pkg|pid> Inspect one app or batch-scan all running apps + diff
  props check             Check cross-partition fingerprint/model/security prop consistency
  props sync [--apply]    Preview or apply HIGH-priority props via resetprop -n (--all for OEM diffs)
  props custom <subcmd>   Manage custom props.conf rules: list | set <key> <value> | del <key>
  watch [opts]            Snapshot or monitor mounts, AVC denials, and 4.14 tracefs
                          Opts: --once | --duration <sec> --interval <sec> --pid <pid> --enable-tracefs
  guard <subcmd>          Bootloop, AVC delta & module integrity protection
                          Subcmds: status | boot-start | boot-ok | avc-check | reset | recover | verify [--update]
  overlay <subcmd>        Selective per-module mount & conflict manager
                          Subcmds: list | plan | toggle <id> --skip-mount|--mount | profile <list|save|apply> [name]
  config <subcmd>         Manage settings: get | set <k> <v> | export [--stdout|--out p] | import [--in p|--b64 s]
  harden [--apply]        Check or apply safe kernel hardening (dmesg_restrict, kptr_restrict, /data/adb 0700)
  logs [opts]             Read bounded recent log entries (--source guard|watch --tail N)"
    );
}

fn handle_status(cfg: &RuntimeConfig) -> Result<(), String> {
    let audit_rep = audit::run_audit(&cfg.modules_dir);
    let prop_map = sys::load_all_props();
    let overrides = sys::parse_kv_file(&cfg.state_dir.join("props.conf"));
    let mismatches = props::analyze_props(&prop_map, &overrides);
    let guard_state = guard::GuardState::load(&cfg.state_dir);
    let guard_cfg = guard::GuardConfig::load(&cfg.state_dir);
    let modules = overlay::scan_modules(&cfg.modules_dir);
    let conflicts = overlay::detect_conflicts(&modules);
    let active_overlays = modules
        .iter()
        .filter(|m| !m.disabled && !m.skip_mount && m.file_count > 0)
        .count();

    let high_mismatches = mismatches.iter().filter(|m| m.severity == "HIGH").count();

    if cfg.json {
        let out = JsonVal::obj()
            .str("version", VERSION)
            .str("kernel", &audit_rep.kernel)
            .uint("audit_score", audit_rep.score as u64)
            .str("audit_grade", audit_rep.grade)
            .uint("prop_high_mismatches", high_mismatches as u64)
            .uint("prop_mismatches", mismatches.len() as u64)
            .uint("boot_count", guard_state.boot_count as u64)
            .uint("max_boot_failures", guard_cfg.max_boot_failures as u64)
            .uint("rescue_triggers", guard_state.rescue_triggers as u64)
            .uint("module_count", modules.len() as u64)
            .uint("active_overlays", active_overlays as u64)
            .uint("mount_conflicts", conflicts.len() as u64)
            .build();
        println!("{}", out.to_json_string());
        return Ok(());
    }

    println!("FlyKSU v{VERSION} | Kernel: {}", audit_rep.kernel);
    println!(
        "  Audit   : {}/100 (Grade {})",
        audit_rep.score, audit_rep.grade
    );
    println!(
        "  Props   : {} high / {} total",
        high_mismatches,
        mismatches.len()
    );
    println!(
        "  Guard   : boot_count={}/{} | rescues={} | mode={}",
        guard_state.boot_count,
        guard_cfg.max_boot_failures,
        guard_state.rescue_triggers,
        guard_cfg.rescue_mode
    );
    println!(
        "  Overlay : {} module(s) | {} active mount(s) | {} conflict(s)",
        modules.len(),
        active_overlays,
        conflicts.len()
    );
    Ok(())
}

fn run() -> Result<(), String> {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    if raw_args.is_empty() {
        print_help();
        return Ok(());
    }

    let mut cfg = RuntimeConfig::default();
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "--json" => cfg.json = true,
            "--dry-run" => cfg.dry_run = true,
            "--state-dir" => {
                i += 1;
                let p = raw_args
                    .get(i)
                    .ok_or("--state-dir requires a path argument")?;
                cfg.state_dir = PathBuf::from(p);
            }
            "--modules-dir" => {
                i += 1;
                let p = raw_args
                    .get(i)
                    .ok_or("--modules-dir requires a path argument")?;
                cfg.modules_dir = PathBuf::from(p);
            }
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "-v" | "--version" => {
                println!("flyksu {VERSION}");
                return Ok(());
            }
            _ => {
                positional.extend_from_slice(&raw_args[i..]);
                break;
            }
        }
        i += 1;
    }

    let Some(cmd) = positional.first().map(String::as_str) else {
        print_help();
        return Ok(());
    };
    let rest = &positional[1..];

    match cmd {
        "status" => handle_status(&cfg),
        "audit" => audit::handle_audit(&cfg, rest),
        "fix" => harden::handle_fix(&cfg, rest),
        "inspect" => inspect::handle_inspect(&cfg, rest),
        "props" => props::handle_props(&cfg, rest),
        "watch" => watch::handle_watch(&cfg, rest),
        "guard" => guard::handle_guard(&cfg, rest),
        "overlay" => overlay::handle_overlay(&cfg, rest),
        "config" => config::handle_config(&cfg, rest),
        "harden" => harden::handle_harden(&cfg, rest),
        "logs" => config::handle_logs(&cfg, rest),
        other => Err(format!("unknown command '{other}' (run `flyksu --help`)")),
    }
}

extern "C" {
    fn signal(sig: i32, handler: usize) -> usize;
}

fn reset_sigpipe_default() {
    const SIGPIPE: i32 = 13;
    const SIG_DFL: usize = 0;
    unsafe {
        signal(SIGPIPE, SIG_DFL);
    }
}

fn main() {
    reset_sigpipe_default();
    if let Err(err) = run() {
        eprintln!("flyksu error: {err}");
        process::exit(1);
    }
}
