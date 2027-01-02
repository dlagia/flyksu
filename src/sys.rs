use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_STATE_DIR: &str = "/data/adb/flyksu";
pub const DEFAULT_MODULES_DIR: &str = "/data/adb/modules";

#[derive(Clone, Debug)]
pub struct RuntimeConfig {
    pub state_dir: PathBuf,
    pub modules_dir: PathBuf,
    pub json: bool,
    pub dry_run: bool,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            state_dir: PathBuf::from(DEFAULT_STATE_DIR),
            modules_dir: PathBuf::from(DEFAULT_MODULES_DIR),
            json: false,
            dry_run: false,
        }
    }
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn read_trimmed(path: impl AsRef<Path>) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim_end_matches(&['\n', '\r', '\0'][..]).to_string())
}

pub fn run_cmd(program: &str, args: &[&str]) -> Result<(i32, String, String), String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("failed to execute {program}: {e}"))?;
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    Ok((code, stdout, stderr))
}

/// Parse `getprop` output lines formatted as `[key]: [value]`.
pub fn parse_getprop_output(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('[') {
            continue;
        }
        if let Some(sep) = trimmed.find("]: [") {
            let key = &trimmed[1..sep];
            let rest = &trimmed[sep + 4..];
            if let Some(val) = rest.strip_suffix(']') {
                map.insert(key.to_string(), val.to_string());
            }
        }
    }
    map
}

pub fn load_all_props() -> BTreeMap<String, String> {
    match run_cmd("getprop", &[]) {
        Ok((0, stdout, _)) => parse_getprop_output(&stdout),
        _ => BTreeMap::new(),
    }
}

pub fn find_resetprop() -> Option<String> {
    let candidates = [
        "/data/adb/ksu/bin/resetprop",
        "/data/adb/magisk/resetprop",
        "/data/adb/ap/bin/resetprop",
        "/system/bin/resetprop",
    ];
    for path in candidates {
        if Path::new(path).exists() {
            return Some(path.to_string());
        }
    }
    if let Ok((0, out, _)) = run_cmd("which", &["resetprop"]) {
        let p = out.trim();
        if !p.is_empty() {
            return Some(p.to_string());
        }
    }
    None
}

/// Parse simple `key=value` files, ignoring blank lines and `#` comments.
pub fn parse_kv_file(path: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Ok(content) = fs::read_to_string(path) else {
        return map;
    };
    parse_kv_str(&content, &mut map);
    map
}

pub fn parse_kv_str(content: &str, out: &mut BTreeMap<String, String>) {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if !key.is_empty() {
                out.insert(key.to_string(), val.to_string());
            }
        }
    }
}

pub fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir)
        .map_err(|e| format!("failed to create dir {}: {e}", dir.display()))?;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    Ok(())
}

pub fn is_safe_kv_value(val: &str) -> bool {
    !val.bytes().any(|b| b == b'\n' || b == b'\r' || b == 0)
}

/// Atomically write a `key=value` file with 0600 permissions.
pub fn write_kv_file(path: &Path, map: &BTreeMap<String, String>) -> Result<(), String> {
    let mut content = String::new();
    for (k, v) in map {
        if !is_safe_kv_value(k) || !is_safe_kv_value(v) {
            return Err(format!("unsafe control character in config entry '{k}'"));
        }
        content.push_str(k);
        content.push('=');
        content.push_str(v);
        content.push('\n');
    }
    atomic_write(path, content.as_bytes())
}

pub fn atomic_write(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    // Append suffix to full filename (not with_extension) to avoid stem collisions.
    let mut tmp_os: OsString = path.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}", std::process::id()));
    let tmp = PathBuf::from(tmp_os);

    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("failed to create {}: {e}", tmp.display()))?;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        f.write_all(data)
            .map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
        let _ = f.sync_all();
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed to rename {} -> {}: {e}", tmp.display(), path.display())
    })
}

/// Append a line to a bounded 0600 log file; rotates when size exceeds `max_bytes`.
pub fn append_bounded_log(path: &Path, line: &str, max_bytes: u64) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    if let Ok(meta) = fs::metadata(path) {
        if meta.len() >= max_bytes {
            let mut rot_os: OsString = path.as_os_str().to_os_string();
            rot_os.push(".prev");
            let _ = fs::rename(path, PathBuf::from(rot_os));
        }
    }
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("failed to open log {}: {e}", path.display()))?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    writeln!(f, "{line}").map_err(|e| format!("failed to append log {}: {e}", path.display()))
}

pub fn read_tail_lines(path: &Path, max_lines: usize) -> Vec<String> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let all: Vec<&str> = raw.lines().collect();
    let start = all.len().saturating_sub(max_lines);
    all[start..].iter().map(|s| (*s).to_string()).collect()
}

/// Validate a KSU module ID against path traversal and unsafe characters.
pub fn is_valid_module_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_getprop_lines() {
        let sample = "[ro.build.type]: [user]\n[ro.boot.flash.locked]: [1]\ninvalid\n[empty]: []\n";
        let map = parse_getprop_output(sample);
        assert_eq!(map.get("ro.build.type").map(String::as_str), Some("user"));
        assert_eq!(map.get("ro.boot.flash.locked").map(String::as_str), Some("1"));
        assert_eq!(map.get("empty").map(String::as_str), Some(""));
        assert_eq!(map.len(), 3);
    }

    #[test]
    fn rejects_path_traversal_module_ids() {
        assert!(is_valid_module_id("flyksu"));
        assert!(is_valid_module_id("my_mod-1.2"));
        assert!(!is_valid_module_id(""));
        assert!(!is_valid_module_id(".."));
        assert!(!is_valid_module_id("../etc"));
        assert!(!is_valid_module_id("foo/bar"));
        assert!(!is_valid_module_id("bad id"));
    }

    #[test]
    fn rejects_newlines_in_kv_values() {
        assert!(is_safe_kv_value("smart"));
        assert!(!is_safe_kv_value("smart\ninjected=1"));
        assert!(!is_safe_kv_value("bad\0null"));
    }
}
