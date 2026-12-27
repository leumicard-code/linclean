// ============================================================================
// pro_features.rs - LinClean Pro Safety, Polkit, Backup & Developer Cleaners
// ============================================================================
// Implements:
//  1. Whitelist / Exclusions & Custom Locale settings (~/.config/linclean/settings.json)
//  2. Process Guard (/proc scan for running Firefox/Chrome/VS Code/LibreOffice + SIGTERM)
//  3. Automatic Surgical Backups (~/.cache/linclean/backups/, keep last 3) & Restore
//  4. Polkit (pkexec) safe privilege elevation for system/root actions
//  5. Developer Caches (Cargo, stale target/ >30d, Python, Node, Gradle, Flutter, ccache, Podman)
//  6. GPU Shader Caches (Mesa/NVIDIA/RADV/Steam) & Core Dumps (systemd/drkonqi/abrt)
// ============================================================================

#![allow(dead_code)]

use anyhow::{bail, Context, Result};
use chrono::Local;
use humansize::{format_size, DECIMAL};
use serde_json::json;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;

use crate::advanced;
use crate::engine::CleanItem;

fn home_dir() -> PathBuf {
    dirs::home_dir().unwrap_or_else(|| PathBuf::from("/root"))
}

// ============================================================================
// 1. Whitelist / Exclusions & Custom Locales Settings
// ============================================================================

/// Curated list of common locale codes presented in the Settings dialog.
pub const COMMON_LOCALES: &[(&str, &str)] = &[
    ("en", "English"),
    ("he", "Hebrew"),
    ("ar", "Arabic"),
    ("ru", "Russian"),
    ("uk", "Ukrainian"),
    ("fr", "French"),
    ("de", "German"),
    ("es", "Spanish"),
    ("it", "Italian"),
    ("pt", "Portuguese"),
    ("ja", "Japanese"),
    ("ko", "Korean"),
    ("zh", "Chinese"),
    ("tr", "Turkish"),
    ("pl", "Polish"),
    ("nl", "Dutch"),
];

/// User-configurable exclusions and preserved locales.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppSettings {
    pub exclusions: Vec<PathBuf>,
    pub keep_locales: Vec<String>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            exclusions: Vec::new(),
            keep_locales: vec!["en".to_string(), "he".to_string()],
        }
    }
}

pub fn settings_file_path() -> PathBuf {
    home_dir().join(".config/linclean/settings.json")
}

/// Loads settings from `path`, falling back to defaults if absent or invalid.
pub fn load_settings_from(path: &Path) -> AppSettings {
    let Ok(content) = fs::read_to_string(path) else {
        return AppSettings::default();
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&content) else {
        return AppSettings::default();
    };

    let exclusions = val
        .get("exclusions")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str())
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .collect()
        })
        .unwrap_or_default();

    let mut keep_locales: Vec<String> = val
        .get("keep_locales")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    if keep_locales.is_empty() {
        keep_locales = AppSettings::default().keep_locales;
    }

    AppSettings {
        exclusions,
        keep_locales,
    }
}

/// Loads user settings from `~/.config/linclean/settings.json`.
pub fn load_settings() -> AppSettings {
    load_settings_from(&settings_file_path())
}

/// Saves settings atomically to `path`.
pub fn save_settings_to(settings: &AppSettings, path: &Path) -> Result<()> {
    let excl_strings: Vec<String> = settings
        .exclusions
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect();
    let keep = if settings.keep_locales.is_empty() {
        vec!["en".to_string(), "he".to_string()]
    } else {
        settings.keep_locales.clone()
    };

    let doc = json!({
        "exclusions": excl_strings,
        "keep_locales": keep,
    });
    let pretty = serde_json::to_string_pretty(&doc)? + "\n";
    advanced::atomic_write_file(path, pretty.as_bytes())
}

/// Saves user settings to `~/.config/linclean/settings.json`.
pub fn save_settings(settings: &AppSettings) -> Result<PathBuf> {
    let path = settings_file_path();
    save_settings_to(settings, &path)?;
    Ok(path)
}

/// Returns true if `path` matches or lies inside any directory in `exclusions`.
pub fn is_path_excluded(path: &Path, exclusions: &[PathBuf]) -> bool {
    if exclusions.is_empty() {
        return false;
    }
    let path_canon = fs::canonicalize(path).ok();
    for excl in exclusions {
        if path == excl || path.starts_with(excl) {
            return true;
        }
        if let Some(ref pc) = path_canon {
            if let Ok(ec) = fs::canonicalize(excl) {
                if pc == &ec || pc.starts_with(&ec) {
                    return true;
                }
            }
        }
    }
    false
}

// ============================================================================
// 2. Process Guard (Detect & Gracefully Close Conflicting Apps)
// ============================================================================

/// A running application that may lock files or overwrite cleaned configs on exit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningApp {
    pub name: &'static str,
    pub pids: Vec<u32>,
}

fn classify_process_for_cats(comm: &str, cmdline: &str, cats: &[&str]) -> Option<&'static str> {
    let c = comm.trim().to_ascii_lowercase();
    let cmd_first = cmdline
        .split(['\0', ' '])
        .next()
        .unwrap_or("")
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();

    let matches_any = |names: &[&str]| names.contains(&c.as_str()) || names.contains(&cmd_first.as_str());

    let needs_firefox = cats
        .iter()
        .any(|id| matches!(*id, "browsers" | "firefox_history" | "sqlite_vacuum"));
    if needs_firefox && matches_any(&["firefox", "firefox-bin", "firefox-esr", "librewolf"]) {
        return Some("Firefox");
    }

    let needs_chromium = cats
        .iter()
        .any(|id| matches!(*id, "browsers" | "sqlite_vacuum" | "surgical_privacy"));
    if needs_chromium
        && matches_any(&[
            "chrome",
            "google-chrome",
            "chromium",
            "chromium-browser",
            "brave",
            "brave-browser",
        ])
    {
        return Some("Chrome / Chromium / Brave");
    }

    let needs_vscode = cats.contains(&"surgical_privacy");
    if needs_vscode && matches_any(&["code", "code-insiders", "codium"]) {
        return Some("VS Code");
    }

    let needs_lo = cats.contains(&"libreoffice_recent");
    if needs_lo && matches_any(&["soffice.bin", "soffice", "libreoffice"]) {
        return Some("LibreOffice");
    }

    None
}

/// Pure classifier over `(pid, comm, cmdline)` tuples for unit testing & `/proc` reuse.
pub fn detect_running_apps_from_entries(
    procs: &[(u32, String, String)],
    cats: &[&str],
) -> Vec<RunningApp> {
    let self_pid = std::process::id();
    let mut grouped: BTreeMap<&'static str, Vec<u32>> = BTreeMap::new();

    for (pid, comm, cmdline) in procs {
        if *pid == self_pid {
            continue;
        }
        if let Some(app_name) = classify_process_for_cats(comm, cmdline, cats) {
            grouped.entry(app_name).or_default().push(*pid);
        }
    }

    grouped
        .into_iter()
        .map(|(name, pids)| RunningApp { name, pids })
        .collect()
}

/// Scans `/proc` on Unix for running Firefox, Chrome/Chromium/Brave, VS Code, or LibreOffice
/// processes that conflict with the selected cleanup categories.
pub fn detect_conflicting_apps(cats: &[&str]) -> Vec<RunningApp> {
    #[cfg(unix)]
    {
        let mut procs = Vec::new();
        if let Ok(entries) = fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                let Ok(pid) = name.parse::<u32>() else {
                    continue;
                };
                let proc_dir = entry.path();
                let comm = fs::read_to_string(proc_dir.join("comm")).unwrap_or_default();
                let cmdline = fs::read(proc_dir.join("cmdline"))
                    .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                    .unwrap_or_default();
                if !comm.is_empty() || !cmdline.is_empty() {
                    procs.push((pid, comm, cmdline));
                }
            }
        }
        detect_running_apps_from_entries(&procs, cats)
    }
    #[cfg(not(unix))]
    {
        let _ = cats;
        Vec::new()
    }
}

/// Sends SIGTERM cleanly to conflicting apps and waits up to 2.5 seconds for them to exit.
pub fn close_apps_gracefully(apps: &[RunningApp]) -> String {
    #[cfg(unix)]
    {
        if apps.is_empty() {
            return String::new();
        }
        let mut all_pids = Vec::new();
        for app in apps {
            for &pid in &app.pids {
                all_pids.push(pid);
                unsafe {
                    libc::kill(pid as libc::pid_t, libc::SIGTERM);
                }
            }
        }

        let deadline = std::time::Instant::now() + Duration::from_millis(2500);
        while std::time::Instant::now() < deadline {
            let any_alive = all_pids
                .iter()
                .any(|pid| PathBuf::from(format!("/proc/{}", pid)).exists());
            if !any_alive {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }

        let still_alive: usize = all_pids
            .iter()
            .filter(|pid| PathBuf::from(format!("/proc/{}", pid)).exists())
            .count();

        let names: Vec<&str> = apps.iter().map(|a| a.name).collect();
        if still_alive == 0 {
            format!(
                "[Process Guard] Closed cleanly: {}\n",
                names.join(", ")
            )
        } else {
            format!(
                "[Process Guard] Sent SIGTERM to {} ({} PID(s) still shutting down)\n",
                names.join(", "),
                still_alive
            )
        }
    }
    #[cfg(not(unix))]
    {
        let _ = apps;
        String::new()
    }
}

// ============================================================================
// 3. Automatic Surgical Backups (~/.cache/linclean/backups/, keep last 3)
// ============================================================================

#[derive(Debug, Clone)]
struct BackupRecord {
    original: PathBuf,
    backup_rel: String,
    size: u64,
}

#[derive(Debug)]
struct ActiveBackupSession {
    snapshot_dir: PathBuf,
    records: Vec<BackupRecord>,
    seen: HashSet<PathBuf>,
    next_id: usize,
}

static ACTIVE_BACKUP: Mutex<Option<ActiveBackupSession>> = Mutex::new(None);
static BACKUP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Summary metadata for one saved surgical backup snapshot.
#[derive(Debug, Clone)]
pub struct BackupSnapshotInfo {
    pub dir: PathBuf,
    pub label: String,
    pub file_count: usize,
    pub total_bytes: u64,
}

/// RAII scope ensuring all surgical edits inside one clean run share one backup snapshot
/// and old snapshots beyond the 3 most recent are pruned on exit.
pub struct BackupScope {
    root: PathBuf,
}

impl Drop for BackupScope {
    fn drop(&mut self) {
        if let Ok(mut guard) = ACTIVE_BACKUP.lock() {
            *guard = None;
        }
        let _ = prune_old_backups_in(&self.root, 3);
    }
}

pub fn default_backups_root() -> PathBuf {
    home_dir().join(".cache/linclean/backups")
}

/// Enters an active surgical backup scope for the current cleaning run.
pub fn enter_backup_scope() -> BackupScope {
    let root = default_backups_root();
    if let Ok(mut guard) = ACTIVE_BACKUP.lock() {
        *guard = None;
    }
    BackupScope { root }
}

fn new_snapshot_dir(root: &Path) -> Result<PathBuf> {
    fs::create_dir_all(root)?;
    let now = Local::now();
    let seq = BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let dir_name = format!(
        "backup_{}_{:09}_{}",
        now.format("%Y%m%d_%H%M%S"),
        nanos,
        seq
    );
    let snapshot_dir = root.join(dir_name);
    fs::create_dir_all(snapshot_dir.join("files"))?;
    Ok(snapshot_dir)
}

fn write_manifest(snapshot_dir: &Path, records: &[BackupRecord]) -> Result<()> {
    let entries: Vec<serde_json::Value> = records
        .iter()
        .map(|r| {
            json!({
                "original": r.original.to_string_lossy().to_string(),
                "backup_rel": r.backup_rel,
                "size": r.size,
            })
        })
        .collect();
    let doc = json!({
        "created_at": Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        "files": entries,
    });
    let pretty = serde_json::to_string_pretty(&doc)? + "\n";
    advanced::atomic_write_file(&snapshot_dir.join("manifest.json"), pretty.as_bytes())
}

/// Prunes `backup_*` subdirectories inside `root`, keeping the `keep` newest snapshots.
pub fn prune_old_backups_in(root: &Path, keep: usize) -> Result<()> {
    if !root.is_dir() {
        return Ok(());
    }
    let mut dirs: Vec<PathBuf> = fs::read_dir(root)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with("backup_"))
                    .unwrap_or(false)
        })
        .collect();
    dirs.sort();
    while dirs.len() > keep {
        let oldest = dirs.remove(0);
        let _ = fs::remove_dir_all(oldest);
    }
    Ok(())
}

/// Backs up `original` inside `root` into an explicit session or standalone snapshot.
pub fn backup_file_into_root(original: &Path, root: &Path) -> Result<PathBuf> {
    if !original.is_file() {
        bail!("Original file does not exist: {}", original.display());
    }
    let snapshot_dir = new_snapshot_dir(root)?;
    let fname = original
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("backup.dat");
    let backup_rel = format!("files/0_{}", fname);
    let dest = snapshot_dir.join(&backup_rel);
    let size = fs::copy(original, &dest)?;
    let records = vec![BackupRecord {
        original: original.to_path_buf(),
        backup_rel,
        size,
    }];
    write_manifest(&snapshot_dir, &records)?;
    prune_old_backups_in(root, 3)?;
    Ok(snapshot_dir)
}

/// Automatically backs up a configuration file or SQLite DB before surgical modification.
pub fn backup_before_surgical_edit(original: &Path) -> Result<()> {
    if !original.is_file() {
        return Ok(());
    }
    let root = default_backups_root();
    let mut guard = ACTIVE_BACKUP
        .lock()
        .map_err(|_| anyhow::anyhow!("Backup mutex poisoned"))?;

    if let Some(session) = guard.as_mut() {
        if session.seen.contains(original) {
            return Ok(());
        }
        let id = session.next_id;
        session.next_id += 1;
        let fname = original
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("backup.dat");
        let backup_rel = format!("files/{}_{}", id, fname);
        let dest = session.snapshot_dir.join(&backup_rel);
        let size = fs::copy(original, &dest)
            .with_context(|| format!("Failed to copy {} to backup", original.display()))?;
        session.seen.insert(original.to_path_buf());
        session.records.push(BackupRecord {
            original: original.to_path_buf(),
            backup_rel,
            size,
        });
        write_manifest(&session.snapshot_dir, &session.records)?;
        Ok(())
    } else {
        // Standalone surgical call without an active BackupScope: initialize a new session
        let snapshot_dir = new_snapshot_dir(&root)?;
        let fname = original
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("backup.dat");
        let backup_rel = format!("files/0_{}", fname);
        let dest = snapshot_dir.join(&backup_rel);
        let size = fs::copy(original, &dest)?;
        let records = vec![BackupRecord {
            original: original.to_path_buf(),
            backup_rel,
            size,
        }];
        write_manifest(&snapshot_dir, &records)?;
        let mut seen = HashSet::new();
        seen.insert(original.to_path_buf());
        *guard = Some(ActiveBackupSession {
            snapshot_dir,
            records,
            seen,
            next_id: 1,
        });
        prune_old_backups_in(&root, 3)?;
        Ok(())
    }
}

/// Lists available surgical backup snapshots in `root`, sorted newest first.
pub fn list_backup_snapshots_in(root: &Path) -> Vec<BackupSnapshotInfo> {
    if !root.is_dir() {
        return Vec::new();
    }
    let mut snapshots = Vec::new();
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let dir = entry.path();
            let manifest_path = dir.join("manifest.json");
            if !dir.is_dir() || !manifest_path.is_file() {
                continue;
            }
            let Ok(text) = fs::read_to_string(&manifest_path) else {
                continue;
            };
            let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) else {
                continue;
            };
            let created = val
                .get("created_at")
                .and_then(|v| v.as_str())
                .unwrap_or("Unknown")
                .to_string();
            let files = val.get("files").and_then(|v| v.as_array());
            let file_count = files.map(|a| a.len()).unwrap_or(0);
            let total_bytes: u64 = files
                .map(|a| {
                    a.iter()
                        .filter_map(|item| item.get("size").and_then(|s| s.as_u64()))
                        .sum()
                })
                .unwrap_or(0);

            if file_count > 0 {
                snapshots.push(BackupSnapshotInfo {
                    label: format!(
                        "{} ({} file(s), {})",
                        created,
                        file_count,
                        format_size(total_bytes, DECIMAL)
                    ),
                    dir,
                    file_count,
                    total_bytes,
                });
            }
        }
    }
    snapshots.sort_by(|a, b| b.dir.cmp(&a.dir));
    snapshots
}

/// Lists available surgical backup snapshots in `~/.cache/linclean/backups/`.
pub fn list_backup_snapshots() -> Vec<BackupSnapshotInfo> {
    list_backup_snapshots_in(&default_backups_root())
}

/// Restores all files recorded in `snapshot_dir/manifest.json` back to their original paths.
pub fn restore_backup_snapshot(snapshot_dir: &Path) -> Result<String> {
    let manifest_path = snapshot_dir.join("manifest.json");
    let text = fs::read_to_string(&manifest_path)
        .with_context(|| format!("Cannot read backup manifest {}", manifest_path.display()))?;
    let val: serde_json::Value = serde_json::from_str(&text)?;
    let files = val
        .get("files")
        .and_then(|v| v.as_array())
        .ok_or_else(|| anyhow::anyhow!("Invalid backup manifest format"))?;

    let mut report = String::new();
    let mut restored = 0usize;

    for entry in files {
        let Some(orig_str) = entry.get("original").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(rel_str) = entry.get("backup_rel").and_then(|v| v.as_str()) else {
            continue;
        };
        let src_backup = snapshot_dir.join(rel_str);
        if !src_backup.is_file() {
            report.push_str(&format!("[MISSING BACKUP] {}\n", src_backup.display()));
            continue;
        }
        let orig_path = PathBuf::from(orig_str);
        if let Some(parent) = orig_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let bytes = fs::read(&src_backup)?;
        advanced::atomic_write_file(&orig_path, &bytes)?;
        restored += 1;
        report.push_str(&format!(
            "[RESTORED] {} ({})\n",
            orig_path.display(),
            format_size(bytes.len() as u64, DECIMAL)
        ));
    }

    report.push_str(&format!(
        "\nRestored {} file(s) from snapshot {}.\n",
        restored,
        snapshot_dir.display()
    ));
    Ok(report)
}

// ============================================================================
// 4. Polkit (pkexec) Safe Privilege Elevation
// ============================================================================

/// Returns true if the current process is already running with effective UID 0.
pub fn is_running_as_root() -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Returns true when running inside a Flatpak sandbox.
pub fn is_in_flatpak() -> bool {
    std::env::var_os("FLATPAK_ID").is_some() || Path::new("/.flatpak-info").exists()
}

/// Builds a command that executes `program` directly, or on the host via
/// `flatpak-spawn --host` when running inside a Flatpak sandbox.
pub fn host_command(program: &str) -> Command {
    if is_in_flatpak() {
        let mut cmd = Command::new("flatpak-spawn");
        cmd.arg("--host").arg(program);
        cmd
    } else {
        Command::new(program)
    }
}

/// Returns true if `pkexec` is available on `PATH` (or on the host when running in Flatpak).
pub fn has_pkexec() -> bool {
    if is_in_flatpak() {
        return host_command("sh")
            .args(["-c", "command -v pkexec >/dev/null 2>&1"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
    }
    let Ok(path_var) = std::env::var("PATH") else {
        return false;
    };
    path_var
        .split(':')
        .map(|d| Path::new(d).join("pkexec"))
        .any(|p| p.is_file())
}

/// Runs `program` directly, or wrapped with `pkexec` when `use_pkexec` is true and not root.
pub fn run_privileged_command(
    program: &str,
    args: &[&str],
    use_pkexec: bool,
) -> std::io::Result<Output> {
    if use_pkexec && !is_running_as_root() && has_pkexec() {
        host_command("pkexec").arg(program).args(args).output()
    } else {
        host_command(program).args(args).output()
    }
}

/// Safely deletes root-owned non-protected paths in a single `pkexec` call (no shell interpolation).
pub fn pkexec_delete_paths(paths: &[PathBuf]) -> Result<String> {
    let safe_paths: Vec<&PathBuf> = paths
        .iter()
        .filter(|p| !advanced::is_protected_root_dir(p))
        .collect();
    if safe_paths.is_empty() {
        return Ok(String::new());
    }
    if !has_pkexec() && !is_running_as_root() {
        bail!("pkexec is not installed on PATH");
    }

    let out = if is_running_as_root() {
        host_command("rm")
            .arg("-rf")
            .arg("--")
            .args(&safe_paths)
            .output()?
    } else {
        host_command("pkexec")
            .arg("rm")
            .arg("-rf")
            .arg("--")
            .args(&safe_paths)
            .output()?
    };

    if out.status.success() {
        Ok(format!(
            "[Polkit pkexec] Removed {} elevated system item(s).\n",
            safe_paths.len()
        ))
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Ok(format!(
            "[Polkit pkexec] Skipped/cancelled elevated removal ({})\n",
            if err.is_empty() {
                format!("exit {}", out.status)
            } else {
                err
            }
        ))
    }
}

// ============================================================================
// 5. Developer Caches Cleaner (Cargo, Stale target/ >30d, Python, Node, Flutter, Podman)
// ============================================================================

const STALE_TARGET_AGE_SECS: u64 = 30 * 86_400; // 30 days

fn dir_tree_size(path: &Path) -> u64 {
    WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .flatten()
        .filter(|e| e.file_type().is_file())
        .filter_map(|e| e.metadata().ok())
        .map(|m| m.len())
        .sum()
}

/// Determines whether a Rust `target/` directory with a sibling `Cargo.toml`
/// has been untouched for at least `min_age` (check folder + top-level children mtimes).
pub fn is_stale_cargo_target(target_dir: &Path, now: SystemTime, min_age: Duration) -> bool {
    if !target_dir.is_dir() {
        return false;
    }
    let Some(parent) = target_dir.parent() else {
        return false;
    };
    if !parent.join("Cargo.toml").is_file() {
        return false;
    }

    let mut newest_mtime = fs::metadata(target_dir).and_then(|m| m.modified()).ok();
    if let Ok(rd) = fs::read_dir(target_dir) {
        for entry in rd.flatten() {
            if let Ok(mtime) = entry.metadata().and_then(|m| m.modified()) {
                newest_mtime = Some(match newest_mtime {
                    Some(prev) => prev.max(mtime),
                    None => mtime,
                });
            }
        }
    }

    let Some(latest) = newest_mtime else {
        return false;
    };
    now.duration_since(latest).unwrap_or(Duration::ZERO) >= min_age
}

/// Scans `root` (up to depth 5) for stale Rust `target/` directories untouched for >= 30 days.
pub fn scan_stale_cargo_targets_in(
    root: &Path,
    exclusions: &[PathBuf],
    now: SystemTime,
    min_age: Duration,
) -> Vec<CleanItem> {
    let mut items = Vec::new();
    if !root.is_dir() {
        return items;
    }
    let mut it = WalkDir::new(root)
        .max_depth(5)
        .follow_links(false)
        .into_iter();
    while let Some(Ok(entry)) = it.next() {
        let p = entry.path();
        if p == root {
            continue;
        }
        let name = entry.file_name().to_string_lossy();
        if entry.file_type().is_dir() {
            if matches!(
                name.as_ref(),
                ".git" | ".cargo" | ".rustup" | ".cache" | "node_modules"
            ) || p.ends_with(".local/share/Trash")
                || is_path_excluded(p, exclusions)
            {
                it.skip_current_dir();
                continue;
            }
            if name == "target" && is_stale_cargo_target(p, now, min_age) {
                let size = dir_tree_size(p);
                if size > 0 {
                    items.push(CleanItem {
                        path: p.to_path_buf(),
                        size,
                        category: "dev_caches".to_string(),
                    });
                }
                it.skip_current_dir();
            }
        }
    }
    items
}

/// Scans developer package/build caches (Rust/Cargo, Python, Node, Gradle, Flutter, ccache)
/// plus stale Rust `target/` directories (>30 days untouched).
pub fn scan_dev_caches(exclusions: &[PathBuf]) -> Vec<CleanItem> {
    let mut items = Vec::new();
    let h = home_dir();

    let cache_roots = [
        h.join(".cargo/registry/cache"),
        h.join(".cargo/git/checkouts"),
        h.join(".cache/pip"),
        h.join(".cache/uv"),
        h.join(".cache/pypoetry/cache"),
        h.join(".npm/_cacache"),
        h.join(".cache/yarn"),
        h.join(".local/share/pnpm/store"),
        h.join(".bun/install/cache"),
        h.join(".gradle/caches"),
        h.join(".pub-cache"),
        h.join(".cache/ccache"),
        h.join(".cache/sccache"),
    ];

    for dir in cache_roots {
        if dir.is_dir() && !is_path_excluded(&dir, exclusions) {
            let size = dir_tree_size(&dir);
            if size > 0 {
                items.push(CleanItem {
                    path: dir,
                    size,
                    category: "dev_caches".to_string(),
                });
            }
        }
    }

    items.extend(scan_stale_cargo_targets_in(
        &h,
        exclusions,
        SystemTime::now(),
        Duration::from_secs(STALE_TARGET_AGE_SECS),
    ));
    items
}

/// Runs `podman builder prune -f` if `podman` is installed.
pub fn prune_podman_builder() -> Result<String> {
    let check = if is_in_flatpak() {
        host_command("sh")
            .args(["-c", "command -v podman >/dev/null 2>&1"])
            .output()
    } else {
        Command::new("which").arg("podman").output()
    };
    if let Ok(which) = check {
        if !which.status.success() {
            return Ok(String::new());
        }
    }
    let out = host_command("podman")
        .args(["builder", "prune", "-f"])
        .output()?;
    let msg = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(msg)
}

// ============================================================================
// 6. GPU Shader Caches & Core Dumps Cleaner
// ============================================================================

/// Scans modern Linux GPU shader caches (Mesa, NVIDIA, RADV, Steam) and core/crash dumps.
pub fn scan_shaders_and_dumps(exclusions: &[PathBuf]) -> Vec<CleanItem> {
    let mut items = Vec::new();
    let h = home_dir();

    let shader_and_user_crash_dirs = [
        h.join(".cache/mesa_shader_cache"),
        h.join(".cache/mesa_shader_cache_db"),
        h.join(".cache/nvidia/GLCache"),
        h.join(".cache/radv_builtin_shaders"),
        h.join(".local/share/Steam/steamapps/shadercache"),
        h.join(".var/app/com.valvesoftware.Steam/.local/share/Steam/steamapps/shadercache"),
        h.join(".cache/drkonqi"),
        h.join(".local/share/drkonqi"),
    ];

    for dir in shader_and_user_crash_dirs {
        if dir.is_dir() && !is_path_excluded(&dir, exclusions) {
            let size = dir_tree_size(&dir);
            if size > 0 {
                items.push(CleanItem {
                    path: dir,
                    size,
                    category: "shaders_dumps".to_string(),
                });
            }
        }
    }

    // System core dump directories: emit individual entries inside so the parent dir is never deleted
    for sys_dir in ["/var/lib/systemd/coredump", "/var/spool/abrt"] {
        let base = Path::new(sys_dir);
        if base.is_dir() && !is_path_excluded(base, exclusions) {
            if let Ok(entries) = fs::read_dir(base) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if is_path_excluded(&p, exclusions) {
                        continue;
                    }
                    let size = if p.is_dir() {
                        dir_tree_size(&p)
                    } else {
                        fs::symlink_metadata(&p).map(|m| m.len()).unwrap_or(0)
                    };
                    if size > 0 {
                        items.push(CleanItem {
                            path: p,
                            size,
                            category: "shaders_dumps".to_string(),
                        });
                    }
                }
            }
        }
    }

    items
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "linclean_pro_{}_{}_{}",
            label,
            std::process::id(),
            nanos
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn settings_roundtrip_and_exclusions() {
        let dir = unique_temp_dir("settings");
        let cfg = dir.join("settings.json");
        let important = dir.join("Important");
        let inner = important.join("sub/file.txt");
        fs::create_dir_all(inner.parent().unwrap()).unwrap();
        fs::write(&inner, b"secret").unwrap();

        let settings = AppSettings {
            exclusions: vec![important.clone()],
            keep_locales: vec!["en".into(), "he".into(), "fr".into()],
        };
        save_settings_to(&settings, &cfg).unwrap();
        let loaded = load_settings_from(&cfg);
        assert_eq!(loaded, settings);

        assert!(is_path_excluded(&inner, &loaded.exclusions));
        assert!(is_path_excluded(&important, &loaded.exclusions));
        assert!(!is_path_excluded(&dir.join("other"), &loaded.exclusions));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn process_guard_detects_matching_apps_only() {
        let procs = vec![
            (101, "firefox-bin".into(), "/usr/lib/firefox/firefox-bin".into()),
            (102, "code".into(), "/usr/share/code/code".into()),
            (103, "soffice.bin".into(), "/usr/lib/libreoffice/program/soffice.bin".into()),
            (std::process::id(), "firefox".into(), "self".into()),
        ];

        let browser_only = detect_running_apps_from_entries(&procs, &["firefox_history"]);
        assert_eq!(browser_only.len(), 1);
        assert_eq!(browser_only[0].name, "Firefox");
        assert_eq!(browser_only[0].pids, vec![101]);

        let surgical = detect_running_apps_from_entries(&procs, &["surgical_privacy", "libreoffice_recent"]);
        let names: Vec<&str> = surgical.iter().map(|a| a.name).collect();
        assert!(names.contains(&"VS Code"));
        assert!(names.contains(&"LibreOffice"));
        assert!(!names.contains(&"Firefox"));
    }

    #[test]
    fn backup_restore_and_prune_last_3() {
        let dir = unique_temp_dir("backup");
        let backup_root = dir.join("backups");
        let target = dir.join("config.json");
        fs::write(&target, b"original-secret-state").unwrap();

        let mut snapshots = Vec::new();
        for _ in 0..5 {
            let snap = backup_file_into_root(&target, &backup_root).unwrap();
            snapshots.push(snap);
        }

        let listed = list_backup_snapshots_in(&backup_root);
        assert_eq!(listed.len(), 3);

        // Corrupt target and restore from newest snapshot
        fs::write(&target, b"corrupted").unwrap();
        let report = restore_backup_snapshot(&listed[0].dir).unwrap();
        assert!(report.contains("[RESTORED]"));
        assert_eq!(fs::read(&target).unwrap(), b"original-secret-state");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_cargo_target_detection() {
        let dir = unique_temp_dir("cargo_target");
        let proj = dir.join("my_proj");
        let target = proj.join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(proj.join("Cargo.toml"), b"[package]\nname=\"x\"\n").unwrap();
        fs::write(target.join("artifact.bin"), vec![0u8; 64]).unwrap();

        // Using a simulated future clock (+35 days), the target looks >30 days old.
        let now_future = SystemTime::now() + Duration::from_secs(35 * 86_400);
        let found = scan_stale_cargo_targets_in(
            &dir,
            &[],
            now_future,
            Duration::from_secs(STALE_TARGET_AGE_SECS),
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].path, target);

        // With real current clock, the freshly created target is skipped.
        let fresh = scan_stale_cargo_targets_in(
            &dir,
            &[],
            SystemTime::now(),
            Duration::from_secs(STALE_TARGET_AGE_SECS),
        );
        assert!(fresh.is_empty());

        // Excluded project is never returned even if stale.
        let excluded = scan_stale_cargo_targets_in(
            &dir,
            std::slice::from_ref(&proj),
            now_future,
            Duration::from_secs(STALE_TARGET_AGE_SECS),
        );
        assert!(excluded.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
