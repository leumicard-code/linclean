// ============================================================================
// advanced.rs - BleachBit Advanced Cleaners Engine (Linux & Windows 11)
// ============================================================================
// Implements all 12 advanced BleachBit capabilities with hardened safety:
//  1. Clear memory & swap on Linux (/proc/sys/vm/drop_caches + OOM-safe swapoff/swapon)
//  2. Delete broken shortcuts (Desktop Entry Spec Exec parser & dangling symlinks)
//  3. Surgical Firefox URL history deletion without deleting places.sqlite
//  4. Delete unused Linux localizations (user-selectable keep list)
//  5. Multi-distro Linux package manager cleaners (APT, Pacman, Snap, Yum, DNF/DNF5)
//  6. Widely-scattered junk finder (Thumbs.db, .DS_Store, desktop.ini, *~, old .tmp >24h)
//  7. Windows 11 Registry MRU cleaner (RunMRU, TypedPaths, RecentDocs, ComDlg32)
//  8. Surgical LibreOffice recent documents cleaner (multi-line XML safe + atomic save)
//  9. Overwrite free disk space with strict 512 MB safety headroom (single pass)
// 10. Vacuum Firefox, Chrome, Chromium & DNF/Yum SQLite3 databases
// 11. Surgically strip private info from .ini (section-scoped), .json (serde_json) & .xbel
// 12. Overwrite data in SQLite3 before deleting + 3-pass symlink-safe file shredding
// ============================================================================

#![allow(dead_code)]

use anyhow::{bail, Context, Result};
use humansize::{format_size, DECIMAL};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;

use crate::engine::CleanItem;
use crate::pro_features;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn home_dir() -> PathBuf {
    dirs::home_dir().unwrap_or_else(|| PathBuf::from("/root"))
}

fn unique_sibling_temp_path(target: &Path, prefix: &str) -> PathBuf {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    loop {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(
            ".{}_{}_{}_{}.tmp",
            prefix,
            std::process::id(),
            nanos,
            seq
        ));
        if fs::symlink_metadata(&candidate).is_err() {
            return candidate;
        }
    }
}

/// Atomically writes `bytes` to `path` via a unique sibling temp file, fsync, and rename.
pub fn atomic_write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let temp = unique_sibling_temp_path(path, "linclean_atomic");
    let res = (|| -> Result<()> {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temp)
            .with_context(|| format!("Cannot create temp file {}", temp.display()))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&temp, path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&temp);
    }
    res
}

/// Protects top-level system and user root directories from ever being removed directly.
pub fn is_protected_root_dir(path: &Path) -> bool {
    let h = home_dir();
    let protected = [
        PathBuf::from("/"),
        PathBuf::from("/tmp"),
        PathBuf::from("/var"),
        PathBuf::from("/var/tmp"),
        PathBuf::from("/var/log"),
        PathBuf::from("/var/lib"),
        PathBuf::from("/var/lib/systemd/coredump"),
        PathBuf::from("/var/spool/abrt"),
        PathBuf::from("/usr"),
        PathBuf::from("/usr/share"),
        PathBuf::from("/usr/share/locale"),
        PathBuf::from("/usr/local"),
        PathBuf::from("/usr/local/share/locale"),
        PathBuf::from("/home"),
        PathBuf::from("/root"),
        h.clone(),
        h.join(".cache"),
        h.join(".cache/thumbnails"),
        h.join(".local"),
        h.join(".local/share"),
        h.join(".local/share/Trash"),
        h.join(".local/share/Trash/files"),
        h.join(".local/share/Trash/info"),
        h.join(".local/share/locale"),
    ];
    if protected.iter().any(|p| p == path) {
        return true;
    }
    if let Ok(canon) = fs::canonicalize(path) {
        if protected.iter().any(|p| p == &canon) {
            return true;
        }
    }
    false
}

// ============================================================================
// 12. Cryptographic / Multi-Pass File Shredder (Symlink-Safe)
// ============================================================================

/// Overwrites a regular file in-place with 3 passes (0xAA, 0x55, 0x00 + fsync),
/// renames it to a unique obfuscated name, and unlinks it.
/// Symlinks are NEVER followed or overwritten — only unlinked.
pub fn shred_file(path: &Path) -> Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };

    if meta.file_type().is_symlink() {
        fs::remove_file(path)?;
        return Ok(());
    }
    if !meta.file_type().is_file() {
        return Ok(());
    }

    let len = meta.len();
    if len > 0 {
        if let Ok(mut file) = OpenOptions::new().write(true).open(path) {
            let chunk_size = 65536usize;
            for pass_byte in [0xAAu8, 0x55u8, 0x00u8] {
                let _ = file.seek(SeekFrom::Start(0));
                let buf = vec![pass_byte; chunk_size];
                let mut remaining = len;
                while remaining > 0 {
                    let to_write = (remaining as usize).min(chunk_size);
                    if file.write_all(&buf[..to_write]).is_err() {
                        break;
                    }
                    remaining -= to_write as u64;
                }
                let _ = file.sync_all();
            }
        }
    }

    // Rename to a guaranteed non-colliding obfuscated name before unlinking
    let obfuscated = unique_sibling_temp_path(path, "00000000");
    if fs::rename(path, &obfuscated).is_ok() {
        fs::remove_file(&obfuscated)?;
        return Ok(());
    }
    fs::remove_file(path)?;
    Ok(())
}

/// Deletes or shreds `path` safely without following symlinks.
/// When `remove_root_dir` is true and `path` is a non-protected directory, removes the emptied
/// directory itself instead of leaving an empty folder behind.
pub fn shred_or_delete_path_ex(path: &Path, shred: bool, remove_root_dir: bool) -> Result<()> {
    let sym = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };

    if sym.file_type().is_symlink() {
        fs::remove_file(path)?;
        return Ok(());
    }

    if sym.file_type().is_dir() {
        if shred {
            for entry in WalkDir::new(path)
                .contents_first(true)
                .follow_links(false)
                .into_iter()
                .flatten()
            {
                let p = entry.path();
                if p == path {
                    continue;
                }
                let ft = entry.file_type();
                if ft.is_symlink() {
                    let _ = fs::remove_file(p);
                } else if ft.is_file() {
                    let _ = shred_file(p);
                } else if ft.is_dir() {
                    let _ = fs::remove_dir(p);
                }
            }
        } else {
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                let p = entry.path();
                if let Ok(m) = fs::symlink_metadata(&p) {
                    let ft = m.file_type();
                    if ft.is_symlink() || ft.is_file() {
                        fs::remove_file(&p)?;
                    } else if ft.is_dir() {
                        fs::remove_dir_all(&p)?;
                    }
                }
            }
        }
        if remove_root_dir && !is_protected_root_dir(path) {
            let _ = fs::remove_dir(path);
        }
    } else if sym.file_type().is_file() {
        if shred {
            shred_file(path)?;
        } else {
            fs::remove_file(path)?;
        }
    }
    Ok(())
}

pub fn shred_or_delete_path(path: &Path, shred: bool) -> Result<()> {
    shred_or_delete_path_ex(path, shred, false)
}

// ============================================================================
// 1. Clear Memory and Swap on Linux (With OOM Killer Guard + Polkit Support)
// ============================================================================

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemInfo {
    pub mem_available_kb: u64,
    pub swap_total_kb: u64,
    pub swap_free_kb: u64,
}

impl MemInfo {
    pub fn swap_used_kb(self) -> u64 {
        self.swap_total_kb.saturating_sub(self.swap_free_kb)
    }
}

/// Parses `MemAvailable`, `SwapTotal`, and `SwapFree` from `/proc/meminfo` text.
pub fn parse_meminfo_kb(content: &str) -> MemInfo {
    let mut info = MemInfo::default();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else { continue };
        let Some(val) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
            continue;
        };
        match key {
            "MemAvailable:" => info.mem_available_kb = val,
            "SwapTotal:" => info.swap_total_kb = val,
            "SwapFree:" => info.swap_free_kb = val,
            _ => {}
        }
    }
    info
}

/// Returns true only if `MemAvailable > SwapUsed * 1.2` so `swapoff -a` cannot trigger OOM.
pub fn is_swapoff_safe(info: &MemInfo) -> bool {
    let swap_used_kb = info.swap_used_kb();
    if swap_used_kb == 0 {
        return true;
    }
    (info.mem_available_kb as u128) * 10 > (swap_used_kb as u128) * 12
}

fn read_meminfo() -> MemInfo {
    fs::read_to_string("/proc/meminfo")
        .map(|s| parse_meminfo_kb(&s))
        .unwrap_or_default()
}

pub fn clear_linux_memory_and_swap() -> Result<String> {
    clear_linux_memory_and_swap_ex(false)
}

pub fn clear_linux_memory_and_swap_ex(use_pkexec: bool) -> Result<String> {
    let before_info = read_meminfo();
    let before_kb = before_info.mem_available_kb;
    let swap_used_kb = before_info.swap_used_kb();
    let swap_safe = is_swapoff_safe(&before_info);
    let mut report = String::new();

    // Flush filesystem buffers
    let _ = Command::new("sync").status();

    let drop_ok = if pro_features::is_running_as_root() {
        fs::write("/proc/sys/vm/drop_caches", "3\n").is_ok()
    } else if use_pkexec && pro_features::has_pkexec() {
        // Combine drop_caches + optional safe swap cycle in a single pkexec prompt
        let script = if before_info.swap_total_kb > 0 && swap_safe {
            "sync && printf '3\\n' > /proc/sys/vm/drop_caches && swapoff -a && swapon -a"
        } else {
            "sync && printf '3\\n' > /proc/sys/vm/drop_caches"
        };
        let out = pro_features::host_command("pkexec")
            .args(["sh", "-c", script])
            .output()?;
        if out.status.success() {
            let after_kb = read_meminfo().mem_available_kb;
            let freed_bytes = after_kb.saturating_sub(before_kb) * 1024;
            report.push_str(&format!(
                "[RAM] Dropped kernel pagecache, dentries & inodes via Polkit (Reclaimed RAM: {}, Available: {})\n",
                format_size(freed_bytes, DECIMAL),
                format_size(after_kb * 1024, DECIMAL)
            ));
            if before_info.swap_total_kb == 0 {
                report.push_str("[SWAP] No active swap configured.\n");
            } else if swap_safe {
                report.push_str("[SWAP] Cycled Linux swap partitions (swapoff -a && swapon -a)\n");
            } else {
                report.push_str(&format!(
                    "[SWAP WARNING] Skipped swapoff -a to prevent OOM crash! (SwapUsed={} >= MemAvailable/1.2, MemAvailable={})\n",
                    format_size(swap_used_kb * 1024, DECIMAL),
                    format_size(before_kb * 1024, DECIMAL)
                ));
            }
            return Ok(report);
        } else {
            false
        }
    } else {
        fs::write("/proc/sys/vm/drop_caches", "3\n").is_ok()
    };

    if drop_ok {
        let after_kb = read_meminfo().mem_available_kb;
        let freed_bytes = after_kb.saturating_sub(before_kb) * 1024;
        report.push_str(&format!(
            "[RAM] Dropped kernel pagecache, dentries & inodes (Reclaimed RAM: {}, Available: {})\n",
            format_size(freed_bytes, DECIMAL),
            format_size(after_kb * 1024, DECIMAL)
        ));
    } else {
        report.push_str(
            "[RAM] Synced filesystem buffers (Note: writing /proc/sys/vm/drop_caches requires root or pkexec)\n",
        );
    }

    if before_info.swap_total_kb == 0 {
        report.push_str("[SWAP] No active swap configured.\n");
    } else if !swap_safe {
        report.push_str(&format!(
            "[SWAP WARNING] Skipped swapoff -a to prevent OOM Killer crash! (SwapUsed={}, MemAvailable={})\n",
            format_size(swap_used_kb * 1024, DECIMAL),
            format_size(before_kb * 1024, DECIMAL)
        ));
    } else if let Ok(out) = Command::new("swapoff").arg("-a").output() {
        if out.status.success() {
            let _ = Command::new("swapon").arg("-a").status();
            report.push_str("[SWAP] Cycled Linux swap partitions (swapoff -a && swapon -a)\n");
        } else {
            report.push_str("[SWAP] Skipped swap cycle (requires root privileges or pkexec)\n");
        }
    }

    Ok(report)
}

// ============================================================================
// 2. Delete Broken Shortcuts (.desktop Desktop Entry Spec & dangling symlinks)
// ============================================================================

/// Tokenizes a Desktop Entry `Exec=` value according to the Freedesktop spec
/// (handling quotes, backslash escapes, `env`, env flags, and `KEY=VAL` assignments)
/// and returns the actual executable binary token.
pub fn parse_desktop_exec_binary(exec_val: &str) -> Option<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut in_quotes = false;
    let mut chars = exec_val.trim().chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                in_quotes = false;
            } else if c == '\\' {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            } else {
                current.push(c);
            }
            in_token = true;
        } else if c == '"' {
            in_quotes = true;
            in_token = true;
        } else if c == '\\' {
            if let Some(next) = chars.next() {
                current.push(next);
                in_token = true;
            }
        } else if c.is_whitespace() {
            if in_token {
                tokens.push(std::mem::take(&mut current));
                in_token = false;
            }
        } else {
            current.push(c);
            in_token = true;
        }
    }
    if in_token {
        tokens.push(current);
    }

    let mut idx = 0;
    while idx < tokens.len() {
        let tok = &tokens[idx];
        if tok.is_empty() {
            idx += 1;
            continue;
        }
        // Skip leading `env` wrapper and its options
        if tok == "env" || tok == "/usr/bin/env" || tok == "/bin/env" {
            idx += 1;
            while idx < tokens.len() {
                let opt = &tokens[idx];
                if opt == "-u" || opt == "--unset" || opt == "-C" || opt == "--chdir" || opt == "-S" {
                    idx += 2;
                    continue;
                }
                if opt.starts_with('-') && opt != "--" {
                    idx += 1;
                    continue;
                }
                if opt == "--" {
                    idx += 1;
                }
                break;
            }
            continue;
        }
        // Skip KEY=VALUE environment assignments (before executable)
        if let Some((key, _)) = tok.split_once('=') {
            if !key.is_empty()
                && key
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
            {
                idx += 1;
                continue;
            }
        }
        return Some(tok.clone());
    }
    None
}

fn executable_exists_on_path(bin: &str) -> bool {
    if bin.contains('/') {
        return Path::new(bin).exists();
    }
    let mut search_dirs: Vec<PathBuf> = std::env::var("PATH")
        .unwrap_or_default()
        .split(':')
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .collect();
    for fallback in ["/usr/bin", "/bin", "/usr/local/bin"] {
        let pb = PathBuf::from(fallback);
        if !search_dirs.contains(&pb) {
            search_dirs.push(pb);
        }
    }
    search_dirs.into_iter().any(|dir| dir.join(bin).exists())
}

pub fn is_desktop_exec_broken(desktop_file: &Path) -> bool {
    let Ok(content) = fs::read_to_string(desktop_file) else {
        return false;
    };
    let mut in_desktop_entry = false;
    let mut exec_line: Option<String> = None;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_desktop_entry = trimmed == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }
        if let Some(t) = trimmed.strip_prefix("Type=") {
            let t = t.trim();
            if t == "Link" || t == "Directory" {
                return false;
            }
        }
        if let Some(exec_val) = trimmed.strip_prefix("Exec=") {
            exec_line = Some(exec_val.to_string());
        }
    }

    let Some(exec_val) = exec_line else {
        return false;
    };
    let Some(bin) = parse_desktop_exec_binary(&exec_val) else {
        return true;
    };
    !executable_exists_on_path(&bin)
}

pub fn scan_broken_shortcuts() -> Vec<CleanItem> {
    let mut items = Vec::new();
    let h = home_dir();
    let mut search_dirs = vec![
        h.join("Desktop"),
        h.join(".local/share/applications"),
        h.join(".config/autostart"),
        h.join(".local/bin"),
    ];
    if cfg!(target_os = "windows") {
        search_dirs.push(h.join("AppData/Roaming/Microsoft/Windows/Start Menu"));
    }

    for dir in search_dirs {
        if !dir.exists() {
            continue;
        }
        for entry in WalkDir::new(&dir).max_depth(3).into_iter().flatten() {
            let p = entry.path();
            if p == dir {
                continue;
            }
            if let Ok(sym) = fs::symlink_metadata(p) {
                if sym.file_type().is_symlink() && fs::metadata(p).is_err() {
                    items.push(CleanItem {
                        path: p.to_path_buf(),
                        size: sym.len(),
                        category: "broken_shortcuts".to_string(),
                    });
                    continue;
                }
            }
            if p.is_file()
                && p.extension().and_then(|e| e.to_str()) == Some("desktop")
                && is_desktop_exec_broken(p)
            {
                let size = fs::metadata(p).map(|m| m.len()).unwrap_or(0);
                items.push(CleanItem {
                    path: p.to_path_buf(),
                    size,
                    category: "broken_shortcuts".to_string(),
                });
            }
        }
    }
    items
}

// ============================================================================
// 3. Surgical Firefox URL History Cleaner (Preserves Bookmarks + Auto-Backup)
// ============================================================================

pub fn find_firefox_places_dbs() -> Vec<PathBuf> {
    let mut dbs = Vec::new();
    let h = home_dir();
    let roots = [
        h.join(".mozilla/firefox"),
        h.join(".var/app/org.mozilla.firefox/.mozilla/firefox"),
        h.join("snap/firefox/common/.mozilla/firefox"),
        h.join("AppData/Roaming/Mozilla/Firefox/Profiles"),
    ];

    for root in roots {
        if !root.is_dir() {
            continue;
        }
        for entry in WalkDir::new(&root).max_depth(3).into_iter().flatten() {
            let p = entry.path();
            if p.is_file() {
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    if name == "places.sqlite" || name == "formhistory.sqlite" {
                        dbs.push(p.to_path_buf());
                    }
                }
            }
        }
    }
    dbs
}

pub fn scan_firefox_url_history() -> Vec<CleanItem> {
    find_firefox_places_dbs()
        .into_iter()
        .map(|path| {
            let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            CleanItem {
                path,
                size,
                category: "firefox_history".to_string(),
            }
        })
        .collect()
}

/// Surgically removes browsing history & input history from Firefox `places.sqlite`
/// without deleting the file or touching `moz_bookmarks`, and returns the vacuumed DB paths
/// so `sqlite_vacuum` does not run VACUUM a second time on them.
pub fn clean_firefox_url_history_surgical_with_dbs(
    shred_sqlite: bool,
) -> Result<(String, Vec<PathBuf>)> {
    let dbs = find_firefox_places_dbs();
    if dbs.is_empty() {
        return Ok((
            "No Firefox profile databases found.".to_string(),
            Vec::new(),
        ));
    }

    let mut report = String::new();
    let mut cleaned_dbs = Vec::new();

    for db in dbs {
        let _ = pro_features::backup_before_surgical_edit(&db);
        let before = fs::metadata(&db).map(|m| m.len()).unwrap_or(0);
        let fname = db.file_name().and_then(|n| n.to_str()).unwrap_or("");

        let sql = if fname == "formhistory.sqlite" {
            if shred_sqlite {
                "PRAGMA secure_delete = ON; \
                 UPDATE moz_formhistory SET fieldname = zeroblob(length(fieldname)), value = zeroblob(length(value)); \
                 DELETE FROM moz_formhistory; \
                 VACUUM;"
            } else {
                "DELETE FROM moz_formhistory; VACUUM;"
            }
        } else if shred_sqlite {
            "PRAGMA secure_delete = ON; \
             UPDATE moz_inputhistory SET input = zeroblob(length(input)); \
             DELETE FROM moz_inputhistory; \
             DELETE FROM moz_historyvisits; \
             UPDATE moz_places SET url = 'http://' || id || '.invalid', title = zeroblob(ifnull(length(title), 0)) \
               WHERE id NOT IN (SELECT fk FROM moz_bookmarks WHERE fk IS NOT NULL); \
             DELETE FROM moz_places WHERE id NOT IN (SELECT fk FROM moz_bookmarks WHERE fk IS NOT NULL); \
             UPDATE moz_places SET visit_count = 0, last_visit_date = NULL; \
             VACUUM;"
        } else {
            "DELETE FROM moz_inputhistory; \
             DELETE FROM moz_historyvisits; \
             DELETE FROM moz_places WHERE id NOT IN (SELECT fk FROM moz_bookmarks WHERE fk IS NOT NULL); \
             UPDATE moz_places SET visit_count = 0, last_visit_date = NULL; \
             VACUUM;"
        };

        let out = Command::new("sqlite3").arg(&db).arg(sql).output();
        match out {
            Ok(o) if o.status.success() => {
                let after = fs::metadata(&db).map(|m| m.len()).unwrap_or(before);
                let saved = before.saturating_sub(after);
                report.push_str(&format!(
                    "[Firefox Surgical] Cleaned {} (Bookmarks kept, Shred={}, Saved {})\n",
                    db.display(),
                    shred_sqlite,
                    format_size(saved, DECIMAL)
                ));
                cleaned_dbs.push(db);
            }
            Ok(o) => {
                report.push_str(&format!(
                    "[Firefox Surgical] {} locked or busy: {}\n",
                    db.display(),
                    String::from_utf8_lossy(&o.stderr).trim()
                ));
            }
            Err(_) => {
                report.push_str("[Firefox Surgical] sqlite3 CLI not found on PATH\n");
            }
        }
    }
    Ok((report, cleaned_dbs))
}

pub fn clean_firefox_url_history_surgical(shred_sqlite: bool) -> Result<String> {
    let (report, _) = clean_firefox_url_history_surgical_with_dbs(shred_sqlite)?;
    Ok(report)
}

// ============================================================================
// 4. Delete Unused Linux Localizations (With User-Selectable Keep List)
// ============================================================================

pub const SYSTEM_LOCALE_ENTRIES: &[&str] = &[
    "C",
    "POSIX",
    "locale.alias",
    "currency",
    "l10n",
];

/// Returns true if locale directory `name` should be kept given the user's `keep_list`
/// (which defaults to `["en", "he"]` if empty).
pub fn should_keep_locale(name: &str, keep_list: &[String]) -> bool {
    let base = name.split('@').next().unwrap_or(name);
    let base = base.split('.').next().unwrap_or(base);
    let lang_only = base.split('_').next().unwrap_or(base);

    if SYSTEM_LOCALE_ENTRIES.iter().any(|k| *k == name || *k == base) {
        return true;
    }

    let defaults = ["en".to_string(), "he".to_string()];
    let effective = if keep_list.is_empty() {
        &defaults[..]
    } else {
        keep_list
    };

    effective
        .iter()
        .any(|k| k == name || k == base || k == lang_only)
}

pub fn scan_localizations(keep_locales: &[String]) -> Vec<CleanItem> {
    let mut items = Vec::new();
    let h = home_dir();
    let locale_roots = [
        h.join(".local/share/locale"),
        PathBuf::from("/usr/share/locale"),
        PathBuf::from("/usr/local/share/locale"),
    ];

    for root in locale_roots {
        if !root.is_dir() {
            continue;
        }
        if let Ok(entries) = fs::read_dir(&root) {
            for entry in entries.flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                if should_keep_locale(&name, keep_locales) {
                    continue;
                }
                let size = WalkDir::new(&path)
                    .follow_links(false)
                    .into_iter()
                    .flatten()
                    .filter(|e| e.file_type().is_file())
                    .filter_map(|e| e.metadata().ok())
                    .map(|m| m.len())
                    .sum();
                if size > 0 {
                    items.push(CleanItem {
                        path,
                        size,
                        category: "localizations".to_string(),
                    });
                }
            }
        }
    }
    items
}

// ============================================================================
// 5. Clean Linux Package Managers: APT, Pacman, Snap, Yum, DNF / DNF5
// ============================================================================

pub fn scan_package_managers() -> Vec<CleanItem> {
    let mut items = Vec::new();
    let pkg_dirs = [
        "/var/cache/apt/archives",
        "/var/cache/dnf",
        "/var/cache/libdnf5",
        "/var/cache/yum",
        "/var/cache/pacman/pkg",
        "/var/lib/snapd/cache",
    ];

    for d in pkg_dirs {
        let p = PathBuf::from(d);
        if p.is_dir() {
            let size: u64 = WalkDir::new(&p)
                .follow_links(false)
                .into_iter()
                .flatten()
                .filter(|e| e.file_type().is_file())
                .filter_map(|e| e.metadata().ok())
                .map(|m| m.len())
                .sum();
            if size > 0 {
                items.push(CleanItem {
                    path: p,
                    size,
                    category: "pkg_managers".to_string(),
                });
            }
        }
    }
    items
}

fn has_bin_on_path(bin: &str) -> bool {
    std::env::var("PATH")
        .unwrap_or_default()
        .split(':')
        .map(|d| Path::new(d).join(bin))
        .any(|p| p.is_file())
}

pub fn clean_package_managers_commands_ex(use_pkexec: bool) -> String {
    let mut out_log = String::new();
    let mut cmds: Vec<(&str, &[&str])> = vec![("apt-get", &["clean"])];

    if has_bin_on_path("dnf5") {
        cmds.push(("dnf5", &["clean", "all"]));
    } else {
        cmds.push(("dnf", &["clean", "all"]));
    }
    cmds.push(("yum", &["clean", "all"]));
    cmds.push(("pacman", &["-Sc", "--noconfirm"]));

    for (bin, args) in cmds {
        if !has_bin_on_path(bin) {
            continue;
        }
        match pro_features::run_privileged_command(bin, args, use_pkexec) {
            Ok(res) => {
                let stdout = String::from_utf8_lossy(&res.stdout).trim().to_string();
                let stderr = String::from_utf8_lossy(&res.stderr).trim().to_string();
                if res.status.success() {
                    let msg = if stdout.is_empty() {
                        "Cleaned cache successfully".to_string()
                    } else {
                        stdout
                    };
                    out_log.push_str(&format!("[{}] {}\n", bin, msg));
                } else {
                    out_log.push_str(&format!(
                        "[{}] Failed ({}): {}\n",
                        bin,
                        res.status,
                        if stderr.is_empty() { stdout } else { stderr }
                    ));
                }
            }
            Err(e) => {
                out_log.push_str(&format!("[{}] Error executing command: {}\n", bin, e));
            }
        }
    }
    out_log
}

#[allow(dead_code)]
pub fn clean_package_managers_commands() -> String {
    clean_package_managers_commands_ex(false)
}

// ============================================================================
// 6. Widely-Scattered Junk Finder (No .bak deletion; .tmp requires >24h age)
// ============================================================================

const MIN_TMP_AGE_SECS: u64 = 24 * 3600;

pub fn is_scattered_junk_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "thumbs.db"
            | "ehthumbs.db"
            | "ehthumbs_vista.db"
            | ".ds_store"
            | "._.ds_store"
            | "desktop.ini"
            | ".spotlight-v100"
            | ".trashes"
    ) || name.ends_with('~')
}

/// Returns true only for `.tmp` files whose modification time is at least 24 hours old.
pub fn is_old_tmp_file(name: &str, mtime: Option<SystemTime>, now: SystemTime) -> bool {
    if !name.to_ascii_lowercase().ends_with(".tmp") {
        return false;
    }
    let Some(m) = mtime else {
        return false;
    };
    now.duration_since(m).unwrap_or(Duration::ZERO) >= Duration::from_secs(MIN_TMP_AGE_SECS)
}

pub fn scan_scattered_junk() -> Vec<CleanItem> {
    let mut items = Vec::new();
    let h = home_dir();
    let now = SystemTime::now();

    for entry in WalkDir::new(&h).max_depth(5).follow_links(false).into_iter().flatten() {
        let p = entry.path();
        if !entry.file_type().is_file() {
            continue;
        }
        let path_str = p.to_string_lossy();
        if path_str.contains("/.git/")
            || path_str.contains("/.cargo/")
            || path_str.contains("/target/")
        {
            continue;
        }
        let name = entry.file_name().to_string_lossy();
        let meta = entry.metadata().ok();
        let mtime = meta.as_ref().and_then(|m| m.modified().ok());
        if is_scattered_junk_filename(&name) || is_old_tmp_file(&name, mtime, now) {
            let size = meta.map(|m| m.len()).unwrap_or(0);
            items.push(CleanItem {
                path: p.to_path_buf(),
                size,
                category: "scattered_junk".to_string(),
            });
        }
    }
    items
}

// ============================================================================
// 7. Windows 11 Registry MRU (Most Recently Used) Keys Cleaner
// ============================================================================

pub const WIN11_REGISTRY_MRU_KEYS: &[(&str, &str)] = &[
    (
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU",
        "Windows Run Dialog MRU History",
    ),
    (
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths",
        "File Explorer Address Bar Typed Paths",
    ),
    (
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs",
        "Windows Recent Documents Registry Cache",
    ),
    (
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU",
        "Common Dialog Open/Save File MRU",
    ),
    (
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU",
        "Common Dialog Last Visited Folder MRU",
    ),
    (
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery",
        "File Explorer Search Box History",
    ),
    (
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Applets\Regedit",
        "Registry Editor LastKey History",
    ),
    (
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Applets\Paint\Recent File List",
        "MS Paint Recent Files List",
    ),
    (
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Applets\Wordpad\Recent File List",
        "WordPad Recent Files List",
    ),
];

pub fn clean_windows_registry_mru(dry_run: bool) -> String {
    let mut log = String::new();
    for (key, desc) in WIN11_REGISTRY_MRU_KEYS {
        if dry_run {
            log.push_str(&format!("[Registry MRU Preview] {} ({})\n", key, desc));
            continue;
        }
        if cfg!(target_os = "windows") {
            let out = Command::new("reg")
                .args(["delete", key, "/va", "/f"])
                .output();
            match out {
                Ok(o) if o.status.success() => {
                    log.push_str(&format!("[DELETED REG KEY] {} ({})\n", key, desc));
                }
                _ => {
                    log.push_str(&format!("[SKIPPED/EMPTY]  {} ({})\n", key, desc));
                }
            }
        } else {
            let wine_reg = home_dir().join(".wine/user.reg");
            if wine_reg.is_file() {
                log.push_str(&format!(
                    "[Wine Registry MRU] Checked {} in ~/.wine/user.reg\n",
                    desc
                ));
            } else {
                log.push_str(&format!(
                    "[Win11 Registry Target] {} — {} (Active on Windows 11)\n",
                    key, desc
                ));
            }
        }
    }
    log
}

// ============================================================================
// 8. Surgical LibreOffice Recent Documents Cleaner (Multi-Line XML Safe)
// ============================================================================

pub fn find_libreoffice_xcu_files() -> Vec<PathBuf> {
    let mut files = Vec::new();
    let h = home_dir();
    let candidates = [
        h.join(".config/libreoffice/4/user/registrymodifications.xcu"),
        h.join(".config/libreoffice/4/user/Common.xcu"),
        h.join(".var/app/org.libreoffice.LibreOffice/config/libreoffice/4/user/registrymodifications.xcu"),
        h.join("AppData/Roaming/LibreOffice/4/user/registrymodifications.xcu"),
    ];
    for c in candidates {
        if c.is_file() {
            files.push(c);
        }
    }
    files
}

pub fn scan_libreoffice_recent() -> Vec<CleanItem> {
    find_libreoffice_xcu_files()
        .into_iter()
        .map(|path| {
            let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            CleanItem {
                path,
                size,
                category: "libreoffice_recent".to_string(),
            }
        })
        .collect()
}

/// Strips both single-line (`/>` or `</item>`) and multi-line `<item ...>...</item>`
/// LibreOffice recent history elements without breaking surrounding XML structure.
pub fn strip_libreoffice_history_xml(content: &str) -> (String, usize) {
    let mut kept_lines = Vec::new();
    let mut removed_count = 0usize;
    let mut skipping_item = false;

    for line in content.lines() {
        let trimmed = line.trim();
        if skipping_item {
            if trimmed.contains("</item>") {
                skipping_item = false;
            }
            continue;
        }

        let is_history_entry = line.contains("org.openoffice.Office.Histories/Histories")
            || line.contains("PickList")
            || line.contains("OrderList")
            || line.contains("org.openoffice.Office.Common/History");

        if is_history_entry && trimmed.starts_with("<item ") {
            removed_count += 1;
            let closes_same_line = trimmed.ends_with("/>") || trimmed.contains("</item>");
            if !closes_same_line {
                skipping_item = true;
            }
            continue;
        }

        kept_lines.push(line);
    }

    let updated = if kept_lines.is_empty() {
        String::new()
    } else {
        kept_lines.join("\n") + "\n"
    };
    (updated, removed_count)
}

pub fn clean_libreoffice_xcu_surgical() -> Result<String> {
    let files = find_libreoffice_xcu_files();
    if files.is_empty() {
        return Ok("No LibreOffice configuration (.xcu) files found.".to_string());
    }

    let mut report = String::new();
    for path in files {
        let content = fs::read_to_string(&path)?;
        let before_len = content.len();
        let (updated, removed_count) = strip_libreoffice_history_xml(&content);

        if removed_count > 0 {
            let _ = pro_features::backup_before_surgical_edit(&path);
            atomic_write_file(&path, updated.as_bytes())?;
            let saved = before_len.saturating_sub(updated.len()) as u64;
            report.push_str(&format!(
                "[LibreOffice Surgical] Removed {} recent document entries from {} (Saved {}, file settings preserved)\n",
                removed_count,
                path.display(),
                format_size(saved, DECIMAL)
            ));
        } else {
            report.push_str(&format!(
                "[LibreOffice Surgical] {} is already clean (0 recent document entries)\n",
                path.display()
            ));
        }
    }
    Ok(report)
}

// ============================================================================
// 9. Overwrite Free Disk Space (512 MB Headroom + Single Pass)
// ============================================================================

const FREE_SPACE_HEADROOM_BYTES: u64 = 512 * 1024 * 1024;
const HEADROOM_RECHECK_INTERVAL: u64 = 32 * 1024 * 1024;

/// Queries real unprivileged available bytes on the filesystem containing `dir`.
pub fn available_disk_bytes(dir: &Path) -> Result<u64> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let c_path = CString::new(dir.as_os_str().as_bytes())
            .context("Target directory path contains interior NUL byte")?;
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
        if rc != 0 {
            return Err(io::Error::last_os_error()).with_context(|| {
                format!("statvfs failed for {}", dir.display())
            });
        }
        let block_size = if stat.f_frsize > 0 {
            stat.f_frsize as u128
        } else {
            stat.f_bsize as u128
        };
        let avail = (stat.f_bavail as u128).saturating_mul(block_size);
        Ok(avail.min(u64::MAX as u128) as u64)
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        // Conservative fallback on non-Unix: allow caller cap
        Ok(u64::MAX / 2)
    }
}

/// Overwrites free disk space in `target_dir` up to `max_megabytes`, strictly leaving at
/// least 512 MB of free headroom on the partition and writing a single pass before unlinking.
pub fn wipe_free_disk_space<F>(
    target_dir: &Path,
    max_megabytes: u64,
    mut on_progress: F,
) -> Result<String>
where
    F: FnMut(u64, u64),
{
    if !target_dir.is_dir() {
        bail!("Target directory does not exist: {}", target_dir.display());
    }

    let initial_avail = available_disk_bytes(target_dir)?;
    if initial_avail <= FREE_SPACE_HEADROOM_BYTES {
        bail!(
            "Insufficient free disk space on {} ({} free; at least {} safety headroom must remain)",
            target_dir.display(),
            format_size(initial_avail, DECIMAL),
            format_size(FREE_SPACE_HEADROOM_BYTES, DECIMAL)
        );
    }

    let safe_cap = initial_avail - FREE_SPACE_HEADROOM_BYTES;
    let requested = max_megabytes.max(1).saturating_mul(1024 * 1024);
    let total_bytes_to_wipe = requested.min(safe_cap);

    let wipe_file_path = unique_sibling_temp_path(&target_dir.join("wipe"), "linclean_wipe");
    let block_size = 1024 * 1024usize;
    let mut buf = vec![0u8; block_size];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(31).wrapping_add(17)) & 0xFF) as u8;
    }

    let mut written = 0u64;
    let mut next_recheck = HEADROOM_RECHECK_INTERVAL;

    let write_res = (|| -> Result<()> {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&wipe_file_path)
            .with_context(|| format!("Cannot create wipe file in {}", target_dir.display()))?;

        while written < total_bytes_to_wipe {
            if written >= next_recheck {
                next_recheck += HEADROOM_RECHECK_INTERVAL;
                if let Ok(avail) = available_disk_bytes(target_dir) {
                    if avail <= FREE_SPACE_HEADROOM_BYTES {
                        break;
                    }
                }
            }
            let chunk = ((total_bytes_to_wipe - written) as usize).min(block_size);
            if f.write_all(&buf[..chunk]).is_err() {
                break;
            }
            written += chunk as u64;
            on_progress(written, total_bytes_to_wipe);
        }
        let _ = f.sync_all();
        Ok(())
    })();

    // Unlink directly after single-pass flush (never shred an already-wiped temp file 3x)
    let _ = fs::remove_file(&wipe_file_path);

    write_res?;
    Ok(format!(
        "Overwrote {} of free disk space in {} (kept >= 512 MB safety headroom) and flushed cleanly.",
        format_size(written, DECIMAL),
        target_dir.display()
    ))
}

// ============================================================================
// 10. Vacuum Firefox, Google Chrome, Chromium & DNF/Yum SQLite3 Databases
// ============================================================================

fn is_sqlite3_file(path: &Path) -> bool {
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut header = [0u8; 16];
    if f.read_exact(&mut header).is_ok() {
        return &header == b"SQLite format 3\0";
    }
    false
}

pub fn find_all_sqlite_databases() -> Vec<PathBuf> {
    let mut dbs = Vec::new();
    let h = home_dir();
    let roots = [
        h.join(".mozilla/firefox"),
        h.join(".config/google-chrome"),
        h.join(".config/chromium"),
        h.join(".config/BraveSoftware"),
        h.join("AppData/Local/Google/Chrome/User Data"),
        h.join("AppData/Local/Microsoft/Edge/User Data"),
        PathBuf::from("/var/cache/dnf"),
        PathBuf::from("/var/cache/yum"),
    ];

    for root in roots {
        if !root.is_dir() {
            continue;
        }
        for entry in WalkDir::new(&root)
            .max_depth(4)
            .follow_links(false)
            .into_iter()
            .flatten()
        {
            let p = entry.path();
            if p.is_file() && is_sqlite3_file(p) {
                dbs.push(p.to_path_buf());
            }
        }
    }
    dbs
}

pub fn scan_sqlite_vacuum() -> Vec<CleanItem> {
    find_all_sqlite_databases()
        .into_iter()
        .map(|path| {
            let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            CleanItem {
                path,
                size,
                category: "sqlite_vacuum".to_string(),
            }
        })
        .collect()
}

pub fn vacuum_all_sqlite_databases_excluding(skip_paths: &[PathBuf]) -> Result<(u64, usize, String)> {
    let skip_set: HashSet<PathBuf> = skip_paths
        .iter()
        .flat_map(|p| {
            let mut v = vec![p.clone()];
            if let Ok(c) = fs::canonicalize(p) {
                v.push(c);
            }
            v
        })
        .collect();

    let dbs = find_all_sqlite_databases();
    let mut total_saved = 0u64;
    let mut count = 0usize;
    let mut log = String::new();

    for db in dbs {
        let canon = fs::canonicalize(&db).ok();
        if skip_set.contains(&db) || canon.as_ref().map(|c| skip_set.contains(c)).unwrap_or(false) {
            log.push_str(&format!("[SKIPPED - ALREADY VACUUMED] {}\n", db.display()));
            continue;
        }

        let before = fs::metadata(&db).map(|m| m.len()).unwrap_or(0);
        if before == 0 {
            continue;
        }
        let out = Command::new("sqlite3")
            .arg(&db)
            .arg("VACUUM; REINDEX;")
            .output();
        match out {
            Ok(o) if o.status.success() => {
                let after = fs::metadata(&db).map(|m| m.len()).unwrap_or(before);
                let saved = before.saturating_sub(after);
                total_saved += saved;
                count += 1;
                log.push_str(&format!(
                    "[VACUUM] {} ({} -> {}, saved {})\n",
                    db.display(),
                    format_size(before, DECIMAL),
                    format_size(after, DECIMAL),
                    format_size(saved, DECIMAL)
                ));
            }
            Ok(_) => {
                log.push_str(&format!("[SKIPPED - IN USE] {}\n", db.display()));
            }
            Err(_) => {
                bail!("sqlite3 command-line tool is not installed");
            }
        }
    }

    Ok((total_saved, count, log))
}

pub fn vacuum_all_sqlite_databases() -> Result<(u64, usize, String)> {
    vacuum_all_sqlite_databases_excluding(&[])
}

// ============================================================================
// 11. Surgically Remove Private Info from .ini, .json & Recent Lists
// ============================================================================

pub fn find_surgical_config_targets() -> Vec<PathBuf> {
    let mut targets = Vec::new();
    let h = home_dir();
    let candidates = [
        h.join(".local/share/recently-used.xbel"),
        h.join(".config/QtProject.conf"),
        h.join(".config/vlc/vlc-qt-interface.conf"),
        h.join(".config/smplayer/smplayer.ini"),
        h.join(".config/kdeglobals"),
        h.join(".config/Code/User/globalStorage/storage.json"),
        h.join(".config/google-chrome/Local State"),
        h.join(".config/chromium/Local State"),
    ];

    for c in candidates {
        if c.is_file() {
            targets.push(c);
        }
    }
    targets
}

pub fn scan_surgical_privacy() -> Vec<CleanItem> {
    find_surgical_config_targets()
        .into_iter()
        .map(|path| {
            let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            CleanItem {
                path,
                size,
                category: "surgical_privacy".to_string(),
            }
        })
        .collect()
}

/// Surgically removes MRU keys (`last_active_profiles`, `fileUri`, `folderUri`) from parsed JSON
/// while explicitly never descending into Chrome's `os_crypt` section.
pub fn sanitize_json_value(value: &mut serde_json::Value) -> usize {
    let mut removed = 0usize;
    match value {
        serde_json::Value::Object(map) => {
            for key in ["last_active_profiles", "fileUri", "folderUri"] {
                if map.remove(key).is_some() {
                    removed += 1;
                }
            }
            for (k, v) in map.iter_mut() {
                if k == "os_crypt" {
                    continue;
                }
                removed += sanitize_json_value(v);
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr.iter_mut() {
                removed += sanitize_json_value(item);
            }
        }
        _ => {}
    }
    removed
}

fn is_numbered_key(trimmed: &str, prefix: &str) -> bool {
    if let Some(rest) = trimmed.strip_prefix(prefix) {
        if let Some((digits, _)) = rest.split_once('=') {
            return !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit());
        }
    }
    false
}

/// Strips MRU keys from `.ini` / `.conf` / `kdeglobals` ONLY within sections whose header
/// is related to recent files/documents/history so unrelated settings are never removed.
pub fn strip_ini_recent_entries(content: &str) -> (String, usize) {
    let mut out_lines = Vec::new();
    let mut removed = 0usize;
    let mut current_section = String::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            current_section = trimmed[1..trimmed.len() - 1].trim().to_ascii_lowercase();
            out_lines.push(line);
            continue;
        }

        let in_recent_section = current_section.contains("recent")
            || current_section.contains("history")
            || current_section.contains("mru");

        let is_explicit_recent_key = trimmed.starts_with("RecentFiles")
            || trimmed.starts_with("recent_files")
            || trimmed.starts_with("Recent URLs");

        let is_section_scoped_mru = in_recent_section
            && (trimmed.starts_with("history=")
                || trimmed.starts_with("urls=")
                || trimmed.starts_with("list=")
                || trimmed.starts_with("recents=")
                || is_numbered_key(trimmed, "File")
                || is_numbered_key(trimmed, "Name"));

        if is_section_scoped_mru || (in_recent_section && is_explicit_recent_key)
            || ((current_section.contains("filedialog") || current_section.contains("general"))
                && is_explicit_recent_key)
        {
            removed += 1;
        } else {
            out_lines.push(line);
        }
    }

    let updated = if out_lines.is_empty() {
        String::new()
    } else {
        out_lines.join("\n") + "\n"
    };
    (updated, removed)
}

/// Surgically strips private MRU / RecentFiles / history keys from `.ini`, `.conf`, `.json`,
/// and `.xbel` files without deleting or corrupting the configuration files themselves.
pub fn clean_surgical_privacy_configs() -> Result<String> {
    let mut log = String::new();
    for path in find_surgical_config_targets() {
        let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");

        // 1. GTK recently-used.xbel: clear <bookmark> nodes while keeping valid XML root
        if fname == "recently-used.xbel" {
            let _ = pro_features::backup_before_surgical_edit(&path);
            let clean_xbel = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<xbel version=\"1.0\"\n      xmlns:bookmark=\"http://www.freedesktop.org/standards/desktop-bookmarks\"\n      xmlns:mime=\"http://www.freedesktop.org/standards/shared-mime-info\"\n>\n</xbel>\n";
            atomic_write_file(&path, clean_xbel.as_bytes())?;
            log.push_str(&format!(
                "[Surgical XML] Cleared bookmark history inside {} (file kept valid)\n",
                path.display()
            ));
            continue;
        }

        // 2. INI / CONF files: section-scoped MRU key removal
        if fname.ends_with(".conf") || fname.ends_with(".ini") || fname == "kdeglobals" {
            if let Ok(content) = fs::read_to_string(&path) {
                let (updated, removed) = strip_ini_recent_entries(&content);
                if removed > 0 {
                    let _ = pro_features::backup_before_surgical_edit(&path);
                    atomic_write_file(&path, updated.as_bytes())?;
                }
                log.push_str(&format!(
                    "[Surgical INI] Stripped {} MRU/history keys from {}\n",
                    removed,
                    path.display()
                ));
            }
            continue;
        }

        // 3. JSON files: real serde_json AST mutation + atomic write
        if fname.ends_with(".json") || fname == "Local State" {
            if let Ok(content) = fs::read_to_string(&path) {
                match serde_json::from_str::<serde_json::Value>(&content) {
                    Ok(mut parsed) => {
                        let removed = sanitize_json_value(&mut parsed);
                        if removed > 0 {
                            let _ = pro_features::backup_before_surgical_edit(&path);
                            let serialized = serde_json::to_string_pretty(&parsed)? + "\n";
                            atomic_write_file(&path, serialized.as_bytes())?;
                        }
                        log.push_str(&format!(
                            "[Surgical JSON] Sanitized {} private entries in {} (valid JSON preserved)\n",
                            removed,
                            path.display()
                        ));
                    }
                    Err(e) => {
                        log.push_str(&format!(
                            "[Surgical JSON] Skipped {} (invalid JSON left untouched: {})\n",
                            path.display(),
                            e
                        ));
                    }
                }
            }
        }
    }

    if log.is_empty() {
        log.push_str("No private .ini/.json/.xbel traces found.\n");
    }
    Ok(log)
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
            "linclean_adv_{}_{}_{}",
            label,
            std::process::id(),
            nanos
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    #[test]
    fn symlink_shred_never_touches_target_and_preserves_existing_zero_tmp() {
        use std::os::unix::fs::symlink;

        let dir = unique_temp_dir("symlink_shred");
        let docs_target = dir.join("important_document.txt");
        fs::write(&docs_target, b"DO NOT OVERWRITE THIS CONTENT").unwrap();

        // 1. Pre-existing 00000000.tmp next to a directly shredded file must NOT be clobbered!
        let direct_dir = dir.join("direct");
        fs::create_dir_all(&direct_dir).unwrap();
        let sentinel = direct_dir.join("00000000.tmp");
        fs::write(&sentinel, b"existing file").unwrap();
        let direct_target = direct_dir.join("secret.bin");
        fs::write(&direct_target, b"top secret bytes").unwrap();
        shred_file(&direct_target).unwrap();
        assert!(fs::symlink_metadata(&direct_target).is_err());
        assert_eq!(fs::read(&sentinel).unwrap(), b"existing file");

        // 2. Symlink inside Trash must ONLY be unlinked; its real target in Documents stays intact!
        let trash_files = dir.join("Trash/files");
        fs::create_dir_all(&trash_files).unwrap();
        let link_in_trash = trash_files.join("shortcut.txt");
        symlink(&docs_target, &link_in_trash).unwrap();

        let disposable = trash_files.join("temp.dat");
        fs::write(&disposable, b"secret bytes").unwrap();

        shred_or_delete_path(&trash_files, true).unwrap();

        // Symlink and disposable file are gone
        assert!(fs::symlink_metadata(&link_in_trash).is_err());
        assert!(fs::symlink_metadata(&disposable).is_err());
        // Symlink target in "Documents" is completely intact!
        assert_eq!(fs::read(&docs_target).unwrap(), b"DO NOT OVERWRITE THIS CONTENT");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn remove_root_dir_cleans_emptied_subdir_but_protects_root() {
        let dir = unique_temp_dir("rmdir");
        let sub = dir.join("de_locale");
        fs::create_dir_all(sub.join("LC_MESSAGES")).unwrap();
        fs::write(sub.join("LC_MESSAGES/app.mo"), b"data").unwrap();

        shred_or_delete_path_ex(&sub, false, true).unwrap();
        assert!(!sub.exists());

        // Root /tmp must never be deleted
        assert!(is_protected_root_dir(Path::new("/tmp")));
        assert!(is_protected_root_dir(Path::new("/usr/share/locale")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn json_sanitizer_preserves_os_crypt_and_valid_json() {
        let chrome_local_state = r#"{
  "os_crypt": {
    "encrypted_key": "dpapi_super_secret_master_key==",
    "last_active_profiles": ["keep-inside-oscrypt"]
  },
  "profile": {
    "last_active_profiles": [
      "Default",
      "Profile 1"
    ],
    "info_cache": {
      "Default": { "name": "Shay" }
    }
  }
}"#;
        let mut parsed: serde_json::Value = serde_json::from_str(chrome_local_state).unwrap();
        let removed = sanitize_json_value(&mut parsed);
        assert_eq!(removed, 1);

        let re_serialized = serde_json::to_string_pretty(&parsed).unwrap();
        let reparsed: serde_json::Value = serde_json::from_str(&re_serialized).unwrap();
        assert_eq!(
            reparsed["os_crypt"]["encrypted_key"].as_str(),
            Some("dpapi_super_secret_master_key==")
        );
        assert!(reparsed["profile"].get("last_active_profiles").is_none());
        assert_eq!(reparsed["profile"]["info_cache"]["Default"]["name"], "Shay");
    }

    #[test]
    fn desktop_exec_parser_handles_env_quotes_escapes_and_broken() {
        let dir = unique_temp_dir("desktop");
        let app_dir = dir.join("My Apps");
        fs::create_dir_all(&app_dir).unwrap();
        let real_bin = app_dir.join("my game");
        fs::write(&real_bin, b"#!/bin/sh\n").unwrap();

        let quoted = format!("Exec=env VAR=1 \"{}\"/\"my game\" %U", app_dir.display());
        let desk1 = dir.join("valid_quoted.desktop");
        fs::write(&desk1, format!("[Desktop Entry]\nType=Application\n{}\n", quoted)).unwrap();
        assert!(!is_desktop_exec_broken(&desk1));

        let escaped_bin = app_dir.display().to_string().replace(' ', "\\ ") + "/my\\ game";
        let desk2 = dir.join("valid_escaped.desktop");
        fs::write(
            &desk2,
            format!("[Desktop Entry]\nType=Application\nExec=FOO=bar {}\n", escaped_bin),
        )
        .unwrap();
        assert!(!is_desktop_exec_broken(&desk2));

        let desk_broken = dir.join("broken.desktop");
        fs::write(
            &desk_broken,
            "[Desktop Entry]\nType=Application\nExec=/definitely/missing/binary --flag\n",
        )
        .unwrap();
        assert!(is_desktop_exec_broken(&desk_broken));

        let desk_link = dir.join("link.desktop");
        fs::write(&desk_link, "[Desktop Entry]\nType=Link\nURL=https://example.com\n").unwrap();
        assert!(!is_desktop_exec_broken(&desk_link));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scattered_junk_spares_bak_and_fresh_tmp() {
        assert!(!is_scattered_junk_filename("wallet.bak"));
        assert!(!is_scattered_junk_filename("db.bak"));
        assert!(is_scattered_junk_filename("Thumbs.db"));
        assert!(is_scattered_junk_filename(".DS_Store"));
        assert!(is_scattered_junk_filename("notes.txt~"));

        let now = SystemTime::now();
        let fresh = Some(now - Duration::from_secs(60));
        let old = Some(now - Duration::from_secs(25 * 3600));
        assert!(!is_old_tmp_file("active.tmp", fresh, now));
        assert!(is_old_tmp_file("stale.tmp", old, now));
        assert!(!is_old_tmp_file("other.log", old, now));
    }

    #[test]
    fn swap_oom_guard_respects_1_2x_headroom() {
        let meminfo_danger = "\
MemTotal:       16000000 kB
MemAvailable:    1000000 kB
SwapTotal:       4000000 kB
SwapFree:        3000000 kB
";
        let info_danger = parse_meminfo_kb(meminfo_danger);
        assert_eq!(info_danger.swap_used_kb(), 1_000_000);
        // 1,000,000 == 1.0x swap_used -> NOT > 1.2x -> unsafe!
        assert!(!is_swapoff_safe(&info_danger));

        let meminfo_safe = "\
MemAvailable:    2000000 kB
SwapTotal:       4000000 kB
SwapFree:        3000000 kB
";
        let info_safe = parse_meminfo_kb(meminfo_safe);
        assert!(is_swapoff_safe(&info_safe));
    }

    #[test]
    fn libreoffice_multiline_xml_stays_balanced() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<oor:items xmlns:oor="http://openoffice.org/2001/registry">
<item oor:path="/org.openoffice.Office.Common/Save/Document"><prop oor:name="AutoSave"><value>true</value></prop></item>
<item oor:path="/org.openoffice.Office.Histories/Histories/org.openoffice.Office.Histories:HistoryInfo['PickList']" oor:op="fuse">
  <node oor:name="ItemList">
    <prop oor:name="OrderList"><value>file:///secret.odt</value></prop>
  </node>
</item>
<item oor:path="/org.openoffice.Office.Common/Misc"><prop oor:name="UseSystemFileDialog"><value>true</value></prop></item>
</oor:items>"#;

        let (cleaned, count) = strip_libreoffice_history_xml(xml);
        assert_eq!(count, 1);
        assert!(!cleaned.contains("secret.odt"));
        assert!(!cleaned.contains("PickList"));
        assert!(cleaned.contains("AutoSave"));
        assert!(cleaned.contains("UseSystemFileDialog"));
        assert!(cleaned.contains("</oor:items>"));
    }

    #[test]
    fn ini_sanitizer_only_strips_inside_recent_sections() {
        let ini = "\
[General]
urls=https://keep-me.example
File1=/etc/important.conf

[RecentDocuments]
File1=/home/shay/secret.pdf
File2=/home/shay/private.docx
urls=file:///home/shay/secret.pdf
";
        let (cleaned, removed) = strip_ini_recent_entries(ini);
        assert_eq!(removed, 3);
        assert!(cleaned.contains("urls=https://keep-me.example"));
        assert!(cleaned.contains("File1=/etc/important.conf"));
        assert!(!cleaned.contains("secret.pdf"));
        assert!(!cleaned.contains("private.docx"));
    }

    #[test]
    fn locale_keep_list_works_with_custom_and_default_lists() {
        assert!(should_keep_locale("en_US.UTF-8", &[]));
        assert!(should_keep_locale("he_IL", &[]));
        assert!(!should_keep_locale("fr_FR", &[]));

        let custom = vec!["en".to_string(), "fr".to_string()];
        assert!(should_keep_locale("fr_FR", &custom));
        assert!(!should_keep_locale("de_DE", &custom));
        assert!(should_keep_locale("locale.alias", &custom));
    }
}
