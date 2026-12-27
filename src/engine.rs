// ============================================================================
// engine.rs - Core & Advanced BleachBit Cleaning Engine
// ============================================================================

#![allow(dead_code)]

use anyhow::Result;
use chrono::{DateTime, Local};
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::SystemTime;
use walkdir::WalkDir;

use crate::advanced;
use crate::pro_features::{self, AppSettings};

/// Single item discovered during a cleanup scan.
#[derive(Debug, Clone)]
pub struct CleanItem {
    pub path: PathBuf,
    pub size: u64,
    pub category: String,
}

/// Definition of a cleanup category.
#[derive(Debug, Clone)]
pub struct CleanCategory {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub command_based: bool,
    pub is_advanced: bool,
}

pub const CATEGORIES: &[CleanCategory] = &[
    // --- Standard Cleaners ---
    CleanCategory {
        id: "browsers",
        name: "Browser Cache",
        description: "Firefox / Chrome / Chromium / Brave cache",
        command_based: false,
        is_advanced: false,
    },
    CleanCategory {
        id: "pkg_managers",
        name: "Package Managers (APT/DNF/Pacman/Snap/Yum)",
        description: "Clean package caches using official package manager commands",
        command_based: true,
        is_advanced: false,
    },
    CleanCategory {
        id: "tmp",
        name: "Temporary Files",
        description: "/tmp, /var/tmp (safe container/X11 filter)",
        command_based: false,
        is_advanced: false,
    },
    CleanCategory {
        id: "logs",
        name: "Rotated System Logs",
        description: "/var/log rotated logs (.gz/.1/.old)",
        command_based: false,
        is_advanced: false,
    },
    CleanCategory {
        id: "thumbnails",
        name: "Thumbnail Cache",
        description: "~/.cache/thumbnails",
        command_based: false,
        is_advanced: false,
    },
    CleanCategory {
        id: "trash",
        name: "Trash Bin",
        description: "~/.local/share/Trash",
        command_based: false,
        is_advanced: false,
    },
    CleanCategory {
        id: "journal",
        name: "Systemd Journal",
        description: "systemd journal logs (journalctl vacuum)",
        command_based: true,
        is_advanced: false,
    },
    CleanCategory {
        id: "podman",
        name: "Podman (Safe Prune)",
        description: "Dangling images & cache (containers kept)",
        command_based: true,
        is_advanced: false,
    },
    CleanCategory {
        id: "flatpak",
        name: "Flatpak Unused & Cache",
        description: "Unused runtimes & per-app cache",
        command_based: true,
        is_advanced: false,
    },
    // --- BleachBit Advanced & Pro Cleaners ---
    CleanCategory {
        id: "memory_swap",
        name: "Memory & Swap (Linux RAM/Swap)",
        description: "Drop kernel pagecache/dentries & safely cycle swap",
        command_based: true,
        is_advanced: true,
    },
    CleanCategory {
        id: "broken_shortcuts",
        name: "Broken Shortcuts & Symlinks",
        description: "Broken .desktop launchers & dangling symlinks",
        command_based: false,
        is_advanced: true,
    },
    CleanCategory {
        id: "firefox_history",
        name: "Firefox URL History (Surgical)",
        description: "Clean URLs in places.sqlite without deleting bookmarks",
        command_based: true,
        is_advanced: true,
    },
    CleanCategory {
        id: "localizations",
        name: "Unused Linux Localizations",
        description: "Delete unused locales (customizable in Settings)",
        command_based: false,
        is_advanced: true,
    },
    CleanCategory {
        id: "scattered_junk",
        name: "Scattered Junk (Thumbs.db / .DS_Store)",
        description: "Find Thumbs.db, .DS_Store, desktop.ini, *~, old .tmp (>24h)",
        command_based: false,
        is_advanced: true,
    },
    CleanCategory {
        id: "libreoffice_recent",
        name: "LibreOffice Recent Docs (Surgical)",
        description: "Strip recent list from Common.xcu / registrymodifications.xcu",
        command_based: true,
        is_advanced: true,
    },
    CleanCategory {
        id: "sqlite_vacuum",
        name: "Vacuum SQLite3 Databases",
        description: "Shrink Firefox, Chrome & DNF databases without losing data",
        command_based: true,
        is_advanced: true,
    },
    CleanCategory {
        id: "surgical_privacy",
        name: "Surgical .ini / .json / .xbel Privacy",
        description: "Strip MRU & private history from config files in-place",
        command_based: true,
        is_advanced: true,
    },
    CleanCategory {
        id: "dev_caches",
        name: "Developer Caches (Cargo/Flutter/Python/Node)",
        description: "Cargo/pip/npm/Gradle/Flutter/ccache caches + stale target/ (>30d) & Podman build cache",
        command_based: true,
        is_advanced: true,
    },
    CleanCategory {
        id: "shaders_dumps",
        name: "GPU Shader Caches & Core Dumps",
        description: "Mesa/NVIDIA/RADV/Steam shader caches, systemd coredumps & drkonqi crash dumps",
        command_based: false,
        is_advanced: true,
    },
    CleanCategory {
        id: "win_registry_mru",
        name: "Windows 11 / Wine Registry MRU",
        description: "RunMRU, TypedPaths, RecentDocs, OpenSavePidlMRU",
        command_based: true,
        is_advanced: true,
    },
];

/// Returns true for categories whose discovered items are cleaned exclusively via
/// surgical edits or official package-manager commands (never raw file/folder unlinking).
pub fn is_surgical_or_cmd_only_category(cat: &str) -> bool {
    matches!(
        cat,
        "firefox_history"
            | "libreoffice_recent"
            | "sqlite_vacuum"
            | "surgical_privacy"
            | "pkg_managers"
    )
}

fn home() -> PathBuf {
    dirs::home_dir().unwrap_or_else(|| PathBuf::from("/root"))
}

fn dir_size(path: &Path) -> u64 {
    if let Ok(sym) = fs::symlink_metadata(path) {
        if sym.file_type().is_symlink() {
            return sym.len();
        }
        if sym.file_type().is_file() {
            return sym.len();
        }
    }
    WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .filter_map(|e| e.metadata().ok())
        .map(|m| m.len())
        .sum()
}

fn push_if_exists(items: &mut Vec<CleanItem>, path: PathBuf, category: &str) {
    if path.exists() {
        let size = dir_size(&path);
        if size > 0 || path.is_dir() {
            items.push(CleanItem {
                path,
                size,
                category: category.to_string(),
            });
        }
    }
}

fn age_in_days(path: &Path) -> u64 {
    let modified: SystemTime = fs::metadata(path)
        .and_then(|m| m.modified())
        .unwrap_or(SystemTime::now());
    let modified: DateTime<Local> = DateTime::from(modified);
    let now = Local::now();
    (now - modified).num_days().max(0) as u64
}

// ---------------------------------------------------------------------
// Category Scanners
// ---------------------------------------------------------------------

pub fn scan_browsers() -> Vec<CleanItem> {
    let mut items = Vec::new();
    let h = home();

    let ff_cache_root = h.join(".cache/mozilla/firefox");
    if ff_cache_root.is_dir() {
        if let Ok(entries) = fs::read_dir(&ff_cache_root) {
            for entry in entries.flatten() {
                let cache2 = entry.path().join("cache2");
                push_if_exists(&mut items, cache2, "browsers");
            }
        }
    }

    push_if_exists(&mut items, h.join(".cache/google-chrome"), "browsers");
    push_if_exists(&mut items, h.join(".cache/chromium"), "browsers");
    push_if_exists(&mut items, h.join(".cache/BraveSoftware"), "browsers");
    push_if_exists(
        &mut items,
        h.join(".config/google-chrome/Default/Cache"),
        "browsers",
    );
    push_if_exists(
        &mut items,
        h.join(".config/chromium/Default/Cache"),
        "browsers",
    );

    items
}

const TMP_PROTECTED_PREFIXES: &[&str] = &[
    "podman-",
    "containers-",
    "containers",
    "storage-run-",
    "buildah",
    "systemd-private-",
    ".X11-unix",
    ".ICE-unix",
    ".XIM-unix",
    ".font-unix",
    ".Test-unix",
    ".X",
    "tmux-",
    "ssh-",
    "pulse-",
    "pipewire-",
    "sddm",
    "kio",
    "plasma",
    "xauth",
    "krb5cc",
    "dbus-",
    "flatpak",
    ".flatpak",
    "snap-private-tmp",
];

pub fn is_protected_tmp_entry(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if TMP_PROTECTED_PREFIXES.iter().any(|p| name.starts_with(p)) {
        return true;
    }
    match fs::symlink_metadata(path) {
        Ok(m) => {
            let ft = m.file_type();
            !(ft.is_file() || ft.is_dir())
        }
        Err(_) => true,
    }
}

pub fn scan_tmp(min_age_days: u64) -> Vec<CleanItem> {
    let mut items = Vec::new();
    for base in ["/tmp", "/var/tmp"] {
        let base = PathBuf::from(base);
        if !base.is_dir() {
            continue;
        }
        if let Ok(entries) = fs::read_dir(&base) {
            for entry in entries.flatten() {
                let path = entry.path();
                if is_protected_tmp_entry(&path) {
                    continue;
                }
                if age_in_days(&path) >= min_age_days {
                    let size = dir_size(&path);
                    items.push(CleanItem {
                        path,
                        size,
                        category: "tmp".to_string(),
                    });
                }
            }
        }
    }
    items
}

pub fn scan_logs() -> Vec<CleanItem> {
    let mut items = Vec::new();
    let base = PathBuf::from("/var/log");
    if !base.is_dir() {
        return items;
    }
    for entry in WalkDir::new(&base)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let path = entry.path();
        if !entry.file_type().is_file() {
            continue;
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let is_rotated = name.ends_with(".gz")
            || name.ends_with(".old")
            || name.ends_with(".xz")
            || name.contains(".log.")
            || name
                .rsplit('.')
                .next()
                .map(|s| s.chars().all(|c| c.is_ascii_digit()) && !s.is_empty())
                .unwrap_or(false);
        if is_rotated {
            let size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            items.push(CleanItem {
                path: path.to_path_buf(),
                size,
                category: "logs".to_string(),
            });
        }
    }
    items
}

pub fn scan_thumbnails() -> Vec<CleanItem> {
    let mut items = Vec::new();
    push_if_exists(&mut items, home().join(".cache/thumbnails"), "thumbnails");
    items
}

pub fn scan_trash() -> Vec<CleanItem> {
    let mut items = Vec::new();
    push_if_exists(&mut items, home().join(".local/share/Trash/files"), "trash");
    push_if_exists(&mut items, home().join(".local/share/Trash/info"), "trash");
    items
}

pub fn scan_podman() -> Vec<CleanItem> {
    let mut items = Vec::new();
    let h = home();
    push_if_exists(&mut items, h.join(".cache/containers"), "podman");
    push_if_exists(
        &mut items,
        h.join(".local/share/containers/storage/tmp"),
        "podman",
    );
    push_if_exists(&mut items, PathBuf::from("/var/tmp/containers"), "podman");
    items
}

pub fn scan_flatpak() -> Vec<CleanItem> {
    let mut items = Vec::new();
    let h = home();
    push_if_exists(&mut items, h.join(".cache/flatpak"), "flatpak");
    push_if_exists(
        &mut items,
        h.join(".local/share/flatpak/repo/tmp"),
        "flatpak",
    );

    let apps_dir = h.join(".var/app");
    let self_app_id = std::env::var("FLATPAK_ID").ok();
    if apps_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&apps_dir) {
            for entry in entries.flatten() {
                if let Some(ref own_id) = self_app_id {
                    if entry.file_name().to_string_lossy() == *own_id {
                        continue;
                    }
                }
                push_if_exists(&mut items, entry.path().join("cache"), "flatpak");
            }
        }
    }
    items
}

/// Deletes or shreds an item depending on its category, enforcing whitelist exclusions
/// and never unlinking files from surgical or package-manager command categories.
pub fn delete_item_ex_with_settings(
    item: &CleanItem,
    shred: bool,
    exclusions: &[PathBuf],
) -> Result<()> {
    if is_surgical_or_cmd_only_category(&item.category) {
        return Ok(());
    }
    if pro_features::is_path_excluded(&item.path, exclusions) {
        return Ok(());
    }
    let remove_root_dir = matches!(
        item.category.as_str(),
        "localizations" | "tmp" | "dev_caches"
    );
    advanced::shred_or_delete_path_ex(&item.path, shred, remove_root_dir)
}

#[allow(dead_code)]
pub fn delete_item_ex(item: &CleanItem, shred: bool) -> Result<()> {
    let settings = pro_features::load_settings();
    delete_item_ex_with_settings(item, shred, &settings.exclusions)
}

#[allow(dead_code)]
pub fn delete_item(item: &CleanItem) -> Result<()> {
    delete_item_ex(item, false)
}

pub fn vacuum_journal_ex(keep_days: u32, use_pkexec: bool) -> Result<String> {
    let arg = format!("--vacuum-time={}d", keep_days);
    let output = pro_features::run_privileged_command("journalctl", &[&arg], use_pkexec)?;
    Ok(String::from_utf8_lossy(&output.stdout).to_string()
        + &String::from_utf8_lossy(&output.stderr))
}

#[allow(dead_code)]
pub fn vacuum_journal(keep_days: u32) -> Result<String> {
    vacuum_journal_ex(keep_days, false)
}

pub fn prune_podman() -> Result<String> {
    let output = pro_features::host_command("podman")
        .args(["image", "prune", "-f"])
        .output()?;
    Ok(String::from_utf8_lossy(&output.stdout).to_string()
        + &String::from_utf8_lossy(&output.stderr))
}

pub fn prune_flatpak() -> Result<String> {
    let output = pro_features::host_command("flatpak")
        .args(["uninstall", "--unused", "-y"])
        .output()?;
    Ok(String::from_utf8_lossy(&output.stdout).to_string()
        + &String::from_utf8_lossy(&output.stderr))
}

/// Executes all selected advanced / command-based cleaners inside a shared surgical backup
/// scope (keeping the last 3 backups) and optionally using Polkit (`pkexec`) for root steps.
pub fn run_selected_advanced_cleaners_ex(
    cats: &[&'static str],
    shred_sqlite: bool,
    journal_keep_days: u32,
    use_pkexec: bool,
) -> String {
    let _backup_scope = pro_features::enter_backup_scope();
    let mut log = String::new();
    let mut already_vacuumed: Vec<PathBuf> = Vec::new();

    if cats.contains(&"pkg_managers") {
        let out = advanced::clean_package_managers_commands_ex(use_pkexec);
        if !out.trim().is_empty() {
            log.push_str("\n--- Package Managers (APT/DNF/Pacman/Yum) ---\n");
            log.push_str(&out);
        }
    }

    if cats.contains(&"memory_swap") {
        log.push_str("\n--- Linux Memory & Swap Cleaner ---\n");
        match advanced::clear_linux_memory_and_swap_ex(use_pkexec) {
            Ok(out) => log.push_str(&out),
            Err(e) => log.push_str(&format!("Memory cleaner error: {}\n", e)),
        }
    }

    if cats.contains(&"firefox_history") {
        log.push_str("\n--- Firefox URL History (Surgical SQLite Cleaner) ---\n");
        match advanced::clean_firefox_url_history_surgical_with_dbs(shred_sqlite) {
            Ok((out, dbs)) => {
                log.push_str(&out);
                already_vacuumed.extend(dbs);
            }
            Err(e) => log.push_str(&format!("Firefox surgical cleaner error: {}\n", e)),
        }
    }

    if cats.contains(&"libreoffice_recent") {
        log.push_str("\n--- LibreOffice Recent Documents (Surgical XCU Cleaner) ---\n");
        match advanced::clean_libreoffice_xcu_surgical() {
            Ok(out) => log.push_str(&out),
            Err(e) => log.push_str(&format!("LibreOffice cleaner error: {}\n", e)),
        }
    }

    if cats.contains(&"sqlite_vacuum") {
        log.push_str("\n--- SQLite3 Database Vacuum (Firefox / Chrome / DNF) ---\n");
        match advanced::vacuum_all_sqlite_databases_excluding(&already_vacuumed) {
            Ok((_, _, out)) => log.push_str(&out),
            Err(e) => log.push_str(&format!("SQLite vacuum error: {}\n", e)),
        }
    }

    if cats.contains(&"surgical_privacy") {
        log.push_str("\n--- Surgical .ini / .json / .xbel Privacy Cleaner ---\n");
        match advanced::clean_surgical_privacy_configs() {
            Ok(out) => log.push_str(&out),
            Err(e) => log.push_str(&format!("Surgical config cleaner error: {}\n", e)),
        }
    }

    if cats.contains(&"dev_caches") {
        if let Ok(out) = pro_features::prune_podman_builder() {
            if !out.trim().is_empty() {
                log.push_str("\n--- Podman Builder Prune ---\n");
                log.push_str(out.trim());
                log.push('\n');
            }
        }
    }

    if cats.contains(&"win_registry_mru") {
        log.push_str("\n--- Windows 11 / Wine Registry MRU Cleaner ---\n");
        log.push_str(&advanced::clean_windows_registry_mru(false));
    }

    if cats.contains(&"podman") {
        log.push_str("\n--- Podman Safe Image Prune ---\n");
        match prune_podman() {
            Ok(out) => log.push_str(out.trim()),
            Err(e) => log.push_str(&format!("Error: {}", e)),
        }
        log.push('\n');
    }

    if cats.contains(&"flatpak") {
        log.push_str("\n--- Flatpak Unused Runtimes ---\n");
        match prune_flatpak() {
            Ok(out) => log.push_str(out.trim()),
            Err(e) => log.push_str(&format!("Error: {}", e)),
        }
        log.push('\n');
    }

    if cats.contains(&"journal") {
        log.push_str(&format!(
            "\n--- Systemd Journal Vacuum ({} days) ---\n",
            journal_keep_days
        ));
        match vacuum_journal_ex(journal_keep_days, use_pkexec) {
            Ok(out) => log.push_str(out.trim()),
            Err(e) => log.push_str(&format!("Error: {}", e)),
        }
        log.push('\n');
    }

    log
}

pub fn run_selected_advanced_cleaners(
    cats: &[&'static str],
    shred_sqlite: bool,
    journal_keep_days: u32,
) -> String {
    run_selected_advanced_cleaners_ex(cats, shred_sqlite, journal_keep_days, false)
}

/// Dispatches file-based scanning for a single category ID while honoring exclusions
/// and custom localization keep lists from `settings`.
pub fn scan_category_with_settings(
    id: &str,
    tmp_age_days: u64,
    settings: &AppSettings,
) -> Vec<CleanItem> {
    let raw = match id {
        "browsers" => scan_browsers(),
        "pkg_managers" | "dnf" => advanced::scan_package_managers(),
        "tmp" => scan_tmp(tmp_age_days),
        "logs" => scan_logs(),
        "thumbnails" => scan_thumbnails(),
        "trash" => scan_trash(),
        "podman" => scan_podman(),
        "flatpak" => scan_flatpak(),
        "broken_shortcuts" => advanced::scan_broken_shortcuts(),
        "firefox_history" => advanced::scan_firefox_url_history(),
        "localizations" => advanced::scan_localizations(&settings.keep_locales),
        "scattered_junk" => advanced::scan_scattered_junk(),
        "libreoffice_recent" => advanced::scan_libreoffice_recent(),
        "sqlite_vacuum" => advanced::scan_sqlite_vacuum(),
        "surgical_privacy" => advanced::scan_surgical_privacy(),
        "dev_caches" => pro_features::scan_dev_caches(&settings.exclusions),
        "shaders_dumps" => pro_features::scan_shaders_and_dumps(&settings.exclusions),
        _ => Vec::new(),
    };

    raw.into_iter()
        .filter(|item| !pro_features::is_path_excluded(&item.path, &settings.exclusions))
        .collect()
}

pub fn scan_category(id: &str, tmp_age_days: u64) -> Vec<CleanItem> {
    let settings = pro_features::load_settings();
    scan_category_with_settings(id, tmp_age_days, &settings)
}

/// Parallel scanner: runs each selected category in its own scoped thread.
pub fn scan_all_parallel(ids: &[&'static str], tmp_age_days: u64) -> Vec<CleanItem> {
    let settings = pro_features::load_settings();
    thread::scope(|scope| {
        let handles: Vec<_> = ids
            .iter()
            .filter(|id| !matches!(**id, "journal" | "memory_swap" | "win_registry_mru"))
            .map(|id| {
                let id = *id;
                let settings_ref = &settings;
                scope.spawn(move || scan_category_with_settings(id, tmp_age_days, settings_ref))
            })
            .collect();

        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_default())
            .collect()
    })
}

pub fn total_size(items: &[CleanItem]) -> u64 {
    items.iter().map(|i| i.size).sum()
}

pub fn build_report(items: &[CleanItem]) -> String {
    use humansize::{format_size, DECIMAL};
    use std::collections::BTreeMap;

    let mut by_cat: BTreeMap<&str, (u64, usize)> = BTreeMap::new();
    for item in items {
        let entry = by_cat.entry(item.category.as_str()).or_insert((0, 0));
        entry.0 += item.size;
        entry.1 += 1;
    }

    let now = Local::now();
    let mut report = String::new();
    report.push_str(&format!(
        "LinClean (BleachBit Advanced Edition) Report - {}\n",
        now.format("%Y-%m-%d %H:%M:%S")
    ));
    report.push_str(&"=".repeat(68));
    report.push('\n');

    for (cat, (size, count)) in &by_cat {
        let mode_note = if *cat == "pkg_managers" {
            " (package manager cmd)"
        } else if is_surgical_or_cmd_only_category(cat) {
            " (surgical / in-place)"
        } else {
            ""
        };
        report.push_str(&format!(
            "{:<18} | {:>4} items | {}{}\n",
            cat,
            count,
            format_size(*size, DECIMAL),
            mode_note
        ));
    }

    report.push_str(&"-".repeat(68));
    report.push('\n');
    report.push_str(&format!(
        "Total target footprint: {}\n\n",
        format_size(total_size(items), DECIMAL)
    ));

    report.push_str("Detailed items:\n");
    for item in items.iter().take(250) {
        report.push_str(&format!(
            "  [{:<18}] {:>10}  {}\n",
            item.category,
            format_size(item.size, DECIMAL),
            item.path.display()
        ));
    }
    if items.len() > 250 {
        report.push_str(&format!(
            "  ... and {} additional items\n",
            items.len() - 250
        ));
    }

    report
}

pub fn save_report(content: &str) -> Result<PathBuf> {
    let now = Local::now();
    let filename = format!("linclean_report_{}.txt", now.format("%Y%m%d_%H%M%S"));
    let path = home().join(filename);
    fs::write(&path, content)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkg_managers_and_surgical_cats_are_never_raw_deleted() {
        assert!(is_surgical_or_cmd_only_category("pkg_managers"));
        assert!(is_surgical_or_cmd_only_category("firefox_history"));
        assert!(is_surgical_or_cmd_only_category("libreoffice_recent"));
        assert!(is_surgical_or_cmd_only_category("sqlite_vacuum"));
        assert!(is_surgical_or_cmd_only_category("surgical_privacy"));
        assert!(!is_surgical_or_cmd_only_category("tmp"));
        assert!(!is_surgical_or_cmd_only_category("dev_caches"));
    }

    #[test]
    fn delete_item_respects_whitelist_exclusions() {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("linclean_eng_{}_{}", std::process::id(), nanos));
        fs::create_dir_all(&dir).unwrap();
        let kept = dir.join("important.dat");
        fs::write(&kept, b"keep me").unwrap();

        let item = CleanItem {
            path: kept.clone(),
            size: 7,
            category: "scattered_junk".to_string(),
        };
        delete_item_ex_with_settings(&item, true, std::slice::from_ref(&dir)).unwrap();
        assert!(kept.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
