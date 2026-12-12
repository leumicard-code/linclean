// ============================================================================
// win11_cli.rs - Dedicated Windows 11 BleachBit-Grade Advanced Cleaner CLI
// ============================================================================
// Supports all Windows 11 system & privacy cleaners + BleachBit Advanced Cleaners:
//  • Windows 11 Registry MRU Keys (RunMRU, TypedPaths, RecentDocs, ComDlg32, WordWheelQuery)
//  • Windows Temp (%TEMP%, C:\Windows\Temp) & Prefetch (C:\Windows\Prefetch)
//  • Windows Update Cache (C:\Windows\SoftwareDistribution\Download)
//  • Windows Explorer Thumbnails (thumbcache_*.db / iconcache_*.db ONLY) & Recycle Bin
//  • Windows Crash Dumps (WER) & DNS Cache Flush (ipconfig /flushdns)
//  • Surgical Firefox URL History Cleaner (places.sqlite without deleting bookmarks)
//  • Surgical LibreOffice Recent Documents Cleaner (registrymodifications.xcu)
//  • SQLite3 Database Vacuum & Secure Zero-Overwrite (Edge, Chrome, Brave, Firefox)
//  • Scattered Junk Finder (Thumbs.db, .DS_Store, desktop.ini, *~, old .tmp >24h)
//  • Surgical .ini / .json Privacy Sanitizer
//  • Free Disk Space Wiper & 3-Pass File Shredder
// ============================================================================

mod advanced;
mod engine;
mod pro_features;

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};
use walkdir::WalkDir;

use clap::{Parser, Subcommand};
use colored::Colorize;
use humansize::{format_size, DECIMAL};

use engine::CleanItem;

#[derive(Debug, Clone)]
pub struct Win11Category {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub is_advanced: bool,
}

pub const WIN11_CATEGORIES: &[Win11Category] = &[
    // Windows 11 Core Cleaners
    Win11Category {
        id: "win_temp",
        name: "Windows 11 Temp Folders",
        description: r"%TEMP%, %LOCALAPPDATA%\Temp, C:\Windows\Temp (>24h, active-file safe)",
        is_advanced: false,
    },
    Win11Category {
        id: "win_prefetch",
        name: "Windows Prefetch Cache",
        description: r"C:\Windows\Prefetch (*.pf application traces)",
        is_advanced: false,
    },
    Win11Category {
        id: "win_update",
        name: "Windows Update Download Cache",
        description: r"C:\Windows\SoftwareDistribution\Download",
        is_advanced: false,
    },
    Win11Category {
        id: "win_thumbnails",
        name: "Explorer Thumbnail & Icon Cache",
        description: r"%LOCALAPPDATA%\Microsoft\Windows\Explorer\thumbcache_*.db & iconcache_*.db",
        is_advanced: false,
    },
    Win11Category {
        id: "win_browsers",
        name: "Edge / Chrome / Brave / Firefox Cache",
        description: r"Browser cache folders in %LOCALAPPDATA%",
        is_advanced: false,
    },
    Win11Category {
        id: "win_crash_dumps",
        name: "Windows Error Reporting (WER) & Dumps",
        description: r"%LOCALAPPDATA%\CrashDumps & WER ReportQueue",
        is_advanced: false,
    },
    // BleachBit Advanced Cleaners for Windows 11
    Win11Category {
        id: "registry_mru",
        name: "Windows 11 Registry MRU Lists",
        description: "Delete RunMRU, TypedPaths, RecentDocs, OpenSavePidlMRU, WordWheelQuery",
        is_advanced: true,
    },
    Win11Category {
        id: "firefox_history",
        name: "Firefox URL History (Surgical)",
        description: "Delete URLs in places.sqlite without deleting bookmarks (optional shred)",
        is_advanced: true,
    },
    Win11Category {
        id: "libreoffice_recent",
        name: "LibreOffice Recent Documents (Surgical)",
        description: "Remove PickList/History from registrymodifications.xcu in-place",
        is_advanced: true,
    },
    Win11Category {
        id: "sqlite_vacuum",
        name: "Vacuum Browser SQLite3 Databases",
        description: "Shrink Edge, Chrome, Brave & Firefox SQLite3 databases",
        is_advanced: true,
    },
    Win11Category {
        id: "surgical_privacy",
        name: "Surgical .ini & .json Privacy Cleaner",
        description: "Strip MRU & private session data from .ini and .json configs",
        is_advanced: true,
    },
    Win11Category {
        id: "scattered_junk",
        name: "Widely-Scattered Junk (Thumbs.db / .DS_Store)",
        description: "Find and remove Thumbs.db, .DS_Store, desktop.ini, *~, old .tmp (>24h)",
        is_advanced: true,
    },
    Win11Category {
        id: "broken_shortcuts",
        name: "Broken Shortcuts (.desktop launchers & symlinks)",
        description: "Delete broken .desktop launchers & dangling symlinks",
        is_advanced: true,
    },
    Win11Category {
        id: "dns_net_cache",
        name: "Windows DNS & ARP Privacy Flush",
        description: "Flush DNS resolver cache (ipconfig /flushdns)",
        is_advanced: true,
    },
];

#[derive(Parser)]
#[command(
    name = "winclean",
    version = "1.0.0",
    about = "BleachBit-grade Advanced System & Privacy Cleaner CLI for Windows 11"
)]
struct WinCli {
    #[command(subcommand)]
    command: Option<WinCommands>,
}

#[derive(Subcommand)]
enum WinCommands {
    /// List all Windows 11 standard and BleachBit advanced cleaners
    List,

    /// Scan Windows 11 & cross-platform targets and preview reclaimable space
    Scan {
        /// Comma-separated categories (or 'all' / 'advanced')
        #[arg(short, long)]
        categories: Option<String>,
    },

    /// Execute Windows 11 cleanup (supports 3-pass file shredding & SQLite secure overwrite)
    Clean {
        #[arg(short, long)]
        categories: Option<String>,

        /// Overwrite files (3-pass shred) & SQLite3 cells before deleting to prevent recovery
        #[arg(long)]
        shred: bool,

        /// Preview actions without deleting anything
        #[arg(long)]
        dry_run: bool,

        /// Skip confirmation prompt
        #[arg(short, long)]
        yes: bool,
    },

    /// Clean Windows 11 Registry MRU (Most Recently Used) keys
    RegistryMru {
        #[arg(long)]
        dry_run: bool,
    },

    /// Vacuum Edge, Chrome, Brave & Firefox SQLite3 databases
    Vacuum,

    /// Overwrite free disk space on a drive/folder to hide previously deleted files
    WipeFreeSpace {
        /// Target folder on the drive to wipe (e.g. C:\Temp or /tmp)
        #[arg(short, long, default_value = ".")]
        path: PathBuf,

        /// Maximum megabytes to overwrite
        #[arg(short, long, default_value_t = 256)]
        max_mb: u64,
    },
}

fn win11_user_and_local_app() -> (PathBuf, PathBuf) {
    let user = std::env::var("USERPROFILE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| dirs::home_dir().unwrap_or_else(|| PathBuf::from("C:\\Users\\Default")));
    let local_app = std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| user.join("AppData/Local"));
    (user, local_app)
}

fn win11_candidate_paths(id: &str) -> Vec<PathBuf> {
    let (user, local_app) = win11_user_and_local_app();

    match id {
        "win_prefetch" => vec![PathBuf::from(r"C:\Windows\Prefetch")],
        "win_update" => vec![PathBuf::from(r"C:\Windows\SoftwareDistribution\Download")],
        "win_browsers" => vec![
            local_app.join("Microsoft/Edge/User Data/Default/Cache"),
            local_app.join("Google/Chrome/User Data/Default/Cache"),
            local_app.join("BraveSoftware/Brave-Browser/User Data/Default/Cache"),
            user.join(".cache/google-chrome"),
            user.join(".cache/mozilla/firefox"),
        ],
        "win_crash_dumps" => vec![
            local_app.join("CrashDumps"),
            local_app.join("Microsoft/Windows/WER/ReportQueue"),
            local_app.join("Microsoft/Windows/WER/ReportArchive"),
        ],
        _ => Vec::new(),
    }
}

fn entry_size(path: &Path) -> u64 {
    if let Ok(sym) = fs::symlink_metadata(path) {
        if sym.file_type().is_symlink() || sym.file_type().is_file() {
            return sym.len();
        }
    }
    WalkDir::new(path)
        .max_depth(4)
        .follow_links(false)
        .into_iter()
        .flatten()
        .filter(|e| e.file_type().is_file())
        .filter_map(|e| e.metadata().ok())
        .map(|m| m.len())
        .sum()
}

fn scan_win_temp() -> Vec<CleanItem> {
    let mut out = Vec::new();
    let settings = pro_features::load_settings();

    // Reuse Unix safe /tmp & /var/tmp scanner (protects ssh-, pipewire-, pulse-, dbus-, etc. & >= 1d age)
    if cfg!(unix) {
        for mut item in engine::scan_tmp(1) {
            if !pro_features::is_path_excluded(&item.path, &settings.exclusions) {
                item.category = "win_temp".to_string();
                out.push(item);
            }
        }
        return out;
    }

    let (_, local_app) = win11_user_and_local_app();
    let now = SystemTime::now();
    let min_age = Duration::from_secs(24 * 3600);
    for root in [local_app.join("Temp"), PathBuf::from(r"C:\Windows\Temp")] {
        if !root.is_dir() {
            continue;
        }
        if let Ok(entries) = fs::read_dir(&root) {
            for entry in entries.flatten() {
                let p = entry.path();
                if engine::is_protected_tmp_entry(&p)
                    || pro_features::is_path_excluded(&p, &settings.exclusions)
                {
                    continue;
                }
                let is_old = fs::symlink_metadata(&p)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|mtime| now.duration_since(mtime).ok())
                    .map(|age| age >= min_age)
                    .unwrap_or(false);
                if is_old {
                    let size = entry_size(&p);
                    if size > 0 {
                        out.push(CleanItem {
                            path: p,
                            size,
                            category: "win_temp".to_string(),
                        });
                    }
                }
            }
        }
    }
    out
}

fn scan_win_thumbnails() -> Vec<CleanItem> {
    let mut out = Vec::new();
    let (user, local_app) = win11_user_and_local_app();

    // Only target thumbcache_*.db and iconcache_*.db inside Explorer — NEVER the entire folder!
    let explorer_dir = local_app.join("Microsoft/Windows/Explorer");
    if explorer_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&explorer_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                let lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if (lower.starts_with("thumbcache_") || lower.starts_with("iconcache_"))
                    && lower.ends_with(".db")
                {
                    let size = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                    if size > 0 {
                        out.push(CleanItem {
                            path: p,
                            size,
                            category: "win_thumbnails".to_string(),
                        });
                    }
                }
            }
        }
    }

    let unix_thumbs = user.join(".cache/thumbnails");
    if unix_thumbs.is_dir() {
        let size = entry_size(&unix_thumbs);
        if size > 0 {
            out.push(CleanItem {
                path: unix_thumbs,
                size,
                category: "win_thumbnails".to_string(),
            });
        }
    }
    out
}

fn scan_win11_category(id: &str) -> Vec<CleanItem> {
    let settings = pro_features::load_settings();
    let raw = match id {
        "win_temp" => scan_win_temp(),
        "win_thumbnails" => scan_win_thumbnails(),
        "firefox_history" => advanced::scan_firefox_url_history(),
        "libreoffice_recent" => advanced::scan_libreoffice_recent(),
        "sqlite_vacuum" => advanced::scan_sqlite_vacuum(),
        "surgical_privacy" => advanced::scan_surgical_privacy(),
        "scattered_junk" => advanced::scan_scattered_junk(),
        "broken_shortcuts" => advanced::scan_broken_shortcuts(),
        _ => {
            let mut out = Vec::new();
            for p in win11_candidate_paths(id) {
                if p.exists() {
                    let size = entry_size(&p);
                    if size > 0 {
                        out.push(CleanItem {
                            path: p,
                            size,
                            category: id.to_string(),
                        });
                    }
                }
            }
            out
        }
    };
    raw.into_iter()
        .filter(|i| !pro_features::is_path_excluded(&i.path, &settings.exclusions))
        .collect()
}

fn resolve_win_cats(arg: &Option<String>) -> Vec<&'static str> {
    match arg.as_deref() {
        None | Some("all") => WIN11_CATEGORIES.iter().map(|c| c.id).collect(),
        Some("advanced") => WIN11_CATEGORIES
            .iter()
            .filter(|c| c.is_advanced)
            .map(|c| c.id)
            .collect(),
        Some(s) => {
            let wanted: Vec<&str> = s.split(',').map(|x| x.trim()).collect();
            WIN11_CATEGORIES
                .iter()
                .filter(|c| wanted.contains(&c.id))
                .map(|c| c.id)
                .collect()
        }
    }
}

fn main() {
    let cli = WinCli::parse();

    let Some(cmd) = &cli.command else {
        println!(
            "{}",
            "WinClean v1.0 — Windows 11 BleachBit-Grade Advanced Cleaner CLI"
                .bold()
                .cyan()
        );
        println!("Usage: winclean <COMMAND>\n");
        println!("Commands:");
        println!("  list              List all Windows 11 & BleachBit advanced cleaners");
        println!("  scan              Scan Windows 11 system & privacy traces");
        println!("  clean             Execute cleaners (supports --shred & --dry-run)");
        println!("  registry-mru      Clean Windows 11 Registry MRU history keys");
        println!("  vacuum            Vacuum Edge, Chrome, Brave & Firefox SQLite3 DBs");
        println!("  wipe-free-space   Overwrite free disk space to prevent file recovery\n");
        return;
    };

    match cmd {
        WinCommands::List => {
            println!("{}", "=== Windows 11 Core System Cleaners ===".bold().green());
            for c in WIN11_CATEGORIES.iter().filter(|c| !c.is_advanced) {
                println!(
                    "  {:<18} - {} ({})",
                    c.id.green().bold(),
                    c.name,
                    c.description.dimmed()
                );
            }
            println!(
                "\n{}",
                "=== Windows 11 BleachBit Advanced & Surgical Cleaners ==="
                    .bold()
                    .cyan()
            );
            for c in WIN11_CATEGORIES.iter().filter(|c| c.is_advanced) {
                println!(
                    "  {:<18} - {} ({})",
                    c.id.cyan().bold(),
                    c.name,
                    c.description.dimmed()
                );
            }
        }

        WinCommands::Scan { categories } => {
            let cats = resolve_win_cats(categories);
            let mut total = 0u64;
            for cat in &cats {
                let items = scan_win11_category(cat);
                if !items.is_empty() {
                    total += items.iter().map(|i| i.size).sum::<u64>();
                    println!("\n{} {}", "==>".cyan(), cat.bold());
                    for item in items.iter().take(15) {
                        println!(
                            "  [{}] {} ({})",
                            item.category.cyan(),
                            item.path.display(),
                            format_size(item.size, DECIMAL).yellow()
                        );
                    }
                    if items.len() > 15 {
                        println!(
                            "  {}",
                            format!("... and {} more items", items.len() - 15).dimmed()
                        );
                    }
                }
            }
            if cats.contains(&"registry_mru") {
                println!("\n{} {}", "==>".cyan(), "registry_mru".bold());
                print!("{}", advanced::clean_windows_registry_mru(true));
            }
            println!(
                "\n{} {}",
                "Total Windows 11 target footprint:".bold().green(),
                format_size(total, DECIMAL).bold()
            );
        }

        WinCommands::Clean {
            categories,
            shred,
            dry_run,
            yes,
        } => {
            let cats = resolve_win_cats(categories);
            let mut all_items = Vec::new();
            for cat in &cats {
                all_items.extend(scan_win11_category(cat));
            }

            println!(
                "{} {} item(s), Shred Mode = {}",
                "Selected Windows 11 targets:".bold(),
                all_items.len(),
                shred
            );

            if *dry_run {
                if cats.contains(&"registry_mru") {
                    println!("\n{}", advanced::clean_windows_registry_mru(true));
                }
                println!("{}", "(dry-run: no changes made)".dimmed());
                return;
            }

            if !*yes {
                print!("Proceed with Windows 11 BleachBit cleanup? [y/N]: ");
                let _ = io::stdout().flush();
                let mut input = String::new();
                let _ = io::stdin().read_line(&mut input);
                if !matches!(input.trim().to_lowercase().as_str(), "y" | "yes") {
                    println!("{}", "Aborted.".red());
                    return;
                }
            }

            let _backup_scope = pro_features::enter_backup_scope();
            let settings = pro_features::load_settings();

            for item in &all_items {
                if engine::is_surgical_or_cmd_only_category(&item.category)
                    || pro_features::is_path_excluded(&item.path, &settings.exclusions)
                {
                    continue;
                }
                let Ok(meta) = fs::symlink_metadata(&item.path) else {
                    continue;
                };
                if meta.file_type().is_dir() {
                    if let Ok(rd) = fs::read_dir(&item.path) {
                        for entry in rd.flatten() {
                            let p = entry.path();
                            if engine::is_protected_tmp_entry(&p)
                                || pro_features::is_path_excluded(&p, &settings.exclusions)
                            {
                                continue;
                            }
                            let _ = advanced::shred_or_delete_path(&p, *shred);
                        }
                    }
                } else {
                    let _ = advanced::shred_or_delete_path(&item.path, *shred);
                }
            }

            if cats.contains(&"registry_mru") {
                println!("\n{}", "--- Windows 11 Registry MRU ---".cyan().bold());
                print!("{}", advanced::clean_windows_registry_mru(false));
            }
            let mut vacuumed_dbs = Vec::new();
            if cats.contains(&"firefox_history") {
                if let Ok((out, dbs)) = advanced::clean_firefox_url_history_surgical_with_dbs(*shred)
                {
                    vacuumed_dbs.extend(dbs);
                    print!("{}", out);
                }
            }
            if cats.contains(&"libreoffice_recent") {
                if let Ok(out) = advanced::clean_libreoffice_xcu_surgical() {
                    print!("{}", out);
                }
            }
            if cats.contains(&"surgical_privacy") {
                if let Ok(out) = advanced::clean_surgical_privacy_configs() {
                    print!("{}", out);
                }
            }
            if cats.contains(&"sqlite_vacuum") {
                if let Ok((_, _, out)) =
                    advanced::vacuum_all_sqlite_databases_excluding(&vacuumed_dbs)
                {
                    print!("{}", out);
                }
            }
            if cats.contains(&"dns_net_cache") && cfg!(target_os = "windows") {
                let _ = Command::new("ipconfig").arg("/flushdns").status();
                println!("[DNS] Flushed Windows DNS Resolver Cache");
            }

            println!("\n{} Windows 11 cleanup completed.", "✓".green().bold());
        }

        WinCommands::RegistryMru { dry_run } => {
            println!("{}", advanced::clean_windows_registry_mru(*dry_run));
        }

        WinCommands::Vacuum => match advanced::vacuum_all_sqlite_databases() {
            Ok((saved, count, log)) => {
                println!("{}", log);
                println!(
                    "{} Vacuumed {} database(s), saved {}",
                    "✓".green().bold(),
                    count,
                    format_size(saved, DECIMAL).bold()
                );
            }
            Err(e) => eprintln!("{} {}", "Vacuum error:".red(), e),
        },

        WinCommands::WipeFreeSpace { path, max_mb } => {
            println!(
                "Overwriting up to {} MB of free disk space in {}...",
                max_mb,
                path.display()
            );
            match advanced::wipe_free_disk_space(path, *max_mb, |w, t| {
                print!(
                    "\r  Progress: {:>3}% ({} / {})",
                    (w * 100) / t.max(1),
                    format_size(w, DECIMAL),
                    format_size(t, DECIMAL)
                );
                let _ = io::stdout().flush();
            }) {
                Ok(msg) => println!("\n{} {}", "✓".green().bold(), msg),
                Err(e) => eprintln!("\n{} {}", "Error:".red(), e),
            }
        }
    }
}
