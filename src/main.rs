// ============================================================================
// main.rs - LinClean CLI (BleachBit-grade Advanced System & Privacy Cleaner)
// ============================================================================

mod advanced;
mod engine;
mod pro_features;

use std::io::{self, Write};
use std::path::PathBuf;
use std::time::Instant;

use clap::{Parser, Subcommand};
use colored::Colorize;
use humansize::{format_size, DECIMAL};

use engine::{CleanItem, CATEGORIES};

#[derive(Parser)]
#[command(
    name = "linclean",
    version = "1.0.0",
    about = "BleachBit-grade Advanced System & Privacy Cleaner for Linux (CLI + GUI)"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// List all standard and BleachBit advanced cleanup categories
    List,

    /// Scan selected categories and display reclaimable space (no files are deleted)
    Scan {
        /// Comma-separated categories (or 'all' / 'standard' / 'advanced')
        #[arg(short, long)]
        categories: Option<String>,

        /// Minimum age in days for temporary files in /tmp and /var/tmp
        #[arg(long, default_value_t = 1)]
        tmp_age: u64,

        /// Run category scanners in parallel threads
        #[arg(short, long, default_value_t = true)]
        parallel: bool,

        /// Show every discovered item instead of truncating at 15 per category
        #[arg(long)]
        full: bool,
    },

    /// Execute standard & BleachBit advanced cleaners
    Clean {
        /// Comma-separated categories (or 'all' / 'standard' / 'advanced')
        #[arg(short, long)]
        categories: Option<String>,

        #[arg(long, default_value_t = 1)]
        tmp_age: u64,

        /// Days of systemd journal logs to retain when vacuuming
        #[arg(long, default_value_t = 7)]
        journal_keep_days: u32,

        /// Overwrite files (3-pass shred) and SQLite3 rows before deleting to prevent forensic recovery
        #[arg(long)]
        shred: bool,

        #[arg(short, long, default_value_t = true)]
        parallel: bool,

        /// Skip interactive confirmation prompt
        #[arg(short, long)]
        yes: bool,

        /// Preview what would be cleaned without modifying anything
        #[arg(long)]
        dry_run: bool,

        #[arg(long)]
        full: bool,
    },

    /// Vacuum Firefox, Chrome, Chromium & DNF SQLite3 databases without deleting data
    Vacuum,

    /// Clear Linux RAM pagecache/dentries/inodes and safely cycle swap space
    Memory,

    /// Overwrite free disk space in a directory to hide previously deleted files
    WipeFreeSpace {
        /// Directory on the target partition to wipe free space (default: /tmp)
        #[arg(short, long, default_value = "/tmp")]
        path: PathBuf,

        /// Maximum megabytes of free space to overwrite (default: 256 MB)
        #[arg(short, long, default_value_t = 256)]
        max_mb: u64,
    },

    /// Restore the most recent automatic surgical backup (~/.cache/linclean/backups/)
    Restore {
        /// Skip interactive confirmation prompt
        #[arg(short, long)]
        yes: bool,
    },

    /// Directly 3-pass shred and unlink a specific file or directory
    Shred {
        /// Target file or directory to permanently shred
        path: PathBuf,

        /// Skip interactive confirmation prompt
        #[arg(short, long)]
        yes: bool,
    },

    /// Scan and save a detailed text report to the home directory
    Report {
        #[arg(short, long)]
        categories: Option<String>,

        #[arg(long, default_value_t = 1)]
        tmp_age: u64,

        #[arg(short, long, default_value_t = true)]
        parallel: bool,
    },
}

fn selected_categories(arg: &Option<String>) -> Vec<&'static str> {
    match arg.as_deref() {
        None | Some("all") => CATEGORIES.iter().map(|c| c.id).collect(),
        Some("standard") => CATEGORIES
            .iter()
            .filter(|c| !c.is_advanced)
            .map(|c| c.id)
            .collect(),
        Some("advanced") => CATEGORIES
            .iter()
            .filter(|c| c.is_advanced)
            .map(|c| c.id)
            .collect(),
        Some(s) => {
            let wanted: Vec<&str> = s.split(',').map(|x| x.trim()).collect();
            CATEGORIES
                .iter()
                .filter(|c| wanted.contains(&c.id))
                .map(|c| c.id)
                .collect()
        }
    }
}

fn confirm(prompt: &str) -> bool {
    print!("{} [y/N]: ", prompt);
    let _ = io::stdout().flush();
    let mut input = String::new();
    if io::stdin().read_line(&mut input).is_ok() {
        matches!(input.trim().to_lowercase().as_str(), "y" | "yes")
    } else {
        false
    }
}

fn print_items(items: &[CleanItem], full: bool) {
    let limit = if full { items.len() } else { 15 };
    for item in items.iter().take(limit) {
        println!(
            "  {} {} ({})",
            format!("[{}]", item.category).cyan(),
            item.path.display(),
            format_size(item.size, DECIMAL).yellow()
        );
    }
    if !full && items.len() > limit {
        println!(
            "  {} (use --full to display all)",
            format!("... and {} more items", items.len() - limit).dimmed()
        );
    }
}

fn collect_items(cats: &[&'static str], tmp_age: u64, parallel: bool) -> Vec<CleanItem> {
    if parallel {
        engine::scan_all_parallel(cats, tmp_age)
    } else {
        let settings = pro_features::load_settings();
        cats.iter()
            .filter(|id| !matches!(**id, "journal" | "memory_swap" | "win_registry_mru"))
            .flat_map(|id| engine::scan_category_with_settings(id, tmp_age, &settings))
            .collect()
    }
}

fn warn_if_apps_running(cats: &[&str]) {
    let running = pro_features::detect_conflicting_apps(cats);
    if !running.is_empty() {
        let names: Vec<&str> = running.iter().map(|a| a.name).collect();
        eprintln!(
            "{} Conflicting app(s) running ({}) — close them for complete SQLite/config cleaning!",
            "⚠ Process Guard:".yellow().bold(),
            names.join(", ").yellow()
        );
    }
}

fn main() {
    let cli = Cli::parse();

    let Some(cmd) = &cli.command else {
        println!(
            "{}",
            "LinClean v1.0 — BleachBit-Grade Advanced System & Privacy Cleaner"
                .bold()
                .green()
        );
        println!(
            "Usage: linclean <COMMAND>  (or `linclean-gui` for GUI, `winclean` for Windows 11 CLI)\n"
        );
        println!("Commands:");
        println!("  list              List all standard & BleachBit advanced cleaners");
        println!("  scan              Scan and preview reclaimable space");
        println!("  clean             Clean selected categories (supports --shred & --dry-run)");
        println!("  vacuum            Vacuum Firefox, Chrome & DNF SQLite3 databases");
        println!("  memory            Clear Linux RAM caches and safely cycle swap");
        println!("  wipe-free-space   Overwrite free disk space to hide deleted files");
        println!("  restore           Restore the most recent surgical backup snapshot");
        println!("  shred             Directly 3-pass shred a file or folder");
        println!("  report            Generate and save a cleanup report to ~/\n");
        println!("Run 'linclean --help' for full options.");
        return;
    };

    match cmd {
        Commands::List => {
            println!("{}", "=== Standard Cleaners ===".bold().green());
            for c in CATEGORIES.iter().filter(|c| !c.is_advanced) {
                let tag = if c.command_based { " [cmd]" } else { "" };
                println!(
                    "  {:<18} - {} ({}){}",
                    c.id.green().bold(),
                    c.name,
                    c.description.dimmed(),
                    tag.yellow()
                );
            }
            println!(
                "\n{}",
                "=== BleachBit Advanced & Pro Cleaners ==="
                    .bold()
                    .cyan()
            );
            for c in CATEGORIES.iter().filter(|c| c.is_advanced) {
                let tag = if c.command_based {
                    " [surgical/cmd]"
                } else {
                    ""
                };
                println!(
                    "  {:<18} - {} ({}){}",
                    c.id.cyan().bold(),
                    c.name,
                    c.description.dimmed(),
                    tag.yellow()
                );
            }
        }

        Commands::Scan {
            categories,
            tmp_age,
            parallel,
            full,
        } => {
            let cats = selected_categories(categories);
            let start = Instant::now();
            let all_items = collect_items(&cats, *tmp_age, *parallel);

            for cat in &cats {
                let cat_items: Vec<CleanItem> = all_items
                    .iter()
                    .filter(|i| i.category == *cat)
                    .cloned()
                    .collect();
                if !cat_items.is_empty() {
                    println!("\n{} {}", "==>".cyan(), cat.bold());
                    print_items(&cat_items, *full);
                }
            }

            let total = engine::total_size(&all_items);
            println!(
                "\n{} {}   ({:.2}s{})",
                "Total target footprint:".bold().green(),
                format_size(total, DECIMAL).bold(),
                start.elapsed().as_secs_f64(),
                if *parallel {
                    ", parallel".dimmed().to_string()
                } else {
                    "".to_string()
                }
            );
        }

        Commands::Clean {
            categories,
            tmp_age,
            journal_keep_days,
            shred,
            parallel,
            yes,
            dry_run,
            full,
        } => {
            let cats = selected_categories(categories);
            let all_items = collect_items(&cats, *tmp_age, *parallel);

            if !all_items.is_empty() {
                println!(
                    "{}",
                    format!(
                        "Discovered {} target items (Shred Mode = {}):",
                        all_items.len(),
                        shred
                    )
                    .bold()
                );
                print_items(&all_items, *full);
                let total = engine::total_size(&all_items);
                println!(
                    "\n{} {}",
                    "Total footprint:".bold().green(),
                    format_size(total, DECIMAL).bold()
                );
            }

            if *dry_run {
                warn_if_apps_running(&cats);
                if cats.contains(&"win_registry_mru") {
                    println!(
                        "\n{}",
                        advanced::clean_windows_registry_mru(true).dimmed()
                    );
                }
                println!("{}", "\n(dry-run: no files or databases were modified)".dimmed());
                return;
            }

            warn_if_apps_running(&cats);
            if !*yes && !confirm("\nProceed with BleachBit cleanup?") {
                println!("{}", "Aborted.".red());
                return;
            }

            let settings = pro_features::load_settings();
            let mut deleted = 0u64;
            let mut errors = 0u64;
            let mut perm_denied = 0u64;

            for item in &all_items {
                if engine::is_surgical_or_cmd_only_category(&item.category) {
                    continue;
                }
                match engine::delete_item_ex_with_settings(item, *shred, &settings.exclusions) {
                    Ok(_) => deleted += 1,
                    Err(e) => {
                        errors += 1;
                        if e.to_string().to_lowercase().contains("permission") {
                            perm_denied += 1;
                        }
                        eprintln!("{} {}: {}", "Error:".red(), item.path.display(), e);
                    }
                }
            }

            println!(
                "{} Deleted {} file items ({} errors).",
                "✓".green().bold(),
                deleted,
                errors
            );
            if perm_denied > 0 {
                eprintln!(
                    "{}",
                    format!(
                        "Tip: {} item(s) required root privileges (re-run with sudo or use LinClean GUI with Polkit/pkexec).",
                        perm_denied
                    )
                    .yellow()
                );
            }

            let adv_log = engine::run_selected_advanced_cleaners_ex(
                &cats,
                *shred,
                *journal_keep_days,
                false,
            );
            if !adv_log.trim().is_empty() {
                println!("{}", adv_log);
            }
        }

        Commands::Vacuum => {
            warn_if_apps_running(&["sqlite_vacuum"]);
            println!(
                "{}",
                "Vacuuming Firefox, Chrome, Chromium & DNF SQLite3 databases...".cyan()
            );
            match advanced::vacuum_all_sqlite_databases() {
                Ok((saved, count, log)) => {
                    println!("{}", log);
                    println!(
                        "{} Vacuumed {} database(s), saved {}",
                        "✓".green().bold(),
                        count,
                        format_size(saved, DECIMAL).bold()
                    );
                }
                Err(e) => eprintln!("{} {}", "Vacuum failed:".red(), e),
            }
        }

        Commands::Memory => match advanced::clear_linux_memory_and_swap_ex(false) {
            Ok(out) => println!("{}", out.green()),
            Err(e) => eprintln!("{} {}", "Memory clear failed:".red(), e),
        },

        Commands::WipeFreeSpace { path, max_mb } => {
            println!(
                "{} {} (up to {} MB, keeping >= 512 MB headroom)...",
                "Overwriting free disk space in".cyan(),
                path.display(),
                max_mb
            );
            match advanced::wipe_free_disk_space(path, *max_mb, |written, total| {
                let pct = (written * 100) / total.max(1);
                print!(
                    "\r  Progress: {:>3}% ({} / {})",
                    pct,
                    format_size(written, DECIMAL),
                    format_size(total, DECIMAL)
                );
                let _ = io::stdout().flush();
            }) {
                Ok(msg) => println!("\n{} {}", "✓".green().bold(), msg),
                Err(e) => eprintln!("\n{} {}", "Wipe failed:".red(), e),
            }
        }

        Commands::Restore { yes } => {
            let snapshots = pro_features::list_backup_snapshots();
            let Some(latest) = snapshots.first() else {
                println!("{}", "No surgical backup snapshots found.".yellow());
                return;
            };
            println!("Latest backup snapshot: {}", latest.label.cyan());
            if !*yes && !confirm("Restore original files from this backup snapshot?") {
                println!("{}", "Aborted.".red());
                return;
            }
            match pro_features::restore_backup_snapshot(&latest.dir) {
                Ok(report) => println!("\n{}", report.green()),
                Err(e) => eprintln!("{} {}", "Restore failed:".red(), e),
            }
        }

        Commands::Shred { path, yes } => {
            if advanced::is_protected_root_dir(path) {
                eprintln!(
                    "{} Refusing to shred protected root directory: {}",
                    "Blocked:".red().bold(),
                    path.display()
                );
                return;
            }
            if !*yes
                && !confirm(&format!(
                    "PERMANENTLY 3-pass shred and delete {}?",
                    path.display()
                ))
            {
                println!("{}", "Aborted.".red());
                return;
            }
            match advanced::shred_or_delete_path_ex(path, true, true) {
                Ok(_) => println!("{} Shredded and unlinked {}", "✓".green().bold(), path.display()),
                Err(e) => eprintln!("{} {}", "Shred failed:".red(), e),
            }
        }

        Commands::Report {
            categories,
            tmp_age,
            parallel,
        } => {
            let cats = selected_categories(categories);
            let all_items = collect_items(&cats, *tmp_age, *parallel);
            let report = engine::build_report(&all_items);
            println!("\n{}", report);
            match engine::save_report(&report) {
                Ok(path) => println!("{} {}", "Report saved to:".green().bold(), path.display()),
                Err(e) => eprintln!("{} {}", "Failed to save report:".red(), e),
            }
        }
    }
}
