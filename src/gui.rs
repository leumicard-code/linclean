// ============================================================================
// gui.rs - LinClean Native Desktop GUI (BleachBit Advanced Edition, wxDragon)
// ============================================================================

mod advanced;
mod engine;
mod pro_features;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use humansize::{format_size, DECIMAL};
use wxdragon::prelude::*;

use engine::{CleanItem, CATEGORIES};
use pro_features::RunningApp;

#[derive(Clone)]
struct CategoryRow {
    id: &'static str,
    checkbox: CheckBox,
}

struct CategoriesSection {
    sizer: BoxSizer,
    rows: Vec<CategoryRow>,
    chk_shred: CheckBox,
    chk_pkexec: CheckBox,
    btn_select_all: Button,
    btn_select_std: Button,
    btn_clear_all: Button,
}

struct ResultsSection {
    sizer: StaticBoxSizer,
    output_log: TextCtrl,
    summary_label: StaticText,
}

struct ActionsSection {
    sizer: BoxSizer,
    btn_scan: Button,
    btn_clean: Button,
    btn_restore: Button,
    btn_settings: Button,
    btn_vacuum: Button,
    btn_memory: Button,
    btn_wipe_free: Button,
    btn_shred_direct: Button,
    btn_report: Button,
    progress: Gauge,
    status_label: StaticText,
}

enum UiEvent {
    Progress(i32),
    Status(String),
    ScanDone {
        items: Vec<CleanItem>,
        text: String,
        total: u64,
        elapsed: f64,
    },
    CleanReadyToConfirm {
        items: Vec<CleanItem>,
        cats: Vec<&'static str>,
        shred: bool,
        use_pkexec: bool,
        total: u64,
        pre_log: String,
    },
    CleanDone {
        log: String,
        deleted: usize,
        errors: usize,
        total: u64,
    },
    VacuumDone(Result<(u64, usize, String), String>),
    MemoryDone(Result<String, String>),
    WipeDone(Result<String, String>),
    RestoreDone(Result<String, String>),
    ShredDirectDone {
        path: PathBuf,
        res: Result<(), String>,
    },
    ReportDone(Result<PathBuf, String>),
}

struct UiCtx {
    frame: Frame,
    output_log: TextCtrl,
    summary_label: StaticText,
    progress: Gauge,
    status_label: StaticText,
    chk_shred: CheckBox,
    chk_pkexec: CheckBox,
    buttons: Vec<Button>,
    last_items: Arc<Mutex<Vec<CleanItem>>>,
    busy: bool,
}

impl UiCtx {
    fn set_busy(&mut self, busy: bool) {
        self.busy = busy;
        for btn in &self.buttons {
            btn.enable(!busy);
        }
        self.chk_shred.enable(!busy);
        self.chk_pkexec.enable(!busy);
    }
}

thread_local! {
    static UI_CTX: RefCell<Option<UiCtx>> = const { RefCell::new(None) };
}

static UI_QUEUE: OnceLock<Mutex<VecDeque<UiEvent>>> = OnceLock::new();

fn queue() -> &'static Mutex<VecDeque<UiEvent>> {
    UI_QUEUE.get_or_init(|| Mutex::new(VecDeque::new()))
}

fn post_ui_event(ev: UiEvent) {
    if let Ok(mut q) = queue().lock() {
        q.push_back(ev);
    }
    wxdragon::call_after(Box::new(drain_ui_events));
}

fn drain_ui_events() {
    let events: Vec<UiEvent> = match queue().lock() {
        Ok(mut q) => q.drain(..).collect(),
        Err(_) => return,
    };

    for ev in events {
        UI_CTX.with(|cell| {
            let mut borrow = cell.borrow_mut();
            let Some(ctx) = borrow.as_mut() else {
                return;
            };
            match ev {
                UiEvent::Progress(pct) => {
                    ctx.progress.set_value(pct.clamp(0, 100));
                }
                UiEvent::Status(msg) => {
                    ctx.status_label.set_label(&msg.replace('&', "&&"));
                }
                UiEvent::ScanDone {
                    items,
                    text,
                    total,
                    elapsed,
                } => {
                    ctx.output_log.set_value(&text);
                    ctx.summary_label.set_label(&format!(
                        "Found {} target items  •  Total footprint: {}",
                        items.len(),
                        format_size(total, DECIMAL)
                    ));
                    ctx.status_label.set_label(&format!(
                        "Status: Scan complete in {:.2}s — Ready to clean.",
                        elapsed
                    ));
                    ctx.progress.set_value(100);
                    if let Ok(mut guard) = ctx.last_items.lock() {
                        *guard = items;
                    }
                    ctx.set_busy(false);
                }
                UiEvent::CleanReadyToConfirm {
                    items,
                    cats,
                    shred,
                    use_pkexec,
                    total,
                    pre_log,
                } => {
                    let confirm_msg = format!(
                        "Execute BleachBit cleanup on {} items ({})?\n\n\
                         Shred / Overwrite Mode: {}\n\
                         Polkit (pkexec) Elevation: {}\n\
                         Selected categories: {}",
                        items.len(),
                        format_size(total, DECIMAL),
                        if shred {
                            "ENABLED (3-pass + SQLite zero-fill)"
                        } else {
                            "Standard"
                        },
                        if use_pkexec { "Enabled" } else { "Off" },
                        cats.join(", ")
                    );

                    let dlg =
                        MessageDialog::builder(&ctx.frame, &confirm_msg, "Confirm BleachBit Cleanup")
                            .with_style(
                                MessageDialogStyle::YesNo
                                    | MessageDialogStyle::IconWarning
                                    | MessageDialogStyle::Centre,
                            )
                            .build();

                    if dlg.show_modal() != ID_YES {
                        ctx.status_label.set_label("Status: Cleanup cancelled.");
                        ctx.progress.set_value(0);
                        ctx.set_busy(false);
                        return;
                    }

                    ctx.progress.set_value(15);
                    ctx.status_label
                        .set_label("Status: Running file && surgical cleaners in background...");
                    spawn_clean_execution(items, cats, shred, use_pkexec, total, pre_log);
                }
                UiEvent::CleanDone {
                    log,
                    deleted,
                    errors,
                    total,
                } => {
                    ctx.output_log.set_value(&log);
                    ctx.summary_label.set_label(&format!(
                        "Processed {} deleted items ({} errors)  •  Footprint: {}",
                        deleted,
                        errors,
                        format_size(total, DECIMAL)
                    ));
                    ctx.status_label
                        .set_label("Status: BleachBit cleanup finished.");
                    ctx.progress.set_value(100);
                    if let Ok(mut guard) = ctx.last_items.lock() {
                        guard.clear();
                    }
                    ctx.set_busy(false);
                }
                UiEvent::VacuumDone(res) => {
                    match res {
                        Ok((saved, count, log)) => {
                            ctx.output_log.set_value(&log);
                            ctx.summary_label.set_label(&format!(
                                "Vacuumed {} SQLite3 database(s)  •  Saved: {}",
                                count,
                                format_size(saved, DECIMAL)
                            ));
                            ctx.status_label
                                .set_label("Status: SQLite3 database vacuum complete.");
                        }
                        Err(e) => {
                            ctx.status_label
                                .set_label(&format!("Status: Vacuum error: {}", e));
                        }
                    }
                    ctx.progress.set_value(100);
                    ctx.set_busy(false);
                }
                UiEvent::MemoryDone(res) => {
                    match res {
                        Ok(out) => {
                            ctx.output_log.set_value(&out);
                            ctx.summary_label
                                .set_label("Memory && Swap Cleaner Executed");
                            ctx.status_label
                                .set_label("Status: RAM caches synced/dropped.");
                        }
                        Err(e) => {
                            ctx.status_label
                                .set_label(&format!("Status: Memory error: {}", e));
                        }
                    }
                    ctx.progress.set_value(100);
                    ctx.set_busy(false);
                }
                UiEvent::WipeDone(res) => {
                    match res {
                        Ok(msg) => {
                            ctx.output_log
                                .set_value(&format!("[FREE SPACE WIPER]\n{}\n", msg));
                            ctx.summary_label.set_label(&msg.replace('&', "&&"));
                            ctx.status_label
                                .set_label("Status: Free disk space wipe completed.");
                        }
                        Err(e) => {
                            ctx.status_label
                                .set_label(&format!("Status: Free space wipe failed: {}", e));
                        }
                    }
                    ctx.progress.set_value(100);
                    ctx.set_busy(false);
                }
                UiEvent::RestoreDone(res) => {
                    match res {
                        Ok(report) => {
                            ctx.output_log.set_value(&report);
                            ctx.summary_label
                                .set_label("Surgical Backup Restored Successfully");
                            ctx.status_label
                                .set_label("Status: Original files restored from backup.");
                        }
                        Err(e) => {
                            ctx.status_label
                                .set_label(&format!("Status: Restore failed: {}", e));
                        }
                    }
                    ctx.progress.set_value(100);
                    ctx.set_busy(false);
                }
                UiEvent::ShredDirectDone { path, res } => {
                    match res {
                        Ok(()) => {
                            let msg = format!(
                                "[DIRECT 3-PASS SHREDDER]\nPermanently shredded and unlinked: {}\n",
                                path.display()
                            );
                            ctx.output_log.set_value(&msg);
                            ctx.summary_label
                                .set_label(&format!("Shredded: {}", path.display()).replace('&', "&&"));
                            ctx.status_label
                                .set_label("Status: Direct 3-pass shred completed.");
                        }
                        Err(e) => {
                            ctx.status_label
                                .set_label(&format!("Status: Shred error: {}", e));
                        }
                    }
                    ctx.progress.set_value(100);
                    ctx.set_busy(false);
                }
                UiEvent::ReportDone(res) => {
                    match res {
                        Ok(path) => {
                            ctx.status_label.set_label(&format!(
                                "Status: Report saved to {}",
                                path.display()
                            ));
                        }
                        Err(e) => {
                            ctx.status_label
                                .set_label(&format!("Status: Failed to save report ({})", e));
                        }
                    }
                    ctx.progress.set_value(100);
                    ctx.set_busy(false);
                }
            }
        });
    }
}

fn spawn_clean_execution(
    items: Vec<CleanItem>,
    cats: Vec<&'static str>,
    shred: bool,
    use_pkexec: bool,
    total: u64,
    pre_log: String,
) {
    std::thread::spawn(move || {
        let settings = pro_features::load_settings();
        let mut log = pre_log;
        let mut deleted = 0usize;
        let mut errors = 0usize;
        let mut elevated_candidates: Vec<PathBuf> = Vec::new();
        let mut non_surgical_count = 0usize;
        let total_count = items.len().max(1);
        let mut last_pct = 15i32;

        for (idx, item) in items.iter().enumerate() {
            if engine::is_surgical_or_cmd_only_category(&item.category) {
                continue;
            }
            non_surgical_count += 1;
            match engine::delete_item_ex_with_settings(item, shred, &settings.exclusions) {
                Ok(_) => {
                    deleted += 1;
                    log.push_str(&format!(
                        "[{}] {:>10}  {}\n",
                        if shred { "SHREDDED" } else { "CLEANED" },
                        format_size(item.size, DECIMAL),
                        item.path.display()
                    ));
                }
                Err(e) => {
                    let is_perm = e.to_string().to_ascii_lowercase().contains("permission");
                    if is_perm
                        && use_pkexec
                        && matches!(
                            item.category.as_str(),
                            "logs" | "shaders_dumps" | "localizations"
                        )
                    {
                        elevated_candidates.push(item.path.clone());
                    } else {
                        errors += 1;
                        log.push_str(&format!("[ERROR]   {} ({})\n", item.path.display(), e));
                    }
                }
            }
            let pct = 15 + ((idx + 1) * 55 / total_count) as i32;
            if pct != last_pct {
                last_pct = pct;
                post_ui_event(UiEvent::Progress(pct));
            }
        }

        if non_surgical_count == 0 {
            log.push_str("(No raw file deletion required; running surgical & command cleaners)\n");
        }

        if !elevated_candidates.is_empty() {
            post_ui_event(UiEvent::Status(
                "Status: Requesting Polkit (pkexec) permission for system targets...".to_string(),
            ));
            match pro_features::pkexec_delete_paths(&elevated_candidates) {
                Ok(msg) => {
                    if msg.contains("Removed") {
                        deleted += elevated_candidates.len();
                    } else {
                        errors += elevated_candidates.len();
                    }
                    log.push_str(&msg);
                }
                Err(e) => {
                    errors += elevated_candidates.len();
                    log.push_str(&format!("[Polkit pkexec error] {}\n", e));
                }
            }
        }

        post_ui_event(UiEvent::Progress(75));
        post_ui_event(UiEvent::Status(
            "Status: Running surgical, database && system cleaners...".to_string(),
        ));
        let adv_out = engine::run_selected_advanced_cleaners_ex(&cats, shred, 7, use_pkexec);
        log.push_str(&adv_out);
        log.push_str(&format!(
            "\nCleanup complete: {} file targets deleted, {} errors.\n",
            deleted, errors
        ));

        post_ui_event(UiEvent::CleanDone {
            log,
            deleted,
            errors,
            total,
        });
    });
}

fn prompt_process_guard(frame: &Frame, running: &[RunningApp]) -> Option<bool> {
    if running.is_empty() {
        return Some(false);
    }
    let names: Vec<String> = running
        .iter()
        .map(|a| format!("{} ({} PID)", a.name, a.pids.len()))
        .collect();
    let msg = format!(
        "Process Guard detected running app(s) that may lock SQLite/configs:\n  • {}\n\n\
         Close them gracefully (SIGTERM) before cleaning?",
        names.join("\n  • ")
    );
    let choices = [
        "Close running app(s) gracefully && continue",
        "Continue anyway without closing",
        "Cancel cleanup",
    ];
    let dlg = SingleChoiceDialog::builder(frame, &msg, "Process Guard Warning", &choices).build();
    if dlg.show_modal() != ID_OK {
        return None;
    }
    match dlg.get_selection() {
        0 => Some(true),
        1 => Some(false),
        _ => None,
    }
}

fn build_header_section(panel: &Panel, main_sizer: &BoxSizer) {
    let title = StaticText::builder(panel)
        .with_label("LinClean Pro — BleachBit Advanced System && Privacy Cleaner")
        .build();

    if let Some(font) = Font::builder()
        .with_point_size(15)
        .with_weight(FontWeight::Bold)
        .build()
    {
        title.set_font(&font);
    }

    let subtitle = StaticText::builder(panel)
        .with_label("Surgical SQLite3/XCU/INI/JSON Cleaners, Process Guard, Auto-Backups, Polkit Elevation, Dev/Shader Caches && 3-Pass Shredder")
        .build();

    main_sizer.add(
        &title,
        0,
        SizerFlag::Top | SizerFlag::Left | SizerFlag::Right,
        10,
    );
    main_sizer.add(
        &subtitle,
        0,
        SizerFlag::Left | SizerFlag::Right | SizerFlag::Bottom,
        6,
    );
}

fn is_safe_default_category(id: &str) -> bool {
    matches!(
        id,
        "browsers"
            | "tmp"
            | "thumbnails"
            | "trash"
            | "podman"
            | "flatpak"
            | "firefox_history"
            | "scattered_junk"
            | "libreoffice_recent"
            | "sqlite_vacuum"
            | "surgical_privacy"
    )
}

fn build_categories_section(panel: &Panel) -> CategoriesSection {
    let col_sizer = BoxSizer::builder(Orientation::Vertical).build();

    let scroll = ScrolledWindow::builder(panel).build();
    scroll.set_scroll_rate(0, 12);
    let scroll_sizer = BoxSizer::builder(Orientation::Vertical).build();

    let std_box = StaticBoxSizerBuilder::new_with_label(
        Orientation::Vertical,
        &scroll,
        " 1. Standard System && App Cleaners ",
    )
    .build();

    let adv_box = StaticBoxSizerBuilder::new_with_label(
        Orientation::Vertical,
        &scroll,
        " 2. BleachBit Advanced && Pro Cleaners ",
    )
    .build();

    let mut rows = Vec::with_capacity(CATEGORIES.len());

    for cat in CATEGORIES {
        let label = cat.name.replace('&', "&&");

        let checkbox = CheckBox::builder(&scroll).with_label(&label).build();
        checkbox.set_tooltip(&format!("{} — {}", cat.name, cat.description));
        checkbox.set_value(is_safe_default_category(cat.id));

        if cat.is_advanced {
            adv_box.add(&checkbox, 0, SizerFlag::All | SizerFlag::Expand, 3);
        } else {
            std_box.add(&checkbox, 0, SizerFlag::All | SizerFlag::Expand, 3);
        }

        rows.push(CategoryRow {
            id: cat.id,
            checkbox,
        });
    }

    scroll_sizer.add_sizer(&std_box, 0, SizerFlag::Expand | SizerFlag::Bottom, 6);
    scroll_sizer.add_sizer(&adv_box, 0, SizerFlag::Expand | SizerFlag::Bottom, 4);
    scroll.set_sizer(scroll_sizer, true);

    let sec_box = StaticBoxSizerBuilder::new_with_label(
        Orientation::Vertical,
        panel,
        " 3. Shredding, Anti-Recovery && Elevation ",
    )
    .build();

    let chk_shred = CheckBox::builder(panel)
        .with_label("Shred files (3-pass) && zero-fill SQLite3")
        .build();
    chk_shred.set_tooltip(
        "Overwrites regular deleted files with 3 passes (0xAA, 0x55, 0x00; symlinks unlinked safely) and zeroes SQLite3 cells before DELETE.",
    );
    chk_shred.set_value(false);

    let chk_pkexec = CheckBox::builder(panel)
        .with_label("Use Polkit (pkexec) for root/system actions")
        .build();
    chk_pkexec.set_tooltip(
        "Prompts via native Polkit dialog only for root-only subcommands (/var/log, drop_caches, journalctl, apt/dnf clean) instead of running the whole GUI as root.",
    );
    chk_pkexec.set_value(!pro_features::is_running_as_root() && pro_features::has_pkexec());

    sec_box.add(&chk_shred, 0, SizerFlag::All | SizerFlag::Expand, 3);
    sec_box.add(&chk_pkexec, 0, SizerFlag::All | SizerFlag::Expand, 3);

    let btn_row = BoxSizer::builder(Orientation::Horizontal).build();
    let btn_select_all = Button::builder(panel).with_label("Select All").build();
    let btn_select_std = Button::builder(panel).with_label("Safe Defaults").build();
    let btn_clear_all = Button::builder(panel).with_label("Clear All").build();

    btn_row.add(&btn_select_all, 1, SizerFlag::All, 3);
    btn_row.add(&btn_select_std, 1, SizerFlag::All, 3);
    btn_row.add(&btn_clear_all, 1, SizerFlag::All, 3);

    col_sizer.add(&scroll, 1, SizerFlag::Expand | SizerFlag::Bottom, 6);
    col_sizer.add_sizer(&sec_box, 0, SizerFlag::Expand | SizerFlag::Bottom, 4);
    col_sizer.add_sizer(&btn_row, 0, SizerFlag::Expand, 0);

    CategoriesSection {
        sizer: col_sizer,
        rows,
        chk_shred,
        chk_pkexec,
        btn_select_all,
        btn_select_std,
        btn_clear_all,
    }
}

fn build_results_section(panel: &Panel) -> ResultsSection {
    let sizer = StaticBoxSizerBuilder::new_with_label(
        Orientation::Vertical,
        panel,
        " Scan Preview && Surgical Activity Log ",
    )
    .build();

    let summary_label = StaticText::builder(panel)
        .with_label("Ready — Click 'Preview Scan' to inspect reclaimable space and surgical targets.")
        .build();

    if let Some(font) = Font::builder()
        .with_point_size(11)
        .with_weight(FontWeight::Bold)
        .build()
    {
        summary_label.set_font(&font);
    }

    let output_log = TextCtrl::builder(panel)
        .with_value(
            "LinClean Pro Ready (Background Worker Threads Enabled — UI Never Freezes):\n\
             • Process Guard: Detects open Firefox / Chrome / VS Code / LibreOffice before surgical edits.\n\
             • Auto-Backups: Snapshots places.sqlite, Local State, storage.json & .xcu to ~/.cache/linclean/backups/ (keeps last 3).\n\
             • Whitelist & Locales: Protect folders (e.g. ~/code1) & pick preserved languages in Settings.\n\
             • Polkit (pkexec): Safely elevates only root subcommands without running GUI as root.\n\
             • Developer & Shader Caches: Cargo/stale target/ (>30d), Python, Node, Flutter, Mesa/NVIDIA/Steam shaders, coredumps.\n\
             • Safe Defaults: .bak backups & broken shortcuts unchecked by default; .tmp requires >24h age.\n",
        )
        .with_style(TextCtrlStyle::MultiLine | TextCtrlStyle::ReadOnly | TextCtrlStyle::DontWrap)
        .build();

    if let Some(mono_font) = Font::builder()
        .with_family(FontFamily::Teletype)
        .with_point_size(10)
        .build()
    {
        output_log.set_font(&mono_font);
    }

    sizer.add(&summary_label, 0, SizerFlag::All | SizerFlag::Expand, 6);
    sizer.add(&output_log, 1, SizerFlag::All | SizerFlag::Expand, 6);

    ResultsSection {
        sizer,
        output_log,
        summary_label,
    }
}

fn build_actions_section(panel: &Panel) -> ActionsSection {
    let sizer = BoxSizer::builder(Orientation::Vertical).build();

    let progress = Gauge::builder(panel).with_range(100).build();
    progress.set_value(0);

    let status_label = StaticText::builder(panel)
        .with_label("Status: Idle")
        .build();

    sizer.add(
        &progress,
        0,
        SizerFlag::Left | SizerFlag::Right | SizerFlag::Expand,
        6,
    );
    sizer.add(&status_label, 0, SizerFlag::All | SizerFlag::Expand, 4);

    let row1 = BoxSizer::builder(Orientation::Horizontal).build();
    let btn_scan = Button::builder(panel).with_label(" 🔍 Preview Scan ").build();
    let btn_clean = Button::builder(panel).with_label(" 🧹 Clean Selected ").build();
    let btn_restore = Button::builder(panel).with_label(" ↩ Restore Backup ").build();
    let btn_settings = Button::builder(panel)
        .with_label(" ⚙ Settings (Whitelist/Locales) ")
        .build();

    row1.add(&btn_scan, 0, SizerFlag::All, 4);
    row1.add(&btn_clean, 0, SizerFlag::All, 4);
    row1.add(&btn_restore, 0, SizerFlag::All, 4);
    row1.add_stretch_spacer(1);
    row1.add(&btn_settings, 0, SizerFlag::All, 4);

    let row2 = BoxSizer::builder(Orientation::Horizontal).build();
    let btn_vacuum = Button::builder(panel).with_label(" 🗜 Vacuum SQLite ").build();
    let btn_memory = Button::builder(panel).with_label(" ⚡ Clear RAM && Swap ").build();
    let btn_wipe_free = Button::builder(panel).with_label(" 🛡 Wipe Free Space ").build();
    let btn_shred_direct = Button::builder(panel)
        .with_label(" 🔥 Shred File/Folder... ")
        .build();
    let btn_report = Button::builder(panel).with_label(" 📄 Save Report ").build();

    row2.add(&btn_vacuum, 0, SizerFlag::All, 4);
    row2.add(&btn_memory, 0, SizerFlag::All, 4);
    row2.add(&btn_wipe_free, 0, SizerFlag::All, 4);
    row2.add(&btn_shred_direct, 0, SizerFlag::All, 4);
    row2.add_stretch_spacer(1);
    row2.add(&btn_report, 0, SizerFlag::All, 4);

    sizer.add_sizer(&row1, 0, SizerFlag::Expand, 1);
    sizer.add_sizer(&row2, 0, SizerFlag::Expand, 1);

    ActionsSection {
        sizer,
        btn_scan,
        btn_clean,
        btn_restore,
        btn_settings,
        btn_vacuum,
        btn_memory,
        btn_wipe_free,
        btn_shred_direct,
        btn_report,
        progress,
        status_label,
    }
}

fn collect_checked_ids(rows: &[CategoryRow]) -> Vec<&'static str> {
    rows.iter()
        .filter(|r| r.checkbox.get_value())
        .map(|r| r.id)
        .collect()
}

fn format_preview_text(items: &[CleanItem], cats: &[&'static str], elapsed_sec: f64) -> String {
    let mut text = String::new();
    text.push_str(&engine::build_report(items));
    text.push('\n');

    if cats.contains(&"memory_swap") {
        text.push_str("[memory_swap]      Will flush buffers, drop kernel pagecache/dentries & safely cycle swap\n");
    }
    if cats.contains(&"firefox_history") {
        text.push_str("[firefox_history]  Will auto-backup places.sqlite & clean URLs (Bookmarks preserved!)\n");
    }
    if cats.contains(&"libreoffice_recent") {
        text.push_str("[libreoffice]      Will auto-backup .xcu & strip PickList/History without deleting file\n");
    }
    if cats.contains(&"sqlite_vacuum") {
        text.push_str("[sqlite_vacuum]    Will run SQLite3 VACUUM & REINDEX on Firefox/Chrome/DNF databases\n");
    }
    if cats.contains(&"surgical_privacy") {
        text.push_str("[surgical_privacy] Will auto-backup & strip MRU keys from .ini, .json & recently-used.xbel\n");
    }
    if cats.contains(&"dev_caches") {
        text.push_str("[dev_caches]       Will clean Cargo/pip/npm/Flutter/ccache + stale target/ (>30d) + podman builder prune\n");
    }
    if cats.contains(&"shaders_dumps") {
        text.push_str("[shaders_dumps]    Will clean Mesa/NVIDIA/RADV/Steam shader caches & system core dumps\n");
    }
    if cats.contains(&"win_registry_mru") {
        text.push_str(&advanced::clean_windows_registry_mru(true));
    }
    if cats.contains(&"podman") {
        text.push_str("[podman]           Will run: podman image prune -f (containers kept safe)\n");
    }
    if cats.contains(&"flatpak") {
        text.push_str("[flatpak]          Will run: flatpak uninstall --unused -y\n");
    }
    if cats.contains(&"journal") {
        text.push_str("[journal]          Will run: journalctl --vacuum-time=7d\n");
    }

    text.push_str(&format!(
        "\nScan completed in {:.2}s (parallel background worker).\n",
        elapsed_sec
    ));
    text
}

fn is_ui_busy() -> bool {
    UI_CTX.with(|c| c.borrow().as_ref().map(|ctx| ctx.busy).unwrap_or(true))
}

fn begin_busy(status_msg: &str, pct: i32) -> bool {
    UI_CTX.with(|c| {
        let mut borrow = c.borrow_mut();
        let Some(ctx) = borrow.as_mut() else {
            return false;
        };
        if ctx.busy {
            return false;
        }
        ctx.set_busy(true);
        ctx.progress.set_value(pct);
        ctx.status_label.set_label(&status_msg.replace('&', "&&"));
        true
    })
}

fn open_settings_flow(frame: &Frame, output_log: &TextCtrl, status_label: &StaticText) {
    let mut settings = pro_features::load_settings();
    let home = dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("/"))
        .to_string_lossy()
        .to_string();

    loop {
        let excl_summary = if settings.exclusions.is_empty() {
            "None".to_string()
        } else {
            settings
                .exclusions
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let msg = format!(
            "Current Whitelist Exclusions ({}): {}\nPreserved Localizations: {}\nSettings file: {}",
            settings.exclusions.len(),
            excl_summary,
            settings.keep_locales.join(", "),
            pro_features::settings_file_path().display()
        );
        let actions = [
            "Add Protected Folder to Whitelist...",
            "Remove Protected Folder from Whitelist...",
            "Choose Preserved Localization Languages...",
            "Done / Close",
        ];
        let dlg = SingleChoiceDialog::builder(frame, &msg, "LinClean Pro Settings", &actions).build();
        if dlg.show_modal() != ID_OK {
            break;
        }
        match dlg.get_selection() {
            0 => {
                let dir_dlg =
                    DirDialog::builder(frame, "Select folder to protect from all scans/cleaners", &home)
                        .build();
                if dir_dlg.show_modal() == ID_OK {
                    if let Some(p) = dir_dlg.get_path() {
                        let pb = PathBuf::from(p);
                        if !settings.exclusions.contains(&pb) {
                            settings.exclusions.push(pb);
                        }
                    }
                }
            }
            1 => {
                if settings.exclusions.is_empty() {
                    let info = MessageDialog::builder(frame, "Whitelist is currently empty.", "Remove Exclusion")
                        .with_style(MessageDialogStyle::OK | MessageDialogStyle::IconInformation)
                        .build();
                    info.show_modal();
                } else {
                    let labels: Vec<String> = settings
                        .exclusions
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect();
                    let refs: Vec<&str> = labels.iter().map(|s| s.as_str()).collect();
                    let rm_dlg = SingleChoiceDialog::builder(
                        frame,
                        "Select folder to remove from Whitelist:",
                        "Remove Whitelist Exclusion",
                        &refs,
                    )
                    .build();
                    if rm_dlg.show_modal() == ID_OK {
                        let idx = rm_dlg.get_selection();
                        if idx >= 0 && (idx as usize) < settings.exclusions.len() {
                            settings.exclusions.remove(idx as usize);
                        }
                    }
                }
            }
            2 => {
                let labels: Vec<String> = pro_features::COMMON_LOCALES
                    .iter()
                    .map(|(code, name)| format!("{} — {}", code, name))
                    .collect();
                let refs: Vec<&str> = labels.iter().map(|s| s.as_str()).collect();
                let preselected: Vec<i32> = pro_features::COMMON_LOCALES
                    .iter()
                    .enumerate()
                    .filter(|(_, (code, _))| settings.keep_locales.iter().any(|k| k == code))
                    .map(|(idx, _)| idx as i32)
                    .collect();

                let loc_dlg = MultiChoiceDialog::builder(
                    frame,
                    "Select localization languages to KEEP (all others may be purged):",
                    "Preserved Locales",
                    &refs,
                )
                .build();
                loc_dlg.set_selections(&preselected);
                if loc_dlg.show_modal() == ID_OK {
                    let chosen: Vec<String> = loc_dlg
                        .get_selections()
                        .into_iter()
                        .filter_map(|idx| {
                            pro_features::COMMON_LOCALES
                                .get(idx as usize)
                                .map(|(code, _)| (*code).to_string())
                        })
                        .collect();
                    if !chosen.is_empty() {
                        settings.keep_locales = chosen;
                    }
                }
            }
            _ => break,
        }
    }

    match pro_features::save_settings(&settings) {
        Ok(path) => {
            output_log.set_value(&format!(
                "[SETTINGS SAVED]\nFile: {}\nExclusions: {:?}\nPreserved Locales: {:?}\n",
                path.display(),
                settings.exclusions,
                settings.keep_locales
            ));
            status_label.set_label(&format!(
                "Status: Settings saved ({} exclusion(s), {} locale(s)).",
                settings.exclusions.len(),
                settings.keep_locales.len()
            ));
        }
        Err(e) => {
            status_label.set_label(&format!("Status: Failed to save settings ({})", e));
        }
    }
}

fn main() {
    SystemOptions::set_option_by_int("msw.no-manifest-check", 1);

    let _ = wxdragon::main(|_| {
        let frame = Frame::builder()
            .with_title("LinClean Pro — BleachBit Advanced System & Privacy Cleaner")
            .with_size(Size::new(1280, 820))
            .build();

        let panel = Panel::builder(&frame).build();
        let main_sizer = BoxSizer::builder(Orientation::Vertical).build();

        build_header_section(&panel, &main_sizer);

        let splitter = SplitterWindow::builder(&panel)
            .with_style(SplitterWindowStyle::LiveUpdate | SplitterWindowStyle::ThinSash)
            .build();
        splitter.set_minimum_pane_size(270);

        let left_pane = Panel::builder(&splitter).build();
        let right_pane = Panel::builder(&splitter).build();

        let categories_ui = build_categories_section(&left_pane);
        left_pane.set_sizer(categories_ui.sizer, true);

        let results_ui = build_results_section(&right_pane);
        right_pane.set_sizer(results_ui.sizer, true);

        splitter.split_vertically(&left_pane, &right_pane, 390);
        main_sizer.add(&splitter, 1, SizerFlag::All | SizerFlag::Expand, 8);

        let actions_ui = build_actions_section(&panel);
        main_sizer.add_sizer(&actions_ui.sizer, 0, SizerFlag::All | SizerFlag::Expand, 8);

        panel.set_sizer(main_sizer, true);
        panel.layout();

        let last_items: Arc<Mutex<Vec<CleanItem>>> = Arc::new(Mutex::new(Vec::new()));

        let all_buttons = vec![
            actions_ui.btn_scan,
            actions_ui.btn_clean,
            actions_ui.btn_restore,
            actions_ui.btn_settings,
            actions_ui.btn_vacuum,
            actions_ui.btn_memory,
            actions_ui.btn_wipe_free,
            actions_ui.btn_shred_direct,
            actions_ui.btn_report,
            categories_ui.btn_select_all,
            categories_ui.btn_select_std,
            categories_ui.btn_clear_all,
        ];

        UI_CTX.with(|cell| {
            *cell.borrow_mut() = Some(UiCtx {
                frame,
                output_log: results_ui.output_log,
                summary_label: results_ui.summary_label,
                progress: actions_ui.progress,
                status_label: actions_ui.status_label,
                chk_shred: categories_ui.chk_shred,
                chk_pkexec: categories_ui.chk_pkexec,
                buttons: all_buttons,
                last_items: Arc::clone(&last_items),
                busy: false,
            });
        });

        frame.on_destroy(|_| {
            UI_CTX.with(|cell| {
                *cell.borrow_mut() = None;
            });
        });

        // Select All
        categories_ui.btn_select_all.on_click({
            let rows = categories_ui.rows.clone();
            move |_| {
                if is_ui_busy() {
                    return;
                }
                for row in &rows {
                    row.checkbox.set_value(true);
                }
            }
        });

        // Safe Defaults
        categories_ui.btn_select_std.on_click({
            let rows = categories_ui.rows.clone();
            move |_| {
                if is_ui_busy() {
                    return;
                }
                for row in &rows {
                    row.checkbox.set_value(is_safe_default_category(row.id));
                }
            }
        });

        // Clear All
        categories_ui.btn_clear_all.on_click({
            let rows = categories_ui.rows.clone();
            move |_| {
                if is_ui_busy() {
                    return;
                }
                for row in &rows {
                    row.checkbox.set_value(false);
                }
            }
        });

        // Settings (Whitelist & Keep Locales)
        actions_ui.btn_settings.on_click({
            let frame = frame;
            let output_log = results_ui.output_log;
            let status_label = actions_ui.status_label;
            move |_| {
                if is_ui_busy() {
                    return;
                }
                open_settings_flow(&frame, &output_log, &status_label);
            }
        });

        // Preview Scan (Non-blocking background worker)
        actions_ui.btn_scan.on_click({
            let rows = categories_ui.rows.clone();
            let status_label = actions_ui.status_label;

            move |_| {
                let cats = collect_checked_ids(&rows);
                if cats.is_empty() {
                    status_label.set_label("Status: Please select at least one category.");
                    return;
                }
                if !begin_busy(
                    "Status: Scanning standard && Pro categories in background...",
                    25,
                ) {
                    return;
                }

                std::thread::spawn(move || {
                    let start = Instant::now();
                    let items = engine::scan_all_parallel(&cats, 1);
                    let elapsed = start.elapsed().as_secs_f64();
                    let total = engine::total_size(&items);
                    let text = format_preview_text(&items, &cats, elapsed);
                    post_ui_event(UiEvent::ScanDone {
                        items,
                        text,
                        total,
                        elapsed,
                    });
                });
            }
        });

        // Clean Selected (Process Guard + Background Pre-scan + Confirm + Background Clean)
        actions_ui.btn_clean.on_click({
            let frame = frame;
            let rows = categories_ui.rows.clone();
            let chk_shred = categories_ui.chk_shred;
            let chk_pkexec = categories_ui.chk_pkexec;
            let status_label = actions_ui.status_label;

            move |_| {
                let cats = collect_checked_ids(&rows);
                if cats.is_empty() {
                    status_label.set_label("Status: Please select at least one category.");
                    return;
                }
                if is_ui_busy() {
                    return;
                }

                let running = pro_features::detect_conflicting_apps(&cats);
                let close_apps = match prompt_process_guard(&frame, &running) {
                    Some(b) => b,
                    None => {
                        status_label.set_label("Status: Cleanup cancelled by Process Guard.");
                        return;
                    }
                };

                let shred = chk_shred.get_value();
                let use_pkexec = chk_pkexec.get_value();
                if !begin_busy("Status: Preparing cleanup targets in background...", 10) {
                    return;
                }

                std::thread::spawn(move || {
                    let mut pre_log = String::new();
                    if close_apps && !running.is_empty() {
                        post_ui_event(UiEvent::Status(
                            "Status: Closing conflicting apps gracefully...".to_string(),
                        ));
                        pre_log.push_str(&pro_features::close_apps_gracefully(&running));
                    }
                    post_ui_event(UiEvent::Status(
                        "Status: Scanning targets before cleanup confirmation...".to_string(),
                    ));
                    let items = engine::scan_all_parallel(&cats, 1);
                    let total = engine::total_size(&items);
                    post_ui_event(UiEvent::CleanReadyToConfirm {
                        items,
                        cats,
                        shred,
                        use_pkexec,
                        total,
                        pre_log,
                    });
                });
            }
        });

        // Restore Surgical Backup
        actions_ui.btn_restore.on_click({
            let frame = frame;
            let status_label = actions_ui.status_label;

            move |_| {
                if is_ui_busy() {
                    return;
                }
                let snapshots = pro_features::list_backup_snapshots();
                if snapshots.is_empty() {
                    let info = MessageDialog::builder(
                        &frame,
                        "No surgical backup snapshots found yet in ~/.cache/linclean/backups/.",
                        "Restore Surgical Backup",
                    )
                    .with_style(MessageDialogStyle::OK | MessageDialogStyle::IconInformation)
                    .build();
                    info.show_modal();
                    return;
                }

                let labels: Vec<&str> = snapshots.iter().map(|s| s.label.as_str()).collect();
                let pick = SingleChoiceDialog::builder(
                    &frame,
                    "Select a surgical backup snapshot to restore:",
                    "Restore Surgical Backup",
                    &labels,
                )
                .build();
                if pick.show_modal() != ID_OK {
                    return;
                }
                let idx = pick.get_selection();
                let Some(chosen) = (idx >= 0).then(|| snapshots.get(idx as usize)).flatten() else {
                    return;
                };

                let confirm = MessageDialog::builder(
                    &frame,
                    &format!("Restore original files from:\n{}?", chosen.label),
                    "Confirm Backup Restore",
                )
                .with_style(MessageDialogStyle::YesNo | MessageDialogStyle::IconQuestion)
                .build();
                if confirm.show_modal() != ID_YES {
                    status_label.set_label("Status: Backup restore cancelled.");
                    return;
                }

                let snapshot_dir = chosen.dir.clone();
                if !begin_busy("Status: Restoring files from surgical backup...", 30) {
                    return;
                }

                std::thread::spawn(move || {
                    let res = pro_features::restore_backup_snapshot(&snapshot_dir)
                        .map_err(|e| e.to_string());
                    post_ui_event(UiEvent::RestoreDone(res));
                });
            }
        });

        // Dedicated SQLite3 Vacuum Button (Process Guard + Background Thread)
        actions_ui.btn_vacuum.on_click({
            let frame = frame;
            let status_label = actions_ui.status_label;

            move |_| {
                if is_ui_busy() {
                    return;
                }
                let running = pro_features::detect_conflicting_apps(&["sqlite_vacuum"]);
                let close_apps = match prompt_process_guard(&frame, &running) {
                    Some(b) => b,
                    None => {
                        status_label.set_label("Status: SQLite vacuum cancelled.");
                        return;
                    }
                };
                if !begin_busy(
                    "Status: Vacuuming Firefox, Chrome && DNF SQLite3 databases...",
                    30,
                ) {
                    return;
                }

                std::thread::spawn(move || {
                    let mut prefix = String::new();
                    if close_apps && !running.is_empty() {
                        prefix = pro_features::close_apps_gracefully(&running);
                    }
                    let res = advanced::vacuum_all_sqlite_databases()
                        .map(|(saved, count, log)| (saved, count, format!("{}{}", prefix, log)))
                        .map_err(|e| e.to_string());
                    post_ui_event(UiEvent::VacuumDone(res));
                });
            }
        });

        // Dedicated Clear RAM & Swap Button (Background Thread + optional Polkit)
        actions_ui.btn_memory.on_click({
            let chk_pkexec = categories_ui.chk_pkexec;

            move |_| {
                let use_pkexec = chk_pkexec.get_value();
                if !begin_busy("Status: Syncing buffers && clearing kernel caches...", 40) {
                    return;
                }
                std::thread::spawn(move || {
                    let res = advanced::clear_linux_memory_and_swap_ex(use_pkexec)
                        .map_err(|e| e.to_string());
                    post_ui_event(UiEvent::MemoryDone(res));
                });
            }
        });

        // Dedicated Wipe Free Disk Space Button (Background Thread + 512MB Headroom)
        actions_ui.btn_wipe_free.on_click({
            let frame = frame;

            move |_| {
                if is_ui_busy() {
                    return;
                }
                let dlg = TextEntryDialog::builder(
                    &frame,
                    "Enter target directory && max MB to overwrite (keeps >=512 MB free headroom; format: /tmp:128):",
                    "Overwrite Free Disk Space (Hide Previously Deleted Files)",
                )
                .with_default_value("/tmp:128")
                .build();

                if dlg.show_modal() == ID_OK {
                    if let Some(val) = dlg.get_value() {
                        let mut parts = val.splitn(2, ':');
                        let dir_str = parts.next().unwrap_or("/tmp").trim().to_string();
                        let mb: u64 = parts
                            .next()
                            .and_then(|s| s.trim().parse().ok())
                            .unwrap_or(128);

                        if !begin_busy(
                            &format!(
                                "Status: Overwriting up to {} MB of free space in {}...",
                                mb, dir_str
                            ),
                            10,
                        ) {
                            return;
                        }

                        std::thread::spawn(move || {
                            let mut last_pct = 10i32;
                            let res = advanced::wipe_free_disk_space(
                                &PathBuf::from(&dir_str),
                                mb,
                                |written, total| {
                                    let pct = ((written * 100) / total.max(1)) as i32;
                                    let clamped = pct.clamp(10, 99);
                                    if clamped != last_pct {
                                        last_pct = clamped;
                                        post_ui_event(UiEvent::Progress(clamped));
                                    }
                                },
                            )
                            .map_err(|e| e.to_string());
                            post_ui_event(UiEvent::WipeDone(res));
                        });
                    }
                }
            }
        });

        // Direct "Shred File / Folder..." Button
        actions_ui.btn_shred_direct.on_click({
            let frame = frame;
            let status_label = actions_ui.status_label;

            move |_| {
                if is_ui_busy() {
                    return;
                }
                let kind_choices = ["Shred a specific File...", "Shred an entire Folder..."];
                let kind_dlg = SingleChoiceDialog::builder(
                    &frame,
                    "What would you like to permanently 3-pass shred?",
                    "Direct 3-Pass Shredder",
                    &kind_choices,
                )
                .build();
                if kind_dlg.show_modal() != ID_OK {
                    return;
                }

                let home = dirs::home_dir()
                    .unwrap_or_else(|| PathBuf::from("/"))
                    .to_string_lossy()
                    .to_string();

                let chosen_path: Option<PathBuf> = if kind_dlg.get_selection() == 0 {
                    let fd = FileDialog::builder(&frame)
                        .with_message("Select file to permanently 3-pass shred")
                        .with_default_dir(&home)
                        .with_style(FileDialogStyle::Open | FileDialogStyle::FileMustExist)
                        .build();
                    if fd.show_modal() == ID_OK {
                        fd.get_path().map(PathBuf::from)
                    } else {
                        None
                    }
                } else {
                    let dd = DirDialog::builder(&frame, "Select folder to permanently 3-pass shred", &home)
                        .build();
                    if dd.show_modal() == ID_OK {
                        dd.get_path().map(PathBuf::from)
                    } else {
                        None
                    }
                };

                let Some(target) = chosen_path else {
                    return;
                };
                if advanced::is_protected_root_dir(&target) {
                    let err_dlg = MessageDialog::builder(
                        &frame,
                        &format!("Blocked: {} is a protected system/root directory.", target.display()),
                        "Protected Directory",
                    )
                    .with_style(MessageDialogStyle::OK | MessageDialogStyle::IconError)
                    .build();
                    err_dlg.show_modal();
                    return;
                }

                let confirm = MessageDialog::builder(
                    &frame,
                    &format!(
                        "PERMANENTLY 3-pass shred and delete?\n{}\n\nThis CANNOT be undone!",
                        target.display()
                    ),
                    "Confirm Permanent Shred",
                )
                .with_style(
                    MessageDialogStyle::YesNo
                        | MessageDialogStyle::IconWarning
                        | MessageDialogStyle::Centre,
                )
                .build();
                if confirm.show_modal() != ID_YES {
                    status_label.set_label("Status: Direct shred cancelled.");
                    return;
                }

                if !begin_busy(
                    &format!("Status: 3-pass shredding {}...", target.display()),
                    25,
                ) {
                    return;
                }

                std::thread::spawn(move || {
                    let res = advanced::shred_or_delete_path_ex(&target, true, true)
                        .map_err(|e| e.to_string());
                    post_ui_event(UiEvent::ShredDirectDone { path: target, res });
                });
            }
        });

        // Save Report (Background Thread)
        actions_ui.btn_report.on_click({
            let rows = categories_ui.rows.clone();
            let last_items = Arc::clone(&last_items);

            move |_| {
                let cats = collect_checked_ids(&rows);
                if !begin_busy("Status: Generating && saving cleanup report...", 40) {
                    return;
                }
                let last_items = Arc::clone(&last_items);

                std::thread::spawn(move || {
                    let items = {
                        let guard = last_items.lock().unwrap();
                        if guard.is_empty() {
                            engine::scan_all_parallel(&cats, 1)
                        } else {
                            guard.clone()
                        }
                    };
                    let report = engine::build_report(&items);
                    let res = engine::save_report(&report).map_err(|e| e.to_string());
                    post_ui_event(UiEvent::ReportDone(res));
                });
            }
        });

        frame.centre();
        frame.show(true);
    });
}
