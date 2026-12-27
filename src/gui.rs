// ============================================================================
// gui.rs - LinClean Pro Modern Desktop GUI (GTK4 + Libadwaita)
// ============================================================================

mod advanced;
mod engine;
mod gui_settings;
mod gui_tools;
mod pro_features;

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use adw::prelude::*;
use gtk4::{gdk, gio, glib};
use humansize::{format_size, DECIMAL};
use libadwaita as adw;

use engine::{CleanItem, CATEGORIES};
use gui_tools::{build_tools_view, ToolsCallbacks, ToolsView};
use pro_features::{BackupSnapshotInfo, RunningApp};

const APP_ID: &str = "io.github.shaykadosh.LinClean";
const MAX_PREVIEW_ROWS_PER_CATEGORY: usize = 80;

const CUSTOM_CSS: &str = r#"
.hero-card {
    background-color: @card_bg_color;
    border-radius: 16px;
    padding: 16px 20px;
    border: 1px solid alpha(@window_fg_color, 0.08);
}

.hero-size {
    font-size: 28pt;
    font-weight: 800;
    font-variant-numeric: tabular-nums;
}

.size-pill {
    font-size: 9pt;
    font-weight: 700;
    font-variant-numeric: tabular-nums;
    padding: 2px 10px;
    border-radius: 999px;
    background-color: alpha(@accent_bg_color, 0.14);
    color: @accent_color;
}

.size-pill-hot {
    background-color: alpha(@destructive_bg_color, 0.14);
    color: @destructive_color;
}

.cat-badge {
    font-size: 7.5pt;
    font-weight: 700;
    letter-spacing: 0.4px;
    padding: 2px 7px;
    border-radius: 6px;
    background-color: alpha(@window_fg_color, 0.09);
    color: alpha(@window_fg_color, 0.78);
}

.log-card {
    background-color: @view_bg_color;
    border-radius: 12px;
    border: 1px solid alpha(@window_fg_color, 0.10);
}

.log-view, .log-view text {
    font-family: monospace;
    font-size: 9.5pt;
    background-color: transparent;
}

.mono-size {
    font-family: monospace;
    font-variant-numeric: tabular-nums;
    opacity: 0.82;
}
"#;

#[derive(Clone)]
struct CategoryControl {
    id: &'static str,
    check: gtk4::CheckButton,
    size_pill: gtk4::Label,
}

enum UiEvent {
    Progress(f64),
    Status(String),
    ScanDone {
        items: Vec<CleanItem>,
        cats: Vec<&'static str>,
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
    window: adw::ApplicationWindow,
    view_stack: adw::ViewStack,
    toast_overlay: adw::ToastOverlay,
    busy_spinner: gtk4::Spinner,
    progress_bar: gtk4::ProgressBar,
    status_label: gtk4::Label,
    hero_size_label: gtk4::Label,
    hero_detail_label: gtk4::Label,
    preview_stack: gtk4::Stack,
    preview_groups_box: gtk4::Box,
    raw_log_buffer: gtk4::TextBuffer,
    log_filter_entry: gtk4::SearchEntry,
    categories: Vec<CategoryControl>,
    switch_shred: adw::SwitchRow,
    switch_pkexec: adw::SwitchRow,
    busy_widgets: Vec<gtk4::Widget>,
    tools_view: Rc<ToolsView>,
    last_items: Arc<Mutex<Vec<CleanItem>>>,
    full_log: String,
    busy: bool,
}

impl UiCtx {
    fn set_busy(&mut self, busy: bool) {
        self.busy = busy;
        self.busy_spinner.set_visible(busy);
        self.busy_spinner.set_spinning(busy);
        for w in &self.busy_widgets {
            w.set_sensitive(!busy);
        }
        self.switch_shred.set_sensitive(!busy);
        self.switch_pkexec.set_sensitive(!busy);
        for cat in &self.categories {
            cat.check.set_sensitive(!busy);
        }
        self.tools_view.refresh_backups(busy);
    }

    fn show_toast(&self, msg: &str, offer_view_log: bool) {
        let toast = adw::Toast::new(msg);
        toast.set_timeout(5);
        if offer_view_log {
            toast.set_button_label(Some("View Log"));
            let stack = self.view_stack.clone();
            toast.connect_button_clicked(move |_| {
                stack.set_visible_child_name("activity");
            });
        }
        self.toast_overlay.add_toast(toast);
    }

    fn set_log_text(&mut self, text: String) {
        self.full_log = text;
        apply_log_filter(&self.raw_log_buffer, &self.full_log, &self.log_filter_entry);
    }

    fn reset_category_pills(&self) {
        for cat in &self.categories {
            cat.size_pill.set_visible(false);
            cat.size_pill.remove_css_class("size-pill-hot");
        }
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
    glib::MainContext::default().invoke(drain_ui_events);
}

fn apply_log_filter(buffer: &gtk4::TextBuffer, full_log: &str, entry: &gtk4::SearchEntry) {
    let needle = entry.text().trim().to_ascii_lowercase();
    if needle.is_empty() {
        buffer.set_text(full_log);
        return;
    }
    let filtered: Vec<&str> = full_log
        .lines()
        .filter(|line| line.to_ascii_lowercase().contains(&needle))
        .collect();
    if filtered.is_empty() {
        buffer.set_text("(No log lines match the current filter)");
    } else {
        buffer.set_text(&filtered.join("\n"));
    }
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

fn category_icon_name(id: &str) -> &'static str {
    match id {
        "browsers" => "web-browser-symbolic",
        "pkg_managers" => "package-x-generic-symbolic",
        "tmp" => "document-open-recent-symbolic",
        "logs" => "text-x-generic-symbolic",
        "thumbnails" => "image-x-generic-symbolic",
        "trash" => "user-trash-symbolic",
        "journal" => "utilities-terminal-symbolic",
        "podman" => "system-run-symbolic",
        "flatpak" => "application-x-executable-symbolic",
        "memory_swap" => "applications-system-symbolic",
        "broken_shortcuts" => "dialog-warning-symbolic",
        "firefox_history" => "preferences-system-privacy-symbolic",
        "localizations" => "preferences-desktop-locale-symbolic",
        "scattered_junk" => "edit-find-symbolic",
        "libreoffice_recent" => "x-office-document-symbolic",
        "sqlite_vacuum" => "drive-harddisk-symbolic",
        "surgical_privacy" => "security-high-symbolic",
        "dev_caches" => "applications-engineering-symbolic",
        "shaders_dumps" => "video-display-symbolic",
        "win_registry_mru" => "preferences-other-symbolic",
        _ => "edit-clear-all-symbolic",
    }
}

fn category_meta<'a>(id: &'a str) -> (&'a str, &'static str) {
    for cat in CATEGORIES {
        if cat.id == id {
            return (cat.name, cat.description);
        }
    }
    (id, "")
}

fn clear_box_children(container: &gtk4::Box) {
    while let Some(child) = container.first_child() {
        container.remove(&child);
    }
}

fn populate_preview_groups(
    container: &gtk4::Box,
    size_pills: &[CategoryControl],
    items: &[CleanItem],
    cats: &[&'static str],
) {
    clear_box_children(container);

    let mut grouped: BTreeMap<String, Vec<&CleanItem>> = BTreeMap::new();
    for item in items {
        grouped.entry(item.category.clone()).or_default().push(item);
    }

    // Update sidebar pill badges for quick scanning.
    for ctrl in size_pills {
        if let Some(list) = grouped.get(ctrl.id) {
            let bytes: u64 = list.iter().map(|i| i.size).sum();
            if bytes > 0 || !list.is_empty() {
                ctrl.size_pill.set_label(&format_size(bytes, DECIMAL));
                ctrl.size_pill.set_visible(true);
                if bytes >= 250 * 1024 * 1024 {
                    ctrl.size_pill.add_css_class("size-pill-hot");
                } else {
                    ctrl.size_pill.remove_css_class("size-pill-hot");
                }
            } else {
                ctrl.size_pill.set_visible(false);
            }
        } else {
            ctrl.size_pill.set_visible(false);
        }
    }

    // Sort categories largest-first so the biggest wins appear at the top.
    let mut ordered_groups: Vec<(String, u64, Vec<&CleanItem>)> = grouped
        .into_iter()
        .map(|(cat_id, mut list)| {
            list.sort_by(|a, b| b.size.cmp(&a.size));
            let sum: u64 = list.iter().map(|i| i.size).sum();
            (cat_id, sum, list)
        })
        .collect();
    ordered_groups.sort_by(|a, b| b.1.cmp(&a.1));

    if !ordered_groups.is_empty() {
        let files_group = adw::PreferencesGroup::builder()
            .title("Discovered Targets")
            .description("Expand any category to inspect exact file paths before deleting.")
            .build();

        for (cat_id, cat_total, list) in ordered_groups {
            let (name, _desc) = category_meta(&cat_id);
            let expander = adw::ExpanderRow::builder()
                .title(glib::markup_escape_text(name))
                .subtitle(format!("{} item(s)", list.len()))
                .build();
            expander.add_prefix(&gtk4::Image::from_icon_name(category_icon_name(&cat_id)));

            let badge = gtk4::Label::builder()
                .label(format_size(cat_total, DECIMAL))
                .valign(gtk4::Align::Center)
                .css_classes(if cat_total >= 250 * 1024 * 1024 {
                    vec!["size-pill", "size-pill-hot"]
                } else {
                    vec!["size-pill"]
                })
                .build();
            expander.add_suffix(&badge);

            for item in list.iter().take(MAX_PREVIEW_ROWS_PER_CATEGORY) {
                let path_str = item.path.display().to_string();
                let child = adw::ActionRow::builder()
                    .title(glib::markup_escape_text(&path_str))
                    .title_lines(1)
                    .build();
                let sz = gtk4::Label::builder()
                    .label(format_size(item.size, DECIMAL))
                    .valign(gtk4::Align::Center)
                    .css_classes(["mono-size"])
                    .build();
                child.add_suffix(&sz);
                expander.add_row(&child);
            }

            if list.len() > MAX_PREVIEW_ROWS_PER_CATEGORY {
                let more = adw::ActionRow::builder()
                    .title(format!(
                        "…and {} more items (see Activity Log or Save Report)",
                        list.len() - MAX_PREVIEW_ROWS_PER_CATEGORY
                    ))
                    .build();
                expander.add_row(&more);
            }

            files_group.add(&expander);
        }

        container.append(&files_group);
    }

    // Scheduled command & surgical actions card
    let cmd_notes = scheduled_command_notes(cats);
    if !cmd_notes.is_empty() {
        let cmd_group = adw::PreferencesGroup::builder()
            .title("Scheduled Surgical & Command Cleaners")
            .description("Executed safely alongside file cleanup.")
            .build();
        for (cat_id, title, detail) in cmd_notes {
            let row = adw::ActionRow::builder()
                .title(glib::markup_escape_text(title))
                .subtitle(glib::markup_escape_text(detail))
                .build();
            row.add_prefix(&gtk4::Image::from_icon_name(category_icon_name(cat_id)));
            cmd_group.add(&row);
        }
        container.append(&cmd_group);
    }
}

fn scheduled_command_notes(cats: &[&'static str]) -> Vec<(&'static str, &'static str, &'static str)> {
    let mut out = Vec::new();
    if cats.contains(&"memory_swap") {
        out.push((
            "memory_swap",
            "Memory & Swap",
            "Flush buffers, drop kernel pagecache/dentries & safely cycle swap",
        ));
    }
    if cats.contains(&"firefox_history") {
        out.push((
            "firefox_history",
            "Firefox URL History",
            "Auto-backups places.sqlite & strips URLs (bookmarks preserved)",
        ));
    }
    if cats.contains(&"libreoffice_recent") {
        out.push((
            "libreoffice_recent",
            "LibreOffice Recent Docs",
            "Auto-backups .xcu & strips PickList/History in-place",
        ));
    }
    if cats.contains(&"sqlite_vacuum") {
        out.push((
            "sqlite_vacuum",
            "SQLite3 Vacuum",
            "Runs VACUUM & REINDEX on Firefox, Chrome & DNF databases",
        ));
    }
    if cats.contains(&"surgical_privacy") {
        out.push((
            "surgical_privacy",
            "Surgical Privacy Configs",
            "Auto-backups & strips MRU keys from .ini, .json & recently-used.xbel",
        ));
    }
    if cats.contains(&"dev_caches") {
        out.push((
            "dev_caches",
            "Developer Caches",
            "Cleans Cargo/pip/npm/Flutter/ccache, stale target/ (>30d) & Podman build cache",
        ));
    }
    if cats.contains(&"shaders_dumps") {
        out.push((
            "shaders_dumps",
            "GPU Shaders & Core Dumps",
            "Cleans Mesa/NVIDIA/RADV/Steam shader caches & system crash dumps",
        ));
    }
    if cats.contains(&"podman") {
        out.push((
            "podman",
            "Podman Safe Prune",
            "Runs `podman image prune -f` (containers & volumes kept safe)",
        ));
    }
    if cats.contains(&"flatpak") {
        out.push((
            "flatpak",
            "Flatpak Unused",
            "Runs `flatpak uninstall --unused -y`",
        ));
    }
    if cats.contains(&"journal") {
        out.push((
            "journal",
            "Systemd Journal",
            "Runs `journalctl --vacuum-time=7d`",
        ));
    }
    out
}

fn format_preview_text(items: &[CleanItem], cats: &[&'static str], elapsed_sec: f64) -> String {
    let mut text = engine::build_report(items);
    text.push('\n');
    for (_, title, detail) in scheduled_command_notes(cats) {
        text.push_str(&format!("[{title}] {detail}\n"));
    }
    if cats.contains(&"win_registry_mru") {
        text.push_str(&advanced::clean_windows_registry_mru(true));
    }
    text.push_str(&format!(
        "\nScan completed in {:.2}s (parallel background worker).\n",
        elapsed_sec
    ));
    text
}

fn drain_ui_events() {
    let events: Vec<UiEvent> = match queue().lock() {
        Ok(mut q) => q.drain(..).collect(),
        Err(_) => return,
    };

    for ev in events {
        match ev {
            UiEvent::CleanReadyToConfirm {
                items,
                cats,
                shred,
                use_pkexec,
                total,
                pre_log,
            } => {
                let window = UI_CTX.with(|c| c.borrow().as_ref().map(|ctx| ctx.window.clone()));
                if let Some(win) = window {
                    show_clean_confirm_dialog(
                        &win,
                        items,
                        cats,
                        shred,
                        use_pkexec,
                        total,
                        pre_log,
                    );
                }
            }
            other => {
                UI_CTX.with(|cell| {
                    let mut borrow = cell.borrow_mut();
                    let Some(ctx) = borrow.as_mut() else {
                        return;
                    };
                    match other {
                        UiEvent::Progress(frac) => {
                            ctx.progress_bar.set_fraction(frac.clamp(0.0, 1.0));
                        }
                        UiEvent::Status(msg) => {
                            ctx.status_label.set_label(&msg);
                        }
                        UiEvent::ScanDone {
                            items,
                            cats,
                            text,
                            total,
                            elapsed,
                        } => {
                            let surgical_bytes: u64 = items
                                .iter()
                                .filter(|i| engine::is_surgical_or_cmd_only_category(&i.category))
                                .map(|i| i.size)
                                .sum();
                            let direct_bytes = total.saturating_sub(surgical_bytes);
                            ctx.hero_size_label.set_label(&format_size(direct_bytes, DECIMAL));
                            let detail = if surgical_bytes > 0 {
                                format!(
                                    "Direct cleanup • + {} surgical/in-place DBs • {} target(s) • {:.2}s",
                                    format_size(surgical_bytes, DECIMAL),
                                    items.len(),
                                    elapsed
                                )
                            } else {
                                format!(
                                    "{} target item(s) across {} selected categories • scanned in {:.2}s",
                                    items.len(),
                                    cats.len(),
                                    elapsed
                                )
                            };
                            ctx.hero_detail_label.set_label(&detail);
                            ctx.status_label
                                .set_label(&format!("Scan complete in {:.2}s — Ready to clean", elapsed));
                            ctx.progress_bar.set_fraction(1.0);
                            populate_preview_groups(
                                &ctx.preview_groups_box,
                                &ctx.categories,
                                &items,
                                &cats,
                            );
                            if items.is_empty() && scheduled_command_notes(&cats).is_empty() {
                                ctx.preview_stack.set_visible_child_name("empty");
                            } else {
                                ctx.preview_stack.set_visible_child_name("results");
                            }
                            ctx.set_log_text(text);
                            if let Ok(mut guard) = ctx.last_items.lock() {
                                *guard = items;
                            }
                            ctx.set_busy(false);
                            ctx.show_toast(
                                &format!(
                                    "Scan finished: {} reclaimable",
                                    format_size(direct_bytes, DECIMAL)
                                ),
                                false,
                            );
                        }
                        UiEvent::CleanDone {
                            log,
                            deleted,
                            errors,
                            total,
                        } => {
                            ctx.hero_size_label.set_label("0 B");
                            ctx.hero_detail_label.set_label(&format!(
                                "Cleaned {} item(s) ({} error(s)) • Freed approx. {}",
                                deleted,
                                errors,
                                format_size(total, DECIMAL)
                            ));
                            ctx.status_label.set_label(&format!(
                                "Cleanup finished ({deleted} deleted, {errors} errors)"
                            ));
                            ctx.progress_bar.set_fraction(1.0);
                            ctx.reset_category_pills();
                            clear_box_children(&ctx.preview_groups_box);
                            ctx.preview_stack.set_visible_child_name("empty");
                            ctx.set_log_text(log);
                            if let Ok(mut guard) = ctx.last_items.lock() {
                                guard.clear();
                            }
                            ctx.set_busy(false);
                            ctx.show_toast(
                                &format!("Cleanup complete: {deleted} items removed"),
                                true,
                            );
                        }
                        UiEvent::VacuumDone(res) => {
                            match res {
                                Ok((saved, count, log)) => {
                                    ctx.set_log_text(log);
                                    let msg = format!(
                                        "Vacuumed {count} SQLite database(s) • Saved {}",
                                        format_size(saved, DECIMAL)
                                    );
                                    ctx.status_label.set_label(&msg);
                                    ctx.show_toast(&msg, true);
                                }
                                Err(e) => {
                                    ctx.status_label.set_label(&format!("Vacuum error: {e}"));
                                    ctx.show_toast(&format!("Vacuum failed: {e}"), false);
                                }
                            }
                            ctx.progress_bar.set_fraction(1.0);
                            ctx.set_busy(false);
                        }
                        UiEvent::MemoryDone(res) => {
                            match res {
                                Ok(out) => {
                                    ctx.set_log_text(out);
                                    ctx.status_label.set_label("RAM caches synced and dropped");
                                    ctx.show_toast("RAM & Swap cleanup completed", true);
                                }
                                Err(e) => {
                                    ctx.status_label.set_label(&format!("Memory error: {e}"));
                                    ctx.show_toast(&format!("Memory cleanup failed: {e}"), false);
                                }
                            }
                            ctx.progress_bar.set_fraction(1.0);
                            ctx.set_busy(false);
                        }
                        UiEvent::WipeDone(res) => {
                            match res {
                                Ok(msg) => {
                                    ctx.set_log_text(format!("[FREE SPACE WIPER]\n{msg}\n"));
                                    ctx.status_label.set_label(&msg);
                                    ctx.show_toast("Free disk space wipe completed", true);
                                }
                                Err(e) => {
                                    ctx.status_label.set_label(&format!("Wipe error: {e}"));
                                    ctx.show_toast(&format!("Wipe failed: {e}"), false);
                                }
                            }
                            ctx.progress_bar.set_fraction(1.0);
                            ctx.set_busy(false);
                        }
                        UiEvent::RestoreDone(res) => {
                            match res {
                                Ok(report) => {
                                    ctx.set_log_text(report);
                                    ctx.status_label
                                        .set_label("Original files restored from backup snapshot");
                                    ctx.show_toast("Surgical backup restored", true);
                                }
                                Err(e) => {
                                    ctx.status_label.set_label(&format!("Restore error: {e}"));
                                    ctx.show_toast(&format!("Restore failed: {e}"), false);
                                }
                            }
                            ctx.progress_bar.set_fraction(1.0);
                            ctx.set_busy(false);
                        }
                        UiEvent::ShredDirectDone { path, res } => {
                            match res {
                                Ok(()) => {
                                    ctx.set_log_text(format!(
                                        "[DIRECT 3-PASS SHREDDER]\nPermanently shredded and unlinked: {}\n",
                                        path.display()
                                    ));
                                    ctx.status_label
                                        .set_label(&format!("Shredded: {}", path.display()));
                                    ctx.show_toast("Permanent 3-pass shred completed", true);
                                }
                                Err(e) => {
                                    ctx.status_label.set_label(&format!("Shred error: {e}"));
                                    ctx.show_toast(&format!("Shred failed: {e}"), false);
                                }
                            }
                            ctx.progress_bar.set_fraction(1.0);
                            ctx.set_busy(false);
                        }
                        UiEvent::ReportDone(res) => {
                            match res {
                                Ok(path) => {
                                    let msg = format!("Report saved to {}", path.display());
                                    ctx.status_label.set_label(&msg);
                                    ctx.show_toast(&msg, false);
                                }
                                Err(e) => {
                                    ctx.status_label
                                        .set_label(&format!("Failed to save report: {e}"));
                                    ctx.show_toast(&format!("Report error: {e}"), false);
                                }
                            }
                            ctx.progress_bar.set_fraction(1.0);
                            ctx.set_busy(false);
                        }
                        UiEvent::CleanReadyToConfirm { .. } => unreachable!(),
                    }
                });
            }
        }
    }
}

fn collect_checked_ids() -> Vec<&'static str> {
    UI_CTX.with(|cell| {
        let borrow = cell.borrow();
        let Some(ctx) = borrow.as_ref() else {
            return Vec::new();
        };
        ctx.categories
            .iter()
            .filter(|c| c.check.is_active())
            .map(|c| c.id)
            .collect()
    })
}

fn read_toggles() -> (bool, bool) {
    UI_CTX.with(|cell| {
        let borrow = cell.borrow();
        let Some(ctx) = borrow.as_ref() else {
            return (false, false);
        };
        (ctx.switch_shred.is_active(), ctx.switch_pkexec.is_active())
    })
}

fn is_busy() -> bool {
    UI_CTX.with(|cell| cell.borrow().as_ref().map(|c| c.busy).unwrap_or(true))
}

fn begin_busy(status_msg: &str, frac: f64) -> bool {
    UI_CTX.with(|cell| {
        let mut borrow = cell.borrow_mut();
        let Some(ctx) = borrow.as_mut() else {
            return false;
        };
        if ctx.busy {
            return false;
        }
        ctx.set_busy(true);
        ctx.progress_bar.set_fraction(frac);
        ctx.status_label.set_label(status_msg);
        true
    })
}

fn finish_cancelled(status_msg: &str) {
    UI_CTX.with(|cell| {
        let mut borrow = cell.borrow_mut();
        if let Some(ctx) = borrow.as_mut() {
            ctx.status_label.set_label(status_msg);
            ctx.progress_bar.set_fraction(0.0);
            ctx.set_busy(false);
        }
    });
}

fn show_process_guard_dialog<F>(window: &adw::ApplicationWindow, running: &[RunningApp], on_choice: F)
where
    F: FnOnce(Option<bool>) + 'static,
{
    if running.is_empty() {
        on_choice(Some(false));
        return;
    }

    let names: Vec<String> = running
        .iter()
        .map(|a| format!("• {} ({} PID)", a.name, a.pids.len()))
        .collect();
    let body = format!(
        "These running apps may lock SQLite databases or overwrite cleaned configs on exit:\n\n{}\n\nClose them gracefully (SIGTERM) before continuing?",
        names.join("\n")
    );

    let dialog = adw::AlertDialog::builder()
        .heading("Running Apps Detected")
        .body(body)
        .build();
    dialog.add_responses(&[
        ("cancel", "Cancel"),
        ("continue", "Continue Anyway"),
        ("close", "Close Gracefully & Continue"),
    ]);
    dialog.set_response_appearance("close", adw::ResponseAppearance::Suggested);
    dialog.set_default_response(Some("close"));
    dialog.set_close_response("cancel");

    let cb = RefCell::new(Some(on_choice));
    dialog.choose(Some(window), None::<&gio::Cancellable>, move |resp| {
        if let Some(f) = cb.borrow_mut().take() {
            let decision = match resp.as_str() {
                "close" => Some(true),
                "continue" => Some(false),
                _ => None,
            };
            f(decision);
        }
    });
}

fn show_clean_confirm_dialog(
    window: &adw::ApplicationWindow,
    items: Vec<CleanItem>,
    cats: Vec<&'static str>,
    shred: bool,
    use_pkexec: bool,
    total: u64,
    pre_log: String,
) {
    let body = format!(
        "Target items: {} ({})\nShred / Zero-Fill Mode: {}\nPolkit (pkexec) Elevation: {}\nCategories: {}",
        items.len(),
        format_size(total, DECIMAL),
        if shred {
            "Enabled (3-pass overwrite + SQLite zero-fill)"
        } else {
            "Standard unlink"
        },
        if use_pkexec { "Enabled" } else { "Off" },
        cats.join(", ")
    );

    let dialog = adw::AlertDialog::builder()
        .heading("Confirm Cleanup")
        .body(body)
        .build();
    dialog.add_responses(&[("cancel", "Cancel"), ("clean", "Clean Now")]);
    dialog.set_response_appearance("clean", adw::ResponseAppearance::Destructive);
    dialog.set_default_response(Some("cancel"));
    dialog.set_close_response("cancel");

    dialog.choose(Some(window), None::<&gio::Cancellable>, move |resp| {
        if resp.as_str() != "clean" {
            finish_cancelled("Cleanup cancelled");
            return;
        }
        UI_CTX.with(|cell| {
            if let Some(ctx) = cell.borrow_mut().as_mut() {
                ctx.progress_bar.set_fraction(0.15);
                ctx.status_label
                    .set_label("Running file & surgical cleaners in background…");
            }
        });
        spawn_clean_execution(items, cats, shred, use_pkexec, total, pre_log);
    });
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
        let mut last_pct = 15usize;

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
            let pct = 15 + ((idx + 1) * 55 / total_count);
            if pct != last_pct {
                last_pct = pct;
                post_ui_event(UiEvent::Progress(pct as f64 / 100.0));
            }
        }

        if non_surgical_count == 0 {
            log.push_str("(No raw file deletion required; running surgical & command cleaners)\n");
        }

        if !elevated_candidates.is_empty() {
            post_ui_event(UiEvent::Status(
                "Requesting Polkit (pkexec) permission for system targets…".to_string(),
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
                    log.push_str(&format!("[Polkit pkexec error] {e}\n"));
                }
            }
        }

        post_ui_event(UiEvent::Progress(0.75));
        post_ui_event(UiEvent::Status(
            "Running surgical, database & system cleaners…".to_string(),
        ));
        let adv_out = engine::run_selected_advanced_cleaners_ex(&cats, shred, 7, use_pkexec);
        log.push_str(&adv_out);
        log.push_str(&format!(
            "\nCleanup complete: {deleted} file targets deleted, {errors} errors.\n"
        ));

        post_ui_event(UiEvent::CleanDone {
            log,
            deleted,
            errors,
            total,
        });
    });
}

fn trigger_scan() {
    let cats = collect_checked_ids();
    if cats.is_empty() {
        UI_CTX.with(|cell| {
            if let Some(ctx) = cell.borrow().as_ref() {
                ctx.status_label.set_label("Select at least one category first");
                ctx.show_toast("Select at least one category to scan", false);
            }
        });
        return;
    }
    if !begin_busy("Scanning selected categories in parallel…", 0.25) {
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
            cats,
            text,
            total,
            elapsed,
        });
    });
}

fn trigger_clean(window: &adw::ApplicationWindow) {
    let cats = collect_checked_ids();
    if cats.is_empty() {
        UI_CTX.with(|cell| {
            if let Some(ctx) = cell.borrow().as_ref() {
                ctx.status_label.set_label("Select at least one category first");
                ctx.show_toast("Select at least one category to clean", false);
            }
        });
        return;
    }
    if is_busy() {
        return;
    }
    let (shred, use_pkexec) = read_toggles();
    let running = pro_features::detect_conflicting_apps(&cats);
    let running_for_dialog = running.clone();

    show_process_guard_dialog(window, &running_for_dialog, move |decision| {
        let Some(close_apps) = decision else {
            finish_cancelled("Cleanup cancelled by Process Guard");
            return;
        };
        if !begin_busy("Preparing cleanup targets…", 0.10) {
            return;
        }
        std::thread::spawn(move || {
            let mut pre_log = String::new();
            if close_apps && !running.is_empty() {
                post_ui_event(UiEvent::Status(
                    "Closing conflicting apps gracefully…".to_string(),
                ));
                pre_log.push_str(&pro_features::close_apps_gracefully(&running));
            }
            post_ui_event(UiEvent::Status(
                "Scanning targets before confirmation…".to_string(),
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
    });
}

fn trigger_save_report() {
    let cats = collect_checked_ids();
    let last_items = UI_CTX.with(|c| {
        c.borrow()
            .as_ref()
            .map(|ctx| Arc::clone(&ctx.last_items))
    });
    let Some(last_items) = last_items else {
        return;
    };
    if !begin_busy("Generating & saving cleanup report…", 0.40) {
        return;
    }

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

fn make_category_entry(cat: &'static engine::CleanCategory) -> (adw::ActionRow, CategoryControl) {
    let check = gtk4::CheckButton::builder()
        .active(is_safe_default_category(cat.id))
        .valign(gtk4::Align::Center)
        .build();
    check.update_property(&[gtk4::accessible::Property::Label(cat.name)]);

    let size_pill = gtk4::Label::builder()
        .visible(false)
        .valign(gtk4::Align::Center)
        .css_classes(["size-pill"])
        .build();

    let row = adw::ActionRow::builder()
        .title(glib::markup_escape_text(cat.name))
        .subtitle(glib::markup_escape_text(cat.description))
        .activatable_widget(&check)
        .build();
    row.set_tooltip_text(Some(&format!("{} — {}", cat.name, cat.description)));
    row.add_prefix(&check);
    row.add_prefix(&gtk4::Image::from_icon_name(category_icon_name(cat.id)));
    if cat.command_based {
        let badge = gtk4::Label::builder()
            .label("CMD")
            .valign(gtk4::Align::Center)
            .css_classes(["cat-badge"])
            .build();
        row.add_suffix(&badge);
    }
    row.add_suffix(&size_pill);

    (
        row,
        CategoryControl {
            id: cat.id,
            check,
            size_pill,
        },
    )
}

fn icon_text_button(icon_name: &str, label: &str, css_classes: &[&str]) -> gtk4::Button {
    let content = adw::ButtonContent::builder()
        .icon_name(icon_name)
        .label(label)
        .build();
    gtk4::Button::builder()
        .child(&content)
        .css_classes(css_classes)
        .build()
}

fn load_css() {
    let provider = gtk4::CssProvider::new();
    provider.load_from_string(CUSTOM_CSS);
    if let Some(display) = gdk::Display::default() {
        gtk4::style_context_add_provider_for_display(
            &display,
            &provider,
            gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    }
    if let Some(settings) = gtk4::Settings::default() {
        // Keep monochrome Adwaita symbolic icons consistent across KDE Breeze / GNOME.
        settings.set_gtk_icon_theme_name(Some("Adwaita"));
    }
}

fn build_ui(app: &adw::Application) {
    load_css();

    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title("LinClean Pro")
        .default_width(1260)
        .default_height(820)
        .build();
    window.set_size_request(760, 560);

    let toast_overlay = adw::ToastOverlay::new();
    let toolbar_view = adw::ToolbarView::new();
    let view_stack = adw::ViewStack::new();
    view_stack.set_vexpand(true);

    // --- HeaderBar with ViewSwitcher ---
    let view_switcher = adw::ViewSwitcher::builder()
        .stack(&view_stack)
        .policy(adw::ViewSwitcherPolicy::Wide)
        .build();

    let header = adw::HeaderBar::builder()
        .title_widget(&view_switcher)
        .build();

    let busy_spinner = gtk4::Spinner::builder()
        .visible(false)
        .spinning(false)
        .tooltip_text("Background operation running")
        .build();
    header.pack_start(&busy_spinner);

    let settings_btn = gtk4::Button::builder()
        .icon_name("preferences-system-symbolic")
        .tooltip_text("Preferences (Whitelist & Locales)")
        .build();
    settings_btn.update_property(&[gtk4::accessible::Property::Label("Preferences")]);

    let theme_btn = gtk4::Button::builder()
        .icon_name("weather-clear-night-symbolic")
        .tooltip_text("Toggle Light / Dark theme")
        .build();
    theme_btn.update_property(&[gtk4::accessible::Property::Label("Toggle Light or Dark theme")]);
    {
        let style_mgr = adw::StyleManager::default();
        theme_btn.connect_clicked(move |btn| {
            if style_mgr.is_dark() {
                style_mgr.set_color_scheme(adw::ColorScheme::ForceLight);
                btn.set_icon_name("weather-clear-night-symbolic");
            } else {
                style_mgr.set_color_scheme(adw::ColorScheme::ForceDark);
                btn.set_icon_name("weather-clear-symbolic");
            }
        });
    }

    header.pack_end(&settings_btn);
    header.pack_end(&theme_btn);
    toolbar_view.add_top_bar(&header);

    // ========================================================================
    // TAB 1: CLEANER (Left Categories Sidebar + Right Summary & Preview)
    // ========================================================================
    let cleaner_paned = gtk4::Paned::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .position(420)
        .shrink_start_child(false)
        .shrink_end_child(false)
        .vexpand(true)
        .build();

    // Left sidebar
    let sidebar_scroll = gtk4::ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .vexpand(true)
        .build();
    sidebar_scroll.set_size_request(330, -1);

    let sidebar_box = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Vertical)
        .spacing(16)
        .margin_top(16)
        .margin_bottom(20)
        .margin_start(14)
        .margin_end(14)
        .build();

    // Preset buttons
    let presets_box = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .spacing(6)
        .homogeneous(true)
        .build();
    let btn_safe = gtk4::Button::builder()
        .label("Safe Defaults")
        .css_classes(["pill"])
        .build();
    let btn_all = gtk4::Button::builder()
        .label("Select All")
        .css_classes(["pill"])
        .build();
    let btn_clear = gtk4::Button::builder()
        .label("Clear All")
        .css_classes(["pill"])
        .build();
    presets_box.append(&btn_safe);
    presets_box.append(&btn_all);
    presets_box.append(&btn_clear);
    sidebar_box.append(&presets_box);

    let std_group = adw::PreferencesGroup::builder()
        .title("Standard Cleaners")
        .build();
    let adv_group = adw::PreferencesGroup::builder()
        .title("Advanced & Pro Cleaners")
        .build();

    let mut category_controls = Vec::with_capacity(CATEGORIES.len());
    for cat in CATEGORIES {
        let (row, ctrl) = make_category_entry(cat);
        if cat.is_advanced {
            adv_group.add(&row);
        } else {
            std_group.add(&row);
        }
        category_controls.push(ctrl);
    }

    let sec_group = adw::PreferencesGroup::builder()
        .title("Safety & Elevation")
        .build();
    let switch_shred = adw::SwitchRow::builder()
        .title("Shred files (3-pass)")
        .subtitle("Overwrite deleted files (0xAA, 0x55, 0x00) & zero-fill SQLite cells")
        .active(false)
        .build();
    let switch_pkexec = adw::SwitchRow::builder()
        .title("Use Polkit (pkexec)")
        .subtitle("Elevate only root subcommands without running GUI as root")
        .active(!pro_features::is_running_as_root() && pro_features::has_pkexec())
        .build();
    sec_group.add(&switch_shred);
    sec_group.add(&switch_pkexec);

    sidebar_box.append(&std_group);
    sidebar_box.append(&adv_group);
    sidebar_box.append(&sec_group);
    sidebar_scroll.set_child(Some(&sidebar_box));

    // Right preview pane
    let right_box = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Vertical)
        .spacing(16)
        .margin_top(16)
        .margin_bottom(16)
        .margin_start(18)
        .margin_end(18)
        .hexpand(true)
        .vexpand(true)
        .build();

    // Hero summary card
    let hero_card = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Vertical)
        .spacing(12)
        .css_classes(["hero-card"])
        .build();

    let hero_top = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .spacing(12)
        .build();

    let hero_titles = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Vertical)
        .spacing(2)
        .hexpand(true)
        .build();

    let hero_kicker = gtk4::Label::builder()
        .label("RECLAIMABLE SPACE")
        .xalign(0.0)
        .css_classes(["caption-heading", "dim-label"])
        .build();
    let hero_size_label = gtk4::Label::builder()
        .label("Ready")
        .xalign(0.0)
        .css_classes(["hero-size"])
        .build();
    let hero_detail_label = gtk4::Label::builder()
        .label("Select categories and run Preview Scan to inspect exact targets before cleaning.")
        .xalign(0.0)
        .wrap(true)
        .css_classes(["dim-label"])
        .build();

    hero_titles.append(&hero_kicker);
    hero_titles.append(&hero_size_label);
    hero_titles.append(&hero_detail_label);

    let hero_actions = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .spacing(8)
        .valign(gtk4::Align::Center)
        .build();

    let btn_scan = icon_text_button(
        "system-search-symbolic",
        "Preview Scan",
        &["pill", "suggested-action"],
    );
    let btn_clean = icon_text_button(
        "edit-clear-all-symbolic",
        "Clean Selected",
        &["pill", "destructive-action"],
    );
    hero_actions.append(&btn_scan);
    hero_actions.append(&btn_clean);

    hero_top.append(&hero_titles);
    hero_top.append(&hero_actions);

    let progress_bar = gtk4::ProgressBar::builder()
        .fraction(0.0)
        .show_text(false)
        .build();
    let status_row = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .spacing(12)
        .build();
    let status_label = gtk4::Label::builder()
        .label("Status: Idle")
        .xalign(0.0)
        .ellipsize(gtk4::pango::EllipsizeMode::End)
        .hexpand(true)
        .css_classes(["caption", "dim-label"])
        .build();
    let btn_report_quick = icon_text_button("document-save-symbolic", "Save Report", &["flat"]);
    status_row.append(&status_label);
    status_row.append(&btn_report_quick);

    hero_card.append(&hero_top);
    hero_card.append(&progress_bar);
    hero_card.append(&status_row);

    // Preview stack (Empty status page vs interactive category breakdown)
    let preview_stack = gtk4::Stack::builder()
        .vexpand(true)
        .transition_type(gtk4::StackTransitionType::Crossfade)
        .build();

    let empty_scan_btn = gtk4::Button::builder()
        .label("Run Preview Scan")
        .halign(gtk4::Align::Center)
        .css_classes(["pill", "suggested-action"])
        .build();

    let empty_page = adw::StatusPage::builder()
        .icon_name("edit-clear-all-symbolic")
        .title("BleachBit-Grade Privacy & System Cleaner")
        .description("Parallel Rust engine • Process Guard • Auto-Backups • Polkit Elevation • Safe Container Prune")
        .child(&empty_scan_btn)
        .build();

    let preview_scroll = gtk4::ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .vexpand(true)
        .build();
    let preview_clamp = adw::Clamp::builder()
        .maximum_size(900)
        .build();
    let preview_groups_box = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Vertical)
        .spacing(18)
        .margin_bottom(16)
        .build();
    preview_clamp.set_child(Some(&preview_groups_box));
    preview_scroll.set_child(Some(&preview_clamp));

    preview_stack.add_named(&empty_page, Some("empty"));
    preview_stack.add_named(&preview_scroll, Some("results"));
    preview_stack.set_visible_child_name("empty");

    right_box.append(&hero_card);
    right_box.append(&preview_stack);

    cleaner_paned.set_start_child(Some(&sidebar_scroll));
    cleaner_paned.set_end_child(Some(&right_box));

    let cleaner_page = view_stack.add_titled(&cleaner_paned, Some("cleaner"), "Cleaner");
    cleaner_page.set_icon_name(Some("edit-clear-all-symbolic"));

    // ========================================================================
    // TAB 2: POWER TOOLS
    // ========================================================================
    let tools_view = Rc::new(build_tools_view(
        &window,
        ToolsCallbacks {
            on_vacuum: {
                let win = window.clone();
                Box::new(move || {
                    if is_busy() {
                        return;
                    }
                    let running = pro_features::detect_conflicting_apps(&["sqlite_vacuum"]);
                    let running_for_dialog = running.clone();
                    show_process_guard_dialog(&win, &running_for_dialog, move |decision| {
                        let Some(close_apps) = decision else {
                            finish_cancelled("SQLite vacuum cancelled");
                            return;
                        };
                        if !begin_busy("Vacuuming Firefox, Chrome & DNF SQLite3 databases…", 0.30) {
                            return;
                        }
                        std::thread::spawn(move || {
                            let mut prefix = String::new();
                            if close_apps && !running.is_empty() {
                                prefix = pro_features::close_apps_gracefully(&running);
                            }
                            let res = advanced::vacuum_all_sqlite_databases()
                                .map(|(saved, count, log)| (saved, count, format!("{prefix}{log}")))
                                .map_err(|e| e.to_string());
                            post_ui_event(UiEvent::VacuumDone(res));
                        });
                    });
                })
            },
            on_memory: Box::new(|| {
                let (_, use_pkexec) = read_toggles();
                if !begin_busy("Syncing buffers & clearing kernel caches…", 0.40) {
                    return;
                }
                std::thread::spawn(move || {
                    let res = advanced::clear_linux_memory_and_swap_ex(use_pkexec)
                        .map_err(|e| e.to_string());
                    post_ui_event(UiEvent::MemoryDone(res));
                });
            }),
            on_wipe_free: Box::new(|dir, mb| {
                if !begin_busy(
                    &format!("Overwriting up to {mb} MB of free space in {}…", dir.display()),
                    0.10,
                ) {
                    return;
                }
                std::thread::spawn(move || {
                    let mut last_pct = 10usize;
                    let res = advanced::wipe_free_disk_space(&dir, mb, |written, total| {
                        let pct = ((written * 100) / total.max(1)) as usize;
                        let clamped = pct.clamp(10, 99);
                        if clamped != last_pct {
                            last_pct = clamped;
                            post_ui_event(UiEvent::Progress(clamped as f64 / 100.0));
                        }
                    })
                    .map_err(|e| e.to_string());
                    post_ui_event(UiEvent::WipeDone(res));
                });
            }),
            on_shred_target: {
                let win = window.clone();
                Box::new(move |target| {
                    if is_busy() {
                        return;
                    }
                    if advanced::is_protected_root_dir(&target) {
                        let err = adw::AlertDialog::builder()
                            .heading("Protected Directory")
                            .body(format!(
                                "Blocked: {} is a protected system/root directory.",
                                target.display()
                            ))
                            .build();
                        err.add_response("ok", "OK");
                        err.present(Some(&win));
                        return;
                    }
                    let confirm = adw::AlertDialog::builder()
                        .heading("Confirm Permanent 3-Pass Shred")
                        .body(format!(
                            "PERMANENTLY overwrite and delete:\n{}\n\nThis CANNOT be undone.",
                            target.display()
                        ))
                        .build();
                    confirm.add_responses(&[("cancel", "Cancel"), ("shred", "Shred Permanently")]);
                    confirm.set_response_appearance("shred", adw::ResponseAppearance::Destructive);
                    confirm.set_default_response(Some("cancel"));
                    confirm.set_close_response("cancel");
                    confirm.choose(Some(&win), None::<&gio::Cancellable>, move |resp| {
                        if resp.as_str() != "shred" {
                            finish_cancelled("Direct shred cancelled");
                            return;
                        }
                        if !begin_busy(&format!("3-pass shredding {}…", target.display()), 0.25) {
                            return;
                        }
                        std::thread::spawn(move || {
                            let res = advanced::shred_or_delete_path_ex(&target, true, true)
                                .map_err(|e| e.to_string());
                            post_ui_event(UiEvent::ShredDirectDone { path: target, res });
                        });
                    });
                })
            },
            on_restore: {
                let win = window.clone();
                Box::new(move |snapshot: BackupSnapshotInfo| {
                    if is_busy() {
                        return;
                    }
                    let confirm = adw::AlertDialog::builder()
                        .heading("Restore Surgical Backup")
                        .body(format!(
                            "Restore original files from:\n{} ({} file(s), {})?",
                            snapshot.label,
                            snapshot.file_count,
                            format_size(snapshot.total_bytes, DECIMAL)
                        ))
                        .build();
                    confirm.add_responses(&[("cancel", "Cancel"), ("restore", "Restore")]);
                    confirm.set_response_appearance("restore", adw::ResponseAppearance::Suggested);
                    confirm.set_default_response(Some("restore"));
                    confirm.set_close_response("cancel");
                    confirm.choose(Some(&win), None::<&gio::Cancellable>, move |resp| {
                        if resp.as_str() != "restore" {
                            finish_cancelled("Backup restore cancelled");
                            return;
                        }
                        if !begin_busy("Restoring files from backup snapshot…", 0.30) {
                            return;
                        }
                        let dir = snapshot.dir.clone();
                        std::thread::spawn(move || {
                            let res = pro_features::restore_backup_snapshot(&dir)
                                .map_err(|e| e.to_string());
                            post_ui_event(UiEvent::RestoreDone(res));
                        });
                    });
                })
            },
        },
    ));

    let tools_page = view_stack.add_titled(&tools_view.widget, Some("tools"), "Tools");
    tools_page.set_icon_name(Some("applications-utilities-symbolic"));

    // ========================================================================
    // TAB 3: ACTIVITY LOG
    // ========================================================================
    let log_page_box = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Vertical)
        .spacing(12)
        .margin_top(16)
        .margin_bottom(16)
        .margin_start(18)
        .margin_end(18)
        .vexpand(true)
        .build();

    let log_toolbar = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .spacing(8)
        .build();
    let log_filter_entry = gtk4::SearchEntry::builder()
        .placeholder_text("Filter log lines…")
        .hexpand(true)
        .build();
    let btn_copy_log = icon_text_button("edit-copy-symbolic", "Copy Log", &["pill"]);
    let btn_save_log_report =
        icon_text_button("document-save-symbolic", "Save Report", &["pill"]);
    log_toolbar.append(&log_filter_entry);
    log_toolbar.append(&btn_copy_log);
    log_toolbar.append(&btn_save_log_report);

    let initial_log = "LinClean Pro (GTK4 / Libadwaita) Ready:\n\
• Parallel Rust Engine: Scans categories concurrently in scoped worker threads.\n\
• Process Guard: Detects open Firefox / Chrome / VS Code / LibreOffice before surgical edits.\n\
• Auto-Backups: Snapshots places.sqlite, Local State, storage.json & .xcu (keeps last 3).\n\
• Whitelist & Locales: Protect folders (e.g. ~/code1) & select preserved languages in Preferences.\n\
• Polkit (pkexec): Safely elevates only root subcommands without running GUI as root.\n\
• Safe Defaults: .bak backups & broken shortcuts unchecked; .tmp requires >24h age.\n";

    let raw_log_buffer = gtk4::TextBuffer::new(None);
    raw_log_buffer.set_text(initial_log);

    let log_view = gtk4::TextView::builder()
        .buffer(&raw_log_buffer)
        .editable(false)
        .cursor_visible(false)
        .monospace(true)
        .top_margin(14)
        .bottom_margin(14)
        .left_margin(16)
        .right_margin(16)
        .css_classes(["log-view"])
        .build();

    let log_scroll = gtk4::ScrolledWindow::builder()
        .vexpand(true)
        .css_classes(["log-card"])
        .child(&log_view)
        .build();

    log_page_box.append(&log_toolbar);
    log_page_box.append(&log_scroll);

    let activity_page = view_stack.add_titled(&log_page_box, Some("activity"), "Activity");
    activity_page.set_icon_name(Some("utilities-terminal-symbolic"));

    // Assemble root window
    toolbar_view.set_content(Some(&view_stack));
    toast_overlay.set_child(Some(&toolbar_view));
    window.set_content(Some(&toast_overlay));

    // Register UI context
    let mut busy_widgets: Vec<gtk4::Widget> = vec![
        btn_scan.clone().upcast(),
        btn_clean.clone().upcast(),
        empty_scan_btn.clone().upcast(),
        btn_report_quick.clone().upcast(),
        btn_save_log_report.clone().upcast(),
        btn_safe.clone().upcast(),
        btn_all.clone().upcast(),
        btn_clear.clone().upcast(),
        settings_btn.clone().upcast(),
    ];
    for btn in &tools_view.action_buttons {
        busy_widgets.push(btn.clone().upcast());
    }

    UI_CTX.with(|cell| {
        *cell.borrow_mut() = Some(UiCtx {
            window: window.clone(),
            view_stack,
            toast_overlay,
            busy_spinner,
            progress_bar,
            status_label,
            hero_size_label,
            hero_detail_label,
            preview_stack,
            preview_groups_box,
            raw_log_buffer,
            log_filter_entry: log_filter_entry.clone(),
            categories: category_controls,
            switch_shred,
            switch_pkexec,
            busy_widgets,
            tools_view: Rc::clone(&tools_view),
            last_items: Arc::new(Mutex::new(Vec::new())),
            full_log: initial_log.to_string(),
            busy: false,
        });
    });

    // Wire actions
    btn_scan.connect_clicked(|_| trigger_scan());
    empty_scan_btn.connect_clicked(|_| trigger_scan());
    {
        let win = window.clone();
        btn_clean.connect_clicked(move |_| trigger_clean(&win));
    }
    btn_report_quick.connect_clicked(|_| trigger_save_report());
    btn_save_log_report.connect_clicked(|_| trigger_save_report());

    btn_all.connect_clicked(|_| {
        UI_CTX.with(|c| {
            if let Some(ctx) = c.borrow().as_ref() {
                for cat in &ctx.categories {
                    cat.check.set_active(true);
                }
            }
        });
    });
    btn_safe.connect_clicked(|_| {
        UI_CTX.with(|c| {
            if let Some(ctx) = c.borrow().as_ref() {
                for cat in &ctx.categories {
                    cat.check.set_active(is_safe_default_category(cat.id));
                }
            }
        });
    });
    btn_clear.connect_clicked(|_| {
        UI_CTX.with(|c| {
            if let Some(ctx) = c.borrow().as_ref() {
                for cat in &ctx.categories {
                    cat.check.set_active(false);
                }
            }
        });
    });

    log_filter_entry.connect_search_changed(|entry| {
        UI_CTX.with(|c| {
            if let Some(ctx) = c.borrow().as_ref() {
                apply_log_filter(&ctx.raw_log_buffer, &ctx.full_log, entry);
            }
        });
    });

    btn_copy_log.connect_clicked(|_| {
        UI_CTX.with(|c| {
            if let Some(ctx) = c.borrow().as_ref() {
                if let Some(display) = gdk::Display::default() {
                    display.clipboard().set_text(&ctx.full_log);
                    ctx.show_toast("Activity log copied to clipboard", false);
                }
            }
        });
    });

    {
        let win = window.clone();
        settings_btn.connect_clicked(move |_| {
            gui_settings::present_settings_dialog(&win, |settings, res| {
                UI_CTX.with(|c| {
                    if let Some(ctx) = c.borrow_mut().as_mut() {
                        match res {
                            Ok(path) => {
                                let msg = format!(
                                    "Settings saved ({} exclusion(s), {} locale(s))",
                                    settings.exclusions.len(),
                                    settings.keep_locales.len()
                                );
                                ctx.status_label.set_label(&msg);
                                ctx.set_log_text(format!(
                                    "[SETTINGS SAVED]\nFile: {}\nExclusions: {:?}\nPreserved Locales: {:?}\n",
                                    path.display(),
                                    settings.exclusions,
                                    settings.keep_locales
                                ));
                                ctx.show_toast(&msg, false);
                            }
                            Err(e) => {
                                ctx.status_label
                                    .set_label(&format!("Failed to save settings: {e}"));
                                ctx.show_toast(&format!("Settings error: {e}"), false);
                            }
                        }
                    }
                });
            });
        });
    }

    window.connect_destroy(|_| {
        UI_CTX.with(|c| {
            *c.borrow_mut() = None;
        });
    });

    window.present();
}

fn main() {
    let app = adw::Application::builder().application_id(APP_ID).build();
    app.connect_activate(build_ui);
    app.run();
}
