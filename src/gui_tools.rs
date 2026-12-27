// ============================================================================
// gui_tools.rs - Power Utilities Tab (SQLite Vacuum, RAM/Swap, Wiper, Shredder, Backups)
// ============================================================================

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

use adw::prelude::*;
use gtk4::{gio, glib, FileDialog};
use humansize::{format_size, DECIMAL};
use libadwaita as adw;

use crate::pro_features::{self, BackupSnapshotInfo};

pub struct ToolsView {
    pub widget: gtk4::Widget,
    pub action_buttons: Vec<gtk4::Button>,
    backups_group: adw::PreferencesGroup,
    backup_rows: Rc<RefCell<Vec<adw::ActionRow>>>,
    on_restore_click: Rc<RefCell<Option<Box<dyn Fn(BackupSnapshotInfo)>>>>,
}

impl ToolsView {
    pub fn refresh_backups(&self, busy: bool) {
        let mut rows = self.backup_rows.borrow_mut();
        for row in rows.drain(..) {
            self.backups_group.remove(&row);
        }

        let snapshots = pro_features::list_backup_snapshots();
        if snapshots.is_empty() {
            let empty_row = adw::ActionRow::builder()
                .title("No backup snapshots yet")
                .subtitle("Surgical edits automatically snapshot original files to ~/.cache/linclean/backups/ (keeps last 3).")
                .build();
            empty_row.add_prefix(&gtk4::Image::from_icon_name("document-revert-symbolic"));
            self.backups_group.add(&empty_row);
            rows.push(empty_row);
            return;
        }

        for snap in snapshots {
            let row = adw::ActionRow::builder()
                .title(glib::markup_escape_text(&snap.label))
                .subtitle(format!(
                    "{} file(s) • {}",
                    snap.file_count,
                    format_size(snap.total_bytes, DECIMAL)
                ))
                .build();
            row.add_prefix(&gtk4::Image::from_icon_name("folder-saved-search-symbolic"));

            let restore_btn = gtk4::Button::builder()
                .label("Restore")
                .valign(gtk4::Align::Center)
                .sensitive(!busy)
                .css_classes(["pill"])
                .build();

            let cb_holder = Rc::clone(&self.on_restore_click);
            let snap_clone = snap.clone();
            restore_btn.connect_clicked(move |_| {
                if let Some(cb) = cb_holder.borrow().as_ref() {
                    cb(snap_clone.clone());
                }
            });

            row.add_suffix(&restore_btn);
            self.backups_group.add(&row);
            rows.push(row);
        }
    }
}

pub struct ToolsCallbacks {
    pub on_vacuum: Box<dyn Fn()>,
    pub on_memory: Box<dyn Fn()>,
    pub on_wipe_free: Box<dyn Fn(PathBuf, u64)>,
    pub on_shred_target: Box<dyn Fn(PathBuf)>,
    pub on_restore: Box<dyn Fn(BackupSnapshotInfo)>,
}

pub fn build_tools_view(window: &adw::ApplicationWindow, callbacks: ToolsCallbacks) -> ToolsView {
    let mut action_buttons = Vec::new();
    let scroller = gtk4::ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .vexpand(true)
        .build();

    let clamp = adw::Clamp::builder()
        .maximum_size(880)
        .tightening_threshold(640)
        .margin_top(20)
        .margin_bottom(28)
        .margin_start(16)
        .margin_end(16)
        .build();

    let content = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Vertical)
        .spacing(22)
        .build();

    // --- Group 1: Optimization ---
    let opt_group = adw::PreferencesGroup::builder()
        .title("Database & Memory Optimization")
        .description("Run targeted system maintenance without modifying your personal files.")
        .build();

    let vacuum_btn = gtk4::Button::builder()
        .label("Vacuum")
        .valign(gtk4::Align::Center)
        .css_classes(["pill", "suggested-action"])
        .build();
    let on_vacuum = callbacks.on_vacuum;
    vacuum_btn.connect_clicked(move |_| on_vacuum());

    let vacuum_row = adw::ActionRow::builder()
        .title("Vacuum SQLite3 Databases")
        .subtitle("Compacts and reindexes Firefox, Chrome, and DNF SQLite databases (uses Process Guard).")
        .build();
    vacuum_row.add_prefix(&gtk4::Image::from_icon_name("drive-harddisk-symbolic"));
    vacuum_row.add_suffix(&vacuum_btn);
    opt_group.add(&vacuum_row);
    action_buttons.push(vacuum_btn);

    let memory_btn = gtk4::Button::builder()
        .label("Flush RAM")
        .valign(gtk4::Align::Center)
        .css_classes(["pill"])
        .build();
    let on_memory = callbacks.on_memory;
    memory_btn.connect_clicked(move |_| on_memory());

    let memory_row = adw::ActionRow::builder()
        .title("Clear Linux RAM & Swap")
        .subtitle("Syncs buffers, drops kernel pagecache/dentries, and safely cycles swap (uses Polkit if enabled).")
        .build();
    memory_row.add_prefix(&gtk4::Image::from_icon_name("applications-system-symbolic"));
    memory_row.add_suffix(&memory_btn);
    opt_group.add(&memory_row);
    action_buttons.push(memory_btn);

    // --- Group 2: Anti-Recovery & Shredding ---
    let wipe_group = adw::PreferencesGroup::builder()
        .title("Anti-Recovery & Direct Shredding")
        .description("Securely overwrite deleted data remnants or permanently destroy sensitive items.")
        .build();

    let wipe_dir = Rc::new(RefCell::new(PathBuf::from("/tmp")));
    let wipe_dir_row = adw::ActionRow::builder()
        .title("Target Directory for Free-Space Wipe")
        .subtitle("/tmp")
        .build();
    wipe_dir_row.add_prefix(&gtk4::Image::from_icon_name("folder-symbolic"));

    let pick_dir_btn = gtk4::Button::builder()
        .label("Choose…")
        .valign(gtk4::Align::Center)
        .css_classes(["pill"])
        .build();
    {
        let window_ref = window.clone();
        let wipe_dir = Rc::clone(&wipe_dir);
        let wipe_dir_row = wipe_dir_row.clone();
        pick_dir_btn.connect_clicked(move |_| {
            let chooser = FileDialog::builder()
                .title("Select Directory for Free Space Wipe")
                .modal(true)
                .build();
            chooser.set_initial_folder(Some(&gio::File::for_path(&*wipe_dir.borrow())));
            let wipe_dir = Rc::clone(&wipe_dir);
            let wipe_dir_row = wipe_dir_row.clone();
            chooser.select_folder(Some(&window_ref), None::<&gio::Cancellable>, move |res| {
                if let Ok(file) = res {
                    if let Some(path) = file.path() {
                        wipe_dir_row.set_subtitle(&glib::markup_escape_text(&path.display().to_string()));
                        *wipe_dir.borrow_mut() = path;
                    }
                }
            });
        });
    }
    wipe_dir_row.add_suffix(&pick_dir_btn);
    wipe_group.add(&wipe_dir_row);
    action_buttons.push(pick_dir_btn);

    let mb_adj = gtk4::Adjustment::new(128.0, 16.0, 8192.0, 32.0, 128.0, 0.0);
    let mb_row = adw::SpinRow::builder()
        .title("Overwrite Limit (MB)")
        .subtitle("Always keeps at least 512 MB of free disk headroom.")
        .adjustment(&mb_adj)
        .build();

    let wipe_btn = gtk4::Button::builder()
        .label("Wipe Free Space")
        .valign(gtk4::Align::Center)
        .css_classes(["pill", "destructive-action"])
        .build();
    let on_wipe_free = callbacks.on_wipe_free;
    {
        let wipe_dir = Rc::clone(&wipe_dir);
        let mb_row = mb_row.clone();
        wipe_btn.connect_clicked(move |_| {
            let target = wipe_dir.borrow().clone();
            let mb = mb_row.value().round().max(16.0) as u64;
            on_wipe_free(target, mb);
        });
    }
    mb_row.add_suffix(&wipe_btn);
    wipe_group.add(&mb_row);
    action_buttons.push(wipe_btn);

    let on_shred_target = Rc::new(callbacks.on_shred_target);
    let shred_file_btn = gtk4::Button::builder()
        .label("Shred File…")
        .valign(gtk4::Align::Center)
        .css_classes(["pill", "destructive-action"])
        .build();
    {
        let window_ref = window.clone();
        let on_shred = Rc::clone(&on_shred_target);
        shred_file_btn.connect_clicked(move |_| {
            let chooser = FileDialog::builder()
                .title("Select File to Permanently 3-Pass Shred")
                .modal(true)
                .build();
            if let Some(home) = dirs::home_dir() {
                chooser.set_initial_folder(Some(&gio::File::for_path(home)));
            }
            let on_shred = Rc::clone(&on_shred);
            chooser.open(Some(&window_ref), None::<&gio::Cancellable>, move |res| {
                if let Ok(file) = res {
                    if let Some(path) = file.path() {
                        on_shred(path);
                    }
                }
            });
        });
    }

    let shred_dir_btn = gtk4::Button::builder()
        .label("Shred Folder…")
        .valign(gtk4::Align::Center)
        .css_classes(["pill", "destructive-action"])
        .build();
    {
        let window_ref = window.clone();
        let on_shred = Rc::clone(&on_shred_target);
        shred_dir_btn.connect_clicked(move |_| {
            let chooser = FileDialog::builder()
                .title("Select Folder to Permanently 3-Pass Shred")
                .modal(true)
                .build();
            if let Some(home) = dirs::home_dir() {
                chooser.set_initial_folder(Some(&gio::File::for_path(home)));
            }
            let on_shred = Rc::clone(&on_shred);
            chooser.select_folder(Some(&window_ref), None::<&gio::Cancellable>, move |res| {
                if let Ok(file) = res {
                    if let Some(path) = file.path() {
                        on_shred(path);
                    }
                }
            });
        });
    }

    let shred_btn_box = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .spacing(8)
        .valign(gtk4::Align::Center)
        .build();
    shred_btn_box.append(&shred_file_btn);
    shred_btn_box.append(&shred_dir_btn);

    let shred_row = adw::ActionRow::builder()
        .title("Direct 3-Pass Shredder")
        .subtitle("Overwrites data (0xAA, 0x55, 0x00) before unlinking. Protected system directories are blocked.")
        .build();
    shred_row.add_prefix(&gtk4::Image::from_icon_name("edit-delete-symbolic"));
    shred_row.add_suffix(&shred_btn_box);
    wipe_group.add(&shred_row);
    action_buttons.push(shred_file_btn);
    action_buttons.push(shred_dir_btn);

    // --- Group 3: Surgical Backups ---
    let refresh_btn = gtk4::Button::builder()
        .icon_name("view-refresh-symbolic")
        .tooltip_text("Refresh backup snapshots")
        .valign(gtk4::Align::Center)
        .css_classes(["flat"])
        .build();
    refresh_btn.update_property(&[gtk4::accessible::Property::Label("Refresh backup snapshots")]);

    let backups_group = adw::PreferencesGroup::builder()
        .title("Surgical Backup Snapshots")
        .description("Restore original Firefox, Chrome, LibreOffice, or config files saved before surgical edits.")
        .header_suffix(&refresh_btn)
        .build();

    content.append(&opt_group);
    content.append(&wipe_group);
    content.append(&backups_group);

    clamp.set_child(Some(&content));
    scroller.set_child(Some(&clamp));

    let view = ToolsView {
        widget: scroller.upcast(),
        action_buttons,
        backups_group,
        backup_rows: Rc::new(RefCell::new(Vec::new())),
        on_restore_click: Rc::new(RefCell::new(Some(callbacks.on_restore))),
    };

    {
        let group = view.backups_group.clone();
        let rows = Rc::clone(&view.backup_rows);
        let cb_holder = Rc::clone(&view.on_restore_click);
        refresh_btn.connect_clicked(move |_| {
            let mut r = rows.borrow_mut();
            for old in r.drain(..) {
                group.remove(&old);
            }
            let snapshots = pro_features::list_backup_snapshots();
            if snapshots.is_empty() {
                let empty_row = adw::ActionRow::builder()
                    .title("No backup snapshots yet")
                    .subtitle("Surgical edits automatically snapshot original files to ~/.cache/linclean/backups/ (keeps last 3).")
                    .build();
                empty_row.add_prefix(&gtk4::Image::from_icon_name("document-revert-symbolic"));
                group.add(&empty_row);
                r.push(empty_row);
                return;
            }
            for snap in snapshots {
                let row = adw::ActionRow::builder()
                    .title(glib::markup_escape_text(&snap.label))
                    .subtitle(format!(
                        "{} file(s) • {}",
                        snap.file_count,
                        format_size(snap.total_bytes, DECIMAL)
                    ))
                    .build();
                row.add_prefix(&gtk4::Image::from_icon_name("folder-saved-search-symbolic"));
                let btn = gtk4::Button::builder()
                    .label("Restore")
                    .valign(gtk4::Align::Center)
                    .css_classes(["pill"])
                    .build();
                let cb_inner = Rc::clone(&cb_holder);
                let s_clone = snap.clone();
                btn.connect_clicked(move |_| {
                    if let Some(cb) = cb_inner.borrow().as_ref() {
                        cb(s_clone.clone());
                    }
                });
                row.add_suffix(&btn);
                group.add(&row);
                r.push(row);
            }
        });
    }

    view.refresh_backups(false);
    view
}
