// ============================================================================
// gui_settings.rs - Modern Libadwaita Preferences Dialog (Whitelist & Locales)
// ============================================================================

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

use adw::prelude::*;
use gtk4::{gio, glib, FileDialog};
use libadwaita as adw;

use crate::pro_features::{self, AppSettings};

fn persist_settings<F>(settings: &AppSettings, on_saved: &F)
where
    F: Fn(&AppSettings, Result<PathBuf, String>),
{
    let res = pro_features::save_settings(settings).map_err(|e| e.to_string());
    on_saved(settings, res);
}

fn rebuild_exclusions_group<F>(
    group: &adw::PreferencesGroup,
    rows_store: &Rc<RefCell<Vec<adw::ActionRow>>>,
    settings: &Rc<RefCell<AppSettings>>,
    on_saved: &Rc<F>,
) where
    F: Fn(&AppSettings, Result<PathBuf, String>) + 'static,
{
    for old_row in rows_store.borrow_mut().drain(..) {
        group.remove(&old_row);
    }

    let exclusions = settings.borrow().exclusions.clone();
    if exclusions.is_empty() {
        let empty_row = adw::ActionRow::builder()
            .title("No protected folders configured")
            .subtitle("Add directories (e.g. ~/code1) to exclude them from all scans and cleaners.")
            .build();
        empty_row.add_prefix(&gtk4::Image::from_icon_name("folder-symbolic"));
        group.add(&empty_row);
        rows_store.borrow_mut().push(empty_row);
        return;
    }

    for (idx, path) in exclusions.iter().enumerate() {
        let row = adw::ActionRow::builder()
            .title(glib::markup_escape_text(&path.display().to_string()))
            .subtitle("Protected from scans, deletions, and surgical cleaners")
            .build();
        row.add_prefix(&gtk4::Image::from_icon_name("security-high-symbolic"));

        let remove_btn = gtk4::Button::builder()
            .icon_name("user-trash-symbolic")
            .tooltip_text("Remove folder from whitelist")
            .valign(gtk4::Align::Center)
            .css_classes(["flat", "destructive-action"])
            .build();
        remove_btn.update_property(&[gtk4::accessible::Property::Label(&format!(
            "Remove {} from whitelist",
            path.display()
        ))]);

        {
            let group = group.clone();
            let rows_store = Rc::clone(rows_store);
            let settings = Rc::clone(settings);
            let on_saved = Rc::clone(on_saved);
            remove_btn.connect_clicked(move |_| {
                let snapshot = {
                    let mut st = settings.borrow_mut();
                    if idx < st.exclusions.len() {
                        st.exclusions.remove(idx);
                    }
                    st.clone()
                };
                persist_settings(&snapshot, on_saved.as_ref());
                rebuild_exclusions_group(&group, &rows_store, &settings, &on_saved);
            });
        }

        row.add_suffix(&remove_btn);
        group.add(&row);
        rows_store.borrow_mut().push(row);
    }
}

pub fn present_settings_dialog<F>(window: &adw::ApplicationWindow, on_saved: F)
where
    F: Fn(&AppSettings, Result<PathBuf, String>) + 'static,
{
    let settings = Rc::new(RefCell::new(pro_features::load_settings()));
    let on_saved = Rc::new(on_saved);

    let dialog = adw::PreferencesDialog::builder()
        .title("Preferences")
        .content_width(600)
        .content_height(640)
        .search_enabled(true)
        .build();

    // --- Page 1: Whitelist ---
    let whitelist_page = adw::PreferencesPage::builder()
        .title("Whitelist")
        .icon_name("security-high-symbolic")
        .build();

    let actions_group = adw::PreferencesGroup::builder()
        .title("Protected Directories")
        .description(format!(
            "Saved in {}",
            pro_features::settings_file_path().display()
        ))
        .build();

    let add_content = adw::ButtonContent::builder()
        .icon_name("folder-new-symbolic")
        .label("Add Folder…")
        .build();
    let add_btn = gtk4::Button::builder()
        .child(&add_content)
        .valign(gtk4::Align::Center)
        .css_classes(["pill", "suggested-action"])
        .build();

    let excl_group = adw::PreferencesGroup::builder()
        .title("Active Exclusions")
        .build();
    let rows_store: Rc<RefCell<Vec<adw::ActionRow>>> = Rc::new(RefCell::new(Vec::new()));

    rebuild_exclusions_group(&excl_group, &rows_store, &settings, &on_saved);

    {
        let window_ref = window.clone();
        let excl_group = excl_group.clone();
        let rows_store = Rc::clone(&rows_store);
        let settings = Rc::clone(&settings);
        let on_saved = Rc::clone(&on_saved);
        add_btn.connect_clicked(move |_| {
            let chooser = FileDialog::builder()
                .title("Select Folder to Protect")
                .modal(true)
                .build();
            if let Some(home) = dirs::home_dir() {
                chooser.set_initial_folder(Some(&gio::File::for_path(home)));
            }

            let excl_group = excl_group.clone();
            let rows_store = Rc::clone(&rows_store);
            let settings = Rc::clone(&settings);
            let on_saved = Rc::clone(&on_saved);
            chooser.select_folder(Some(&window_ref), None::<&gio::Cancellable>, move |res| {
                let Ok(file) = res else {
                    return;
                };
                let Some(path) = file.path() else {
                    return;
                };
                let snapshot = {
                    let mut st = settings.borrow_mut();
                    if !st.exclusions.contains(&path) {
                        st.exclusions.push(path);
                    }
                    st.clone()
                };
                persist_settings(&snapshot, on_saved.as_ref());
                rebuild_exclusions_group(&excl_group, &rows_store, &settings, &on_saved);
            });
        });
    }

    let add_row = adw::ActionRow::builder()
        .title("Protect a Folder")
        .subtitle("Folders listed below are skipped during all scans and cleanups.")
        .build();
    add_row.add_suffix(&add_btn);
    actions_group.add(&add_row);

    whitelist_page.add(&actions_group);
    whitelist_page.add(&excl_group);

    // --- Page 2: Preserved Locales ---
    let locales_page = adw::PreferencesPage::builder()
        .title("Locales")
        .icon_name("preferences-desktop-locale-symbolic")
        .build();

    let loc_group = adw::PreferencesGroup::builder()
        .title("Preserved Localization Languages")
        .description("At least one language must remain active to prevent accidental removal.")
        .build();

    let updating = Rc::new(RefCell::new(false));
    for (code, name) in pro_features::COMMON_LOCALES {
        let code_owned = (*code).to_string();
        let is_kept = settings.borrow().keep_locales.iter().any(|k| k == code);
        let row = adw::SwitchRow::builder()
            .title(*name)
            .subtitle(format!("Locale code: {code}"))
            .active(is_kept)
            .build();

        let settings = Rc::clone(&settings);
        let on_saved = Rc::clone(&on_saved);
        let updating = Rc::clone(&updating);
        row.connect_active_notify(move |switch_row| {
            if *updating.borrow() {
                return;
            }
            let active = switch_row.is_active();
            let snapshot = {
                let mut st = settings.borrow_mut();
                if active {
                    if !st.keep_locales.iter().any(|k| k == &code_owned) {
                        st.keep_locales.push(code_owned.clone());
                    }
                    Some(st.clone())
                } else if st.keep_locales.len() <= 1 {
                    None
                } else {
                    st.keep_locales.retain(|k| k != &code_owned);
                    Some(st.clone())
                }
            };
            if let Some(st) = snapshot {
                persist_settings(&st, on_saved.as_ref());
            } else {
                *updating.borrow_mut() = true;
                switch_row.set_active(true);
                *updating.borrow_mut() = false;
            }
        });

        loc_group.add(&row);
    }

    locales_page.add(&loc_group);

    dialog.add(&whitelist_page);
    dialog.add(&locales_page);
    dialog.present(Some(window));
}
