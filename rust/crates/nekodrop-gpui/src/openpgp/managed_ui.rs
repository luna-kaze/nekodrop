// SPDX-License-Identifier: GPL-2.0-only
//! UI state and actions for the new managed account and full-cert contacts.
use super::*;
use nekodrop_openpgp_account::{contacts, fingerprint::Fingerprint};
use zeroize::Zeroizing;

#[derive(Clone)]
pub(super) struct BackupForm {
    pub file: Option<PathBuf>,
    pub password: Entity<input::Edit>,
}
#[derive(Clone)]
pub(super) struct DeviceForm {
    pub admin_password: Entity<input::Edit>,
    pub device_password: Entity<input::Edit>,
}
#[derive(Clone)]
pub(super) struct ImportDeviceForm {
    pub file: Option<PathBuf>,
    pub password: Entity<input::Edit>,
}
#[derive(Clone)]
pub(super) struct ContactRow {
    pub primary: String,
    pub note: Entity<input::Edit>,
    pub auto_update: bool,
}

#[derive(Clone, Default)]
pub(super) struct State {
    pub backup_form: Option<BackupForm>,
    pub device_form: Option<DeviceForm>,
    pub import_device_form: Option<ImportDeviceForm>,
    pub contacts: Vec<ContactRow>,
}

pub(super) fn clear_forms(state: &mut State, cx: &mut Context<Ui>) {
    for edit in state
        .backup_form
        .iter()
        .map(|f| &f.password)
        .chain(state.import_device_form.iter().map(|f| &f.password))
        .chain(
            state
                .device_form
                .iter()
                .flat_map(|f| [&f.admin_password, &f.device_password]),
        )
    {
        edit.update(cx, |e, cx| {
            e.text.clear();
            e.init(cx, String::new());
            e.secret = true;
            cx.notify();
        });
    }
    state.backup_form = None;
    state.device_form = None;
    state.import_device_form = None;
}

pub(super) fn set_contacts(ui: &mut Ui, list: Vec<contacts::Contact>, cx: &mut Context<Ui>) {
    ui.prefs.pgp.managed_ui.contacts = list
        .into_iter()
        .map(|c| ContactRow {
            primary: c.primary.to_string(),
            note: input::Edit::make(cx, c.note, false),
            auto_update: c.auto_update,
        })
        .collect();
}

fn root(provider: &OpenPgpProvider) -> PathBuf {
    provider.0.clone()
}

impl Ui {
    fn run_pgp_job<F, T>(
        &mut self,
        job: F,
        done: impl FnOnce(&mut Ui, T, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) where
        F: std::future::Future<Output = io::Result<T>> + ::core::marker::Send + 'static,
        T: ::core::marker::Send + 'static,
    {
        if self.prefs.busy || self.demo {
            return;
        }
        self.prefs.busy = true;
        self.prefs.pgp.failed = false;
        cx.notify();
        let future = cx.background_executor().spawn(job);
        cx.spawn(async move |weak, cx| {
            let result = future.await;
            let _ = weak.update(cx, |ui, cx| {
                ui.prefs.busy = false;
                match result {
                    Ok(value) => done(ui, value, cx),
                    Err(_) => {
                        ui.prefs.pgp.failed = true;
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    pub(super) fn import_backup_file(
        &mut self,
        path: PathBuf,
        password: String,
        cx: &mut Context<Self>,
    ) {
        let password = Zeroizing::new(password);
        let job = async move {
            let provider = OpenPgpProvider::enabled()?;
            managed::import_backup(&provider.0, &path, &password)?;
            Ok(())
        };
        self.run_pgp_job(
            job,
            |ui, _, cx| {
                if let Some(live) = &ui.live {
                    live.send(crate::live::Action::OpenPgpChanged);
                }
                ui.refresh_pgp(cx);
            },
            cx,
        );
    }

    pub(super) fn export_device_send(
        &mut self,
        admin: String,
        device: String,
        cx: &mut Context<Self>,
    ) {
        let admin = Zeroizing::new(admin);
        let device = Zeroizing::new(device);
        let job = async move {
            let provider = OpenPgpProvider::enabled()?;
            let (path, _bytes, _fp) = managed::export_device(&provider.0, &admin, &device)?;
            Ok(path)
        };
        self.run_pgp_job(
            job,
            |ui, path, cx| {
                if let Some(live) = &ui.live {
                    live.send(crate::live::Action::Stage(vec![
                        path.to_string_lossy().into_owned(),
                    ]));
                }
                ui.open(crate::Send, cx);
            },
            cx,
        );
    }

    pub(super) fn import_device_file(
        &mut self,
        path: PathBuf,
        password: String,
        cx: &mut Context<Self>,
    ) {
        let password = Zeroizing::new(password);
        let job = async move {
            let provider = OpenPgpProvider::enabled()?;
            managed::import_device(&provider.0, &path, &password)?;
            Ok(())
        };
        self.run_pgp_job(
            job,
            |ui, _, cx| {
                if let Some(live) = &ui.live {
                    live.send(crate::live::Action::OpenPgpChanged);
                }
                ui.refresh_pgp(cx);
            },
            cx,
        );
    }

    pub(super) fn send_public_key(&mut self, cx: &mut Context<Self>) {
        let job = async move {
            let provider = OpenPgpProvider::enabled()?;
            managed::export_public_key(&provider.0)
        };
        self.run_pgp_job(
            job,
            |ui, path, cx| {
                if let Some(live) = &ui.live {
                    live.send(crate::live::Action::Stage(vec![
                        path.to_string_lossy().into_owned(),
                    ]));
                }
                ui.open(crate::Send, cx);
            },
            cx,
        );
    }

    pub(super) fn remove_local_account(&mut self, cx: &mut Context<Self>) {
        let job = async move {
            let provider = OpenPgpProvider::enabled()?;
            managed::delete_local(&provider.0)?;
            Ok(())
        };
        self.run_pgp_job(
            job,
            |ui, _, cx| {
                if let Some(live) = &ui.live {
                    live.send(crate::live::Action::OpenPgpChanged);
                }
                ui.refresh_pgp(cx);
            },
            cx,
        );
    }

    pub(super) fn import_contact_file(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        let job = async move {
            let provider = OpenPgpProvider::enabled()?;
            let cert = managed::read_file(&path, 64 * 1024)?;
            contacts::import_contact(&provider.0, &cert, None, None)?;
            Ok(())
        };
        self.run_pgp_job(job, |ui, _, cx| ui.refresh_pgp(cx), cx);
    }

    pub(super) fn save_contact_note(
        &mut self,
        primary: String,
        note: String,
        cx: &mut Context<Self>,
    ) {
        let job = async move {
            let provider = OpenPgpProvider::enabled()?;
            let fp: Fingerprint = primary.parse().map_err(|_| io::ErrorKind::InvalidInput)?;
            contacts::set_contact_note(&provider.0, &fp, &note)?;
            Ok(())
        };
        self.run_pgp_job(job, |ui, _, cx| ui.refresh_pgp(cx), cx);
    }

    pub(super) fn remove_contact(&mut self, primary: String, cx: &mut Context<Self>) {
        let job = async move {
            let provider = OpenPgpProvider::enabled()?;
            let fp: Fingerprint = primary.parse().map_err(|_| io::ErrorKind::InvalidInput)?;
            contacts::remove_contact(&provider.0, &fp)?;
            Ok(())
        };
        self.run_pgp_job(job, |ui, _, cx| ui.refresh_pgp(cx), cx);
    }

    pub(super) fn toggle_contact_auto_update(
        &mut self,
        primary: String,
        current: bool,
        cx: &mut Context<Self>,
    ) {
        let job = async move {
            let provider = OpenPgpProvider::enabled()?;
            let fp: Fingerprint = primary.parse().map_err(|_| io::ErrorKind::InvalidInput)?;
            contacts::set_contact_auto_update(&provider.0, &fp, !current)?;
            Ok(())
        };
        self.run_pgp_job(job, |ui, _, cx| ui.refresh_pgp(cx), cx);
    }
}

pub(super) fn active_rows(
    ui: &Ui,
    group: &mut forms::Group,
    status: &AccountStatus,
    cx: &mut Context<Ui>,
) {
    if !matches!(status.source.as_str(), "pgp.bound" | "pgp.external") {
        return;
    }
    let panel = &ui.prefs.pgp;
    let managed = status.source == "pgp.bound";
    if managed {
        if let Some(form) = &panel.managed_ui.device_form {
            group.row(
                cx,
                L::t("pgp.addDevice"),
                L::t("pgp.devicePasswordHint"),
                0.,
                true,
            );
            let y = group.row(cx, L::t("pgp.adminPassword"), String::new(), 294., true);
            group.child(at(228., y - 16., 294., 32.).child(form.admin_password.clone()));
            let y = group.row(cx, L::t("pgp.devicePassword"), String::new(), 294., true);
            group.child(at(228., y - 16., 294., 32.).child(form.device_password.clone()));
            let y = group.row(cx, String::new(), String::new(), 245., true);
            group.child(click(
                button(277., y - 15., 115., 30., L::t("pgp.cancel"), false),
                1894,
                cx,
                |ui, _, cx| {
                    managed_ui::clear_forms(&mut ui.prefs.pgp.managed_ui, cx);
                    ui.prefs.pgp.managed_ui.contacts.clear();
                    // keep contacts list after cancel by refreshing
                    ui.refresh_pgp(cx);
                },
            ));
            group.child(click(
                button(400., y - 15., 122., 30., L::t("pgp.addDeviceSend"), true),
                1895,
                cx,
                |ui, _, cx| {
                    let Some(form) = ui.prefs.pgp.managed_ui.device_form.take() else {
                        return;
                    };
                    let admin = form.admin_password.read(cx).text.clone();
                    let device = form.device_password.read(cx).text.clone();
                    ui.export_device_send(admin, device, cx);
                },
            ));
        } else {
            let y = group.row(
                cx,
                L::t("pgp.addDevice"),
                L::t("pgp.addDeviceHint"),
                264.,
                true,
            );
            group.child(click(
                button(258., y - 15., 140., 30., L::t("pgp.addDevice"), false),
                1896,
                cx,
                |ui, _, cx| {
                    ui.prefs.pgp.managed_ui.device_form = Some(DeviceForm {
                        admin_password: input::Edit::make(cx, String::new(), true),
                        device_password: input::Edit::make(cx, String::new(), true),
                    });
                    cx.notify();
                },
            ));
        }
        if let Some(form) = &panel.managed_ui.import_device_form {
            group.row(
                cx,
                L::t("pgp.importDevice"),
                L::t("pgp.devicePasswordHint"),
                0.,
                true,
            );
            let selected = form
                .file
                .as_deref()
                .and_then(Path::file_name)
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let y = group.row(cx, L::t("pgp.file"), selected, 122., true);
            group.child(click(
                button(400., y - 15., 122., 30., L::t("pgp.choose"), false),
                1897,
                cx,
                |ui, w, cx| {
                    pick_path(
                        w,
                        cx,
                        rfd::AsyncFileDialog::new().add_filter("NekoDrop device", &["pgpkey"]),
                        false,
                        |ui, path, cx| {
                            if let Some(f) = ui.prefs.pgp.managed_ui.import_device_form.as_mut() {
                                f.file = Some(path.to_owned());
                            }
                            cx.notify();
                        },
                    );
                },
            ));
            let y = group.row(cx, L::t("pgp.devicePassword"), String::new(), 294., true);
            group.child(at(228., y - 16., 294., 32.).child(form.password.clone()));
            let y = group.row(cx, String::new(), String::new(), 245., true);
            group.child(click(
                button(277., y - 15., 115., 30., L::t("pgp.cancel"), false),
                1898,
                cx,
                |ui, _, cx| {
                    managed_ui::clear_forms(&mut ui.prefs.pgp.managed_ui, cx);
                    cx.notify();
                },
            ));
            group.child(click(
                button(400., y - 15., 122., 30., L::t("pgp.importDevice"), true),
                1899,
                cx,
                |ui, _, cx| {
                    let Some(form) = ui.prefs.pgp.managed_ui.import_device_form.take() else {
                        return;
                    };
                    let Some(path) = form.file else {
                        ui.prefs.pgp.managed_ui.import_device_form = Some(form);
                        ui.prefs.pgp.failed = true;
                        cx.notify();
                        return;
                    };
                    let password = form.password.read(cx).text.clone();
                    ui.import_device_file(path, password, cx);
                },
            ));
        } else if !panel.primary {
            let y = group.row(
                cx,
                L::t("pgp.importDevice"),
                L::t("pgp.importDeviceHint"),
                264.,
                true,
            );
            group.child(click(
                button(258., y - 15., 140., 30., L::t("pgp.importDevice"), false),
                1900,
                cx,
                |ui, _, cx| {
                    ui.prefs.pgp.managed_ui.import_device_form = Some(ImportDeviceForm {
                        file: None,
                        password: input::Edit::make(cx, String::new(), true),
                    });
                    cx.notify();
                },
            ));
        }
    }
    // Backup import is available for a joined device (or empty account; empty is handled by caller).
    if let Some(form) = &panel.managed_ui.backup_form {
        group.row(
            cx,
            L::t("pgp.importBackup"),
            L::t("pgp.backupPasswordHint"),
            0.,
            true,
        );
        let selected = form
            .file
            .as_deref()
            .and_then(Path::file_name)
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let y = group.row(cx, L::t("pgp.file"), selected, 122., true);
        group.child(click(
            button(400., y - 15., 122., 30., L::t("pgp.choose"), false),
            1901,
            cx,
            |ui, w, cx| {
                pick_path(
                    w,
                    cx,
                    rfd::AsyncFileDialog::new().add_filter("NekoDrop backup", &["nekobackup"]),
                    false,
                    |ui, path, cx| {
                        if let Some(f) = ui.prefs.pgp.managed_ui.backup_form.as_mut() {
                            f.file = Some(path.to_owned());
                        }
                        cx.notify();
                    },
                );
            },
        ));
        let y = group.row(cx, L::t("pgp.adminPassword"), String::new(), 294., true);
        group.child(at(228., y - 16., 294., 32.).child(form.password.clone()));
        let y = group.row(cx, String::new(), String::new(), 245., true);
        group.child(click(
            button(277., y - 15., 115., 30., L::t("pgp.cancel"), false),
            1902,
            cx,
            |ui, _, cx| {
                managed_ui::clear_forms(&mut ui.prefs.pgp.managed_ui, cx);
                cx.notify();
            },
        ));
        group.child(click(
            button(400., y - 15., 122., 30., L::t("pgp.importBackup"), true),
            1903,
            cx,
            |ui, _, cx| {
                let Some(form) = ui.prefs.pgp.managed_ui.backup_form.take() else {
                    return;
                };
                let Some(path) = form.file else {
                    ui.prefs.pgp.managed_ui.backup_form = Some(form);
                    ui.prefs.pgp.failed = true;
                    cx.notify();
                    return;
                };
                let password = form.password.read(cx).text.clone();
                ui.import_backup_file(path, password, cx);
            },
        ));
    } else if !panel.primary {
        let y = group.row(
            cx,
            L::t("pgp.importBackup"),
            L::t("pgp.importBackupHint"),
            264.,
            true,
        );
        group.child(click(
            button(258., y - 15., 140., 30., L::t("pgp.importBackup"), false),
            1904,
            cx,
            |ui, _, cx| {
                ui.prefs.pgp.managed_ui.backup_form = Some(BackupForm {
                    file: None,
                    password: input::Edit::make(cx, String::new(), true),
                });
                cx.notify();
            },
        ));
    }
    if managed && panel.primary {
        let y = group.row(
            cx,
            L::t("pgp.removeLocal"),
            L::t("pgp.removeLocalHint"),
            122.,
            true,
        );
        group.child(click(
            button(400., y - 15., 122., 30., L::t("pgp.removeLocal"), false),
            1905,
            cx,
            |ui, _, cx| {
                ui.remove_local_account(cx);
            },
        ));
    }
    // Send own full public certificate through the normal AirDrop send flow.
    let y = group.row(
        cx,
        L::t("pgp.sendPublicKey"),
        L::t("pgp.sendPublicKeyHint"),
        264.,
        true,
    );
    group.child(click(
        button(
            258.,
            y - 15.,
            140.,
            30.,
            L::t("pgp.sendPublicKeyButton"),
            false,
        ),
        1908,
        cx,
        |ui, _, cx| {
            ui.send_public_key(cx);
        },
    ));
    // Contacts management
    let y = group.row(
        cx,
        L::t("pgp.contacts"),
        L::t("pgp.contactsHint"),
        264.,
        true,
    );
    group.child(click(
        button(258., y - 15., 140., 30., L::t("pgp.importContact"), false),
        1906,
        cx,
        |_, w, cx| {
            pick_path(
                w,
                cx,
                rfd::AsyncFileDialog::new().add_filter("OpenPGP public key", &["pgp", "asc"]),
                false,
                |ui, path, cx| {
                    ui.import_contact_file(path.to_owned(), cx);
                },
            );
        },
    ));
    for (i, row) in panel.managed_ui.contacts.iter().enumerate() {
        group.row(
            cx,
            L::t("pgp.contactFingerprint"),
            row.primary.clone(),
            0.,
            true,
        );
        let y = group.row(cx, L::t("pgp.contactNote"), String::new(), 294., true);
        group.child(at(228., y - 16., 294., 32.).child(row.note.clone()));
        let y = group.row(cx, String::new(), String::new(), 245., true);
        let primary = row.primary.clone();
        group.child(click(
            button(300., y - 15., 95., 30., L::t("pgp.saveNote"), false),
            1910usize + i * 3,
            cx,
            move |ui, _, cx| {
                let note = ui
                    .prefs
                    .pgp
                    .managed_ui
                    .contacts
                    .iter()
                    .find(|r| r.primary == primary)
                    .map(|r| r.note.read(cx).text.clone())
                    .unwrap_or_default();
                ui.save_contact_note(primary.clone(), note, cx);
            },
        ));
        let primary = row.primary.clone();
        let auto = row.auto_update;
        group.child(click(
            button(
                402.,
                y - 15.,
                120.,
                30.,
                L::t(if auto {
                    "pgp.autoUpdateOn"
                } else {
                    "pgp.autoUpdateOff"
                }),
                false,
            ),
            1911usize + i * 3,
            cx,
            move |ui, _, cx| {
                ui.toggle_contact_auto_update(primary.clone(), auto, cx);
            },
        ));
        let primary = row.primary.clone();
        group.child(click(
            button(530., y - 15., 95., 30., L::t("pgp.deleteContact"), false),
            1912usize + i * 3,
            cx,
            move |ui, _, cx| {
                ui.remove_contact(primary.clone(), cx);
            },
        ));
    }
}

/// Backup import button/form shown when no account exists yet.
pub(super) fn absent_backup_rows(ui: &Ui, group: &mut forms::Group, cx: &mut Context<Ui>) -> bool {
    let panel = &ui.prefs.pgp;
    if let Some(form) = &panel.managed_ui.backup_form {
        group.row(
            cx,
            L::t("pgp.importBackup"),
            L::t("pgp.backupPasswordHint"),
            0.,
            true,
        );
        let selected = form
            .file
            .as_deref()
            .and_then(Path::file_name)
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let y = group.row(cx, L::t("pgp.file"), selected, 122., true);
        group.child(click(
            button(400., y - 15., 122., 30., L::t("pgp.choose"), false),
            1907,
            cx,
            |ui, w, cx| {
                pick_path(
                    w,
                    cx,
                    rfd::AsyncFileDialog::new().add_filter("NekoDrop backup", &["nekobackup"]),
                    false,
                    |ui, path, cx| {
                        if let Some(f) = ui.prefs.pgp.managed_ui.backup_form.as_mut() {
                            f.file = Some(path.to_owned());
                        }
                        cx.notify();
                    },
                );
            },
        ));
        let y = group.row(cx, L::t("pgp.adminPassword"), String::new(), 294., true);
        group.child(at(228., y - 16., 294., 32.).child(form.password.clone()));
        let y = group.row(cx, String::new(), String::new(), 245., true);
        group.child(click(
            button(277., y - 15., 115., 30., L::t("pgp.cancel"), false),
            1908,
            cx,
            |ui, _, cx| {
                clear_forms(&mut ui.prefs.pgp.managed_ui, cx);
                cx.notify();
            },
        ));
        group.child(click(
            button(400., y - 15., 122., 30., L::t("pgp.importBackup"), true),
            1909,
            cx,
            |ui, _, cx| {
                let Some(form) = ui.prefs.pgp.managed_ui.backup_form.take() else {
                    return;
                };
                let Some(path) = form.file else {
                    ui.prefs.pgp.managed_ui.backup_form = Some(form);
                    ui.prefs.pgp.failed = true;
                    cx.notify();
                    return;
                };
                let password = form.password.read(cx).text.clone();
                ui.import_backup_file(path, password, cx);
            },
        ));
        return true;
    }
    let y = group.row(
        cx,
        L::t("pgp.importBackup"),
        L::t("pgp.importBackupHint"),
        122.,
        true,
    );
    group.child(click(
        button(400., y - 15., 122., 30., L::t("pgp.importBackup"), false),
        1904,
        cx,
        |ui, _, cx| {
            ui.prefs.pgp.managed_ui.backup_form = Some(BackupForm {
                file: None,
                password: input::Edit::make(cx, String::new(), true),
            });
            cx.notify();
        },
    ));
    false
}
