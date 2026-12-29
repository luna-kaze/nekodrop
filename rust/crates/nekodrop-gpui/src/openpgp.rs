// SPDX-License-Identifier: GPL-2.0-only
//! Native account settings for TPM-backed P-256 OpenPGP identities.
use super::*;
use nekodrop_core::{
    identity_provider::{AccountProvider, AccountStatus, Namespace},
    modules::{Modules, load_enabled_modules},
};
use nekodrop_openpgp_account::{history::State, primary, profile};
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Clone, Default)]
pub(super) struct Panel {
    current: Option<Result<Arc<AccountStatus>, ()>>,
    failed: bool,
    contact: Option<Entity<input::Edit>>,
    saved: bool,
    imported: bool,
    #[cfg(windows)]
    join: join::Flow,
    #[cfg(windows)]
    external_form: Option<import::Form>,
    #[cfg(windows)]
    create_form: Option<CreateForm>,
    #[cfg(windows)]
    managed_ui: managed_ui::State,
    primary: bool,
    candidate: Option<Arc<Revocation>>,
    exported: bool,
    revision: u64,
}

#[cfg(windows)]
#[derive(Clone)]
struct CreateForm {
    password: Entity<input::Edit>,
    backup: bool,
}

struct Revocation {
    bytes: Vec<u8>,
    target: profile::Profile,
}

fn read_device(path: &Path) -> io::Result<Revocation> {
    let mut bytes = Vec::new();
    fs::File::open(path)?.take(65537).read_to_end(&mut bytes)?;
    let target = profile::inspect(&bytes).map_err(|_| io::ErrorKind::InvalidData)?;
    Ok(Revocation { bytes, target })
}

fn check_target(local: &profile::Profile, target: &profile::Profile) -> io::Result<()> {
    if !matches!(local.state, State::Active { .. })
        || local.primary_fp != target.primary_fp
        || local.device_fp == target.device_fp
        || local.spki == target.spki
        || !matches!(target.state, State::Active { .. } | State::Expired)
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

#[::core::prelude::v1::test]
fn revocation_requires_a_distinct_device_under_the_active_primary() {
    let make = |account: u8, device: u8| profile::Profile {
        primary_fp: [account; 32],
        device_fp: [device; 32],
        spki: vec![device],
        state: State::Active { until: u32::MAX },
        created: 1,
        account: String::new(),
        device: String::new(),
    };
    let mut local = make(1, 2);
    let mut remote = make(1, 3);
    assert!(check_target(&local, &remote).is_ok());
    assert!(check_target(&local, &local).is_err());
    assert!(check_target(&local, &make(4, 3)).is_err());
    assert!(
        check_target(
            &local,
            &profile::Profile {
                spki: local.spki.clone(),
                ..make(1, 5)
            }
        )
        .is_err()
    );
    remote.state = State::Revoked;
    assert!(check_target(&local, &remote).is_err());
    local.state = State::Expired;
    assert!(check_target(&local, &make(1, 3)).is_err());
}

#[cfg(windows)]
mod import;
#[cfg(windows)]
mod join;
#[cfg(windows)]
mod managed;
#[cfg(windows)]
mod managed_ui;

#[cfg(windows)]
fn primary_signer(provider: &OpenPgpProvider) -> io::Result<primary::PrimarySigner> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    if provider.is_external()? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut cert = Vec::new();
    fs::File::open(provider.0.join("public.pgp"))?
        .take(65537)
        .read_to_end(&mut cert)?;
    let mut id = Vec::new();
    fs::File::open(provider.0.join("primary.ref"))?
        .take(129)
        .read_to_end(&mut id)?;
    primary::open_tpm_primary_signer(&cert, &id).map_err(|_| invalid())
}

#[cfg(windows)]
fn sign_revocation(provider: &OpenPgpProvider, candidate: &Revocation) -> io::Result<Vec<u8>> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    let local = provider.read_public()?.ok_or_else(invalid)?;
    check_target(&local, &candidate.target)?;
    let signer = primary_signer(provider)?;
    primary::revoke_device(
        &candidate.bytes,
        &local.primary_fp,
        &candidate.target.device_fp,
        &signer,
    )
    .map_err(|_| invalid())
}
#[cfg(not(windows))]
fn sign_revocation(_: &OpenPgpProvider, _: &Revocation) -> io::Result<Vec<u8>> {
    Err(io::ErrorKind::Unsupported.into())
}

struct OpenPgpProvider(PathBuf);
impl OpenPgpProvider {
    fn enabled() -> io::Result<Self> {
        let paths = AppPaths::discover()?;
        if !load_enabled_modules(&paths.plugins.with_file_name("modules.json"))
            .has(Modules::OPENPGP)
            || !SettingsRepository(paths.settings).load()?.open_pgp_on
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Self(AppPaths::data_dir()?.join("openpgp-v1")))
    }

    #[cfg(windows)]
    fn is_external(&self) -> io::Result<bool> {
        nekodrop_openpgp_account::external::has_local_markers(&self.0)
    }

    fn read_public(&self) -> io::Result<Option<profile::Profile>> {
        if !self.0.try_exists()? {
            return Ok(None);
        }
        let mut cert = Vec::new();
        fs::File::open(self.0.join("public.pgp"))?
            .take(65537)
            .read_to_end(&mut cert)?;
        let mut p = profile::inspect(&cert).map_err(|_| io::ErrorKind::InvalidData)?;
        if profile::locally_revoked(&self.0, &p.primary_fp, &p.device_fp) {
            p.state = State::Revoked;
        }
        Ok(Some(p))
    }
}

impl AccountProvider for OpenPgpProvider {
    fn status(&self) -> AccountStatus {
        #[cfg(windows)]
        if !matches!(self.is_external(), Ok(false)) {
            let (source, display_account, expires_epoch) = match import::status(&self.0) {
                Ok((account, State::Active { until })) => {
                    ("pgp.external", account, Some(i64::from(until)))
                }
                Ok((account, State::Revoked)) => ("pgp.revoked", account, None),
                _ => ("pgp.invalid", String::new(), None),
            };
            return AccountStatus {
                namespace: Namespace::OpenPgp,
                present: !display_account.is_empty(),
                display_account,
                source: source.to_owned(),
                expires_epoch,
                contact_count: 0,
            };
        }
        let result = if self.0.try_exists().unwrap_or(false) {
            managed::status(&self.0)
        } else {
            Ok(None)
        };
        let (source, expires_epoch, account, present) = match result {
            Ok(Some(status)) => (
                "pgp.bound",
                Some(i64::from(status.until)),
                status.primary,
                true,
            ),
            Ok(None) => ("pgp.absent", None, String::new(), false),
            Err(_) => ("pgp.invalid", None, String::new(), false),
        };
        AccountStatus {
            namespace: Namespace::OpenPgp,
            present,
            display_account: account,
            source: source.to_owned(),
            expires_epoch,
            contact_count: 0,
        }
    }
}

#[cfg(windows)]
fn provision(password: &str, backup: Option<&Path>) -> io::Result<()> {
    let target = OpenPgpProvider::enabled()?.0;
    managed::create(&target, password, backup)
}
#[cfg(not(windows))]
fn provision(_: &str, _: Option<&Path>) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

impl Ui {
    pub(super) fn refresh_pgp(&mut self, cx: &mut Context<Self>) {
        let panel = &mut self.prefs.pgp;
        panel.revision += 1;
        let revision = panel.revision;
        panel.current = None;
        panel.contact = None;
        panel.saved = false;
        panel.imported = false;
        panel.candidate = None;
        panel.exported = false;
        if !self
            .options
            .get(preferences::OPENPGP_OPTION)
            .copied()
            .unwrap_or(false)
            || self.demo
        {
            #[cfg(windows)]
            {
                panel.join = join::Flow::default();
                if let Some(form) = panel.external_form.take() {
                    form.clear(cx);
                }
                panel.create_form = None;
                #[cfg(windows)]
                managed_ui::clear_forms(&mut panel.managed_ui, cx);
            }
            panel.failed = false;
            return;
        }
        let read = cx.background_executor().spawn(async {
            OpenPgpProvider::enabled()
                .map(|p| {
                    let contacts = managed::contacts(&p.0);
                    (
                        Arc::new(p.status()),
                        {
                            #[cfg(windows)]
                            {
                                matches!(p.is_external(), Ok(false))
                                    && matches!(managed::is_main(&p.0), Ok(true))
                            }
                            #[cfg(not(windows))]
                            {
                                false
                            }
                        },
                        contacts,
                    )
                })
                .map_err(|_| ())
        });
        cx.spawn(async move |weak, cx| {
            let result = read.await;
            let _ = weak.update(cx, |ui, cx| {
                if ui.prefs.pgp.revision == revision {
                    ui.prefs.pgp.primary = matches!(&result, Ok((_, true, _)));
                    #[cfg(windows)]
                    if let Ok((_, _, contacts)) = &result {
                        managed_ui::set_contacts(ui, contacts.clone(), cx);
                    }
                    let status = result.map(|(status, _, _)| status);
                    ui.prefs.pgp.current = Some(status);
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn create_pgp(&mut self, backup: Option<PathBuf>, cx: &mut Context<Self>) {
        if self.prefs.busy || self.demo {
            return;
        }
        let Some(form) = self.prefs.pgp.create_form.take() else {
            return;
        };
        let password = form.password.read(cx).text.clone();
        form.password.update(cx, |edit, cx| {
            edit.text.clear();
            edit.init(cx, String::new());
            edit.secret = true;
            cx.notify();
        });
        if password.is_empty() {
            self.prefs.pgp.create_form = Some(form);
            self.prefs.pgp.failed = true;
            cx.notify();
            return;
        }
        self.prefs.busy = true;
        cx.notify();
        let job = cx.background_executor().spawn(async move {
            let result = provision(&password, backup.as_deref());
            drop(password);
            result.is_ok()
        });
        cx.spawn(async move |weak, cx| {
            let ok = job.await;
            let _ = weak.update(cx, |ui, cx| {
                ui.prefs.busy = false;
                ui.prefs.pgp.failed = !ok;
                if ok {
                    if let Some(live) = &ui.live {
                        live.send(crate::live::Action::OpenPgpChanged);
                    }
                }
                ui.refresh_pgp(cx);
                cx.notify();
            });
        })
        .detach();
    }

    fn device_file(&mut self, path: &Path, preview: bool, cx: &mut Context<Self>) {
        if self.demo || self.prefs.busy {
            return;
        }
        let panel = &mut self.prefs.pgp;
        let revision = panel.revision;
        let candidate = panel.candidate.take();
        panel.failed = false;
        panel.exported = false;
        panel.imported = false;
        self.prefs.busy = true;
        cx.notify();
        let path = path.to_owned();
        let job = cx.background_executor().spawn(async move {
            let provider = OpenPgpProvider::enabled()?;
            if preview {
                let target = read_device(&path)?;
                let local = provider.read_public()?.ok_or(io::ErrorKind::NotFound)?;
                check_target(&local, &target.target)?;
                return Ok::<_, io::Error>(Some(Arc::new(target)));
            }
            let (name, bytes) = if let Some(target) = candidate {
                let bytes = sign_revocation(&provider, &target)?;
                (format!("revoked-{}.pgp", target.target.device), bytes)
            } else {
                let public = read_device(&provider.0.join("public.pgp"))?;
                (format!("device-{}.pgp", public.target.device), public.bytes)
            };
            let mut file = tempfile::NamedTempFile::new_in(&path)?;
            file.write_all(&bytes)?;
            file.as_file().sync_all()?;
            file.persist_noclobber(path.join(name))
                .map_err(|e| e.error)?;
            if matches!(
                profile::inspect(&bytes)
                    .map_err(|_| io::ErrorKind::InvalidData)?
                    .state,
                State::Revoked
            ) {
                profile::import_revocation(&provider.0, &bytes)?;
            }
            Ok(None)
        });
        cx.spawn(async move |weak, cx| {
            let result = job.await;
            let _ = weak.update(cx, |ui, cx| {
                ui.prefs.busy = false;
                let panel = &mut ui.prefs.pgp;
                if panel.revision == revision {
                    panel.failed = result.is_err();
                    panel.exported = matches!(&result, Ok(None));
                    panel.candidate = result.ok().flatten();
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn import_revocation(&mut self, path: &Path, cx: &mut Context<Self>) {
        if self.demo || self.prefs.busy {
            return;
        }
        let path = path.to_owned();
        let revision = self.prefs.pgp.revision;
        self.prefs.busy = true;
        cx.notify();
        let job = cx.background_executor().spawn(async move {
            let provider = OpenPgpProvider::enabled()?;
            let mut bytes = Vec::new();
            fs::File::open(path)?.take(65537).read_to_end(&mut bytes)?;
            profile::import_revocation(&provider.0, &bytes).map(|_| ())
        });
        cx.spawn(async move |weak, cx| {
            let ok = job.await.is_ok();
            let _ = weak.update(cx, |ui, cx| {
                ui.prefs.busy = false;
                if ui.prefs.pgp.revision == revision {
                    ui.prefs.pgp.failed = !ok;
                    if ok {
                        ui.refresh_pgp(cx);
                    }
                    ui.prefs.pgp.imported = ok;
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn set_contact(&mut self, trust: bool, cx: &mut Context<Self>) {
        use nekodrop_openpgp_account::contacts;
        if self.demo || self.prefs.busy {
            return;
        }
        let panel = &self.prefs.pgp;
        let (Some(Ok(status)), Some(field)) = (&panel.current, &panel.contact) else {
            return;
        };
        let owner = status.display_account.clone();
        let text = field.read(cx).text.clone();
        let revision = panel.revision;
        self.prefs.busy = true;
        cx.notify();
        let job = cx.background_executor().spawn(async move {
            let provider = OpenPgpProvider::enabled()?;
            use nekodrop_openpgp_account::fingerprint::Fingerprint;
            let local = provider.status();
            if local.display_account != owner
                || !matches!(local.source.as_str(), "pgp.bound" | "pgp.external")
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let parse = |s: &str| {
                s.parse::<Fingerprint>()
                    .map_err(|_| io::ErrorKind::InvalidInput)
            };
            contacts::set_raw(
                &provider.0,
                parse(&owner)?.as_bytes(),
                parse(&text)?.as_bytes(),
                trust,
            )
        });
        cx.spawn(async move |weak, cx| {
            let ok = job.await.is_ok();
            let _ = weak.update(cx, |ui, cx| {
                ui.prefs.busy = false;
                let panel = &mut ui.prefs.pgp;
                if panel.revision == revision {
                    panel.failed = !ok;
                    panel.saved = ok;
                    if ok {
                        panel.contact = Some(input::Edit::make(cx, String::new(), false));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn pgp_rows(&self, group: &mut forms::Group, cx: &mut Context<Self>) {
        if !self
            .options
            .get(preferences::OPENPGP_OPTION)
            .copied()
            .unwrap_or(false)
        {
            return;
        }
        let panel = &self.prefs.pgp;
        if panel.failed {
            group.row(cx, L::t("pgp.failed"), L::t("pgp.failureHint"), 0., true);
        }
        let status = match &panel.current {
            Some(Ok(value)) => value,
            _ => {
                group.row(
                    cx,
                    L::t(if panel.current.is_none() {
                        "prefs.working"
                    } else {
                        "pgp.invalid"
                    }),
                    String::new(),
                    0.,
                    true,
                );
                return;
            }
        };
        #[cfg(windows)]
        if panel.candidate.is_none()
            && panel.external_form.is_none()
            && self.join_rows(group, status, cx)
        {
            return;
        }
        if status.source != "pgp.absent" {
            let mut detail = status.display_account.clone();
            if let Some(until) = status.expires_epoch {
                detail.push_str(&format!(" · {}", identity::date(until)));
            }
            group.row(cx, L::t(&status.source), detail, 0., true);
            if let Some(field) = &panel.contact {
                group.row(cx, L::t("pgp.trust"), L::t("pgp.trustHint"), 0., true);
                let y = group.row(cx, L::t("pgp.fingerprint"), String::new(), 320., true);
                group.child(at(202., y - 16., 320., 32.).child(field.clone()));
                let label = if self.prefs.busy {
                    L::t("prefs.working")
                } else if panel.saved {
                    L::t("pgp.saved")
                } else {
                    String::new()
                };
                let y = group.row(cx, label, String::new(), 268., true);
                group.child(click(
                    button(254., y - 15., 130., 30., L::t("pgp.untrust"), false),
                    1876,
                    cx,
                    |ui, _, cx| ui.set_contact(false, cx),
                ));
                group.child(click(
                    button(392., y - 15., 130., 30., L::t("pgp.trust"), true),
                    1877,
                    cx,
                    |ui, _, cx| ui.set_contact(true, cx),
                ));
            }
            if panel.contact.is_some() && status.source == "pgp.bound" {
                let y = group.row(
                    cx,
                    L::t("pgp.revocations"),
                    L::t("pgp.revocationHint"),
                    140.,
                    true,
                );
                group.child(click(
                    button(
                        382.,
                        y - 15.,
                        140.,
                        30.,
                        L::t("pgp.importRevocation"),
                        false,
                    ),
                    1878,
                    cx,
                    |_, w, cx| {
                        pick_path(
                            w,
                            cx,
                            rfd::AsyncFileDialog::new().add_filter("OpenPGP", &["pgp"]),
                            false,
                            |ui, path, cx| ui.import_revocation(path, cx),
                        );
                    },
                ));
                if panel.imported {
                    group.row(cx, L::t("pgp.revocationSaved"), String::new(), 0., true);
                }
                if let Some(candidate) = &panel.candidate {
                    group.row(
                        cx,
                        L::t("pgp.fingerprint"),
                        candidate.target.account.clone(),
                        0.,
                        true,
                    );
                    group.row(
                        cx,
                        L::t("pgp.device"),
                        candidate.target.device.clone(),
                        0.,
                        true,
                    );
                    let y = group.row(
                        cx,
                        L::t("pgp.confirmRevoke"),
                        L::t("pgp.irreversible"),
                        248.,
                        true,
                    );
                    group.child(click(
                        button(274., y - 15., 88., 30., L::t("pgp.cancel"), false),
                        1881,
                        cx,
                        |ui, _, cx| {
                            ui.prefs.pgp.candidate = None;
                            cx.notify();
                        },
                    ));
                    let reviewed = candidate.clone();
                    group.child(click(
                        button(370., y - 15., 152., 30., L::t("pgp.confirmRevoke"), false),
                        1882,
                        cx,
                        move |_, w, cx| {
                            let approved = reviewed.clone();
                            pick_path(
                                w,
                                cx,
                                rfd::AsyncFileDialog::new(),
                                true,
                                move |ui, path, cx| {
                                    if ui
                                        .prefs
                                        .pgp
                                        .candidate
                                        .as_ref()
                                        .is_some_and(|c| Arc::ptr_eq(c, &approved))
                                    {
                                        ui.device_file(path, false, cx);
                                    }
                                },
                            );
                        },
                    ));
                } else {
                    let y = group.row(cx, L::t("pgp.device"), L::t("pgp.deviceHint"), 264., true);
                    group.child(click(
                        button(258., y - 15., 126., 30., L::t("pgp.exportDevice"), false),
                        1879,
                        cx,
                        |_, w, cx| {
                            pick_path(w, cx, rfd::AsyncFileDialog::new(), true, |ui, path, cx| {
                                if ui.prefs.pgp.candidate.is_none() {
                                    ui.device_file(path, false, cx);
                                }
                            });
                        },
                    ));
                    if panel.primary {
                        group.child(click(
                            button(392., y - 15., 130., 30., L::t("pgp.reviewDevice"), false),
                            1880,
                            cx,
                            |_, w, cx| {
                                pick_path(
                                    w,
                                    cx,
                                    rfd::AsyncFileDialog::new().add_filter("OpenPGP", &["pgp"]),
                                    false,
                                    |ui, path, cx| ui.device_file(path, true, cx),
                                );
                            },
                        ));
                    }
                }
                if panel.exported {
                    group.row(cx, L::t("pgp.exported"), String::new(), 0., true);
                }
            }
            #[cfg(windows)]
            managed_ui::active_rows(self, group, status, cx);
            return;
        }
        if self.prefs.busy {
            group.row(cx, L::t("prefs.working"), String::new(), 0., true);
            return;
        }
        #[cfg(windows)]
        if self.external_import_rows(group, cx) {
            return;
        }
        #[cfg(windows)]
        if managed_ui::absent_backup_rows(self, group, cx) {
            return;
        }
        #[cfg(windows)]
        if let Some(form) = &self.prefs.pgp.create_form {
            group.row(
                cx,
                L::t("pgp.createTpmTitle"),
                L::t("pgp.createHint"),
                0.,
                true,
            );
            let y = group.row(cx, L::t("pgp.adminPassword"), String::new(), 294., true);
            group.child(at(228., y - 16., 294., 32.).child(form.password.clone()));
            let y = group.row(
                cx,
                L::t("pgp.backupChoice"),
                L::t("pgp.backupHint"),
                245.,
                true,
            );
            group.child(click(
                button(
                    277.,
                    y - 15.,
                    115.,
                    30.,
                    L::t(if form.backup {
                        "pgp.backupYes"
                    } else {
                        "pgp.backupNo"
                    }),
                    false,
                ),
                1891,
                cx,
                |ui, _, cx| {
                    if let Some(form) = ui.prefs.pgp.create_form.as_mut() {
                        form.backup = !form.backup;
                    }
                    cx.notify();
                },
            ));
            group.child(click(
                button(400., y - 15., 122., 30., L::t("pgp.create"), true),
                1892,
                cx,
                |ui, w, cx| {
                    let backup = ui.prefs.pgp.create_form.as_ref().is_some_and(|f| f.backup);
                    if backup {
                        pick_path(
                            w,
                            cx,
                            rfd::AsyncFileDialog::new()
                                .set_file_name("nekodrop-primary-backup.nekobackup"),
                            true,
                            |ui, path, cx| ui.create_pgp(Some(path.to_owned()), cx),
                        );
                    } else {
                        ui.create_pgp(None, cx);
                    }
                },
            ));
            let y = group.row(cx, String::new(), String::new(), 110., true);
            group.child(click(
                button(277., y - 15., 115., 30., L::t("pgp.cancel"), false),
                1893,
                cx,
                |ui, _, cx| {
                    if let Some(form) = ui.prefs.pgp.create_form.take() {
                        form.password.update(cx, |edit, cx| {
                            edit.text.clear();
                            cx.notify();
                        });
                    }
                    cx.notify();
                },
            ));
        } else {
            let y = group.row(cx, L::t("pgp.absent"), L::t("pgp.createHint"), 122., true);
            group.child(click(
                button(400., y - 15., 122., 30., L::t("pgp.create"), true),
                1870,
                cx,
                |ui, _, cx| {
                    ui.prefs.pgp.failed = false;
                    #[cfg(windows)]
                    {
                        ui.prefs.pgp.create_form = Some(CreateForm {
                            password: input::Edit::make(cx, String::new(), true),
                            backup: false,
                        });
                    }
                    cx.notify();
                },
            ));
        }
    }
}

#[::core::prelude::v1::test]
fn damaged_account_is_not_a_new_enrollment_slot() {
    let dir = tempfile::tempdir().unwrap();
    let provider = OpenPgpProvider(dir.path().join("openpgp-v1"));
    assert_eq!(provider.status().source, "pgp.absent");
    fs::create_dir(&provider.0).unwrap();
    assert_eq!(provider.status().source, "pgp.invalid");
    fs::write(provider.0.join("public.pgp"), [0u8; 65537]).unwrap();
    let status = provider.status();
    assert_eq!(status.source, "pgp.invalid");
    assert!(!status.present && status.display_account.is_empty());
}

#[cfg(windows)]
#[::core::prelude::v1::test]
fn partial_external_profile_never_grants_management() {
    let dir = tempfile::tempdir().unwrap();
    let provider = OpenPgpProvider(dir.path().to_owned());
    fs::write(dir.path().join("external.owner"), [7; 20]).unwrap();
    assert!(provider.is_external().unwrap());
    assert_eq!(provider.status().source, "pgp.invalid");
    fs::write(dir.path().join("primary.ref"), b"unused").unwrap();
    assert_eq!(
        primary_signer(&provider).err().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(provider.status().source, "pgp.invalid");
}
