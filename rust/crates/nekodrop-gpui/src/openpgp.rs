// SPDX-License-Identifier: GPL-2.0-only
//! Native account settings. Never send recovery material via Live, JSON or logs.
use super::*;
use nekodrop_core::{
    identity_provider::{AccountProvider, AccountStatus, Namespace},
    modules::{load_enabled_modules, Modules},
};
use nekodrop_openpgp_account::{history::State, profile, RecoveryCode};
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Clone, Default)]
pub(super) struct Panel {
    current: Option<Result<Arc<AccountStatus>, ()>>,
    code: Option<Arc<RecoveryCode>>,
    restore: Option<[Entity<input::Edit>; 2]>,
    failed: bool,
    contact: Option<Entity<input::Edit>>,
    saved: bool,
    imported: bool,
    #[cfg(windows)]
    join: join::Flow,
    primary: bool,
    candidate: Option<Arc<Revocation>>,
    exported: bool,
    revision: u64,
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
    assert!(check_target(
        &local,
        &profile::Profile {
            spki: local.spki.clone(),
            ..make(1, 5)
        }
    )
    .is_err());
    remote.state = State::Revoked;
    assert!(check_target(&local, &remote).is_err());
    local.state = State::Expired;
    assert!(check_target(&local, &make(1, 3)).is_err());
}

#[cfg(windows)]
mod join;

#[cfg(windows)]
fn unlock_admin(
    provider: &OpenPgpProvider,
) -> io::Result<(
    nekodrop_openpgp_account::admin::AdminVault,
    nekodrop_openpgp_account::admin::AdminKey,
)> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use nekodrop_openpgp_account::admin::{AdminKey, AdminVault};
    use zeroize::Zeroizing;
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    let mut sealed = String::new();
    fs::File::open(provider.0.join("admin.dpapi"))?
        .take(8193)
        .read_to_string(&mut sealed)?;
    if sealed.len() > 8192 {
        return Err(invalid());
    }
    let secret =
        Zeroizing::new(nekodrop_win_platform::dpapi::unprotect(&sealed).ok_or_else(invalid)?);
    let mut raw = Zeroizing::new([0u8; 32]);
    if STANDARD
        .decode_slice(secret.as_bytes(), &mut raw[..])
        .map_err(|_| invalid())?
        != 32
    {
        return Err(invalid());
    }
    let admin = AdminKey::from_store(raw);
    let mut bytes = Zeroizing::new(Vec::new());
    fs::File::open(provider.0.join("admin.pgp"))?
        .take(65537)
        .read_to_end(&mut bytes)?;
    let vault = AdminVault::from_encrypted(bytes).map_err(|_| invalid())?;
    Ok((vault, admin))
}

#[cfg(windows)]
fn sign_revocation(provider: &OpenPgpProvider, candidate: &Revocation) -> io::Result<Vec<u8>> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    let local = provider.read_public()?.ok_or_else(invalid)?;
    check_target(&local, &candidate.target)?;
    let (vault, admin) = unlock_admin(provider)?;
    profile::revoke(
        &candidate.bytes,
        &local.primary_fp,
        &candidate.target.device_fp,
        &vault,
        &admin,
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
        let result = self.read_public();
        let (source, expires_epoch) = match result.as_ref().map(|p| p.as_ref().map(|v| v.state)) {
            Ok(None) => ("pgp.absent", None),
            Ok(Some(State::Active { until })) => ("pgp.bound", Some(i64::from(until))),
            Ok(Some(State::Expired)) => ("pgp.expired", None),
            Ok(Some(State::Revoked)) => ("pgp.revoked", None),
            _ => ("pgp.invalid", None),
        };
        let profile = result.ok().flatten();
        AccountStatus {
            namespace: Namespace::OpenPgp,
            present: profile.is_some(),
            display_account: profile.map(|p| p.account).unwrap_or_default(),
            source: source.to_owned(),
            expires_epoch,
            contact_count: 0,
        }
    }
}

fn save_backup(folder: &Path, data: &[u8]) -> io::Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(folder)?;
    file.write_all(data)?;
    file.as_file().sync_all()?;
    let mut stored = file
        .persist_noclobber(folder.join("nekodrop-recovery.pgp"))
        .map_err(|e| e.error)?;
    use std::io::Seek;
    stored.rewind()?;
    let mut check = zeroize::Zeroizing::new(Vec::new());
    stored.take(data.len() as u64 + 1).read_to_end(&mut check)?;
    if check.as_slice() != data {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

#[cfg(windows)]
fn provision(path: &Path, code: &RecoveryCode, expected: Option<&str>) -> io::Result<()> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use nekodrop_core::identity::lock_to_current_user;
    use nekodrop_openpgp_account::{
        admin::{create_primary, AdminKey},
        windows::Pending,
    };
    use zeroize::Zeroizing;
    let target = OpenPgpProvider::enabled()?.0;
    if target.try_exists()?
        || (expected.is_none() && path.join("nekodrop-recovery.pgp").try_exists()?)
    {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    let staging = tempfile::tempdir_in(target.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
    let admin = AdminKey::generate();
    let sealed = admin.protect_with(|raw| {
        let secret = Zeroizing::new(STANDARD.encode(raw));
        nekodrop_win_platform::dpapi::protect(&secret)
    })?;
    let (enrollment, vault) = if let Some(fp) = expected {
        let mut bytes = Zeroizing::new(Vec::new());
        fs::File::open(path)?.take(65537).read_to_end(&mut bytes)?;
        nekodrop_openpgp_account::admin::restore_primary(&bytes, fp, code, &admin)
    } else {
        create_primary(code, &admin)
    }
    .map_err(|_| io::Error::other("enrollment"))?;
    let recovered = nekodrop_openpgp_account::check_recovery(
        &enrollment.recovery,
        &enrollment.fingerprint,
        code,
    )
    .map_err(|_| io::Error::other("backup verification"))?;
    if recovered != enrollment.certificate {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let pending = Pending::begin()?;
    let public = profile::bind_local(&enrollment, &vault, &admin, &pending)
        .map_err(|_| io::Error::other("binding"))?;
    drop(admin);
    let approved = pending.public_key().clone();
    pending.commit(&approved, |reference| {
        // Check the persisted-key path, not just the provisional public key.
        drop(reference.open(&approved)?);
        let save = |name: &str, data: &[u8]| -> io::Result<()> {
            let path = staging.path().join(name);
            let mut f = fs::File::create_new(&path)?;
            lock_to_current_user(&path)?;
            f.write_all(data)?;
            f.sync_all()
        };
        save("public.pgp", &public)?;
        save("admin.pgp", vault.encrypted())?;
        save("admin.dpapi", sealed.as_bytes())?;
        save("device.ref", reference.id.as_str().as_bytes())?;
        save("device.created", &reference.created.as_secs().to_be_bytes())?;
        if OpenPgpProvider::enabled()?.0 != target {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if expected.is_none() {
            save_backup(path, &enrollment.recovery)?;
        } else {
            // No local contacts or revocation history were recovered.
            save("needs-history-sync", b"1")?;
        }
        // Windows refuses to replace an existing directory. If publication fails,
        // retain the encrypted backup and roll back the provisional PCP key.
        fs::rename(staging.path(), &target)
    })?;
    Ok(())
}
#[cfg(not(windows))]
fn provision(_: &Path, _: &RecoveryCode, _: Option<&str>) -> io::Result<()> {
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
            panel.code = None;
            panel.restore = None;
            #[cfg(windows)]
            {
                panel.join = join::Flow::default();
            }
            panel.failed = false;
            return;
        }
        let read = cx.background_executor().spawn(async {
            OpenPgpProvider::enabled()
                .map(|p| {
                    (
                        Arc::new(p.status()),
                        p.0.join("admin.pgp").is_file() && p.0.join("admin.dpapi").is_file(),
                    )
                })
                .map_err(|_| ())
        });
        cx.spawn(async move |weak, cx| {
            let result = read.await;
            let _ = weak.update(cx, |ui, cx| {
                if ui.prefs.pgp.revision == revision {
                    ui.prefs.pgp.primary = matches!(&result, Ok((_, true)));
                    let status = result.map(|(status, _)| status);
                    if !matches!(&status, Ok(s) if s.source == "pgp.absent") {
                        ui.prefs.pgp.code = None;
                        ui.prefs.pgp.restore = None;
                    }
                    if matches!(&status, Ok(s) if s.source == "pgp.bound") {
                        ui.prefs.pgp.contact = Some(input::Edit::make(cx, String::new(), false));
                    }
                    ui.prefs.pgp.current = Some(status);
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn create_pgp(&mut self, folder: &Path, cx: &mut Context<Self>) {
        if self.prefs.busy || self.demo {
            return;
        }
        let (code, expected) = if let Some([fingerprint, password]) = self.prefs.pgp.restore.take()
        {
            let fp = fingerprint
                .read(cx)
                .text
                .split_whitespace()
                .collect::<String>()
                .to_ascii_uppercase();
            let raw = zeroize::Zeroizing::new(
                password
                    .read(cx)
                    .text
                    .split_whitespace()
                    .collect::<String>(),
            );
            password.update(cx, |edit, cx| {
                use zeroize::Zeroize;
                edit.text.zeroize();
                edit.init(cx, String::new());
                edit.secret = true;
                cx.notify();
            });
            let Some(code) = RecoveryCode::parse(&raw)
                .filter(|_| fp.len() == 64 && fp.bytes().all(|b| b.is_ascii_hexdigit()))
            else {
                self.prefs.pgp.failed = true;
                cx.notify();
                return;
            };
            (Arc::new(code), Some(fp))
        } else if let Some(code) = self.prefs.pgp.code.take() {
            (code, None)
        } else {
            return;
        };
        let folder = folder.to_owned();
        self.prefs.busy = true;
        cx.notify();
        let job = cx
            .background_executor()
            .spawn(async move { provision(&folder, &code, expected.as_deref()).is_ok() });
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
            let local = provider.read_public()?.ok_or(io::ErrorKind::NotFound)?;
            if local.account != owner || !matches!(local.state, State::Active { .. }) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            contacts::set(
                &provider.0,
                &local.primary_fp,
                &contacts::parse(&text)?,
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
            && panel.code.is_none()
            && panel.restore.is_none()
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
            return;
        }
        if self.prefs.busy {
            group.row(cx, L::t("prefs.working"), String::new(), 0., true);
            return;
        }
        if let Some(fields) = &panel.restore {
            group.row(cx, L::t("pgp.restore"), L::t("pgp.restoreHint"), 0., true);
            for (field, label) in fields.iter().zip(["pgp.fingerprint", "pgp.password"]) {
                let y = group.row(cx, L::t(label), String::new(), 320., true);
                group.child(at(202., y - 16., 320., 32.).child(field.clone()));
            }
            let y = group.row(cx, L::t("pgp.file"), String::new(), 258., true);
            group.child(click(
                button(264., y - 15., 96., 30., L::t("pgp.cancel"), false),
                1874,
                cx,
                |ui, _, cx| {
                    ui.prefs.pgp.restore = None;
                    cx.notify();
                },
            ));
            group.child(click(
                button(370., y - 15., 152., 30., L::t("pgp.choose"), true),
                1875,
                cx,
                |_, w, cx| {
                    pick_path(
                        w,
                        cx,
                        rfd::AsyncFileDialog::new().add_filter("OpenPGP", &["pgp"]),
                        false,
                        |ui, path, cx| ui.create_pgp(path, cx),
                    );
                },
            ));
        } else if let Some(code) = &panel.code {
            let text = code
                .reveal()
                .as_bytes()
                .chunks(8)
                .map(|s| std::str::from_utf8(s).unwrap())
                .collect::<Vec<_>>()
                .join(" ");
            group.row(cx, L::t("pgp.code"), text, 0., true);
            let y = group.row(cx, L::t("pgp.backup"), L::t("pgp.backupHint"), 144., true);
            group.child(click(
                button(378., y - 15., 144., 30., L::t("pgp.save"), true),
                1871,
                cx,
                |_, w, cx| {
                    pick_path(w, cx, rfd::AsyncFileDialog::new(), true, |ui, path, cx| {
                        ui.create_pgp(path, cx)
                    });
                },
            ));
            let y = group.row(cx, L::t("pgp.discard"), String::new(), 110., true);
            group.child(click(
                button(412., y - 15., 110., 30., L::t("pgp.cancel"), false),
                1872,
                cx,
                |ui, _, cx| {
                    ui.prefs.pgp.code = None;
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
                    ui.prefs.pgp.code = Some(Arc::new(RecoveryCode::generate()));
                    cx.notify();
                },
            ));
            let y = group.row(cx, L::t("pgp.file"), L::t("pgp.restoreHint"), 122., true);
            group.child(click(
                button(400., y - 15., 122., 30., L::t("pgp.restore"), true),
                1873,
                cx,
                |ui, _, cx| {
                    ui.prefs.pgp.failed = false;
                    ui.prefs.pgp.restore = Some([
                        input::Edit::make(cx, String::new(), false),
                        input::Edit::make(cx, String::new(), true),
                    ]);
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

#[::core::prelude::v1::test]
fn backup_never_overwrites_an_existing_file() {
    let dir = tempfile::tempdir().unwrap();
    save_backup(dir.path(), b"first").unwrap();
    assert!(save_backup(dir.path(), b"second").is_err());
    assert_eq!(
        fs::read(dir.path().join("nekodrop-recovery.pgp")).unwrap(),
        b"first"
    );
}
