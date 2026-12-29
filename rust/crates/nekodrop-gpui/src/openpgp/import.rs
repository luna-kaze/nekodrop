// SPDX-License-Identifier: GPL-2.0-only
//! External identities install only a TPM authentication credential.
use super::*;
use nekodrop_openpgp_account::{external, fingerprint::Fingerprint};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone)]
pub(super) struct Form {
    certificate: Option<PathBuf>,
    secret: Option<PathBuf>,
    owner: Entity<input::Edit>,
    device: Entity<input::Edit>,
    password: Entity<input::Edit>,
}

fn invalid(_: impl std::fmt::Debug) -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn read(path: &Path, max: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)?;
    if !(1..=max).contains(&bytes.len()) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

pub(super) fn status(root: &Path) -> io::Result<(String, State)> {
    external::require_external_only(root)?;
    let owner = read(&root.join("external.owner"), 20)?;
    let device = read(&root.join("external.device"), 20)?;
    let cert = read(&root.join("public.pgp"), 65536)?;
    let p = external::inspect_v4(&cert, Some(&owner), &device).map_err(invalid)?;
    let state = if profile::locally_revoked_raw(root, &owner, &device) {
        State::Revoked
    } else {
        let blob = read(&root.join("external.sealed"), 16384)?;
        external::open_imported_signer(&p, &blob).map_err(invalid)?;
        State::Active { until: p.until }
    };
    Ok((p.primary.to_string(), state))
}

fn install(
    certificate: &Path,
    secret: &Path,
    owner: [u8; 20],
    device: [u8; 20],
    password: &str,
) -> io::Result<()> {
    let target = OpenPgpProvider::enabled()?.0;
    if target.try_exists()? {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    let cert = read(certificate, 65536)?;
    let sealed = {
        let export = Zeroizing::new(read(secret, 65536)?);
        let (_, key) = external::import_v4_export(&cert, &export, &owner, &device, password)
            .map_err(invalid)?;
        key.seal()?
    };
    let staging = tempfile::tempdir_in(target.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
    for (name, bytes) in [
        ("public.pgp", cert.as_slice()),
        ("external.owner", &owner),
        ("external.device", &device),
        ("external.sealed", &sealed),
    ] {
        let path = staging.path().join(name);
        let mut file = fs::File::create_new(&path)?;
        nekodrop_core::identity::lock_to_current_user(&path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    status(staging.path())?;
    if OpenPgpProvider::enabled()?.0 != target {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    fs::rename(staging.path(), target)
}

impl Form {
    pub(super) fn clear(&self, cx: &mut Context<Ui>) {
        self.password.update(cx, |edit, cx| {
            edit.text.zeroize();
            edit.init(cx, String::new());
            edit.secret = true;
            cx.notify();
        });
    }

    fn new(cx: &mut Context<Ui>) -> Self {
        Self {
            certificate: None,
            secret: None,
            owner: input::Edit::make(cx, String::new(), false),
            device: input::Edit::make(cx, String::new(), false),
            password: input::Edit::make(cx, String::new(), true),
        }
    }
}

impl Ui {
    fn install_external(&mut self, cx: &mut Context<Self>) {
        if self.demo || self.prefs.busy {
            return;
        }
        let Some(form) = self.prefs.pgp.external_form.as_ref() else {
            return;
        };
        let (Some(cert), Some(secret)) = (form.certificate.clone(), form.secret.clone()) else {
            return;
        };
        let (Ok(Fingerprint::V4(owner)), Ok(Fingerprint::V4(device))) = (
            form.owner.read(cx).text.parse::<Fingerprint>(),
            form.device.read(cx).text.parse::<Fingerprint>(),
        ) else {
            self.prefs.pgp.failed = true;
            cx.notify();
            return;
        };
        let password = form.password.update(cx, |edit, cx| {
            let value = Zeroizing::new(std::mem::take(&mut edit.text));
            edit.init(cx, String::new());
            edit.secret = true;
            cx.notify();
            value
        });
        self.prefs.busy = true;
        self.prefs.pgp.failed = false;
        cx.notify();
        let job = cx
            .background_executor()
            .spawn(async move { install(&cert, &secret, owner, device, &password).is_ok() });
        cx.spawn(async move |weak, cx| {
            let ok = job.await;
            let _ = weak.update(cx, |ui, cx| {
                ui.prefs.busy = false;
                ui.prefs.pgp.failed = !ok;
                if ok {
                    ui.prefs.pgp.external_form = None;
                    if let Some(live) = &ui.live {
                        live.send(crate::live::Action::OpenPgpChanged);
                    }
                    ui.refresh_pgp(cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn external_import_rows(
        &self,
        group: &mut forms::Group,
        cx: &mut Context<Self>,
    ) -> bool {
        let Some(form) = &self.prefs.pgp.external_form else {
            let y = group.row(cx, L::t("pgp.external"), String::new(), 122., true);
            group.child(click(
                button(400., y - 15., 122., 30., L::t("pgp.externalImport"), false),
                1886,
                cx,
                |ui, _, cx| {
                    if !ui.demo && !ui.prefs.busy {
                        ui.prefs.pgp.failed = false;
                        ui.prefs.pgp.external_form = Some(Form::new(cx));
                        cx.notify();
                    }
                },
            ));
            return false;
        };
        group.row(cx, L::t("pgp.external"), L::t("pgp.externalHint"), 0., true);
        for (is_secret, label, path, id) in [
            (false, "pgp.externalPublic", &form.certificate, 1887),
            (true, "pgp.externalSecret", &form.secret, 1888),
        ] {
            let selected = path
                .as_deref()
                .and_then(Path::file_name)
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let y = group.row(cx, L::t(label), selected, 122., true);
            let form_id = form.owner.clone();
            group.child(click(
                button(400., y - 15., 122., 30., L::t("pgp.choose"), false),
                id,
                cx,
                move |_, w, cx| {
                    let form_id = form_id.clone();
                    pick_path(
                        w,
                        cx,
                        rfd::AsyncFileDialog::new(),
                        false,
                        move |ui, path, cx| {
                            if let Some(form) = ui
                                .prefs
                                .pgp
                                .external_form
                                .as_mut()
                                .filter(|f| f.owner == form_id)
                            {
                                *if is_secret {
                                    &mut form.secret
                                } else {
                                    &mut form.certificate
                                } = Some(path.to_owned());
                                cx.notify();
                            }
                        },
                    );
                },
            ));
        }
        for (label, field) in [
            ("pgp.fingerprint", &form.owner),
            ("pgp.externalDevice", &form.device),
            ("pgp.externalPassword", &form.password),
        ] {
            let y = group.row(cx, L::t(label), String::new(), 294., true);
            group.child(at(228., y - 16., 294., 32.).child(field.clone()));
        }
        let y = group.row(cx, String::new(), String::new(), 245., true);
        group.child(click(
            button(277., y - 15., 115., 30., L::t("pgp.cancel"), false),
            1889,
            cx,
            |ui, _, cx| {
                if let Some(form) = ui.prefs.pgp.external_form.take() {
                    form.clear(cx);
                }
                ui.prefs.pgp.failed = false;
                cx.notify();
            },
        ));
        group.child(click(
            button(400., y - 15., 122., 30., L::t("pgp.externalImport"), true),
            1890,
            cx,
            |ui, _, cx| ui.install_external(cx),
        ));
        true
    }
}
