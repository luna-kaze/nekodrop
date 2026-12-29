// SPDX-License-Identifier: GPL-2.0-only
//! Offline pairing. The invitation and provisional key never leave this process.
use super::*;
use nekodrop_openpgp_account::{
    contacts,
    enrollment::{Invitation, Reviewed},
    windows::Pending,
};
use std::sync::Mutex;

#[derive(Clone, Default)]
pub(super) struct Flow {
    step: Option<Arc<Mutex<Option<Step>>>>,
    owner: Option<Entity<input::Edit>>,
}
enum Step {
    Invited(Invitation),
    Review(Reviewed),
    Waiting(Pending, [u8; 32]),
}
#[derive(Clone, Copy)]
enum Action {
    Invite,
    Reply,
    Verify,
    Approve,
    Install,
}
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn read(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() as u64 > limit {
        return Err(invalid());
    }
    Ok(bytes)
}
fn export(folder: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(folder)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(folder.join(name))
        .map_err(|e| e.error)?;
    Ok(())
}
#[::core::prelude::v1::test]
fn pairing_files_are_bounded_and_never_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("invite.oti");
    let bytes = Invitation::new([7; 32]).encode();
    export(dir.path(), "invite.oti", &bytes).unwrap();
    assert!(export(dir.path(), "invite.oti", b"replacement").is_err());
    assert_eq!(read(&path, 128).unwrap(), bytes);
    assert!(read(&path, 16).is_err());
    fs::write(&path, []).unwrap();
    assert!(read(&path, 128).is_err());
}

fn run(
    action: Action,
    step: Option<Step>,
    path: PathBuf,
    fingerprint: String,
) -> io::Result<Option<Step>> {
    let provider = OpenPgpProvider::enabled()?;
    let root = &provider.0;
    match (action, step) {
        (Action::Invite, None) => {
            if provider.is_external()? {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let local = provider.read_public()?.ok_or_else(invalid)?;
            if local.account != fingerprint
                || !matches!(local.state, State::Active { .. })
                || !root.join("primary.ref").is_file()
                || !root.join("primary.created").is_file()
            {
                return Err(invalid());
            }
            let invite = Invitation::new(local.primary_fp);
            export(&path, "invite.oti", &invite.encode())?;
            Ok(Some(Step::Invited(invite)))
        }
        (Action::Reply, None) if !root.try_exists()? => {
            let owner = contacts::parse(&fingerprint)?;
            let invitation = read(&path, 128)?;
            let pending = Pending::begin()?;
            let response = pending
                .enrollment_response(&invitation, &owner)
                .map_err(|_| invalid())?;
            export(path.parent().ok_or_else(invalid)?, "reply.oti", &response)?;
            Ok(Some(Step::Waiting(pending, owner)))
        }
        (Action::Verify, Some(Step::Invited(invite))) => {
            let reviewed = invite.verify(&read(&path, 512)?).map_err(|_| invalid())?;
            Ok(Some(Step::Review(reviewed)))
        }
        (Action::Approve, Some(Step::Review(review))) if review.device() == fingerprint => {
            let local = read_device(&root.join("public.pgp"))?;
            if local.target.primary_fp != review.owner() {
                return Err(invalid());
            }
            let signer = primary_signer(&provider)?;
            let signed = review
                .approve_with_signer(&local.bytes, &fingerprint, &signer, root)
                .map_err(|_| invalid())?;
            export(&path, &format!("device-{fingerprint}.pgp"), &signed)?;
            Ok(None)
        }
        (Action::Install, Some(Step::Waiting(pending, owner))) if !root.try_exists()? => {
            let bytes = read(&path, 65536)?;
            let staging = tempfile::tempdir_in(root.parent().ok_or_else(invalid)?)?;
            pending.finish_enrollment(&owner, &bytes, root, |reference| {
                let save = |name: &str, data: &[u8]| -> io::Result<()> {
                    let p = staging.path().join(name);
                    let mut file = fs::File::create_new(&p)?;
                    nekodrop_core::identity::lock_to_current_user(&p)?;
                    file.write_all(data)?;
                    file.sync_all()
                };
                save("public.pgp", &bytes)?;
                save("device.ref", reference.id.as_str().as_bytes())?;
                save("device.created", &reference.created.as_secs().to_be_bytes())?;
                save("needs-history-sync", b"1")?;
                if OpenPgpProvider::enabled()?.0 != *root {
                    return Err(invalid());
                }
                fs::rename(staging.path(), root)
            })?;
            Ok(None)
        }
        _ => Err(invalid()),
    }
}
impl Ui {
    fn join_step(
        &mut self,
        action: Action,
        path: &Path,
        fingerprint: String,
        cx: &mut Context<Self>,
    ) {
        if self.demo || self.prefs.busy {
            return;
        }
        let panel = &mut self.prefs.pgp;
        let step = panel.join.step.take().and_then(|s| s.lock().ok()?.take());
        panel.join.owner = None;
        panel.failed = false;
        panel.exported = false;
        let path = path.to_owned();
        self.prefs.busy = true;
        cx.notify();
        let job = cx
            .background_executor()
            .spawn(async move { run(action, step, path, fingerprint) });
        cx.spawn(async move |weak, cx| {
            let result = job.await;
            let _ = weak.update(cx, |ui, cx| {
                ui.prefs.busy = false;
                if !ui
                    .options
                    .get(preferences::OPENPGP_OPTION)
                    .copied()
                    .unwrap_or(false)
                {
                    return;
                }
                match result {
                    Ok(Some(step)) => {
                        ui.prefs.pgp.join.step = Some(Arc::new(Mutex::new(Some(step))))
                    }
                    Ok(None) if matches!(action, Action::Install) => {
                        if let Some(live) = &ui.live {
                            live.send(crate::live::Action::OpenPgpChanged);
                        }
                        ui.refresh_pgp(cx);
                    }
                    Ok(None) => ui.prefs.pgp.exported = true,
                    Err(_) => ui.prefs.pgp.failed = true,
                }
                cx.notify();
            });
        })
        .detach();
    }
    pub(super) fn join_rows(
        &self,
        group: &mut forms::Group,
        status: &AccountStatus,
        cx: &mut Context<Self>,
    ) -> bool {
        let panel = &self.prefs.pgp;
        if self.prefs.busy {
            group.row(cx, L::t("prefs.working"), String::new(), 0., true);
            return true;
        }
        let flow = &panel.join;
        let active = flow.step.is_some() || flow.owner.is_some();
        let (action, title, hint, fingerprint, owner_show) = if let Some(state) = &flow.step {
            let guard = state.lock().unwrap_or_else(|e| e.into_inner());
            match guard.as_ref() {
                Some(Step::Invited(_)) => (
                    Action::Verify,
                    "pgp.verifyReply",
                    "pgp.invited",
                    String::new(),
                    None,
                ),
                Some(Step::Review(review)) => (
                    Action::Approve,
                    "pgp.approve",
                    "pgp.compare",
                    review.device(),
                    None,
                ),
                Some(Step::Waiting(pending, owner)) => {
                    let owner: String = owner.iter().map(|b| format!("{b:02X}")).collect();
                    (
                        Action::Install,
                        "pgp.install",
                        "pgp.waiting",
                        pending.enrollment_fingerprint(),
                        Some(owner),
                    )
                }
                None => return true,
            }
        } else if let Some(owner) = &flow.owner {
            let y = group.row(cx, L::t("pgp.fingerprint"), String::new(), 320., true);
            group.child(at(202., y - 16., 320., 32.).child(owner.clone()));
            (
                Action::Reply,
                "pgp.reply",
                "pgp.replyHint",
                String::new(),
                None,
            )
        } else if status.source == "pgp.absent" {
            let y = group.row(cx, L::t("pgp.join"), L::t("pgp.joinHint"), 138., true);
            group.child(click(
                button(384., y - 15., 138., 30., L::t("pgp.join"), false),
                1883,
                cx,
                |ui, _, cx| {
                    ui.prefs.pgp.join.owner = Some(input::Edit::make(cx, String::new(), false));
                    cx.notify();
                },
            ));
            return false;
        } else if panel.primary && status.source == "pgp.bound" {
            (
                Action::Invite,
                "pgp.invite",
                "pgp.inviteHint",
                status.display_account.clone(),
                None,
            )
        } else {
            return false;
        };
        if active {
            let shown = owner_show.unwrap_or_else(|| status.display_account.clone());
            if !shown.is_empty() {
                group.row(cx, L::t("pgp.fingerprint"), shown, 0., true);
            }
        }
        if matches!(action, Action::Install | Action::Approve) {
            group.row(cx, L::t("pgp.device"), fingerprint.clone(), 0., true);
        }
        let y = group.row(cx, L::t(title), L::t(hint), 150., true);
        let state = flow.step.clone();
        let field = flow.owner.clone();
        group.child(click(
            button(372., y - 15., 150., 30., L::t(title), true),
            1884,
            cx,
            move |ui, w, cx| {
                let folder = matches!(action, Action::Invite | Action::Approve);
                let fp = field
                    .as_ref()
                    .map(|f| f.read(cx).text.clone())
                    .unwrap_or_else(|| fingerprint.clone());
                let state = state.clone();
                let revision = ui.prefs.pgp.revision;
                pick_path(
                    w,
                    cx,
                    rfd::AsyncFileDialog::new(),
                    folder,
                    move |ui, path, cx| {
                        let panel = &ui.prefs.pgp;
                        if revision != panel.revision {
                            return;
                        }
                        match (&state, &panel.join.step) {
                            (Some(a), Some(b)) if Arc::ptr_eq(a, b) => (),
                            (None, None) => (),
                            _ => return,
                        }
                        ui.join_step(action, path, fp, cx);
                    },
                );
            },
        ));
        if active {
            let y = group.row(cx, L::t("pgp.cancel"), String::new(), 110., true);
            group.child(click(
                button(412., y - 15., 110., 30., L::t("pgp.cancel"), false),
                1885,
                cx,
                |ui, _, cx| {
                    ui.prefs.pgp.join = Flow::default();
                    cx.notify();
                },
            ));
        }
        active
    }
}
