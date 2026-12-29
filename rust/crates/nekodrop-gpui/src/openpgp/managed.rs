// SPDX-License-Identifier: GPL-2.0-only
//! GPUI file operations for the new TPM managed-account model.
use super::*;
use nekodrop_openpgp_account::{
    contacts,
    fingerprint::Fingerprint,
    managed::{self as account_managed, PasswordProof},
};
use std::time::{SystemTime, UNIX_EPOCH};

const PUBLIC: &str = "public.pgp";
const PRIMARY_TPM: &str = "primary.tpm";
const PRIMARY_FPR: &str = "primary.fpr";
const DEVICE_TPM: &str = "device.tpm";
const DEVICE_FPR: &str = "device.fpr";
const PASSWORD: &str = "password";

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

pub(super) fn read_file(path: &Path, max: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > max {
        return Err(invalid());
    }
    Ok(bytes)
}

fn write_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use nekodrop_core::identity::lock_to_current_user;
    let mut file = fs::File::create(path)?;
    lock_to_current_user(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn now() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

pub(super) struct ManagedStatus {
    pub primary: String,
    pub device: String,
    pub until: u32,
    pub is_main: bool,
}

/// Return None when no account files exist; errors when files are corrupt or
/// the local device binding is no longer valid.
pub(super) fn status(root: &Path) -> io::Result<Option<ManagedStatus>> {
    let public_path = root.join(PUBLIC);
    if !public_path.try_exists()? {
        return if root.try_exists()? {
            Err(invalid())
        } else {
            Ok(None)
        };
    }
    let cert = read_file(&public_path, 64 * 1024)?;
    let primary_fp = contacts::certificate_primary(&cert).map_err(|_| invalid())?;
    let device_fp: Fingerprint = String::from_utf8(read_file(&root.join(DEVICE_FPR), 64)?)
        .map_err(|_| invalid())?
        .trim()
        .parse()
        .map_err(|_| invalid())?;
    let authorized =
        contacts::validate_certificate_device(&cert, &device_fp, now()).map_err(|_| invalid())?;
    let is_main = root.join(PRIMARY_TPM).is_file()
        && root.join(PRIMARY_FPR).is_file()
        && root.join(PASSWORD).is_file();
    Ok(Some(ManagedStatus {
        primary: primary_fp.to_string(),
        device: device_fp.to_string(),
        until: authorized.until,
        is_main,
    }))
}

pub(super) fn is_main(root: &Path) -> io::Result<bool> {
    Ok(root.join(PRIMARY_TPM).is_file()
        && root.join(PRIMARY_FPR).is_file()
        && root.join(PASSWORD).is_file())
}

fn ensure_dir(root: &Path) -> io::Result<()> {
    fs::create_dir_all(root)
}

pub(super) fn create(root: &Path, password: &str, backup: Option<&Path>) -> io::Result<()> {
    if root.try_exists()? {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    let account = account_managed::create_main(password, backup.is_some())
        .map_err(|_| io::Error::other("account creation"))?;
    let staging = tempfile::tempdir_in(root.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
    let write = |name: &str, bytes: &[u8]| -> io::Result<()> {
        let path = staging.path().join(name);
        let mut file = fs::File::create_new(&path)?;
        nekodrop_core::identity::lock_to_current_user(&path)?;
        file.write_all(bytes)?;
        file.sync_all()
    };
    write(PUBLIC, &account.certificate)?;
    write(PRIMARY_TPM, &account.primary_sealed)?;
    write(
        PRIMARY_FPR,
        account.primary_fingerprint.to_string().as_bytes(),
    )?;
    write(DEVICE_TPM, &account.device_sealed)?;
    write(
        DEVICE_FPR,
        account.device_fingerprint.to_string().as_bytes(),
    )?;
    write(PASSWORD, &account.password_proof.encode())?;
    if let (Some(path), Some(bytes)) = (backup, account.backup.as_ref()) {
        let mut file =
            tempfile::NamedTempFile::new_in(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
        file.write_all(bytes)?;
        file.as_file().sync_all()?;
        file.persist_noclobber(path).map_err(|e| e.error)?;
    }
    if OpenPgpProvider::enabled()?.0 != root {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    fs::rename(staging.path(), root)
}

pub(super) fn import_backup(root: &Path, file: &Path, password: &str) -> io::Result<()> {
    let backup = read_file(file, 64 * 1024)?;
    let restored = account_managed::import_backup(&backup, password)
        .map_err(|_| io::Error::other("backup import"))?;
    // A backup import replaces local device/admin material; keep contacts and
    // settings outside openpgp-v1.
    ensure_dir(root)?;
    write_file(&root.join(PUBLIC), &restored.certificate)?;
    write_file(&root.join(PRIMARY_TPM), &restored.primary_sealed)?;
    write_file(
        &root.join(PRIMARY_FPR),
        restored.primary_fingerprint.to_string().as_bytes(),
    )?;
    write_file(&root.join(DEVICE_TPM), &restored.device_sealed)?;
    write_file(
        &root.join(DEVICE_FPR),
        restored.device_fingerprint.to_string().as_bytes(),
    )?;
    write_file(&root.join(PASSWORD), &restored.password_proof.encode())?;
    Ok(())
}

pub(super) fn export_device(
    root: &Path,
    admin_password: &str,
    device_password: &str,
) -> io::Result<(PathBuf, Vec<u8>, String)> {
    let cert = read_file(&root.join(PUBLIC), 64 * 1024)?;
    let primary = read_file(&root.join(PRIMARY_TPM), 16 * 1024)?;
    let proof_bytes = read_file(&root.join(PASSWORD), 128)?;
    let proof = PasswordProof::decode(&proof_bytes).map_err(|_| invalid())?;
    let exported = account_managed::export_new_device(
        &cert,
        &primary,
        &proof,
        admin_password,
        device_password,
    )
    .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "admin password"))?;
    write_file(&root.join(PUBLIC), &exported.updated_certificate)?;
    let dir = root.join("device-exports");
    fs::create_dir_all(&dir)?;
    let path = dir.join(format!(
        "nekodrop-device-{}.pgpkey",
        exported.device_fingerprint
    ));
    write_file(&path, &exported.export)?;
    Ok((
        path,
        exported.export,
        exported.device_fingerprint.to_string(),
    ))
}

pub(super) fn import_device(root: &Path, file: &Path, device_password: &str) -> io::Result<()> {
    let export = read_file(file, 64 * 1024)?;
    let imported = account_managed::import_device(&export, device_password)
        .map_err(|_| io::Error::other("device import"))?;
    if root.try_exists()? {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    ensure_dir(root)?;
    write_file(&root.join(PUBLIC), &imported.certificate)?;
    write_file(&root.join(DEVICE_TPM), &imported.device_sealed)?;
    write_file(
        &root.join(DEVICE_FPR),
        imported.device_fingerprint.to_string().as_bytes(),
    )?;
    Ok(())
}

pub(super) fn export_public_key(root: &Path) -> io::Result<PathBuf> {
    let cert = read_file(&root.join(PUBLIC), 64 * 1024)?;
    let primary = contacts::certificate_primary(&cert).map_err(|_| invalid())?;
    let dir = root.join("device-exports");
    fs::create_dir_all(&dir)?;
    let path = dir.join(format!("nekodrop-public-{primary}.pgp"));
    write_file(&path, &cert)?;
    Ok(path)
}

pub(super) fn delete_local(root: &Path) -> io::Result<()> {
    match fs::remove_dir_all(root) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// List contacts for the GPUI contact management panel.
pub(super) fn contacts(root: &Path) -> Vec<contacts::Contact> {
    contacts::list_contacts(root).unwrap_or_default()
}
