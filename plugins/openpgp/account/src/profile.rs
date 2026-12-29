// SPDX-License-Identifier: GPL-2.0-only
//! Public, managed profile. No admin unlock or signing is required to read it.
use crate::{
    admin::{AdminKey, AdminVault},
    device::{sign_update, Change},
    history::{DeviceHistory, State},
    Enrollment, Error,
};
use pgp::{
    composed::{Deserializable, SignedPublicKey, SignedPublicSubKey},
    packet::PublicSubkey,
    ser::Serialize,
    types::{KeyDetails, Timestamp},
};

pub struct Profile {
    pub account: String,
    pub device: String,
    pub state: State,
    pub primary_fp: [u8; 32],
    pub device_fp: [u8; 32],
    pub created: u32,
    pub spki: Vec<u8>,
}

pub fn inspect(bytes: &[u8]) -> Result<Profile, Error> {
    if bytes.is_empty() || bytes.len() > 65536 {
        return Err(Error::InvalidMaterial);
    }
    let cert = SignedPublicKey::from_bytes(bytes).map_err(|_| Error::InvalidMaterial)?;
    if cert.to_bytes().map_err(|_| Error::Encoding)? != bytes
        || !cert.details.revocation_signatures.is_empty()
    {
        return Err(Error::InvalidMaterial);
    }
    cert.verify_bindings().map_err(|_| Error::InvalidMaterial)?;
    let [device] = cert.public_subkeys.as_slice() else {
        return Err(Error::InvalidMaterial);
    };
    let now = Timestamp::now();
    let mut history =
        DeviceHistory::new(&cert.primary_key, &device.key).map_err(|_| Error::InvalidMaterial)?;
    for signature in &device.signatures {
        history
            .apply(signature, now)
            .map_err(|_| Error::InvalidMaterial)?;
    }
    use pgp::types::{EcdsaPublicParams, PublicParams};
    let spki = match device.key.public_params() {
        PublicParams::Ed25519(params) => {
            let mut der = vec![0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 0x21, 0];
            der.extend_from_slice(params.key.as_bytes());
            der
        }
        PublicParams::ECDSA(EcdsaPublicParams::P256 { key }) => {
            use p256::pkcs8::EncodePublicKey;
            key.to_public_key_der()
                .map_err(|_| Error::InvalidMaterial)?
                .as_bytes()
                .to_vec()
        }
        _ => return Err(Error::InvalidMaterial),
    };
    Ok(Profile {
        primary_fp: cert
            .primary_key
            .fingerprint()
            .as_bytes()
            .try_into()
            .map_err(|_| Error::InvalidMaterial)?,
        device_fp: device
            .key
            .fingerprint()
            .as_bytes()
            .try_into()
            .map_err(|_| Error::InvalidMaterial)?,
        created: device.key.created_at().as_secs(),
        spki,
        account: cert.primary_key.fingerprint().to_string(),
        device: device.key.fingerprint().to_string(),
        state: history.state(now),
    })
}

/// Load a local signer only after checking the signed binding and its original timestamp.
#[cfg(windows)]
pub fn open_device(
    bytes: &[u8],
    id: &[u8],
    created: u32,
) -> std::io::Result<std::sync::Arc<dyn rustls_cng::rustls::sign::SigningKey>> {
    use std::io::ErrorKind::InvalidData;
    let checked = inspect(bytes).map_err(|_| InvalidData)?;
    if !matches!(checked.state, State::Active { .. }) || created != checked.created {
        return Err(InvalidData.into());
    }
    let cert = SignedPublicKey::from_bytes(bytes).map_err(|_| InvalidData)?;
    let reference = crate::windows::Reference {
        id: nekodrop_appleid_tpm::KeyId::parse(id).ok_or(InvalidData)?,
        created: Timestamp::from_secs(created),
    };
    reference.open(&cert.public_subkeys[0].key)
}

/// Only for the first local device during primary creation. Remote joins must
/// separately verify possession and obtain approval of the exact fingerprint.
#[cfg(windows)]
pub fn bind_local(
    enrollment: &Enrollment,
    vault: &AdminVault,
    admin: &AdminKey,
    pending: &crate::windows::Pending,
) -> Result<Vec<u8>, Error> {
    bind(enrollment, vault, admin, pending.public_key())
}

#[cfg(any(windows, test))]
pub(crate) fn bind(
    enrollment: &Enrollment,
    vault: &AdminVault,
    admin: &AdminKey,
    device: &PublicSubkey,
) -> Result<Vec<u8>, Error> {
    let mut cert = SignedPublicKey::from_bytes(&enrollment.certificate[..])
        .map_err(|_| Error::InvalidMaterial)?;
    let fingerprint = device.fingerprint().to_string();
    let until = Timestamp::now()
        .as_secs()
        .checked_add(365 * 86400)
        .ok_or(Error::InvalidMaterial)?;
    let sig = sign_update(
        vault,
        &enrollment.fingerprint,
        admin,
        device,
        &fingerprint,
        Change::AuthorizeUntil(until),
    )?;
    cert.public_subkeys
        .push(SignedPublicSubKey::new(device.clone(), vec![sig]));
    let bytes = cert.to_bytes().map_err(|_| Error::Encoding)?;
    let checked = inspect(&bytes)?;
    if checked.account != enrollment.fingerprint
        || checked.device != fingerprint
        || checked.state != (State::Active { until })
    {
        return Err(Error::InvalidMaterial);
    }
    Ok(bytes)
}

/// Revoke the exact previously enrolled device approved by the administrator.
/// The portable output contains public material only.
pub fn revoke(
    bytes: &[u8],
    owner: &[u8; 32],
    approved: &[u8; 32],
    vault: &AdminVault,
    admin: &AdminKey,
) -> Result<Vec<u8>, Error> {
    let p = inspect(bytes)?;
    if p.primary_fp != *owner
        || p.device_fp != *approved
        || !matches!(p.state, State::Active { .. } | State::Expired)
    {
        return Err(Error::InvalidMaterial);
    }
    let mut cert = SignedPublicKey::from_bytes(bytes).map_err(|_| Error::InvalidMaterial)?;
    let device = &mut cert.public_subkeys[0];
    let sig = sign_update(
        vault,
        &p.account,
        admin,
        &device.key,
        &p.device,
        Change::Revoke,
    )?;
    device.signatures.push(sig);
    let update = cert.to_bytes().map_err(|_| Error::Encoding)?;
    if inspect(&update)?.state != State::Revoked {
        return Err(Error::InvalidMaterial);
    }
    Ok(update)
}

fn revoked_path(root: &std::path::Path, account: &[u8], device: &[u8]) -> std::path::PathBuf {
    root.join("revoked-v1")
        .join(hex::encode(account))
        .join(hex::encode(device))
}

/// Absence is not evidence of freshness. Read errors must not grant access.
pub fn locally_revoked(root: &std::path::Path, account: &[u8; 32], device: &[u8; 32]) -> bool {
    locally_revoked_raw(root, account, device)
}

/// Version-agnostic revocation lookup for managed v6 and external v4 identities.
pub fn locally_revoked_raw(root: &std::path::Path, account: &[u8], device: &[u8]) -> bool {
    if account.is_empty() || device.is_empty() {
        return true;
    }
    revoked_path(root, account, device)
        .try_exists()
        .unwrap_or(true)
}

/// Persist an already-verified revocation record under raw fingerprint bytes.
pub fn store_revocation_raw(
    root: &std::path::Path,
    account: &[u8],
    device: &[u8],
    bytes: &[u8],
) -> std::io::Result<()> {
    use std::io::{ErrorKind, Write};
    if account.is_empty() || device.is_empty() || bytes.is_empty() || bytes.len() > 65536 {
        return Err(ErrorKind::InvalidData.into());
    }
    let path = revoked_path(root, account, device);
    std::fs::create_dir_all(path.parent().unwrap())?;
    match std::fs::File::create_new(&path) {
        Ok(mut file) => {
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    Ok(())
}

/// Merge a signed offline update monotonically. An older active certificate
/// cannot undo a stored revocation, even when presented on a new TLS session.
pub fn import_revocation(root: &std::path::Path, bytes: &[u8]) -> std::io::Result<Profile> {
    use std::io::ErrorKind;
    let p = inspect(bytes).map_err(|_| ErrorKind::InvalidData)?;
    if p.state != State::Revoked {
        return Err(ErrorKind::InvalidData.into());
    }
    store_revocation(root, &p, bytes)?;
    Ok(p)
}

fn store_revocation(root: &std::path::Path, p: &Profile, bytes: &[u8]) -> std::io::Result<()> {
    store_revocation_raw(root, &p.primary_fp, &p.device_fp, bytes)
}

pub const SYNC_LIMIT: usize = 8;

/// Import only signed revocations under the already authenticated local primary.
/// No deletion, replacement or freshness assertion is supported.
pub fn merge_revocations(
    root: &std::path::Path,
    owner: &[u8; 32],
    updates: &[Vec<u8>],
) -> std::io::Result<()> {
    use std::io::ErrorKind::InvalidData;
    if updates.len() > SYNC_LIMIT {
        return Err(InvalidData.into());
    }
    let mut checked = Vec::new();
    for bytes in updates {
        let p = inspect(bytes).map_err(|_| InvalidData)?;
        if p.primary_fp != *owner || p.state != State::Revoked {
            return Err(InvalidData.into());
        }
        checked.push(p);
    }
    for (p, bytes) in checked.iter().zip(updates) {
        store_revocation(root, p, bytes)?;
    }
    Ok(())
}

/// Rotate the start of bounded batches so later entries aren't permanently omitted.
pub fn revocation_batch(root: &std::path::Path, owner: &[u8; 32]) -> std::io::Result<Vec<Vec<u8>>> {
    use std::io::{ErrorKind, Read};
    let dir = root.join("revoked-v1").join(hex::encode(owner));
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut files = Vec::new();
    for entry in entries.take(4097) {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            files.push(entry);
        }
    }
    if files.len() > 4096 {
        return Err(ErrorKind::InvalidData.into());
    }
    if files.len() > SYNC_LIMIT {
        let start = rand::random::<u32>() as usize % files.len();
        files.rotate_left(start);
    }
    let mut batch = Vec::new();
    for entry in files.into_iter().take(SYNC_LIMIT) {
        let mut bytes = Vec::new();
        std::fs::File::open(entry.path())?
            .take(65537)
            .read_to_end(&mut bytes)?;
        let p = inspect(&bytes).map_err(|_| ErrorKind::InvalidData)?;
        if p.primary_fp != *owner
            || p.state != State::Revoked
            || entry.path() != revoked_path(root, owner, &p.device_fp)
        {
            return Err(ErrorKind::InvalidData.into());
        }
        batch.push(bytes);
    }
    Ok(batch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgp::{
        composed::{KeyType, SubkeyParamsBuilder},
        types::KeyVersion,
    };
    #[test]
    fn status_needs_only_the_public_certificate() {
        let admin = AdminKey::generate();
        let (account, vault) =
            crate::admin::create_primary(&crate::RecoveryCode::generate(), &admin).unwrap();
        let other = crate::primary()
            .subkey(
                SubkeyParamsBuilder::default()
                    .version(KeyVersion::V6)
                    .key_type(KeyType::Ed25519)
                    .can_authenticate(true)
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap()
            .generate(&mut rand::rng())
            .unwrap();
        let device = other.secret_subkeys[0].signed_public_key().key;
        assert!(inspect(&account.certificate).is_err());
        let mut bytes = bind(&account, &vault, &admin, &device).unwrap();
        let p = inspect(&bytes).unwrap();
        assert!(revoke(&bytes, &p.primary_fp, &[0; 32], &vault, &admin).is_err());
        let update = revoke(&bytes, &p.primary_fp, &p.device_fp, &vault, &admin).unwrap();
        let dir = std::env::temp_dir().join(format!("oti-revocation-{}", rand::random::<u64>()));
        let mut damaged = update.clone();
        *damaged.last_mut().unwrap() ^= 1;
        assert!(import_revocation(&dir, &damaged).is_err());
        assert!(!locally_revoked(&dir, &p.primary_fp, &p.device_fp));
        import_revocation(&dir, &update).unwrap();
        import_revocation(&dir, &update).unwrap();
        assert!(import_revocation(&dir, &bytes).is_err());
        assert!(locally_revoked(&dir, &p.primary_fp, &p.device_fp));
        let other = dir.join("other");
        let batch = revocation_batch(&dir, &p.primary_fp).unwrap();
        assert_eq!(batch.len(), 1);
        assert!(merge_revocations(&other, &[0; 32], &batch).is_err());
        assert!(
            merge_revocations(&other, &p.primary_fp, &[update.clone(), bytes.clone()]).is_err()
        );
        assert!(!locally_revoked(&other, &p.primary_fp, &p.device_fp));
        merge_revocations(&other, &p.primary_fp, &batch).unwrap();
        merge_revocations(&other, &p.primary_fp, &[]).unwrap();
        assert!(locally_revoked(&other, &p.primary_fp, &p.device_fp));
        assert!(!locally_revoked(&dir, &p.primary_fp, &[1; 32]));
        std::fs::remove_dir_all(dir).unwrap();
        drop((vault, admin));
        assert_eq!(inspect(&bytes).unwrap().account, account.fingerprint);
        bytes.push(0);
        assert!(inspect(&bytes).is_err());
    }
}
