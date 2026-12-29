// SPDX-License-Identifier: GPL-2.0-only
//! New normal-user account model: optional encrypted primary backup, main
//! device generated `[A]` subkey export/import, and password-gated admin
//! signing. Private scalars are only in memory during create/import/export and
//! are stored in TPM blobs after import.
use crate::{
    contacts::{self, AuthorizedDevice},
    device::{self, Change},
    fingerprint::Fingerprint,
    primary::{self, DigestSign, PrimarySigner},
    Error,
};
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use argon2::Argon2;
use p256::{
    ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey},
    pkcs8::{DecodePublicKey, EncodePublicKey},
};
use pgp::{
    composed::{Deserializable, SignedPublicKey, SignedPublicSubKey},
    crypto::{hash::HashAlgorithm, public_key::PublicKeyAlgorithm},
    packet::{PublicKey, PublicSubkey},
    ser::Serialize,
    types::{EcdsaPublicParams, KeyDetails, KeyVersion, PublicParams, Timestamp},
};
use std::{io, sync::Arc};
use zeroize::{Zeroize, Zeroizing};

const BACKUP_MAGIC: &[u8] = b"NEKODROP-OPENPGP-BACKUP-1\0";
const DEVICE_MAGIC: &[u8] = b"NEKODROP-OPENPGP-DEVICE-1\0";
const PROOF_MAGIC: &[u8] = b"NEKODROP-OPENPGP-PASSWORD-1\0";

const fn bad() -> Error {
    Error::InvalidMaterial
}

fn io_bad() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn random_scalar() -> Result<([u8; 32], Vec<u8>, Vec<u8>), Error> {
    for _ in 0..64 {
        let bytes: [u8; 32] = rand::random();
        let Ok(key) = SigningKey::from_slice(&bytes) else {
            continue;
        };
        let point = key.verifying_key().to_sec1_point(false);
        let spki = key
            .verifying_key()
            .to_public_key_der()
            .map_err(|_| bad())?
            .as_bytes()
            .to_vec();
        let mut scalar = bytes;
        // SigningKey zeroizes on drop; copy the scalar into a Zeroizing buffer.
        let out = Zeroizing::new(scalar).to_vec();
        scalar.zeroize();
        let mut parsed = [0u8; 32];
        parsed.copy_from_slice(&out);
        return Ok((parsed, point.as_bytes().to_vec(), spki));
    }
    Err(Error::Generation)
}

fn software_signer(key: SigningKey) -> DigestSign {
    let key = Arc::new(key);
    Arc::new(move |digest| {
        key.sign_prehash(digest)
            .map(|sig: Signature| sig.to_der().as_bytes().to_vec())
            .map_err(|_| Error::InvalidMaterial)
    })
}

fn encrypt_secret(magic: &[u8], password: &str, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    if password.is_empty()
        || password.len() > 1024
        || plaintext.is_empty()
        || plaintext.len() > 64 * 1024
    {
        return Err(bad());
    }
    let salt: [u8; 16] = rand::random();
    let nonce: [u8; 12] = rand::random();
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::default()
        .hash_password_into(password.as_bytes(), &salt, key.as_mut())
        .map_err(|_| bad())?;
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| bad())?;
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext)
        .map_err(|_| Error::Encoding)?;
    let mut out = Vec::with_capacity(magic.len() + 16 + 12 + 4 + ct.len());
    out.extend_from_slice(magic);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&(ct.len() as u32).to_be_bytes());
    out.extend_from_slice(&ct);
    Ok(out)
}

fn decrypt_secret(magic: &[u8], password: &str, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if password.is_empty() || password.len() > 1024 || bytes.len() > 64 * 1024 {
        return Err(bad());
    }
    let rest = bytes.strip_prefix(magic).ok_or(bad())?;
    if rest.len() < 16 + 12 + 4 {
        return Err(bad());
    }
    let salt: [u8; 16] = rest[..16].try_into().map_err(|_| bad())?;
    let nonce: [u8; 12] = rest[16..28].try_into().map_err(|_| bad())?;
    let len = u32::from_be_bytes(rest[28..32].try_into().map_err(|_| bad())?) as usize;
    if len == 0 || len != rest.len() - 32 {
        return Err(bad());
    }
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::default()
        .hash_password_into(password.as_bytes(), &salt, key.as_mut())
        .map_err(|_| Error::Unlock)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| bad())?;
    let pt = cipher
        .decrypt(Nonce::from_slice(&nonce), &rest[32..])
        .map_err(|_| Error::Unlock)?;
    Ok(Zeroizing::new(pt))
}

fn pack_secret(a: &[u8], b: &[u8]) -> Result<Vec<u8>, Error> {
    if a.len() != 32 || b.is_empty() || b.len() > 60 * 1024 {
        return Err(bad());
    }
    let mut out = Vec::with_capacity(4 + 32 + b.len());
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(a);
    out.extend_from_slice(b);
    Ok(out)
}

fn unpack_secret(bytes: &[u8]) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), Error> {
    if bytes.len() < 36 || bytes.len() > 64 * 1024 {
        return Err(bad());
    }
    let cert_len = u32::from_be_bytes(bytes[..4].try_into().map_err(|_| bad())?) as usize;
    if cert_len == 0 || cert_len != bytes.len() - 36 {
        return Err(bad());
    }
    let mut scalar = Zeroizing::new([0u8; 32]);
    scalar.copy_from_slice(&bytes[4..36]);
    Ok((scalar, bytes[36..].to_vec()))
}

/// Password verifier for local main-device admin signing. It never stores the
/// password, only Argon2id output with a random salt.
#[derive(Clone, Debug)]
pub struct PasswordProof {
    salt: [u8; 16],
    hash: [u8; 32],
}

impl PasswordProof {
    pub fn new(password: &str) -> Result<Self, Error> {
        if password.is_empty() || password.len() > 1024 {
            return Err(bad());
        }
        let salt: [u8; 16] = rand::random();
        let mut hash = [0u8; 32];
        Argon2::default()
            .hash_password_into(password.as_bytes(), &salt, &mut hash)
            .map_err(|_| bad())?;
        Ok(Self { salt, hash })
    }
    pub fn verify(&self, password: &str) -> bool {
        let Ok(mut hash) = [0u8; 32].try_into().map(|_: [u8; 32]| [0u8; 32]) else {
            return false;
        };
        if Argon2::default()
            .hash_password_into(password.as_bytes(), &self.salt, &mut hash)
            .is_err()
        {
            return false;
        }
        // constant-time compare
        self.hash
            .iter()
            .zip(hash.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PROOF_MAGIC.len() + 48);
        out.extend_from_slice(PROOF_MAGIC);
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.hash);
        out
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let rest = bytes.strip_prefix(PROOF_MAGIC).ok_or(bad())?;
        if rest.len() != 48 {
            return Err(bad());
        }
        Ok(Self {
            salt: rest[..16].try_into().map_err(|_| bad())?,
            hash: rest[16..].try_into().map_err(|_| bad())?,
        })
    }
}

fn p256_point_from_certificate(certificate: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let cert = SignedPublicKey::from_bytes(certificate).map_err(|_| bad())?;
    let PublicParams::ECDSA(EcdsaPublicParams::P256 { key }) = cert.primary_key.public_params()
    else {
        return Err(bad());
    };
    let point = key
        .to_public_key_der()
        .map_err(|_| bad())?
        .as_bytes()
        .to_vec();
    // Derive raw point from the p256 public key for ImportedP256 comparison.
    let public = p256::PublicKey::from_public_key_der(&point).map_err(|_| bad())?;
    let sec1 = p256::ecdsa::VerifyingKey::from(&public).to_sec1_point(false);
    Ok((point, sec1.as_bytes().to_vec()))
}

fn tpm_import(
    scalar: &[u8],
    point: &[u8],
) -> Result<nekodrop_appleid_tpm::external_tpm::ImportedP256, Error> {
    nekodrop_appleid_tpm::external_tpm::import_p256(scalar, point).map_err(|_| bad())
}

fn tpm_sealed(
    imported: &nekodrop_appleid_tpm::external_tpm::ImportedP256,
) -> Result<Vec<u8>, Error> {
    imported.seal().map_err(|_| Error::Encoding)
}

fn tpm_open(sealed: &[u8]) -> Result<nekodrop_appleid_tpm::external_tpm::ImportedP256, Error> {
    nekodrop_appleid_tpm::external_tpm::ImportedP256::open(sealed).map_err(|_| bad())
}

fn tpm_digest_signer(imported: nekodrop_appleid_tpm::external_tpm::ImportedP256) -> DigestSign {
    let imported = Arc::new(imported);
    Arc::new(move |digest| {
        nekodrop_appleid_tpm::external_tpm::sign_imported_p256_digest(&imported, digest)
            .map_err(|_| Error::InvalidMaterial)
    })
}

#[cfg(windows)]
fn primary_signer_from_tpm(
    certificate: &[u8],
    sealed_primary: &[u8],
) -> Result<PrimarySigner, Error> {
    let imported = tpm_open(sealed_primary)?;
    let (_, cert_point) = p256_point_from_certificate(certificate)?;
    if !imported.matches_public_point(&cert_point) {
        return Err(bad());
    }
    let sign = tpm_digest_signer(imported);
    primary::signer_for_certificate(certificate, sign)
}

/// Result of creating a new main account; the caller writes these files and
/// optionally the encrypted backup returned when `with_backup` was requested.
#[cfg(windows)]
pub struct CreatedMain {
    pub certificate: Vec<u8>,
    pub primary_fingerprint: Fingerprint,
    pub device_fingerprint: Fingerprint,
    pub primary_sealed: Vec<u8>,
    pub device_sealed: Vec<u8>,
    pub password_proof: PasswordProof,
    pub backup: Option<Vec<u8>>,
}

#[cfg(windows)]
pub fn create_main(password: &str, with_backup: bool) -> Result<CreatedMain, Error> {
    if password.is_empty() || password.len() > 1024 {
        return Err(bad());
    }
    let proof = PasswordProof::new(password)?;
    let (primary_scalar, primary_point, primary_spki) = random_scalar()?;
    let primary_key = SigningKey::from_slice(&primary_scalar).map_err(|_| bad())?;
    let software = software_signer(primary_key);
    let created = Timestamp::now();
    let primary_cert = primary::create_certificate(&primary_spki, created, software)?;
    let primary_fp = contacts::certificate_primary(&primary_cert).map_err(|_| bad())?;
    let imported_primary = tpm_import(&primary_scalar, &primary_point)?;
    let primary_sealed = tpm_sealed(&imported_primary)?;
    let primary_signer = primary_signer_from_tpm(&primary_cert, &primary_sealed)?;
    let (device_scalar, device_point, device_spki) = random_scalar()?;
    let device = device::p256_device(&device_spki, Timestamp::now())?;
    let device_fp = Fingerprint::from_pgp(&device.fingerprint()).ok_or_else(bad)?;
    let imported_device = tpm_import(&device_scalar, &device_point)?;
    let device_sealed = tpm_sealed(&imported_device)?;
    let until = Timestamp::now()
        .as_secs()
        .checked_add(365 * 86400)
        .ok_or_else(bad)?;
    let certificate = primary::add_device(&primary_cert, &device, &primary_signer, until)?;
    let backup = if with_backup {
        let payload = pack_secret(&primary_scalar, &primary_cert)?;
        Some(encrypt_secret(BACKUP_MAGIC, password, &payload)?)
    } else {
        None
    };
    Ok(CreatedMain {
        certificate,
        primary_fingerprint: primary_fp,
        device_fingerprint: device_fp,
        primary_sealed,
        device_sealed,
        password_proof: proof,
        backup,
    })
}

/// Restore a main device from an encrypted primary backup. A fresh local `[A]`
/// subkey is generated because backups intentionally exclude device A keys.
#[cfg(windows)]
pub struct ImportedMain {
    pub certificate: Vec<u8>,
    pub primary_fingerprint: Fingerprint,
    pub device_fingerprint: Fingerprint,
    pub primary_sealed: Vec<u8>,
    pub device_sealed: Vec<u8>,
    pub password_proof: PasswordProof,
}

#[cfg(windows)]
pub fn import_backup(backup: &[u8], password: &str) -> Result<ImportedMain, Error> {
    let plain = decrypt_secret(BACKUP_MAGIC, password, backup)?;
    let (primary_scalar, cert_bytes) = unpack_secret(&plain)?;
    let (_, cert_point) = p256_point_from_certificate(&cert_bytes)?;
    let primary_key = SigningKey::from_slice(primary_scalar.as_ref()).map_err(|_| bad())?;
    let point = primary_key.verifying_key().to_sec1_point(false);
    if point.as_bytes() != cert_point.as_slice() {
        return Err(bad());
    }
    let imported_primary = tpm_import(primary_scalar.as_ref(), point.as_bytes())?;
    let primary_sealed = tpm_sealed(&imported_primary)?;
    let primary_signer = primary_signer_from_tpm(&cert_bytes, &primary_sealed)?;
    let (device_scalar, device_point, device_spki) = random_scalar()?;
    let device = device::p256_device(&device_spki, Timestamp::now())?;
    let device_fp = Fingerprint::from_pgp(&device.fingerprint()).ok_or_else(bad)?;
    let imported_device = tpm_import(&device_scalar, &device_point)?;
    let device_sealed = tpm_sealed(&imported_device)?;
    let until = Timestamp::now()
        .as_secs()
        .checked_add(365 * 86400)
        .ok_or_else(bad)?;
    let certificate = primary::add_device(&cert_bytes, &device, &primary_signer, until)?;
    let primary_fp = contacts::certificate_primary(&certificate).map_err(|_| bad())?;
    Ok(ImportedMain {
        certificate,
        primary_fingerprint: primary_fp,
        device_fingerprint: device_fp,
        primary_sealed,
        device_sealed,
        password_proof: PasswordProof::new(password)?,
    })
}

/// Generate a new device `[A]` key, add its public binding to the account
/// certificate, and export its encrypted private key for the new device.
#[cfg(windows)]
pub struct DeviceExport {
    pub updated_certificate: Vec<u8>,
    pub export: Vec<u8>,
    pub device_fingerprint: Fingerprint,
}

#[cfg(windows)]
pub fn export_new_device(
    certificate: &[u8],
    primary_sealed: &[u8],
    proof: &PasswordProof,
    admin_password: &str,
    device_password: &str,
) -> Result<DeviceExport, Error> {
    if !proof.verify(admin_password) {
        return Err(Error::Unlock);
    }
    if device_password.is_empty() || device_password.len() > 1024 {
        return Err(bad());
    }
    let primary_signer = primary_signer_from_tpm(certificate, primary_sealed)?;
    let (device_scalar, device_point, device_spki) = random_scalar()?;
    let device = device::p256_device(&device_spki, Timestamp::now())?;
    let device_fp = Fingerprint::from_pgp(&device.fingerprint()).ok_or_else(bad)?;
    let until = Timestamp::now()
        .as_secs()
        .checked_add(365 * 86400)
        .ok_or_else(bad)?;
    let updated_certificate = primary::add_device(certificate, &device, &primary_signer, until)?;
    let payload = pack_secret(&device_scalar, &updated_certificate)?;
    let export = encrypt_secret(DEVICE_MAGIC, device_password, &payload)?;
    Ok(DeviceExport {
        updated_certificate,
        export,
        device_fingerprint: device_fp,
    })
}

/// Import a device `[A]` private-key file into this device's TPM.
#[cfg(windows)]
pub struct ImportedDevice {
    pub certificate: Vec<u8>,
    pub primary_fingerprint: Fingerprint,
    pub device_fingerprint: Fingerprint,
    pub device_sealed: Vec<u8>,
}

#[cfg(windows)]
pub fn import_device(export: &[u8], device_password: &str) -> Result<ImportedDevice, Error> {
    let plain = decrypt_secret(DEVICE_MAGIC, device_password, export)?;
    let (device_scalar, certificate) = unpack_secret(&plain)?;
    let key = SigningKey::from_slice(device_scalar.as_ref()).map_err(|_| bad())?;
    let point = key.verifying_key().to_sec1_point(false);
    let spki = key
        .verifying_key()
        .to_public_key_der()
        .map_err(|_| bad())?
        .as_bytes()
        .to_vec();
    let cert = SignedPublicKey::from_bytes(certificate.as_slice()).map_err(|_| bad())?;
    cert.verify_bindings().map_err(|_| bad())?;
    let primary = contacts::certificate_primary(&certificate).map_err(|_| bad())?;
    // Find the subkey matching the exported public point and validate its binding.
    let mut matched = None;
    for sub in &cert.public_subkeys {
        let PublicParams::ECDSA(EcdsaPublicParams::P256 { key: public }) = sub.key.public_params()
        else {
            continue;
        };
        let public_der = public
            .to_public_key_der()
            .map_err(|_| bad())?
            .as_bytes()
            .to_vec();
        if public_der == spki {
            matched = Some(Fingerprint::from_pgp(&sub.key.fingerprint()).ok_or_else(bad)?);
            break;
        }
    }
    let device_fp = matched.ok_or_else(bad)?;
    contacts::validate_certificate_device(&certificate, &device_fp, Timestamp::now().as_secs())
        .map_err(|_| bad())?;
    let imported = tpm_import(device_scalar.as_ref(), point.as_bytes())?;
    let device_sealed = tpm_sealed(&imported)?;
    Ok(ImportedDevice {
        certificate,
        primary_fingerprint: primary,
        device_fingerprint: device_fp,
        device_sealed,
    })
}

/// Build the local TLS/OTI signer from a sealed `ImportedP256` device blob.
#[cfg(windows)]
pub fn open_device_signer(
    certificate: &[u8],
    device_sealed: &[u8],
    device_fp: &Fingerprint,
) -> Result<Arc<dyn rustls_cng::rustls::sign::SigningKey>, Error> {
    let authorized =
        contacts::validate_certificate_device(certificate, device_fp, Timestamp::now().as_secs())
            .map_err(|_| bad())?;
    let imported = tpm_open(device_sealed)?;
    let public =
        p256::ecdsa::VerifyingKey::from_public_key_der(&authorized.spki).map_err(|_| bad())?;
    if !imported.matches_public_point(public.to_sec1_point(false).as_bytes()) {
        return Err(bad());
    }
    let signer =
        nekodrop_appleid_tpm::external_tpm::ImportedP256Signer::new(imported, authorized.spki)
            .map_err(|_| bad())?;
    Ok(Arc::new(signer))
}

/// Open the local admin signer only after verifying the main-device password.
#[cfg(windows)]
pub fn open_admin_signer(
    certificate: &[u8],
    primary_sealed: &[u8],
    proof: &PasswordProof,
    password: &str,
) -> Result<PrimarySigner, Error> {
    if !proof.verify(password) {
        return Err(Error::Unlock);
    }
    primary_signer_from_tpm(certificate, primary_sealed)
}

pub fn metadata(certificate: &[u8]) -> Result<(Fingerprint, Vec<Fingerprint>), Error> {
    let cert = SignedPublicKey::from_bytes(certificate).map_err(|_| bad())?;
    cert.verify_bindings().map_err(|_| bad())?;
    let primary = Fingerprint::from_pgp(&cert.primary_key.fingerprint()).ok_or_else(bad)?;
    let mut devices = Vec::new();
    for sub in &cert.public_subkeys {
        if let Some(fp) = Fingerprint::from_pgp(&sub.key.fingerprint()) {
            devices.push(fp);
        }
    }
    Ok((primary, devices))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_envelope_rejects_wrong_password_and_tamper() {
        let data = pack_secret(&[7u8; 32], b"certificate").unwrap();
        let enc = encrypt_secret(DEVICE_MAGIC, "pw", &data).unwrap();
        assert!(decrypt_secret(DEVICE_MAGIC, "wrong", &enc).is_err());
        let mut tampered = enc.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(decrypt_secret(DEVICE_MAGIC, "pw", &tampered).is_err());
        let dec = decrypt_secret(DEVICE_MAGIC, "pw", &enc).unwrap();
        assert_eq!(dec.as_slice(), data.as_slice());
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "creates disposable TPM2_Import objects and tests backup/device export"]
    fn hardware_managed_backup_and_device_flow() {
        let main = create_main("admin-pw", true).unwrap();
        assert!(main.backup.is_some());
        assert!(contacts::validate_certificate_device(
            &main.certificate,
            &main.device_fingerprint,
            Timestamp::now().as_secs(),
        )
        .is_ok());
        assert!(open_admin_signer(
            &main.certificate,
            &main.primary_sealed,
            &main.password_proof,
            "bad"
        )
        .is_err());
        assert!(open_admin_signer(
            &main.certificate,
            &main.primary_sealed,
            &main.password_proof,
            "admin-pw"
        )
        .is_ok());
        let exported = export_new_device(
            &main.certificate,
            &main.primary_sealed,
            &main.password_proof,
            "admin-pw",
            "device-pw",
        )
        .unwrap();
        let (_, devices) = metadata(&exported.updated_certificate).unwrap();
        assert_eq!(devices.len(), 2);
        let imported = import_device(&exported.export, "device-pw").unwrap();
        assert_eq!(imported.device_fingerprint, exported.device_fingerprint);
        assert!(open_device_signer(
            &imported.certificate,
            &imported.device_sealed,
            &imported.device_fingerprint
        )
        .is_ok());
        assert!(import_device(&exported.export, "wrong").is_err());
        let restored = import_backup(main.backup.as_ref().unwrap(), "admin-pw").unwrap();
        assert_eq!(restored.primary_fingerprint, main.primary_fingerprint);
        assert_eq!(metadata(&restored.certificate).unwrap().1.len(), 1);
        assert!(open_admin_signer(
            &restored.certificate,
            &restored.primary_sealed,
            &restored.password_proof,
            "admin-pw"
        )
        .is_ok());
    }

    #[test]
    fn password_proof_roundtrip() {
        let proof = PasswordProof::new("secret-pass").unwrap();
        let bytes = proof.encode();
        let parsed = PasswordProof::decode(&bytes).unwrap();
        assert!(parsed.verify("secret-pass"));
        assert!(!parsed.verify("wrong-pass"));
    }
}
