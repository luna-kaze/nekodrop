// SPDX-License-Identifier: GPL-2.0-only
//! External OpenPGP export preflight and Windows TPM import.
use crate::{fingerprint::Fingerprint, history::State, profile, Error};
use p256::pkcs8::DecodePublicKey;
use pgp::{
    composed::{Deserializable, SignedPublicKey, SignedSecretKey},
    crypto::sym::SymmetricKeyAlgorithm,
    packet::{KeyFlags, Packet, PacketParser, Signature, SignatureType, SubpacketData},
    ser::Serialize,
    types::{
        EcdsaPublicParams, KeyDetails, KeyVersion, Password, PlainSecretParams, PublicParams,
        S2kParams, SecretParams, StringToKey, Timestamp,
    },
};
use std::io::BufReader;

const MAX: usize = 64 * 1024;

/// Recognize partial external profiles too, so loaders never fall back to
/// managed credentials when the external profile is corrupt or incomplete.
pub fn has_local_markers(root: &std::path::Path) -> std::io::Result<bool> {
    for name in ["external.owner", "external.device", "external.sealed"] {
        if root.join(name).try_exists()? {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn require_external_only(root: &std::path::Path) -> std::io::Result<()> {
    for name in [
        "primary.ref",
        "primary.created",
        "device.ref",
        "device.created",
        "admin.pgp",
        "admin.dpapi",
    ] {
        if root.join(name).try_exists()? {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
    }
    Ok(())
}

/// Public fields needed to show a future import confirmation screen.
pub struct External {
    pub owner: Vec<u8>,
    pub device: Vec<u8>,
    pub spki: Vec<u8>,
    pub created: u32,
    pub until: u32,
}

/// Validated external v4 account material. The external primary is the account
/// identity; only the P-256 authentication subkey is handled by NekoDrop.
pub struct ExternalProfile {
    pub primary: Fingerprint,
    pub device: Fingerprint,
    pub spki: Vec<u8>,
    pub created: u32,
    pub until: u32,
    pub certificate: Vec<u8>,
}

/// Preflight a managed v6 certificate plus one encrypted tag-7 packet.
/// This is not a hardware import and must not enable a local signing identity.
pub fn preflight(
    root: &std::path::Path,
    certificate: &[u8],
    encrypted: &[u8],
    owner: &[u8; 32],
    device: &[u8; 32],
    password: &str,
) -> Result<profile::Profile, Error> {
    const BAD: Error = Error::InvalidMaterial;
    if encrypted.first() != Some(&0xc7) || encrypted.len() > 4096 || password.is_empty() {
        return Err(BAD);
    }
    let p = profile::inspect(certificate)?;
    if &p.primary_fp != owner || &p.device_fp != device {
        return Err(Error::WrongAccount);
    }
    if !matches!(p.state, State::Active { .. }) || profile::locally_revoked(root, owner, device) {
        return Err(BAD);
    }
    let packet = PacketParser::new(encrypted)
        .next()
        .ok_or(BAD)?
        .map_err(|_| BAD)?;
    let Packet::SecretSubkey(key) = &packet else {
        return Err(BAD);
    };
    if key.fingerprint().as_bytes() != device
        || !matches!(
            key.public_params(),
            PublicParams::ECDSA(EcdsaPublicParams::P256 { .. })
        )
    {
        return Err(BAD);
    }
    let SecretParams::Encrypted(enc) = key.secret_params() else {
        return Err(BAD);
    };
    if packet.to_bytes().map_err(|_| BAD)? != encrypted {
        return Err(BAD);
    }
    if !matches!(
        enc.string_to_key_params(),
        S2kParams::Aead {
            s2k: StringToKey::Argon2 {
                t: 3,
                p: 4,
                m_enc: 16,
                ..
            },
            ..
        }
    ) {
        return Err(BAD);
    }
    let matches = key
        .unlock(&Password::from(password), |public, secret| {
            Ok(PublicParams::try_from(secret).is_ok_and(|derived| &derived == public))
        })
        .map_err(|_| Error::Unlock)?
        .map_err(|_| BAD)?;
    if !matches {
        return Err(BAD);
    }
    Ok(p)
}

fn is_gnupg_dummy(params: &SecretParams) -> bool {
    matches!(
        params,
        SecretParams::Encrypted(e) if matches!(
            e.string_to_key_params(),
            S2kParams::MalleableCfb {
                sym_alg: SymmetricKeyAlgorithm::Plaintext,
                s2k: StringToKey::Private { typ: 101, unknown },
                iv,
            } if iv.is_empty() && unknown.as_ref() == [0, b'G', b'N', b'U', 1]
        )
    )
}

pub(crate) fn hashed_unknown_critical(sig: &Signature) -> bool {
    sig.config().is_some_and(|c| {
        c.hashed_subpackets.iter().any(|p| {
            p.is_critical
                && matches!(
                    p.data,
                    SubpacketData::Other(..) | SubpacketData::Experimental(..)
                )
        })
    })
}

pub(crate) fn primary_key_expiry(cert: &SignedPublicKey) -> Result<Option<u32>, Error> {
    const BAD: Error = Error::InvalidMaterial;
    if !cert.details.revocation_signatures.is_empty() {
        return Err(BAD);
    }
    let mut latest: Option<(u32, Option<u32>)> = None;
    let primary_fp = cert.primary_key.fingerprint();
    let primary_key_id = cert.primary_key.legacy_key_id();
    let sigs = cert
        .details
        .direct_signatures
        .iter()
        .chain(cert.details.users.iter().flat_map(|u| &u.signatures));
    for sig in sigs {
        let is_self = sig.issuer_fingerprint().iter().any(|fp| **fp == primary_fp)
            || sig.issuer_key_id().iter().any(|id| **id == primary_key_id);
        if !is_self {
            continue;
        }
        if hashed_unknown_critical(sig) {
            return Err(BAD);
        }
        let Some(created) = sig.created().map(|t| t.as_secs()) else {
            continue;
        };
        let expiry = sig.key_expiration_time().map(|d| d.as_secs()).flatten();
        match latest {
            Some((at, previous)) if created < at => (),
            Some((at, previous)) if created == at => {
                if previous != expiry {
                    return Err(BAD);
                }
            }
            _ => latest = Some((created, expiry)),
        }
    }
    let Some((_, expiry)) = latest else {
        return Err(BAD);
    };
    Ok(match expiry {
        Some(seconds) => Some(
            cert.primary_key
                .created_at()
                .as_secs()
                .checked_add(seconds)
                .ok_or(BAD)?,
        ),
        None => None,
    })
}

pub(crate) fn binding_window(
    sig: &Signature,
    key_created: u32,
    primary_fp: &pgp::types::Fingerprint,
    primary_key_id: pgp::types::KeyId,
) -> Result<(u32, u32), Error> {
    const BAD: Error = Error::InvalidMaterial;
    if hashed_unknown_critical(sig) {
        return Err(BAD);
    }
    let config = sig.config().ok_or(BAD)?;
    let mut created = None;
    let mut duration = None;
    let mut flags = None;
    let mut issuer = false;
    let mut only_auth = KeyFlags::default();
    only_auth.set_authentication(true);
    for packet in &config.hashed_subpackets {
        match &packet.data {
            SubpacketData::SignatureCreationTime(at) if created.is_none() => {
                created = Some(at.as_secs())
            }
            SubpacketData::KeyFlags(value) if flags.is_none() => {
                if value.to_bytes().map_err(|_| BAD)? != only_auth.to_bytes().map_err(|_| BAD)? {
                    return Err(BAD);
                }
                flags = Some(());
            }
            SubpacketData::KeyExpirationTime(span) if duration.is_none() => {
                duration = Some(span.as_secs().ok_or(BAD)?);
            }
            SubpacketData::IssuerFingerprint(fp) if !issuer && fp == primary_fp => issuer = true,
            SubpacketData::IssuerKeyId(id) if !issuer && *id == primary_key_id => issuer = true,
            _ if packet.is_critical => return Err(BAD),
            _ => (),
        }
    }
    let issued = created.ok_or(BAD)?;
    let seconds = duration.ok_or(BAD)?;
    if !issuer || flags.is_none() || seconds == 0 {
        return Err(BAD);
    }
    let until = key_created.checked_add(seconds).ok_or(BAD)?;
    if issued < key_created || until <= issued || until - issued > 366 * 86400 {
        return Err(BAD);
    }
    Ok((issued, until))
}

pub(crate) fn canonical_spki(params: &PublicParams) -> Result<Vec<u8>, Error> {
    const BAD: Error = Error::InvalidMaterial;
    match params {
        PublicParams::Ed25519(key) if key.key.as_bytes().len() == 32 => {
            let mut der = vec![0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 0x21, 0];
            der.extend_from_slice(key.key.as_bytes());
            Ok(der)
        }
        PublicParams::ECDSA(EcdsaPublicParams::P256 { key }) => {
            use p256::pkcs8::EncodePublicKey;
            Ok(key
                .to_public_key_der()
                .map_err(|_| BAD)?
                .as_bytes()
                .to_vec())
        }
        _ => Err(BAD),
    }
}

/// Preflight a standard OpenPGP public certificate and a GnuPG-style
/// `--export-secret-subkeys` file. Only a GnuPG dummy primary stub and one
/// encrypted dedicated authentication subkey are accepted. Does not persist,
/// import or sign anything.
pub fn preflight_export(
    certificate: &[u8],
    secret_export: &[u8],
    owner: &[u8],
    device: &[u8],
    password: &str,
) -> Result<External, Error> {
    const BAD: Error = Error::InvalidMaterial;
    if certificate.is_empty()
        || certificate.len() > MAX
        || secret_export.is_empty()
        || secret_export.len() > MAX
        || password.is_empty()
    {
        return Err(BAD);
    }
    let cert = SignedPublicKey::from_bytes(BufReader::new(certificate)).map_err(|_| BAD)?;
    if cert.to_bytes().map_err(|_| BAD)? != certificate {
        return Err(BAD);
    }
    cert.verify_bindings().map_err(|_| BAD)?;
    if cert.primary_key.fingerprint().as_bytes() != owner {
        return Err(Error::WrongAccount);
    }
    let now = Timestamp::now().as_secs();
    if now < cert.primary_key.created_at().as_secs() {
        return Err(BAD);
    }
    let primary_expiry = primary_key_expiry(&cert)?;
    if primary_expiry.is_some_and(|until| now >= until) {
        return Err(BAD);
    }
    let sub = cert
        .public_subkeys
        .iter()
        .filter(|s| s.key.fingerprint().as_bytes() == device)
        .collect::<Vec<_>>();
    let [sub] = sub.as_slice() else {
        return Err(BAD);
    };
    let _ = canonical_spki(sub.key.public_params())?;
    let mut latest: Option<(u32, u32)> = None;
    for sig in &sub.signatures {
        match sig.typ() {
            Some(SignatureType::SubkeyRevocation) => return Err(BAD),
            Some(SignatureType::SubkeyBinding) => {
                let (issued, until) = binding_window(
                    sig,
                    sub.key.created_at().as_secs(),
                    &cert.primary_key.fingerprint(),
                    cert.primary_key.legacy_key_id(),
                )?;
                match latest {
                    Some((at, previous)) if issued < at => (),
                    Some((at, previous)) if issued == at && previous != until => return Err(BAD),
                    Some((at, _)) if issued == at => (),
                    _ => latest = Some((issued, until)),
                }
            }
            _ => return Err(BAD),
        }
    }
    let (issued, until) = latest.ok_or(BAD)?;
    if now < issued || now >= until {
        return Err(BAD);
    }
    let secret = SignedSecretKey::from_bytes(BufReader::new(secret_export)).map_err(|_| BAD)?;
    if secret.to_bytes().map_err(|_| BAD)? != secret_export {
        return Err(BAD);
    }
    if secret.fingerprint().as_bytes() != owner
        || !is_gnupg_dummy(secret.primary_key.secret_params())
        || !secret.public_subkeys.is_empty()
        || secret.secret_subkeys.len() != 1
    {
        return Err(BAD);
    }
    let secret_sub = &secret.secret_subkeys[0];
    if secret_sub.key.fingerprint().as_bytes() != device
        || secret_sub.key.public_key().public_params() != sub.key.public_params()
    {
        return Err(BAD);
    }
    let SecretParams::Encrypted(encrypted) = secret_sub.key.secret_params() else {
        return Err(BAD);
    };
    let bounded_s2k = match encrypted.string_to_key_params() {
        S2kParams::Cfb { sym_alg, s2k, .. } => {
            matches!(
                sym_alg,
                SymmetricKeyAlgorithm::AES128
                    | SymmetricKeyAlgorithm::AES192
                    | SymmetricKeyAlgorithm::AES256
            ) && matches!(s2k, StringToKey::IteratedAndSalted { count, .. } if *count >= 96)
        }
        S2kParams::Aead { sym_alg, s2k, .. } => {
            matches!(
                sym_alg,
                SymmetricKeyAlgorithm::AES128
                    | SymmetricKeyAlgorithm::AES192
                    | SymmetricKeyAlgorithm::AES256
            ) && matches!(s2k, StringToKey::Argon2 { t, p, m_enc, .. } if *t <= 4 && *p <= 4 && *m_enc <= 20)
        }
        _ => false,
    };
    if !bounded_s2k {
        return Err(BAD);
    }
    let matches = secret_sub
        .key
        .unlock(&Password::from(password), |public, secret| {
            Ok(PublicParams::try_from(secret).is_ok_and(|derived| &derived == public))
        })
        .map_err(|_| Error::Unlock)?
        .map_err(|_| BAD)?;
    if !matches {
        return Err(BAD);
    }
    Ok(External {
        owner: owner.to_vec(),
        device: device.to_vec(),
        spki: canonical_spki(sub.key.public_params())?,
        created: sub.key.created_at().as_secs(),
        until,
    })
}

/// Validate the external-account profile: a v4 OpenPGP primary plus one
/// dedicated P-256 authentication subkey. NekoDrop never manages or signs with
/// the external primary.
pub fn preflight_v4(
    certificate: &[u8],
    secret_export: &[u8],
    owner: &[u8],
    device: &[u8],
    password: &str,
) -> Result<ExternalProfile, Error> {
    let public = inspect_v4(certificate, Some(owner), device)?;
    preflight_export(certificate, secret_export, owner, device, password)?;
    Ok(public)
}

/// Revalidate a public v4 external certificate without any secret material.
/// `device` selects the dedicated authentication subkey present in the cert.
pub fn inspect_v4(
    certificate: &[u8],
    owner: Option<&[u8]>,
    device: &[u8],
) -> Result<ExternalProfile, Error> {
    const BAD: Error = Error::InvalidMaterial;
    if certificate.is_empty()
        || certificate.len() > MAX
        || device.len() != 20
        || owner.is_some_and(|o| o.len() != 20)
    {
        return Err(BAD);
    }
    let cert = SignedPublicKey::from_bytes(BufReader::new(certificate)).map_err(|_| BAD)?;
    if cert.to_bytes().map_err(|_| BAD)? != certificate
        || cert.primary_key.version() != KeyVersion::V4
    {
        return Err(BAD);
    }
    cert.verify_bindings().map_err(|_| BAD)?;
    if owner.is_some_and(|o| cert.primary_key.fingerprint().as_bytes() != o) {
        return Err(Error::WrongAccount);
    }
    let now = Timestamp::now().as_secs();
    let primary_until = primary_key_expiry(&cert)?.unwrap_or(u32::MAX);
    if now < cert.primary_key.created_at().as_secs() || now >= primary_until {
        return Err(BAD);
    }
    let sub = cert
        .public_subkeys
        .iter()
        .filter(|s| s.key.fingerprint().as_bytes() == device)
        .collect::<Vec<_>>();
    let [sub] = sub.as_slice() else {
        return Err(BAD);
    };
    if sub.key.version() != KeyVersion::V4 {
        return Err(BAD);
    }
    let spki = canonical_spki(sub.key.public_params())?;
    if !matches!(
        sub.key.public_params(),
        PublicParams::ECDSA(EcdsaPublicParams::P256 { .. })
    ) {
        return Err(BAD);
    }
    let mut latest: Option<(u32, u32)> = None;
    for sig in &sub.signatures {
        match sig.typ() {
            Some(SignatureType::SubkeyRevocation) => return Err(BAD),
            Some(SignatureType::SubkeyBinding) => {
                let (issued, until) = binding_window(
                    sig,
                    sub.key.created_at().as_secs(),
                    &cert.primary_key.fingerprint(),
                    cert.primary_key.legacy_key_id(),
                )?;
                match latest {
                    Some((at, previous)) if issued < at => (),
                    Some((at, previous)) if issued == at && previous != until => return Err(BAD),
                    Some((at, _)) if issued == at => (),
                    _ => latest = Some((issued, until)),
                }
            }
            _ => return Err(BAD),
        }
    }
    let (issued, until) = latest.ok_or(BAD)?;
    if now < issued || now >= until {
        return Err(BAD);
    }
    Ok(ExternalProfile {
        primary: Fingerprint::from_pgp(&cert.primary_key.fingerprint()).ok_or(BAD)?,
        device: Fingerprint::from_pgp(&sub.key.fingerprint()).ok_or(BAD)?,
        spki,
        created: sub.key.created_at().as_secs(),
        until: until.min(primary_until),
        certificate: certificate.to_vec(),
    })
}

/// Validate a GnuPG-style export and import its dedicated P-256 authentication
/// subkey into the local TPM. Returns TPM-bound blobs with a DPAPI-protected
/// random object auth value; the source scalar is zeroized by `Zeroizing`.
#[cfg(windows)]
pub fn import_export(
    certificate: &[u8],
    secret_export: &[u8],
    owner: &[u8],
    device: &[u8],
    password: &str,
) -> Result<nekodrop_appleid_tpm::external_tpm::ImportedP256, Error> {
    const BAD: Error = Error::InvalidMaterial;
    let checked = preflight_export(certificate, secret_export, owner, device, password)?;
    let secret = SignedSecretKey::from_bytes(BufReader::new(secret_export)).map_err(|_| BAD)?;
    let sub = secret.secret_subkeys.first().ok_or(BAD)?;
    let scalar = sub
        .key
        .unlock(&Password::from(password), |_, plain| {
            let PlainSecretParams::ECDSA(pgp::crypto::ecdsa::SecretKey::P256(key)) = plain else {
                return Ok(None);
            };
            Ok(Some(zeroize::Zeroizing::new(key.to_bytes().to_vec())))
        })
        .map_err(|_| Error::Unlock)?
        .map_err(|_| BAD)?
        .ok_or(BAD)?;
    let public = p256::ecdsa::VerifyingKey::from_public_key_der(&checked.spki).map_err(|_| BAD)?;
    let point = public.to_sec1_point(false);
    nekodrop_appleid_tpm::external_tpm::import_p256(&scalar, point.as_bytes()).map_err(|_| BAD)
}

/// Open a sealed external TPM authentication key for TLS/OTI signing.
#[cfg(windows)]
pub fn open_imported_signer(
    profile: &ExternalProfile,
    sealed: &[u8],
) -> Result<std::sync::Arc<dyn rustls_cng::rustls::sign::SigningKey>, Error> {
    let imported = nekodrop_appleid_tpm::external_tpm::ImportedP256::open(sealed)
        .map_err(|_| Error::InvalidMaterial)?;
    let public = p256::ecdsa::VerifyingKey::from_public_key_der(&profile.spki)
        .map_err(|_| Error::InvalidMaterial)?;
    if !imported.matches_public_point(public.to_sec1_point(false).as_bytes()) {
        return Err(Error::InvalidMaterial);
    }
    let signer =
        nekodrop_appleid_tpm::external_tpm::ImportedP256Signer::new(imported, profile.spki.clone())
            .map_err(|_| Error::InvalidMaterial)?;
    Ok(std::sync::Arc::new(signer))
}

/// External v4 account import: validate v4 profile and import only the
/// authentication subkey into the local TPM.
#[cfg(windows)]
pub fn import_v4_export(
    certificate: &[u8],
    secret_export: &[u8],
    owner: &[u8],
    device: &[u8],
    password: &str,
) -> Result<
    (
        ExternalProfile,
        nekodrop_appleid_tpm::external_tpm::ImportedP256,
    ),
    Error,
> {
    let profile = inspect_v4(certificate, Some(owner), device)?;
    let imported = import_export(certificate, secret_export, owner, device, password)?;
    Ok((profile, imported))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{admin, RecoveryCode};
    use pgp::{
        composed::{EncryptionCaps, KeyType, SubkeyParamsBuilder},
        crypto::ecc_curve::ECCCurve,
        types::KeyVersion,
    };

    #[test]
    fn managed_preflight_checks_correspondence() {
        let code = RecoveryCode::generate();
        let admin = admin::AdminKey::generate();
        let (account, vault) = admin::create_primary(&RecoveryCode::generate(), &admin).unwrap();
        let params = SubkeyParamsBuilder::default()
            .version(KeyVersion::V6)
            .key_type(KeyType::ECDSA(ECCCurve::P256))
            .can_authenticate(true)
            .can_sign(false)
            .can_encrypt(EncryptionCaps::None)
            .build()
            .unwrap();
        let mut generated = crate::primary()
            .subkey(params)
            .build()
            .unwrap()
            .generate(&mut rand::rng())
            .unwrap();
        let mut key = generated.secret_subkeys.remove(0).key;
        let cert = profile::bind(&account, &vault, &admin, key.public_key()).unwrap();
        let p = profile::inspect(&cert).unwrap();
        let root = std::env::temp_dir().join(format!("oti-preflight-{}", rand::random::<u64>()));
        let check =
            |data: &[u8], pw: &str| preflight(&root, &cert, data, &p.primary_fp, &p.device_fp, pw);
        assert!(check(&account.recovery, code.reveal()).is_err());
        let plain = zeroize::Zeroizing::new(Packet::SecretSubkey(key.clone()).to_bytes().unwrap());
        assert!(check(&plain, code.reveal()).is_err());
        key.set_password(&mut rand::rng(), &Password::from(code.reveal()))
            .unwrap();
        let encrypted = Packet::SecretSubkey(key).to_bytes().unwrap();
        assert!(check(&encrypted, code.reveal()).is_ok());
        assert!(check(&encrypted, "wrong").is_err());
        assert!(check(
            &[encrypted.clone(), encrypted.clone()].concat(),
            code.reveal()
        )
        .is_err());
        assert!(preflight(
            &root,
            &cert,
            &encrypted,
            &p.primary_fp,
            &[0; 32],
            code.reveal()
        )
        .is_err());
        assert!(!root.exists());
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "creates a disposable software P-256 key, imports it via TPM2_Import, and signs in the TPM"]
    fn tpm_import_signs_disposable_p256() {
        use p256::ecdsa::{signature::Verifier, Signature, SigningKey};
        use p256::pkcs8::EncodePublicKey;
        use rustls_cng::rustls::{sign::SigningKey as RustlsSigningKey, SignatureScheme};
        let key = loop {
            let bytes = rand::random::<[u8; 32]>();
            if let Ok(key) = SigningKey::from_slice(&bytes) {
                break key;
            }
        };
        let scalar = key.to_bytes();
        let point = key.verifying_key().to_sec1_point(false);
        let spki = key
            .verifying_key()
            .to_public_key_der()
            .unwrap()
            .as_bytes()
            .to_vec();
        let mut scalar_bytes = [0u8; 32];
        scalar_bytes.copy_from_slice(scalar.as_slice());
        let imported =
            nekodrop_appleid_tpm::external_tpm::import_p256(&scalar_bytes, point.as_bytes())
                .unwrap();
        scalar_bytes.fill(0);
        let sealed = imported.seal().unwrap();
        drop(imported);
        let mut damaged = sealed.clone();
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        assert!(nekodrop_appleid_tpm::external_tpm::ImportedP256::open(&damaged).is_err());
        let reopened = nekodrop_appleid_tpm::external_tpm::ImportedP256::open(&sealed).unwrap();
        let signer =
            nekodrop_appleid_tpm::external_tpm::ImportedP256Signer::new(reopened, spki.clone())
                .unwrap();
        assert_eq!(signer.public_key().unwrap().as_ref(), spki.as_slice());
        let handle = signer
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .unwrap();
        assert!(signer.choose_scheme(&[SignatureScheme::ED25519]).is_none());
        let message = b"isolated TPM external P-256 signing test";
        let der = handle.sign(message).unwrap();
        key.verifying_key()
            .verify(message, &Signature::from_der(&der).unwrap())
            .unwrap();
        let mut wrong = der.clone();
        wrong[8] ^= 1;
        assert!(Signature::from_der(&wrong)
            .ok()
            .and_then(|sig| key.verifying_key().verify(message, &sig).ok())
            .is_none());
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "creates an isolated disposable GnuPG key; never uses the user's keyring"]
    fn gnupg_export_is_accepted_only_after_preflight() {
        use std::process::Command;
        let gpg = std::env::var_os("OTI_GPG")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("C:/Other Software/GnuPG/bin/gpg.exe"));
        if !gpg.is_file() {
            return;
        }
        struct Lab(std::path::PathBuf);
        impl Drop for Lab {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let lab =
            Lab(std::env::temp_dir().join(format!("oti-gpg-export-{}", rand::random::<u64>())));
        std::fs::create_dir_all(&lab.0).unwrap();
        let home = lab.0.join("home");
        std::fs::create_dir(&home).unwrap();
        let pw = "disposable-gnupg-export-test";
        let run = |args: &[&str]| {
            let mut all = vec![
                "--homedir",
                home.to_str().unwrap(),
                "--batch",
                "--no-tty",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                pw,
            ];
            all.extend_from_slice(args);
            let output = Command::new(&gpg).args(&all).output().unwrap();
            assert!(
                output.status.success(),
                "gpg failed: {:?}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap()
        };
        run(&[
            "--quick-generate-key",
            "Disposable OTI Test <oti-disposable@example.invalid>",
            "ed25519",
            "cert",
            "1d",
        ]);
        let fingerprints = |text: &str| -> Vec<String> {
            text.lines()
                .filter_map(|line| {
                    let mut cols = line.split(':');
                    (cols.next() == Some("fpr")).then(|| cols.nth(8).unwrap().to_owned())
                })
                .collect()
        };
        let keys = run(&["--with-colons", "--list-keys"]);
        let owner = fingerprints(&keys)[0].clone();
        run(&["--quick-add-key", &owner, "nistp256", "auth", "1d"]);
        let keys = run(&["--with-colons", "--list-keys"]);
        let fps = fingerprints(&keys);
        assert_eq!(fps.len(), 2);
        let device = fps[1].clone();
        let public = lab.0.join("public.pgp");
        let secret = lab.0.join("secret-subkey.pgp");
        run(&["--output", public.to_str().unwrap(), "--export", &owner]);
        run(&[
            "--output",
            secret.to_str().unwrap(),
            "--export-secret-subkeys",
            &format!("{device}!"),
        ]);
        let cert = std::fs::read(&public).unwrap();
        let export = std::fs::read(&secret).unwrap();
        let owner = hex::decode(&owner).unwrap();
        let device = hex::decode(&device).unwrap();
        let checked = preflight_export(&cert, &export, &owner, &device, pw).unwrap();
        assert_eq!(checked.owner, owner);
        assert_eq!(checked.device, device);
        assert_eq!(checked.spki.len(), 91);
        let external = preflight_v4(&cert, &export, &owner, &device, pw).unwrap();
        assert!(external.primary.is_v4());
        assert!(external.device.is_v4());
        assert_eq!(external.primary.as_bytes(), owner);
        assert_eq!(external.device.as_bytes(), device);
        assert!(preflight_export(&cert, &export, &owner, &device, "wrong").is_err());
        assert!(preflight_export(&cert, &export, &owner, &[0; 20], pw).is_err());
        {
            use p256::ecdsa::{signature::Verifier, Signature};
            use rustls_cng::rustls::{sign::SigningKey as _, SignatureScheme};
            let imported = import_export(&cert, &export, &owner, &device, pw).unwrap();
            let sealed = imported.seal().unwrap();
            let reopened = nekodrop_appleid_tpm::external_tpm::ImportedP256::open(&sealed).unwrap();
            let signer = nekodrop_appleid_tpm::external_tpm::ImportedP256Signer::new(
                reopened,
                checked.spki.clone(),
            )
            .unwrap();
            let handle = signer
                .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
                .unwrap();
            let message = b"disposable GnuPG export -> TPM import -> TPM sign";
            let der = handle.sign(message).unwrap();
            let public = p256::ecdsa::VerifyingKey::from_public_key_der(&checked.spki).unwrap();
            public
                .verify(message, &Signature::from_der(&der).unwrap())
                .unwrap();
        }
        let gpgconf = gpg.with_file_name("gpgconf.exe");
        let _ = Command::new(gpgconf)
            .args(["--homedir", home.to_str().unwrap(), "--kill", "gpg-agent"])
            .output();
    }

    #[test]
    fn standard_preflight_rejects_exported_primary_secret() {
        let params = SubkeyParamsBuilder::default()
            .version(KeyVersion::V4)
            .key_type(KeyType::ECDSA(ECCCurve::P256))
            .can_authenticate(true)
            .can_sign(false)
            .can_encrypt(EncryptionCaps::None)
            .build()
            .unwrap();
        let mut builder = crate::primary();
        builder
            .version(KeyVersion::V4)
            .primary_user_id("Disposable OTI test".into())
            .subkey(params);
        let mut key = builder.build().unwrap().generate(&mut rand::rng()).unwrap();
        key.primary_key
            .set_password(&mut rand::rng(), &Password::from("disposable"))
            .unwrap();
        for sub in &mut key.secret_subkeys {
            sub.key
                .set_password(&mut rand::rng(), &Password::from("disposable"))
                .unwrap();
        }
        let cert = key.to_public_key().to_bytes().unwrap();
        let secret = key.to_bytes().unwrap();
        let owner = key.primary_key.fingerprint();
        let device = key.secret_subkeys[0].key.fingerprint();
        assert!(preflight_export(
            &cert,
            &secret,
            owner.as_bytes(),
            device.as_bytes(),
            "disposable"
        )
        .is_err());
    }
}
