// SPDX-License-Identifier: GPL-2.0-only
//! Managed account enrollment. This library has no access to transfer policy.
//! The portable enrollment path is for interoperability tests, not TPM provisioning.
use pgp::{
    composed::{Deserializable, EncryptionCaps, KeyType, SecretKeyParamsBuilder, SignedSecretKey},
    ser::Serialize,
    types::{KeyDetails, KeyVersion, SecretParams},
};
use zeroize::Zeroizing;
pub mod admin;
pub mod contacts;
pub mod device;
pub mod enrollment;
pub mod external;
pub mod fingerprint;
pub mod history;
pub mod managed;
pub mod primary;
pub mod profile;
#[cfg(windows)]
pub mod windows;

/// Generated independently of any device or OS login secret. Never log this type.
pub struct RecoveryCode(Zeroizing<String>);

impl RecoveryCode {
    pub fn generate() -> Self {
        let bytes = Zeroizing::new(rand::random::<[u8; 32]>());
        Self(Zeroizing::new(hex::encode(&bytes[..])))
    }

    pub fn parse(text: &str) -> Option<Self> {
        (text.len() == 64 && text.bytes().all(|c| c.is_ascii_hexdigit()))
            .then(|| Self(Zeroizing::new(text.to_ascii_lowercase())))
    }

    pub fn reveal(&self) -> &str {
        self.0.as_str()
    }
}

pub struct Enrollment {
    pub fingerprint: String,
    pub certificate: Vec<u8>,
    /// Encrypted certification key plus public components. No device secrets.
    pub recovery: Zeroizing<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Generation,
    InvalidMaterial,
    WrongAccount,
    Unlock,
    Encoding,
}

/// Create a v6 certification-only primary. The device key must be enrolled
/// separately: do not silently fall back to software if hardware is unavailable.
pub fn create(code: &RecoveryCode) -> Result<Enrollment, Error> {
    export_recovery(generate_primary()?, code)
}

fn generate_primary() -> Result<SignedSecretKey, Error> {
    let key = primary()
        .build()
        .map_err(|_| Error::Generation)?
        .generate(&mut rand::rng())
        .map_err(|_| Error::Generation)?;
    key.verify_bindings().map_err(|_| Error::InvalidMaterial)?;
    Ok(key)
}

fn export_recovery(mut key: SignedSecretKey, code: &RecoveryCode) -> Result<Enrollment, Error> {
    let fingerprint = key.fingerprint().to_string();
    let certificate = key
        .to_public_key()
        .to_bytes()
        .map_err(|_| Error::Encoding)?;
    key.primary_key
        .set_password(&mut rand::rng(), &code.reveal().into())
        .map_err(|_| Error::Generation)?;
    let recovery = Zeroizing::new(key.to_bytes().map_err(|_| Error::Encoding)?);
    Ok(Enrollment {
        fingerprint,
        certificate,
        recovery,
    })
}

fn primary() -> SecretKeyParamsBuilder {
    let mut builder = SecretKeyParamsBuilder::default();
    builder
        .version(KeyVersion::V6)
        .key_type(KeyType::Ed25519)
        .can_certify(true)
        .can_sign(false)
        .can_authenticate(false)
        .can_encrypt(EncryptionCaps::None);
    builder
}

/// Only accept our own bounded, canonical, single-primary recovery format.
/// Return public data only; never return an unlocked primary to the application.
pub fn check_recovery(bytes: &[u8], expected: &str, code: &RecoveryCode) -> Result<Vec<u8>, Error> {
    unlock(bytes, expected, code)?
        .to_public_key()
        .to_bytes()
        .map_err(|_| Error::Encoding)
}

fn unlock(bytes: &[u8], expected: &str, code: &RecoveryCode) -> Result<SignedSecretKey, Error> {
    unlock_primary(bytes, expected, code.reveal())
}

fn unlock_primary(bytes: &[u8], expected: &str, password: &str) -> Result<SignedSecretKey, Error> {
    use pgp::types::{PublicParams, S2kParams, StringToKey};
    if bytes.is_empty() || bytes.len() > 64 * 1024 {
        return Err(Error::InvalidMaterial);
    }
    let mut key = SignedSecretKey::from_bytes(bytes).map_err(|_| Error::InvalidMaterial)?;
    let SecretParams::Encrypted(enc) = key.primary_key.secret_params() else {
        return Err(Error::InvalidMaterial);
    };
    // Only run the bounded KDF profile used by our pinned v6 writer.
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
    ) || !matches!(key.primary_key.public_params(), PublicParams::Ed25519(_))
        || !key.details.revocation_signatures.is_empty()
        || key.details.direct_signatures.len() != 1
        || !key.details.direct_signatures[0].key_flags().certify()
        || key.version() != KeyVersion::V6
        || !key.secret_subkeys.is_empty()
        || !key.public_subkeys.is_empty()
        || key.to_bytes().map_err(|_| Error::Encoding)? != bytes
    {
        return Err(Error::InvalidMaterial);
    }
    if !key.fingerprint().to_string().eq_ignore_ascii_case(expected) {
        return Err(Error::WrongAccount);
    }
    key.verify_bindings().map_err(|_| Error::InvalidMaterial)?;
    key.primary_key
        .remove_password(&password.into())
        .map_err(|_| Error::Unlock)?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgp::composed::SubkeyParamsBuilder;

    #[test]
    fn recovery_is_account_bound() {
        let code = RecoveryCode::generate();
        let account = create(&code).unwrap();
        let restored = RecoveryCode::parse(code.reveal()).unwrap();
        assert_eq!(
            check_recovery(&account.recovery, &account.fingerprint, &restored).unwrap(),
            account.certificate
        );
        assert_eq!(
            check_recovery(&account.recovery, "different", &code),
            Err(Error::WrongAccount)
        );
        assert!(check_recovery(
            &account.recovery,
            &account.fingerprint,
            &RecoveryCode::generate()
        )
        .is_err());
        let mut extra = account.recovery.clone();
        extra.extend_from_slice(&account.recovery);
        assert!(check_recovery(&extra, &account.fingerprint, &code).is_err());
    }

    #[test]
    fn portable_fixture_has_only_authentication_usage() {
        let device = SubkeyParamsBuilder::default()
            .version(KeyVersion::V6)
            .key_type(KeyType::Ed25519)
            .can_authenticate(true)
            .can_sign(false)
            .can_encrypt(EncryptionCaps::None)
            .build()
            .unwrap();
        let key = primary()
            .subkey(device)
            .build()
            .unwrap()
            .generate(&mut rand::rng())
            .unwrap();
        key.verify_bindings().unwrap();
        assert_eq!(key.secret_subkeys.len(), 1);
        let flags = key.secret_subkeys[0].signatures[0].key_flags();
        assert!(flags.authentication());
        assert!(
            !flags.sign() && !flags.certify() && !flags.encrypt_comms() && !flags.encrypt_storage()
        );
    }
}
