// SPDX-License-Identifier: GPL-2.0-only
//! Primary-device administration. This is not a daily TLS signing credential.
//! The host must protect the random unlock key separately and require fresh
//! management consent before releasing it for a specific approved operation.
use super::{export_recovery, generate_primary, unlock_primary, Enrollment, Error, RecoveryCode};
use pgp::{composed::SignedSecretKey, ser::Serialize, types::KeyDetails};
use zeroize::Zeroizing;

/// Never serialize alongside the encrypted primary or include in UI state.
pub struct AdminKey(Zeroizing<[u8; 32]>);

impl AdminKey {
    pub fn generate() -> Self {
        Self(Zeroizing::new(rand::random()))
    }

    /// Import an OS-protected key after the host has authorized management.
    pub fn from_store(key: Zeroizing<[u8; 32]>) -> Self {
        Self(key)
    }

    pub fn protect_with<T>(&self, protect: impl FnOnce(&[u8; 32]) -> T) -> T {
        protect(&self.0)
    }

    fn password(&self) -> Zeroizing<String> {
        // Disjoint from the portable 64-hex recovery code format.
        let mut text = Zeroizing::new(String::with_capacity(80));
        text.push_str("oti-admin-v1:");
        let hex = Zeroizing::new(hex::encode(&self.0[..]));
        text.push_str(&hex);
        text
    }
}

pub struct AdminVault(Zeroizing<Vec<u8>>);

impl AdminVault {
    pub fn from_encrypted(bytes: Zeroizing<Vec<u8>>) -> Result<Self, Error> {
        if bytes.is_empty() || bytes.len() > 64 * 1024 {
            return Err(Error::InvalidMaterial);
        }
        Ok(Self(bytes))
    }

    pub fn encrypted(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn unlock(&self, expected: &str, key: &AdminKey) -> Result<SignedSecretKey, Error> {
        unlock_primary(&self.0, expected, &key.password())
    }
}

/// Generate one primary, independently encrypted for local administration and
/// offline recovery. No plaintext secret key leaves the account library.
pub fn create_primary(code: &RecoveryCode, admin: &AdminKey) -> Result<(Enrollment, AdminVault), Error> {
    let mut primary = generate_primary()?;
    let fingerprint = primary.fingerprint().to_string();
    let password = admin.password();
    primary.primary_key.set_password(&mut rand::rng(), &password.as_str().into())
        .map_err(|_| Error::Generation)?;
    let vault = AdminVault::from_encrypted(Zeroizing::new(
        primary.to_bytes().map_err(|_| Error::Encoding)?,
    ))?;
    let enrollment = export_recovery(vault.unlock(&fingerprint, admin)?, code)?;
    Ok((enrollment, vault))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_and_local_credentials_are_not_interchangeable() {
        let code = RecoveryCode::generate();
        let key = AdminKey::generate();
        let (backup, vault) = create_primary(&code, &key).unwrap();
        let fp = &backup.fingerprint;
        assert_eq!(crate::check_recovery(&backup.recovery, fp, &code).unwrap(), backup.certificate);
        assert!(matches!(crate::check_recovery(vault.encrypted(), fp, &code), Err(Error::Unlock)));
        assert!(matches!(vault.unlock(fp, &AdminKey::generate()), Err(Error::Unlock)));
        assert!(matches!(vault.unlock("wrong", &key), Err(Error::WrongAccount)));
        let restored = AdminVault::from_encrypted(backup.recovery).unwrap();
        assert!(matches!(restored.unlock(fp, &key), Err(Error::Unlock)));
    }
}
