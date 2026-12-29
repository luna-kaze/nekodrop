// SPDX-License-Identifier: GPL-2.0-only
//! Non-exportable, user-scoped signing keys. No software provider fallback.

use crate::KeyId;
use rustls_cng::{
    key::{NCryptKey, SignaturePadding},
    signer::CngSigningKey,
};
use std::{io, mem::size_of};
use windows_sys::Win32::Security::Cryptography::*;

struct Provider(NCRYPT_PROV_HANDLE);

impl Provider {
    fn open() -> io::Result<Self> {
        let mut handle = 0;
        check(unsafe { NCryptOpenStorageProvider(&mut handle, MS_PLATFORM_CRYPTO_PROVIDER, 0) })?;
        let provider = Self(handle);
        if dword_property(handle, NCRYPT_IMPL_TYPE_PROPERTY)? & NCRYPT_IMPL_HARDWARE_FLAG == 0 {
            return Err(io::Error::other("CNG provider is not hardware-backed"));
        }
        Ok(provider)
    }
}

impl Drop for Provider {
    fn drop(&mut self) {
        unsafe { NCryptFreeObject(self.0) };
    }
}

fn check(status: i32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status))
    }
}

fn dword_property(handle: NCRYPT_HANDLE, property: *const u16) -> io::Result<u32> {
    let mut value = 0u32;
    let mut size = 0;
    check(unsafe {
        NCryptGetProperty(
            handle,
            property,
            (&mut value as *mut u32).cast(),
            size_of::<u32>() as u32,
            &mut size,
            0,
        )
    })?;
    if size != size_of::<u32>() as u32 {
        return Err(io::Error::other("unexpected CNG property length"));
    }
    Ok(value)
}

fn set_dword(handle: NCRYPT_KEY_HANDLE, property: *const u16, value: u32) -> io::Result<()> {
    let bytes = value.to_ne_bytes();
    check(unsafe { NCryptSetProperty(handle, property, bytes.as_ptr(), bytes.len() as u32, 0) })
}

#[derive(Clone, Copy)]
enum Profile {
    Apple,
    OpenPgp,
}

impl Profile {
    fn label(self, id: &KeyId) -> Vec<u16> {
        match self {
            Self::Apple => id.windows_label(),
            Self::OpenPgp => format!("NekoDrop.OpenPGP.Auth.P256.v1.{}\0", id.as_str())
                .encode_utf16()
                .collect(),
        }
    }
}

fn open_key(provider: &Provider, id: &KeyId, profile: Profile) -> io::Result<NCRYPT_KEY_HANDLE> {
    let label = profile.label(id);
    let mut key = 0;
    check(unsafe { NCryptOpenKey(provider.0, &mut key, label.as_ptr(), 0, NCRYPT_SILENT_FLAG) })?;
    Ok(key)
}

fn validate_signing_key(key: NCryptKey, profile: Profile) -> io::Result<CngSigningKey> {
    use rustls_cng::rustls::{sign::SigningKey, SignatureAlgorithm};
    if dword_property(key.inner(), NCRYPT_EXPORT_POLICY_PROPERTY)? != 0
        || dword_property(key.inner(), NCRYPT_KEY_USAGE_PROPERTY)? != NCRYPT_ALLOW_SIGNING_FLAG
    {
        return Err(io::Error::other(
            "unexpected CNG key export or usage policy",
        ));
    }
    let signer = CngSigningKey::new(key).map_err(|e| io::Error::other(e.to_string()))?;
    let (algorithm, bits) = match profile {
        Profile::Apple => (SignatureAlgorithm::RSA, 2048),
        Profile::OpenPgp => (SignatureAlgorithm::ECDSA, 256),
    };
    if signer.algorithm() != algorithm || signer.bits() != bits || signer.public_key().is_none() {
        return Err(io::Error::other("unexpected hardware signing key profile"));
    }
    Ok(signer)
}

/// Create a new key. The caller supplies a fresh random id and owns deleting it
/// if certificate enrollment fails. An existing id is never overwritten.
pub fn create(id: &KeyId) -> io::Result<CngSigningKey> {
    create_for(id, Profile::Apple)
}

fn create_for(id: &KeyId, profile: Profile) -> io::Result<CngSigningKey> {
    let provider = Provider::open()?;
    let label = profile.label(id);
    let algorithm = match profile {
        Profile::Apple => NCRYPT_RSA_ALGORITHM,
        Profile::OpenPgp => NCRYPT_ECDSA_P256_ALGORITHM,
    };
    let mut handle = 0;
    check(unsafe {
        NCryptCreatePersistedKey(provider.0, &mut handle, algorithm, label.as_ptr(), 0, 0)
    })?;
    let ready = (|| {
        if matches!(profile, Profile::Apple) {
            set_dword(handle, NCRYPT_LENGTH_PROPERTY, 2048)?;
        }
        // The PCP default is non-exportable; verify the resulting policy below.
        set_dword(handle, NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_ALLOW_SIGNING_FLAG)?;
        check(unsafe { NCryptFinalizeKey(handle, NCRYPT_SILENT_FLAG) })?;
        if matches!(profile, Profile::OpenPgp) {
            // PCP can report zero Length on the just-finalized ECC handle.
            // Validate the persisted key without relaxing the P-256 requirement.
            let persisted = open_key(&provider, id, profile)?;
            return validate_signing_key(NCryptKey::new_owned(persisted), profile).map(Some);
        }
        validate_signing_key(NCryptKey::new_borrowed(handle), profile)?;
        Ok(None)
    })();
    match ready {
        Err(error) => {
            let _ = delete_handle(handle);
            Err(error)
        }
        Ok(Some(signer)) => {
            drop(NCryptKey::new_owned(handle));
            Ok(signer)
        }
        Ok(None) => validate_signing_key(NCryptKey::new_owned(handle), profile),
    }
}

pub fn open(id: &KeyId) -> io::Result<CngSigningKey> {
    let provider = Provider::open()?;
    validate_signing_key(
        NCryptKey::new_owned(open_key(&provider, id, Profile::Apple)?),
        Profile::Apple,
    )
}

pub fn matches_certificate(id: &KeyId, leaf_der: &[u8]) -> io::Result<()> {
    use rustls_cng::rustls::{pki_types::CertificateDer, sign::CertifiedKey};
    let key = CertifiedKey::new(
        vec![CertificateDer::from(leaf_der.to_vec())],
        std::sync::Arc::new(open(id)?),
    );
    key.keys_match().map_err(io::Error::other)
}

pub fn delete(id: &KeyId) -> io::Result<()> {
    let provider = Provider::open()?;
    missing_key_is_ok(open_key(&provider, id, Profile::Apple).and_then(delete_handle))
}

/// The same random reference in the two namespaces can never open or delete
/// the other provider's key. No caller-controlled Windows key names.
pub mod openpgp {
    use super::*;
    pub fn create(id: &KeyId) -> io::Result<CngSigningKey> {
        create_for(id, Profile::OpenPgp)
    }
    pub fn open(id: &KeyId) -> io::Result<CngSigningKey> {
        let provider = Provider::open()?;
        let handle = open_key(&provider, id, Profile::OpenPgp)?;
        validate_signing_key(NCryptKey::new_owned(handle), Profile::OpenPgp)
    }
    pub fn delete(id: &KeyId) -> io::Result<()> {
        let provider = Provider::open()?;
        missing_key_is_ok(open_key(&provider, id, Profile::OpenPgp).and_then(delete_handle))
    }
    /// Sign a raw 32-byte SHA-256 digest with a TPM-backed P-256 OpenPGP key.
    /// Returns ASN.1 DER ECDSA signature (r, s).
    pub fn sign_digest(key: &CngSigningKey, digest: &[u8]) -> io::Result<Vec<u8>> {
        if digest.len() != 32 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let sig = key
            .key()
            .sign(digest, SignaturePadding::None)
            .map_err(|e| io::Error::other(e.to_string()))?;
        if sig.len() != 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected P-256 signature length",
            ));
        }
        crate::external_tpm::der_ecdsa(&sig[..32], &sig[32..])
    }
    #[test]
    fn labels_are_disjoint() {
        let id = KeyId::parse(b"0123456789abcdef0123456789abcdef").unwrap();
        assert_ne!(Profile::OpenPgp.label(&id), Profile::Apple.label(&id));
        assert_eq!(Profile::OpenPgp.label(&id).last(), Some(&0));
    }
}

fn missing_key_is_ok(result: io::Result<()>) -> io::Result<()> {
    match result {
        // An already deleted or reset key does not prevent clearing its profile.
        Err(e)
            if e.raw_os_error()
                .is_some_and(|code| matches!(code as u32, 0x80090011 | 0x80090016)) =>
        {
            Ok(())
        }
        other => other,
    }
}

fn delete_handle(handle: NCRYPT_KEY_HANDLE) -> io::Result<()> {
    // PCP rejects NCRYPT_SILENT_FLAG on deletion; the handle was opened silently.
    let status = unsafe { NCryptDeleteKey(handle, 0) };
    if status != 0 {
        unsafe { NCryptFreeObject(handle) };
    }
    check(status)
}

#[cfg(test)]
#[test]
fn delete_preserves_status_and_only_ignores_missing_keys() {
    for status in [0x80090011u32, 0x80090016] {
        let error = check(status as i32).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(status as i32));
        assert!(missing_key_is_ok(Err(error)).is_ok());
    }
    let permission_denied = 0x80090010u32 as i32;
    assert_eq!(
        missing_key_is_ok(check(permission_denied))
            .unwrap_err()
            .raw_os_error(),
        Some(permission_denied)
    );
}

/// Build the same RSA/SHA-256, CN=AirDrop PKCS#10 request as the software
/// helper, but delegate the signature to the existing PCP key.
pub fn airdrop_csr(key: CngSigningKey) -> io::Result<String> {
    use rcgen::{CertificateParams, DnType, KeyPair, RemoteKeyPair};
    use rustls_cng::rustls::{sign::SigningKey, SignatureScheme};
    use spki::{der::Decode, SubjectPublicKeyInfoRef};

    struct RequestKey {
        signer: CngSigningKey,
        public_key: Vec<u8>,
    }

    impl RemoteKeyPair for RequestKey {
        fn public_key(&self) -> &[u8] {
            &self.public_key
        }

        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
            self.signer
                .choose_scheme(&[SignatureScheme::RSA_PKCS1_SHA256])
                .ok_or(rcgen::Error::RemoteKeyError)?
                .sign(message)
                .map_err(|_| rcgen::Error::RemoteKeyError)
        }

        fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
            &rcgen::PKCS_RSA_SHA256
        }
    }

    let spki = key
        .public_key()
        .ok_or_else(|| io::Error::other("missing CNG public key"))?;
    let spki = SubjectPublicKeyInfoRef::from_der(spki.as_ref())
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    let public_key = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| io::Error::other("unaligned CNG public key"))?
        .to_vec();
    let request_key = KeyPair::from_remote(Box::new(RequestKey {
        signer: key,
        public_key,
    }))
    .map_err(io::Error::other)?;
    let mut params = CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, "AirDrop");
    params
        .serialize_request(&request_key)
        .and_then(|request| request.pem())
        .map_err(io::Error::other)
}

/// Read exactly one canonical key id; cap the input before allocating.
pub fn read_key_id(path: &std::path::Path) -> io::Result<KeyId> {
    use std::io::Read;
    let mut bytes = Vec::with_capacity(33);
    std::fs::File::open(path)?
        .take(33)
        .read_to_end(&mut bytes)?;
    KeyId::parse(&bytes)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid TPM key reference"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::{
        rand::{SecureRandom, SystemRandom},
        signature,
    };
    use rustls_cng::rustls::{sign::SigningKey, SignatureScheme};
    use spki::{der::Decode, SubjectPublicKeyInfoRef};

    #[test]
    #[ignore = "requires a Windows TPM; briefly creates a random per-user PCP test key"]
    fn platform_key_reopens_signs_and_builds_csr() {
        let mut random = [0u8; 16];
        SystemRandom::new().fill(&mut random).unwrap();
        let label = random
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let id = KeyId::parse(label.as_bytes()).unwrap();
        let created = create(&id).unwrap();
        let exercise = (|| -> Result<(), String> {
            let opened = open(&id).map_err(|e| e.to_string())?;
            let public = opened.public_key().ok_or("missing public key")?;
            if Some(&public) != created.public_key().as_ref() {
                return Err("reopened key does not match the created key".into());
            }
            let public =
                SubjectPublicKeyInfoRef::from_der(public.as_ref()).map_err(|e| e.to_string())?;
            let public = public
                .subject_public_key
                .as_bytes()
                .ok_or("invalid public key bits")?;
            let message = b"NekoDrop TPM signing smoke test";
            for (scheme, algorithm) in [
                (
                    SignatureScheme::RSA_PKCS1_SHA256,
                    &signature::RSA_PKCS1_2048_8192_SHA256,
                ),
                (
                    SignatureScheme::RSA_PSS_SHA256,
                    &signature::RSA_PSS_2048_8192_SHA256,
                ),
            ] {
                let signature = opened
                    .choose_scheme(&[scheme])
                    .ok_or("no RSA signature scheme")?
                    .sign(message)
                    .map_err(|e| e.to_string())?;
                signature::UnparsedPublicKey::new(algorithm, public)
                    .verify(message, &signature)
                    .map_err(|_| "invalid TPM signature")?;
            }
            if !airdrop_csr(opened)
                .map_err(|e| e.to_string())?
                .starts_with("-----BEGIN CERTIFICATE REQUEST-----")
            {
                return Err("CSR was not serialized".into());
            }
            Ok(())
        })();
        drop(created);
        let cleanup = delete(&id);
        assert!(cleanup.is_ok(), "could not delete test key: {cleanup:?}");
        assert!(
            exercise.is_ok(),
            "TPM signing smoke test failed: {exercise:?}"
        );
        assert!(open(&id).is_err(), "deleted key is still accessible");
        delete(&id).expect("a second deletion should succeed when the key is already gone");
    }
}
