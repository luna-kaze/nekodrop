// SPDX-License-Identifier: GPL-2.0-only
//! Per-user PCP enrollment. The primary key is never supplied to this module.
use crate::device::p256_device;
use nekodrop_appleid_tpm::{signing::openpgp as pcp, KeyId};
use pgp::{
    packet::PublicSubkey,
    types::{KeyDetails, Timestamp},
};
use rustls_cng::{
    rustls::{sign::SigningKey, SignatureScheme},
    signer::CngSigningKey,
};
use std::{io, sync::Arc};

/// Only the opaque reference and original creation time are stored locally.
/// The expected public subkey must come from a separately validated binding.
pub struct Reference {
    pub id: KeyId,
    pub created: Timestamp,
}

fn public_part(signer: &CngSigningKey, created: Timestamp) -> io::Result<PublicSubkey> {
    if signer
        .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
        .is_none()
    {
        return Err(io::Error::other("P-256 TLS signing unavailable"));
    }
    let spki = signer
        .public_key()
        .ok_or_else(|| io::Error::other("missing PCP public key"))?;
    p256_device(spki.as_ref(), created).map_err(|_| io::Error::other("unexpected PCP public key"))
}

/// Enrollment is provisional until the main device returns a valid binding and
/// the caller durably saves the reference. Cancellation rolls back the key.
#[must_use]
pub struct Pending {
    reference: Option<Reference>,
    public: PublicSubkey,
}

impl Pending {
    pub fn begin() -> io::Result<Self> {
        let id = KeyId::random()?;
        let signer = pcp::create(&id)?;
        let created = Timestamp::now();
        let public = public_part(&signer, created);
        drop(signer);
        match public {
            Ok(public) => Ok(Self {
                reference: Some(Reference { id, created }),
                public,
            }),
            Err(e) => {
                pcp::delete(&id)?;
                Err(e)
            }
        }
    }

    /// Open the provisional signing handle without transferring key ownership.
    pub fn enrollment_signer(&self) -> io::Result<Arc<dyn SigningKey>> {
        self.reference
            .as_ref()
            .ok_or(io::ErrorKind::InvalidInput)?
            .open(&self.public)
    }

    pub fn public_key(&self) -> &PublicSubkey {
        &self.public
    }

    /// The persistence callback must be atomic and user-private. It is never
    /// invoked if the approved device differs from the generated device.
    pub fn commit(
        mut self,
        approved: &PublicSubkey,
        save: impl FnOnce(&Reference) -> io::Result<()>,
    ) -> io::Result<Reference> {
        if approved.fingerprint() != self.public.fingerprint() {
            return Err(io::Error::other("enrollment binding mismatch"));
        }
        save(self.reference.as_ref().expect("pending key"))?;
        Ok(self.reference.take().expect("pending key"))
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        if let Some(reference) = self.reference.take() {
            let _ = pcp::delete(&reference.id);
        }
    }
}

impl Reference {
    /// Reconstruct the full OpenPGP fingerprint before returning a TLS signer.
    pub fn open(&self, approved: &PublicSubkey) -> io::Result<Arc<dyn SigningKey>> {
        let signer = pcp::open(&self.id)?;
        if public_part(&signer, self.created)?.fingerprint() != approved.fingerprint() {
            return Err(io::Error::other("device reference mismatch"));
        }
        Ok(Arc::new(signer))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "requires a Windows TPM with ECDSA P-256; creates and removes a test key"]
    fn provisional_key_signs_and_is_removed_on_cancel() {
        let pending = Pending::begin().unwrap();
        let reference = pending.reference.as_ref().unwrap();
        let id = reference.id.clone();
        let key = reference.open(pending.public_key()).unwrap();
        let signer = key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .unwrap();
        let msg = b"OTI isolated enrollment self-test";
        let signature = signer.sign(msg).unwrap();
        use p256::{
            ecdsa::{signature::Verifier, Signature, VerifyingKey},
            pkcs8::DecodePublicKey,
        };
        let verifier =
            VerifyingKey::from_public_key_der(key.public_key().unwrap().as_ref()).unwrap();
        verifier
            .verify(msg, &Signature::from_der(&signature).unwrap())
            .unwrap();
        drop(signer);
        drop(key);
        drop(pending);
        assert!(pcp::open(&id).is_err());
    }
}
