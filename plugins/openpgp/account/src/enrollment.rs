// SPDX-License-Identifier: GPL-2.0-only
//! Offline enrollment. Compare both fingerprints over an independent channel.
//! An invitation is held by the administrator, never reconstructed from a reply.
use crate::{
    admin::{AdminKey, AdminVault},
    device::{p256_device, sign_update, Change},
    history::State,
    primary::{bind_device, PrimarySigner},
    profile, Error,
};
use p256::{
    ecdsa::{signature::Verifier, Signature, VerifyingKey},
    pkcs8::DecodePublicKey,
};
use pgp::{
    composed::{Deserializable, SignedPublicKey, SignedPublicSubKey},
    packet::PublicSubkey,
    ser::Serialize,
    types::{KeyDetails, Timestamp},
};

const DOMAIN: &[u8] = b"OTI/1 device enrollment\0";
const TTL: u32 = 900;
const BAD: Error = Error::InvalidMaterial;

pub struct Invitation {
    owner: [u8; 32],
    nonce: [u8; 32],
    issued: u32,
}
impl Invitation {
    pub fn new(owner: [u8; 32]) -> Self {
        Self {
            owner,
            nonce: rand::random(),
            issued: Timestamp::now().as_secs(),
        }
    }
    pub fn encode(&self) -> Vec<u8> {
        [DOMAIN, &self.owner, &self.nonce, &self.issued.to_be_bytes()].concat()
    }
    fn current(&self) -> bool {
        Timestamp::now()
            .as_secs()
            .checked_sub(self.issued)
            .is_some_and(|age| age < TTL)
    }
    pub fn verify(self, response: &[u8]) -> Result<Reviewed, Error> {
        if !self.current() {
            return Err(BAD);
        }
        let prefix = self.encode();
        let body = response.strip_prefix(prefix.as_slice()).ok_or(BAD)?;
        // Canonical uncompressed P-256 SPKI, followed by a DER ECDSA signature.
        if !(103..=167).contains(&body.len()) {
            return Err(BAD);
        }
        let created = u32::from_be_bytes(body[..4].try_into().map_err(|_| BAD)?);
        if created < self.issued || created > Timestamp::now().as_secs() {
            return Err(BAD);
        }
        let spki = &body[4..95];
        let key = VerifyingKey::from_public_key_der(spki).map_err(|_| BAD)?;
        let signature = Signature::from_der(&body[95..]).map_err(|_| BAD)?;
        key.verify(&response[..prefix.len() + 95], &signature)
            .map_err(|_| BAD)?;
        let device = p256_device(spki, Timestamp::from_secs(created))?;
        Ok(Reviewed {
            invite: self,
            device,
        })
    }
}

pub struct Reviewed {
    invite: Invitation,
    device: PublicSubkey,
}
impl Reviewed {
    pub fn device(&self) -> String {
        self.device.fingerprint().to_string()
    }
    pub fn owner(&self) -> [u8; 32] {
        self.invite.owner
    }
    /// Consume the exact reviewed request. Caller must check the local revocation
    /// store and obtain separate user approval before unsealing the admin key.
    pub fn approve(
        self,
        local: &[u8],
        approved: &str,
        vault: &AdminVault,
        key: &AdminKey,
        root: &std::path::Path,
    ) -> Result<Vec<u8>, Error> {
        let p = profile::inspect(local)?;
        let fp: [u8; 32] = self
            .device
            .fingerprint()
            .as_bytes()
            .try_into()
            .map_err(|_| BAD)?;
        if !self.invite.current()
            || self.device() != approved
            || p.primary_fp != self.owner()
            || !matches!(p.state, State::Active { .. })
            || p.device_fp == fp
            || profile::locally_revoked(root, &p.primary_fp, &fp)
            || profile::locally_revoked(root, &p.primary_fp, &p.device_fp)
        {
            return Err(BAD);
        }
        let mut cert = SignedPublicKey::from_bytes(local).map_err(|_| BAD)?;
        if cert.public_subkeys[0].key.public_params() == self.device.public_params() {
            return Err(BAD);
        }
        let until = Timestamp::now()
            .as_secs()
            .checked_add(365 * 86400)
            .ok_or(BAD)?;
        let signature = sign_update(
            vault,
            &p.account,
            key,
            &self.device,
            approved,
            Change::AuthorizeUntil(until),
        )?;
        cert.public_subkeys = vec![SignedPublicSubKey::new(self.device, vec![signature])];
        let bytes = cert.to_bytes().map_err(|_| Error::Encoding)?;
        let checked = profile::inspect(&bytes)?;
        if checked.primary_fp != p.primary_fp
            || checked.device_fp != fp
            || checked.state != (State::Active { until })
        {
            return Err(BAD);
        }
        Ok(bytes)
    }

    /// Approve the reviewed device using a TPM-backed primary key instead of an
    /// AdminVault. The primary signs a fresh one-year authentication binding.
    pub fn approve_with_signer(
        self,
        local: &[u8],
        approved: &str,
        signer: &PrimarySigner,
        root: &std::path::Path,
    ) -> Result<Vec<u8>, Error> {
        let p = profile::inspect(local)?;
        let fp: [u8; 32] = self
            .device
            .fingerprint()
            .as_bytes()
            .try_into()
            .map_err(|_| BAD)?;
        if !self.invite.current()
            || self.device() != approved
            || p.primary_fp != self.owner()
            || !matches!(p.state, State::Active { .. })
            || p.device_fp == fp
            || profile::locally_revoked(root, &p.primary_fp, &fp)
            || profile::locally_revoked(root, &p.primary_fp, &p.device_fp)
            || signer.public_key().fingerprint().as_bytes() != &p.primary_fp
        {
            return Err(BAD);
        }
        let until = Timestamp::now()
            .as_secs()
            .checked_add(365 * 86400)
            .ok_or(BAD)?;
        bind_device(local, &self.device, signer, until)
    }
}

#[cfg(windows)]
impl crate::windows::Pending {
    /// Persist only the reviewed account's binding for this provisional TPM key.
    pub fn finish_enrollment(
        self,
        owner: &[u8; 32],
        bytes: &[u8],
        root: &std::path::Path,
        save: impl FnOnce(&crate::windows::Reference) -> std::io::Result<()>,
    ) -> std::io::Result<crate::windows::Reference> {
        use std::io::ErrorKind::InvalidData;
        let p = profile::inspect(bytes).map_err(|_| InvalidData)?;
        if p.primary_fp != *owner
            || !matches!(p.state, State::Active { .. })
            || profile::locally_revoked(root, owner, &p.device_fp)
        {
            return Err(InvalidData.into());
        }
        let cert = SignedPublicKey::from_bytes(bytes).map_err(|_| InvalidData)?;
        let approved = &cert.public_subkeys[0].key;
        self.commit(approved, |reference| {
            drop(reference.open(approved)?);
            save(reference)
        })
    }

    pub fn enrollment_fingerprint(&self) -> String {
        self.public_key().fingerprint().to_string()
    }

    pub fn enrollment_response(
        &self,
        invitation: &[u8],
        expected: &[u8; 32],
    ) -> Result<Vec<u8>, Error> {
        use rustls_cng::rustls::SignatureScheme;
        let body = invitation.strip_prefix(DOMAIN).ok_or(BAD)?;
        if body.len() != 68 || &body[..32] != expected {
            return Err(BAD);
        }
        let issued = u32::from_be_bytes(body[64..].try_into().map_err(|_| BAD)?);
        let created = self.public_key().created_at().as_secs();
        if created < issued
            || !Timestamp::now()
                .as_secs()
                .checked_sub(issued)
                .is_some_and(|age| age < TTL)
        {
            return Err(BAD);
        }
        let key = self.enrollment_signer().map_err(|_| BAD)?;
        let spki = key.public_key().ok_or(BAD)?;
        if spki.as_ref().len() != 91 {
            return Err(BAD);
        }
        let mut response = [invitation, &created.to_be_bytes(), spki.as_ref()].concat();
        let sig = key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .ok_or(BAD)?
            .sign(&response)
            .map_err(|_| BAD)?;
        response.extend_from_slice(&sig);
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::{
        ecdsa::{signature::Signer, SigningKey},
        pkcs8::EncodePublicKey,
    };
    #[cfg(windows)]
    #[test]
    #[ignore = "creates and removes two isolated user TPM keys"]
    fn tpm_enrollment_round_trip() {
        use crate::windows::Pending;
        use nekodrop_appleid_tpm::signing::openpgp;
        let admin = AdminKey::generate();
        let (account, vault) =
            crate::admin::create_primary(&crate::RecoveryCode::generate(), &admin).unwrap();
        let primary = Pending::begin().unwrap();
        let local = profile::bind_local(&account, &vault, &admin, &primary).unwrap();
        let owner = profile::inspect(&local).unwrap().primary_fp;
        let invite = Invitation::new(owner);
        let joining = Pending::begin().unwrap();
        let fp = joining.enrollment_fingerprint();
        let response = joining
            .enrollment_response(&invite.encode(), &owner)
            .unwrap();
        let reviewed = invite.verify(&response).unwrap();
        assert_eq!(reviewed.device(), fp);
        let root = std::env::temp_dir().join(format!("oti-hardware-{}", rand::random::<u64>()));
        let cert = reviewed
            .approve(&local, &fp, &vault, &admin, &root)
            .unwrap();
        let reference = joining
            .finish_enrollment(&owner, &cert, &root, |_| Ok(()))
            .unwrap();
        let signer = profile::open_device(
            &cert,
            reference.id.as_str().as_bytes(),
            reference.created.as_secs(),
        );
        let reopened = signer.is_ok();
        drop(signer);
        openpgp::delete(&reference.id).unwrap();
        assert!(reopened);
        assert!(openpgp::open(&reference.id).is_err());
    }

    #[test]
    fn enrollment_requires_fresh_challenge_and_exact_key() {
        let key = SigningKey::from_slice(&[7; 32]).unwrap();
        let spki = key.verifying_key().to_public_key_der().unwrap();
        let admin = AdminKey::generate();
        let (account, vault) =
            crate::admin::create_primary(&crate::RecoveryCode::generate(), &admin).unwrap();
        let first = SigningKey::from_slice(&[8; 32]).unwrap();
        let first_spki = first.verifying_key().to_public_key_der().unwrap();
        let first_device = p256_device(first_spki.as_bytes(), Timestamp::now()).unwrap();
        let local = profile::bind(&account, &vault, &admin, &first_device).unwrap();
        let owner = profile::inspect(&local).unwrap().primary_fp;
        let root = std::env::temp_dir().join(format!("oti-join-{}", rand::random::<u64>()));
        let invite = Invitation::new(owner);
        let mut request = invite.encode();
        request.extend_from_slice(&invite.issued.to_be_bytes());
        request.extend_from_slice(spki.as_bytes());
        let sig: Signature = key.sign(&request);
        request.extend_from_slice(sig.to_der().as_bytes());
        assert!(Invitation::new(owner).verify(&request).is_err());
        let copy = || Invitation { ..invite };
        let mut expired = copy();
        expired.issued -= TTL;
        assert!(!expired.current());
        for i in [
            DOMAIN.len(),
            DOMAIN.len() + 32,
            invite.encode().len() + 65,
            request.len() - 1,
        ] {
            let mut altered = request.clone();
            altered[i] ^= 1;
            assert!(copy().verify(&altered).is_err());
        }
        assert!(copy().verify(&request[..request.len() - 1]).is_err());
        let expected = p256_device(spki.as_bytes(), Timestamp::from_secs(invite.issued)).unwrap();
        let fingerprint = expected.fingerprint().to_string();
        let reviewed = copy().verify(&request).unwrap();
        assert_eq!(reviewed.device(), fingerprint);
        assert!(reviewed
            .approve(&local, "wrong", &vault, &admin, &root)
            .is_err());
        let signed = copy()
            .verify(&request)
            .unwrap()
            .approve(&local, &fingerprint, &vault, &admin, &root)
            .unwrap();
        let peer = profile::inspect(&signed).unwrap();
        assert_eq!(peer.primary_fp, owner);
        assert_eq!(peer.device, fingerprint);
        assert_eq!(peer.spki, spki.as_bytes());
        let revoked = profile::revoke(&signed, &owner, &peer.device_fp, &vault, &admin).unwrap();
        profile::import_revocation(&root, &revoked).unwrap();
        assert!(invite
            .verify(&request)
            .unwrap()
            .approve(&local, &fingerprint, &vault, &admin, &root)
            .is_err());
        std::fs::remove_dir_all(root).unwrap();
    }
}
