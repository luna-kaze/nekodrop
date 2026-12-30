// SPDX-License-Identifier: GPL-2.0-only
//! P-256 OpenPGP primary signatures backed by an external signer.
//! No primary secret key is persisted by this module.
use crate::{
    device::{sign_update_with_signer, Change},
    history::State,
    Error,
};
use pgp::{
    composed::{Deserializable, SignedKeyDetails, SignedPublicKey, SignedPublicSubKey},
    crypto::{hash::HashAlgorithm, public_key::PublicKeyAlgorithm},
    errors::Error as PgpError,
    packet::{
        KeyFlags, PublicKey, PublicSubkey, SignatureConfig, SignatureType, Subpacket, SubpacketData,
    },
    ser::Serialize,
    types::{
        EcdsaPublicParams, KeyDetails, KeyVersion, Mpi, Password, PublicParams, SignatureBytes,
        SigningKey, Timestamp,
    },
};
use std::sync::Arc;

/// Signs a 32-byte SHA-256 digest with the TPM-backed P-256 primary key and
/// returns an ASN.1 DER ECDSA signature.
pub type DigestSign = Arc<dyn Fn(&[u8]) -> Result<Vec<u8>, Error> + Send + Sync>;

pub struct PrimarySigner {
    public: PublicKey,
    sign: DigestSign,
}
impl std::fmt::Debug for PrimarySigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrimarySigner(<TPM-backed P-256>)")
    }
}

impl PrimarySigner {
    pub fn new(public: PublicKey, sign: DigestSign) -> Self {
        Self { public, sign }
    }
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }
    pub(crate) fn from_certificate(certificate: &[u8], sign: DigestSign) -> Result<Self, Error> {
        let cert = SignedPublicKey::from_bytes(certificate).map_err(|_| Error::InvalidMaterial)?;
        cert.verify_bindings().map_err(|_| Error::InvalidMaterial)?;
        if !matches!(
            cert.primary_key.public_params(),
            PublicParams::ECDSA(EcdsaPublicParams::P256 { .. })
        ) {
            return Err(Error::InvalidMaterial);
        }
        Ok(Self {
            public: cert.primary_key,
            sign,
        })
    }
    fn digest_sign(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        if data.len() != 32 {
            return Err(Error::InvalidMaterial);
        }
        (self.sign)(data)
    }
}

impl KeyDetails for PrimarySigner {
    fn version(&self) -> KeyVersion {
        self.public.version()
    }
    fn legacy_key_id(&self) -> pgp::types::KeyId {
        self.public.legacy_key_id()
    }
    fn fingerprint(&self) -> pgp::types::Fingerprint {
        self.public.fingerprint()
    }
    fn algorithm(&self) -> PublicKeyAlgorithm {
        self.public.algorithm()
    }
    fn created_at(&self) -> Timestamp {
        self.public.created_at()
    }
    fn legacy_v3_expiration_days(&self) -> Option<u16> {
        self.public.legacy_v3_expiration_days()
    }
    fn public_params(&self) -> &PublicParams {
        self.public.public_params()
    }
}

impl SigningKey for PrimarySigner {
    fn sign(
        &self,
        _: &Password,
        hash: HashAlgorithm,
        data: &[u8],
    ) -> Result<SignatureBytes, PgpError> {
        if hash != HashAlgorithm::Sha256 {
            return Err(PgpError::Message {
                message: "unsupported primary signature hash".into(),
                backtrace: None,
            });
        }
        let der = self.digest_sign(data).map_err(|_| PgpError::Message {
            message: "TPM primary digest signing failed".into(),
            backtrace: None,
        })?;
        let (r, s) = parse_der_ecdsa(&der).ok_or_else(|| PgpError::Message {
            message: "invalid primary ECDSA signature".into(),
            backtrace: None,
        })?;
        Ok(SignatureBytes::Mpis(vec![
            Mpi::from_slice(r),
            Mpi::from_slice(s),
        ]))
    }
    fn hash_alg(&self) -> HashAlgorithm {
        HashAlgorithm::Sha256
    }
}

fn parse_der_ecdsa(der: &[u8]) -> Option<(&[u8], &[u8])> {
    if der.len() < 8 || der[0] != 0x30 || der[1] as usize + 2 != der.len() {
        return None;
    }
    let mut pos = 2usize;
    let read_integer = |pos: &mut usize| -> Option<&[u8]> {
        if *pos + 2 > der.len() || der[*pos] != 0x02 {
            return None;
        }
        let len = der[*pos + 1] as usize;
        let start = pos.checked_add(2)?;
        let end = start.checked_add(len)?;
        if end > der.len() {
            return None;
        }
        *pos = end;
        let mut bytes = &der[start..end];
        while bytes.len() > 1 && bytes[0] == 0 {
            bytes = &bytes[1..];
        }
        (!bytes.is_empty() && bytes.len() <= 32 && bytes.iter().any(|&b| b != 0)).then_some(bytes)
    };
    let r = read_integer(&mut pos)?;
    let s = read_integer(&mut pos)?;
    (pos == der.len()).then_some((r, s))
}

/// Build a v6 ECDSA P-256 primary, sign its direct self-signature through
/// `sign_digest`, and return the canonical transferable public certificate.
pub fn create_certificate(
    spki: &[u8],
    created: Timestamp,
    sign_digest: DigestSign,
) -> Result<Vec<u8>, Error> {
    use p256::pkcs8::DecodePublicKey;
    let key = p256::PublicKey::from_public_key_der(spki).map_err(|_| Error::InvalidMaterial)?;
    let public = PublicKey::new(
        KeyVersion::V6,
        PublicKeyAlgorithm::ECDSA,
        created,
        None,
        PublicParams::ECDSA(EcdsaPublicParams::P256 { key }),
    )
    .map_err(|_| Error::InvalidMaterial)?;
    let signer = PrimarySigner::new(public.clone(), sign_digest);
    let mut rng = rand::rng();
    let mut config = SignatureConfig::from_key(&mut rng, &signer, SignatureType::Key)
        .map_err(|_| Error::Generation)?;
    let mut flags = KeyFlags::default();
    flags.set_certify(true);
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now()))
            .map_err(|_| Error::Generation)?,
        Subpacket::regular(SubpacketData::IssuerFingerprint(public.fingerprint()))
            .map_err(|_| Error::Generation)?,
        Subpacket::regular(SubpacketData::KeyFlags(flags)).map_err(|_| Error::Generation)?,
    ];
    let self_signature = config
        .sign_key(&signer, &Password::empty(), &public)
        .map_err(|_| Error::Generation)?;
    let details = SignedKeyDetails::new(vec![], vec![self_signature], vec![], vec![]);
    let cert = SignedPublicKey::new(public, details, vec![]);
    cert.verify_bindings().map_err(|_| Error::InvalidMaterial)?;
    let bytes = cert.to_bytes().map_err(|_| Error::Encoding)?;
    Ok(bytes)
}

/// Create a canonical primary certificate with no device subkey yet.
pub fn inspect_primary(bytes: &[u8]) -> Result<PublicKey, Error> {
    let cert = SignedPublicKey::from_bytes(bytes).map_err(|_| Error::InvalidMaterial)?;
    cert.verify_bindings().map_err(|_| Error::InvalidMaterial)?;
    if !matches!(
        cert.primary_key.public_params(),
        PublicParams::ECDSA(EcdsaPublicParams::P256 { .. })
    ) {
        return Err(Error::InvalidMaterial);
    }
    Ok(cert.primary_key)
}

pub fn signer_for_certificate(
    certificate: &[u8],
    sign: DigestSign,
) -> Result<PrimarySigner, Error> {
    PrimarySigner::from_certificate(certificate, sign)
}

/// Create a new non-exportable P-256 primary key in the local TPM (Windows PCP).
/// Returns its opaque reference, SPKI and a raw SHA-256 digest signer.
#[cfg(windows)]
pub fn create_tpm_primary() -> Result<(nekodrop_appleid_tpm::KeyId, Vec<u8>, DigestSign), Error> {
    use nekodrop_appleid_tpm::{signing::openpgp as pcp, KeyId};
    use rustls_cng::rustls::sign::SigningKey as _;
    let id = KeyId::random().map_err(|_| Error::Generation)?;
    let key = Arc::new(pcp::create(&id).map_err(|_| Error::Generation)?);
    let spki = key
        .public_key()
        .ok_or(Error::InvalidMaterial)?
        .as_ref()
        .to_vec();
    let signer = Arc::clone(&key);
    let sign: DigestSign = Arc::new(move |digest| {
        pcp::sign_digest(&signer, digest).map_err(|_| Error::InvalidMaterial)
    });
    Ok((id, spki, sign))
}

/// Reopen an existing TPM P-256 primary key and bind it to the public
/// certificate whose primary fingerprint it represents.
/// Create the TPM-resident P-256 primary and its direct self-signed OpenPGP
/// certificate in one operation. Cleans up the PCP key if certificate creation fails.
#[cfg(windows)]
pub fn create_tpm_primary_certificate(
) -> Result<(nekodrop_appleid_tpm::KeyId, u32, Vec<u8>, PrimarySigner), Error> {
    let (id, spki, sign) = create_tpm_primary()?;
    let made = (|| -> Result<(u32, Vec<u8>, PrimarySigner), Error> {
        let created = Timestamp::now();
        let certificate = create_certificate(&spki, created, sign.clone())?;
        let signer = signer_for_certificate(&certificate, sign)?;
        Ok((created.as_secs(), certificate, signer))
    })();
    match made {
        Ok((created, certificate, signer)) => Ok((id, created, certificate, signer)),
        Err(error) => {
            let _ = delete_tpm_primary(id.as_str().as_bytes());
            Err(error)
        }
    }
}

#[cfg(windows)]
pub fn open_tpm_primary_signer(certificate: &[u8], id: &[u8]) -> Result<PrimarySigner, Error> {
    use nekodrop_appleid_tpm::{signing::openpgp as pcp, KeyId};
    let id = KeyId::parse(id).ok_or(Error::InvalidMaterial)?;
    let key = Arc::new(pcp::open(&id).map_err(|_| Error::InvalidMaterial)?);
    let sign: DigestSign =
        Arc::new(move |digest| pcp::sign_digest(&key, digest).map_err(|_| Error::InvalidMaterial));
    signer_for_certificate(certificate, sign)
}

#[cfg(windows)]
pub fn delete_tpm_primary(id: &[u8]) -> Result<(), Error> {
    use nekodrop_appleid_tpm::{signing::openpgp as pcp, KeyId};
    let id = KeyId::parse(id).ok_or(Error::InvalidMaterial)?;
    pcp::delete(&id).map_err(|_| Error::Generation)
}

/// Bind one device authentication subkey to a primary certificate using the
/// TPM-backed primary signer. The result contains only that device subkey.
pub fn bind_device(
    primary_certificate: &[u8],
    device: &PublicSubkey,
    signer: &PrimarySigner,
    until: u32,
) -> Result<Vec<u8>, Error> {
    let primary = inspect_primary(primary_certificate)?;
    if primary.fingerprint() != signer.public.fingerprint()
        || primary.public_params() != signer.public.public_params()
    {
        return Err(Error::InvalidMaterial);
    }
    let fingerprint = device.fingerprint().to_string();
    let sig = sign_update_with_signer(
        signer,
        &primary,
        device,
        &fingerprint,
        Change::AuthorizeUntil(until),
    )?;
    let mut cert =
        SignedPublicKey::from_bytes(primary_certificate).map_err(|_| Error::InvalidMaterial)?;
    cert.public_subkeys = vec![SignedPublicSubKey::new(device.clone(), vec![sig])];
    let bytes = cert.to_bytes().map_err(|_| Error::Encoding)?;
    let checked = crate::profile::inspect(&bytes)?;
    if checked.account != primary.fingerprint().to_string()
        || checked.device != fingerprint
        || checked.state != (State::Active { until })
    {
        return Err(Error::InvalidMaterial);
    }
    Ok(bytes)
}

/// Add or replace one `[A]` subkey in a full account certificate. Other
/// device `[A]` subkeys already in the certificate stay intact.
pub fn add_device(
    certificate: &[u8],
    device: &PublicSubkey,
    signer: &PrimarySigner,
    until: u32,
) -> Result<Vec<u8>, Error> {
    let primary = inspect_primary(certificate)?;
    if primary.fingerprint() != signer.public.fingerprint()
        || primary.public_params() != signer.public.public_params()
    {
        return Err(Error::InvalidMaterial);
    }
    let fingerprint = device.fingerprint().to_string();
    let sig = sign_update_with_signer(
        signer,
        &primary,
        device,
        &fingerprint,
        Change::AuthorizeUntil(until),
    )?;
    let mut cert = SignedPublicKey::from_bytes(certificate).map_err(|_| Error::InvalidMaterial)?;
    cert.public_subkeys
        .retain(|s| s.key.fingerprint() != device.fingerprint());
    cert.public_subkeys
        .push(SignedPublicSubKey::new(device.clone(), vec![sig]));
    let bytes = cert.to_bytes().map_err(|_| Error::Encoding)?;
    let checked = crate::contacts::validate_certificate_device(
        &bytes,
        &crate::fingerprint::Fingerprint::from_pgp(&device.fingerprint())
            .ok_or(Error::InvalidMaterial)?,
        Timestamp::now().as_secs(),
    )
    .map_err(|_| Error::InvalidMaterial)?;
    if !checked
        .primary
        .to_string()
        .eq_ignore_ascii_case(&primary.fingerprint().to_string())
    {
        return Err(Error::InvalidMaterial);
    }
    Ok(bytes)
}

pub fn revoke_device(
    bytes: &[u8],
    owner: &[u8; 32],
    approved: &[u8; 32],
    signer: &PrimarySigner,
) -> Result<Vec<u8>, Error> {
    let p = crate::profile::inspect(bytes)?;
    if p.primary_fp != *owner
        || p.device_fp != *approved
        || !matches!(p.state, State::Active { .. } | State::Expired)
        || !signer
            .public
            .fingerprint()
            .to_string()
            .eq_ignore_ascii_case(&p.account)
    {
        return Err(Error::InvalidMaterial);
    }
    let mut cert = SignedPublicKey::from_bytes(bytes).map_err(|_| Error::InvalidMaterial)?;
    let device = &mut cert.public_subkeys[0];
    let sig = sign_update_with_signer(
        signer,
        &cert.primary_key,
        &device.key,
        &p.device,
        Change::Revoke,
    )?;
    device.signatures.push(sig);
    let update = cert.to_bytes().map_err(|_| Error::Encoding)?;
    if crate::profile::inspect(&update)?.state != State::Revoked {
        return Err(Error::InvalidMaterial);
    }
    Ok(update)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
    use p256::pkcs8::EncodePublicKey;

    fn software_p256() -> (SigningKey, Vec<u8>) {
        let key = loop {
            let bytes = rand::random::<[u8; 32]>();
            if let Ok(key) = SigningKey::from_slice(&bytes) {
                break key;
            }
        };
        let spki = key
            .verifying_key()
            .to_public_key_der()
            .unwrap()
            .as_bytes()
            .to_vec();
        (key, spki)
    }

    #[test]
    fn tpm_style_primary_signs_binding_and_revocation() {
        let (key, spki) = software_p256();
        let key = Arc::new(key);
        let sign_digest: DigestSign = {
            let key = Arc::clone(&key);
            Arc::new(move |digest| {
                key.sign_prehash(digest)
                    .map(|sig: Signature| sig.to_der().as_bytes().to_vec())
                    .map_err(|_| Error::InvalidMaterial)
            })
        };
        let cert = create_certificate(&spki, Timestamp::now(), Arc::clone(&sign_digest)).unwrap();
        let primary = inspect_primary(&cert).unwrap();
        let signer = signer_for_certificate(&cert, sign_digest).unwrap();
        let (_, device_spki) = software_p256();
        let device = crate::device::p256_device(&device_spki, Timestamp::now()).unwrap();
        let until = Timestamp::now().as_secs() + 365 * 86400;
        let bound = bind_device(&cert, &device, &signer, until).unwrap();
        let p = crate::profile::inspect(&bound).unwrap();
        assert_eq!(p.account, primary.fingerprint().to_string());
        assert_eq!(p.device, device.fingerprint().to_string());
        assert_eq!(p.state, State::Active { until });
        let revoked = revoke_device(&bound, &p.primary_fp, &p.device_fp, &signer).unwrap();
        assert_eq!(
            crate::profile::inspect(&revoked).unwrap().state,
            State::Revoked
        );
    }

    #[test]
    fn managed_device_extension_rejects_rollback_and_parallel_branches() {
        let (key, spki) = software_p256();
        let sign: DigestSign = Arc::new(move |digest| {
            key.sign_prehash(digest)
                .map(|sig: Signature| sig.to_der().as_bytes().to_vec())
                .map_err(|_| Error::InvalidMaterial)
        });
        let base = create_certificate(&spki, Timestamp::now(), sign.clone()).unwrap();
        let signer = signer_for_certificate(&base, sign).unwrap();
        let now = Timestamp::now().as_secs();
        let append = |cert: &[u8]| {
            let (_, spki) = software_p256();
            let key = crate::device::p256_device(&spki, Timestamp::now()).unwrap();
            add_device(cert, &key, &signer, now + 86400).unwrap()
        };
        let original = append(&base);
        let branch_a = append(&original);
        let branch_b = append(&original);
        let check = |old: &[u8], next: &[u8]| {
            crate::contacts::is_device_extension(old, next, Timestamp::now().as_secs()).unwrap()
        };
        assert!(check(&original, &branch_a));
        assert!(!check(&branch_a, &original));
        assert!(!check(&branch_a, &branch_a));
        assert!(!check(&branch_a, &branch_b));
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "creates and deletes a disposable TPM PCP P-256 primary key"]
    fn hardware_tpm_primary_signs_binding_and_revocation() {
        use nekodrop_appleid_tpm::{signing::openpgp as pcp, KeyId};
        use rustls_cng::rustls::sign::SigningKey as _;

        let id = KeyId::random().unwrap();
        let key = Arc::new(pcp::create(&id).unwrap());
        let spki = key.public_key().unwrap().as_ref().to_vec();
        let sign_digest: DigestSign = {
            let key = Arc::clone(&key);
            Arc::new(move |digest| {
                pcp::sign_digest(&key, digest).map_err(|_| Error::InvalidMaterial)
            })
        };
        let result = (|| -> Result<(), Error> {
            let cert = create_certificate(&spki, Timestamp::now(), Arc::clone(&sign_digest))?;
            let signer = signer_for_certificate(&cert, sign_digest)?;
            let pending = crate::windows::Pending::begin().map_err(|_| Error::Generation)?;
            let device = pending.public_key().clone();
            let until = Timestamp::now().as_secs() + 365 * 86400;
            let bound = bind_device(&cert, &device, &signer, until)?;
            let p = crate::profile::inspect(&bound)?;
            assert_eq!(p.state, State::Active { until });
            let revoked = revoke_device(&bound, &p.primary_fp, &p.device_fp, &signer)?;
            assert_eq!(crate::profile::inspect(&revoked)?.state, State::Revoked);
            Ok(())
        })();
        let cleanup = pcp::delete(&id);
        result.unwrap();
        cleanup.unwrap();
        assert!(pcp::open(&id).is_err());
    }
}
