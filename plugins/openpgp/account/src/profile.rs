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
fn bind(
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
        drop((vault, admin));
        assert_eq!(inspect(&bytes).unwrap().account, account.fingerprint);
        bytes.push(0);
        assert!(inspect(&bytes).is_err());
    }
}
