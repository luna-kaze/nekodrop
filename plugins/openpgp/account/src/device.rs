// SPDX-License-Identifier: GPL-2.0-only
//! Primary-side OpenPGP operations. The caller must authenticate the enrollment
//! channel, verify device possession and obtain separate admin consent first.
use super::{
    admin::{AdminKey, AdminVault},
    Error,
};
use pgp::{
    packet::{
        KeyFlags, PublicKey, PublicSubkey, Signature, SignatureConfig, SignatureType, Subpacket,
        SubpacketData,
    },
    types::{
        ExpirationDuration, KeyDetails, KeyVersion, Password, PublicParams, SigningKey, Timestamp,
    },
};

/// Convert a provider's public SPKI to a v6 OpenPGP public subkey. Store the
/// original creation time with the reference; it is part of the fingerprint.
pub fn p256_device(spki: &[u8], created: Timestamp) -> Result<PublicSubkey, Error> {
    use p256::pkcs8::DecodePublicKey;
    use pgp::{crypto::public_key::PublicKeyAlgorithm, types::EcdsaPublicParams};
    let key = p256::PublicKey::from_public_key_der(spki).map_err(|_| Error::InvalidMaterial)?;
    PublicSubkey::new(
        KeyVersion::V6,
        PublicKeyAlgorithm::ECDSA,
        created,
        None,
        PublicParams::ECDSA(EcdsaPublicParams::P256 { key }),
    )
    .map_err(|_| Error::InvalidMaterial)
}

#[derive(Clone, Copy)]
pub enum Change {
    /// New or renewed binding. Expiration is absolute Unix time, not a duration since signing.
    AuthorizeUntil(u32),
    Revoke,
}

/// Produces one signed update; a binding must never override an earlier
/// revocation. The device's private key does not cross this interface.
pub fn sign_update(
    vault: &AdminVault,
    account: &str,
    admin: &AdminKey,
    device: &PublicSubkey,
    approved_fingerprint: &str,
    change: Change,
) -> Result<Signature, Error> {
    let key = vault.unlock(account, admin)?;
    sign_update_with_signer(
        &key.primary_key,
        key.primary_key.public_key(),
        device,
        approved_fingerprint,
        change,
    )
}

/// Sign a device lifecycle update using an externally backed primary key
/// (for example a non-exportable P-256 key in the TPM).
pub fn sign_update_with_signer<S: SigningKey>(
    signer: &S,
    primary: &PublicKey,
    device: &PublicSubkey,
    approved_fingerprint: &str,
    change: Change,
) -> Result<Signature, Error> {
    let now = Timestamp::now();
    if device.version() != KeyVersion::V6
        || !matches!(
            device.public_params(),
            PublicParams::Ed25519(_)
                | PublicParams::ECDSA(pgp::types::EcdsaPublicParams::P256 { .. })
        )
        || device.fingerprint().to_string() != approved_fingerprint
        || device.created_at().as_secs() > now.as_secs()
        || signer.version() != KeyVersion::V6
        || signer.fingerprint() != primary.fingerprint()
        || primary.public_params() == device.public_params()
    {
        return Err(Error::InvalidMaterial);
    }
    let kind = match change {
        Change::AuthorizeUntil(_) => SignatureType::SubkeyBinding,
        Change::Revoke => SignatureType::SubkeyRevocation,
    };
    let mut config =
        SignatureConfig::from_key(&mut rand::rng(), signer, kind).map_err(|_| Error::Generation)?;
    let mut fields = vec![
        SubpacketData::SignatureCreationTime(now),
        SubpacketData::IssuerFingerprint(primary.fingerprint()),
    ];
    if let Change::AuthorizeUntil(until) = change {
        if until <= now.as_secs() || until - now.as_secs() > 366 * 86400 {
            return Err(Error::InvalidMaterial);
        }
        let lifetime = std::num::NonZeroU32::new(until - device.created_at().as_secs())
            .ok_or(Error::InvalidMaterial)?;
        let mut flags = KeyFlags::default();
        flags.set_authentication(true);
        fields.push(SubpacketData::KeyFlags(flags));
        fields.push(SubpacketData::KeyExpirationTime(
            ExpirationDuration::from_secs(lifetime),
        ));
    }
    for field in fields {
        config
            .hashed_subpackets
            .push(Subpacket::regular(field).map_err(|_| Error::Generation)?);
    }
    config
        .sign_subkey_binding(signer, primary, &Password::empty(), device)
        .map_err(|_| Error::Generation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgp::composed::{KeyType, SignedPublicSubKey, SubkeyParamsBuilder};
    #[test]
    fn verify_device_lifecycle_with_public_material_only() {
        let admin = AdminKey::generate();
        let (enrollment, vault) =
            crate::admin::create_primary(&crate::RecoveryCode::generate(), &admin).unwrap();
        drop(enrollment.recovery);
        let device_account = crate::primary()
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
        let device = device_account.secret_subkeys[0].signed_public_key().key;
        let fp = device.fingerprint().to_string();
        let primary = vault
            .unlock(&enrollment.fingerprint, &admin)
            .unwrap()
            .to_public_key();
        let sign = |change| {
            sign_update(
                &vault,
                &enrollment.fingerprint,
                &admin,
                &device,
                &fp,
                change,
            )
            .unwrap()
        };
        let until = Timestamp::now().as_secs() + 86400;
        let binding = sign(Change::AuthorizeUntil(until));
        assert!(binding.key_flags().authentication());
        assert_eq!(
            binding.key_expiration_time().unwrap().as_secs(),
            Some(until - device.created_at().as_secs())
        );
        let renewal = sign(Change::AuthorizeUntil(until + 86400));
        let revoked = sign(Change::Revoke);
        assert_eq!(revoked.typ(), Some(SignatureType::SubkeyRevocation));
        use crate::history::{DeviceHistory, State, UpdateError};
        let now = Timestamp::now();
        let mut history = DeviceHistory::new(&primary.primary_key, &device).unwrap();
        assert_eq!(history.state(now), State::Unbound);
        history.apply(&binding, now).unwrap();
        assert_eq!(history.state(now), State::Active { until });
        assert_eq!(history.state(Timestamp::from_secs(until)), State::Expired);
        let foreign = device_account.to_public_key();
        let mut wrong = DeviceHistory::new(&foreign.primary_key, &device).unwrap();
        assert_eq!(
            wrong.apply(&revoked, now),
            Err(UpdateError::InvalidSignature)
        );
        assert_eq!(wrong.state(now), State::Unbound);
        history.apply(&renewal, now).unwrap();
        history.apply(&binding, now).unwrap();
        if renewal.created() == binding.created() {
            assert_eq!(history.state(now), State::Ambiguous);
        } else {
            assert_eq!(
                history.state(now),
                State::Active {
                    until: until + 86400
                }
            );
        }
        history.apply(&revoked, now).unwrap();
        history.apply(&renewal, now).unwrap();
        assert_eq!(history.state(now), State::Revoked);
        let mut reverse = DeviceHistory::new(&primary.primary_key, &device).unwrap();
        reverse.apply(&revoked, now).unwrap();
        reverse.apply(&binding, now).unwrap();
        assert_eq!(reverse.state(now), State::Revoked);
        let signed = SignedPublicSubKey::new(device, vec![binding, renewal, revoked]);
        assert_eq!(signed.signatures.len(), 3);
        signed.verify_bindings(&primary.primary_key).unwrap();
    }
}
