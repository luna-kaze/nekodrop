// SPDX-License-Identifier: GPL-2.0-only
//! Signed device history for the narrow v6 profile emitted by `device::sign_update`.
//! This is not a general certificate validator. The account key must already be
//! authenticated and current. Replay locally retained updates before peer updates;
//! never rebuild the history solely from a peer's presentation.
use pgp::{
    packet::{KeyFlags, PublicKey, PublicSubkey, Signature, SignatureType, SubpacketData},
    ser::Serialize,
    types::{EcdsaPublicParams, KeyDetails, KeyVersion, PublicParams, Timestamp},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Unbound,
    NotYetValid,
    Active { until: u32 },
    Expired,
    Ambiguous,
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateError {
    Unsupported,
    InvalidSignature,
    InvalidBinding,
    Future,
}

pub struct DeviceHistory<'a> {
    primary: &'a PublicKey,
    device: &'a PublicSubkey,
    latest: Option<(u32, u32)>,
    conflicting: bool,
    revoked: bool,
}

impl<'a> DeviceHistory<'a> {
    pub fn new(primary: &'a PublicKey, device: &'a PublicSubkey) -> Result<Self, UpdateError> {
        if primary.version() != KeyVersion::V6
            || device.version() != KeyVersion::V6
            || !matches!(
                primary.public_params(),
                PublicParams::Ed25519(_) | PublicParams::ECDSA(EcdsaPublicParams::P256 { .. })
            )
            || !matches!(
                device.public_params(),
                PublicParams::Ed25519(_) | PublicParams::ECDSA(EcdsaPublicParams::P256 { .. })
            )
            || primary.public_params() == device.public_params()
        {
            return Err(UpdateError::Unsupported);
        }
        Ok(Self {
            primary,
            device,
            latest: None,
            conflicting: false,
            revoked: false,
        })
    }

    /// Authenticate each update independently. A genuine device revocation is
    /// terminal, even if the revoked device sends a newer valid binding later.
    pub fn apply(&mut self, sig: &Signature, now: Timestamp) -> Result<(), UpdateError> {
        let kind = sig.typ().ok_or(UpdateError::Unsupported)?;
        if !matches!(
            kind,
            SignatureType::SubkeyBinding | SignatureType::SubkeyRevocation
        ) {
            return Err(UpdateError::Unsupported);
        }
        sig.verify_subkey_binding(self.primary, self.device)
            .map_err(|_| UpdateError::InvalidSignature)?;
        if kind == SignatureType::SubkeyRevocation {
            self.revoked = true;
            return Ok(());
        }
        let config = sig.config().ok_or(UpdateError::Unsupported)?;
        let mut created = None;
        let mut lifetime = None;
        let mut issuer = false;
        let mut auth = false;
        let mut only_auth = KeyFlags::default();
        only_auth.set_authentication(true);
        for packet in &config.hashed_subpackets {
            match &packet.data {
                SubpacketData::SignatureCreationTime(at) if created.is_none() => {
                    created = Some(at.as_secs())
                }
                SubpacketData::IssuerFingerprint(fp)
                    if !issuer && *fp == self.primary.fingerprint() =>
                {
                    issuer = true
                }
                SubpacketData::KeyFlags(flags) if !auth => {
                    let encoded = flags.to_bytes().map_err(|_| UpdateError::InvalidBinding)?;
                    if encoded
                        != only_auth
                            .to_bytes()
                            .map_err(|_| UpdateError::InvalidBinding)?
                    {
                        return Err(UpdateError::InvalidBinding);
                    }
                    auth = true;
                }
                SubpacketData::KeyExpirationTime(span) if lifetime.is_none() => {
                    lifetime = Some(span.as_secs().ok_or(UpdateError::InvalidBinding)?);
                }
                _ => return Err(UpdateError::InvalidBinding),
            }
        }
        let issued = created.ok_or(UpdateError::InvalidBinding)?;
        let start = self.device.created_at().as_secs();
        let until = start
            .checked_add(lifetime.ok_or(UpdateError::InvalidBinding)?)
            .ok_or(UpdateError::InvalidBinding)?;
        if !issuer
            || !auth
            || issued < start
            || issued < self.primary.created_at().as_secs()
            || until <= issued
            || until - issued > 366 * 86400
        {
            return Err(UpdateError::InvalidBinding);
        }
        if issued > now.as_secs() {
            return Err(UpdateError::Future);
        }
        match self.latest {
            Some((at, _)) if issued < at => (),
            Some((at, expiry)) if issued == at => self.conflicting |= expiry != until,
            _ => {
                self.latest = Some((issued, until));
                self.conflicting = false;
            }
        }
        Ok(())
    }

    pub fn state(&self, now: Timestamp) -> State {
        if self.revoked {
            return State::Revoked;
        }
        if self.conflicting {
            return State::Ambiguous;
        }
        match self.latest {
            None => State::Unbound,
            Some((issued, _)) if now.as_secs() < issued => State::NotYetValid,
            Some((_, until)) if now.as_secs() >= until => State::Expired,
            Some((_, until)) => State::Active { until },
        }
    }
}
