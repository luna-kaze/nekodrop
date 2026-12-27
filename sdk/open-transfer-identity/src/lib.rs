// SPDX-License-Identifier: GPL-2.0-only
//! Experimental OTI/1 framing and trust policy. No dependency on any client,
//! credential store, network service or operating system. This is not a TLS or
//! OpenPGP verifier: adapters must satisfy the contracts below.
#![forbid(unsafe_code)]

pub mod wire;

pub const ALPN: &[u8] = b"oti/1";
/// DNS-SD routing hints only, never authentication or transfer consent.
pub const DNS_SD_SERVICE: &str = "_oti._tcp.local";
pub const DNS_SD_TXT: &str = "v=1";

/// Parse DNS-SD's length-prefixed TXT strings. Ignore independent extensions,
/// but never guess a version from a duplicate or truncated entry.
pub fn supports_discovery_v1(mut txt: &[u8]) -> bool {
    let mut found = false;
    while let Some((&len, rest)) = txt.split_first() {
        let Some((entry, tail)) = rest.split_at_checked(usize::from(len)) else {
            return false;
        };
        let key = entry.split(|b| *b == b'=').next().unwrap_or_default();
        if key.eq_ignore_ascii_case(b"v") {
            if found || !entry.eq_ignore_ascii_case(DNS_SD_TXT.as_bytes()) {
                return false;
            }
            found = true;
        }
        txt = tail;
    }
    found
}

#[test]
fn version_hint_requires_one_complete_supported_value() {
    assert!(supports_discovery_v1(b"\x03V=1\x03x=2"));
    for bad in [b"".as_slice(), b"\x03v=2", b"\x03v=1\x03V=1", b"\x03v=1\x04x", b"\x01v"] {
        assert!(!supports_discovery_v1(bad));
    }
}
pub const MAX_CERT: usize = 256 * 1024;

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum Fingerprint {
    V4([u8; 20]),
    V6([u8; 32]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Frame,
    Version,
    Transport,
    Certificate,
    Binding,
    Expired,
    Revoked,
    Clock,
}

/// A single complete length-delimited application frame, not a TLS record.
pub struct Presentation<'a> {
    pub device: Fingerprint,
    pub certificate: &'a [u8],
}

impl<'a> Presentation<'a> {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if !(1..=MAX_CERT).contains(&self.certificate.len()) {
            return Err(Error::Frame);
        }
        let (version, bytes): (u8, &[u8]) = match &self.device {
            Fingerprint::V4(b) => (4, b),
            Fingerprint::V6(b) => (6, b),
        };
        let mut out = vec![1, version];
        out.extend_from_slice(bytes);
        out.extend_from_slice(&(self.certificate.len() as u32).to_be_bytes());
        out.extend_from_slice(self.certificate);
        Ok(out)
    }

    pub fn decode(frame: &'a [u8]) -> Result<Self, Error> {
        let [1, version, tail @ ..] = frame else {
            return Err(Error::Version);
        };
        let (device, rest) = match version {
            4 => {
                let (fp, rest) = tail.split_first_chunk::<20>().ok_or(Error::Frame)?;
                (Fingerprint::V4(*fp), rest)
            }
            6 => {
                let (fp, rest) = tail.split_first_chunk::<32>().ok_or(Error::Frame)?;
                (Fingerprint::V6(*fp), rest)
            }
            _ => return Err(Error::Version),
        };
        let (len, certificate) = rest.split_first_chunk::<4>().ok_or(Error::Frame)?;
        if !(1..=MAX_CERT).contains(&certificate.len())
            || u32::from_be_bytes(*len) as usize != certificate.len()
        {
            return Err(Error::Frame);
        }
        Ok(Self {
            device,
            certificate,
        })
    }
}

/// Implement only on an established, full TLS 1.3 connection. Return the
/// peer's canonical SPKI DER after mutual CertificateVerify and Finished;
/// reject resumption, anonymous peers, early data and any other ALPN.
pub trait MutualTls {
    fn peer_spki(&self, required_alpn: &[u8]) -> Result<&[u8], Error>;
}

/// Output of a **local** certificate validator, never deserialized from the wire.
pub struct ValidBinding {
    pub account: Fingerprint,
    pub device: Fingerprint,
    pub spki: Vec<u8>,
    pub valid_from: u64,
    pub valid_until: u64,
    pub last_refresh: Option<u64>,
}

/// Verify all required self-signatures, primary/subkey binding, dedicated
/// authentication usage, algorithms, validity and merged revocation state.
/// A remote assertion or a keyserver hit is not a validated binding.
pub trait CertificateValidator {
    fn validate(&self, peer: &Presentation<'_>, now: u64) -> Result<ValidBinding, Error>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum Relationship {
    SameAccount,
    Contact,
    Stranger,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Deny,
    Prompt,
    Accept,
}

pub struct Policy<'a> {
    pub local: Fingerprint,
    pub verified_contacts: &'a [Fingerprint],
    pub contacts_only: bool,
    pub auto_own: bool,
    pub auto_contacts: bool,
    /// Maximum local age of an independently refreshed revocation view. Zero disables automatic acceptance.
    pub max_age: u64,
}

/// A one-off decision for a single offer on the borrowed transport. Never cache
/// it by address, claimed user ID, device label or fingerprint for later use.
pub fn evaluate(
    tls: &impl MutualTls,
    verifier: &impl CertificateValidator,
    frame: &[u8],
    now: u64,
    policy: &Policy<'_>,
) -> Result<(Relationship, Decision), Error> {
    let spki = tls.peer_spki(ALPN)?;
    let peer = Presentation::decode(frame)?;
    let binding = verifier.validate(&peer, now)?;
    if spki.is_empty()
        || binding.spki != spki
        || binding.device != peer.device
        || binding.account == peer.device
    {
        return Err(Error::Binding);
    }
    if now < binding.valid_from || now >= binding.valid_until {
        return Err(Error::Expired);
    }
    let fresh = match binding.last_refresh {
        None => false,
        Some(at) => now.checked_sub(at).ok_or(Error::Clock)? < policy.max_age,
    };
    let (relationship, auto) = if binding.account == policy.local {
        (Relationship::SameAccount, policy.auto_own)
    } else if policy.verified_contacts.contains(&binding.account) {
        (Relationship::Contact, policy.auto_contacts)
    } else {
        return Ok((
            Relationship::Stranger,
            if policy.contacts_only {
                Decision::Deny
            } else {
                Decision::Prompt
            },
        ));
    };
    Ok((
        relationship,
        if fresh && auto {
            Decision::Accept
        } else {
            Decision::Prompt
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    const DEVICE: Fingerprint = Fingerprint::V4([0x11; 20]);
    const OWNER: Fingerprint = Fingerprint::V4([0x22; 20]);
    struct TestTransport(&'static [u8]);
    impl MutualTls for TestTransport {
        fn peer_spki(&self, alpn: &[u8]) -> Result<&[u8], Error> {
            assert_eq!(alpn, b"oti/1");
            Ok(self.0)
        }
    }
    struct Fixture(Fingerprint, Option<u64>);
    impl CertificateValidator for Fixture {
        fn validate(&self, _: &Presentation<'_>, _: u64) -> Result<ValidBinding, Error> {
            Ok(ValidBinding {
                account: self.0,
                device: DEVICE,
                spki: vec![1],
                valid_from: 5,
                valid_until: 100,
                last_refresh: self.1,
            })
        }
    }
    #[test]
    fn strict_frame() {
        for device in [DEVICE, Fingerprint::V6([0x33; 32])] {
            let mut frame = Presentation {
                device,
                certificate: &[0xaa, 0xbb],
            }
            .encode()
            .unwrap();
            for len in 0..frame.len() {
                assert!(Presentation::decode(&frame[..len]).is_err());
            }
            let peer = Presentation::decode(&frame).unwrap();
            assert_eq!(peer.device, device);
            assert_eq!(peer.certificate, &[0xaa, 0xbb]);
            frame.push(0);
            assert!(Presentation::decode(&frame).is_err());
        }
    }
    #[test]
    fn separate_binding_relationship_and_permission() {
        let policy = Policy {
            local: OWNER,
            verified_contacts: &[Fingerprint::V4([3; 20])],
            contacts_only: true,
            auto_own: true,
            auto_contacts: false,
            max_age: 10,
        };
        let frame = Presentation {
            device: DEVICE,
            certificate: &[1],
        }
        .encode()
        .unwrap();
        let run = |spki, account, refresh, now| {
            evaluate(
                &TestTransport(spki),
                &Fixture(account, refresh),
                &frame,
                now,
                &policy,
            )
        };
        assert_eq!(run(&[2], OWNER, Some(10), 10), Err(Error::Binding));
        assert_eq!(
            run(&[1], OWNER, Some(10), 10),
            Ok((Relationship::SameAccount, Decision::Accept))
        );
        assert_eq!(
            run(&[1], OWNER, Some(10), 20),
            Ok((Relationship::SameAccount, Decision::Prompt))
        );
        assert_eq!(
            run(&[1], OWNER, None, 10),
            Ok((Relationship::SameAccount, Decision::Prompt))
        );
        assert_eq!(run(&[1], OWNER, Some(11), 10), Err(Error::Clock));
        assert_eq!(run(&[1], OWNER, Some(99), 100), Err(Error::Expired));
        assert_eq!(
            run(&[1], Fingerprint::V4([3; 20]), Some(10), 10),
            Ok((Relationship::Contact, Decision::Prompt))
        );
        assert_eq!(
            run(&[1], Fingerprint::V4([4; 20]), Some(10), 10),
            Ok((Relationship::Stranger, Decision::Deny))
        );
    }
}
