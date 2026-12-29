// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use std::time::{Duration, SystemTime};

/// Optional presentation keeps anonymous Everyone transfers possible. This
/// verifier checks handshake possession, NOT Apple trust. No legacy RSA fallback
/// for inbound client signatures. Never authorize from peer_certificates alone.
#[derive(Debug)]
pub(super) struct RequestProof;
impl ClientCertVerifier for RequestProof {
    fn client_auth_mandatory(&self) -> bool {
        false
    }
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        end: &CertificateDer<'_>,
        rest: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if end.is_empty() || rest.len() > 4 {
            return Err(rustls::Error::General("invalid client chain".into()));
        }
        Ok(ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            msg,
            cert,
            sig,
            &provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            msg,
            cert,
            sig,
            &provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Relationship {
    #[default]
    Unknown,
    OpenPgp(open_transfer_identity::Fingerprint),
    Stranger,
    Contact,
    SameAccount,
}
pub(crate) fn fingerprint_hex(fp: open_transfer_identity::Fingerprint) -> String {
    let bytes: &[u8] = match &fp {
        open_transfer_identity::Fingerprint::V4(b) => b,
        open_transfer_identity::Fingerprint::V6(b) => b,
    };
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}
impl Relationship {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Unknown | Self::OpenPgp(_) => "unknown",
            Self::Stranger => "stranger",
            Self::Contact => "contact",
            Self::SameAccount => "sameAccount",
        }
    }
    pub(crate) fn known(self) -> bool {
        matches!(self, Self::Contact | Self::SameAccount)
    }
}

#[cfg(any(windows, test))]
struct Claims {
    account: String,
    hashes: HashSet<String>,
}

#[cfg(any(windows, test))]
fn claims(content: &[u8], sharing_id: &str, now: SystemTime) -> Option<Claims> {
    let value = plist::from_bytes::<plist::Value>(content).ok()?;
    let dict = value.as_dictionary()?;
    let account = dict.get("altDsID")?.as_string()?;
    if account.is_empty() || account.len() > 256 || sharing_id.is_empty() {
        return None;
    }
    if sharing_id != account && dict.get("encDsID")?.as_string()? != sharing_id {
        return None;
    }
    let start = SystemTime::from(dict.get("ValidAsOf")?.as_date()?);
    let seconds = dict.get("SuggestValidDuration")?.as_unsigned_integer()?;
    if seconds == 0 || now.duration_since(start).ok()? >= Duration::from_secs(seconds) {
        return None;
    }
    let mut hashes = HashSet::new();
    for key in ["ValidatedEmailHashes", "ValidatedPhoneHashes"] {
        let Some(items) = dict.get(key) else { continue };
        for item in items.as_array()? {
            let hash = match item {
                plist::Value::String(s)
                    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) =>
                {
                    s.to_ascii_lowercase()
                }
                plist::Value::Data(b) if b.len() == 32 => hex::encode(b),
                _ => return None,
            };
            hashes.insert(hash);
        }
    }
    Some(Claims {
        account: account.to_owned(),
        hashes,
    })
}

#[cfg(windows)]
fn verified(certs: &[CertificateDer<'_>], record: &[u8], now: SystemTime) -> Option<Claims> {
    let id = apple_trust::sharing_id(certs)?;
    let content = apple_trust::signed_content(record)?;
    claims(&content, &id, now)
}

#[cfg(windows)]
pub(crate) fn classify(
    peer: &[CertificateDer<'_>],
    remote: Option<&[u8]>,
    local: Option<&[u8]>,
) -> Relationship {
    let now = SystemTime::now();
    let Some(theirs) = remote.and_then(|r| verified(peer, r, now)) else {
        return Relationship::Unknown;
    };
    let Some(id) = apple() else {
        return Relationship::Stranger;
    };
    let ours = local.and_then(|r| verified(&id.certificates()?, r, now));
    if ours.is_some_and(|c| c.account == theirs.account) {
        return Relationship::SameAccount;
    }
    if !theirs.hashes.is_disjoint(&id.contacts()) {
        Relationship::Contact
    } else {
        Relationship::Stranger
    }
}

#[cfg(not(windows))]
pub(crate) fn classify(
    _: &[CertificateDer<'_>],
    _: Option<&[u8]>,
    _: Option<&[u8]>,
) -> Relationship {
    Relationship::Unknown
}

#[test]
fn signed_content_needs_matching_session_id_and_current_validity() {
    let data = br#"<plist version="1.0"><dict><key>altDsID</key><string>owner</string><key>encDsID</key><string>device</string><key>ValidAsOf</key><date>2024-01-01T00:00:00Z</date><key>SuggestValidDuration</key><integer>60</integer></dict></plist>"#;
    let start = SystemTime::UNIX_EPOCH + Duration::from_secs(1704067200);
    assert_eq!(claims(data, "device", start).unwrap().account, "owner");
    assert!(claims(data, "owner", start).is_some());
    assert!(claims(data, "other", start).is_none());
    assert!(claims(data, "device", start - Duration::from_secs(1)).is_none());
    assert!(claims(data, "device", start + Duration::from_secs(60)).is_none());
    assert!(!Relationship::Unknown.known() && !Relationship::Stranger.known());
    assert!(Relationship::Contact.known() && Relationship::SameAccount.known());
}
