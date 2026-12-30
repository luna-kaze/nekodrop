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
    Stranger,
    Contact,
    SameAccount,
}
impl Relationship {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProofFailure {
    CertificateMissing,
    RecordMissing,
    SharingCertificate,
    SignedRecord,
    RecordClaims,
    AccountMismatch,
}

#[cfg(windows)]
fn note_proof_failure(local: bool, failure: ProofFailure) {
    use std::sync::atomic::{AtomicU8, Ordering};
    static LOCAL: AtomicU8 = AtomicU8::new(0);
    static PEER: AtomicU8 = AtomicU8::new(0);
    if allowed(None) {
        return;
    }
    let (seen, side) = if local {
        (&LOCAL, "local")
    } else {
        (&PEER, "peer")
    };
    let bit = 1 << failure as u8;
    if seen.fetch_or(bit, Ordering::Relaxed) & bit == 0 {
        log::warn!("AirDrop Contacts Only proof: side={side} stage={failure:?}");
    }
}

#[cfg(windows)]
fn verified(
    certs: &[CertificateDer<'_>],
    record: Option<&[u8]>,
    now: SystemTime,
) -> Result<Claims, ProofFailure> {
    if certs.is_empty() {
        return Err(ProofFailure::CertificateMissing);
    }
    let record = record.ok_or(ProofFailure::RecordMissing)?;
    let id = apple_trust::sharing_id(certs).ok_or(ProofFailure::SharingCertificate)?;
    let content = apple_trust::signed_content(record).ok_or(ProofFailure::SignedRecord)?;
    claims(&content, &id, now).ok_or(ProofFailure::RecordClaims)
}

#[cfg(windows)]
pub(crate) fn classify(
    peer: &[CertificateDer<'_>],
    remote: Option<&[u8]>,
    local: Option<&[u8]>,
) -> Relationship {
    let now = SystemTime::now();
    let theirs = match verified(peer, remote, now) {
        Ok(claims) => claims,
        Err(failure) => {
            note_proof_failure(false, failure);
            return Relationship::Unknown;
        }
    };
    let Some(id) = apple() else {
        note_proof_failure(true, ProofFailure::CertificateMissing);
        return Relationship::Stranger;
    };
    let ours = verified(id.certificates().as_deref().unwrap_or_default(), local, now);
    let failure = match ours {
        Ok(claims) if claims.account == theirs.account => return Relationship::SameAccount,
        Ok(_) => ProofFailure::AccountMismatch,
        Err(failure) => failure,
    };
    if !theirs.hashes.is_disjoint(&id.contacts()) {
        Relationship::Contact
    } else {
        note_proof_failure(true, failure);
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

#[cfg(windows)]
#[test]
#[ignore = "requires a local public Apple sharing chain and signed validation record"]
fn local_signed_apple_identity() {
    let dir = std::path::PathBuf::from(std::env::var_os("NEKODROP_PUBLIC_CERT_DIR").unwrap());
    let certs = ["certificate.der", "intermediate.der"]
        .map(|name| CertificateDer::from(std::fs::read(dir.join(name)).unwrap()));
    let record = std::fs::read(dir.join("validation_record.cms")).unwrap();
    if let Err(stage) = verified(&certs, Some(&record), SystemTime::now()) {
        panic!("Local signed identity rejected at {stage:?}");
    }
    assert_eq!(
        classify(&certs, Some(&record), Some(&record)),
        Relationship::SameAccount
    );
    let mut damaged = record.clone();
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    assert_ne!(
        classify(&certs, Some(&damaged), Some(&record)),
        Relationship::SameAccount
    );
    assert_eq!(
        classify(&[], Some(&record), Some(&record)),
        Relationship::Unknown
    );
}

#[cfg(windows)]
#[test]
fn proof_diagnostics_distinguish_missing_and_malformed_input() {
    let now = SystemTime::now();
    let bogus = [CertificateDer::from(vec![0])];
    assert_eq!(
        verified(&[], None, now).err(),
        Some(ProofFailure::CertificateMissing)
    );
    assert_eq!(
        verified(&bogus, None, now).err(),
        Some(ProofFailure::RecordMissing)
    );
    assert_eq!(
        verified(&bogus, Some(b"bogus"), now).err(),
        Some(ProofFailure::SharingCertificate)
    );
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
