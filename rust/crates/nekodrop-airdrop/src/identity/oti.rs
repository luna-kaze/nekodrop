// SPDX-License-Identifier: GPL-2.0-only
//! OTI is opt-in. A carrier certificate proves possession only. Never expose
//! an application stream until the signed OpenPGP binding and Ready pass.
use super::{provider, TpmSigner};
use nekodrop_openpgp_account::{history::State, profile};
use open_transfer_identity as sdk;
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::danger::{ClientCertVerified, ClientCertVerifier},
    ClientConfig, CommonState, DigitallySignedStruct, ServerConfig, SignatureScheme,
};
use std::{
    io,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(crate) struct Context {
    root: std::path::PathBuf,
    pub client: Arc<ClientConfig>,
    pub server: Arc<ServerConfig>,
    frame: Vec<u8>,
    primary: sdk::Fingerprint,
    device: [u8; 32],
    until: u64,
}
static LOCAL: OnceLock<Context> = OnceLock::new();
fn invalid() -> io::Error {
    io::Error::other("OTI identity unavailable or invalid")
}
fn now() -> u64 {
    UnixTime::now().as_secs()
}
pub(crate) fn local() -> Option<&'static Context> {
    LOCAL.get().filter(|c| {
        let sdk::Fingerprint::V6(owner) = c.primary else {
            return false;
        };
        now() < c.until && !profile::locally_revoked(&c.root, &owner, &c.device)
    })
}
pub(crate) fn is_client(tls: &ClientConfig) -> bool {
    tls.alpn_protocols.iter().any(|p| p == sdk::ALPN)
}

#[cfg(windows)]
pub(crate) fn initialize() -> io::Result<()> {
    use std::io::Read;
    let dir = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(invalid)?
        .join("nekodrop/openpgp-v1");
    let read = |name: &str, limit: usize| -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        std::fs::File::open(dir.join(name))?
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > limit {
            return Err(invalid());
        }
        Ok(bytes)
    };
    let bytes = read("public.pgp", 65536)?;
    let created = u32::from_be_bytes(
        read("device.created", 4)?
            .try_into()
            .map_err(|_| invalid())?,
    );
    let signer = profile::open_device(&bytes, &read("device.ref", 128)?, created)?;
    LOCAL
        .set(Context::new(&bytes, signer, dir)?)
        .map_err(|_| invalid())
}
#[cfg(not(windows))]
pub(crate) fn initialize() -> io::Result<()> {
    Err(invalid())
}

struct Carrier(Arc<dyn rustls::sign::SigningKey>, Vec<u8>);
impl rcgen::RemoteKeyPair for Carrier {
    fn public_key(&self) -> &[u8] {
        &self.1
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.0
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .ok_or(rcgen::Error::RemoteKeyError)?
            .sign(message)
            .map_err(|_| rcgen::Error::RemoteKeyError)
    }
}
impl Context {
    fn new(
        bytes: &[u8],
        signer: Arc<dyn rustls::sign::SigningKey>,
        root: std::path::PathBuf,
    ) -> io::Result<Self> {
        let p = profile::inspect(bytes).map_err(|_| invalid())?;
        let State::Active { until } = p.state else {
            return Err(invalid());
        };
        if signer.public_key().ok_or_else(invalid)?.as_ref() != p.spki.as_slice() {
            return Err(invalid());
        }
        use x509_parser::prelude::{FromDer, SubjectPublicKeyInfo};
        let (rest, spki) = SubjectPublicKeyInfo::from_der(&p.spki).map_err(|_| invalid())?;
        if !rest.is_empty() {
            return Err(invalid());
        }
        let point = spki.subject_public_key.data.to_vec();
        if point.len() != 65 || point[0] != 4 {
            return Err(invalid());
        }
        let key = rcgen::KeyPair::from_remote(Box::new(Carrier(signer.clone(), point)))
            .map_err(|_| invalid())?;
        let mut params = rcgen::CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        let start = time::OffsetDateTime::now_utc();
        params.not_before = start - time::Duration::minutes(5);
        params.not_after = start + time::Duration::days(1);
        let cert = params.self_signed(&key).map_err(|_| invalid())?;
        let certified =
            rustls::sign::CertifiedKey::new(vec![cert.der().clone()], Arc::new(TpmSigner(signer)));
        certified.keys_match().map_err(|_| invalid())?;
        let resolver = Arc::new(rustls::sign::SingleCertAndKey::from(certified));
        let mut client = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| invalid())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Proof))
            .with_client_cert_resolver(resolver.clone());
        client.resumption = rustls::client::Resumption::disabled();
        client.alpn_protocols = vec![sdk::ALPN.to_vec()];
        let mut server = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| invalid())?
            .with_client_cert_verifier(Arc::new(Proof))
            .with_cert_resolver(resolver);
        server.alpn_protocols = client.alpn_protocols.clone();
        let frame = sdk::Presentation {
            device: sdk::Fingerprint::V6(p.device_fp),
            certificate: bytes,
        }
        .encode()
        .map_err(|_| invalid())?;
        Ok(Self {
            client: Arc::new(client),
            server: Arc::new(super::tune_server(server)),
            frame,
            root,
            primary: sdk::Fingerprint::V6(p.primary_fp),
            device: p.device_fp,
            until: u64::from(until).min((start.unix_timestamp() + 86400) as u64),
        })
    }
}

#[derive(Debug)]
struct Proof;
fn carrier_spki<'a>(der: &'a [u8]) -> Result<&'a [u8], rustls::Error> {
    let bad = || rustls::Error::General("invalid OTI carrier".into());
    let (rest, cert) = x509_parser::parse_x509_certificate(der).map_err(|_| bad())?;
    if !rest.is_empty()
        || !cert.validity().is_valid()
        || !cert
            .key_usage()
            .map_err(|_| bad())?
            .is_some_and(|u| u.value.digital_signature())
    {
        return Err(bad());
    }
    Ok(cert.tbs_certificate.subject_pki.raw)
}
macro_rules! proof_methods {
    () => {
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::General("OTI requires TLS 1.3".into()))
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
            vec![
                SignatureScheme::ED25519,
                SignatureScheme::ECDSA_NISTP256_SHA256,
            ]
        }
    };
}
impl ClientCertVerifier for Proof {
    fn client_auth_mandatory(&self) -> bool {
        true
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
        if !rest.is_empty() {
            return Err(rustls::Error::General("unexpected OTI chain".into()));
        }
        carrier_spki(end)?;
        Ok(ClientCertVerified::assertion())
    }
    proof_methods!();
}
impl ServerCertVerifier for Proof {
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        rest: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.verify_client_cert(end, rest, now)?;
        Ok(ServerCertVerified::assertion())
    }
    proof_methods!();
}
struct Session(Vec<u8>);
impl sdk::MutualTls for Session {
    fn peer_spki(&self, alpn: &[u8]) -> Result<&[u8], sdk::Error> {
        if alpn != sdk::ALPN {
            return Err(sdk::Error::Transport);
        }
        Ok(&self.0)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Peer {
    pub account: [u8; 32],
    device: [u8; 32],
    until: u64,
}
pub(crate) const REVOCATIONS: &str = "OTIRevocationsV1";

impl Peer {
    /// Only the managed same-account discovery channel carries public updates.
    /// Recheck both endpoints after merging, before sending a reply or publishing a peer.
    pub(crate) async fn sync(
        self,
        data: Option<&plist::Value>,
        send: bool,
    ) -> io::Result<Option<plist::Value>> {
        let ctx = local().ok_or_else(invalid)?;
        if ctx.primary != sdk::Fingerprint::V6(self.account) {
            return if data.is_none() {
                Ok(None)
            } else {
                Err(invalid())
            };
        }
        let mut updates = Vec::new();
        if let Some(value) = data {
            let records = value.as_array().ok_or_else(invalid)?;
            if records.len() > profile::SYNC_LIMIT {
                return Err(invalid());
            }
            for record in records {
                let bytes = record.as_data().ok_or_else(invalid)?;
                if !(1..=65536).contains(&bytes.len()) {
                    return Err(invalid());
                }
                updates.push(bytes.to_vec());
            }
        }
        static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
        let permit = SLOTS.try_acquire().map_err(|_| invalid())?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            profile::merge_revocations(&ctx.root, &self.account, &updates)?;
            if !self.current() {
                return Err(invalid());
            }
            if !send {
                return Ok(None);
            }
            let batch = profile::revocation_batch(&ctx.root, &self.account)?;
            Ok((!batch.is_empty())
                .then(|| plist::Value::Array(batch.into_iter().map(plist::Value::Data).collect())))
        })
        .await
        .map_err(|_| invalid())?
    }

    pub fn current(self) -> bool {
        now() < self.until
            && local().is_some_and(|ctx| {
                !profile::locally_revoked(&ctx.root, &self.account, &self.device)
            })
    }
}
// Only returned after SDK validation, TLS binding and the remote Ready byte.
struct Binding(OnceLock<Peer>);
impl sdk::CertificateValidator for Binding {
    fn validate(
        &self,
        peer: &sdk::Presentation<'_>,
        _: u64,
    ) -> Result<sdk::ValidBinding, sdk::Error> {
        let p = profile::inspect(peer.certificate).map_err(|_| sdk::Error::Certificate)?;
        let State::Active { until } = p.state else {
            return Err(sdk::Error::Binding);
        };
        self.0
            .set(Peer {
                account: p.primary_fp,
                device: p.device_fp,
                until: until.into(),
            })
            .map_err(|_| sdk::Error::Binding)?;
        Ok(sdk::ValidBinding {
            account: sdk::Fingerprint::V6(p.primary_fp),
            device: sdk::Fingerprint::V6(p.device_fp),
            spki: p.spki,
            valid_from: p.created.into(),
            valid_until: until.into(),
            last_refresh: None,
        })
    }
}
fn session(state: &CommonState) -> io::Result<Session> {
    if state.is_handshaking()
        || state.alpn_protocol() != Some(sdk::ALPN)
        || state.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
        || !matches!(
            state.handshake_kind(),
            Some(rustls::HandshakeKind::Full | rustls::HandshakeKind::FullWithHelloRetryRequest)
        )
    {
        return Err(invalid());
    }
    let [leaf] = state.peer_certificates().ok_or_else(invalid)? else {
        return Err(invalid());
    };
    Ok(Session(carrier_spki(leaf).map_err(|_| invalid())?.to_vec()))
}
async fn exchange(
    io: &mut (impl AsyncRead + AsyncWrite + Unpin),
    session: Session,
    inbound: bool,
) -> io::Result<Peer> {
    let ctx = local().ok_or_else(invalid)?;
    if !inbound {
        io.write_all(&ctx.frame).await?;
        io.flush().await?;
    }
    // The managed profile only issues v6 subkeys.
    let mut head = [0u8; 38];
    io.read_exact(&mut head).await?;
    if head[..2] != [1, 6] {
        return Err(invalid());
    }
    let size = u32::from_be_bytes(head[34..].try_into().unwrap()) as usize;
    if !(1..=65536).contains(&size) {
        return Err(invalid());
    }
    let mut frame = vec![0; size + head.len()];
    frame[..38].copy_from_slice(&head);
    io.read_exact(&mut frame[38..]).await?;
    let policy = sdk::Policy {
        local: ctx.primary,
        verified_contacts: &[],
        // Only consult local pins after TLS and PGP proofs have both passed.
        contacts_only: false,
        auto_own: false,
        auto_contacts: false,
        max_age: 0,
    };
    static CHECKS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let permit = CHECKS.try_acquire().map_err(|_| invalid())?;
    let (verified, decision) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let binding = Binding(OnceLock::new());
        let (relationship, decision) = sdk::evaluate(&session, &binding, &frame, now(), &policy)?;
        let peer = binding.0.into_inner().ok_or(sdk::Error::Binding)?;
        if !peer.current() {
            return Err(sdk::Error::Binding);
        }
        if inbound && !super::allowed(None) && relationship != sdk::Relationship::SameAccount {
            let sdk::Fingerprint::V6(owner) = ctx.primary else {
                return Err(sdk::Error::Binding);
            };
            if !nekodrop_openpgp_account::contacts::verified(&ctx.root, &owner, &peer.account) {
                return Err(sdk::Error::Binding);
            }
        }
        Ok::<_, sdk::Error>((peer, decision))
    })
    .await
    .map_err(|_| invalid())?
    .map_err(|_| invalid())?;
    if decision != sdk::Decision::Prompt || now() >= ctx.until {
        return Err(invalid());
    }
    if inbound {
        io.write_all(&ctx.frame).await?;
    }
    io.write_all(&[2]).await?;
    io.flush().await?;
    if io.read_u8().await? != 2 || !verified.current() {
        return Err(invalid());
    }
    Ok(verified)
}
pub(crate) async fn client(
    stream: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
) -> io::Result<Peer> {
    let peer = session(stream.get_ref().1)?;
    tokio::time::timeout(Duration::from_secs(10), exchange(stream, peer, false))
        .await
        .map_err(|_| invalid())?
}
pub(crate) async fn server(
    stream: &mut tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
) -> io::Result<Peer> {
    let peer = session(stream.get_ref().1)?;
    tokio::time::timeout(Duration::from_secs(10), exchange(stream, peer, true))
        .await
        .map_err(|_| invalid())?
}
