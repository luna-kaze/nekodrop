// SPDX-License-Identifier: GPL-2.0-only
//! OTI is opt-in. A carrier certificate proves possession only. Never expose
//! an application stream until the signed OpenPGP binding and Ready pass.
use super::{provider, TpmSigner};
use nekodrop_openpgp_account::{
    contacts, external, fingerprint::Fingerprint as AccountFingerprint, history::State, managed,
    profile,
};
use open_transfer_identity as sdk;
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::danger::{ClientCertVerified, ClientCertVerifier},
    ClientConfig, CommonState, DigitallySignedStruct, ServerConfig, SignatureScheme,
};
use std::{
    io,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(crate) struct Context {
    root: std::path::PathBuf,
    pub client: Arc<ClientConfig>,
    pub server: Arc<ServerConfig>,
    frame: Arc<Mutex<Vec<u8>>>,
    primary: sdk::Fingerprint,
    device: sdk::Fingerprint,
    local_certificate: Arc<Mutex<Vec<u8>>>,
    managed: bool,
    until: u64,
}

fn presentation_frame(device: sdk::Fingerprint, certificate: &[u8]) -> io::Result<Vec<u8>> {
    sdk::Presentation {
        device,
        certificate,
    }
    .encode()
    .map_err(|_| invalid())
}

fn read_public_certificate(root: &std::path::Path) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(root.join("public.pgp"))?
        .take(65537)
        .read_to_end(&mut bytes)?;
    if !(1..=65536).contains(&bytes.len()) {
        return Err(invalid());
    }
    Ok(bytes)
}

fn write_public_certificate(root: &std::path::Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let path = root.join("public.pgp");
    let tmp = root.join(format!(".public-{:016x}.tmp", rand::random::<u64>()));
    let result = (|| -> io::Result<()> {
        let mut file = std::fs::File::create_new(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp, &path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}
static LOCAL: OnceLock<Context> = OnceLock::new();
fn invalid() -> io::Error {
    io::Error::other("OTI identity unavailable or invalid")
}
fn now() -> u64 {
    UnixTime::now().as_secs()
}
pub(crate) fn local() -> Option<&'static Context> {
    LOCAL.get().filter(|c| c.current())
}
impl Context {
    fn refresh_local_certificate(&self) -> io::Result<()> {
        if !self.managed {
            return Ok(());
        }
        let mut current = self
            .local_certificate
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let saved = read_public_certificate(&self.root)?;
        if saved != *current {
            let auth = contacts::validate_certificate_device(
                &saved,
                &account_fp(&self.device),
                now() as u32,
            )?;
            if sdk_fp(auth.primary) != self.primary {
                return Err(invalid());
            }
            let frame = presentation_frame(self.device, &saved)?;
            *self.frame.lock().unwrap_or_else(|e| e.into_inner()) = frame;
            *current = saved;
        }
        Ok(())
    }

    fn current(&self) -> bool {
        now() < self.until
    }
}
fn fp_bytes(fp: &sdk::Fingerprint) -> &[u8] {
    match fp {
        sdk::Fingerprint::V4(bytes) => bytes,
        sdk::Fingerprint::V6(bytes) => bytes,
    }
}
fn sdk_fp(fp: AccountFingerprint) -> sdk::Fingerprint {
    match fp {
        AccountFingerprint::V4(bytes) => sdk::Fingerprint::V4(bytes),
        AccountFingerprint::V6(bytes) => sdk::Fingerprint::V6(bytes),
    }
}
fn account_fp(fp: &sdk::Fingerprint) -> AccountFingerprint {
    match fp {
        sdk::Fingerprint::V4(bytes) => AccountFingerprint::V4(*bytes),
        sdk::Fingerprint::V6(bytes) => AccountFingerprint::V6(*bytes),
    }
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
    if external::has_local_markers(&dir)? {
        external::require_external_only(&dir)?;
        let owner = read("external.owner", 32)?;
        let device = read("external.device", 32)?;
        if owner.len() != 20 || device.len() != 20 {
            return Err(invalid());
        }
        let proof = external::inspect_v4(&bytes, Some(&owner), &device).map_err(|_| invalid())?;
        let signer = external::open_imported_signer(&proof, &read("external.sealed", 16384)?)
            .map_err(|_| invalid())?;
        LOCAL
            .set(Context::new_external(&bytes, &owner, &device, signer, dir)?)
            .map_err(|_| invalid())
    } else if dir.join("device.tpm").try_exists()? {
        let device_fpr: AccountFingerprint = String::from_utf8(read("device.fpr", 64)?)
            .map_err(|_| invalid())?
            .trim()
            .parse()
            .map_err(|_| invalid())?;
        let signer = managed::open_device_signer(&bytes, &read("device.tpm", 16384)?, &device_fpr)
            .map_err(|_| invalid())?;
        LOCAL
            .set(Context::new_managed(&bytes, &device_fpr, signer, dir)?)
            .map_err(|_| invalid())
    } else {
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
        Self::build(
            bytes,
            signer,
            root,
            sdk::Fingerprint::V6(p.primary_fp),
            sdk::Fingerprint::V6(p.device_fp),
            p.spki,
            p.created,
            until,
            false,
        )
    }

    fn new_managed(
        bytes: &[u8],
        device: &AccountFingerprint,
        signer: Arc<dyn rustls::sign::SigningKey>,
        root: std::path::PathBuf,
    ) -> io::Result<Self> {
        let now = u32::try_from(now()).map_err(|_| invalid())?;
        let auth =
            contacts::validate_certificate_device(bytes, device, now).map_err(|_| invalid())?;
        Self::build(
            bytes,
            signer,
            root,
            sdk_fp(auth.primary),
            sdk_fp(auth.device),
            auth.spki,
            auth.created,
            auth.until,
            true,
        )
    }

    fn new_external(
        bytes: &[u8],
        owner: &[u8],
        device: &[u8],
        signer: Arc<dyn rustls::sign::SigningKey>,
        root: std::path::PathBuf,
    ) -> io::Result<Self> {
        let p = external::inspect_v4(bytes, Some(owner), device).map_err(|_| invalid())?;
        if !matches!(p.primary, AccountFingerprint::V4(_))
            || !matches!(p.device, AccountFingerprint::V4(_))
        {
            return Err(invalid());
        }
        Self::build(
            bytes,
            signer,
            root,
            sdk_fp(p.primary),
            sdk_fp(p.device),
            p.spki,
            p.created,
            p.until,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build(
        bytes: &[u8],
        signer: Arc<dyn rustls::sign::SigningKey>,
        root: std::path::PathBuf,
        primary: sdk::Fingerprint,
        device: sdk::Fingerprint,
        spki: Vec<u8>,
        created: u32,
        until: u32,
        managed: bool,
    ) -> io::Result<Self> {
        if now() >= u64::from(until) {
            return Err(invalid());
        }
        if signer.public_key().ok_or_else(invalid)?.as_ref() != spki.as_slice() {
            return Err(invalid());
        }
        use x509_parser::prelude::{FromDer, SubjectPublicKeyInfo};
        let (rest, spki) = SubjectPublicKeyInfo::from_der(&spki).map_err(|_| invalid())?;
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
        // rcgen 0.13 does not emit the extension block for KeyUsage alone.
        params.is_ca = rcgen::IsCa::ExplicitNoCa;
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
        let _ = created;
        let frame = presentation_frame(device, bytes)?;
        Ok(Self {
            client: Arc::new(client),
            server: Arc::new(super::tune_server(server)),
            frame: Arc::new(Mutex::new(frame)),
            root,
            primary,
            device,
            local_certificate: Arc::new(Mutex::new(bytes.to_vec())),
            managed,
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
    pub account: sdk::Fingerprint,
    device: sdk::Fingerprint,
    until: u64,
}
impl Peer {
    pub(crate) fn account_hex(&self) -> String {
        fp_bytes(&self.account)
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect()
    }
}
pub(crate) const REVOCATIONS: &str = "OTIRevocationsV1";

impl Peer {
    /// The AirDrop identity model keeps contact public-key records locally.
    /// It does not exchange revocation lists during discovery.
    pub(crate) async fn sync(
        self,
        data: Option<&plist::Value>,
        _send: bool,
    ) -> io::Result<Option<plist::Value>> {
        if data.is_some() {
            return Err(invalid());
        }
        Ok(None)
    }

    pub fn current(self) -> bool {
        now() < self.until
    }
}
// Only returned after SDK validation, TLS binding and the remote Ready byte.
struct Binding {
    peer: OnceLock<Peer>,
    root: std::path::PathBuf,
    local: sdk::Fingerprint,
    local_device: AccountFingerprint,
    local_certificate: Arc<Mutex<Vec<u8>>>,
    pending_certificate: OnceLock<Vec<u8>>,
    managed: bool,
}
impl sdk::CertificateValidator for Binding {
    fn validate(
        &self,
        peer: &sdk::Presentation<'_>,
        now: u64,
    ) -> Result<sdk::ValidBinding, sdk::Error> {
        let primary_account =
            contacts::certificate_primary(peer.certificate).map_err(|_| sdk::Error::Certificate)?;
        let primary = sdk_fp(primary_account);
        let device = account_fp(&peer.device);
        let mut local_certificate = self
            .local_certificate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let checked = if primary == self.local {
            if self.managed && peer.certificate != local_certificate.as_slice() {
                let extension =
                    contacts::is_device_extension(&local_certificate, peer.certificate, now as u32)
                        .unwrap_or(false);
                if extension
                    && contacts::validate_certificate_device(
                        peer.certificate,
                        &self.local_device,
                        now as u32,
                    )
                    .is_ok()
                {
                    self.pending_certificate
                        .set(peer.certificate.to_vec())
                        .map_err(|_| sdk::Error::Binding)?;
                    local_certificate = peer.certificate.to_vec();
                }
            }
            contacts::validate_certificate_device(&local_certificate, &device, now as u32)
        } else if let Some(contact) = contacts::get_contact(&self.root, &primary_account)
            .map_err(|_| sdk::Error::Certificate)?
        {
            let mut certificate = contact.certificate;
            if contact.auto_update
                && certificate != peer.certificate
                && contacts::validate_certificate_device(peer.certificate, &device, now as u32)
                    .is_ok()
            {
                if contacts::import_contact(&self.root, peer.certificate, None, Some(true)).is_ok()
                {
                    certificate = peer.certificate.to_vec();
                }
            }
            contacts::validate_certificate_device(&certificate, &device, now as u32)
        } else {
            // Strangers still prove possession of a valid [A] subkey; they are
            // only listed as strangers and require the normal transfer policy.
            contacts::validate_certificate_device(peer.certificate, &device, now as u32)
        };
        let auth = checked.map_err(|_| sdk::Error::Binding)?;
        if auth.primary != primary_account
            || auth.device != device
            || u64::from(auth.created) > now
            || u64::from(auth.until) <= now
        {
            return Err(sdk::Error::Binding);
        }
        let account = sdk_fp(auth.primary);
        let device = sdk_fp(auth.device);
        self.peer
            .set(Peer {
                account,
                device,
                until: auth.until.into(),
            })
            .map_err(|_| sdk::Error::Binding)?;
        Ok(sdk::ValidBinding {
            account,
            device,
            spki: auth.spki,
            valid_from: auth.created.into(),
            valid_until: auth.until.into(),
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
    exchange_with(io, session, inbound, local().ok_or_else(invalid)?).await
}
async fn exchange_with(
    io: &mut (impl AsyncRead + AsyncWrite + Unpin),
    session: Session,
    inbound: bool,
    ctx: &Context,
) -> io::Result<Peer> {
    if !ctx.current() {
        return Err(invalid());
    }
    ctx.refresh_local_certificate()?;
    if !inbound {
        let frame = ctx.frame.lock().unwrap_or_else(|e| e.into_inner()).clone();
        io.write_all(&frame).await?;
        io.flush().await?;
    }
    // Accept OTI/1 presentation frames with v4 (external) or v6 (managed) subkeys.
    let mut prefix = [0u8; 2];
    io.read_exact(&mut prefix).await?;
    if prefix[0] != 1 || !matches!(prefix[1], 4 | 6) {
        return Err(invalid());
    }
    let fp_len = if prefix[1] == 4 { 20 } else { 32 };
    let mut tail = vec![0u8; fp_len + 4];
    io.read_exact(&mut tail).await?;
    let size = u32::from_be_bytes(tail[fp_len..].try_into().unwrap()) as usize;
    if !(1..=262144).contains(&size) {
        return Err(invalid());
    }
    let mut frame = Vec::with_capacity(prefix.len() + tail.len() + size);
    frame.extend_from_slice(&prefix);
    frame.extend_from_slice(&tail);
    frame.resize(prefix.len() + tail.len() + size, 0);
    io.read_exact(&mut frame[prefix.len() + tail.len()..])
        .await?;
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
    let root = ctx.root.clone();
    let primary = ctx.primary;
    let local_device = account_fp(&ctx.device);
    let local_certificate = Arc::clone(&ctx.local_certificate);
    let managed = ctx.managed;
    let (verified, decision, pending_certificate) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let binding = Binding {
            peer: OnceLock::new(),
            root: root.clone(),
            local: primary,
            local_device,
            local_certificate,
            pending_certificate: OnceLock::new(),
            managed,
        };
        let (relationship, decision) = sdk::evaluate(&session, &binding, &frame, now(), &policy)?;
        let peer = binding.peer.into_inner().ok_or(sdk::Error::Binding)?;
        if now() >= peer.until {
            return Err(sdk::Error::Binding);
        }
        if inbound && !super::allowed(None) && relationship != sdk::Relationship::SameAccount {
            if contacts::get_contact(&root, &account_fp(&peer.account))
                .ok()
                .flatten()
                .is_none()
            {
                return Err(sdk::Error::Binding);
            }
        }
        Ok::<_, sdk::Error>((peer, decision, binding.pending_certificate.into_inner()))
    })
    .await
    .map_err(|_| invalid())?
    .map_err(|_| invalid())?;
    if decision != sdk::Decision::Prompt || now() >= ctx.until {
        return Err(invalid());
    }
    if inbound {
        let frame = ctx.frame.lock().unwrap_or_else(|e| e.into_inner()).clone();
        io.write_all(&frame).await?;
    }
    io.write_all(&[2]).await?;
    io.flush().await?;
    if io.read_u8().await? != 2 || !ctx.current() || now() >= verified.until {
        return Err(invalid());
    }
    if let Some(candidate) = pending_certificate {
        let mut current = ctx
            .local_certificate
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Recheck against disk and the latest in-process certificate under the
        // same lock; never publish an update based on a stale snapshot.
        if read_public_certificate(&ctx.root)? != *current {
            return Err(invalid());
        }
        if *current != candidate {
            if !contacts::is_device_extension(&current, &candidate, now() as u32)? {
                return Err(invalid());
            }
            let frame = presentation_frame(ctx.device, &candidate)?;
            write_public_certificate(&ctx.root, &candidate)?;
            *ctx.frame.lock().unwrap_or_else(|e| e.into_inner()) = frame;
            *current = candidate;
        }
    }
    Ok(verified)
}
#[cfg(all(test, windows))]
mod hardware;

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
