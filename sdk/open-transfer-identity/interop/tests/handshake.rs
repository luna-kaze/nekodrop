// SPDX-License-Identifier: GPL-2.0-only
//! In-memory full TLS 1.3 handshake. Both parties pre-pin the other's freshly
//! generated test certificate. No trust-on-first-use or production key store.
use nekodrop_openpgp_account::{
    admin::{create_primary, AdminKey},
    device::{sign_update, Change},
    RecoveryCode,
};
use open_transfer_identity::*;
use pgp::{
    composed::{Deserializable, SignedPublicKey, SignedPublicSubKey},
    crypto::public_key::PublicKeyAlgorithm,
    packet::PublicSubkey,
    ser::Serialize,
    types::{Ed25519PublicParams, KeyDetails, KeyVersion, PublicParams, Timestamp},
};
use rustls::{
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    ClientConfig, ClientConnection, Connection, RootCertStore, ServerConfig, ServerConnection,
};
use std::{io::Write, sync::Arc};

struct Endpoint {
    cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
    presentation: Vec<u8>,
    account: Fingerprint,
}
fn v6(key: &impl KeyDetails) -> Fingerprint {
    Fingerprint::V6(key.fingerprint().as_bytes().try_into().unwrap())
}
fn endpoint(p256: bool) -> Endpoint {
    let admin = AdminKey::generate();
    let (enrollment, vault) = create_primary(&RecoveryCode::generate(), &admin).unwrap();
    drop(enrollment.recovery);
    let mut public = SignedPublicKey::from_bytes(&enrollment.certificate[..]).unwrap();
    let algorithm = if p256 {
        &rcgen::PKCS_ECDSA_P256_SHA256
    } else {
        &rcgen::PKCS_ED25519
    };
    let key = rcgen::KeyPair::generate_for(algorithm).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["peer.invalid".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap()
        .der()
        .clone();
    let device = if p256 {
        nekodrop_openpgp_account::device::p256_device(&key.public_key_der(), Timestamp::now())
            .unwrap()
    } else {
        let params = Ed25519PublicParams::try_from_reader(key.public_key_raw()).unwrap();
        PublicSubkey::new(
            KeyVersion::V6,
            PublicKeyAlgorithm::Ed25519,
            Timestamp::now(),
            None,
            PublicParams::Ed25519(params),
        )
        .unwrap()
    };
    let sig = sign_update(
        &vault,
        &enrollment.fingerprint,
        &admin,
        &device,
        &device.fingerprint().to_string(),
        Change::AuthorizeUntil(Timestamp::now().as_secs() + 3600),
    )
    .unwrap();
    let fp = v6(&device);
    public
        .public_subkeys
        .push(SignedPublicSubKey::new(device, vec![sig]));
    public.verify_bindings().unwrap();
    let presentation = Presentation {
        device: fp,
        certificate: &public.to_bytes().unwrap(),
    }
    .encode()
    .unwrap();
    Endpoint {
        cert,
        key: key.serialize_der().into(),
        presentation,
        account: v6(&public.primary_key),
    }
}
fn roots(peer: &Endpoint) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(peer.cert.clone()).unwrap();
    roots
}
fn pump(from: &mut Connection, to: &mut Connection) {
    let mut wire = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut wire).unwrap();
    }
    let mut bytes = wire.as_slice();
    while !bytes.is_empty() {
        assert!(to.read_tls(&mut bytes).unwrap() > 0);
        to.process_new_packets().unwrap();
    }
}
struct Session(Connection);
impl MutualTls for Session {
    fn peer_spki(&self, required: &[u8]) -> Result<&[u8], Error> {
        let c = &self.0;
        if c.is_handshaking()
            || c.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
            || c.handshake_kind() != Some(rustls::HandshakeKind::Full)
            || c.alpn_protocol() != Some(required)
        {
            return Err(Error::Transport);
        }
        let [leaf] = c.peer_certificates().ok_or(Error::Transport)? else {
            return Err(Error::Transport);
        };
        let (remaining, cert) =
            x509_parser::parse_x509_certificate(leaf.as_ref()).map_err(|_| Error::Transport)?;
        if !remaining.is_empty() {
            return Err(Error::Transport);
        }
        Ok(cert.tbs_certificate.subject_pki.raw)
    }
}
// Accept only the exact, newly created fixture bytes. This does not attempt to
// resolve arbitrary certificates or to synchronize revocations.
impl CertificateValidator for Endpoint {
    fn validate(&self, peer: &Presentation<'_>, now: u64) -> Result<ValidBinding, Error> {
        if peer.certificate != Presentation::decode(&self.presentation)?.certificate {
            return Err(Error::Certificate);
        }
        let cert = SignedPublicKey::from_bytes(peer.certificate).map_err(|_| Error::Certificate)?;
        cert.verify_bindings().map_err(|_| Error::Certificate)?;
        let [device] = cert.public_subkeys.as_slice() else {
            return Err(Error::Binding);
        };
        use nekodrop_openpgp_account::history::{DeviceHistory, State};
        let timestamp = Timestamp::from_secs(now.try_into().map_err(|_| Error::Clock)?);
        let mut history = DeviceHistory::new(&cert.primary_key, &device.key)
            .map_err(|_| Error::Binding)?;
        for signature in &device.signatures {
            history.apply(signature, timestamp).map_err(|_| Error::Binding)?;
        }
        let until = match history.state(timestamp) {
            State::Active { until } => until,
            State::Revoked => return Err(Error::Revoked),
            State::Expired | State::NotYetValid => return Err(Error::Expired),
            _ => return Err(Error::Binding),
        };
        let spki = match device.key.public_params() {
            PublicParams::Ed25519(params) => {
                // RFC 8410 Ed25519 SPKI prefix. No algorithm parameters.
                let mut spki = vec![0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 0x21, 0];
                spki.extend_from_slice(params.key.as_bytes());
                spki
            }
            PublicParams::ECDSA(pgp::types::EcdsaPublicParams::P256 { key }) => {
                use p256::pkcs8::EncodePublicKey;
                key.to_public_key_der()
                    .map_err(|_| Error::Binding)?
                    .as_bytes()
                    .to_vec()
            }
            _ => return Err(Error::Binding),
        };
        let start = u64::from(device.key.created_at().as_secs());
        Ok(ValidBinding {
            account: v6(&cert.primary_key),
            device: v6(&device.key),
            spki,
            valid_from: start,
            valid_until: u64::from(until),
            last_refresh: Some(now),
        })
    }
}

#[test]
fn both_roles_require_the_key_on_this_connection() {
    let a = endpoint(true);
    let b = endpoint(false);
    let mut client = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots(&b))
        .with_client_auth_cert(vec![a.cert.clone()], a.key.clone_key().into())
        .unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots(&a)))
        .build()
        .unwrap();
    let mut server = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![b.cert.clone()], b.key.clone_key().into())
        .unwrap();
    client.alpn_protocols = vec![ALPN.to_vec()];
    server.alpn_protocols = client.alpn_protocols.clone();
    server.send_tls13_tickets = 0;
    let mut c = Session(
        ClientConnection::new(Arc::new(client), "peer.invalid".try_into().unwrap())
            .unwrap()
            .into(),
    );
    let mut s = Session(ServerConnection::new(Arc::new(server)).unwrap().into());
    for _ in 0..8 {
        pump(&mut c.0, &mut s.0);
        pump(&mut s.0, &mut c.0);
        if !c.0.is_handshaking() && !s.0.is_handshaking() {
            break;
        }
    }
    fn exchange(tx: &mut Session, rx: &mut Session, sender: &Endpoint, receiver: &Endpoint) {
        tx.0.writer().write_all(&sender.presentation).unwrap();
        pump(&mut tx.0, &mut rx.0);
        let frame = wire::read_presentation(rx.0.reader()).unwrap();
        let policy = Policy {
            local: receiver.account,
            verified_contacts: &[sender.account],
            contacts_only: true,
            auto_own: true,
            auto_contacts: false,
            max_age: 3600,
        };
        let now = Timestamp::now().as_secs().into();
        assert_eq!(
            evaluate(rx, sender, &frame, now, &policy),
            Ok((Relationship::Contact, Decision::Prompt))
        );
        // Another correctly bound certificate does not prove possession on this channel.
        assert_eq!(
            evaluate(rx, receiver, &receiver.presentation, now, &policy),
            Err(Error::Binding)
        );
    }
    exchange(&mut c, &mut s, &a, &b);
    exchange(&mut s, &mut c, &b, &a);
    wire::write_ready(c.0.writer()).unwrap();
    wire::write_ready(s.0.writer()).unwrap();
    pump(&mut c.0, &mut s.0);
    pump(&mut s.0, &mut c.0);
    wire::read_ready(c.0.reader()).unwrap();
    wire::read_ready(s.0.reader()).unwrap();
}
