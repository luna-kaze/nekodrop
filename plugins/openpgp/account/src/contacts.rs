// SPDX-License-Identifier: GPL-2.0-only
//! Full OpenPGP public-certificate contacts with local notes.
//! Legacy `contacts-v1` fingerprint pins remain for old callers during migration.
use crate::fingerprint::Fingerprint;
use crate::Error;
use pgp::{
    composed::{Deserializable, SignedPublicKey},
    packet::Signature,
    ser::Serialize,
    types::{KeyDetails, KeyVersion, PublicParams, Timestamp},
};
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

#[derive(Clone, Debug)]
pub struct Contact {
    pub primary: Fingerprint,
    pub certificate: Vec<u8>,
    pub note: String,
    pub auto_update: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedDevice {
    pub primary: Fingerprint,
    pub device: Fingerprint,
    pub spki: Vec<u8>,
    pub created: u32,
    pub until: u32,
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn bounded_file(path: &Path, max: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(invalid());
    }
    Ok(bytes)
}

fn parse_certificate(
    certificate: &[u8],
) -> io::Result<(SignedPublicKey, Fingerprint, Option<u32>)> {
    if certificate.is_empty() || certificate.len() > 64 * 1024 {
        return Err(invalid());
    }
    let cert = SignedPublicKey::from_bytes(certificate).map_err(|_| invalid())?;
    if cert.to_bytes().map_err(|_| invalid())? != certificate {
        return Err(invalid());
    }
    cert.verify_bindings().map_err(|_| invalid())?;
    if !matches!(cert.primary_key.version(), KeyVersion::V4 | KeyVersion::V6) {
        return Err(invalid());
    }
    let primary = Fingerprint::from_pgp(&cert.primary_key.fingerprint()).ok_or_else(invalid)?;
    let now = Timestamp::now().as_secs();
    if now < cert.primary_key.created_at().as_secs() {
        return Err(invalid());
    }
    let expiry = crate::external::primary_key_expiry(&cert).map_err(|_| invalid())?;
    if expiry.is_some_and(|until| now >= until) {
        return Err(invalid());
    }
    Ok((cert, primary, expiry))
}

/// Check that the certificate's primary key is active and return its fingerprint.
pub fn certificate_primary(certificate: &[u8]) -> io::Result<Fingerprint> {
    parse_certificate(certificate).map(|(_, primary, _)| primary)
}

/// Validate a device `[A]` binding inside a public certificate. This is also
/// used for strangers' presented certificates; contacts use it on the locally
/// saved certificate instead.
pub fn validate_certificate_device(
    certificate: &[u8],
    device: &Fingerprint,
    now: u32,
) -> io::Result<AuthorizedDevice> {
    let (cert, primary, primary_until) = parse_certificate(certificate)?;
    validate_parsed_device(&cert, primary, primary_until, device, now)
}

fn validate_parsed_device(
    cert: &SignedPublicKey,
    primary: Fingerprint,
    primary_until: Option<u32>,
    device: &Fingerprint,
    now: u32,
) -> io::Result<AuthorizedDevice> {
    if now < cert.primary_key.created_at().as_secs() {
        return Err(invalid());
    }
    let mut matches = cert.public_subkeys.iter().filter(|sub| {
        Fingerprint::from_pgp(&sub.key.fingerprint()).is_some_and(|fp| fp == *device)
    });
    let sub = matches.next().ok_or_else(invalid)?;
    if matches.next().is_some() || sub.key.version() != cert.primary_key.version() {
        return Err(invalid());
    }
    if !matches!(
        sub.key.public_params(),
        PublicParams::ECDSA(pgp::types::EcdsaPublicParams::P256 { .. })
    ) {
        return Err(invalid());
    }
    let spki = crate::external::canonical_spki(sub.key.public_params()).map_err(|_| invalid())?;
    let mut latest: Option<(u32, u32)> = None;
    for sig in &sub.signatures {
        match sig.typ() {
            Some(pgp::packet::SignatureType::SubkeyRevocation) => return Err(invalid()),
            Some(pgp::packet::SignatureType::SubkeyBinding) => {
                let (issued, until) = crate::external::binding_window(
                    sig,
                    sub.key.created_at().as_secs(),
                    &cert.primary_key.fingerprint(),
                    cert.primary_key.legacy_key_id(),
                )
                .map_err(|_| invalid())?;
                match latest {
                    Some((at, previous)) if issued < at => (),
                    Some((at, previous)) if issued == at && previous != until => {
                        return Err(invalid())
                    }
                    Some((at, _)) if issued == at => (),
                    _ => latest = Some((issued, until)),
                }
            }
            _ => return Err(invalid()),
        }
    }
    let (issued, until) = latest.ok_or_else(invalid)?;
    let until = primary_until.map_or(until, |p| until.min(p));
    if now < issued || now >= until {
        return Err(invalid());
    }
    Ok(AuthorizedDevice {
        primary,
        device: *device,
        spki,
        created: sub.key.created_at().as_secs(),
        until,
    })
}

/// Managed exports append a new device without changing existing packets.
/// Require that exact shape: timestamps do not establish an ordering between
/// divergent certificates, and replacing a prefix could drop a revocation.
pub fn is_device_extension(old: &[u8], candidate: &[u8], now: u32) -> io::Result<bool> {
    let (old_cert, primary, _) = parse_certificate(old)?;
    let (mut next, next_primary, expiry) = parse_certificate(candidate)?;
    let count = old_cert.public_subkeys.len();
    if next_primary != primary || next.public_subkeys.len() <= count {
        return Ok(false);
    }
    for sub in &next.public_subkeys[count..] {
        let device = Fingerprint::from_pgp(&sub.key.fingerprint()).ok_or_else(invalid)?;
        validate_parsed_device(&next, next_primary, expiry, &device, now)?;
    }
    next.public_subkeys.truncate(count);
    Ok(next.to_bytes().map_err(|_| invalid())? == old)
}

fn contact_dir(root: &Path, primary: &Fingerprint) -> PathBuf {
    root.join("contacts-v2").join(primary.to_string())
}

fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().ok_or_else(invalid)?;
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(".tmp-{:016x}", rand::random::<u64>()));
    let result = (|| -> io::Result<()> {
        let mut file = fs::File::create_new(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Import or explicitly update a contact's full public certificate.
pub fn import_contact(
    root: &Path,
    certificate: &[u8],
    note: Option<&str>,
    auto_update: Option<bool>,
) -> io::Result<Contact> {
    let (_, primary, _) = parse_certificate(certificate)?;
    if note.is_some_and(|value| value.len() > 4096) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let dir = contact_dir(root, &primary);
    let previous = read_contact_dir(&dir).ok();
    let note = note.map(str::to_owned).unwrap_or_else(|| {
        previous
            .as_ref()
            .map(|c| c.note.clone())
            .unwrap_or_default()
    });
    let auto_update =
        auto_update.unwrap_or_else(|| previous.as_ref().is_some_and(|c| c.auto_update));
    atomic_write(&dir.join("public.pgp"), certificate)?;
    atomic_write(&dir.join("note.txt"), note.as_bytes())?;
    atomic_write(
        &dir.join("auto-update"),
        if auto_update { b"1" } else { b"0" },
    )?;
    Ok(Contact {
        primary,
        certificate: certificate.to_vec(),
        note,
        auto_update,
    })
}

fn read_contact_dir(dir: &Path) -> io::Result<Contact> {
    let cert = bounded_file(&dir.join("public.pgp"), 64 * 1024)?;
    let (_, primary, _) = parse_certificate(&cert)?;
    let note = bounded_file(&dir.join("note.txt"), 4096)
        .ok()
        .and_then(|v| String::from_utf8(v).ok())
        .unwrap_or_default();
    let auto_update = bounded_file(&dir.join("auto-update"), 1)
        .ok()
        .is_some_and(|v| v == b"1");
    Ok(Contact {
        primary,
        certificate: cert,
        note,
        auto_update,
    })
}

pub fn get_contact(root: &Path, primary: &Fingerprint) -> io::Result<Option<Contact>> {
    let dir = contact_dir(root, primary);
    if !dir.try_exists()? {
        return Ok(None);
    }
    read_contact_dir(&dir).map(Some)
}

pub fn list_contacts(root: &Path) -> io::Result<Vec<Contact>> {
    let dir = root.join("contacts-v2");
    if !dir.try_exists()? {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            if let Ok(contact) = read_contact_dir(&entry.path()) {
                out.push(contact);
            }
        }
    }
    out.sort_by_key(|c| c.primary.to_string());
    Ok(out)
}

pub fn remove_contact(root: &Path, primary: &Fingerprint) -> io::Result<()> {
    let dir = contact_dir(root, primary);
    match fs::remove_dir_all(&dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

pub fn set_contact_note(root: &Path, primary: &Fingerprint, note: &str) -> io::Result<()> {
    if note.len() > 4096 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let dir = contact_dir(root, primary);
    if !dir.join("public.pgp").try_exists()? {
        return Err(io::ErrorKind::NotFound.into());
    }
    atomic_write(&dir.join("note.txt"), note.as_bytes())
}

pub fn set_contact_auto_update(
    root: &Path,
    primary: &Fingerprint,
    enabled: bool,
) -> io::Result<()> {
    let dir = contact_dir(root, primary);
    if !dir.join("public.pgp").try_exists()? {
        return Err(io::ErrorKind::NotFound.into());
    }
    atomic_write(&dir.join("auto-update"), if enabled { b"1" } else { b"0" })
}

/// Authorize a device using the locally saved full public certificate.
pub fn authorize_saved(
    root: &Path,
    primary: &Fingerprint,
    device: &Fingerprint,
    now: u32,
) -> io::Result<AuthorizedDevice> {
    let contact =
        get_contact(root, primary)?.ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
    validate_certificate_device(&contact.certificate, device, now)
}

// ---- Legacy fingerprint-pin helpers (kept for old callers/tests) ----
pub fn parse(text: &str) -> io::Result<[u8; 32]> {
    let mut bytes = [0; 32];
    let compact: String = text
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .take(65)
        .collect();
    hex::decode_to_slice(compact, &mut bytes).map_err(|_| io::ErrorKind::InvalidInput)?;
    if bytes == [0; 32] {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(bytes)
}
fn legacy_path(root: &Path, owner: &[u8], peer: &[u8]) -> PathBuf {
    root.join("contacts-v1")
        .join(hex::encode(owner))
        .join(hex::encode(peer))
}
pub fn verified(root: &Path, owner: &[u8; 32], peer: &[u8; 32]) -> bool {
    verified_raw(root, owner, peer)
}
pub fn verified_raw(root: &Path, owner: &[u8], peer: &[u8]) -> bool {
    if (owner.len() != 20 && owner.len() != 32)
        || (peer.len() != 20 && peer.len() != 32)
        || owner == peer
        || peer.iter().all(|&b| b == 0)
    {
        return false;
    }
    let mut data = Vec::new();
    fs::File::open(legacy_path(root, owner, peer))
        .and_then(|f| f.take(33).read_to_end(&mut data))
        .is_ok()
        && data.as_slice() == peer
}
pub fn set(root: &Path, owner: &[u8; 32], peer: &[u8; 32], trust: bool) -> io::Result<()> {
    set_raw(root, owner, peer, trust)
}
pub fn set_raw(root: &Path, owner: &[u8], peer: &[u8], trust: bool) -> io::Result<()> {
    if (owner.len() != 20 && owner.len() != 32)
        || (peer.len() != 20 && peer.len() != 32)
        || owner == peer
        || peer.iter().all(|&b| b == 0)
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let file = legacy_path(root, owner, peer);
    if !trust {
        return fs::remove_file(file);
    }
    fs::create_dir_all(file.parent().unwrap())?;
    let mut out = fs::File::create_new(&file)?;
    out.write_all(peer)?;
    out.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pins_are_full_explicit_and_account_scoped() {
        let root = std::env::temp_dir().join(format!("oti-pins-{}", rand::random::<u64>()));
        let peer = parse(&"AbCD ".repeat(16)).unwrap();
        for bad in ["Alice", "deadbeef", &"00".repeat(32), &"ff".repeat(33)] {
            assert!(parse(bad).is_err());
        }
        let owner = [1; 32];
        assert!(set(&root, &peer, &peer, true).is_err());
        set(&root, &owner, &peer, true).unwrap();
        assert!(verified(&root, &owner, &peer));
        assert!(!verified(&root, &[2; 32], &peer));
        fs::write(legacy_path(&root, &owner, &peer), [0; 31]).unwrap();
        assert!(!verified(&root, &owner, &peer));
        set(&root, &owner, &peer, false).unwrap();
        assert!(!verified(&root, &owner, &peer));
        fs::remove_dir_all(root).unwrap();
    }
}
