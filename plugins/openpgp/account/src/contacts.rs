// SPDX-License-Identifier: GPL-2.0-only
//! Explicitly verified v6 primary fingerprints. No names, email or discovery hints.
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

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
fn path(root: &Path, owner: &[u8], peer: &[u8]) -> PathBuf {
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
    fs::File::open(path(root, owner, peer))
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
    let file = path(root, owner, peer);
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
        fs::write(path(&root, &owner, &peer), [0; 31]).unwrap();
        assert!(!verified(&root, &owner, &peer));
        set(&root, &owner, &peer, false).unwrap();
        assert!(!verified(&root, &owner, &peer));
        fs::remove_dir_all(root).unwrap();
    }
}
