// SPDX-License-Identifier: GPL-2.0-only
//! Versioned OpenPGP fingerprints used by managed (v6) and external (v4) accounts.
use std::fmt;
use std::str::FromStr;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Fingerprint {
    V4([u8; 20]),
    V6([u8; 32]),
}

impl Fingerprint {
    pub fn from_pgp(fingerprint: &pgp::types::Fingerprint) -> Option<Self> {
        match fingerprint.as_bytes() {
            bytes if bytes.len() == 20 => bytes.try_into().ok().map(Self::V4),
            bytes if bytes.len() == 32 => bytes.try_into().ok().map(Self::V6),
            _ => None,
        }
    }
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::V4(bytes) => bytes,
            Self::V6(bytes) => bytes,
        }
    }
    pub fn to_vec(&self) -> Vec<u8> {
        self.as_bytes().to_vec()
    }
    pub fn version(&self) -> u8 {
        match self {
            Self::V4(_) => 4,
            Self::V6(_) => 6,
        }
    }
    pub fn is_v4(&self) -> bool {
        matches!(self, Self::V4(_))
    }
}
impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.as_bytes() {
            write!(f, "{byte:02X}")?;
        }
        Ok(())
    }
}
impl FromStr for Fingerprint {
    type Err = ();
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if compact.len() == 40 {
            let mut bytes = [0u8; 20];
            hex::decode_to_slice(compact, &mut bytes).map_err(|_| ())?;
            return Ok(Self::V4(bytes));
        }
        if compact.len() == 64 {
            let mut bytes = [0u8; 32];
            hex::decode_to_slice(compact, &mut bytes).map_err(|_| ())?;
            return Ok(Self::V6(bytes));
        }
        Err(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn versioned_fingerprints_roundtrip() {
        let v4: Fingerprint = "AA".repeat(20).parse().unwrap();
        let v6: Fingerprint = "bb".repeat(32).parse().unwrap();
        assert_eq!(v4.to_string(), "AA".repeat(20));
        assert_eq!(v6.to_string(), "BB".repeat(32));
        assert_eq!(v4.version(), 4);
        assert_eq!(v6.version(), 6);
        assert!("aa".repeat(21).parse::<Fingerprint>().is_err());
        assert!("zz".repeat(20).parse::<Fingerprint>().is_err());
    }
}
