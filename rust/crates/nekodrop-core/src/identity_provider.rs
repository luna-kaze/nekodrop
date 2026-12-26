// SPDX-License-Identifier: GPL-2.0-only
//! Local profile metadata and sign-in routing, not peer authentication or consent.
use crate::appleid::AppleIdentity;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Namespace {
    Apple,
    OpenPgp,
}

/// Apple ID Plus can also operate on a legacy profile. Storage alone does not
/// identify which sign-in provider created a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppleProvider {
    BuiltIn,
    Plus,
}

impl AppleProvider {
    /// A protected profile cannot be opened by the built-in helper. Never
    /// silently select another provider if the required module disappears.
    pub fn select(protected: bool, plus_installed: bool, plus_active: bool) -> Option<Self> {
        match (protected, plus_installed, plus_active) {
            (true, false, _) => None,
            (true, true, _) | (false, true, true) => Some(Self::Plus),
            _ => Some(Self::BuiltIn),
        }
    }
}

pub struct AccountStatus {
    pub namespace: Namespace,
    pub present: bool,
    pub display_account: String,
    pub source: String,
    pub expires_epoch: Option<i64>,
    pub contact_count: usize,
}

/// Reading status must not require a signing operation or expose key bytes.
pub trait AccountProvider {
    fn status(&self) -> AccountStatus;
}

pub struct AppleProfile<'a>(pub &'a Path);

impl AccountProvider for AppleProfile<'_> {
    fn status(&self) -> AccountStatus {
        let out = self.0;
        AccountStatus {
            namespace: Namespace::Apple,
            present: AppleIdentity::present(out),
            display_account: AppleIdentity::account(out),
            source: AppleIdentity::source(out),
            expires_epoch: AppleIdentity::certificate_until_epoch(out),
            contact_count: AppleIdentity::contact_count(out),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_profiles_require_plus_regardless_of_preference() {
        for active in [true, false] {
            assert_eq!(AppleProvider::select(true, false, active), None);
            assert_eq!(AppleProvider::select(true, true, active), Some(AppleProvider::Plus));
        }
        assert_eq!(AppleProvider::select(false, true, true), Some(AppleProvider::Plus));
        assert_eq!(AppleProvider::select(false, true, false), Some(AppleProvider::BuiltIn));
        assert_eq!(AppleProvider::select(false, false, false), Some(AppleProvider::BuiltIn));
    }
}
