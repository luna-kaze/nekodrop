# AirDrop peer verification — Windows review notes

This change does not add a new login method. It treats device names, model strings, BLE prefixes, addresses, the legacy `contact` flag and raw `SenderRecordData` / `ReceiverRecordData` as insufficient for authorization.

`AirdropFullVerification` is opt-in under Network & Advanced → Experimental. Off restores the legacy account/hash match, the `contact` field, Contacts Only auto-accept and remembered sender names. No new certificate-status requests are made in this mode. With full verification enabled, legacy contact flags and remembered names are not authorization; only the verified `contact` / `sameAccount` relationships are.

With full verification enabled:

1. When an Apple profile is present the receiver requests an optional TLS client certificate. rustls checks CertificateVerify with its normal algorithms. Anonymous clients remain usable in Everyone mode. The sender continues to pin the leaf from discovery when connecting for a transfer. Discovery metadata is informational, not a grant for later connections.
2. On each request the Windows verifier uses the certificate chain from the active TLS stream, not a client-supplied plist certificate. It checks a sharing leaf, verifies a single CMS signer with a different certificate purpose, and parses only the verified plist bytes. It compares the sharing certificate's last CN component against the signed `altDsID` or `encDsID`. Neither a detached record nor a matching hash by itself is sufficient.
3. `sameAccount` requires the local profile's own signed record and sharing certificate to validate and the signed account identifiers to match. A validated address hash matching the local contact list produces `contact`. Other authenticated peers are `stranger`; missing or invalid evidence yields `unknown`.
4. Contacts Only requires `contact` or `sameAccount`. A restricted upload must follow an accepted Ask on the same stream. Auto-accept is independent: `off` never auto-accepts, `contacts` accepts only those two relationships, and `everyone` cannot override an engine prompt. When full verification is enabled, legacy name/model grants are retained in settings but do not authorize offers. Turning it off restores their previous behavior. Even a pre-upgrade toast authorizes only its current offer.

## Compatibility limits

This is a conservative subset of Apple policy, not a compatibility certification. The Windows chain must terminate at the Apple root already pinned in `scripts/build-appleid.ps1`, contain exactly one supported intermediate, have the appropriate Apple marker extensions and satisfy Windows revocation checks. After offline chain and purpose checks, Windows may refresh revocation data (2.5 s cumulative retrieval timeout per chain). The second chain must match the first byte for byte. No root is installed. Unknown revocation status, unsupported chains, unsupported CN or record layouts, and stale records fail closed. CMS intermediates are untrusted chain inputs, not trust anchors. The `SuggestValidDuration` field is interpreted conservatively as a lifetime in seconds from `ValidAsOf`; this needs hardware confirmation. AirDrop discovery still follows the legacy Apple disclosure model. Do not publish raw identity records or certificate material in logs or issues.

## Release gates

Test two real Apple accounts plus a second device on one account in both directions. Cover Contacts Only vs Everyone, prompting vs automatic acceptance, revoked/expired records, certificate changes, profile renewal, cached and missing revocation data, and Apple ID Plus with hardware sign-in. Tests with synthetic plist dates or malformed CMS are not substitutes for a positive Apple-signed fixture. Check UI behavior for retired remembered-name grants before release.

Sources: [Apple Platform Security](https://support.apple.com/guide/security/airdrop-security-sec2261183f4/web), [Apple Security SecPolicy.c](https://github.com/apple-oss-distributions/Security/blob/main/OSX/sec/Security/SecPolicy.c) (`SecPolicyCreateAppleIDAuthorityPolicy`, `SecPolicyCreateAppleIDValidationRecordSigningPolicy`), [PrivateDrop Base](https://github.com/seemoo-lab/PrivateDrop-Base/tree/43f6bbccba7d78358a673054bbbd0befd0d9ca85), [PrivateDrop research](https://www.usenix.org/conference/usenixsecurity21/presentation/heinrich).
