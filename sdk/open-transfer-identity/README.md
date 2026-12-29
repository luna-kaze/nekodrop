# Open Transfer Identity — OTI/1 experimental draft

This is an unregistered, experimental profile, **not Apple AirDrop**. No interoperability or production security claim. The dependency-free Rust library implements presentation framing and local policy only. It requires TLS and OpenPGP adapters. It is not a file transport. Keep automatic acceptance disabled outside isolated tests until those adapters and the discovery and privacy model have been reviewed.

## Identity and discovery

An account is the version and full fingerprint of an OpenPGP primary key (RFC 9580 §5.5.4). A device credential is the version and full fingerprint of a distinct authentication subkey. Never use a short key ID, User ID, email, or display name. Sharing a subkey means sharing one revocation unit; it cannot distinguish physical devices.

For lab discovery, advertise `_oti._tcp.local.` using DNS-SD, a random 128-bit per-advertising-session instance name, and TXT `v=1`. Do not advertise a key ID, account, hash of a contact, human-readable hostname or stable device identifier. Avoid identifying SRV targets; the network stack may still expose hostnames and addresses. Direct connections via a manually entered endpoint are equivalent. Discovery is untrusted. Do not make a keyserver query in response to a beacon.

## Full mutual TLS handshake

Negotiate TLS 1.3 (RFC 8446) and ALPN `oti/1` (ASCII, RFC 7301). No PSK, resumption, 0-RTT, post-handshake authentication, anonymous mode, version retry or fallback to legacy transport. A client and server each present a single short-lived self-signed X.509 transport certificate, without user identifiers, with digitalSignature usage and a key identical to their authentication subkey. The certificate is a key carrier, not a trust anchor. Both peers must verify the actual CertificateVerify signature and Finished using a TLS library. Use Ed25519 (RFC 8410) or ECDSA P-256 (RFC 5480 id-ecPublicKey, named curve secp256r1, uncompressed point; TLS ecdsa_secp256r1_sha256). This profile does not generate RSA keys (RFC 9580 §12.4). Reject unsupported algorithms, malformed points and ambiguous encodings. Keys must be dedicated to this protocol. TPM support for these profiles is not established.

The TLS transcript already binds each proof to a role and session. No custom challenge signing, detached proof, or TLS exporter is needed in this design. Keep the TLS connection in a **pending** state until both certificate bindings have been checked. Do not expose a general-purpose permissive TLS client. No HTTP redirects, multiplexing of unrelated protocols or pooling across identities.

## Presentation and consent

After Finished the initiator sends one presentation; the responder validates it before replying with its own presentation. Bound all reads by length and deadline, independent of TLS record boundaries. On either side reject duplicate presentations, malformed or unrecognized fields, trailing certificate material, private packets or validator errors. Close on failure; do not send a transfer. On success each sends byte `02` (ready) and reads the other's ready before any offer. `01` in the ready state is a duplicate presentation, not a confirmation. The `wire` module provides blocking readers and a ready writer; the caller must enforce an overall deadline and close the stream on any error. This is **not** user consent. Only a transfer authorized on that connection may proceed. Close after one transfer. The embedding application must still frame its offer, consent and content. Those messages are not specified by this identity draft.

| field | encoding |
|---|---|
| presentation version | `01` |
| subkey version | `04` or `06` |
| subkey fingerprint | 20 or 32 raw octets respectively |
| certificate length | unsigned 32-bit big endian, 1..262144 |
| certificate | one binary OpenPGP transferable public key, exactly that length |

Framing vectors (hex, intentionally **invalid** cryptographic payloads):

- `01 04` + `11` repeated 20 times + `00000002 aabb`: parse as v4, certificate validator must reject.
- `01 06` + `33` repeated 32 times + `00000002 aabb`: parse as v6, certificate validator must reject.
- Truncate either by one byte, append `00`, or replace length with `00040001`: framing error.

## Validator obligations and offline policy

Validate with an RFC 9580 implementation under a current algorithm policy. Check the primary, valid self-signatures, authenticated creation and expiration times, 0x18 subkey binding from that primary, revocations and the full subkey fingerprint. Require unambiguous **hashed** Key Flags 0x20 only; no other use. Reject unsupported critical subpackets. Convert the bound public key to canonical DER SPKI and compare with the authenticated peer key on the same TLS object. A locally verified fingerprint establishes a contact, not a right to transfer. Never treat a received account as the local account merely because its profile fields match.

A hashed Notation Data subpacket on the binding can declare a dedicated purpose (RFC 9580 §5.2.3.24). It cannot grant authentication usage. No notation name has been registered or domain delegated for this draft. Do not rely on an invented IETF notation or treat unsigned annotations as proof. Without such a convention, require explicit out-of-band confirmation of dedicated use when enrolling a key.

Merge signed updates from local imports, QR-assisted exchange or optional explicitly configured servers. A QR containing `OPENPGP4FPR:` and the full v4 fingerprint is a comparison aid, not proof unless the channel is verified. Compare full v6 fingerprints out of band. Never replace a pinned primary or discard a known revocation in response to an older certificate. Reject a revoked, expired, ambiguous or unknown-validity credential. A valid cached credential may be used offline, but fresh revocation information is not guaranteed. Compute refresh time from independent local synchronization, never from the peer. Unknown or stale refresh requires a prompt, clock rollback fails closed. A user can always deny. Account recovery must refresh revocations before allowing unattended transfers.

## Remaining review gates

**Optional NekoDrop discovery extension (not required by OTI/1):** After both Ready bytes, mutually authenticated devices of the same v6 primary may include `OTIRevocationsV1` in the `/Discover` binary plist request and response. Its value is an array of at most eight data objects, each a binary managed device public certificate (1–65536 bytes) containing a valid primary-signed subkey revocation. Reject malformed or foreign records before applying the batch. Merge additively and recheck both endpoints. Never send this field for Apple discovery or to other accounts. Omission, partial batches and empty arrays do not imply freshness or reinstate devices. Continue to require consent.

An active discovery peer can learn a stable public key in the handshake and the presentation may reveal User IDs. Do not enable background advertising or exchange with arbitrary strangers by default. Pairing and a minimal disclosure certificate profile, device enrollment, revocation distribution, real TLS/OpenPGP adapters and positive cryptographic test vectors remain open. The ALPN and service names are provisional.

This in-tree code remains GPL-2.0-only. A standalone original implementation has no dependency on NekoDrop, Windows, or Apple services. A separately authorized MIT or MIT OR Apache-2.0 distribution would allow GPL-2.0-only clients to select MIT; Apache-2.0 alone is not GPL-2.0-only compatible. Check ownership and every transitive dependency before distribution. No relicensing is implied.
