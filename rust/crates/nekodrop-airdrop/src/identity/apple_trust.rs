// SPDX-License-Identifier: GPL-2.0-only
//! Build and pin the Apple chain offline before Windows may refresh revocation
//! for those signed certificates. Never provision trust anchors or fetch AIA.
use super::CertificateDer;
use sha2::{Digest, Sha256};
use std::{mem, ptr, slice};
use windows_sys::Win32::Security::Cryptography::*;
use x509_parser::prelude::*;

// Same DER pin as scripts/build-appleid.ps1. Do not accept arbitrary system roots.
const ROOT: &str = "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024";
// Apple Security, SecPolicyCreateAppleIDAuthorityPolicy and
// SecPolicyCreateAppleIDValidationRecordSigningPolicy. These are extension
// markers, not an EKU list. Only support the documented common AAI profile.
const SHARING: &str = "1.2.840.113635.100.4.7";
const RECORD: &str = "1.2.840.113635.100.6.25";
const AAI: &str = "1.2.840.113635.100.6.2.3";
const SYSTEM_INTEGRATION_2: &str = "1.2.840.113635.100.6.2.10";

struct Store(HCERTSTORE);
struct Context(*mut CERT_CONTEXT);
struct Chain(*mut CERT_CHAIN_CONTEXT);
impl Drop for Store {
    fn drop(&mut self) {
        unsafe {
            CertCloseStore(self.0, 0);
        }
    }
}
impl Drop for Context {
    fn drop(&mut self) {
        unsafe {
            CertFreeCertificateContext(self.0);
        }
    }
}
impl Drop for Chain {
    fn drop(&mut self) {
        unsafe {
            CertFreeCertificateChain(self.0);
        }
    }
}

fn parse(der: &[u8]) -> Option<X509Certificate<'_>> {
    let (tail, cert) = parse_x509_certificate(der).ok()?;
    if !tail.is_empty() || !cert.validity().is_valid() {
        return None;
    }
    cert.extensions_map().ok()?; // reject duplicate extensions
    Some(cert)
}
fn marker(cert: &X509Certificate<'_>, oid: &str) -> bool {
    cert.extensions()
        .iter()
        .any(|ext| ext.oid.to_id_string() == oid)
}

impl Chain {
    fn der(&self, index: usize) -> Option<&[u8]> {
        // SAFETY: the chain owns its simple chains, elements and DER buffers
        // until CertFreeCertificateChain; no reference outlives this borrow.
        unsafe {
            let ctx = self.0.as_ref()?;
            if ctx.cChain != 1 || ctx.TrustStatus.dwErrorStatus != 0 {
                return None;
            }
            let simple = (*ctx.rgpChain.as_ref()?).as_ref()?;
            if simple.cElement != 3 || index >= 3 || simple.rgpElement.is_null() {
                return None;
            }
            let element = (*simple.rgpElement.add(index)).as_ref()?;
            let cert = element.pCertContext.as_ref()?;
            if cert.pbCertEncoded.is_null() || cert.cbCertEncoded > 65536 {
                return None;
            }
            Some(slice::from_raw_parts(
                cert.pbCertEncoded,
                cert.cbCertEncoded as usize,
            ))
        }
    }
}

// wincrypt.h CERT_CHAIN_PARA with CERT_CHAIN_PARA_HAS_EXTRA_FIELDS.
// windows-sys exposes only the legacy prefix. cbSize selects the layout.
#[repr(C)]
struct ChainParams {
    base: CERT_CHAIN_PARA,
    issuance: CERT_USAGE_MATCH,
    timeout_ms: u32,
    check_freshness: i32,
    freshness_seconds: u32,
    cache_resync: *const windows_sys::Win32::Foundation::FILETIME,
    strong_sign: *const CERT_STRONG_SIGN_PARA,
    strong_sign_flags: u32,
}

fn build_chain(leaf: &Context, store: HCERTSTORE, revocation: bool) -> Option<Chain> {
    let mut raw = ptr::null_mut();
    // SAFETY: zero initializes the optional pointers. The store and leaf remain
    // live until the synchronous call has returned; the chain gets its own refs.
    unsafe {
        let mut params: ChainParams = mem::zeroed();
        params.base.cbSize = mem::size_of_val(&params) as u32;
        let mut flags = CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL
            | CERT_CHAIN_DISABLE_AIA
            | CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE;
        if revocation {
            params.timeout_ms = 2500;
            flags |= CERT_CHAIN_REVOCATION_ACCUMULATIVE_TIMEOUT
                | CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT;
        }
        if CertGetCertificateChain(
            0,
            leaf.0,
            ptr::null(),
            store,
            &params.base,
            flags,
            ptr::null(),
            &mut raw,
        ) == 0
            || raw.is_null()
        {
            return None;
        }
    }
    Some(Chain(raw))
}

fn trusted(leaf: &Context, store: HCERTSTORE, role: &str) -> Option<Chain> {
    let chain = build_chain(leaf, store, false)?;
    if hex::encode(Sha256::digest(chain.der(2)?)) != ROOT {
        return None;
    }
    let ca = parse(chain.der(1)?)?;
    if !marker(&ca, AAI) && !(role == RECORD && marker(&ca, SYSTEM_INTEGRATION_2)) {
        return None;
    }
    let cert = parse(chain.der(0)?)?;
    if cert.is_ca() || !marker(&cert, role) || !cert.key_usage().ok()??.value.digital_signature() {
        return None;
    }
    // Do not carry extra peer-supplied certificates into online validation.
    // The second pass must validate precisely the same three certificates.
    let pinned = unsafe { CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, ptr::null()) };
    if pinned.is_null() {
        return None;
    }
    let pinned = Store(pinned);
    for index in [1, 2] {
        let der = chain.der(index)?;
        // SAFETY: the chain owns the DER; the memory store copies the input.
        if unsafe {
            CertAddEncodedCertificateToStore(
                pinned.0,
                X509_ASN_ENCODING,
                der.as_ptr(),
                der.len() as u32,
                CERT_STORE_ADD_NEW,
                ptr::null_mut(),
            )
        } == 0
        {
            return None;
        }
    }
    let checked = build_chain(leaf, pinned.0, true)?;
    // SAFETY: build_chain only returns a non-null owned chain context.
    let status = unsafe { (*checked.0).TrustStatus.dwErrorStatus };
    if status != 0 {
        let reason = if status & CERT_TRUST_IS_REVOKED != 0 {
            "revoked"
        } else if status & (CERT_TRUST_REVOCATION_STATUS_UNKNOWN | CERT_TRUST_IS_OFFLINE_REVOCATION)
            != 0
        {
            "revocation_unavailable"
        } else {
            "invalid_chain"
        };
        log::debug!("Apple trust: {reason} status={status:#x}");
        return None;
    }
    for index in 0..3 {
        if checked.der(index)? != chain.der(index)? {
            return None;
        }
    }
    Some(checked)
}

pub(super) fn sharing_id(certs: &[CertificateDer<'_>]) -> Option<String> {
    if !(1..=3).contains(&certs.len()) {
        return None;
    }
    // SAFETY: memory store only. Add copies the input; only the leaf requests
    // a context, which is released before the store is closed.
    let store = unsafe { CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, ptr::null()) };
    if store.is_null() {
        return None;
    }
    let store = Store(store);
    let mut leaf = None;
    for (i, der) in certs.iter().enumerate() {
        if der.is_empty() || der.len() > 65536 {
            return None;
        }
        let mut context: *mut CERT_CONTEXT = ptr::null_mut();
        let output = if i == 0 {
            &mut context as *mut _
        } else {
            ptr::null_mut()
        };
        if unsafe {
            CertAddEncodedCertificateToStore(
                store.0,
                X509_ASN_ENCODING,
                der.as_ptr(),
                der.len() as u32,
                CERT_STORE_ADD_NEW,
                output,
            )
        } == 0
        {
            return None;
        }
        if i == 0 && !context.is_null() {
            leaf = Some(Context(context));
        }
    }
    let chain = trusted(&leaf?, store.0, SHARING)?;
    let cert = parse(chain.der(0)?)?;
    let mut names = cert.subject().iter_common_name();
    let name = names.next()?.as_str().ok()?;
    if names.next().is_some() {
        return None;
    }
    let (_, id) = name.rsplit_once('.')?;
    (!id.is_empty() && id.len() <= 256 && !id.contains(char::is_whitespace)).then(|| id.to_owned())
}

pub(super) fn signed_content(cms: &[u8]) -> Option<Vec<u8>> {
    if !(1..=1024 * 1024).contains(&cms.len()) {
        return None;
    }
    let encoding = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    let size = cms.len() as u32;
    let mut decoded = vec![0; cms.len()];
    let mut written = size;
    let mut signer = ptr::null_mut();
    // SAFETY: all slices are bounded to 1 MiB. The output is used only after
    // verification; chain validation uses the resulting signer context.
    unsafe {
        if CryptGetMessageSignerCount(encoding, cms.as_ptr(), size) != 1 {
            return None;
        }
        let mut params: CRYPT_VERIFY_MESSAGE_PARA = mem::zeroed();
        params.cbSize = mem::size_of_val(&params) as u32;
        params.dwMsgAndCertEncodingType = encoding;
        if CryptVerifyMessageSignature(
            &params,
            0,
            cms.as_ptr(),
            size,
            decoded.as_mut_ptr(),
            &mut written,
            &mut signer,
        ) == 0
            || signer.is_null()
        {
            return None;
        }
    }
    let signer = Context(signer);
    // The returned signer context need not retain the other CMS certificates.
    // Supply the embedded intermediate explicitly as untrusted chain input.
    let blob = CRYPT_INTEGER_BLOB {
        cbData: size,
        pbData: cms.as_ptr().cast_mut(),
    };
    // SAFETY: the read-only blob remains live through the synchronous store open.
    let embedded = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_PKCS7,
            encoding,
            0,
            CERT_STORE_READONLY_FLAG,
            ptr::from_ref(&blob).cast(),
        )
    };
    if embedded.is_null() {
        return None;
    }
    let embedded = Store(embedded);
    trusted(&signer, embedded.0, RECORD)?;
    if written == 0 || written > size {
        return None;
    }
    decoded.truncate(written as usize);
    Some(decoded)
}

#[test]
#[ignore = "requires local public Apple certificates and Windows revocation access"]
fn local_public_sharing_chain() {
    let dir = std::path::PathBuf::from(std::env::var_os("NEKODROP_PUBLIC_CERT_DIR").unwrap());
    let certs = ["certificate.der", "intermediate.der"]
        .map(|name| CertificateDer::from(std::fs::read(dir.join(name)).unwrap()));
    assert!(
        sharing_id(&certs).is_some(),
        "public Apple sharing chain failed"
    );
}

#[test]
fn reject_unsigned_and_malformed_material() {
    assert!(signed_content(b"<plist><dict/></plist>").is_none());
    assert!(sharing_id(&[CertificateDer::from(vec![1, 2, 3])]).is_none());
}
