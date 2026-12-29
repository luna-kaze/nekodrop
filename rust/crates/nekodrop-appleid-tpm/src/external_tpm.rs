// SPDX-License-Identifier: GPL-2.0-only
//! Raw TPM2 import/signing path for an external P-256 key through TBS.
//! TPM2_Import follows GnuPG keytotpm's AES-128-CFB duplicate layout under a
//! deterministic ECC storage primary; it never becomes a Windows CNG/PCP key.
#![cfg(windows)]

use aes::cipher::KeyIvInit;
use cfb_mode::Encryptor as CfbEncryptor;
use purecrypto_tpm::{
    session::{AuthResponse, Session},
    types::{
        attributes::SessionAttributes,
        constants::{rh, Alg},
        handles::Handle,
        structures::{Public, SensitiveCreate},
    },
    Auth, Error as TpmError, Tpm,
};
use ring::{
    agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, ECDH_P256},
    digest, hmac,
    rand::{SecureRandom, SystemRandom},
};
use rustls_cng::rustls::{
    pki_types::SubjectPublicKeyInfoDer,
    sign::{Signer, SigningKey},
    Error as RustlsError, SignatureAlgorithm, SignatureScheme,
};
use std::{ffi::c_void, io, ptr, sync::Arc};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    },
    System::TpmBaseServices::*,
};
use zeroize::{Zeroize, Zeroizing};

const TPM_ST_NO_SESSIONS: u16 = 0x8001;
const TPM_ST_SESSIONS: u16 = 0x8002;
const TPM_CC_START_AUTH_SESSION: u32 = 0x0000_0176;
const TPM_CC_IMPORT: u32 = 0x0000_0156;
const TPM_CC_LOAD: u32 = 0x0000_0157;
const TPM_CC_LOAD_EXTERNAL: u32 = 0x0000_0167;
const TPM_CC_SIGN: u32 = 0x0000_015D;
const TPM_CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
const TPM_ALG_AES: u16 = 0x0006;
const TPM_ALG_CFB: u16 = 0x0043;
const TPM_RS_PW: u32 = 0x4000_0009;
const TPM_RH_NULL: u32 = 0x4000_0007;
const TPM_ALG_ECC: u16 = 0x0023;
const TPM_ALG_SHA256: u16 = 0x000B;
const TPM_ALG_ECDSA: u16 = 0x0018;
const TPM_ALG_NULL: u16 = 0x0010;
const TPM_ECC_NIST_P256: u16 = 0x0003;
const TPM_ST_HASHCHECK: u16 = 0x8024;

struct Tbs(*mut c_void);
impl Tbs {
    fn open() -> io::Result<Self> {
        let mut context = ptr::null_mut();
        let params = TBS_CONTEXT_PARAMS2 {
            version: TBS_CONTEXT_VERSION_TWO,
            Anonymous: TBS_CONTEXT_PARAMS2_0 { asUINT32: 1 << 2 },
        };
        let status = unsafe { Tbsi_Context_Create((&raw const params).cast(), &mut context) };
        if status != TBS_SUCCESS || context.is_null() {
            return Err(io::Error::other(format!(
                "TBS context status 0x{status:08x}"
            )));
        }
        Ok(Self(context))
    }
    fn submit(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
        let mut response = Zeroizing::new(vec![0u8; 4096]);
        let mut size = response.len() as u32;
        let status = unsafe {
            Tbsip_Submit_Command(
                self.0,
                TBS_COMMAND_LOCALITY_ZERO,
                TBS_COMMAND_PRIORITY_NORMAL,
                command.as_ptr(),
                command.len() as u32,
                response.as_mut_ptr(),
                &mut size,
            )
        };
        if status != TBS_SUCCESS || size as usize > response.len() || size < 10 {
            return Err(io::Error::other(format!(
                "TBS submit status 0x{status:08x}, response {size}"
            )));
        }
        Ok(response[..size as usize].to_vec())
    }
}
impl Drop for Tbs {
    fn drop(&mut self) {
        unsafe { Tbsip_Context_Close(self.0) };
    }
}
impl purecrypto_tpm::transport::Transport for Tbs {
    fn transmit(&mut self, command: &[u8]) -> purecrypto_tpm::Result<Vec<u8>> {
        self.submit(command)
            .map_err(|error| TpmError::Transport(error.to_string()))
    }
}

fn dpapi(bytes: &[u8], protect: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut input_bytes = Zeroizing::new(bytes.to_vec());
    let input = CRYPT_INTEGER_BLOB {
        cbData: input_bytes.len() as u32,
        pbData: input_bytes.as_mut_ptr(),
    };
    let mut label = *b"NekoDrop OTI imported TPM key auth v1";
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: label.len() as u32,
        pbData: label.as_mut_ptr(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    let ok = unsafe {
        if protect {
            CryptProtectData(
                &input,
                ptr::null(),
                &entropy,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                ptr::null_mut(),
                &entropy,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if output.pbData.is_null() {
        return Err(io::Error::other("DPAPI returned no data"));
    }
    let result = unsafe {
        let data = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let result = Zeroizing::new(data.to_vec());
        data.zeroize();
        LocalFree(output.pbData.cast());
        result
    };
    Ok(result)
}

fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}
fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}
fn put_2b(out: &mut Vec<u8>, bytes: &[u8]) -> io::Result<()> {
    let len = u16::try_from(bytes.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    put_u16(out, len);
    out.extend_from_slice(bytes);
    Ok(())
}
fn frame(tag: u16, code: u32, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + body.len());
    put_u16(&mut out, tag);
    put_u32(&mut out, (10 + body.len()) as u32);
    put_u32(&mut out, code);
    out.extend_from_slice(body);
    out
}
fn response(resp: &[u8], expected_tag: u16) -> io::Result<usize> {
    if resp.len() < 10 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short TPM response",
        ));
    }
    let tag = u16::from_be_bytes([resp[0], resp[1]]);
    let size = u32::from_be_bytes(resp[2..6].try_into().unwrap()) as usize;
    let rc = u32::from_be_bytes(resp[6..10].try_into().unwrap());
    if tag != expected_tag || size != resp.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected TPM response 0x{tag:04x} len {size}"),
        ));
    }
    if rc != 0 {
        return Err(io::Error::other(format!("TPM command failed: 0x{rc:08x}")));
    }
    Ok(10)
}
fn read_u16(buf: &[u8], pos: &mut usize) -> io::Result<u16> {
    let end = pos
        .checked_add(2)
        .filter(|end| *end <= buf.len())
        .ok_or(io::ErrorKind::InvalidData)?;
    let value = u16::from_be_bytes([buf[*pos], buf[*pos + 1]]);
    *pos = end;
    Ok(value)
}
fn read_u32(buf: &[u8], pos: &mut usize) -> io::Result<u32> {
    let end = pos
        .checked_add(4)
        .filter(|end| *end <= buf.len())
        .ok_or(io::ErrorKind::InvalidData)?;
    let value = u32::from_be_bytes(buf[*pos..end].try_into().unwrap());
    *pos = end;
    Ok(value)
}
fn read_2b<'a>(buf: &'a [u8], pos: &mut usize) -> io::Result<&'a [u8]> {
    let len = read_u16(buf, pos)? as usize;
    let end = pos
        .checked_add(len)
        .filter(|end| *end <= buf.len())
        .ok_or(io::ErrorKind::InvalidData)?;
    let value = &buf[*pos..end];
    *pos = end;
    Ok(value)
}

fn response_header(resp: &[u8]) -> io::Result<(u16, usize)> {
    if resp.len() < 10 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short TPM response",
        ));
    }
    let tag = u16::from_be_bytes([resp[0], resp[1]]);
    let size = u32::from_be_bytes(resp[2..6].try_into().unwrap()) as usize;
    let rc = u32::from_be_bytes(resp[6..10].try_into().unwrap());
    if !matches!(tag, TPM_ST_NO_SESSIONS | TPM_ST_SESSIONS) || size != resp.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected TPM response 0x{tag:04x} len {size}"),
        ));
    }
    if rc != 0 {
        return Err(io::Error::other(format!("TPM command failed: 0x{rc:08x}")));
    }
    Ok((tag, 10))
}
fn response_params<'a>(resp: &'a [u8], mut pos: usize, tag: u16) -> io::Result<&'a [u8]> {
    if tag == TPM_ST_SESSIONS {
        let len = read_u32(resp, &mut pos)? as usize;
        let end = pos
            .checked_add(len)
            .filter(|end| *end <= resp.len())
            .ok_or(io::ErrorKind::InvalidData)?;
        Ok(&resp[pos..end])
    } else {
        Ok(&resp[pos..])
    }
}
fn password_body(handle: u32, params: &[u8], auth: &[u8]) -> io::Result<Vec<u8>> {
    let auth_size = 9usize
        .checked_add(auth.len())
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(io::ErrorKind::InvalidInput)?;
    let mut body = Vec::with_capacity(4 + 4 + auth_size as usize + params.len());
    put_u32(&mut body, handle);
    put_u32(&mut body, auth_size);
    put_u32(&mut body, TPM_RS_PW);
    put_u16(&mut body, 0); // nonceCaller
    body.push(0x01); // continueSession
    put_2b(&mut body, auth)?;
    body.extend_from_slice(params);
    Ok(body)
}
fn flush_handle(tbs: &mut Tbs, handle: u32) {
    let _ = tbs.submit(&frame(
        TPM_ST_NO_SESSIONS,
        TPM_CC_FLUSH_CONTEXT,
        &handle.to_be_bytes(),
    ));
}
fn create_parent() -> io::Result<(Tbs, u32, Vec<u8>, Vec<u8>)> {
    let mut tpm = Tpm::new(Tbs::open()?);
    let parent = tpm
        .create_primary(
            Handle(rh::OWNER),
            &SensitiveCreate::default(),
            &Public::ecc_storage_parent(Alg::SHA256),
            &mut Auth::Password(&[]),
        )
        .map_err(|error| io::Error::other(error.to_string()))?;
    let handle = parent.handle.raw();
    Ok((
        tpm.into_transport(),
        handle,
        parent.public.into_vec(),
        parent.name.into_vec(),
    ))
}

fn random_bytes<const N: usize>() -> io::Result<[u8; N]> {
    let mut out = [0u8; N];
    SystemRandom::new()
        .fill(&mut out)
        .map_err(|_| io::Error::other("secure random failed"))?;
    Ok(out)
}

fn kdfa_sha256(
    key: &[u8],
    label: &[u8],
    context_u: &[u8],
    context_v: &[u8],
    bits: u32,
) -> io::Result<Vec<u8>> {
    let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let len = (bits as usize).div_ceil(8);
    let mut out = Vec::with_capacity(len);
    let mut counter = 0u32;
    while out.len() < len {
        counter += 1;
        let mut ctx = hmac::Context::with_key(&hmac_key);
        ctx.update(&counter.to_be_bytes());
        ctx.update(label);
        ctx.update(&[0]);
        ctx.update(context_u);
        ctx.update(context_v);
        ctx.update(&bits.to_be_bytes());
        out.extend_from_slice(ctx.sign().as_ref());
    }
    out.truncate(len);
    if bits % 8 != 0 && !out.is_empty() {
        out[0] &= 0xFFu8 >> (8 - bits % 8);
    }
    Ok(out)
}

fn kdfe_sha256(
    z: &[u8],
    label: &[u8],
    party_u: &[u8],
    party_v: &[u8],
    bits: u32,
) -> io::Result<Vec<u8>> {
    let len = (bits as usize).div_ceil(8);
    let mut out = Vec::with_capacity(len);
    let mut counter = 0u32;
    while out.len() < len {
        counter += 1;
        let mut input =
            Vec::with_capacity(4 + z.len() + label.len() + 1 + party_u.len() + party_v.len());
        put_u32(&mut input, counter);
        input.extend_from_slice(z);
        input.extend_from_slice(label);
        input.push(0);
        input.extend_from_slice(party_u);
        input.extend_from_slice(party_v);
        out.extend_from_slice(digest::digest(&digest::SHA256, &input).as_ref());
    }
    out.truncate(len);
    if bits % 8 != 0 && !out.is_empty() {
        out[0] &= 0xFFu8 >> (8 - bits % 8);
    }
    Ok(out)
}

fn parse_parent_point(public: &[u8]) -> io::Result<[u8; 65]> {
    let mut pos = 0usize;
    if read_u16(public, &mut pos)? != TPM_ALG_ECC || read_u16(public, &mut pos)? != TPM_ALG_SHA256 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    pos += 4; // objectAttributes
    let _ = read_2b(public, &mut pos)?; // authPolicy
    let symmetric = read_u16(public, &mut pos)?;
    if symmetric != TPM_ALG_NULL {
        pos = pos
            .checked_add(4)
            .filter(|end| *end <= public.len())
            .ok_or(io::ErrorKind::InvalidData)?;
    }
    if read_u16(public, &mut pos)? != TPM_ALG_NULL {
        return Err(io::ErrorKind::InvalidData.into());
    }
    if read_u16(public, &mut pos)? != TPM_ECC_NIST_P256
        || read_u16(public, &mut pos)? != TPM_ALG_NULL
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let x = read_2b(public, &mut pos)?;
    let y = read_2b(public, &mut pos)?;
    if pos != public.len() || x.len() != 32 || y.len() != 32 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut point = [0u8; 65];
    point[0] = 4;
    point[1..33].copy_from_slice(x);
    point[33..65].copy_from_slice(y);
    Ok(point)
}

struct HmacSession {
    handle: u32,
    session: Session,
    session_key: Vec<u8>,
    nonce_tpm: Vec<u8>,
}

fn start_hmac_session(tbs: &mut Tbs, parent: Option<(u32, &[u8])>) -> io::Result<HmacSession> {
    let nonce_caller = random_bytes::<32>()?;
    let mut params = Vec::new();
    put_2b(&mut params, &nonce_caller)?;
    let mut salt = Vec::new();
    let key_handle;
    let mut symmetric = false;
    if let Some((handle, public)) = parent {
        key_handle = handle;
        symmetric = true;
        let parent_point = parse_parent_point(public)?;
        let ephemeral = EphemeralPrivateKey::generate(&ECDH_P256, &SystemRandom::new())
            .map_err(|_| io::Error::other("ephemeral ECDH key generation failed"))?;
        let eph_public = ephemeral
            .compute_public_key()
            .map_err(|_| io::Error::other("ephemeral ECDH public key failed"))?;
        let eph = eph_public.as_ref();
        if eph.len() != 65 || eph[0] != 4 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let shared = agreement::agree_ephemeral(
            ephemeral,
            &UnparsedPublicKey::new(&ECDH_P256, parent_point.as_slice()),
            |secret| {
                let mut z = [0u8; 32];
                z.copy_from_slice(secret);
                Ok::<_, ()>(z)
            },
        )
        .map_err(|_| io::Error::other("ephemeral ECDH agreement failed"))?
        .map_err(|_| io::Error::other("ephemeral ECDH agreement failed"))?;
        salt = kdfe_sha256(&shared, b"SECRET", &eph[1..33], &parent_point[1..33], 256)?;
        let mut enc_inner = Vec::new();
        put_2b(&mut enc_inner, &eph[1..33])?;
        put_2b(&mut enc_inner, &eph[33..65])?;
        put_2b(&mut params, &enc_inner)?;
    } else {
        key_handle = TPM_RH_NULL;
        put_2b(&mut params, &[])?;
    }
    params.push(0x00); // TPM_SE_HMAC
    if symmetric {
        put_u16(&mut params, TPM_ALG_AES);
        put_u16(&mut params, 128);
        put_u16(&mut params, TPM_ALG_CFB);
    } else {
        put_u16(&mut params, TPM_ALG_NULL);
    }
    put_u16(&mut params, TPM_ALG_SHA256);
    let mut body = Vec::new();
    put_u32(&mut body, key_handle);
    put_u32(&mut body, TPM_RH_NULL);
    body.extend_from_slice(&params);
    let command = frame(TPM_ST_NO_SESSIONS, TPM_CC_START_AUTH_SESSION, &body);
    let response = tbs.submit(&command)?;
    let (tag, mut pos) = response_header(&response)?;
    if tag != TPM_ST_NO_SESSIONS {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let handle = read_u32(&response, &mut pos)?;
    let nonce_tpm = read_2b(&response, &mut pos)?.to_vec();
    if pos != response.len() || nonce_tpm.len() != 32 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let attributes = if symmetric {
        SessionAttributes(0x20) // decrypt first command parameter
    } else {
        SessionAttributes(0)
    };
    let session = Session::new(
        Handle(handle),
        Alg::SHA256,
        nonce_tpm.clone(),
        nonce_caller.to_vec(),
        attributes,
        b"",
        b"",
        &salt,
    )
    .map_err(|e| io::Error::other(e.to_string()))?;
    let session_key = if salt.is_empty() {
        Vec::new()
    } else {
        kdfa_sha256(&salt, b"ATH", &nonce_tpm, &nonce_caller, 256)?
    };
    Ok(HmacSession {
        handle,
        session,
        session_key,
        nonce_tpm,
    })
}

fn hmac_auth_area(
    session: &mut Session,
    nonce_caller: Vec<u8>,
    cc: u32,
    names: &[&[u8]],
    params: &[u8],
    auth: &[u8],
    object_name: &[u8],
) -> io::Result<Vec<u8>> {
    let mut cp_input = Vec::new();
    put_u32(&mut cp_input, cc);
    for name in names {
        cp_input.extend_from_slice(name);
    }
    cp_input.extend_from_slice(params);
    let cp_hash = digest::digest(&digest::SHA256, &cp_input);
    let auth = session
        .command_auth(cp_hash.as_ref(), auth, object_name, nonce_caller)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let mut area = Vec::new();
    put_u32(&mut area, auth.session_handle.raw());
    put_2b(&mut area, &auth.nonce_caller)?;
    area.push(auth.attributes.0);
    put_2b(&mut area, &auth.hmac)?;
    Ok(area)
}

fn hmac_response_params(
    response: &[u8],
    cc: u32,
    session: &mut Session,
    auth: &[u8],
    object_name: &[u8],
) -> io::Result<Vec<u8>> {
    let (tag, mut pos) = response_header(response)?;
    if tag != TPM_ST_SESSIONS {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let size = read_u32(response, &mut pos)? as usize;
    let end = pos
        .checked_add(size)
        .filter(|end| *end <= response.len())
        .ok_or(io::ErrorKind::InvalidData)?;
    let params = response[pos..end].to_vec();
    let mut pos = end;
    let nonce_tpm = read_2b(response, &mut pos)?.to_vec();
    if pos >= response.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let attributes = SessionAttributes(response[pos]);
    pos += 1;
    let hmac = read_2b(response, &mut pos)?.to_vec();
    if pos != response.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut rp_input = Vec::new();
    put_u32(&mut rp_input, 0);
    put_u32(&mut rp_input, cc);
    rp_input.extend_from_slice(&params);
    let rp_hash = digest::digest(&digest::SHA256, &rp_input);
    session
        .verify_response(
            rp_hash.as_ref(),
            auth,
            object_name,
            &AuthResponse {
                nonce_tpm,
                attributes,
                hmac,
            },
        )
        .map_err(|e| io::Error::other(e.to_string()))?;
    Ok(params)
}

fn ecc_public(point: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(70);
    put_u16(&mut out, TPM_ALG_ECC);
    put_u16(&mut out, TPM_ALG_SHA256);
    // fixedTPM=0, fixedParent=0, sensitiveDataOrigin=0,
    // userWithAuth=1, noDA=1, sign=1, restricted=0, decrypt=0
    put_u32(&mut out, (1 << 6) | (1 << 10) | (1 << 18));
    put_2b(&mut out, &[]).unwrap(); // authPolicy
    put_u16(&mut out, TPM_ALG_NULL); // symmetric
    put_u16(&mut out, TPM_ALG_ECDSA); // scheme
    put_u16(&mut out, TPM_ALG_SHA256);
    put_u16(&mut out, TPM_ECC_NIST_P256);
    put_u16(&mut out, TPM_ALG_NULL); // kdf
    put_2b(&mut out, &point[1..33]).unwrap();
    put_2b(&mut out, &point[33..65]).unwrap();
    out
}

pub(crate) fn der_ecdsa(r: &[u8], s: &[u8]) -> io::Result<Vec<u8>> {
    fn integer(bytes: &[u8]) -> io::Result<Vec<u8>> {
        let mut bytes = bytes;
        while bytes.len() > 1 && bytes[0] == 0 {
            bytes = &bytes[1..];
        }
        if bytes.is_empty() || bytes.len() > 33 || bytes.iter().all(|&b| b == 0) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut out = vec![0x02, 0];
        if bytes[0] & 0x80 != 0 {
            out.push(0);
        }
        out[1] = (out.len() - 2 + bytes.len()) as u8;
        out.extend_from_slice(bytes);
        Ok(out)
    }
    let r = integer(r)?;
    let s = integer(s)?;
    let mut out = vec![0x30, 0];
    let len = r.len() + s.len();
    if len > 127 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    out[1] = len as u8;
    out.extend_from_slice(&r);
    out.extend_from_slice(&s);
    Ok(out)
}

fn sign_handle(
    tbs: &mut Tbs,
    handle: u32,
    key_name: &[u8],
    message: &[u8],
    auth: &[u8],
) -> io::Result<Vec<u8>> {
    let digest = digest::digest(&digest::SHA256, message);
    sign_handle_digest(tbs, handle, key_name, digest.as_ref(), auth)
}

fn sign_handle_digest(
    tbs: &mut Tbs,
    handle: u32,
    key_name: &[u8],
    digest: &[u8],
    auth: &[u8],
) -> io::Result<Vec<u8>> {
    if digest.len() != 32 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut params = Vec::new();
    put_2b(&mut params, digest)?; // TPM2B_DIGEST
    put_u16(&mut params, TPM_ALG_ECDSA); // TPMT_SIG_SCHEME
    put_u16(&mut params, TPM_ALG_SHA256);
    put_u16(&mut params, TPM_ST_HASHCHECK); // null validation ticket
    put_u32(&mut params, TPM_RH_NULL);
    put_2b(&mut params, &[])?;
    let mut session = start_hmac_session(tbs, None)?;
    let result = (|| -> io::Result<Vec<u8>> {
        let nonce_caller = random_bytes::<32>()?;
        let auth_area = hmac_auth_area(
            &mut session.session,
            nonce_caller.to_vec(),
            TPM_CC_SIGN,
            &[key_name],
            &params,
            auth,
            key_name,
        )?;
        let mut body = Vec::new();
        put_u32(&mut body, handle);
        put_u32(&mut body, auth_area.len() as u32);
        body.extend_from_slice(&auth_area);
        body.extend_from_slice(&params);
        let command = Zeroizing::new(frame(TPM_ST_SESSIONS, TPM_CC_SIGN, &body));
        let signed = tbs.submit(&command)?;
        let out = hmac_response_params(&signed, TPM_CC_SIGN, &mut session.session, auth, key_name)?;
        let mut pos = 0usize;
        let alg = read_u16(&out, &mut pos)?;
        if alg != TPM_ALG_ECDSA {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let hash = read_u16(&out, &mut pos)?;
        if hash != TPM_ALG_SHA256 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let r = read_2b(&out, &mut pos)?;
        let s = read_2b(&out, &mut pos)?;
        if pos != out.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        der_ecdsa(r, s)
    })();
    flush_handle(tbs, session.handle);
    result
}
/// Load a disposable (or caller-protected) P-256 key into the TPM transient
/// context, sign one SHA-256 message with TPM2_Sign, flush it, and return DER.
/// `point` is the uncompressed 65-byte SEC1 public point matching `scalar`.
/// This is TPM signing, not a Windows PCP/CNG key and not PCP import.
pub fn sign_p256(scalar: &[u8], point: &[u8], message: &[u8]) -> io::Result<Vec<u8>> {
    if scalar.len() != 32
        || scalar.iter().all(|&b| b == 0)
        || point.len() != 65
        || point[0] != 4
        || point[1..].iter().all(|&b| b == 0)
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut tbs = Tbs::open()?;
    let mut sensitive = Vec::new();
    put_u16(&mut sensitive, TPM_ALG_ECC);
    put_2b(&mut sensitive, &[])?; // authValue
    put_2b(&mut sensitive, &[])?; // seedValue
    put_2b(&mut sensitive, scalar)?; // TPM2B_ECC_PARAMETER
    let public = ecc_public(point);
    let mut load = Vec::new();
    put_2b(&mut load, &sensitive)?;
    put_2b(&mut load, &public)?;
    put_u32(&mut load, TPM_RH_NULL);
    let command = Zeroizing::new(frame(TPM_ST_NO_SESSIONS, TPM_CC_LOAD_EXTERNAL, &load));
    let loaded = tbs.submit(&command)?;
    let mut pos = response(&loaded, TPM_ST_NO_SESSIONS)?;
    let handle = read_u32(&loaded, &mut pos)?;
    let key_name = read_2b(&loaded, &mut pos)?.to_vec();
    if pos != loaded.len() {
        flush_handle(&mut tbs, handle);
        return Err(io::ErrorKind::InvalidData.into());
    }
    let result = sign_handle(&mut tbs, handle, &key_name, message, &[]);
    flush_handle(&mut tbs, handle);
    result
}

/// TPM2B_PRIVATE + TPM2B_PUBLIC (inner values) for an imported P-256 key.
#[derive(Clone)]
pub struct ImportedP256 {
    public: Vec<u8>,
    private: Vec<u8>,
    auth: Zeroizing<Vec<u8>>,
}
impl std::fmt::Debug for ImportedP256 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ImportedP256(<TPM blobs>)")
    }
}
impl ImportedP256 {
    const SEALED_MAGIC: &'static [u8] = b"NEKODROP-OTI-TPM-IMPORT-1\0";

    pub fn matches_public_point(&self, point: &[u8]) -> bool {
        point.len() == 65 && point[0] == 4 && self.public == ecc_public(point)
    }

    /// Serialize the TPM blobs with the random object auth wrapped by current-user
    /// DPAPI. The TPM already binds the private blob to its parent seed.
    pub fn seal(&self) -> io::Result<Vec<u8>> {
        let wrapped = dpapi(&self.auth, true)?;
        let mut out = Vec::new();
        out.extend_from_slice(Self::SEALED_MAGIC);
        put_2b(&mut out, &self.public)?;
        put_2b(&mut out, &self.private)?;
        put_2b(&mut out, &wrapped)?;
        Ok(out)
    }

    pub fn open(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() > 16 * 1024 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let rest = bytes
            .strip_prefix(Self::SEALED_MAGIC)
            .ok_or(io::ErrorKind::InvalidData)?;
        let mut pos = 0usize;
        let public = read_2b(rest, &mut pos)?.to_vec();
        let private = read_2b(rest, &mut pos)?.to_vec();
        let wrapped = read_2b(rest, &mut pos)?;
        if pos != rest.len()
            || public.is_empty()
            || public.len() > 1024
            || private.is_empty()
            || private.len() > 2048
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let auth = dpapi(wrapped, false)?;
        if auth.is_empty() || auth.len() > 32 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Self {
            public,
            private,
            auth: Zeroizing::new(auth.to_vec()),
        })
    }
}

/// Import a P-256 scalar into the TPM under the deterministic ECC storage parent.
/// This ports GnuPG keytotpm's AES-128-CFB duplicate layout: the first
/// TPM2_Import parameter is a fresh random AES key used to encrypt the
/// integrity||sensitive blob. The returned private blob is TPM-bound; the
/// caller must still protect it at rest and keep the matching public blob.
pub fn import_p256(scalar: &[u8], point: &[u8]) -> io::Result<ImportedP256> {
    if scalar.len() != 32
        || scalar.iter().all(|&b| b == 0)
        || point.len() != 65
        || point[0] != 4
        || point[1..].iter().all(|&b| b == 0)
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut auth = Zeroizing::new([0u8; 32]);
    SystemRandom::new()
        .fill(auth.as_mut())
        .map_err(|_| io::Error::other("secure random failed"))?;
    let mut sensitive = Zeroizing::new(Vec::new());
    put_u16(&mut sensitive, TPM_ALG_ECC);
    put_2b(&mut sensitive, &*auth)?; // random TPM object auth value
    put_2b(&mut sensitive, &[])?; // seedValue
    put_2b(&mut sensitive, scalar)?; // TPM2B_ECC_PARAMETER
    let public = ecc_public(point);
    let mut key_name = Vec::new();
    put_u16(&mut key_name, TPM_ALG_SHA256);
    key_name.extend_from_slice(digest::digest(&digest::SHA256, &public).as_ref());

    let mut s2b = Zeroizing::new(Vec::new());
    put_2b(&mut s2b, &sensitive)?;
    let mut hash_input = Zeroizing::new(Vec::with_capacity(s2b.len() + key_name.len()));
    hash_input.extend_from_slice(&s2b);
    hash_input.extend_from_slice(&key_name);
    let integrity = digest::digest(&digest::SHA256, &hash_input);
    let mut plain = Zeroizing::new(Vec::with_capacity(2 + 32 + s2b.len()));
    put_2b(&mut plain, integrity.as_ref())?;
    plain.extend_from_slice(&s2b);

    let mut aes_key = Zeroizing::new([0u8; 16]);
    SystemRandom::new()
        .fill(aes_key.as_mut())
        .map_err(|_| io::Error::other("secure random failed"))?;
    let iv = [0u8; 16];
    let mut duplicate = Zeroizing::new(plain.to_vec());
    CfbEncryptor::<aes::Aes128>::new((&*aes_key).into(), (&iv).into()).encrypt(&mut duplicate);

    let mut params = Zeroizing::new(Vec::new());
    put_2b(&mut params, &*aes_key)?; // encryptionKey
    put_2b(&mut params, &public)?; // objectPublic
    put_2b(&mut params, &duplicate)?; // duplicate TPM2B_PRIVATE
    put_2b(&mut params, &[])?; // inSymSeed empty
    put_u16(&mut params, TPM_ALG_AES); // symmetricAlg
    put_u16(&mut params, 128);
    put_u16(&mut params, TPM_ALG_CFB);
    let (mut tbs, parent, parent_public, parent_name) = create_parent()?;
    let mut session = start_hmac_session(&mut tbs, Some((parent, &parent_public)))?;
    let result = (|| -> io::Result<ImportedP256> {
        let nonce_caller = random_bytes::<32>()?;
        let mut encrypted_params = params.to_vec();
        let mut first_pos = 0usize;
        let first_len = read_u16(&encrypted_params, &mut first_pos)? as usize;
        if first_len != 16 || encrypted_params.len() < 2 + first_len {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let k = kdfa_sha256(
            &session.session_key,
            b"CFB",
            &nonce_caller,
            &session.nonce_tpm,
            256,
        )?;
        let key: [u8; 16] = k[..16].try_into().map_err(|_| io::ErrorKind::InvalidData)?;
        let iv: [u8; 16] = k[16..32]
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        CfbEncryptor::<aes::Aes128>::new((&key).into(), (&iv).into())
            .encrypt(&mut encrypted_params[2..2 + first_len]);
        let auth_area = hmac_auth_area(
            &mut session.session,
            nonce_caller.to_vec(),
            TPM_CC_IMPORT,
            &[&parent_name],
            &encrypted_params,
            &[],
            &parent_name,
        )?;
        let mut body = Vec::new();
        put_u32(&mut body, parent);
        put_u32(&mut body, auth_area.len() as u32);
        body.extend_from_slice(&auth_area);
        body.extend_from_slice(&encrypted_params);
        let command = Zeroizing::new(frame(TPM_ST_SESSIONS, TPM_CC_IMPORT, &body));
        let imported = tbs.submit(&command)?;
        let out = hmac_response_params(
            &imported,
            TPM_CC_IMPORT,
            &mut session.session,
            &[],
            &parent_name,
        )?;
        let mut pos = 0usize;
        let private = read_2b(&out, &mut pos)?;
        if private.is_empty() || pos != out.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(ImportedP256 {
            public,
            private: private.to_vec(),
            auth: Zeroizing::new(auth.to_vec()),
        })
    })();
    flush_handle(&mut tbs, session.handle);
    flush_handle(&mut tbs, parent);
    result
}

/// Load an imported P-256 blob under a fresh deterministic parent and sign via
/// TPM2_Sign. No scalar is supplied to this function.
pub fn sign_imported_p256(imported: &ImportedP256, message: &[u8]) -> io::Result<Vec<u8>> {
    let digest = digest::digest(&digest::SHA256, message);
    load_imported_and_sign(imported, digest.as_ref())
}

/// Sign a raw 32-byte SHA-256 digest with an imported TPM P-256 key.
pub fn sign_imported_p256_digest(imported: &ImportedP256, digest: &[u8]) -> io::Result<Vec<u8>> {
    if digest.len() != 32 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    load_imported_and_sign(imported, digest)
}

fn load_imported_and_sign(imported: &ImportedP256, digest: &[u8]) -> io::Result<Vec<u8>> {
    if imported.public.is_empty()
        || imported.public.len() > 1024
        || imported.private.is_empty()
        || imported.private.len() > 2048
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut expected_name = Vec::new();
    put_u16(&mut expected_name, TPM_ALG_SHA256);
    expected_name.extend_from_slice(digest::digest(&digest::SHA256, &imported.public).as_ref());
    let (mut tbs, parent, _parent_public, _parent_name) = create_parent()?;
    let result = (|| -> io::Result<Vec<u8>> {
        let mut params = Vec::new();
        put_2b(&mut params, &imported.private)?; // inPrivate
        put_2b(&mut params, &imported.public)?; // inPublic
        let body = password_body(parent, &params, &[])?;
        let command = Zeroizing::new(frame(TPM_ST_SESSIONS, TPM_CC_LOAD, &body));
        let loaded = tbs.submit(&command)?;
        let (tag, mut pos) = response_header(&loaded)?;
        let child = read_u32(&loaded, &mut pos)?;
        let params = response_params(&loaded, pos, tag)?;
        let mut pos = 0usize;
        let name = read_2b(params, &mut pos)?;
        if pos != params.len() || name != expected_name.as_slice() {
            flush_handle(&mut tbs, child);
            return Err(io::ErrorKind::InvalidData.into());
        }
        let signed = sign_handle_digest(&mut tbs, child, &expected_name, digest, &imported.auth);
        flush_handle(&mut tbs, child);
        signed
    })();
    flush_handle(&mut tbs, parent);
    result
}

struct SharedSecret {
    scalar: Zeroizing<[u8; 32]>,
    point: [u8; 65],
}

impl std::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ExternalP256Secret(<redacted>)")
    }
}

/// Prototype rustls signer backed by `TPM2_LoadExternal` and `TPM2_Sign`.
/// `LoadExternal` requires the private scalar to be kept by the caller (here
/// in zeroizing memory), so this is TPM signing but not non-exportable PCP
/// import. A later `TPM2_Import` backend should replace the secret storage.
#[derive(Debug)]
pub struct ExternalP256Signer {
    secret: Arc<SharedSecret>,
    spki: Vec<u8>,
}

impl ExternalP256Signer {
    pub fn new(scalar: [u8; 32], point: &[u8], spki: Vec<u8>) -> io::Result<Self> {
        if scalar.iter().all(|&b| b == 0)
            || point.len() != 65
            || point[0] != 4
            || spki.is_empty()
            || spki.len() > 256
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut stored = [0u8; 65];
        stored.copy_from_slice(point);
        Ok(Self {
            secret: Arc::new(SharedSecret {
                scalar: Zeroizing::new(scalar),
                point: stored,
            }),
            spki,
        })
    }
}

#[derive(Debug)]
struct ExternalP256Handle {
    secret: Arc<SharedSecret>,
}

impl SigningKey for ExternalP256Signer {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ECDSA_NISTP256_SHA256)
            .then(|| {
                Box::new(ExternalP256Handle {
                    secret: Arc::clone(&self.secret),
                }) as Box<dyn Signer>
            })
    }
    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki.as_slice()))
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

impl Signer for ExternalP256Handle {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, RustlsError> {
        sign_p256(&self.secret.scalar[..], &self.secret.point, message)
            .map_err(|e| RustlsError::General(format!("TPM external P-256 sign failed: {e}")))
    }
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

/// rustls signer for an imported TPM2_Import blob set. The caller's scalar is
/// not retained; each signature recreates the deterministic parent, loads the
/// TPM-bound private blob, signs, and flushes it.
#[derive(Debug)]
pub struct ImportedP256Signer {
    imported: Arc<ImportedP256>,
    spki: Vec<u8>,
}
impl ImportedP256Signer {
    pub fn new(imported: ImportedP256, spki: Vec<u8>) -> io::Result<Self> {
        if spki.is_empty() || spki.len() > 256 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self {
            imported: Arc::new(imported),
            spki,
        })
    }
}
#[derive(Debug)]
struct ImportedP256Handle {
    imported: Arc<ImportedP256>,
}
impl SigningKey for ImportedP256Signer {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ECDSA_NISTP256_SHA256)
            .then(|| {
                Box::new(ImportedP256Handle {
                    imported: Arc::clone(&self.imported),
                }) as Box<dyn Signer>
            })
    }
    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki.as_slice()))
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}
impl Signer for ImportedP256Handle {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, RustlsError> {
        sign_imported_p256(&self.imported, message)
            .map_err(|e| RustlsError::General(format!("TPM imported P-256 sign failed: {e}")))
    }
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}
