//! CNG keys and the Windows certificate store (PROTOCOL.md 5.9, 5.10; Windows only).
//!
//! - [`StoreCredential`]: a certificate in `Cert:\CurrentUser\My` (or `LocalMachine\My`) selected
//!   by SHA-1 thumbprint, whose private key is a CNG key, possibly non-exportable. Its key is
//!   acquired with `CryptAcquireCertificatePrivateKey(CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG)` and
//!   used through [`CngSigningKey`], a `rustls::sign::SigningKey` that signs with
//!   `NCryptSignHash`: ECDSA returns `r || s`, converted to DER for TLS; RSA uses PSS (or
//!   PKCS#1 v1.5 when only that is offered, TLS 1.2) through the NCrypt padding info.
//! - [`PersistedKey`]: the enrollment key of `wrap-client enroll` (the same as
//!   `Request-WrapEnrollment`): ECDSA P-256 or RSA-2048 in the user's Microsoft Software Key
//!   Storage Provider, persisted and non-exportable; [`install_certificate`] binds the issued
//!   leaf to it (`CERT_KEY_PROV_INFO`) and adds it to `Cert:\CurrentUser\My` with the friendly
//!   name the setup wizard uses.

use std::ffi::c_void;
use std::fmt;
use std::sync::Arc;

use rustls::sign::{Signer, SigningKey};
use rustls::{SignatureAlgorithm, SignatureScheme};
use sha2::{Digest, Sha256, Sha384, Sha512};
use windows::core::{HSTRING, PCWSTR, PWSTR};
use windows::Win32::Security::Cryptography::{
    CertAddCertificateContextToStore, CertCloseStore, CertCreateCertificateContext,
    CertDeleteCertificateFromStore, CertFindCertificateInStore, CertFreeCertificateContext,
    CertGetCertificateContextProperty, CertOpenStore, CertSetCertificateContextProperty,
    CryptAcquireCertificatePrivateKey, NCryptCreatePersistedKey, NCryptDeleteKey, NCryptExportKey,
    NCryptFinalizeKey, NCryptFreeObject, NCryptOpenKey, NCryptOpenStorageProvider,
    NCryptSetProperty, NCryptSignHash, BCRYPT_ECCPUBLIC_BLOB, BCRYPT_PKCS1_PADDING_INFO,
    BCRYPT_PSS_PADDING_INFO, BCRYPT_RSAPUBLIC_BLOB, CERT_CONTEXT, CERT_FIND_SHA1_HASH,
    CERT_FRIENDLY_NAME_PROP_ID, CERT_KEY_PROV_INFO_PROP_ID, CERT_KEY_SPEC, CERT_NCRYPT_KEY_SPEC,
    CERT_OPEN_STORE_FLAGS, CERT_QUERY_ENCODING_TYPE, CERT_SHA1_HASH_PROP_ID,
    CERT_STORE_ADD_REPLACE_EXISTING, CERT_STORE_PROV_SYSTEM_W, CERT_STORE_READONLY_FLAG,
    CERT_SYSTEM_STORE_CURRENT_USER, CERT_SYSTEM_STORE_LOCAL_MACHINE,
    CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG, CRYPT_ACQUIRE_SILENT_FLAG, CRYPT_INTEGER_BLOB,
    CRYPT_KEY_FLAGS, CRYPT_KEY_PROV_INFO, HCERTSTORE, HCRYPTPROV_OR_NCRYPT_KEY_HANDLE,
    MS_KEY_STORAGE_PROVIDER, NCRYPT_ALLOW_SIGNING_FLAG, NCRYPT_ECDSA_P256_ALGORITHM,
    NCRYPT_EXPORT_POLICY_PROPERTY, NCRYPT_FLAGS, NCRYPT_HANDLE, NCRYPT_KEY_HANDLE,
    NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_LENGTH_PROPERTY, NCRYPT_PAD_PKCS1_FLAG, NCRYPT_PAD_PSS_FLAG,
    NCRYPT_PROV_HANDLE, NCRYPT_RSA_ALGORITHM, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
};
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::public_key::PublicKey;

use crate::error::{ErrorKind, Result, WrapError};
use crate::sig::{ecdsa_raw_to_der, rsa_public_key_der};

/// The key algorithms a WRAP agent key may have (5.2: ECDSA P-256; RSA >= 2048 MAY be used).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlg {
    /// ECDSA over P-256 with SHA-256.
    EcdsaP256,
    /// ECDSA over P-384 with SHA-384.
    EcdsaP384,
    /// RSA (PSS or PKCS#1 v1.5).
    Rsa,
}

impl KeyAlg {
    /// The algorithm of a certificate's public key.
    pub fn of_certificate(der: &[u8]) -> Option<KeyAlg> {
        let (_, cert) = X509Certificate::from_der(der).ok()?;
        match cert.public_key().parsed().ok()? {
            PublicKey::RSA(_) => Some(KeyAlg::Rsa),
            PublicKey::EC(p) => match p.data().len() {
                65 => Some(KeyAlg::EcdsaP256),
                97 => Some(KeyAlg::EcdsaP384),
                _ => None,
            },
            _ => None,
        }
    }
}

fn cng_err(what: &str, e: windows::core::Error) -> WrapError {
    WrapError::new(ErrorKind::Usage, "cng", format!("wrap: {what}: {e}"))
}

/// An NCrypt key handle, freed on drop when owned.
struct KeyHandle {
    h: NCRYPT_KEY_HANDLE,
    owned: bool,
}

// SAFETY: NCrypt key handles are thread-safe kernel-mode/KSP handles; the KSP serialises
// concurrent use, and the handle is only freed once, in `Drop`.
unsafe impl Send for KeyHandle {}
// SAFETY: see `Send`: `NCryptSignHash` may be called on one handle from several threads.
unsafe impl Sync for KeyHandle {}

impl Drop for KeyHandle {
    fn drop(&mut self) {
        if self.owned && self.h.0 != 0 {
            // SAFETY: an owned, still open handle, freed exactly once.
            let _ = unsafe { NCryptFreeObject(NCRYPT_HANDLE(self.h.0)) };
        }
    }
}

impl fmt::Debug for KeyHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyHandle")
    }
}

enum Padding {
    None,
    Pkcs1(PCWSTR),
    Pss(PCWSTR, u32),
}

/// `NCryptSignHash` over a precomputed hash.
fn sign_hash(
    key: &KeyHandle,
    hash: &[u8],
    padding: Padding,
) -> std::result::Result<Vec<u8>, windows::core::Error> {
    let pkcs1;
    let pss;
    let (info, flags): (Option<*const c_void>, NCRYPT_FLAGS) = match padding {
        Padding::None => (None, NCRYPT_FLAGS(0)),
        Padding::Pkcs1(alg) => {
            pkcs1 = BCRYPT_PKCS1_PADDING_INFO { pszAlgId: alg };
            (
                Some(std::ptr::from_ref(&pkcs1).cast::<c_void>()),
                NCRYPT_PAD_PKCS1_FLAG,
            )
        }
        Padding::Pss(alg, salt) => {
            pss = BCRYPT_PSS_PADDING_INFO {
                pszAlgId: alg,
                cbSalt: salt,
            };
            (
                Some(std::ptr::from_ref(&pss).cast::<c_void>()),
                NCRYPT_PAD_PSS_FLAG,
            )
        }
    };
    let mut len = 0u32;
    // SAFETY: a size query; `info` points at a padding struct that lives until the end of the
    // function, `hash` is a valid slice.
    unsafe { NCryptSignHash(key.h, info, hash, None, &mut len, flags) }?;
    let mut out = vec![0u8; len as usize];
    // SAFETY: `out` holds `len` bytes, the size the query returned.
    unsafe { NCryptSignHash(key.h, info, hash, Some(&mut out), &mut len, flags) }?;
    out.truncate(len as usize);
    Ok(out)
}

/// A `rustls` signing key whose private half stays in CNG.
#[derive(Debug)]
pub struct CngSigningKey {
    key: Arc<KeyHandle>,
    alg: KeyAlg,
}

#[derive(Debug)]
struct CngSigner {
    key: Arc<KeyHandle>,
    scheme: SignatureScheme,
}

impl SigningKey for CngSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let prefs: &[SignatureScheme] = match self.alg {
            KeyAlg::EcdsaP256 => &[SignatureScheme::ECDSA_NISTP256_SHA256],
            KeyAlg::EcdsaP384 => &[SignatureScheme::ECDSA_NISTP384_SHA384],
            KeyAlg::Rsa => &[
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PKCS1_SHA512,
            ],
        };
        let scheme = prefs.iter().find(|s| offered.contains(s))?;
        Some(Box::new(CngSigner {
            key: Arc::clone(&self.key),
            scheme: *scheme,
        }))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        match self.alg {
            KeyAlg::Rsa => SignatureAlgorithm::RSA,
            _ => SignatureAlgorithm::ECDSA,
        }
    }
}

impl Signer for CngSigner {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rustls::Error> {
        use windows::core::w;
        let fail = |e: windows::core::Error| rustls::Error::General(format!("NCryptSignHash: {e}"));
        let out = match self.scheme {
            SignatureScheme::ECDSA_NISTP256_SHA256 => {
                let raw =
                    sign_hash(&self.key, &Sha256::digest(message), Padding::None).map_err(fail)?;
                ecdsa_raw_to_der(&raw)
                    .ok_or_else(|| rustls::Error::General("bad ECDSA signature".into()))?
            }
            SignatureScheme::ECDSA_NISTP384_SHA384 => {
                let raw =
                    sign_hash(&self.key, &Sha384::digest(message), Padding::None).map_err(fail)?;
                ecdsa_raw_to_der(&raw)
                    .ok_or_else(|| rustls::Error::General("bad ECDSA signature".into()))?
            }
            SignatureScheme::RSA_PSS_SHA256 => sign_hash(
                &self.key,
                &Sha256::digest(message),
                Padding::Pss(w!("SHA256"), 32),
            )
            .map_err(fail)?,
            SignatureScheme::RSA_PSS_SHA384 => sign_hash(
                &self.key,
                &Sha384::digest(message),
                Padding::Pss(w!("SHA384"), 48),
            )
            .map_err(fail)?,
            SignatureScheme::RSA_PSS_SHA512 => sign_hash(
                &self.key,
                &Sha512::digest(message),
                Padding::Pss(w!("SHA512"), 64),
            )
            .map_err(fail)?,
            SignatureScheme::RSA_PKCS1_SHA256 => sign_hash(
                &self.key,
                &Sha256::digest(message),
                Padding::Pkcs1(w!("SHA256")),
            )
            .map_err(fail)?,
            SignatureScheme::RSA_PKCS1_SHA384 => sign_hash(
                &self.key,
                &Sha384::digest(message),
                Padding::Pkcs1(w!("SHA384")),
            )
            .map_err(fail)?,
            SignatureScheme::RSA_PKCS1_SHA512 => sign_hash(
                &self.key,
                &Sha512::digest(message),
                Padding::Pkcs1(w!("SHA512")),
            )
            .map_err(fail)?,
            other => {
                return Err(rustls::Error::General(format!(
                    "unsupported signature scheme {other:?}"
                )))
            }
        };
        Ok(out)
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

/// An open system store (`My`), closed on drop.
struct Store(HCERTSTORE);

impl Drop for Store {
    fn drop(&mut self) {
        // SAFETY: a store handle opened by `open_my`, closed once.
        let _ = unsafe { CertCloseStore(Some(self.0), 0) };
    }
}

fn open_my(machine: bool, write: bool) -> Result<Store> {
    let mut flags = if machine {
        CERT_SYSTEM_STORE_LOCAL_MACHINE
    } else {
        CERT_SYSTEM_STORE_CURRENT_USER
    };
    if !write {
        flags |= CERT_STORE_READONLY_FLAG.0;
    }
    let name = HSTRING::from("MY");
    // SAFETY: `name` is a NUL-terminated wide string that outlives the call.
    let store = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            CERT_QUERY_ENCODING_TYPE(0),
            None,
            CERT_OPEN_STORE_FLAGS(flags),
            Some(name.as_ptr().cast::<c_void>()),
        )
    }
    .map_err(|e| cng_err("cannot open the certificate store", e))?;
    Ok(Store(store))
}

/// A certificate context, freed on drop.
struct CertCtx(*mut CERT_CONTEXT);

impl Drop for CertCtx {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: a context obtained from the store or `CertCreateCertificateContext`.
            unsafe {
                let _ = CertFreeCertificateContext(Some(self.0));
            }
        }
    }
}

impl CertCtx {
    fn der(&self) -> Vec<u8> {
        // SAFETY: a valid context; `pbCertEncoded` points at `cbCertEncoded` bytes owned by it.
        unsafe {
            let c = &*self.0;
            std::slice::from_raw_parts(c.pbCertEncoded, c.cbCertEncoded as usize).to_vec()
        }
    }

    fn sha1(&self) -> Result<String> {
        let mut buf = [0u8; 20];
        let mut len = 20u32;
        // SAFETY: `buf` holds `len` bytes.
        unsafe {
            CertGetCertificateContextProperty(
                self.0,
                CERT_SHA1_HASH_PROP_ID,
                Some(buf.as_mut_ptr().cast::<c_void>()),
                &mut len,
            )
        }
        .map_err(|e| cng_err("cannot read the certificate thumbprint", e))?;
        Ok(hex::encode_upper(&buf[..len as usize]))
    }
}

/// Parses a SHA-1 thumbprint (40 hex digits; spaces and colons ignored).
pub fn parse_thumbprint(s: &str) -> Result<[u8; 20]> {
    let clean: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':' && *c != '\u{200e}')
        .collect();
    let bytes = hex::decode(&clean)
        .ok()
        .filter(|b| b.len() == 20)
        .ok_or_else(|| {
            WrapError::usage(format!(
                "wrap: '{s}' is not a SHA-1 thumbprint (40 hex digits)"
            ))
        })?;
    let mut out = [0u8; 20];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn find(store: &Store, sha1: &[u8; 20]) -> Option<CertCtx> {
    let blob = CRYPT_INTEGER_BLOB {
        cbData: 20,
        pbData: sha1.as_ptr().cast_mut(),
    };
    // SAFETY: `blob` points at 20 bytes that outlive the call; the store is open.
    let ctx = unsafe {
        CertFindCertificateInStore(
            store.0,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0,
            CERT_FIND_SHA1_HASH,
            Some(std::ptr::from_ref(&blob).cast::<c_void>()),
            None,
        )
    };
    (!ctx.is_null()).then_some(CertCtx(ctx))
}

/// The CNG private key of a certificate context, acquired silently (no UI).
fn acquire_key(ctx: &CertCtx) -> Result<KeyHandle> {
    let mut h = HCRYPTPROV_OR_NCRYPT_KEY_HANDLE(0);
    let mut spec = CERT_KEY_SPEC(0);
    let mut free = windows::core::BOOL(0);
    // SAFETY: valid context and out-pointers.
    unsafe {
        CryptAcquireCertificatePrivateKey(
            ctx.0,
            CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG,
            None,
            &mut h,
            Some(&mut spec),
            Some(&mut free),
        )
    }
    .map_err(|e| {
        cng_err(
            "cannot use the certificate's private key (it must be a CNG key)",
            e,
        )
    })?;
    if spec != CERT_NCRYPT_KEY_SPEC {
        return Err(WrapError::usage(
            "wrap: the certificate's private key is not a CNG key",
        ));
    }
    Ok(KeyHandle {
        h: NCRYPT_KEY_HANDLE(h.0),
        owned: free.as_bool(),
    })
}

/// A certificate from `Cert:\CurrentUser\My` (or `LocalMachine\My`) with its CNG key.
#[derive(Debug)]
pub struct StoreCredential {
    /// DER of the leaf.
    pub der: Vec<u8>,
    /// The signing key over the certificate's CNG key.
    pub key: Arc<CngSigningKey>,
}

/// Loads the certificate with SHA-1 `thumbprint` and its CNG key.
pub fn load_store_credential(thumbprint: &str, machine: bool) -> Result<StoreCredential> {
    let sha1 = parse_thumbprint(thumbprint)?;
    let store = open_my(machine, false)?;
    let ctx = find(&store, &sha1).ok_or_else(|| {
        WrapError::usage(format!(
            "wrap: no certificate with thumbprint {} in Cert:\\{}\\My",
            hex::encode_upper(sha1),
            if machine {
                "LocalMachine"
            } else {
                "CurrentUser"
            }
        ))
    })?;
    let der = ctx.der();
    let alg = KeyAlg::of_certificate(&der).ok_or_else(|| {
        WrapError::usage("wrap: the certificate's key is neither ECDSA P-256/P-384 nor RSA")
    })?;
    let key = acquire_key(&ctx)?;
    Ok(StoreCredential {
        der,
        key: Arc::new(CngSigningKey {
            key: Arc::new(key),
            alg,
        }),
    })
}

/// Removes the certificate with `thumbprint` from `Cert:\CurrentUser\My` (or LocalMachine).
/// Returns whether one was found.
pub fn remove_certificate(thumbprint: &str, machine: bool) -> Result<bool> {
    let sha1 = parse_thumbprint(thumbprint)?;
    let store = open_my(machine, true)?;
    let Some(ctx) = find(&store, &sha1) else {
        return Ok(false);
    };
    // SAFETY: `CertDeleteCertificateFromStore` frees the context it is given, so ownership
    // passes to it and our wrapper must not free it again.
    let r = unsafe { CertDeleteCertificateFromStore(ctx.0) };
    std::mem::forget(ctx);
    r.map_err(|e| cng_err("cannot delete the certificate", e))?;
    Ok(true)
}

/// A provider handle, freed on drop.
struct Provider(NCRYPT_PROV_HANDLE);

impl Drop for Provider {
    fn drop(&mut self) {
        // SAFETY: a provider handle from `NCryptOpenStorageProvider`, freed once.
        let _ = unsafe { NCryptFreeObject(NCRYPT_HANDLE(self.0 .0)) };
    }
}

fn open_provider() -> Result<Provider> {
    let mut p = NCRYPT_PROV_HANDLE(0);
    // SAFETY: valid out-pointer and a static provider name.
    unsafe { NCryptOpenStorageProvider(&mut p, MS_KEY_STORAGE_PROVIDER, 0) }
        .map_err(|e| cng_err("cannot open the Microsoft Software Key Storage Provider", e))?;
    Ok(Provider(p))
}

/// The name of the provider persisted keys are created in.
pub fn provider_name() -> String {
    // SAFETY: a static NUL-terminated wide string.
    unsafe { MS_KEY_STORAGE_PROVIDER.to_string() }.unwrap_or_default()
}

/// A persisted, non-exportable CNG key of the current user (the enrollment key, 5.10).
#[derive(Debug)]
pub struct PersistedKey {
    key: Arc<KeyHandle>,
    /// The key container name.
    pub name: String,
    /// The algorithm.
    pub alg: KeyAlg,
    /// The public key as rcgen expects it: the uncompressed EC point, or a DER `RSAPublicKey`.
    pub public_raw: Vec<u8>,
}

fn set_prop(key: &KeyHandle, name: PCWSTR, value: u32) -> Result<()> {
    // SAFETY: a valid key handle and a 4-byte little-endian DWORD value.
    unsafe {
        NCryptSetProperty(
            NCRYPT_HANDLE(key.h.0),
            name,
            &value.to_le_bytes(),
            NCRYPT_FLAGS(0),
        )
    }
    .map_err(|e| cng_err("cannot set a key property", e))
}

/// Creates a persisted, non-exportable signing key `name` (ECDSA P-256 or RSA-2048).
pub fn create_persisted_key(name: &str, alg: KeyAlg) -> Result<PersistedKey> {
    let prov = open_provider()?;
    let alg_id = match alg {
        KeyAlg::EcdsaP256 => NCRYPT_ECDSA_P256_ALGORITHM,
        KeyAlg::Rsa => NCRYPT_RSA_ALGORITHM,
        KeyAlg::EcdsaP384 => {
            return Err(WrapError::usage("wrap: enrollment keys are P-256 or RSA"));
        }
    };
    let mut h = NCRYPT_KEY_HANDLE(0);
    let wname = HSTRING::from(name);
    // SAFETY: valid provider handle, out-pointer and NUL-terminated strings.
    unsafe {
        NCryptCreatePersistedKey(
            prov.0,
            &mut h,
            alg_id,
            &wname,
            CERT_KEY_SPEC(0),
            NCRYPT_FLAGS(0),
        )
    }
    .map_err(|e| cng_err("cannot create the key", e))?;
    let key = KeyHandle { h, owned: true };
    let finish = (|| {
        set_prop(&key, NCRYPT_EXPORT_POLICY_PROPERTY, 0)?;
        set_prop(&key, NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_ALLOW_SIGNING_FLAG)?;
        if alg == KeyAlg::Rsa {
            set_prop(&key, NCRYPT_LENGTH_PROPERTY, 2048)?;
        }
        // SAFETY: a key handle created above, not yet finalized.
        unsafe { NCryptFinalizeKey(key.h, NCRYPT_FLAGS(0)) }
            .map_err(|e| cng_err("cannot finalize the key", e))?;
        public_raw(&key, alg)
    })();
    match finish {
        Ok(public_raw) => Ok(PersistedKey {
            key: Arc::new(key),
            name: name.to_owned(),
            alg,
            public_raw,
        }),
        Err(e) => {
            // The container may exist on disk once created; delete it.
            let _ = delete_handle(key);
            Err(e)
        }
    }
}

fn delete_handle(mut key: KeyHandle) -> Result<()> {
    key.owned = false; // NCryptDeleteKey frees the handle
                       // SAFETY: a valid key handle, consumed by the call.
    unsafe { NCryptDeleteKey(key.h, 0) }.map_err(|e| cng_err("cannot delete the key", e))
}

/// Exports the public key: the uncompressed point for ECDSA, `RSAPublicKey` DER for RSA.
fn public_raw(key: &KeyHandle, alg: KeyAlg) -> Result<Vec<u8>> {
    let blob_type = if alg == KeyAlg::Rsa {
        BCRYPT_RSAPUBLIC_BLOB
    } else {
        BCRYPT_ECCPUBLIC_BLOB
    };
    let mut len = 0u32;
    // SAFETY: a size query on a valid key handle.
    unsafe {
        NCryptExportKey(
            key.h,
            None,
            blob_type,
            None,
            None,
            &mut len,
            NCRYPT_FLAGS(0),
        )
    }
    .map_err(|e| cng_err("cannot export the public key", e))?;
    let mut blob = vec![0u8; len as usize];
    // SAFETY: `blob` holds the queried size.
    unsafe {
        NCryptExportKey(
            key.h,
            None,
            blob_type,
            None,
            Some(&mut blob),
            &mut len,
            NCRYPT_FLAGS(0),
        )
    }
    .map_err(|e| cng_err("cannot export the public key", e))?;
    blob.truncate(len as usize);
    let u32_at = |o: usize| -> Option<usize> {
        let b = blob.get(o..o + 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    };
    let bad = || WrapError::usage("wrap: unexpected CNG public key blob");
    if alg == KeyAlg::Rsa {
        // BCRYPT_RSAKEY_BLOB { Magic, BitLength, cbPublicExp, cbModulus, cbPrime1, cbPrime2 }
        let e_len = u32_at(8).ok_or_else(bad)?;
        let m_len = u32_at(12).ok_or_else(bad)?;
        let e = blob.get(24..24 + e_len).ok_or_else(bad)?;
        let m = blob.get(24 + e_len..24 + e_len + m_len).ok_or_else(bad)?;
        Ok(rsa_public_key_der(m, e))
    } else {
        // BCRYPT_ECCKEY_BLOB { dwMagic, cbKey } X Y
        let n = u32_at(4).ok_or_else(bad)?;
        let xy = blob.get(8..8 + 2 * n).ok_or_else(bad)?;
        let mut out = Vec::with_capacity(1 + 2 * n);
        out.push(0x04);
        out.extend_from_slice(xy);
        Ok(out)
    }
}

impl PersistedKey {
    /// Signs `msg` for a PKCS#10 request: ECDSA with SHA-256 (DER) or RSA PKCS#1 v1.5 SHA-256.
    pub fn sign_for_csr(&self, msg: &[u8]) -> Result<Vec<u8>> {
        let hash = Sha256::digest(msg);
        let r = match self.alg {
            KeyAlg::Rsa => sign_hash(
                &self.key,
                &hash,
                Padding::Pkcs1(windows::core::w!("SHA256")),
            ),
            _ => sign_hash(&self.key, &hash, Padding::None)
                .map(|raw| ecdsa_raw_to_der(&raw).unwrap_or_default()),
        };
        r.map_err(|e| cng_err("cannot sign with the key", e))
    }

    /// Deletes the key container.
    pub fn delete(self) -> Result<()> {
        delete_persisted_key(&self.name)
    }
}

/// Deletes the key container `name` of the user's software KSP; `Ok(false)` when it does not
/// exist.
pub fn delete_persisted_key(name: &str) -> Result<()> {
    let prov = open_provider()?;
    let mut h = NCRYPT_KEY_HANDLE(0);
    let wname = HSTRING::from(name);
    // SAFETY: valid provider handle, out-pointer and NUL-terminated name.
    match unsafe { NCryptOpenKey(prov.0, &mut h, &wname, CERT_KEY_SPEC(0), NCRYPT_FLAGS(0)) } {
        Ok(()) => delete_handle(KeyHandle { h, owned: true }),
        Err(_) => Ok(()),
    }
}

/// Whether the key container `name` exists in the user's software KSP.
pub fn persisted_key_exists(name: &str) -> bool {
    let Ok(prov) = open_provider() else {
        return false;
    };
    let mut h = NCRYPT_KEY_HANDLE(0);
    let wname = HSTRING::from(name);
    // SAFETY: valid provider handle, out-pointer and NUL-terminated name.
    let ok =
        unsafe { NCryptOpenKey(prov.0, &mut h, &wname, CERT_KEY_SPEC(0), NCRYPT_FLAGS(0)) }.is_ok();
    if ok {
        drop(KeyHandle { h, owned: true });
    }
    ok
}

/// Binds `der` to the persisted key `key_name` (`CERT_KEY_PROV_INFO`, software KSP), sets the
/// friendly name and adds it to `Cert:\CurrentUser\My`, replacing an identical certificate.
/// Returns the SHA-1 thumbprint (upper-case hex), after checking that the stored certificate's
/// private key can be acquired.
pub fn install_certificate(der: &[u8], key_name: &str, friendly_name: &str) -> Result<String> {
    // SAFETY: `der` is a valid slice; a null return is checked.
    let ctx = unsafe { CertCreateCertificateContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, der) };
    if ctx.is_null() {
        return Err(WrapError::protocol(
            "bad_request",
            format!(
                "wrap: the issued certificate cannot be decoded: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    let ctx = CertCtx(ctx);
    let mut container: Vec<u16> = key_name.encode_utf16().chain([0]).collect();
    let mut provider: Vec<u16> = provider_name().encode_utf16().chain([0]).collect();
    let info = CRYPT_KEY_PROV_INFO {
        pwszContainerName: PWSTR(container.as_mut_ptr()),
        pwszProvName: PWSTR(provider.as_mut_ptr()),
        dwProvType: 0,
        dwFlags: CRYPT_KEY_FLAGS(0),
        cProvParam: 0,
        rgProvParam: std::ptr::null_mut(),
        dwKeySpec: 0,
    };
    // SAFETY: `info` and the strings it points to outlive the call, which copies them.
    unsafe {
        CertSetCertificateContextProperty(
            ctx.0,
            CERT_KEY_PROV_INFO_PROP_ID,
            0,
            Some(std::ptr::from_ref(&info).cast::<c_void>()),
        )
    }
    .map_err(|e| cng_err("cannot bind the certificate to its key", e))?;
    let mut friendly: Vec<u16> = friendly_name.encode_utf16().chain([0]).collect();
    let blob = CRYPT_INTEGER_BLOB {
        cbData: (friendly.len() * 2) as u32,
        pbData: friendly.as_mut_ptr().cast::<u8>(),
    };
    // SAFETY: `blob` points at a NUL-terminated UTF-16 string that outlives the call.
    unsafe {
        CertSetCertificateContextProperty(
            ctx.0,
            CERT_FRIENDLY_NAME_PROP_ID,
            0,
            Some(std::ptr::from_ref(&blob).cast::<c_void>()),
        )
    }
    .map_err(|e| cng_err("cannot set the friendly name", e))?;
    let thumb = ctx.sha1()?;
    {
        let store = open_my(false, true)?;
        // SAFETY: open store and a valid context; the store copies the context.
        unsafe {
            CertAddCertificateContextToStore(
                Some(store.0),
                ctx.0,
                CERT_STORE_ADD_REPLACE_EXISTING,
                None,
            )
        }
        .map_err(|e| cng_err("cannot add the certificate to Cert:\\CurrentUser\\My", e))?;
    }
    drop(ctx);
    // The key must be usable through the stored certificate, or SChannel and this client
    // could not authenticate with it.
    let check = load_store_credential(&thumb, false);
    if let Err(e) = check {
        let _ = remove_certificate(&thumb, false);
        return Err(WrapError::usage(format!(
            "wrap: the certificate {thumb} was added to Cert:\\CurrentUser\\My but its key is not usable: {}",
            e.message
        )));
    }
    Ok(thumb)
}

/// rcgen's view of a persisted key, for signing the PKCS#10 request.
pub struct CsrKey(pub Arc<PersistedKey>);

impl rcgen::RemoteKeyPair for CsrKey {
    fn public_key(&self) -> &[u8] {
        &self.0.public_raw
    }

    fn sign(&self, msg: &[u8]) -> std::result::Result<Vec<u8>, rcgen::Error> {
        self.0
            .sign_for_csr(msg)
            .map_err(|_| rcgen::Error::RemoteKeyError)
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        match self.0.alg {
            KeyAlg::Rsa => &rcgen::PKCS_RSA_SHA256,
            _ => &rcgen::PKCS_ECDSA_P256_SHA256,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thumbprints() {
        let t = parse_thumbprint("ab cd:EF 0123456789abcdef0123456789abcdef01").expect("tp");
        assert_eq!(t[0], 0xab);
        assert!(parse_thumbprint("abc").is_err());
        assert!(parse_thumbprint(&"zz".repeat(20)).is_err());
    }

    /// A persisted test key signs a CSR rcgen accepts and is deleted again.
    #[test]
    fn persisted_key_signs_and_is_deleted() {
        let name = format!("wrapcli-test-unit-{}", wrap_proto::ids::random_hex(8));
        let key = Arc::new(create_persisted_key(&name, KeyAlg::EcdsaP256).expect("key"));
        let guard = scopeguard_delete(name.clone());
        assert!(persisted_key_exists(&name));
        assert_eq!(key.public_raw.len(), 65);
        let remote =
            rcgen::KeyPair::from_remote(Box::new(CsrKey(Arc::clone(&key)))).expect("remote");
        let mut params = rcgen::CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "x");
        let csr = params
            .serialize_request(&remote)
            .expect("csr")
            .pem()
            .expect("pem");
        // The request verifies (rcgen parses and checks the self-signature).
        rcgen::CertificateSigningRequestParams::from_pem(&csr).expect("csr verifies");
        drop(remote);
        drop(key);
        drop(guard);
        assert!(!persisted_key_exists(&name), "key deleted");
    }

    struct DeleteOnDrop(String);
    impl Drop for DeleteOnDrop {
        fn drop(&mut self) {
            let _ = delete_persisted_key(&self.0);
        }
    }
    fn scopeguard_delete(name: String) -> DeleteOnDrop {
        DeleteOnDrop(name)
    }
}
