//! The agent credential (PROTOCOL.md 5.9, 17.2) and the rustls client configurations built from
//! it and the trust material (5.6, 5.11).
//!
//! Exactly one source per connection: a certificate in the Windows store selected by thumbprint
//! whose private key stays in CNG (signing through `NCryptSignHash`), or a certificate PEM plus a
//! PKCS#8 key PEM consumed from memory. The configured certificate is always presented (the
//! resolver ignores the server's acceptable-issuer hints, as the module's selection callback
//! does); an enrollment connection presents none.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::client::ResolvesClientCert;
use rustls::sign::{CertifiedKey, SigningKey};
use rustls::{ClientConfig, SignatureScheme};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use wrap_proto::fingerprint::fp_of_der;

use crate::error::{Result, WrapError};
use crate::trust::{single_wrap_uri, PeerVerifier};

/// Where the agent certificate comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialSource {
    /// A certificate in `Cert:\CurrentUser\My` (`machine`: `LocalMachine\My`) by SHA-1
    /// thumbprint; its key is a CNG key (Windows only).
    Store {
        /// SHA-1 thumbprint, hex.
        thumbprint: String,
        /// `LocalMachine\My` instead of `CurrentUser\My`.
        machine: bool,
    },
    /// A certificate PEM (leaf first) and a PKCS#8 private key PEM.
    Files {
        /// Certificate PEM.
        cert: PathBuf,
        /// PKCS#8 key PEM.
        key: PathBuf,
    },
}

/// A loaded agent credential.
#[derive(Debug, Clone)]
pub struct Credential {
    /// The chain to present, leaf first.
    pub chain: Vec<CertificateDer<'static>>,
    /// The signing key.
    pub key: Arc<dyn SigningKey>,
    /// `fp` of the leaf (5.4).
    pub fp: String,
    /// The leaf's `wrap://agent/<name>` URI, when it has exactly one.
    pub principal: Option<String>,
}

impl Credential {
    /// Loads the credential of `source`.
    pub fn load(source: &CredentialSource) -> Result<Credential> {
        match source {
            CredentialSource::Files { cert, key } => Credential::from_files(cert, key),
            CredentialSource::Store {
                thumbprint,
                machine,
            } => Credential::from_store(thumbprint, *machine),
        }
    }

    /// A certificate PEM file and a PKCS#8 key PEM file.
    pub fn from_files(cert: &Path, key: &Path) -> Result<Credential> {
        let cert_pem = std::fs::read(cert).map_err(|e| {
            WrapError::usage(format!("wrap: cannot read --cert {}: {e}", cert.display()))
        })?;
        let key_pem = std::fs::read(key).map_err(|e| {
            WrapError::usage(format!("wrap: cannot read --key {}: {e}", key.display()))
        })?;
        Credential::from_pem(&cert_pem, &key_pem)
    }

    /// From PEM text in memory.
    pub fn from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<Credential> {
        let chain: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut &cert_pem[..])
            .collect::<std::result::Result<_, _>>()
            .map_err(|e| WrapError::usage(format!("wrap: the certificate PEM is invalid: {e}")))?;
        if chain.is_empty() {
            return Err(WrapError::usage(
                "wrap: the certificate file holds no certificate",
            ));
        }
        let key = match rustls_pemfile::private_key(&mut &key_pem[..]) {
            Ok(Some(k @ PrivateKeyDer::Pkcs8(_))) => k,
            Ok(Some(_)) => {
                return Err(WrapError::usage(
                    "wrap: the key file must hold a PKCS#8 private key (BEGIN PRIVATE KEY)",
                ))
            }
            Ok(None) => return Err(WrapError::usage("wrap: the key file holds no private key")),
            Err(e) => {
                return Err(WrapError::usage(format!(
                    "wrap: the key PEM is invalid: {e}"
                )))
            }
        };
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let key = provider
            .key_provider
            .load_private_key(key)
            .map_err(|e| WrapError::usage(format!("wrap: the private key is not usable: {e}")))?;
        Ok(Credential::new(chain, key))
    }

    /// A certificate from the Windows store with its CNG key.
    #[cfg(windows)]
    pub fn from_store(thumbprint: &str, machine: bool) -> Result<Credential> {
        let c = crate::cng::load_store_credential(thumbprint, machine)?;
        Ok(Credential::new(vec![CertificateDer::from(c.der)], c.key))
    }

    /// The Windows store is not available on this platform.
    #[cfg(not(windows))]
    pub fn from_store(_thumbprint: &str, _machine: bool) -> Result<Credential> {
        Err(WrapError::usage(
            "wrap: --cert-thumbprint needs the Windows certificate store; use --cert/--key",
        ))
    }

    /// A credential from a chain and a signing key.
    pub fn new(chain: Vec<CertificateDer<'static>>, key: Arc<dyn SigningKey>) -> Credential {
        let fp = fp_of_der(chain[0].as_ref());
        let principal = single_wrap_uri(chain[0].as_ref());
        Credential {
            chain,
            key,
            fp,
            principal,
        }
    }
}

/// Always presents the configured certificate (17.2: never let the stack choose or send none).
#[derive(Debug)]
struct AlwaysResolve(Arc<CertifiedKey>);

impl ResolvesClientCert for AlwaysResolve {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// The rustls client configuration of one connection: TLS 1.3 and 1.2 with the aws-lc-rs
/// suites (ECDHE + AEAD only, extended master secret required, 5.11), the 5.6 verifier, ALPN
/// `wrap/1` offered (informational), and the credential (none for enrollment).
pub fn client_config(
    verifier: Arc<PeerVerifier>,
    credential: Option<&Credential>,
) -> Result<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| WrapError::connection("tls", format!("wrap: TLS configuration: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let mut cfg = match credential {
        Some(c) => builder.with_client_cert_resolver(Arc::new(AlwaysResolve(Arc::new(
            CertifiedKey::new(c.chain.clone(), Arc::clone(&c.key)),
        )))),
        None => builder.with_no_client_auth(),
    };
    cfg.require_ems = true;
    cfg.alpn_protocols = vec![b"wrap/1".to_vec()];
    Ok(Arc::new(cfg))
}
