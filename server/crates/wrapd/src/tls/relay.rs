//! Outer TLS to the relay (`docs/PROTOCOL.md` 14.1, 5.6): the host is the TLS client, presents
//! its host certificate, and verifies the relay with the 5.6 recipe — the Root as the only
//! anchor, the configured Relays-CA as the only intermediate and the required issuer of the
//! leaf, EKU serverAuth, exactly one `wrap://` URI SAN equal to `relay.uri`, and the optional
//! pin set. No DNS name is checked and SNI is not sent.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::{CertificateError, DigitallySignedStruct, Error, OtherError, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime};
use wrap_proto::fingerprint::fp_of_der;
use wrap_proto::uri::{Class, WrapUri};

use super::x509::{leaf_facts, single_wrap_uri};

/// Verifies the relay's certificate (14.1 / 5.6).
#[derive(Debug)]
pub(crate) struct RelayServerVerifier {
    anchors: Vec<TrustAnchor<'static>>,
    relays_ca: CertificateDer<'static>,
    expected: WrapUri,
    pins: Vec<String>,
    provider: Arc<CryptoProvider>,
}

fn other(msg: &'static str) -> Error {
    #[derive(Debug)]
    struct Msg(&'static str);
    impl std::fmt::Display for Msg {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }
    impl std::error::Error for Msg {}
    CertificateError::Other(OtherError(Arc::new(Msg(msg)))).into()
}

fn map_webpki(e: webpki::Error) -> Error {
    match e {
        webpki::Error::CertExpired { .. } => CertificateError::Expired.into(),
        webpki::Error::CertNotValidYet { .. } => CertificateError::NotValidYet.into(),
        webpki::Error::UnknownIssuer => CertificateError::UnknownIssuer.into(),
        webpki::Error::InvalidSignatureForPublicKey => CertificateError::BadSignature.into(),
        other => CertificateError::Other(OtherError(Arc::new(other))).into(),
    }
}

impl RelayServerVerifier {
    /// `root` and `relays_ca` are the DER of `tls.root` and `tls.relays_ca`.
    pub(crate) fn new(
        root: &CertificateDer<'static>,
        relays_ca: CertificateDer<'static>,
        expected: WrapUri,
        pins: Vec<String>,
        provider: Arc<CryptoProvider>,
    ) -> Result<Self, String> {
        if expected.class != Class::Relay {
            return Err(format!("{expected} is not a wrap://relay/ URI"));
        }
        let anchor = webpki::anchor_from_trusted_cert(root)
            .map_err(|e| format!("tls.root is not a usable trust anchor: {e}"))?
            .to_owned();
        Ok(RelayServerVerifier {
            anchors: vec![anchor],
            relays_ca,
            expected,
            pins: pins.into_iter().map(|p| p.to_lowercase()).collect(),
            provider,
        })
    }
}

impl ServerCertVerifier for RelayServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let cert = webpki::EndEntityCert::try_from(end_entity).map_err(map_webpki)?;
        // Only the configured Relays-CA may sit between the leaf and the Root: whatever the
        // relay sends as intermediates is ignored (5.6: the trust chain comes from local files).
        let intermediates = [self.relays_ca.clone()];
        let relays_ca = self.relays_ca.as_ref();
        let issuer_is_relays_ca = |path: &webpki::VerifiedPath<'_>| -> Result<(), webpki::Error> {
            let mut it = path.intermediate_certificates();
            match (it.next(), it.next()) {
                (Some(ca), None) if ca.der().as_ref() == relays_ca => Ok(()),
                _ => Err(webpki::Error::UnknownIssuer),
            }
        };
        cert.verify_for_usage(
            self.provider.signature_verification_algorithms.all,
            &self.anchors,
            &intermediates,
            now,
            webpki::KeyUsage::server_auth(),
            None,
            Some(&issuer_is_relays_ca),
        )
        .map_err(map_webpki)?;

        let facts = leaf_facts(end_entity.as_ref())
            .map_err(|_| Error::from(CertificateError::BadEncoding))?;
        let uri = single_wrap_uri(&facts, Class::Relay)
            .map_err(|_| Error::from(CertificateError::NotValidForName))?;
        if uri != self.expected {
            return Err(CertificateError::NotValidForName.into());
        }
        if !self.pins.is_empty() && !self.pins.contains(&fp_of_der(end_entity.as_ref())) {
            return Err(other("relay certificate fingerprint is not in relay.pins"));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The `ServerName` to pass to `TlsConnector::connect` for `relay.addr` (`host:port`): the host
/// part as an IP address or DNS name. It is never verified (no DNS identity in WRAP, 5.3) and SNI
/// is disabled; a host part that is neither yields a fixed placeholder.
pub fn relay_server_name(addr: &str) -> ServerName<'static> {
    let host = match addr.rsplit_once(':') {
        Some((h, port)) if port.chars().all(|c| c.is_ascii_digit()) => h,
        _ => addr,
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    ServerName::try_from(host.to_owned()).unwrap_or_else(|_| {
        ServerName::try_from("wrap-relay.invalid").expect("static DNS name is valid")
    })
}
