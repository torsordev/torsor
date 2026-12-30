use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, NamedGroup, ServerConfig, SignatureScheme};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use torsor_crypto::{Hash384, sha3_384};

use crate::error::{P2pError, Result};

/// Ephemeral TLS 1.3 P2P node identity (self-signed cert with `PeerId = SHA3-384(cert_der)`).
/// Enforces:
/// - **TLS 1.3 ONLY**
/// - **NIST FIPS 203 `X25519MLKEM768` ONLY** (zero classical KX downgrade)
/// - **256-bit AEAD suites ONLY** (`TLS13_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256`)
///
/// Note: Leaf authentication certificates currently use ephemeral X.509 keys until NIST FIPS 204
/// ML-DSA X.509 TLS certificates are standardized in `rustls`/`rcgen`; operators requiring active
/// MITM prevention can pin remote `PeerId`s via `<peer_id_hex>@host:port`.
pub struct PqcTlsIdentity {
    pub peer_id: Hash384,
    acceptor: TlsAcceptor,
    connector: TlsConnector,
}

impl PqcTlsIdentity {
    /// Generate an ephemeral self-signed P2P TLS identity restricted strictly to TLS 1.3 + `X25519MLKEM768`.
    pub fn generate() -> Result<Self> {
        let cert_key = rcgen::generate_simple_self_signed(vec!["torsor-peer.local".to_string()])
            .map_err(|e| P2pError::Tls(e.to_string()))?;
        let cert_der = cert_key.cert.der().to_vec();
        let key_der = cert_key.signing_key.serialize_der();
        let peer_id = sha3_384(&cert_der);

        let provider = Arc::new(pqc_only_crypto_provider());

        let server_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| P2pError::Tls(e.to_string()))?
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert_der)],
                PrivateKeyDer::Pkcs8(key_der.into()),
            )
            .map_err(|e| P2pError::Tls(e.to_string()))?;

        let verifier = Arc::new(TorsorPeerCertVerifier {
            provider: Arc::clone(&provider),
            expected_peer_id: None,
        });
        let client_cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| P2pError::Tls(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();

        Ok(Self {
            peer_id,
            acceptor: TlsAcceptor::from(Arc::new(server_cfg)),
            connector: TlsConnector::from(Arc::new(client_cfg)),
        })
    }

    pub fn acceptor(&self) -> TlsAcceptor {
        self.acceptor.clone()
    }

    pub fn connector(&self) -> TlsConnector {
        self.connector.clone()
    }

    /// Build an outbound connector pinned to an exact remote `PeerId` (`SHA3-384(cert_der)`).
    pub fn connector_pinned(expected_peer_id: Hash384) -> Result<TlsConnector> {
        let provider = Arc::new(pqc_only_crypto_provider());
        let verifier = Arc::new(TorsorPeerCertVerifier {
            provider: Arc::clone(&provider),
            expected_peer_id: Some(expected_peer_id),
        });
        let client_cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| P2pError::Tls(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        Ok(TlsConnector::from(Arc::new(client_cfg)))
    }

    /// Canonical SNI name used for P2P connections (never leaks hostnames or `.onion` addresses).
    pub fn peer_server_name() -> ServerName<'static> {
        ServerName::try_from("torsor-peer.local").expect("valid static DNS name")
    }
}

/// Build an audited `aws-lc-rs` CryptoProvider strictly restricted to:
/// - `X25519MLKEM768` hybrid post-quantum key exchange (FIPS 203)
/// - 256-bit TLS 1.3 cipher suites (`AES_256_GCM_SHA384` and `CHACHA20_POLY1305_SHA256`)
pub fn pqc_only_crypto_provider() -> CryptoProvider {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    provider.cipher_suites = vec![
        aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
        aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    provider
}

/// Assert after TLS handshake completion that `X25519MLKEM768` was actually negotiated.
pub fn verify_negotiated_pqc(kx: Option<&dyn rustls::crypto::SupportedKxGroup>) -> Result<()> {
    match kx {
        Some(group) if group.name() == NamedGroup::X25519MLKEM768 => Ok(()),
        _ => Err(P2pError::NonPostQuantumHandshake),
    }
}

#[derive(Debug)]
struct TorsorPeerCertVerifier {
    provider: Arc<CryptoProvider>,
    expected_peer_id: Option<Hash384>,
}

impl ServerCertVerifier for TorsorPeerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if end_entity.as_ref().is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        if let Some(expected) = self.expected_peer_id {
            let actual = sha3_384(end_entity.as_ref());
            if actual != expected {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::NotValidForName,
                ));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::InappropriateHandshakeMessage {
            expect_types: vec![],
            got_type: rustls::HandshakeType::ServerKeyExchange,
        })
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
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
