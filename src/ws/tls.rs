//! TLS for the Signal WebSocket: trust Signal's root CA and nothing else.
//!
//! The root store starts empty and only receives the embedded Signal root (or
//! the debug-only test root). No platform, bundled or environment roots are
//! ever loaded, on any target. native-tls is not used here because on Android
//! it reloads the system store after `disable_built_in_roots(true)`.
use std::sync::Arc;

use eyre::{eyre, Result};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer},
    ClientConfig, RootCertStore,
};
use tokio_tungstenite::Connector;

const SIGNAL_ROOT_PEM: &[u8] = include_bytes!("certs/signal-messenger.pem");

pub(crate) fn signal_root() -> Result<CertificateDer<'static>> {
    CertificateDer::from_pem_slice(SIGNAL_ROOT_PEM).map_err(|_| eyre!("signal_root_invalid"))
}

/// Builds a client config whose only trust anchors are `roots`.
pub(crate) fn pinned_config(
    roots: impl IntoIterator<Item = CertificateDer<'static>>,
) -> Result<Arc<ClientConfig>> {
    let mut store = RootCertStore::empty();
    for root in roots {
        store.add(root).map_err(|_| eyre!("signal_root_invalid"))?;
    }
    if store.is_empty() {
        return Err(eyre!("signal_root_invalid"));
    }
    let config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| eyre!("signal_tls_unavailable"))?
    .with_root_certificates(store)
    .with_no_client_auth();
    Ok(Arc::new(config))
}

pub fn build_tls_connector() -> Result<Connector> {
    let root_ca = signal_root()?;
    #[cfg(all(feature = "test-signal", debug_assertions, colliesocket_test_signal))]
    let root_ca = crate::config::get_test_signal_root().unwrap_or(root_ca);
    Ok(Connector::Rustls(pinned_config([root_ca])?))
}

#[cfg(test)]
mod tests {
    use std::{
        net::{SocketAddr, TcpListener, TcpStream},
        thread,
    };

    use openssl::{
        asn1::Asn1Time,
        bn::{BigNum, MsbOption},
        hash::MessageDigest,
        pkey::{PKey, Private},
        ssl::{SslAcceptor, SslMethod},
        x509::{
            extension::{BasicConstraints, KeyUsage, SubjectAlternativeName},
            X509NameBuilder, X509,
        },
    };
    use tokio_tungstenite::tungstenite;

    use super::*;

    const HOST: &str = "chat.signal.test";

    fn key() -> PKey<Private> {
        PKey::from_ec_key(
            openssl::ec::EcKey::generate(
                &openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1)
                    .unwrap(),
            )
            .unwrap(),
        )
        .unwrap()
    }

    fn certificate(
        subject: &str,
        key: &PKey<Private>,
        issuer: Option<(&X509, &PKey<Private>)>,
    ) -> X509 {
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", subject).unwrap();
        let name = name.build();
        let mut serial = BigNum::new().unwrap();
        serial.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();
        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        builder
            .set_serial_number(&serial.to_asn1_integer().unwrap())
            .unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_pubkey(key).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        match issuer {
            None => {
                builder.set_issuer_name(&name).unwrap();
                builder
                    .append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                    .unwrap();
                builder
                    .append_extension(
                        KeyUsage::new()
                            .critical()
                            .key_cert_sign()
                            .crl_sign()
                            .build()
                            .unwrap(),
                    )
                    .unwrap();
                builder.sign(key, MessageDigest::sha256()).unwrap();
            }
            Some((ca, ca_key)) => {
                builder.set_issuer_name(ca.subject_name()).unwrap();
                let san = SubjectAlternativeName::new()
                    .dns(HOST)
                    .build(&builder.x509v3_context(Some(ca), None))
                    .unwrap();
                builder.append_extension(san).unwrap();
                builder.sign(ca_key, MessageDigest::sha256()).unwrap();
            }
        }
        builder.build()
    }

    struct Authority {
        cert: X509,
        key: PKey<Private>,
    }

    impl Authority {
        fn new(name: &str) -> Self {
            let key = key();
            let cert = certificate(name, &key, None);
            Self { cert, key }
        }

        fn root(&self) -> CertificateDer<'static> {
            CertificateDer::from(self.cert.to_der().unwrap())
        }
    }

    /// Serves one WebSocket handshake over TLS with a leaf issued by `issuer`.
    fn tls_websocket_server(issuer: &Authority) -> (SocketAddr, thread::JoinHandle<bool>) {
        let leaf_key = key();
        let leaf = certificate(HOST, &leaf_key, Some((&issuer.cert, &issuer.key)));
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
        acceptor.set_private_key(&leaf_key).unwrap();
        acceptor.set_certificate(&leaf).unwrap();
        let acceptor = acceptor.build();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let Ok(tls) = acceptor.accept(stream) else {
                return false;
            };
            tungstenite::accept(tls).is_ok()
        });
        (address, handle)
    }

    async fn handshake(connector: Connector, address: SocketAddr) -> bool {
        let stream = tokio::net::TcpStream::connect(address).await.unwrap();
        tokio_tungstenite::client_async_tls_with_config(
            format!("wss://{HOST}/v1/websocket/"),
            stream,
            None,
            Some(connector),
        )
        .await
        .is_ok()
    }

    #[test]
    fn embedded_signal_root_builds_connector_without_network() {
        build_tls_connector().unwrap();
    }

    #[test]
    fn pin_set_must_be_non_empty_and_valid() {
        // An empty or unparsable pin set is refused instead of trusting nothing
        // (or anything) by accident.
        assert!(pinned_config([]).is_err());
        assert!(pinned_config([CertificateDer::from(vec![0u8; 8])]).is_err());
        assert!(pinned_config([Authority::new("Configured Root").root()]).is_ok());
    }

    #[tokio::test]
    async fn accepts_leaf_from_configured_root() {
        let configured = Authority::new("Configured Root");
        let (address, server) = tls_websocket_server(&configured);
        let connector = Connector::Rustls(pinned_config([configured.root()]).unwrap());
        assert!(handshake(connector, address).await);
        assert!(server.join().unwrap());
    }

    #[tokio::test]
    async fn rejects_leaf_from_other_root() {
        let configured = Authority::new("Configured Root");
        let other = Authority::new("Other Root");
        let (address, server) = tls_websocket_server(&other);
        let connector = Connector::Rustls(pinned_config([configured.root()]).unwrap());
        assert!(!handshake(connector, address).await);
        assert!(!server.join().unwrap());
    }

    #[tokio::test]
    async fn signal_connector_rejects_non_signal_root() {
        // The production connector, pinned to the embedded Signal root only.
        let other = Authority::new("Other Root");
        let (address, server) = tls_websocket_server(&other);
        assert!(!handshake(build_tls_connector().unwrap(), address).await);
        assert!(!server.join().unwrap());
    }

    #[test]
    #[ignore = "manual external TLS probe; requires DNS and access to Signal"]
    fn connect_trusted_server() {
        for host in ["chat.staging.signal.org", "chat.signal.org"] {
            let config = pinned_config([signal_root().unwrap()]).unwrap();
            let name = rustls::pki_types::ServerName::try_from(host).unwrap();
            let mut connection = rustls::ClientConnection::new(config, name).unwrap();
            let mut socket = TcpStream::connect((host, 443)).unwrap();
            connection.complete_io(&mut socket).unwrap();
            assert!(!connection.is_handshaking(), "{host}");
        }
    }

    #[test]
    #[ignore = "manual external TLS probe; requires public DNS and network access"]
    fn connect_untrusted_server() {
        let config = pinned_config([signal_root().unwrap()]).unwrap();
        let name = rustls::pki_types::ServerName::try_from("signal.org").unwrap();
        let mut connection = rustls::ClientConnection::new(config, name).unwrap();
        let mut socket = TcpStream::connect("signal.org:443").unwrap();
        connection.complete_io(&mut socket).unwrap_err();
    }
}
