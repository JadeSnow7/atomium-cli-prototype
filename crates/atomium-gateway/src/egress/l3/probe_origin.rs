//! One listener, one ephemeral certificate and one fixed loopback origin per probe.
use super::*;
use tokio_rustls::{server::TlsStream, TlsAcceptor};

pub struct LocalProbeOrigin {
    listener: tokio::net::TcpListener,
    acceptor: TlsAcceptor,
    fixed: FixedOrigin,
}

impl LocalProbeOrigin {
    pub fn bind(credential: &[u8]) -> Result<Self> {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let local = listener.local_addr()?;
        let mut fixed = FixedOrigin::new(
            &format!("https://{local}"),
            &InjectionMode::Bearer,
            credential,
            true,
        )?;
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec![local.ip().to_string()])?;
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der());
        let server = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key.into())?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone())?;
        fixed.loopback_tls = Some(TlsConnector::from(Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )));
        Ok(Self {
            listener: tokio::net::TcpListener::from_std(listener)?,
            acceptor: TlsAcceptor::from(Arc::new(server)),
            fixed,
        })
    }

    pub fn gateway(&self) -> Gateway {
        Gateway {
            allowed_hosts: vec!["127.0.0.1".into()],
            upstream_proxy: None,
            fixed: Some(self.fixed.clone()),
            test_loopback: true,
        }
    }

    pub async fn accept(&self) -> Result<TlsStream<TcpStream>> {
        let (stream, peer) = self.listener.accept().await?;
        ensure!(peer.ip().is_loopback(), "unexpected TLS peer");
        let stream = self.acceptor.accept(stream).await?;
        // The fixed upstream has an IP identity. A guest-provided DNS name must never reach TLS.
        ensure!(
            stream.get_ref().1.server_name().is_none(),
            "unexpected upstream SNI"
        );
        Ok(stream)
    }

    pub async fn verify_idle(&self) -> Result<()> {
        ensure!(
            tokio::time::timeout(
                std::time::Duration::from_millis(100),
                self.listener.accept()
            )
            .await
            .is_err(),
            "unexpected direct origin connection"
        );
        Ok(())
    }
}
