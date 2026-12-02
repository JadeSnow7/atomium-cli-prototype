//! HTTP egress for a stream already authenticated by the VM's private connection table.
use super::*;
use anyhow::{bail, ensure, Context};
use atomium_protocol::InjectionMode;
use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock},
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{rustls, TlsConnector};
use url::{Position, Url};

const LOCAL: &str = "127.0.0.1:9180";

pub struct FixedOrigin {
    #[cfg(feature = "physical-test")]
    test_tls: Option<TlsConnector>,
    origin: Url,
    header: &'static str,
    value: String,
}

pub fn validate_injection(origin: &str, mode: &InjectionMode, test_loopback: bool) -> Result<()> {
    parse_origin(origin, test_loopback)?;
    header_name(mode)?;
    Ok(())
}

fn parse_origin(raw: &str, test_loopback: bool) -> Result<Url> {
    let (_, authority) = raw.split_once("://").context("missing origin scheme")?;
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    ensure!(
        !authority.is_empty()
            && !authority.contains(['/', '?', '#', '@', '\\'])
            && raw.bytes().all(|b| b.is_ascii_graphic()),
        "invalid fixed origin"
    );
    let u = Url::parse(raw).map_err(|_| anyhow::anyhow!("invalid fixed origin"))?;
    ensure!(
        u.host().is_some()
            && (u.scheme() == "https"
                || test_loopback && u.scheme() == "http" && u.host_str() == Some("127.0.0.1")),
        "HTTPS origin required"
    );
    Ok(u)
}

fn header_name(mode: &InjectionMode) -> Result<&'static str> {
    match mode {
        InjectionMode::Bearer => Ok("Authorization"),
        InjectionMode::Header { name } if name.eq_ignore_ascii_case("x-api-key") => Ok("X-Api-Key"),
        _ => bail!("unsupported credential header"),
    }
}

impl FixedOrigin {
    #[cfg(feature = "physical-test")]
    pub fn trust_physical_fixture(&mut self, cert: Vec<u8>) -> Result<()> {
        ensure!(
            self.origin.scheme() == "https" && self.origin.host_str() == Some("127.0.0.1"),
            "fixture requires loopback"
        );
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.into())?;
        self.test_tls = Some(TlsConnector::from(Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )));
        Ok(())
    }

    pub fn new(raw: &str, mode: &InjectionMode, value: &[u8], test_loopback: bool) -> Result<Self> {
        ensure!(
            (8..=8192).contains(&value.len()) && value.iter().all(u8::is_ascii_graphic),
            "invalid credential"
        );
        let value = std::str::from_utf8(value)?;
        Ok(Self {
            #[cfg(feature = "physical-test")]
            test_tls: None,
            origin: parse_origin(raw, test_loopback)?,
            header: header_name(mode)?,
            value: match mode {
                InjectionMode::Bearer => format!("Bearer {value}"),
                _ => value.to_owned(),
            },
        })
    }
}

pub struct Gateway {
    pub allowed_hosts: Vec<String>,
    pub upstream_proxy: Option<String>,
    pub fixed: Option<FixedOrigin>,
    /// Supplied only by the daemon's private physical-test harness.
    pub test_loopback: bool,
}

trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}

fn clean_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains(['#', '\\'])
        && path.bytes().all(|b| b.is_ascii_graphic())
}

// Authenticate the TLS destination before releasing any guest bytes to an HTTPS tunnel.
// The original ClientHello stays buffered so the end-to-end TLS session remains intact.
async fn authorized_client_hello<R: AsyncRead + Unpin>(
    reader: &mut BufferedStream<R>,
    host: &str,
    stop: &mut watch::Receiver<bool>,
) -> bool {
    let mut acceptor = rustls::server::Acceptor::default();
    let mut offset = 0;
    loop {
        if reader.buf.len() > MAX_PROXY_HEADER_BYTES {
            return false;
        }
        while offset < reader.buf.len() {
            let Ok(count) = acceptor.read_tls(&mut &reader.buf[offset..]) else {
                return false;
            };
            if count == 0 {
                return false;
            }
            offset += count;
            match acceptor.accept() {
                Ok(Some(accepted)) => {
                    let hello = accepted.client_hello();
                    return hello
                        .server_name()
                        .is_some_and(|s| s.eq_ignore_ascii_case(host))
                        && hello.alpn().is_none_or(|mut protocols| {
                            protocols.all(|p| matches!(p, b"http/1.1" | b"h2"))
                        });
                }
                Ok(None) => (),
                Err(_) => return false,
            }
        }
        if !matches!(reader.read_more(None, stop).await, Ok(ReadMore::Data)) {
            return false;
        }
    }
}

impl Gateway {
    fn route(&self, req: &RequestHead) -> Result<(Url, String)> {
        let mut hosts = req
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("host"));
        let host = &hosts.next().context("missing host")?.value;
        ensure!(
            hosts.next().is_none()
                && !has_upgrade(&req.headers)
                && !expects_continue(&req.headers)
                && (self.fixed.is_some()
                    || !req
                        .headers
                        .iter()
                        .any(|h| h.name.eq_ignore_ascii_case("proxy-authorization"))),
            "unauthorized request"
        );
        let (url, path) = if let Some(fixed) = &self.fixed {
            ensure!(
                (host == LOCAL || host.eq_ignore_ascii_case("localhost:9180"))
                    && clean_path(&req.target)
                    && matches!(
                        req.method.as_str(),
                        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
                    ),
                "fixed origin required"
            );
            (fixed.origin.clone(), req.target.clone())
        } else {
            let connect = req.method == "CONNECT";
            let url = if connect {
                ensure!(
                    normalize_authority(&req.target, 0).is_some_and(|(_, p)| p == 443),
                    "HTTPS CONNECT required"
                );
                Url::parse(&format!("https://{}", req.target))?
            } else {
                Url::parse(&req.target)?
            };
            ensure!(
                matches!(url.scheme(), "https" | "http")
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.fragment().is_none(),
                "invalid destination"
            );
            let authority = &url[Position::BeforeHost..Position::AfterPort];
            let default = if url.scheme() == "https" { 443 } else { 80 };
            ensure!(
                normalize_authority(host, default) == normalize_authority(authority, default),
                "conflicting host"
            );
            let path = url[Position::BeforePath..].to_owned();
            ensure!(clean_path(&path), "invalid request target");
            (url, path)
        };
        let host = url
            .host_str()
            .context("missing destination")?
            .trim_matches(['[', ']']);
        ensure!(
            host_matches_allowlist(host, &self.allowed_hosts),
            "destination denied"
        );
        Ok((url, path))
    }

    async fn address(&self, url: &Url) -> Result<SocketAddr> {
        let host = url
            .host_str()
            .context("missing destination")?
            .trim_matches(['[', ']']);
        let port = url.port_or_known_default().context("missing port")?;
        let addrs: Vec<_> = tokio::net::lookup_host((host, port)).await?.collect();
        ensure!(
            !addrs.is_empty()
                && addrs.iter().all(|a| {
                    if self.test_loopback && a.ip().is_loopback() {
                        return true;
                    }
                    match a.ip() {
                        std::net::IpAddr::V4(ip) => {
                            !is_nonpublic_ipv4(&ip) && !(ip.octets()[0..3] == [192, 88, 99])
                        }
                        std::net::IpAddr::V6(ip) => {
                            ip.segments()[0] & 0xe000 == 0x2000
                                && !is_nonpublic_ipv6(&ip)
                                && ip.segments()[0] != 0x2002
                                && !(ip.segments()[0] == 0x2001 && ip.segments()[1] < 0x200)
                        }
                    }
                }),
            "non-public destination"
        );
        Ok(addrs[0])
    }

    async fn connect(
        &self,
        addr: SocketAddr,
        stop: &mut watch::Receiver<bool>,
    ) -> Result<TcpStream> {
        let Some(proxy) = &self.upstream_proxy else {
            return Ok(TcpStream::connect(addr).await?);
        };
        let mut peer = TcpStream::connect(proxy).await?;
        // Pin the resolved address even when the administrator selects an upstream proxy.
        peer.write_all(format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
            .await?;
        let mut reader = BufferedStream::new(peer);
        let HeadRead::Complete(head) = reader
            .read_head(MAX_PROXY_HEADER_BYTES, DEFAULT_PROXY_HEADER_TIMEOUT, stop)
            .await?
        else {
            bail!("upstream unavailable")
        };
        let res = parse_response_head(&head)?;
        ensure!(
            res.status == 200
                && reader.buf.is_empty()
                && validate_response_framing(&res)? == BodyFraming::None,
            "upstream refused"
        );
        Ok(reader.stream)
    }

    pub async fn serve(
        &self,
        client: tokio::net::UnixStream,
        mut stop: watch::Receiver<bool>,
    ) -> Result<()> {
        let mut revoked = stop.clone();
        tokio::select! {biased;
            _=wait_revoked(&mut revoked)=>Ok(()),
            result=self.requests(client,&mut stop)=>result,
        }
    }

    async fn requests(
        &self,
        client: tokio::net::UnixStream,
        stop: &mut watch::Receiver<bool>,
    ) -> Result<()> {
        let (rx, mut tx) = client.into_split();
        let mut reader = BufferedStream::new(rx);
        reader.allow_trailers = self.fixed.is_none();
        loop {
            let head = match reader
                .read_head(MAX_PROXY_HEADER_BYTES, DEFAULT_PROXY_HEADER_TIMEOUT, stop)
                .await?
            {
                HeadRead::Complete(h) => h,
                _ => return Ok(()),
            };
            let parsed = (|| {
                let req = parse_request_head(&head)?;
                let framing = validate_request_framing(&req)?;
                let (url, path) = self.route(&req)?;
                Ok::<_, anyhow::Error>((req, framing, url, path))
            })();
            let Ok((mut req, framing, url, path)) = parsed else {
                tx.write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await?;
                return Ok(());
            };
            let Ok(addr) = self.address(&url).await else {
                tx.write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await?;
                return Ok(());
            };
            let exchange = async {
                let tcp =
                    tokio::time::timeout(DEFAULT_PROXY_HEADER_TIMEOUT, self.connect(addr, stop))
                        .await??;
                if req.method == "CONNECT" {
                    tx.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await?;
                    let verified = tokio::time::timeout(
                        DEFAULT_PROXY_HEADER_TIMEOUT,
                        authorized_client_hello(&mut reader, url.host_str().unwrap(), stop),
                    )
                    .await;
                    if !matches!(verified, Ok(true)) {
                        return Ok(false);
                    }
                    let (r, mut w) = tcp.into_split();
                    w.write_all(&reader.buf).await?;
                    let upload = async {
                        tokio::io::copy(&mut reader.stream, &mut w).await?;
                        w.shutdown().await
                    };
                    let download = async {
                        let mut r = r;
                        tokio::io::copy(&mut r, &mut tx).await?;
                        tx.shutdown().await
                    };
                    tokio::try_join!(upload, download)?;
                    return Ok(false);
                }
                let mut peer: Box<dyn Duplex> = if url.scheme() == "https" {
                    static TLS: OnceLock<TlsConnector> = OnceLock::new();
                    let connector = TLS.get_or_init(|| {
                        let roots = rustls::RootCertStore::from_iter(
                            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
                        );
                        TlsConnector::from(Arc::new(
                            rustls::ClientConfig::builder()
                                .with_root_certificates(roots)
                                .with_no_client_auth(),
                        ))
                    });
                    #[cfg(feature = "physical-test")]
                    let connector = self
                        .fixed
                        .as_ref()
                        .and_then(|f| f.test_tls.as_ref())
                        .unwrap_or(connector);
                    let name = rustls::pki_types::ServerName::try_from(
                        url.host_str().unwrap().trim_matches(['[', ']']).to_string(),
                    )?;
                    Box::new(
                        tokio::time::timeout(
                            DEFAULT_PROXY_HEADER_TIMEOUT,
                            connector.connect(name, tcp),
                        )
                        .await??,
                    )
                } else {
                    Box::new(tcp)
                };
                let close = head_requests_close(&req.headers, req.version);
                let nominated = connection_tokens(&req.headers);
                req.target = path;
                req.headers.retain(|h| {
                    let name = h.name.to_ascii_lowercase();
                    !nominated.contains(&name)
                        && !matches!(
                            name.as_str(),
                            "host"
                                | "connection"
                                | "proxy-connection"
                                | "te"
                                | "trailer"
                                | "keep-alive"
                                | "upgrade"
                                | "proxy-authenticate"
                        )
                        && (self.fixed.is_none()
                            || matches!(
                                name.as_str(),
                                "accept"
                                    | "accept-encoding"
                                    | "accept-language"
                                    | "content-type"
                                    | "content-length"
                                    | "transfer-encoding"
                                    | "user-agent"
                                    | "anthropic-version"
                                    | "anthropic-beta"
                                    | "openai-beta"
                                    | "idempotency-key"
                            ))
                });
                req.headers.push(HeaderField {
                    name: "Host".into(),
                    value: url[Position::BeforeHost..Position::AfterPort].into(),
                });
                if let Some(fixed) = &self.fixed {
                    req.headers.push(HeaderField {
                        name: fixed.header.into(),
                        value: fixed.value.clone(),
                    });
                }
                peer.write_all(&rewrite_request_head(&req)).await?;
                if !forward_body(
                    framing,
                    &mut reader,
                    &mut peer,
                    stop,
                    DEFAULT_PROXY_HEADER_TIMEOUT,
                    &req.headers,
                )
                .await?
                {
                    return Ok(false);
                }
                let reusable = relay_response(
                    &mut BufferedStream::new(peer),
                    &mut tx,
                    self.fixed.is_some(),
                    &req.method,
                    stop,
                    DEFAULT_PROXY_HEADER_TIMEOUT,
                )
                .await?;
                Ok::<_, anyhow::Error>(reusable && !close)
            }
            .await;
            match exchange {
                Ok(true) => continue,
                Ok(false) => return Ok(()),
                Err(_) => {
                    tx.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?;
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    fn gateway(allowed: &[&str], test_loopback: bool) -> Gateway {
        Gateway {
            allowed_hosts: allowed.iter().map(|s| s.to_string()).collect(),
            upstream_proxy: None,
            fixed: None,
            test_loopback,
        }
    }
    #[test]
    fn origin_and_header_are_closed_sets() {
        for origin in [
            "http://public.example",
            "https://x.example/a/..",
            "https://user@x.example",
            "https://x.example?",
            "https://x.example#",
            "https://x.example\\bad",
            "https://x.example\r",
        ] {
            assert!(validate_injection(origin, &InjectionMode::Bearer, false).is_err());
        }
        for name in [
            "Host",
            "Connection",
            "Transfer-Encoding",
            "Content-Length",
            "X-Api-Key\n",
            "Authorization",
            "Forwarded",
        ] {
            assert!(validate_injection(
                "https://api.example",
                &InjectionMode::Header { name: name.into() },
                false
            )
            .is_err());
        }
        for origin in ["https://api.example", "https://api.example:8443/"] {
            assert!(validate_injection(origin, &InjectionMode::Bearer, false).is_ok());
        }
    }
    async fn exchange(gw: Gateway, request: &[u8]) -> String {
        let (mut client, endpoint) = tokio::net::UnixStream::pair().unwrap();
        let (_stop, rx) = watch::channel(false);
        let job = tokio::spawn(async move { gw.serve(endpoint, rx).await.unwrap() });
        client.write_all(request).await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        job.await.unwrap();
        response
    }
    #[tokio::test]
    async fn private_targets_and_unlisted_hosts_are_denied_before_connect() {
        for (target, host) in [
            ("http://127.0.0.1:1234/", "127.0.0.1:1234"),
            ("http://localhost/", "localhost"),
            ("http://[::1]/", "[::1]"),
            ("http://public.example/", "public.example"),
        ] {
            let req = format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n");
            assert!(exchange(
                gateway(&["localhost", "127.0.0.1", "::1"], false),
                req.as_bytes()
            )
            .await
            .starts_with("HTTP/1.1 403"));
        }
    }
    #[tokio::test]
    async fn upstream_failure_never_dials_origin() {
        let origin = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let failed = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let mut gw = gateway(&["127.0.0.1"], true);
        gw.upstream_proxy = Some(failed.local_addr().unwrap().to_string());
        drop(failed);
        let host = origin.local_addr().unwrap();
        let req = format!("GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\n\r\n");
        assert!(exchange(gw, req.as_bytes())
            .await
            .starts_with("HTTP/1.1 502"));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), origin.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn connect_only_passes_tls_for_the_authorized_hostname() {
        for name in [Some("localhost"), Some("elsewhere.example"), None] {
            let mut payload = Vec::new();
            if let Some(name) = name {
                let config = rustls::ClientConfig::builder()
                    .with_root_certificates(rustls::RootCertStore::empty())
                    .with_no_client_auth();
                let mut client =
                    rustls::ClientConnection::new(Arc::new(config), name.try_into().unwrap())
                        .unwrap();
                client.write_tls(&mut payload).unwrap();
            } else {
                payload.extend_from_slice(b"plain data");
            }
            let proxy = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let mut gw = gateway(&["localhost"], true);
            gw.upstream_proxy = Some(proxy.local_addr().unwrap().to_string());
            let observer = tokio::spawn(async move {
                let (peer, _) = proxy.accept().await.unwrap();
                let mut reader = tokio::io::BufReader::new(peer);
                let mut line = String::new();
                loop {
                    line.clear();
                    assert!(
                        tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line)
                            .await
                            .unwrap()
                            > 0
                    );
                    if line == "\r\n" {
                        break;
                    }
                }
                reader
                    .get_mut()
                    .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
                    .await
                    .unwrap();
                let mut received = Vec::new();
                reader.read_to_end(&mut received).await.unwrap();
                received
            });
            let mut request =
                b"CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n".to_vec();
            request.extend_from_slice(&payload);
            let response = exchange(gw, &request).await;
            assert!(response.starts_with("HTTP/1.1 200"));
            let received = observer.await.unwrap();
            if name == Some("localhost") {
                assert_eq!(received, payload);
            } else {
                assert!(received.is_empty(), "unauthorized data reached upstream");
            }
        }
    }
    #[tokio::test]
    async fn keep_alive_reauthorizes_each_request() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut head = [0; 1024];
            let n = s.read(&mut head).await.unwrap();
            assert!(head[..n].starts_with(b"GET /ok HTTP/1.1"));
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });
        let req=format!("GET http://{addr}/ok HTTP/1.1\r\nHost: {addr}\r\n\r\nGET http://other.invalid/ HTTP/1.1\r\nHost: other.invalid\r\n\r\n");
        let resp = exchange(gateway(&["127.0.0.1"], true), req.as_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 200") && resp.contains("okHTTP/1.1 403"));
        origin.await.unwrap();
    }
}
