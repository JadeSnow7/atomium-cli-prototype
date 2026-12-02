//! Service probes bind synthetic endpoints inside a fresh daemon state. No system opener is installed.
use super::*;
use atomium_gateway::egress::l3::LocalProbeOrigin;
use atomium_vm_proto::{CanaryKind, GuestToHost, HostToGuest};
use std::{
    io::{BufRead, BufReader, Read},
    path::PathBuf,
};

pub(super) struct Control {
    pub state: Arc<DaemonState>,
    root: PathBuf,
    session: String,
    pub(super) origin: Arc<LocalProbeOrigin>,
    credential: String,
    privacy: Option<probe_credentials::Control>,
}

impl Control {
    pub fn new(
        dir: &Path,
        config: &L3VmConfig,
        vm: &Arc<SandboxInstance>,
        credentials_probe: bool,
    ) -> Result<Self> {
        let mut state =
            DaemonState::open_probe(&dir.join("probe-state"))?.with_l3_linux_vm(config.clone());
        let session = hex::encode(rand::random::<[u8; 16]>());
        let privacy = if credentials_probe {
            Some(probe_credentials::Control::new(&mut state, vm, &session)?)
        } else {
            None
        };
        Self::shared(dir, Arc::new(state), vm, session, privacy)
    }

    pub(super) fn shared(
        dir: &Path,
        state: Arc<DaemonState>,
        vm: &Arc<SandboxInstance>,
        session: String,
        privacy: Option<probe_credentials::Control>,
    ) -> Result<Self> {
        let root = Path::new("/tmp").join(format!("atomium-portal-{session}"));
        let credential = hex::encode(rand::random::<[u8; 24]>());
        let origin = Arc::new(LocalProbeOrigin::bind(credential.as_bytes())?);
        let profile: atomium_protocol::IdentityProfile = serde_json::from_value(
            serde_json::json!({
                "id":"probe", "display_name":"Probe", "agent_kind":"probe", "state":"active",
                "credential":{"kind":"api_key","vault_secret_id":"unused","model_alias":"probe","max_concurrent_runs":1},
                "egress":{"upstream_proxy_id":null,"fail_closed":true},"locale_policy":{"timezone":null,"lang":null}
            }),
        )?;
        let mut redactor = privacy.as_ref().map(|p| p.redactor()).unwrap_or_default();
        redactor.add_secret_bytes(credential.as_bytes());
        let credentials = crate::portal::PortalCredentials {
            redactor: Arc::new(Mutex::new(crate::redact::RunLogRedactor::new(
                redactor, false,
            ))),
            home: dir.to_owned(),
            projection: None,
        };
        ensure!(
            tokio::runtime::Handle::current().block_on(crate::portal::publish(
                &state,
                &vm.id,
                &session,
                None,
                crate::portal::Endpoint::Vm(vm.clone()),
                credentials,
                &profile
            )),
            "probe portal unavailable"
        );
        vm.admit(|| {
            *vm.services.lock().unwrap() = Some(Arc::new(Services {
                session: session.clone(),
                gateway: origin.gateway(),
            }))
        })?;
        Ok(Self {
            state,
            root,
            session,
            origin,
            credential,
            privacy,
        })
    }

    pub fn check(
        &self,
        vm: &Arc<SandboxInstance>,
        host: &mut L3LinuxVmBackend,
        kind: ProbeKind,
    ) -> Result<()> {
        let end = Instant::now() + Duration::from_secs(8);
        match kind {
            ProbeKind::Network | ProbeKind::Credentials | ProbeKind::Gateway => {
                let origin = self.origin.clone();
                let nonce = self.session.clone();
                let credential = self.credential.clone();
                let server = tokio::spawn(async move {
                    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
                    let stream = origin.accept().await?;
                    let mut socket = tokio::io::BufReader::new(stream);
                    let mut line = String::new();
                    socket.read_line(&mut line).await?;
                    ensure!(
                        line == format!("GET /{nonce} HTTP/1.1\r\n"),
                        "gateway control mismatch"
                    );
                    let mut authenticated = false;
                    for _ in 0..64 {
                        line.clear();
                        ensure!(socket.read_line(&mut line).await? > 0, "missing headers");
                        if line == "\r\n" {
                            break;
                        }
                        authenticated |= line == format!("Authorization: Bearer {credential}\r\n");
                    }
                    ensure!(authenticated, "missing fixed-origin credential");
                    socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: 32\r\nConnection: close\r\n\r\n{nonce}").as_bytes()).await?;
                    Ok::<(), anyhow::Error>(())
                });
                let reply = host.guest(
                    vm,
                    HostToGuest::Canary {
                        kind: CanaryKind::Network,
                        nonce: self.session.clone(),
                    },
                    end,
                );
                let observed = tokio::runtime::Handle::current().block_on(async {
                    let mut server = server;
                    let result = tokio::time::timeout_at(end.into(), &mut server).await;
                    server.abort();
                    result
                });
                observed???;
                ensure!(
                    reply? == GuestToHost::Ok,
                    "guest network boundary unverified"
                );
                if kind == ProbeKind::Gateway {
                    self.gateway_controls(vm, host)?;
                }
                if let Some(privacy) = &self.privacy {
                    privacy.check(&self.state, vm, host, &self.session, &self.credential)?;
                }
            }
            ProbeKind::Portal => {
                fs::DirBuilder::new().mode(0o700).create(&self.root)?;
                let path = self.root.join("control.sock");
                let result = (|| -> Result<()> {
                    let listener = crate::bind_socket(&path)?;
                    let state = self.state.clone();
                    let serve =
                        tokio::spawn(async move { crate::serve_listener(listener, state).await });
                    let result = (|| -> Result<()> {
                        let mut sock = UnixStream::connect(path)?;
                        sock.set_read_timeout(Some(Duration::from_secs(4)))?;
                        writeln!(
                            sock,
                            "{}",
                            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"daemon.capabilities","params":{}})
                        )?;
                        let mut reply = String::new();
                        BufReader::new(sock).take(65536).read_line(&mut reply)?;
                        let val: serde_json::Value = serde_json::from_str(&reply)?;
                        ensure!(
                            val["id"] == 1 && val["result"]["backend"]["backend"] == "l3-linux-vm",
                            "host control unavailable"
                        );
                        ensure!(
                            host.guest(
                                vm,
                                HostToGuest::Canary {
                                    kind: CanaryKind::Portal,
                                    nonce: self.session.clone()
                                },
                                end
                            )? == GuestToHost::Ok,
                            "guest portal boundary unverified"
                        );
                        Ok(())
                    })();
                    serve.abort();
                    result
                })();
                fs::remove_dir_all(&self.root)?;
                result?;
            }
            _ => unreachable!(),
        }
        Ok(())
    }
}

impl Control {
    fn gateway_controls(
        &self,
        vm: &Arc<SandboxInstance>,
        host: &mut L3LinuxVmBackend,
    ) -> Result<()> {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
        let check = |host: &mut L3LinuxVmBackend,
                     kind,
                     mut observer: tokio::task::JoinHandle<Result<()>>|
         -> Result<()> {
            let end = Instant::now() + Duration::from_secs(5);
            let receipt = host.guest(
                vm,
                HostToGuest::Canary {
                    kind,
                    nonce: self.session.clone(),
                },
                end,
            );
            let server = tokio::runtime::Handle::current()
                .block_on(tokio::time::timeout_at(end.into(), &mut observer));
            observer.abort();
            server???;
            ensure!(receipt? == GuestToHost::Ok, "gateway denial unverified");
            Ok(())
        };
        let origin = self.origin.clone();
        check(
            host,
            CanaryKind::GatewayPolicy,
            tokio::spawn(async move {
                let mut socket = tokio::io::BufReader::new(origin.accept().await?);
                let mut line = String::new();
                socket.read_line(&mut line).await?;
                ensure!(
                    line == "GET /redirect HTTP/1.1\r\n",
                    "unexpected upstream request"
                );
                for _ in 0..64 {
                    line.clear();
                    ensure!(
                        socket.read_line(&mut line).await? > 0
                            && !line.contains("unapproved.invalid"),
                        "guest authority reached origin"
                    );
                    if line == "\r\n" {
                        break;
                    }
                }
                ensure!(line == "\r\n", "invalid probe headers");
                socket.write_all(b"HTTP/1.1 302 Found\r\nLocation: https://unapproved.invalid/\r\nContent-Length: 0\r\n\r\n").await?;
                socket.shutdown().await?;
                origin.verify_idle().await
            }),
        )?;
        let proxy = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        proxy.set_nonblocking(true)?;
        let proxy = tokio::net::TcpListener::from_std(proxy)?;
        let mut gateway = self.origin.gateway();
        gateway.upstream_proxy = Some(proxy.local_addr()?.to_string());
        vm.admit(|| {
            *vm.services.lock().unwrap() = Some(Arc::new(Services {
                session: self.session.clone(),
                gateway,
            }))
        })?;
        let origin = self.origin.clone();
        check(
            host,
            CanaryKind::GatewayProxyFailure,
            tokio::spawn(async move {
                let (socket, _) = proxy.accept().await?;
                let mut socket = tokio::io::BufReader::new(socket);
                let mut line = String::new();
                socket.read_line(&mut line).await?;
                ensure!(
                    line.starts_with("CONNECT 127.0.0.1:"),
                    "wrong upstream peer"
                );
                socket.write_all(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?;
                origin.verify_idle().await
            }),
        )?;
        vm.admit(|| {
            *vm.services.lock().unwrap() = Some(Arc::new(Services {
                session: self.session.clone(),
                gateway: self.origin.gateway(),
            }))
        })?;
        let origin = self.origin.clone();
        let isolated_vm = vm.clone();
        check(
            host,
            CanaryKind::GatewayRevoke,
            tokio::spawn(async move {
                let mut socket = tokio::io::BufReader::new(origin.accept().await?);
                let mut line = String::new();
                socket.read_line(&mut line).await?;
                ensure!(line == "GET /hold HTTP/1.1\r\n", "active stream missing");
                for _ in 0..64 {
                    line.clear();
                    ensure!(socket.read_line(&mut line).await? > 0, "incomplete request");
                    if line == "\r\n" {
                        break;
                    }
                }
                ensure!(line == "\r\n", "incomplete probe headers");
                isolated_vm.disable_services();
                let observed = socket.read(&mut [0]).await;
                ensure!(
                    matches!(observed, Ok(0))
                        || observed.is_err_and(|e| matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::UnexpectedEof
                        )),
                    "revoked upstream survived"
                );
                Ok(())
            }),
        )?;
        Ok(())
    }
}
