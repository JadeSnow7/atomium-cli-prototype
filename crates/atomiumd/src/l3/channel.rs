//! Each helper has one frame reader. All writers serialize entire frames on the same mutex.
use super::SandboxInstance;
use crate::DaemonState;
use anyhow::{bail, ensure, Context, Result};
use atomium_vm_proto::{
    rights::{receive, send_guarded, send_until},
    HelperToHost, HostToHelper, Purpose,
};
use std::{
    collections::HashSet,
    net::Shutdown,
    os::{fd::OwnedFd, unix::net::UnixStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
    time::{Duration, Instant},
};

type Reply = (HelperToHost, Option<OwnedFd>);
const INBOUND: u64 = 1 << 63;

struct Writer {
    stopping: AtomicBool,
    socket: Mutex<UnixStream>,
    generation: u64,
    releases: Mutex<HashSet<u64>>,
}
impl Writer {
    fn release(&self, id: u64) -> Result<()> {
        let mut socket = self.socket.lock().unwrap();
        if self.stopping.load(Ordering::Acquire) {
            return Ok(());
        }
        ensure!(
            self.releases.lock().unwrap().insert(id),
            "duplicate release"
        );
        send_until(
            &mut socket,
            self.generation,
            &HostToHelper::Release { conn_id: id },
            None,
            Instant::now() + Duration::from_secs(1),
        )?;
        Ok(())
    }
}

pub(super) struct Channel {
    writer: Arc<Writer>,
    expected: Arc<Mutex<Option<HelperToHost>>>,
    replies: mpsc::Receiver<Reply>,
    stopped: mpsc::Receiver<()>,
    // Shutdown must interrupt the reader even when another writer is blocked.
    shutdown: UnixStream,
}

impl Channel {
    pub fn new(
        wire: UnixStream,
        vm: Arc<SandboxInstance>,
        state: Arc<DaemonState>,
    ) -> std::io::Result<Self> {
        let generation = vm.generation;
        let writer = Arc::new(Writer {
            stopping: AtomicBool::new(false),
            socket: Mutex::new(wire.try_clone()?),
            generation,
            releases: Default::default(),
        });
        let shutdown = wire.try_clone()?;
        let expected = Arc::new(Mutex::new(None));
        let (tx, replies) = mpsc::sync_channel(1);
        let (stop_tx, stopped) = mpsc::channel();
        let reader_writer = writer.clone();
        let reader_expected = expected.clone();
        let runtime = tokio::runtime::Handle::current();
        std::thread::spawn(move || {
            let mut wire = wire;
            let mut last = INBOUND - 1;
            let mut active_inbound = 0;
            let mut run = || -> Result<()> {
                loop {
                    let (msg, fd) = receive::<HelperToHost>(&mut wire, generation)?;
                    match msg {
                        HelperToHost::Connected { conn_id, purpose } if conn_id >= INBOUND => {
                            ensure!(
                                conn_id > last
                                    && matches!(purpose, Purpose::Portal | Purpose::Gateway),
                                "invalid inbound identity"
                            );
                            last = conn_id;
                            ensure!(active_inbound < 32, "inbound connection limit");
                            active_inbound += 1;
                            dispatch_inbound(
                                &runtime,
                                &vm,
                                &state,
                                &reader_writer,
                                conn_id,
                                purpose,
                                UnixStream::from(fd.context("missing connection")?),
                            )?;
                        }
                        HelperToHost::Released { conn_id } if conn_id >= INBOUND => {
                            ensure!(
                                reader_writer.releases.lock().unwrap().remove(&conn_id),
                                "unexpected release"
                            );
                            active_inbound -= 1;
                        }
                        HelperToHost::Stopped => {
                            ensure!(
                                reader_writer.stopping.load(Ordering::Acquire),
                                "unsolicited stop"
                            );
                            stop_tx.send(())?;
                            return Ok(());
                        }
                        reply => {
                            let expected = reader_expected
                                .lock()
                                .unwrap()
                                .take()
                                .context("unsolicited helper reply")?;
                            ensure!(
                                reply == expected || reply == HelperToHost::Rejected,
                                "mismatched helper reply"
                            );
                            ensure!(tx.try_send((reply, fd)).is_ok(), "unclaimed helper reply");
                        }
                    }
                }
            };
            if run().is_err() {
                vm.disable_services();
                vm.close_streams();
            }
            let _ = wire.shutdown(Shutdown::Both);
        });
        Ok(Self {
            writer,
            expected,
            replies,
            stopped,
            shutdown,
        })
    }

    pub fn request(
        &self,
        vm: &SandboxInstance,
        state: &DaemonState,
        m: HostToHelper,
        end: Instant,
    ) -> Result<Reply> {
        let expected = match &m {
            HostToHelper::Boot { .. } => HelperToHost::Started,
            HostToHelper::InspectPolicy => HelperToHost::PolicyVerified,
            HostToHelper::Open { conn_id, purpose } => HelperToHost::Connected {
                conn_id: *conn_id,
                purpose: *purpose,
            },
            HostToHelper::Release { conn_id } => HelperToHost::Released { conn_id: *conn_id },
            HostToHelper::Stop => bail!("stop has a dedicated completion"),
        };
        ensure!(
            self.expected.lock().unwrap().replace(expected).is_none(),
            "helper request outstanding"
        );
        send_guarded(
            &mut self.writer.socket.lock().unwrap(),
            vm.generation,
            &m,
            None,
            end,
            || vm.permit(state),
        )?;
        loop {
            ensure!(
                !vm.revoked() && Instant::now() < end,
                "helper request interrupted"
            );
            match self.replies.recv_timeout(Duration::from_millis(10)) {
                Ok(reply) => return Ok(reply),
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(_) => bail!("helper channel closed"),
            }
        }
    }

    pub fn stop(&self, end: Instant) -> bool {
        self.writer.stopping.store(true, Ordering::Release);
        let sent = send_until(
            &mut self.writer.socket.lock().unwrap(),
            self.writer.generation,
            &HostToHelper::Stop,
            None,
            end,
        );
        let stopped = sent.is_ok()
            && self
                .stopped
                .recv_timeout(end.saturating_duration_since(Instant::now()))
                .is_ok();
        let _ = self.shutdown.shutdown(Shutdown::Both);
        stopped
    }
}
impl Drop for Channel {
    fn drop(&mut self) {
        let _ = self.shutdown.shutdown(Shutdown::Both);
    }
}

fn dispatch_inbound(
    runtime: &tokio::runtime::Handle,
    vm: &Arc<SandboxInstance>,
    state: &Arc<DaemonState>,
    writer: &Arc<Writer>,
    id: u64,
    purpose: Purpose,
    stream: UnixStream,
) -> Result<()> {
    let services = vm.services.lock().unwrap().clone();
    if let Some(services) =
        services.filter(|_| !state.panic_latched.load(Ordering::SeqCst) && !vm.revoked())
    {
        stream.set_nonblocking(true)?;
        if vm.track(id, purpose, &stream).is_ok() {
            let vm = vm.clone();
            let state = state.clone();
            let writer = writer.clone();
            let mut stop = vm.service_stop.subscribe();
            runtime.spawn(async move {
                if let Ok(stream) = tokio::net::UnixStream::from_std(stream) {
                    if !*stop.borrow() {
                        match purpose {
                            Purpose::Portal => {
                                tokio::select! {
                                    biased;
                                    _ = stop.changed() => (),
                                    _ = crate::transport::handle_portal_connection(stream, services.session.clone(), state) => (),
                                }
                            }
                            Purpose::Gateway => {
                                let _ = services.gateway.serve(stream, stop).await;
                            }
                            _ => unreachable!(),
                        }
                    }
                }
                vm.untrack(id);
                tokio::task::spawn_blocking(move || {
                    if writer.release(id).is_err() {
                        let _ = writer.socket.lock().unwrap().shutdown(Shutdown::Both);
                    }
                });
            });
            return Ok(());
        }
    }
    let _ = stream.shutdown(Shutdown::Both);
    drop(stream);
    writer.release(id)
}
