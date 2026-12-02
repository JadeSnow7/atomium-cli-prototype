//! The opener supplied to this private state only recognizes a fixed synthetic URL.
use super::*;
use std::sync::atomic::AtomicUsize;

struct MockOpener(AtomicUsize);
impl crate::portal::Opener for MockOpener {
    fn spawn(
        &self,
        command: crate::portal::OpenerCommand,
    ) -> std::io::Result<tokio::process::Child> {
        if command.args != ["-u", "https://example.com/device"] {
            return Err(std::io::Error::other("mock opener rejected command"));
        }
        self.0.fetch_add(1, Ordering::SeqCst);
        tokio::process::Command::new("/usr/bin/true")
            .env_clear()
            .kill_on_drop(true)
            .spawn()
    }
}

pub(super) struct Control {
    opener: Arc<MockOpener>,
    marker: String,
}

impl Control {
    pub fn new(state: &mut DaemonState, vm: &SandboxInstance, session: &str) -> Result<Self> {
        let marker = format!("marker-{session}-end");
        state.vault.write_blob("probe", marker.as_bytes())?;
        let opener = Arc::new(MockOpener(AtomicUsize::new(0)));
        state.portals.opener = Some(opener.clone());
        register_run(state, vm, session)?;
        Ok(Self { opener, marker })
    }

    pub fn redactor(&self) -> crate::redact::SecretRedactor {
        crate::redact::SecretRedactor::from_secret_bytes(self.marker.as_bytes())
    }

    pub fn check(
        &self,
        state: &Arc<DaemonState>,
        vm: &SandboxInstance,
        host: &mut L3LinuxVmBackend,
        session: &str,
        credential: &str,
    ) -> Result<()> {
        use atomium_vm_proto::{CanaryKind, GuestToHost, HostToGuest};
        let db = state
            .runs_dir
            .parent()
            .context("missing probe root")?
            .join("state.sqlite");
        let wal = atomium_core::sqlite_security::SecureSqliteConnection::open(&db)?;
        wal.execute_batch("BEGIN; SELECT * FROM task_events;")?;
        let mut live = state.subscribe_live_events();
        let grant = serde_json::from_value(
            serde_json::json!({"session_id":session,"portal":"url.open","mode":"allow",
            "scope":{"portal":"url.open","host":"example.com","path_prefix":"/device","query":{"allowed_keys":[],"pinned":[]}},
            "uses_left":1,"expires_at_ms":now_ms()+30000}),
        )?;
        tokio::runtime::Handle::current()
            .block_on(crate::portal::create(state, grant))
            .map_err(|_| anyhow::anyhow!("probe grant refused"))?;
        ensure!(
            host.guest(
                vm,
                HostToGuest::Canary {
                    kind: CanaryKind::Credentials,
                    nonce: session.into()
                },
                Instant::now() + Duration::from_secs(8)
            )? == GuestToHost::Ok,
            "guest credential controls failed"
        );
        ensure!(
            self.opener.0.load(Ordering::SeqCst) == 1
                && state.vault.read_blob("probe")? == self.marker.as_bytes(),
            "unexpected opener or vault activity"
        );
        let mut delivered = Vec::new();
        loop {
            match live.try_recv() {
                Ok(event) => delivered.push(event),
                Err(tokio::sync::broadcast::error::TryRecvError::Empty) => break,
                Err(_) => anyhow::bail!("incomplete live audit"),
            }
        }
        let persisted = state.leases.query_events_after(0)?;
        ensure!(
            !delivered.is_empty() && !persisted.is_empty(),
            "missing audit controls"
        );
        let encoded = format!("%6D{}", &self.marker[1..]);
        let forbidden = [
            self.marker.as_bytes(),
            encoded.as_bytes(),
            credential.as_bytes(),
        ];
        let clean = |bytes: &[u8]| {
            forbidden
                .iter()
                .all(|s| !bytes.windows(s.len()).any(|w| w == *s))
        };
        for output in [
            serde_json::to_vec(&delivered)?,
            serde_json::to_vec(&persisted)?,
            serde_json::to_vec(&state.runs.list()?)?,
            fs::read(&db)?,
            fs::read(db.with_extension("sqlite-wal"))?,
        ] {
            ensure!(
                !output.is_empty() && clean(&output),
                "private output failed credential scan"
            );
        }
        Ok(())
    }
}

pub(super) fn register_run(state: &DaemonState, vm: &SandboxInstance, session: &str) -> Result<()> {
    let at = now_ms();
    state.runs.upsert(&RunRecord {
        run_id: vm.id.clone(),
        session_id: Some(session.into()),
        profile_id: "probe".into(),
        agent_kind: "probe".into(),
        program: "canary".into(),
        args: vec![],
        status: TaskStatus::Running,
        exit_code: None,
        proxy_port: None,
        cleanup_verified: false,
        token_refreshed: false,
        snapshot_version: None,
        reason: None,
        created_at_ms: at,
        updated_at_ms: at,
    })?;
    Ok(())
}
