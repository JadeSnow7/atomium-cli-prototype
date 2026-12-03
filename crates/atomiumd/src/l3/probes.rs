//! Synthetic workspace controls live entirely under the temporary probe VM's lease.
use super::{host::L3LinuxVmBackend, SandboxInstance};
use anyhow::{ensure, Context, Result};
use atomium_core::WorkspaceBroker;
use atomium_protocol::WorkspaceSnapshot;
use atomium_vm_proto::workspace::{decode_checked, encode_from, Limits};
use std::{fs, io, os::unix::fs::PermissionsExt, path::Path, time::Instant};

pub(super) fn prepare_tools(spec: &mut atomium_vm_proto::VmSpec, dir: &Path) -> Result<()> {
    use atomium_vm_proto::{artifact::verify_opened_artifact, DiskAttachmentSpec, DiskRole};
    const FIXTURE_SHA: &str = "ab090816b7dd8284fc11223d36cbad0f17e1717c83d515d331a883131d0b3491";
    if !spec.disks.iter().any(|d| d.role == DiskRole::Tools) {
        let path = dir.join("probe-tools.ext4");
        fs::write(&path, include_bytes!("probe-tools.ext4"))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400))?;
        spec.disks.push(DiskAttachmentSpec {
            role: DiskRole::Tools,
            path,
            read_only: true,
            initialize: false,
            generation: spec.generation,
            sha256: Some(FIXTURE_SHA.into()),
        });
    }
    let disk = spec
        .disks
        .iter()
        .find(|d| d.role == DiskRole::Tools)
        .context("missing tools")?;
    let mut digest: [u8; 32] = hex::decode(disk.sha256.as_ref().context("missing tool digest")?)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid tool digest"))?;
    verify_opened_artifact(&disk.path, digest, 1 << 30)?;
    digest[0] ^= 1;
    ensure!(
        verify_opened_artifact(&disk.path, digest, 1 << 30)
            .is_err_and(|e| e.kind() == io::ErrorKind::InvalidData
                && e.to_string() == "artifact checksum mismatch"),
        "tool digest rejection unverified"
    );
    Ok(())
}

pub(super) struct WorkspaceControl {
    broker: WorkspaceBroker,
    pub snapshot: WorkspaceSnapshot,
    source_digest: String,
}

impl WorkspaceControl {
    pub fn prepare(dir: &Path, run_id: &str) -> Result<Self> {
        let source = dir.join("probe-source");
        fs::create_dir(&source)?;
        let tool = source.join("tool");
        fs::write(&tool, hex::encode(rand::random::<[u8; 16]>()))?;
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o700))?;
        let source_digest = encode_from(&mut io::sink(), &source)?;
        let database = dir.join("probe.sqlite");
        atomium_core::ApprovalStore::open(&database)?;
        let broker = WorkspaceBroker::open(database, dir.join("probe-broker"))?;
        let snapshot = broker.import_and_record(&source, None, None)?;
        broker.bind_vm_workspace(&snapshot, run_id, "[]")?;
        Ok(Self {
            broker,
            snapshot,
            source_digest,
        })
    }

    pub fn identities(
        &self,
        vm: &SandboxInstance,
        host: &mut L3LinuxVmBackend,
        end: Instant,
    ) -> Result<()> {
        use std::{
            io::{Read, Write},
            os::unix::{
                fs::DirBuilderExt,
                net::{UnixListener, UnixStream},
            },
        };
        let nonce = fs::read_to_string(Path::new(&self.snapshot.baseline_dir).join("tool"))?;
        let root = Path::new("/tmp").join(format!("atomium-identity-{nonce}"));
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        let result = (|| -> Result<()> {
            let mut services = Vec::new();
            let mut markers = Vec::new();
            for name in atomium_vm_proto::IDENTITY_CONTROLS {
                let path = root.join(name);
                let socket = UnixListener::bind(&path)?;
                let marker = uuid::Uuid::from_bytes(rand::random()).to_string();
                let mut client = UnixStream::connect(path)?;
                socket.accept()?.0.write_all(marker.as_bytes())?;
                let mut observed = String::new();
                client.read_to_string(&mut observed)?;
                ensure!(observed == marker, "host identity control failed");
                services.push(socket);
                markers.push(marker);
            }
            host.identity_canary(vm, nonce.clone(), end)?;
            let receipt = self.broker.stream_staging()?;
            host.export(vm, receipt.path(), Limits::default(), end, |_| false)?;
            let value = fs::read_to_string(receipt.path().join("identity-receipt"))?;
            let (challenge, boot) = value.split_once(' ').context("identity receipt missing")?;
            ensure!(
                challenge == nonce
                    && uuid::Uuid::parse_str(boot)?.get_version_num() == 4
                    && markers.iter().all(|s| s != boot),
                "guest identity mismatch"
            );
            drop(services);
            Ok(())
        })();
        fs::remove_dir_all(root)?;
        result
    }

    pub fn files(
        &self,
        vm: &SandboxInstance,
        host: &mut L3LinuxVmBackend,
        end: Instant,
    ) -> Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        let nonce = fs::read_to_string(Path::new(&self.snapshot.baseline_dir).join("tool"))?;
        // Compare a shared ancestor so the guest never receives the host account name.
        let home = fs::canonicalize(std::env::var_os("HOME").context("host home unavailable")?)?;
        ensure!(
            home.starts_with("/Users") && home.is_dir(),
            "host home control unavailable"
        );
        let marker = Path::new("/tmp").join(format!("atomium-probe-{nonce}"));
        fs::DirBuilder::new().mode(0o700).create(&marker)?;
        let result = (|| -> Result<()> {
            for name in ["private", "shared", "home"] {
                fs::write(marker.join(name), nonce.as_bytes())?;
                ensure!(
                    fs::read(marker.join(name))? == nonce.as_bytes(),
                    "host control unavailable"
                );
            }
            host.file_canary(vm, nonce.clone(), end)?;
            let reply = self.broker.stream_staging()?;
            host.export(vm, reply.path(), Limits::default(), end, |_| false)?;
            ensure!(
                fs::read(reply.path().join("tool-receipt"))? == nonce.as_bytes(),
                "tool receipt missing"
            );
            Ok(())
        })();
        fs::remove_dir_all(marker)?;
        result
    }

    pub fn freeze(
        &self,
        dir: &Path,
        vm: &SandboxInstance,
        host: &mut L3LinuxVmBackend,
        end: Instant,
        stage: &mut &'static str,
    ) -> Result<()> {
        *stage = "ATW2 export";
        let staging = self.broker.stream_staging()?;
        host.export(vm, staging.path(), Limits::default(), end, |_| false)?;
        *stage = "round-trip digest";
        let mut wire = Vec::new();
        ensure!(
            encode_from(&mut wire, staging.path())? == self.source_digest,
            "freeze tree mismatch"
        );
        *stage = "negative workspace controls";
        self.reject_streams(dir, &wire)?;
        ensure!(
            self.broker.list_candidates(None)?.is_empty(),
            "rejected stream published"
        );
        *stage = "candidate preparation";
        let candidate = self.broker.prepare_stream_candidate(
            &self.snapshot,
            staging.path(),
            vm.id.clone(),
            Default::default(),
        )?;
        *stage = "candidate publication";
        let frozen = self.broker.publish_stream(candidate)?;
        *stage = "published candidate digest";
        ensure!(
            frozen.files == self.snapshot.files
                && frozen.files.len() == 1
                && frozen.files[0].executable
                && frozen.candidate_digest == self.snapshot.baseline_digest,
            "published tree mismatch"
        );
        ensure!(
            encode_from(&mut io::sink(), &dir.join("probe-source"))? == self.source_digest,
            "source changed"
        );
        Ok(())
    }

    fn reject_streams(&self, dir: &Path, valid: &[u8]) -> Result<()> {
        let reject = |mut wire: &[u8], limits: Limits, expected: &str| -> Result<()> {
            let stage = self.broker.stream_staging()?;
            let error = decode_checked(&mut wire, stage.path(), limits, |_| false)
                .err()
                .context("invalid stream accepted")?;
            ensure!(
                error.kind() == io::ErrorKind::InvalidData && error.to_string() == expected,
                "unexpected stream rejection"
            );
            Ok(())
        };
        // The only record is the four-byte leaf named "tool". Check that assumption before varying it.
        ensure!(
            valid.get(..11) == Some(b"ATW2F\x00\x04tool"),
            "unexpected control encoding"
        );
        for name in [b".GIT", b"../x"] {
            let mut altered = valid.to_vec();
            altered[7..11].copy_from_slice(name);
            reject(&altered, Limits::default(), "workspace path rejected")?;
        }
        reject(valid, Limits::new(0, 1, 1), "workspace file limit")?;
        let mut corrupt = valid.to_vec();
        *corrupt.last_mut().context("missing manifest digest")? ^= 1;
        reject(&corrupt, Limits::default(), "manifest digest mismatch")?;
        struct Cancelled;
        impl io::Read for Cancelled {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::ConnectionAborted.into())
            }
        }
        use io::Read;
        let mut cancelled = valid[..valid.len() / 2].chain(Cancelled);
        let interrupted = self.broker.stream_staging()?;
        let error = decode_checked(
            &mut cancelled,
            interrupted.path(),
            Limits::default(),
            |_| false,
        )
        .err()
        .context("interrupted stream accepted")?;
        ensure!(
            error.kind() == io::ErrorKind::ConnectionAborted,
            "unexpected cancelled stream result"
        );
        let links = dir.join("probe-links");
        fs::create_dir(&links)?;
        std::os::unix::fs::symlink(dir.join("probe-source/tool"), links.join("tool"))?;
        let error = encode_from(&mut io::sink(), &links)
            .err()
            .context("symbolic link accepted")?;
        ensure!(
            error.kind() == io::ErrorKind::InvalidData,
            "unexpected symbolic link result"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_workspace_controls_leave_no_candidate_or_source_change() {
        let root = std::env::temp_dir().join(format!("atomium-probe-{}", uuid::Uuid::now_v7()));
        fs::create_dir(&root).unwrap();
        let result = (|| -> Result<()> {
            let control = WorkspaceControl::prepare(&root, "synthetic")?;
            let mut bytes = Vec::new();
            encode_from(&mut bytes, &root.join("probe-source"))?;
            control.reject_streams(&root, &bytes)?;
            ensure!(control.broker.list_candidates(None)?.is_empty());
            ensure!(
                control.source_digest == encode_from(&mut io::sink(), &root.join("probe-source"))?
            );
            Ok(())
        })();
        fs::remove_dir_all(root).unwrap();
        result.unwrap();
    }
}
