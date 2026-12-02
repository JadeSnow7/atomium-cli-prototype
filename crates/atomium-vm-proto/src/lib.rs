//! Private daemon/helper/guest protocol. No type in this crate is a public RPC.
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    io::{self, Read, Write},
    path::PathBuf,
};

pub mod artifact;
pub mod rights;
pub mod timed_socket;
pub mod workspace;
pub mod workspace_names;

pub const VERSION: u32 = 1;
pub const IDENTITY_CONTROLS: [&str; 7] = [
    "clipboard",
    "keychain",
    "hostname",
    "serial",
    "uuid",
    "computer-name",
    "username",
];
pub const MAX_PROJECTION_BYTES: usize = 256 * 1024;
pub const MAX_FRAME: usize = 64 * 1024;

pub(crate) fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VmMode {
    Run,
    ReadOnlyExtract,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum DiskRole {
    Workspace,
    Rootfs,
    Tools,
    Overlay,
    Home,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageSpec {
    pub path: PathBuf,
    pub sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskAttachmentSpec {
    pub role: DiskRole,
    pub path: PathBuf,
    pub read_only: bool,
    pub generation: u64,
    pub initialize: bool,
    pub sha256: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmSpec {
    pub mode: VmMode,
    pub generation: u64,
    pub kernel: ImageSpec,
    pub initrd: ImageSpec,
    pub disks: Vec<DiskAttachmentSpec>,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    Control,
    Storage,
    Gateway,
    Portal,
}
impl Purpose {
    pub const fn port(self) -> u32 {
        match self {
            Self::Control => 7001,
            Self::Gateway => 7002,
            Self::Portal => 7003,
            Self::Storage => 7004,
        }
    }
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostToHelper {
    Boot { spec: VmSpec },
    InspectPolicy,
    Open { conn_id: u64, purpose: Purpose },
    Release { conn_id: u64 },
    Stop,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HelperToHost {
    Started,
    PolicyVerified,
    Connected { conn_id: u64, purpose: Purpose },
    Released { conn_id: u64 },
    Rejected,
    Stopped,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CanaryKind {
    Files,
    Identity,
    Network,
    Portal,
    PairRead,
    PairExhaust,
    GatewayPolicy,
    GatewayProxyFailure,
    GatewayRevoke,
    ProcessTree,
    Credentials,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostToGuest {
    Ping,
    SyncClock {
        unix_seconds: i64,
    },
    MountWorkspace {
        disk_generation: u64,
        initialize: bool,
    },
    InspectStorage,
    InspectExtractIsolation,
    ImportStream,
    ExportStream,
    Quiesce,
    ProjectCredential {
        relative_home_path: String,
        size: u32,
    },
    RunExec {
        argv: Vec<String>,
        #[serde(default)]
        env: std::collections::HashMap<String, String>,
    },
    RunProbe,
    Canary {
        kind: CanaryKind,
        nonce: String,
    },
    Shutdown,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum GuestToHost {
    Pong,
    Ok,
    StorageReady {
        read_only: bool,
    },
    StorageStatus {
        root_read_only: bool,
        block_read_only: bool,
        mount_read_only: bool,
        noload: bool,
        write_errno: i32,
    },
    StreamComplete {
        sha256: String,
    },
    Exit {
        status: i32,
    },
    Probe {
        uid: u32,
        gid: u32,
        vsock_errno: i32,
    },
    Rejected,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<T> {
    version: u32,
    generation: u64,
    message: T,
}

fn encode<T: Serialize>(generation: u64, message: &T) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    struct Limited<'a>(&'a mut Vec<u8>);
    impl Write for Limited<'_> {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            if b.len() > MAX_FRAME - self.0.len() {
                return Err(invalid("control frame limit"));
            }
            self.0.extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    serde_json::to_writer(
        Limited(&mut body),
        &Envelope {
            version: VERSION,
            generation,
            message,
        },
    )
    .map_err(|_| invalid("invalid control frame"))?;
    Ok(body)
}
fn length(header: [u8; 4]) -> io::Result<usize> {
    let n = u32::from_be_bytes(header) as usize;
    if !(1..=MAX_FRAME).contains(&n) {
        return Err(invalid("control frame length"));
    }
    Ok(n)
}
fn decode<T: DeserializeOwned>(generation: u64, body: &[u8]) -> io::Result<T> {
    let envelope: Envelope<T> =
        serde_json::from_slice(body).map_err(|_| invalid("invalid control frame"))?;
    if envelope.version != VERSION || envelope.generation != generation {
        return Err(invalid("control version or generation"));
    }
    Ok(envelope.message)
}
/// Guest control only. Unix fd 3 must always use the ancillary-aware transport.
pub fn read_frame<T: DeserializeOwned>(reader: &mut impl Read, generation: u64) -> io::Result<T> {
    let mut header = [0; 4];
    reader.read_exact(&mut header)?;
    let mut body = vec![0; length(header)?];
    reader.read_exact(&mut body)?;
    decode(generation, &body)
}
pub fn write_frame<T: Serialize>(
    writer: &mut impl Write,
    generation: u64,
    message: &T,
) -> io::Result<()> {
    let body = encode(generation, message)?;
    writer.write_all(&(body.len() as u32).to_be_bytes())?;
    writer.write_all(&body)
}
