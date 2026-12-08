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
pub const MAX_EXEC_ARGV: usize = 257;
pub const MAX_OUTPUT_LINE_BYTES: usize = 8 * 1024;
pub const MAX_OUTPUT_STREAM_BYTES: usize = 1024 * 1024;

pub(crate) fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VmMode {
    Run,
    ReadOnlyExtract,
}
/// Chosen by the trusted daemon; the helper derives its exact VZ CPU and memory from this role.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VmRole {
    Probe,
    Extract,
    Standard,
    Heavy,
    BrowserThin,
}
impl VmRole {
    pub const fn cpu_count(self) -> u32 {
        match self {
            Self::BrowserThin => 2,
            Self::Probe | Self::Extract | Self::Standard | Self::Heavy => 1,
        }
    }
    pub const fn memory_mib(self) -> u64 {
        match self {
            Self::Probe | Self::Extract => 256,
            Self::Standard => 512,
            Self::Heavy => 1536,
            Self::BrowserThin => 2048,
        }
    }
    pub const fn is_business(self) -> bool {
        matches!(self, Self::Standard | Self::Heavy | Self::BrowserThin)
    }
    pub const fn is_browser(self) -> bool {
        matches!(self, Self::BrowserThin)
    }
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
    pub role: VmRole,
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
    BrowserM0 {
        deny_userns: bool,
    },
    BrowserM0Observe,
    BrowserM0MeasureFonts,
    BrowserM0Finish,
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
    BrowserM0Ready,
    BrowserM0Result {
        report: serde_json::Value,
    },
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
    Output {
        stderr: bool,
        truncated: bool,
        line: String,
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

struct ArgvRef<'a>(&'a str, &'a [String]);
impl Serialize for ArgvRef<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(1 + self.1.len()))?;
        seq.serialize_element(self.0)?;
        for arg in self.1 {
            seq.serialize_element(arg)?;
        }
        seq.end()
    }
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum BorrowedExec<'a> {
    RunExec {
        argv: ArgvRef<'a>,
        env: &'a std::collections::HashMap<String, String>,
    },
}

/// Validates L3 guest exec inputs against argv count, NUL/length rules, and the 64 KiB control frame limit.
pub fn validate_exec_parts(
    program: &str,
    args: &[String],
    env: &std::collections::HashMap<String, String>,
) -> io::Result<()> {
    if program.is_empty()
        || program.len() > MAX_FRAME
        || program.contains('\0')
        || 1 + args.len() > MAX_EXEC_ARGV
        || args
            .iter()
            .any(|arg| arg.len() > MAX_FRAME || arg.contains('\0'))
    {
        return Err(invalid("invalid argv"));
    }
    encode(
        u64::MAX,
        &BorrowedExec::RunExec {
            argv: ArgvRef(program, args),
            env,
        },
    )
    .map(|_| ())
}

/// Validates a full `argv` slice and environment map against L3 guest exec limits.
pub fn validate_exec_command(
    argv: &[String],
    env: &std::collections::HashMap<String, String>,
) -> io::Result<()> {
    let Some((program, args)) = argv.split_first() else {
        return Err(invalid("invalid argv"));
    };
    validate_exec_parts(program, args, env)
}

/// Reads one newline-delimited guest output line capped at `MAX_OUTPUT_LINE_BYTES`, draining oversized lines.
pub fn read_bounded_output_line(
    reader: &mut impl std::io::BufRead,
) -> io::Result<Option<(bool, String)>> {
    let mut out = Vec::new();
    let mut oversized = false;
    loop {
        let available = match reader.fill_buf() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => other?,
        };
        if available.is_empty() {
            return if oversized || out.len() > MAX_OUTPUT_LINE_BYTES {
                Ok(Some((true, String::new())))
            } else if out.is_empty() {
                Ok(None)
            } else {
                Ok(Some((false, String::from_utf8_lossy(&out).into_owned())))
            };
        }

        let newline_pos = available.iter().position(|b| *b == b'\n');
        let content_len = newline_pos.unwrap_or(available.len());
        let take = content_len + usize::from(newline_pos.is_some());
        if !oversized {
            if out.len() + content_len > MAX_OUTPUT_LINE_BYTES + 1 {
                oversized = true;
                out.clear();
            } else {
                out.extend_from_slice(&available[..content_len]);
            }
        }
        reader.consume(take);

        if newline_pos.is_some() {
            if out.last() == Some(&b'\r') {
                out.pop();
            }
            if oversized || out.len() > MAX_OUTPUT_LINE_BYTES {
                return Ok(Some((true, String::new())));
            }
            return Ok(Some((false, String::from_utf8_lossy(&out).into_owned())));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::BufReader;

    #[test]
    fn private_vm_roles_are_required_and_have_fixed_cpu_and_memory_commitments() {
        for (role, cpus, memory, business, browser, wire) in [
            (VmRole::Probe, 1, 256, false, false, "\"probe\""),
            (VmRole::Extract, 1, 256, false, false, "\"extract\""),
            (VmRole::Standard, 1, 512, true, false, "\"standard\""),
            (VmRole::Heavy, 1, 1536, true, false, "\"heavy\""),
            (VmRole::BrowserThin, 2, 2048, true, true, "\"browser_thin\""),
        ] {
            assert_eq!(role.cpu_count(), cpus);
            assert_eq!(role.memory_mib(), memory);
            assert_eq!(role.is_business(), business);
            assert_eq!(role.is_browser(), browser);
            assert_eq!(serde_json::to_string(&role).unwrap(), wire);
            assert_eq!(serde_json::from_str::<VmRole>(wire).unwrap(), role);
        }
        assert!(serde_json::from_str::<VmRole>("\"unknown\"").is_err());
        let mut spec = serde_json::json!({"mode":"run","generation":1,"kernel":{"path":"kernel","sha256":"fixture"},"initrd":{"path":"initrd","sha256":"fixture"},"disks":[]});
        assert!(serde_json::from_value::<VmSpec>(spec.clone()).is_err());
        for role in ["standard", "heavy", "browser_thin"] {
            spec["role"] = serde_json::json!(role);
            assert!(serde_json::from_value::<VmSpec>(spec.clone()).is_ok());
        }
        spec["profile"] = serde_json::json!("browser_thin");
        assert!(serde_json::from_value::<VmSpec>(spec.clone()).is_err());
        spec.as_object_mut().unwrap().remove("profile");
        spec["role"] = serde_json::json!("custom");
        assert!(serde_json::from_value::<VmSpec>(spec).is_err());
    }

    #[test]
    fn exec_validation_matches_run_start_limits_and_64k_frame_bound() {
        let short_args: Vec<String> = (0..200).map(|i| format!("arg-{i}")).collect();
        validate_exec_parts("/bin/echo", &short_args, &HashMap::new()).unwrap();

        let large_arg = vec!["a".repeat(40 * 1024)];
        validate_exec_parts("/bin/echo", &large_arg, &HashMap::new()).unwrap();

        let too_many_args: Vec<String> = (0..257).map(|i| format!("a{i}")).collect();
        assert!(validate_exec_parts("/bin/echo", &too_many_args, &HashMap::new()).is_err());

        let boundary = vec!["x".repeat(MAX_FRAME - 128)];
        let full_argv = vec!["/bin/echo".to_string(), boundary[0].clone()];
        let actual_fit = encode(
            u64::MAX,
            &HostToGuest::RunExec {
                argv: full_argv.clone(),
                env: HashMap::new(),
            },
        )
        .is_ok();
        assert_eq!(
            validate_exec_parts("/bin/echo", &boundary, &HashMap::new()).is_ok(),
            actual_fit
        );
        assert_eq!(
            validate_exec_command(&full_argv, &HashMap::new()).is_ok(),
            actual_fit
        );

        let oversized_env = HashMap::from([("BIG".into(), "v".repeat(MAX_FRAME))]);
        assert!(validate_exec_parts("/bin/true", &[], &oversized_env).is_err());
        assert!(validate_exec_parts("", &[], &HashMap::new()).is_err());
        assert!(validate_exec_parts("/bin/\0true", &[], &HashMap::new()).is_err());
        assert!(validate_exec_command(&[], &HashMap::new()).is_err());
    }

    #[test]
    fn bounded_output_line_caps_and_drains_oversized_lines() {
        let exact = "x".repeat(MAX_OUTPUT_LINE_BYTES);
        let over = "y".repeat(MAX_OUTPUT_LINE_BYTES + 1);
        let payload = format!("{exact}\r\n{over}\ntail");
        let mut reader = BufReader::with_capacity(64, payload.as_bytes());
        assert_eq!(
            read_bounded_output_line(&mut reader).unwrap(),
            Some((false, exact))
        );
        assert_eq!(
            read_bounded_output_line(&mut reader).unwrap(),
            Some((true, String::new()))
        );
        assert_eq!(
            read_bounded_output_line(&mut reader).unwrap(),
            Some((false, "tail".into()))
        );
        assert_eq!(read_bounded_output_line(&mut reader).unwrap(), None);
    }
}
