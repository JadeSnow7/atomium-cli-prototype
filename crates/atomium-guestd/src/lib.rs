//! Trusted guest initialization policy and bounded, half-close-aware local bridges.
use atomium_vm_proto::{Purpose, VmMode};
use std::io::{self, Read, Seek, SeekFrom};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;

pub const CONTROL_PORT: u32 = Purpose::Control.port();
pub const STORAGE_PORT: u32 = Purpose::Storage.port();
pub const GATEWAY_PORT: u32 = Purpose::Gateway.port();
pub const PORTAL_PORT: u32 = Purpose::Portal.port();

#[derive(Debug)]
pub struct BootConfig {
    pub mode: VmMode,
    pub generation: u64,
    pub disk_generation: u64,
    pub initialize: bool,
    pub browser_m0: Option<u8>,
}
impl BootConfig {
    pub fn parse(command_line: &str) -> io::Result<Self> {
        let value = |key: &str| -> io::Result<&str> {
            let mut values = command_line
                .split_whitespace()
                .filter_map(|s| s.strip_prefix(key));
            let result = values
                .next()
                .ok_or_else(|| io::Error::other("missing boot field"))?;
            if values.next().is_some() {
                return Err(io::Error::other("duplicate boot field"));
            }
            Ok(result)
        };
        let browser_m0 = command_line
            .split_whitespace()
            .filter_map(|s| s.strip_prefix("atomium.browser_m0="))
            .collect::<Vec<_>>();
        let browser_m0 = match browser_m0.as_slice() {
            [] => None,
            [index]
                if matches!(*index, "1" | "2" | "3" | "4") && value("atomium.mode=")? == "run" =>
            {
                Some(index.parse().map_err(io::Error::other)?)
            }
            _ => return Err(io::Error::other("invalid browser fixture attachment")),
        };
        Ok(Self {
            browser_m0,
            mode: match value("atomium.mode=")? {
                "run" => VmMode::Run,
                "read_only_extract" => VmMode::ReadOnlyExtract,
                _ => return Err(io::Error::other("invalid mode")),
            },
            generation: value("atomium.generation=")?
                .parse()
                .map_err(io::Error::other)?,
            disk_generation: value("atomium.disk_generation=")?
                .parse()
                .map_err(io::Error::other)?,
            initialize: match value("atomium.initialize=")? {
                "0" => false,
                "1" => true,
                _ => return Err(io::Error::other("invalid initialization permit")),
            },
        })
    }
    pub fn allow_format(&self, disk_generation: u64, requested: bool, empty: bool) -> bool {
        self.mode == VmMode::Run
            && self.generation == disk_generation
            && self.disk_generation == disk_generation
            && self.initialize
            && requested
            && empty
    }
    pub fn mount_options(&self) -> &'static str {
        match self.mode {
            VmMode::Run => "rw,nodev,nosuid",
            VmMode::ReadOnlyExtract => "ro,noload,nodev,nosuid",
        }
    }
}
/// Scan the entire device before permitting a destructive initialization.
pub fn device_is_zero(device: &mut (impl Read + Seek)) -> io::Result<bool> {
    device.seek(SeekFrom::Start(0))?;
    let mut buffer = [0; 65536];
    let mut total = 0u64;
    loop {
        let n = device.read(&mut buffer)?;
        if n == 0 {
            return Ok(total > 0);
        }
        total += n as u64;
        if total > 1024 * 1024 * 1024 || buffer[..n].iter().any(|&b| b != 0) {
            return Ok(false);
        }
    }
}
/// A transport engine shared by the fixed gateway and portal endpoints.
pub fn bridge(mut left: UnixStream, mut right: UnixStream) -> io::Result<()> {
    let mut left_read = left.try_clone()?;
    let mut right_write = right.try_clone()?;
    let upstream = std::thread::spawn(move || {
        let result = io::copy(&mut left_read, &mut right_write);
        if result.is_err() {
            let _ = left_read.shutdown(Shutdown::Both);
            let _ = right_write.shutdown(Shutdown::Both);
        }
        let closed = right_write.shutdown(Shutdown::Write);
        result.and(closed.map(|_| 0))
    });
    let result = io::copy(&mut right, &mut left);
    if result.is_err() {
        let _ = right.shutdown(Shutdown::Both);
        let _ = left.shutdown(Shutdown::Both);
    }
    let closed = left.shutdown(Shutdown::Write);
    let upstream = upstream
        .join()
        .map_err(|_| io::Error::other("bridge worker panicked"))?;
    result?;
    closed?;
    upstream?;
    Ok(())
}

/// Verify the independently observable privilege state after exec.
pub fn validate_agent_status(status: &str) -> io::Result<()> {
    for (field, expected) in [
        ("Groups:", ""),
        ("CapInh:", "0000000000000000"),
        ("CapPrm:", "0000000000000000"),
        ("CapEff:", "0000000000000000"),
        ("CapBnd:", "0000000000000000"),
        ("CapAmb:", "0000000000000000"),
        ("NoNewPrivs:", "1"),
        ("Seccomp:", "2"),
    ] {
        if status
            .lines()
            .find_map(|line| line.strip_prefix(field))
            .map(str::trim)
            != Some(expected)
        {
            return Err(io::Error::other("agent privilege state mismatch"));
        }
    }
    Ok(())
}
#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};
    #[test]
    fn privilege_probe_rejects_each_residual_capability() {
        let status="Groups:\t\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n";
        validate_agent_status(status).unwrap();
        for field in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
            assert!(validate_agent_status(&status.replace(
                &format!("{field}:\t0000000000000000"),
                &format!("{field}:\t0000000000000001")
            ))
            .is_err());
        }
        assert!(validate_agent_status(&status.replace("Groups:\t", "Groups:\t1000")).is_err());
        assert!(
            validate_agent_status(&status.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0")).is_err()
        );
        assert!(validate_agent_status(&status.replace("Seccomp:\t2", "Seccomp:\t0")).is_err());
        assert!(validate_agent_status("").is_err());
    }
    #[test]
    fn formatting_requires_all_capabilities_and_empty_disk() {
        let mut c = BootConfig::parse(
            "atomium.mode=run atomium.generation=7 atomium.disk_generation=7 atomium.initialize=1",
        )
        .unwrap();
        assert!(c.allow_format(7, true, true));
        assert!(!c.allow_format(6, true, true));
        assert!(!c.allow_format(7, false, true));
        assert!(!c.allow_format(7, true, false));
        c.initialize = false;
        assert!(!c.allow_format(7, true, true));
        c.initialize = true;
        c.mode = VmMode::ReadOnlyExtract;
        assert!(!c.allow_format(7, true, true));
        assert_eq!(c.mount_options(), "ro,noload,nodev,nosuid");
        assert!(device_is_zero(&mut Cursor::new(vec![0; 65537])).unwrap());
        assert!(!device_is_zero(&mut Cursor::new(vec![0, 1])).unwrap());
        assert!(!device_is_zero(&mut Cursor::new(vec![])).unwrap());
    }
    #[test]
    fn browser_fixture_rejects_extract_and_ambiguous_attachments() {
        let base =
            "atomium.mode=run atomium.generation=7 atomium.disk_generation=7 atomium.initialize=0";
        assert_eq!(
            BootConfig::parse(&format!("{base} atomium.browser_m0=1"))
                .unwrap()
                .browser_m0,
            Some(1)
        );
        for suffix in [
            "atomium.browser_m0=0",
            "atomium.browser_m0=5",
            "atomium.browser_m0=1 atomium.browser_m0=2",
        ] {
            assert!(BootConfig::parse(&format!("{base} {suffix}")).is_err());
        }
        assert!(BootConfig::parse(&format!(
            "{} atomium.browser_m0=1",
            base.replace("mode=run", "mode=read_only_extract")
        ))
        .is_err());
    }

    #[test]
    fn rejects_ambiguous_boot_fields() {
        assert!(BootConfig::parse("atomium.mode=run atomium.mode=run").is_err());
    }
    #[test]
    fn bridge_write_failure_wakes_other_direction() {
        let (mut client, left) = UnixStream::pair().unwrap();
        let (right, server) = UnixStream::pair().unwrap();
        drop(server);
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let worker = std::thread::spawn(|| bridge(left, right));
        client.write_all(b"fails at closed reader").unwrap();
        let mut output = Vec::new();
        client.read_to_end(&mut output).unwrap();
        assert!(worker.join().unwrap().is_err());
    }
    #[test]
    fn bridge_delivers_both_directions_after_half_close() {
        let (mut client, a) = UnixStream::pair().unwrap();
        let (b, mut server) = UnixStream::pair().unwrap();
        let worker = std::thread::spawn(|| bridge(a, b));
        client.write_all(b"request").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut request = Vec::new();
        server.read_to_end(&mut request).unwrap();
        assert_eq!(request, b"request");
        server.write_all(b"response").unwrap();
        server.shutdown(Shutdown::Write).unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).unwrap();
        assert_eq!(response, b"response");
        worker.join().unwrap().unwrap();
    }
}
