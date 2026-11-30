use anyhow::{bail, Context, Result};
use atomium_protocol::{
    JsonRpcResponse, PortalAction, PortalInvokeRequest, PortalInvokeResult, PortalOutcome,
};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

fn request(shim: bool, args: &[String]) -> Result<(&'static str, serde_json::Value)> {
    let url = if shim {
        match args {
            [url] => url,
            [flag, url] if flag == "-u" || flag == "--" => url,
            _ => bail!("expected a single HTTPS URL"),
        }
    } else {
        match args {
            [action] if action == "grants-self" => {
                return Ok(("portals.grants_self", serde_json::json!({})))
            }
            [action, url] if action == "open" => url,
            _ => bail!("usage: atomium-portal open HTTPS_URL | grants-self"),
        }
    };
    if !url.starts_with("https://") {
        bail!("expected a single HTTPS URL");
    }
    Ok((
        "portals.invoke",
        serde_json::to_value(PortalInvokeRequest {
            action: PortalAction::UrlOpen { url: url.clone() },
            reason: None,
        })?,
    ))
}

fn run() -> Result<bool> {
    let mut args = std::env::args_os();
    let invoked_as = args.next().context("missing executable name")?;
    let shim = matches!(
        Path::new(&invoked_as)
            .file_name()
            .and_then(|name| name.to_str()),
        Some("open" | "xdg-open" | "atomium-portal-open")
    );
    let args = args
        .map(|arg| {
            arg.into_string()
                .map_err(|_| anyhow::anyhow!("invalid UTF-8 argument"))
        })
        .collect::<Result<Vec<_>>>()?;
    let (method, params) = request(shim, &args)?;
    let socket =
        std::env::var_os("ATOMIUM_PORTAL_SOCKET").context("session portal is unavailable")?;
    let mut stream = UnixStream::connect(socket).context("could not connect to session portal")?;
    stream.set_read_timeout(Some(Duration::from_secs(132)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    serde_json::to_writer(
        &mut stream,
        &serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": method, "params": params,
        }),
    )
    .map_err(|_| anyhow::anyhow!("could not write portal request"))?;
    stream.write_all(b"\n")?;
    let mut response = String::new();
    BufReader::new(stream)
        .take(1_048_577)
        .read_line(&mut response)?;
    if !response.ends_with('\n') || response.len() > 1_048_576 {
        bail!("incomplete portal response");
    }
    let response: JsonRpcResponse =
        serde_json::from_str(&response).map_err(|_| anyhow::anyhow!("invalid portal response"))?;
    if response.id != serde_json::json!(1) {
        bail!("unexpected portal response");
    }
    if let Some(error) = response.error {
        bail!("portal rejected request ({})", error.code);
    }
    let value = response.result.context("missing portal result")?;
    if method == "portals.grants_self" {
        println!("{}", serde_json::to_string(&value)?);
        return Ok(true);
    }
    let result: PortalInvokeResult =
        serde_json::from_value(value).map_err(|_| anyhow::anyhow!("invalid portal outcome"))?;
    if !shim {
        println!("{}", serde_json::to_string(&result)?);
    }
    Ok(matches!(result.outcome, PortalOutcome::Opened))
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(true) => std::process::ExitCode::SUCCESS,
        Ok(false) => std::process::ExitCode::FAILURE,
        Err(error) => {
            eprintln!("atomium-portal: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shim_only_accepts_one_https_url() {
        let args = |values: &[&str]| values.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        for flag in ["-a", "-b", "-e", "-t", "-R"] {
            assert!(request(true, &args(&[flag, "https://example.com/"])).is_err());
        }
        assert!(request(true, &args(&["/tmp/file"])).is_err());
        assert!(request(
            true,
            &args(&["https://example.com/", "https://example.org/"])
        )
        .is_err());
        for values in [
            &["https://example.com/"][..],
            &["-u", "https://example.com/"][..],
            &["--", "https://example.com/"][..],
        ] {
            assert_eq!(request(true, &args(values)).unwrap().0, "portals.invoke");
        }
    }
}
