//! Unprivileged probe installed exclusively on the physical acceptance suite's tools disk.
use serde_json::{json, Value};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    os::unix::net::UnixStream,
    process::Command,
    time::Duration,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err("check failed".into())
    }
}
fn portal(method: &str, params: Value) -> Result<Value> {
    let mut s = UnixStream::connect("/run/atomium/portal.sock")?;
    s.set_read_timeout(Some(Duration::from_secs(90)))?;
    writeln!(
        s,
        "{}",
        json!({"jsonrpc":"2.0","id":1,"method":method,"params":params})
    )?;
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line)?;
    Ok(serde_json::from_str(&line)?)
}
fn invoke(url: &str) -> Result<Value> {
    portal(
        "portals.invoke",
        json!({"action":{"portal":"url.open","params":{"url":url}}}),
    )
}
fn socket() -> Result<TcpStream> {
    let s = TcpStream::connect("127.0.0.1:9180")?;
    s.set_read_timeout(Some(Duration::from_secs(20)))?;
    Ok(s)
}
fn get(path: &str, host: &str) -> Result<String> {
    let mut s = socket()?;
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )?;
    let mut out = String::new();
    s.read_to_string(&mut out)?;
    Ok(out)
}
fn check() -> Result<()> {
    let mode = std::env::args().nth(1).ok_or("no mode")?;
    let local = "127.0.0.1:9180";
    if mode == "--read-only-canary" {
        let nonce = std::env::args().nth(2).ok_or("missing canary nonce")?;
        fs::write("tool-receipt", nonce)?;
        return Ok(());
    }
    if mode == "hold" {
        let mut s = socket()?;
        write!(s, "GET /hold HTTP/1.1\r\nHost: {local}\r\n\r\n")?;
        invoke("https://example.com/hold")?;
        return Err("held request unexpectedly ended".into());
    }
    for path in ["/no-write", "/opt/tools/no-write"] {
        require(
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(path)
                .unwrap_err()
                .raw_os_error()
                == Some(libc::EROFS),
        )?;
    }
    if mode == "projected" || mode == "contaminate" {
        let file = "/home/agent/.codex/auth.json";
        let value: Value = serde_json::from_slice(&fs::read(file)?)?;
        let token = value["tokens"]["access_token"].as_str().ok_or("no token")?;
        require(
            fs::OpenOptions::new()
                .write(true)
                .open(file)
                .unwrap_err()
                .raw_os_error()
                == Some(libc::EROFS),
        )?;
        if mode == "contaminate" {
            fs::write("copied", token)?;
            unsafe {
                libc::sync();
            }
            invoke("https://example.com/freeze")?;
            return Err("held projection unexpectedly ended".into());
        }
        let encoded: String = token.bytes().map(|b| format!("%{b:02X}")).collect();
        let reply = invoke(&format!("https://example.com/{encoded}"))?;
        require(
            reply["error"]["code"] == -32014
                && reply["error"]["data"]["kind"] == "credential_in_url",
        )?;
    } else {
        require(
            mode == "injected"
                && std::env::var("OPENAI_BASE_URL")? == "http://127.0.0.1:9180/v1"
                && std::env::var("TZ")? == "Etc/UTC"
                && std::env::var("LC_ALL")? == "C"
                && std::env::var("FIXTURE_SETTING")? == "ready",
        )?;
        require(get("/v1/messages", "other.example")?.starts_with("HTTP/1.1 403"))?;
        require(get("https://other.example/test", local)?.starts_with("HTTP/1.1 403"))?;
        require(get("/redirect", local)?.starts_with("HTTP/1.1 502"))?;
        let mut s = socket()?;
        write!(s,"POST /events HTTP/1.1\r\nHost: {local}\r\nAuthorization: guest\r\nX-Api-Key: guest\r\nConnection: close, X-Remove\r\nX-Remove: guest\r\nContent-Length: 4\r\n\r\nping")?;
        let mut r = BufReader::new(s);
        let mut text = String::new();
        while !text.ends_with("data: first\n\n") {
            require(r.read_line(&mut text)? > 0)?;
        }
        require(text.contains("text/event-stream"))?;
        require(get("/ack", local)?.starts_with("HTTP/1.1 200"))?;
        r.read_to_string(&mut text)?;
        require(text.contains("data: second"))?;
        for _ in 0..35 {
            require(portal("daemon.ping", json!({}))?["error"]["code"] == -32601)?;
            require(get("/ok", local)?.starts_with("HTTP/1.1 200"))?;
        }
    }
    for method in [
        "runs.list",
        "approvals.resolve",
        "grants.create",
        "workspaces.import",
        "candidates.freeze",
        "profiles.list",
        "daemon.panic",
        "port.expose",
    ] {
        require(portal(method, json!({}))?["error"]["code"] == -32601)?;
    }
    require(
        portal("portals.grants_self", json!({"session_id":"other"}))?["error"]["code"] == -32602,
    )?;
    if mode == "injected" {
        for _ in 0..20 {
            require(portal("portals.grants_self", json!({}))?["result"]["grants"].is_array())?;
        }
        require(
            portal("portals.grants_self", json!({}))?["error"]["data"]["kind"] == "rate_limited",
        )?;
    }
    let url = format!("https://example.com/device/{mode}");
    require(Command::new("/bin/xdg-open").arg(url).status()?.success())?;
    if mode == "injected" {
        return require(invoke("https://example.com/injected")?["result"]["outcome"] == "opened");
    }
    let listed = portal("portals.grants_self", json!({}))?;
    let grants = listed["result"]["grants"].as_array().ok_or("no grants")?;
    require(grants.len() == 1 && grants[0]["path_prefix"] == format!("/{mode}"))?;
    Ok(())
}
fn main() {
    if check().is_err() {
        std::process::exit(1);
    }
}
