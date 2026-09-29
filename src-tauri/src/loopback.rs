//! A deliberately tiny HTTP/1.1 client for one destination: 127.0.0.1.
//!
//! No HTTP crate is pulled in for this. The only server it ever speaks to is
//! Nova's own `NovaHttpServer`, which answers HTTP/1.1 with an explicit
//! `Content-Length` on every response, so a client that sends
//! `Connection: close` and reads to EOF is complete and correct for this one
//! use. It never resolves a name, never leaves the loopback interface and
//! never speaks TLS.
//!
//! The bearer token is written into the request headers HERE and nowhere else.
//! It is never logged, never returned to a caller and never placed in a URL.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(30);
/// Hard ceiling on a response. The engine returns small JSON documents; this
/// exists so a malformed peer cannot make the desktop app allocate without end.
const MAX_RESPONSE: usize = 8 * 1024 * 1024;

pub struct Response {
    pub status: u16,
    pub body: String,
}

/// Perform one request against the local engine.
///
/// `path` is built by the caller from validated parts -- it is never a string
/// that came from the web view.
pub fn request(
    port: u16,
    token: &str,
    method: &str,
    path: &str,
    json_body: Option<&str>,
) -> Result<Response, String> {
    // A header value containing CR or LF would let a caller inject headers.
    // Nothing here should ever contain one; refuse rather than trust that.
    if token.contains(['\r', '\n']) || path.contains(['\r', '\n', ' ']) {
        return Err("invalid request".into());
    }

    let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let mut stream = TcpStream::connect_timeout(&addr.into(), TIMEOUT)
        .map_err(|_| "the Nova engine is not answering".to_string())?;
    // Explicit fixture preparation includes bounded VMware deployment/startup.
    // Connect/write timeouts and all execution-authority freshness limits stay separate.
    let read_timeout = if method == "POST" && path == "/api/lab/local" {
        Duration::from_secs(120)
    } else { TIMEOUT };
    stream.set_read_timeout(Some(read_timeout)).ok();
    stream.set_write_timeout(Some(TIMEOUT)).ok();
    stream.set_nodelay(true).ok();

    let mut head = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Origin: http://127.0.0.1:{port}\r\n\
         Authorization: Bearer {token}\r\n\
         Accept: application/json\r\n\
         Connection: close\r\n"
    );
    match json_body {
        Some(body) => {
            head.push_str("Content-Type: application/json\r\n");
            head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
            head.push_str(body);
        }
        None => head.push_str("\r\n"),
    }

    stream
        .write_all(head.as_bytes())
        .map_err(|_| "could not reach the Nova engine".to_string())?;
    stream.flush().ok();

    let mut raw = Vec::new();
    stream
        .take(MAX_RESPONSE as u64)
        .read_to_end(&mut raw)
        .map_err(|_| "the Nova engine closed the connection".to_string())?;

    parse(&raw)
}

fn parse(raw: &[u8]) -> Result<Response, String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed response".to_string())?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let body = String::from_utf8_lossy(&raw[split + 4..]).into_owned();

    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| "malformed status line".to_string())?;

    Ok(Response { status, body })
}
