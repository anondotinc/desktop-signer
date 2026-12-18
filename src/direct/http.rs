//! Small, single-request HTTP boundary for the foreground window. No routes,
//! redirects, files, cookies, external resolution, streaming or keep-alive.
use super::MAX_WIRE;
use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream},
    time::{Duration, Instant},
};

const HEADER: usize = 8192;
const MAX_CONNECTIONS: usize = 4;

pub(super) struct Server {
    listener: TcpListener,
    connections: Vec<Connection>,
}

impl Server {
    pub fn bind(host: Ipv4Addr) -> io::Result<(Self, SocketAddrV4)> {
        if host != Ipv4Addr::LOCALHOST && !host.is_private() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let listener = TcpListener::bind((host, 0))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        if port < 1024 {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        Ok((
            Self {
                listener,
                connections: Vec::new(),
            },
            SocketAddrV4::new(host, port),
        ))
    }

    // Run on a repaint tick. Dropping the window or link drops all sockets.
    pub fn poll(&mut self, addr: SocketAddrV4, mut handle: impl FnMut(&[u8]) -> Option<String>) {
        for _ in self.connections.len()..MAX_CONNECTIONS {
            let Ok((stream, peer)) = self.listener.accept() else {
                break;
            };
            let std::net::IpAddr::V4(ip) = peer.ip() else {
                continue;
            };
            if (ip != Ipv4Addr::LOCALHOST && !ip.is_private())
                || stream.set_nonblocking(true).is_err()
            {
                continue;
            }
            self.connections.push(Connection {
                stream,
                started: Instant::now(),
                data: Vec::new(),
                sent: None,
            });
        }
        self.connections.retain_mut(|c| {
            c.started.elapsed() < Duration::from_secs(5)
                && c.step(addr, &mut handle).unwrap_or(false)
        });
    }
}

struct Connection {
    stream: TcpStream,
    started: Instant,
    data: Vec<u8>,
    sent: Option<usize>,
}

impl Connection {
    fn step(
        &mut self,
        addr: SocketAddrV4,
        handle: &mut impl FnMut(&[u8]) -> Option<String>,
    ) -> io::Result<bool> {
        if self.sent.is_none() {
            let mut buf = [0; 16 * 1024];
            loop {
                match self.stream.read(&mut buf) {
                    Ok(0) => return Ok(false),
                    Ok(n) => {
                        if self.data.len() + n > HEADER + MAX_WIRE {
                            return Ok(false);
                        }
                        self.data.extend_from_slice(&buf[..n]);
                        if n < buf.len() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                }
            }
            match request(&self.data, addr) {
                Ok(None) => return Ok(true),
                Ok(Some((origin, None))) => self.data = response(origin, None),
                Ok(Some((origin, Some(body)))) => {
                    let Some(reply) = handle(body) else {
                        return Ok(false);
                    };
                    self.data = response(origin, Some(reply));
                }
                Err(()) => return Ok(false),
            }
            self.sent = Some(0);
        }
        let offset = self.sent.as_mut().expect("reply prepared");
        match self.stream.write(&self.data[*offset..]) {
            Ok(0) => Ok(false),
            Ok(n) => {
                *offset += n;
                Ok(*offset < self.data.len())
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(true),
            Err(e) => Err(e),
        }
    }
}

fn allow_origin(origin: &str, local: bool) -> bool {
    // Native requests carry no Origin. Every client still needs the link key.
    local
        && (origin == "https://app.anon.inc"
            || origin
                .strip_prefix("chrome-extension://")
                .is_some_and(|id| id.len() == 32 && id.bytes().all(|b| matches!(b, b'a'..=b'p')))
            || cfg!(test) && origin == "http://127.0.0.1:4320")
}

type Request<'a> = (Option<&'a str>, Option<&'a [u8]>);

fn request(data: &[u8], addr: SocketAddrV4) -> Result<Option<Request<'_>>, ()> {
    let Some(end) = data[..data.len().min(HEADER)]
        .windows(4)
        .position(|s| s == b"\r\n\r\n")
    else {
        return if data.len() >= HEADER {
            Err(())
        } else {
            Ok(None)
        };
    };
    let mut lines = std::str::from_utf8(&data[..end])
        .map_err(|_| ())?
        .split("\r\n");
    let preflight = match lines.next() {
        Some("OPTIONS /v1 HTTP/1.1") => true,
        Some("POST /v1 HTTP/1.1") => false,
        _ => return Err(()),
    };
    let mut fields = std::collections::HashMap::new();
    for line in lines {
        let (key, value) = line.split_once(':').ok_or(())?;
        if key.is_empty()
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || value.bytes().any(|b| b.is_ascii_control())
            || fields
                .insert(key.to_ascii_lowercase(), value.trim())
                .is_some()
        {
            return Err(());
        }
    }
    let host = addr.to_string();
    if fields.get("host") != Some(&host.as_str())
        || [
            "transfer-encoding",
            "content-encoding",
            "authorization",
            "cookie",
            "expect",
            "upgrade",
        ]
        .iter()
        .any(|k| fields.contains_key(*k))
    {
        return Err(());
    }
    let origin = fields.get("origin").copied();
    if origin.is_some_and(|o| !allow_origin(o, addr.ip().is_loopback())) {
        return Err(());
    }
    let body = &data[end + 4..];
    if preflight {
        if origin.is_none()
            || !body.is_empty()
            || fields.get("access-control-request-method") != Some(&"POST")
            || fields.get("content-length").is_some_and(|n| *n != "0")
            || fields
                .get("access-control-request-headers")
                .is_some_and(|v| !v.eq_ignore_ascii_case("content-type"))
        {
            return Err(());
        }
        return Ok(Some((origin, None)));
    }
    let kind = fields
        .get("content-type")
        .ok_or(())?
        .to_ascii_lowercase()
        .replace(' ', "");
    if !matches!(kind.as_str(), "text/plain" | "text/plain;charset=utf-8") {
        return Err(());
    }
    let raw = fields.get("content-length").ok_or(())?;
    let length = raw.parse::<usize>().map_err(|_| ())?;
    if length == 0
        || length > MAX_WIRE
        || body.len() > length
        || raw.bytes().any(|b| !b.is_ascii_digit())
    {
        return Err(());
    }
    Ok((body.len() == length).then_some((origin, Some(body))))
}

fn response(origin: Option<&str>, reply: Option<String>) -> Vec<u8> {
    let mut headers = match reply {
        Some(_) => String::from("HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n"),
        None => String::from("HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Methods: POST\r\nAccess-Control-Allow-Headers: Content-Type\r\nAccess-Control-Allow-Private-Network: true\r\n"),
    };
    if let Some(origin) = origin {
        headers.push_str(&format!(
            "Access-Control-Allow-Origin: {origin}\r\nVary: Origin\r\n"
        ));
    }
    headers.push_str(
        "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n",
    );
    if let Some(reply) = reply {
        headers.push_str(&format!("Content-Length: {}\r\n\r\n", reply.len()));
        headers.push_str(&reply);
    } else {
        headers.push_str("\r\n");
    }
    headers.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    const POST:&str = "POST /v1 HTTP/1.1\r\nHost: 127.0.0.1:12345\r\nContent-Type: text/plain;charset=UTF-8\r\nContent-Length: 4\r\n\r\ndata";

    #[test]
    fn only_bounded_unambiguous_posts_reach_the_window() {
        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 12345);
        for n in 0..POST.len() {
            assert!(matches!(request(&POST.as_bytes()[..n], addr), Ok(None)));
        }
        assert_eq!(
            request(POST.as_bytes(), addr),
            Ok(Some((None, Some(b"data".as_slice()))))
        );
        for bad in [
            POST.replace("/v1", "/v1?secret=1"),
            POST.replace("127.0.0.1", "localhost"),
            POST.replace("POST", "GET"),
            POST.replace("text/plain", "text/html"),
            POST.replace("Host:", "Cookie: x\r\nHost:"),
            POST.replace("Host:", "Host: 127.0.0.1:12345\r\nHost:"),
            POST.replace("Host:", "Origin: https://app.anon.inc.invalid\r\nHost:"),
            POST.replace("Host:", "Content-length: 4\r\nHost:"),
            POST.replace("Host:", "Transfer-Encoding: chunked\r\nHost:"),
            POST.replace("Length: 4", "Length: 524289"),
            POST.replace("Length: 4", "Length: 3"),
            POST.replace("Length: 4", "Length: 0"),
            POST.replace("Length: 4", "Length: +4"),
            POST.repeat(2),
        ] {
            assert!(request(bad.as_bytes(), addr).is_err());
        }
        assert!(request(&vec![b'x'; HEADER], addr).is_err());
        assert!(Server::bind(Ipv4Addr::UNSPECIFIED).is_err());
        assert!(Server::bind(Ipv4Addr::BROADCAST).is_err());
    }

    #[test]
    fn preflight_only_supports_known_browser_origins_on_loopback() {
        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 12345);
        let check = |origin: &str| {
            let data=format!("OPTIONS /v1 HTTP/1.1\r\nHost: {addr}\r\nOrigin: {origin}\r\nAccess-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: content-type\r\n\r\n");
            let Ok(Some((origin, None))) = request(data.as_bytes(), addr) else {
                return false;
            };
            let headers = String::from_utf8(response(origin, None)).unwrap();
            headers.starts_with("HTTP/1.1 204")
                && headers.contains("Access-Control-Allow-Private-Network: true")
        };
        assert!(check("https://app.anon.inc"));
        assert!(check(&format!("chrome-extension://{}", "p".repeat(32))));
        assert!(!check("http://app.anon.inc"));
        assert!(!check("chrome-extension://invalid"));
        assert!(!check("null"));
        assert!(!allow_origin("https://app.anon.inc", false));
    }
}
