//! End-to-end multi-process integration tests for local service discovery
//! (`leynet services`) and the friendly local HTTP host proxy (`leynet up --http`).

use std::io::{BufRead, BufReader, Error, Read, Result, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

struct Device(PathBuf);

/// Holds what follows `?key=` in the address that `leynet up --http` prints.
struct Running(Child, String);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Device {
    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_leynet"));
        command.env("LEYNET_HOME", &self.0).args(args);
        command
    }

    fn run(&self, args: &[&str]) -> Result<Output> {
        self.command(args).stdin(Stdio::null()).output()
    }

    fn ok(&self, args: &[&str]) -> Result<String> {
        let output = self.run(args)?;
        if !output.status.success() {
            return Err(Error::other(format!(
                "{args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn up(&self, args: &[&str]) -> Result<Running> {
        let mut command = self.command(&["up"]);
        let mut child = command.args(args).stderr(Stdio::piped()).spawn()?;
        let mut log = BufReader::new(child.stderr.take().ok_or(Error::other("stderr"))?);
        let mut running = Running(child, String::new());
        let mut line = String::new();
        while !line.starts_with("Connected as") {
            line.clear();
            if log.read_line(&mut line)? == 0 {
                return Err(Error::other("leynet up ended early"));
            }
            if let Some((_, key)) = line.trim_end().split_once("/?key=") {
                running.1 = key.to_owned();
            }
        }
        thread::spawn(move || std::io::copy(&mut log, &mut std::io::stderr()));
        Ok(running)
    }
}

fn join(owner: &Device, member: &Device, name: &str) -> Result<()> {
    let mut invite = owner
        .command(&["invite", "--name", name])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut code = String::new();
    BufReader::new(invite.stdout.take().ok_or(Error::other("stdout"))?).read_line(&mut code)?;
    let mut join = member.command(&["join"]).stdin(Stdio::piped()).spawn()?;
    join.stdin
        .take()
        .ok_or(Error::other("stdin"))?
        .write_all(code.as_bytes())?;
    invite
        .stdin
        .take()
        .ok_or(Error::other("stdin"))?
        .write_all(b"y\n")?;
    assert!(invite.wait()?.success() && join.wait()?.success());
    Ok(())
}

fn port() -> Result<u16> {
    static USED: std::sync::Mutex<std::collections::BTreeSet<u16>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);
    let base = 20_000u16 + ((std::process::id() as u16).wrapping_mul(137) % 10_000);
    for _ in 0..12_000 {
        let step = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let candidate = 20_000 + (base.wrapping_add(step) % 12_000);
        if !USED
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(candidate)
        {
            continue;
        }
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], candidate));
        match std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(20)) {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => return Ok(candidate),
            // Windows only refuses after two seconds. There no child inherits this socket.
            Err(_) if cfg!(windows) && std::net::TcpListener::bind(addr).is_ok() => {
                return Ok(candidate);
            }
            _ => continue,
        }
    }
    Err(Error::other("no free local test port"))
}

fn wait(what: &str, mut ready: impl FnMut() -> Result<bool>) -> Result<()> {
    let end = Instant::now() + Duration::from_secs(30);
    while !ready()? {
        if Instant::now() > end {
            return Err(Error::other(what.to_owned()));
        }
        thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

/// Start a minimal HTTP/1.1 test backend that echoes method, target, selected
/// headers, and exact POST bodies.
fn start_http_backend() -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            thread::spawn(move || {
                let _ = handle_backend_conn(stream);
            });
        }
    });
    Ok(addr)
}

fn read_until_header_end(stream: &mut TcpStream) -> Result<(Vec<u8>, usize)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            return Ok((buf, pos + 4));
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err(Error::other("unexpected EOF reading backend request"));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn handle_backend_conn(mut stream: TcpStream) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    let (mut buf, head_end) = read_until_header_end(&mut stream)?;
    let head = std::str::from_utf8(&buf[..head_end - 4]).map_err(Error::other)?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or(Error::other("missing request line"))?;
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or_default().to_owned();
    let target = parts.next().unwrap_or_default().to_owned();

    let mut content_length = 0usize;
    let mut host = String::new();
    let mut custom = String::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let val = value.trim();
            if name.eq_ignore_ascii_case("content-length") {
                content_length = val.parse().unwrap_or(0);
            } else if name.eq_ignore_ascii_case("host") {
                host = val.to_owned();
            } else if name.eq_ignore_ascii_case("x-test-header") {
                custom = val.to_owned();
            }
        }
    }

    let mut body = buf.split_off(head_end);
    while body.len() < content_length {
        let mut chunk = vec![0u8; (content_length - body.len()).min(8192)];
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);

    if method == "GET" && target == "/upgrade" {
        let upgrade_head =
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: echo\r\nConnection: Upgrade\r\n\r\n";
        stream.write_all(upgrade_head)?;
        stream.flush()?;
        if !body.is_empty() {
            stream.write_all(&body)?;
            stream.flush()?;
        }
        let mut buf = [0u8; 4096];
        loop {
            let n = stream.read(&mut buf)?;
            if n == 0 {
                break;
            }
            stream.write_all(&buf[..n])?;
            stream.flush()?;
        }
        return Ok(());
    }

    let response_body = if method == "POST" && target == "/echo" {
        body
    } else {
        format!("method={method}\ntarget={target}\nhost={host}\nx-test-header={custom}\n")
            .into_bytes()
    };

    let response_head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response_body.len()
    );
    stream.write_all(response_head.as_bytes())?;
    stream.write_all(&response_body)?;
    stream.flush()?;
    Ok(())
}

struct HttpResponse {
    status: u16,
    headers: String,
    body: Vec<u8>,
}

fn send_http_request(addr: SocketAddr, request: &[u8]) -> Result<HttpResponse> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    if let Err(err) = stream.write_all(request) {
        if !matches!(
            err.kind(),
            std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
        ) {
            return Err(err);
        }
    } else {
        let _ = stream.flush();
    }

    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(err)
                if err.kind() == std::io::ErrorKind::ConnectionReset
                    && raw.windows(4).any(|w| w == b"\r\n\r\n") =>
            {
                break;
            }
            Err(err) => return Err(err),
        }
    }
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(Error::other(format!(
            "missing HTTP header terminator in response ({} bytes)",
            raw.len()
        )))?;
    let head = std::str::from_utf8(&raw[..end]).map_err(Error::other)?;
    let status_line = head.lines().next().ok_or(Error::other("empty response"))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or(Error::other(format!("bad status line: {status_line}")))?
        .parse()
        .map_err(Error::other)?;
    Ok(HttpResponse {
        status,
        headers: head.to_owned(),
        body: raw[end + 4..].to_vec(),
    })
}

#[test]
fn discovery_and_http_host_proxy_end_to_end() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    join(&owner, &laptop, "laptop")?;

    let app_addr = start_http_backend()?;
    let inbox = path("inbox");
    let share_arg = format!("app={app_addr}");
    let _owner = owner.up(&[
        "--share",
        &share_arg,
        "--share-proxy",
        "--inbox",
        &inbox.to_string_lossy(),
    ])?;

    // 1. Standalone `leynet services --json` on laptop discovers app (tcp), inbox (files), proxy (socks5).
    let discovered_json = laptop.ok(&["services", "--json", "--wait", "8"])?;
    let services: Vec<serde_json::Value> = serde_json::from_str(&discovered_json)?;
    assert!(
        services
            .iter()
            .any(|s| s["service"] == "app" && s["kind"] == "tcp"),
        "expected tcp service 'app' in {discovered_json}"
    );
    assert!(
        services
            .iter()
            .any(|s| s["service"] == "inbox" && s["kind"] == "files"),
        "expected files service 'inbox' in {discovered_json}"
    );
    assert!(
        services
            .iter()
            .any(|s| s["service"] == "proxy" && s["kind"] == "socks5"),
        "expected socks5 service 'proxy' in {discovered_json}"
    );

    // Table output also contains aligned headers and discovered rows.
    let discovered_table = laptop.ok(&["services", "--wait", "8"])?;
    assert!(
        discovered_table.contains("DEVICE")
            && discovered_table.contains("SERVICE")
            && discovered_table.contains("app")
            && discovered_table.contains("inbox")
            && discovered_table.contains("proxy"),
        "unexpected table output:\n{discovered_table}"
    );

    // 2. Start laptop with `leynet up --http 127.0.0.1:<proxy_port>`.
    let proxy_port = port()?;
    let proxy_addr: SocketAddr = format!("127.0.0.1:{proxy_port}")
        .parse()
        .map_err(Error::other)?;
    let http_arg = proxy_addr.to_string();
    let _laptop = laptop.up(&["--http", &http_arg])?;

    // Wait for laptop's running daemon to see owner online.
    wait("owner online from laptop", || {
        let text = laptop.ok(&["status", "--json", "--wait", "1"])?;
        let val: serde_json::Value = serde_json::from_str(&text)?;
        Ok(val["peers"]
            .as_array()
            .is_some_and(|peers| peers.iter().any(|p| p["online"] == true)))
    })?;

    // 3. GET /hello?x=1 via Host: app.owner.localhost:<proxy_port>.
    let get_req = format!(
        "GET /hello?x=1 HTTP/1.1\r\n\
         Host: app.owner.localhost:{proxy_port}\r\n\
         X-Test-Header: leynet-check\r\n\
         Connection: close\r\n\r\n"
    );
    let resp = send_http_request(proxy_addr, get_req.as_bytes())?;
    assert_eq!(resp.status, 200, "headers: {}", resp.headers);
    let body_text = String::from_utf8_lossy(&resp.body);
    assert_eq!(
        body_text,
        format!(
            "method=GET\ntarget=/hello?x=1\nhost=app.owner.localhost:{proxy_port}\nx-test-header=leynet-check\n"
        )
    );

    // 4. POST /echo with 64 KiB body via Host: app.owner.localhost:<proxy_port>.
    let payload: Vec<u8> = (0..65_536usize)
        .map(|i| ((i.wrapping_mul(29) ^ (i >> 7)) as u8).wrapping_add(0x41))
        .collect();
    let mut post_req = format!(
        "POST /echo HTTP/1.1\r\n\
         Host: app.owner.localhost:{proxy_port}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        payload.len()
    )
    .into_bytes();
    post_req.extend_from_slice(&payload);
    let resp = send_http_request(proxy_addr, &post_req)?;
    assert_eq!(resp.status, 200, "headers: {}", resp.headers);
    assert_eq!(resp.body.len(), payload.len());
    assert!(resp.body == payload, "64 KiB echoed body did not match");

    // 5. GET / with Host: localhost:<proxy_port> -> 200 OK interactive dashboard HTML with strict CSP.
    let index_req = format!(
        "GET / HTTP/1.1\r\n\
         Host: localhost:{proxy_port}\r\n\
         Accept: text/html,application/xhtml+xml\r\n\
         Connection: close\r\n\r\n"
    );
    let resp = send_http_request(proxy_addr, index_req.as_bytes())?;
    assert_eq!(resp.status, 200, "headers: {}", resp.headers);
    let headers_lower = resp.headers.to_ascii_lowercase();
    assert!(
        headers_lower.contains("text/html"),
        "expected HTML Content-Type: {}",
        resp.headers
    );
    assert!(
        headers_lower.contains(
            "content-security-policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        ),
        "expected strict CSP header: {}",
        resp.headers
    );
    assert!(
        headers_lower.contains("referrer-policy: no-referrer"),
        "expected Referrer-Policy header: {}",
        resp.headers
    );
    assert!(
        headers_lower.contains("cross-origin-resource-policy: same-origin"),
        "expected CORP header: {}",
        resp.headers
    );
    let html = String::from_utf8_lossy(&resp.body);
    let expected_url = format!("http://app.owner.localhost:{proxy_port}/");
    assert!(
        html.contains(&expected_url),
        "expected landing page to contain {expected_url}, got:\n{html}"
    );
    assert!(html.contains("/_leynet/app.css"));
    assert!(html.contains("/_leynet/app.js"));
    assert!(html.contains("LeyNet Mesh Dashboard"));

    // 5b. Dashboard assets and live JSON overview API.
    let css_req = format!(
        "GET /_leynet/app.css HTTP/1.1\r\nHost: localhost:{proxy_port}\r\nConnection: close\r\n\r\n"
    );
    let resp = send_http_request(proxy_addr, css_req.as_bytes())?;
    assert_eq!(resp.status, 200, "css headers: {}", resp.headers);
    assert!(resp.headers.to_ascii_lowercase().contains("text/css"));
    assert!(String::from_utf8_lossy(&resp.body).contains("prefers-color-scheme:dark"));

    let js_req = format!(
        "GET /_leynet/app.js HTTP/1.1\r\nHost: localhost:{proxy_port}\r\nConnection: close\r\n\r\n"
    );
    let resp = send_http_request(proxy_addr, js_req.as_bytes())?;
    assert_eq!(resp.status, 200, "js headers: {}", resp.headers);
    assert!(
        resp.headers
            .to_ascii_lowercase()
            .contains("application/javascript")
    );
    let js_body = String::from_utf8_lossy(&resp.body);
    assert!(js_body.contains("/_leynet/api/overview"));
    assert!(
        !js_body.contains("innerHTML"),
        "dashboard JS must construct DOM nodes safely without innerHTML"
    );

    let overview_req = format!(
        "GET /_leynet/api/overview HTTP/1.1\r\nHost: localhost:{proxy_port}\r\nConnection: close\r\n\r\n"
    );
    let resp = send_http_request(proxy_addr, overview_req.as_bytes())?;
    assert_eq!(resp.status, 200, "overview headers: {}", resp.headers);
    assert!(
        resp.headers
            .to_ascii_lowercase()
            .contains("application/json")
    );
    let overview_text = String::from_utf8_lossy(&resp.body);
    assert!(
        !overview_text.contains("private_key") && !overview_text.contains("secret"),
        "overview must never expose secret fields: {overview_text}"
    );
    let overview: serde_json::Value = serde_json::from_slice(&resp.body)?;
    assert_eq!(overview["role"], "member");
    assert_eq!(overview["listen_port"], proxy_port);
    assert!(overview["self_id"].as_str().is_some_and(|s| s.len() == 16));
    assert!(overview["health"]["summary"].is_string());
    assert!(
        overview["peers"].as_array().is_some_and(|peers| peers
            .iter()
            .any(|p| p["online"] == true && (p["path"] == "direct" || p["path"] == "relay"))),
        "expected online peer in overview: {overview}"
    );
    assert!(
        overview["services"].as_array().is_some_and(|svcs| svcs
            .iter()
            .any(|s| s["service"] == "app" && s["url"] == expected_url)),
        "expected tcp service url in overview: {overview}"
    );
    assert!(overview["transfers"].is_array());
    assert!(overview["grants"].is_array());

    // 5c. Non-GET/HEAD method on dashboard API -> 405; unknown asset -> 404.
    let bad_method_req = format!(
        "POST /_leynet/api/overview HTTP/1.1\r\nHost: localhost:{proxy_port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let resp = send_http_request(proxy_addr, bad_method_req.as_bytes())?;
    assert_eq!(resp.status, 405, "headers: {}", resp.headers);

    let unknown_req = format!(
        "GET /_leynet/missing HTTP/1.1\r\nHost: localhost:{proxy_port}\r\nConnection: close\r\n\r\n"
    );
    let resp = send_http_request(proxy_addr, unknown_req.as_bytes())?;
    assert_eq!(resp.status, 404, "headers: {}", resp.headers);

    // 6. GET /services.json with Host: localhost:<proxy_port> -> 200 OK JSON listing app.
    let json_req = format!(
        "GET /services.json HTTP/1.1\r\n\
         Host: localhost:{proxy_port}\r\n\
         Connection: close\r\n\r\n"
    );
    let resp = send_http_request(proxy_addr, json_req.as_bytes())?;
    assert_eq!(resp.status, 200, "headers: {}", resp.headers);
    assert!(
        resp.headers
            .to_ascii_lowercase()
            .contains("application/json"),
        "expected JSON Content-Type: {}",
        resp.headers
    );
    let json_services: Vec<serde_json::Value> = serde_json::from_slice(&resp.body)?;
    assert!(
        json_services
            .iter()
            .any(|s| s["service"] == "app" && s["kind"] == "tcp"),
        "expected 'app' in /services.json: {json_services:?}"
    );

    // Also GET / with Accept: application/json returns JSON directly.
    let accept_json_req = format!(
        "GET / HTTP/1.1\r\n\
         Host: localhost:{proxy_port}\r\n\
         Accept: application/json\r\n\
         Connection: close\r\n\r\n"
    );
    let resp = send_http_request(proxy_addr, accept_json_req.as_bytes())?;
    assert_eq!(resp.status, 200, "headers: {}", resp.headers);
    assert!(
        resp.headers
            .to_ascii_lowercase()
            .contains("application/json"),
        "expected JSON Content-Type: {}",
        resp.headers
    );
    let accept_services: Vec<serde_json::Value> = serde_json::from_slice(&resp.body)?;
    assert!(
        accept_services
            .iter()
            .any(|s| s["service"] == "app" && s["kind"] == "tcp")
    );

    // 7. GET / with Host: missing.owner.localhost:<proxy_port> -> 502 Bad Gateway.
    let missing_req = format!(
        "GET / HTTP/1.1\r\n\
         Host: missing.owner.localhost:{proxy_port}\r\n\
         Connection: close\r\n\r\n"
    );
    let resp = send_http_request(proxy_addr, missing_req.as_bytes())?;
    assert_eq!(resp.status, 502, "headers: {}", resp.headers);

    // 8. GET / with Host: invalid.example.com:<proxy_port> -> 400 Bad Request.
    let invalid_req = format!(
        "GET / HTTP/1.1\r\n\
         Host: invalid.example.com:{proxy_port}\r\n\
         Connection: close\r\n\r\n"
    );
    let resp = send_http_request(proxy_addr, invalid_req.as_bytes())?;
    assert_eq!(resp.status, 400, "headers: {}", resp.headers);

    // 9. GET / with Host: app.nonexistent.localhost:<proxy_port> -> 404 Not Found.
    let unknown_dev_req = format!(
        "GET / HTTP/1.1\r\n\
         Host: app.nonexistent.localhost:{proxy_port}\r\n\
         Connection: close\r\n\r\n"
    );
    let resp = send_http_request(proxy_addr, unknown_dev_req.as_bytes())?;
    assert_eq!(resp.status, 404, "headers: {}", resp.headers);

    // 10. Oversized header (> 64 KiB) -> 431 Request Header Fields Too Large.
    let mut oversized =
        format!("GET / HTTP/1.1\r\nHost: localhost:{proxy_port}\r\nX-Big: ").into_bytes();
    oversized.resize(70_000, b'x');
    oversized.extend_from_slice(b"\r\n\r\n");
    let resp = send_http_request(proxy_addr, &oversized)?;
    assert_eq!(resp.status, 431, "headers: {}", resp.headers);

    // 11. Duplicate Host header -> 400 Bad Request, and 127.0.0.1 -> 200 OK landing page.
    let dup_host_req = format!(
        "GET / HTTP/1.1\r\n\
         Host: localhost:{proxy_port}\r\n\
         Host: app.owner.localhost:{proxy_port}\r\n\
         Connection: close\r\n\r\n"
    );
    let resp = send_http_request(proxy_addr, dup_host_req.as_bytes())?;
    assert_eq!(resp.status, 400, "headers: {}", resp.headers);

    let ip_landing_req = format!(
        "GET /services.json HTTP/1.1\r\n\
         Host: 127.0.0.1:{proxy_port}\r\n\
         Connection: close\r\n\r\n"
    );
    let resp = send_http_request(proxy_addr, ip_landing_req.as_bytes())?;
    assert_eq!(resp.status, 200, "headers: {}", resp.headers);

    // 12. Full-duplex protocol Upgrade (101 Switching Protocols) passes through transparently.
    {
        let mut sock = TcpStream::connect(proxy_addr)?;
        sock.set_read_timeout(Some(Duration::from_secs(30)))?;
        sock.set_write_timeout(Some(Duration::from_secs(30)))?;
        let upgrade_req = format!(
            "GET /upgrade HTTP/1.1\r\n\
             Host: app.owner.localhost:{proxy_port}\r\n\
             Connection: Upgrade\r\n\
             Upgrade: echo\r\n\r\n"
        );
        sock.write_all(upgrade_req.as_bytes())?;
        sock.flush()?;

        let (mut head_buf, head_end) = read_until_header_end(&mut sock)?;
        let head_str = std::str::from_utf8(&head_buf[..head_end]).map_err(Error::other)?;
        assert!(
            head_str.starts_with("HTTP/1.1 101 Switching Protocols"),
            "unexpected upgrade response: {head_str}"
        );
        let mut leftover = head_buf.split_off(head_end);
        let frame = b"bidirectional-frame-over-upgrade!";
        sock.write_all(frame)?;
        sock.flush()?;
        while leftover.len() < frame.len() {
            let mut tmp = [0u8; 256];
            let n = sock.read(&mut tmp)?;
            if n == 0 {
                break;
            }
            leftover.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(leftover.as_slice(), frame);
    }

    // 13. Delegated `leynet services --json` while `leynet up` is running on laptop.
    let delegated_json = laptop.ok(&["services", "--json", "--wait", "2"])?;
    let delegated_services: Vec<serde_json::Value> = serde_json::from_str(&delegated_json)?;
    assert!(
        delegated_services
            .iter()
            .any(|s| s["service"] == "app" && s["kind"] == "tcp"),
        "expected delegated services to contain 'app': {delegated_json}"
    );

    Ok(())
}

fn extract_csrf_token(html: &str) -> Result<String> {
    let marker = "<meta name=\"leynet-csrf\" content=\"";
    let start = html
        .find(marker)
        .ok_or_else(|| Error::other("missing leynet-csrf meta tag"))?
        + marker.len();
    let rest = &html[start..];
    let end = rest
        .find('"')
        .ok_or_else(|| Error::other("unterminated leynet-csrf meta tag"))?;
    Ok(rest[..end].to_owned())
}

#[test]
fn dashboard_control_plane_enforces_csrf_and_drives_invite_rename_revoke() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop, guest) = (
        Device(path("owner")),
        Device(path("laptop")),
        Device(path("guest")),
    );
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    join(&owner, &laptop, "laptop")?;

    let owner_port = port()?;
    let owner_addr: SocketAddr = format!("127.0.0.1:{owner_port}")
        .parse()
        .map_err(Error::other)?;
    let http_arg = owner_addr.to_string();
    let running = owner.up(&["--http", &http_arg])?;

    // 1. Fetch CSRF token from the address that leynet up has printed.
    let get_index = format!(
        "GET /?key={} HTTP/1.1\r\nHost: localhost:{owner_port}\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
        running.1
    );
    let index_resp = send_http_request(owner_addr, get_index.as_bytes())?;
    assert_eq!(index_resp.status, 200);
    let html = String::from_utf8_lossy(&index_resp.body);
    let csrf = extract_csrf_token(&html)?;
    assert_eq!(csrf.len(), 64);
    assert!(
        !html.contains("style=\""),
        "strict CSP dashboard HTML must contain zero inline styles"
    );

    // 2. CSRF & Origin defenses fail closed.
    let no_token = format!(
        "POST /_leynet/api/invite HTTP/1.1\r\nHost: localhost:{owner_port}\r\nOrigin: http://localhost:{owner_port}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    assert_eq!(
        send_http_request(owner_addr, no_token.as_bytes())?.status,
        403
    );

    let bad_origin = format!(
        "POST /_leynet/api/invite HTTP/1.1\r\nHost: localhost:{owner_port}\r\nOrigin: https://evil.example\r\nX-LeyNet-Token: {csrf}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    assert_eq!(
        send_http_request(owner_addr, bad_origin.as_bytes())?.status,
        403
    );

    let bad_ct = format!(
        "POST /_leynet/api/invite HTTP/1.1\r\nHost: localhost:{owner_port}\r\nOrigin: http://localhost:{owner_port}\r\nX-LeyNet-Token: {csrf}\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    assert_eq!(
        send_http_request(owner_addr, bad_ct.as_bytes())?.status,
        415
    );

    let post_json = |endpoint: &str, payload: &str| -> Result<HttpResponse> {
        let req = format!(
            "POST {endpoint} HTTP/1.1\r\n\
             Host: localhost:{owner_port}\r\n\
             Origin: http://localhost:{owner_port}\r\n\
             Sec-Fetch-Site: same-origin\r\n\
             X-LeyNet-Token: {csrf}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n\
             {payload}",
            payload.len()
        );
        send_http_request(owner_addr, req.as_bytes())
    };

    // 3. Rename `laptop` live via POST /_leynet/api/rename.
    let overview_req = format!(
        "GET /_leynet/api/overview HTTP/1.1\r\nHost: localhost:{owner_port}\r\nConnection: close\r\n\r\n"
    );
    let ov: serde_json::Value =
        serde_json::from_slice(&send_http_request(owner_addr, overview_req.as_bytes())?.body)?;
    let laptop_id = ov["peers"]
        .as_array()
        .and_then(|arr| arr.iter().find(|p| p["name"] == "laptop"))
        .and_then(|p| p["id"].as_str())
        .ok_or_else(|| Error::other("laptop peer missing from overview"))?
        .to_owned();

    let rename_resp = post_json(
        "/_leynet/api/rename",
        &serde_json::json!({ "peer_id": laptop_id, "name": "work-laptop" }).to_string(),
    )?;
    assert_eq!(
        rename_resp.status,
        200,
        "{}",
        String::from_utf8_lossy(&rename_resp.body)
    );
    let ov_after_rename: serde_json::Value =
        serde_json::from_slice(&send_http_request(owner_addr, overview_req.as_bytes())?.body)?;
    assert!(ov_after_rename["peers"].as_array().is_some_and(|arr| {
        arr.iter()
            .any(|p| p["id"] == laptop_id && p["name"] == "work-laptop")
    }));

    // 4. Create scoped + expiring guest invite via POST /_leynet/api/invite, join, approve, verify grant, and revoke.
    let invite_resp = post_json(
        "/_leynet/api/invite",
        r#"{"name":"contractor","ttl":"1h","only":["app","files"]}"#,
    )?;
    assert_eq!(
        invite_resp.status,
        200,
        "{}",
        String::from_utf8_lossy(&invite_resp.body)
    );
    let invite_body: serde_json::Value = serde_json::from_slice(&invite_resp.body)?;
    let invite_code = invite_body["code"]
        .as_str()
        .ok_or_else(|| Error::other("missing invite code"))?
        .to_owned();
    assert!(
        invite_body["link"]
            .as_str()
            .is_some_and(|l| l.starts_with("leynet://pair/"))
    );
    assert!(
        invite_body["qr_unicode"]
            .as_str()
            .is_some_and(|q| q.lines().count() >= 4)
    );

    // Overview MUST NEVER leak the secret invite code or deep link!
    let ov_waiting_raw = send_http_request(owner_addr, overview_req.as_bytes())?.body;
    let ov_waiting_text = String::from_utf8_lossy(&ov_waiting_raw);
    assert!(!ov_waiting_text.contains(&invite_code));
    assert!(!ov_waiting_text.contains("leynet://pair/"));

    let mut join_child = guest
        .command(&["join"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    join_child
        .stdin
        .take()
        .ok_or_else(|| Error::other("guest stdin"))?
        .write_all(format!("{invite_code}\n").as_bytes())?;

    let mut candidate_id = String::new();
    wait("guest awaiting approval on dashboard", || {
        let resp = send_http_request(owner_addr, overview_req.as_bytes())?;
        let val: serde_json::Value = serde_json::from_slice(&resp.body)?;
        if val["invite"]["stage"] == "awaiting_approval"
            && let Some(cid) = val["invite"]["candidate_peer_id"].as_str()
        {
            candidate_id = cid.to_owned();
            return Ok(true);
        }
        Ok(false)
    })?;

    let approve_resp = post_json("/_leynet/api/invite/approve", "{}")?;
    assert_eq!(
        approve_resp.status,
        200,
        "{}",
        String::from_utf8_lossy(&approve_resp.body)
    );
    assert!(join_child.wait()?.success());

    wait("contractor present in peers and grants", || {
        let resp = send_http_request(owner_addr, overview_req.as_bytes())?;
        let val: serde_json::Value = serde_json::from_slice(&resp.body)?;
        let has_peer = val["peers"].as_array().is_some_and(|arr| {
            arr.iter()
                .any(|p| p["id"] == candidate_id && p["name"] == "contractor")
        });
        let has_grant = val["grants"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|g| g["peer_id"] == candidate_id));
        Ok(has_peer && has_grant)
    })?;

    // 5. Revoke guest live via POST /_leynet/api/revoke.
    let revoke_resp = post_json(
        "/_leynet/api/revoke",
        &serde_json::json!({ "peer_id": candidate_id }).to_string(),
    )?;
    assert_eq!(
        revoke_resp.status,
        200,
        "{}",
        String::from_utf8_lossy(&revoke_resp.body)
    );
    let ov_after_revoke: serde_json::Value =
        serde_json::from_slice(&send_http_request(owner_addr, overview_req.as_bytes())?.body)?;
    assert!(
        !ov_after_revoke["peers"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|p| p["id"] == candidate_id))
    );
    assert!(
        !ov_after_revoke["grants"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|g| g["peer_id"] == candidate_id))
    );

    Ok(())
}

#[test]
fn dashboard_refresh_detects_replacement_even_on_the_same_port() -> Result<()> {
    let root = tempfile::tempdir()?;
    let owner = Device(root.path().join("owner"));
    owner.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    let web = port()?;
    let addr = SocketAddr::from(([127, 0, 0, 1], web));
    let instance = || -> Result<String> {
        let running = owner.up(&["--http", &addr.to_string()])?;
        let get = |path: &str| {
            let request = format!(
                "GET {path} HTTP/1.1\r\nHost: localhost:{web}\r\nConnection: close\r\n\r\n"
            );
            send_http_request(addr, request.as_bytes())
        };
        let page = get(&format!("/?key={}", running.1))?;
        let html = String::from_utf8_lossy(&page.body);
        let snapshot: serde_json::Value =
            serde_json::from_slice(&get("/_leynet/api/overview")?.body)?;
        let marker = snapshot["instance"]
            .as_str()
            .ok_or(Error::other("instance"))?;
        assert!(!marker.is_empty() && marker != running.1 && marker != extract_csrf_token(&html)?);
        assert!(html.contains(&format!("data-instance=\"{marker}\"")));
        Ok(marker.to_owned())
    };
    assert_ne!(instance()?, instance()?);
    Ok(())
}

/// The owner of an empty network can add its first device from the dashboard,
/// and an approval that is cancelled halfway never loosens the limits.
#[test]
fn dashboard_adds_the_first_device_and_keeps_its_limits() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (owner, guest) = (
        Device(root.path().join("owner")),
        Device(root.path().join("guest")),
    );
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    let web = port()?;
    let addr = SocketAddr::from(([127, 0, 0, 1], web));
    let running = owner.up(&["--http", &addr.to_string()])?;
    let get = |path: &str| {
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: localhost:{web}\r\nConnection: close\r\n\r\n");
        send_http_request(addr, request.as_bytes())
    };
    let overview = || -> Result<serde_json::Value> {
        Ok(serde_json::from_slice(&get("/_leynet/api/overview")?.body)?)
    };
    let page = get(&format!("/?key={}", running.1))?;
    let csrf = extract_csrf_token(&String::from_utf8_lossy(&page.body))?;
    let post = |path: &str, body: serde_json::Value| {
        let body = body.to_string();
        let request = format!(
            "POST /_leynet/api/{path} HTTP/1.1\r\nHost: localhost:{web}\r\n\
             Origin: http://localhost:{web}\r\nSec-Fetch-Site: same-origin\r\n\
             X-LeyNet-Token: {csrf}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        send_http_request(addr, request.as_bytes())
    };
    assert_eq!(overview()?["role"], "owner");

    let scopes: Vec<_> = (0..65).map(|n| format!("svc-{n}")).collect();
    for only in [serde_json::json!(scopes), serde_json::json!(["files", " "])] {
        assert_eq!(
            post("invite", serde_json::json!({ "only": only }))?.status,
            400
        );
    }
    let invited = post(
        "invite",
        serde_json::json!({ "name": "guest", "ttl": "1h", "only": ["files"] }),
    )?;
    assert_eq!(invited.status, 200);
    let invited: serde_json::Value = serde_json::from_slice(&invited.body)?;
    let code = invited["code"].as_str().ok_or(Error::other("code"))?;
    let mut join = guest.command(&["join"]).stdin(Stdio::piped()).spawn()?;
    join.stdin
        .take()
        .ok_or(Error::other("stdin"))?
        .write_all(format!("{code}\n").as_bytes())?;
    wait("the guest", || {
        Ok(overview()?["invite"]["stage"] == "awaiting_approval")
    })?;
    assert_eq!(post("invite/approve", serde_json::json!({}))?.status, 200);
    assert_eq!(post("invite/cancel", serde_json::json!({}))?.status, 200);
    let _ = join.wait()?;

    // The cancellation came in time or it did not. A member has its limits.
    let now = overview()?;
    let ids = |list: &str, key: &str| -> Vec<String> {
        now[list]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v[key].as_str().map(str::to_owned))
            .collect()
    };
    assert_eq!(ids("peers", "id"), ids("grants", "peer_id"));
    Ok(())
}

/// A network is there from `leynet create` on, and every way to look at it says so,
/// with what to do next. A device that is in no network hears that instead.
#[test]
fn a_new_network_is_not_taken_for_none() -> Result<()> {
    let root = tempfile::tempdir()?;
    let owner = Device(root.path().join("owner"));
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    let check = || -> Result<()> {
        let text = owner.ok(&["status"])?;
        let owns = format!("owns the network at {lan}");
        for part in ["No other devices yet", &owns, "Run leynet invite here"] {
            assert!(text.contains(part), "{text}");
        }
        assert!(!text.contains("Not in a network"), "{text}");
        let status = owner.ok(&["status", "--json", "--wait", "0"])?;
        let status: serde_json::Value = serde_json::from_str(&status)?;
        assert_eq!(status["owner"], true);
        assert_eq!(status["meeting"], lan);
        assert_eq!(status["health"]["state"], "ready");
        assert_eq!(status["health"]["notices"][0]["code"], "no_devices");
        let text = owner.ok(&["doctor"])?;
        assert!(text.contains("has no other devices yet"), "{text}");
        assert!(text.contains("Run leynet invite here"), "{text}");
        assert!(!text.contains("Not in a network"), "{text}");
        Ok(())
    };
    check()?;
    let web = port()?;
    let addr = SocketAddr::from(([127, 0, 0, 1], web));
    let _running = owner.up(&["--http", &addr.to_string()])?;
    check()?;
    let get = |path: &str| {
        let request = format!("GET {path} HTTP/1.1\r\nHost: localhost:{web}\r\n\r\n");
        send_http_request(addr, request.as_bytes())
    };
    for path in ["/", "/_leynet/api/overview"] {
        let page = String::from_utf8_lossy(&get(path)?.body).into_owned();
        assert!(page.contains("Ready. No other devices yet."), "{page}");
        assert!(page.contains("Run leynet invite here"), "{page}");
        assert!(!page.contains("Not in a network"), "{page}");
        // It only gets the ID that others see with its first invitation.
        assert!(page.contains("without an ID yet") || page.contains("\"self_id\": null"));
    }

    // This one never got into the network whose code it had.
    let lost = Device(root.path().join("lost"));
    let mut join = lost.command(&["join"]).stdin(Stdio::piped()).spawn()?;
    join.stdin
        .take()
        .ok_or(Error::other("stdin"))?
        .write_all(format!("lyn1/127.0.0.1:{}/12345678\n", port()?).as_bytes())?;
    assert!(!join.wait()?.success());
    let status = lost.ok(&["status"])?;
    assert!(
        status.contains("Not in a network") && status.contains("leynet join"),
        "{status}"
    );
    let status = lost.ok(&["status", "--json", "--wait", "0"])?;
    let status: serde_json::Value = serde_json::from_str(&status)?;
    assert_eq!(status["owner"], serde_json::Value::Null);
    assert_eq!(status["health"]["state"], "not_joined");
    let doctor = lost.run(&["doctor"])?;
    let text = String::from_utf8_lossy(&doctor.stdout);
    assert!(!doctor.status.success() && text.contains("not in a network."));
    // Nobody but its owner can add devices to a network.
    let invite = lost.run(&["invite", "--yes"])?;
    let text = String::from_utf8_lossy(&invite.stderr);
    assert!(!invite.status.success() && text.contains("not in a network."));
    Ok(())
}

/// A browser sends a whole form before it reads. It gets the answer even if nobody
/// wants the form.
#[test]
fn an_answer_of_the_page_arrives_before_the_connection_ends() -> Result<()> {
    let root = tempfile::tempdir()?;
    let owner = Device(root.path().join("owner"));
    owner.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    let web = port()?;
    let _running = owner.up(&["--http", &web.to_string()])?;
    let mut socket = TcpStream::connect(("127.0.0.1", web))?;
    socket.set_read_timeout(Some(Duration::from_secs(30)))?;
    socket.set_write_timeout(Some(Duration::from_secs(30)))?;
    let head = format!("POST / HTTP/1.1\r\nHost: app.nowhere.localhost:{web}\r\n\r\n");
    socket.write_all(head.as_bytes())?;
    for _ in 0..20 {
        socket.write_all(&[b'x'; 50_000])?;
        thread::sleep(Duration::from_millis(5));
    }
    let mut answer = String::new();
    socket.read_to_string(&mut answer)?;
    assert!(answer.starts_with("HTTP/1.1 404 "), "{answer}");
    assert!(answer.contains("No device is called nowhere"), "{answer}");
    Ok(())
}

/// Every program and user on this computer can open the page. Only the address
/// that `leynet up` prints lets somebody change something with it.
#[test]
fn the_page_takes_orders_only_from_who_has_its_address() -> Result<()> {
    let root = tempfile::tempdir()?;
    let owner = Device(root.path().join("owner"));
    owner.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    let web = port()?;
    let addr = SocketAddr::from(([127, 0, 0, 1], web));
    let running = owner.up(&["--http", &addr.to_string()])?;
    let key = running.1.as_str();
    assert_eq!(key.len(), 64);
    let get = |target: &str, host: &str| {
        let request =
            format!("GET {target} HTTP/1.1\r\nHost: {host}:{web}\r\nConnection: close\r\n\r\n");
        send_http_request(addr, request.as_bytes())
    };
    let token = |page: &HttpResponse| extract_csrf_token(&String::from_utf8_lossy(&page.body)).ok();

    let wrong = "0".repeat(64);
    let address = |key: &str| format!("/?key={key}");
    for (target, host) in [
        ("/".into(), "localhost"),
        (address(""), "localhost"),
        (address(&wrong), "localhost"),
        (address(&key[..63]), "localhost"),
        // It is only for this computer.
        (address(key), "192.168.1.5"),
    ] {
        let page = get(&target, host)?;
        assert_eq!(page.status, 200, "it can still look");
        assert!(token(&page).is_none(), "{target} {host}");
        let text = String::from_utf8_lossy(&page.body);
        assert!(
            text.contains("open the address that leynet up printed"),
            "{text}"
        );
        assert!(text.contains("LeyNet Mesh Dashboard") && !text.contains(key));
    }

    let page = get(&address(key), "localhost")?;
    let first = token(&page).ok_or(Error::other("no token"))?;
    assert!(!String::from_utf8_lossy(&page.body).contains("look-only"));
    // Other programs on this computer would get a cookie, too, whatever their port.
    assert!(!page.headers.to_ascii_lowercase().contains("set-cookie"));
    assert_eq!(
        token(&get(&address(key), "localhost")?),
        Some(first.clone())
    );

    for (token, status) in [(wrong.as_str(), 403), (key, 403), (first.as_str(), 200)] {
        let request = format!(
            "POST /_leynet/api/invite/cancel HTTP/1.1\r\nHost: localhost:{web}\r\n\
             X-LeyNet-Token: {token}\r\nContent-Type: application/json\r\n\
             Content-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        assert_eq!(send_http_request(addr, request.as_bytes())?.status, status);
    }
    Ok(())
}

/// Commands and the page share one place for an invitation. None of them can
/// take away what another one waits with.
#[test]
fn an_invitation_belongs_to_the_command_that_made_it() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (owner, laptop) = (
        Device(root.path().join("owner")),
        Device(root.path().join("laptop")),
    );
    owner.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    let web = port()?;
    let addr = SocketAddr::from(([127, 0, 0, 1], web));
    let running = owner.up(&["--http", &addr.to_string()])?;
    let request = format!(
        "GET /?key={} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        running.1
    );
    let page = send_http_request(addr, request.as_bytes())?;
    let token = extract_csrf_token(&String::from_utf8_lossy(&page.body))?;
    let post = |path: &str| {
        let request = format!(
            "POST /_leynet/api/{path} HTTP/1.1\r\nHost: localhost:{web}\r\n\
             X-LeyNet-Token: {token}\r\nContent-Type: application/json\r\n\
             Content-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        send_http_request(addr, request.as_bytes())
    };
    let invite = |args: &[&str]| -> Result<(Running, String)> {
        let mut child = owner
            .command(&["invite", "--yes"])
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut code = String::new();
        BufReader::new(child.stdout.take().ok_or(Error::other("stdout"))?).read_line(&mut code)?;
        Ok((Running(child, String::new()), code))
    };
    let refused = |args: &[&str], reason: &str| -> Result<()> {
        let output = owner.run(&[&["invite", "--yes"], args].concat())?;
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success() && text.contains(reason), "{text}");
        Ok(())
    };

    let (mut first, code) = invite(&["--name", "laptop", "--only", "files"])?;
    assert!(code.starts_with("lyn1/"), "{code}");
    refused(&[], "still waiting for its device")?;
    refused(&["--ttl", "1s"], "at least 5s")?;
    let busy = post("invite")?;
    assert_eq!(busy.status, 409);
    assert!(String::from_utf8_lossy(&busy.body).contains("still waiting for its device"));
    assert_eq!(post("invite/cancel")?.status, 200);

    // The first one has lost nothing, and its device gets the right limits.
    let mut join = laptop.command(&["join"]).stdin(Stdio::piped()).spawn()?;
    join.stdin
        .take()
        .ok_or(Error::other("stdin"))?
        .write_all(code.as_bytes())?;
    assert!(join.wait()?.success() && first.0.wait()?.success());
    let grants: serde_json::Value = serde_json::from_str(&owner.ok(&["grants", "--json"])?)?;
    assert_eq!(grants[0]["name"], "laptop");
    assert_eq!(grants[0]["allowed_services"], serde_json::json!(["files"]));

    // The page replaces and withdraws what it made itself.
    assert_eq!(post("invite")?.status, 200);
    refused(&[], "still waiting for its device")?;
    assert_eq!(post("invite")?.status, 200);
    assert_eq!(post("invite/cancel")?.status, 200);
    // So does a command that is interrupted.
    for _ in 0..2 {
        wait("room for the next invitation", || {
            Ok(invite(&[])?.1.starts_with("lyn1/"))
        })?;
    }
    Ok(())
}

/// Approving a pending device through the dashboard with an already-taken name
/// must fail with 409 Conflict and keep the pending approval open for a unique name.
#[test]
fn dashboard_approve_rejects_duplicate_device_names_without_losing_approval() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (owner, first, second) = (
        Device(root.path().join("owner")),
        Device(root.path().join("first")),
        Device(root.path().join("second")),
    );
    owner.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    let web = port()?;
    let addr = SocketAddr::from(([127, 0, 0, 1], web));
    let running = owner.up(&["--http", &addr.to_string()])?;

    // Pair the first device as "laptop".
    let mut inv1 = owner
        .command(&["invite", "--name", "laptop", "--yes"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut code1 = String::new();
    BufReader::new(inv1.stdout.take().ok_or(Error::other("stdout"))?).read_line(&mut code1)?;
    let mut join1 = first.command(&["join"]).stdin(Stdio::piped()).spawn()?;
    join1
        .stdin
        .take()
        .ok_or(Error::other("stdin"))?
        .write_all(code1.as_bytes())?;
    assert!(inv1.wait()?.success() && join1.wait()?.success());

    let page_req = format!(
        "GET /?key={} HTTP/1.1\r\nHost: localhost:{web}\r\nConnection: close\r\n\r\n",
        running.1
    );
    let page = send_http_request(addr, page_req.as_bytes())?;
    let token = extract_csrf_token(&String::from_utf8_lossy(&page.body))?;
    let post = |path: &str, body: &str| {
        let req = format!(
            "POST /_leynet/api/{path} HTTP/1.1\r\nHost: localhost:{web}\r\n\
             X-LeyNet-Token: {token}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        send_http_request(addr, req.as_bytes())
    };
    let overview = || -> Result<serde_json::Value> {
        let req = format!(
            "GET /_leynet/api/overview HTTP/1.1\r\nHost: localhost:{web}\r\nConnection: close\r\n\r\n"
        );
        let resp = send_http_request(addr, req.as_bytes())?;
        Ok(serde_json::from_slice(&resp.body)?)
    };

    // Invite second device without pre-setting a name.
    let created = post("invite", "{}")?;
    assert_eq!(created.status, 200);
    let created_json: serde_json::Value = serde_json::from_slice(&created.body)?;
    let code2 = created_json["code"]
        .as_str()
        .ok_or_else(|| Error::other("missing invite code"))?;
    let mut join2 = second.command(&["join"]).stdin(Stdio::piped()).spawn()?;
    join2
        .stdin
        .take()
        .ok_or(Error::other("stdin"))?
        .write_all(format!("{code2}\n").as_bytes())?;

    wait("second device awaiting approval", || {
        Ok(overview()?["invite"]["stage"] == "awaiting_approval")
    })?;

    // Approving with duplicate name "laptop" (or case variant "LAPTOP") must fail 409.
    let dup = post("invite/approve", r#"{"name":"laptop"}"#)?;
    assert_eq!(dup.status, 409, "{}", String::from_utf8_lossy(&dup.body));
    let dup_case = post("invite/approve", r#"{"name":"LAPTOP"}"#)?;
    assert_eq!(
        dup_case.status,
        409,
        "{}",
        String::from_utf8_lossy(&dup_case.body)
    );

    // Pending approval is still alive; approving with a unique name succeeds.
    let ok = post("invite/approve", r#"{"name":"tablet"}"#)?;
    assert_eq!(ok.status, 200, "{}", String::from_utf8_lossy(&ok.body));
    assert!(join2.wait()?.success());
    wait("approved tablet visible", || {
        let ov = overview()?;
        let names: Vec<_> = ov["peers"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|p| p["name"].as_str())
            .collect();
        Ok(names.contains(&"laptop") && names.contains(&"tablet") && names.len() == 2)
    })?;
    Ok(())
}
