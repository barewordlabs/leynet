//! Adversarial integration tests for `leynet-meet` and `leynetd`:
//! - TLS/plaintext non-loopback guardrails
//! - TCP reset/abort connection storms against accept loops (`leynet-meet` & `leynetd`)
//! - Hostile/oversized HTTP probes on `leynetd` `/livez`, `/readyz`, `/metrics`
//! - Hostile non-WebSocket & malformed binary frames against `leynet-meet`

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

struct Guard(Child);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> Result<u16> {
    let l = TcpListener::bind("127.0.0.1:0")?;
    Ok(l.local_addr()?.port())
}

fn wait_tcp(addr: SocketAddr, limit: Duration) -> Result<()> {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    Err(format!("timed out waiting for {addr}").into())
}

fn http_get(addr: SocketAddr, req: &[u8]) -> Result<String> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    s.set_read_timeout(Some(Duration::from_secs(2)))?;
    s.set_write_timeout(Some(Duration::from_secs(2)))?;
    s.write_all(req)?;
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    Ok(String::from_utf8_lossy(&out).into_owned())
}

#[test]
fn leynet_meet_enforces_plaintext_guardrail_and_survives_rst_and_garbage_flood() -> Result<()> {
    let meet_bin = env!("CARGO_BIN_EXE_leynet-meet");

    // 1) Refuses non-loopback plaintext without --insecure-plaintext.
    let refused = Command::new(meet_bin)
        .args(["--listen", "0.0.0.0:48779"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()?;
    assert!(
        !refused.status.success(),
        "leynet-meet must refuse non-loopback plaintext without --insecure-plaintext"
    );

    // 2) Refuses port 0.
    let zero_port = Command::new(meet_bin)
        .args(["--listen", "127.0.0.1:0"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()?;
    assert!(
        !zero_port.status.success(),
        "leynet-meet must refuse port 0"
    );

    // 3) Start live loopback switch and bombard with immediate drops, garbage HTTP,
    // wrong paths, Origin headers, and oversized upgrades.
    let port = free_port()?;
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse()?;
    let mut child = Guard(
        Command::new(meet_bin)
            .args(["--listen", &addr.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    wait_tcp(addr, Duration::from_secs(5))?;

    // Rapid connect+close burst (triggers ECONNABORTED/EINVAL races on BSD/macOS accept()).
    for _ in 0..40 {
        if let Ok(stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(500)) {
            drop(stream);
        }
    }

    // Hostile HTTP/upgrade requests must be rejected cleanly without crashing server.
    let hostile_payloads: &[&[u8]] = &[
        b"NOT HTTP AT ALL\r\n\r\n",
        b"GET /wrong HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        b"GET /v1/meet HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        b"POST /v1/meet HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 99999999\r\n\r\n",
    ];
    for payload in hostile_payloads {
        let resp = http_get(addr, payload)?;
        assert!(
            !resp.contains("101 Switching Protocols"),
            "hostile request must never upgrade: {resp}"
        );
    }

    // Process must still be alive and accepting clean WebSocket upgrades after the storm.
    assert!(
        child.0.try_wait()?.is_none(),
        "leynet-meet crashed during hostile connection storm!"
    );
    let upgrade = format!(
        "GET /v1/meet HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    let mut good = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    good.set_read_timeout(Some(Duration::from_secs(2)))?;
    good.write_all(upgrade.as_bytes())?;
    let mut head = [0u8; 256];
    let n = good.read(&mut head)?;
    let head_str = String::from_utf8_lossy(&head[..n]);
    assert!(
        head_str.starts_with("HTTP/1.1 101"),
        "expected healthy 101 after storm, got: {head_str}"
    );
    drop(good);

    Ok(())
}

#[test]
fn leynetd_relay_survives_probe_abuse_and_rst_storms() -> Result<()> {
    let daemon_bin = env!("CARGO_BIN_EXE_leynetd");
    let tmp = tempfile::tempdir()?;
    let run_dir = tmp.path().join("run");
    let state_dir = tmp.path().join("state");
    std::fs::create_dir_all(&run_dir)?;
    std::fs::create_dir_all(&state_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700))?;
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700))?;
    }

    let health_port = free_port()?;
    let relay_port = free_port()?;
    let health_addr: SocketAddr = format!("127.0.0.1:{health_port}").parse()?;
    let relay_addr: SocketAddr = format!("127.0.0.1:{relay_port}").parse()?;

    let cfg_path = state_dir.join("relay.json");
    let cfg = serde_json::json!({
        "cluster": "adv-relay",
        "run_dir": run_dir,
        "state_file": state_dir.join("relay.sac"),
        "health": health_addr.to_string(),
        "service": {
            "role": "relay",
            "listen": relay_addr.to_string()
        }
    });
    std::fs::write(&cfg_path, serde_json::to_vec(&cfg)?)?;

    // Initialize local SAC store for relay role.
    let init = Command::new(daemon_bin)
        .args(["--config", &cfg_path.to_string_lossy(), "init"])
        .output()?;
    assert!(
        init.status.success(),
        "leynetd init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let mut daemon = Guard(
        Command::new(daemon_bin)
            .args(["--config", &cfg_path.to_string_lossy(), "serve"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    wait_tcp(health_addr, Duration::from_secs(5))?;

    // Wait until /readyz reports 200 OK.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(resp) = http_get(
            health_addr,
            b"GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n",
        ) && resp.starts_with("HTTP/1.1 200 OK")
        {
            break;
        }
        assert!(Instant::now() < deadline, "leynetd never became ready");
        std::thread::sleep(Duration::from_millis(100));
    }

    // 1) Hammer health listener with rapid disconnects, oversized request lines, and bad paths.
    for _ in 0..32 {
        if let Ok(s) = TcpStream::connect_timeout(&health_addr, Duration::from_millis(500)) {
            drop(s);
        }
    }
    let huge = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(2048));
    // It takes a few connections at once and drops the rest, so this one may have to wait
    // until those from above are gone.
    let mut huge_resp = String::new();
    while huge_resp.is_empty() && Instant::now() < deadline {
        huge_resp = http_get(health_addr, huge.as_bytes()).unwrap_or_default();
    }
    assert!(huge_resp.contains("404 Not Found"), "{huge_resp}");

    let post_resp = http_get(health_addr, b"POST /metrics HTTP/1.1\r\n\r\n")?;
    assert!(post_resp.contains("404 Not Found"), "{post_resp}");

    // 2) Hammer relay listener with rapid disconnects too.
    for _ in 0..32 {
        if let Ok(s) = TcpStream::connect_timeout(&relay_addr, Duration::from_millis(500)) {
            drop(s);
        }
    }

    // 3) Daemon must remain healthy, serving /livez, /readyz, and /metrics cleanly.
    assert!(
        daemon.0.try_wait()?.is_none(),
        "leynetd exited during probe/RST abuse!"
    );
    let livez = http_get(
        health_addr,
        b"GET /livez HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )?;
    assert!(livez.starts_with("HTTP/1.1 200 OK") && livez.contains("live\n"));
    let metrics = http_get(
        health_addr,
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )?;
    assert!(
        metrics.starts_with("HTTP/1.1 200 OK")
            && metrics.contains("leynet_ready 1")
            && metrics.contains("leynet_relay_connected"),
        "{metrics}"
    );

    Ok(())
}
