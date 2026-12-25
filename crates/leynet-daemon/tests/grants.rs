//! End-to-end multi-process integration tests for scoped, time-limited guest
//! invitations (`--ttl`, `--only`, `leynet grants`, and automatic revocation).

use std::io::{BufRead, BufReader, Error, Read, Result, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct Device(PathBuf);

struct Running {
    child: Child,
    stderr: Arc<Mutex<String>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Running {
    fn stderr_text(&self) -> String {
        self.stderr
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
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

    fn refused(&self, args: &[&str], reason: &str) -> Result<()> {
        let output = self.run(args)?;
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && text.contains(reason),
            "{args:?}: status={} stderr={text}",
            output.status
        );
        Ok(())
    }

    fn up(&self, args: &[&str]) -> Result<Running> {
        let mut command = self.command(&["up"]);
        let mut child = command.args(args).stderr(Stdio::piped()).spawn()?;
        let mut log = BufReader::new(child.stderr.take().ok_or(Error::other("stderr"))?);
        let captured = Arc::new(Mutex::new(String::new()));
        let running = Running {
            child,
            stderr: captured.clone(),
        };
        let mut line = String::new();
        while !line.starts_with("Connected as") {
            line.clear();
            if log.read_line(&mut line)? == 0 {
                return Err(Error::other(format!(
                    "leynet up ended early: {}",
                    running.stderr_text()
                )));
            }
            if let Ok(mut guard) = captured.lock() {
                guard.push_str(&line);
            }
        }
        thread::spawn(move || {
            let mut next = String::new();
            loop {
                next.clear();
                match log.read_line(&mut next) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if let Ok(mut guard) = captured.lock() {
                            guard.push_str(&next);
                        }
                    }
                }
            }
        });
        Ok(running)
    }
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
            _ => continue,
        }
    }
    Err(Error::other("no free local test port"))
}

fn wait(what: &str, timeout: Duration, mut ready: impl FnMut() -> Result<bool>) -> Result<()> {
    let end = Instant::now() + timeout;
    while !ready()? {
        if Instant::now() > end {
            return Err(Error::other(format!("timed out waiting for {what}")));
        }
        thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

fn start_echo_server() -> Result<std::net::SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    thread::spawn(move || {
        for socket in listener.incoming().flatten() {
            thread::spawn(move || {
                let _ = std::io::copy(&mut &socket, &mut &socket);
                let _ = socket.shutdown(Shutdown::Write);
            });
        }
    });
    Ok(addr)
}

fn tcp_roundtrip(port: u16, payload: &[u8], timeout: Duration) -> Result<Vec<u8>> {
    let mut socket = TcpStream::connect(("127.0.0.1", port))?;
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;
    socket.write_all(payload)?;
    socket.shutdown(Shutdown::Write)?;
    let mut echoed = Vec::new();
    socket.read_to_end(&mut echoed)?;
    Ok(echoed)
}

#[test]
fn scoped_timed_guest_access_and_automatic_revocation() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, contractor) = (Device(path("owner")), Device(path("contractor")));

    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;

    let echo_addr = start_echo_server()?;
    let secret_addr = start_echo_server()?;
    let echo_share = format!("echo={echo_addr}");
    let secret_share = format!("secret={secret_addr}");
    let inbox = path("inbox");

    let owner_up = owner.up(&[
        "--inbox",
        &inbox.to_string_lossy(),
        "--share",
        &echo_share,
        "--share",
        &secret_share,
    ])?;

    // Pair guest with a 6-second TTL scoped strictly to `echo`.
    let mut invite = owner
        .command(&[
            "invite",
            "--name",
            "contractor",
            "--yes",
            "--ttl",
            "6s",
            "--only",
            "echo",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut code = String::new();
    BufReader::new(invite.stdout.take().ok_or(Error::other("invite stdout"))?)
        .read_line(&mut code)?;

    let mut join_child = contractor
        .command(&["join"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    join_child
        .stdin
        .take()
        .ok_or(Error::other("join stdin"))?
        .write_all(code.as_bytes())?;

    let invite_out = invite.wait_with_output()?;
    assert!(
        invite_out.status.success(),
        "invite failed: {}",
        String::from_utf8_lossy(&invite_out.stderr)
    );

    // Check `leynet grants --json` and `leynet status --json` while `join` finishes its trailing pause.
    let grants_text = owner.ok(&["grants", "--json"])?;
    let grants: serde_json::Value = serde_json::from_str(&grants_text)?;
    let list = grants
        .as_array()
        .ok_or(Error::other("grants --json must return an array"))?;
    assert_eq!(list.len(), 1, "expected 1 active grant: {grants_text}");
    assert_eq!(list[0]["name"], "contractor");
    assert_eq!(list[0]["allowed_services"], serde_json::json!(["echo"]));
    let created_at = list[0]["created_at"]
        .as_u64()
        .ok_or(Error::other("missing created_at"))?;
    let expires_at = list[0]["expires_at"]
        .as_u64()
        .ok_or(Error::other("missing expires_at"))?;
    assert_eq!(expires_at, created_at + 6);
    let contractor_id = list[0]["peer_id"]
        .as_str()
        .ok_or(Error::other("missing peer_id"))?
        .to_owned();

    let table = owner.ok(&["grants"])?;
    assert!(
        table.contains("DEVICE")
            && table.contains("contractor")
            && table.contains(&contractor_id)
            && table.contains("echo"),
        "{table}"
    );

    let status_text = owner.ok(&["status", "--json", "--wait", "0"])?;
    let status: serde_json::Value = serde_json::from_str(&status_text)?;
    assert_eq!(status["grants"], grants);
    assert!(
        status["peers"]
            .as_array()
            .is_some_and(|peers| peers.iter().any(|p| p["id"] == contractor_id)),
        "expected contractor in peers: {status_text}"
    );

    let join_out = join_child.wait_with_output()?;
    assert!(
        join_out.status.success(),
        "join failed: {}",
        String::from_utf8_lossy(&join_out.stderr)
    );

    // Start contractor forwarding both `echo` (permitted) and `secret` (denied).
    let (echo_local, secret_local) = (port()?, port()?);
    let echo_fwd = format!("{echo_local}=owner/echo");
    let secret_fwd = format!("{secret_local}=owner/secret");
    let _contractor_up = contractor.up(&["--forward", &echo_fwd, "--forward", &secret_fwd])?;

    wait("contractor online", Duration::from_secs(4), || {
        let text = contractor.ok(&["status", "--json", "--wait", "0"])?;
        let val: serde_json::Value = serde_json::from_str(&text)?;
        Ok(val["peers"]
            .as_array()
            .is_some_and(|peers| peers.iter().any(|p| p["online"] == true)))
    })?;

    // 1. Permitted `echo` service succeeds end-to-end.
    let payload = b"hello from scoped contractor";
    let echoed = tcp_roundtrip(echo_local, payload, Duration::from_secs(4))?;
    assert_eq!(echoed, payload);

    // 2. Denied `secret` service closes immediately with zero bytes.
    let started = Instant::now();
    let mut denied_sock = TcpStream::connect(("127.0.0.1", secret_local))?;
    denied_sock.set_read_timeout(Some(Duration::from_secs(4)))?;
    let mut byte = [0u8; 1];
    assert_eq!(denied_sock.read(&mut byte).unwrap_or(0), 0);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "disallowed service must be refused promptly"
    );

    // 3. Denied `files` capability refuses `leynet send`.
    let sample = path("sample.txt");
    std::fs::write(&sample, b"not allowed")?;
    contractor.refused(
        &["send", "owner", &sample.to_string_lossy()],
        "guest grant does not permit",
    )?;
    assert_eq!(std::fs::read_dir(&inbox)?.count(), 0);

    // 4. Wait for the 6-second TTL to expire and verify automatic cryptographic revocation.
    wait(
        "automatic expiry revocation",
        Duration::from_secs(15),
        || {
            let grants_now: serde_json::Value =
                serde_json::from_str(&owner.ok(&["grants", "--json"])?)?;
            if grants_now != serde_json::json!([]) {
                return Ok(false);
            }
            let status_now: serde_json::Value =
                serde_json::from_str(&owner.ok(&["status", "--json", "--wait", "0"])?)?;
            let peer_gone = status_now["peers"]
                .as_array()
                .is_some_and(|peers| !peers.iter().any(|p| p["id"] == contractor_id));
            let grants_empty = status_now["grants"] == serde_json::json!([]);
            Ok(peer_gone && grants_empty)
        },
    )?;

    assert_eq!(owner.ok(&["grants"])?.trim(), "No active guest grants.");
    let owner_log = owner_up.stderr_text();
    assert!(
        owner_log.contains(&format!(
            "Revoked expired guest contractor ({contractor_id})."
        )),
        "expected revocation note on stderr, got:\n{owner_log}"
    );

    // 5. After revocation, contractor can no longer use `echo`.
    let mut post_revoke = TcpStream::connect(("127.0.0.1", echo_local))?;
    post_revoke.set_read_timeout(Some(Duration::from_secs(3)))?;
    post_revoke.set_write_timeout(Some(Duration::from_secs(3)))?;
    let _ = post_revoke.write_all(b"should not echo");
    let _ = post_revoke.shutdown(Shutdown::Write);
    let mut after_buf = Vec::new();
    let _ = post_revoke.read_to_end(&mut after_buf);
    assert!(
        after_buf.is_empty(),
        "revoked contractor must not receive data from echo, got {} bytes",
        after_buf.len()
    );

    Ok(())
}

#[test]
fn grant_cli_validation_files_scope_and_manual_remove() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, guest) = (Device(path("owner")), Device(path("guest")));

    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;

    // Invalid TTL and scope arguments fail before starting an invitation.
    owner.refused(&["invite", "--ttl", "4s", "--yes"], "at least 5s")?;
    owner.refused(&["invite", "--ttl", "31d", "--yes"], "exceed 30d")?;
    owner.refused(&["invite", "--ttl", "1h2h", "--yes"], "duplicate unit")?;
    owner.refused(&["invite", "--only", "SSH", "--yes"], "Invalid scope")?;
    owner.refused(&["invite", "--only", "foo:bar", "--yes"], "Invalid scope")?;

    let echo_addr = start_echo_server()?;
    let echo_share = format!("echo={echo_addr}");
    let inbox = path("inbox");
    let _owner_up = owner.up(&["--inbox", &inbox.to_string_lossy(), "--share", &echo_share])?;

    // Invite a permanent guest scoped only to `files`.
    let mut invite = owner
        .command(&["invite", "--name", "uploader", "--yes", "--only", "files"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut code = String::new();
    BufReader::new(invite.stdout.take().ok_or(Error::other("invite stdout"))?)
        .read_line(&mut code)?;

    let mut join_child = guest
        .command(&["join"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    join_child
        .stdin
        .take()
        .ok_or(Error::other("join stdin"))?
        .write_all(code.as_bytes())?;
    let invite_out = invite.wait_with_output()?;
    let join_out = join_child.wait_with_output()?;
    assert!(
        invite_out.status.success(),
        "invite failed: {}",
        String::from_utf8_lossy(&invite_out.stderr)
    );
    assert!(
        join_out.status.success(),
        "join failed: {}",
        String::from_utf8_lossy(&join_out.stderr)
    );

    // Non-owner cannot list grants.
    guest.refused(&["grants"], "Only the device that owns")?;

    // `files` scope allows sending files to owner, but denies shared TCP services like `echo`.
    let echo_local = port()?;
    let echo_fwd = format!("{echo_local}=owner/echo");
    let _guest_up = guest.up(&["--forward", &echo_fwd])?;
    wait("guest online", Duration::from_secs(10), || {
        let text = guest.ok(&["status", "--json", "--wait", "0"])?;
        let val: serde_json::Value = serde_json::from_str(&text)?;
        Ok(val["peers"]
            .as_array()
            .is_some_and(|peers| peers.iter().any(|p| p["online"] == true)))
    })?;

    let upload = path("report.txt");
    std::fs::write(&upload, b"scoped upload ok")?;
    guest.ok(&["send", "owner", &upload.to_string_lossy()])?;
    assert_eq!(
        std::fs::read(inbox.join("report.txt"))?,
        b"scoped upload ok"
    );

    let mut denied_echo = TcpStream::connect(("127.0.0.1", echo_local))?;
    denied_echo.set_read_timeout(Some(Duration::from_secs(4)))?;
    assert_eq!(denied_echo.read(&mut [0u8; 1]).unwrap_or(0), 0);
    drop(_guest_up);

    // `leynet grants` shows `never` expiry and `files` scope.
    let table = owner.ok(&["grants"])?;
    assert!(
        table.contains("uploader") && table.contains("files") && table.contains("never"),
        "{table}"
    );

    // Manual `leynet remove` clears the grant entry as well.
    owner.ok(&["remove", "uploader", "--yes"])?;
    assert_eq!(owner.ok(&["grants", "--json"])?.trim(), "[]");

    Ok(())
}

#[test]
fn mesh_wide_owner_grants_enforced_by_other_members() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop, contractor) = (
        Device(path("owner")),
        Device(path("laptop")),
        Device(path("contractor")),
    );

    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    let _owner_up = owner.up(&[])?;

    // Pair `laptop` as an unrestricted member.
    {
        let mut inv = owner
            .command(&["invite", "--name", "laptop", "--yes"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut code = String::new();
        BufReader::new(inv.stdout.take().ok_or(Error::other("stdout"))?).read_line(&mut code)?;
        let mut join = laptop
            .command(&["join"])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        join.stdin
            .take()
            .ok_or(Error::other("stdin"))?
            .write_all(code.as_bytes())?;
        assert!(inv.wait()?.success() && join.wait()?.success());
    }

    // Pair `contractor` with an owner grant restricted strictly to `echo`.
    {
        let mut inv = owner
            .command(&["invite", "--name", "contractor", "--yes", "--only", "echo"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut code = String::new();
        BufReader::new(inv.stdout.take().ok_or(Error::other("stdout"))?).read_line(&mut code)?;
        let mut join = contractor
            .command(&["join"])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        join.stdin
            .take()
            .ok_or(Error::other("stdin"))?
            .write_all(code.as_bytes())?;
        assert!(inv.wait()?.success() && join.wait()?.success());
    }

    let echo_addr = start_echo_server()?;
    let secret_addr = start_echo_server()?;
    let laptop_inbox = path("laptop_inbox");
    let echo_share = format!("echo={echo_addr}");
    let secret_share = format!("secret={secret_addr}");

    // `laptop` shares `echo`, `secret`, and an inbox WITHOUT any local `--allow` flag:
    // it must enforce the owner's distributed `--only echo` policy automatically!
    let _laptop_up = laptop.up(&[
        "--inbox",
        &laptop_inbox.to_string_lossy(),
        "--share",
        &echo_share,
        "--share",
        &secret_share,
    ])?;

    // Wait for `laptop` to persist synced `owner-grants.json` from `owner`.
    wait(
        "laptop synced owner grants",
        Duration::from_secs(10),
        || {
            let synced = path("laptop").join("owner-grants.json");
            if !synced.is_file() {
                return Ok(false);
            }
            let text = std::fs::read_to_string(&synced)?;
            Ok(text.contains("\"echo\""))
        },
    )?;

    let laptop_status: serde_json::Value =
        serde_json::from_str(&laptop.ok(&["status", "--json", "--wait", "0"])?)?;
    let laptop_id = laptop_status["id"]
        .as_str()
        .ok_or(Error::other("missing laptop id"))?
        .to_owned();

    let (echo_local, secret_local) = (port()?, port()?);
    let echo_fwd = format!("{echo_local}={laptop_id}/echo");
    let secret_fwd = format!("{secret_local}={laptop_id}/secret");
    let _contractor_up = contractor.up(&["--forward", &echo_fwd, "--forward", &secret_fwd])?;

    wait(
        "contractor sees laptop online",
        Duration::from_secs(10),
        || {
            let text = contractor.ok(&["status", "--json", "--wait", "0"])?;
            let val: serde_json::Value = serde_json::from_str(&text)?;
            Ok(val["peers"].as_array().is_some_and(|peers| {
                peers
                    .iter()
                    .any(|p| p["id"] == laptop_id && p["online"] == true)
            }))
        },
    )?;

    // 1. Permitted `laptop/echo` works peer-to-peer.
    let payload = b"mesh-wide scoped echo";
    assert_eq!(
        tcp_roundtrip(echo_local, payload, Duration::from_secs(5))?,
        payload
    );

    // 2. Denied `laptop/secret` is refused by `laptop` using the owner's synced grant.
    let mut denied_sock = TcpStream::connect(("127.0.0.1", secret_local))?;
    denied_sock.set_read_timeout(Some(Duration::from_secs(4)))?;
    assert_eq!(denied_sock.read(&mut [0u8; 1]).unwrap_or(0), 0);

    // 3. Denied `files` capability refuses `leynet send <laptop_id> ...`.
    let sample = path("mesh_secret.txt");
    std::fs::write(&sample, b"blocked by owner grant")?;
    contractor.refused(
        &["send", &laptop_id, &sample.to_string_lossy()],
        "guest grant does not permit",
    )?;
    assert_eq!(std::fs::read_dir(&laptop_inbox)?.count(), 0);

    // 4. `leynet services` on `contractor` discovers `laptop/echo` only (not `secret` or `files`).
    let svc_json = contractor.ok(&["services", "--json", "--wait", "2"])?;
    let rows: Vec<serde_json::Value> = serde_json::from_str(&svc_json)?;
    assert!(
        rows.iter()
            .any(|r| r["peer_id"] == laptop_id && r["service"] == "echo"),
        "expected laptop/echo in services: {svc_json}"
    );
    assert!(
        !rows.iter().any(
            |r| r["peer_id"] == laptop_id && (r["service"] == "secret" || r["kind"] == "files")
        ),
        "disallowed services leaked to scoped guest: {svc_json}"
    );

    Ok(())
}

#[test]
fn an_invitation_that_cannot_be_limited_is_refused_before_it_has_a_code() -> Result<()> {
    let root = tempfile::tempdir()?;
    let owner = Device(root.path().join("owner"));
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    let scopes: Vec<_> = (0..65).map(|n| format!("svc-{n}")).collect();
    let mut many = vec!["invite", "--yes", "--ttl", "1h"];
    many.extend(scopes.iter().flat_map(|scope| ["--only", scope]));
    owner.refused(&many, "at most 64 scopes")?;
    let long = "x".repeat(65);
    owner.refused(
        &["invite", "--yes", "--name", &long, "--only", "files"],
        "1 to 64 characters",
    )
}

#[test]
fn members_receive_limits_larger_than_one_message() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    let scopes: Vec<_> = (0..64)
        .map(|n| format!("service-with-a-long-name-{n}"))
        .collect();
    let grants: Vec<_> = (0..100)
        .map(|n| {
            serde_json::json!({
                "peer_id": format!("{n:016x}"),
                "name": format!("guest-{n}"),
                "allowed_services": scopes,
                "created_at": 0
            })
        })
        .collect();
    let file = serde_json::json!({ "format_version": 1, "grants": grants }).to_string();
    assert!(file.len() > 3 * 64 * 1024);
    std::fs::write(path("owner").join("grants.json"), file)?;
    let _owner_up = owner.up(&[])?;

    let mut inv = owner
        .command(&["invite", "--name", "laptop", "--yes"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut code = String::new();
    BufReader::new(inv.stdout.take().ok_or(Error::other("stdout"))?).read_line(&mut code)?;
    let mut join = laptop.command(&["join"]).stdin(Stdio::piped()).spawn()?;
    join.stdin
        .take()
        .ok_or(Error::other("stdin"))?
        .write_all(code.as_bytes())?;
    assert!(inv.wait()?.success() && join.wait()?.success());

    let _laptop_up = laptop.up(&[])?;
    wait("every limit on laptop", Duration::from_secs(30), || {
        let Ok(text) = std::fs::read(path("laptop").join("owner-grants.json")) else {
            return Ok(false);
        };
        let synced: serde_json::Value = serde_json::from_slice(&text)?;
        Ok(synced["grants"].as_array().is_some_and(|g| g.len() == 100))
    })
}
