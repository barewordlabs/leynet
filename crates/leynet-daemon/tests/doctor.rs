use std::io::{BufRead, BufReader, Error};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use leynet_host::meeting::{PassIssuer, holder_of};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

struct MeetingPoint {
    address: String,
    child: Child,
}

impl MeetingPoint {
    fn start(extra: &[&str]) -> Result<Self> {
        Self::start_with(extra, unused_port)
    }

    fn start_with(extra: &[&str], mut next: impl FnMut() -> Result<String>) -> Result<Self> {
        // leynet-meet requires a nonzero listen port. Another test can
        // take the port between releasing the probe and binding the server.
        for _ in 0..3 {
            match Self::bind(extra, next()?) {
                Err(e)
                    if e.downcast_ref::<Error>()
                        .is_some_and(|e| e.kind() == std::io::ErrorKind::AddrInUse) =>
                {
                    continue;
                }
                result => return result,
            }
        }
        Self::bind(extra, next()?)
    }

    fn bind(extra: &[&str], address: String) -> Result<Self> {
        let child = Command::new(env!("CARGO_BIN_EXE_leynet-meet"))
            .args(["--listen", &address])
            .args(extra)
            .env("RUST_LOG", "info")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut server = Self { address, child };
        let stderr = server.child.stderr.take().ok_or(Error::other("stderr"))?;
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let mut lines = BufReader::new(stderr).lines();
            let mut log = String::new();
            let ready = loop {
                let Some(Ok(line)) = lines.next() else {
                    break Err(log);
                };
                if line.contains("leynet_meet_listening") {
                    break Ok(());
                }
                log.push_str(&line);
                log.push('\n');
            };
            let _ = sender.send(ready);
            for _ in lines {}
        });
        receiver
            .recv_timeout(Duration::from_secs(10))?
            .map_err(|message| {
                #[cfg(unix)]
                let collision = format!("(os error {})", libc::EADDRINUSE);
                #[cfg(windows)]
                let collision = String::from("(os error 10048)");
                #[cfg(any(unix, windows))]
                if message.contains("leynet_meet_failed") && message.contains(&collision) {
                    return Error::new(std::io::ErrorKind::AddrInUse, message);
                }
                Error::other(message)
            })?;
        Ok(server)
    }
}

impl Drop for MeetingPoint {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn unused_port() -> Result<String> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.to_string())
}

#[test]
fn meeting_fixture_retries_a_real_bind_collision() -> Result {
    let held = TcpListener::bind("127.0.0.1:0")?;
    let busy = held.local_addr()?.to_string();
    let mut first = Some(busy.clone());
    let server = MeetingPoint::start_with(&[], || first.take().map_or_else(unused_port, Ok))?;
    assert_ne!(server.address, busy);
    assert!(first.is_none());
    Ok(())
}

fn cli_command(home: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_leynet"));
    command
        .arg("--home")
        .arg(home)
        .args(args)
        .env_remove("LEYNET_PROFILE")
        .stdin(Stdio::null());
    command
}

fn cli(home: &Path, args: &[&str]) -> Result<Output> {
    Ok(cli_command(home, args).output()?)
}

fn success(output: Output) -> Result {
    if !output.status.success() {
        return Err(Error::other(String::from_utf8_lossy(&output.stderr).into_owned()).into());
    }
    Ok(())
}

fn create(home: &Path, primary: &str, backup: &str) -> Result {
    success(cli(home, &["create", "--meeting", primary])?)?;
    success(cli(
        home,
        &["config", "set", "--no-stun", "--backup-relay", backup],
    )?)
}

fn check<'a>(json: &'a Value, name: &str) -> &'a Value {
    json["checks"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|check| check["name"] == name)
        .unwrap_or_else(|| panic!("missing {name} in {json}"))
}

fn diagnose(home: &Path, ok: bool) -> Result<Value> {
    let output = cli(home, &["doctor", "--json"])?;
    assert_eq!(output.status.success(), ok, "{output:?}");
    let json: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(json["ok"], ok, "{json}");
    Ok(json)
}

fn assert_check(json: &Value, name: &str, ok: bool, outcome: &str, detail: &str) {
    let entry = check(json, name);
    assert_eq!(entry["ok"], ok, "{entry}");
    assert_eq!(entry["outcome"], outcome, "{entry}");
    assert!(
        entry["detail"].as_str().is_some_and(|d| d.contains(detail)),
        "{entry}"
    );
}

#[test]
fn doctor_confirms_primary_and_backup_ley_net_registrations() -> Result {
    let primary = MeetingPoint::start(&[])?;
    let backup = MeetingPoint::start(&[])?;
    let root = tempfile::tempdir()?;
    let home = root.path().join("owner");
    create(&home, &primary.address, &backup.address)?;

    let json = diagnose(&home, true)?;
    assert_eq!(json["registration_verified"], true);
    let confirmed = "confirmed a LeyNet registration";
    assert_check(&json, "meeting", true, "ready", confirmed);
    assert_check(&json, "backup_relay", true, "ready", confirmed);
    assert_eq!(check(&json, "udp")["ok"], true);

    let output = cli(&home, &["doctor"])?;
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout)?;
    for (kind, address) in [
        ("meeting point", &primary.address),
        ("backup relay", &backup.address),
    ] {
        assert!(
            text.contains(&format!("ok    The {kind} {address} {confirmed}")),
            "{text}"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn doctor_rejects_http_and_closed_ports_in_both_roles() -> Result {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let http = listener.local_addr()?.to_string();
    let listener = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut stream = tokio::io::BufReader::new(stream);
                let mut line = String::new();
                loop {
                    line.clear();
                    match stream.read_line(&mut line).await {
                        Ok(0) | Err(_) => return,
                        _ if line == "\r\n" => break,
                        _ => {}
                    }
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                    .await;
            });
        }
    });
    let closed = unused_port()?;
    let root = tempfile::tempdir()?;
    for (profile, primary, backup, wrong_http, wrong_closed) in [
        ("one", &http, &closed, "meeting", "backup_relay"),
        ("two", &closed, &http, "backup_relay", "meeting"),
    ] {
        let home = root.path().join(profile);
        create(&home, primary, backup)?;
        let json = diagnose(&home, false)?;
        assert_check(
            &json,
            wrong_http,
            false,
            "upgrade_rejected",
            "/v1/meet WebSocket upgrade",
        );
        assert_check(
            &json,
            wrong_closed,
            false,
            "unreachable",
            "Could not connect",
        );

        let output = cli(&home, &["doctor"])?;
        assert!(!output.status.success(), "{output:?}");
        let text = String::from_utf8(output.stdout)?;
        assert!(text.contains("FAIL  Could not connect"), "{text}");
        assert!(text.lines().any(|line| line.starts_with("FAIL") && line.contains("/v1/meet WebSocket upgrade")), "{text}");
    }
    listener.abort();
    Ok(())
}

#[test]
fn doctor_recognizes_pass_policy_without_using_the_configured_pass() -> Result {
    let issuer = PassIssuer::from_secret(&[17; 32])?;
    let key = hex::encode(issuer.public_key());
    let primary = MeetingPoint::start(&["--pass-key", &key])?;
    let backup = MeetingPoint::start(&["--pass-key", &key])?;
    let root = tempfile::tempdir()?;
    let home = root.path().join("owner");
    create(&home, &primary.address, &backup.address)?;

    let missing = diagnose(&home, false)?;
    assert_eq!(missing["registration_verified"], false);
    for name in ["meeting", "backup_relay"] {
        assert_check(&missing, name, false, "pass_required", "--meeting-pass");
    }
    let text = cli(&home, &["doctor"])?;
    assert!(!text.status.success());
    assert!(String::from_utf8(text.stdout)?.contains("FAIL  The meeting point"));
    let invite = cli(&home, &["invite", "--yes"])?;
    assert!(!invite.status.success());
    assert!(invite.stdout.is_empty());
    assert!(String::from_utf8(invite.stderr)?.contains("pass"));

    let expired = issuer.issue(holder_of("expired"), 1)?;
    let pass_file = root.path().join("pass");
    std::fs::write(&pass_file, expired.expose().as_str())?;
    success(cli(
        &home,
        &[
            "config",
            "set",
            "--meeting-pass",
            &pass_file.to_string_lossy(),
        ],
    )?)?;
    let stale = diagnose(&home, false)?;
    assert_eq!(stale["registration_verified"], false);
    assert_eq!(check(&stale, "meeting_pass")["ok"], false);
    for name in ["meeting", "backup_relay"] {
        assert_check(&stale, name, false, "pass_required", "expired");
    }

    let deadline = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + 86_400;
    let pass = issuer.issue(holder_of("doctor test"), deadline)?;
    let secret = pass.expose();
    std::fs::write(&pass_file, secret.as_str())?;
    success(cli(
        &home,
        &[
            "config",
            "set",
            "--meeting-pass",
            &pass_file.to_string_lossy(),
        ],
    )?)?;

    let json = diagnose(&home, true)?;
    assert_eq!(json["registration_verified"], false);
    assert_check(
        &json,
        "meeting",
        true,
        "pass_required",
        "requires a meeting pass",
    );
    assert_check(
        &json,
        "backup_relay",
        true,
        "pass_required",
        "requires a meeting pass",
    );
    assert!(!json.to_string().contains(&secret[..16]));
    let output = cli(&home, &["doctor"])?;
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout)?;
    assert!(
        text.contains("note  The meeting point") && text.contains("without checking access"),
        "{text}"
    );
    assert!(!text.contains(&secret[..16]));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(&secret[..16]));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn doctor_bounds_a_listener_that_does_not_answer() -> Result {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?.to_string();
    let server = tokio::spawn(async move {
        let accepted = listener.accept().await;
        assert!(accepted.is_ok());
        std::future::pending::<()>().await;
        drop(accepted);
    });
    let root = tempfile::tempdir()?;
    let home = root.path().join("owner");
    success(cli(&home, &["create", "--meeting", &address])?)?;
    let start = Instant::now();
    let json = diagnose(&home, false)?;
    assert_check(&json, "meeting", false, "timed_out", "within 5 seconds");
    assert!(start.elapsed() < Duration::from_secs(12));
    server.abort();
    Ok(())
}

#[cfg(unix)]
struct Running(Child);

#[cfg(unix)]
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(unix)]
impl Running {
    fn up(home: &Path) -> Result<Self> {
        let mut up = Self(
            cli_command(home, &["up"])
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()?,
        );
        let stderr = up.0.stderr.take().ok_or(Error::other("stderr"))?;
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            for line in BufReader::new(stderr)
                .lines()
                .map_while(std::result::Result::ok)
            {
                if line.contains("Connected as ") {
                    let _ = tx.try_send(());
                }
            }
        });
        rx.recv_timeout(Duration::from_secs(10))?;
        Ok(up)
    }

    fn signal(&self, signal: libc::c_int) -> Result {
        let pid = libc::pid_t::try_from(self.0.id())?;
        // SAFETY: The process ID is positive and belongs to our child.
        if unsafe { libc::kill(pid, signal) } != 0 {
            return Err(Error::last_os_error().into());
        }
        Ok(())
    }
}

#[cfg(unix)]
fn bounded_cli(home: &Path, args: &[&str]) -> Result<Output> {
    use std::io::{Read, Seek};

    let mut stdout = tempfile::tempfile()?;
    let mut stderr = tempfile::tempfile()?;
    let mut child = Running(
        cli_command(home, args)
            .stdout(stdout.try_clone()?)
            .stderr(stderr.try_clone()?)
            .spawn()?,
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(status) = child.0.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            return Err(Error::other("local command did not exit within 15 seconds").into());
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let mut output = Output {
        status,
        stdout: Vec::new(),
        stderr: Vec::new(),
    };
    stdout.rewind()?;
    stdout.read_to_end(&mut output.stdout)?;
    stderr.rewind()?;
    stderr.read_to_end(&mut output.stderr)?;
    Ok(output)
}

#[cfg(unix)]
#[test]
fn doctor_bounds_stalled_local_control_and_recovers() -> Result {
    let primary = MeetingPoint::start(&[])?;
    let backup = MeetingPoint::start(&[])?;
    let root = tempfile::tempdir()?;
    let home = root.path().join("owner");
    create(&home, &primary.address, &backup.address)?;
    let up = Running::up(&home)?;
    up.signal(libc::SIGSTOP)?;

    let output = bounded_cli(&home, &["doctor", "--json"])?;
    assert!(!output.status.success(), "{output:?}");
    let json: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(json["ok"], false);
    let failures: Vec<_> = json["checks"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|check| check["ok"] == false)
        .filter_map(|check| check["name"].as_str())
        .collect();
    assert_eq!(failures, ["daemon"], "{json}");
    let daemon = check(&json, "daemon");
    assert!(
        daemon["detail"].as_str().is_some_and(|detail| {
            detail.contains("local status request within 5 seconds")
                && detail.contains("Resume or restart leynet up")
        }),
        "{daemon}"
    );
    for name in ["identity", "udp", "transfers"] {
        assert_eq!(check(&json, name)["ok"], true, "{json}");
    }
    assert_check(&json, "meeting", true, "ready", "confirmed");
    assert_check(&json, "backup_relay", true, "ready", "confirmed");

    let status = bounded_cli(&home, &["status", "--json", "--wait", "1"])?;
    assert!(!status.status.success());
    assert!(
        String::from_utf8_lossy(&status.stderr).contains("local status request within 6 seconds")
    );

    up.signal(libc::SIGCONT)?;
    let output = bounded_cli(&home, &["doctor", "--json"])?;
    assert!(output.status.success(), "{output:?}");
    let json: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(json["ok"], true);
    assert_eq!(check(&json, "daemon")["ok"], true);
    Ok(())
}

#[cfg(unix)]
#[test]
fn doctor_and_up_share_a_control_socket_beyond_sun_path() -> Result {
    use std::os::unix::{fs::FileTypeExt, net::SocketAddr};

    let root = tempfile::tempdir()?;
    let home = root.path().join("測".repeat(52));
    let socket = home.join("control.sock");
    assert!(SocketAddr::from_pathname(&socket).is_err());
    success(cli(&home, &["create", "--lan", &unused_port()?])?)?;
    diagnose(&home, true)?;

    // A killed process leaves a stale socket. The next owner must replace
    // that same entry while continuing to accept commands from other processes.
    for _ in 0..2 {
        let _up = Running::up(&home)?;
        let json = diagnose(&home, true)?;
        assert_eq!(check(&json, "daemon")["ok"], true);
        assert!(socket.symlink_metadata()?.file_type().is_socket());
        success(cli(&home, &["status", "--json"])?)?;
    }
    Ok(())
}

#[test]
fn doctor_distinguishes_an_exhausted_offer_slot_from_a_malformed_reply() -> Result {
    use leynet_core::rendezvous::SelectorPolicy;
    use leynet_host::meeting::Wire;

    let limited = MeetingPoint::start(&["--max-offers-per-source", "1"])?;
    let backup = MeetingPoint::start(&[])?;
    let root = tempfile::tempdir()?;
    let home = root.path().join("owner");
    create(&home, &limited.address, &backup.address)?;
    let mut code = zeroize::Zeroizing::new(*b"01123456");
    let held = Wire::reserve(
        &limited.address,
        *b"ordinary",
        1,
        SelectorPolicy::unrestricted(),
        &mut code,
    )?;
    let json = diagnose(&home, false)?;
    assert_check(
        &json,
        "meeting",
        false,
        "registration_closed",
        "pending invitations",
    );
    assert_check(&json, "backup_relay", true, "ready", "confirmed");
    drop(held);
    let json = diagnose(&home, true)?;
    assert_check(&json, "meeting", true, "ready", "confirmed");
    Ok(())
}

#[test]
fn doctor_emits_one_json_report_for_unreadable_or_invalid_settings() -> Result {
    let root = tempfile::tempdir()?;
    let home = root.path().join("owner");
    let missing = diagnose(&home, false)?;
    assert_eq!(check(&missing, "settings")["ok"], false);
    assert!(missing["registration_verified"].is_null());
    let invalid = cli(&home, &["--profile", "default", "doctor", "--json"])?;
    assert!(!invalid.status.success());
    let value: Value = serde_json::from_slice(&invalid.stdout)?;
    assert_eq!(check(&value, "profile")["ok"], false);
    success(cli(&home, &["create", "--lan", &unused_port()?])?)?;
    let path = home.join("settings.json");
    let mut bad: Value = serde_json::from_slice(&std::fs::read(&path)?)?;
    bad["offline_hours"] = 169.into();
    std::fs::write(&path, serde_json::to_vec(&bad)?)?;
    let json = diagnose(&home, false)?;
    assert!(
        check(&json, "settings")["detail"]
            .as_str()
            .is_some_and(|d| d.contains("offline_hours"))
    );
    for bytes in ["", "{", r#"{"meeting_pass":"private-test-value"}"#] {
        std::fs::write(&path, bytes)?;
        let broken = diagnose(&home, false)?;
        assert_eq!(check(&broken, "settings")["ok"], false);
        assert!(!broken.to_string().contains("private-test-value"));
    }
    Ok(())
}
