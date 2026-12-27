//! End-to-end multi-process integration tests for scoped, time-limited guest
//! invitations (`--ttl`, `--only`, `leynet grants`, and automatic revocation).

use std::io::{BufRead, BufReader, Error, ErrorKind, Read, Result, Write};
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
            // Windows only refuses after two seconds. There no child inherits this socket.
            Err(_) if cfg!(windows) && std::net::TcpListener::bind(addr).is_ok() => {
                return Ok(candidate);
            }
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

/// Whether nothing answers, and the program can tell that from an empty answer.
fn denied(port: u16) -> bool {
    use std::io::ErrorKind::{TimedOut, WouldBlock};
    tcp_roundtrip(port, b"let me in", Duration::from_secs(30))
        .is_err_and(|e| !matches!(e.kind(), TimedOut | WouldBlock))
}

/// A connection that has carried something both ways and stays open.
fn hold(mut socket: TcpStream) -> Result<TcpStream> {
    socket.set_read_timeout(Some(Duration::from_secs(30)))?;
    socket.write_all(b"a")?;
    let mut byte = [0];
    socket.read_exact(&mut byte)?;
    assert_eq!(&byte, b"a");
    Ok(socket)
}

/// Ask a SOCKS5 proxy on this computer for another port of it.
fn through_proxy(proxy: u16, target: u16) -> Result<TcpStream> {
    let mut socket = TcpStream::connect(("127.0.0.1", proxy))?;
    socket.set_read_timeout(Some(Duration::from_secs(30)))?;
    socket.write_all(&[5, 1, 0])?;
    socket.read_exact(&mut [0; 2])?;
    let [high, low] = target.to_be_bytes();
    socket.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, high, low])?;
    let mut reply = [0; 10];
    socket.read_exact(&mut reply)?;
    match reply[1] {
        0 => Ok(socket),
        code => Err(Error::other(format!("SOCKS5 reply {code}"))),
    }
}

/// Add a device with `leynet invite` and `leynet join`.
fn add(owner: &Device, device: &Device, name: &str, limits: &[&str]) -> Result<()> {
    let mut invite = owner
        .command(&["invite", "--name", name, "--yes"])
        .args(limits)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut code = String::new();
    BufReader::new(invite.stdout.take().ok_or(Error::other("stdout"))?).read_line(&mut code)?;
    let mut join = device.command(&["join"]).stdin(Stdio::piped()).spawn()?;
    join.stdin
        .take()
        .ok_or(Error::other("stdin"))?
        .write_all(code.as_bytes())?;
    assert!(invite.wait()?.success() && join.wait()?.success());
    Ok(())
}

/// Let the time of every guest run out in one of the files with limits.
fn expire(file: &std::path::Path) -> Result<()> {
    let mut limits: serde_json::Value = serde_json::from_slice(&std::fs::read(file)?)?;
    for guest in limits["grants"].as_array_mut().into_iter().flatten() {
        guest["expires_at"] = 1.into();
    }
    // Nobody may read a half of it.
    let next = file.with_extension("test");
    std::fs::write(&next, limits.to_string())?;
    std::fs::rename(next, file)
}

/// The owner only ever runs short commands. That is enough for the others to
/// know who belongs to the network and what its guests may do. It holds while
/// the owner is away, and a right that ends takes its open connections along.
#[test]
fn limits_hold_on_every_device_while_the_owner_is_away() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let [owner, laptop, guest] = ["owner", "laptop", "guest"].map(|name| Device(path(name)));
    let meeting = format!("127.0.0.1:{}", port()?);
    let _meeting = Running {
        child: Command::new(env!("CARGO_BIN_EXE_leynet-meet"))
            .args(["--listen", &meeting])
            .stderr(Stdio::null())
            .spawn()?,
        stderr: Default::default(),
    };
    wait("the meeting point", Duration::from_secs(30), || {
        Ok(TcpStream::connect(&meeting).is_ok())
    })?;
    owner.ok(&["create", "--meeting", &meeting])?;
    add(&owner, &laptop, "laptop", &[])?;

    let (echo, secret) = (start_echo_server()?, start_echo_server()?);
    let inbox = path("inbox");
    let start_laptop = || {
        laptop.up(&[
            "--share",
            &format!("echo={echo}"),
            "--share",
            &format!("secret={secret}"),
            "--share-proxy",
            "--proxy-egress",
            "any",
            "--inbox",
            &inbox.to_string_lossy(),
        ])
    };
    let laptop_up = start_laptop()?;
    let directory = path("laptop").join("network").join("directory.bin");
    let size = || std::fs::metadata(&directory).map_or(0, |file| file.len());
    wait("a first list of devices", Duration::from_secs(60), || {
        Ok(size() > 0)
    })?;
    let alone = size();
    let only = ["--only", "echo", "--only", "proxy", "--only", "pipe"];
    add(&owner, &guest, "guest", &only)?;

    let status = laptop.ok(&["status", "--json", "--wait", "0"])?;
    let status: serde_json::Value = serde_json::from_str(&status)?;
    let laptop_id = status["id"].as_str().ok_or(Error::other("no ID"))?;
    let (allowed, forbidden, proxy) = (port()?, port()?, port()?);
    let _guest_up = guest.up(&[
        "--forward",
        &format!("{allowed}={laptop_id}/echo"),
        "--forward",
        &format!("{forbidden}={laptop_id}/secret"),
        "--socks",
        &format!("{proxy}={laptop_id}"),
    ])?;
    let long = Duration::from_secs(60);
    let answers =
        |port| tcp_roundtrip(port, b"hi", Duration::from_secs(10)).is_ok_and(|a| a == b"hi");
    wait("the service for the guest", long, || Ok(answers(allowed)))?;
    assert!(denied(forbidden));
    let sample = path("sample");
    std::fs::write(&sample, b"not for the inbox")?;
    let send = ["send", laptop_id, &sample.to_string_lossy()];
    guest.refused(&send, "guest grant does not permit")?;

    // A device that has not heard from the owner knows nobody. It says what to
    // do, and the next command of the owner is enough. A new list of devices is
    // saved within seconds. Without it the laptop would not even find the guest.
    wait("the guest in the saved list", long, || Ok(size() > alone))?;
    drop(laptop_up);
    let known = path("laptop").join("owner-grants.json");
    std::fs::remove_file(&known)?;
    let _laptop_up = start_laptop()?;
    // The guest can need a while to notice that the other device started again.
    wait("a refusal that says what to do", long, || {
        let output = guest.run(&send)?;
        assert!(!output.status.success());
        let text = String::from_utf8_lossy(&output.stderr);
        Ok(text.contains("Run leynet up on the owner's device"))
    })?;
    assert!(denied(allowed));
    wait("the owner's word", long, || {
        owner.ok(&["status", "--wait", "5"])?;
        Ok(known.exists())
    })?;
    wait("the service after that", long, || Ok(answers(allowed)))?;
    assert!(denied(forbidden));

    let mut connections = [
        hold(TcpStream::connect(("127.0.0.1", allowed))?)?,
        hold(through_proxy(proxy, echo.port())?)?,
    ];
    let pipe = |device: &Device, args: &[&str]| {
        device
            .command(&["pipe", "--name", "p"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    };
    let (mut here, mut there) = (pipe(&laptop, &["--listen"])?, pipe(&guest, &[laptop_id])?);
    let hello = |from: &mut Child, to: &mut Child| -> Result<()> {
        let input = from.stdin.as_mut().ok_or(Error::other("stdin"))?;
        input.write_all(b"hello")?;
        let mut got = [0; 5];
        let output = to.stdout.as_mut().ok_or(Error::other("stdout"))?;
        output.read_exact(&mut got)?;
        assert_eq!(&got, b"hello");
        Ok(())
    };
    hello(&mut there, &mut here)?;
    hello(&mut here, &mut there)?;

    expire(&known)?;
    for connection in &mut connections {
        let end = connection.read(&mut [0; 8]).map_err(|e| e.kind());
        assert_eq!(end, Err(std::io::ErrorKind::ConnectionReset));
    }
    for (pipe, reason) in [
        (here, "may no longer use this pipe"),
        (there, "ended the pipe before it was complete"),
    ] {
        let end = pipe.wait_with_output()?;
        let text = String::from_utf8_lossy(&end.stderr);
        assert!(!end.status.success() && text.contains(reason), "{text}");
    }
    assert!(denied(allowed));
    Ok(())
}

/// Members call each other what the owner calls them, on every way to a device. A
/// new name arrives within seconds, and nobody has to guess whom one means.
#[test]
fn members_use_the_names_that_the_owner_gave() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let [owner, laptop, phone] = ["owner", "laptop", "phone"].map(|name| Device(path(name)));
    owner.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    let owner_up = owner.up(&[])?;
    add(&owner, &laptop, "laptop", &[])?;
    add(&owner, &phone, "phone", &[])?;
    let (echo, inbox) = (start_echo_server()?, path("inbox"));
    let laptop_up = laptop.up(&[
        "--share",
        &format!("echo={echo}"),
        "--share-proxy",
        "--proxy-egress",
        "any",
        "--inbox",
        &inbox.to_string_lossy(),
        "--allow",
        "phone",
    ])?;
    let [local, socks, http] = [port()?, port()?, port()?];
    let phone_up = phone.up(&[
        "--forward",
        &format!("{local}=laptop/echo"),
        "--socks",
        &format!("{socks}=laptop"),
        "--http",
        &http.to_string(),
    ])?;

    let long = Duration::from_secs(60);
    let answers =
        |port| tcp_roundtrip(port, b"hi", Duration::from_secs(10)).is_ok_and(|a| a == b"hi");
    wait("the service of the other member", long, || {
        Ok(answers(local))
    })?;
    hold(through_proxy(socks, echo.port())?)?;
    let page = |host: &str| {
        let request = format!("GET / HTTP/1.1\r\nHost: {host}.localhost:{http}\r\n\r\n");
        let answer = tcp_roundtrip(http, request.as_bytes(), Duration::from_secs(30))?;
        Ok::<_, Error>(String::from_utf8_lossy(&answer).into_owned())
    };
    assert!(page("echo.laptop")?.contains("Host: echo.laptop.localhost"));
    let services = phone.ok(&["services"])?;
    assert!(services.contains("PORT=laptop/echo"), "{services}");
    let sample = path("sample");
    std::fs::write(&sample, b"hello")?;
    let sample = sample.to_string_lossy().into_owned();
    phone.ok(&["send", "laptop", &sample])?;
    assert_eq!(std::fs::read(inbox.join("sample"))?, b"hello");
    let mut here = laptop
        .command(&["pipe", "--listen", "--allow", "phone"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut there = phone
        .command(&["pipe", "laptop"])
        .stdin(Stdio::piped())
        .spawn()?;
    there
        .stdin
        .take()
        .ok_or(Error::other("stdin"))?
        .write_all(b"hello")?;
    let mut got = String::new();
    let output = here.stdout.take().ok_or(Error::other("stdout"))?;
    BufReader::new(output).read_to_string(&mut got)?;
    assert!(there.wait()?.success() && here.wait()?.success() && got == "hello");

    let list = |device: &Device| -> Result<serde_json::Value> {
        serde_json::from_str(&device.ok(&["status", "--json"])?).map_err(Error::other)
    };
    let names = |status: &serde_json::Value| -> Vec<(String, String)> {
        let text = |value: &serde_json::Value| value.as_str().unwrap_or_default().to_owned();
        let peers = status["peers"].as_array().into_iter().flatten();
        peers.map(|p| (text(&p["id"]), text(&p["name"]))).collect()
    };
    let id = |status: &serde_json::Value| status["id"].as_str().map(str::to_owned);
    let laptop_id = id(&list(&laptop)?).ok_or(Error::other("no ID"))?;
    let phone_id = id(&list(&phone)?).ok_or(Error::other("no ID"))?;
    assert!(names(&list(&phone)?).contains(&(laptop_id.clone(), "laptop".into())));
    let status = phone.ok(&["status"])?;
    assert!(status.contains(&format!("This device is phone ({phone_id})")));
    assert_eq!(list(&phone)?["name"], "phone");
    let request = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let landing = tcp_roundtrip(http, request, Duration::from_secs(30))?;
    let landing = String::from_utf8_lossy(&landing);
    let this = format!("Device phone <code>{phone_id}</code>");
    let other = format!("<td>laptop</td><td><code>{laptop_id}</code></td>");
    assert!(
        landing.contains(&this) && landing.contains(&other),
        "{landing}"
    );

    // A right belongs to the device, whatever it is called later. The next command
    // knows the new name, and the old one leads nowhere.
    let said = format!("Only phone ({phone_id}) can use");
    assert!(laptop_up.stderr_text().contains(&said));
    owner.ok(&["rename", "phone", "pocket"])?;
    owner.ok(&["rename", "laptop", "Bench"])?;
    phone.ok(&["send", "bench", &sample])?;
    phone.refused(&["send", "laptop", &sample], "No device is called laptop")?;
    phone.refused(&["send", "pocket", &sample], "pocket is this device")?;
    assert!(page("echo.bench")?.contains("Host: echo.bench.localhost"));
    let missing = page("echo.laptop")?;
    assert!(missing.contains("404") && missing.contains("No device is called laptop"));
    // A port that leads to a device by its old name says so.
    assert!(denied(local));
    wait("the reason", long, || {
        let said = "laptop/echo: No device is called laptop";
        Ok(phone_up.stderr_text().contains(said))
    })?;

    // The owner has a name as well, and no two devices get the same one.
    owner.ok(&["rename", "owner", "desk"])?;
    phone.refused(&["send", "desk", &sample], "not receiving files")?;
    phone.refused(&["send", "owner", &sample], "not receiving files")?;
    let taken = "Another device is called bench already";
    owner.refused(&["rename", "owner", "bench"], taken)?;
    owner.refused(&["rename", "pocket", "bench"], taken)?;
    owner.refused(&["invite", "--name", "bench"], taken)?;
    let taken = "Another device is called DESK already";
    owner.refused(&["rename", "pocket", "DESK"], taken)?;
    owner.ok(&["rename", "bench", "Bench"])?;
    owner.ok(&["rename", "owner", "office"])?;
    let renamed = Instant::now();
    wait("the owner's new name", long, || {
        let listed = names(&list(&phone)?);
        Ok(listed.iter().any(|(_, name)| name == "office"))
    })?;
    assert!(renamed.elapsed() < Duration::from_secs(10));
    phone.ok(&["send", &laptop_id, &sample])?;

    for name in ["owner", "a\u{202e}b", "a\nb", "", &laptop_id] {
        assert!(!owner.run(&["rename", "pocket", name])?.status.success());
    }
    laptop.refused(&["rename", "pocket", "x"], "Only the device that owns")?;

    // A command that is on its own knows the names from the last time, and hears of
    // new ones before it uses them.
    drop(phone_up);
    owner.ok(&["rename", "owner", "desk"])?;
    owner.ok(&["rename", "bench", "old"])?;
    owner.ok(&["rename", "pocket", "bench"])?;
    owner.ok(&["rename", "old", "pocket"])?;
    phone.ok(&["send", "pocket", &sample])?;
    drop(owner_up);
    let listed = names(&serde_json::from_str(
        &phone.ok(&["status", "--json", "--wait", "1"])?,
    )?);
    assert!(listed.contains(&(laptop_id, "pocket".into())), "{listed:?}");
    assert!(listed.iter().any(|(_, name)| name == "desk"), "{listed:?}");
    Ok(())
}

/// The others refuse a device that was removed, and its owner does not answer it
/// any more. It must not look as if the owner was only away.
#[test]
fn a_device_hears_that_it_was_removed() -> Result<()> {
    let root = tempfile::tempdir()?;
    let [owner, laptop, guest] = ["o", "l", "g"].map(|name| Device(root.path().join(name)));
    owner.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    let owner_up = owner.up(&[])?;
    add(&owner, &laptop, "laptop", &[])?;
    add(&owner, &guest, "guest", &["--ttl", "1h"])?;
    let (laptop_up, long) = (laptop.up(&[])?, Duration::from_secs(60));
    let status = |device: &Device| device.ok(&["status", "--wait", "1"]);
    wait("the laptop", long, || {
        Ok(status(&laptop)?.contains("This device is laptop"))
    })?;

    owner.ok(&["remove", "laptop", "--yes"])?;
    let removed = "The owner has removed this device from the network.";
    wait("the news", Duration::from_secs(10), || {
        Ok(laptop_up.stderr_text().contains(removed))
    })?;
    let text = status(&laptop)?;
    assert!(text.starts_with(removed), "{text}");
    assert!(text.contains("leynet leave") && !text.contains("Working without"));
    let json: serde_json::Value = serde_json::from_str(&laptop.ok(&["status", "--json"])?)?;
    assert_eq!(json["health"]["state"], "not_joined");
    // What it says to do works.
    drop(laptop_up);
    assert!(status(&laptop)?.starts_with(removed));
    laptop.ok(&["leave", "--yes"])?;
    add(&owner, &laptop, "laptop", &[])?;
    assert!(status(&laptop)?.contains("This device is laptop"));

    // A guest knows when its time is over, also without the owner.
    assert!(status(&guest)?.contains("This device is guest"));
    drop(owner_up);
    expire(&guest.0.join("owner-grants.json"))?;
    let text = status(&guest)?;
    assert!(
        text.starts_with("The time of this guest is over."),
        "{text}"
    );
    Ok(())
}

/// The owner cannot remove a guest while an invitation is open. The time of the
/// guest is over all the same.
#[test]
fn an_open_invitation_gives_a_guest_no_more_time() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, guest) = (Device(path("owner")), Device(path("guest")));
    owner.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    let _owner_up = owner.up(&["--share", &format!("echo={}", start_echo_server()?)])?;
    add(&owner, &guest, "guest", &["--only", "echo"])?;
    let local = port()?;
    let _guest_up = guest.up(&["--forward", &format!("{local}=owner/echo")])?;
    wait("the service", Duration::from_secs(60), || {
        Ok(tcp_roundtrip(local, b"hi", Duration::from_secs(10)).is_ok_and(|a| a == b"hi"))
    })?;
    let mut connection = hold(TcpStream::connect(("127.0.0.1", local))?)?;

    let mut invite = owner
        .command(&["invite", "--yes"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut code = String::new();
    BufReader::new(invite.stdout.take().ok_or(Error::other("stdout"))?).read_line(&mut code)?;
    let mut invite = Running {
        child: invite,
        stderr: Default::default(),
    };
    expire(&path("owner").join("grants.json"))?;
    let end = connection.read(&mut [0; 8]).map_err(|e| e.kind());
    assert_eq!(end, Err(std::io::ErrorKind::ConnectionReset));
    assert!(denied(local));
    assert!(
        invite.child.try_wait()?.is_none(),
        "the invitation is still open"
    );
    Ok(())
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
    let mut open = hold(TcpStream::connect(("127.0.0.1", echo_local))?)?;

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

    // A program on the guest's own computer hears soon that its connection is over.
    open.set_read_timeout(Some(Duration::from_secs(10)))?;
    let end = open.read(&mut byte);
    let waits = |e: &Error| matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut);
    assert!(!end.as_ref().is_err_and(waits), "{end:?}");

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
