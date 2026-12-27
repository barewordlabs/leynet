//! End-to-end multi-process integration tests for `leynet pipe` and RFC 1928
//! SOCKS5 proxy sharing/forwarding (`--share-proxy`, `--socks`).

use std::io::{BufRead, BufReader, Error, Read, Result, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

struct Device(PathBuf);

struct Running(Child);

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
        let running = Running(child);
        let mut line = String::new();
        while !line.starts_with("Connected as") {
            line.clear();
            if log.read_line(&mut line)? == 0 {
                return Err(Error::other("leynet up ended early"));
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

fn deterministic_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 8)) as u8).wrapping_add(seed))
        .collect()
}

fn socks5_greeting(stream: &mut TcpStream) -> Result<()> {
    stream.write_all(&[0x05, 0x01, 0x00])?;
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp)?;
    assert_eq!(resp, [0x05, 0x00], "expected SOCKS5 NO_AUTH selection");
    Ok(())
}

fn socks5_read_reply(stream: &mut TcpStream) -> Result<u8> {
    let mut head = [0u8; 4];
    stream.read_exact(&mut head)?;
    assert_eq!(head[0], 0x05, "reply version must be 0x05");
    assert_eq!(head[2], 0x00, "reply RSV must be 0x00");
    match head[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest)?;
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest)?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len)?;
            let mut rest = vec![0u8; usize::from(len[0]) + 2];
            stream.read_exact(&mut rest)?;
        }
        other => {
            return Err(Error::other(format!("unexpected SOCKS5 ATYP {other:#x}")));
        }
    }
    Ok(head[1])
}

fn socks5_connect_ipv4(
    proxy: SocketAddr,
    ip: Ipv4Addr,
    target_port: u16,
) -> Result<(TcpStream, u8)> {
    let mut stream = TcpStream::connect(proxy)?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    socks5_greeting(&mut stream)?;
    let mut req = Vec::with_capacity(10);
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x01]);
    req.extend_from_slice(&ip.octets());
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req)?;
    let rep = socks5_read_reply(&mut stream)?;
    Ok((stream, rep))
}

fn socks5_connect_domain(
    proxy: SocketAddr,
    domain: &str,
    target_port: u16,
) -> Result<(TcpStream, u8)> {
    let mut stream = TcpStream::connect(proxy)?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    socks5_greeting(&mut stream)?;
    let bytes = domain.as_bytes();
    let mut req = Vec::with_capacity(7 + bytes.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, bytes.len() as u8]);
    req.extend_from_slice(bytes);
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req)?;
    let rep = socks5_read_reply(&mut stream)?;
    Ok((stream, rep))
}

/// A running `leynet pipe`, whose output is collected.
struct Pipe {
    command: Running,
    output: Option<thread::JoinHandle<Vec<u8>>>,
    arrived: Arc<AtomicUsize>,
    notes: mpsc::Receiver<String>,
}

impl Pipe {
    fn start(device: &Device, args: &[&str], input: impl Into<Stdio>) -> Result<Self> {
        let mut child = device
            .command(&["pipe"])
            .args(args)
            .stdin(input)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut out = child.stdout.take().ok_or(Error::other("stdout"))?;
        let err = child.stderr.take().ok_or(Error::other("stderr"))?;
        let (tell, notes) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(err).lines().map_while(Result::ok) {
                let _ = tell.send(line);
            }
        });
        let arrived = Arc::new(AtomicUsize::new(0));
        let count = arrived.clone();
        let output = thread::spawn(move || {
            let (mut all, mut part) = (Vec::new(), [0; 4096]);
            while let Ok(n @ 1..) = out.read(&mut part) {
                all.extend_from_slice(&part[..n]);
                count.store(all.len(), Ordering::SeqCst);
            }
            all
        });
        Ok(Self {
            command: Running(child),
            output: Some(output),
            arrived,
            notes,
        })
    }

    fn listen(device: &Device, args: &[&str], input: impl Into<Stdio>) -> Result<Self> {
        let pipe = Self::start(device, &[&["--listen"], args].concat(), input)?;
        let patience = Duration::from_secs(30);
        let note = pipe.notes.recv_timeout(patience).map_err(Error::other)?;
        assert!(note.starts_with("Listening for pipe '"), "{note}");
        Ok(pipe)
    }

    /// The input, which ends after `data` unless it is kept.
    fn send(&mut self, data: &[u8]) -> Result<ChildStdin> {
        let mut input = self.command.0.stdin.take().ok_or(Error::other("stdin"))?;
        input.write_all(data)?;
        Ok(input)
    }

    /// Whether it succeeded, what it received, and what it said.
    fn end(mut self) -> Result<(bool, Vec<u8>, String)> {
        let mut status = None;
        wait("the pipe to end by itself", || {
            status = self.command.0.try_wait()?;
            Ok(status.is_some())
        })?;
        let output = self.output.take().and_then(|o| o.join().ok());
        let notes: Vec<_> = self.notes.iter().collect();
        let success = status.is_some_and(|status| status.success());
        Ok((success, output.unwrap_or_default(), notes.join("\n")))
    }
}

/// Checks that a pipe is exact, and that nobody takes a broken one for complete.
fn check_pipes(owner: &Device, laptop: &Device) -> Result<()> {
    // Both directions at once, each larger than every buffer on the way.
    let (up, down) = (
        deterministic_bytes(1_300_000, 0x17),
        deterministic_bytes(512_000, 0xA3),
    );
    let mut listener = Pipe::listen(owner, &["--name", "both"], Stdio::piped())?;
    let mut sender = Pipe::start(laptop, &["owner", "--name", "both"], Stdio::piped())?;
    thread::scope(|scope| {
        let one = scope.spawn(|| sender.send(&up).map(drop));
        let two = scope.spawn(|| listener.send(&down).map(drop));
        one.join().map_err(|_| Error::other("sender"))??;
        two.join().map_err(|_| Error::other("listener"))?
    })?;
    let (ok, got, notes) = listener.end()?;
    assert!(ok && got == up, "{} bytes, {notes}", got.len());
    let (ok, got, notes) = sender.end()?;
    assert!(ok && got == down, "{} bytes, {notes}", got.len());

    // One way, for one device. Nothing at all also is something to send.
    for data in [&up[..262_144], &[]] {
        let args = ["--name", "oneway", "--allow", "laptop"];
        let listener = Pipe::listen(owner, &args, Stdio::null())?;
        let mut sender = Pipe::start(laptop, &["owner", "--name", "oneway"], Stdio::piped())?;
        sender.send(data)?;
        let (ok, got, notes) = listener.end()?;
        assert!(ok && got == data, "{} bytes, {notes}", got.len());
        let (ok, got, notes) = sender.end()?;
        assert!(ok && got.is_empty(), "{notes}");
    }

    // Input from a terminal does not end, and must not hold up the others.
    #[cfg(unix)]
    {
        let (_keyboard, input) = terminal()?;
        let listener = Pipe::listen(owner, &["--name", "backup"], input)?;
        let mut sender = Pipe::start(laptop, &["owner", "--name", "backup"], Stdio::piped())?;
        sender.send(&up)?;
        let (ok, got, notes) = listener.end()?;
        assert!(ok && got == up, "{} bytes, {notes}", got.len());
        assert!(sender.end()?.0);
    }

    // The sender hears if its last bytes could not be written.
    let mut listener = owner
        .command(&["pipe", "--listen", "--name", "full"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map(Running)?;
    drop(listener.0.stdout.take());
    let mut sender = Pipe::start(laptop, &["owner", "--name", "full"], Stdio::piped())?;
    sender.send(b"a few bytes")?;
    let (ok, _, notes) = sender.end()?;
    assert!(!ok && notes.contains("ended the pipe"), "{notes}");
    assert!(!listener.0.wait()?.success());
    Ok(())
}

/// Interrupts a sender in the middle. The listener must not end well.
fn check_broken_pipe(
    owner: &Device,
    laptop: &Device,
    stop: impl Fn(&mut Child) -> Result<()>,
) -> Result<()> {
    let listener = Pipe::listen(owner, &["--name", "backup"], Stdio::null())?;
    let mut sender = Pipe::start(laptop, &["owner", "--name", "backup"], Stdio::piped())?;
    let _more = sender.send(&[7; 5000])?;
    wait("the first bytes", || {
        Ok(listener.arrived.load(Ordering::SeqCst) == 5000)
    })?;
    stop(&mut sender.command.0)?;
    let (ok, got, notes) = listener.end()?;
    assert!(!ok && got == [7; 5000], "{} bytes, {notes}", got.len());
    assert!(notes.contains("ended the pipe"), "{notes}");
    assert!(!sender.end()?.0);
    Ok(())
}

#[cfg(unix)]
fn terminal() -> Result<(std::fs::File, Stdio)> {
    use std::os::fd::{FromRawFd, OwnedFd};
    let (mut keyboard, mut input) = (0, 0);
    let none = std::ptr::null_mut();
    // SAFETY: the first two point to integers, and the others are optional.
    let opened =
        unsafe { libc::openpty(&mut keyboard, &mut input, none, none.cast(), none.cast()) };
    if opened != 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: both were just opened, and nobody else owns them.
    let (keyboard, input) =
        unsafe { (OwnedFd::from_raw_fd(keyboard), OwnedFd::from_raw_fd(input)) };
    Ok((keyboard.into(), input.into()))
}

#[test]
fn pipes_work_on_their_own_and_through_a_running_client() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    join(&owner, &laptop, "laptop")?;

    check_pipes(&owner, &laptop)?;
    #[cfg(unix)]
    check_broken_pipe(&owner, &laptop, |sender| {
        // SAFETY: it is our own child, and still running.
        match unsafe { libc::kill(sender.id() as i32, libc::SIGTERM) } {
            0 => Ok(()),
            _ => Err(Error::last_os_error()),
        }
    })?;

    let (mut one, mut two) = (owner.up(&[])?, laptop.up(&[])?);
    // Nobody waits under this name. Others work in the meantime.
    let args = ["owner", "--name", "nobody"];
    let lonely = Pipe::start(&laptop, &args, Stdio::null())?;
    check_pipes(&owner, &laptop)?;
    let (ok, _, notes) = lonely.end()?;
    let expected = "is not listening for pipe 'nobody'";
    assert!(!ok && notes.contains(expected), "{notes}");
    // The running client also notices a command that is gone without a word.
    check_broken_pipe(&owner, &laptop, Child::kill)?;

    // A name belongs to one pipe, and is free again after it.
    let mut first = Pipe::listen(&owner, &["--name", "backup"], Stdio::null())?;
    let second = Pipe::start(&owner, &["--listen", "--name", "backup"], Stdio::null())?;
    let (ok, _, notes) = second.end()?;
    assert!(!ok && notes.contains("already waiting"), "{notes}");
    first.command.0.kill()?;
    first.end()?;
    wait("the name to be free", || {
        let again = Pipe::listen(&owner, &["--name", "backup"], Stdio::null());
        Ok(again.is_ok())
    })?;

    // Without the running client, its pipes end as well.
    let orphan = Pipe::listen(&owner, &["--name", "orphan"], Stdio::null())?;
    one.0.kill()?;
    let (ok, _, notes) = orphan.end()?;
    assert!(!ok && notes.contains("leynet up stopped"), "{notes}");
    assert!(two.0.try_wait()?.is_none());
    Ok(())
}

#[test]
fn socks5_proxies_ipv4_and_domain_connections_and_enforces_allow() -> Result<()> {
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
    join(&owner, &guest, "guest")?;

    // Local TCP echo server on 127.0.0.1:<echo_port>.
    let echo_listener = TcpListener::bind("127.0.0.1:0")?;
    let echo_port = echo_listener.local_addr()?.port();
    thread::spawn(move || {
        for socket in echo_listener.incoming().flatten() {
            thread::spawn(move || {
                let _ = std::io::copy(&mut &socket, &mut &socket);
                let _ = socket.shutdown(Shutdown::Write);
            });
        }
    });

    let proxy_port = port()?;
    let guest_proxy_port = port()?;
    let proxy_addr = SocketAddr::from(([127, 0, 0, 1], proxy_port));
    let guest_proxy_addr = SocketAddr::from(([127, 0, 0, 1], guest_proxy_port));

    let _owner = owner.up(&[
        "--share-proxy",
        "--proxy-egress",
        "any",
        "--allow",
        "laptop",
    ])?;
    let laptop_spec = format!("{proxy_addr}=owner");
    let _laptop = laptop.up(&["--socks", &laptop_spec])?;
    let guest_spec = format!("{guest_proxy_addr}=owner");
    let _guest = guest.up(&["--socks", &guest_spec])?;

    // Wait until both laptop and guest are online with owner so auth denial is definitive.
    wait("laptop and guest online", || {
        let status = owner.ok(&["status"])?;
        let laptop_up = status
            .lines()
            .any(|l| l.starts_with("laptop") && l.contains("online"));
        let guest_up = status
            .lines()
            .any(|l| l.starts_with("guest") && l.contains("online"));
        Ok(laptop_up && guest_up)
    })?;

    // 1. Concurrent IPv4 (127.0.0.1) and Domain (localhost) SOCKS5 CONNECT streams.
    let clients: Vec<_> = (0..6usize)
        .map(|i| {
            let payload = deterministic_bytes(32_768 + i * 1024, (i as u8).wrapping_mul(19) + 1);
            let use_domain = i % 2 == 1;
            thread::spawn(move || -> Result<()> {
                let (mut stream, rep) = if use_domain {
                    socks5_connect_domain(proxy_addr, "localhost", echo_port)?
                } else {
                    socks5_connect_ipv4(proxy_addr, Ipv4Addr::LOCALHOST, echo_port)?
                };
                assert_eq!(rep, 0x00, "client {i} (domain={use_domain}) expected 0x00");

                let mut writer = stream.try_clone()?;
                let sent_data = payload.clone();
                let tx = thread::spawn(move || -> Result<()> {
                    writer.write_all(&sent_data)?;
                    writer.shutdown(Shutdown::Write)
                });
                let mut echoed = Vec::new();
                stream.read_to_end(&mut echoed)?;
                tx.join().map_err(|_| Error::other("writer"))??;
                assert_eq!(echoed.len(), payload.len(), "client {i}");
                assert!(echoed == payload, "client {i} payload mismatch");
                Ok(())
            })
        })
        .collect();
    for client in clients {
        client.join().map_err(|_| Error::other("client"))??;
    }

    // 2. Connecting to a closed port returns RFC 1928 0x05 (Connection refused).
    let closed_port = port()?;
    let (_closed_stream, closed_rep) =
        socks5_connect_ipv4(proxy_addr, Ipv4Addr::LOCALHOST, closed_port)?;
    assert_eq!(
        closed_rep, 0x05,
        "closed port must return RFC 1928 0x05 (Connection refused)"
    );

    // 3. Unsupported BIND command returns RFC 1928 0x07 (Command not supported).
    let mut bind_stream = TcpStream::connect(proxy_addr)?;
    bind_stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    socks5_greeting(&mut bind_stream)?;
    let mut bind_req = vec![0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1];
    bind_req.extend_from_slice(&echo_port.to_be_bytes());
    bind_stream.write_all(&bind_req)?;
    let bind_rep = socks5_read_reply(&mut bind_stream)?;
    assert_eq!(
        bind_rep, 0x07,
        "BIND command must return RFC 1928 0x07 (Command not supported)"
    );

    // 4. Unauthorized `guest` attempting to proxy through `owner` is refused.
    let (mut guest_stream, guest_rep) =
        socks5_connect_ipv4(guest_proxy_addr, Ipv4Addr::LOCALHOST, echo_port)?;
    assert_ne!(
        guest_rep, 0x00,
        "unauthorized guest must be refused by --allow"
    );
    let mut extra = [0u8; 16];
    let n = guest_stream.read(&mut extra).unwrap_or(0);
    assert_eq!(n, 0, "refused proxy socket must close cleanly");

    Ok(())
}
