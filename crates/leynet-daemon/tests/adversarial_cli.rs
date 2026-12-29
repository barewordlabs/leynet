//! Adversarial real-process CLI integration tests for `leynet`:
//! concurrent folder sends, case-differing inbox directories, symlink escape
//! blocking, burst sync + abrupt crash recovery, SOCKS5 abuse + concurrent
//! tunnels, encrypted key tampering, and output redaction.

use std::io::{BufRead, BufReader, Error, ErrorKind, Read, Result, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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
            return Err(Error::other(format!("timed out waiting for: {what}")));
        }
        thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

fn pattern_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(29) ^ (i >> 8)) as u8).wrapping_add(seed))
        .collect()
}

fn find_received_case_insensitive(inbox: &Path, sub: &str, name: &str) -> Option<PathBuf> {
    let direct = inbox.join(sub).join(name);
    if direct.is_file() {
        return Some(direct);
    }
    // On case-sensitive Linux, `Photos` and `photos` are distinct; on macOS/Windows they alias.
    let upper = inbox
        .join(format!("{}{}", sub[..1].to_ascii_uppercase(), &sub[1..]))
        .join(name);
    upper.is_file().then_some(upper)
}

#[test]
fn concurrent_inbox_folder_sends_case_differing_dirs_zero_byte_and_symlink_blocking() -> Result<()>
{
    let root = tempfile::tempdir()?;
    let path = |n: &str| root.path().join(n);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    join(&owner, &laptop, "laptop")?;

    let inbox = path("inbox");
    std::fs::create_dir_all(&inbox)?;
    // Pre-create uppercase `Photos` so sending lowercase `photos/...` tests case-preserving FS.
    std::fs::create_dir_all(inbox.join("Photos"))?;

    #[cfg(unix)]
    let outside = {
        let out = path("outside");
        std::fs::create_dir_all(&out)?;
        std::os::unix::fs::symlink(&out, inbox.join("escape"))?;
        out
    };

    let _owner_up = owner.up(&["--inbox", &inbox.to_string_lossy()])?;
    let _laptop_up = laptop.up(&[])?;

    // 1) Folder with case-differing root + 0-byte file + 1.5 MiB binary file.
    let photos_src = path("src_photos").join("photos");
    std::fs::create_dir_all(photos_src.join("day1"))?;
    let zero_data = Vec::new();
    let big_data = pattern_bytes(1_500_000, 0x33);
    std::fs::write(photos_src.join("day1/empty.txt"), &zero_data)?;
    std::fs::write(photos_src.join("day1/large.bin"), &big_data)?;

    laptop.ok(&["send", "owner", &photos_src.to_string_lossy()])?;

    wait("case-differing photos/day1 files", || {
        Ok(
            find_received_case_insensitive(&inbox, "photos/day1", "empty.txt").is_some()
                && find_received_case_insensitive(&inbox, "photos/day1", "large.bin").is_some(),
        )
    })?;
    let got_empty =
        find_received_case_insensitive(&inbox, "photos/day1", "empty.txt").expect("empty.txt");
    let got_large =
        find_received_case_insensitive(&inbox, "photos/day1", "large.bin").expect("large.bin");
    assert_eq!(std::fs::read(&got_empty)?, zero_data);
    assert_eq!(std::fs::read(&got_large)?, big_data);

    // 2) Four parallel `leynet send` processes targeting the same brand-new nested folder.
    let mut handles = Vec::new();
    for i in 0..4usize {
        let batch_root = path(&format!("parallel_{i}")).join("shared_batch");
        std::fs::create_dir_all(batch_root.join("nested"))?;
        let data = pattern_bytes(32 * 1024 + i * 1024, (i as u8) + 10);
        std::fs::write(batch_root.join(format!("nested/part_{i}.bin")), &data)?;
        let laptop_home = laptop.0.clone();
        handles.push(thread::spawn(move || {
            let dev = Device(laptop_home);
            dev.ok(&["send", "owner", &batch_root.to_string_lossy()])?;
            Ok::<_, Error>((i, data))
        }));
    }
    let mut expected_parts = Vec::new();
    for h in handles {
        expected_parts.push(h.join().map_err(|_| Error::other("thread panicked"))??);
    }
    for (i, data) in expected_parts {
        let target = inbox.join(format!("shared_batch/nested/part_{i}.bin"));
        wait(&format!("parallel part_{i}.bin"), || Ok(target.is_file()))?;
        assert_eq!(std::fs::read(&target)?, data);
    }

    // 3) Symlink escape attempt MUST fail closed and write nothing outside inbox.
    #[cfg(unix)]
    {
        let escape_src = path("src_escape").join("escape");
        std::fs::create_dir_all(&escape_src)?;
        std::fs::write(escape_src.join("pwn.txt"), b"must-not-escape")?;
        let out = laptop.run(&["send", "owner", &escape_src.to_string_lossy()])?;
        assert!(
            !out.status.success(),
            "sending into symlinked folder must fail"
        );
        assert!(
            std::fs::read_dir(&outside)?.next().is_none(),
            "symlink target directory outside inbox was written to!"
        );
    }

    Ok(())
}

#[test]
fn sync_burst_edits_unicode_zero_byte_symlinks_and_crash_recovery() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |n: &str| root.path().join(n);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    join(&owner, &laptop, "laptop")?;

    let dir_a = path("sync_a");
    let dir_b = path("sync_b");
    let outside = path("sync_outside");
    std::fs::create_dir_all(&dir_a)?;
    std::fs::create_dir_all(&dir_b)?;
    std::fs::create_dir_all(&outside)?;
    std::fs::write(outside.join("secret.txt"), b"do-not-sync-me")?;

    let spec_a = format!("work={}", dir_a.display());
    let spec_b = format!("work={}", dir_b.display());
    let _owner_up = owner.up(&["--sync", &spec_a])?;
    let laptop_up = laptop.up(&["--sync", &spec_b])?;

    // 1) Burst of 16 files including 0-byte, 256 KiB binary, nested paths, and Unicode name.
    let mut expected: Vec<(String, Vec<u8>)> = Vec::new();
    std::fs::create_dir_all(dir_a.join("alpha/beta"))?;
    for i in 0..13usize {
        let rel = format!("alpha/file_{i:02}.dat");
        let data = pattern_bytes(1024 * (i + 1), i as u8);
        std::fs::write(dir_a.join(&rel), &data)?;
        expected.push((rel, data));
    }
    std::fs::write(dir_a.join("alpha/beta/empty.bin"), b"")?;
    expected.push(("alpha/beta/empty.bin".into(), Vec::new()));

    let large = pattern_bytes(256 * 1024, 0x71);
    std::fs::write(dir_a.join("alpha/beta/big.bin"), &large)?;
    expected.push(("alpha/beta/big.bin".into(), large));

    let uni_rel = "café-résumé.txt";
    let uni_data = b"unicode content ok".to_vec();
    std::fs::write(dir_a.join(uni_rel), &uni_data)?;
    expected.push((uni_rel.into(), uni_data));

    #[cfg(unix)]
    std::os::unix::fs::symlink(outside.join("secret.txt"), dir_a.join("sneaky_link.txt"))?;

    wait("all 16 burst files synced to laptop", || {
        for (rel, data) in &expected {
            let p = dir_b.join(rel);
            if !p.is_file() || std::fs::read(&p)? != *data {
                return Ok(false);
            }
        }
        Ok(true)
    })?;
    #[cfg(unix)]
    assert!(
        !dir_b.join("sneaky_link.txt").exists(),
        "symlink inside sync root must never be copied or followed"
    );

    // 2) Abruptly kill laptop (SIGKILL via Drop), mutate/delete/create on owner, restart laptop.
    drop(laptop_up);
    for i in 0..4usize {
        std::fs::remove_file(dir_a.join(format!("alpha/file_{i:02}.dat")))?;
    }
    for i in 4..8usize {
        let updated = format!("updated-after-crash-{i}").into_bytes();
        std::fs::write(dir_a.join(format!("alpha/file_{i:02}.dat")), &updated)?;
    }
    std::fs::write(dir_a.join("post_crash_new.txt"), b"fresh-after-restart")?;

    let _laptop_restarted = laptop.up(&["--sync", &spec_b])?;
    wait("post-crash sync convergence", || {
        for i in 0..4usize {
            if dir_b.join(format!("alpha/file_{i:02}.dat")).exists() {
                return Ok(false);
            }
        }
        for i in 4..8usize {
            let p = dir_b.join(format!("alpha/file_{i:02}.dat"));
            let want = format!("updated-after-crash-{i}").into_bytes();
            if !p.is_file() || std::fs::read(&p)? != want {
                return Ok(false);
            }
        }
        let fresh = dir_b.join("post_crash_new.txt");
        Ok(fresh.is_file() && std::fs::read(&fresh)? == b"fresh-after-restart")
    })?;

    // 3) A single locally-blocked path (e.g. a symlink on the receiver blocking
    // an incoming file whose name sorts first) must NEVER starve sibling files!
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(outside.join("secret.txt"), dir_b.join("00_blocked.txt"))?;
        std::fs::write(
            dir_a.join("00_blocked.txt"),
            b"should-not-overwrite-outside",
        )?;
        std::fs::write(
            dir_a.join("zz_sibling.txt"),
            b"must-still-sync-past-blocker",
        )?;

        wait("sibling file syncs past blocked symlink path", || {
            let p = dir_b.join("zz_sibling.txt");
            Ok(p.is_file() && std::fs::read(&p)? == b"must-still-sync-past-blocker")
        })?;
        assert_eq!(
            std::fs::read(outside.join("secret.txt"))?,
            b"do-not-sync-me",
            "blocked symlink target outside sync root was modified!"
        );
    }

    Ok(())
}

#[test]
fn socks5_malformed_requests_and_concurrent_tunnels() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |n: &str| root.path().join(n);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    join(&owner, &laptop, "laptop")?;

    // Start local TCP echo server.
    let echo_listener = TcpListener::bind("127.0.0.1:0")?;
    let echo_port = echo_listener.local_addr()?.port();
    echo_listener.set_nonblocking(true)?;
    let stop_echo = Arc::new(AtomicBool::new(false));
    let stop_bg = stop_echo.clone();
    let echo_thread = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match echo_listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(15)));
                    let _ = s.set_write_timeout(Some(Duration::from_secs(15)));
                    thread::spawn(move || {
                        let mut buf = [0u8; 8192];
                        while let Ok(n) = s.read(&mut buf) {
                            if n == 0 || s.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let socks_port = port()?;
    let socks_addr: SocketAddr = ([127, 0, 0, 1], socks_port).into();
    let _owner_up = owner.up(&["--share-proxy", "--proxy-egress", "any"])?;
    let _laptop_up = laptop.up(&["--socks", &format!("{socks_port}=owner")])?;

    wait("socks5 listener bound", || {
        Ok(TcpStream::connect(socks_addr).is_ok())
    })?;

    // 1) Blast malformed/unsupported SOCKS5 handshakes & commands (proxy must reject cleanly).
    // Wrong version (SOCKS4):
    {
        let mut s = TcpStream::connect(socks_addr)?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        let _ = s.write_all(&[0x04, 0x01, 0x00]);
        let mut buf = [0u8; 8];
        let n = s.read(&mut buf).unwrap_or(0);
        assert!(n == 0 || buf[0] != 0x05 || buf[1] == 0xff);
    }
    // Unsupported auth method (username/password only, no NO_AUTH):
    {
        let mut s = TcpStream::connect(socks_addr)?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        s.write_all(&[0x05, 0x01, 0x02])?;
        let mut resp = [0u8; 2];
        s.read_exact(&mut resp)?;
        assert_eq!(resp, [0x05, 0xff]);
    }
    // Unsupported UDP ASSOCIATE command (0x03):
    {
        let mut s = TcpStream::connect(socks_addr)?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        s.write_all(&[0x05, 0x01, 0x00])?;
        let mut g = [0u8; 2];
        s.read_exact(&mut g)?;
        assert_eq!(g, [0x05, 0x00]);
        s.write_all(&[0x05, 0x03, 0x00, 0x01, 127, 0, 0, 1, 0, 80])?;
        let mut rep = [0u8; 4];
        s.read_exact(&mut rep)?;
        assert_eq!(rep[0], 0x05);
        assert_ne!(rep[1], 0x00, "UDP ASSOCIATE must be rejected");
    }

    // 2) 8 concurrent SOCKS5 CONNECT tunnels echoing 64 KiB each in parallel.
    let mut workers = Vec::new();
    for i in 0..8usize {
        workers.push(thread::spawn(move || -> Result<()> {
            let mut s = TcpStream::connect(socks_addr)?;
            s.set_read_timeout(Some(Duration::from_secs(30)))?;
            s.set_write_timeout(Some(Duration::from_secs(30)))?;
            s.write_all(&[0x05, 0x01, 0x00])?;
            let mut g = [0u8; 2];
            s.read_exact(&mut g)?;
            assert_eq!(g, [0x05, 0x00]);
            let mut req = Vec::with_capacity(10);
            req.extend_from_slice(&[0x05, 0x01, 0x00, 0x01]);
            req.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
            req.extend_from_slice(&echo_port.to_be_bytes());
            s.write_all(&req)?;
            let mut head = [0u8; 10];
            s.read_exact(&mut head)?;
            assert_eq!(head[0], 0x05);
            assert_eq!(
                head[1], 0x00,
                "tunnel {i} connect failed with rep={}",
                head[1]
            );

            let payload = pattern_bytes(64 * 1024, (i as u8).wrapping_mul(17));
            let mut writer = s.try_clone()?;
            let send_copy = payload.clone();
            let w = thread::spawn(move || -> Result<()> {
                writer.write_all(&send_copy)?;
                let _ = writer.shutdown(Shutdown::Write);
                Ok(())
            });
            let mut received = Vec::with_capacity(payload.len());
            s.read_to_end(&mut received)?;
            w.join().map_err(|_| Error::other("writer panicked"))??;
            assert_eq!(received, payload, "tunnel {i} echoed corrupted bytes");
            Ok(())
        }));
    }
    for w in workers {
        w.join().map_err(|_| Error::other("worker panicked"))??;
    }

    stop_echo.store(true, Ordering::Relaxed);
    let _ = echo_thread.join();
    Ok(())
}

/// The first byte of a connection, and what ended it if it did not end by itself.
type Report = (Option<u8>, Option<ErrorKind>);

/// An echo service that reports how its connections ended.
fn start_echo_service() -> Result<(u16, std::sync::mpsc::Receiver<Report>)> {
    let echo = TcpListener::bind("127.0.0.1:0")?;
    let port = echo.local_addr()?.port();
    let (report, reports) = std::sync::mpsc::channel();
    thread::spawn(move || {
        for mut socket in echo.incoming().flatten() {
            let report = report.clone();
            thread::spawn(move || {
                let (mut first, mut buffer) = (None, vec![0; 65536]);
                let end = loop {
                    match socket.read(&mut buffer) {
                        Ok(0) => break None,
                        Err(e) => break Some(e.kind()),
                        Ok(n) => {
                            first.get_or_insert(buffer[0]);
                            if let Err(e) = socket.write_all(&buffer[..n]) {
                                break Some(e.kind());
                            }
                        }
                    }
                };
                let _ = socket.shutdown(Shutdown::Write);
                let _ = report.send((first, end));
            });
        }
    });
    Ok((port, reports))
}

fn socks5_connect(proxy: u16, target: u16) -> Result<(TcpStream, u8)> {
    let mut socket = TcpStream::connect(("127.0.0.1", proxy))?;
    socket.set_read_timeout(Some(Duration::from_secs(30)))?;
    socket.write_all(&[0x05, 0x01, 0x00])?;
    socket.read_exact(&mut [0; 2])?;
    let [high, low] = target.to_be_bytes();
    socket.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, high, low])?;
    let mut reply = [0; 10];
    socket.read_exact(&mut reply)?;
    Ok((socket, reply[1]))
}

/// A program that uses a forwarded port, the proxy or the page's address can
/// tell half an answer from a whole one. So can the service at the other end.
#[test]
fn programs_on_both_ends_hear_that_a_connection_broke_off() -> Result<()> {
    const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: broken.owner.localhost\r\n\r\n";
    const HEADER: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2000000\r\n\r\n";
    const ACKNOWLEDGED: u8 = 1;
    const LIMIT: Option<Duration> = Some(Duration::from_secs(60));
    let root = tempfile::tempdir()?;
    let path = |n: &str| root.path().join(n);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    owner.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    join(&owner, &laptop, "laptop")?;
    let (echo, reports) = start_echo_service()?;
    let resets = TcpListener::bind("127.0.0.1:0")?;
    let broken = resets.local_addr()?.port();
    let part = Arc::new(pattern_bytes(1_500_000, 10));
    let reset_service = thread::spawn({
        let part = part.clone();
        move || -> Result<()> {
            for _ in 0..3 {
                let (mut socket, _) = resets.accept()?;
                socket.set_read_timeout(LIMIT)?;
                socket.set_write_timeout(LIMIT)?;
                let mut request = [0; REQUEST.len()];
                socket.read_exact(&mut request)?;
                assert_eq!(request.as_slice(), REQUEST);
                socket.write_all(HEADER)?;
                socket.write_all(&part)?;
                let mut acknowledged = [0];
                socket.read_exact(&mut acknowledged)?;
                assert_eq!(acknowledged, [ACKNOWLEDGED]);
                // The client has read the prefix. A reset can discard unread bytes.
                tokio::net::TcpSocket::from_std_stream(socket).set_zero_linger()?;
            }
            Ok(())
        }
    });
    let _owner_up = owner.up(&[
        "--share",
        &format!("echo=127.0.0.1:{echo}"),
        "--share",
        &format!("broken=127.0.0.1:{broken}"),
        "--share-proxy",
        "--proxy-egress",
        "any",
    ])?;
    let [to_echo, to_broken, http] = [port()?, port()?, port()?];
    let [socks, other_socks] = [port()?, port()?];
    let laptop_up = laptop.up(&[
        "--forward",
        &format!("{to_echo}=owner/echo"),
        "--forward",
        &format!("{to_broken}=owner/broken"),
        "--socks",
        &format!("{socks}=owner"),
        "--socks",
        &format!("{other_socks}=owner"),
        "--http",
        &http.to_string(),
    ])?;
    let forward = |port: u16| -> Result<TcpStream> {
        let socket = TcpStream::connect(("127.0.0.1", port))?;
        socket.set_read_timeout(LIMIT)?;
        socket.set_write_timeout(LIMIT)?;
        Ok(socket)
    };
    let through_socks = |target: u16| -> Result<TcpStream> {
        let (socket, reply) = socks5_connect(socks, target)?;
        assert_eq!(reply, 0);
        socket.set_read_timeout(LIMIT)?;
        socket.set_write_timeout(LIMIT)?;
        Ok(socket)
    };
    wait("the other device", || {
        let Ok(mut socket) = forward(to_echo) else {
            return Ok(false);
        };
        Ok(socket.write_all(b"a").is_ok() && socket.read_exact(&mut [0]).is_ok())
    })?;

    // Two ports can lead to the proxy of the same device.
    for proxy in [socks, other_socks] {
        assert_eq!(socks5_connect(proxy, echo)?.1, 0);
    }

    for (way, target) in [("forward", to_broken), ("socks", broken), ("http", http)] {
        let mut socket = if way == "socks" {
            through_socks(target)?
        } else {
            forward(target)?
        };
        socket.write_all(REQUEST)?;
        let mut header = [0; HEADER.len()];
        socket.read_exact(&mut header)?;
        assert_eq!(header.as_slice(), HEADER, "{way}");
        let mut got = vec![0; part.len()];
        socket.read_exact(&mut got)?;
        assert!(got == *part, "{way}: corrupt response prefix");
        socket.write_all(&[ACKNOWLEDGED])?;
        let end = socket.read(&mut [0]).map_err(|e| e.kind());
        assert!(
            end == Err(ErrorKind::ConnectionReset)
                || (cfg!(windows) && end == Err(ErrorKind::ConnectionAborted)),
            "{way}: expected a reset, got {end:?}"
        );
    }
    reset_service
        .join()
        .map_err(|_| Error::other("reset service"))??;

    // How the service saw the end of a connection that began with this byte.
    let ended = |first: u8| -> Result<Option<ErrorKind>> {
        loop {
            let (found, end) = reports
                .recv_timeout(Duration::from_secs(30))
                .map_err(Error::other)?;
            if found == Some(first) {
                return Ok(end);
            }
        }
    };
    // A connection that ends by itself still does so, with all of its bytes.
    let mut data = pattern_bytes(3 << 20, 7);
    data[0] = b'd';
    for (way, mut socket) in [
        ("forward", forward(to_echo)?),
        ("socks", through_socks(echo)?),
    ] {
        let (mut writer, copy) = (socket.try_clone()?, data.clone());
        let sending = thread::spawn(move || {
            writer.write_all(&copy)?;
            writer.shutdown(Shutdown::Write)
        });
        let mut got = Vec::new();
        socket.read_to_end(&mut got)?;
        assert!(got == data, "{way}: {} bytes", got.len());
        sending.join().map_err(|_| Error::other("writer"))??;
        assert_eq!(ended(b'd')?, None, "{way}");
    }

    // The program here gives up with a part of the answer unread.
    for (way, mut socket) in [
        ("forward", forward(to_echo)?),
        ("socks", through_socks(echo)?),
    ] {
        socket.write_all(b"half of it")?;
        socket.peek(&mut [0])?;
        drop(socket);
        assert_eq!(ended(b'h')?, Some(ErrorKind::ConnectionReset), "{way}");
    }

    // Nobody can say goodbye if leynet up is killed.
    let mut held = [forward(to_echo)?, through_socks(echo)?];
    for socket in &mut held {
        socket.write_all(b"a")?;
        socket.read_exact(&mut [0])?;
    }
    drop(laptop_up);
    for socket in &mut held {
        let end = socket.read(&mut [0]).map_err(|e| e.kind());
        assert_eq!(end, Err(ErrorKind::ConnectionReset));
    }
    Ok(())
}

/// A service can finish its answer before reading the whole request. Both programs
/// receive every byte and see clean EOF after the other half-closes.
#[test]
fn a_client_that_still_sends_gets_the_whole_answer() -> Result<()> {
    const FIRST: usize = 4096;
    const LIMIT: Option<Duration> = Some(Duration::from_secs(60));
    const TAIL: u8 = 17;
    let root = tempfile::tempdir()?;
    let path = |n: &str| root.path().join(n);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    owner.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    join(&owner, &laptop, "laptop")?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let target = listener.local_addr()?.port();
    let answer = Arc::new(pattern_bytes(3_000_000, 9));
    let body = Arc::new(pattern_bytes(65536, 10));
    let head = format!(
        "POST / HTTP/1.1\r\nHost: complete.owner.localhost\r\nContent-Length: {}\r\n\r\n",
        body.len() + 1
    );
    let service = thread::spawn({
        let (answer, body, head) = (answer.clone(), body.clone(), head.clone());
        move || -> Result<()> {
            for _ in 0..3 {
                let (mut socket, _) = listener.accept()?;
                socket.set_read_timeout(LIMIT)?;
                socket.set_write_timeout(LIMIT)?;
                let mut request = vec![0; head.len()];
                socket.read_exact(&mut request)?;
                assert_eq!(request.as_slice(), head.as_bytes());
                socket.write_all(&answer[..FIRST])?;
                let mut got = vec![0; body.len()];
                socket.read_exact(&mut got)?;
                assert!(got == *body, "service received a corrupt request body");
                socket.write_all(&answer[FIRST..])?;
                socket.shutdown(Shutdown::Write)?;
                let mut tail = [0];
                socket.read_exact(&mut tail)?;
                assert_eq!(tail, [TAIL]);
                assert_eq!(socket.read(&mut [0])?, 0);
            }
            Ok(())
        }
    });
    let _owner_up = owner.up(&[
        "--share",
        &format!("complete=127.0.0.1:{target}"),
        "--share-proxy",
        "--proxy-egress",
        "any",
    ])?;
    let [to_complete, http, socks] = [port()?, port()?, port()?];
    let _laptop_up = laptop.up(&[
        "--forward",
        &format!("{to_complete}=owner/complete"),
        "--socks",
        &format!("{socks}=owner"),
        "--http",
        &http.to_string(),
    ])?;
    wait("the other device", || {
        let status = laptop.ok(&["status"])?;
        Ok(status.lines().any(|l| l.contains("online")))
    })?;

    for (way, local) in [("forward", to_complete), ("socks", socks), ("http", http)] {
        let mut socket = if way == "socks" {
            let (socket, reply) = socks5_connect(local, target)?;
            assert_eq!(reply, 0);
            socket
        } else {
            TcpStream::connect(("127.0.0.1", local))?
        };
        socket.set_read_timeout(LIMIT)?;
        socket.set_write_timeout(LIMIT)?;
        socket.write_all(head.as_bytes())?;
        let mut got = vec![0; answer.len()];
        socket.read_exact(&mut got[..FIRST])?;
        socket.write_all(&body)?;
        socket.read_exact(&mut got[FIRST..])?;
        assert!(got == *answer, "{way}: corrupt answer");
        assert_eq!(socket.read(&mut [0])?, 0, "{way}: expected EOF");
        socket.write_all(&[TAIL])?;
        socket.shutdown(Shutdown::Write)?;
    }
    service.join().map_err(|_| Error::other("service"))??;
    Ok(())
}

/// There is a limit for the connections with one device. Beyond it a program is
/// told so at once instead of waiting for something that never comes.
#[test]
fn connections_beyond_the_limit_are_refused_instead_of_hanging() -> Result<()> {
    const MANY: usize = 90;
    let root = tempfile::tempdir()?;
    let path = |n: &str| root.path().join(n);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    owner.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    join(&owner, &laptop, "laptop")?;
    let (echo, _reports) = start_echo_service()?;
    let share = format!("echo=127.0.0.1:{echo}");
    let _owner_up = owner.up(&["--share", &share, "--share-proxy", "--proxy-egress", "any"])?;
    let [local, socks, http] = [port()?, port()?, port()?];
    let _laptop_up = laptop.up(&[
        "--forward",
        &format!("{local}=owner/echo"),
        "--socks",
        &format!("{socks}=owner"),
        "--http",
        &http.to_string(),
    ])?;
    // Less than what a connection without a channel waits for the other device.
    let open = move || -> Result<TcpStream> {
        let mut socket = TcpStream::connect(("127.0.0.1", local))?;
        socket.set_read_timeout(Some(Duration::from_secs(20)))?;
        socket.write_all(b"a")?;
        socket.read_exact(&mut [0])?;
        Ok(socket)
    };
    wait("the other device", || Ok(open().is_ok()))?;

    let attempts: Vec<_> = (0..MANY).map(|_| thread::spawn(open)).collect();
    let mut held = Vec::new();
    for attempt in attempts {
        match attempt.join().map_err(|_| Error::other("client"))? {
            Ok(socket) => held.push(socket),
            Err(e) => assert!(
                !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
                "it hangs with {} others",
                held.len()
            ),
        }
    }
    // The other ways to the same device say it in their own words. An earlier
    // connection can still make room while it ends, so fill that up again.
    wait("a refusal on every way", || {
        while let Ok(socket) = open() {
            held.push(socket);
        }
        if socks5_connect(socks, echo)?.1 != 0x01 {
            return Ok(false);
        }
        let mut page = TcpStream::connect(("127.0.0.1", http))?;
        page.set_read_timeout(Some(Duration::from_secs(20)))?;
        page.write_all(b"GET / HTTP/1.1\r\nHost: echo.owner.localhost\r\n\r\n")?;
        let mut status = [0; 12];
        page.read_exact(&mut status)?;
        if &status != b"HTTP/1.1 503" {
            return Ok(false);
        }
        let mut answer = String::new();
        page.read_to_string(&mut answer)?;
        assert!(answer.contains("Too many connections are open"), "{answer}");
        Ok(true)
    })?;
    assert!((20..MANY).contains(&held.len()), "{} work", held.len());
    // Those that are open go on, and make room when they end.
    for socket in &mut held {
        socket.write_all(b"b")?;
        socket.read_exact(&mut [0])?;
    }
    drop(held);
    wait("room for the next one", || {
        Ok(open().is_ok() && socks5_connect(socks, echo)?.1 == 0)
    })
}

#[test]
fn adversarial_socks5_default_egress_blocks_loopback_and_cloud_metadata() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let owner = Device(dir.path().join("owner"));
    let laptop = Device(dir.path().join("laptop"));

    let lan_port = port()?;
    owner.ok(&["create", "--lan", &format!("127.0.0.1:{lan_port}")])?;
    join(&owner, &laptop, "laptop")?;

    // Start a real local listener on 127.0.0.1 to prove the proxy blocks it
    // before dialing (RFC 1928 0x02 Connection not allowed).
    let local_srv = TcpListener::bind("127.0.0.1:0")?;
    let local_port = local_srv.local_addr()?.port();

    let socks_port = port()?;
    let socks_addr: SocketAddr = ([127, 0, 0, 1], socks_port).into();
    let _owner_up = owner.up(&["--share-proxy"])?;
    let _laptop_up = laptop.up(&["--socks", &format!("{socks_port}=owner")])?;

    wait("socks5 listener bound", || {
        Ok(TcpStream::connect(socks_addr).is_ok())
    })?;
    wait("owner sees laptop online", || {
        let out = owner.ok(&["status"])?;
        Ok(out
            .lines()
            .any(|l| l.starts_with("laptop") && l.contains("online")))
    })?;

    let send_connect = |req: &[u8]| -> Result<u8> {
        let mut s = TcpStream::connect(socks_addr)?;
        s.set_read_timeout(Some(Duration::from_secs(10)))?;
        s.write_all(&[0x05, 0x01, 0x00])?;
        let mut g = [0u8; 2];
        s.read_exact(&mut g)?;
        assert_eq!(g, [0x05, 0x00]);
        s.write_all(req)?;
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep)?;
        assert_eq!(rep[0], 0x05);
        Ok(rep[1])
    };

    // 1) IPv4 loopback (127.0.0.1) blocked with 0x02.
    let mut r = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    r.extend_from_slice(&local_port.to_be_bytes());
    assert_eq!(send_connect(&r)?, 0x02, "127.0.0.1 must be blocked");

    // 2) Domain "localhost" blocked with 0x02 after DNS resolution.
    let mut r = vec![0x05, 0x01, 0x00, 0x03, 9];
    r.extend_from_slice(b"localhost");
    r.extend_from_slice(&local_port.to_be_bytes());
    assert_eq!(send_connect(&r)?, 0x02, "localhost must be blocked");

    // 3) Cloud metadata (169.254.169.254:80) blocked with 0x02.
    let mut r = vec![0x05, 0x01, 0x00, 0x01, 169, 254, 169, 254];
    r.extend_from_slice(&80u16.to_be_bytes());
    assert_eq!(send_connect(&r)?, 0x02, "169.254.169.254 must be blocked");

    // The metadata of Alibaba Cloud, in a range that is otherwise private.
    let mut r = vec![0x05, 0x01, 0x00, 0x01, 100, 100, 100, 200];
    r.extend_from_slice(&80u16.to_be_bytes());
    assert_eq!(send_connect(&r)?, 0x02, "100.100.100.200 must be blocked");

    // 4) IPv4-mapped IPv6 loopback (::ffff:127.0.0.1) blocked with 0x02.
    let mut r = vec![0x05, 0x01, 0x00, 0x04];
    r.extend_from_slice(&Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets());
    r.extend_from_slice(&local_port.to_be_bytes());
    assert_eq!(send_connect(&r)?, 0x02, "::ffff:127.0.0.1 must be blocked");

    drop(local_srv);
    Ok(())
}

#[test]
fn protected_key_tamper_rejection_and_output_redaction() -> Result<()> {
    let root = tempfile::tempdir()?;
    let owner = Device(root.path().join("owner"));
    let lan = format!("127.0.0.1:{}", port()?);
    let pass = "super-secret-passphrase-987654321";

    let created = owner
        .command(&["create", "--lan", &lan, "--protect"])
        .env("LEYNET_KEY_PASSPHRASE", pass)
        .stdin(Stdio::null())
        .output()?;
    assert!(
        created.status.success(),
        "protected create failed: {}",
        String::from_utf8_lossy(&created.stderr)
    );

    // Status & doctor outputs must NEVER leak the passphrase or encrypted key material.
    for cmd in [
        &["status", "--json", "--wait", "0"][..],
        &["doctor", "--json"][..],
    ] {
        let out = owner
            .command(cmd)
            .env("LEYNET_KEY_PASSPHRASE", pass)
            .stdin(Stdio::null())
            .output()?;
        assert!(out.status.success());
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !combined.contains(pass),
            "command {cmd:?} leaked passphrase in output!"
        );
    }

    // Wrong passphrase fails closed without leaking the passphrase in stderr.
    let bad_pass = "definitely-wrong-passphrase-555";
    let wrong = owner
        .command(&["status", "--wait", "0"])
        .env("LEYNET_KEY_PASSPHRASE", bad_pass)
        .stdin(Stdio::null())
        .output()?;
    assert!(!wrong.status.success());
    assert!(!String::from_utf8_lossy(&wrong.stderr).contains(bad_pass));

    // Tampering with a single byte of identity.enc must fail AEAD authentication closed.
    let enc_path = owner.0.join("identity.enc");
    assert!(
        enc_path.is_file(),
        "expected identity.enc in protected home"
    );
    let mut enc_bytes = std::fs::read(&enc_path)?;
    let last = enc_bytes.len() - 1;
    enc_bytes[last] ^= 0x01;
    std::fs::write(&enc_path, &enc_bytes)?;

    let tampered = owner
        .command(&["status", "--wait", "0"])
        .env("LEYNET_KEY_PASSPHRASE", pass)
        .stdin(Stdio::null())
        .output()?;
    assert!(
        !tampered.status.success(),
        "tampered identity.enc must be rejected fail-closed"
    );

    Ok(())
}

/// Nobody is there to type a passphrase for a background service. Whoever only
/// prints its definition has to know that as well.
#[test]
fn a_printed_service_says_that_it_needs_the_passphrase() -> Result<()> {
    let root = tempfile::tempdir()?;
    let device = Device(root.path().join("device"));
    device.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    let print = |target: &str| device.run(&["service", "print", "--target", target]);
    let needed = "LEYNET_KEY_PASSPHRASE";
    assert!(!String::from_utf8_lossy(&print("systemd")?.stderr).contains(needed));

    let protected = device
        .command(&["key", "protect"])
        .env(needed, "correct horse battery")
        .stdin(Stdio::null())
        .output()?;
    assert!(protected.status.success());
    for target in ["launchd", "systemd", "windows"] {
        let output = print(target)?;
        let (definition, note) = (
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(output.status.success() && note.contains(needed), "{note}");
        assert!(!definition.contains(needed), "{definition}");
    }
    Ok(())
}
