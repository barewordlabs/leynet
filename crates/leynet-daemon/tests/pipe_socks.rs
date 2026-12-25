//! End-to-end multi-process integration tests for `leynet pipe` and RFC 1928
//! SOCKS5 proxy sharing/forwarding (`--share-proxy`, `--socks`).

use std::io::{BufRead, BufReader, Error, Read, Result, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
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

#[test]
fn pipe_streams_bidirectional_and_large_payloads() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    join(&owner, &laptop, "laptop")?;

    // 1. Full bidirectional pipe with > 1 MiB sender -> receiver and 512 KiB receiver -> sender.
    let sender_payload = deterministic_bytes(1_300_000, 0x17);
    let receiver_payload = deterministic_bytes(512_000, 0xA3);

    let mut listener = Running(
        owner
            .command(&["pipe", "--listen", "--name", "backup"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );

    let mut listener_err = BufReader::new(
        listener
            .0
            .stderr
            .take()
            .ok_or(Error::other("listener stderr"))?,
    );
    let mut banner = String::new();
    while !banner.contains("Listening for pipe 'backup' as ") {
        banner.clear();
        if listener_err.read_line(&mut banner)? == 0 {
            return Err(Error::other("leynet pipe --listen ended before banner"));
        }
    }
    let listener_err_drain = thread::spawn(move || {
        let mut rest = String::new();
        let _ = listener_err.read_to_string(&mut rest);
        rest
    });

    let mut initiator = Running(
        laptop
            .command(&["pipe", "owner", "--name", "backup"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );

    let mut listener_in = listener
        .0
        .stdin
        .take()
        .ok_or(Error::other("listener stdin"))?;
    let mut listener_out = listener
        .0
        .stdout
        .take()
        .ok_or(Error::other("listener stdout"))?;
    let mut initiator_in = initiator
        .0
        .stdin
        .take()
        .ok_or(Error::other("initiator stdin"))?;
    let mut initiator_out = initiator
        .0
        .stdout
        .take()
        .ok_or(Error::other("initiator stdout"))?;
    let mut initiator_err = initiator
        .0
        .stderr
        .take()
        .ok_or(Error::other("initiator stderr"))?;

    let send_data = sender_payload.clone();
    let write_sender = thread::spawn(move || -> Result<()> {
        initiator_in.write_all(&send_data)?;
        drop(initiator_in);
        Ok(())
    });
    let recv_data = receiver_payload.clone();
    let write_receiver = thread::spawn(move || -> Result<()> {
        listener_in.write_all(&recv_data)?;
        drop(listener_in);
        Ok(())
    });
    let read_receiver = thread::spawn(move || -> Result<Vec<u8>> {
        let mut out = Vec::new();
        listener_out.read_to_end(&mut out)?;
        Ok(out)
    });
    let read_sender = thread::spawn(move || -> Result<Vec<u8>> {
        let mut out = Vec::new();
        initiator_out.read_to_end(&mut out)?;
        Ok(out)
    });
    let initiator_err_drain = thread::spawn(move || {
        let mut text = String::new();
        let _ = initiator_err.read_to_string(&mut text);
        text
    });

    write_sender
        .join()
        .map_err(|_| Error::other("sender tx"))??;
    write_receiver
        .join()
        .map_err(|_| Error::other("receiver tx"))??;
    let got_at_receiver = read_receiver
        .join()
        .map_err(|_| Error::other("receiver rx"))??;
    let got_at_sender = read_sender
        .join()
        .map_err(|_| Error::other("sender rx"))??;

    let listener_status = listener.0.wait()?;
    let initiator_status = initiator.0.wait()?;
    let listener_stderr = listener_err_drain.join().unwrap_or_default();
    let initiator_stderr = initiator_err_drain.join().unwrap_or_default();

    assert!(
        listener_status.success(),
        "listener failed: {banner}{listener_stderr}"
    );
    assert!(
        initiator_status.success(),
        "initiator failed: {initiator_stderr}"
    );
    assert_eq!(got_at_receiver.len(), sender_payload.len());
    assert!(got_at_receiver == sender_payload);
    assert_eq!(got_at_sender.len(), receiver_payload.len());
    assert!(got_at_sender == receiver_payload);

    // 2. Half-closed one-way pipe (`--allow laptop` with `/dev/null` stdin on receiver).
    let oneway_payload = deterministic_bytes(262_144, 0x5C);
    let mut oneway_listener = Running(
        owner
            .command(&["pipe", "--listen", "--name", "oneway", "--allow", "laptop"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let mut ow_err = BufReader::new(
        oneway_listener
            .0
            .stderr
            .take()
            .ok_or(Error::other("oneway stderr"))?,
    );
    let mut ow_banner = String::new();
    while !ow_banner.contains("Listening for pipe 'oneway' as ") {
        ow_banner.clear();
        if ow_err.read_line(&mut ow_banner)? == 0 {
            return Err(Error::other("oneway listener ended before banner"));
        }
    }
    let ow_err_drain = thread::spawn(move || {
        let mut rest = String::new();
        let _ = ow_err.read_to_string(&mut rest);
        rest
    });

    let mut oneway_sender = Running(
        laptop
            .command(&["pipe", "owner", "--name", "oneway"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let mut ow_in = oneway_sender
        .0
        .stdin
        .take()
        .ok_or(Error::other("oneway stdin"))?;
    let mut ow_out = oneway_listener
        .0
        .stdout
        .take()
        .ok_or(Error::other("oneway stdout"))?;
    let mut ow_sender_out = oneway_sender
        .0
        .stdout
        .take()
        .ok_or(Error::other("oneway sender stdout"))?;

    let ow_copy = oneway_payload.clone();
    let ow_tx = thread::spawn(move || -> Result<()> {
        ow_in.write_all(&ow_copy)?;
        drop(ow_in);
        Ok(())
    });
    let ow_rx = thread::spawn(move || -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        ow_out.read_to_end(&mut buf)?;
        Ok(buf)
    });
    let ow_sender_rx = thread::spawn(move || -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        ow_sender_out.read_to_end(&mut buf)?;
        Ok(buf)
    });

    ow_tx.join().map_err(|_| Error::other("oneway tx"))??;
    let got_oneway = ow_rx.join().map_err(|_| Error::other("oneway rx"))??;
    let got_empty = ow_sender_rx
        .join()
        .map_err(|_| Error::other("oneway sender rx"))??;
    let ow_l_status = oneway_listener.0.wait()?;
    let ow_s_status = oneway_sender.0.wait()?;
    let ow_stderr = ow_err_drain.join().unwrap_or_default();
    assert!(ow_l_status.success(), "oneway listener failed: {ow_stderr}");
    assert!(ow_s_status.success(), "oneway sender failed");
    assert!(got_oneway == oneway_payload);
    assert!(got_empty.is_empty());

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
