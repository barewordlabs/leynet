//! The `leynet` command as a person uses it: two private folders, two
//! processes, and nothing shared but the one-time code.
use std::io::{BufRead, BufReader, Error, Read, Result, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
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
    fn refused(&self, args: &[&str], reason: &str) -> Result<()> {
        let output = self.run(args)?;
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && text.contains(reason),
            "{args:?}: {text}"
        );
        Ok(())
    }
    fn up(&self, args: &[&str]) -> Result<Running> {
        Self::started(self.command(&["up"]).args(args))
    }
    fn started(command: &mut Command) -> Result<Running> {
        let mut child = command.stderr(Stdio::piped()).spawn()?;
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
// NTFS can keep the directory entry's length at zero while the receiver
// holds the file open. Query the file itself, tolerating concurrent removal.
fn partial_bytes(inbox: &Path) -> Result<u64> {
    let mut size = 0;
    for entry in std::fs::read_dir(inbox)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().ends_with(".part") {
            match std::fs::File::open(entry.path()) {
                Ok(file) => size += file.metadata()?.len(),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            }
        }
    }
    Ok(size)
}

fn save(path: &Path, size: usize) -> Result<Vec<u8>> {
    let data: Vec<u8> = (0..size).map(|i| (i / 3 + i % 249) as u8).collect();
    std::fs::write(path, &data)?;
    Ok(data)
}

fn send_job_count(device: &Device) -> Result<usize> {
    let profile: serde_json::Value =
        serde_json::from_slice(&std::fs::read(device.0.join("network/network.json"))?)?;
    let jobs = profile["jobs"].as_object().into_iter().flatten();
    Ok(jobs
        .filter(|(key, _)| key.starts_with("leynet.send."))
        .count())
}

#[test]
fn pair_send_share_and_remove() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop, phone) = (Device(path("a")), Device(path("b")), Device(path("c")));
    let lan = format!("127.0.0.1:{}", port()?);

    owner.refused(&["status"], "no network yet")?;
    owner.refused(&["create", "--lan", "8.8.8.8:4000"], "private address")?;
    owner.refused(&["create", "--meeting", "https://x"], "host name")?;
    owner.ok(&["create", "--lan", &lan])?;
    owner.refused(&["create", "--lan", &lan], "already has a network")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (file, mode) in [("", 0o700), ("identity.key", 0o600)] {
            let found = owner.0.join(file).metadata()?.permissions().mode() & 0o777;
            assert_eq!(found, mode, "{file}");
        }
    }

    // Pair once with a one-shot owner and once through a running one.
    join(&owner, &laptop, "laptop")?;
    owner.refused(
        &["send", "nobody", "Cargo.toml"],
        "No device is called nobody",
    )?;
    let echo = TcpListener::bind("127.0.0.1:0")?;
    let target = format!("echo={}", echo.local_addr()?);
    thread::spawn(move || {
        for socket in echo.incoming().flatten() {
            thread::spawn(move || std::io::copy(&mut &socket, &mut &socket));
        }
    });
    let inbox = path("inbox");
    let _owner = owner.up(&["--inbox", &inbox.to_string_lossy(), "--share", &target])?;
    join(&owner, &phone, "phone")?;

    // Send twice from a one-shot process. Nothing is overwritten.
    let source = path("photo.raw");
    let data = save(&source, 3_000_001)?;
    let owner_name = {
        let text = laptop.ok(&["status", "--json"])?;
        let value: serde_json::Value = serde_json::from_str(&text)?;
        assert_eq!(value["directory"]["state"], "current");
        // The phone is in this list as well, in no particular place.
        let peers = value["peers"].as_array().cloned().unwrap_or_default();
        let owner = peers
            .iter()
            .find(|p| p["name"].as_str().is_some_and(|n| n.starts_with("Owner")));
        owner
            .and_then(|p| p["id"].as_str())
            .ok_or(Error::other("no owner"))?
            .to_owned()
    };
    for name in ["owner", &owner_name] {
        laptop.ok(&["send", name, &source.to_string_lossy()])?;
    }
    assert!(std::fs::read(inbox.join("photo.raw"))? == data);
    assert!(std::fs::read(inbox.join("photo (2).raw"))? == data);
    assert_eq!(std::fs::read_dir(&inbox)?.count(), 2);

    // Members that never paired with each other exchange files as well.
    let text = phone.ok(&["status", "--json"])?;
    let value: serde_json::Value = serde_json::from_str(&text)?;
    let id = value["id"].as_str().unwrap_or_default().to_owned();
    let pictures = path("pictures");
    let _phone = phone.up(&["--inbox", &pictures.to_string_lossy()])?;
    laptop.ok(&["send", &id, &source.to_string_lossy()])?;
    assert!(std::fs::read(pictures.join("photo.raw"))? == data);

    // Forward a port. Several connections run at once.
    let (local, missing) = (port()?, port()?);
    let echo = format!("{local}={owner_name}/echo");
    let absent = format!("{missing}={owner_name}/absent");
    let member = laptop.up(&["--forward", &echo, "--forward", &absent])?;
    let clients: Vec<_> = (0..6usize)
        .map(|n| {
            let data = data[n..].to_vec();
            thread::spawn(move || -> Result<()> {
                let mut socket = TcpStream::connect(("127.0.0.1", local))?;
                socket.set_read_timeout(Some(Duration::from_secs(30)))?;
                let mut writer = socket.try_clone()?;
                let copy = data.clone();
                let sent = thread::spawn(move || {
                    writer.write_all(&copy)?;
                    writer.shutdown(std::net::Shutdown::Write)
                });
                let mut echoed = Vec::new();
                socket.read_to_end(&mut echoed)?;
                assert!(echoed == data);
                sent.join().map_err(|_| Error::other("writer"))?
            })
        })
        .collect();
    for client in clients {
        client.join().map_err(|_| Error::other("client"))??;
    }
    let started = Instant::now();
    let mut refused = TcpStream::connect(("127.0.0.1", missing))?;
    refused.set_read_timeout(Some(Duration::from_secs(30)))?;
    assert_eq!(refused.read(&mut [0; 1]).unwrap_or(0), 0);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "an unknown service is refused at once"
    );

    // Commands reach the running process instead of failing on its lock.
    wait("laptop online", || {
        Ok(owner
            .ok(&["status"])?
            .lines()
            .any(|l| l.starts_with("laptop") && l.contains("online")))
    })?;
    laptop.refused(&["send", &owner_name, "Cargo.lock.missing"], "No such file")?;
    let empty_dir = path("empty_dir");
    std::fs::create_dir(&empty_dir)?;
    laptop.refused(
        &["send", &owner_name, &empty_dir.to_string_lossy()],
        "contains no files",
    )?;
    laptop.refused(&["rename", &owner_name, "x"], "Only the device that owns")?;
    owner.refused(
        &["send", "laptop", &source.to_string_lossy()],
        "not receiving files",
    )?;
    owner.ok(&["rename", "phone", "tablet"])?;
    owner.refused(&["remove", "tablet"], "Nothing changed")?;
    owner.ok(&["remove", "tablet", "--yes"])?;
    assert!(!owner.ok(&["status"])?.contains("tablet"));
    let doctor_out = owner.ok(&["doctor"])?;
    assert!(
        doctor_out.contains("leynet up is running")
            && doctor_out.contains("The list of devices is available"),
        "{doctor_out}"
    );
    drop(member);
    Ok(())
}

#[test]
fn lan_defaults_qr_deep_link_and_leave() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, guest) = (Device(path("owner")), Device(path("guest")));

    // Bare IP defaults to port 48774, and --lan without argument auto-detects.
    let bare = Device(path("bare"));
    let out = bare.ok(&["create", "--lan", "127.0.0.1"])?;
    assert!(out.contains("127.0.0.1:48774"), "{out}");
    let auto = Device(path("auto"));
    let auto_res = auto.run(&["create", "--lan"])?;
    if auto_res.status.success() {
        let text = String::from_utf8_lossy(&auto_res.stdout);
        assert!(text.contains(":48774"), "{text}");
    }

    // Pairing works via --qr --link and `leynet join` consuming leynet://pair/.
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    let mut invite = owner
        .command(&["invite", "--name", "phone", "--qr", "--link", "--yes"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut link = String::new();
    BufReader::new(invite.stdout.take().ok_or(Error::other("stdout"))?).read_line(&mut link)?;
    assert!(link.trim().starts_with("leynet://pair/"), "{link}");
    let mut join_cmd = guest.command(&["join"]).stdin(Stdio::piped()).spawn()?;
    join_cmd
        .stdin
        .take()
        .ok_or(Error::other("stdin"))?
        .write_all(link.as_bytes())?;
    let invite_out = invite.wait_with_output()?;
    let qr_err = String::from_utf8_lossy(&invite_out.stderr);
    assert!(
        invite_out.status.success() && join_cmd.wait()?.success(),
        "{qr_err}"
    );
    assert!(
        qr_err.chars().any(|c| matches!(c, '▀' | '▄' | '█')),
        "{qr_err}"
    );

    // `leave` refuses while running, requires confirmation, and preserves unrelated files.
    let keep = guest.0.join("notes.txt");
    std::fs::write(&keep, b"keep me")?;
    let running = guest.up(&[])?;
    guest.refused(&["leave", "--yes"], "Stop leynet up")?;
    drop(running);
    guest.refused(&["leave"], "Nothing changed")?;
    guest.ok(&["leave", "--yes"])?;
    guest.refused(&["status"], "no network yet")?;
    assert_eq!(std::fs::read(&keep)?, b"keep me");
    Ok(())
}

/// Kill both ends in the middle of a file. The list survives, the transfer
/// continues where it stopped and the file arrives once.
#[test]
fn an_interrupted_file_continues_after_both_ends_restart() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("a")), Device(path("b")));
    owner.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    join(&owner, &laptop, "laptop")?;
    assert!(laptop.ok(&["transfers"])?.contains("No unfinished"));
    let inbox = path("inbox");
    let arguments = ["--inbox".to_owned(), inbox.to_string_lossy().into_owned()];
    let arguments = arguments.each_ref().map(String::as_str);
    let source = path("disk.img");
    let data = save(&source, 400_000_000)?;
    let partial = || partial_bytes(&inbox);

    let receiver = owner.up(&arguments)?;
    let sending = laptop
        .command(&["send", "owner", &source.to_string_lossy()])
        .stderr(Stdio::null())
        .spawn()?;
    let sender = Running(sending);
    wait("part of the file", || Ok(partial()? > 20_000_000))?;
    drop(sender);
    drop(receiver);
    let had = partial()?;
    assert!(had < data.len() as u64, "interrupted in time");

    let list = laptop.ok(&["transfers"])?;
    assert!(
        list.contains("disk.img") && list.lines().count() == 2,
        "{list}"
    );
    let id = list
        .lines()
        .nth(1)
        .and_then(|l| l.split(' ').next())
        .unwrap_or_default();
    laptop.refused(&["cancel", "ffff"], "No single transfer")?;

    let status = laptop.ok(&["status", "--wait", "0"])?;
    assert!(status.contains("leynet resume") && !status.contains("will continue when"));
    let other = path("another");
    let changed = owner.up(&["--inbox", &other.to_string_lossy()])?;
    laptop.refused(&["resume", id], "inbox has changed")?;
    assert_eq!(partial()?, had);
    assert_eq!(std::fs::read_dir(&other)?.count(), 0);
    drop(changed);
    let _receiver = owner.up(&arguments)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let original = source.metadata()?.permissions();
        std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o000))?;
        // Privileged runners may still be able to open the file.
        if std::fs::File::open(&source)
            .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
        {
            let failed = laptop.run(&["resume", id])?;
            assert!(!failed.status.success());
            assert_eq!(partial()?, had);
            assert_eq!(send_job_count(&laptop)?, 1);
        }
        std::fs::set_permissions(&source, original)?;
    }
    let output = laptop.run(&["resume", id])?;
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && text.contains("continued at"),
        "{text}"
    );
    assert!(std::fs::read(inbox.join("disk.img"))? == data);
    assert_eq!(
        std::fs::read_dir(&inbox)?.count(),
        1,
        "one file and nothing partial"
    );
    assert!(laptop.ok(&["transfers"])?.contains("No unfinished"));

    // A changed file is never mixed with the old one, and can be dropped.
    save(&source, 1000)?;
    let refused = laptop
        .command(&["send", "owner", &source.to_string_lossy()])
        .output()?;
    assert!(refused.status.success(), "a new version is a new transfer");
    assert_eq!(std::fs::read(inbox.join("disk (2).img"))?.len(), 1000);

    // Abandon both sides independently. Neither operation removes a finished file.
    std::fs::write(&source, &data)?;
    let sending = Running(
        laptop
            .command(&["send", "owner", &source.to_string_lossy()])
            .stderr(Stdio::null())
            .spawn()?,
    );
    wait("another partial", || Ok(partial()? > 1_000_000))?;
    drop(sending);
    drop(_receiver);
    let first_id = |s: String| {
        s.lines()
            .nth(1)
            .and_then(|l| l.split_whitespace().next())
            .map(String::from)
            .ok_or(Error::other("no transfer"))
    };
    let outgoing = first_id(laptop.ok(&["transfers"])?)?;
    laptop.ok(&["cancel", &outgoing])?;
    let incoming = first_id(owner.ok(&["transfers"])?)?;
    assert!(incoming.starts_with("in-"));
    owner.ok(&["cancel", &incoming])?;
    assert!(owner.ok(&["transfers"])?.contains("No unfinished"));
    assert_eq!(partial()?, 0);
    assert_eq!(std::fs::read_dir(&inbox)?.count(), 2);
    Ok(())
}

#[test]
fn changed_source_withdraws_a_previous_offer_after_restart() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    owner.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    join(&owner, &laptop, "laptop")?;
    let inbox = path("inbox");
    let receiver_args = ["--inbox", &inbox.to_string_lossy()];
    let partial = || partial_bytes(&inbox);

    for (name, offline) in [("online.bin", false), ("offline.bin", true)] {
        let source = path(name);
        let bytes = 128 * 1024 * 1024;
        let fixed = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let file = std::fs::File::create(&source)?;
        file.set_len(bytes)?;
        file.set_modified(fixed)?;
        drop(file);
        let mut receiver = Some(owner.up(&receiver_args)?);
        let sender = Running(
            laptop
                .command(&["send", "owner", &source.to_string_lossy()])
                .stderr(Stdio::null())
                .spawn()?,
        );
        wait("at least 1 MiB of the original file", || {
            Ok(partial()? >= 1024 * 1024)
        })?;
        drop(sender);
        assert!(partial()? < bytes, "the original send was interrupted");
        assert_eq!(send_job_count(&laptop)?, 1, "the original job was durable");
        let list = laptop.ok(&["transfers"])?;
        let id = list
            .lines()
            .find(|line| line.ends_with(name))
            .and_then(|line| line.split_whitespace().next())
            .ok_or_else(|| Error::other(format!("missing queued {name}: {list}")))?;
        // Losing access to a mounted source is not evidence of replacement.
        // The same job and remote offset must survive a failed attempt.
        let saved = partial()?;
        let unavailable = path("unavailable");
        std::fs::rename(&source, &unavailable)?;
        let attempt = laptop.run(&["resume", id])?;
        std::fs::rename(&unavailable, &source)?;
        assert!(!attempt.status.success());
        assert_eq!(send_job_count(&laptop)?, 1);
        assert!(laptop.ok(&["transfers"])?.contains(id));
        assert_eq!(partial()?, saved);

        let mut file = std::fs::OpenOptions::new().write(true).open(&source)?;
        file.write_all(b"replacement")?;
        file.set_modified(fixed)?;
        assert_eq!(file.metadata()?.len(), bytes);
        assert_eq!(file.metadata()?.modified()?, fixed);
        drop(file);

        if offline {
            drop(receiver.take());
        }
        laptop.refused(&["resume", id], "has changed or is gone")?;
        assert_eq!(send_job_count(&laptop)?, 0, "released the bound job");

        if offline {
            assert!(partial()? >= 1024 * 1024, "receiver still offline");
            assert!(laptop.ok(&["transfers"])?.contains(name));
            laptop.ok(&["cancel", id])?;
            assert!(!laptop.ok(&["transfers"])?.contains(name));
            let _sender = laptop.up(&[])?;
            receiver = Some(owner.up(&receiver_args)?);
            wait("withdrawal retried after both clients restarted", || {
                // On Windows a delete-pending file may still be listed but
                // refuse new handles. Wait for removal, not just truncation.
                Ok(std::fs::read_dir(&inbox)?.next().transpose()?.is_none())
            })?;
        }
        assert_eq!(
            std::fs::read_dir(&inbox)?.count(),
            0,
            "removed the original partial"
        );
        assert_eq!(owner.ok(&["transfers"])?.trim(), "No unfinished transfers.");
        assert_eq!(
            laptop.ok(&["transfers"])?.trim(),
            "No unfinished transfers."
        );
        assert!(!inbox.join(name).exists());
        drop(receiver);
    }
    Ok(())
}

/// The command and the running `leynet up` share one list. Neither takes a file
/// from the other, and cancelling frees the space on both devices.
#[test]
fn a_running_client_shares_its_list_and_cancels_on_both_sides() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("a")), Device(path("b")));
    let lan = format!("127.0.0.1:{}", port()?);
    owner.refused(
        &["create", "--lan", &lan, "--backup-relay", &lan],
        "another host name",
    )?;
    owner.ok(&["create", "--lan", &lan, "--backup-relay", "backup.invalid"])?;
    assert!(owner.ok(&["relay"])?.contains("backup.invalid"));
    owner.refused(&["relay", &lan], "another host name")?;
    assert!(owner.ok(&["relay"])?.contains("backup.invalid"));
    owner.ok(&["relay", "--none"])?;
    assert!(owner.ok(&["relay"])?.contains("no backup"));
    join(&owner, &laptop, "laptop")?;
    // A member knows the meeting point only from its network, which a running
    // client can hold. A wrong relay would keep it from starting again.
    let relays = |laptop: &Device| -> Result<()> {
        for change in [
            &["relay", &lan][..],
            &["config", "set", "--backup-relay", &lan],
        ] {
            laptop.refused(change, "another host name")?;
        }
        laptop.ok(&["relay", "backup.invalid"])?;
        assert!(laptop.ok(&["relay"])?.contains("backup.invalid"));
        laptop.ok(&["relay", "--none"]).map(drop)
    };
    relays(&laptop)?;
    let inbox = path("inbox");
    let _receiver = owner.up(&["--inbox", &inbox.to_string_lossy()])?;

    // Long enough for the running client to look at the list in between.
    let names = ["one", "two", "three"];
    let mut arguments = vec!["send".to_owned(), "owner".to_owned()];
    for name in names {
        save(&path(name), 45_000_000)?;
        arguments.push(path(name).to_string_lossy().into_owned());
    }
    let arguments: Vec<_> = arguments.iter().map(String::as_str).collect();
    let running = laptop.up(&[])?;
    relays(&laptop)?;
    laptop.ok(&arguments)?;
    for name in names {
        assert!(std::fs::read(path(name))? == std::fs::read(inbox.join(name))?);
    }
    assert_eq!(std::fs::read_dir(&inbox)?.count(), 3);
    drop(running);

    let large = path("large");
    save(&large, 400_000_000)?;
    let sending = laptop
        .command(&["send", "owner", &large.to_string_lossy()])
        .stderr(Stdio::null())
        .spawn()?;
    let sending = Running(sending);
    let partial = || partial_bytes(&inbox);
    wait("part of the file", || Ok(partial()? > 1_000_000))?;
    drop(sending);
    let list = laptop.ok(&["transfers"])?;
    let id = list.lines().nth(1).and_then(|l| l.split(' ').next());
    let output = laptop.run(&["cancel", id.unwrap_or_default()])?;
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{text}");
    assert!(!text.contains("could not be told"), "{text}");
    assert_eq!(std::fs::read_dir(&inbox)?.count(), 3, "the part is gone");
    assert!(owner.ok(&["transfers"])?.contains("No unfinished"));
    Ok(())
}

#[test]
fn resume_delivers_to_a_second_device_while_the_first_is_offline() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |n: &str| root.path().join(n);
    let (owner, a, b) = (Device(path("owner")), Device(path("a")), Device(path("b")));
    owner.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    join(&owner, &a, "first")?;
    join(&owner, &b, "second")?;
    let source = path("example");
    let bytes = save(&source, 16385)?;
    let ids = owner.ok(&["status", "--json", "--wait", "0"])?;
    let snapshot: serde_json::Value = serde_json::from_str(&ids)?;
    let peers = snapshot["peers"]
        .as_array()
        .ok_or(Error::other("missing devices"))?;
    let mut names = peers
        .iter()
        .map(|p| {
            (
                p["id"].as_str().unwrap_or_default(),
                p["name"].as_str().unwrap_or_default(),
            )
        })
        .collect::<Vec<_>>();
    names.sort();
    assert_eq!(names.len(), 2);
    let device = |name| if name == "first" { &a } else { &b };
    // Both refuse at the application layer, leaving durable offers.
    for &(_, name) in &names {
        let _running = device(name).up(&[])?;
        owner.refused(
            &["send", name, &source.to_string_lossy()],
            "not receiving files",
        )?;
    }
    let inbox = path("inbox");
    let _fast = device(names[1].1).up(&["--inbox", &inbox.to_string_lossy()])?;
    let mut resume = Running(owner.command(&["resume"]).stderr(Stdio::null()).spawn()?);
    wait("second recipient", || {
        if resume.0.try_wait()?.is_some() {
            return Err(Error::other("batch ended before independent delivery"));
        }
        Ok(inbox.join("example").is_file())
    })?;
    assert_eq!(std::fs::read(inbox.join("example"))?, bytes);
    Ok(())
}

fn optional_shell_missing(program: &str, error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::NotFound
        && (program == "fish" || std::env::var_os("LEYNET_REQUIRE_WINDOWS_SHELLS").is_none())
}

#[test]
fn bash_completions_respect_directory_hints() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let device = Device(directory.path().join("leynet-home"));
    std::fs::create_dir(directory.path().join("path-work space"))?;
    std::fs::write(directory.path().join("path-file"), b"")?;
    std::fs::write(directory.path().join("file-only space"), b"")?;
    let mut script = device.ok(&["completions", "bash"])?;
    script.push_str(
        r#"
set -e

check_paths() {
    local expected="$1" current="$2" previous="$3"
    shift 3
    COMP_WORDS=("$@")
    COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
    _leynet leynet "$current" "$previous"
    if [[ -n "$expected" ]]; then
        if [[ ${#COMPREPLY[@]} -eq 1 && "${COMPREPLY[0]}" == "$expected" ]]; then
            return
        fi
    elif [[ ${#COMPREPLY[@]} -eq 0 ]]; then
        return
    fi
    printf '%s\n' "Completion for [$*]: expected [$expected], got [${COMPREPLY[*]}]" >&2
    return 1
}

check_paths 'path-work space/' path- --home leynet --home path-
check_paths 'path-work space/' path- leynet leynet --home=path-
check_paths 'path-work space/' path- = leynet --home = path-
check_paths 'path-work space/' path- --inbox leynet up --inbox path-
check_paths 'path-work space/' path- --inbox leynet service print --inbox path-
check_paths '' file-only --home leynet --home file-only
check_paths '' file-only --inbox leynet up --inbox file-only
check_paths 'file-only space' file-only owner leynet send owner file-only
check_paths 'file-only space' file-only --meeting-pass leynet config set --meeting-pass file-only
COMP_WORDS=(leynet up --inbox=path-)
COMP_CWORD=2
_leynet_readline leynet --inbox=path- up
[[ "${COMPREPLY[0]}" == '--inbox=path-work\ space/' ]]
COMP_WORDS=(leynet config set --port-map=tr)
COMP_CWORD=3
_leynet_readline leynet --port-map=tr set
[[ "${COMPREPLY[0]}" == '--port-map=true ' ]]
registration=$(complete -p leynet)
if [[ "$registration" == *" -o default "* || "$registration" == *" -o bashdefault "* ]]; then
    printf '%s\n' "Readline fallback is still enabled: $registration" >&2
    exit 1
fi
"#,
    );
    let path = directory.path().join("completions.sh");
    std::fs::write(&path, script)?;
    let output = match Command::new("bash")
        .args(["--noprofile", "--norc"])
        .arg(path)
        .current_dir(directory.path())
        .output()
    {
        Err(error) if optional_shell_missing("bash", &error) => {
            eprintln!("Skipping live Bash directory completion checks (bash is unavailable)");
            return Ok(());
        }
        result => result?,
    };
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
fn shell_completions_keep_command_context() -> Result<()> {
    use std::fmt::Write as _;

    let cases = [
        ("leynet invite --t", "--ttl", ""),
        ("leynet --home create invite --t", "--ttl", ""),
        ("leynet --home 'dir with spaces' invite --t", "--ttl", ""),
        ("leynet --home=create invite --t", "--ttl", ""),
        ("leynet --profile create invite --t", "--ttl", ""),
        ("leynet config set --po", "--port-map", ""),
        ("leynet config --profile show set --po", "--port-map", ""),
        ("leynet config --profile=set show --j", "--json", ""),
        ("leynet config --profile set show --po", "", "--port-map"),
        (
            "leynet --profile service config --home set show --j",
            "--json",
            "",
        ),
    ];
    let directory = tempfile::tempdir()?;
    let device = Device(directory.path().join("leynet-home"));
    for (shell, program, args, suffix) in [
        ("bash", "bash", &["--noprofile", "--norc"][..], "sh"),
        ("fish", "fish", &["--no-config"][..], "fish"),
        (
            "powershell",
            "pwsh",
            &["-NoProfile", "-NonInteractive", "-File"][..],
            "ps1",
        ),
    ] {
        let mut script = device.ok(&["completions", shell])?;
        for (line, _, _) in cases {
            match shell {
                "bash" => writeln!(
                    script,
                    r#"COMP_WORDS=({line})
COMP_CWORD=$((${{#COMP_WORDS[@]}} - 1))
_leynet leynet "${{COMP_WORDS[COMP_CWORD]}}" "${{COMP_WORDS[COMP_CWORD-1]}}"
printf '%s\n' "${{COMPREPLY[*]}}""#,
                ),
                "fish" => writeln!(
                    script,
                    r#"echo (complete -C "{line}" | string replace -r '\t.*' '')"#,
                ),
                _ => writeln!(
                    script,
                    r#"$line = "{line}"
(TabExpansion2 $line $line.Length).CompletionMatches.CompletionText -join ' '"#,
                ),
            }
            .map_err(Error::other)?;
        }
        let path = directory.path().join(format!("completions.{suffix}"));
        std::fs::write(&path, script)?;
        let output = match Command::new(program).args(args).arg(path).output() {
            Err(error) if optional_shell_missing(program, &error) => {
                eprintln!("Skipping live {shell} completion checks ({program} is unavailable)");
                continue;
            }
            result => result?,
        };
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && errors.is_empty(),
            "{shell}: {errors}"
        );
        let results = String::from_utf8_lossy(&output.stdout);
        assert_eq!(results.lines().count(), cases.len(), "{shell}: {results:?}");
        for ((line, expected, forbidden), result) in cases.into_iter().zip(results.lines()) {
            let mut candidates = result.split_whitespace();
            assert!(
                expected.is_empty() || candidates.any(|candidate| candidate == expected),
                "{shell} {line:?}: {result:?} missing {expected:?}"
            );
            assert!(
                !result
                    .split_whitespace()
                    .any(|candidate| candidate == forbidden),
                "{shell} {line:?}: unexpected {forbidden:?} in {result:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn folders_profiles_protected_keys_and_service() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |n: &str| root.path().join(n);
    let pass = "correct-horse-battery-staple";

    // 1. Multi-profile isolation & encrypted key creation (--protect).
    let base = Device(path("base"));
    let lan_default = format!("127.0.0.1:{}", port()?);
    let lan_work = format!("127.0.0.1:{}", port()?);
    base.refused(&["--profile", "bad.name", "status"], "profile name")?;
    base.refused(&["--profile", "default", "status"], "profile name")?;

    base.ok(&["create", "--lan", &lan_default])?;
    let out = base
        .command(&[
            "--profile",
            "work",
            "create",
            "--lan",
            &lan_work,
            "--protect",
        ])
        .env("LEYNET_KEY_PASSPHRASE", pass)
        .stdin(Stdio::null())
        .output()?;
    assert!(
        out.status.success(),
        "protected create: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let work_dir = base.0.join("profiles").join("work");
    assert!(work_dir.join("identity.enc").is_file());
    assert!(!work_dir.join("identity.key").exists());
    assert!(
        base.ok(&["--profile", "work", "key", "status"])?
            .contains("wrapped")
    );

    // Wrong passphrase fails closed; right passphrase reports wrapped protection.
    let bad = base
        .command(&["--profile", "work", "status", "--json", "--wait", "0"])
        .env("LEYNET_KEY_PASSPHRASE", "wrong-passphrase")
        .stdin(Stdio::null())
        .output()?;
    assert!(!bad.status.success());
    let work_status = base
        .command(&["--profile", "work", "status", "--json", "--wait", "0"])
        .env("LEYNET_KEY_PASSPHRASE", pass)
        .stdin(Stdio::null())
        .output()?;
    assert!(
        work_status.status.success(),
        "{}",
        String::from_utf8_lossy(&work_status.stderr)
    );
    let work_json: serde_json::Value = serde_json::from_slice(&work_status.stdout)?;
    assert_eq!(work_json["health"]["key_protection"], "wrapped");

    // Migrate default plaintext key to encrypted key and preserve device ID.
    let before_json: serde_json::Value =
        serde_json::from_str(&base.ok(&["status", "--json", "--wait", "0"])?)?;
    assert_eq!(before_json["health"]["key_protection"], "software");
    let before_id = before_json["id"].as_str().unwrap_or_default().to_owned();
    let protect_out = base
        .command(&["key", "protect"])
        .env("LEYNET_KEY_PASSPHRASE", pass)
        .stdin(Stdio::null())
        .output()?;
    assert!(
        protect_out.status.success(),
        "{}",
        String::from_utf8_lossy(&protect_out.stderr)
    );
    assert!(base.0.join("identity.enc").is_file());
    assert!(!base.0.join("identity.key").exists());
    let after_out = base
        .command(&["status", "--json", "--wait", "0"])
        .env("LEYNET_KEY_PASSPHRASE", pass)
        .stdin(Stdio::null())
        .output()?;
    assert!(after_out.status.success());
    let after_json: serde_json::Value = serde_json::from_slice(&after_out.stdout)?;
    assert_eq!(after_json["id"], before_id);
    assert_eq!(after_json["health"]["key_protection"], "wrapped");

    // Rotate encrypted key passphrase and verify old passphrase is rejected while ID is preserved.
    let new_pass = "rotated-horse-battery-staple";
    let rotate_out = base
        .command(&["key", "rotate"])
        .env("LEYNET_KEY_PASSPHRASE", pass)
        .env("LEYNET_NEW_KEY_PASSPHRASE", new_pass)
        .stdin(Stdio::null())
        .output()?;
    assert!(
        rotate_out.status.success(),
        "{}",
        String::from_utf8_lossy(&rotate_out.stderr)
    );
    let old_rejected = base
        .command(&["status", "--json", "--wait", "0"])
        .env("LEYNET_KEY_PASSPHRASE", pass)
        .stdin(Stdio::null())
        .output()?;
    assert!(!old_rejected.status.success());
    let rotated_status = base
        .command(&["status", "--json", "--wait", "0"])
        .env("LEYNET_KEY_PASSPHRASE", new_pass)
        .stdin(Stdio::null())
        .output()?;
    assert!(rotated_status.status.success());
    let rotated_json: serde_json::Value = serde_json::from_slice(&rotated_status.stdout)?;
    assert_eq!(rotated_json["id"], before_id);
    assert_eq!(rotated_json["health"]["key_protection"], "wrapped");

    // `leynet profiles --json` lists both default and named profiles.
    let prof_json: serde_json::Value = serde_json::from_str(&base.ok(&["profiles", "--json"])?)?;
    let rows = prof_json
        .as_array()
        .ok_or(Error::other("profiles json array"))?;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["profile"], "default");
    assert_eq!(rows[0]["key_protection"], "wrapped");
    assert_eq!(rows[1]["profile"], "work");
    assert_eq!(rows[1]["key_protection"], "wrapped");

    // 2. Recursive folder transfer, without what cannot be sent.
    let (owner, laptop) = (Device(path("f_owner")), Device(path("f_laptop")));
    owner.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    join(&owner, &laptop, "laptop")?;
    let inbox = path("f_inbox");
    let _up = owner.up(&["--inbox", &inbox.to_string_lossy()])?;

    let trip = path("trip");
    std::fs::create_dir_all(trip.join("day1"))?;
    std::fs::create_dir_all(trip.join("day2").join("deep"))?;
    let notes = save(&trip.join("notes.txt"), 1024)?;
    let img = save(&trip.join("day1").join("img.bin"), 70_000)?;
    let deep = save(&trip.join("day2").join("deep").join("log.txt"), 4096)?;

    laptop.ok(&["send", "owner", &trip.to_string_lossy()])?;
    assert_eq!(std::fs::read(inbox.join("trip").join("notes.txt"))?, notes);
    assert_eq!(
        std::fs::read(inbox.join("trip").join("day1").join("img.bin"))?,
        img
    );
    assert_eq!(
        std::fs::read(inbox.join("trip").join("day2").join("deep").join("log.txt"))?,
        deep
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let mixed = path("mixed");
        std::fs::create_dir_all(mixed.join("empty"))?;
        for name in ["escape.txt", "escape2.txt"] {
            symlink(trip.join("notes.txt"), mixed.join(name))?;
        }
        let folder = mixed.to_string_lossy();
        laptop.refused(&["send", "owner", &folder], "contains no files")?;
        // One that is small enough to travel with others, and one that is not.
        let day = std::time::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        for (name, size, mode) in [
            ("run.sh", 100, 0o755),
            ("tool", 200_000, 0o755),
            ("a", 9, 0o644),
        ] {
            save(&mixed.join(name), size)?;
            let file = std::fs::File::open(mixed.join(name))?;
            file.set_permissions(std::fs::Permissions::from_mode(mode))?;
            file.set_modified(day)?;
        }
        std::fs::write(mixed.join("what: a title"), "x")?;
        let output = laptop.run(&["send", "owner", &folder])?;
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{said}");
        for reason in [
            "escape.txt and 1 more (a symlink)",
            "what: a title (the name does not work on every system)",
            "empty (the folder has no files that can be sent)",
        ] {
            assert!(said.contains(reason), "{reason}: {said}");
        }
        let arrived = inbox.join("mixed");
        for (name, mode) in [("run.sh", 0o700), ("tool", 0o700), ("a", 0o600)] {
            assert_eq!(
                std::fs::read(arrived.join(name))?,
                std::fs::read(mixed.join(name))?
            );
            // It gets these right after the sender knows that it has arrived.
            wait("its time and rights", || {
                let meta = arrived.join(name).metadata()?;
                let found = meta.permissions().mode() & 0o777;
                Ok((meta.modified()?, found) == (day, mode))
            })?;
        }
        assert_eq!(std::fs::read_dir(&arrived)?.count(), 3);
    }

    // 3. Service definition printing.
    let plist = base.ok(&[
        "--profile",
        "work",
        "service",
        "print",
        "--target",
        "launchd",
        "--inbox",
        &inbox.to_string_lossy(),
        "--share",
        "ssh=127.0.0.1:22",
    ])?;
    assert!(
        plist.contains("dev.bareword.leynet.client.work") && plist.contains("ssh=127.0.0.1:22")
    );
    let unit = base.ok(&[
        "--profile",
        "work",
        "service",
        "print",
        "--target",
        "systemd",
    ])?;
    assert!(unit.contains("[Service]") && unit.contains("NoNewPrivileges=yes"));
    let win = base.ok(&[
        "--profile",
        "work",
        "service",
        "print",
        "--target",
        "windows",
    ])?;
    assert!(win.contains("Register-ScheduledTask") && win.contains("LeyNet-work"));

    // 4. `leynet config show/set` and upgraded `leynet doctor --json`.
    let cfg_before: serde_json::Value =
        serde_json::from_str(&base.ok(&["config", "show", "--json"])?)?;
    assert_eq!(cfg_before["port_mapping"], false);
    assert_eq!(cfg_before["offline_hours"], 24);
    assert_eq!(cfg_before["key_protection"], "wrapped");

    base.refused(&["config", "set"], "Specify at least one setting")?;
    base.refused(
        &["config", "set", "--stun", "not-a-host-port"],
        "Invalid STUN",
    )?;
    base.ok(&[
        "config",
        "set",
        "--port-map",
        "true",
        "--offline-hours",
        "48",
        "--no-stun",
    ])?;
    let cfg_after: serde_json::Value =
        serde_json::from_str(&base.ok(&["config", "show", "--json"])?)?;
    assert_eq!(cfg_after["port_mapping"], true);
    assert_eq!(cfg_after["offline_hours"], 48);
    assert_eq!(cfg_after["stun"], "");
    assert!(base.ok(&["config", "show"])?.contains("port_mapping:   on"));

    let doc_out = base
        .command(&["doctor", "--json"])
        .env("LEYNET_KEY_PASSPHRASE", new_pass)
        .stdin(Stdio::null())
        .output()?;
    assert!(
        doc_out.status.success(),
        "doctor --json failed: {}",
        String::from_utf8_lossy(&doc_out.stderr)
    );
    let doc_json: serde_json::Value = serde_json::from_slice(&doc_out.stdout)?;
    assert_eq!(doc_json["ok"], true);
    let check_names: Vec<&str> = doc_json["checks"]
        .as_array()
        .map(|arr| arr.iter().filter_map(|c| c["name"].as_str()).collect())
        .unwrap_or_default();
    assert!(check_names.contains(&"identity"), "{check_names:?}");
    assert!(check_names.contains(&"port_mapping"), "{check_names:?}");
    assert!(check_names.contains(&"grants"), "{check_names:?}");

    Ok(())
}

/// A folder as people have them: many files, and those that the Finder leaves.
#[test]
fn a_large_folder_arrives_without_its_hidden_files() -> Result<()> {
    const MANY: usize = 300;
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("a")), Device(path("b")));
    owner.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    join(&owner, &laptop, "laptop")?;
    let (photos, inbox) = (path("photos"), path("inbox"));
    std::fs::create_dir_all(photos.join("day1"))?;
    for n in 0..MANY {
        let folder = if n % 2 == 0 { "" } else { "day1/" };
        std::fs::write(
            photos.join(format!("{folder}{n}.jpg")),
            format!("photo {n}"),
        )?;
    }
    for name in [".DS_Store", "day1/.DS_Store"] {
        std::fs::write(photos.join(name), "x")?;
    }
    let folder = photos.to_string_lossy();
    let send = ["send", "owner", &folder];

    // The other device takes no files yet. That is said once, not for each.
    let deaf = owner.up(&[])?;
    let output = laptop.run(&send)?;
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && said.lines().count() < 10,
        "{said}"
    );
    assert!(
        said.contains(&format!("{} more files wait for", MANY - 1)),
        "{said}"
    );
    assert!(
        said.contains(".DS_Store and 1 more (hidden files"),
        "{said}"
    );
    let waiting = || Ok::<_, Error>(laptop.ok(&["transfers"])?.lines().count());
    assert_eq!(waiting()?, MANY + 1);
    // Some of them are not wanted any more.
    laptop.ok(&["cancel", "photos/day1"])?;
    assert_eq!(waiting()?, MANY / 2 + 1);
    drop(deaf);

    // Now it does, and a running client sends the rest.
    let _owner = owner.up(&["--inbox", &inbox.to_string_lossy()])?;
    let _laptop = laptop.up(&[])?;
    laptop.ok(&send)?;
    assert_eq!(waiting()?, 1);
    let mut arrived = 0;
    for folder in [inbox.join("photos"), inbox.join("photos/day1")] {
        for entry in std::fs::read_dir(folder)? {
            let entry = entry?;
            let (name, file) = (entry.file_name(), entry.path());
            let name = name.to_string_lossy();
            if let Some(n) = name.strip_suffix(".jpg") {
                assert_eq!(std::fs::read_to_string(file)?, format!("photo {n}"));
                arrived += 1;
            } else {
                assert_eq!(name, "day1");
            }
        }
    }
    assert_eq!(arrived, MANY);
    Ok(())
}

/// Small files travel together. However the devices stop, each of them arrives once,
/// also if several commands send it.
#[test]
fn many_small_files_arrive_once_whatever_stops_in_between() -> Result<()> {
    const MANY: usize = 3000;
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("a")), Device(path("b")));
    owner.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    join(&owner, &laptop, "laptop")?;
    let (notes, inbox) = (path("notes"), path("inbox"));
    for n in 0..MANY {
        let folder = notes.join(format!("{}", n % 7));
        std::fs::create_dir_all(&folder)?;
        std::fs::write(folder.join(format!("{n}.txt")), format!("note {n}"))?;
    }
    // One in between that takes the other way.
    let large = save(&notes.join("3/large"), 100_000)?;
    let arrived = || -> Result<usize> {
        let mut count = 0;
        for n in 0..7 {
            if let Ok(all) = std::fs::read_dir(inbox.join(format!("notes/{n}"))) {
                let names = all.flatten().map(|entry| entry.file_name());
                count += names
                    .filter(|name| !name.as_encoded_bytes().starts_with(b"."))
                    .count();
            }
        }
        Ok(count)
    };
    let (folder, inbox_name) = (notes.to_string_lossy(), inbox.to_string_lossy());
    let run = |args: &[&str]| {
        let mut command = laptop.command(args);
        command.stderr(Stdio::null()).spawn().map(Running)
    };
    let receive = || owner.up(&["--inbox", &inbox_name]);
    let mut had = 0;
    // First the receiver goes away in the middle, then the sender.
    for round in 0..4 {
        let receiver = receive()?;
        // Whoever sends a folder again after all of it has arrived gets copies.
        let sender = match round {
            0 => run(&["send", "owner", &folder])?,
            _ => run(&["resume"])?,
        };
        // This takes hardly any time, and is over soon.
        let end = Instant::now() + Duration::from_secs(60);
        while arrived()? <= had && had <= MANY {
            assert!(Instant::now() < end, "nothing arrives after {had} files");
        }
        match round % 2 {
            0 => drop(receiver),
            _ => drop(sender),
        }
        had = arrived()?;
    }
    let _receiver = receive()?;
    let _sender = laptop.up(&[])?;
    let mut commands = [run(&["resume"])?, run(&["resume"])?];
    for command in &mut commands {
        assert!(command.0.wait()?.success());
    }
    assert!(laptop.ok(&["transfers"])?.contains("No unfinished"));
    assert_eq!(arrived()?, MANY + 1);
    for n in 0..MANY {
        let file = inbox.join(format!("notes/{}/{n}.txt", n % 7));
        assert_eq!(std::fs::read_to_string(file)?, format!("note {n}"));
    }
    assert_eq!(std::fs::read(inbox.join("notes/3/large"))?, large);
    Ok(())
}

/// The disk refuses a file in the middle, for whatever reason. The sender hears why,
/// and nothing of the file stays there.
#[cfg(unix)]
#[test]
fn a_file_that_the_disk_refuses_is_explained_and_removed() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("a")), Device(path("b")));
    owner.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    join(&owner, &laptop, "laptop")?;
    let inbox = path("inbox");
    // No file of this program may be larger than 2 MiB. It only finds out when it
    // writes one.
    let script = "trap '' XFSZ; ulimit -f 4096; exec \"$0\" \"$@\"";
    let mut shell = Command::new("sh");
    shell.env("LEYNET_HOME", &owner.0);
    shell.args(["-c", script, env!("CARGO_BIN_EXE_leynet"), "up", "--inbox"]);
    let _owner = Device::started(shell.arg(&inbox))?;
    let (film, clip) = (path("film"), path("clip"));
    save(&film, 8 << 20)?;
    let data = save(&clip, 1 << 20)?;
    let _laptop = laptop.up(&[])?;
    let send = |file: &Path| ["send", "owner", &file.to_string_lossy()].map(str::to_owned);
    let refused = send(&film);
    laptop.refused(
        &refused.each_ref().map(String::as_str),
        "disk has no room for it",
    )?;
    assert_eq!(std::fs::read_dir(&inbox)?.count(), 0);
    // Smaller files still arrive.
    laptop.ok(&send(&clip).each_ref().map(String::as_str))?;
    assert_eq!(std::fs::read(inbox.join("clip"))?, data);
    assert_eq!(std::fs::read_dir(&inbox)?.count(), 1);
    assert!(
        laptop.ok(&["transfers"])?.contains("film"),
        "it stays on the list"
    );
    Ok(())
}

/// A small disk, for as long as this exists.
#[cfg(target_os = "macos")]
struct Disk(PathBuf);
#[cfg(target_os = "macos")]
impl Disk {
    fn new(place: PathBuf, megabytes: usize) -> Result<Self> {
        let image = place.with_extension("dmg");
        let size = format!("{megabytes}m");
        let run = |args: &[&std::ffi::OsStr]| -> Result<()> {
            let mut said = Vec::new();
            // Now and then the system says that something is busy.
            for _ in 0..10 {
                let output = Command::new("hdiutil").args(args).output()?;
                if output.status.success() {
                    return Ok(());
                }
                said = output.stderr;
                std::thread::sleep(Duration::from_secs(1));
            }
            Err(Error::other(String::from_utf8_lossy(&said)))
        };
        let create = [
            "create",
            "-size",
            &size,
            "-fs",
            "HFS+",
            "-volname",
            "leynet-test",
        ];
        let mut create: Vec<_> = create.iter().map(std::ffi::OsStr::new).collect();
        create.push(image.as_os_str());
        run(&create)?;
        let disk = Self(place);
        let attach = ["attach", "-nobrowse", "-mountpoint"].map(std::ffi::OsStr::new);
        run(&[&attach[..], &[disk.0.as_os_str(), image.as_os_str()]].concat())?;
        Ok(disk)
    }
}
#[cfg(target_os = "macos")]
impl Drop for Disk {
    fn drop(&mut self) {
        let mut detach = Command::new("hdiutil");
        let _ = detach.args(["detach", "-force"]).arg(&self.0).output();
    }
}

/// Before, it filled the disk again and again, and the sender blamed the network.
#[cfg(target_os = "macos")]
#[test]
fn a_disk_without_room_takes_no_part_of_a_file() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("a")), Device(path("b")));
    owner.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    join(&owner, &laptop, "laptop")?;
    let disk = Disk::new(path("disk"), 30)?;
    let (inbox, notes) = (disk.0.join("in"), disk.0.join("notes"));
    let (sync, ours) = (format!("notes={}", notes.display()), path("notes"));
    let _owner = owner.up(&["--inbox", &inbox.to_string_lossy(), "--sync", &sync])?;
    let _laptop = laptop.up(&["--sync", &format!("notes={}", ours.display())])?;
    let film = path("film");
    let data = save(&film, 40_000_000)?;
    let send = ["send", "owner", &film.to_string_lossy()].map(str::to_owned);
    let send = send.each_ref().map(String::as_str);
    laptop.refused(&send, "disk has no room for it")?;
    assert_eq!(std::fs::read_dir(&inbox)?.count(), 0);
    // Other files find room there, also while this one waits.
    let small = path("small");
    std::fs::write(&small, "ten bytes!")?;
    laptop.ok(&["send", "owner", &small.to_string_lossy()])?;
    std::fs::write(ours.join("note"), "ten bytes!")?;
    wait("the note", || Ok(notes.join("note").is_file()))?;
    assert!(laptop.ok(&["transfers"])?.contains("film"));
    assert_eq!(std::fs::read_dir(&inbox)?.count(), 1);

    // On a disk with more room it arrives.
    drop(_owner);
    let other = path("in");
    let _owner = owner.up(&["--inbox", &other.to_string_lossy()])?;
    laptop.ok(&["resume"])?;
    assert_eq!(std::fs::read(other.join("film"))?, data);
    Ok(())
}

/// Installing a service again applies its new options, and what it starts is
/// still there after an upgrade. The tools of the system are replaced here, so
/// that nothing is really installed.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_service_gets_new_options_and_survives_an_upgrade() -> Result<()> {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let device = Device(path("device"));
    device.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;

    let (tools, log) = (path("tools"), path("log"));
    std::fs::create_dir(&tools)?;
    for (tool, action) in [
        ("systemctl", format!("echo \"$*\" >> '{}'", log.display())),
        ("launchctl", format!("echo \"$*\" >> '{}'", log.display())),
        ("id", "echo 501".into()),
    ] {
        let tool = tools.join(tool);
        std::fs::write(&tool, format!("#!/bin/sh\n{action}\n"))?;
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755))?;
    }
    // Homebrew keeps each version in its own folder and links to the current one.
    let (bin, version) = (path("brew/bin"), path("brew/Cellar/leynet/0.1.0/bin"));
    std::fs::create_dir_all(&bin)?;
    std::fs::create_dir_all(&version)?;
    symlink(env!("CARGO_BIN_EXE_leynet"), version.join("leynet"))?;
    symlink("../Cellar/leynet/0.1.0/bin/leynet", bin.join("leynet"))?;

    let home = path("home");
    let install = |share: &str| -> Result<String> {
        let output = Command::new(version.join("leynet"))
            .env("LEYNET_HOME", &device.0)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", home.join(".config"))
            // Only these, so that it cannot find the real ones.
            .env(
                "PATH",
                std::env::join_paths([&tools, &bin]).map_err(Error::other)?,
            )
            .args(["service", "install", "--share", share])
            .output()?;
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{text}");
        std::fs::read_to_string(home.join(if cfg!(target_os = "macos") {
            "Library/LaunchAgents/dev.bareword.leynet.client.plist"
        } else {
            ".config/systemd/user/leynet.service"
        }))
    };
    assert!(install("web=127.0.0.1:80")?.contains("web=127.0.0.1:80"));
    std::fs::remove_file(&log)?;
    let definition = install("ssh=127.0.0.1:22")?;
    assert!(definition.contains("ssh=127.0.0.1:22") && !definition.contains("web="));
    let program = bin.join("leynet").to_string_lossy().into_owned();
    assert!(definition.contains(&program), "{definition}");
    assert!(!definition.contains("Cellar"), "{definition}");

    let steps = std::fs::read_to_string(&log)?;
    let steps: Vec<_> = steps.lines().collect();
    if cfg!(target_os = "macos") {
        assert!(steps[0].starts_with("bootout gui/501"), "{steps:?}");
        assert!(steps[1].starts_with("bootstrap gui/501"), "{steps:?}");
    } else {
        assert_eq!(steps.last(), Some(&"--user restart leynet.service"));
    }
    Ok(())
}

/// Damaging a cancellation record in `transfers.json` must fail closed without
/// resurrecting cancelled transfers or modifying the original journal.
#[test]
fn damaged_transfer_journal_fails_closed_and_never_resurrects_cancelled_files() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    owner.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    join(&owner, &laptop, "laptop")?;

    let keep = path("keep-file.txt");
    let drop1 = path("cancelled-one.txt");
    let drop2 = path("cancelled-two.txt");
    std::fs::write(&keep, b"keep-me")?;
    std::fs::write(&drop1, b"do-not-deliver-1")?;
    std::fs::write(&drop2, b"do-not-deliver-2")?;

    // Queue all three while owner is unreachable (no inbox running).
    let deaf = owner.up(&[])?;
    for file in [&keep, &drop1, &drop2] {
        let out = laptop.run(&["send", "owner", &file.to_string_lossy()])?;
        assert!(!out.status.success());
    }
    drop(deaf);

    // Cancel drop1 and drop2; confirm only keep remains pending.
    let list = laptop.ok(&["transfers"])?;
    for target in ["cancelled-one.txt", "cancelled-two.txt"] {
        let id = list
            .lines()
            .find(|line| line.contains(target))
            .and_then(|line| line.split_whitespace().next())
            .ok_or_else(|| Error::other(format!("missing {target} in {list}")))?;
        laptop.ok(&["cancel", id])?;
    }
    let after_cancel = laptop.ok(&["transfers"])?;
    assert!(after_cancel.contains("keep-file.txt"), "{after_cancel}");
    assert!(
        !after_cancel.contains("cancelled-one.txt"),
        "{after_cancel}"
    );
    assert!(
        !after_cancel.contains("cancelled-two.txt"),
        "{after_cancel}"
    );

    // Deliberately damage the first cancellation record while keeping its newline.
    let journal = laptop.0.join("transfers.json");
    let intact = std::fs::read(&journal)?;
    let mut lines: Vec<Vec<u8>> = intact
        .split_inclusive(|b| *b == b'\n')
        .map(<[u8]>::to_vec)
        .collect();
    let cancel_idx = lines
        .iter()
        .position(|line| line.starts_with(b"{\"sent\":"))
        .ok_or_else(|| Error::other("missing sent record"))?;
    lines[cancel_idx] = b"{\"sent\":\"damaged\n".to_vec();
    let damaged: Vec<u8> = lines.concat();
    std::fs::write(&journal, &damaged)?;

    // Two cold inspections must fail closed, redact private names, and leave journal untouched.
    for _ in 0..2 {
        let out = laptop.run(&["transfers"])?;
        assert!(!out.status.success());
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains(&format!("line {}", cancel_idx + 1)),
            "expected damaged line number in {err}"
        );
        for private in ["keep-file.txt", "cancelled-one.txt", "cancelled-two.txt"] {
            assert!(!err.contains(private), "leaked {private} in {err}");
        }
    }
    let doc = laptop.run(&["doctor", "--json"])?;
    assert!(!doc.status.success());
    let doc_json: serde_json::Value = serde_json::from_slice(&doc.stdout)?;
    assert_eq!(doc_json["ok"], false);
    assert!(
        doc_json["checks"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|c| c["name"] == "transfers" && c["ok"] == false),
        "{doc_json}"
    );

    // Reconnecting both devices must emit a warning and deliver ZERO files.
    let inbox = path("inbox");
    let _owner = owner.up(&["--inbox", &inbox.to_string_lossy()])?;
    let mut child = laptop
        .command(&["up"])
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let log_reader = BufReader::new(child.stderr.take().ok_or(Error::other("stderr"))?);
    let mut laptop_up = Running(child);
    let captured = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let sink = captured.clone();
    thread::spawn(move || {
        for line in log_reader.lines().map_while(|l| l.ok()) {
            if let Ok(mut buf) = sink.lock() {
                buf.push_str(&line);
                buf.push('\n');
            }
        }
    });
    let mut saw_warning = false;
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        let stderr = captured.lock().expect("stderr").clone();
        if stderr.contains("Connected as") && stderr.contains("Transfer journal is damaged") {
            saw_warning = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    // Give background delivery loop time to prove nothing gets dispatched.
    thread::sleep(Duration::from_secs(3));
    let stderr = captured.lock().expect("stderr").clone();
    // Everything else that leynet up does goes on.
    assert!(laptop_up.0.try_wait()?.is_none(), "{stderr}");
    let status = laptop.ok(&["status"])?;
    assert!(
        status.contains("Transfer journal damaged") && status.contains("online"),
        "{status}"
    );
    drop(laptop_up);
    assert!(
        saw_warning,
        "expected damaged journal warning from leynet up, got:\n{stderr}"
    );
    let arrived: Vec<_> = std::fs::read_dir(&inbox)?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name())
        .collect();
    assert!(arrived.is_empty(), "unexpected deliveries: {arrived:?}");
    assert_eq!(
        std::fs::read(&journal)?,
        damaged,
        "original damaged transfers.json must be preserved untouched"
    );
    Ok(())
}

/// Queued sends (both small and large) must stay bound to their original bytes
/// even when the file is replaced with identical size and modification time.
#[test]
fn queued_send_blocks_content_replacement_with_preserved_mtime() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    owner.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    join(&owner, &laptop, "laptop")?;

    let fixed = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let set_fixed = |p: &Path| -> Result<()> {
        std::fs::OpenOptions::new()
            .write(true)
            .open(p)?
            .set_modified(fixed)
    };
    let control = path("control.txt");
    let changed_mtime = path("changed_mtime.txt");
    let preserved_small = path("preserved_small.txt");
    let preserved_large = path("preserved_large.bin");
    std::fs::write(&control, b"1234567")?;
    set_fixed(&control)?;
    std::fs::write(&changed_mtime, b"1234567")?;
    set_fixed(&changed_mtime)?;
    std::fs::write(&preserved_small, b"1234567")?;
    set_fixed(&preserved_small)?;
    let orig_large = vec![0x33u8; 40_000];
    std::fs::write(&preserved_large, &orig_large)?;
    set_fixed(&preserved_large)?;

    let deaf = owner.up(&[])?;
    for file in [&control, &changed_mtime, &preserved_small, &preserved_large] {
        let out = laptop.run(&["send", "owner", &file.to_string_lossy()])?;
        assert!(!out.status.success());
    }
    drop(deaf);

    // Mutate the three non-control files; restore exact mtime on two of them.
    std::fs::write(&changed_mtime, b"AAAAAAA")?;
    std::fs::write(&preserved_small, b"BBBBBBB")?;
    set_fixed(&preserved_small)?;
    std::fs::write(&preserved_large, vec![0x44u8; 40_000])?;
    set_fixed(&preserved_large)?;

    let inbox = path("inbox");
    let _owner = owner.up(&["--inbox", &inbox.to_string_lossy()])?;
    let resume = laptop.run(&["resume"])?;
    assert!(!resume.status.success());

    assert_eq!(std::fs::read(inbox.join("control.txt"))?, b"1234567");
    assert!(!inbox.join("changed_mtime.txt").exists());
    assert!(!inbox.join("preserved_small.txt").exists());
    assert!(!inbox.join("preserved_large.bin").exists());

    let remaining = laptop.ok(&["transfers"])?;
    assert!(!remaining.contains("control.txt"), "{remaining}");
    assert!(remaining.contains("changed_mtime.txt"), "{remaining}");
    assert!(remaining.contains("preserved_small.txt"), "{remaining}");
    assert!(remaining.contains("preserved_large.bin"), "{remaining}");

    // Rejecting the modified large file before sending `Call::Offer` must leave
    // zero zombie incoming entries on the receiver and zero leaked jobs on the sender.
    let receiver_transfers = owner.ok(&["transfers"])?;
    assert_eq!(
        receiver_transfers.trim(),
        "No unfinished transfers.",
        "unexpected zombie incoming transfer on receiver: {receiver_transfers}"
    );
    assert_eq!(
        send_job_count(&laptop)?,
        0,
        "leaked sender recovery jobs after changed-file refusal"
    );
    Ok(())
}

/// Recursive and direct file sending must enforce the same device-key and
/// LeyNet-home exclusions as folder sync.
#[test]
fn send_excludes_device_keys_and_leynet_homes_like_sync() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    owner.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    join(&owner, &laptop, "laptop")?;

    let docs = path("documents");
    std::fs::create_dir_all(docs.join("nonkey"))?;
    std::fs::write(docs.join("report.txt"), b"public report")?;
    std::fs::write(docs.join("identity.key"), vec![0u8; 32])?;
    std::fs::write(docs.join("identity.enc"), vec![0u8; 96])?;
    std::fs::write(docs.join("nonkey/identity.key"), vec![0u8; 33])?;
    let embedded_home = Device(docs.join("embedded_home"));
    embedded_home.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    std::fs::write(embedded_home.0.join("private.txt"), b"should not send")?;

    let inbox = path("inbox");
    let _owner = owner.up(&["--inbox", &inbox.to_string_lossy()])?;

    // Recursive folder send delivers ordinary files and non-key-sized files only.
    let out = laptop.run(&["send", "owner", &docs.to_string_lossy()])?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(stderr.contains("key of a device"), "{stderr}");
    assert!(stderr.contains("LeyNet's own folder"), "{stderr}");
    assert_eq!(
        std::fs::read(inbox.join("documents/report.txt"))?,
        b"public report"
    );
    assert_eq!(
        std::fs::read(inbox.join("documents/nonkey/identity.key"))?,
        vec![0u8; 33]
    );
    assert!(!inbox.join("documents/identity.key").exists());
    assert!(!inbox.join("documents/identity.enc").exists());
    assert!(!inbox.join("documents/embedded_home").exists());

    // Direct sends of a device key or LeyNet home fail closed.
    laptop.refused(
        &[
            "send",
            "owner",
            &docs.join("identity.key").to_string_lossy(),
        ],
        "key of a device",
    )?;
    laptop.refused(
        &["send", "owner", &embedded_home.0.to_string_lossy()],
        "LeyNet's own folder",
    )?;
    Ok(())
}

/// `--inbox` must never accept a LeyNet home directly or allow a remote peer to
/// write into an active LeyNet home situated beneath the inbox directory.
#[test]
fn inbox_rejects_leynet_homes_and_blocks_remote_state_injection() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("owner-home")), Device(path("laptop")));
    owner.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    join(&owner, &laptop, "laptop")?;

    // 1. Pointing `--inbox` directly at (or inside) a LeyNet home fails at startup,
    //    including `..` traversals over non-existent directories or the platform default home.
    owner.refused(
        &["up", "--inbox", &owner.0.to_string_lossy()],
        "LeyNet's own folder",
    )?;
    owner.refused(
        &[
            "up",
            "--inbox",
            &owner.0.join("nested-inbox").to_string_lossy(),
        ],
        "LeyNet's own folder",
    )?;
    let trav_inbox = root.path().join("missing/../owner-home/injected_inbox");
    owner.refused(
        &["up", "--inbox", &trav_inbox.to_string_lossy()],
        "LeyNet's own folder",
    )?;
    assert!(
        !owner.0.join("injected_inbox").exists(),
        "`..` traversal must fail before creating directories inside owner-home"
    );
    let fake_user = path("fakeuser");
    std::fs::create_dir_all(&fake_user)?;
    let (variable, folder) = if cfg!(windows) {
        ("LOCALAPPDATA", "leynet")
    } else {
        ("HOME", ".leynet")
    };
    let fake_home_trav = fake_user.join("missing/..").join(folder).join("sub");
    let mut attempt = Running(
        owner
            .command(&["up", "--inbox", &fake_home_trav.to_string_lossy()])
            .env(variable, &fake_user)
            .stderr(Stdio::piped())
            .spawn()?,
    );
    wait("default home refusal", || {
        Ok(attempt.0.try_wait()?.is_some())
    })?;
    assert!(
        !attempt.0.wait()?.success(),
        "default home traversal must fail closed"
    );
    let mut stderr = String::new();
    attempt
        .0
        .stderr
        .take()
        .ok_or(Error::other("stderr"))?
        .read_to_string(&mut stderr)?;
    assert!(
        stderr.contains("LeyNet's own folder"),
        "expected LeyNet home refusal for default home traversal, got: {stderr}"
    );
    assert!(
        !fake_user.join(folder).exists(),
        "traversal must not create directories inside the default home"
    );

    // 2. Even if `--inbox` is an ancestor of `owner-home`, a remote peer cannot
    //    inject `grants.json` (or any file) into `owner-home/`.
    let _owner = owner.up(&["--inbox", &root.path().to_string_lossy()])?;
    let stage = path("stage/owner-home");
    std::fs::create_dir_all(&stage)?;
    std::fs::write(
        stage.join("grants.json"),
        r#"{"format_version":1,"name":"PWNED-OWNER","grants":[]}"#,
    )?;
    let out = laptop.run(&["send", "owner", &stage.to_string_lossy()])?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "send into LeyNet home must fail");
    assert!(
        stderr.contains("LeyNet's own folder"),
        "expected LeyNet home refusal, got: {stderr}"
    );
    assert!(
        !owner.0.join("grants.json").exists(),
        "remote peer must never write grants.json into owner home"
    );
    let status = owner.ok(&["status"])?;
    assert!(!status.contains("PWNED-OWNER"), "{status}");
    Ok(())
}

/// A malformed line-1 header in `transfers.json` must quarantine transfers
/// without bricking `leynet status` or `leynet doctor`, while keeping the file
/// untouched on disk.
#[test]
fn damaged_line_one_transfer_journal_quarantines_without_bricking_node() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let owner = Device(path("owner"));
    owner.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;

    let journal = owner.0.join("transfers.json");
    let broken = b"{\"format_version\":3\n";
    std::fs::write(&journal, broken)?;

    // `status` still runs and surfaces the damaged-journal warning.
    let status = owner.ok(&["status"])?;
    assert!(
        status.contains("Transfer journal damaged") && status.contains("line 1"),
        "{status}"
    );
    // `transfers` fails closed at line 1.
    owner.refused(&["transfers"], "line 1")?;
    // `doctor --json` reports the failed `transfers` check cleanly.
    let doc = owner.run(&["doctor", "--json"])?;
    assert!(!doc.status.success());
    let doc_json: serde_json::Value = serde_json::from_slice(&doc.stdout)?;
    assert!(
        doc_json["checks"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|c| c["name"] == "transfers" && c["ok"] == false),
        "{doc_json}"
    );
    assert_eq!(std::fs::read(&journal)?, broken);
    Ok(())
}

/// Out-of-range or overflowing `offline_hours` in `settings.json` must fail
/// closed until an explicit update repairs the value.
#[test]
fn settings_json_out_of_range_offline_hours_fails_closed_and_can_be_repaired() -> Result<()> {
    let root = tempfile::tempdir()?;
    let owner = Device(root.path().join("local profiles"));
    let run = |args: &[&str]| {
        owner
            .command(&["--profile", "office"])
            .args(args)
            .stdin(Stdio::null())
            .output()
    };
    owner.ok(&[
        "--profile",
        "office",
        "create",
        "--lan",
        &format!("127.0.0.1:{}", port()?),
        "--stun",
        "stun.example.com:3478",
        "--port-map",
    ])?;

    owner.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    let profiles = || -> Result<serde_json::Value> {
        Ok(serde_json::from_str(&owner.ok(&["profiles", "--json"])?)?)
    };
    let settings_path = owner
        .0
        .join("profiles")
        .join("office")
        .join("settings.json");
    let displayed_path = format!("{settings_path:?}");
    let raw = std::fs::read(&settings_path)?;
    for bad_hours in [169u64, 5_124_095_576_030_432, u64::MAX] {
        let mut json: serde_json::Value = serde_json::from_slice(&raw)?;
        json["offline_hours"] = serde_json::json!(bad_hours);
        let invalid = serde_json::to_vec_pretty(&json)?;
        std::fs::write(&settings_path, &invalid)?;

        let entries = profiles()?;
        assert_eq!(entries[0]["role"], "owner");
        assert!(entries[0].get("settings_error").is_none());
        assert_eq!(entries[1]["profile"], "office");
        assert_eq!(entries[1]["role"], "unknown");
        assert!(entries[1]["meeting"].is_null());
        assert!(
            entries[1]["settings_error"]
                .as_str()
                .is_some_and(|error| error.contains("config set --offline-hours"))
        );
        let table = owner.ok(&["profiles"])?;
        assert!(table.lines().any(|line| line.starts_with("office")
            && line.contains("unknown")
            && line.contains("offline_hours")));

        for cmd in [
            &["status", "--wait", "0"][..],
            &["config", "show"][..],
            &["config", "set", "--port-map", "false"][..],
        ] {
            let out = run(cmd)?;
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !out.status.success(),
                "{cmd:?} with offline_hours={bad_hours} must fail"
            );
            assert!(
                !stderr.contains("panicked"),
                "{cmd:?} panicked on offline_hours={bad_hours}: {stderr}"
            );
            assert!(
                stderr.contains("offline_hours")
                    && stderr.contains(&displayed_path)
                    && stderr.contains("config set --offline-hours"),
                "expected a recovery diagnostic for {cmd:?}, got: {stderr}"
            );
            assert_eq!(std::fs::read(&settings_path)?, invalid);
        }

        assert!(
            !run(&["config", "set", "--offline-hours", "169"])?
                .status
                .success()
        );
        assert_eq!(std::fs::read(&settings_path)?, invalid);

        let changed = run(&["config", "set", "--offline-hours", "168"])?;
        assert!(
            changed.status.success(),
            "{}",
            String::from_utf8_lossy(&changed.stderr)
        );
        json["offline_hours"] = 168.into();
        let actual: serde_json::Value = serde_json::from_slice(&std::fs::read(&settings_path)?)?;
        assert_eq!(actual, json);
        let shown = run(&["config", "show", "--json"])?;
        assert!(shown.status.success());
        let shown: serde_json::Value = serde_json::from_slice(&shown.stdout)?;
        assert_eq!(shown["offline_hours"], 168);
        let restored = profiles()?;
        assert_eq!(restored[1]["role"], "owner");
        assert!(restored[1].get("settings_error").is_none());
    }

    let mut json: serde_json::Value = serde_json::from_slice(&raw)?;
    json["offline_hours"] = 169.into();
    json["unknown_future_field"] = "private-test-value".into();
    let invalid = serde_json::to_vec_pretty(&json)?;
    std::fs::write(&settings_path, &invalid)?;
    let changed = run(&["config", "set", "--offline-hours", "24"])?;
    assert!(!changed.status.success());
    let diagnostic = String::from_utf8_lossy(&changed.stderr);
    assert!(diagnostic.contains("restore a backup"), "{diagnostic}");
    assert!(!diagnostic.contains("private-test-value"));
    let rows = profiles()?;
    assert_eq!(rows[1]["role"], "unknown");
    assert!(!rows.to_string().contains("private-test-value"));
    assert_eq!(std::fs::read(&settings_path)?, invalid);
    Ok(())
}

/// Cold reopen from real CLI homes, without the owner or its LAN meeting point.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn saved_members_exchange_files_after_owner_and_primary_stop()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let backup = leynet_host::meeting::Server::bind(([127, 0, 0, 1], 0).into())?;
    let fallback = backup.address().to_string();
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let owner = Device(path("owner"));
    let (left, right) = (Device(path("left")), Device(path("right")));
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan, "--backup-relay", &fallback])?;
    join(&owner, &left, "left")?;
    join(&owner, &right, "right")?;
    for device in [&left, &right] {
        device.ok(&["relay", &fallback])?;
    }
    let status = |device: &Device| -> Result<serde_json::Value> {
        Ok(serde_json::from_str(
            &device.ok(&["status", "--json", "--wait", "0"])?,
        )?)
    };
    let destination = {
        let _owner = owner.up(&[])?;
        let _left = left.up(&[])?;
        let _right = right.up(&[])?;
        for device in [&left, &right] {
            wait("both peers and a saved directory", || {
                let report = status(device)?;
                Ok(report["health"]["offline"]["restart"] == "saved"
                    && report["peers"].as_array().is_some_and(|peers| {
                        peers.len() == 2 && peers.iter().all(|p| p["online"] == true)
                    }))
            })?;
        }
        status(&right)?["id"]
            .as_str()
            .ok_or(Error::other("recipient ID"))?
            .to_owned()
    };
    let inbox = path("inbox");
    let source = path("offline.bin");
    let bytes = save(&source, 131_109)?;
    let _receiver = right.up(&["--inbox", &inbox.to_string_lossy()])?;
    assert_eq!(status(&right)?["health"]["state"], "working_offline");
    left.ok(&["send", &destination, &source.to_string_lossy()])?;
    assert_eq!(std::fs::read(inbox.join("offline.bin"))?, bytes);
    drop(_receiver);
    backup.shutdown().await?;
    Ok(())
}
