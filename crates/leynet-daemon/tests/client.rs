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
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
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
fn save(path: &Path, size: usize) -> Result<Vec<u8>> {
    let data: Vec<u8> = (0..size).map(|i| (i / 3 + i % 249) as u8).collect();
    std::fs::write(path, &data)?;
    Ok(data)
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
    if cfg!(unix) {
        join(&owner, &phone, "phone")?;
    } else {
        owner.refused(&["status"], "Another leynet command")?;
    }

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
    if cfg!(unix) {
        let text = phone.ok(&["status", "--json"])?;
        let value: serde_json::Value = serde_json::from_str(&text)?;
        let id = value["id"].as_str().unwrap_or_default().to_owned();
        let pictures = path("pictures");
        let _phone = phone.up(&["--inbox", &pictures.to_string_lossy()])?;
        laptop.ok(&["send", &id, &source.to_string_lossy()])?;
        assert!(std::fs::read(pictures.join("photo.raw"))? == data);
    }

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

    if cfg!(unix) {
        // Commands reach the running process instead of failing on its lock.
        wait("laptop online", || {
            Ok(owner
                .ok(&["status"])?
                .lines()
                .any(|l| l.starts_with("laptop") && l.contains("online")))
        })?;
        laptop.refused(&["send", &owner_name, "Cargo.lock.missing"], "No such file")?;
        laptop.refused(&["rename", &owner_name, "x"], "Only the device that owns")?;
        owner.refused(
            &["send", "laptop", &source.to_string_lossy()],
            "not receiving files",
        )?;
        owner.ok(&["rename", "phone", "tablet"])?;
        owner.refused(&["remove", "tablet"], "Nothing changed")?;
        owner.ok(&["remove", "tablet", "--yes"])?;
        assert!(!owner.ok(&["status"])?.contains("tablet"));
        owner.ok(&["doctor"])?;
    }
    drop(member);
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
    let partial = || -> Result<u64> {
        let mut size = 0;
        for entry in std::fs::read_dir(&inbox)? {
            let entry = entry?;
            if entry.file_name().to_string_lossy().ends_with(".part") {
                size = entry.metadata()?.len();
            }
        }
        Ok(size)
    };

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
    let partial = || -> Result<u64> {
        let mut size = 0;
        for entry in std::fs::read_dir(&inbox)? {
            let entry = entry?;
            if entry.file_name().to_string_lossy().ends_with(".part") {
                size = entry.metadata()?.len();
            }
        }
        Ok(size)
    };
    wait("part of the file", || Ok(partial()? > 1_000_000))?;
    drop(sending);
    let list = laptop.ok(&["transfers"])?;
    let id = list.lines().nth(1).and_then(|l| l.split(' ').next());
    let output = laptop.run(&["cancel", id.unwrap_or_default()])?;
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{text}");
    assert!(!text.contains("could not be told"), "{text}");
    assert_eq!(std::fs::read_dir(&inbox)?.count(), 3, "the part is gone");
    if cfg!(unix) {
        assert!(owner.ok(&["transfers"])?.contains("No unfinished"));
    }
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
