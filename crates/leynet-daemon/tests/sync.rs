//! End-to-end multi-process integration tests for `leynet up --sync NAME=DIR`.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Error, Result, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct Device(PathBuf);

/// A program and what it has said so far.
struct Running(Child, Arc<Mutex<String>>);

impl Running {
    fn start(command: &mut Command) -> Result<Self> {
        let mut child = command.stderr(Stdio::piped()).spawn()?;
        let mut log = BufReader::new(child.stderr.take().ok_or(Error::other("stderr"))?);
        let running = Self(child, Arc::default());
        let said = running.1.clone();
        let mut next = move || {
            let mut line = String::new();
            let more = log.read_line(&mut line)? > 0;
            eprint!("{line}");
            said.lock()
                .unwrap_or_else(|e| e.into_inner())
                .push_str(&line);
            Ok::<_, Error>(more.then_some(line))
        };
        while !next()?
            .ok_or(Error::other("leynet up ended early"))?
            .starts_with("Connected as")
        {}
        thread::spawn(move || while matches!(next(), Ok(Some(_))) {});
        Ok(running)
    }
    fn said(&self) -> String {
        self.1.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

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
        Running::start(self.command(&["up"]).args(args))
    }
}

fn join(owner: &Device, member: &Device, name: &str) -> Result<()> {
    invite(owner, member, name, &[])
}

fn invite(owner: &Device, member: &Device, name: &str, limits: &[&str]) -> Result<()> {
    let mut invite = owner
        .command(&["invite", "--name", name])
        .args(limits)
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
    // Pick a free port outside every OS's dynamic ephemeral range (Linux
    // 32768..60999, macOS/Windows 49152..65535) without binding a listening
    // socket in the parent test process (which on macOS can race with parallel
    // Command::spawn() before FIOCLEX and leak the bound port into a child).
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

/// Windows refuses to look at a file or folder that is on its way to another name or
/// about to go. That is over in a moment.
fn is_moving(error: &Error) -> bool {
    const ACCESS_DENIED: i32 = 5;
    const SHARING_VIOLATION: i32 = 32;
    let code = error.raw_os_error();
    cfg!(windows) && matches!(code, Some(ACCESS_DENIED | SHARING_VIOLATION))
}

fn wait(what: &str, mut ready: impl FnMut() -> Result<bool>) -> Result<()> {
    // Far more than it takes, because the computer may be busy.
    let end = Instant::now() + Duration::from_secs(120);
    loop {
        let problem = match ready() {
            Ok(true) => return Ok(()),
            Ok(false) => String::new(),
            Err(e) if is_moving(&e) => format!(" ({e})"),
            Err(e) => return Err(e),
        };
        if Instant::now() > end {
            return Err(Error::other(format!(
                "timed out waiting for: {what}{problem}"
            )));
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn conflict_files(dir: &Path, prefix: &str) -> Result<Vec<String>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(prefix) && name.contains(".conflict-") {
            found.push(name);
        }
    }
    found.sort();
    Ok(found)
}

#[test]
fn bidirectional_sync_edits_deletes_and_conflict_preservation() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    let lan = format!("127.0.0.1:{}", port()?);

    owner.ok(&["create", "--lan", &lan])?;
    join(&owner, &laptop, "laptop")?;

    let dir_a = path("notes_a");
    let dir_b = path("notes_b");
    let sync_a = format!("notes={}", dir_a.display());
    let sync_b = format!("notes={}", dir_b.display());

    let _owner_up = owner.up(&["--sync", &sync_a])?;
    let laptop_up = laptop.up(&["--sync", &sync_b])?;

    // 1. Bidirectional creation, empty files, and >100 KiB multi-chunk nested binaries.
    let deep_payload: Vec<u8> = (0..140_000usize)
        .map(|i| ((i * 31 + i / 17) % 251) as u8)
        .collect();
    std::fs::create_dir_all(dir_a.join("sub"))?;
    std::fs::write(dir_a.join("hello.txt"), b"hello from owner")?;
    std::fs::write(dir_a.join("empty.txt"), b"")?;
    std::fs::write(dir_a.join("sub").join("deep.bin"), &deep_payload)?;

    std::fs::create_dir_all(dir_b.join("nested").join("dir"))?;
    std::fs::write(dir_b.join("reply.txt"), b"reply from laptop")?;
    std::fs::write(
        dir_b.join("nested").join("dir").join("note.md"),
        b"deep note from laptop",
    )?;

    #[cfg(unix)]
    {
        let outside = path("outside_secret.txt");
        std::fs::write(&outside, b"top secret outside sync root")?;
        std::os::unix::fs::symlink(&outside, dir_a.join("escape.txt"))?;
    }

    wait("initial bidirectional sync", || {
        Ok(dir_b.join("hello.txt").is_file()
            && dir_b.join("empty.txt").is_file()
            && dir_b.join("sub").join("deep.bin").is_file()
            && dir_a.join("reply.txt").is_file()
            && dir_a.join("nested").join("dir").join("note.md").is_file())
    })?;

    assert_eq!(std::fs::read(dir_b.join("hello.txt"))?, b"hello from owner");
    assert_eq!(std::fs::read(dir_b.join("empty.txt"))?, b"");
    assert_eq!(
        std::fs::read(dir_b.join("sub").join("deep.bin"))?,
        deep_payload
    );
    assert_eq!(
        std::fs::read(dir_a.join("reply.txt"))?,
        b"reply from laptop"
    );
    assert_eq!(
        std::fs::read(dir_a.join("nested").join("dir").join("note.md"))?,
        b"deep note from laptop"
    );
    assert!(
        !dir_b.join("escape.txt").exists(),
        "symlinks must never be synced"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let state_mode = dir_a
            .join(".leynet-sync.json")
            .metadata()?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(state_mode, 0o600, ".leynet-sync.json must be 0600");
    }

    // 2. Edit propagation in both directions without false conflicts.
    std::fs::write(dir_a.join("hello.txt"), b"version 2 from owner")?;
    wait("owner edit propagates to laptop", || {
        Ok(std::fs::read(dir_b.join("hello.txt"))? == b"version 2 from owner")
    })?;

    std::fs::write(dir_b.join("hello.txt"), b"version 3 from laptop")?;
    wait("laptop edit propagates to owner", || {
        Ok(std::fs::read(dir_a.join("hello.txt"))? == b"version 3 from laptop")
    })?;
    assert!(conflict_files(&dir_a, "hello")?.is_empty());
    assert!(conflict_files(&dir_b, "hello")?.is_empty());

    // 3. Deletion propagation (and empty parent directory cleanup).
    std::fs::remove_file(dir_b.join("reply.txt"))?;
    std::fs::remove_file(dir_b.join("nested").join("dir").join("note.md"))?;
    wait("deletions and empty folders propagate to owner", || {
        Ok(!dir_a.join("reply.txt").exists() && !dir_a.join("nested").exists())
    })?;

    // 4. Concurrent divergent edits across restart -> deterministic convergence + zero data loss.
    drop(laptop_up);
    // Give owner a moment to observe laptop disconnecting cleanly.
    thread::sleep(Duration::from_millis(500));

    let owner_edit = b"concurrent edit made on owner while laptop offline";
    let laptop_edit = b"concurrent edit made on laptop while offline";
    std::fs::write(dir_a.join("hello.txt"), owner_edit)?;
    std::fs::write(dir_b.join("hello.txt"), laptop_edit)?;

    let _laptop_up2 = laptop.up(&["--sync", &sync_b])?;

    wait("conflict converges identically on both devices", || {
        let ca = conflict_files(&dir_a, "hello")?;
        let cb = conflict_files(&dir_b, "hello")?;
        if ca.len() != 1 || ca != cb {
            return Ok(false);
        }
        let main_a = std::fs::read(dir_a.join("hello.txt"))?;
        let main_b = std::fs::read(dir_b.join("hello.txt"))?;
        let conf_a = std::fs::read(dir_a.join(&ca[0]))?;
        let conf_b = std::fs::read(dir_b.join(&cb[0]))?;
        Ok(main_a == main_b && conf_a == conf_b)
    })?;

    let ca = conflict_files(&dir_a, "hello")?;
    let cb = conflict_files(&dir_b, "hello")?;
    assert_eq!(ca.len(), 1);
    assert_eq!(ca, cb);
    let main_a = std::fs::read(dir_a.join("hello.txt"))?;
    let conf_a = std::fs::read(dir_a.join(&ca[0]))?;
    let preserved: BTreeSet<Vec<u8>> = [main_a, conf_a].into_iter().collect();
    let expected: BTreeSet<Vec<u8>> = [owner_edit.to_vec(), laptop_edit.to_vec()]
        .into_iter()
        .collect();
    assert_eq!(preserved, expected, "both concurrent edits must survive");
    assert!(!dir_b.join("escape.txt").exists());

    // Nobody has to read a log to learn of that.
    wait("the status on both devices", || {
        let told = |device: &Device| -> Result<bool> {
            let text = device.ok(&["status"])?;
            Ok(text.contains("Conflicting changes") && text.contains(&ca[0]))
        };
        Ok(told(&owner)? && told(&laptop)?)
    })?;
    let status: serde_json::Value =
        serde_json::from_str(&owner.ok(&["status", "--json", "--wait", "0"])?)?;
    let notes = &status["sync"]["notes"];
    assert_eq!(notes["conflicts"], 1, "{status}");
    assert_eq!(notes["conflict"], ca[0], "{status}");
    #[cfg(unix)]
    assert!(
        notes["left_out"]
            .as_array()
            .is_some_and(|all| all.iter().any(|one| one["example"] == "escape.txt")),
        "{status}"
    );
    // It is over once somebody has decided.
    std::fs::remove_file(dir_a.join(&ca[0]))?;
    wait("the end of the conflict", || {
        let text = owner.ok(&["status"])? + &laptop.ok(&["status"])?;
        Ok(!text.contains("Conflicting changes") && text.contains("Syncing notes"))
    })?;
    Ok(())
}

#[test]
fn allow_enforces_sync_access_and_bad_sync_root_fails_closed() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop, phone) = (
        Device(path("owner")),
        Device(path("laptop")),
        Device(path("phone")),
    );
    let lan = format!("127.0.0.1:{}", port()?);

    owner.ok(&["create", "--lan", &lan])?;
    join(&owner, &laptop, "laptop")?;
    join(&owner, &phone, "phone")?;

    // A regular file is not synced, but everything else has to work. It starts
    // as soon as there is a folder.
    let not_a_dir = path("plain.txt");
    std::fs::write(&not_a_dir, b"not a folder")?;
    let bad = owner.up(&["--sync", &format!("notes={}", not_a_dir.display())])?;
    wait("the reason", || {
        Ok(bad.said().contains("must be a real directory"))
    })?;
    assert_eq!(std::fs::read(&not_a_dir)?, b"not a folder");
    std::fs::remove_file(&not_a_dir)?;
    std::fs::create_dir(&not_a_dir)?;
    wait("the folder", || {
        Ok(not_a_dir.join(".leynet-sync.json").is_file())
    })?;
    let said = bad.said();
    assert_eq!(said.matches("Not syncing notes").count(), 1, "{said}");
    drop(bad);

    let dir_owner = path("owner_notes");
    let dir_laptop = path("laptop_notes");
    let dir_phone = path("phone_notes");
    let sync_owner = format!("notes={}", dir_owner.display());
    let sync_laptop = format!("notes={}", dir_laptop.display());
    let sync_phone = format!("notes={}", dir_phone.display());

    // Owner and laptop explicitly allow only each other; phone is unauthorized.
    let _owner_up = owner.up(&["--sync", &sync_owner, "--allow", "laptop"])?;
    let _laptop_up = laptop.up(&["--sync", &sync_laptop, "--allow", "owner"])?;
    let _phone_up = phone.up(&["--sync", &sync_phone])?;

    std::fs::write(dir_owner.join("secret.txt"), b"only for laptop")?;
    std::fs::write(dir_laptop.join("from-laptop.txt"), b"authorized peer")?;
    std::fs::write(dir_phone.join("from-phone.txt"), b"unauthorized peer")?;

    wait("authorized peers sync bidirectionally", || {
        Ok(dir_laptop.join("secret.txt").is_file() && dir_owner.join("from-laptop.txt").is_file())
    })?;
    assert_eq!(
        std::fs::read(dir_laptop.join("secret.txt"))?,
        b"only for laptop"
    );
    assert_eq!(
        std::fs::read(dir_owner.join("from-laptop.txt"))?,
        b"authorized peer"
    );

    // Give the unauthorized peer time to attempt manifest/fetch calls and verify total isolation.
    thread::sleep(Duration::from_secs(3));
    assert!(
        !dir_phone.join("secret.txt").exists(),
        "unauthorized peer must not fetch owner files"
    );
    assert!(
        !dir_phone.join("from-laptop.txt").exists(),
        "unauthorized peer must not fetch laptop files"
    );
    assert!(
        !dir_owner.join("from-phone.txt").exists(),
        "owner must not pull files from an unauthorized peer"
    );
    assert!(
        !dir_laptop.join("from-phone.txt").exists(),
        "laptop must not pull files from an unauthorized peer"
    );
    Ok(())
}

#[test]
fn concurrent_edit_vs_delete_and_multiple_sync_folders() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    let lan = format!("127.0.0.1:{}", port()?);

    owner.ok(&["create", "--lan", &lan])?;
    join(&owner, &laptop, "laptop")?;

    // Of two folders inside each other only the first one is synced.
    let overlap_root = path("overlap");
    let overlap_sub = overlap_root.join("child");
    let overlap = owner.up(&[
        "--sync",
        &format!("a={}", overlap_root.display()),
        "--sync",
        &format!("b={}", overlap_sub.display()),
    ])?;
    wait("the first folder", || {
        Ok(overlap_root.join(".leynet-sync.json").is_file())
    })?;
    assert!(
        overlap.said().contains("Not syncing b"),
        "{}",
        overlap.said()
    );
    assert!(!overlap_sub.join(".leynet-sync.json").exists());
    drop(overlap);

    let notes_a = path("notes_a");
    let notes_b = path("notes_b");
    let docs_a = path("docs_a");
    let docs_b = path("docs_b");

    let s_notes_a = format!("notes={}", notes_a.display());
    let s_notes_b = format!("notes={}", notes_b.display());
    let s_docs_a = format!("docs={}", docs_a.display());
    let s_docs_b = format!("docs={}", docs_b.display());

    let _owner_up = owner.up(&["--sync", &s_notes_a, "--sync", &s_docs_a])?;
    let laptop_up = laptop.up(&["--sync", &s_notes_b, "--sync", &s_docs_b])?;

    std::fs::write(notes_a.join("keep.txt"), b"initial note")?;
    std::fs::write(docs_b.join("guide.txt"), b"initial guide")?;

    wait("both sync folders replicate independently", || {
        Ok(notes_b.join("keep.txt").is_file() && docs_a.join("guide.txt").is_file())
    })?;
    assert_eq!(std::fs::read(notes_b.join("keep.txt"))?, b"initial note");
    assert_eq!(std::fs::read(docs_a.join("guide.txt"))?, b"initial guide");
    assert!(!notes_a.join("guide.txt").exists());
    assert!(!docs_b.join("keep.txt").exists());

    // Stop laptop: owner deletes keep.txt while laptop edits keep.txt -> live edit MUST win!
    drop(laptop_up);
    thread::sleep(Duration::from_millis(500));

    std::fs::remove_file(notes_a.join("keep.txt"))?;
    std::fs::write(notes_b.join("keep.txt"), b"edited while owner deleted it")?;

    let _laptop_up2 = laptop.up(&["--sync", &s_notes_b, "--sync", &s_docs_b])?;
    wait(
        "concurrent edit survives remote delete and restores on owner",
        || {
            Ok(notes_a.join("keep.txt").is_file()
                && std::fs::read(notes_a.join("keep.txt"))? == b"edited while owner deleted it")
        },
    )?;
    assert_eq!(
        std::fs::read(notes_b.join("keep.txt"))?,
        b"edited while owner deleted it"
    );
    Ok(())
}

fn exact_entries(dir: &Path) -> Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for entry in std::fs::read_dir(dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if !name.starts_with(".leynet-sync") {
            names.insert(name);
        }
    }
    Ok(names)
}

#[test]
fn case_only_rename_and_case_collision_safety() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    let lan = format!("127.0.0.1:{}", port()?);

    owner.ok(&["create", "--lan", &lan])?;
    join(&owner, &laptop, "laptop")?;

    let dir_a = path("case_a");
    let dir_b = path("case_b");
    let sync_a = format!("notes={}", dir_a.display());
    let sync_b = format!("notes={}", dir_b.display());

    let _owner_up = owner.up(&["--sync", &sync_a])?;
    let laptop_up = laptop.up(&["--sync", &sync_b])?;

    // 1. Seed `Readme.md` and wait for both peers to hold exact casing.
    std::fs::write(dir_a.join("Readme.md"), b"case rename body")?;
    wait("initial Readme.md sync", || {
        Ok(exact_entries(&dir_b)?.contains("Readme.md"))
    })?;

    // 2. Perform a pure case-only rename (`Readme.md` -> `README.md`) on owner.
    std::fs::rename(dir_a.join("Readme.md"), dir_a.join("README.md"))?;
    wait("case-only rename propagates cleanly to laptop", || {
        let entries = exact_entries(&dir_b)?;
        Ok(entries.contains("README.md") && !entries.contains("Readme.md"))
    })?;
    assert_eq!(std::fs::read(dir_b.join("README.md"))?, b"case rename body");

    // 3. Offline concurrent case-collision (`Alpha.txt` on owner, `alpha.txt` on laptop):
    // neither file's contents may be silently clobbered on case-insensitive volumes!
    drop(laptop_up);
    thread::sleep(Duration::from_millis(500));
    std::fs::write(dir_a.join("Alpha.txt"), b"upper alpha from owner")?;
    std::fs::write(dir_b.join("alpha.txt"), b"lower alpha from laptop")?;

    let _laptop_up2 = laptop.up(&["--sync", &sync_b])?;
    wait("both case-colliding files survive on both peers", || {
        let collect_contents = |dir: &Path| -> Result<BTreeSet<Vec<u8>>> {
            let mut set = BTreeSet::new();
            for name in exact_entries(dir)? {
                if name.to_ascii_lowercase().starts_with("alpha") {
                    set.insert(std::fs::read(dir.join(name))?);
                }
            }
            Ok(set)
        };
        let ca = collect_contents(&dir_a)?;
        let cb = collect_contents(&dir_b)?;
        Ok(ca.contains(&b"upper alpha from owner"[..])
            && ca.contains(&b"lower alpha from laptop"[..])
            && cb.contains(&b"upper alpha from owner"[..])
            && cb.contains(&b"lower alpha from laptop"[..]))
    })?;
    Ok(())
}

/// What `leynet` calls the part of `content` that it already has.
fn part_name(rel_path: &str, content: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!(
        ".leynet-sync-{}-{}.part",
        hex::encode(&Sha256::digest(rel_path)[..16]),
        hex::encode(&Sha256::digest(content)[..16])
    )
}

#[test]
fn a_large_file_continues_where_it_stopped_and_a_damaged_part_starts_over() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    join(&owner, &laptop, "laptop")?;
    let (dir_a, dir_b) = (path("films_a"), path("films_b"));
    std::fs::create_dir_all(&dir_a)?;
    std::fs::create_dir_all(&dir_b)?;

    const MIB: usize = 1 << 20;
    let film: Vec<u8> = (0..70 * MIB).map(|i| (i ^ (i >> 9)) as u8).collect();
    let clip: Vec<u8> = (0..3 * MIB).map(|i| (i ^ (i >> 7)) as u8).collect();
    std::fs::write(dir_a.join("film.bin"), &film)?;
    std::fs::write(dir_a.join("clip.bin"), &clip)?;
    std::fs::write(dir_a.join("note.txt"), b"short")?;
    // An earlier attempt left most of the film, and a clip that a crash damaged.
    let film_part = dir_b.join(part_name("film.bin", &film));
    std::fs::write(&film_part, &film[..64 * MIB])?;
    std::fs::write(dir_b.join(part_name("clip.bin", &clip)), vec![7; 2 * MIB])?;

    let _a = owner.up(&["--sync", &format!("films={}", dir_a.display())])?;
    let _b = laptop.up(&["--sync", &format!("films={}", dir_b.display())])?;
    let arrived = |name: &str, content: &[u8]| match std::fs::read(dir_b.join(name)) {
        Ok(found) => found == content,
        Err(_) => false,
    };
    wait("all three files", || {
        if let Ok(part) = std::fs::metadata(&film_part) {
            assert!(part.len() >= 64 << 20, "the film started over");
        }
        Ok(arrived("note.txt", b"short")
            && arrived("clip.bin", &clip)
            && arrived("film.bin", &film))
    })?;
    let left = std::fs::read_dir(&dir_b)?
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".part"));
    assert_eq!(left.count(), 0);
    Ok(())
}

fn files_in(dir: &Path) -> Result<usize> {
    let mut count = 0;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let visible = !entry.file_name().to_string_lossy().starts_with('.');
        count += match entry.file_type()?.is_dir() {
            true => files_in(&entry.path())?,
            false => usize::from(visible),
        };
    }
    Ok(count)
}

#[test]
fn thousands_of_files_cross_move_and_go_without_saving_the_list_each_time() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    join(&owner, &laptop, "laptop")?;
    let (dir_a, dir_b) = (path("a"), path("b"));
    let (sync_a, sync_b) = (
        format!("notes={}", dir_a.display()),
        format!("notes={}", dir_b.display()),
    );
    // Both have files, and some of them are the same.
    const EACH: usize = 400;
    for (dir, side) in [(&dir_a, "a"), (&dir_b, "b")] {
        std::fs::create_dir_all(dir.join("photos"))?;
        for i in 0..EACH {
            std::fs::write(dir.join(format!("photos/{side}{i}")), format!("{side} {i}"))?;
            std::fs::write(dir.join(format!("photos/both{i}")), format!("both {i}"))?;
        }
    }
    let _a = owner.up(&["--sync", &sync_a])?;
    let b = laptop.up(&["--sync", &sync_b])?;
    let settled = |want: usize| Ok(files_in(&dir_a)? == want && files_in(&dir_b)? == want);
    wait("all files on both devices", || settled(3 * EACH))?;
    for name in ["a7", "b399", "both0"] {
        let read = |dir: &Path| std::fs::read(dir.join("photos").join(name));
        assert_eq!(read(&dir_a)?, read(&dir_b)?);
    }
    assert!(conflict_files(&dir_a.join("photos"), "both")?.is_empty());

    // The whole folder moves while the other device is away.
    drop(b);
    std::fs::rename(dir_a.join("photos"), dir_a.join("pictures"))?;
    std::fs::write(dir_a.join("pictures/new"), b"new")?;
    std::fs::write(dir_b.join("photos/late"), b"late")?;
    let _b = laptop.up(&["--sync", &sync_b])?;
    wait("the move and both new files", || {
        Ok(settled(3 * EACH + 2)?
            && dir_b.join("pictures/new").is_file()
            && dir_a.join("photos/late").is_file()
            && files_in(&dir_b.join("photos"))? == 1)
    })?;
    std::fs::remove_dir_all(dir_b.join("pictures"))?;
    wait("the folder to go", || {
        Ok(settled(1)? && !dir_a.join("pictures").exists())
    })?;
    let list = std::fs::metadata(dir_b.join(".leynet-sync.json"))?.len();
    assert!(list < 16 << 20, "{list}");
    Ok(())
}

#[test]
fn a_folder_from_a_backup_loses_nothing() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    join(&owner, &laptop, "laptop")?;
    let (dir_a, dir_b) = (path("a"), path("b"));
    std::fs::create_dir_all(&dir_a)?;
    let (sync_a, sync_b) = (
        format!("notes={}", dir_a.display()),
        format!("notes={}", dir_b.display()),
    );
    let (list, note) = (dir_a.join(".leynet-sync.json"), dir_a.join("note.md"));
    let has = |dir: &Path, text: &str| {
        std::fs::read_dir(dir).is_ok_and(|all| {
            // Without those that are still arriving.
            let names = all.flatten().map(|e| e.file_name());
            let mut names = names.filter(|name| !name.as_encoded_bytes().starts_with(b"."));
            names.any(|name| std::fs::read(dir.join(name)).is_ok_and(|t| t == text.as_bytes()))
        })
    };
    let _b = laptop.up(&["--sync", &sync_b])?;
    let a = owner.up(&["--sync", &sync_a])?;
    std::fs::write(&note, "first")?;
    wait("the first version", || Ok(has(&dir_b, "first")))?;
    drop(a);
    let backup = std::fs::read(&list)?;

    let a = owner.up(&["--sync", &sync_a])?;
    std::fs::write(&note, "second")?;
    wait("the second version", || Ok(has(&dir_b, "second")))?;
    drop(a);
    // The folder goes back to the backup, and then somebody works on it. Both
    // devices now have a version with the same number.
    std::fs::write(&list, backup)?;
    std::fs::write(&note, "third")?;
    let _a = owner.up(&["--sync", &sync_a])?;
    wait("both versions on both devices", || {
        let both = |dir| has(dir, "second") && has(dir, "third");
        Ok(both(&dir_a)
            && both(&dir_b)
            && conflict_files(&dir_a, "note")?.len() == 1
            && conflict_files(&dir_a, "note")? == conflict_files(&dir_b, "note")?)
    })?;
    assert_eq!(std::fs::read(&note)?, std::fs::read(dir_b.join("note.md"))?);
    Ok(())
}

fn text(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

#[test]
fn a_guest_changes_only_folders_that_it_may_use() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, guest) = (Device(path("owner")), Device(path("guest")));
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    invite(&owner, &guest, "guest", &["--only", "sync:open"])?;
    let start = |device: &Device, side: &str| {
        let folder = |name: &str| format!("{name}={}", path(&format!("{name}_{side}")).display());
        device.up(&["--sync", &folder("notes"), "--sync", &folder("open")])
    };
    for folder in ["notes_a", "open_a", "notes_g", "open_g"] {
        std::fs::create_dir(path(folder))?;
    }
    let (notes, open) = (path("notes_a"), path("open_a"));
    std::fs::write(notes.join("plan.txt"), "ours")?;
    std::fs::write(path("notes_g/plan.txt"), "theirs, and newer")?;
    std::fs::write(path("notes_g/evil.txt"), "evil")?;
    std::fs::write(path("open_g/one.txt"), "one")?;
    let _owner = start(&owner, "a")?;
    let _guest = start(&guest, "g")?;
    // The other folder has had as much time after each of them.
    for name in ["one.txt", "two.txt", "three.txt"] {
        std::fs::write(path("open_g").join(name), name)?;
        wait("the folder that is open", || {
            Ok(text(&open.join(name)) == name)
        })?;
    }
    assert_eq!(exact_entries(&notes)?, ["plan.txt".to_owned()].into());
    assert_eq!(text(&notes.join("plan.txt")), "ours");
    assert_eq!(text(&path("notes_g/plan.txt")), "theirs, and newer");

    // The right ends while the guest is connected.
    let limits = owner.0.join("grants.json");
    let changed = text(&limits).replace("sync:open", "sync:other");
    let next = path("limits");
    std::fs::write(&next, changed)?;
    std::fs::rename(next, &limits)?;
    let mut n = 0;
    wait("the owner to stop taking files", || {
        n += 1;
        let name = format!("late{n}");
        std::fs::write(path("open_g").join(&name), "late")?;
        let end = Instant::now() + Duration::from_secs(5);
        while Instant::now() < end {
            if open.join(&name).exists() {
                return Ok(false);
            }
            thread::sleep(Duration::from_millis(50));
        }
        Ok(true)
    })
}

/// On two computers it often has the same place in the synced folder.
#[test]
fn leynets_own_folder_is_never_synced() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("a/L/leynet")), Device(path("b/L/leynet")));
    std::fs::create_dir_all(path("a/L"))?;
    std::fs::create_dir_all(path("b/L"))?;
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    join(&owner, &laptop, "laptop")?;
    let keys = || -> Result<_> {
        let key = |device: &Device| std::fs::read(device.0.join("identity.key"));
        Ok((key(&owner)?, key(&laptop)?))
    };
    let before = keys()?;
    // One that this program knows nothing about, such as a copy of another
    // profile's.
    std::fs::create_dir(path("a/other"))?;
    for file in ["identity.key", "settings.json", ".leynet-home"] {
        std::fs::copy(owner.0.join(file), path("a/other").join(file))?;
    }
    for inside in ["a/L/leynet", "a/L/leynet/profiles/x", "a/other"] {
        let sync = format!("x={}", path(inside).display());
        let mut up = owner.command(&["up", "--sync", &sync]);
        let mut up = up.stderr(Stdio::piped()).spawn()?;
        // It would run on if it accepted this.
        let ended = wait("the refusal", || Ok(up.try_wait()?.is_some()));
        up.kill()?;
        let output = up.wait_with_output()?;
        ended?;
        let said = String::from_utf8_lossy(&output.stderr);
        let refused = !output.status.success() && said.contains("own folder");
        assert!(refused, "{said}");
    }
    assert!(!owner.0.join("profiles").exists());

    std::fs::write(path("a/hello"), "hello")?;
    std::fs::write(path("b/L/reply"), "reply")?;
    let a = owner.up(&["--sync", &format!("all={}", path("a").display())])?;
    let _b = laptop.up(&["--sync", &format!("all={}", path("b").display())])?;
    for name in ["hello", "two", "three"] {
        std::fs::write(path("a").join(name), name)?;
        wait("other files", || {
            Ok(text(&path("b").join(name)) == name && text(&path("a/L/reply")) == "reply")
        })?;
    }
    assert!(keys()? == before && !path("b/other").exists());
    for folder in ["a/L", "b/L"] {
        let names = ["leynet".to_owned(), "reply".to_owned()];
        assert_eq!(exact_entries(&path(folder))?, names.into());
    }
    let said = a.said();
    assert_eq!(said.matches("LeyNet's own folder").count(), 1, "{said}");
    Ok(())
}

/// Many programs have files with the names and sizes of LeyNet's keys, and other
/// devices can try to send some. Neither may stop the folder, or anything else.
#[test]
fn a_file_like_a_key_stays_where_it_is_and_stops_nothing() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, guest) = (Device(path("owner")), Device(path("guest")));
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    invite(&owner, &guest, "guest", &["--only", "sync:notes"])?;
    let keys = ["identity.key", "app/identity.key", "app/Identity.enc"];
    for (side, size) in [("a", 32), ("b", 96)] {
        std::fs::create_dir_all(path(side).join("app"))?;
        for name in keys {
            std::fs::write(path(side).join(name), side.repeat(size))?;
        }
    }
    std::fs::write(path("b/app/notes"), "notes")?;
    let sync = |side: &str| format!("notes={}", path(side).display());
    let inbox = path("inbox");
    for name in ["first", "second"] {
        // It starts again with these files in the folder.
        let a = owner.up(&["--sync", &sync("a"), "--inbox", &inbox.to_string_lossy()])?;
        let _b = guest.up(&["--sync", &sync("b")])?;
        std::fs::write(path("b/app").join(name), name)?;
        wait("everything else", || {
            Ok(text(&path("a/app").join(name)) == name && text(&path("a/app/notes")) == "notes")
        })?;
        let said = a.said();
        let reason = "the key of a device";
        assert_eq!(said.matches(reason).count(), 1, "{said}");
    }
    for (side, size) in [("a", 32), ("b", 96)] {
        for name in keys {
            assert_eq!(
                text(&path(side).join(name)),
                side.repeat(size),
                "{side}/{name}"
            );
        }
        let list = text(&path(side).join(".leynet-sync.json")).to_lowercase();
        assert!(!list.contains("identity") && list.contains("app/notes"));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_script_stays_executable_and_a_private_file_private() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    join(&owner, &laptop, "laptop")?;
    let (dir_a, dir_b) = (path("a"), path("b"));
    std::fs::create_dir_all(dir_a.join(".git"))?;
    let allow =
        |path: &Path, mode| std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    let mode = |path: &Path| match std::fs::metadata(path) {
        Ok(meta) => meta.permissions().mode() & 0o777,
        Err(_) => 0,
    };
    let all = [
        ("run.sh", 0o755),
        ("diary", 0o600),
        ("tool", 0o700),
        ("text", 0o644),
    ];
    for (name, mode) in all {
        std::fs::write(dir_a.join(name), name)?;
        allow(&dir_a.join(name), mode)?;
    }
    for name in [".env", ".git/config", ".DS_Store"] {
        std::fs::write(dir_a.join(name), "hidden")?;
    }
    let a = owner.up(&["--sync", &format!("notes={}", dir_a.display())])?;
    let b = laptop.up(&["--sync", &format!("notes={}", dir_b.display())])?;
    wait("the files with their rights", || {
        Ok(all
            .iter()
            .all(|(name, wanted)| mode(&dir_b.join(name)) == *wanted))
    })?;
    // In both directions, also without a new content.
    allow(&dir_b.join("run.sh"), 0o644)?;
    allow(&dir_b.join("text"), 0o600)?;
    std::fs::write(dir_b.join("diary"), "a new page")?;
    wait("the new rights", || {
        Ok(mode(&dir_a.join("run.sh")) == 0o644
            && mode(&dir_a.join("text")) == 0o600
            && text(&dir_a.join("diary")) == "a new page")
    })?;
    assert_eq!(mode(&dir_a.join("diary")), 0o600);
    assert_eq!(
        (files_in(&dir_a)?, files_in(&dir_b)?),
        (5, 4),
        "with .git/config"
    );
    // Only who has hidden files hears of them, and only once.
    assert!(!b.said().contains("hidden"), "{}", b.said());
    std::fs::write(dir_a.join(".more"), "hidden")?;
    std::fs::write(dir_a.join("done"), "done")?;
    wait("another scan", || Ok(text(&dir_b.join("done")) == "done"))?;
    let said = a.said();
    let hidden: Vec<_> = said.lines().filter(|l| l.contains("hidden")).collect();
    assert_eq!(hidden.len(), 1, "{said}");
    assert!(hidden[0].contains(" and 2 more"), "{hidden:?}");
    Ok(())
}

#[test]
fn a_lost_list_loses_no_work() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    join(&owner, &laptop, "laptop")?;
    let (dir_a, dir_b) = (path("a"), path("b"));
    std::fs::create_dir(&dir_a)?;
    let sync_a = format!("notes={}", dir_a.display());
    let a = owner.up(&["--sync", &sync_a])?;
    let _b = laptop.up(&["--sync", &format!("notes={}", dir_b.display())])?;
    for version in ["first", "second", "third"] {
        for name in ["note.md", "todo.md"] {
            std::fs::write(dir_a.join(name), version)?;
            wait(version, || Ok(text(&dir_b.join(name)) == version))?;
        }
    }
    std::fs::remove_file(dir_a.join("todo.md"))?;
    wait("the end of the file", || {
        Ok(!dir_b.join("todo.md").exists())
    })?;

    // The list is gone, and somebody goes on working. Then every number that it
    // had given to a change is given again.
    drop(a);
    std::fs::remove_file(dir_a.join(".leynet-sync.json"))?;
    std::fs::write(dir_a.join("note.md"), "an hour of work")?;
    std::fs::write(dir_a.join("todo.md"), "a new list")?;
    let _a = owner.up(&["--sync", &sync_a])?;
    let texts = |dir: &Path| -> Result<BTreeSet<String>> {
        let names = exact_entries(dir)?;
        Ok(names.iter().map(|name| text(&dir.join(name))).collect())
    };
    let all = ["an hour of work", "a new list", "third"].map(str::to_owned);
    wait("everything on both devices", || {
        Ok(texts(&dir_a)? == all.clone().into() && texts(&dir_b)? == all.clone().into())
    })?;
    assert_eq!(text(&dir_a.join("todo.md")), "a new list");
    assert_eq!(text(&dir_b.join("todo.md")), "a new list");
    Ok(())
}

#[test]
fn folders_change_their_case_and_take_the_names_of_files() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    join(&owner, &laptop, "laptop")?;
    let (dir_a, dir_b) = (path("a"), path("b"));
    std::fs::create_dir_all(dir_a.join("Docs/deep"))?;
    std::fs::create_dir(dir_a.join("pack"))?;
    for name in ["Docs/one", "Docs/deep/two", "pack/part", "page"] {
        std::fs::write(dir_a.join(name), name)?;
    }
    let _a = owner.up(&["--sync", &format!("notes={}", dir_a.display())])?;
    let _b = laptop.up(&["--sync", &format!("notes={}", dir_b.display())])?;
    wait("the first files", || Ok(files_in(&dir_b)? == 4))?;

    // The Finder has left hidden files there, which are never synced.
    std::fs::write(dir_b.join("Docs/.DS_Store"), "x")?;
    std::fs::write(dir_b.join("pack/.DS_Store"), "x")?;
    std::fs::rename(dir_a.join("Docs"), dir_a.join("docs"))?;
    std::fs::remove_file(dir_a.join("page"))?;
    std::fs::create_dir(dir_a.join("page"))?;
    std::fs::write(dir_a.join("page/index"), "a folder now")?;
    std::fs::remove_dir_all(dir_a.join("pack"))?;
    std::fs::write(dir_a.join("pack"), "a file now")?;
    wait("the new names", || {
        let names = exact_entries(&dir_b)?;
        let new = ["docs", "pack", "page"].iter().all(|n| names.contains(*n));
        Ok(new
            && files_in(&dir_b)? == 4
            && text(&dir_b.join("docs/one")) == "Docs/one"
            && text(&dir_b.join("docs/deep/two")) == "Docs/deep/two"
            && text(&dir_b.join("page/index")) == "a folder now"
            && text(&dir_b.join("pack")) == "a file now")
    })?;
    // And nothing of it comes back.
    std::fs::write(dir_b.join("done"), "done")?;
    wait("an answer", || Ok(text(&dir_a.join("done")) == "done"))?;
    let names = ["docs", "done", "pack", "page"].map(str::to_owned);
    assert_eq!(exact_entries(&dir_a)?, names.into());
    assert_eq!((files_in(&dir_a)?, files_in(&dir_b)?), (5, 5));
    Ok(())
}

/// A file and a folder, or two folders, whose names differ only in case. Disks that
/// ignore case have room for one of them, so all devices have to agree on it.
#[test]
fn names_that_differ_in_case_end_up_the_same_everywhere() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    join(&owner, &laptop, "laptop")?;
    let (dir_a, dir_b) = (path("a"), path("b"));
    let put = |dir: &Path, name: &str, text: &str| -> Result<()> {
        let file = dir.join(name);
        std::fs::create_dir_all(file.parent().ok_or(Error::other("folder"))?)?;
        std::fs::write(file, text)
    };
    // Nobody is connected when these come.
    put(&dir_a, "g", "a file")?;
    put(&dir_b, "G/x", "in a folder")?;
    for n in 0..300 {
        put(&dir_a, &format!("Docs/{n}"), "the same")?;
        put(&dir_b, &format!("docs/{n}"), "the same")?;
    }
    put(&dir_a, "Docs/ours", "ours")?;
    put(&dir_b, "docs/theirs", "theirs")?;
    put(&dir_a, "h", "moves")?;
    let _a = owner.up(&["--sync", &format!("notes={}", dir_a.display())])?;
    let _b = laptop.up(&["--sync", &format!("notes={}", dir_b.display())])?;
    // Whether the disk tells such names apart. This file is there already.
    let exact = !dir_a.join("DOCS/OURS").exists();
    let all = |dir: &Path| -> Result<BTreeSet<String>> {
        let mut all = exact_entries(dir)?;
        for folder in ["G", "Docs", "docs", "H"] {
            // The name as it is stored.
            if exact_entries(dir)?.contains(folder) {
                let inside = exact_entries(&dir.join(folder))?;
                all.extend(inside.iter().map(|name| format!("{folder}/{name}")));
            }
        }
        Ok(all)
    };
    let same = || -> Result<bool> { Ok(all(&dir_a)? == all(&dir_b)?) };
    let files = if exact { 2 * 301 } else { 302 };
    let done = wait("the same files on both devices", || {
        Ok(same()? && files_in(&dir_a)? == files + 3 && dir_a.join("h").is_file())
    });
    if done.is_err() {
        let (a, b) = (all(&dir_a)?, all(&dir_b)?);
        let only = |a: &BTreeSet<String>, b| a.difference(b).cloned().collect::<Vec<_>>();
        eprintln!(
            "only here: {:?}, only there: {:?}",
            only(&a, &b),
            only(&b, &a)
        );
    }
    done?;
    assert_eq!(text(&dir_a.join("G/x")), "in a folder");
    if exact {
        assert_eq!(text(&dir_b.join("g")), "a file");
    } else {
        let aside = conflict_files(&dir_a, "g")?;
        assert_eq!(aside.len(), 1);
        assert_eq!(text(&dir_b.join(&aside[0])), "a file");
        assert!(exact_entries(&dir_b)?.contains("Docs"));
        assert_eq!(text(&dir_b.join("Docs/ours")), "ours");
        assert_eq!(text(&dir_a.join("Docs/theirs")), "theirs");
    }

    // A file moves into a folder that gets its name.
    std::fs::rename(dir_a.join("h"), dir_a.join("moving"))?;
    std::fs::create_dir(dir_a.join("H"))?;
    std::fs::rename(dir_a.join("moving"), dir_a.join("H/h"))?;
    wait("the move", || {
        Ok(same()? && text(&dir_b.join("H/h")) == "moves" && !exact_entries(&dir_b)?.contains("h"))
    })?;
    assert!(conflict_files(&dir_b, "h")?.is_empty());
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_file_that_the_disk_refuses_is_not_asked_for_again() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    join(&owner, &laptop, "laptop")?;
    let (dir_a, dir_b) = (path("a"), path("b"));
    std::fs::create_dir(&dir_a)?;
    let film = vec![7; 8 << 20];
    std::fs::write(dir_a.join("film"), &film)?;
    let part = dir_b.join(part_name("film", &film));
    let _a = owner.up(&["--sync", &format!("notes={}", dir_a.display())])?;
    // No file of this program may be larger than 2 MiB. It only finds out when
    // it writes one.
    let script = "trap '' XFSZ; ulimit -f 4096; exec \"$0\" \"$@\"";
    let mut shell = Command::new("sh");
    shell.env("LEYNET_HOME", &laptop.0);
    shell.args(["-c", script, env!("CARGO_BIN_EXE_leynet"), "up", "--sync"]);
    let b = Running::start(shell.arg(format!("notes={}", dir_b.display())))?;
    wait("the message", || Ok(b.said().contains("film")))?;
    // News from the other device is a reason to try everything again.
    for n in 0..8 {
        std::fs::write(dir_a.join(format!("small{n}")), "small")?;
        wait("a small file", || {
            for _ in 0..20 {
                assert!(!part.exists(), "it arrives again");
                thread::sleep(Duration::from_millis(5));
            }
            Ok(dir_b.join(format!("small{n}")).exists())
        })?;
    }
    let said = b.said();
    assert_eq!(said.matches("film").count(), 1, "{said}");
    // Another version of it gets its chance.
    std::fs::write(dir_a.join("film"), "a short film")?;
    wait("the short film", || {
        Ok(text(&dir_b.join("film")) == "a short film")
    })
}

/// Local edits that keep the original size and modification time (in-place or
/// atomic replacement) must never be silently overwritten by a peer's edit.
#[test]
fn preserved_mtime_local_edits_preserve_both_versions_everywhere() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    join(&owner, &laptop, "laptop")?;
    let (dir_a, dir_b) = (path("a"), path("b"));
    let (sync_a, sync_b) = (
        format!("notes={}", dir_a.display()),
        format!("notes={}", dir_b.display()),
    );
    std::fs::create_dir(&dir_a)?;
    let fixed = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let set_fixed = |p: &Path| -> Result<()> {
        std::fs::OpenOptions::new()
            .write(true)
            .open(p)?
            .set_modified(fixed)
    };

    std::fs::write(dir_a.join("doc.txt"), b"original")?;
    set_fixed(&dir_a.join("doc.txt"))?;
    std::fs::write(dir_a.join("atomic.txt"), b"original")?;
    set_fixed(&dir_a.join("atomic.txt"))?;
    std::fs::write(dir_a.join("live.txt"), b"original")?;
    set_fixed(&dir_a.join("live.txt"))?;
    std::fs::write(dir_a.join("control.txt"), b"ctrl-1")?;

    let a = owner.up(&["--sync", &sync_a])?;
    let _b = laptop.up(&["--sync", &sync_b])?;
    wait("initial sync", || {
        Ok(text(&dir_b.join("doc.txt")) == "original"
            && text(&dir_b.join("atomic.txt")) == "original"
            && text(&dir_b.join("live.txt")) == "original"
            && text(&dir_b.join("control.txt")) == "ctrl-1")
    })?;

    // 1. Live in-place edit with identical size and restored mtime propagates.
    std::fs::write(dir_a.join("live.txt"), b"live-A11")?;
    set_fixed(&dir_a.join("live.txt"))?;
    wait("live preserved-mtime edit", || {
        Ok(text(&dir_b.join("live.txt")) == "live-A11")
    })?;

    // 2. Offline in-place AND atomic preserved-mtime edits on A vs edits on B.
    drop(a);
    let orig_mtime = std::fs::metadata(dir_a.join("doc.txt"))?.modified()?;
    std::fs::write(dir_a.join("doc.txt"), b"edited-A")?;
    std::fs::OpenOptions::new()
        .write(true)
        .open(dir_a.join("doc.txt"))?
        .set_modified(orig_mtime)?;

    let orig_atomic = std::fs::metadata(dir_a.join("atomic.txt"))?.modified()?;
    let staging = path("atomic-stage.tmp");
    std::fs::write(&staging, b"atomic-A")?;
    std::fs::OpenOptions::new()
        .write(true)
        .open(&staging)?
        .set_modified(orig_atomic)?;
    std::fs::rename(&staging, dir_a.join("atomic.txt"))?;

    std::fs::write(dir_b.join("doc.txt"), b"edited-B")?;
    std::fs::write(dir_b.join("atomic.txt"), b"atomic-B")?;
    std::fs::write(dir_b.join("control.txt"), b"ctrl-2")?;

    let _a = owner.up(&["--sync", &sync_a])?;
    let versions = |dir: &Path, stem: &str| -> Result<BTreeSet<String>> {
        let mut out = BTreeSet::new();
        let main = dir.join(format!("{stem}.txt"));
        if main.is_file() {
            out.insert(text(&main));
        }
        for copy in conflict_files(dir, stem)? {
            out.insert(text(&dir.join(copy)));
        }
        Ok(out)
    };
    let want_doc = BTreeSet::from(["edited-A".to_owned(), "edited-B".to_owned()]);
    let want_atomic = BTreeSet::from(["atomic-A".to_owned(), "atomic-B".to_owned()]);
    wait("both edits preserved on both devices", || {
        Ok(text(&dir_a.join("control.txt")) == "ctrl-2"
            && versions(&dir_a, "doc")? == want_doc
            && versions(&dir_b, "doc")? == want_doc
            && versions(&dir_a, "atomic")? == want_atomic
            && versions(&dir_b, "atomic")? == want_atomic)
    })
}

/// `--sync` must fail closed before creating any directory or `.leynet-sync.json`
/// whenever the target path resolves into a LeyNet home via `..` over non-existent
/// segments or via a directory that only becomes writable/linked after startup.
#[cfg(unix)]
#[test]
fn sync_rejects_dotdot_and_delayed_symlink_traversal_into_leynet_home() -> Result<()> {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    join(&owner, &laptop, "laptop")?;

    // 1. Direct `..` over a missing segment into `owner/injected_sync`.
    let trav = root.path().join("missing/../owner/injected_sync");
    let out = owner
        .command(&["up", "--sync", &format!("evil={}", trav.display())])
        .output()?;
    assert!(!out.status.success(), "`..` sync into home must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("LeyNet's own folder"),
        "expected LeyNet home refusal, got: {stderr}"
    );
    assert!(
        !owner.0.join("injected_sync").exists(),
        "`..` sync traversal must not create directories inside owner home"
    );

    // 2. Read-only directory + `..` traversal into `owner/network`: must fail at
    //    startup before entering `wait_for` and never write `.leynet-sync.json`.
    let ro = path("ro");
    std::fs::create_dir(&ro)?;
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o500))?;
    let delayed_trav = ro.join("missing/../../owner/network");
    let out = owner
        .command(&["up", "--sync", &format!("evil={}", delayed_trav.display())])
        .output()?;
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o700))?;
    assert!(
        !out.status.success(),
        "read-only `..` sync into owner/network must fail at startup"
    );
    assert!(
        !owner.0.join("network/.leynet-sync.json").exists(),
        "must never create .leynet-sync.json inside owner/network"
    );

    // 3. Delayed symlink created after `leynet up` starts waiting for an unwritable
    //    root: when the symlink points into `owner/network`, `open()` must refuse it
    //    and never sync `network.json` to a peer.
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o500))?;
    let late_link = ro.join("late");
    let peer_dir = path("peer_evil");
    let a = owner.up(&["--sync", &format!("evil={}", late_link.display())])?;
    let _b = laptop.up(&["--sync", &format!("evil={}", peer_dir.display())])?;
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o700))?;
    symlink(owner.0.join("network"), &late_link)?;
    wait("delayed symlink refusal", || {
        Ok(a.said().contains("LeyNet's own folder"))
    })?;
    thread::sleep(Duration::from_millis(500));
    assert!(
        !owner.0.join("network/.leynet-sync.json").exists(),
        "delayed symlink must never initialize .leynet-sync.json in owner/network"
    );
    assert!(
        !peer_dir.join("network.json").exists(),
        "delayed symlink must never sync network.json to peer"
    );
    Ok(())
}

/// Creating a LeyNet home inside or above an active `--sync` folder must
/// immediately halt commits & serves, prevent leaking nested key filenames,
/// and report a live `problem` in `leynet status --json`.
#[cfg(unix)]
#[test]
fn runtime_leynet_home_halts_live_sync_blocks_io_and_reports_problem() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let (owner, laptop) = (Device(path("owner")), Device(path("laptop")));
    let lan = format!("127.0.0.1:{}", port()?);
    owner.ok(&["create", "--lan", &lan])?;
    join(&owner, &laptop, "laptop")?;

    let ancestor = path("ancestor");
    let dir_a = ancestor.join("sub/dir_a");
    let dir_b = path("dir_b");
    std::fs::create_dir_all(&dir_a)?;
    std::fs::create_dir_all(&dir_b)?;
    std::fs::write(dir_a.join("seed.txt"), b"seed-content")?;

    let sync_a = format!("docs={}", dir_a.display());
    let sync_b = format!("docs={}", dir_b.display());
    let a = owner.up(&["--sync", &sync_a])?;
    let b = laptop.up(&["--sync", &sync_b])?;
    wait("initial seed sync", || {
        Ok(text(&dir_b.join("seed.txt")) == "seed-content")
    })?;

    // 1. Creating a nested LeyNet home inside `dir_a` must exclude it cleanly
    //    without leaking `runtimehome/identity.key` warnings.
    let nested = Device(dir_a.join("runtimehome"));
    nested.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;
    std::fs::write(dir_a.join("good2.txt"), b"still-good")?;
    wait("good2 syncs while nested home is excluded", || {
        Ok(text(&dir_b.join("good2.txt")) == "still-good")
    })?;
    assert!(!dir_b.join("runtimehome").exists());
    let said_before = a.said();
    assert!(
        !said_before.contains("it can be the key of a device"),
        "nested LeyNet home leaked key filename warning:\n{said_before}"
    );

    // 2. Making an ancestor of `dir_a` a real LeyNet home must halt live sync
    //    immediately and surface `problem` in `leynet status --json`.
    std::fs::set_permissions(&ancestor, std::fs::Permissions::from_mode(0o700))?;
    let ancestor_home = Device(ancestor.clone());
    ancestor_home.ok(&["create", "--lan", &format!("127.0.0.1:{}", port()?)])?;

    wait("status --json surfaces sync problem", || {
        let raw = owner.ok(&["status", "--json"])?;
        let json: serde_json::Value = serde_json::from_str(&raw).map_err(Error::other)?;
        let problem = json["sync"]["docs"]["problem"].as_str().unwrap_or("");
        Ok(problem.contains("LeyNet's own keys") || problem.contains("LeyNet's own folder"))
    })?;

    // 3. Remote writes from `laptop` must NEVER land inside the compromised home.
    std::fs::write(dir_b.join("injected_after_home.txt"), b"pwned")?;
    std::fs::write(dir_b.join("grants.json"), b"{\"pwned\":true}")?;
    thread::sleep(Duration::from_secs(2));
    assert!(
        !dir_a.join("injected_after_home.txt").exists(),
        "remote file was written inside compromised LeyNet home"
    );
    assert!(
        !dir_a.join("grants.json").exists(),
        "remote grants.json was written inside compromised LeyNet home"
    );

    // 4. A fresh peer reconnecting must NEVER be served `seed.txt` from inside it.
    drop(b);
    std::fs::remove_dir_all(&dir_b)?;
    std::fs::create_dir_all(&dir_b)?;
    let _b2 = laptop.up(&["--sync", &sync_b])?;
    thread::sleep(Duration::from_secs(2));
    assert!(
        !dir_b.join("seed.txt").exists(),
        "compromised LeyNet home served seed.txt to peer"
    );
    assert!(
        !dir_b.join("good2.txt").exists(),
        "compromised LeyNet home served good2.txt to peer"
    );
    Ok(())
}
