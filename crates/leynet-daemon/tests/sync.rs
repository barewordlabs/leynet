//! End-to-end multi-process integration tests for `leynet up --sync NAME=DIR`.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Error, Result, Write};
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
            _ => continue,
        }
    }
    Err(Error::other("no free local test port"))
}

fn wait(what: &str, mut ready: impl FnMut() -> Result<bool>) -> Result<()> {
    // Far more than it takes, because the computer may be busy.
    let end = Instant::now() + Duration::from_secs(120);
    while !ready()? {
        if Instant::now() > end {
            return Err(Error::other(format!("timed out waiting for: {what}")));
        }
        thread::sleep(Duration::from_millis(100));
    }
    Ok(())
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

    // A regular file passed as a sync directory must fail closed immediately.
    let not_a_dir = path("plain.txt");
    std::fs::write(&not_a_dir, b"not a folder")?;
    let bad = owner.run(&["up", "--sync", &format!("notes={}", not_a_dir.display())])?;
    assert!(
        !bad.status.success(),
        "syncing a regular file must fail closed"
    );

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

    // Overlapping sync roots must fail closed before starting.
    let overlap_root = path("overlap");
    let overlap_sub = overlap_root.join("child");
    let bad_overlap = owner.run(&[
        "up",
        "--sync",
        &format!("a={}", overlap_root.display()),
        "--sync",
        &format!("b={}", overlap_sub.display()),
    ])?;
    assert!(
        !bad_overlap.status.success(),
        "overlapping sync roots must fail closed"
    );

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
