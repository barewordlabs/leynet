//! End-to-end multi-process integration tests for `leynet up --sync NAME=DIR`.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Error, Result, Write};
use std::net::TcpListener;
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
    static USED: std::sync::Mutex<std::collections::BTreeSet<u16>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    let mut held = Vec::new();
    loop {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let p = listener.local_addr()?.port();
        if USED.lock().unwrap_or_else(|e| e.into_inner()).insert(p) {
            return Ok(p);
        }
        held.push(listener);
    }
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
    wait("deletions propagate to owner", || {
        Ok(!dir_a.join("reply.txt").exists()
            && !dir_a.join("nested").join("dir").join("note.md").exists())
    })?;
    assert!(
        !dir_a.join("nested").exists(),
        "empty parent folders should be pruned after remote delete"
    );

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
