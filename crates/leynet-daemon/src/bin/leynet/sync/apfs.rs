//! A recursive APFS generation counter for large folders. It is only a hint.
//! In particular, a hard link can belong to a different counter's tree.
//! Keep FSEvents, directory checks and periodic reconciliation independent.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::disk::{self, MAX_LISTED};
use super::find::verify_root_unchanged;
use super::notices::MAX_PENDING;
use super::{Folder, blocking};

const POLL: Duration = Duration::from_millis(125);
const COMMON: u32 = libc::ATTR_CMN_RETURNED_ATTRS
    | libc::ATTR_CMN_NAME
    | libc::ATTR_CMN_OBJTYPE
    | libc::ATTR_CMN_CHGTIME
    | libc::ATTR_CMN_FILEID;

fn directory(path: &Path) -> io::Result<File> {
    File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW_ANY)
        .open(path)
}

fn attrs(commonattr: u32, forkattr: u32) -> libc::attrlist {
    libc::attrlist {
        bitmapcount: libc::ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr,
        volattr: 0,
        dirattr: 0,
        fileattr: 0,
        forkattr,
    }
}

fn field<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..at.checked_add(N)?)?.try_into().ok()
}

fn generation(dir: &File) -> io::Result<u64> {
    let mut request = attrs(
        libc::ATTR_CMN_RETURNED_ATTRS,
        libc::ATTR_CMNEXT_RECURSIVE_GENCOUNT,
    );
    // Length, five returned attribute bitmaps, and the 64-bit counter.
    let mut bytes = [0u8; 32];
    // SAFETY: the descriptor is live and both output size and request layout
    // match the supplied objects. Decode the packed result without casts.
    let rc = unsafe {
        libc::fgetattrlist(
            dir.as_raw_fd(),
            (&raw mut request).cast(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
            libc::FSOPT_ATTR_CMN_EXTENDED,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let unsupported = || io::Error::from(io::ErrorKind::Unsupported);
    if field(&bytes, 0) != Some(32u32.to_ne_bytes())
        || field(&bytes, 20) != Some(libc::ATTR_CMNEXT_RECURSIVE_GENCOUNT.to_ne_bytes())
    {
        return Err(unsupported());
    }
    Ok(u64::from_ne_bytes(
        field(&bytes, 24).ok_or_else(unsupported)?,
    ))
}

fn enable(dir: &File) -> Option<()> {
    // This changes persistent directory metadata. Only enable it on a
    // user-owned sync root, never a mount point or a path resolved by a shell.
    let meta = dir.metadata().ok()?;
    // SAFETY: geteuid takes no arguments and has no preconditions.
    if meta.uid() != unsafe { libc::geteuid() } || meta.ino() == 2 {
        return None;
    }
    let mut tool = Command::new("/System/Library/Filesystems/apfs.fs/Contents/Resources/apfs.util");
    tool.args(["-M", "."])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let fd = dir.as_raw_fd();
    // SAFETY: the parent retains dir through spawn. Only async-signal-safe
    // fchdir and errno access run after fork. A rename cannot redirect '.'.
    unsafe {
        tool.pre_exec(move || {
            if libc::fchdir(fd) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    tool.status().ok()?.success().then_some(())
}

// Distinguish a volume without recursive counters from a failed sample.
// Never repeatedly run apfs.util when a volume or the owner declines setup.
fn activate(folder: &Folder, read: impl Fn(&File) -> io::Result<u64>) -> io::Result<Option<File>> {
    let dir = directory(&folder.root)?;
    if verify_root_unchanged(&folder.root).is_err()
        || folder.ensure_not_home().is_err()
        || folder.state.blocking_lock().store.check().is_err()
        || disk::place(&dir.metadata()?) != disk::place(&folder.root.symlink_metadata()?)
    {
        return Ok(None);
    }
    if read(&dir)? == 0
        && (std::env::var_os("LEYNET_SYNC_APFS_STATS").is_some_and(|v| v == "0")
            || enable(&dir).is_none()
            || read(&dir)? == 0)
    {
        return Ok(None);
    }
    Ok(Some(dir))
}

fn unsupported(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput | io::ErrorKind::PermissionDenied
    ) || matches!(
        error.raw_os_error(),
        Some(libc::ENOTSUP | libc::ENOTTY | libc::ENOSYS)
    )
}

async fn watch_with(
    folder: Arc<Folder>,
    read: impl Fn(&File) -> io::Result<u64> + Send + Sync + 'static,
) {
    let read = Arc::new(read);
    let mut retry = POLL;
    let dir = loop {
        let (start, sample) = (folder.clone(), read.clone());
        match blocking(move || Ok(activate(&start, &*sample))).await {
            Ok(Ok(Some(dir))) => break dir,
            Ok(Err(error)) if !unsupported(&error) => {
                tokio::time::sleep(retry).await;
                retry = (retry * 2).min(Duration::from_secs(30));
            }
            _ => return,
        }
    };
    poll(folder, dir).await;
}

// Darwin packs fields in attribute order with 4-byte alignment. A name
// reference is relative to the reference itself, not the record start.
struct Item<'a> {
    name: &'a str,
    sec: i64,
    nanos: i64,
    inode: u64,
}

fn record<'a>(bytes: &mut &'a [u8]) -> Option<Option<Item<'a>>> {
    let len = u32::from_ne_bytes(field(bytes, 0)?) as usize;
    let (data, rest) = bytes.split_at_checked(len)?;
    if len < 60 || u32::from_ne_bytes(field(data, 4)?) != COMMON {
        return None;
    }
    *bytes = rest;
    if u32::from_ne_bytes(field(data, 32)?) != 1 {
        // VREG
        return Some(None);
    }
    let start = 24usize.checked_add(u32::from_ne_bytes(field(data, 24)?) as usize)?;
    let size = u32::from_ne_bytes(field(data, 28)?) as usize;
    if start < 60 {
        return None;
    }
    let name = data
        .get(start..start.checked_add(size)?)?
        .strip_suffix(&[0])?;
    let Ok(name) = std::str::from_utf8(name) else {
        return Some(None);
    };
    if name.starts_with('.') || name.contains(['/', '\0']) || name.is_empty() {
        return Some(None);
    }
    Some(Some(Item {
        name,
        sec: i64::from_ne_bytes(field(data, 36)?),
        nanos: i64::from_ne_bytes(field(data, 44)?),
        inode: u64::from_ne_bytes(field(data, 52)?),
    }))
}

fn changes(folder: &Folder, mut emit: impl FnMut(&[String]) -> Option<()>) -> Option<()> {
    folder.ensure_not_home().ok()?;
    folder.state.blocking_lock().store.check().ok()?;
    let paths = folder.folders.lock().ok()?.paths();
    let mut found = Vec::new();
    let mut reported = 0;
    let mut buffer = vec![0u8; 128 * 1024];
    let mut left = MAX_LISTED;
    let mut request = attrs(COMMON, 0);
    let mut path = String::new();
    'folders: for base in paths {
        let Some(prefix) = base.strip_prefix(&folder.root).ok().and_then(Path::to_str) else {
            continue;
        };
        path.clear();
        if !prefix.is_empty() {
            path.push_str(prefix);
            path.push('/');
        }
        let prefix_len = path.len();
        // A subdirectory may have gone away, become unreadable or been
        // replaced by a link. Never follow it or lose hints in other folders.
        let Ok(dir) = directory(&base) else { continue };
        let drive = folder.drive.load(std::sync::atomic::Ordering::Relaxed);
        if !dir.metadata().is_ok_and(|meta| disk::drive(&meta) == drive) {
            continue;
        }
        loop {
            // SAFETY: the opened directory and attrlist stay live for the
            // call. The kernel can write at most buffer.len() bytes.
            let count = unsafe {
                libc::getattrlistbulk(
                    dir.as_raw_fd(),
                    (&raw mut request).cast(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    0,
                )
            };
            if count <= 0 {
                break;
            }
            left = left.checked_sub(usize::try_from(count).ok()?)?;
            let mut bytes = buffer.as_slice();
            // Never hold the shared index across filesystem I/O.
            let state = folder.state.blocking_lock();
            for _ in 0..count {
                let item = match record(&mut bytes) {
                    Some(Some(item)) => item,
                    Some(None) => continue,
                    None => {
                        found.clear();
                        continue 'folders;
                    }
                };
                path.truncate(prefix_len);
                path.push_str(item.name);
                if let Some(entry) = state.index.get(&path)
                    && !entry.entry.deleted
                    && entry
                        .disk
                        .is_none_or(|stamp| !stamp.matches_change(item.inode, item.sec, item.nanos))
                {
                    found.push(path.clone());
                    if reported + found.len() == MAX_PENDING {
                        break;
                    }
                }
            }
            drop(state);
            // Deliver hits without waiting for the rest of a large tree.
            if !found.is_empty() {
                emit(&found)?;
                reported += found.len();
                if reported == MAX_PENDING {
                    return Some(());
                }
                found.clear();
            }
        }
    }
    Some(())
}

// A single edit usually causes a second generation change from appending
// the local journal. Throttle continuous writes only, never that first pair.
#[derive(Default)]
struct Pace {
    consecutive: u8,
}

impl Pace {
    fn delay(&mut self, walked: bool, cost: Duration) -> Duration {
        if !walked {
            self.consecutive = 0;
            return POLL;
        }
        self.consecutive = self.consecutive.saturating_add(1);
        if self.consecutive <= 2 {
            POLL
        } else {
            (cost * 5).clamp(POLL, Duration::from_secs(3))
        }
    }
}

pub(super) async fn watch(folder: Arc<Folder>) {
    watch_with(folder, generation).await;
}

async fn poll(folder: Arc<Folder>, mut dir: File) {
    let active = Arc::new(());
    // Include a first pass to cover writes during setup. Always remember the
    // generation *before* the walk so concurrent writes get another pass.
    let mut last = 0;
    let mut pace = Pace::default();
    loop {
        let check = folder.clone();
        let running = Arc::downgrade(&active);
        let Ok((root, current, cost)) = blocking(move || {
            let current = generation(&dir).ok().filter(|g| *g != 0);
            let start = Instant::now();
            if current.is_some_and(|g| g != last) {
                // Full reconciliation may still be enumerating the tree.
                // Use the same path checks, content hashing and revision
                // guards as a native notice without queuing behind that walk.
                changes(&check, |paths| {
                    if running.strong_count() == 0 {
                        return None;
                    }
                    check.look_changed(paths.iter().cloned().collect()).ok()
                });
            }
            Ok((dir, current, start.elapsed()))
        })
        .await
        else {
            return;
        };
        dir = root;
        // A transient failure must not retire the watcher or advance its cursor.
        let Some(current) = current else {
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        };
        let delay = pace.delay(current != last, cost);
        last = current;
        tokio::time::sleep(delay).await;
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::folder;
    use super::super::{entry::Sha, tests::entry};
    use super::*;
    use crate::Result;
    use std::fs;
    use std::os::unix::fs::{FileExt, symlink};

    #[tokio::test]
    async fn unsupported_counter_stops_after_one_attempt() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = reads.clone();
        let attempt = watch_with(folder, move |_| {
            count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Err(io::Error::from_raw_os_error(libc::ENOTSUP))
        });
        tokio::time::timeout(Duration::from_secs(2), attempt)
            .await
            .map_err(|_| "unsupported counter kept retrying")?;
        assert_eq!(reads.load(std::sync::atomic::Ordering::Relaxed), 1);
        Ok(())
    }

    #[test]
    fn throttle_churn_but_not_the_journal_after_an_edit() {
        let mut pace = Pace::default();
        for _ in 0..5 {
            assert_eq!(pace.delay(true, Duration::from_millis(400)), POLL);
            assert_eq!(pace.delay(true, Duration::from_millis(400)), POLL);
            assert_eq!(
                pace.delay(true, Duration::from_millis(400)),
                Duration::from_secs(2)
            );
            assert_eq!(
                pace.delay(true, Duration::from_secs(4)),
                Duration::from_secs(3)
            );
            assert_eq!(pace.delay(false, Duration::ZERO), POLL);
        }
    }

    #[test]
    fn packed_records_reject_short_lengths_bad_offsets_and_missing_attributes() {
        let mut data = [0u8; 64];
        for (at, value) in [(0, 64), (4, COMMON), (24, 36), (28, 2), (32, 1)] {
            data[at..at + 4].copy_from_slice(&value.to_ne_bytes());
        }
        data[60] = b'a';
        for end in 0..data.len() {
            assert!(record(&mut &data[..end]).is_none());
        }
        let mut bytes = data.as_slice();
        assert_eq!(record(&mut bytes).flatten().map(|i| i.name), Some("a"));
        assert!(bytes.is_empty());
        for at in [0, 4, 24, 28] {
            for value in [0u32, 1, u32::MAX] {
                let mut bad = data;
                bad[at..at + 4].copy_from_slice(&value.to_ne_bytes());
                assert!(record(&mut bad.as_slice()).is_none());
            }
        }
    }

    #[tokio::test]
    async fn bulk_hints_match_only_edited_indexed_files_across_pages() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let nested = folder.root.join("notes");
        fs::create_dir(&nested)?;
        for n in 0..2200 {
            fs::write(nested.join(n.to_string()), b"old")?;
        }
        let accented = folder.root.join("é");
        fs::write(&accented, b"old")?;
        folder.refresh().await?;
        let collect = || {
            let folder = folder.clone();
            blocking(move || {
                let mut hits = Vec::new();
                Ok(changes(&folder, |paths| {
                    hits.extend(paths.iter().map(|p| folder.root.join(p)));
                    Some(())
                })
                .map(|()| hits))
            })
        };
        assert_eq!(collect().await?, Some(Vec::new()));
        let mut expected = vec![accented];
        for n in (0..2200).step_by(97) {
            expected.push(nested.join(n.to_string()));
        }
        for path in &expected {
            let time = path.metadata()?.modified()?;
            let file = File::options().write(true).open(path)?;
            file.write_all_at(b"new", 0)?;
            file.set_modified(time)?;
        }
        fs::write(folder.root.join("unindexed"), b"new")?;
        let mut actual = collect().await?.ok_or("no bulk attributes")?;
        expected.sort();
        actual.sort();
        assert_eq!(actual, expected);
        fs::rename(&nested, folder.root.join("moved"))?;
        symlink(outside.path(), &nested)?;
        fs::write(outside.path().join("0"), b"must not be followed")?;
        assert_eq!(collect().await?, Some(vec![folder.root.join("é")]));
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires a writable APFS volume supporting directory statistics"]
    async fn recursive_counter_alone_reports_in_place_edits() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let path = folder.root.join("nested/edit");
        fs::create_dir(folder.root.join("nested"))?;
        fs::write(&path, b"old")?;
        folder.refresh().await?;
        let root = directory(&folder.root)?;
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = reads.clone();
        let ready = Arc::new(tokio::sync::Notify::new());
        let enabled = ready.clone();
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(watch_with(folder.clone(), move |dir| {
            if count.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0 {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
            let value = generation(dir)?;
            if value != 0 {
                enabled.notify_one();
            }
            Ok(value)
        }));
        tokio::time::timeout(Duration::from_secs(5), ready.notified())
            .await
            .map_err(|_| "counter never recovered from first EIO")?;
        assert!(reads.load(std::sync::atomic::Ordering::Relaxed) >= 2);
        for data in [b"new", b"abc", b"xyz"] {
            let before = generation(&root)?;
            File::options()
                .write(true)
                .open(&path)?
                .write_all_at(data, 0)?;
            assert_ne!(before, generation(&root)?);
            tokio::time::timeout(Duration::from_secs(1), async {
                let mut latest = folder.latest.subscribe();
                while entry(&folder, "nested/edit").await.map(|e| e.sha256) != Some(Sha::of(data)) {
                    latest.changed().await.map_err(|_| "watch stopped")?;
                }
                Ok::<(), &'static str>(())
            })
            .await
            .map_err(|_| "no verified local edit")??;
        }
        tasks.shutdown().await;
        Ok(())
    }
}
