//! An independent macOS notification source for folders that fit in the FD budget.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, ErrorKind};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use tokio::io::{Interest, unix::AsyncFd};

use super::disk::{self, DiskStamp};
use super::find::{Finder, Spot};
use super::index::MAX_FILES;
use super::notices::Pending;
use super::{Folder, blocking};

pub(super) const DEFAULT_FILES: usize = 1_024;
const MIN_RESERVE: usize = 64;
const RESERVE_DIVISOR: usize = 8;
const BATCH: usize = 256;
const STRUCTURE: u32 = libc::NOTE_DELETE | libc::NOTE_LINK | libc::NOTE_RENAME | libc::NOTE_REVOKE;
const CHANGED: u32 = libc::NOTE_WRITE | libc::NOTE_EXTEND | libc::NOTE_ATTRIB;

struct Usage {
    reserved: usize,
    opening: usize,
}

static USED: Mutex<Usage> = Mutex::new(Usage {
    reserved: 0,
    opening: 0,
});

fn configured() -> usize {
    static CONFIGURED: OnceLock<usize> = OnceLock::new();
    *CONFIGURED.get_or_init(|| {
        let Some(value) = std::env::var_os("LEYNET_SYNC_WATCH_FILES") else {
            return DEFAULT_FILES;
        };
        value
            .to_str()
            .and_then(|value| value.parse().ok())
            .unwrap_or_else(|| {
                eprintln!("Invalid LEYNET_SYNC_WATCH_FILES. Using the default file-watch budget.");
                DEFAULT_FILES
            })
    })
}

fn sysctl(name: &std::ffi::CStr) -> Option<usize> {
    let mut value = 0u32;
    let mut size = size_of::<u32>();
    // SAFETY: the result buffer and size point to initialized writable values.
    let status = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&raw mut value).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    (status == 0 && size == size_of::<u32>()).then_some(value as usize)
}

fn headroom(limit: usize, open: usize) -> Option<usize> {
    let reserved = (limit / RESERVE_DIVISOR).max(MIN_RESERVE);
    limit.checked_sub(reserved)?.checked_sub(open)
}

fn descriptor_room() -> Option<usize> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes a valid rlimit. A null proc_pidinfo buffer
    // requests the kernel's conservative estimate of the descriptor list size.
    let bytes = unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
            return None;
        }
        libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDLISTFDS,
            0,
            std::ptr::null_mut(),
            0,
        )
    };
    let bytes = usize::try_from(bytes).ok().filter(|bytes| *bytes > 0)?;
    let open = bytes.div_ceil(size_of::<libc::proc_fdinfo>());
    let process_limit = (limit.rlim_cur as usize).min(sysctl(c"kern.maxfilesperproc")?);
    let process = headroom(process_limit, open)?;
    let system = headroom(sysctl(c"kern.maxfiles")?, sysctl(c"kern.num_files")?)?;
    Some(process.min(system))
}

#[derive(Default)]
struct Grant {
    files: usize,
    opening: usize,
}

impl Grant {
    fn resize(&mut self, needed: usize) -> std::result::Result<(), Capacity> {
        let mut used = USED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let other = used.reserved.saturating_sub(self.files);
        let available = configured().saturating_sub(other).min(MAX_FILES);
        if needed > available {
            return Err(Capacity::Configured { needed, available });
        }
        let extra = needed.saturating_sub(self.files);
        if extra > 0 {
            let remaining = descriptor_room().ok_or(Capacity::System { extra, room: 0 })?;
            // Other folders can be between reserving and opening their files.
            // Counting their reservations here also covers that in-flight work.
            let room = remaining.saturating_sub(used.opening);
            if extra > room {
                return Err(Capacity::System { extra, room });
            }
        }
        used.reserved = other + needed;
        used.opening += extra;
        self.files = needed;
        self.opening += extra;
        Ok(())
    }

    fn opened(&mut self) {
        if self.opening != 0 {
            let mut used = USED
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            used.opening = used
                .opening
                .saturating_sub(std::mem::take(&mut self.opening));
        }
    }
}

impl Drop for Grant {
    fn drop(&mut self) {
        let mut used = USED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        used.reserved = used.reserved.saturating_sub(self.files);
        used.opening = used.opening.saturating_sub(self.opening);
    }
}

enum Capacity {
    Configured { needed: usize, available: usize },
    System { extra: usize, room: usize },
}

impl Capacity {
    fn warn(self, folder: &Folder) {
        let text = match self {
            Self::Configured { needed, available } => format!(
                "Direct file watching needs {needed} descriptors and has a budget of {available}. \
                 Using folder notifications and periodic reconciliation instead."
            ),
            Self::System { extra, room } => format!(
                "Direct file watching needs {extra} more descriptors and the OS has room for {room} with headroom reserved. \
                 Using folder notifications and periodic reconciliation instead."
            ),
        };
        folder.warn_about("direct-watch-capacity".into(), &text);
    }
}

struct Stop(Arc<AtomicBool>);

impl Drop for Stop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

#[derive(Default)]
pub(super) struct Vnodes(Option<Watch>);

impl Vnodes {
    pub fn new(folder: &Folder) -> Self {
        if configured() == 0 {
            return Self(None);
        }
        match Watch::new() {
            Ok(watch) => Self(Some(watch)),
            Err(_) => {
                warn_unavailable(folder);
                Self(None)
            }
        }
    }

    pub async fn refresh(&mut self, folder: &Arc<Folder>) {
        let Some(mut watch) = self.0.take() else {
            return;
        };
        let stop = Stop(Arc::default());
        let (folder, cancelled) = (folder.clone(), stop.0.clone());
        self.0 = blocking(move || {
            watch.refresh(&folder, &cancelled);
            Ok(watch)
        })
        .await
        .ok();
    }

    pub fn uncovered(&self) -> bool {
        self.0.as_ref().is_none_or(|watch| watch.files.is_empty())
    }

    pub fn clear(&mut self) {
        if let Some(watch) = &mut self.0 {
            watch.clear();
        }
    }

    pub async fn receive(&mut self, folder: &Folder) -> Pending {
        let Some(watch) = &mut self.0 else {
            return std::future::pending().await;
        };
        if watch.files.is_empty() {
            return std::future::pending().await;
        }
        match watch
            .queue
            .async_io(Interest::READABLE, |queue| read_events(queue.as_raw_fd()))
            .await
        {
            Ok(events) => watch.changed(events, folder),
            Err(_) => {
                warn_unavailable(folder);
                self.0 = None;
                Pending::Rescan
            }
        }
    }
}

fn warn_unavailable(folder: &Folder) {
    folder.warn_about("direct-watch-unavailable".into(),
        "Direct file watching could not cover the folder. Using filesystem notifications and periodic reconciliation, so in-place edits may take longer.");
}

struct Watch {
    queue: AsyncFd<OwnedFd>,
    files: HashMap<RawFd, (Arc<str>, File)>,
    grant: Grant,
}

impl Watch {
    fn new() -> io::Result<Self> {
        // SAFETY: kqueue creates a new descriptor on success.
        let queue = unsafe { libc::kqueue() };
        if queue < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the descriptor is owned. Closing it removes its event filters.
        let queue = unsafe { OwnedFd::from_raw_fd(queue) };
        // SAFETY: fcntl sets close-on-exec on a live descriptor we own.
        if unsafe { libc::fcntl(queue.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the OwnedFd remains open and always returns the same
        // descriptor while it is registered with the Tokio reactor.
        let queue = unsafe { AsyncFd::register_with_interest(queue, Interest::READABLE) }?;
        Ok(Self {
            queue,
            files: HashMap::new(),
            grant: Grant::default(),
        })
    }

    fn clear(&mut self) {
        self.files.clear();
        self.grant = Grant::default();
    }

    fn refresh(&mut self, folder: &Folder, stopped: &AtomicBool) {
        let mut wanted = {
            let state = folder.state.blocking_lock();
            if state.store.check().is_err() {
                self.clear();
                return;
            }
            let count = state.index.live();
            if count > self.grant.files
                && let Err(capacity) = self.grant.resize(count)
            {
                self.clear();
                capacity.warn(folder);
                return;
            }
            state
                .index
                .iter()
                .filter(|(_, record)| !record.entry.deleted)
                .map(|(path, record)| (path.clone(), record.disk))
                .collect::<HashMap<_, _>>()
        };
        self.files
            .retain(|_, (path, _)| wanted.remove(path).is_some());
        // Release reservations only after closing files removed from the set.
        let _ = self.grant.resize(self.files.len() + wanted.len());
        if wanted.is_empty() {
            self.grant.opened();
            return;
        }
        if self.register(folder, wanted, stopped).is_err() {
            self.clear();
            if !stopped.load(Ordering::Relaxed) {
                warn_unavailable(folder);
            }
        } else {
            self.grant.opened();
        }
    }

    fn register(
        &mut self,
        folder: &Folder,
        wanted: HashMap<Arc<str>, Option<DiskStamp>>,
        stopped: &AtomicBool,
    ) -> io::Result<()> {
        folder
            .ensure_not_home()
            .map_err(|_| io::Error::from(ErrorKind::PermissionDenied))?;
        let mut finder = Finder::new(&folder.root, Arc::new(folder.homes.inside(&folder.root)))
            .on_drive(folder.drive.load(Ordering::Relaxed));
        let mut changes = Vec::with_capacity(BATCH);
        let mut stamps = Vec::with_capacity(BATCH);
        for (path, known) in wanted {
            if stopped.load(Ordering::Relaxed) {
                return Err(io::Error::from(ErrorKind::Interrupted));
            }
            let file = event_file(&mut finder, &path)?;
            let fd = file.as_raw_fd();
            changes.push(filter(fd));
            stamps.push((fd, known));
            self.files.insert(fd, (path, file));
            if changes.len() == BATCH {
                self.register_batch(folder, &changes, &mut stamps)?;
                changes.clear();
            }
        }
        self.register_batch(folder, &changes, &mut stamps)?;
        descriptor_room().ok_or_else(|| io::Error::from(ErrorKind::ResourceBusy))?;
        Ok(())
    }

    fn register_batch(
        &self,
        folder: &Folder,
        changes: &[libc::kevent],
        stamps: &mut Vec<(RawFd, Option<DiskStamp>)>,
    ) -> io::Result<()> {
        apply(self.queue.as_raw_fd(), changes)?;
        // Cover writes between the full scan and registration. Writes after
        // registration will also be reported by kqueue.
        for (fd, known) in stamps.drain(..) {
            let Some((path, file)) = self.files.get(&fd) else {
                return Err(io::Error::from(ErrorKind::NotFound));
            };
            let mut stamp = DiskStamp::of_file(file, &file.metadata()?);
            stamp.rights = stamp.rights.filter(|_| folder.usual.is_some());
            if known.is_some_and(|known| known != stamp) {
                folder.note_changed(path);
            }
        }
        Ok(())
    }

    fn changed(&mut self, events: Vec<(RawFd, u32)>, folder: &Folder) -> Pending {
        let mut paths = std::collections::HashSet::new();
        let mut structural = false;
        for (fd, flags) in events {
            if flags & STRUCTURE != 0 {
                structural |= self.files.remove(&fd).is_some();
            } else if let Some((path, _)) = self.files.get(&fd) {
                paths.insert(path.to_string());
            }
        }
        if structural {
            folder.requeue_recheck(paths);
            Pending::Rescan
        } else {
            Pending::Paths(paths)
        }
    }
}

fn event_file(finder: &mut Finder<'_>, path: &str) -> io::Result<File> {
    let Ok(Spot::File(path, expected)) = finder.look(path) else {
        return Err(io::Error::from(ErrorKind::NotFound));
    };
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_EVTONLY | libc::O_NOFOLLOW_ANY | libc::O_NONBLOCK)
        .open(path)?;
    let actual = file.metadata()?;
    if !actual.is_file() || disk::place(&expected) != disk::place(&actual) {
        return Err(io::Error::from(ErrorKind::NotFound));
    }
    Ok(file)
}

fn filter(fd: RawFd) -> libc::kevent {
    libc::kevent {
        ident: fd as libc::uintptr_t,
        filter: libc::EVFILT_VNODE,
        flags: libc::EV_ADD | libc::EV_CLEAR,
        fflags: CHANGED | STRUCTURE,
        data: 0,
        udata: std::ptr::null_mut(),
    }
}

fn apply(queue: RawFd, changes: &[libc::kevent]) -> io::Result<()> {
    if changes.is_empty() {
        return Ok(());
    }
    // SAFETY: the initialized change list has at most BATCH elements. No
    // event output buffer is requested, so the call only registers filters.
    let result = unsafe {
        libc::kevent(
            queue,
            changes.as_ptr(),
            changes.len() as _,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn read_events(queue: RawFd) -> io::Result<Vec<(RawFd, u32)>> {
    let mut output = [std::mem::MaybeUninit::<libc::kevent>::uninit(); BATCH];
    let timeout = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: kevent initializes exactly the number of records returned into
    // this BATCH-sized buffer. The zero timeout makes the call nonblocking.
    let count = unsafe {
        libc::kevent(
            queue,
            std::ptr::null(),
            0,
            output.as_mut_ptr().cast(),
            BATCH as _,
            &timeout,
        )
    };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    if count == 0 {
        return Err(io::Error::from(ErrorKind::WouldBlock));
    }
    output[..count as usize]
        .iter()
        .map(|event| {
            // SAFETY: kevent initialized this entry.
            let event = unsafe { event.assume_init() };
            if event.flags & libc::EV_ERROR != 0 {
                return Err(io::Error::from_raw_os_error(event.data as _));
            }
            Ok((event.ident as RawFd, event.fflags))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{Duration, Instant};

    use super::super::tests::folder;
    use super::*;
    use crate::Result;

    #[test]
    fn no_queue_still_needs_folder_notifications() {
        assert!(Vnodes::default().uncovered());
    }

    #[test]
    fn fd_headroom_covers_small_and_large_limits() {
        assert_eq!(headroom(64, 1), None);
        assert_eq!(headroom(256, 32), Some(160));
        assert_eq!(headroom(240_000, 100_000), Some(110_000));
    }

    #[tokio::test]
    async fn vnode_reports_an_in_place_write_and_rearms_a_replacement() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let path = folder.root.join("edit");
        fs::write(&path, b"old")?;
        folder.refresh().await?;
        let mut vnodes = Vnodes::new(&folder);
        vnodes.refresh(&folder).await;
        assert_eq!(vnodes.0.as_ref().map(|watch| watch.files.len()), Some(1));

        let started = Instant::now();
        fs::write(&path, b"new")?;
        let wait = Duration::from_secs(2);
        let edit = tokio::time::timeout(wait, vnodes.receive(&folder))
            .await
            .map_err(|_| "direct watcher did not see the write")?;
        assert!(matches!(edit, Pending::Paths(paths) if paths.contains("edit")));
        println!(
            "In-place vnode notification in {:.3}s",
            started.elapsed().as_secs_f64()
        );

        let replacement = folder.root.join(".replacement");
        fs::write(&replacement, b"replacement")?;
        fs::rename(replacement, &path)?;
        let rename = tokio::time::timeout(wait, vnodes.receive(&folder))
            .await
            .map_err(|_| "direct watcher did not see the replacement")?;
        assert!(matches!(rename, Pending::Rescan));
        folder.refresh().await?;
        vnodes.refresh(&folder).await;
        fs::write(&path, b"edited again")?;
        let edit = tokio::time::timeout(wait, vnodes.receive(&folder))
            .await
            .map_err(|_| "direct watcher did not see the write to the replacement")?;
        assert!(matches!(edit, Pending::Paths(paths) if paths.contains("edit")));
        vnodes.clear();
        assert!(
            vnodes
                .0
                .as_ref()
                .is_some_and(|watch| watch.files.is_empty() && watch.grant.files == 0)
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_link_race_leaves_no_partial_registration() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let path = folder.root.join("replaced");
        fs::write(folder.root.join("keep"), b"keep")?;
        fs::write(&path, b"old")?;
        folder.refresh().await?;
        fs::remove_file(&path)?;
        std::os::unix::fs::symlink(outside.path(), &path)?;

        let mut vnodes = Vnodes::new(&folder);
        vnodes.refresh(&folder).await;
        assert!(
            vnodes
                .0
                .as_ref()
                .is_some_and(|watch| watch.files.is_empty() && watch.grant.files == 0)
        );
        Ok(())
    }
}
