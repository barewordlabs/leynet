//! Whether a file still fits on a disk.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use super::disk::drive;

/// What stays free for everything else, such as the list of files.
const RESERVE: u64 = 1 << 20;
/// How long an answer counts that takes the system some time.
const MEMORY: Duration = Duration::from_secs(10);
/// The same for the free space, as long as there is more than this left of it
/// after everything that was promised since. Then a small file need not ask again.
const GLANCE: Duration = Duration::from_secs(1);
const PLENTY: u64 = 1 << 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The file system has no files of this size.
    TooLarge,
    NoRoom,
    /// There would be room, but other files are arriving.
    NotNow,
}

/// The room on one disk.
#[derive(Default)]
pub struct Room(Mutex<Plans>);

/// A disk as far as the path of a folder shows it: its number, or on Windows the
/// letter at the start.
type Disks = BTreeMap<(u64, Option<OsString>), Weak<Room>>;

/// The room on the disk of a folder. Synced folders and the inbox share it if they
/// are on the same disk, so that none of them promises what another one needs.
pub fn on(folder: &Path) -> Arc<Room> {
    static DISKS: Mutex<Disks> = Mutex::new(Disks::new());
    let Ok(meta) = folder.symlink_metadata() else {
        return Arc::default();
    };
    let start = folder.components().next();
    let key = (drive(&meta), start.map(|part| part.as_os_str().to_owned()));
    let mut disks = DISKS.lock().unwrap_or_else(PoisonError::into_inner);
    disks.retain(|_, room| room.strong_count() > 0);
    let known = disks.get(&key).and_then(Weak::upgrade);
    known.unwrap_or_else(|| {
        let room = Arc::default();
        disks.insert(key, Arc::downgrade(&room));
        room
    })
}

#[derive(Default)]
struct Plans {
    /// Bytes that are still to arrive.
    promised: u64,
    on_demand: Option<(Instant, u64)>,
    seen: Option<Seen>,
}

/// What a disk said.
struct Seen {
    at: Instant,
    disk: Disk,
    /// What may have been written since, at most.
    spent: u64,
}

/// Room for one file. It ends with this value.
pub struct Promise {
    room: Arc<Room>,
    left: u64,
}

impl Room {
    fn lock(&self) -> MutexGuard<'_, Plans> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Finds room for a file of this size, if so much of it is still to be
    /// written into a folder.
    pub fn promise(
        self: &Arc<Self>,
        folder: &Path,
        size: u64,
        missing: u64,
    ) -> Result<Promise, Refusal> {
        let mut plans = self.lock();
        // Without an answer only trying helps.
        if let Some(disk) = plans.disk(folder, missing) {
            if size > disk.largest {
                return Err(Refusal::TooLarge);
            }
            let alone = missing.saturating_add(RESERVE);
            let all = alone.saturating_add(plans.promised);
            if all > disk.free {
                let free = disk.free.max(plans.on_demand(folder));
                if alone > free {
                    return Err(Refusal::NoRoom);
                } else if all > free {
                    return Err(Refusal::NotNow);
                }
            }
        }
        plans.promised = plans.promised.saturating_add(missing);
        if let Some(seen) = &mut plans.seen {
            seen.spent = seen.spent.saturating_add(missing);
        }
        Ok(Promise {
            room: self.clone(),
            left: missing,
        })
    }
}

impl Plans {
    /// Asks the disk, unless the last answer is recent and leaves no doubt.
    fn disk(&mut self, folder: &Path, missing: u64) -> Option<Disk> {
        if let Some(Seen { at, disk, spent }) = &self.seen
            && at.elapsed() < GLANCE
            && disk.free.saturating_sub(*spent).saturating_sub(missing) > PLENTY
        {
            return Some(*disk);
        }
        self.seen = disk(folder).map(|disk| Seen {
            at: Instant::now(),
            disk,
            spent: self.promised,
        });
        self.seen.as_ref().map(|seen| seen.disk)
    }

    /// macOS keeps some files only as long as nobody needs their room.
    fn on_demand(&mut self, folder: &Path) -> u64 {
        if let Some((at, free)) = self.on_demand
            && at.elapsed() < MEMORY
        {
            return free;
        }
        #[cfg(target_vendor = "apple")]
        let free = super::apple::room_on_demand(folder).unwrap_or(0);
        #[cfg(not(target_vendor = "apple"))]
        let free = {
            let _ = folder;
            0
        };
        self.on_demand = Some((Instant::now(), free));
        free
    }
}

impl Promise {
    /// So much more is on the disk now.
    pub fn spend(&mut self, bytes: usize) {
        let bytes = self.left.min(bytes as u64);
        self.left -= bytes;
        let mut plans = self.room.lock();
        plans.promised = plans.promised.saturating_sub(bytes);
    }
}
impl Drop for Promise {
    fn drop(&mut self) {
        let mut plans = self.room.lock();
        plans.promised = plans.promised.saturating_sub(self.left);
    }
}

/// A disk as the system describes it.
#[derive(Clone, Copy)]
struct Disk {
    free: u64,
    largest: u64,
}

#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
fn describe(path: &Path) -> Option<libc::statfs> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the path ends with a zero, and `info` has room for the answer.
    let done = unsafe { libc::statfs(path.as_ptr(), info.as_mut_ptr()) } == 0;
    // SAFETY: the call succeeded, so it filled `info`.
    done.then(|| unsafe { info.assume_init() })
}

#[cfg(target_vendor = "apple")]
fn is_one_of(info: &libc::statfs, names: &[&str]) -> bool {
    let name = info.f_fstypename.iter().map(|c| c.cast_unsigned());
    let name: Vec<u8> = name.take_while(|c| *c != 0).collect();
    names.iter().any(|known| known.as_bytes() == name)
}

/// Whether the file system tells a name as somebody first asked for it, and not
/// as it is stored. Apple's drivers for FAT and exFAT do.
#[cfg(target_vendor = "apple")]
pub fn echoes_names(path: &Path) -> bool {
    describe(path).is_some_and(|info| is_one_of(&info, &["msdos", "exfat"]))
}

#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
#[allow(clippy::unnecessary_cast)] // These types differ between systems.
fn disk(folder: &Path) -> Option<Disk> {
    let info = describe(folder)?;
    #[cfg(target_vendor = "apple")]
    let fat = is_one_of(&info, &["msdos"]);
    #[cfg(not(target_vendor = "apple"))]
    let fat = info.f_type as u64 == 0x4d44;
    #[cfg(target_vendor = "apple")]
    let block = info.f_bsize as u64;
    // Some file systems count in smaller blocks than they like to transfer.
    #[cfg(not(target_vendor = "apple"))]
    let block = match info.f_frsize as u64 {
        0 => info.f_bsize as u64,
        block => block,
    };
    // Some network drives do not know their size.
    (info.f_blocks > 0).then(|| Disk {
        free: (info.f_bavail as u64).saturating_mul(block),
        largest: if fat { u32::MAX.into() } else { u64::MAX },
    })
}

#[cfg(windows)]
fn disk(folder: &Path) -> Option<Disk> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let path: Vec<u16> = folder.as_os_str().encode_wide().chain([0]).collect();
    let (mut free, mut all) = (0, 0);
    // SAFETY: the path ends with a zero, and both numbers outlive the call.
    let known = unsafe {
        GetDiskFreeSpaceExW(path.as_ptr(), &mut free, &mut all, std::ptr::null_mut()) != 0
    };
    (known && all > 0).then_some(Disk {
        free,
        largest: u64::MAX,
    })
}

#[cfg(not(any(
    windows,
    target_vendor = "apple",
    target_os = "linux",
    target_os = "android"
)))]
fn disk(_: &Path) -> Option<Disk> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_fits_is_asked_for() {
        let dir = tempfile::tempdir().expect("folder");
        let room = Arc::new(Room::default());
        let ask = |size, missing| room.promise(dir.path(), size, missing);
        // No disk has so much, and what is here already needs no room.
        let huge = 1 << 60;
        assert!(ask(huge, 0).is_ok());
        if disk(dir.path()).is_some() {
            assert_eq!(ask(huge, huge).err(), Some(Refusal::NoRoom));
        }
        assert!(room.promise(&dir.path().join("none"), huge, 1).is_ok());
        assert_eq!(room.lock().promised, 0);
    }

    #[test]
    fn an_answer_counts_again_only_while_there_is_plenty() {
        let dir = tempfile::tempdir().expect("folder");
        let answer = |free, age| Seen {
            at: Instant::now().checked_sub(age).unwrap_or_else(Instant::now),
            disk: Disk {
                free,
                largest: 5 * PLENTY,
            },
            spent: 0,
        };
        // A made-up answer shows who was asked.
        let new = |seen: Seen, missing| {
            let mut plans = Plans {
                seen: Some(seen),
                ..Plans::default()
            };
            let disk = plans.disk(dir.path(), missing);
            disk.is_none_or(|disk| disk.largest != 5 * PLENTY)
        };
        assert!(!new(answer(3 * PLENTY, Duration::ZERO), PLENTY));
        assert!(new(answer(3 * PLENTY, Duration::ZERO), 2 * PLENTY));
        assert!(new(answer(PLENTY, Duration::ZERO), 1));
        assert!(new(answer(3 * PLENTY, GLANCE), 1));
        let spent = Seen {
            spent: 2 * PLENTY,
            ..answer(3 * PLENTY, Duration::ZERO)
        };
        assert!(new(spent, 1));

        // Every file that was let in since counts in full.
        let room = Arc::new(Room::default());
        room.lock().seen = Some(answer(3 * PLENTY, Duration::ZERO));
        let one = room.promise(dir.path(), PLENTY, PLENTY).expect("room");
        drop(one);
        assert_eq!(room.lock().seen.as_ref().map(|s| s.spent), Some(PLENTY));
        let limit = room.promise(dir.path(), 6 * PLENTY, 0);
        assert_eq!(limit.err(), Some(Refusal::TooLarge));
    }

    #[test]
    fn everything_on_one_disk_shares_its_room() {
        let (one, two) = (tempfile::tempdir(), tempfile::tempdir());
        let (one, two) = (one.expect("folder"), two.expect("folder"));
        let room = on(one.path());
        assert!(Arc::ptr_eq(&room, &on(two.path())));
        #[cfg(unix)]
        assert!(!Arc::ptr_eq(&room, &on(Path::new("/dev"))));
        assert!(!Arc::ptr_eq(&room, &on(&one.path().join("none"))));
    }

    #[test]
    fn files_that_arrive_together_share_the_room() {
        let dir = tempfile::tempdir().expect("folder");
        let room = Arc::new(Room::default());
        let mut first = room.promise(dir.path(), 9, 9).expect("room");
        room.lock().seen = None;
        room.lock().promised = 1 << 60;
        if disk(dir.path()).is_some() {
            let second = room.promise(dir.path(), 10, 10);
            assert_eq!(second.err(), Some(Refusal::NotNow));
        }
        first.spend(4);
        first.spend(4);
        assert_eq!(room.lock().promised, (1 << 60) - 8);
        drop(first);
        assert_eq!(room.lock().promised, (1 << 60) - 9);
    }
}
