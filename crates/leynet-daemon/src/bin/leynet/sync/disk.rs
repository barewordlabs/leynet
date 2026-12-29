//! Reads and writes files so that nothing is half written after a crash.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest;
use leynet_host::Error;
use serde::{Deserialize, Serialize};

use super::entry::{Clock, MAX_DEPTH, MAX_FILE_SIZE, MAX_PATH, Order, Sha, SyncEntry};
use super::find::{Finder, is_link_or_reparse, verify_root_unchanged};
use super::names;
use super::own::{self, Own};
use super::rights::{self, Rights};
use super::store::STATE_FILE;
use crate::home::MARK;
use crate::transfers::file_name;
use crate::{Failure, Result};

const TEMP_PREFIX: &str = ".leynet-sync-";
const TEMP_SUFFIX: &str = ".tmp";
/// The list while it is written again.
const NEXT_LIST: &str = ".leynet-sync.next";
/// The Finder puts one into every folder that somebody looks at.
const FINDER: &str = ".DS_Store";
/// What macOS puts before the name of a file for its attributes, on disks that
/// have no place for them.
const APPLE_DOUBLE: &str = "._";
/// Files that are only partly here yet.
const PART_SUFFIX: &str = ".part";
/// After this time nobody is expected to finish one any more.
const PART_LIFE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// Files and folders in one synced folder that a scan looks at.
pub(super) const MAX_LISTED: usize = 1 << 21;
const CHUNK: usize = 64 * 1024;

/// Why some folders are left out with everything in them.
pub const OWN: &str = "LeyNet's own folder";
pub const DRIVE: &str = "it is on another drive";
/// Why a file is left out that has the name and size of a key.
pub const KEY: &str = "it can be the key of a device";

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiskStampSerde {
    size: u64,
    mtime_secs: u64,
    mtime_nanos: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rights: Option<Rights>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    meta_tag: u32,
}

/// What shows that a file changed, without reading it.
/// Kept at 24 bytes so `Found` stays <= 56 bytes for 100,000-file folders.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "DiskStampSerde", into = "DiskStampSerde")]
pub struct DiskStamp {
    pub size: u64,
    mtime_nanos: u32,
    /// Non-zero 32-bit digest of platform file identity and metadata change
    /// time (Unix `ino`/`ctime`, Windows `nFileIndex`/`ChangeTime`); `0` when absent.
    /// The number of the drive is not part of it, because each time that somebody
    /// plugs it in it can have another one, and all files would be read again.
    meta_tag: u32,
    /// Little-endian 48-bit Unix seconds (valid past year 8,900,000).
    mtime_secs_le: [u8; 6],
    /// `None` if this disk does not keep them.
    pub rights: Option<Rights>,
}

impl From<DiskStampSerde> for DiskStamp {
    fn from(s: DiskStampSerde) -> Self {
        let clamped = s.mtime_secs.min((1u64 << 48) - 1);
        let bytes = clamped.to_le_bytes();
        Self {
            size: s.size,
            mtime_nanos: s.mtime_nanos,
            meta_tag: s.meta_tag,
            mtime_secs_le: [bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]],
            rights: s.rights,
        }
    }
}

impl From<DiskStamp> for DiskStampSerde {
    fn from(s: DiskStamp) -> Self {
        Self {
            size: s.size,
            mtime_secs: s.mtime_secs(),
            mtime_nanos: s.mtime_nanos,
            rights: s.rights,
            meta_tag: s.meta_tag,
        }
    }
}

#[cfg(unix)]
fn unix_tag(inode: u64, seconds: i64, nanos: i64) -> u32 {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(b"leynet/stamp/unix/v1");
    ctx.update(&inode.to_le_bytes());
    ctx.update(&seconds.to_le_bytes());
    ctx.update(&nanos.to_le_bytes());
    let hash = ctx.finish();
    let bytes = hash.as_ref();
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]).max(1)
}

fn meta_tag_of(meta: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        unix_tag(meta.ino(), meta.ctime(), meta.ctime_nsec())
    }
    #[cfg(windows)]
    {
        let Some(created) = meta
            .created()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        else {
            return 0;
        };
        let mut ctx = digest::Context::new(&digest::SHA256);
        ctx.update(b"leynet/stamp/win/v1");
        ctx.update(&created.as_secs().to_le_bytes());
        ctx.update(&created.subsec_nanos().to_le_bytes());
        let hash = ctx.finish();
        let bytes = hash.as_ref();
        let tag = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if tag == 0 { 1 } else { tag }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = meta;
        0
    }
}

#[cfg(windows)]
fn windows_file_tag(file: &File) -> Option<u32> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_BASIC_INFO, FileBasicInfo, GetFileInformationByHandle,
        GetFileInformationByHandleEx,
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    let mut times = FILE_BASIC_INFO::default();
    let (handle, size) = (file.as_raw_handle(), size_of::<FILE_BASIC_INFO>() as u32);
    // SAFETY: `handle` belongs to `file` and stays open for both queries; both
    // output structs match the expected Win32 types and sizes.
    let ok = unsafe {
        GetFileInformationByHandle(handle, &mut info) != 0
            && GetFileInformationByHandleEx(handle, FileBasicInfo, (&raw mut times).cast(), size)
                != 0
    };
    if !ok {
        return None;
    }
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(b"leynet/stamp/win-handle/v1");
    ctx.update(&info.nFileIndexHigh.to_le_bytes());
    ctx.update(&info.nFileIndexLow.to_le_bytes());
    ctx.update(&times.ChangeTime.to_le_bytes());
    let hash = ctx.finish();
    let bytes = hash.as_ref();
    let tag = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    Some(if tag == 0 { 1 } else { tag })
}

#[cfg(windows)]
fn windows_path_tag(path: &Path) -> Option<u32> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    };
    let mut options = OpenOptions::new();
    options.access_mode(FILE_READ_ATTRIBUTES);
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    let file = options.open(path).ok()?;
    windows_file_tag(&file)
}

impl DiskStamp {
    #[cfg(target_os = "macos")]
    pub fn matches_change(&self, inode: u64, seconds: i64, nanos: i64) -> bool {
        self.meta_tag == unix_tag(inode, seconds, nanos)
    }

    pub fn of(meta: &fs::Metadata) -> Self {
        Self::with_tag(meta, meta_tag_of(meta))
    }
    pub fn of_path(path: &Path, meta: &fs::Metadata) -> Self {
        #[cfg(windows)]
        let tag = windows_path_tag(path).unwrap_or_else(|| meta_tag_of(meta));
        #[cfg(not(windows))]
        let tag = {
            let _ = path;
            meta_tag_of(meta)
        };
        Self::with_tag(meta, tag)
    }
    pub fn of_file(file: &File, meta: &fs::Metadata) -> Self {
        #[cfg(windows)]
        let tag = windows_file_tag(file).unwrap_or_else(|| meta_tag_of(meta));
        #[cfg(not(windows))]
        let tag = {
            let _ = file;
            meta_tag_of(meta)
        };
        Self::with_tag(meta, tag)
    }
    fn with_tag(meta: &fs::Metadata, meta_tag: u32) -> Self {
        let since = meta.modified().ok();
        let since = since.and_then(|t| t.duration_since(UNIX_EPOCH).ok());
        let since = since.unwrap_or_default();
        let clamped = since.as_secs().min((1u64 << 48) - 1);
        let bytes = clamped.to_le_bytes();
        Self {
            size: meta.len(),
            mtime_nanos: since.subsec_nanos(),
            meta_tag,
            mtime_secs_le: [bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]],
            rights: Rights::of(meta),
        }
    }
    fn mtime_secs(&self) -> u64 {
        let b = self.mtime_secs_le;
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], 0, 0])
    }
    /// Whether the content is the same, as far as metadata can show.
    pub fn same_file(&self, other: &Self) -> bool {
        let content = |stamp: &Self| {
            (
                stamp.size,
                stamp.mtime_secs_le,
                stamp.mtime_nanos,
                stamp.meta_tag,
            )
        };
        content(self) == content(other)
    }
    /// Whether somebody changed the rights of the file. A disk that does not
    /// keep them has none to compare.
    pub fn other_rights(&self, other: &Self) -> bool {
        self.rights.zip(other.rights).is_some_and(|(a, b)| a != b)
    }
    pub fn mtime_ms(&self) -> u64 {
        let ms = u64::from(self.mtime_nanos / 1_000_000);
        self.mtime_secs().saturating_mul(1000).saturating_add(ms)
    }
    /// Whether the file is so new that another change may not show. Some file
    /// systems keep times in steps of two seconds, and those show no fractions.
    pub fn fresh(&self) -> bool {
        let steps = if self.mtime_nanos == 0 { 2000 } else { 100 };
        now_ms().abs_diff(self.mtime_ms()) <= steps
    }
}

pub fn now_ms() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The disk of a file or folder, and its number there. `None` where the system
/// does not tell.
pub fn place(meta: &fs::Metadata) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

/// The disk that a folder is on. Windows shows a drive inside a folder as a
/// link, so it needs no number.
pub fn drive(meta: &fs::Metadata) -> u64 {
    place(meta).map_or(0, |(drive, _)| drive)
}

/// Tells a file from another one that gets its name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mark {
    place: (u64, u64),
    size: u64,
}

impl Mark {
    /// The number of the file on its disk.
    pub fn number(&self) -> u64 {
        self.place.1
    }
    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn grow(&mut self, bytes: u64) {
        self.size += bytes;
    }
}

/// The mark of a file, and when anything about it changed last.
#[cfg(not(windows))]
pub fn mark(file: &File) -> std::io::Result<(Mark, u64)> {
    let meta = file.metadata()?;
    let mark = Mark {
        place: place(&meta).unwrap_or_default(),
        size: meta.len(),
    };
    #[cfg(unix)]
    let changed = {
        use std::os::unix::fs::MetadataExt;
        let ms = meta
            .ctime()
            .saturating_mul(1000)
            .saturating_add(meta.ctime_nsec() / 1_000_000);
        u64::try_from(ms).unwrap_or(0)
    };
    #[cfg(not(unix))]
    let changed = DiskStamp::of(&meta).mtime_ms();
    Ok((mark, changed))
}

#[cfg(windows)]
pub fn mark(file: &File) -> std::io::Result<(Mark, u64)> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_BASIC_INFO, FileBasicInfo, GetFileInformationByHandle,
        GetFileInformationByHandleEx,
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    let mut times = FILE_BASIC_INFO::default();
    let (handle, size) = (file.as_raw_handle(), size_of::<FILE_BASIC_INFO>() as u32);
    // SAFETY: the handle belongs to `file` and stays open. Both values have the
    // type and size that the calls fill.
    let known = unsafe {
        GetFileInformationByHandle(handle, &mut info) != 0
            && GetFileInformationByHandleEx(handle, FileBasicInfo, (&raw mut times).cast(), size)
                != 0
    };
    if !known {
        return Err(std::io::Error::last_os_error());
    }
    let long = |high: u32, low: u32| u64::from(high) << 32 | u64::from(low);
    let mark = Mark {
        place: (
            info.dwVolumeSerialNumber.into(),
            long(info.nFileIndexHigh, info.nFileIndexLow),
        ),
        size: long(info.nFileSizeHigh, info.nFileSizeLow),
    };
    // Windows counts steps of 100 ns since 1601.
    let ms = times.ChangeTime / 10_000 - 11_644_473_600_000;
    Ok((mark, u64::try_from(ms).unwrap_or(0)))
}

/// The mark of the plain file at a place.
pub fn mark_at(path: &Path) -> std::io::Result<Mark> {
    let plain = |meta: &fs::Metadata| !is_link_or_reparse(meta) && meta.is_file();
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        };
        let mut options = OpenOptions::new();
        options.access_mode(FILE_READ_ATTRIBUTES);
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        options.open(path)?
    };
    #[cfg(windows)]
    let meta = file.metadata()?;
    #[cfg(not(windows))]
    let meta = path.symlink_metadata()?;
    if !plain(&meta) {
        return Err(ErrorKind::NotFound.into());
    }
    #[cfg(windows)]
    return Ok(mark(&file)?.0);
    #[cfg(not(windows))]
    Ok(Mark {
        place: place(&meta).unwrap_or_default(),
        size: meta.len(),
    })
}

/// A file with a temporary name. It is removed unless it gets its final one.
#[derive(Debug)]
pub struct Temp {
    path: Option<PathBuf>,
    /// The content is on its way to the disk.
    flushed: bool,
    /// Who may do what with it, if that is known.
    mode: Option<u32>,
}

impl Temp {
    fn new(path: Option<PathBuf>, mode: Option<u32>) -> Self {
        let flushed = false;
        Self {
            path,
            flushed,
            mode,
        }
    }
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
    /// Starts to write the content, unless the file is small. macOS writes many
    /// small files faster one by one, just before they get their names.
    fn written(&mut self, file: &File, size: u64) -> std::io::Result<()> {
        const SMALL: u64 = 1024 * 1024;
        if !cfg!(target_vendor = "apple") || size > SMALL {
            flush(file)?;
            self.flushed = true;
        }
        Ok(())
    }
    /// Gives the file a name that is free, and never takes the place of another
    /// one. It also gets this mode, if the disk keeps modes. On failure it can be
    /// tried again.
    pub fn persist(&mut self, dest: &Path, mode: Option<u32>) -> std::io::Result<()> {
        self.settle_with(mode, |path| rename_new(path, dest))
    }
    /// The same in the place of the file that is there.
    pub fn replace(&mut self, dest: &Path, mode: Option<u32>) -> std::io::Result<()> {
        self.settle_with(mode, |path| fs::rename(path, dest))
    }
    fn settle_with(
        &mut self,
        mode: Option<u32>,
        rename: impl FnOnce(&Path) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        let path = self.path.as_deref().ok_or(ErrorKind::NotFound)?;
        if let Some(mode) = mode.filter(|mode| self.mode != Some(*mode)) {
            rights::set_mode(&open_nofollow_flush(path)?, mode)?;
            self.mode = Some(mode);
        }
        rename(path)?;
        self.path = None;
        Ok(())
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        if let Some(path) = &self.path {
            let _ = fs::remove_file(path);
        }
    }
}

/// Renames a file or folder. Fails if something has the new name already, even
/// if it came only a moment ago.
pub fn rename_new(from: &Path, to: &Path) -> std::io::Result<()> {
    match rename_if_free(from, to) {
        Err(e) if e.kind() == ErrorKind::Unsupported => {}
        done => return done,
    }
    // This disk cannot do it in one step. A second name for a file takes no
    // other file's place either.
    match fs::hard_link(from, to) {
        Ok(()) => return fs::remove_file(from),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => return Err(e),
        Err(_) => {}
    }
    // FAT and exFAT have no second names. All that is left is to look first.
    if to.symlink_metadata().is_ok() {
        return Err(ErrorKind::AlreadyExists.into());
    }
    fs::rename(from, to)
}

/// The same in one step. `Unsupported` if this disk or system cannot do that.
#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
fn rename_if_free(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let text = |path: &Path| std::ffi::CString::new(path.as_os_str().as_bytes());
    let (from, to) = (text(from)?, text(to)?);
    let (from, to) = (from.as_ptr(), to.as_ptr());
    #[cfg(target_vendor = "apple")]
    // SAFETY: both paths end with a zero and outlive the call.
    let done = unsafe { libc::renamex_np(from, to, libc::RENAME_EXCL) } == 0;
    #[cfg(not(target_vendor = "apple"))]
    // SAFETY: as above. The call reads nothing else. Not every C library has a
    // function for it.
    let done = unsafe {
        let (here, how) = (libc::AT_FDCWD, libc::RENAME_NOREPLACE);
        libc::syscall(libc::SYS_renameat2, here, from, here, to, how)
    } == 0;
    if done {
        return Ok(());
    }
    let e = std::io::Error::last_os_error();
    let lacking = [libc::ENOTSUP, libc::EOPNOTSUPP, libc::EINVAL, libc::ENOSYS];
    match e.raw_os_error().is_some_and(|code| lacking.contains(&code)) {
        true => Err(ErrorKind::Unsupported.into()),
        false => Err(e),
    }
}

#[cfg(windows)]
fn rename_if_free(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::MoveFileExW;
    let wide = |path: &Path| -> Vec<u16> { path.as_os_str().encode_wide().chain([0]).collect() };
    let (from, to) = (wide(from), wide(to));
    // SAFETY: both paths end with a zero and outlive the call. Without a flag it
    // replaces nothing.
    match unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), 0) } {
        0 => Err(std::io::Error::last_os_error()),
        _ => Ok(()),
    }
}

#[cfg(not(any(
    windows,
    target_vendor = "apple",
    target_os = "linux",
    target_os = "android"
)))]
fn rename_if_free(_: &Path, _: &Path) -> std::io::Result<()> {
    Err(ErrorKind::Unsupported.into())
}

/// How much a change has to survive.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Safe {
    /// A power cut may undo it, and nothing is lost by that.
    Later,
    /// A power cut may undo it, but not without everything after it.
    InOrder,
    /// Nothing undoes it any more.
    ForGood,
}

/// Hands a file or folder to the disk. macOS does not wait for the disk's own
/// cache here, which [`settle`] does for many files at once.
fn flush(file: &File) -> std::io::Result<()> {
    #[cfg(target_vendor = "apple")]
    {
        let fd = std::os::fd::AsRawFd::as_raw_fd(file);
        // SAFETY: the descriptor belongs to `file` and stays open.
        if unsafe { libc::fsync(fd) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(target_vendor = "apple"))]
    file.sync_all()
}

/// Makes this file, and everything that was flushed before, that safe.
pub fn settle(file: &File, safe: Safe) -> std::io::Result<()> {
    if safe == Safe::Later {
        return Ok(());
    }
    flush(file)?;
    #[cfg(target_vendor = "apple")]
    {
        let how = match safe {
            Safe::ForGood => libc::F_FULLFSYNC,
            _ => libc::F_BARRIERFSYNC,
        };
        let fd = std::os::fd::AsRawFd::as_raw_fd(file);
        // SAFETY: as above. Neither command takes another argument. A drive or
        // share that knows neither has done all it can.
        if unsafe { libc::fcntl(fd, how) } != 0 {
            let _ = unsafe { libc::fcntl(fd, libc::F_FULLFSYNC) };
        }
    }
    Ok(())
}

/// Puts the content of many files on the disk before anything that follows.
pub fn settle_all<'a>(temps: impl Iterator<Item = &'a mut Temp>) -> std::io::Result<()> {
    let mut last = None;
    for temp in temps {
        let Some(path) = temp.path.as_deref().filter(|_| !temp.flushed) else {
            // The others only need the order (macOS barrier fsync).
            if cfg!(target_vendor = "apple") && last.is_none() {
                last = temp
                    .path
                    .as_deref()
                    .and_then(|p| open_nofollow_read(p).ok());
            }
            continue;
        };
        let file = match open_nofollow_flush(path) {
            Ok(file) => file,
            // Somebody removed it. Only this file fails, when it gets its name.
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        flush(&file)?;
        temp.flushed = true;
        if cfg!(target_vendor = "apple") {
            last = Some(file);
        }
    }
    match last {
        Some(file) if cfg!(target_vendor = "apple") => settle(&file, Safe::InOrder),
        _ => Ok(()),
    }
}

/// Makes the names in a folder survive a power cut.
pub fn flush_folder(folder: &Path) -> std::io::Result<()> {
    if !cfg!(unix) {
        return Ok(());
    }
    match flush(&File::open(folder)?) {
        // Some network drives have no way to ask for this.
        Err(e) if matches!(e.kind(), ErrorKind::InvalidInput | ErrorKind::Unsupported) => Ok(()),
        done => done,
    }
}

/// The same for many folders, and for good. That includes the content of all files
/// that were flushed before.
pub fn settle_names(folders: &BTreeSet<PathBuf>) -> std::io::Result<()> {
    folders.iter().try_for_each(|folder| flush_folder(folder))?;
    match folders.last() {
        // Everywhere else the disk has written them by now.
        Some(folder) if cfg!(target_vendor = "apple") => {
            settle(&File::open(folder)?, Safe::ForGood)
        }
        _ => Ok(()),
    }
}

pub fn nofollow(options: &mut OpenOptions) {
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(options, libc::O_NOFOLLOW);
    #[cfg(not(unix))]
    let _ = options;
}

pub fn open_nofollow_read(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    nofollow(&mut options);
    options.open(path)
}

/// Opens an existing file for `flush` (`fsync` on Unix, `FlushFileBuffers` on
/// Windows, which requires `GENERIC_WRITE` access).
fn open_nofollow_flush(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    if cfg!(windows) {
        options.write(true);
    } else {
        options.read(true);
    }
    nofollow(&mut options);
    options.open(path)
}

pub fn check_plain_file(path: &Path) -> Result<()> {
    match path.symlink_metadata() {
        Ok(meta) if is_link_or_reparse(&meta) || !meta.is_file() => {
            Err("The list of synced files is a symlink or directory.".into())
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// The mode of a file that nobody else may read.
const PRIVATE: u32 = 0o600;

/// Lets nobody else read a file that is created.
fn private(options: &mut OpenOptions) {
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(options, PRIVATE);
    #[cfg(not(unix))]
    let _ = options;
}

/// A name in a folder that no file has.
fn temp_name(parent: &Path) -> Result<PathBuf> {
    let mut raw = [0u8; 8];
    getrandom::fill(&mut raw).map_err(|_| Error::Entropy)?;
    Ok(parent.join(format!("{TEMP_PREFIX}{}{TEMP_SUFFIX}", hex::encode(raw))))
}

/// `kept_private` is for the content of a file that may be private. It gets its
/// final rights together with its name.
pub fn create_temp(parent: &Path, kept_private: bool) -> Result<(Temp, File)> {
    create_temp_at(temp_name(parent)?, kept_private)
}

/// The same with a name that somebody else has chosen.
pub fn create_temp_at(path: PathBuf, kept_private: bool) -> Result<(Temp, File)> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    nofollow(&mut options);
    if kept_private {
        private(&mut options);
    }
    let file = options.open(&path)?;
    let mode = kept_private.then_some(PRIVATE);
    Ok((Temp::new(Some(path), mode), file))
}

/// Parts of files that wait for the rest, by the file that they belong to.
#[derive(Debug, Default)]
pub struct Parts(Mutex<HashMap<String, Vec<Kept>>>);

#[derive(Debug)]
struct Kept {
    path: PathBuf,
    /// Nobody knows it any more after a restart.
    version: Option<Clock>,
}

/// Where the part of one version of a file is.
pub struct PartName {
    path: PathBuf,
    /// What the parts of all versions of the file have in common.
    family: String,
    version: Clock,
}

impl PartName {
    pub fn new(parent: &Path, rel_path: &str, entry: &SyncEntry) -> Self {
        let family = format!("{:.32}", Sha::of(rel_path.as_bytes()).to_string());
        let sha = entry.sha256.to_string();
        let path = parent.join(format!("{TEMP_PREFIX}{family}-{sha:.32}{PART_SUFFIX}"));
        let version = entry.version.clone();
        Self {
            path,
            family,
            version,
        }
    }
}

/// What has arrived of one version of a file. It keeps its name between
/// attempts, and stays when this is dropped before the file is complete.
pub struct Part {
    parts: Arc<Parts>,
    family: String,
    version: Clock,
    path: Option<PathBuf>,
    mode: Option<u32>,
}

impl Part {
    /// Starts over next time.
    pub fn discard(mut self) {
        drop(Temp::new(self.path.take(), None));
    }
    /// Accepts the complete file only with the right digest and size. A wrong one
    /// is removed. `known` is the digest if all of it was seen on arrival.
    pub fn finish(
        mut self,
        mut file: File,
        known: Option<Sha>,
        entry: &SyncEntry,
    ) -> Result<Option<Temp>> {
        let mut temp = Temp::new(self.path.take(), self.mode);
        let found = match known {
            Some(found) => (found, entry.size),
            None => {
                file.rewind()?;
                hash(&mut file)?
            }
        };
        if found != (entry.sha256, entry.size) {
            drop(file);
            return Ok(None);
        }
        set_time(&file, entry.mtime_ms);
        temp.written(&file, entry.size)?;
        Ok(Some(temp))
    }
    /// The same for a small file that is in memory.
    pub fn fill(self, mut file: File, data: &[u8], entry: &SyncEntry) -> Result<Option<Temp>> {
        if let Err(e) = file.write_all(data) {
            // Close it first, so that Windows can remove it.
            drop(file);
            self.discard();
            return Err(e.into());
        }
        self.finish(file, Some(Sha::of(data)), entry)
    }
}
impl Drop for Part {
    fn drop(&mut self) {
        let Some(path) = self.path.take() else {
            return;
        };
        if fs::metadata(&path).is_ok_and(|meta| meta.len() == 0) {
            let _ = fs::remove_file(path);
        } else if let Ok(mut parts) = self.parts.0.lock() {
            let known = parts.entry(self.family.clone()).or_default();
            if known.iter().all(|kept| kept.path != path) {
                let version = Some(self.version.clone());
                known.push(Kept { path, version });
            }
        }
    }
}

/// The file on another device keeps its time here. This is a courtesy.
pub fn set_time(file: &File, mtime_ms: u64) {
    if let Some(time) = UNIX_EPOCH.checked_add(Duration::from_millis(mtime_ms)) {
        let _ = file.set_modified(time);
    }
}

/// The same for a file that is here already.
pub fn set_time_of(path: &Path, mtime_ms: u64) {
    if let Ok(file) = open_nofollow_flush(path) {
        set_time(&file, mtime_ms);
    }
}

impl Parts {
    /// Keeps a complete file that cannot have its place yet, so that it does not
    /// have to arrive again.
    pub fn keep(&self, mut temp: Temp, rel_path: &str, entry: &SyncEntry) {
        let Some((from, parent)) = temp.path().and_then(|path| Some((path, path.parent()?))) else {
            return;
        };
        let name = PartName::new(parent, rel_path, entry);
        if fs::rename(from, &name.path).is_ok() {
            temp.path = None;
            if let Ok(mut parts) = self.0.lock() {
                parts.entry(name.family).or_default().push(Kept {
                    path: name.path,
                    version: Some(name.version),
                });
            }
        }
    }

    /// Removes what nobody needs any more after a file got a new state: every part if
    /// it has ended, and otherwise those of versions that are not newer. A part that
    /// somebody works with is not in here.
    pub fn settle(&self, rel_path: &str, entry: &SyncEntry) {
        let Ok(mut all) = self.0.lock() else { return };
        // Nearly always there are none.
        if all.is_empty() {
            return;
        }
        let PartName { path, family, .. } = PartName::new(Path::new(""), rel_path, entry);
        let Some(parts) = all.get_mut(&family) else {
            return;
        };
        let has = |version: &Clock| {
            let order = entry.version.compare(version);
            matches!(order, Order::Equal | Order::LocalDominates)
        };
        let done = |part: &Kept| {
            let same = part.path.file_name() == path.file_name();
            entry.deleted || same || part.version.as_ref().is_some_and(has)
        };
        for part in parts.extract_if(.., |part| done(part)) {
            let _ = fs::remove_file(part.path);
        }
        if parts.is_empty() {
            all.remove(&family);
        }
    }

    /// How much has arrived of a version so far. For most files there is nothing,
    /// and then the disk need not be asked.
    pub fn have(&self, name: &PartName) -> u64 {
        let known = self
            .0
            .lock()
            .is_ok_and(|all| all.contains_key(&name.family));
        let meta = known.then(|| name.path.symlink_metadata().ok()).flatten();
        meta.map_or(0, |meta| meta.len())
    }

    /// Opens what has arrived of a version so far, for one program at a time,
    /// and tells its length. Parts of other versions of the file are removed.
    pub fn open(
        self: &Arc<Self>,
        PartName {
            path,
            family,
            version,
        }: PartName,
        kept_private: bool,
    ) -> Result<Option<(Part, File, u64)>> {
        let known = self.0.lock().ok().and_then(|mut all| all.remove(&family));
        for other in known.unwrap_or_default().iter().filter(|p| p.path != path) {
            let _ = fs::remove_file(&other.path);
        }
        // Unix opens no link here, and shows afterwards what it opened.
        if !cfg!(unix)
            && let Ok(meta) = path.symlink_metadata()
            && (is_link_or_reparse(&meta) || !meta.is_file())
        {
            return Err(odd_part());
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        nofollow(&mut options);
        if kept_private {
            private(&mut options);
        }
        let mut file = options.open(&path)?;
        if file.try_lock().is_err() {
            return Ok(None);
        }
        let meta = file.metadata()?;
        #[cfg(unix)]
        if std::os::unix::fs::MetadataExt::nlink(&meta) != 1 || !meta.is_file() {
            return Err(odd_part());
        }
        let mut mode = rights::mode(&meta);
        // It may have begun when there was no private file here yet.
        if kept_private && mode.is_some_and(|mode| mode != PRIVATE) {
            rights::set_mode(&file, PRIVATE)?;
            mode = Some(PRIVATE);
        }
        let have = meta.len();
        if have > 0 {
            file.seek(SeekFrom::End(0))?;
        }
        let part = Part {
            parts: self.clone(),
            family,
            version,
            path: Some(path),
            mode,
        };
        Ok(Some((part, file, have)))
    }

    /// Finds what earlier runs left in a folder, and removes what nobody needs.
    pub fn find(root: &Path) -> Self {
        fn walk(dir: &Path, depth: usize, found: &mut HashMap<String, Vec<Kept>>) {
            let Ok(entries) = fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let (Ok(kind), name) = (entry.file_type(), entry.file_name()) else {
                    continue;
                };
                let Some(name) = name.to_str() else {
                    continue;
                };
                if kind.is_dir() && depth < MAX_DEPTH && file_name(name).is_some() {
                    walk(&entry.path(), depth + 1, found);
                }
                let Some(name) = name.strip_prefix(TEMP_PREFIX).filter(|_| kind.is_file()) else {
                    continue;
                };
                let old = || {
                    let changed = entry.metadata().and_then(|m| m.modified());
                    changed.is_ok_and(|at| at.elapsed().is_ok_and(|age| age > PART_LIFE))
                };
                if name.ends_with(TEMP_SUFFIX) || name.ends_with(PART_SUFFIX) && old() {
                    let _ = fs::remove_file(entry.path());
                } else if name.ends_with(PART_SUFFIX)
                    && let Some((family, _)) = name.split_once('-')
                {
                    let (path, version) = (entry.path(), None);
                    let kept = Kept { path, version };
                    found.entry(family.into()).or_default().push(kept);
                }
            }
        }
        let mut found = HashMap::new();
        walk(root, 0, &mut found);
        Self(Mutex::new(found))
    }
}

fn odd_part() -> Failure {
    "Something else has the name of a partial file.".into()
}

/// Reads a whole file. Returns its digest and length.
pub fn hash(file: &mut File) -> Result<(Sha, u64)> {
    let mut sum = digest::Context::new(&digest::SHA256);
    let size = each_chunk(file, |chunk| {
        sum.update(chunk);
        Ok(())
    })?;
    Ok((sum.finish().into(), size))
}

fn each_chunk(file: &mut File, mut use_it: impl FnMut(&[u8]) -> Result<()>) -> Result<u64> {
    let mut buffer = vec![0u8; CHUNK];
    let mut size = 0u64;
    loop {
        let n = match file.read(&mut buffer) {
            Ok(0) => return Ok(size),
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        size += n as u64;
        if size > MAX_FILE_SIZE {
            return Err("Synced file exceeds the 1 TiB limit.".into());
        }
        use_it(buffer.get(..n).unwrap_or_default())?;
    }
}

/// Copies a file that is here under another name, if it has the right content.
pub fn copy(from: &mut File, parent: &Path, entry: &SyncEntry) -> Result<Option<Temp>> {
    let (mut temp, mut to) = create_temp(parent, true)?;
    let mut sum = digest::Context::new(&digest::SHA256);
    let size = each_chunk(from, |chunk| {
        sum.update(chunk);
        Ok(to.write_all(chunk)?)
    })?;
    if (Sha::from(sum.finish()), size) != (entry.sha256, entry.size) {
        return Ok(None);
    }
    set_time(&to, entry.mtime_ms);
    temp.written(&to, size)?;
    Ok(Some(temp))
}

/// Changes how the name of a file is spelled. Fails if the new name leads to
/// another file. Each file system has its own idea of which names are the same.
pub fn respell(from: &Path, to: &Path) -> Result<()> {
    let taken = || Err("Another file has the new name of a synced file.".into());
    let exists = || to.symlink_metadata().is_ok();
    if cfg!(any(windows, target_vendor = "apple")) {
        if !exists() {
            return Ok(rename_new(from, to)?);
        } else if mark_at(to).ok() != Some(mark_at(from)?) {
            return taken();
        }
        return Ok(fs::rename(from, to)?);
    }
    // Linux does nothing if both names lead to the same file, so this takes two
    // steps. The name in between is no temporary one: if a crash leaves the file
    // there, the next scan has to find it.
    let mut raw = [0u8; 4];
    getrandom::fill(&mut raw).map_err(|_| Error::Entropy)?;
    let between = from.with_file_name(format!("renaming-{}", hex::encode(raw)));
    rename_new(from, &between)?;
    let done = rename_new(&between, to);
    if done.is_err() {
        rename_new(&between, from)?;
    }
    match done {
        Err(e) if e.kind() == ErrorKind::AlreadyExists => taken(),
        done => Ok(done?),
    }
}

/// Removes a folder in which nothing is left but what systems put into every
/// folder. If there is more, it stays as it is, and the answer is false.
pub fn remove_leftovers(folder: &Path) -> std::io::Result<bool> {
    fn look(
        folder: PathBuf,
        files: &mut Vec<PathBuf>,
        folders: &mut Vec<PathBuf>,
    ) -> std::io::Result<bool> {
        let (mut names, mut attributes) = (HashSet::new(), Vec::new());
        for entry in fs::read_dir(&folder)? {
            let entry = entry?;
            let (kind, name) = (entry.file_type()?, entry.file_name());
            let name = name.to_string_lossy().into_owned();
            // The temporary files belong to files that are gone.
            let junk = name == FINDER || name.starts_with(TEMP_PREFIX);
            if kind.is_dir() && !kind.is_symlink() {
                if !look(entry.path(), files, folders)? {
                    return Ok(false);
                }
            } else if kind.is_file() && junk {
                files.push(entry.path());
            } else if kind.is_file()
                && let Some(of) = name.strip_prefix(APPLE_DOUBLE)
            {
                attributes.push((of.to_owned(), entry.path()));
                continue;
            } else {
                return Ok(false);
            }
            names.insert(name);
        }
        // They go with what they belong to. Without that, somebody may need them.
        for (of, path) in attributes {
            let of_junk = of == FINDER || of.starts_with(TEMP_PREFIX);
            if !of_junk && !names.contains(&of) {
                return Ok(false);
            }
            files.push(path);
        }
        folders.push(folder);
        Ok(true)
    }
    let (mut files, mut folders) = (Vec::new(), Vec::new());
    if !look(folder.to_owned(), &mut files, &mut folders)? {
        return Ok(false);
    }
    // The system removes the attributes of a file with it.
    files.iter().try_for_each(|f| match remove_file(f) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        done => done,
    })?;
    // This fails if something came in the meantime.
    folders.iter().try_for_each(|f| remove_dir(f))?;
    Ok(true)
}

/// Removes a file of a person. Its name can have come from the disk or from the list.
pub fn remove_file(path: &Path) -> std::io::Result<()> {
    by_name(path, |path| fs::remove_file(path))
}

/// The same for an empty folder.
pub fn remove_dir(path: &Path) -> std::io::Result<()> {
    by_name(path, |path| fs::remove_dir(path))
}

/// Apple's driver for exFAT finds a file under both forms of its name, but removes it
/// only under the one that it got. It does not tell which one that is.
fn by_name(path: &Path, act: impl Fn(&Path) -> std::io::Result<()>) -> std::io::Result<()> {
    let done = act(path);
    let other = || names::other_form(path.file_name()?.to_str()?);
    match &done {
        Err(e) if e.kind() == ErrorKind::NotFound && path.symlink_metadata().is_ok() => {
            other().map_or(done, |other| act(&path.with_file_name(other)))
        }
        _ => done,
    }
}

/// Gives a file a second name, and never takes the place of another file.
pub fn keep_aside(path: &Path, aside: &Path) -> Result<()> {
    match fs::hard_link(path, aside) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Err(e.into()),
        // Some file systems have no second names. Then the file moves.
        Err(_) => Ok(rename_new(path, aside)?),
    }
}

#[derive(Clone, Debug)]
pub struct Found {
    // A folder can have 100,000 files, so these take no more room than needed.
    pub path: Box<str>,
    pub stamp: DiskStamp,
    /// The path in the form that others use, if the disk has another one.
    pub usual: Option<Box<str>>,
}

/// The files in a folder, without having read them.
#[derive(Debug, Default)]
pub struct Listing {
    /// Sorted by path.
    pub files: Vec<Found>,
    /// Files and folders that are there but not synced.
    pub skipped: BTreeSet<String>,
    /// Why something is not synced, how often, and one example.
    pub left_out: BTreeMap<&'static str, (usize, String)>,
    /// Hidden files and folders, which are never synced: how many, and one of
    /// them.
    pub hidden: Option<(usize, String)>,
    /// Something could not be read, so a missing file may still be there.
    pub partial: bool,
    /// Folders that are never synced, with everything in them.
    pub away: Vec<String>,
    /// Those of them that belong to LeyNet.
    pub homes: Vec<String>,
    pub folders: Folders,
}

/// When entries last came or went in each folder. Looking at this again costs
/// far less than looking at every file.
#[derive(Debug, Default)]
pub struct Folders(Vec<(PathBuf, Option<SystemTime>)>);

impl Folders {
    #[cfg(target_os = "macos")]
    pub fn paths(&self) -> Vec<PathBuf> {
        self.0.iter().map(|(path, _)| path.clone()).collect()
    }

    pub fn changed(&self) -> bool {
        self.0.iter().any(|(path, time)| *time != changed_at(path))
    }
}
fn changed_at(folder: &Path) -> Option<SystemTime> {
    folder.symlink_metadata().and_then(|m| m.modified()).ok()
}

/// A name for the terminal.
pub fn shown(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(120).collect()
}

/// Looks at a folder with everything in it.
struct Walk<'a> {
    own: &'a Own,
    /// Whether the disk keeps the rights of files.
    rights: bool,
    /// The disk of the synced folder.
    drive: u64,
    seen: usize,
    out: Listing,
}

impl Walk<'_> {
    fn skip(&mut self, path: &str, why: &'static str) {
        if !why.is_empty() {
            let example = || (0, path.to_owned());
            self.out.left_out.entry(why).or_insert_with(example).0 += 1;
        }
        if let Cow::Owned(form) = names::composed(path) {
            self.out.skipped.insert(form);
        }
        self.out.skipped.insert(path.to_owned());
    }

    /// Counts a hidden file, unless it is one of this program.
    fn hide(&mut self, path: String, name: &str) {
        // On some disks macOS keeps the attributes of a file next to it.
        let of = name.strip_prefix(APPLE_DOUBLE).unwrap_or(name);
        if of == STATE_FILE || of.starts_with(TEMP_PREFIX) || of == NEXT_LIST {
            return;
        }
        let (count, example) = self.out.hidden.get_or_insert((0, String::new()));
        *count += 1;
        // These are everywhere, so another one says more.
        let usual = |path: &str| {
            let name = path.rsplit('/').next().unwrap_or(path);
            name == FINDER || name.starts_with(APPLE_DOUBLE)
        };
        if example.is_empty() || usual(example) && !usual(name) {
            *example = path;
        }
    }

    /// Leaves out a folder that is none of this folder's business.
    fn stay_away(&mut self, folder: &str, why: &'static str) {
        self.skip(folder, why);
        self.out.away.push(folder.to_owned());
        if why == OWN {
            self.out.homes.push(folder.to_owned());
        }
    }

    /// `usual` is the path of the folder in the form that others use, if it is
    /// not the same.
    fn folder(&mut self, dir: &Path, prefix: &str, usual: Option<&str>, depth: usize) {
        let meta = dir.symlink_metadata().ok();
        if !prefix.is_empty() {
            if self.own.covers(prefix)
                || meta.as_ref().is_some_and(|meta| self.own.is(meta))
                || own::is_home(dir)
            {
                return self.stay_away(prefix, OWN);
            }
            // It can go away at any time, and its files would look deleted.
            if meta.as_ref().is_some_and(|meta| drive(meta) != self.drive) {
                return self.stay_away(prefix, DRIVE);
            }
        }
        // The time is from before reading, so that no change falls between the
        // two.
        let time = meta.and_then(|meta| meta.modified().ok());
        let before_folders = self.out.folders.0.len();
        self.out.folders.0.push((dir.to_owned(), time));
        let Ok(entries) = fs::read_dir(dir) else {
            // Whatever is in there stays as it was.
            self.out.partial |= prefix.is_empty();
            return self.skip(prefix, "the folder cannot be read");
        };
        let before = self.out.files.len();
        for entry in entries {
            self.seen += 1;
            if self.seen > MAX_LISTED {
                self.out.partial = true;
                return;
            }
            let Ok((entry, kind)) = entry.and_then(|e| e.file_type().map(|kind| (e, kind))) else {
                self.out.partial = true;
                continue;
            };
            let name = entry.file_name();
            if name == *MARK && !prefix.is_empty() && own::is_home(dir) {
                self.out.files.truncate(before);
                self.out.folders.0.truncate(before_folders);
                return self.stay_away(prefix, OWN);
            }
            let text = name.to_string_lossy();
            let join = |folder: &str, name: &str| match folder {
                "" => name.to_owned(),
                _ => format!("{folder}/{name}"),
            };
            let path = join(prefix, &text);
            let form = names::composed(&text);
            let other = usual.is_some() || matches!(form, Cow::Owned(_));
            let usual = other.then(|| join(usual.unwrap_or(prefix), &form));
            if name.to_str().is_none_or(|name| file_name(name).is_none()) {
                match name.as_encoded_bytes().starts_with(b".") {
                    true => self.hide(path, &text),
                    false => self.skip(&path, "the name does not work on every system"),
                }
            } else if kind.is_symlink() {
                self.skip(&path, "a symlink");
            } else if kind.is_dir() {
                if depth >= MAX_DEPTH {
                    self.skip(&path, "too many folders inside each other");
                } else {
                    self.folder(&entry.path(), &path, usual.as_deref(), depth + 1);
                }
            } else if !kind.is_file() {
                self.skip(&path, "");
            } else if path.len() > MAX_PATH {
                // Each part and their number were checked on the way.
                self.skip(&path, "the name with all folders is too long");
            } else {
                match entry.path().symlink_metadata() {
                    Ok(meta) if meta.len() > MAX_FILE_SIZE => {
                        self.skip(&path, "larger than 1 TiB");
                    }
                    Ok(meta) if own::is_key(&path, meta.len()) => self.skip(&path, KEY),
                    Ok(meta) if !is_link_or_reparse(&meta) && meta.is_file() => {
                        let mut stamp = DiskStamp::of_path(&entry.path(), &meta);
                        stamp.rights = stamp.rights.filter(|_| self.rights);
                        self.out.files.push(Found {
                            path: path.into(),
                            stamp,
                            usual: usual.map(Into::into),
                        });
                    }
                    _ => self.skip(&path, ""),
                }
            }
        }
    }
}

/// Everything below one folder of a synced folder.
pub fn list_below(root: &Path, folder: &str, own: &Own, rights: bool) -> Result<Listing> {
    let mut walk = Walk {
        own,
        rights,
        drive: drive(&root.symlink_metadata()?),
        seen: 0,
        out: Listing::default(),
    };
    let parts = || folder.split('/').filter(|part| !part.is_empty());
    let mut dir = root.to_owned();
    dir.extend(parts());
    let usual = names::composed(folder);
    let usual = Some(&*usual).filter(|usual| *usual != folder);
    walk.folder(&dir, folder, usual, parts().count());
    // The disk can have changed under the walk.
    if drive(&root.symlink_metadata()?) != walk.drive {
        return Err("A synced folder moved on disk while it was read.".into());
    }
    Ok(walk.out)
}

/// `rights` tells whether the disk keeps the rights of files.
pub fn list(root: &Path, own: &Own, rights: bool) -> Result<Listing> {
    verify_root_unchanged(root)?;
    if root.ancestors().any(own::is_home) {
        return Err("A synced folder holds LeyNet's own keys now.".into());
    }
    let mut out = list_below(root, "", own, rights)?;
    out.files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

/// Reads a file that a scan found. `None` if it is changing at the moment. The
/// next scan tries again.
pub fn read_found(finder: &mut Finder, found: &Found) -> Result<Option<(Sha, bool)>> {
    let opened = finder.open_listed(&found.path)?;
    let same =
        |file: &File, meta: &fs::Metadata| DiskStamp::of_file(file, meta).same_file(&found.stamp);
    let Some((_, mut file, _)) = opened.filter(|(_, file, meta)| same(file, meta)) else {
        return Ok(None);
    };
    // Ask before reading: what is written while this reads counts as new.
    let fresh = found.stamp.fresh();
    let (sha, size) = hash(&mut file)?;
    let same = same(&file, &file.metadata()?) && size == found.stamp.size;
    Ok(same.then_some((sha, fresh)))
}

#[cfg(test)]
pub mod tests {
    use super::super::entry::tests::{A, B, live};
    use super::super::find::init_sync_root;
    use super::*;

    fn names(dir: &Path) -> Result<Vec<String>> {
        let mut all = Vec::new();
        for entry in fs::read_dir(dir)? {
            all.push(entry?.file_name().to_string_lossy().into_owned());
        }
        all.sort();
        Ok(all)
    }
    /// What is left somewhere in a folder of a file that did not arrive completely.
    pub fn a_part_in(dir: &Path) -> Option<PathBuf> {
        fs::read_dir(dir).ok()?.flatten().find_map(|entry| {
            let (path, name) = (entry.path(), entry.file_name());
            if path.is_dir() {
                return a_part_in(&path);
            }
            name.to_string_lossy()
                .starts_with(TEMP_PREFIX)
                .then_some(path)
        })
    }
    fn part(dir: &Path, name: &str, data: &[u8]) -> PartName {
        PartName::new(dir, name, &entry(data, 1))
    }
    fn open(parts: &Arc<Parts>, dir: &Path, name: &str, data: &[u8]) -> Result<(Part, File, u64)> {
        let open = parts.open(part(dir, name, data), false)?;
        Ok(open.ok_or("somebody else has it")?)
    }
    fn entry(data: &[u8], mtime_ms: u64) -> SyncEntry {
        live(data, mtime_ms, A, &[(A, 1)])
    }

    #[test]
    fn a_partial_file_has_one_user_and_older_versions_end() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (dir, parts) = (dir.path(), Arc::new(Parts::default()));
        let (part, mut file, have) = open(&parts, dir, "a/b.iso", b"old")?;
        assert_eq!(have, 0);
        file.write_all(b"begun")?;
        let busy = parts.open(self::part(dir, "a/b.iso", b"old"), false)?;
        assert!(busy.is_none());
        drop((part, file));
        let old = names(dir)?;
        assert_eq!(old.len(), 1);
        // After a restart as well.
        let parts = Arc::new(Parts::find(dir));
        let (part, file, have) = open(&parts, dir, "a/b.iso", b"old")?;
        assert_eq!(have, 5);
        drop((part, file));
        // Another file keeps its own, whatever happens to this one.
        let (other, mut file, _) = open(&parts, dir, "a/c.iso", b"old")?;
        file.write_all(b"c")?;
        drop((other, file));
        let (part, file, have) = open(&parts, dir, "a/b.iso", b"new")?;
        assert_eq!(have, 0);
        assert!(!names(dir)?.contains(&old[0]) && names(dir)?.len() == 2);
        // Nothing arrived, so nothing stays.
        drop((part, file));
        assert_eq!(names(dir)?.len(), 1);

        // Only an old one is given up.
        fs::write(dir.join(".leynet-sync-0011.tmp"), b"x")?;
        Parts::find(dir);
        let left = names(dir)?;
        assert_eq!(left.len(), 1);
        let long_ago = SystemTime::now() - PART_LIFE - Duration::from_secs(60);
        let part = OpenOptions::new().write(true).open(dir.join(&left[0]))?;
        part.set_modified(long_ago)?;
        Parts::find(dir);
        assert!(names(dir)?.is_empty());
        Ok(())
    }

    #[test]
    fn a_complete_file_is_checked_and_keeps_its_time() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (dir, parts) = (dir.path(), Arc::new(Parts::default()));
        let time = 1_000_000_000_123;
        let good = entry(b"content", time);
        for (data, known, kept) in [
            (&b"content"[..], Some(good.sha256), true),
            (b"content", None, true),
            (b"damaged", None, false),
            (b"damaged", Some(Sha::of(b"damaged")), false),
        ] {
            let (part, mut file, _) = open(&parts, dir, "x", b"content")?;
            file.write_all(data)?;
            let done = part.finish(file, known, &good)?;
            assert_eq!(done.is_some(), kept);
            if let Some(mut temp) = done {
                let dest = dir.join("x");
                temp.persist(&dest, None)?;
                assert_eq!(fs::read(&dest)?, data);
                assert_eq!(DiskStamp::of(&fs::metadata(&dest)?).mtime_ms(), time);
                fs::remove_file(dest)?;
            }
            assert!(names(dir)?.is_empty());
        }
        // The right content under a wrong size is not what the list will say.
        let (part, mut file, _) = open(&parts, dir, "x", b"content")?;
        file.write_all(b"content")?;
        let short = SyncEntry { size: 3, ..good };
        assert!(part.finish(file, None, &short)?.is_none());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_partial_file_is_never_a_link_to_another_file() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (dir, parts) = (dir.path(), Arc::new(Parts::default()));
        let target = dir.join("private.txt");
        fs::write(&target, b"mine")?;
        let (part, mut file, _) = open(&parts, dir, "x", b"x")?;
        file.write_all(b"1")?;
        drop((part, file));
        let all = names(dir)?;
        let path = dir.join(
            all.iter()
                .find(|n| n.ends_with(PART_SUFFIX))
                .ok_or("part")?,
        );
        for hard in [false, true] {
            fs::remove_file(&path)?;
            if hard {
                fs::hard_link(&target, &path)?;
            } else {
                std::os::unix::fs::symlink(&target, &path)?;
            }
            assert!(parts.open(self::part(dir, "x", b"x"), false).is_err());
        }
        // Something that is no file at all.
        fs::remove_file(&path)?;
        fs::create_dir(&path)?;
        assert!(parts.open(self::part(dir, "x", b"x"), false).is_err());
        assert_eq!(fs::read(&target)?, b"mine");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_file_has_its_mode_before_it_has_its_name() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("diary.txt");
        let mode = |path: &Path| -> Result<_> { Ok(rights::mode(&fs::metadata(path)?)) };
        for wanted in [0o600, 0o755, 0o600] {
            let (mut temp, mut file) = create_temp(dir.path(), true)?;
            file.write_all(b"new")?;
            assert_eq!(mode(temp.path().ok_or("path")?)?, Some(0o600));
            temp.replace(&dest, Some(wanted))?;
            assert_eq!(mode(&dest)?, Some(wanted));
        }
        // A copy is private until it is known who may read it.
        let new = entry(b"new", 5);
        let copied = copy(&mut File::open(&dest)?, dir.path(), &new)?;
        let copied = copied.ok_or("no copy")?;
        assert_eq!(mode(copied.path().ok_or("path")?)?, Some(0o600));
        let larger = SyncEntry {
            size: 4,
            ..new.clone()
        };
        for wrong in [entry(b"x", 5), larger] {
            assert!(copy(&mut File::open(&dest)?, dir.path(), &wrong)?.is_none());
        }
        Ok(())
    }

    /// Somebody can save a file with this name in the very last moment.
    #[test]
    fn nothing_that_came_first_is_ever_replaced() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let at = |name: &str| dir.path().join(name);
        fs::write(at("mine"), b"mine")?;
        fs::create_dir(at("folder"))?;
        for taken in ["mine", "folder"] {
            let (mut temp, mut file) = create_temp(dir.path(), false)?;
            file.write_all(b"theirs")?;
            drop(file);
            let Err(e) = temp.persist(&at(taken), None) else {
                panic!("{taken} is taken");
            };
            assert_eq!(e.kind(), ErrorKind::AlreadyExists);
            // It can still have another name.
            temp.persist(&at(&format!("beside-{taken}")), None)?;
            assert_eq!(fs::read(at(&format!("beside-{taken}")))?, b"theirs");
        }
        assert_eq!(fs::read(at("mine"))?, b"mine");
        // The same for whole folders.
        fs::create_dir(at("empty"))?;
        assert!(rename_new(&at("folder"), &at("empty")).is_err());
        rename_new(&at("folder"), &at("moved"))?;
        let names = ["beside-folder", "beside-mine", "empty", "mine", "moved"];
        assert_eq!(self::names(dir.path())?, names);
        // Here it is one step, which the check above cannot show.
        #[cfg(any(target_vendor = "apple", target_os = "linux"))]
        assert!(rename_if_free(&at("moved"), &at("again")).is_ok());
        Ok(())
    }

    #[test]
    fn a_listing_says_what_it_leaves_out_and_notices_new_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = init_sync_root(dir.path())?;
        let deep = &vec!["d"; MAX_DEPTH].join("/");
        fs::create_dir_all(root.join(deep).join("9"))?;
        for name in ["b.txt", "a/x", "a-b", ".hidden", &format!("{deep}/ok")] {
            let path = root.join(name);
            fs::create_dir_all(path.parent().ok_or("parent")?)?;
            fs::write(path, b"x")?;
        }
        if cfg!(unix) {
            fs::write(root.join("what?.txt"), b"x")?;
            fs::write(root.join("why?.txt"), b"x")?;
        }
        fs::create_dir(root.join(".git"))?;
        for name in [
            ".git/config",
            "._.leynet-sync.json",
            "a/._x",
            STATE_FILE,
            ".leynet-sync-12.tmp",
            "a/.DS_Store",
        ] {
            fs::write(root.join(name), b"x")?;
        }
        let listing = list(&root, &Own::default(), true)?;
        // Those of this program do not count, and the usual one is no example.
        let (hidden, example) = listing.hidden.clone().ok_or("hidden files")?;
        assert_eq!(hidden, 4);
        assert!([".git", ".hidden"].contains(&&*example), "{example}");
        let paths: Vec<_> = listing.files.iter().map(|f| &*f.path).collect();
        assert_eq!(paths, ["a-b", "a/x", "b.txt", &format!("{deep}/ok")]);
        assert!(listing.skipped.contains(&format!("{deep}/9")) && !listing.partial);
        let counts: Vec<_> = listing.left_out.values().map(|(n, _)| *n).collect();
        assert_eq!(counts, if cfg!(unix) { vec![2, 1] } else { vec![1] });

        assert!(!listing.folders.changed());
        std::thread::sleep(Duration::from_millis(20));
        fs::write(root.join("a/new"), b"x")?;
        assert!(listing.folders.changed());
        let listing = list(&root, &Own::default(), true)?;
        fs::remove_dir_all(root.join("a"))?;
        assert!(listing.folders.changed());
        let entry = live(b"x", 1, A, &[(A, 1)]);
        let finder = || Finder::new(&root, Arc::default());
        let read = |i: usize| read_found(&mut finder(), &listing.files[i]);
        assert_eq!(read(0)?.map(|f| f.0), Some(entry.sha256));
        assert!(read(1)?.is_none(), "a/x went");
        fs::write(root.join("b.txt"), b"xx")?;
        assert!(read(3)?.is_none(), "{:?}", listing.files);
        Ok(())
    }

    /// Its files would look deleted as soon as it is unplugged.
    #[cfg(unix)]
    #[test]
    fn a_folder_on_another_drive_is_left_out() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = init_sync_root(dir.path())?;
        fs::create_dir_all(root.join("photos/2026"))?;
        fs::write(root.join("photos/2026/a.jpg"), b"x")?;
        fs::write(root.join("note"), b"x")?;
        let own = Own::default();
        let mut walk = Walk {
            own: &own,
            rights: true,
            drive: drive(&fs::metadata(&root)?).wrapping_add(1),
            seen: 0,
            out: Listing::default(),
        };
        walk.folder(&root, "", None, 0);
        let out = walk.out;
        assert_eq!(out.files.len(), 1);
        assert_eq!(
            (out.away, out.homes),
            (vec!["photos".to_owned()], Vec::new())
        );
        assert_eq!(out.left_out.get(DRIVE), Some(&(1, "photos".to_owned())));
        assert!(out.skipped.contains("photos"));
        Ok(())
    }

    /// Each part of the path is fine, but not all of them together.
    #[test]
    fn a_path_that_is_too_long_is_left_out() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = init_sync_root(dir.path())?;
        let folders = [&*"n".repeat(98); 8].join("/");
        fs::create_dir_all(root.join(&folders))?;
        let (fits, long) = (MAX_PATH - folders.len() - 1, MAX_PATH - folders.len());
        for length in [fits, long] {
            fs::write(root.join(&folders).join("x".repeat(length)), b"x")?;
        }
        let listing = list(&root, &Own::default(), true)?;
        let paths: Vec<_> = listing.files.iter().map(|f| &*f.path).collect();
        assert_eq!(paths, [format!("{folders}/{}", "x".repeat(fits))]);
        assert!(super::super::entry::validate_rel_path(paths[0]).is_some());
        let why = "the name with all folders is too long";
        assert_eq!(listing.left_out[why].0, 1);
        Ok(())
    }

    #[test]
    fn a_key_is_left_out_and_a_disk_without_rights_shows_none() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = init_sync_root(dir.path())?;
        fs::create_dir(root.join("app"))?;
        for (name, size) in [
            ("app/identity.key", 32),
            ("app/notes", 32),
            ("identity.enc", 9),
        ] {
            fs::write(root.join(name), vec![7; size])?;
        }
        for keeps in [true, false] {
            let listing = list(&root, &Own::default(), keeps)?;
            let paths: Vec<_> = listing.files.iter().map(|f| &*f.path).collect();
            assert_eq!(paths, ["app/notes", "identity.enc"]);
            assert!(listing.skipped.contains("app/identity.key") && listing.away.is_empty());
            assert_eq!(listing.left_out[KEY], (1, "app/identity.key".to_owned()));
            let known = listing.files.iter().all(|f| f.stamp.rights.is_some());
            assert_eq!(known, keeps && cfg!(unix));
        }
        Ok(())
    }

    #[test]
    fn what_arrived_is_kept_for_the_next_attempt() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (dir, parts) = (dir.path(), Arc::new(Parts::default()));
        let (mut temp, mut file) = create_temp(dir, false)?;
        file.write_all(b"content")?;
        drop(file);
        // Its place is not free, for example because a program has it open.
        assert!(temp.persist(&dir.join("no/folder"), None).is_err());
        parts.keep(temp, "a", &entry(b"content", 1));
        // Nothing that happens to other files or versions concerns it.
        parts.settle("b", &entry(b"content", 1));
        parts.settle("a", &live(b"other", 1, B, &[(B, 1)]));
        assert_eq!(parts.have(&part(dir, "a", b"content")), 7);
        assert_eq!(parts.have(&part(dir, "a", b"other")), 0);
        assert_eq!(parts.have(&part(dir, "b", b"content")), 0);
        let found = Parts::find(dir).have(&part(dir, "a", b"content"));
        assert_eq!(found, 7, "after a restart as well");
        let (part, file, have) = open(&parts, dir, "a", b"content")?;
        assert_eq!(have, 7);
        let temp = part.finish(file, None, &entry(b"content", 1))?;
        assert!(temp.is_some_and(|mut temp| temp.persist(&dir.join("a"), None).is_ok()));
        assert_eq!(names(dir)?, ["a"]);

        // The version came in another way, or a newer one, or the file has ended.
        let other = || live(b"other", 1, B, &[(B, 1)]);
        let states = [
            live(b"content", 1, B, &[(B, 1)]),
            live(b"other", 1, B, &[(A, 1), (B, 1)]),
            SyncEntry {
                deleted: true,
                ..other()
            },
        ];
        for now in states {
            let (mut temp, mut file) = create_temp(dir, false)?;
            file.write_all(b"content")?;
            temp.written(&file, 7)?;
            parts.keep(temp, "a", &entry(b"content", 1));
            parts.settle("a", &other());
            assert_eq!(names(dir)?.len(), 2);
            parts.settle("a", &now);
            assert_eq!(names(dir)?, ["a"]);
        }
        Ok(())
    }

    #[test]
    fn a_new_spelling_never_replaces_another_file() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let at = |name: &str| dir.path().join(name);
        fs::write(at("Read.me"), b"one")?;
        respell(&at("Read.me"), &at("READ.me"))?;
        assert_eq!(names(dir.path())?, ["READ.me"]);
        fs::write(at("other"), b"two")?;
        fs::create_dir(at("folder"))?;
        for taken in ["other", "folder"] {
            assert!(respell(&at("READ.me"), &at(taken)).is_err());
        }
        assert_eq!(names(dir.path())?, ["READ.me", "folder", "other"]);
        assert_eq!(fs::read(at("READ.me"))?, b"one");
        assert_eq!(fs::read(at("other"))?, b"two");
        Ok(())
    }

    #[test]
    fn only_a_folder_with_nothing_of_value_is_removed() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = dir.path().join("pack");
        fs::create_dir_all(folder.join("deep/er"))?;
        fs::write(folder.join("deep/.DS_Store"), b"x")?;
        fs::write(folder.join(".leynet-sync-00-11.part"), b"x")?;
        let mine = folder.join("deep/er/.config");
        fs::write(&mine, b"x")?;
        assert!(!remove_leftovers(&folder)?);
        assert_eq!(names(&folder)?.len(), 2, "all of it stays");
        fs::remove_file(mine)?;
        assert!(remove_leftovers(&folder)? && !folder.exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_part_of_a_private_file_is_private_from_the_start() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let parts = Arc::new(Parts::default());
        let mode = |file: &File| file.metadata().map(|m| m.permissions().mode() & 0o777);
        let open = |kept_private| parts.open(self::part(dir.path(), "a", b"x"), kept_private);
        let (part, mut file, _) = open(false)?.ok_or("free")?;
        file.write_all(b"1")?;
        let other = dir.path().join("other");
        fs::write(&other, b"x")?;
        assert_eq!(mode(&file)?, mode(&File::open(other)?)?, "like any other");
        drop((part, file));
        // The same version now replaces a file here.
        let (part, file, have) = open(true)?.ok_or("free")?;
        assert_eq!((mode(&file)?, have), (0o600, 1));
        part.discard();
        let (_part, file, _) = open(true)?.ok_or("free")?;
        assert_eq!(mode(&file)?, 0o600);
        assert_eq!(mode(&create_temp(dir.path(), true)?.1)?, 0o600);
        Ok(())
    }

    #[test]
    fn nested_leynet_home_is_excluded_before_entering_directory() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = init_sync_root(dir.path())?;
        fs::write(root.join("good.txt"), b"hello")?;
        let nested = root.join("runtimehome");
        fs::create_dir_all(nested.join("sub"))?;
        fs::write(nested.join(MARK), b"")?;
        fs::write(nested.join("identity.key"), [0u8; 32])?;
        fs::write(nested.join("sub/private.txt"), b"secret")?;

        let listing = list(&root, &Own::default(), false)?;
        let files: Vec<_> = listing.files.iter().map(|f| &*f.path).collect();
        assert_eq!(files, ["good.txt"]);
        assert_eq!(listing.homes, vec!["runtimehome".to_owned()]);
        assert!(listing.left_out.contains_key(OWN), "{:?}", listing.left_out);
        assert!(
            !listing.left_out.contains_key(KEY),
            "nested LeyNet home must not leak key filenames into left_out: {:?}",
            listing.left_out
        );
        assert!(
            listing
                .folders
                .0
                .iter()
                .all(|(p, _)| !p.starts_with(&nested)),
            "nested LeyNet home must not be entered or tracked in folders: {:?}",
            listing.folders.0
        );
        Ok(())
    }
}
