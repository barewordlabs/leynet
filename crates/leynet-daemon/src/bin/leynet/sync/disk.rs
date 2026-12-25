//! Reads and writes files so that nothing is half written after a crash.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest;
use leynet_host::Error;
use serde::{Deserialize, Serialize};

use super::entry::{MAX_DEPTH, MAX_FILE_SIZE, Sha, validate_rel_path};
use super::find::{Finder, is_link_or_reparse, verify_root_unchanged};
use crate::Result;
use crate::transfers::file_name;

const TEMP_PREFIX: &str = ".leynet-sync-";
const TEMP_SUFFIX: &str = ".tmp";
/// Files that are only partly here yet.
const PART_SUFFIX: &str = ".part";
/// After this time nobody is expected to finish one any more.
const PART_LIFE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// Files and folders in one synced folder that a scan looks at.
const MAX_LISTED: usize = 1 << 21;
const CHUNK: usize = 64 * 1024;

/// What shows that a file changed, without reading it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskStamp {
    pub size: u64,
    mtime_secs: u64,
    mtime_nanos: u32,
}

impl DiskStamp {
    pub fn of(meta: &fs::Metadata) -> Self {
        let since = meta.modified().ok();
        let since = since.and_then(|t| t.duration_since(UNIX_EPOCH).ok());
        let since = since.unwrap_or_default();
        Self {
            size: meta.len(),
            mtime_secs: since.as_secs(),
            mtime_nanos: since.subsec_nanos(),
        }
    }
    pub fn mtime_ms(&self) -> u64 {
        let ms = u64::from(self.mtime_nanos / 1_000_000);
        self.mtime_secs.saturating_mul(1000).saturating_add(ms)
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

/// A file with a temporary name. It is removed unless it gets its final one.
#[derive(Debug)]
pub struct Temp {
    path: Option<PathBuf>,
    /// The content is on its way to the disk.
    flushed: bool,
}

impl Temp {
    fn new(path: Option<PathBuf>) -> Self {
        let flushed = false;
        Self { path, flushed }
    }
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
    /// Starts to write the content, unless the file is small. macOS writes many
    /// small files faster one by one, just before they get their names.
    fn written(&mut self, file: &File) -> std::io::Result<()> {
        const SMALL: u64 = 1024 * 1024;
        if !cfg!(target_vendor = "apple") || file.metadata()?.len() > SMALL {
            flush(file)?;
            self.flushed = true;
        }
        Ok(())
    }
    /// Gives the file its name. `old` is what it replaces.
    pub fn persist(mut self, dest: &Path, old: Option<&fs::Metadata>) -> std::io::Result<()> {
        let Some(path) = self.path() else {
            return Err(ErrorKind::NotFound.into());
        };
        // A private file stays private when a peer's version replaces it.
        if let Some(old) = old.filter(|_| cfg!(unix)) {
            fs::set_permissions(path, old.permissions())?;
        }
        fs::rename(path, dest)?;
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

/// How much a change has to survive.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Safe {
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
    flush(file)?;
    #[cfg(target_vendor = "apple")]
    {
        let how = match safe {
            Safe::InOrder => libc::F_BARRIERFSYNC,
            Safe::ForGood => libc::F_FULLFSYNC,
        };
        let fd = std::os::fd::AsRawFd::as_raw_fd(file);
        // SAFETY: as above. Neither command takes another argument. A drive or
        // share that knows neither has done all it can.
        if unsafe { libc::fcntl(fd, how) } != 0 {
            let _ = unsafe { libc::fcntl(fd, libc::F_FULLFSYNC) };
        }
    }
    #[cfg(not(target_vendor = "apple"))]
    let _ = safe;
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

pub fn create_temp(parent: &Path) -> Result<(Temp, File)> {
    let mut raw = [0u8; 8];
    getrandom::fill(&mut raw).map_err(|_| Error::Entropy)?;
    let name = format!("{TEMP_PREFIX}{}{TEMP_SUFFIX}", hex::encode(raw));
    let path = parent.join(name);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    nofollow(&mut options);
    let file = options.open(&path)?;
    Ok((Temp::new(Some(path)), file))
}

/// Parts of files that wait for the rest, by the file that they belong to.
#[derive(Debug, Default)]
pub struct Parts(Mutex<HashMap<String, Vec<PathBuf>>>);

/// What has arrived of one version of a file. It keeps its name between
/// attempts, and stays when this is dropped before the file is complete.
pub struct Part {
    parts: Arc<Parts>,
    family: String,
    path: Option<PathBuf>,
}

impl Part {
    /// Starts over next time.
    pub fn discard(mut self) {
        drop(Temp::new(self.path.take()));
    }
    /// Accepts the complete file only with the right digest. A wrong one is
    /// removed. `known` is the digest if all of it was seen on arrival.
    pub fn finish(
        mut self,
        mut file: File,
        known: Option<Sha>,
        expected: &Sha,
        mtime_ms: u64,
    ) -> Result<Option<Temp>> {
        let mut temp = Temp::new(self.path.take());
        let found = match known {
            Some(found) => found,
            None => {
                file.rewind()?;
                hash(&mut file)?.0
            }
        };
        if found != *expected {
            drop(file);
            return Ok(None);
        }
        set_time(&file, mtime_ms);
        temp.written(&file)?;
        Ok(Some(temp))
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
            if !known.contains(&path) {
                known.push(path);
            }
        }
    }
}

/// The file on another device keeps its time here. This is a courtesy.
fn set_time(file: &File, mtime_ms: u64) {
    if let Some(time) = UNIX_EPOCH.checked_add(Duration::from_millis(mtime_ms)) {
        let _ = file.set_modified(time);
    }
}

impl Parts {
    /// Opens what has arrived of a version so far, for one program at a time,
    /// and tells its length. Parts of other versions of the file are removed.
    pub fn open(
        self: &Arc<Self>,
        parent: &Path,
        rel_path: &str,
        sha: &Sha,
    ) -> Result<Option<(Part, File, u64)>> {
        let family = format!("{:.32}", Sha::of(rel_path.as_bytes()).to_string());
        let sha = sha.to_string();
        let path = parent.join(format!("{TEMP_PREFIX}{family}-{sha:.32}{PART_SUFFIX}"));
        let known = self.0.lock().ok().and_then(|mut all| all.remove(&family));
        for other in known.unwrap_or_default().iter().filter(|p| **p != path) {
            let _ = fs::remove_file(other);
        }
        if let Ok(meta) = path.symlink_metadata()
            && (is_link_or_reparse(&meta) || !meta.is_file())
        {
            return Err("Something else has the name of a partial file.".into());
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        nofollow(&mut options);
        let mut file = options.open(&path)?;
        #[cfg(unix)]
        if std::os::unix::fs::MetadataExt::nlink(&file.metadata()?) != 1 {
            return Err("A partial file has a second name.".into());
        }
        if file.try_lock().is_err() {
            return Ok(None);
        }
        let have = file.seek(SeekFrom::End(0))?;
        let part = Part {
            parts: self.clone(),
            family,
            path: Some(path),
        };
        Ok(Some((part, file, have)))
    }

    /// Finds what earlier runs left in a folder, and removes what nobody needs.
    pub fn find(root: &Path) -> Self {
        fn walk(dir: &Path, depth: usize, found: &mut HashMap<String, Vec<PathBuf>>) {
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
                    found.entry(family.into()).or_default().push(entry.path());
                }
            }
        }
        let mut found = HashMap::new();
        walk(root, 0, &mut found);
        Self(Mutex::new(found))
    }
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
pub fn copy(from: &mut File, parent: &Path, expected: &Sha, mtime_ms: u64) -> Result<Option<Temp>> {
    let (mut temp, mut to) = create_temp(parent)?;
    let mut sum = digest::Context::new(&digest::SHA256);
    each_chunk(from, |chunk| {
        sum.update(chunk);
        Ok(to.write_all(chunk)?)
    })?;
    if Sha::from(sum.finish()) != *expected {
        return Ok(None);
    }
    #[cfg(unix)]
    to.set_permissions(from.metadata()?.permissions())?;
    set_time(&to, mtime_ms);
    temp.written(&to)?;
    Ok(Some(temp))
}

/// Gives a file a second name, and never takes the place of another file.
pub fn keep_aside(path: &Path, aside: &Path) -> Result<()> {
    match fs::hard_link(path, aside) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Err(e.into()),
        // Some file systems have no second names. Then the file moves.
        Err(_) => {
            if aside.symlink_metadata().is_ok() {
                return Err("Another file has the name for a conflict copy.".into());
            }
            Ok(fs::rename(path, aside)?)
        }
    }
}

#[derive(Clone, Debug)]
pub struct Found {
    pub path: String,
    pub stamp: DiskStamp,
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
    /// Something could not be read, so a missing file may still be there.
    pub partial: bool,
    pub folders: Folders,
}

/// When entries last came or went in each folder. Looking at this again costs
/// far less than looking at every file.
#[derive(Debug, Default)]
pub struct Folders(Vec<(PathBuf, Option<SystemTime>)>);

impl Folders {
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

pub fn list(root: &Path) -> Result<Listing> {
    fn walk(dir: PathBuf, prefix: &str, depth: usize, seen: &mut usize, out: &mut Listing) {
        // Read the time first, so that no change falls between the two.
        out.folders.0.push((dir.clone(), changed_at(&dir)));
        let Ok(entries) = fs::read_dir(&dir) else {
            // Whatever is in there stays as it was.
            let slot = out.left_out.entry("the folder cannot be read");
            slot.or_insert((0, prefix.to_owned())).0 += 1;
            out.partial |= prefix.is_empty();
            out.skipped.insert(prefix.to_owned());
            return;
        };
        for entry in entries {
            *seen += 1;
            if *seen > MAX_LISTED {
                out.partial = true;
                return;
            }
            let Ok((entry, kind)) = entry.and_then(|e| e.file_type().map(|kind| (e, kind))) else {
                out.partial = true;
                continue;
            };
            let mut skip = |path: String, why: &'static str| {
                if !why.is_empty() {
                    let (count, _) = out.left_out.entry(why).or_insert((0, path.clone()));
                    *count += 1;
                }
                out.skipped.insert(path);
            };
            let name = entry.file_name();
            let path = match prefix {
                "" => name.to_string_lossy().into_owned(),
                _ => format!("{prefix}/{}", name.to_string_lossy()),
            };
            if name.to_str().is_none_or(|name| file_name(name).is_none()) {
                // Hidden files, among them the list and temporary files, are
                // left out on purpose.
                if !name.as_encoded_bytes().starts_with(b".") {
                    skip(path, "the name does not work on every system");
                }
            } else if kind.is_symlink() {
                skip(path, "a symlink");
            } else if kind.is_dir() {
                if depth >= MAX_DEPTH {
                    skip(path, "too many folders inside each other");
                } else {
                    walk(entry.path(), &path, depth + 1, seen, out);
                }
            } else if !kind.is_file() {
                skip(path, "");
            } else if validate_rel_path(&path).is_none() {
                skip(path, "the name with all folders is too long");
            } else {
                match entry.path().symlink_metadata() {
                    Ok(meta) if meta.len() > MAX_FILE_SIZE => skip(path, "larger than 1 TiB"),
                    Ok(meta) if !is_link_or_reparse(&meta) && meta.is_file() => {
                        let stamp = DiskStamp::of(&meta);
                        out.files.push(Found { path, stamp });
                    }
                    _ => skip(path, ""),
                }
            }
        }
    }
    verify_root_unchanged(root)?;
    let mut out = Listing::default();
    walk(root.to_owned(), "", 0, &mut 0, &mut out);
    out.files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

/// Reads a file that a scan found. `None` if it is changing at the moment. The
/// next scan tries again.
pub fn read_found(finder: &mut Finder, found: &Found) -> Result<Option<(Sha, bool)>> {
    let opened = finder.open(&found.path)?;
    let Some((_, mut file, _)) = opened.filter(|(.., meta)| DiskStamp::of(meta) == found.stamp)
    else {
        return Ok(None);
    };
    // Ask before reading: what is written while this reads counts as new.
    let fresh = found.stamp.fresh();
    let (sha, size) = hash(&mut file)?;
    let after = DiskStamp::of(&file.metadata()?);
    let same = after == found.stamp && size == after.size;
    Ok(same.then_some((sha, fresh)))
}

#[cfg(test)]
mod tests {
    use super::super::entry::tests::{A, live};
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
    fn open(parts: &Arc<Parts>, dir: &Path, name: &str, data: &[u8]) -> Result<(Part, File, u64)> {
        let open = parts.open(dir, name, &Sha::of(data))?;
        Ok(open.ok_or("somebody else has it")?)
    }

    #[test]
    fn a_partial_file_has_one_user_and_older_versions_end() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (dir, parts) = (dir.path(), Arc::new(Parts::default()));
        let (part, mut file, have) = open(&parts, dir, "a/b.iso", b"old")?;
        assert_eq!(have, 0);
        file.write_all(b"begun")?;
        assert!(parts.open(dir, "a/b.iso", &Sha::of(b"old"))?.is_none());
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
        let (good, time) = (Sha::of(b"content"), 1_000_000_000_123);
        for (data, known, kept) in [
            (&b"content"[..], Some(good), true),
            (b"content", None, true),
            (b"damaged", None, false),
            (b"damaged", Some(Sha::of(b"damaged")), false),
        ] {
            let (part, mut file, _) = open(&parts, dir, "x", b"content")?;
            file.write_all(data)?;
            let done = part.finish(file, known, &good, time)?;
            assert_eq!(done.is_some(), kept);
            if let Some(temp) = done {
                let dest = dir.join("x");
                temp.persist(&dest, None)?;
                assert_eq!(fs::read(&dest)?, data);
                assert_eq!(DiskStamp::of(&fs::metadata(&dest)?).mtime_ms(), time);
                fs::remove_file(dest)?;
            }
            assert!(names(dir)?.is_empty());
        }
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
            assert!(parts.open(dir, "x", &Sha::of(b"x")).is_err());
        }
        assert_eq!(fs::read(&target)?, b"mine");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_private_file_stays_private_when_it_is_replaced() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("diary.txt");
        let mode = |path: &Path| fs::metadata(path).map(|m| m.permissions().mode() & 0o777);
        fs::write(&dest, b"old")?;
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o600))?;
        let (temp, mut file) = create_temp(dir.path())?;
        file.write_all(b"new")?;
        temp.persist(&dest, Some(&fs::metadata(&dest)?))?;
        assert_eq!(mode(&dest)?, 0o600);
        let copied = copy(&mut File::open(&dest)?, dir.path(), &Sha::of(b"new"), 5)?;
        let copied = copied.ok_or("no copy")?;
        assert_eq!(mode(copied.path().ok_or("path")?)?, 0o600);
        assert!(copy(&mut File::open(&dest)?, dir.path(), &Sha::of(b"x"), 5)?.is_none());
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
        let listing = list(&root)?;
        let paths: Vec<_> = listing.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, ["a-b", "a/x", "b.txt", &format!("{deep}/ok")]);
        assert!(listing.skipped.contains(&format!("{deep}/9")) && !listing.partial);
        let counts: Vec<_> = listing.left_out.values().map(|(n, _)| *n).collect();
        assert_eq!(counts, if cfg!(unix) { vec![2, 1] } else { vec![1] });

        assert!(!listing.folders.changed());
        std::thread::sleep(Duration::from_millis(20));
        fs::write(root.join("a/new"), b"x")?;
        assert!(listing.folders.changed());
        let listing = list(&root)?;
        fs::remove_dir_all(root.join("a"))?;
        assert!(listing.folders.changed());
        let entry = live(b"x", 1, A, &[(A, 1)]);
        let read = |i: usize| read_found(&mut Finder::new(&root), &listing.files[i]);
        assert_eq!(read(0)?.map(|f| f.0), Some(entry.sha256));
        assert!(read(1)?.is_none(), "a/x went");
        fs::write(root.join("b.txt"), b"xx")?;
        assert!(read(3)?.is_none(), "{:?}", listing.files);
        Ok(())
    }
}
