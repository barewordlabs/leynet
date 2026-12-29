//! Looks up files strictly inside a synced folder. No link leads out of it, and
//! a name that differs only in case is another name.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::disk::{self, open_nofollow_read};
use super::entry::validate_rel_path;
use super::names;
use super::own::{self, Own};
use crate::{Failure, Result};

pub fn is_link_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

pub fn init_sync_root(dir: &Path) -> Result<PathBuf> {
    match dir.symlink_metadata() {
        Ok(meta) => {
            if is_link_or_reparse(&meta) || !meta.is_dir() {
                return Err(Failure::Message(format!(
                    "Sync path {} must be a real directory, not a file or symlink.",
                    dir.display()
                )));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
        }
        Err(e) => return Err(e.into()),
    }
    let root = fs::canonicalize(dir)?;
    let meta = root.symlink_metadata()?;
    if is_link_or_reparse(&meta) || !meta.is_dir() {
        return Err(Failure::Message(format!(
            "Sync path {} is not a real directory.",
            root.display()
        )));
    }
    Ok(root)
}

pub fn verify_root_unchanged(root: &Path) -> Result<()> {
    let canon = fs::canonicalize(root)?;
    if canon != root {
        return Err("A synced folder moved on disk. Restart leynet up.".into());
    }
    let meta = root.symlink_metadata()?;
    if is_link_or_reparse(&meta) || !meta.is_dir() {
        return Err("A synced folder is no longer a directory.".into());
    }
    if root.ancestors().any(own::is_home) {
        return Err(super::ROOT_IS_HOME.into());
    }
    Ok(())
}

/// What is at the place of a file.
#[derive(Debug)]
pub enum Spot {
    /// A plain file with exactly this name.
    File(PathBuf, fs::Metadata),
    Free(PathBuf),
    /// Not even its folder exists.
    NoFolder,
    /// A file has the name in another case, which means the same here. This is
    /// its path as it is stored, unless the system has a third name for it.
    OtherCase(PathBuf, Option<String>),
    /// The same for a folder on the way.
    FolderOtherCase(Option<String>),
    /// This folder has the name, in whatever case.
    Folder(String),
    /// This file has the name of a folder on the way, in whatever case.
    Blocked(String),
    /// A link has the name.
    Taken,
    /// It is in a folder that is not synced here, or it is a file that never is.
    LeftOut,
}

impl Spot {
    /// Whether there is certainly no file with exactly this name.
    pub fn is_absent(&self) -> bool {
        !matches!(self, Self::File(..) | Self::Taken | Self::LeftOut)
    }
}

enum Way {
    Open(PathBuf),
    Missing,
    OtherCase(Option<String>),
    Blocked(String),
    LeftOut,
}

/// Checks each folder on the way to a file once. That makes it fast for many
/// files, but it should not live longer than one step.
pub struct Finder<'a> {
    root: &'a Path,
    own: Arc<Own>,
    /// The disk of the synced folder, as somebody saw it last.
    drive: Option<u64>,
    checked: HashSet<String>,
}

impl<'a> Finder<'a> {
    pub fn new(root: &'a Path, own: Arc<Own>) -> Self {
        Self {
            root,
            own,
            drive: None,
            checked: HashSet::new(),
        }
    }

    /// Spares the question for the disk of the folder, unless a file seems to be
    /// on another one.
    pub fn on_drive(mut self, drive: u64) -> Self {
        self.drive = Some(drive);
        self
    }

    pub fn root(&self) -> &Path {
        self.root
    }

    /// Checks every folder again, after some of them changed.
    pub fn start_over(&mut self) {
        self.checked.clear();
    }

    pub fn look(&mut self, rel_path: &str) -> Result<Spot> {
        let (folder, name) = split(rel_path)?;
        if self.own.covers(rel_path) {
            return Ok(Spot::LeftOut);
        }
        let path = match self.way(folder)? {
            Way::Open(folder) => folder.join(name),
            Way::Missing => return Ok(Spot::NoFolder),
            Way::OtherCase(stored) => return Ok(Spot::FolderOtherCase(stored)),
            Way::Blocked(file) => return Ok(Spot::Blocked(file)),
            Way::LeftOut => return Ok(Spot::LeftOut),
        };
        let meta = match path.symlink_metadata() {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Spot::Free(path)),
            Err(e) => return Err(e.into()),
            Ok(meta) => meta,
        };
        if is_link_or_reparse(&meta) || !(meta.is_file() || meta.is_dir()) {
            return Ok(Spot::Taken);
        }
        if meta.is_dir() && (self.own.is(&meta) || own::is_home(&path)) {
            return Ok(Spot::LeftOut);
        }
        let stored = match named_exactly(&path, name, &meta)? {
            true if meta.is_dir() => Some(rel_path.to_owned()),
            true if own::is_key(name, meta.len()) => return Ok(Spot::LeftOut),
            true => return Ok(Spot::File(path, meta)),
            false => self.as_stored(folder, name, &meta)?,
        };
        Ok(match stored {
            Some(folder) if meta.is_dir() => Spot::Folder(folder),
            stored => Spot::OtherCase(path, stored),
        })
    }

    /// Opens a file to read it, if it exists.
    pub fn open(&mut self, rel_path: &str) -> Result<Option<(PathBuf, File, fs::Metadata)>> {
        match self.look(rel_path)? {
            Spot::File(path, _) => open_plain(path),
            Spot::Taken => Err(taken()),
            _ => Ok(None),
        }
    }

    /// The same for a file whose name was just read from its folder. Some disks
    /// only remember by which name a file was first asked for.
    pub fn open_listed(&mut self, rel_path: &str) -> Result<Option<(PathBuf, File, fs::Metadata)>> {
        match self.look(rel_path)? {
            Spot::OtherCase(path, _) | Spot::File(path, _) => open_plain(path),
            Spot::Taken => Err(taken()),
            _ => Ok(None),
        }
    }

    /// The folder of a file, which is created if it does not exist.
    pub fn make_folder(&mut self, rel_path: &str) -> Result<PathBuf> {
        let (folder, _) = split(rel_path)?;
        if let Way::Missing = self.way(folder)? {
            let mut path = self.root.to_path_buf();
            for part in folder.split('/') {
                path.push(part);
                match fs::create_dir(&path) {
                    // Another task can be a step ahead.
                    Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e.into()),
                    _ => {}
                }
            }
        }
        match self.way(folder)? {
            Way::Open(folder) => Ok(folder),
            _ => Err("A synced subfolder has the same name as another one.".into()),
        }
    }

    /// The last folder on the way to a file that is there already. What cannot
    /// have its place yet can wait in it.
    pub fn nearest_folder(&mut self, rel_path: &str) -> Result<PathBuf> {
        if self.root.ancestors().any(own::is_home) {
            return Err(super::ROOT_IS_HOME.into());
        }
        let (folder, _) = split(rel_path)?;
        let mut path = self.root.to_path_buf();
        for part in folder.split('/').filter(|part| !part.is_empty()) {
            let next = path.join(part);
            let Ok(meta) = next.symlink_metadata() else {
                break;
            };
            let folder = !is_link_or_reparse(&meta) && meta.is_dir();
            if !folder
                || self.own.is(&meta)
                || own::is_home(&next)
                || !named_exactly(&next, part, &meta)?
            {
                break;
            }
            path = next;
        }
        Ok(path)
    }

    /// Gives a folder on the way to a file the spelling that the file asks for.
    /// Everything in it stays, also what is never synced. Returns the new path of
    /// the folder, or nothing if the file system keeps the old one.
    pub fn respell(&mut self, rel_path: &str, stored: &str) -> Result<Option<String>> {
        let wanted = first_parts(rel_path, stored);
        fs::rename(self.full(stored), self.full(wanted))?;
        self.start_over();
        let same = matches!(self.way(wanted)?, Way::OtherCase(Some(now)) if now == stored);
        Ok((!same).then(|| wanted.to_owned()))
    }

    /// The place of something in the folder, whatever is there.
    pub fn full(&self, rel_path: &str) -> PathBuf {
        let parts = rel_path.split('/').filter(|part| !part.is_empty());
        parts.fold(self.root.to_path_buf(), |path, part| path.join(part))
    }

    /// How an entry of a folder is really spelled that can be found as `name`.
    /// Windows also finds it by a short name of its own making. That is no
    /// other spelling.
    fn as_stored(&self, folder: &str, name: &str, meta: &fs::Metadata) -> Result<Option<String>> {
        let (dir, wanted) = (self.full(folder), names::folded(name));
        let (mut unlike, place) = (Vec::new(), disk::place(meta));
        for entry in fs::read_dir(&dir)? {
            let stored = entry?.file_name();
            match stored.to_str() {
                Some(stored) if names::folded(stored) == wanted => {
                    return Ok(Some(joined(folder, stored)));
                }
                Some(stored) if place.is_some() && !(stored.is_ascii() && name.is_ascii()) => {
                    unlike.push(stored.to_owned());
                }
                _ => {}
            }
        }
        // The file system has its own idea of which letters are the same.
        let same = |stored: &String| {
            let meta = dir.join(stored).symlink_metadata();
            meta.is_ok_and(|meta| disk::place(&meta) == place)
        };
        Ok(unlike
            .iter()
            .find(|name| same(name))
            .map(|stored| joined(folder, stored)))
    }

    fn way(&mut self, folder: &str) -> Result<Way> {
        let parts = || folder.split('/').filter(|part| !part.is_empty());
        let path = self.full(folder);
        if self.checked.contains(folder) {
            return Ok(Way::Open(path));
        }
        if self.own.covers(folder) {
            return Ok(Way::LeftOut);
        }
        // Usually one question shows that no part is a link or misspelled.
        let mut last = path.symlink_metadata().ok().filter(|meta| meta.is_dir());
        let direct = last.is_some() && fs::canonicalize(&path).is_ok_and(|real| real == path);
        if !direct {
            verify_root_unchanged(self.root)?;
        } else if self.root.ancestors().any(own::is_home) {
            return Err(super::ROOT_IS_HOME.into());
        }
        if !direct || !cfg!(any(windows, target_vendor = "apple")) {
            let (mut path, mut rel) = (self.root.to_path_buf(), String::new());
            for part in parts() {
                path.push(part);
                let meta = match path.symlink_metadata() {
                    Ok(meta) => meta,
                    Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Way::Missing),
                    Err(e) => return Err(e.into()),
                };
                if is_link_or_reparse(&meta) || !(meta.is_dir() || meta.is_file()) {
                    return Err("A file or symlink blocks a synced subfolder.".into());
                }
                if self.own.is(&meta) || (meta.is_dir() && own::is_home(&path)) {
                    return Ok(Way::LeftOut);
                }
                let exact = named_exactly(&path, part, &meta)?;
                let stored = match exact {
                    true => Some(joined(&rel, part)),
                    false => self.as_stored(&rel, part, &meta)?,
                };
                match stored {
                    Some(file) if meta.is_file() => return Ok(Way::Blocked(file)),
                    Some(folder) if exact => rel = folder,
                    stored => return Ok(Way::OtherCase(stored)),
                }
                last = Some(meta);
            }
        } else {
            // Even when `direct == true` on macOS/Windows, check every traversed
            // ancestor below `self.root` for renamed LeyNet-home inodes or runtime
            // `.leynet-home` creation.
            let mut cur = self.root.to_path_buf();
            for part in parts() {
                cur.push(part);
                let meta = cur.symlink_metadata()?;
                if self.own.is(&meta) || own::is_home(&cur) {
                    return Ok(Way::LeftOut);
                }
                last = Some(meta);
            }
        }
        if !direct && !same_path(&fs::canonicalize(&path)?, &path) {
            return Err("A synced file is outside its folder.".into());
        }
        // Another drive can go away with everything on it.
        if let Some(meta) = last {
            let drive = Some(disk::drive(&meta));
            if self.drive != drive {
                // The number of a drive changes when it is connected again.
                self.drive = Some(disk::drive(&self.root.symlink_metadata()?));
            }
            if self.drive != drive || self.own.is(&meta) {
                return Ok(Way::LeftOut);
            }
        }
        self.checked.insert(folder.to_owned());
        Ok(Way::Open(path))
    }
}

fn open_plain(path: PathBuf) -> Result<Option<(PathBuf, File, fs::Metadata)>> {
    let file = match open_nofollow_read(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(taken());
    }
    Ok(Some((path, file, meta)))
}

fn joined(folder: &str, name: &str) -> String {
    match folder {
        "" => name.to_owned(),
        _ => format!("{folder}/{name}"),
    }
}

/// As many parts of a path as another one has.
pub fn first_parts<'a>(path: &'a str, other: &str) -> &'a str {
    let end = path.match_indices('/').nth(other.matches('/').count());
    end.and_then(|(end, _)| path.get(..end)).unwrap_or(path)
}

/// Whether two paths only differ in a way that means nothing here.
fn same_path(one: &Path, other: &Path) -> bool {
    one == other
        || one.iter().count() == other.iter().count()
            && one
                .iter()
                .zip(other)
                .all(|(one, other)| same_name(one, other))
}

fn same_name(one: &OsStr, other: &OsStr) -> bool {
    one == other
        || one
            .to_str()
            .zip(other.to_str())
            .is_some_and(|(one, other)| names::same(one, other))
}

fn split(rel_path: &str) -> Result<(&str, &str)> {
    validate_rel_path(rel_path).ok_or("Refused unsafe relative sync path.")?;
    Ok(rel_path.rsplit_once('/').unwrap_or(("", rel_path)))
}

pub fn taken() -> Failure {
    "A symlink or folder has the name of a synced file.".into()
}

/// Whether an entry was stored with exactly this name. Many file systems also
/// find `readme.md` as `README.md`. These systems tell the stored name, but not
/// on every drive.
#[cfg(any(windows, target_vendor = "apple"))]
fn named_exactly(path: &Path, name: &str, _: &fs::Metadata) -> Result<bool> {
    match fs::canonicalize(path) {
        Ok(real)
            if real
                .file_name()
                .is_some_and(|real| same_name(real, name.as_ref())) =>
        {
            Ok(true)
        }
        #[cfg(target_vendor = "apple")]
        Ok(_) if super::room::echoes_names(path) => {
            for entry in fs::read_dir(path.parent().unwrap_or(path))? {
                if same_name(&entry?.file_name(), name.as_ref()) {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        Ok(_) => Ok(false),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Here most folders distinguish case, and one more lookup shows it. Only the
/// others, such as a USB stick, need to be read.
#[cfg(not(any(windows, target_vendor = "apple")))]
fn named_exactly(path: &Path, name: &str, meta: &fs::Metadata) -> Result<bool> {
    let folder = path.parent().unwrap_or(path);
    let turned: String = if name.bytes().any(|b| b.is_ascii_alphabetic()) {
        let turn = |c: char| {
            if c.is_ascii_lowercase() {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            }
        };
        name.chars().map(turn).collect()
    } else if name.chars().any(char::is_lowercase) {
        name.to_uppercase()
    } else {
        name.to_lowercase()
    };
    if turned == name {
        return Ok(true);
    }
    let same = |other: &fs::Metadata| {
        use std::os::unix::fs::MetadataExt;
        (other.dev(), other.ino()) == (meta.dev(), meta.ino())
    };
    match folder.join(turned).symlink_metadata() {
        Ok(other) if same(&other) => {
            for entry in fs::read_dir(folder)? {
                if entry?.file_name() == name {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        _ => Ok(true),
    }
}

/// Removes the folders that the end of their last file left empty.
pub fn prune_empty_folders(root: &Path, folder: &Path) {
    let mut next = Some(folder);
    while let Some(folder) = next.filter(|folder| *folder != root && folder.starts_with(root)) {
        let plain = folder.symlink_metadata().is_ok_and(|meta| meta.is_dir());
        if !plain || super::disk::remove_dir(folder).is_err() {
            return;
        }
        next = folder.parent();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_compared_exactly_on_every_file_system() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = init_sync_root(dir.path())?;
        fs::create_dir(root.join("Sub"))?;
        fs::write(root.join("Sub/Readme.md"), b"x")?;
        fs::write(root.join("1234"), b"x")?;
        let mut finder = Finder::new(&root, Arc::default());
        for (path, there) in [
            ("Sub/Readme.md", true),
            ("1234", true),
            ("Sub/README.md", false),
            ("sub/Readme.md", false),
            ("Sub/other", false),
            ("Sub/no/other", false),
        ] {
            for _ in 0..2 {
                let spot = finder.look(path)?;
                assert_eq!(spot.is_absent(), !there, "{path}: {spot:?}");
                assert_eq!(finder.open(path)?.is_some(), there);
            }
        }
        if root.join("SUB").exists() {
            let spot = finder.look("Sub/README.md")?;
            assert!(matches!(spot, Spot::OtherCase(_, Some(file)) if file == "Sub/Readme.md"));
            let spot = finder.look("sub/other")?;
            assert!(matches!(spot, Spot::FolderOtherCase(Some(folder)) if folder == "Sub"));
            assert!(finder.make_folder("sub/other").is_err());
        } else {
            // Where both exist, each is itself.
            fs::write(root.join("Sub/README.md"), b"y")?;
            assert!(!finder.look("Sub/README.md")?.is_absent());
            assert!(!finder.look("Sub/Readme.md")?.is_absent());
        }
        Ok(())
    }

    #[test]
    fn folders_come_and_go_with_their_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = init_sync_root(dir.path())?;
        let mut finder = Finder::new(&root, Arc::default());
        assert!(matches!(finder.look("a/b/c")?, Spot::NoFolder));
        let folder = finder.make_folder("a/b/c")?;
        assert_eq!(folder, root.join("a").join("b"));
        assert!(matches!(finder.look("a/b/c")?, Spot::Free(path) if path == folder.join("c")));
        assert_eq!(finder.make_folder("top")?, root);
        fs::write(root.join("a/keep"), b"x")?;
        prune_empty_folders(&root, &folder);
        assert!(!folder.exists() && root.join("a").exists());
        fs::remove_file(root.join("a/keep"))?;
        prune_empty_folders(&root, &root.join("a"));
        assert!(!root.join("a").exists() && root.exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn no_link_leads_out_of_the_folder() -> Result<()> {
        use std::os::unix::fs::symlink;
        let (dir, outside) = (tempfile::tempdir()?, tempfile::tempdir()?);
        let root = init_sync_root(dir.path())?;
        fs::create_dir(outside.path().join("deep"))?;
        fs::write(outside.path().join("deep/secret"), b"x")?;
        fs::write(root.join("file"), b"x")?;
        symlink(outside.path(), root.join("out"))?;
        symlink(outside.path().join("deep/secret"), root.join("secret"))?;
        let finder = || Finder::new(&root, Arc::default());
        for path in ["out/deep/secret", "out/new"] {
            assert!(finder().look(path).is_err(), "{path}");
            assert!(finder().open(path).is_err(), "{path}");
            assert!(finder().make_folder(path).is_err(), "{path}");
            assert_eq!(finder().nearest_folder(path)?, root);
        }
        assert!(matches!(finder().look("secret")?, Spot::Taken));
        assert!(finder().open("secret").is_err());
        assert!(finder().look("../up").is_err());

        // The folder itself is replaced while the program runs.
        let moved = root.with_extension("moved");
        fs::rename(&root, &moved)?;
        symlink(&moved, &root)?;
        assert!(finder().look("file").is_err());
        fs::remove_file(&root)?;
        fs::rename(&moved, &root)?;
        assert!(finder().open("file")?.is_some());
        Ok(())
    }

    #[test]
    fn what_has_the_name_of_a_file_or_folder_is_told_apart() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = init_sync_root(dir.path())?;
        fs::create_dir_all(root.join("pack/deep"))?;
        fs::write(root.join("pack/page"), b"x")?;
        let mut finder = Finder::new(&root, Arc::default());
        assert!(matches!(finder.look("pack/deep")?, Spot::Folder(name) if name == "pack/deep"));
        for path in ["pack/page/a", "pack/page/a/b"] {
            assert!(matches!(finder.look(path)?, Spot::Blocked(file) if file == "pack/page"));
            assert_eq!(finder.nearest_folder(path)?, root.join("pack"));
            assert!(finder.look(path)?.is_absent() && finder.make_folder(path).is_err());
        }
        assert_eq!(
            finder.nearest_folder("pack/deep/er/x")?,
            root.join("pack/deep")
        );
        if root.join("PACK").exists() {
            // The case makes no difference for what has the name.
            assert!(matches!(finder.look("pack/Deep")?, Spot::Folder(name) if name == "pack/deep"));
            let spot = finder.look("pack/Page/a")?;
            assert!(matches!(spot, Spot::Blocked(file) if file == "pack/page"));
            for (path, stored) in [("Pack/x", "pack"), ("pack/Deep/x", "pack/deep")] {
                let spot = finder.look(path)?;
                assert!(matches!(spot, Spot::FolderOtherCase(Some(folder)) if folder == stored));
            }
            assert_eq!(finder.nearest_folder("pack/Deep/x")?, root.join("pack"));
            let folder = finder.respell("pack/Deep/x", "pack/deep")?;
            assert_eq!(folder.as_deref(), Some("pack/Deep"));
            assert!(matches!(finder.look("pack/Deep/x")?, Spot::Free(_)));
            assert!(!finder.look("pack/page")?.is_absent());
        }
        Ok(())
    }

    #[test]
    fn a_path_is_cut_where_another_one_ends() {
        for (path, other, cut) in [
            ("a/b/c", "X", "a"),
            ("a/b/c", "X/Y", "a/b"),
            ("a/b/c", "X/Y/Z", "a/b/c"),
            ("a", "X/Y", "a"),
        ] {
            assert_eq!(first_parts(path, other), cut);
        }
    }

    #[test]
    fn nothing_on_another_drive_or_in_leynets_folder_is_touched() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = init_sync_root(dir.path())?;
        fs::create_dir_all(root.join("sub/home"))?;
        fs::write(root.join("sub/file"), b"x")?;
        fs::write(root.join("top"), b"x")?;
        let mut own = Own::default();
        own.add("sub/home");
        let mut finder = Finder::new(&root, Arc::new(own));
        for path in ["sub/home/identity.key", "sub/home/new/x", "sub/home"] {
            let spot = finder.look(path)?;
            assert!(matches!(spot, Spot::LeftOut) && !spot.is_absent(), "{path}");
            assert!(finder.open(path)?.is_none());
        }
        assert!(finder.make_folder("sub/home/x").is_err());
        assert!(finder.open("sub/file")?.is_some());
        // A drive that was connected again has another number than before.
        let other = disk::drive(&root.symlink_metadata()?).wrapping_add(1);
        let mut finder = Finder::new(&root, Arc::default()).on_drive(other);
        assert!(finder.open("sub/file")?.is_some());
        #[cfg(unix)]
        {
            // Every system has a real one here.
            let root = Path::new("/");
            let drive = |path: &Path| fs::metadata(path).map(|meta| disk::drive(&meta));
            assert_ne!(drive(root)?, drive(&root.join("dev"))?);
            for known in [drive(root)?, other] {
                let mut finder = Finder::new(root, Arc::default()).on_drive(known);
                let spot = finder.look("dev/null")?;
                assert!(matches!(spot, Spot::LeftOut) && !spot.is_absent());
                assert!(finder.make_folder("dev/x").is_err());
            }
        }

        // Whatever wrote it, this may be somebody's key.
        fs::write(root.join("sub/identity.key"), [7; 32])?;
        fs::write(root.join("sub/identity.enc"), [7; 33])?;
        let spot = finder.look("sub/identity.key")?;
        assert!(matches!(spot, Spot::LeftOut) && !spot.is_absent());
        assert!(finder.open("sub/identity.key")?.is_none());
        assert!(finder.open("sub/identity.enc")?.is_some());

        // Renamed LeyNet home (known only by inode in `Own`) and runtime-created
        // nested `.leynet-home` must be blocked even on the `direct == true` path.
        let nested_old = root.join("sub/old_home");
        fs::create_dir_all(nested_old.join("deep"))?;
        let own_by_inode = super::super::own::Homes::new(vec![nested_old.clone()]).inside(&root);
        let nested_renamed = root.join("sub/renamed_home");
        fs::rename(&nested_old, &nested_renamed)?;
        fs::write(nested_renamed.join("deep/secret.txt"), b"x")?;

        let runtime_home = root.join("sub/runtime_home");
        fs::create_dir_all(runtime_home.join("deep"))?;
        fs::write(runtime_home.join(crate::home::MARK), b"")?;
        fs::write(runtime_home.join("deep/secret.txt"), b"x")?;

        let mut finder = Finder::new(&root, Arc::new(own_by_inode));
        for blocked in [
            "sub/renamed_home",
            "sub/renamed_home/deep/secret.txt",
            "sub/renamed_home/deep/new.txt",
            "sub/runtime_home",
            "sub/runtime_home/deep/secret.txt",
            "sub/runtime_home/deep/new.txt",
        ] {
            let spot = finder.look(blocked)?;
            assert!(
                matches!(spot, Spot::LeftOut) && !spot.is_absent(),
                "expected LeftOut for {blocked}, got {spot:?}"
            );
            assert!(finder.open(blocked)?.is_none(), "{blocked}");
        }
        assert!(finder.make_folder("sub/renamed_home/deep/new.txt").is_err());
        assert!(finder.make_folder("sub/runtime_home/deep/new.txt").is_err());
        assert_eq!(
            finder.nearest_folder("sub/runtime_home/deep/x")?,
            root.join("sub")
        );
        assert_eq!(
            finder.nearest_folder("sub/renamed_home/deep/x")?,
            root.join("sub")
        );

        // If an ancestor of `root` becomes a LeyNet home, every lookup fails closed.
        let child_root = init_sync_root(&root.join("child_sync"))?;
        fs::write(child_root.join("note.txt"), b"ok")?;
        let mut child_finder = Finder::new(&child_root, Arc::default());
        assert!(child_finder.open("note.txt")?.is_some());
        fs::write(root.join(crate::home::MARK), b"")?;
        child_finder.start_over();
        assert!(verify_root_unchanged(&child_root).is_err());
        assert!(child_finder.look("note.txt").is_err());
        assert!(child_finder.nearest_folder("sub/x").is_err());
        Ok(())
    }
}
