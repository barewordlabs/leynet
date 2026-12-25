//! Looks up files strictly inside a synced folder. No link leads out of it, and
//! a name that differs only in case is another name.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use super::disk::open_nofollow_read;
use super::entry::validate_rel_path;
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
    /// Here the name means another file, which differs in case.
    OtherCase,
    /// The same for one of its folders.
    FolderOtherCase,
    /// A link or a folder has the name.
    Taken,
}

impl Spot {
    /// Whether no file or folder has exactly this name.
    pub fn is_absent(&self) -> bool {
        !matches!(self, Self::File(..) | Self::Taken)
    }
}

enum Way {
    Open(PathBuf),
    Missing,
    OtherCase,
}

/// Checks each folder on the way to a file once. That makes it fast for many
/// files, but it should not live longer than one step.
pub struct Finder<'a> {
    root: &'a Path,
    checked: HashSet<String>,
}

impl<'a> Finder<'a> {
    pub fn new(root: &'a Path) -> Self {
        Self {
            root,
            checked: HashSet::new(),
        }
    }

    pub fn root(&self) -> &Path {
        self.root
    }

    pub fn look(&mut self, rel_path: &str) -> Result<Spot> {
        let (folder, name) = split(rel_path)?;
        let path = match self.way(folder)? {
            Way::Open(folder) => folder.join(name),
            Way::Missing => return Ok(Spot::NoFolder),
            Way::OtherCase => return Ok(Spot::FolderOtherCase),
        };
        Ok(match path.symlink_metadata() {
            Err(e) if e.kind() == ErrorKind::NotFound => Spot::Free(path),
            Err(e) => return Err(e.into()),
            Ok(meta) if is_link_or_reparse(&meta) || !meta.is_file() => Spot::Taken,
            Ok(meta) => match named_exactly(&path, name, &meta)? {
                true => Spot::File(path, meta),
                false => Spot::OtherCase,
            },
        })
    }

    /// Opens a file to read it, if it exists.
    pub fn open(&mut self, rel_path: &str) -> Result<Option<(PathBuf, File, fs::Metadata)>> {
        let path = match self.look(rel_path)? {
            Spot::File(path, _) => path,
            Spot::Taken => return Err(taken()),
            _ => return Ok(None),
        };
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

    fn way(&mut self, folder: &str) -> Result<Way> {
        let parts = || folder.split('/').filter(|part| !part.is_empty());
        let mut path = self.root.to_path_buf();
        path.extend(parts());
        if self.checked.contains(folder) {
            return Ok(Way::Open(path));
        }
        // Usually one question shows that no part is a link or misspelled.
        let direct = fs::canonicalize(&path).is_ok_and(|real| real == path)
            && path.symlink_metadata().is_ok_and(|meta| meta.is_dir());
        if !direct {
            verify_root_unchanged(self.root)?;
        }
        if !direct || !cfg!(any(windows, target_vendor = "apple")) {
            let mut path = self.root.to_path_buf();
            for part in parts() {
                path.push(part);
                let meta = match path.symlink_metadata() {
                    Ok(meta) => meta,
                    Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Way::Missing),
                    Err(e) => return Err(e.into()),
                };
                if is_link_or_reparse(&meta) || !meta.is_dir() {
                    return Err("A file or symlink blocks a synced subfolder.".into());
                }
                if !named_exactly(&path, part, &meta)? {
                    return Ok(Way::OtherCase);
                }
            }
        }
        if !direct && fs::canonicalize(&path)? != path {
            return Err("A synced file is outside its folder.".into());
        }
        self.checked.insert(folder.to_owned());
        Ok(Way::Open(path))
    }
}

fn split(rel_path: &str) -> Result<(&str, &str)> {
    validate_rel_path(rel_path).ok_or("Refused unsafe relative sync path.")?;
    Ok(rel_path.rsplit_once('/').unwrap_or(("", rel_path)))
}

pub fn taken() -> Failure {
    "A symlink or folder has the name of a synced file.".into()
}

/// Whether an entry was stored with exactly this name. Many file systems also
/// find `readme.md` as `README.md`. These systems tell the stored name.
#[cfg(any(windows, target_vendor = "apple"))]
fn named_exactly(path: &Path, name: &str, _: &fs::Metadata) -> Result<bool> {
    match fs::canonicalize(path) {
        Ok(real) => Ok(real.file_name() == Some(name.as_ref())),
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
        if !plain || fs::remove_dir(folder).is_err() {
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
        let mut finder = Finder::new(&root);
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
            assert!(matches!(spot, Spot::OtherCase));
            let spot = finder.look("sub/other")?;
            assert!(matches!(spot, Spot::FolderOtherCase));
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
        let mut finder = Finder::new(&root);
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
        for path in ["out/deep/secret", "out/new", "file/inside"] {
            assert!(Finder::new(&root).look(path).is_err(), "{path}");
            assert!(Finder::new(&root).open(path).is_err(), "{path}");
            assert!(Finder::new(&root).make_folder(path).is_err(), "{path}");
        }
        assert!(matches!(Finder::new(&root).look("secret")?, Spot::Taken));
        assert!(Finder::new(&root).open("secret").is_err());
        assert!(Finder::new(&root).look("../up").is_err());

        // The folder itself is replaced while the program runs.
        let moved = root.with_extension("moved");
        fs::rename(&root, &moved)?;
        symlink(&moved, &root)?;
        assert!(Finder::new(&root).look("file").is_err());
        fs::remove_file(&root)?;
        fs::rename(&moved, &root)?;
        assert!(Finder::new(&root).open("file")?.is_some());
        Ok(())
    }
}
