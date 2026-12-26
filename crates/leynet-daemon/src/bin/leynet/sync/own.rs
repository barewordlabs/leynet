//! LeyNet's own folders and keys. Nothing in such a folder is ever sent, and
//! nothing from others gets into it.

use std::fs;
use std::path::{Path, PathBuf};

use super::disk::place;
use super::names;
use crate::home::MARK;
use crate::keyfile::ENCRYPTED_LEN;

/// The sizes of a key, without a passphrase and with one.
const KEY_LENS: [u64; 2] = [32, ENCRYPTED_LEN as u64];
/// Files with a device's key. The last one is there for a moment while one of
/// the others is written.
const KEYS: [&str; 3] = ["identity.key", "identity.enc", "identity.next"];

/// Where LeyNet keeps its keys on this computer. A folder may not exist yet.
#[derive(Clone, Debug, Default)]
pub struct Homes(Vec<PathBuf>);

/// Those folders inside one synced folder.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Own {
    /// Paths as [`key`] makes them.
    paths: Vec<String>,
    /// The same folders without their names, because a folder can have several.
    places: Vec<(u64, u64)>,
}

/// Whether a file may be the key of a device, by its name and size. Such a file
/// is neither sent nor accepted, wherever it is. Somebody can have copied it
/// out of its folder.
pub fn is_key(path: &str, size: u64) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    KEY_LENS.contains(&size) && KEYS.contains(&&*names::folded(name))
}

/// Whether some LeyNet works with this folder, perhaps not the one that asks.
/// The keys alone do not tell that: other programs have files like these. The
/// mark cannot come from another device, because its name is hidden.
pub fn is_home(folder: &Path) -> bool {
    let mark = folder.join(MARK).symlink_metadata();
    mark.is_ok_and(|meta| meta.is_file())
}

/// The real path, also of a folder that does not exist yet.
fn real(path: &Path) -> PathBuf {
    let mut missing = Vec::new();
    for above in path.ancestors() {
        if let Ok(real) = fs::canonicalize(above) {
            return missing
                .iter()
                .rev()
                .fold(real, |path, name| path.join(name));
        }
        missing.extend(above.file_name());
    }
    path.to_owned()
}

/// Makes paths equal that lead to the same folder here.
fn key(path: &str) -> String {
    match cfg!(any(windows, target_vendor = "apple")) {
        true => names::folded(path),
        false => path.to_owned(),
    }
}

impl Homes {
    pub fn new(folders: Vec<PathBuf>) -> Self {
        Self(folders)
    }

    /// Whether a folder is one of them or lies in one. It may not exist yet.
    pub fn hold(&self, folder: &Path) -> bool {
        let folder = std::path::absolute(folder).unwrap_or_else(|_| folder.to_owned());
        let folder = real(&folder);
        let places: Vec<_> = self.places().collect();
        self.0.iter().any(|home| folder.starts_with(real(home)))
            || folder.ancestors().any(|above| {
                let place = fs::metadata(above).ok().and_then(|meta| place(&meta));
                place.is_some_and(|place| places.contains(&place)) || is_home(above)
            })
    }

    fn places(&self) -> impl Iterator<Item = (u64, u64)> {
        let homes = self.0.iter().filter_map(|home| fs::metadata(home).ok());
        homes.filter_map(|meta| place(&meta))
    }

    /// What of them is in a synced folder at the moment.
    pub fn inside(&self, root: &Path) -> Own {
        let mut own = Own {
            paths: Vec::new(),
            places: self.places().collect(),
        };
        for home in &self.0 {
            if let Ok(path) = real(home).strip_prefix(root) {
                let parts: Vec<_> = path.iter().map(|part| part.to_string_lossy()).collect();
                own.add(&parts.join("/"));
            }
        }
        own
    }
}

impl Own {
    pub fn add(&mut self, path: &str) {
        let path = key(path);
        if !path.is_empty() && !self.paths.contains(&path) {
            self.paths.push(path);
        }
    }

    /// Whether a path in the synced folder leads into one of them.
    pub fn covers(&self, path: &str) -> bool {
        if self.paths.is_empty() {
            return false;
        }
        let path = key(path);
        self.paths.iter().any(|own| names::inside(&path, own))
    }

    /// Whether this folder is one of them under another name.
    pub fn is(&self, meta: &fs::Metadata) -> bool {
        place(meta).is_some_and(|place| self.places.contains(&place))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Result;

    #[test]
    fn leynets_own_folder_is_known_by_every_path() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = fs::canonicalize(dir.path())?;
        let sync = root.join("sync");
        fs::create_dir_all(sync.join("Local/LeyNet/profiles/work"))?;
        let homes = |path: PathBuf| Homes::new(vec![path]);
        let own = homes(sync.join("Local/LeyNet")).inside(&sync);
        assert!(own.covers("Local/LeyNet") && own.covers("Local/LeyNet/profiles/work/x"));
        assert!(!own.covers("Local") && !own.covers("Local/LeyNetwork") && !own.covers(""));
        assert!(own.is(&fs::metadata(sync.join("Local/LeyNet"))?) || cfg!(windows));
        assert!(!own.is(&fs::metadata(&sync)?));
        // Where case does not matter, neither does it here.
        let blind = cfg!(any(windows, target_vendor = "apple"));
        assert_eq!(own.covers("local/leynet/identity.key"), blind);

        // It may come later, so nobody can prepare it for this device.
        let own = homes(sync.join("Local/new/place")).inside(&sync);
        assert!(own.covers("Local/new/place/identity.key") && !own.covers("Local/new"));
        // Elsewhere it is none of this folder's business.
        assert!(!homes(root.join("home")).inside(&sync).covers("home"));

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(sync.join("Local"), root.join("link"))?;
            let own = homes(root.join("link/LeyNet")).inside(&sync);
            assert!(own.covers("Local/LeyNet/identity.key"));
        }

        for (home, folder, held) in [
            ("sync/Local/LeyNet", "sync/Local/LeyNet/profiles", true),
            ("sync/Local/LeyNet", "sync/Local/LeyNet", true),
            ("sync/Local/LeyNet", "sync/Local", false),
            ("none", "sync/Local", false),
        ] {
            assert_eq!(
                homes(root.join(home)).hold(&root.join(folder)),
                held,
                "{folder}"
            );
        }
        Ok(())
    }

    #[test]
    fn only_leynet_itself_can_make_a_folder_its_own() -> Result<()> {
        let dir = tempfile::tempdir()?;
        // Another program, or another device, can write all of these.
        for (name, size) in [
            ("identity.key", 32),
            ("identity.enc", ENCRYPTED_LEN),
            ("settings.json", 90),
        ] {
            fs::write(dir.path().join(name), vec![7; size])?;
        }
        fs::create_dir(dir.path().join("network"))?;
        let held = || Homes::default().hold(&dir.path().join("profiles/x"));
        assert!(!is_home(dir.path()) && !held());

        // Every LeyNet does this, also one that this program knows nothing of.
        let home = crate::home::Home::locate(Some(dir.path().join("home")))?;
        home.create_member(None, None, false, false)?;
        assert!(is_home(home.path()) && Homes::default().hold(&home.path().join("x")));
        assert!(
            crate::transfers::file_name(MARK).is_none(),
            "nobody can send it"
        );
        home.remove_network()?;
        assert!(!is_home(home.path()));
        // One from before there was a mark gets it when it is used.
        home.create_member(None, None, false, false)?;
        fs::remove_file(home.path().join(MARK))?;
        home.identity()?;
        assert!(is_home(home.path()));
        Ok(())
    }

    #[test]
    fn keys_are_known_by_name_and_size() {
        for (path, size) in [
            ("identity.key", 32),
            ("a/b/identity.enc", 96),
            ("a/identity.next", 32),
            ("a/identity.next", 96),
            // Where case does not matter, this is the same file.
            ("a/Identity.KEY", 32),
        ] {
            assert!(is_key(path, size), "{path}");
        }
        for (path, size) in [
            ("identity.key", 33),
            ("identity.key", 0),
            ("identity.key/notes", 32),
            ("my-identity.key", 32),
            ("identity.keys", 96),
        ] {
            assert!(!is_key(path, size), "{path}");
        }
    }
}
