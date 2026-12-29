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
/// Resolves `.`, `..`, and symlinks (including dangling ones) component-by-component
/// while canonicalizing every existing prefix, so `..` over non-existent segments or
/// symlinks can never bypass LeyNet-home containment checks.
/// Returns `None` if symlink resolution exhausts its hop budget (fail-closed).
fn real(path: &Path) -> Option<PathBuf> {
    use std::collections::VecDeque;
    use std::ffi::OsString;
    use std::path::Component;

    enum Seg {
        Prefix(OsString),
        Root(OsString),
        Cur,
        Parent,
        Normal(OsString),
    }

    fn push_front_components(queue: &mut VecDeque<Seg>, p: &Path) {
        let segs: Vec<Seg> = p
            .components()
            .map(|c| match c {
                Component::Prefix(prefix) => Seg::Prefix(prefix.as_os_str().to_os_string()),
                Component::RootDir => Seg::Root(c.as_os_str().to_os_string()),
                Component::CurDir => Seg::Cur,
                Component::ParentDir => Seg::Parent,
                Component::Normal(name) => Seg::Normal(name.to_os_string()),
            })
            .collect();
        for seg in segs.into_iter().rev() {
            queue.push_front(seg);
        }
    }

    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_owned());
    let mut pending = VecDeque::new();
    push_front_components(&mut pending, &abs);

    let mut cur = PathBuf::new();
    let mut symlinks_left = 40u8;
    while let Some(seg) = pending.pop_front() {
        match seg {
            Seg::Prefix(prefix) => cur.push(prefix),
            Seg::Root(root) => cur.push(root),
            Seg::Cur => {}
            Seg::Parent => {
                if let Ok(canon) = fs::canonicalize(&cur) {
                    cur = canon;
                }
                cur.pop();
            }
            Seg::Normal(name) => {
                cur.push(name);
                if let Ok(canon) = fs::canonicalize(&cur) {
                    cur = canon;
                } else if let Ok(target) = fs::read_link(&cur) {
                    if symlinks_left == 0 {
                        return None;
                    }
                    symlinks_left -= 1;
                    if target.is_absolute() {
                        cur.clear();
                    } else {
                        cur.pop();
                    }
                    push_front_components(&mut pending, &target);
                }
            }
        }
    }
    Some(cur)
}

/// Makes paths equal that lead to the same folder here.
fn key(path: &str) -> String {
    match cfg!(any(windows, target_vendor = "apple")) {
        true => names::folded(path),
        false => path.to_owned(),
    }
}

fn path_starts_with(path: &Path, base: &Path) -> bool {
    if !cfg!(any(windows, target_vendor = "apple")) {
        return path.starts_with(base);
    }
    let mut path_it = path.components();
    for base_comp in base.components() {
        let Some(path_comp) = path_it.next() else {
            return false;
        };
        if key(&path_comp.as_os_str().to_string_lossy())
            != key(&base_comp.as_os_str().to_string_lossy())
        {
            return false;
        }
    }
    true
}

fn strip_path_prefix(path: &Path, base: &Path) -> Option<PathBuf> {
    if !cfg!(any(windows, target_vendor = "apple")) {
        return path.strip_prefix(base).ok().map(Path::to_owned);
    }
    let mut path_it = path.components();
    for base_comp in base.components() {
        let path_comp = path_it.next()?;
        if key(&path_comp.as_os_str().to_string_lossy())
            != key(&base_comp.as_os_str().to_string_lossy())
        {
            return None;
        }
    }
    let mut rel = PathBuf::new();
    for rest in path_it {
        rel.push(rest.as_os_str());
    }
    Some(rel)
}

impl Homes {
    pub fn new(folders: Vec<PathBuf>) -> Self {
        Self(folders)
    }

    /// Whether a folder is one of them or lies in one. It may not exist yet.
    /// Fails closed (`true`) if symlink resolution exceeds its hop budget.
    pub fn hold(&self, folder: &Path) -> bool {
        let Some(folder) = real(folder) else {
            return true;
        };
        let places: Vec<_> = self.places().collect();
        self.0
            .iter()
            .any(|home| real(home).is_some_and(|home| path_starts_with(&folder, &home)))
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
        let Some(root) = real(root) else {
            return Own::default();
        };
        let mut own = Own {
            paths: Vec::new(),
            places: self.places().collect(),
        };
        for home in &self.0 {
            if let Some(home) = real(home)
                && let Some(path) = strip_path_prefix(&home, &root)
            {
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
            // Non-existent future home with varied casing on case-insensitive disks.
            ("future/LeyNet", "future/leynet/inbox", blind),
            ("future/LeyNet", "future/leynetwork/inbox", false),
            // `..` over non-existent segments must never escape containment.
            (
                "sync/Local/LeyNet",
                "sync/missing/../Local/LeyNet/sub",
                true,
            ),
            (
                "future/LeyNet",
                "future/missing/deep/../../LeyNet/sub",
                true,
            ),
            ("future/LeyNet", "future/missing/../leynet/sub", blind),
        ] {
            assert_eq!(
                homes(root.join(home)).hold(&root.join(folder)),
                held,
                "{folder}"
            );
        }
        #[cfg(unix)]
        {
            // Symlink followed by `..` pointing into a LeyNet home must also be caught.
            fs::create_dir_all(root.join("other/nested"))?;
            std::os::unix::fs::symlink(root.join("other/nested"), root.join("shortcut"))?;
            let target_home = root.join("other/target-home");
            assert!(
                homes(target_home.clone()).hold(&root.join("shortcut/../target-home/sub")),
                "symlink + .. into LeyNet home must be blocked"
            );
            // Dangling symlink pointing inside a future LeyNet home must also be caught.
            std::os::unix::fs::symlink(target_home.join("future_inbox"), root.join("dangling"))?;
            assert!(
                homes(target_home.clone()).hold(&root.join("dangling")),
                "dangling symlink into LeyNet home must be blocked"
            );
            // Exhausting the symlink hop budget (e.g. 41x dangling + ..) or hitting a
            // symlink loop must fail closed (`hold == true`).
            let mut exhausted = root.clone();
            for _ in 0..41 {
                exhausted.push("dangling");
                exhausted.push("..");
            }
            exhausted.push("dangling");
            assert!(
                homes(target_home.clone()).hold(&exhausted),
                "exhausted symlink budget must fail closed"
            );
            std::os::unix::fs::symlink(root.join("loop_b"), root.join("loop_a"))?;
            std::os::unix::fs::symlink(root.join("loop_a"), root.join("loop_b"))?;
            assert!(
                homes(target_home).hold(&root.join("loop_a")),
                "symlink loop must fail closed"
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
