//! Finds the files that a command means. What cannot be sent is left out of a folder,
//! and somebody hears of it.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{MAX_SENDING, file_name};
use crate::sync::{Homes, KEY, MAX_DEPTH, MAX_PATH, OWN, is_home, is_key};
use crate::{Failure, Result};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendItem {
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

/// What of a folder is not sent: why, how often, and one example.
type LeftOut = BTreeMap<&'static str, (usize, PathBuf)>;

const HIDDEN: &str = "hidden files and folders never are";
const LINK: &str = "a symlink";
const BAD_NAME: &str = "the name does not work on every system";
const DEEP: &str = "too many folders inside each other";
const LONG: &str = "the name with all folders is too long";
const ODD: &str = "neither a file nor a folder";
const UNREADABLE: &str = "it cannot be read";
const EMPTY: &str = "the folder has no files that can be sent";

fn leave_out(all: &mut LeftOut, why: &'static str, path: PathBuf) {
    all.entry(why).or_insert((0, path)).0 += 1;
}

/// A path for the terminal.
pub fn plain(path: &Path) -> String {
    let text = path.to_string_lossy();
    text.chars().filter(|c| !c.is_control()).collect()
}

/// Says which file it was that something went wrong with.
pub fn named<T>(path: &Path, done: std::io::Result<T>) -> Result<T> {
    done.map_err(|e| Failure::Message(format!("{}: {e}", plain(path))))
}

/// Refuses files that live inside LeyNet's own home folders or match the name
/// and size of a device key, matching folder synchronization's rules.
pub(super) fn check_allowed_file(path: &Path, name: &str, size: u64, homes: &Homes) -> Result<()> {
    let parent = path.parent().unwrap_or(path);
    if homes.hold(parent) || is_home(parent) {
        return Err(Failure::Message(format!(
            "{} cannot be sent ({OWN}).",
            plain(path)
        )));
    }
    if is_key(name, size) {
        return Err(Failure::Message(format!(
            "{} cannot be sent ({KEY}).",
            plain(path)
        )));
    }
    Ok(())
}

/// Expand file and directory arguments into a deterministic, symlink-safe send
/// list. Says what of a folder is left out, because it cannot be sent.
pub fn collect_send_items(inputs: &[PathBuf]) -> Result<Vec<SendItem>> {
    let mut left_out = LeftOut::new();
    let homes = Homes::new(crate::home::own_folders());
    let items = collect(inputs, &homes, &mut left_out);
    for (why, (count, example)) in &left_out {
        let more = match count {
            1 => String::new(),
            _ => format!(" and {} more", count - 1),
        };
        eprintln!("Not sent: {}{more} ({why}).", plain(example));
    }
    items
}

fn collect(inputs: &[PathBuf], homes: &Homes, left_out: &mut LeftOut) -> Result<Vec<SendItem>> {
    let mut items = Vec::new();
    for input in inputs {
        let canonical = named(input, std::fs::canonicalize(input))?;
        let folder = canonical.is_dir();
        if folder && (homes.hold(&canonical) || is_home(&canonical)) {
            return Err(Failure::Message(format!(
                "Folder {} cannot be sent ({OWN}).",
                plain(input)
            )));
        }
        let name = canonical.file_name().and_then(|name| name.to_str());
        let Some(name) = name.and_then(file_name) else {
            return Err(Failure::Message(match folder {
                true => format!(
                    "Folder {} cannot be sent (hidden or unsupported name).",
                    plain(input)
                ),
                false => format!(
                    "{} cannot be sent (hidden or unsupported file name).",
                    plain(input)
                ),
            }));
        };
        if !folder {
            let meta = named(input, std::fs::metadata(&canonical))?;
            if !meta.is_file() {
                return Err(Failure::Message(format!("{} is not a file.", plain(input))));
            }
            check_allowed_file(&canonical, name, meta.len(), homes)?;
            add_item(&mut items, canonical, None)?;
            continue;
        }
        let (before, entries) = (items.len(), named(input, sorted(&canonical))?);
        walk_folder(entries, name, 1, homes, &mut items, left_out)?;
        if items.len() == before {
            return Err(Failure::Message(format!(
                "Folder {} contains no files that can be sent.",
                plain(input)
            )));
        }
    }
    // Somebody can name the same file twice.
    let mut seen = HashSet::new();
    items.retain(|item| seen.insert((item.path.clone(), item.folder.clone())));
    Ok(items)
}

fn add_item(items: &mut Vec<SendItem>, path: PathBuf, folder: Option<String>) -> Result<()> {
    if items.len() >= MAX_SENDING {
        return Err(Failure::Message(format!(
            "Too many files in one send (limit {MAX_SENDING}). Archive the folder first."
        )));
    }
    items.push(SendItem { path, folder });
    Ok(())
}

fn sorted(dir: &Path) -> std::io::Result<Vec<std::fs::DirEntry>> {
    let mut entries = std::fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    Ok(entries)
}

/// Looks at what is in a real folder. Nothing below it is a link, so all paths are
/// real. `depth` is the number of folders in `folder`.
fn walk_folder(
    entries: Vec<std::fs::DirEntry>,
    folder: &str,
    depth: usize,
    homes: &Homes,
    out: &mut Vec<SendItem>,
    left_out: &mut LeftOut,
) -> Result<()> {
    for entry in entries {
        let (path, name) = (entry.path(), entry.file_name());
        if name.as_encoded_bytes().starts_with(b".") {
            // The Finder and many other programs leave these everywhere.
            leave_out(left_out, HIDDEN, path);
            continue;
        }
        let Ok(kind) = entry.file_type() else {
            leave_out(left_out, UNREADABLE, path);
            continue;
        };
        if kind.is_symlink() {
            leave_out(left_out, LINK, path);
            continue;
        }
        let Some(name) = name.to_str().and_then(file_name) else {
            leave_out(left_out, BAD_NAME, path);
            continue;
        };
        if kind.is_file() {
            let Ok(meta) = entry.metadata() else {
                leave_out(left_out, UNREADABLE, path);
                continue;
            };
            if is_key(name, meta.len()) {
                leave_out(left_out, KEY, path);
                continue;
            }
            match folder.len() + name.len() < MAX_PATH {
                true => add_item(out, path, Some(folder.to_owned()))?,
                false => leave_out(left_out, LONG, path),
            }
        } else if !kind.is_dir() {
            leave_out(left_out, ODD, path);
        } else if homes.hold(&path) || is_home(&path) {
            leave_out(left_out, OWN, path);
        } else if depth >= MAX_DEPTH {
            leave_out(left_out, DEEP, path);
        } else if let Ok(entries) = sorted(&path) {
            let before = out.len();
            walk_folder(
                entries,
                &format!("{folder}/{name}"),
                depth + 1,
                homes,
                out,
                left_out,
            )?;
            if out.len() == before {
                leave_out(left_out, EMPTY, path);
            }
        } else {
            leave_out(left_out, UNREADABLE, path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::Transfers;
    use super::super::folder_segments;
    use super::super::tests::laptop;
    use super::*;
    use crate::home::Home;

    #[test]
    fn what_cannot_be_sent_is_left_out_of_a_folder_and_counted() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let root = folder.path().canonicalize()?;
        let trip = root.join("trip");
        std::fs::create_dir_all(trip.join("day1/.thumbs"))?;
        for name in [
            ".DS_Store",
            "a.jpg",
            "day1/.DS_Store",
            "day1/.thumbs/x",
            "day1/b.jpg",
        ] {
            std::fs::write(trip.join(name), name)?;
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink("/", trip.join(".link"))?;
        let list = |items: &[SendItem]| -> Vec<(PathBuf, Option<String>)> {
            let all = items.iter();
            all.map(|item| (item.path.clone(), item.folder.clone()))
                .collect()
        };
        let look = |inputs: &[PathBuf]| -> Result<(Vec<SendItem>, LeftOut)> {
            let mut left_out = LeftOut::new();
            Ok((collect(inputs, &Homes::default(), &mut left_out)?, left_out))
        };
        let (items, left_out) = look(&[trip.clone(), trip.join("a.jpg"), trip.clone()])?;
        let wanted = [
            (trip.join("a.jpg"), Some("trip".to_owned())),
            (trip.join("day1/b.jpg"), Some("trip/day1".into())),
            (trip.join("a.jpg"), None),
        ];
        assert_eq!(list(&items), wanted);
        let count = if cfg!(unix) { 4 } else { 3 };
        let hidden = (2 * count, trip.join(".DS_Store"));
        assert_eq!(left_out, LeftOut::from([(HIDDEN, hidden)]));
        // Asked for by name, it is refused and not left out without a word.
        assert!(look(&[trip.join(".DS_Store")]).is_err());

        // One of these used to stop the whole folder.
        let deepest = ["n"; MAX_DEPTH - 1].join("/");
        let long = vec!["l".repeat(150); 5].join("/");
        for path in [&deepest, &format!("{deepest}/n"), &long, "empty/too"] {
            std::fs::create_dir_all(trip.join(path))?;
        }
        std::fs::write(trip.join(&deepest).join("last"), "x")?;
        std::fs::write(trip.join(&deepest).join("n/beyond"), "x")?;
        std::fs::write(trip.join(&long).join("s".repeat(60)), "x")?;
        std::fs::write(trip.join(&long).join("fits"), "x")?;
        #[cfg(unix)]
        for name in ["one", "two"] {
            std::os::unix::fs::symlink("a.jpg", trip.join(name))?;
            std::fs::write(trip.join(format!("{name}: a title")), "x")?;
        }
        let (items, left_out) = look(std::slice::from_ref(&trip))?;
        let folders: Vec<_> = items.iter().filter_map(|i| i.folder.as_deref()).collect();
        assert_eq!(items.len(), 4);
        for folder in folders {
            assert!(folder_segments(folder).is_some(), "{folder}");
        }
        let count = |why| left_out.get(why).map_or(0, |(count, _)| *count);
        assert_eq!((count(DEEP), count(LONG), count(EMPTY)), (1, 1, 2));
        let odd = if cfg!(unix) { (2, 2) } else { (0, 0) };
        assert_eq!((count(LINK), count(BAD_NAME)), odd);
        #[cfg(unix)]
        assert_eq!(left_out[LINK].1, trip.join("one"));

        std::fs::remove_file(trip.join("a.jpg"))?;
        for name in ["day1", "n", "l"] {
            let name = if name == "l" {
                "l".repeat(150)
            } else {
                name.into()
            };
            std::fs::remove_dir_all(trip.join(name))?;
        }
        let Err(e) = look(&[trip]) else {
            panic!("nothing is left to send");
        };
        assert!(e.to_string().contains("contains no files"), "{e}");
        Ok(())
    }

    #[test]
    fn every_problem_with_a_file_names_it() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let home = Home::locate(Some(folder.path().to_owned()))?;
        let transfers = Transfers::open(&home)?;
        let missing = folder.path().join("missing.jpg");
        let plain_folder = folder.path().join("plain");
        std::fs::create_dir(&plain_folder)?;
        let said = [
            collect_send_items(std::slice::from_ref(&missing)).err(),
            transfers.plan(&laptop(), &missing, None).err(),
            transfers.plan(&laptop(), &plain_folder, None).err(),
            transfers
                .plan(&laptop(), &missing.with_file_name(".x"), None)
                .err(),
        ];
        let names = [
            "missing.jpg",
            "missing.jpg",
            "plain is not a file",
            ".x cannot",
        ];
        for (e, name) in said.iter().zip(names) {
            let e = e.as_ref().ok_or("an error")?.to_string();
            assert!(e.contains(name), "{e}");
        }
        assert_eq!(plain(Path::new("a\u{1b}[2Jb")), "a[2Jb");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let closed = folder.path().join("closed");
            std::fs::create_dir_all(closed.join("inside"))?;
            std::fs::write(closed.join("a"), "a")?;
            let allow = |path: &Path, mode| {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            };
            allow(&closed.join("inside"), 0)?;
            let mut left_out = LeftOut::new();
            let items = collect(
                std::slice::from_ref(&closed),
                &Homes::default(),
                &mut left_out,
            )?;
            allow(&closed.join("inside"), 0o700)?;
            // Somebody with all rights can read it after all.
            assert_eq!(items.len(), 1);
            assert_eq!(left_out.values().map(|(count, _)| count).sum::<usize>(), 1);
            allow(&closed, 0)?;
            let e = collect_send_items(std::slice::from_ref(&closed)).err();
            allow(&closed, 0o700)?;
            assert!(e.is_none_or(|e| e.to_string().contains("closed")));
        }
        Ok(())
    }

    #[test]
    fn device_keys_and_leynet_homes_are_excluded_consistently() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().canonicalize()?;
        let docs = root.join("documents");
        std::fs::create_dir_all(docs.join("nested"))?;
        std::fs::write(docs.join("report.txt"), b"hello")?;
        std::fs::write(docs.join("identity.key"), vec![0u8; 32])?;
        std::fs::write(docs.join("nested/identity.enc"), vec![0u8; 96])?;
        std::fs::write(docs.join("nested/Identity.NEXT"), vec![0u8; 32])?;
        // Non-key sizes with the same name stay sendable, matching folder sync.
        std::fs::write(docs.join("nested/identity.key"), vec![0u8; 33])?;
        // A LeyNet home directory inside documents/ is skipped wholesale.
        let embedded_home = Home::locate(Some(docs.join("profile")))?;
        embedded_home.create_member(None, None, false, false)?;
        std::fs::write(embedded_home.path().join("notes.txt"), b"private")?;

        let homes = Homes::new(vec![embedded_home.path().to_owned()]);
        let mut left_out = LeftOut::new();
        let items = collect(std::slice::from_ref(&docs), &homes, &mut left_out)?;
        let sent_paths: Vec<_> = items.into_iter().map(|i| i.path).collect();
        assert_eq!(
            sent_paths,
            vec![docs.join("nested/identity.key"), docs.join("report.txt")]
        );
        assert_eq!(left_out.get(KEY).map(|(n, _)| *n), Some(3));
        assert_eq!(left_out.get(OWN).map(|(n, _)| *n), Some(1));

        // Direct sends of a key file or LeyNet home fail closed.
        let mut direct_left = LeftOut::new();
        let err = collect(&[docs.join("identity.key")], &homes, &mut direct_left)
            .err()
            .ok_or("expected key refusal")?
            .to_string();
        assert!(err.contains(KEY), "{err}");
        let err = collect(&[embedded_home.path().to_owned()], &homes, &mut direct_left)
            .err()
            .ok_or("expected home refusal")?
            .to_string();
        assert!(err.contains(OWN), "{err}");
        let err = collect(
            &[embedded_home.path().join("notes.txt")],
            &homes,
            &mut direct_left,
        )
        .err()
        .ok_or("expected file-in-home refusal")?
        .to_string();
        assert!(err.contains(OWN), "{err}");
        Ok(())
    }
}
