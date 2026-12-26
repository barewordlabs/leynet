//! Two properties of a file on Unix: whether its owner can run it, and whether
//! nobody else can read it. A system or disk without them keeps what it hears.

use std::fs::{self, File};
use std::path::Path;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use super::disk::{create_temp, open_nofollow_read};

/// The properties as a disk has them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rights {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub executable: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private: bool,
}

impl Rights {
    fn of_mode(mode: u32) -> Self {
        Self {
            executable: mode & 0o100 != 0,
            private: mode & 0o044 == 0,
        }
    }
    /// `None` where the system has no such thing.
    pub fn of(meta: &fs::Metadata) -> Option<Self> {
        mode(meta).map(Self::of_mode)
    }
    /// These, except for what changed between the two others.
    pub fn after(self, then: Self, now: Self) -> Self {
        let pick = |own, then, now| if then == now { own } else { now };
        Self {
            executable: pick(self.executable, then.executable, now.executable),
            private: pick(self.private, then.private, now.private),
        }
    }
}

/// The properties as all devices agree on them, and how often somebody changed
/// them. They are no part of the content and have a history of their own, so that
/// they never make a second file. The one that changed more often counts. If two
/// devices changed them at once, the private one does, or the executable one.
///
/// The number of changes, one bit for private, and one for executable.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Agreed(u32);

const MAX_CHANGES: u32 = u32::MAX >> 2;

impl Agreed {
    fn new(changes: u32, rights: Rights) -> Self {
        Self(changes << 2 | u32::from(rights.private) << 1 | u32::from(rights.executable))
    }
    /// Nobody has ever said anything about them.
    pub fn is_usual(&self) -> bool {
        self.0 == 0
    }
    pub fn number(self) -> u32 {
        self.0
    }
    pub fn rights(self) -> Rights {
        Rights {
            executable: self.0 & 1 != 0,
            private: self.0 & 2 != 0,
        }
    }
    /// After somebody here chose these.
    pub fn changed(self, now: Rights) -> Self {
        let changes = self.0 >> 2;
        if now == self.rights() || changes == MAX_CHANGES {
            return self;
        }
        Self::new(changes + 1, now)
    }
    /// After a look at the disk. Only what differs from the last look was
    /// changed here. The rest can differ from what everybody agrees on, because
    /// this disk or user does not allow it.
    pub fn seen(self, then: Option<Rights>, now: Option<Rights>) -> Self {
        match (then, now) {
            (Some(then), Some(now)) => self.changed(self.rights().after(then, now)),
            _ => self,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Text {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    executable: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    private: bool,
    changes: u32,
}
impl Serialize for Agreed {
    fn serialize<S: Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        let Rights {
            executable,
            private,
        } = self.rights();
        let changes = self.0 >> 2;
        let text = Text {
            executable,
            private,
            changes,
        };
        text.serialize(out)
    }
}
impl<'de> Deserialize<'de> for Agreed {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        let Text {
            executable,
            private,
            changes,
        } = Text::deserialize(input)?;
        if !(1..=MAX_CHANGES).contains(&changes) {
            return Err(de::Error::custom("invalid number of changes"));
        }
        let rights = Rights {
            executable,
            private,
        };
        Ok(Self::new(changes, rights))
    }
}

/// The mode of a new file here, on a disk that keeps modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usual(u32);

impl Usual {
    /// Tries it out. Some disks accept every mode and keep none.
    pub fn find(root: &Path) -> Option<Self> {
        let (_temp, file) = create_temp(root, false).ok()?;
        let now = || file.metadata().ok().as_ref().and_then(mode);
        let usual = now()?;
        let keeps = |mode| set_mode(&file, mode).is_ok() && now() == Some(mode);
        [0o600, 0o700, 0o644, 0o755]
            .into_iter()
            .all(keeps)
            .then_some(Self(usual))
    }

    pub fn of_new(self, wanted: Rights) -> u32 {
        self.changed(self.0, Rights::of_mode(self.0), wanted)
    }

    /// A mode after these properties changed. The other bits stay, except for
    /// those that let a program run as somebody else.
    pub fn changed(self, mode: u32, then: Rights, now: Rights) -> u32 {
        let old = Rights::of_mode(mode);
        let new = old.after(then, now);
        let data = match (old.private, new.private) {
            (_, true) => mode & 0o600,
            // Others get no more than from a new file.
            (true, false) => mode & 0o600 | self.0 & 0o066,
            (false, false) => mode & 0o666,
        };
        let run = match new.executable {
            true if old == new => mode & 0o111,
            // Who can read it can run it, as after `chmod +x`.
            true => (data & 0o444) >> 2 | 0o100,
            false => 0,
        };
        data | run
    }
}

/// Changes only what differs between the two on the file at a place. It may
/// belong to somebody else, and then it stays as it is.
pub fn set(path: &Path, usual: Usual, then: Rights, now: Rights) {
    if then == now {
        return;
    }
    if let Ok(file) = open_nofollow_read(path)
        && let Ok(meta) = file.metadata()
        && let Some(mode) = mode(&meta).filter(|_| meta.is_file())
    {
        let _ = set_mode(&file, usual.changed(mode, then, now));
    }
}

/// Who may do what with a file. `None` where the system has no such thing.
pub fn mode(meta: &fs::Metadata) -> Option<u32> {
    #[cfg(unix)]
    return Some(std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o777);
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

pub fn set_mode(file: &File, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    return file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(mode));
    #[cfg(not(unix))]
    {
        let _ = (file, mode);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USUAL: Usual = Usual(0o644);
    fn rights(executable: bool, private: bool) -> Rights {
        Rights {
            executable,
            private,
        }
    }

    #[test]
    fn a_mode_changes_only_where_the_properties_do() {
        let (plain, runs) = (rights(false, false), rights(true, false));
        let (own, own_runs) = (rights(false, true), rights(true, true));
        for (wanted, mode) in [
            (plain, 0o644),
            (runs, 0o755),
            (own, 0o600),
            (own_runs, 0o700),
        ] {
            assert_eq!(USUAL.of_new(wanted), mode);
            assert_eq!(Rights::of_mode(mode), wanted);
        }
        // Whoever keeps all new files private goes on doing so.
        assert_eq!(Usual(0o600).of_new(plain), 0o600);
        assert_eq!(Usual(0o600).of_new(runs), 0o700);
        for (mode, then, now, after) in [
            (0o640, plain, plain, 0o640),
            (0o640, plain, runs, 0o750),
            (0o664, plain, own, 0o600),
            (0o750, runs, own_runs, 0o700),
            (0o700, own_runs, runs, 0o755),
            (0o755, runs, plain, 0o644),
            // Here it is more private than the others know. It stays that way.
            (0o600, plain, runs, 0o700),
            (0o400, own, own, 0o400),
            (0o4755, runs, runs, 0o755),
            (0o711, own_runs, own_runs, 0o711),
        ] {
            let got = USUAL.changed(mode, then, now);
            assert_eq!(got, after, "{mode:o}: {then:?} {now:?} {got:o}");
        }
    }

    #[test]
    fn the_latest_change_counts_on_every_device() {
        let none = Agreed::default();
        let (runs, own) = (rights(true, false), rights(false, true));
        assert_eq!(none.changed(Rights::default()), none);
        let one = none.changed(runs);
        assert!(one > none && one.rights() == runs);
        let back = one.changed(Rights::default());
        assert!(back > one && back.rights() == Rights::default() && !back.is_usual());
        // Two at once: both devices choose the same one.
        assert_eq!(none.changed(own).max(one).rights(), own);
        assert_eq!(back.max(none.changed(own)), back);

        // A disk that shows something else all the time has changed nothing.
        let odd = Some(rights(true, true));
        assert_eq!(back.seen(odd, odd), back);
        assert_eq!(back.seen(None, odd), back);
        assert_eq!(back.seen(odd, None), back);
        let now = back.seen(odd, Some(own));
        assert_eq!(now, back, "it was not executable for the others either");
        let now = one.seen(odd, Some(own));
        assert_eq!((now.rights(), now.0 >> 2), (Rights::default(), 2));
    }

    #[test]
    fn rights_are_checked_when_they_arrive() {
        let read = |text: &str| serde_json::from_str::<Agreed>(text);
        let one = Agreed::default().changed(rights(true, false));
        let text = serde_json::to_string(&one).expect("json");
        assert_eq!(text, r#"{"executable":true,"changes":1}"#);
        assert_eq!(read(&text).expect("same"), one);
        let most = read(r#"{"private":true,"changes":1073741823}"#).expect("the most");
        assert_eq!(most.changed(Rights::default()), most);
        for bad in [
            "{}",
            r#"{"changes":0}"#,
            r#"{"changes":1073741824}"#,
            r#"{"changes":1,"x":1}"#,
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_disk_is_asked_whether_it_keeps_modes() {
        let dir = tempfile::tempdir().expect("folder");
        let usual = Usual::find(dir.path());
        assert_eq!(usual.is_some(), cfg!(unix));
        assert_eq!(fs::read_dir(dir.path()).expect("folder").count(), 0);
        assert_eq!(Usual::find(&dir.path().join("none")), None);
        let path = dir.path().join("a");
        fs::write(&path, b"x").expect("file");
        let now = || Rights::of(&fs::metadata(&path).expect("file"));
        if let Some(usual) = usual {
            set(&path, usual, Rights::default(), rights(true, true));
            assert_eq!(now(), Some(rights(true, true)));
            set(&path, usual, rights(true, true), rights(false, true));
            assert_eq!(now(), Some(rights(false, true)));
        }
    }
}
