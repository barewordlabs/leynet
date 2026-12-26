//! What devices tell each other about a file: its content, and which device
//! changed it how often.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use aws_lc_rs::digest;
use serde::de::{self, MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::rights::Agreed;
use crate::transfers::file_name;

pub const MAX_FILE_SIZE: u64 = 1 << 40;
/// Lists that may have changed one file. Beyond that the least active ones are
/// forgotten, which can cause a conflict copy but never a loss.
pub const MAX_CLOCK: usize = 1024;
/// Most bytes of an entry as JSON without its path and its counts.
const PLAIN: usize = 272;
/// Folders inside each other, and bytes in a path with all of them.
pub const MAX_DEPTH: usize = 32;
pub const MAX_PATH: usize = 800;

/// Bytes that are written as lowercase hex digits and accepted in no other form.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hex<const N: usize>([u8; N]);
impl<const N: usize> Hex<N> {
    pub fn bytes(&self) -> [u8; N] {
        self.0
    }
}
impl<const N: usize> Default for Hex<N> {
    fn default() -> Self {
        Self([0; N])
    }
}
/// The SHA-256 digest of a file's content.
pub type Sha = Hex<32>;
pub type Device = Hex<8>;

impl Sha {
    pub fn of(data: &[u8]) -> Self {
        digest::digest(&digest::SHA256, data).into()
    }
}
impl From<digest::Digest> for Sha {
    fn from(digest: digest::Digest) -> Self {
        let mut out = [0; 32];
        for (to, from) in out.iter_mut().zip(digest.as_ref()) {
            *to = *from;
        }
        Self(out)
    }
}
impl From<leynet_host::identity::Id> for Device {
    fn from(id: leynet_host::identity::Id) -> Self {
        Self(*id.as_bytes())
    }
}
impl Sha {
    /// Its first bytes, as a name to count under.
    pub fn start(&self) -> Device {
        self.0
            .first_chunk()
            .copied()
            .map_or_else(Device::default, Hex)
    }
}
impl Device {
    /// A name that nobody has used before.
    pub fn random() -> Result<Self, leynet_host::Error> {
        let mut id = [0; 8];
        getrandom::fill(&mut id).map_err(|_| leynet_host::Error::Entropy)?;
        Ok(Self(id))
    }
}
impl<const N: usize> fmt::Display for Hex<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut digits = [0; 64];
        let digits = digits.get_mut(..2 * N).ok_or(fmt::Error)?;
        hex::encode_to_slice(self.0, digits).map_err(|_| fmt::Error)?;
        f.write_str(std::str::from_utf8(digits).map_err(|_| fmt::Error)?)
    }
}
impl<const N: usize> fmt::Debug for Hex<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
impl<const N: usize> FromStr for Hex<N> {
    type Err = &'static str;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut out = [0; N];
        let lower = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
        if !text.bytes().all(lower) || hex::decode_to_slice(text, &mut out).is_err() {
            return Err("expected lowercase hex digits");
        }
        Ok(Self(out))
    }
}
impl<const N: usize> Serialize for Hex<N> {
    fn serialize<S: Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        out.collect_str(self)
    }
}
impl<'de, const N: usize> Deserialize<'de> for Hex<N> {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        struct Text<const N: usize>;
        impl<const N: usize> Visitor<'_> for Text<N> {
            type Value = Hex<N>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{} lowercase hex digits", 2 * N)
            }
            fn visit_str<E: de::Error>(self, text: &str) -> Result<Hex<N>, E> {
                text.parse().map_err(E::custom)
            }
        }
        input.deserialize_str(Text)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    Equal,
    LocalDominates,
    RemoteDominates,
    Concurrent,
}

/// How often a file was changed, and by whom. Each device counts under the name
/// of its list (see [`super::index::Index::writer`]). Sorted by name, never empty.
#[derive(Clone, PartialEq, Eq)]
pub struct Clock(Box<[(Device, u64)]>);

impl Clock {
    pub fn first(device: Device) -> Self {
        Self::counted(device, 1)
    }
    pub fn counted(device: Device, changes: u64) -> Self {
        Self(Box::new([(device, changes)]))
    }
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.0.len()
    }
    /// What it takes as JSON, which is more than in memory.
    fn weight(&self) -> usize {
        let digits = |n: &u64| n.checked_ilog10().map_or(1, |tens| tens as usize + 1);
        self.0.iter().map(|(_, n)| 20 + digits(n)).sum()
    }
    /// How many changes this one has seen that the other has not.
    pub fn ahead_of(&self, other: &Self) -> u64 {
        let ahead = self
            .0
            .iter()
            .map(|(name, n)| n.saturating_sub(other.get(name)));
        ahead.fold(0, u64::saturating_add)
    }
    /// How many changes this one has seen. A later version has seen more.
    pub fn total(&self) -> u64 {
        let all = self.0.iter().map(|(_, n)| *n);
        all.fold(0, u64::saturating_add)
    }
    /// How many changes under this name the file has seen.
    pub fn get(&self, device: &Device) -> u64 {
        let found = self.0.binary_search_by_key(device, |(d, _)| *d);
        found
            .ok()
            .and_then(|i| self.0.get(i))
            .map_or(0, |(_, n)| *n)
    }
    /// Whether nobody else has changed the file.
    pub fn is_only_from(&self, devices: &[Device]) -> bool {
        self.0.iter().all(|(device, _)| devices.contains(device))
    }
    /// The clock after one more change on `device`.
    pub fn bumped(&self, device: Device) -> Self {
        let mut next = self.0.to_vec();
        match next.binary_search_by_key(&device, |(d, _)| *d) {
            Ok(i) => {
                if let Some((_, n)) = next.get_mut(i) {
                    *n = n.saturating_add(1);
                }
            }
            Err(i) => next.insert(i, (device, 1)),
        }
        Self::bounded(next, Some(device))
    }
    pub fn merged(&self, other: &Self) -> Self {
        let mut all: BTreeMap<Device, u64> = self.0.iter().copied().collect();
        for (device, n) in &other.0 {
            let slot = all.entry(*device).or_default();
            *slot = (*slot).max(*n);
        }
        Self::bounded(all.into_iter().collect(), None)
    }
    fn bounded(mut all: Vec<(Device, u64)>, keep: Option<Device>) -> Self {
        while all.len() > MAX_CLOCK {
            let others = all
                .iter()
                .enumerate()
                .filter(|(_, (d, _))| Some(*d) != keep);
            let Some((least, _)) = others.min_by_key(|(_, (_, n))| *n) else {
                break;
            };
            all.remove(least);
        }
        Self(all.into())
    }
    pub fn compare(&self, remote: &Self) -> Order {
        let ahead = |a: &Self, b: &Self| a.0.iter().any(|(device, n)| *n > b.get(device));
        match (ahead(self, remote), ahead(remote, self)) {
            (false, false) => Order::Equal,
            (true, false) => Order::LocalDominates,
            (false, true) => Order::RemoteDominates,
            (true, true) => Order::Concurrent,
        }
    }
}
impl fmt::Debug for Clock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.0.iter().copied()).finish()
    }
}
impl Serialize for Clock {
    fn serialize<S: Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        let mut map = out.serialize_map(Some(self.0.len()))?;
        for (device, n) in &self.0 {
            map.serialize_entry(device, n)?;
        }
        map.end()
    }
}
impl<'de> Deserialize<'de> for Clock {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        struct Counts;
        impl<'de> Visitor<'de> for Counts {
            type Value = Clock;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "1 to {MAX_CLOCK} devices with their number of changes")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Clock, A::Error> {
                let mut all: Vec<(Device, u64)> = Vec::new();
                while let Some((device, n)) = map.next_entry()? {
                    if n == 0 || all.len() >= MAX_CLOCK {
                        return Err(de::Error::custom("invalid clock"));
                    }
                    all.push((device, n));
                }
                all.sort_unstable();
                if all.is_empty() || all.windows(2).any(|w| w[0].0 == w[1].0) {
                    return Err(de::Error::custom("invalid clock"));
                }
                Ok(Clock(all.into()))
            }
        }
        input.deserialize_map(Counts)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncEntry {
    /// Of the last content, if the file is deleted.
    pub sha256: Sha,
    pub size: u64,
    pub mtime_ms: u64,
    pub deleted: bool,
    pub version: Clock,
    pub origin: Device,
    /// They change without a new version of the content.
    #[serde(default, skip_serializing_if = "Agreed::is_usual")]
    pub rights: Agreed,
}

impl SyncEntry {
    /// Whether both stand for the same file content, or for no file. A wrong
    /// size makes it another content, which nobody can have.
    pub fn same_content(&self, other: &Self) -> bool {
        let content = |e: &Self| (e.sha256, e.size);
        self.deleted == other.deleted && (self.deleted || content(self) == content(other))
    }
    /// The entry after `own` deleted the file, which it counts as `writer`.
    pub fn removed(&self, own: Device, writer: Device, now_ms: u64) -> Self {
        Self {
            sha256: self.sha256,
            size: 0,
            mtime_ms: now_ms,
            deleted: true,
            version: self.version.bumped(writer),
            origin: own,
            // A new file with this name goes on counting from here.
            rights: self.rights,
        }
    }
    /// Most bytes that this entry takes as JSON, together with its path. No
    /// name that is allowed needs an escape.
    pub fn weight(&self, path: &str) -> usize {
        path.len() + self.version.weight() + PLAIN
    }
    /// What it takes beyond what is usual. The number of entries is limited, so
    /// only this part has to be counted.
    pub fn bulk(&self, path: &str) -> usize {
        self.weight(path).saturating_sub(PLAIN + USUAL)
    }
}

/// Bytes for the path and the counts of one file that nobody has to account for.
/// Twenty names of lists fit next to a path of usual length.
const USUAL: usize = 512;

/// Validate a slash-separated relative path strictly inside a synced folder.
/// Every part has to pass `transfers::file_name`, so hidden files, traversal, Windows
/// reserved names, control characters, and bidi overrides are rejected.
pub fn validate_rel_path(rel: &str) -> Option<(Vec<&str>, &str)> {
    if rel.len() > MAX_PATH {
        return None;
    }
    let mut folders = Vec::new();
    let mut rest = rel;
    while let Some((folder, inside)) = rest.split_once('/') {
        if folders.len() >= MAX_DEPTH {
            return None;
        }
        folders.push(file_name(folder)?);
        rest = inside;
    }
    Some((folders, file_name(rest)?))
}

pub fn validate_entry(rel_path: &str, entry: &SyncEntry) -> bool {
    validate_rel_path(rel_path).is_some()
        && entry.size <= MAX_FILE_SIZE
        && (!entry.deleted || entry.size == 0)
}

/// 256 sums over a list of files. Two devices compare them to find out which
/// parts of their lists differ, without sending either list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary(Vec<u64>);

impl Summary {
    const PARTS: usize = 256;

    pub fn new() -> Self {
        Self(vec![0; Self::PARTS])
    }
    /// The part of the list that a path belongs to.
    pub fn part(path: &str) -> usize {
        usize::from(Sha::of(path.as_bytes()).0[0])
    }
    pub fn add(&mut self, path: &str, entry: &SyncEntry) {
        let key = Sha::of(path.as_bytes());
        let mut sum = digest::Context::new(&digest::SHA256);
        sum.update(&key.0);
        // What a deleted file contained makes no difference.
        match entry.deleted {
            true => sum.update(b"deleted"),
            false => sum.update(&entry.sha256.0),
        }
        for (device, n) in &entry.version.0 {
            sum.update(&device.0);
            sum.update(&n.to_be_bytes());
        }
        if !entry.rights.is_usual() {
            sum.update(b"rights");
            sum.update(&entry.rights.number().to_be_bytes());
        }
        let sum = Sha::from(sum.finish()).0;
        let sum = sum
            .iter()
            .take(8)
            .fold(0, |all, b| all << 8 | u64::from(*b));
        if let Some(part) = self.0.get_mut(usize::from(key.0[0])) {
            *part ^= sum;
        }
    }
    pub fn differs(&self, other: &Self, part: usize) -> bool {
        self.0.get(part) != other.0.get(part)
    }
}
impl Serialize for Summary {
    fn serialize<S: Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(out)
    }
}
impl<'de> Deserialize<'de> for Summary {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        let sums = Vec::deserialize(input)?;
        if sums.len() != Self::PARTS {
            return Err(de::Error::custom("invalid summary"));
        }
        Ok(Self(sums))
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub const A: &str = "0123456789abcdef";
    pub const B: &str = "fedcba9876543210";

    pub fn device(id: &str) -> Device {
        id.parse().expect("device")
    }
    pub fn clock(pairs: &[(&str, u64)]) -> Clock {
        let mut all: Vec<_> = pairs.iter().map(|(id, n)| (device(id), *n)).collect();
        all.sort_unstable();
        Clock(all.into())
    }
    pub fn live(data: &[u8], mtime_ms: u64, origin: &str, version: &[(&str, u64)]) -> SyncEntry {
        SyncEntry {
            sha256: Sha::of(data),
            size: data.len() as u64,
            mtime_ms,
            deleted: false,
            version: clock(version),
            origin: device(origin),
            rights: Agreed::default(),
        }
    }
    pub fn gone(data: &[u8], mtime_ms: u64, origin: &str, version: &[(&str, u64)]) -> SyncEntry {
        SyncEntry {
            size: 0,
            deleted: true,
            ..live(data, mtime_ms, origin, version)
        }
    }

    #[test]
    fn rel_path_rejects_traversal_hidden_and_reserved() {
        assert!(validate_rel_path("hello.txt").is_some());
        assert!(validate_rel_path("sub/deep/file.bin").is_some());

        for bad in [
            "",
            ".leynet-sync.json",
            ".hidden",
            "sub/.secret",
            "../escape.txt",
            "sub/../escape.txt",
            "/etc/passwd",
            "/",
            "sub/trailing/",
            "sub//double.txt",
            "sub\\win.txt",
            "CON.txt",
            "sub/nul",
            "COM1.log",
            "bad\x00name.txt",
            "bidi\u{202e}txt",
            &format!("{}too-deep.txt", "a/".repeat(MAX_DEPTH + 1)),
        ] {
            assert!(validate_rel_path(bad).is_none(), "expected reject: {bad:?}");
        }
        let deepest = format!("{}ok.txt", "a/".repeat(MAX_DEPTH));
        assert!(validate_rel_path(&deepest).is_some());
        let long = |names| ["n".repeat(100).as_str(); 8].join("/")[..names].to_owned();
        assert!(validate_rel_path(&long(MAX_PATH)).is_some());
        assert!(validate_rel_path(&format!("{}/x", long(MAX_PATH - 1))).is_none());
    }

    #[test]
    fn entries_are_checked_before_anyone_uses_them() {
        let entry = live(b"ok", 1000, A, &[(A, 1)]);
        assert!(validate_entry("ok.txt", &entry));
        let large = SyncEntry {
            size: MAX_FILE_SIZE + 1,
            ..entry.clone()
        };
        assert!(!validate_entry("ok.txt", &large));
        let gone = SyncEntry {
            deleted: true,
            ..entry.clone()
        };
        assert!(
            !validate_entry("ok.txt", &gone),
            "a deleted file has no size"
        );

        let good = serde_json::to_string(&entry).expect("json");
        assert_eq!(
            serde_json::from_str::<SyncEntry>(&good).expect("same"),
            entry
        );
        assert!(good.len() + 8 < entry.weight("ok.txt"));
        // The largest one, as it stands between two others.
        let numbers = [(A, u64::MAX), (B, 1)];
        let most = SyncEntry {
            size: MAX_FILE_SIZE,
            mtime_ms: u64::MAX,
            rights: serde_json::from_str(
                r#"{"executable":true,"private":true,"changes":1073741823}"#,
            )
            .expect("rights"),
            ..live(b"x", 0, B, &numbers)
        };
        let text = serde_json::to_string(&BTreeMap::from([("p", &most)])).expect("json");
        let spare = most.weight("p") - text.len();
        assert!(spare < 24, "{spare} bytes for nothing");
        let first = r#""rights":{"#;
        assert!(text.contains(first) && !good.contains(first));
        let sha = entry.sha256.to_string();
        let many: Vec<_> = (0..=MAX_CLOCK).map(|i| format!("\"{i:016x}\":1")).collect();
        for (from, to) in [
            (sha.as_str(), sha.to_uppercase()),
            (sha.as_str(), sha[1..].to_owned()),
            (sha.as_str(), format!("{sha}00")),
            (A, A.to_uppercase()),
            (&format!("{{\"{A}\":1}}"), "{}".into()),
            (&format!("{{\"{A}\":1}}"), format!("{{\"{A}\":0}}")),
            (
                &format!("{{\"{A}\":1}}"),
                format!("{{\"{A}\":1,\"{A}\":2}}"),
            ),
            (&format!("{{\"{A}\":1}}"), format!("{{{}}}", many.join(","))),
            ("\"deleted\"", "\"extra\":1,\"deleted\"".into()),
        ] {
            let bad = good.replace(from, &to);
            assert_ne!(bad, good);
            assert!(serde_json::from_str::<SyncEntry>(&bad).is_err(), "{to}");
        }
    }

    #[test]
    fn clocks_tell_newer_versions_from_concurrent_ones() {
        let (a1, a2) = (clock(&[(A, 1)]), clock(&[(A, 2)]));
        let a1b1 = clock(&[(A, 1), (B, 1)]);
        assert_eq!(a1.compare(&a1), Order::Equal);
        assert_eq!(a1.compare(&a2), Order::RemoteDominates);
        assert_eq!(a1b1.compare(&a1), Order::LocalDominates);
        assert_eq!(a2.compare(&a1b1), Order::Concurrent);
        assert_eq!(a2.merged(&a1b1), clock(&[(A, 2), (B, 1)]));
        assert_eq!(a1.bumped(device(B)), a1b1);
        assert_eq!(a1.bumped(device(A)), a2);
        assert!(a2.is_only_from(&[device(B), device(A)]) && !a1b1.is_only_from(&[device(A)]));

        // A file that too many devices changed stays valid, and a new change
        // still counts as one.
        let mut full = Clock::first(device(B));
        for i in 0..2 * MAX_CLOCK as u64 {
            full = full.bumped(Hex(i.to_be_bytes()));
        }
        let own = device(A);
        let next = full.bumped(own);
        assert_eq!(next.len(), MAX_CLOCK);
        assert_eq!(next.get(&own), full.get(&own) + 1);
        assert_ne!(next.compare(&full), Order::RemoteDominates);
        assert!(full.merged(&next).len() <= MAX_CLOCK);
    }

    #[test]
    fn a_summary_shows_where_two_lists_differ() {
        let names: Vec<_> = (0..2000).map(|i| format!("f{i}")).collect();
        let entry = live(b"x", 1, A, &[(A, 1)]);
        let (mut one, mut two) = (Summary::new(), Summary::new());
        names.iter().for_each(|name| one.add(name, &entry));
        // The order does not matter, and neither does who saved the file when.
        let later = SyncEntry {
            mtime_ms: 9,
            ..entry.clone()
        };
        names.iter().rev().for_each(|name| two.add(name, &later));
        one.add("end", &gone(b"x", 1, A, &[(A, 2)]));
        two.add("end", &gone(b"y", 1, B, &[(A, 2)]));
        assert_eq!(one, two);
        two.add("f7", &entry);
        two.add("f7", &live(b"x", 1, A, &[(A, 2)]));
        let parts: Vec<_> = (0..256).filter(|i| one.differs(&two, *i)).collect();
        assert_eq!(parts, [Summary::part("f7")]);
        let text = serde_json::to_vec(&two).expect("json");
        assert_eq!(serde_json::from_slice::<Summary>(&text).expect("same"), two);
        // Other rights are a difference, but no other content.
        let mut runs = entry.clone();
        runs.rights = serde_json::from_str(r#"{"executable":true,"changes":1}"#).expect("rights");
        two.add("f8", &entry);
        two.add("f8", &runs);
        assert!(one.differs(&two, Summary::part("f8")) && entry.same_content(&runs));
        assert!(serde_json::from_slice::<Summary>(b"[1,2]").is_err());
    }
}
