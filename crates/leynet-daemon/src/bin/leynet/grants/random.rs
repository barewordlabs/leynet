//! Random days in networks with guests, compared with a simple model of who may
//! do what and what everybody is called. A failure names its seed.
//! `LEYNET_TEST_DAYS` sets how many days to run and `LEYNET_TEST_DAY` the first one.

use super::*;
use crate::jobs::{Console, Job, perform};
use crate::node::{Meant, meant};

/// Everything that an invitation can allow.
const SCOPES: [&str; 9] = [
    "echo",
    "files",
    "pipe",
    "pipe:backup",
    "pipe:default",
    "proxy",
    "ssh",
    "sync:notes",
    "sync:work",
];
/// Things that somebody can ask for but that no invitation can allow.
const NONSENSE: [&str; 5] = ["", "files:notes", "pipe:Backup", "sync", "sync:other"];

/// Names that an owner can choose, some of them for more than one device. The last
/// two look like an ID and like the start of one.
const NAMES: [&str; 6] = [
    "laptop",
    "Laptop",
    "phone",
    "J\u{f6}rg's \"Mac\"",
    "0202020202020202",
    "0303",
];

fn capabilities() -> impl Iterator<Item = &'static str> {
    SCOPES.into_iter().chain(NONSENSE)
}

struct Random(u64);

impl Random {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    fn below(&mut self, range: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as usize % range
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    fn name(&mut self) -> String {
        NAMES[self.below(NAMES.len())].to_owned()
    }

    fn scopes(&mut self) -> Vec<String> {
        let count = 1 + self.below(3);
        let pick = |_| SCOPES[self.below(SCOPES.len())].to_owned();
        (0..count).map(pick).collect()
    }
}

/// The seeds of this run, `usual` of them unless somebody asks for more.
fn days(usual: u64) -> std::ops::Range<u64> {
    let number = |name| std::env::var(name).ok().and_then(|text| text.parse().ok());
    let first = number("LEYNET_TEST_DAY").unwrap_or(1);
    first..first + number("LEYNET_TEST_DAYS").unwrap_or(usual)
}

/// What one guest may do, in the words of its invitation.
#[derive(Clone, Debug, PartialEq)]
struct Rights {
    only: Option<BTreeSet<String>>,
    until: Option<u64>,
}

impl Rights {
    fn new(only: &[String], until: Option<u64>) -> Self {
        let only = (!only.is_empty()).then(|| only.iter().cloned().collect());
        Self { only, until }
    }

    fn allow(&self, capability: &str, now: u64) -> bool {
        let in_time = self.until.is_none_or(|until| now < until);
        let listed = self.only.as_ref().is_none_or(|only| {
            only.contains(capability)
                || only.contains("pipe") && ["pipe:backup", "pipe:default"].contains(&capability)
        });
        in_time && listed
    }
}

/// Who belongs to the network under which name, and which limits there are, as
/// somebody knows it.
#[derive(Clone, Debug, Default, PartialEq)]
struct View {
    members: BTreeMap<Id, String>,
    owner_name: Option<String>,
    limits: BTreeMap<Id, Rights>,
}

impl View {
    fn limits_allow(&self, device: Id, capability: &str, now: u64) -> bool {
        let limits = self.limits.get(&device);
        limits.is_none_or(|rights| rights.allow(capability, now))
    }

    fn in_time(&self, device: Id, now: u64) -> bool {
        let until = self.limits.get(&device).and_then(|rights| rights.until);
        until.is_none_or(|until| now < until)
    }
}

/// A device that obeys the owner, next to what it has to know.
struct Member {
    folder: tempfile::TempDir,
    store: GrantStore,
    knows: Option<View>,
    saved: Option<View>,
    /// What it knows could not be saved, so it has to ask again.
    unsaved: bool,
}

struct Day {
    random: Random,
    now: u64,
    owner_id: Id,
    folder: tempfile::TempDir,
    owner: GrantStore,
    truth: View,
    members: Vec<Member>,
    devices: Vec<Id>,
    history: Vec<String>,
}

impl Day {
    fn new(seed: u64) -> Result<Self> {
        let folder = tempfile::tempdir()?;
        let owner_id = Id::from_bytes([99; 8]);
        let member = |_| {
            let folder = tempfile::tempdir()?;
            Ok(Member {
                store: open(folder.path(), Authority::Owner(owner_id))?,
                folder,
                knows: None,
                saved: None,
                unsaved: false,
            })
        };
        Ok(Self {
            random: Random::new(seed),
            now: 1_000_000,
            owner_id,
            owner: open(folder.path(), Authority::This)?,
            folder,
            truth: View::default(),
            members: (0..3).map(member).collect::<Result<_>>()?,
            devices: (1..=5).map(|n| Id::from_bytes([n; 8])).collect(),
            history: Vec::new(),
        })
    }

    fn note(&mut self, text: String) {
        self.history.push(format!("{}: {text}", self.now));
    }

    fn someone(&mut self) -> Id {
        self.devices[self.random.below(self.devices.len())]
    }

    /// An approval as [`admit`] does it. Others can ask the owner at any point.
    fn invite(&mut self, device: Id) -> Result<()> {
        let only = match self.random.below(3) {
            0 => Vec::new(),
            _ => self.random.scopes(),
        };
        let ttl = self.random.chance(50);
        let ttl = ttl.then(|| MIN_TTL_SECS + self.random.below(200) as u64);
        let known = self.truth.members.contains_key(&device);
        let before = self.owner.find(device)?;
        let old = self.truth.limits.get(&device).cloned();
        self.note(format!("invite {device:?} for {only:?} and {ttl:?}"));
        if !only.is_empty() || ttl.is_some() {
            let rights = Rights::new(&only, ttl.map(|ttl| self.now + ttl));
            let limit = ttl.map(Duration::from_secs);
            if self.full(false, |day| {
                day.owner
                    .record_at(device, "guest", only.clone(), limit, day.now)
                    .is_ok()
            })? {
                self.truth.limits.insert(device, rights);
            } else {
                self.note("the limits could not be saved".into());
                return Ok(());
            }
        } else if !known {
            self.owner.remove(device)?;
            self.truth.limits.remove(&device);
        }
        if self.random.chance(30) {
            self.check()?;
            self.ask()?;
        }
        match self.random.below(10) {
            0 => {
                self.note("the owner stops before the approval".into());
                self.owner = open(self.folder.path(), Authority::This)?;
            }
            1 => {
                self.note("the approval fails".into());
                self.owner.restore(device, before)?;
                match old {
                    Some(old) => self.truth.limits.insert(device, old),
                    None => self.truth.limits.remove(&device),
                };
            }
            _ => {
                let name = self.random.name();
                self.truth.members.insert(device, name);
            }
        }
        Ok(())
    }

    /// Do something, sometimes while the disk of the owner or of a member is full.
    fn full(&mut self, always: bool, act: impl FnOnce(&mut Self) -> bool) -> Result<bool> {
        let full = always || self.random.chance(10);
        let blocked = self.folder.path().join("grants.next");
        if full {
            fs::create_dir(&blocked)?;
        }
        let done = act(self);
        if full {
            fs::remove_dir(&blocked)?;
        }
        assert_eq!(done, !full, "{:#?}", self.history);
        Ok(done)
    }

    fn remove(&mut self, device: Id) -> Result<()> {
        self.note(format!("remove {device:?}"));
        self.truth.members.remove(&device);
        if self.random.chance(30) {
            self.ask()?;
        }
        if self.random.chance(90) {
            self.owner.remove(device)?;
            self.truth.limits.remove(&device);
        } else {
            self.note("its limits stay behind".into());
        }
        Ok(())
    }

    /// Remove everybody whose time is over. One of them may come back with new
    /// limits in the middle of that.
    fn sweep(&mut self) -> Result<()> {
        self.note("sweep".into());
        let over = |g: &Grant| g.expires_at.is_some_and(|until| self.now >= until);
        let expired: Vec<_> = self.owner.list()?.into_iter().filter(over).collect();
        let late = |(_, rights): &(&Id, &Rights)| rights.until.is_some_and(|t| self.now >= t);
        let mut expected: Vec<_> = self.truth.limits.iter().filter(late).collect();
        expected.sort_by_key(|(id, _)| id.text());
        let mut found: Vec<_> = expired.iter().map(|g| g.peer_id.clone()).collect();
        found.sort();
        assert!(expected.iter().map(|(id, _)| id.text()).eq(found));
        for grant in expired {
            let device = Id::parse(&grant.peer_id)?;
            self.truth.members.remove(&device);
            if self.random.chance(20) {
                self.invite(device)?;
            }
            self.owner
                .remove_matching(&grant.peer_id, grant.expires_at)?;
            if self.truth.limits.get(&device).map(|r| r.until) == Some(grant.expires_at) {
                self.truth.limits.remove(&device);
            }
        }
        Ok(())
    }

    /// What the owner sends now.
    fn word(&self) -> Result<Policy> {
        let members = self.truth.members.iter();
        let mut devices: Vec<_> = members
            .map(|(id, name)| (id.text(), name.clone()))
            .collect();
        devices.sort();
        let limits = self.owner.list()?.into_iter().map(|g| GrantPolicyEntry {
            peer_id: g.peer_id,
            allowed_services: g.allowed_services,
            expires_at: g.expires_at,
        });
        Policy::new(self.owner.own_name(""), devices, limits.collect())
    }

    /// One member asks the owner. The answer can break off, and the member can
    /// be unable to save it.
    fn ask(&mut self) -> Result<()> {
        let n = self.random.below(self.members.len());
        self.ask_as(n, true)
    }

    fn ask_as(&mut self, n: usize, trouble: bool) -> Result<()> {
        let word = self.word()?;
        let member = &mut self.members[n];
        if member.store.have()? == word.digest {
            // Nothing is sent, so it must know everything already.
            let current = !member.unsaved && member.knows.as_ref() == Some(&self.truth);
            assert!(current, "member {n} is behind: {:#?}", self.history);
            return Ok(());
        }
        let what = match self.random.below(10) {
            0 if trouble => {
                let part = self.random.below(word.data.len());
                assert!(member.store.accept(word.data[..part].to_vec()).is_err());
                "gets a part of"
            }
            1 if trouble => {
                let blocked = member.folder.path().join("owner-grants.next");
                fs::create_dir(&blocked)?;
                assert!(member.store.accept(word.data).is_err());
                fs::remove_dir(&blocked)?;
                assert_eq!(member.store.have()?, "", "it has to ask again");
                member.knows = Some(self.truth.clone());
                member.unsaved = true;
                "cannot save"
            }
            _ => {
                member.store.accept(word.data)?;
                member.knows = Some(self.truth.clone());
                member.saved = member.knows.clone();
                member.unsaved = false;
                "gets"
            }
        };
        self.note(format!("member {n} {what} the list"));
        Ok(())
    }

    fn step(&mut self) -> Result<()> {
        let device = self.someone();
        let n = self.random.below(self.members.len());
        match self.random.below(100) {
            0..25 => self.invite(device)?,
            25..35 => self.remove(device)?,
            35..45 => self.sweep()?,
            45..70 => self.ask()?,
            70..85 => self.now += self.random.below(120) as u64,
            // Clocks get corrected.
            85..87 => self.now -= self.random.below(60) as u64,
            87..89 => {
                let name = self.random.name();
                self.note(format!("rename the owner to {name}"));
                if self.full(false, |day| day.owner.call_this(&name).is_ok())? {
                    self.truth.owner_name = Some(name);
                }
            }
            89..91 => {
                self.note("the owner starts again".into());
                self.owner = open(self.folder.path(), Authority::This)?;
            }
            91..94 => {
                let name = self.random.name();
                self.note(format!("rename {device:?} to {name}"));
                if let Some(old) = self.truth.members.get_mut(&device) {
                    old.clone_from(&name);
                }
                self.owner.rename(device, &name)?;
            }
            94..98 => {
                self.note(format!("member {n} starts again"));
                let member = &mut self.members[n];
                member.store = open(member.folder.path(), Authority::Owner(self.owner_id))?;
                member.knows = member.saved.clone();
                member.unsaved = false;
            }
            _ => {
                self.note(format!("the list of member {n} is damaged"));
                let member = &mut self.members[n];
                fs::write(member.folder.path().join("owner-grants.json"), "{")?;
                (member.knows, member.saved) = (None, None);
            }
        }
        Ok(())
    }

    /// Everybody allows exactly what the model does, now and around the moment
    /// when each time runs out.
    fn check(&self) -> Result<()> {
        let mut times = BTreeSet::from([self.now]);
        let views = self.members.iter().filter_map(|m| m.knows.as_ref());
        for view in views.chain([&self.truth]) {
            for until in view.limits.values().filter_map(|rights| rights.until) {
                times.extend([until - 1, until]);
            }
        }
        for &now in &times {
            for capability in capabilities() {
                let agrees = |who: &str, store: &GrantStore, device: Id, expected: bool| {
                    let allowed = store.check_at(device, capability, now).is_ok();
                    assert_eq!(
                        allowed, expected,
                        "{who}: {device:?} and {capability:?} at {now}\n{:#?}",
                        self.history
                    );
                };
                for &device in &self.devices {
                    let expected = self.truth.limits_allow(device, capability, now);
                    agrees("the owner", &self.owner, device, expected);
                    for (n, member) in self.members.iter().enumerate() {
                        let expected = member.knows.as_ref().is_some_and(|view| {
                            view.members.contains_key(&device)
                                && view.limits_allow(device, capability, now)
                        });
                        agrees(&format!("member {n}"), &member.store, device, expected);
                    }
                }
                for member in &self.members {
                    agrees("a member", &member.store, self.owner_id, true);
                }
            }
        }
        for member in &self.members {
            assert_eq!(member.store.informed(), member.knows.is_some());
        }
        self.check_names();
        Ok(())
    }

    /// Everybody uses the names that it heard last. Whom one of them means is clear
    /// or an error, and it never stands in for an ID.
    fn check_names(&self) {
        assert_eq!(self.owner.own_name(""), self.truth.owner_name);
        let ids: Vec<_> = [self.owner_id]
            .iter()
            .chain(&self.devices)
            .copied()
            .collect();
        let owner = self.owner_id.text();
        for (n, member) in self.members.iter().enumerate() {
            let mut devices: Vec<_> = ids.iter().map(|id| tests::device(*id, "Peer")).collect();
            member.store.name_devices(&mut devices);
            let known = member.knows.as_ref();
            let name = |id: &Id| match *id == self.owner_id {
                true => known.and_then(|view| view.owner_name.as_deref()),
                false => known.and_then(|view| view.members.get(id).map(String::as_str)),
            };
            let expected = ids.iter().map(|id| name(id).unwrap_or("Peer"));
            let found = devices.iter().map(|d| d.name.as_str());
            assert!(expected.eq(found), "member {n}: {:#?}", self.history);

            for (place, id) in ids.iter().enumerate() {
                let one = Meant::One(place);
                assert_eq!(meant(&devices, Some(&owner), &id.text()), one);
            }
            assert_eq!(meant(&devices, Some(&owner), "owner"), Meant::One(0));
            for wanted in NAMES {
                let possible = |d: &Status| match wanted {
                    "0202020202020202" => d.id == wanted,
                    "0303" => d.name == wanted || d.id.starts_with(wanted),
                    _ => d.name.eq_ignore_ascii_case(wanted),
                };
                let places: Vec<_> = (0..devices.len())
                    .filter(|n| possible(&devices[*n]))
                    .collect();
                let expected = match places[..] {
                    [] => Meant::Nobody,
                    [place] => Meant::One(place),
                    _ => Meant::Several,
                };
                let found = meant(&devices, Some(&owner), wanted);
                assert_eq!(found, expected, "{wanted}: {:#?}", self.history);
            }
        }
    }
}

/// Whether this device is in the network of `id`.
fn knows(node: &Node, id: Id) -> bool {
    let id = id.text();
    let peers = node.snapshot().map(|snapshot| snapshot.peers);
    peers.is_ok_and(|peers| peers.iter().any(|peer| peer.id == id))
}

fn open(folder: &Path, authority: Authority) -> Result<GrantStore> {
    let store = GrantStore::open_path(folder)?;
    store.lock()?.authority = authority;
    Ok(store)
}

/// Guests come, change and go, clocks run, disks fill up and devices start
/// again. Nobody ever allows more or less than the last word that it heard.
#[test]
fn every_device_allows_what_the_owner_last_said() -> Result<()> {
    for seed in days(12) {
        println!("seed {seed}");
        let mut day = Day::new(seed)?;
        for _ in 0..80 {
            day.step()?;
            day.check()?;
        }
        for n in 0..day.members.len() {
            day.ask_as(n, false)?;
            assert_eq!(day.members[n].knows.as_ref(), Some(&day.truth));
        }
        day.check()?;
    }
    Ok(())
}

/// Keys are new every time, because a network adds something random to each. Two
/// devices with one virtual address would make this day another one than the last
/// with the same seed.
fn share_an_address(one: Id, other: Id) -> bool {
    let plan = leynet_host::config::AddressPlan::default();
    one.ipv4(&plan) == other.ipv4(&plan)
}

type Joining = tokio::task::JoinHandle<leynet_host::Result<Peer>>;

/// Devices with a network of their own on this computer.
struct RealDay {
    root: tempfile::TempDir,
    random: Random,
    owner: Option<Node>,
    /// Each with the name of its folder.
    others: BTreeMap<Id, (String, Node)>,
    truth: View,
    history: Vec<String>,
}

impl RealDay {
    async fn new(seed: u64) -> Result<Self> {
        let root = tempfile::tempdir()?;
        let owner = Some(tests::owner(root.path()).await?);
        let mut day = Self {
            root,
            random: Random::new(seed),
            owner,
            others: BTreeMap::new(),
            truth: View::default(),
            history: Vec::new(),
        };
        day.join("laptop".into(), &[], None).await?;
        day.join("phone".into(), &[], None).await?;
        Ok(day)
    }

    fn owner(&self) -> Result<&Node> {
        Ok(self.owner.as_ref().ok_or(Error::State)?)
    }

    /// One of the other devices. Which one it is follows from the seed, and not from
    /// the order of their IDs.
    fn someone(&mut self) -> Result<Id> {
        let all = self.others.iter();
        let mut all: Vec<_> = all.map(|(id, (folder, _))| (folder.clone(), *id)).collect();
        all.sort();
        Ok(all[self.random.below(all.len())].1)
    }

    /// A new device that has entered a code of the owner.
    async fn enter(
        &self,
        name: &str,
    ) -> Result<(Node, crate::node::Invitation, PendingApproval, Joining)> {
        loop {
            let folder = self.root.path().join(name);
            let home = Home::locate(Some(folder.clone()))?;
            home.create_member(Some(String::new()), None, false, false)?;
            let node = Node::open(&home).await?;
            let owner = self.owner()?;
            let (invitation, code) = owner.invite().await?;
            let net = node.net.clone();
            let joining = tokio::spawn(async move { net.pair(code).await });
            let pending = invitation.review().await?;
            let id = pending.enrollment().peer;
            let own = Id::parse(&owner.snapshot()?.id)?;
            let mut others = self.others.keys().copied().chain([own]);
            if !others.any(|other| share_an_address(id, other)) {
                return Ok((node, invitation, pending, joining));
            }
            drop((pending, invitation));
            node.close().await;
            fs::remove_dir_all(folder)?;
        }
    }

    /// Let a new device in, and look all the time what the others let it do.
    async fn join(&mut self, name: String, only: &[String], ttl: Option<u64>) -> Result<()> {
        self.history
            .push(format!("{name} joins for {only:?} and {ttl:?}"));
        let before = self.truth.clone();
        let text = ttl.map(|ttl| format!("{ttl}s"));
        let limits = Limits::new(only, text.as_deref())?;
        let (node, invitation, pending, joining) = self.enter(&name).await?;
        let owner = self.owner()?;
        let id = pending.enrollment().peer;
        let mut wanted = before.clone();
        wanted.members.insert(id, name.clone());
        // The time starts with the approval, so this is the latest possible end.
        let rights = |end: u64| Rights::new(only, ttl.map(|ttl| end + ttl));
        let mut admitting = Box::pin(admit(owner, pending, Some(name.clone()), limits));
        loop {
            tokio::select! {
                biased;
                done = &mut admitting => {
                    done?;
                    break;
                }
                () = tokio::time::sleep(Duration::from_millis(5)) => {
                    wanted.limits.insert(id, rights(now_secs() + 1));
                    self.never_more(&before, &wanted);
                }
            }
        }
        drop(admitting);
        joining.await.map_err(|_| Error::State)??;
        drop(invitation);
        assert_eq!(node.snapshot()?.id, id.text());
        let grant = owner.grants.find(id)?;
        match &grant {
            None => assert!(only.is_empty() && ttl.is_none()),
            Some(grant) => assert!(grant.expires_at <= rights(now_secs()).until),
        }
        let until = grant.and_then(|grant| grant.expires_at);
        self.truth.members.insert(id, name.clone());
        if !only.is_empty() || ttl.is_some() {
            self.truth.limits.insert(id, Rights::new(only, until));
        }
        self.others.insert(id, (name, node));
        self.settle(&before).await
    }

    async fn join_guest(&mut self, step: usize) -> Result<()> {
        let only = match self.random.below(4) {
            0 => Vec::new(),
            _ => self.random.scopes(),
        };
        let ttl = [None, Some(6), Some(20), Some(3600)][self.random.below(4)];
        self.join(format!("guest-{step}"), &only, ttl).await
    }

    async fn remove(&mut self, id: Id) -> Result<()> {
        let before = self.truth.clone();
        let (name, node) = self.others.remove(&id).ok_or(Error::State)?;
        self.history.push(format!("{name} is removed"));
        let owner = self.owner()?;
        let late = self.truth.limits.get(&id).and_then(|rights| rights.until);
        match owner.net.revoke(id).await {
            Ok(()) => {}
            // Its time was over, so it is gone already.
            Err(Error::NoRoute | Error::Configuration) if late.is_some() => {}
            Err(e) => return Err(e.into()),
        }
        owner.grants.remove(id)?;
        self.truth.members.remove(&id);
        self.truth.limits.remove(&id);
        node.close().await;
        self.settle(&before).await
    }

    /// The owner renames a device, or itself, as `leynet rename` does.
    async fn rename(&mut self, device: Option<Id>, name: String) -> Result<()> {
        let before = self.truth.clone();
        if device.is_some_and(|id| !self.truth.in_time(id, now_secs() + 2)) {
            return Ok(());
        }
        self.history.push(format!("{device:?} is called {name}"));
        let job = Job::Rename {
            peer: device.map_or("owner".into(), Id::text),
            name: name.clone(),
        };
        perform(self.owner()?, job, &mut Console::Quiet).await?;
        match device {
            Some(id) => drop(self.truth.members.insert(id, name)),
            None => self.truth.owner_name = Some(name),
        }
        self.settle(&before).await
    }

    async fn restart_owner(&mut self) -> Result<()> {
        self.history.push("the owner starts again".into());
        let before = self.truth.clone();
        self.owner.take().ok_or(Error::State)?.close().await;
        self.never_more(&before, &before);
        let home = Home::locate(Some(self.root.path().join("owner")))?;
        self.owner = Some(Node::open(&home).await?);
        self.settle(&before).await
    }

    async fn restart(&mut self, id: Id) -> Result<()> {
        let before = self.truth.clone();
        let (name, node) = self.others.remove(&id).ok_or(Error::State)?;
        self.history.push(format!("{name} starts again"));
        node.close().await;
        let node = Node::open(&Home::locate(Some(self.root.path().join(&name)))?).await?;
        self.others.insert(id, (name, node));
        self.settle(&before).await
    }

    /// Nobody may allow what neither the old nor the new word of the owner does.
    /// Returns who does not follow the new one yet.
    fn never_more(&self, old: &View, new: &View) -> Vec<String> {
        let mut behind = Vec::new();
        let ids = old.members.keys().chain(new.members.keys());
        let ids: BTreeSet<_> = ids.copied().collect();
        // Nobody tells a guest anything once its own time is over.
        let over = |id| !new.in_time(id, now_secs());
        let others = self.others.iter().filter(|(id, _)| !over(**id));
        for (id, (folder, node)) in others.clone() {
            behind.extend(self.misnamed(*id, folder, node, new));
        }
        let stores = others.map(|(_, (name, node))| (name.as_str(), node));
        let owner = self.owner.iter().map(|node| ("owner", node));
        for (name, node) in stores.chain(owner) {
            for &id in &ids {
                for capability in capabilities() {
                    let allow = |view: &View, now| {
                        view.members.contains_key(&id) && view.limits_allow(id, capability, now)
                    };
                    let earlier = now_secs();
                    // An owner has no limits for others, but keeps them out.
                    let allowed =
                        node.grants.permits(id, capability) && (name != "owner" || knows(node, id));
                    let later = now_secs();
                    assert!(
                        !allowed || allow(old, earlier) || allow(new, earlier),
                        "{name} lets {id:?} use {capability:?}\n{:#?}",
                        self.history
                    );
                    if ![earlier, later]
                        .map(|now| allow(new, now))
                        .contains(&allowed)
                    {
                        behind.push(format!("{name}: {id:?} and {capability:?}"));
                    }
                }
            }
        }
        behind
    }

    /// Which names of the owner a device does not use yet, for others and itself.
    fn misnamed(&self, own: Id, folder: &str, node: &Node, truth: &View) -> Vec<String> {
        let devices = node.devices().unwrap_or_default();
        let called = |id: Id| match id == own {
            true => node.grants.own_name(&id.text()),
            false => devices
                .iter()
                .find(|d| d.id == id.text())
                .map(|d| d.name.clone()),
        };
        // Whose time is over can be gone already.
        let in_time = |id: &Id| truth.in_time(*id, now_secs() + 2);
        let members = truth.members.iter().filter(|(id, _)| in_time(id));
        let mut wrong: Vec<_> = members
            .filter(|(id, name)| called(**id).as_ref() != Some(name))
            .map(|(id, name)| format!("{folder}: {id:?} is not called {name}"))
            .collect();
        if let Some(name) = &truth.owner_name {
            let owner = node.find("owner").map(|(_, status)| status.name);
            if owner.ok().as_ref() != Some(name) {
                wrong.push(format!("{folder}: the owner is not called {name}"));
            }
        }
        wrong
    }

    /// Wait until everybody follows the owner's word.
    async fn settle(&self, before: &View) -> Result<()> {
        let end = Instant::now() + Duration::from_secs(60);
        loop {
            let behind = self.never_more(before, &self.truth);
            if behind.is_empty() {
                return Ok(());
            }
            let late = Instant::now() >= end;
            assert!(!late, "{behind:#?}\n{:#?}", self.history);
            // An invitation that has just ended can still be in the way.
            let _ = self.owner()?.grants.sweep_expired(&self.owner()?.net).await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// The same with real devices: they join, get new names, leave and start again.
/// Limits hold from the first moment, and everybody hears of every change.
#[tokio::test(flavor = "multi_thread")]
async fn real_devices_never_allow_more_than_an_invitation() -> Result<()> {
    let id = |second, last| Id::from_bytes([1, second, 3, 4, 5, 6, 7, last]);
    assert!(share_an_address(id(0, 1), id(254, 2)) && !share_an_address(id(0, 1), id(1, 1)));
    for seed in days(1) {
        println!("seed {seed}");
        let mut day = RealDay::new(seed).await?;
        for step in 0..8 {
            let (devices, someone) = (day.others.len(), day.someone()?);
            match day.random.below(13) {
                _ if devices < 3 => day.join_guest(step).await?,
                0..4 if devices < 6 => day.join_guest(step).await?,
                4..7 => day.remove(someone).await?,
                7 => day.restart_owner().await?,
                10..12 => day.rename(Some(someone), format!("name-{step}")).await?,
                12 => day.rename(None, format!("desk-{step}")).await?,
                _ => day.restart(someone).await?,
            }
        }
        for (_, node) in std::mem::take(&mut day.others).into_values() {
            node.close().await;
        }
        if let Some(owner) = day.owner.take() {
            owner.close().await;
        }
    }
    Ok(())
}
