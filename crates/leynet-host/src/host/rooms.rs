//! Which members to meet at the meeting point while the owner is away, without
//! I/O.
//!
//! A room needs a connection from both of its members, and a meeting point only
//! accepts so many, in all and from one address. The owner needs one for each
//! member when it returns, and so do the members to wait for it. If rooms took
//! all of them, nobody would find the owner again. No member can count the
//! connections of the others. So each one asks for one more after it has opened
//! rooms. If the meeting point refuses that, the member gives up half its rooms
//! and waits before it tries another.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use leynet_core::identity::Id;

/// How many rooms to open at a time. The first refusal stops the others.
const BURST: usize = 4;
/// When to ask for one more connection after opening rooms.
const CHECK: Duration = Duration::from_secs(5);
/// How long a used room stays once the owner is back. It may leave again soon.
const LINGER: Duration = Duration::from_secs(5);
/// How long to open no rooms after a refusal. Doubles when the next try fails.
const PAUSE: Duration = Duration::from_secs(15);
const LONGEST_PAUSE: Duration = Duration::from_secs(240);
/// The time from one try for more rooms to the next.
const STEP: Duration = Duration::from_millis(7500);
/// Without room for all, how long to wait for a member that does not come, and
/// when to try it again.
const ALONE: Duration = Duration::from_secs(12);
const RETRY: Duration = Duration::from_secs(60);

/// What the connection to a room is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Stage {
    Paired,
    /// At the meeting point, without the other member.
    Waiting,
    Opening,
}

struct Room<T> {
    leg: T,
    /// When the mesh last asked for it.
    used: Instant,
    /// Since when it waits for the other member.
    alone: Option<Instant>,
}

/// The meeting point has refused a connection.
#[derive(Clone, Copy)]
struct Crowded {
    /// How many rooms this device has at most.
    most: usize,
    /// When to try more.
    until: Instant,
}

/// The rooms of one device. Dropping a `T` leaves its room.
pub(super) struct Rooms<T> {
    local: Id,
    open: BTreeMap<Id, Room<T>>,
    crowded: Option<Crowded>,
    pause: Duration,
    /// Members that did not come in time.
    absent: BTreeMap<Id, Instant>,
    check: Option<Instant>,
    random: u32,
}

impl<T> Rooms<T> {
    pub(super) fn new(local: Id) -> Self {
        let [a, b, c, d, ..] = *local.as_bytes();
        Self {
            local,
            open: BTreeMap::new(),
            crowded: None,
            pause: PAUSE,
            absent: BTreeMap::new(),
            check: None,
            random: u32::from_be_bytes([a, b, c, d]),
        }
    }

    pub(super) fn get(&self, id: Id) -> Option<&T> {
        self.open.get(&id).map(|room| &room.leg)
    }

    pub(super) fn legs(&self) -> impl Iterator<Item = &T> {
        self.open.values().map(|room| &room.leg)
    }

    /// Between three and five quarters, so that members do not act together.
    fn about(&mut self, time: Duration) -> Duration {
        self.random = self
            .random
            .wrapping_mul(1_664_525)
            .wrapping_add(1_013_904_223);
        time * (768 + (self.random >> 23)) / 1024
    }

    /// Both members of a room agree on this. With little room, each device then
    /// picks members that pick it, too.
    fn distance(&self, id: Id) -> [u8; 8] {
        let (a, b) = (self.local.as_bytes(), id.as_bytes());
        std::array::from_fn(|i| a[i] ^ b[i])
    }

    /// Whether there is nothing to do until the mesh wants to meet somebody.
    pub(super) fn idle(&self) -> bool {
        self.open.is_empty() && self.crowded.is_none()
    }

    /// Leave the rooms of all other members at once.
    pub(super) fn keep(&mut self, member: impl Fn(Id) -> bool) {
        self.open.retain(|id, _| member(*id));
    }

    /// Open and close rooms for the members that the mesh wants to meet now.
    /// Those that are `used` come first. `refused` tells whether the meeting
    /// point has refused a connection since the last call. After `true`, ask it
    /// for one more now.
    pub(super) fn update(
        &mut self,
        now: Instant,
        wanted: &[Id],
        refused: bool,
        stage: impl Fn(&T) -> Stage,
        used: impl Fn(Id) -> bool,
        mut open: impl FnMut(Id) -> Option<T>,
    ) -> bool {
        for id in wanted {
            if let Some(room) = self.open.get_mut(id) {
                room.used = now;
            }
        }
        for room in self.open.values_mut() {
            let waits = stage(&room.leg) == Stage::Waiting;
            room.alone = waits.then(|| room.alone.unwrap_or(now));
        }
        if refused {
            self.shrink(now, &stage, &used);
        }

        let crowded = self.crowded.is_some();
        let absent = &mut self.absent;
        self.open.retain(|id, room| {
            if room.used != now {
                let lasts = now.saturating_duration_since(room.used) < LINGER;
                return lasts && !crowded && stage(&room.leg) == Stage::Paired;
            }
            let came = room
                .alone
                .is_none_or(|since| now.saturating_duration_since(since) < ALONE);
            if crowded && !came {
                absent.insert(*id, now);
            }
            !crowded || came
        });
        absent.retain(|_, at| now.saturating_duration_since(*at) < RETRY);

        if wanted.is_empty() {
            self.check = None;
        }
        if let Some(Crowded { most, until }) = self.crowded
            && now >= until
        {
            if wanted.is_empty() {
                (self.crowded, self.pause) = (None, PAUSE);
            } else if self.open.len() >= most && most < wanted.len() {
                self.crowded = Some(Crowded {
                    most: (most * 2).max(1),
                    until: now + self.about(STEP),
                });
            }
        }

        let most = self.crowded.map_or(usize::MAX, |c| c.most);
        let mut next: Vec<Id> = wanted
            .iter()
            .copied()
            .filter(|id| !self.open.contains_key(id) && !self.absent.contains_key(id))
            .collect();
        next.sort_by_cached_key(|id| (!used(*id), self.distance(*id)));
        next.truncate(most.saturating_sub(self.open.len()).min(BURST));
        for id in next {
            if let Some(leg) = open(id) {
                let (used, alone) = (now, None);
                self.open.insert(id, Room { leg, used, alone });
                self.check = Some(now + CHECK);
            }
        }
        self.check.take_if(|at| *at <= now).is_some()
    }

    /// Give up what was not reached yet and half of the rest.
    fn shrink(&mut self, now: Instant, stage: impl Fn(&T) -> Stage, used: impl Fn(Id) -> bool) {
        let mut held: Vec<_> = self
            .open
            .iter()
            .map(|(id, room)| (stage(&room.leg), !used(*id), self.distance(*id), *id))
            .filter(|(stage, ..)| *stage != Stage::Opening)
            .collect();
        held.sort_unstable();
        held.truncate(held.len().saturating_sub((held.len() / 2).max(1)));
        self.open
            .retain(|id, _| held.iter().any(|(.., other)| other == id));
        // Several refusals in a row have the same reason.
        if self.crowded.is_some_and(|c| now >= c.until) {
            self.pause = (self.pause * 2).min(LONGEST_PAUSE);
        }
        self.crowded = Some(Crowded {
            most: held.len(),
            until: now + self.about(self.pause),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One side's connection to a room.
    #[derive(Clone, Copy, PartialEq)]
    enum Leg {
        SleepsUntil(u64),
        DialsUntil(u64),
        WaitsSince(u64),
        Paired,
    }

    /// An owner, number 0, and its members. They share one address, from which the
    /// meeting point accepts `most` connections. Times are in milliseconds.
    struct Network {
        start: Instant,
        now: u64,
        most: usize,
        /// Whether members plan. Otherwise they open every room and keep it.
        careful: bool,
        legs: BTreeMap<(usize, usize), Leg>,
        rooms: Vec<Rooms<usize>>,
        ids: Vec<Id>,
        refused: Vec<bool>,
        check: Vec<bool>,
        random: u32,
    }

    impl Network {
        fn new(members: usize, most: usize, careful: bool, seed: u32) -> Self {
            let mut net = Self {
                start: Instant::now(),
                now: 0,
                most,
                careful,
                legs: BTreeMap::new(),
                rooms: vec![],
                ids: vec![],
                refused: vec![false; members + 1],
                check: vec![false; members + 1],
                random: seed,
            };
            for _ in 0..=members {
                let id = Id::from_bytes(std::array::from_fn(|_| net.random(256) as u8));
                net.ids.push(id);
                net.rooms.push(Rooms::new(id));
            }
            for n in net.members() {
                net.legs
                    .extend([((0, n), Leg::Paired), ((n, 0), Leg::Paired)]);
            }
            net
        }

        fn random(&mut self, below: u64) -> u64 {
            let next = self.random.wrapping_mul(1_664_525);
            self.random = next.wrapping_add(1_013_904_223);
            u64::from(self.random >> 8) % below
        }

        fn members(&self) -> std::ops::Range<usize> {
            1..self.refused.len()
        }

        fn has_owner(&self, member: usize) -> bool {
            self.legs.get(&(member, 0)) == Some(&Leg::Paired)
        }

        fn full(&self) -> bool {
            let used = |leg: &&Leg| matches!(leg, Leg::WaitsSince(_) | Leg::Paired);
            self.legs.values().filter(used).count() >= self.most
        }

        fn pause(&mut self, side: (usize, usize)) {
            let next = self.now + 1000 + self.random(400);
            self.legs.insert(side, Leg::SleepsUntil(next));
        }

        fn leave(&mut self, side: (usize, usize)) {
            if self.legs.remove(&side) == Some(Leg::Paired) {
                self.pause((side.1, side.0));
            }
        }

        fn owner(&mut self, there: bool) {
            for n in self.members() {
                if there {
                    self.legs.insert((0, n), Leg::DialsUntil(self.now));
                } else {
                    self.leave((0, n));
                }
            }
        }

        /// What `Leg::run` does, and what the switch makes of it.
        fn step(&mut self, side: (usize, usize)) {
            let (now, other) = (self.now, (side.1, side.0));
            match self.legs.get(&side) {
                Some(Leg::SleepsUntil(at)) if now >= *at => {
                    let next = now + 50 + self.random(150);
                    self.legs.insert(side, Leg::DialsUntil(next));
                }
                Some(Leg::DialsUntil(at)) if now >= *at => {
                    if self.full() {
                        self.refused[side.0] = true;
                        self.pause(side);
                    } else if matches!(self.legs.get(&other), Some(Leg::WaitsSince(_))) {
                        self.legs
                            .extend([(side, Leg::Paired), (other, Leg::Paired)]);
                    } else {
                        self.legs.insert(side, Leg::WaitsSince(now));
                    }
                }
                Some(Leg::WaitsSince(at)) if now >= at + 40_000 => self.pause(side),
                Some(Leg::WaitsSince(_)) if side.1 == 0 && self.check[side.0] => {
                    self.check[side.0] = false;
                    self.refused[side.0] |= self.full();
                }
                _ => {}
            }
        }

        /// What `Channels::meet` does.
        fn meet(&mut self, member: usize) {
            let away = !self.has_owner(member);
            let others: Vec<usize> = self.members().filter(|n| *n != member).collect();
            let fresh = Leg::DialsUntil(self.now);
            if !self.careful {
                for other in others.into_iter().filter(|_| away) {
                    self.legs.entry((member, other)).or_insert(fresh);
                }
                return;
            }
            let wanted = others.iter().filter(|_| away).map(|n| self.ids[*n]);
            let wanted: Vec<Id> = wanted.collect();
            let stage = |other: &usize| match self.legs.get(&(member, *other)) {
                Some(Leg::Paired) => Stage::Paired,
                Some(Leg::WaitsSince(_)) => Stage::Waiting,
                _ => Stage::Opening,
            };
            let mut opened = vec![];
            let check = self.rooms[member].update(
                self.start + Duration::from_millis(self.now),
                &wanted,
                std::mem::take(&mut self.refused[member]),
                stage,
                |_| false,
                |id| {
                    let other = self.ids.iter().position(|other| *other == id)?;
                    opened.push(other);
                    Some(other)
                },
            );
            self.check[member] |= check;
            for other in opened {
                self.legs.insert((member, other), fresh);
            }
            let open: Vec<usize> = self.rooms[member].legs().copied().collect();
            for other in others {
                if !open.contains(&other) {
                    self.leave((member, other));
                }
            }
        }

        /// Runs for so long, or until every member has its owner back.
        fn run(&mut self, time: u64, until_back: bool) -> bool {
            let end = self.now + time;
            while self.now < end {
                self.now += 50;
                let mut sides: Vec<_> = self.legs.keys().copied().collect();
                let first = self.random(sides.len() as u64) as usize;
                sides.rotate_left(first);
                for side in sides {
                    self.step(side);
                }
                if self.now.is_multiple_of(200) {
                    self.members().for_each(|member| self.meet(member));
                }
                if until_back && self.members().all(|n| self.has_owner(n)) {
                    return true;
                }
            }
            false
        }

        fn open_rooms(&self) -> usize {
            let rooms = self.legs.iter().filter(|((a, b), _)| *a > 0 && a < b);
            rooms.filter(|(_, leg)| **leg == Leg::Paired).count()
        }
    }

    #[test]
    fn a_returning_owner_finds_room_however_many_members_there_are() {
        // Some of these need just as many connections as there are without the
        // owner, or a few less. So nobody is refused before it returns.
        let crowds = [
            (4, 16),
            (4, 17),
            (4, 19),
            (5, 16),
            (5, 28),
            (8, 66),
            (12, 64),
        ];
        for (members, most) in crowds {
            for away in [1, 3, 10, 100] {
                for seed in 0..4 {
                    let mut net = Network::new(members, most, true, seed);
                    net.owner(false);
                    net.run(away * 1000, false);
                    // Members still meet each other, as far as there is room.
                    let met = net.open_rooms();
                    assert!(met > 0, "{members} {most} {away} {seed}: no rooms");
                    net.owner(true);
                    let back = net.run(15_000, true);
                    assert!(back, "{members} {most} {away} {seed}: too late");
                }
            }
        }
        // Without a plan, the rooms keep the owner away.
        let late = (0..20).filter(|seed| {
            let mut net = Network::new(5, 16, false, *seed);
            net.owner(false);
            net.run(60_000, false);
            net.owner(true);
            !net.run(20_000, true)
        });
        assert!(late.count() > 15);
    }

    #[test]
    fn a_small_network_opens_every_room_at_once() {
        for seed in 0..20 {
            let mut net = Network::new(5, 128, true, seed);
            net.owner(false);
            net.run(3000, false);
            assert_eq!(net.open_rooms(), 10);
            // They stay until long after everybody has the owner back.
            net.run(300_000, false);
            assert_eq!(net.open_rooms(), 10);
            net.owner(true);
            assert!(net.run(2000, true));
            net.run(2000, false);
            assert_eq!(net.open_rooms(), 10);
            net.run(6000, false);
            assert_eq!(net.open_rooms(), 0);
        }
    }

    #[test]
    fn rooms_in_use_outlive_a_refusal() {
        let id = |n: u8| Id::from_bytes([n; 8]);
        let wanted: Vec<Id> = (1..=8).map(id).collect();
        let start = Instant::now();
        let mut rooms = Rooms::new(id(0));
        let mut update = |time, refused, used: &[u8]| {
            let mut opened = vec![];
            let now = start + Duration::from_millis(time);
            let used = |peer| used.iter().any(|n| id(*n) == peer);
            let open = |peer| {
                opened.push(peer);
                Some(peer)
            };
            rooms.update(now, &wanted, refused, |_| Stage::Paired, used, open);
            (opened, rooms.legs().copied().collect::<Vec<_>>())
        };
        // Only a few at a time, and those in use first.
        let (opened, _) = update(0, false, &[7, 8]);
        assert_eq!((opened.len(), &opened[..2]), (BURST, &[id(7), id(8)][..]));
        assert_eq!(update(200, false, &[7, 8]).1.len(), 8);
        // Half of them go, and none comes back before the pause is over.
        let (opened, open) = update(400, true, &[5, 6, 7, 8]);
        assert_eq!((opened, open), (vec![], [5, 6, 7, 8].map(id).to_vec()));
        for time in (600..11_600).step_by(200) {
            assert_eq!(update(time, false, &[5]).0, vec![]);
        }
        let (_, open) = update(19_200, false, &[5]);
        assert_eq!(open.len(), 8);
    }
}
