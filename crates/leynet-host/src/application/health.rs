//! One explanation of how a network is doing, for people. Built from state
//! that the network already keeps, without contacting anyone.
use super::*;
use crate::{DirectoryStatus, MeetingRefusal};
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthState {
    /// No network was created or joined yet.
    NotJoined,
    /// The app suspended it.
    Paused,
    /// A member that needs the owner before it can reach anyone else.
    WaitingForOwner,
    /// The owner is away. Members keep working for a limited time.
    WorkingOffline,
    Ready,
}

/// Something worth telling a person. `code` is stable. The words are not.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Notice {
    pub code: NoticeCode,
    pub title: String,
    pub detail: String,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NoticeCode {
    NotJoined,
    /// This device owns a network that nobody else is in.
    NoDevices,
    Paused,
    WaitingForOwner,
    WorkingOffline,
    /// The meeting point turned this device away because of a pass.
    MeetingRefused,
    /// The list of devices could not be saved. A restart may need the owner.
    DirectoryUnsaved,
    /// This app's storage does not keep the list. A restart needs the owner.
    RestartNeedsOwner,
    /// Some devices are only reachable through a relay.
    Relayed,
    /// Work is stored. The application controls when to resume it.
    WorkWaiting,
    FileWaiting,
    /// A synced folder needs somebody to look at it.
    SyncedFolder,
    /// It is unknown whether something arrived. The app or person decides.
    ConfirmDelivery,
    EnrollmentUnconfirmed,
    ChannelsInUse,
    /// The app's storage failed. Reopen the network before changing anything.
    StorageFailed,
}

/// Whether a member could restart now without the owner.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RestartReadiness {
    /// This device is the owner, or the owner allows no time without it.
    #[default]
    NotApplicable,
    /// The storage does not implement [`Storage::save_directory`].
    Unsupported,
    /// Nothing is saved yet.
    Pending,
    Saved,
    /// The last attempt failed. An older copy may still be there.
    Failing,
}

/// What happens to a member when the owner goes away.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct OfflineReadiness {
    /// How long members keep working after losing the owner. Zero for an owner
    /// and for members whose owner allows no time.
    pub window_seconds: u64,
    /// Time left while the owner is away.
    pub remaining_seconds: Option<u64>,
    pub restart: RestartReadiness,
    /// Age of the saved list. An unchanged list is not written again at once.
    pub saved_seconds_ago: Option<u64>,
}

/// A point-in-time report. See [`LeyNet::health`].
#[derive(Clone, Debug, Serialize)]
pub struct Health {
    pub state: HealthState,
    /// One sentence for a status line.
    pub summary: String,
    pub devices: usize,
    pub online: usize,
    pub relayed: usize,
    pub offline: OfflineReadiness,
    pub key_protection: crate::KeyProtection,
    /// Most important first.
    pub notices: Vec<Notice>,
}

/// The outcome of saving the directory, as far as this process knows.
#[derive(Default)]
pub(super) struct DirectoryCopy {
    pub(super) saved: Option<std::time::SystemTime>,
    pub(super) roster: Option<crate::SavedDirectory>,
    pub(super) failing: bool,
}

fn count(n: usize, one: &str) -> String {
    match n {
        1 => format!("1 {one}"),
        n => format!("{n} {one}s"),
    }
}
/// In words, rounded down to what matters.
fn span(seconds: u64) -> String {
    match seconds {
        0..120 => "less than two minutes".into(),
        120..7200 => format!("{} minutes", seconds / 60),
        7200..172_800 => format!("{} hours", seconds / 3600),
        _ => format!("{} days", seconds / 86_400),
    }
}

impl LeyNet {
    /// How this network is doing, in words and in fields. Show `summary` and
    /// `notices` to people, and decide by `state` and the notice codes.
    pub async fn health(&self) -> Result<Health> {
        let (snapshot, joined, copy, keeps, window, poisoned, key_protection) = {
            let s = self.lock()?;
            let window = match s.host.is_running() {
                true => s.host.directory_window()?.as_secs(),
                false => 0,
            };
            let snapshot = s.host.snapshot()?;
            // A saved timestamp alone may describe a previous membership list.
            let saved = match &s.directory_copy.roster {
                Some(copy)
                    if copy.age() < std::time::Duration::from_secs(window)
                        && s.host
                            .directory()?
                            .is_some_and(|now| copy.same_roster(&now)) =>
                {
                    s.directory_copy.saved
                }
                _ => None,
            };
            (
                snapshot,
                s.host.profiles().group().is_some() || s.carrier.is_some(),
                (saved, s.directory_copy.failing),
                s.store
                    .storage
                    .as_ref()
                    .is_some_and(|s| s.keeps_directory()),
                window,
                s.store.poisoned,
                s.protection,
            )
        };
        let paused = self.runtime.suspended.load(Ordering::Acquire);
        let peers: Vec<_> = snapshot
            .peers
            .iter()
            .filter(|p| p.access.service())
            .collect();
        let devices = peers.len();
        let online = peers.iter().filter(|p| p.online).count();
        let relayed = peers.iter().filter(|p| p.online && p.relayed).count();
        let member = snapshot.owner == Some(false);
        let remaining = match snapshot.directory {
            DirectoryStatus::Offline { remaining_seconds } => Some(remaining_seconds),
            _ => None,
        };
        let offline = OfflineReadiness {
            window_seconds: window,
            remaining_seconds: remaining,
            restart: match copy {
                _ if !member || window == 0 => RestartReadiness::NotApplicable,
                _ if !keeps => RestartReadiness::Unsupported,
                (_, true) => RestartReadiness::Failing,
                (None, _) => RestartReadiness::Pending,
                _ => RestartReadiness::Saved,
            },
            saved_seconds_ago: copy
                .0
                .and_then(|at| at.elapsed().ok())
                .map(|age| age.as_secs()),
        };
        let state = match snapshot.directory {
            _ if !joined => HealthState::NotJoined,
            _ if paused => HealthState::Paused,
            _ if !member => HealthState::Ready,
            DirectoryStatus::Current => HealthState::Ready,
            DirectoryStatus::Offline { .. } => HealthState::WorkingOffline,
            DirectoryStatus::Missing => HealthState::WaitingForOwner,
        };
        let mut notices = Vec::new();
        let mut say = |code, title: &str, detail: String| {
            notices.push(Notice {
                code,
                title: title.into(),
                detail,
            });
        };
        if poisoned {
            say(
                NoticeCode::StorageFailed,
                "Storage failed",
                "This device could not save a change. Reopen the network before you go on.".into(),
            );
        }
        let summary = match state {
            HealthState::NotJoined => {
                say(
                    NoticeCode::NotJoined,
                    "Not in a network",
                    "Invite a device, or join with a code from one.".into(),
                );
                "Not in a network yet.".into()
            }
            HealthState::Paused => {
                say(
                    NoticeCode::Paused,
                    "Paused",
                    "The app paused this network. Nothing is sent until it resumes.".into(),
                );
                "Paused.".into()
            }
            HealthState::WaitingForOwner => {
                say(
                    NoticeCode::WaitingForOwner,
                    "Waiting for the owner",
                    "This device needs the network's owner once before it can reach the others."
                        .into(),
                );
                "Waiting for the owner.".into()
            }
            HealthState::WorkingOffline => {
                let left = span(remaining.unwrap_or_default());
                let saved = match offline.restart {
                    RestartReadiness::Saved => " This also works after a restart.",
                    _ => "",
                };
                say(
                    NoticeCode::WorkingOffline,
                    "Working without the owner",
                    format!(
                        "The owner is unavailable. Devices can reach each other for another {left}.{saved} \
                         If the owner's device is online, it may have removed this one."
                    ),
                );
                format!("Working without the owner for another {left}.")
            }
            HealthState::Ready if devices == 0 => {
                if snapshot.owner == Some(true) {
                    say(
                        NoticeCode::NoDevices,
                        "Add a device",
                        "Nobody else is in this network. Invite a device to it.".into(),
                    );
                }
                "Ready. No other devices yet.".into()
            }
            HealthState::Ready if online == 0 => {
                format!("Ready. None of {} is connected.", count(devices, "device"))
            }
            HealthState::Ready => {
                format!("Connected to {online} of {}.", count(devices, "device"))
            }
        };
        if let Some(refusal) = snapshot.meeting_refusal.filter(|_| !paused) {
            say(
                NoticeCode::MeetingRefused,
                "The meeting point needs a pass",
                match refusal {
                    MeetingRefusal::PassMissing => {
                        "It connects two devices only if one of them has a pass from its \
                         operator, and neither has one."
                    }
                    MeetingRefusal::PassRefused => {
                        "It does not accept this device's pass. The pass can be over, \
                         withdrawn, for another meeting point, or in use too often."
                    }
                }
                .into(),
            );
        }
        let window = span(offline.window_seconds);
        match offline.restart {
            RestartReadiness::Failing => say(
                NoticeCode::DirectoryUnsaved,
                "The list of devices is not saved",
                "Saving it failed and is tried again. Until then, a restart may need the owner."
                    .into(),
            ),
            RestartReadiness::Pending => say(
                NoticeCode::RestartNeedsOwner,
                "Waiting for a current saved directory",
                "Keep this device connected until the current list of devices is saved.".into(),
            ),
            RestartReadiness::Unsupported => say(
                NoticeCode::RestartNeedsOwner,
                "A restart needs the owner",
                format!(
                    "Devices keep working without the owner for {window}, but this app does not \
                     save the list of devices for a restart."
                ),
            ),
            _ => {}
        }
        if joined && !poisoned {
            let work = self.recovery().unresolved().await?;
            let (files, waits): (Vec<_>, Vec<_>) = work
                .iter()
                .filter(|w| w.retry == Retry::Resume)
                .partition(|w| w.operation == Operation::Transfer);
            if !files.is_empty() {
                say(
                    NoticeCode::FileWaiting,
                    "File transfer pending",
                    format!(
                        "{} saved. To continue, the app must supply the original file path.",
                        count(files.len(), "transfer")
                    ),
                );
            }
            let waits = waits.len();
            let unsure = work
                .iter()
                .filter(|w| matches!(w.retry, Retry::SameRequest | Retry::VerifyReceipt))
                .count();
            if unsure > 0 {
                say(
                    NoticeCode::ConfirmDelivery,
                    "Delivery needs confirmation",
                    format!(
                        "It is unknown whether {} arrived. Check with the other device before \
                         sending again.",
                        count(unsure, "operation")
                    ),
                );
            }
            if waits > 0 {
                say(
                    NoticeCode::WorkWaiting,
                    "Unfinished work is saved",
                    format!(
                        "{} saved. Resume pending work when the other device is reachable.",
                        count(waits, "operation")
                    ),
                );
            }
            let pending = self.pending_enrollments()?.len();
            if pending > 0 {
                say(
                    NoticeCode::EnrollmentUnconfirmed,
                    "Pairing is not confirmed",
                    match pending {
                        1 => "1 device was approved but has not connected since.".into(),
                        n => format!("{n} devices were approved but have not connected since."),
                    },
                );
            }
        }
        if !paused && relayed > 0 {
            say(
                NoticeCode::Relayed,
                "Connected through a relay",
                format!(
                    "There is no direct path to {} now. Everything works, and LeyNet keeps \
                     looking for a faster one.",
                    count(relayed, "device")
                ),
            );
        }
        if self.runtime.channels.available_permits() == 0 {
            say(
                NoticeCode::ChannelsInUse,
                "All channels are in use",
                "New conversations wait until one ends.".into(),
            );
        }
        Ok(Health {
            state,
            summary,
            devices,
            online,
            relayed,
            offline,
            key_protection,
            notices,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    /// An owner without other devices is told to add one. A device without a
    /// network is told something else, and a member needs neither.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_empty_network_is_told_from_none() -> Result<()> {
        let node = || async {
            LeyNet::builder()
                .identity(Identity::generate()?)
                .namespace("com.example.health")
                .storage(MemoryStorage::default())
                .build()
                .await
        };
        let codes = |health: &Health| health.notices.iter().map(|n| n.code).collect::<Vec<_>>();
        let (owner, member) = (node().await?, node().await?);
        let none = owner.health().await?;
        assert_eq!(none.state, HealthState::NotJoined);
        assert_eq!(codes(&none), [NoticeCode::NotJoined]);

        let code = owner.invite().await?;
        let empty = owner.health().await?;
        assert_eq!(empty.state, HealthState::Ready);
        assert_eq!(codes(&empty), [NoticeCode::NoDevices]);
        tokio::try_join!(owner.accept(), member.pair(code))?;
        for device in [&owner, &member] {
            let health = device.health().await?;
            assert!(health.devices == 1 && !codes(&health).contains(&NoticeCode::NoDevices));
        }
        tokio::try_join!(owner.shutdown(), member.shutdown())?;
        Ok(())
    }
}
