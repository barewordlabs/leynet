//! Persist the owner's directory, so a member that restarts while the owner is
//! away can still reach the other members within the published window.
use super::{LeyNet, State, blocking};
use crate::waiting::Mutex;
use crate::{Error, Result, SavedDirectory};
use std::{
    sync::Weak,
    time::{Duration, SystemTime},
};

// A process that is killed must not forget a device that has only just joined.
const CHECK: Duration = Duration::from_secs(1);
/// An owner has no such copy. It can become a member, but not often.
const CHECK_AS_OWNER: Duration = Duration::from_secs(60);
// Refresh an unchanged copy at this fraction of the window. A restart loses at
// most that much of the time the owner allowed.
const REFRESH: u32 = 48;

impl State {
    pub(super) fn resume_directory(&mut self) -> Result<()> {
        let Some(storage) = self.store.storage.as_mut() else {
            return Ok(());
        };
        // The copy is an optimization. A damaged one only delays the restart
        // until the owner is reachable.
        if let Some(bytes) = storage.load_directory()?
            && let Ok(saved) = SavedDirectory::decode(&bytes)
        {
            self.directory_copy.saved = SystemTime::now().checked_sub(saved.age());
            self.host.resume_directory(saved.clone())?;
            self.directory_copy.roster = Some(saved);
        }
        Ok(())
    }

    pub(super) fn save_directory(&mut self, force: bool) -> Result<()> {
        let Some(next) = self.host.directory()? else {
            return Ok(());
        };
        let window = self.host.directory_window()?;
        if !force
            && !self.directory_copy.failing
            && self.directory_copy.roster.as_ref().is_some_and(|old| {
                old.same_roster(&next) && old.age().saturating_sub(next.age()) < window / REFRESH
            })
        {
            return Ok(());
        }
        let storage = self.store.storage.as_mut().ok_or(Error::State)?;
        let result = next.encode().and_then(|data| storage.save_directory(&data));
        self.directory_copy.failing = result.is_err();
        result?;
        self.directory_copy.saved = Some(SystemTime::now());
        self.directory_copy.roster = Some(next);
        Ok(())
    }
}

impl LeyNet {
    pub(super) fn keep_directory(&self) {
        let network: Weak<Mutex<State>> = std::sync::Arc::downgrade(&self.inner);
        let mut closed = self.runtime.recovery_changed.subscribe();
        tokio::spawn(async move {
            let mut pause = CHECK;
            loop {
                tokio::select! {
                    _ = closed.wait_for(|closed| *closed) => return,
                    _ = tokio::time::sleep(pause) => {}
                }
                let network = network.clone();
                let checked = blocking(move || {
                    let Some(state) = network.upgrade() else {
                        return Err(Error::State);
                    };
                    let mut state = state.lock().map_err(|_| Error::State)?;
                    if state.closed {
                        return Err(Error::State);
                    }
                    if state
                        .host
                        .profiles()
                        .group()
                        .is_some_and(|group| group.owner)
                    {
                        return Ok(CHECK_AS_OWNER);
                    }
                    if state.host.is_running() {
                        // Retry a failed write on the next pass. Health reports it.
                        let _ = state.save_directory(false);
                    }
                    Ok(CHECK)
                });
                match checked.await {
                    Ok(next) => pause = next,
                    Err(_) => return,
                }
            }
        });
    }
}
