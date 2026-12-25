//! Persist the owner's directory, so a member that restarts while the owner is
//! away can still reach the other members within the published window.
use super::{LeyNet, State, blocking};
use crate::waiting::Mutex;
use crate::{Error, Result, SavedDirectory};
use std::{
    sync::Weak,
    time::{Duration, SystemTime},
};

const CHECK: Duration = Duration::from_secs(5);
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
            loop {
                tokio::select! {
                    _ = closed.wait_for(|closed| *closed) => return,
                    _ = tokio::time::sleep(CHECK) => {}
                }
                let network = network.clone();
                if blocking(move || {
                    let Some(state) = network.upgrade() else {
                        return Err(Error::State);
                    };
                    let mut state = state.lock().map_err(|_| Error::State)?;
                    if state.closed {
                        return Err(Error::State);
                    }
                    if state.host.is_running() {
                        // Retry a failed write on the next pass. Health reports it.
                        let _ = state.save_directory(false);
                    }
                    Ok(())
                })
                .await
                .is_err()
                {
                    return;
                }
            }
        });
    }
}
