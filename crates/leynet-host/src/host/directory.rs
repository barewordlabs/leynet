//! A member's copy of the owner's directory, for restarts while the owner is
//! away. It holds public cards and access modes only, but whoever can replace
//! it chooses this node's peers. Keep it with the profile.
use std::time::{Duration, Instant, SystemTime};

use leynet_core::identity::Id;
use leynet_core::mesh::DirectoryState;
use leynet_core::{Error, Result};
use sha2::{Digest, Sha256};

const MAGIC: &[u8; 4] = b"LNH1";
const HEADER: usize = 4 + 8 + 8;
/// Fits a complete roster of [`leynet_core::mesh::LIMIT`] members.
pub const DIRECTORY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, PartialEq, Eq)]
pub struct SavedDirectory {
    owner: Id,
    records: Vec<u8>,
    // Time since the owner last confirmed the roster, as of `taken`.
    age: Duration,
    taken: (Instant, SystemTime),
}

impl SavedDirectory {
    pub(super) fn capture(owner: Id, state: DirectoryState, records: Vec<u8>) -> Option<Self> {
        let window = Duration::from_secs(u32::from_be_bytes(*records.first_chunk()?).into());
        let age = match state {
            DirectoryState::Current => Duration::ZERO,
            DirectoryState::Offline { remaining } => window.saturating_sub(remaining),
            DirectoryState::Missing => return None,
        };
        Some(Self {
            owner,
            records,
            age,
            taken: (Instant::now(), SystemTime::now()),
        })
    }

    pub(super) fn owner(&self) -> Id {
        self.owner
    }

    pub(super) fn records(&self) -> &[u8] {
        &self.records
    }

    /// Time since the owner last confirmed this roster.
    pub fn age(&self) -> Duration {
        // The first clock stops while the system sleeps, and anybody can set the
        // second one back.
        let (steady, wall) = self.taken;
        let elapsed = steady.elapsed().max(wall.elapsed().unwrap_or_default());
        self.age.saturating_add(elapsed)
    }

    /// Encode with the wall-clock time of the last confirmation.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let renewed = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|_| Error::State)?
            .saturating_sub(self.age());
        let mut out = Vec::with_capacity(HEADER + self.records.len() + 32);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(self.owner.as_bytes());
        out.extend_from_slice(&(renewed.as_millis() as u64).to_be_bytes());
        out.extend_from_slice(&self.records);
        let digest = Sha256::digest(&out);
        out.extend_from_slice(&digest);
        Ok(out)
    }

    /// Fails for a damaged copy and for one that claims to be from the future.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if !(HEADER + 32..=DIRECTORY_BYTES).contains(&bytes.len()) {
            return Err(Error::Packet);
        }
        let (body, digest) = bytes.split_at(bytes.len() - 32);
        if Sha256::digest(body)[..] != *digest {
            return Err(Error::Packet);
        }
        let rest = body.strip_prefix(MAGIC).ok_or(Error::Packet)?;
        let (owner, rest) = rest.split_first_chunk::<8>().ok_or(Error::Packet)?;
        let (renewed, records) = rest.split_first_chunk::<8>().ok_or(Error::Packet)?;
        let age = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|_| Error::State)?
            .checked_sub(Duration::from_millis(u64::from_be_bytes(*renewed)))
            .ok_or(Error::Expired)?;
        Ok(Self {
            owner: Id::from_bytes(*owner),
            records: records.to_vec(),
            age,
            taken: (Instant::now(), SystemTime::now()),
        })
    }

    /// Whether both copies list the same peers with the same access.
    pub fn same_roster(&self, other: &Self) -> bool {
        self.owner == other.owner && self.records == other.records
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_keep_their_age_and_reject_damage() -> Result<()> {
        let owner = Id::from_bytes([7; 8]);
        let records = [&3600u32.to_be_bytes()[..], &[1; 34]].concat();
        let state = DirectoryState::Offline {
            remaining: Duration::from_secs(600),
        };
        assert!(SavedDirectory::capture(owner, DirectoryState::Missing, records.clone()).is_none());
        let saved = SavedDirectory::capture(owner, state, records).ok_or(Error::State)?;
        let bytes = saved.encode()?;
        let copy = SavedDirectory::decode(&bytes)?;
        assert!(copy.same_roster(&saved));
        assert!((3000..3005).contains(&copy.age().as_secs()));
        for (index, _) in bytes.iter().enumerate() {
            let mut damaged = bytes.clone();
            damaged[index] ^= 1;
            assert!(SavedDirectory::decode(&damaged).is_err());
        }
        let mut future = bytes[..bytes.len() - 32].to_vec();
        future[12] = 0xff;
        let digest = Sha256::digest(&future);
        future.extend_from_slice(&digest);
        assert!(matches!(
            SavedDirectory::decode(&future),
            Err(Error::Expired)
        ));
        Ok(())
    }

    #[test]
    fn a_copy_grows_older_while_the_system_sleeps() -> Result<()> {
        let records = [&3600u32.to_be_bytes()[..], &[1; 34]].concat();
        let hour = Duration::from_secs(3600);
        let mut saved =
            SavedDirectory::capture(Id::from_bytes([7; 8]), DirectoryState::Current, records)
                .ok_or(Error::State)?;
        let (steady, wall) = saved.taken;
        // Three hours have passed, and the steady clock has not noticed.
        saved.taken.1 = wall - 3 * hour;
        assert!(saved.age() >= 3 * hour);
        assert!(SavedDirectory::decode(&saved.encode()?)?.age() >= 3 * hour);
        // One that was set back since then does not make the copy younger.
        saved.age = hour;
        saved.taken = (steady, wall + hour);
        assert!((hour..2 * hour).contains(&saved.age()));
        Ok(())
    }
}
