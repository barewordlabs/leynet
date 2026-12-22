//! The profile is the commit point. Immutable large records become durable
//! before a reference is published. An ambiguous replacement leaves both
//! generations intact until the authoritative profile has been reopened.
use super::{
    Error, Result, Storage,
    recovery::{Entries, Entry, JOB_LIMIT},
};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

const INLINE: usize = 4096;
pub(super) type References = BTreeSet<[u8; 32]>;

/// Optional per-profile store for immutable job records. Share the profile's
/// exclusive writer lock. put must return only after durable publication.
/// get must enforce STORE_BYTES before allocating. Retain may be retried.
pub trait PayloadStore: Send {
    fn put(&mut self, id: [u8; 32], bytes: &[u8]) -> Result<()>;
    fn get(&mut self, id: [u8; 32]) -> Result<Zeroizing<Vec<u8>>>;
    fn retain(&mut self, live: &BTreeSet<[u8; 32]>) -> Result<()>;
}

pub(super) fn restore(
    jobs: &mut Entries,
    storage: &mut dyn Storage,
    mut remaining: usize,
) -> Result<References> {
    if jobs.len() > JOB_LIMIT {
        return Err(Error::Capacity);
    }
    let mut live = References::new();
    for entry in jobs.values_mut() {
        let Some(reference) = entry.data.strip_prefix('@') else {
            continue;
        };
        let mut id = [0; 32];
        hex::decode_to_slice(reference, &mut id).map_err(|_| Error::Configuration)?;
        if reference != hex::encode(id) || entry.operation != super::Operation::Publication {
            return Err(Error::Configuration);
        }
        let bytes = storage.payloads().ok_or(Error::Configuration)?.get(id)?;
        if bytes.len() > crate::STORE_BYTES
            || bytes.len() < INLINE
            || Sha256::digest(&*bytes)[..] != id
        {
            return Err(Error::Configuration);
        }
        remaining = remaining
            .checked_sub(bytes.len() * 2)
            .ok_or(Error::Capacity)?;
        entry.data = hex::encode(&*bytes);
        entry.payload = Some(id);
        live.insert(id);
    }
    Ok(live)
}

type Staged = (String, [u8; 32], Zeroizing<Vec<u8>>);
pub(super) struct Manifest {
    pub jobs: Entries,
    pub live: References,
    pub external: usize,
    pub staged: Vec<Staged>,
}

impl Manifest {
    pub fn prepare(jobs: &mut Entries, storage: &mut dyn Storage) -> Result<Self> {
        let mut next = Self {
            jobs: Entries::new(),
            live: References::new(),
            external: 0,
            staged: Vec::new(),
        };
        let external = storage.payloads().is_some();
        for (key, entry) in jobs {
            let row = if entry.operation == super::Operation::Publication
                && entry.data.len() >= 2 * INLINE
                && external
            {
                next.external += entry.data.len();
                let id = match entry.payload {
                    Some(id) => id,
                    None => {
                        let bytes = entry.bytes()?;
                        let id = Sha256::digest(&*bytes).into();
                        next.staged.push((key.clone(), id, bytes));
                        id
                    }
                };
                next.live.insert(id);
                Entry {
                    operation: entry.operation,
                    data: format!("@{}", hex::encode(id)),
                    payload: None,
                    retry_cache: Default::default(),
                    metadata: Default::default(),
                }
            } else {
                entry.clone()
            };
            next.jobs.insert(key.clone(), row);
        }
        Ok(next)
    }
}
