//! Enrollment decisions travel over separately authenticated channels to
//! existing members. No assertion from the candidate counts as a vote.
use super::*;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce, aead::AeadInPlace};
use futures_util::stream::{FuturesUnordered, StreamExt};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

const REVIEW: &str = "leynet.trust.v1";
const MAX: usize = 16;

/// A caller-selected set of trusted, previously confirmed devices.
pub struct Trustees {
    voters: BTreeSet<Id>,
    threshold: usize,
}
impl Trustees {
    pub fn new(voters: impl IntoIterator<Item = Id>, threshold: usize) -> Result<Self> {
        let mut set = BTreeSet::new();
        for voter in voters {
            if set.len() == MAX || !set.insert(voter) {
                return Err(Error::Configuration);
            }
        }
        if !(1..=set.len()).contains(&threshold) {
            return Err(Error::Configuration);
        }
        Ok(Self {
            voters: set,
            threshold,
        })
    }
}

/// Exact operation shown to a trustee. Verify the proposed device out of band
/// or against an independent, previously provisioned recovery policy.
pub struct TrustRequest {
    pub replacement_for: Option<Id>,
    pub candidate: Enrollment,
}

fn eligible(s: &State, id: Id) -> bool {
    !s.store.pending.contains(&id)
        && s.host
            .profiles()
            .peers()
            .iter()
            .any(|c| crate::mesh::contact_id(c) == Some(id) && c.access.service())
}
pub(super) fn valid_account(name: &str) -> bool {
    (1..=96).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}
pub(super) fn validate(
    s: &State,
    voters: &[Id],
    delegated: bool,
    replace: Option<Id>,
) -> Result<()> {
    let mut people = BTreeSet::new();
    if let Some((account, _)) = replace.and_then(|id| s.store.devices.get(&id)) {
        people.insert(account);
    }
    if voters.iter().all(|id| {
        eligible(s, *id)
            && match s.store.devices.get(id) {
                Some((account, allowed)) => (!delegated || *allowed) && people.insert(account),
                None => !delegated,
            }
    }) {
        Ok(())
    } else {
        Err(Error::Denied)
    }
}

impl Peer {
    /// Handle one request from this network's pinned owner. The decision
    /// function runs outside host locks. Approval is specific to one challenge.
    pub async fn review_trust<F, Fut>(&self, decide: F) -> Result<()>
    where
        F: FnOnce(TrustRequest) -> Fut,
        Fut: Future<Output = bool>,
    {
        {
            let state = self.network.lock()?;
            if !state.host.profiles().group().is_some_and(|g| !g.owner)
                || !eligible(&state, self.id)
            {
                return Err(Error::Denied);
            }
        }
        self.serve_once(REVIEW, |bytes| async move {
            if !matches!(bytes.len(), 69 | 77) || &bytes[..4] != b"LNT1" {
                return Err(Error::Packet);
            }
            let access = match bytes[4] {
                0 => Access::Full,
                1 => Access::Services,
                2 => Access::Packets,
                _ => return Err(Error::Packet),
            };
            let public_key = bytes[5..37].try_into().map_err(|_| Error::Packet)?;
            crate::identity::validate_public_key(&public_key)?;
            let replacement_for = if bytes.len() == 77 {
                Some(Id::from_bytes(
                    bytes[69..].try_into().map_err(|_| Error::Packet)?,
                ))
            } else {
                None
            };
            let candidate = Enrollment {
                peer: Id::of_public_key(&public_key),
                public_key,
                access,
            };
            let approved = decide(TrustRequest {
                replacement_for,
                candidate,
            })
            .await;
            let mut reply = vec![u8::from(approved)];
            reply.extend_from_slice(&Sha256::digest(&bytes));
            Ok(reply)
        })
        .await
    }
}
impl PendingApproval {
    /// Use independent devices to approve an enrollment or restore a grant to
    /// a new key. The original enrollment deadline and application policy hold.
    pub async fn authorize(self, trustees: &Trustees, replace: Option<Id>) -> Result<Peer> {
        self.collect(trustees, replace, false).await
    }
    /// Require the specified number of separately delegated logical owners.
    pub async fn delegated(self, threshold: usize, replace: Option<Id>) -> Result<Peer> {
        let voters = {
            let s = self.network.lock()?;
            Trustees::new(
                s.store.devices.iter().filter_map(|(&id, (_, allowed))| {
                    (*allowed && Some(id) != replace && eligible(&s, id)).then_some(id)
                }),
                threshold,
            )?
        };
        self.collect(&voters, replace, true).await
    }
    async fn collect(
        self,
        trustees: &Trustees,
        replace: Option<Id>,
        delegated: bool,
    ) -> Result<Peer> {
        let candidate = self.enrollment();
        {
            let state = self.network.lock()?;
            if trustees
                .voters
                .iter()
                .any(|&id| Some(id) == replace || id == candidate.peer || !eligible(&state, id))
            {
                return Err(Error::Denied);
            }
        }
        let mut bytes = b"LNT1".to_vec();
        bytes.push(match candidate.access {
            Access::Full => 0,
            Access::Services => 1,
            Access::Packets => 2,
        });
        bytes.extend_from_slice(&candidate.public_key);
        bytes.extend_from_slice(&crate::random::<32>()?);
        if let Some(old) = replace {
            bytes.extend_from_slice(old.as_bytes());
        }
        let digest = Sha256::digest(&bytes);
        let mut votes = Vec::new();
        let mut pending = FuturesUnordered::new();
        for &id in &trustees.voters {
            let voter = self.network.peer(id)?;
            let request = &bytes;
            let timeout = self
                .expires
                .saturating_duration_since(tokio::time::Instant::now());
            pending.push(async move { (id, voter.request(REVIEW, request, timeout).await) });
        }
        while let Some((id, reply)) = tokio::time::timeout_at(self.expires, pending.next())
            .await
            .map_err(|_| Error::CodeExpired)?
        {
            if reply.is_ok_and(|r| r.first() == Some(&1) && r[1..] == digest[..]) {
                let mut next = votes.clone();
                next.push(id);
                if validate(&*self.network.lock()?, &next, delegated, replace).is_err() {
                    continue;
                }
                votes = next;
                if votes.len() == trustees.threshold {
                    break;
                }
            }
            if votes.len() + pending.len() < trustees.threshold {
                break;
            }
        }
        drop(pending);
        if votes.len() < trustees.threshold {
            return Err(Error::Denied);
        }
        self.commit(replace, votes, delegated).await
    }
}

/// Encrypted backup of an exportable software root. Keep the high-entropy
/// recovery key separate from this envelope and the current profile store.
pub struct Recovery {
    sealed: Vec<u8>,
    key: Zeroizing<[u8; 32]>,
}
impl Recovery {
    /// Generate a separate recovery secret and a versioned encrypted envelope.
    pub fn protect(identity: &Identity, namespace: &str) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>)> {
        let key = Zeroizing::new(crate::random::<32>()?);
        let nonce = crate::random::<24>()?;
        let mut payload = Zeroizing::new(identity.storage_key().to_vec());
        let cipher = XChaCha20Poly1305::new((&*key).into());
        cipher
            .encrypt_in_place(
                XNonce::from_slice(&nonce),
                namespace.as_bytes(),
                &mut *payload,
            )
            .map_err(|_| Error::Authentication)?;
        let mut sealed = b"LNK1".to_vec();
        sealed.extend_from_slice(&nonce);
        sealed.extend_from_slice(&payload);
        Ok((key, sealed))
    }
    pub fn open(key: Zeroizing<[u8; 32]>, sealed: Vec<u8>) -> Result<Self> {
        if sealed.len() != 76 || !sealed.starts_with(b"LNK1") {
            return Err(Error::Configuration);
        }
        Ok(Self { key, sealed })
    }
}
impl IdentityProvider for Recovery {
    fn load(&self, namespace: &str) -> Result<Identity> {
        let mut payload = Zeroizing::new(self.sealed[28..].to_vec());
        let cipher = XChaCha20Poly1305::new((&*self.key).into());
        cipher
            .decrypt_in_place(
                XNonce::from_slice(&self.sealed[4..28]),
                namespace.as_bytes(),
                &mut *payload,
            )
            .map_err(|_| Error::Authentication)?;
        Identity::from_secret(
            payload
                .as_slice()
                .try_into()
                .map_err(|_| Error::Configuration)?,
        )
    }
}

impl LeyNet {
    /// Bind a confirmed device to an owner-local account. Delegation permits
    /// voting on enrollment and replacement, without disclosing the owner's key.
    pub async fn bind_device(&self, account: &str, id: Id, delegate: bool) -> Result<()> {
        if !valid_account(account) {
            return Err(Error::Configuration);
        }
        let account = account.to_owned();
        self.update(move |s| {
            if !s.host.profiles().group().is_some_and(|g| g.owner)
                || s.store.pending.contains(&id)
                || !s.host.profiles().peers().iter().any(|c| {
                    crate::mesh::contact_id(c) == Some(id) && (!delegate || c.access.service())
                })
            {
                return Err(Error::Denied);
            }
            let old = s.store.devices.insert(id, (account, delegate));
            if let Err(e) = s.store.save(s.host.profiles()) {
                if let Some(binding) = old {
                    s.store.devices.insert(id, binding);
                } else {
                    s.store.devices.remove(&id);
                }
                return Err(e);
            }
            Ok(())
        })
        .await
    }
    /// Return independently revocable, confirmed devices in stable order.
    pub fn devices(&self, account: &str) -> Result<Vec<Id>> {
        let s = self.lock()?;
        if !valid_account(account) || !s.host.profiles().group().is_some_and(|g| g.owner) {
            return Err(Error::Denied);
        }
        Ok(s.store
            .devices
            .iter()
            .filter_map(|(&id, (name, _))| {
                (name == account && !s.store.pending.contains(&id)).then_some(id)
            })
            .collect())
    }
}

impl LeyNet {
    /// Resolve an account once, preferring connected devices in stable ID
    /// order. A retry stays pinned to the returned device.
    pub fn account_peer(&self, account: &str) -> Result<Peer> {
        let devices = self.devices(account)?;
        let mut offline = None;
        for id in devices {
            let peer = self.peer(id)?;
            let status = peer.status()?;
            if status.access.service() {
                if status.online {
                    return Ok(peer);
                }
                offline.get_or_insert(peer);
            }
        }
        offline.ok_or(Error::NoRoute)
    }
}
