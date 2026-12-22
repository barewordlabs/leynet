//! Fan out over the existing ordered channels, preserving per-recipient outcomes.
use super::*;
use futures_util::future::{join_all, try_join_all};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub struct GroupChannel {
    network: LeyNet,
    name: String,
    members: Vec<(Id, MessageChannel)>,
    order: tokio::sync::Mutex<()>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Delivery {
    Pending,
    Acknowledged,
    Uncertain,
    Revoked,
}

#[derive(Clone, Debug, Serialize)]
pub struct GroupReceipt {
    pub recipients: BTreeMap<String, Delivery>,
}
impl GroupReceipt {
    pub fn complete(&self) -> bool {
        self.recipients
            .values()
            .all(|d| *d == Delivery::Acknowledged)
    }
}

impl LeyNet {
    pub(super) fn recipients(
        &self,
        name: &str,
        ids: impl IntoIterator<Item = Id>,
        limit: usize,
    ) -> Result<Vec<Peer>> {
        if !(1..=128).contains(&name.len()) || !name.bytes().all(|c| c.is_ascii_graphic()) {
            return Err(Error::Configuration);
        }
        let mut peers = BTreeMap::new();
        for id in ids {
            if peers.len() >= limit {
                return Err(Error::Capacity);
            }
            if peers.insert(id, self.peer(id)?).is_some() {
                return Err(Error::Configuration);
            }
        }
        if peers.is_empty() {
            return Err(Error::Configuration);
        }
        Ok(peers.into_values().collect())
    }
    /// Subscribers use their ordinary peer.channel(name).accept() endpoint.
    pub async fn open_group(
        &self,
        name: &str,
        ids: impl IntoIterator<Item = Id>,
    ) -> Result<GroupChannel> {
        let peers = self.recipients(name, ids, self.resource_budget().channels)?;
        let members = try_join_all(peers.into_iter().map(|peer| async move {
            Ok::<_, Error>((peer.id, peer.channel(name).open().await?))
        }))
        .await?;
        Ok(GroupChannel::connected(self, name, members))
    }
}
impl GroupChannel {
    pub(super) fn connected(
        network: &LeyNet,
        name: &str,
        members: Vec<(Id, MessageChannel)>,
    ) -> Self {
        Self {
            network: network.clone(),
            name: name.into(),
            members,
            order: tokio::sync::Mutex::new(()),
        }
    }
    /// Wait for all route leases before reopening the same group.
    pub async fn close(self) {
        join_all(self.members.into_iter().map(|(_, ch)| ch.close())).await;
    }

    pub async fn send(&self, data: impl AsRef<[u8]>) -> Result<GroupReceipt> {
        self.fanout(data.as_ref(), None, None).await
    }
    async fn fanout(
        &self,
        data: &[u8],
        only: Option<&BTreeMap<String, Delivery>>,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<GroupReceipt> {
        if data.len() > crate::MAX_MESSAGE {
            return Err(Error::Packet);
        }
        let _guard = self.order.lock().await;
        let results = join_all(
            self.members
                .iter()
                .filter(|(id, _)| {
                    only.is_none_or(|m| m.get(&id.text()) == Some(&Delivery::Pending))
                })
                .map(|(id, channel)| async move {
                    let result = match self.network.peer(*id) {
                        Err(e) => Err(e),
                        Ok(_) => match deadline {
                            Some(end) => channel.send_with_deadline(data, end).await,
                            None => channel.send(data).await,
                        },
                    };
                    let status = match result {
                        Ok(()) => Delivery::Acknowledged,
                        Err(Error::DeliveryUncertain) => Delivery::Uncertain,
                        Err(_) => Delivery::Pending,
                    };
                    (id.text(), status)
                }),
        )
        .await;
        let receipt = GroupReceipt {
            recipients: results.into_iter().collect(),
        };
        if !receipt.complete() {
            self.network.runtime.record(
                "partial_group_delivery",
                "Inspect each recipient and reconcile uncertain sends before retrying.",
            );
        }
        Ok(receipt)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u16,
    namespace: String,
    sender: String,
    name: String,
    cards: BTreeMap<String, String>,
    recipients: BTreeMap<String, Delivery>,
    payload_hex: String,
}
pub(super) fn details(bytes: &[u8]) -> Result<WorkDetails> {
    let mut r: Record = serde_json::from_slice(bytes).map_err(|_| Error::Configuration)?;
    Ok(WorkDetails {
        name: Some(std::mem::take(&mut r.name)),
        recipients: std::mem::take(&mut r.recipients),
        bytes: Some((r.payload_hex.len() / 2) as u64),
        ..Default::default()
    })
}
pub(super) fn unfinished(bytes: &[u8]) -> Result<Option<Retry>> {
    let record: Record = serde_json::from_slice(bytes).map_err(|_| Error::Configuration)?;
    if record.version != 1 || record.recipients.is_empty() {
        return Err(Error::Configuration);
    }
    let mut pending = None;
    for state in record.recipients.values() {
        match state {
            Delivery::Uncertain => return Ok(Some(Retry::VerifyReceipt)),
            Delivery::Pending => pending = Some(Retry::Resume),
            Delivery::Acknowledged | Delivery::Revoked => {}
        }
    }
    Ok(pending)
}
pub(super) fn revoke(
    bytes: &[u8],
    ids: &std::collections::BTreeSet<Id>,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let mut record: Record = serde_json::from_slice(bytes).map_err(|_| Error::Configuration)?;
    let mut changed = false;
    for (id, state) in &mut record.recipients {
        if *state == Delivery::Pending && ids.contains(&Id::parse(id)?) {
            *state = Delivery::Revoked;
            changed = true;
        }
    }
    if changed {
        return Ok(Some(Zeroizing::new(
            serde_json::to_vec(&record).map_err(|_| Error::Configuration)?,
        )));
    }
    Ok(None)
}
impl Drop for Record {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.payload_hex.zeroize();
    }
}
/// One durable publication per exclusively owned store. Use a different
/// directory from the network profile. Each transition consumes the handle so
/// cancellation cannot race a later write using stale in-memory state.
pub struct GroupJob {
    record: Record,
    storage: Box<dyn Storage>,
}
impl GroupJob {
    pub(super) fn matches_pending(
        &self,
        name: &str,
        recipients: &BTreeMap<String, Delivery>,
    ) -> bool {
        self.record.name == name && &self.record.recipients == recipients
    }
    pub(super) fn pinned(&self, peer: &Peer) -> Result<bool> {
        let (ns, sender, card) = peer.job_scope()?;
        Ok(ns == self.record.namespace
            && sender == self.record.sender
            && self.record.cards.get(&peer.id.text()) == Some(&card))
    }

    /// A durable record is independent of simultaneous channel capacity.
    /// Preserve the existing persisted receipt and archive format limit.
    pub const MAX_RECIPIENTS: usize = 128;

    /// Stage an offline message to pinned contacts. Never overwrite a job.
    pub async fn stage(
        network: &LeyNet,
        name: &str,
        ids: impl IntoIterator<Item = Id>,
        data: &[u8],
        mut storage: impl Storage,
    ) -> Result<Self> {
        if data.len() > crate::MAX_MESSAGE {
            return Err(Error::Packet);
        }
        let peers = network.recipients(name, ids, Self::MAX_RECIPIENTS)?;
        let (namespace, sender, _) = peers.first().ok_or(Error::Configuration)?.job_scope()?;
        let mut cards = BTreeMap::new();
        for peer in peers {
            cards.insert(peer.id.text(), peer.job_scope()?.2);
        }
        let record = Record {
            version: 1,
            namespace,
            sender,
            name: name.into(),
            recipients: cards
                .keys()
                .map(|id| (id.clone(), Delivery::Pending))
                .collect(),
            cards,
            payload_hex: hex::encode(data),
        };
        blocking(move || {
            if storage.load()?.is_some() {
                return Err(Error::State);
            }
            Self {
                record,
                storage: Box::new(storage),
            }
            .commit()
        })
        .await
    }
    pub async fn restore(mut storage: impl Storage) -> Result<Self> {
        blocking(move || {
            let data = storage.load()?.ok_or(Error::State)?;
            if data.len() > crate::STORE_BYTES {
                return Err(Error::Capacity);
            }
            let record: Record = serde_json::from_slice(&data).map_err(|_| Error::Configuration)?;
            if record.version != 1
                || record.cards.is_empty()
                || record.cards.len() > Self::MAX_RECIPIENTS
                || record.namespace.is_empty()
                || !(1..=128).contains(&record.name.len())
                || !record.name.bytes().all(|c| c.is_ascii_graphic())
                || crate::identity::card_id(&record.sender).is_none()
                || record.cards.keys().ne(record.recipients.keys())
                || record.payload_hex.len() > 2 * crate::MAX_MESSAGE
                || !record.payload_hex.len().is_multiple_of(2)
                || !record.payload_hex.bytes().all(|c| c.is_ascii_hexdigit())
            {
                return Err(Error::Configuration);
            }
            for (id, card) in &record.cards {
                if crate::identity::card_id(card).is_none_or(|key| key.text() != *id) {
                    return Err(Error::Configuration);
                }
            }
            Ok(Self {
                record,
                storage: Box::new(storage),
            })
        })
        .await
    }
    pub fn receipt(&self) -> GroupReceipt {
        GroupReceipt {
            recipients: self.record.recipients.clone(),
        }
    }
    fn commit(mut self) -> Result<Self> {
        let data =
            Zeroizing::new(serde_json::to_vec(&self.record).map_err(|_| Error::Configuration)?);
        if data.len() > crate::STORE_BYTES {
            return Err(Error::Capacity);
        }
        self.storage.commit(&data)?;
        Ok(self)
    }
    /// Resolve an ambiguous outcome only after checking the receiving application.
    pub async fn reconcile(mut self, id: Id, received: bool) -> Result<Self> {
        let state = self
            .record
            .recipients
            .get_mut(&id.text())
            .ok_or(Error::Denied)?;
        if *state != Delivery::Uncertain {
            return Err(Error::State);
        }
        *state = if received {
            Delivery::Acknowledged
        } else {
            Delivery::Pending
        };
        blocking(move || {
            let mut saved = self.commit()?;
            if !received {
                let bytes = saved.storage.load()?.ok_or(Error::State)?;
                let checked: Record =
                    serde_json::from_slice(&bytes).map_err(|_| Error::Configuration)?;
                if checked.recipients.get(&id.text()) == Some(&Delivery::Revoked) {
                    saved.record.recipients.insert(id.text(), Delivery::Revoked);
                }
            }
            Ok(saved)
        })
        .await
    }
    /// A subset can connect at a time. Never resend an acknowledged or uncertain item.
    pub async fn deliver(self, group: &GroupChannel) -> Result<Self> {
        self.deliver_until(group, None).await
    }
    pub(super) async fn deliver_until(
        mut self,
        group: &GroupChannel,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Self> {
        if group.name != self.record.name {
            return Err(Error::Denied);
        }
        let mut eligible = BTreeMap::new();
        for (id, _) in &group.members {
            if !self.pinned(&group.network.peer(*id)?)? {
                return Err(Error::Denied);
            }
            if self.record.recipients.get(&id.text()) == Some(&Delivery::Pending) {
                eligible.insert(id.text(), Delivery::Pending);
                self.record
                    .recipients
                    .insert(id.text(), Delivery::Uncertain);
            }
        }
        if eligible.is_empty() {
            return Ok(self);
        }
        let mut job = blocking(move || self.commit()).await?;
        let bytes =
            Zeroizing::new(hex::decode(&job.record.payload_hex).map_err(|_| Error::Configuration)?);
        let receipt = group.fanout(&bytes, Some(&eligible), deadline).await?;
        job.record.recipients.extend(receipt.recipients);
        blocking(move || job.commit()).await
    }
}
