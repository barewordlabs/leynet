//! A sequential command log compacted to a single durable checkpoint.
//! Only state returned by the reducer participates in the atomic commit.
use super::*;
use crate::{FileStorage, Storage};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use zeroize::Zeroizing;

/// Receipt for a persisted application state transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationReceipt {
    pub sequence: u64,
    pub command_sha256: [u8; 32],
    pub state_sha256: [u8; 32],
}
impl OperationReceipt {
    fn encode(&self) -> Vec<u8> {
        let mut bytes = b"LOK1".to_vec();
        bytes.extend(self.sequence.to_be_bytes());
        bytes.extend(self.command_sha256);
        bytes.extend(self.state_sha256);
        bytes
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    format_version: u8,
    scope: (String, String, String),
    service: String,
    receipt: OperationReceipt,
    state_hex: String,
}
impl ServiceClient {
    /// Reserve the sequence durably before transmission. Reuse one key per writer.
    pub async fn submit(
        &self,
        key: &str,
        data: impl AsRef<[u8]>,
        timeout: Duration,
    ) -> Result<OperationReceipt> {
        let data = data.as_ref();
        if data.len() > MAX_MESSAGE - 21 || timeout.is_zero() {
            return Err(Error::Configuration);
        }
        let (writer, slot) = crate::application::recovery::Writer::reserve(
            &self.peer,
            &self.name,
            key,
            crate::Operation::Command,
            data,
        )
        .await?;
        let receipt = self
            .commit(writer.sequence, data, timeout)
            .await
            .inspect_err(|e| {
                self.peer
                    .network
                    .runtime
                    .problem(crate::Operation::Command, "writer", e)
            })?;
        writer.confirm(slot).await?;
        Ok(receipt)
    }
    /// One sequential writer per service and peer. Retry an uncertain command
    /// with the exact same sequence and bytes before advancing.
    pub async fn commit(
        &self,
        sequence: u64,
        command: impl AsRef<[u8]>,
        timeout: Duration,
    ) -> Result<OperationReceipt> {
        let command = command.as_ref();
        if sequence == 0 {
            return Err(Error::Configuration);
        }
        if command.len() > MAX_MESSAGE - 21 {
            return Err(Error::Capacity);
        }
        let mut body = b"LOP1".to_vec();
        body.extend(sequence.to_be_bytes());
        body.extend_from_slice(command);
        let mut stream = self.call(body, timeout).await?;
        let reply = stream.next().await?.ok_or(Error::ServiceReply)?;
        if reply.len() != 76 || stream.next().await?.is_some() {
            return Err(Error::ServiceReply);
        }
        let receipt = OperationReceipt {
            sequence,
            command_sha256: Sha256::digest(command).into(),
            state_sha256: reply[44..].try_into().map_err(|_| Error::ServiceReply)?,
        };
        if receipt.encode() != reply {
            return Err(Error::ServiceReply);
        }
        Ok(receipt)
    }
}
/// A new command and the state it applies to. Dropping it tells the caller
/// that nothing happened, and the caller may send the same command again.
pub struct Transition {
    request: Request,
    store: FileStorage,
    scope: (String, String, String),
    sequence: u64,
    command_sha256: [u8; 32],
    state: Zeroizing<Vec<u8>>,
    command: Zeroizing<Vec<u8>>,
}
/// See [`Request::begin`].
pub enum Begin {
    New(Box<Transition>),
    /// This exact command was applied before. The caller has its receipt again.
    Repeated(OperationReceipt),
}
impl Request {
    /// Persist a pure state transition before replying. Use a dedicated private
    /// directory. The reducer must have no external side effects.
    pub async fn apply<F>(self, directory: impl AsRef<Path>, reduce: F) -> Result<OperationReceipt>
    where
        F: FnOnce(&[u8], &[u8]) -> Result<Vec<u8>> + Send + 'static,
    {
        match self.begin(directory).await? {
            Begin::Repeated(receipt) => Ok(receipt),
            Begin::New(transition) => {
                let (transition, state) = tokio::task::spawn_blocking(move || {
                    let state = reduce(transition.state(), transition.command());
                    (transition, state)
                })
                .await
                .map_err(|_| Error::State)?;
                transition.commit(state?).await
            }
        }
    }
    /// The two halves of [`Self::apply`], for callers that compute the next
    /// state on their own. The directory stays locked until the end.
    pub async fn begin(mut self, directory: impl AsRef<Path>) -> Result<Begin> {
        if self.body.len() < 12 || !self.body.starts_with(b"LOP1") {
            return Err(Error::Packet);
        }
        let sequence = u64::from_be_bytes(self.body[4..12].try_into().map_err(|_| Error::Packet)?);
        if sequence == 0 {
            return Err(Error::Packet);
        }
        let command = Zeroizing::new(self.body.split_off(12));
        let scope = self.channel.peer().job_scope()?;
        let directory = directory.as_ref().to_owned();
        if self.cancelled.has_changed().unwrap_or(true) {
            return Err(Error::Cancelled);
        }
        let request = self;
        let (begin, request) = tokio::task::spawn_blocking(move || {
            let mut store = FileStorage::open_operations(directory)?;
            let command_sha256 = Sha256::digest(&*command).into();
            let state = if let Some(data) = store.load()? {
                let saved: Checkpoint =
                    serde_json::from_slice(&data).map_err(|_| Error::Configuration)?;
                if saved.format_version != 1
                    || saved.scope != scope
                    || saved.service != request.service
                    || saved.receipt.sequence == 0
                    || saved.state_hex.len() > MAX_MESSAGE * 2
                {
                    return Err(Error::Denied);
                }
                let state =
                    Zeroizing::new(hex::decode(saved.state_hex).map_err(|_| Error::Configuration)?);
                if <[u8; 32]>::from(Sha256::digest(&*state)) != saved.receipt.state_sha256 {
                    return Err(Error::Configuration);
                }
                if sequence == saved.receipt.sequence
                    && command_sha256 == saved.receipt.command_sha256
                {
                    return Ok((Begin::Repeated(saved.receipt), Some(request)));
                }
                if Some(sequence) != saved.receipt.sequence.checked_add(1) {
                    return Err(Error::Denied);
                }
                state
            } else {
                if sequence != 1 {
                    return Err(Error::Denied);
                }
                Zeroizing::new(vec![])
            };
            let transition = Transition {
                request,
                store,
                scope,
                sequence,
                command_sha256,
                state,
                command,
            };
            Ok((Begin::New(Box::new(transition)), None))
        })
        .await
        .map_err(|_| Error::State)??;
        if let (Begin::Repeated(receipt), Some(request)) = (&begin, request) {
            request.respond(receipt.encode()).await?;
        }
        Ok(begin)
    }
}
impl Transition {
    /// Empty before the first command.
    pub fn state(&self) -> &[u8] {
        &self.state
    }
    pub fn command(&self) -> &[u8] {
        &self.command
    }
    /// Store the next state, then tell the caller. If telling fails, the caller
    /// repeats the command and [`Request::begin`] answers it.
    pub async fn commit(self, state: Vec<u8>) -> Result<OperationReceipt> {
        let Self {
            request,
            mut store,
            scope,
            sequence,
            command_sha256,
            ..
        } = self;
        let state = Zeroizing::new(state);
        if state.len() > MAX_MESSAGE {
            return Err(Error::Capacity);
        }
        let receipt = OperationReceipt {
            sequence,
            command_sha256,
            state_sha256: Sha256::digest(&*state).into(),
        };
        let record = Checkpoint {
            format_version: 1,
            scope,
            service: request.service.clone(),
            receipt,
            state_hex: hex::encode(&*state),
        };
        tokio::task::spawn_blocking(move || {
            let data =
                Zeroizing::new(serde_json::to_vec(&record).map_err(|_| Error::Configuration)?);
            store.commit(&data)
        })
        .await
        .map_err(|_| Error::State)??;
        request.respond(receipt.encode()).await?;
        Ok(receipt)
    }
}
