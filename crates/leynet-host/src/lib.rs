//! LeyNet application networking.
//!
//! Pair once and exchange reliable, ordered messages. The owner issues a
//! code with [LeyNet::invite] and runs [LeyNet::accept] concurrently.
//!
//! ```no_run
//! use leynet_host::{LeyNet, PairCode, Storage, identity::Identity, Result};
//! # async fn send(identity:Identity, storage:impl Storage, code:PairCode, document:Vec<u8>)->Result<()>{
//! let network = LeyNet::builder()
//!     .identity(identity)
//!     .namespace("com.example.workspace")
//!     .storage(storage)
//!     .build()
//!     .await?;
//! let peer = network.pair(code).await?;
//! let channel = peer.channel("documents").reliable().ordered().open().await?;
//! channel.send(document).await?;
//! # Ok(()) }
//! ```
//!
//! Use [LeyNet::recovery] for durable jobs and [Builder::transport] to
//! augment managed routes. [Host] exposes the lower-level packet runtime.

pub use application::{
    ConnectionState, Connectivity, Inventory, NetworkConditions, Operation, PeerLimits, Problem,
    RecoveryBook, RecoveryOutcome, RecoveryResult, RecoveryWatch, ResourceKind, ResourceUse, Retry,
    Unresolved, WorkDetails, WorkItem, WorkState, WriterStatus,
};
pub use leynet_core::mesh::Interests;
mod application;
#[cfg(feature = "simulation")]
pub use application::simulation;
mod multipath;
pub use multipath::{
    Measurement, Multipath, PathPolicy, PathPreferences, PathQuality, PathStats, PathUsage,
    PreferResponsive,
};
mod messages;
mod rpc;
mod transfer;
pub use application::{
    Broadcast, BroadcastClient, Builder, ChannelBuilder, ChannelKind, DEFAULT_RECEIPT_DEPTH,
    Delivery, DeploymentProfile, Diagnostics, DiscoveryProvider, Enrollment, FileStorage,
    FlowLimits, FlowSample, GroupChannel, GroupJob, GroupReceipt, IdentityProvider, LeyNet,
    Listener, MemoryStorage, Nearby, NearbyDevice, NetworkEvent, Observation, Ordered, PairCode,
    PayloadStore, Peer, PendingApproval, Policy, Pressure, Priority, Publication, Recovery,
    Reliable, ResourceBudget, Scheduler, Storage, TrustRequest, Trustees, Unreliable,
};
pub use messages::{ChannelState, ChannelStats, MAX_MESSAGE, Message, MessageChannel, Receipt};
pub use rpc::{OperationReceipt, Request, Responses, ServiceClient, ServiceListener};
pub use transfer::{TransferControl, TransferJob, TransferProgress, TransferReceipt};
pub mod fence;
pub mod host;
pub mod invite;
pub mod meeting;
mod network;
pub use network::NetworkIo;
pub mod platform;
pub mod profiles;
pub use profiles::{KeyStore, MAX_NETWORKS, check_key_store};

pub use fence::{Fence, LeaseStart};
#[cfg(feature = "psk-gateway")]
pub use host::direct_psk_exchange;
pub use host::{
    CarrierBytes, ChannelHandle, ChannelInbound, DEFAULT_OFFLINE_WINDOW, DIRECTORY_BYTES,
    DatagramCarrier, DirectoryStatus, Host, HostConfig, HostPolicy, ManagedRole, Options,
    SavedDirectory, Snapshot,
};
pub use invite::{DEFAULT_INVITE_TTL, Invitation, InviteSpec, Pairing, claim_invite};
#[cfg(feature = "psk-gateway")]
pub use leynet_core::psk_rpc;
pub use leynet_core::{
    Error, Result, channel, compat, config, identity, join, mesh, rendezvous, stream_carrier, stun,
};
#[cfg(feature = "tun")]
pub use platform::TunPacketDevice;
pub use platform::{LocalIpProvider, PacketDevice, RouteTableIpProvider};
#[cfg(feature = "psk-gateway")]
pub use platform::{LocalServiceEndpoint, ServiceTransport, in_process_service_channel};
pub use profiles::{Group, PROFILE_BYTES, Profiles, RESIDENT_BYTES, STORE_BYTES, lock_profiles};

pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Entropy)?;
    Ok(bytes)
}
