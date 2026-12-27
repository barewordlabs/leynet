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
//! # Two layers
//!
//! **The application layer** is [LeyNet] and everything reached from it:
//! [Peer], [MessageChannel], [Listener], [ServiceClient], [GroupChannel],
//! [Broadcast], file transfers and [Recovery]. It stores the roster, reconnects,
//! paces traffic and survives restarts. New code should start here.
//!
//! **The packet layer** is [Host]. It moves IP, Ethernet and raw `LNC1` frames
//! and leaves storage, policy and retries to the caller. Use it to build a VPN,
//! a daemon or another application layer. [Host] and [LeyNet] speak the same
//! protocol, so the two can share a network.
//!
//! Use [Builder::transport] to add a carrier of your own to a [LeyNet].

mod application;
mod messages;
mod multipath;
mod network;
mod rpc;
mod transfer;
mod waiting;

pub mod fence;
pub mod host;
pub mod invite;
pub mod meeting;
pub mod platform;
pub mod profiles;

// Shared by both layers.
pub use leynet_core::mesh::Interests;
#[cfg(feature = "psk-gateway")]
pub use leynet_core::psk_rpc;
pub use leynet_core::{
    Error, Result, channel, compat, config, identity, join, mesh, pass, rendezvous, stream_carrier,
    stun,
};

// The application layer.
#[cfg(feature = "simulation")]
pub use application::simulation;
pub use application::{
    Broadcast, BroadcastClient, Builder, ChannelBuilder, ChannelKind, ConnectionState,
    Connectivity, DEFAULT_RECEIPT_DEPTH, Delivery, DeploymentProfile, Diagnostics,
    DiscoveryProvider, Enrollment, FileStorage, FlowLimits, FlowSample, GroupChannel, GroupJob,
    GroupReceipt, Health, HealthState, IdentityProvider, Inventory, LeyNet, Listener,
    MemoryStorage, Nearby, NearbyDevice, NetworkConditions, NetworkEvent, Notice, NoticeCode,
    Observation, OfflineReadiness, Operation, Ordered, PairCode, PayloadStore, Peer, PeerLimits,
    PendingApproval, Policy, Pressure, Priority, Problem, Publication, Recovery, RecoveryBook,
    RecoveryOutcome, RecoveryResult, RecoveryWatch, Reliable, ResourceBudget, ResourceKind,
    ResourceUse, RestartReadiness, Retry, Scheduler, Storage, TrustRequest, Trustees, Unreliable,
    Unresolved, WorkDetails, WorkItem, WorkState, WriterStatus,
};
pub use messages::{ChannelState, ChannelStats, MAX_MESSAGE, Message, MessageChannel, Receipt};
pub use multipath::{
    Measurement, Multipath, PathPolicy, PathPreferences, PathQuality, PathStats, PathUsage,
    PreferResponsive,
};
pub use rpc::{
    Begin, OperationReceipt, Request, Responses, ServiceClient, ServiceListener, Services,
    Transition,
};
pub use transfer::{TransferControl, TransferJob, TransferProgress, TransferReceipt};

// The packet layer.
pub use fence::{Fence, LeaseStart};
#[cfg(feature = "psk-gateway")]
pub use host::direct_psk_exchange;
pub use host::{
    CarrierBytes, ChannelHandle, ChannelInbound, DEFAULT_OFFLINE_WINDOW, DIRECTORY_BYTES,
    DatagramCarrier, DirectoryStatus, Host, HostConfig, HostPolicy, ManagedRole, MeetingRefusal,
    Options, SavedDirectory, Snapshot,
};
pub use invite::{DEFAULT_INVITE_TTL, Invitation, InviteSpec, Pairing, claim_invite};
pub use network::NetworkIo;
#[cfg(feature = "tun")]
pub use platform::TunPacketDevice;
pub use platform::{LocalIpProvider, PacketDevice, RouteTableIpProvider};
#[cfg(feature = "psk-gateway")]
pub use platform::{LocalServiceEndpoint, ServiceTransport, in_process_service_channel};
pub use profiles::{
    Group, KeyProtection, KeyStore, MAX_NETWORKS, PROFILE_BYTES, Profiles, RESIDENT_BYTES,
    STORE_BYTES, check_key_store, lock_profiles,
};
pub use waiting::{block_on, serve_while_waiting};

pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Entropy)?;
    Ok(bytes)
}
