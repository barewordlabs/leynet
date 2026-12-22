//! Embeddable, platform-neutral LeyNet v1 peer runtime, local profile store,
//! short-code SPAKE2 rendezvous, and `/v1/meet` WebSocket switch.
//!
//! # Quickstart
//!
//! ```rust
//! use leynet_host::config::{AddressPlan, PortPlan, app_domain_from_namespace};
//! use leynet_host::identity::Identity;
//! use leynet_host::{Host, HostConfig, Options};
//!
//! let cfg = HostConfig {
//!     address_plan: AddressPlan::default(),
//!     port_plan: PortPlan::default(),
//!     app_domain: app_domain_from_namespace("example.org/demo/v1"),
//!     ..Default::default()
//! };
//!
//! // This demo is ephemeral. Store the key securely and reload it for a persistent peer.
//! let key = Identity::generate()?.storage_key();
//! let mut host = Host::with_config(*key, vec![], cfg)?;
//! let snap = host.snapshot()?;
//! assert!(snap.card.starts_with("lyn1-"));
//! assert!(!snap.running);
//!
//! host.start(Options { port: 0, ..Options::default() })?;
//! assert!(host.snapshot()?.running);
//! host.stop();
//! # Ok::<(), leynet_host::Error>(())
//! ```

pub mod fence;
pub mod host;
pub mod invite;
pub mod meeting;
mod network;
pub use network::NetworkIo;
pub mod platform;
pub mod profiles;

pub use fence::{Fence, LeaseStart};
#[cfg(feature = "psk-gateway")]
pub use host::direct_psk_exchange;
pub use host::{
    CarrierBytes, ChannelHandle, ChannelInbound, Host, HostConfig, HostPolicy, ManagedRole,
    Options, Snapshot,
};
pub use invite::{DEFAULT_INVITE_TTL, Invitation, InviteSpec, Pairing, claim_invite};
#[cfg(feature = "psk-gateway")]
pub use leynet_core::psk_rpc;
pub use leynet_core::{
    Error, Result, channel, config, identity, join, mesh, rendezvous, stream_carrier, stun,
};
#[cfg(feature = "tun")]
pub use platform::TunPacketDevice;
pub use platform::{LocalIpProvider, PacketDevice, RouteTableIpProvider};
#[cfg(feature = "psk-gateway")]
pub use platform::{LocalServiceEndpoint, ServiceTransport, in_process_service_channel};
pub use profiles::{Group, Profiles, STORE_BYTES, lock_profiles};

pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Entropy)?;
    Ok(bytes)
}
