//! Platform-neutral sans-I/O LeyNet v1 protocol core.
//!
//! No discovery service, implicit peers, public bootstrap list, async runtime,
//! TLS stack, or operating-system virtual interface dependency lives in this
//! crate.
//!
//! # Quickstart
//!
//! ```rust
//! use leynet_core::config::{AddressPlan, MeshConfig, PortPlan, app_domain_from_namespace};
//! use leynet_core::identity::Identity;
//! use leynet_core::mesh::{Access, Contact, Mesh};
//!
//! let alice = Identity::generate().unwrap();
//! let bob = Identity::generate().unwrap();
//!
//! let cfg = MeshConfig {
//!     address_plan: AddressPlan::default(),
//!     port_plan: PortPlan::default(),
//!     app_domain: app_domain_from_namespace("example.org/demo/v1"),
//!     relay: false,
//!     local_discovery: false,
//!     offline_window: std::time::Duration::ZERO,
//! };
//!
//! let contact = Contact {
//!     name: "Bob".into(),
//!     card: bob.contact(),
//!     endpoint: None,
//!     access: Access::Full,
//!     via: None,
//!     meet: None,
//!     automatic: false,
//! };
//!
//! let mesh = Mesh::new(alice, vec![contact], cfg).unwrap();
//! assert!(mesh.id().ipv4(&AddressPlan::default()).octets()[0] == 10);
//! ```

#[cfg(feature = "channel")]
pub mod channel;
pub mod compat;
pub mod config;
pub mod identity;
pub mod join;
pub mod mesh;
#[cfg(feature = "psk-rpc")]
pub mod psk_rpc;
pub mod rendezvous;
#[cfg(feature = "simulation")]
pub mod simulation;
pub mod stream_carrier;
pub mod stun;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Delivery is uncertain. Check peer state before retrying.")]
    DeliveryUncertain,
    #[error("Operation expired before submission.")]
    Expired,
    #[error("Operation cancelled.")]
    Cancelled,
    #[error("Replaced by a newer update.")]
    Superseded,
    #[error("The code is unavailable. Verify the digits and meeting point.")]
    CodeUnavailable,
    #[error("The invitation expired. Issue a new code.")]
    CodeExpired,
    #[error("The code did not match.")]
    WrongCode,
    #[error("Could not reach or validate the meeting point.")]
    Meeting,
    #[error("Invalid network configuration or peer address.")]
    Configuration,
    #[error("Could not obtain secure random entropy.")]
    Entropy,
    #[error("Peer authentication failed.")]
    Authentication,
    #[error("The network packet or frame is invalid or exceeds bounds.")]
    Packet,
    #[error("The peer is unavailable or timed out.")]
    Unavailable,
    #[error("The remote service did not complete the secure handshake.")]
    ServiceHandshake,
    #[error("The remote service did not confirm the request.")]
    ServiceReply,
    #[error("This peer has no available service gateway.")]
    ServiceUnavailable,
    #[error("No permitted online destination for this packet.")]
    NoRoute,
    #[error("Peer or buffer capacity limit reached.")]
    Capacity,
    #[error("The requested network operation is not permitted.")]
    Denied,
    #[error("Network or session state changed; refresh before continuing.")]
    State,
    #[error("The virtual interface could not be started or accessed.")]
    Interface,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

impl From<snow::Error> for Error {
    fn from(_: snow::Error) -> Self {
        Self::Authentication
    }
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Entropy)?;
    Ok(bytes)
}
