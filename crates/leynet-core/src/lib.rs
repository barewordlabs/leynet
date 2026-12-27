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
pub mod clock;
pub mod compat;
pub mod config;
pub mod identity;
pub use clock::Instant;
pub mod join;
pub mod mesh;
pub mod pass;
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
    #[error("The code was right, but nobody approved this device in time.")]
    Declined,
    #[error("Could not reach or validate the meeting point.")]
    Meeting,
    #[error("The meeting point only connects devices if one of them has a pass.")]
    PassMissing,
    #[error("The meeting point does not accept this device's pass.")]
    PassRefused,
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

impl Error {
    /// Stable snake_case machine identifier for logging, metrics, and UI mapping.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::DeliveryUncertain => "delivery_uncertain",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
            Self::Superseded => "superseded",
            Self::CodeUnavailable => "code_unavailable",
            Self::CodeExpired => "code_expired",
            Self::WrongCode => "wrong_code",
            Self::Declined => "declined",
            Self::Meeting => "meeting",
            Self::PassMissing => "pass_missing",
            Self::PassRefused => "pass_refused",
            Self::Configuration => "configuration",
            Self::Entropy => "entropy",
            Self::Authentication => "authentication",
            Self::Packet => "packet",
            Self::Unavailable => "unavailable",
            Self::ServiceHandshake => "service_handshake",
            Self::ServiceReply => "service_reply",
            Self::ServiceUnavailable => "service_unavailable",
            Self::NoRoute => "no_route",
            Self::Capacity => "capacity",
            Self::Denied => "denied",
            Self::State => "state",
            Self::Interface => "interface",
            Self::Io(_) => "io",
        }
    }

    /// Whether retrying the same operation after a short delay or reconnect can
    /// succeed without violating mutation safety. Never true for
    /// [`Error::DeliveryUncertain`].
    pub const fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::Expired
                | Self::Meeting
                | Self::Unavailable
                | Self::ServiceUnavailable
                | Self::NoRoute
                | Self::Capacity
                | Self::State
        )
    }

    /// True when the remote peer may have already applied a submitted mutation.
    /// Callers must verify an application receipt or reconcile before retrying.
    pub const fn needs_reconciliation(&self) -> bool {
        matches!(self, Self::DeliveryUncertain)
    }

    /// Actionable, redacted guidance suitable for developer logs or UI notices.
    pub const fn hint(&self) -> &'static str {
        match self {
            Self::DeliveryUncertain => {
                "Check peer state or an application receipt before retrying."
            }
            Self::Expired => "The deadline elapsed before admission; retry with a fresh deadline.",
            Self::Cancelled => "Operation was cancelled by the caller or peer.",
            Self::Superseded => "A newer update or epoch replaced this operation; inspect state.",
            Self::CodeUnavailable => {
                "Confirm the meeting point and ask the owner for a fresh code."
            }
            Self::CodeExpired => "Ask the owner to issue a new one-time code.",
            Self::WrongCode => "Check all eight digits and retry with the exact code.",
            Self::Declined => "Ask for a new code, and for an approval as soon as you use it.",
            Self::Meeting => {
                "Verify network connectivity, TLS trust roots, and the meeting point address."
            }
            Self::PassMissing => {
                "Give one of the devices a pass from the operator of the meeting point."
            }
            Self::PassRefused => {
                "The pass is over, was withdrawn, belongs to another meeting point, or is in use too often. Ask the operator."
            }
            Self::Configuration => {
                "Inspect addresses, namespace, limits, and options for invalid values."
            }
            Self::Entropy => "The operating system random number generator failed.",
            Self::Authentication => "Verify pinned peer cards and static key integrity.",
            Self::Packet => "Peer sent a malformed, oversized, or protocol-incompatible frame.",
            Self::Unavailable => "The peer is offline or timed out; wait for it to reconnect.",
            Self::ServiceHandshake => {
                "The remote service rejected or interrupted the PSK handshake."
            }
            Self::ServiceReply => "The remote service reply failed authentication or framing.",
            Self::ServiceUnavailable => "Ensure the target peer is serving this service name.",
            Self::NoRoute => "Wait for the peer to come online or check directory membership.",
            Self::Capacity => "Back off, close idle channels, or increase the deployment profile.",
            Self::Denied => {
                "Check peer access permissions, policy callbacks, and key protection level."
            }
            Self::State => "Refresh the network snapshot or reopen handles after a reset.",
            Self::Interface => "Verify virtual interface permissions and driver availability.",
            Self::Io(_) => "Inspect local filesystem or socket permissions and availability.",
        }
    }
}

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

#[cfg(test)]
mod error_tests {
    use super::Error;

    #[test]
    fn error_helpers_classify_uncertainty_and_retryability() {
        assert!(Error::DeliveryUncertain.needs_reconciliation());
        assert!(!Error::DeliveryUncertain.is_retryable());
        assert_eq!(Error::DeliveryUncertain.code(), "delivery_uncertain");
        assert!(Error::Unavailable.is_retryable());
        assert!(!Error::Denied.is_retryable());
        assert!(!Error::Configuration.is_retryable());
        assert!(!Error::CodeExpired.hint().is_empty());
        assert_eq!(Error::CodeExpired.code(), "code_expired");
    }
}
