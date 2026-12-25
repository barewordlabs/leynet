//! Configurable addressing, port plans, and application domain namespaces.
//!
//! Every consuming application may supply its own validated RFC 1918 `/16`,
//! RFC 4193 ULA `/64`, locally administered unicast MAC prefix, excluded IPv4
//! ranges, UDP/WebSocket ports, and 8-byte `app_domain` namespace so distinct
//! applications using LeyNet coexist cleanly on the same host and relay.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::identity::Id;
use crate::{Error, Result};

/// Default UDP port for direct LeyNet peer traffic and LAN discovery.
pub const DEFAULT_MESH_UDP_PORT: u16 = 48772;
/// Default TCP/WebSocket port for local `/v1/meet` listeners.
pub const DEFAULT_SWITCH_WS_PORT: u16 = 48774;

/// Default RFC 1918 `/16` prefix (`10.244.0.0/16`).
pub const DEFAULT_IPV4_PREFIX: [u8; 2] = [10, 244];
/// Default RFC 4193 ULA `/64` prefix (`fd4c:4559:0001::/64`, ASCII `"LEY"`).
pub const DEFAULT_IPV6_PREFIX: [u8; 8] = [0xfd, 0x4c, 0x45, 0x59, 0x00, 0x01, 0x00, 0x00];
/// Default locally administered unicast MAC prefix (`02:4c:...`).
pub const DEFAULT_MAC_PREFIX: [u8; 2] = [0x02, 0x4c];

/// Validated IPv4 CIDR block used to exclude app-reserved local subnets or
/// loopback tunnel addresses from direct UDP / LAN candidate selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct Ipv4Cidr {
    pub network: Ipv4Addr,
    pub prefix_len: u8,
}

impl Ipv4Cidr {
    pub fn new(network: Ipv4Addr, prefix_len: u8) -> Result<Self> {
        if prefix_len > 32 {
            return Err(Error::Configuration);
        }
        let mask = Self::mask_bits(prefix_len);
        let canonical = Ipv4Addr::from(u32::from(network) & mask);
        Ok(Self {
            network: canonical,
            prefix_len,
        })
    }

    pub const fn host(ip: Ipv4Addr) -> Self {
        Self {
            network: ip,
            prefix_len: 32,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.prefix_len > 32 {
            return Err(Error::Configuration);
        }
        Ok(())
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        if self.prefix_len > 32 {
            return false;
        }
        let mask = Self::mask_bits(self.prefix_len);
        (u32::from(ip) & mask) == (u32::from(self.network) & mask)
    }

    const fn mask_bits(prefix_len: u8) -> u32 {
        if prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - prefix_len)
        }
    }
}

/// Validated virtual L2/L3 addressing configuration for a LeyNet mesh.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct AddressPlan {
    /// RFC 1918 `/16` prefix (`10.X.0.0/16`, `172.(16..=31).0.0/16`, or `192.168.0.0/16`).
    pub ipv4_prefix: [u8; 2],
    /// RFC 4193 ULA `/64` prefix (`fc00::/7`; `0xfd` locally assigned recommended).
    pub ipv6_prefix: [u8; 8],
    /// Locally administered unicast MAC prefix (`mac_prefix[0] & 0x03 == 0x02`).
    pub mac_prefix: [u8; 2],
    /// Additional IPv4 ranges excluded from direct/LAN UDP candidates.
    #[cfg_attr(feature = "serde", serde(default))]
    pub excluded_ipv4: Vec<Ipv4Cidr>,
}

impl Default for AddressPlan {
    fn default() -> Self {
        Self {
            ipv4_prefix: DEFAULT_IPV4_PREFIX,
            ipv6_prefix: DEFAULT_IPV6_PREFIX,
            mac_prefix: DEFAULT_MAC_PREFIX,
            excluded_ipv4: Vec::new(),
        }
    }
}

impl AddressPlan {
    /// Validate that IPv4, IPv6, MAC prefixes, and exclusions obey LeyNet v1 rules.
    pub fn validate(&self) -> Result<()> {
        let ipv4_private = matches!(self.ipv4_prefix, [10, _] | [172, 16..=31] | [192, 168]);
        if !ipv4_private {
            return Err(Error::Configuration);
        }
        // RFC 4193 ULA (`fc00::/7`).
        if self.ipv6_prefix[0] & 0xfe != 0xfc {
            return Err(Error::Configuration);
        }
        // IEEE 802 locally administered (bit 1 = 1), unicast (bit 0 = 0).
        if self.mac_prefix[0] & 0x03 != 0x02 {
            return Err(Error::Configuration);
        }
        for cidr in &self.excluded_ipv4 {
            cidr.validate()?;
        }
        Ok(())
    }

    pub fn ipv4_of(&self, id: Id) -> Ipv4Addr {
        let b = id.as_bytes();
        Ipv4Addr::new(
            self.ipv4_prefix[0],
            self.ipv4_prefix[1],
            b[0],
            1 + b[1] % 254,
        )
    }

    pub fn ipv4_broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::new(self.ipv4_prefix[0], self.ipv4_prefix[1], 255, 255)
    }

    pub fn ipv6_of(&self, id: Id) -> Ipv6Addr {
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&self.ipv6_prefix);
        bytes[8..].copy_from_slice(id.as_bytes());
        Ipv6Addr::from(bytes)
    }

    /// Reverse a unicast virtual IPv6 address under this plan back to its peer [`Id`].
    pub fn ipv6_peer_id(&self, addr: &[u8; 16]) -> Option<Id> {
        if addr[..8] != self.ipv6_prefix {
            return None;
        }
        let id_bytes: [u8; 8] = addr[8..16].try_into().ok()?;
        Some(Id::from_bytes(id_bytes))
    }

    pub fn mac_of(&self, id: Id) -> [u8; 6] {
        let b = id.as_bytes();
        [
            self.mac_prefix[0],
            self.mac_prefix[1],
            b[0],
            b[1],
            b[2],
            b[3],
        ]
    }

    pub fn hardware_of(&self, id: Id) -> String {
        let [a, b, c, d, e, f] = self.mac_of(id);
        format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
    }

    /// Returns `true` if `ip` falls inside this plan's virtual `/16` or any
    /// caller-supplied excluded CIDR.
    pub fn is_excluded_ipv4(&self, ip: Ipv4Addr) -> bool {
        let octets = ip.octets();
        if octets[..2] == self.ipv4_prefix {
            return true;
        }
        self.excluded_ipv4.iter().any(|cidr| cidr.contains(ip))
    }
}

/// Configurable transport ports for direct mesh traffic and local switches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct PortPlan {
    pub mesh_udp: u16,
    pub switch_ws: u16,
}

impl Default for PortPlan {
    fn default() -> Self {
        Self {
            mesh_udp: DEFAULT_MESH_UDP_PORT,
            switch_ws: DEFAULT_SWITCH_WS_PORT,
        }
    }
}

impl PortPlan {
    pub fn validate(&self) -> Result<()> {
        if self.mesh_udp == 0 || self.switch_ws == 0 {
            return Err(Error::Configuration);
        }
        Ok(())
    }

    /// Internal non-routable loopback marker representing an authenticated
    /// `/v1/meet` WebSocket switch transport (`LNR1` Data mode), never dialed
    /// directly over UDP.
    pub fn switch_marker(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.switch_ws))
    }
}

/// Derive a stable 8-byte `app_domain` namespace tag from an application
/// identifier (e.g. `"example.com/my-app/v1"`).
pub fn app_domain_from_namespace(namespace: &str) -> [u8; 8] {
    let digest = Sha256::digest(namespace.as_bytes());
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

/// Full sans-I/O mesh configuration passed to [`crate::mesh::Mesh::new`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct MeshConfig {
    pub address_plan: AddressPlan,
    pub port_plan: PortPlan,
    pub app_domain: [u8; 8],
    pub relay: bool,
    pub local_discovery: bool,
    /// How long members may keep using the last published directory after they
    /// lose a managed owner. The owner publishes this value to its members.
    /// Zero requires a live owner. Longer windows keep members connected
    /// through an outage, and delay a removal for members that cannot reach
    /// the owner by at most the same time.
    #[cfg_attr(feature = "serde", serde(default))]
    pub offline_window: std::time::Duration,
}

/// Longest directory lifetime an owner can publish without renewal.
pub const MAX_OFFLINE_WINDOW: std::time::Duration = std::time::Duration::from_secs(30 * 86_400);

impl MeshConfig {
    pub fn validate(&self) -> Result<()> {
        self.address_plan.validate()?;
        self.port_plan.validate()?;
        if self.offline_window > MAX_OFFLINE_WINDOW {
            return Err(Error::Configuration);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_plan_validates_private_prefixes_and_exclusions() {
        let default_plan = AddressPlan::default();
        assert!(default_plan.validate().is_ok());

        // Non-RFC1918 IPv4 prefixes are rejected.
        for bad_v4 in [[8, 8], [172, 15], [172, 32], [192, 169], [100, 64]] {
            let plan = AddressPlan {
                ipv4_prefix: bad_v4,
                ..Default::default()
            };
            assert!(plan.validate().is_err(), "expected reject for {bad_v4:?}");
        }

        // Non-ULA IPv6 prefix rejected.
        let bad_v6 = AddressPlan {
            ipv6_prefix: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0],
            ..Default::default()
        };
        assert!(bad_v6.validate().is_err());

        // Globally unique or multicast MAC prefix rejected.
        for bad_mac in [[0x00, 0x4c], [0x01, 0x4c], [0x03, 0x4c]] {
            let plan = AddressPlan {
                mac_prefix: bad_mac,
                ..Default::default()
            };
            assert!(plan.validate().is_err(), "expected reject for {bad_mac:?}");
        }

        // Custom plan + exclusions work deterministically.
        let custom = AddressPlan {
            ipv4_prefix: [172, 27],
            ipv6_prefix: [0xfd, 0x11, 0x22, 0x33, 0, 1, 0, 0],
            mac_prefix: [0x02, 0x99],
            excluded_ipv4: vec![Ipv4Cidr::host(Ipv4Addr::new(10, 7, 0, 1))],
        };
        assert!(custom.validate().is_ok());
        assert!(custom.is_excluded_ipv4(Ipv4Addr::new(172, 27, 4, 5)));
        assert!(custom.is_excluded_ipv4(Ipv4Addr::new(10, 7, 0, 1)));
        assert!(!custom.is_excluded_ipv4(Ipv4Addr::new(10, 7, 0, 2)));
        assert!(!custom.is_excluded_ipv4(Ipv4Addr::new(192, 168, 1, 10)));

        let id = Id::from_bytes([0x10, 0xfe, 0xaa, 0xbb, 1, 2, 3, 4]);
        assert_eq!(custom.ipv4_of(id), Ipv4Addr::new(172, 27, 0x10, 1));
        assert_eq!(custom.mac_of(id), [0x02, 0x99, 0x10, 0xfe, 0xaa, 0xbb]);
        assert_eq!(custom.hardware_of(id), "02:99:10:fe:aa:bb");
    }

    #[test]
    fn port_plan_rejects_zero_ports() {
        assert!(PortPlan::default().validate().is_ok());
        assert!(
            PortPlan {
                mesh_udp: 0,
                switch_ws: 48774
            }
            .validate()
            .is_err()
        );
        assert!(
            PortPlan {
                mesh_udp: 48772,
                switch_ws: 0
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn app_domain_derivation_is_deterministic_and_distinct() {
        let a = app_domain_from_namespace("app-a.example/v1");
        let b = app_domain_from_namespace("app-b.example/v1");
        assert_eq!(a, app_domain_from_namespace("app-a.example/v1"));
        assert_ne!(a, b);
        assert_ne!(a, [0u8; 8]);
    }
}
