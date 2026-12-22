//! Version selection for encrypted mesh sessions and authenticated application channels.
//! Never insert an offer into an existing v1 packet or infer consent from a timeout.
use crate::{Error, Result};

/// Stable bit positions in an offer, independent of Cargo feature selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Protocol {
    Mesh = 0,
    Channel = 1,
    Join = 2,
    Rendezvous = 3,
    Carrier = 4,
    Rpc = 5,
}

impl Protocol {
    pub const ALL: [Self; 6] = [
        Self::Mesh,
        Self::Channel,
        Self::Join,
        Self::Rendezvous,
        Self::Carrier,
        Self::Rpc,
    ];

    pub const fn magic(self) -> &'static [u8; 4] {
        match self {
            Self::Mesh => b"LNM1",
            Self::Channel => b"LNC1",
            Self::Join => b"LNJ1",
            Self::Rendezvous => b"LNR1",
            Self::Carrier => b"LNF1",
            Self::Rpc => b"LNS1",
        }
    }

    pub const fn compiled(self) -> bool {
        match self {
            Self::Channel => cfg!(feature = "channel"),
            Self::Rpc => cfg!(feature = "psk-rpc"),
            _ => true,
        }
    }
}

/// One bit per supported revision (low bit = v1). A zero mask omits a family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Offer {
    versions: [u16; 6],
    required: u8,
}

impl Offer {
    pub(crate) fn peer() -> Self {
        let mut versions = [0; 6];
        versions[Protocol::Mesh as usize] = 15;
        versions[Protocol::Channel as usize] = if Protocol::Channel.compiled() { 15 } else { 0 };
        Self {
            versions,
            required: 1,
        }
    }

    /// Advertise only families the embedding application is prepared to use.
    pub fn with(mut self, family: Protocol, required: bool) -> Result<Self> {
        if !family.compiled() {
            return Err(Error::Configuration);
        }
        self.versions[family as usize] = 1;
        self.required &= !(1 << family as u8);
        if required {
            self.required |= 1 << family as u8;
        }
        Ok(self)
    }

    /// Encode a descriptor for a dedicated authenticated record. Mesh sends
    /// it under tag 12. Never append it to a fixed-size v1 payload.
    pub fn encode(self) -> [u8; 17] {
        let mut bytes = [0; 17];
        bytes[..4].copy_from_slice(b"LNV1");
        bytes[4] = self.required;
        for (out, mask) in bytes[5..].chunks_exact_mut(2).zip(self.versions) {
            out.copy_from_slice(&mask.to_be_bytes());
        }
        bytes
    }

    /// Intersect an authenticated offer with local policy. Never select a revision
    /// the local codec does not implement, even for a future peer.
    pub fn negotiate(self, remote: &[u8]) -> Result<Selection> {
        if remote.len() != 17 || !remote.starts_with(b"LNV1") || remote[4] & !0x3f != 0 {
            return Err(Error::Packet);
        }
        let mut selected = Selection([0; 6]);
        for (i, bytes) in remote[5..].chunks_exact(2).enumerate() {
            let shared = self.versions[i] & u16::from_be_bytes([bytes[0], bytes[1]]);
            if shared == 0 && (self.required | remote[4]) & (1 << i) != 0 {
                return Err(Error::Unavailable);
            }
            selected.0[i] = (u16::BITS - shared.leading_zeros()) as u8;
        }
        Ok(selected)
    }
}

/// The selected revision per family. Absence means the family cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Selection([u8; 6]);
impl Selection {
    pub fn version(&self, family: Protocol) -> Option<u8> {
        let n = self.0[family as usize];
        (n != 0).then_some(n)
    }
}

#[cfg(test)]
mod tests {
    use super::{Offer, Protocol::*};
    use crate::Result;

    #[cfg(feature = "channel")]
    #[test]
    fn channel_revision_four_requires_a_shared_offer() -> Result<()> {
        let current = Offer::peer();
        let mut v3 = current;
        v3.versions[Channel as usize] = 7;
        v3.versions[Mesh as usize] = 7;
        assert_eq!(v3.negotiate(&current.encode())?.version(Mesh), Some(3));
        assert_eq!(current.negotiate(&v3.encode())?.version(Mesh), Some(3));
        assert_eq!(current.negotiate(&current.encode())?.version(Mesh), Some(4));
        assert_eq!(v3.negotiate(&current.encode())?.version(Channel), Some(3));
        let mut v2 = current;
        v2.versions[Mesh as usize] = 3;
        assert_eq!(v2.negotiate(&current.encode())?.version(Mesh), Some(2));
        assert_eq!(current.negotiate(&v2.encode())?.version(Mesh), Some(2));
        v2.versions[Channel as usize] = 3;
        assert_eq!(v2.negotiate(&current.encode())?.version(Channel), Some(2));
        let old = Offer::default().with(Mesh, true)?.with(Channel, false)?;
        assert_eq!(current.negotiate(&old.encode())?.version(Mesh), Some(1));
        assert_eq!(old.negotiate(&current.encode())?.version(Mesh), Some(1));
        assert_eq!(current.negotiate(&old.encode())?.version(Channel), Some(1));
        assert_eq!(old.negotiate(&current.encode())?.version(Channel), Some(1));
        assert_eq!(
            current.negotiate(&current.encode())?.version(Channel),
            Some(4)
        );
        Ok(())
    }

    #[test]
    fn optional_future_and_required_versions_are_distinct() -> Result<()> {
        let local = Offer::default().with(Mesh, true)?.with(Carrier, false)?;
        let mut peer = local.encode();
        assert_eq!(
            &peer,
            b"LNV1\x01\x00\x01\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00"
        );
        peer[6] = 3;
        peer[14] = 2;
        let selection = local.negotiate(&peer)?;
        assert_eq!(selection.version(Mesh), Some(1));
        assert_eq!(selection.version(Carrier), None);
        peer[4] |= 1 << 4;
        assert!(local.negotiate(&peer).is_err());
        peer[4] = 0;
        peer[6] = 2;
        assert!(local.negotiate(&peer).is_err());
        peer[6] = 1;
        peer[4] = 128;
        assert!(local.negotiate(&peer).is_err());
        assert!(local.negotiate(&peer[..16]).is_err());
        Ok(())
    }
}
