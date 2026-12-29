//! Cryptographic peer identity, `lyn1-...` contact cards, and multi-profile
//! HKDF derivation.

use std::net::{Ipv4Addr, Ipv6Addr};

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::config::AddressPlan;
use crate::{Error, Result, random};

/// Wire prefix for LeyNet v1 public contact cards (`lyn1-<64 lowercase hex>`).
pub const CARD_PREFIX: &str = "lyn1-";
/// HKDF info label for deriving per-profile X25519 secrets from a device root.
pub const PROFILE_HKDF_INFO: &[u8] = b"leynet/v1/profile";
/// HKDF salt for deriving bilateral `/v1/meet` data-channel rooms.
pub const MEETING_CHANNEL_SALT: &[u8] = b"leynet/v1/meeting-channel";
/// HKDF salt for the key that authenticates `LNM1` handshake frames.
pub const HELLO_SALT: &[u8] = b"leynet/v1/hello";

/// 8-byte peer selector derived from `SHA-256(public_key)[0..8]`.
///
/// Selects an already pinned 32-byte key; never sufficient for trust by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Id([u8; 8]);

impl Id {
    pub const fn from_bytes(bytes: [u8; 8]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }

    pub fn of_public_key(public_key: &[u8; 32]) -> Self {
        let mut id = [0u8; 8];
        id.copy_from_slice(&Sha256::digest(public_key)[..8]);
        Self(id)
    }

    pub fn parse(value: &str) -> Result<Self> {
        let mut id = [0u8; 8];
        hex::decode_to_slice(value, &mut id).map_err(|_| Error::Configuration)?;
        Ok(Self(id))
    }

    pub fn text(self) -> String {
        hex::encode(self.0)
    }

    pub fn ipv4(self, plan: &AddressPlan) -> Ipv4Addr {
        plan.ipv4_of(self)
    }

    pub fn ipv6(self, plan: &AddressPlan) -> Ipv6Addr {
        plan.ipv6_of(self)
    }

    pub fn mac(self, plan: &AddressPlan) -> [u8; 6] {
        plan.mac_of(self)
    }

    pub fn hardware(self, plan: &AddressPlan) -> String {
        plan.hardware_of(self)
    }
}

/// Static X25519 peer identity. Private key material is zeroized on drop.
pub struct Identity {
    secret: Zeroizing<[u8; 32]>,
    public: [u8; 32],
    pub id: Id,
}

impl Identity {
    pub fn generate() -> Result<Self> {
        Self::from_secret(random()?)
    }

    pub fn from_secret(secret: [u8; 32]) -> Result<Self> {
        if secret == [0; 32] {
            return Err(Error::Configuration);
        }
        let public = PublicKey::from(&StaticSecret::from(secret)).to_bytes();
        Ok(Self {
            secret: Zeroizing::new(secret),
            id: Id::of_public_key(&public),
            public,
        })
    }

    /// Derive an independent 32-byte profile secret from a root device key and
    /// 16-byte random salt (`HKDF-SHA256`, info `leynet/v1/profile`).
    pub fn derive_profile(root: &[u8; 32], salt: &[u8; 16]) -> Result<Self> {
        if *root == [0; 32] {
            return Err(Error::Configuration);
        }
        let mut key = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(Some(salt), root)
            .expand(PROFILE_HKDF_INFO, key.as_mut())
            .map_err(|_| Error::Configuration)?;
        Self::from_secret(*key)
    }

    pub const fn public_key(&self) -> [u8; 32] {
        self.public
    }

    pub fn contact(&self) -> String {
        format_contact_card(&self.public)
    }

    pub fn storage_key(&self) -> Zeroizing<[u8; 32]> {
        self.secret.clone()
    }

    pub(crate) fn secret_bytes(&self) -> &[u8; 32] {
        &self.secret
    }

    /// Derive the 32-byte bilateral `/v1/meet` data-channel room ID for `card`
    /// scoped to `app_domain`.
    pub fn channel_room(&self, card: &str, app_domain: [u8; 8]) -> Result<[u8; 32]> {
        let pk = parse_contact_card(card)?;
        let shared = StaticSecret::from(*self.secret).diffie_hellman(&PublicKey::from(pk));
        if !shared.was_contributory() {
            return Err(Error::Authentication);
        }
        room(self.public, pk, app_domain, shared.as_bytes())
    }
}

mod handle;
pub use handle::{KeyHandle, StaticKey};

fn room(
    public: [u8; 32],
    pk: [u8; 32],
    app_domain: [u8; 8],
    shared: &[u8; 32],
) -> Result<[u8; 32]> {
    let mut label = [0u8; 32];
    let (a, b) = if public < pk {
        (public, pk)
    } else {
        (pk, public)
    };
    Hkdf::<Sha256>::new(Some(MEETING_CHANNEL_SALT), shared)
        .expand_multi_info(&[&app_domain, &a, &b], &mut label)
        .map_err(|_| Error::State)?;
    Ok(label)
}

/// Format a raw 32-byte X25519 public key as a `lyn1-<64hex>` contact card.
pub fn format_contact_card(public_key: &[u8; 32]) -> String {
    format!("{CARD_PREFIX}{}", hex::encode(public_key))
}

/// Parse a `lyn1-<64hex>` contact card into its canonical 32-byte X25519 public
/// key, rejecting uppercase hex, noncanonical keys (`>= 2^255 - 19`), and
/// low-order Curve25519 points (`specs/leynet-v1.md` §2.1–2.2).
pub fn parse_contact_card(card: &str) -> Result<[u8; 32]> {
    let hex_part = card.strip_prefix(CARD_PREFIX).ok_or(Error::Configuration)?;
    if hex_part.len() != 64
        || !hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(Error::Configuration);
    }
    let mut key = [0u8; 32];
    hex::decode_to_slice(hex_part, &mut key).map_err(|_| Error::Configuration)?;
    validate_public_key(&key)?;
    Ok(key)
}

/// Compute the 8-byte peer [`Id`] from a `lyn1-<64hex>` contact card.
pub fn card_id(card: &str) -> Option<Id> {
    parse_contact_card(card).ok().map(|k| Id::of_public_key(&k))
}

/// All five canonical (`< 2^255 - 19`) Curve25519 low-order u-coordinates
/// (orders 1, 2, 4, and 8 on the curve and its quadratic twist).
const CANONICAL_LOW_ORDER_KEYS: [[u8; 32]; 5] = [
    // u = 0
    [0u8; 32],
    // u = 1
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    // u = 325606250916557431795983626356110631294008115727848805560023387167927233504
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    // u = 39382357235489614581723060781553021112529911719440698176882885853963445705823
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    // u = p - 1 = 2^255 - 20
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

/// Reject noncanonical X25519 field encodings (`>= 2^255 - 19`) and all
/// low-order Curve25519 points (`specs/leynet-v1.md` §2.1).
pub fn validate_public_key(key: &[u8; 32]) -> Result<()> {
    let mut modulus = [0xffu8; 32];
    modulus[31] = 0x7f;
    modulus[0] = 0xed;
    if key.iter().rev().cmp(modulus.iter().rev()).is_ge() {
        return Err(Error::Configuration);
    }
    let mut is_low_order = 0u8;
    for bad in &CANONICAL_LOW_ORDER_KEYS {
        let mut diff = 0u8;
        for (a, b) in key.iter().zip(bad.iter()) {
            diff |= a ^ b;
        }
        is_low_order |= u8::from(diff == 0);
    }
    if is_low_order != 0 {
        return Err(Error::Configuration);
    }
    Ok(())
}

/// Verify both canonicality and contributory X25519 Diffie-Hellman output
/// against `local_secret` before allocating session state.
pub(crate) fn validate_contributory_peer_key(
    local_secret: &[u8; 32],
    remote_key: &[u8; 32],
) -> Result<()> {
    validate_public_key(remote_key)?;
    if !StaticSecret::from(*local_secret)
        .diffie_hellman(&PublicKey::from(*remote_key))
        .was_contributory()
    {
        return Err(Error::Configuration);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contact_cards_reject_noncanonical_low_order_and_wrong_prefix() {
        let a = Identity::from_secret([11; 32]).unwrap();
        let b = Identity::from_secret([22; 32]).unwrap();
        assert!(a.contact().starts_with("lyn1-"));
        assert_eq!(card_id(&a.contact()), Some(a.id));
        assert!(parse_contact_card(&format!("bad1-{}", hex::encode(a.public_key()))).is_err());

        // Noncanonical >= 2^255 - 19 and all low-order Curve25519 points.
        let mut modulus = [0xffu8; 32];
        modulus[31] = 0x7f;
        modulus[0] = 0xed;
        assert!(parse_contact_card(&format_contact_card(&modulus)).is_err());
        for low in &CANONICAL_LOW_ORDER_KEYS {
            assert!(validate_public_key(low).is_err(), "accepted low-order key");
            assert!(parse_contact_card(&format_contact_card(low)).is_err());
            assert!(
                !StaticSecret::from([11u8; 32])
                    .diffie_hellman(&PublicKey::from(*low))
                    .was_contributory()
            );
        }
        // High-bit / noncanonical low-order variants (u + p, high bit set).
        for mut noncanon in CANONICAL_LOW_ORDER_KEYS {
            noncanon[31] |= 0x80;
            assert!(validate_public_key(&noncanon).is_err());
        }
        // Uppercase hex must be rejected per specs/leynet-v1.md §2.2.
        let upper = format!("lyn1-{}", hex::encode(a.public_key()).to_ascii_uppercase());
        assert!(parse_contact_card(&upper).is_err());

        // Bilateral meeting-channel rooms match symmetrically and separate domains.
        let d1 = [1u8; 8];
        let d2 = [2u8; 8];
        assert_eq!(
            a.channel_room(&b.contact(), d1).unwrap(),
            b.channel_room(&a.contact(), d1).unwrap()
        );
        assert_ne!(
            a.channel_room(&b.contact(), d1).unwrap(),
            a.channel_room(&b.contact(), d2).unwrap()
        );
    }

    #[test]
    fn profile_derivation_separates_identities_by_salt() {
        let root = [42u8; 32];
        let p0 = Identity::from_secret(root).unwrap();
        let p1 = Identity::derive_profile(&root, &[1; 16]).unwrap();
        let p2 = Identity::derive_profile(&root, &[2; 16]).unwrap();
        assert_ne!(p0.id, p1.id);
        assert_ne!(p1.id, p2.id);
        assert_eq!(
            p1.contact(),
            Identity::derive_profile(&root, &[1; 16]).unwrap().contact()
        );
    }
}
