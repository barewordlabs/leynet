//! Identity generation, secret loading, profile derivation, and contact card
//! validation helpers for `leynet-wasm`.

use leynet_core::config::app_domain_from_namespace;
use leynet_core::identity::{Identity, card_id, format_contact_card, parse_contact_card};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::error::{AbiErrorCode, WasmError, WasmResult};

/// Maximum accepted contact card text length before trimming/validation.
pub const MAX_CARD_LEN: usize = 128;
/// Maximum accepted application namespace length.
pub const MAX_NAMESPACE_LEN: usize = 512;

/// Exported identity details including the 32-byte secret encoded as hex.
///
/// Secret fields are cleared on drop.
#[derive(Serialize)]
pub struct GeneratedIdentityJson {
    /// 64-character lowercase hex encoding of the 32-byte X25519 secret key.
    #[serde(serialize_with = "crate::serde_zeroizing::serialize")]
    pub secret_hex: Zeroizing<String>,
    /// 64-character lowercase hex encoding of the 32-byte X25519 public key.
    pub public_key_hex: String,
    /// `lyn1-<64hex>` public contact card.
    pub card: String,
    /// 16-character lowercase hex peer identifier (`SHA-256(pk)[0..8]`).
    pub id: String,
}

/// Public-only identity view (no private key material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PublicIdentityJson {
    /// 64-character lowercase hex encoding of the 32-byte X25519 public key.
    pub public_key_hex: String,
    /// `lyn1-<64hex>` public contact card.
    pub card: String,
    /// 16-character lowercase hex peer identifier (`SHA-256(pk)[0..8]`).
    pub id: String,
}

/// Generate a fresh X25519 peer identity via `getrandom`.
pub fn generate_identity() -> WasmResult<GeneratedIdentityJson> {
    let identity = Identity::generate()?;
    let secret = identity.storage_key();
    let public = identity.public_key();
    Ok(GeneratedIdentityJson {
        secret_hex: Zeroizing::new(hex::encode(secret.as_slice())),
        public_key_hex: hex::encode(public),
        card: identity.contact(),
        id: identity.id.text(),
    })
}

/// Derive public identity metadata from a raw 32-byte X25519 secret.
pub fn identity_from_secret_bytes(secret_bytes: &[u8]) -> WasmResult<PublicIdentityJson> {
    if secret_bytes.len() != 32 {
        return Err(WasmError::invalid_arg("secret must be exactly 32 bytes"));
    }
    let mut raw = Zeroizing::new([0u8; 32]);
    raw.copy_from_slice(secret_bytes);
    let identity = Identity::from_secret(*raw)?;
    let public = identity.public_key();
    Ok(PublicIdentityJson {
        public_key_hex: hex::encode(public),
        card: identity.contact(),
        id: identity.id.text(),
    })
}

/// Derive an independent profile identity from a 32-byte root secret and a
/// 16-byte salt using `HKDF-SHA256` (`leynet/v1/profile`).
pub fn derive_profile_identity(
    root_bytes: &[u8],
    salt_bytes: &[u8],
) -> WasmResult<GeneratedIdentityJson> {
    if root_bytes.len() != 32 {
        return Err(WasmError::invalid_arg(
            "root secret must be exactly 32 bytes",
        ));
    }
    if salt_bytes.len() != 16 {
        return Err(WasmError::invalid_arg(
            "profile salt must be exactly 16 bytes",
        ));
    }
    let mut root = Zeroizing::new([0u8; 32]);
    root.copy_from_slice(root_bytes);
    let mut salt = [0u8; 16];
    salt.copy_from_slice(salt_bytes);
    let identity = Identity::derive_profile(&root, &salt)?;
    let secret = identity.storage_key();
    let public = identity.public_key();
    Ok(GeneratedIdentityJson {
        secret_hex: Zeroizing::new(hex::encode(secret.as_slice())),
        public_key_hex: hex::encode(public),
        card: identity.contact(),
        id: identity.id.text(),
    })
}

/// Validate a `lyn1-<64hex>` contact card and return its canonical form,
/// 8-byte peer ID hex, and 32-byte public key hex.
///
/// Leading and trailing ASCII whitespace is trimmed; punctuation or invalid
/// characters are rejected fail-closed.
pub fn validate_contact_card(input: &str) -> WasmResult<PublicIdentityJson> {
    if input.len() > MAX_CARD_LEN {
        return Err(WasmError::new(
            AbiErrorCode::Configuration,
            "configuration",
            "contact card exceeds maximum length",
        ));
    }
    let trimmed = input.trim();
    let public = parse_contact_card(trimmed)?;
    let id = card_id(trimmed).ok_or_else(|| {
        WasmError::new(
            AbiErrorCode::Configuration,
            "configuration",
            "invalid contact card",
        )
    })?;
    Ok(PublicIdentityJson {
        public_key_hex: hex::encode(public),
        card: format_contact_card(&public),
        id: id.text(),
    })
}

/// Derive an 8-byte `app_domain` tag from a non-empty namespace string.
pub fn derive_app_domain(namespace: &str) -> WasmResult<[u8; 8]> {
    if namespace.is_empty() || namespace.len() > MAX_NAMESPACE_LEN {
        return Err(WasmError::invalid_arg(
            "app namespace must be between 1 and 512 bytes",
        ));
    }
    Ok(app_domain_from_namespace(namespace))
}

/// Decode a 64-character hex string into a zeroized 32-byte secret array.
pub(crate) fn decode_secret_hex(hex_str: &str) -> WasmResult<Zeroizing<[u8; 32]>> {
    if hex_str.len() != 64 {
        return Err(WasmError::invalid_arg(
            "secret_hex must be exactly 64 hex characters",
        ));
    }
    let mut raw = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(hex_str, raw.as_mut())
        .map_err(|_| WasmError::invalid_arg("secret_hex must be valid hex"))?;
    Ok(raw)
}

/// Decode a 64-character hex string into a 32-byte public key.
pub(crate) fn decode_public_key_hex(hex_str: &str) -> WasmResult<[u8; 32]> {
    if hex_str.len() != 64 {
        return Err(WasmError::invalid_arg(
            "public_key_hex must be exactly 64 hex characters",
        ));
    }
    let mut raw = [0u8; 32];
    hex::decode_to_slice(hex_str, &mut raw)
        .map_err(|_| WasmError::invalid_arg("public_key_hex must be valid hex"))?;
    leynet_core::identity::validate_public_key(&raw)?;
    Ok(raw)
}

/// Decode a 16-character hex string into an 8-byte `app_domain`.
pub(crate) fn decode_app_domain_hex(hex_str: &str) -> WasmResult<[u8; 8]> {
    if hex_str.len() != 16 {
        return Err(WasmError::invalid_arg(
            "app_domain_hex must be exactly 16 hex characters",
        ));
    }
    let mut raw = [0u8; 8];
    hex::decode_to_slice(hex_str, &mut raw)
        .map_err(|_| WasmError::invalid_arg("app_domain_hex must be valid hex"))?;
    Ok(raw)
}
