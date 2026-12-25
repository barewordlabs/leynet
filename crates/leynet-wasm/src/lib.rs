//! WebAssembly bindings for LeyNet's sans-I/O protocol core.
//!
//! Exports a compact, bounded linear-memory C-ABI for browsers, Node.js, Deno,
//! Bun, and Cloudflare Workers without requiring `wasm-bindgen` or WASI:
//!
//! - **Identity & Contact Cards:** X25519 key generation, profile derivation,
//!   and strict `lyn1-<64hex>` contact card validation.
//! - **One-Time Code Pairing (`LNJ1` + `LNR1`):** Full 4-step SPAKE2 + Noise
//!   offerer and joiner state machines, plus `lyn1/<endpoint>/<8digits>` and
//!   `leynet://pair/<hex>` deep-link formatting and parsing.
//! - **Authenticated Noise KK Mesh (`LNM1`) + Bilateral Relay (`LNR1`):**
//!   Peer roster management, state export/import, bilateral `/v1/meet` data
//!   room registration frames, and transport-agnostic datagram pump compatible
//!   with both `/v1/meet` WebSocket relays and direct WebRTC `RTCDataChannel`s.
//! - **Reliable Ordered Channels (`LNC1`):** Open `AppScope` authorization,
//!   CUBIC congestion control, SACK retransmissions, and `path_revision` reset
//!   fencing.
//! - **Named Channels (`LNE1`):** Messages, streams, files, services and updates
//!   (`LND1`) with every native LeyNet application, on the state machine that
//!   those use as well.

pub mod abi;
pub mod clock;
pub mod error;
pub mod identity;
pub mod mesh;
pub mod named;
pub mod pairing;

pub(crate) mod serde_zeroizing {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(
        value: &Zeroizing<String>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(value.as_str())
    }

    pub mod option {
        use super::*;

        pub fn serialize<S: Serializer>(
            value: &Option<Zeroizing<String>>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match value {
                Some(s) => serializer.serialize_some(s.as_str()),
                None => serializer.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<Zeroizing<String>>, D::Error> {
            Option::<String>::deserialize(deserializer).map(|opt| opt.map(Zeroizing::new))
        }
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm_random {
    #[link(wasm_import_module = "env")]
    unsafe extern "C" {
        fn leynet_random(ptr: *mut u8, len: usize) -> i32;
    }

    /// Custom `getrandom` backend wired to the host-provided `env.leynet_random`
    /// CSPRNG import (`crypto.getRandomValues` in browsers and Node.js).
    ///
    /// # Safety
    ///
    /// Called by `getrandom` with a valid writable pointer `dest` of at least
    /// `len` bytes.
    #[unsafe(no_mangle)]
    pub unsafe extern "Rust" fn __getrandom_v03_custom(
        dest: *mut u8,
        len: usize,
    ) -> Result<(), getrandom::Error> {
        if len == 0 {
            return Ok(());
        }
        if dest.is_null() {
            return Err(getrandom::Error::UNEXPECTED);
        }
        // SAFETY: `getrandom` guarantees `dest` points to `len` writable bytes.
        let status = unsafe { leynet_random(dest, len) };
        if status == 0 {
            Ok(())
        } else {
            Err(getrandom::Error::UNEXPECTED)
        }
    }
}

#[cfg(test)]
mod tests;
