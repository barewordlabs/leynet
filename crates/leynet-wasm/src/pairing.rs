//! One-time 8-digit SPAKE2 pairing state machines (`LNJ1`) and `/v1/meet`
//! switch (`LNR1`) rendezvous framing, plus `lyn1/<endpoint>/<8digits>` and
//! `leynet://pair/<hex>` formatting/parsing.

use leynet_core::identity::{Id, format_contact_card, validate_public_key};
use leynet_core::join::{CODE, Confirmation, Exchange, HELLO, PROOF, Role};
use leynet_core::rendezvous::{
    JOIN_MAGIC, KIND_RENDEZVOUS, REGISTRATION_LEN, ROLE_JOINER, ROLE_OFFERER, ROLE_RESERVE,
    Registration, SelectorParity, SelectorPolicy, join_room, reserve_room, validate_endpoint,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{AbiErrorCode, WasmError, WasmResult};
use crate::identity::{decode_app_domain_hex, decode_public_key_hex};

/// Maximum accepted pair-code or `leynet://pair/` deep link input length.
pub const MAX_PAIR_INPUT_LEN: usize = 4096;
/// Maximum total pairing attempts permitted per issued offer code (spec §6).
pub const MAX_OFFER_ATTEMPTS: u8 = 3;

const PAIR_CODE_PREFIX: &str = "lyn1/";
const DEEP_LINK_PREFIX: &str = "leynet://pair/";

/// Parsed and validated pairing invitation (contains secret digits; zeroized on drop).
#[derive(Serialize)]
pub struct ParsedPairCode {
    /// Canonical `lyn1/<endpoint>/<8digits>` string.
    #[serde(serialize_with = "crate::serde_zeroizing::serialize")]
    pub pair_code: Zeroizing<String>,
    /// Canonical `leynet://pair/<lowercase-hex>` deep link.
    #[serde(serialize_with = "crate::serde_zeroizing::serialize")]
    pub deep_link: Zeroizing<String>,
    /// Validated meeting-point endpoint (`host` or private/loopback `ip:port`).
    pub endpoint: String,
    /// Exact 8 ASCII decimal digits (`2` public selector + `6` secret).
    #[serde(serialize_with = "crate::serde_zeroizing::serialize")]
    pub digits: Zeroizing<String>,
}

/// Format and validate an explicit `(endpoint, digits)` pair into both
/// `lyn1/<endpoint>/<8digits>` and `leynet://pair/<hex>`.
pub fn format_pair_code(endpoint: &str, digits: &str) -> WasmResult<ParsedPairCode> {
    let ep = endpoint.trim();
    let code = digits.trim();
    validate_endpoint(ep)?;
    validate_digits(code)?;
    let pair_code = Zeroizing::new(format!("{PAIR_CODE_PREFIX}{ep}/{code}"));
    let deep_link = Zeroizing::new(format!(
        "{DEEP_LINK_PREFIX}{}",
        hex::encode(pair_code.as_bytes())
    ));
    Ok(ParsedPairCode {
        pair_code,
        deep_link,
        endpoint: ep.to_owned(),
        digits: Zeroizing::new(code.to_owned()),
    })
}

/// Parse either a `lyn1/<endpoint>/<8digits>` code or a `leynet://pair/<hex>`
/// deep link, enforcing bounds before decoding.
pub fn parse_pair_code(input: &str) -> WasmResult<ParsedPairCode> {
    if input.len() > MAX_PAIR_INPUT_LEN {
        return Err(WasmError::new(
            AbiErrorCode::WrongCode,
            "wrong_code",
            "pairing code input exceeds maximum length",
        ));
    }
    let trimmed = input.trim();
    let raw = if let Some(hex_part) = trimmed.strip_prefix(DEEP_LINK_PREFIX) {
        if hex_part.is_empty() || !hex_part.len().is_multiple_of(2) {
            return Err(WasmError::new(
                AbiErrorCode::WrongCode,
                "wrong_code",
                "invalid pairing deep link encoding",
            ));
        }
        let decoded = Zeroizing::new(hex::decode(hex_part).map_err(|_| {
            WasmError::new(
                AbiErrorCode::WrongCode,
                "wrong_code",
                "invalid pairing deep link hex",
            )
        })?);
        Zeroizing::new(String::from_utf8(decoded.to_vec()).map_err(|_| {
            WasmError::new(
                AbiErrorCode::WrongCode,
                "wrong_code",
                "invalid pairing deep link UTF-8",
            )
        })?)
    } else {
        Zeroizing::new(trimmed.to_owned())
    };

    let (endpoint, digits) = raw
        .strip_prefix(PAIR_CODE_PREFIX)
        .and_then(|rest| rest.split_once('/'))
        .ok_or_else(|| {
            WasmError::new(
                AbiErrorCode::WrongCode,
                "wrong_code",
                "expected lyn1/<endpoint>/<8digits> or leynet://pair/<hex>",
            )
        })?;
    format_pair_code(endpoint, digits)
}

fn validate_digits(digits: &str) -> WasmResult<[u8; CODE]> {
    let bytes: [u8; CODE] = digits.as_bytes().try_into().map_err(|_| {
        WasmError::new(
            AbiErrorCode::WrongCode,
            "wrong_code",
            "pairing code must be exactly 8 ASCII digits",
        )
    })?;
    if !bytes.iter().all(u8::is_ascii_digit) {
        return Err(WasmError::new(
            AbiErrorCode::WrongCode,
            "wrong_code",
            "pairing code must contain only ASCII digits",
        ));
    }
    Ok(bytes)
}

fn random_byte() -> WasmResult<u8> {
    let mut buf = [0u8; 1];
    getrandom::fill(&mut buf).map_err(|_| leynet_core::Error::Entropy)?;
    Ok(buf[0])
}

/// Generate a fresh uniformly random 8-digit pairing code satisfying `policy`.
pub fn generate_pairing_code(policy: SelectorPolicy) -> WasmResult<Zeroizing<[u8; CODE]>> {
    let mut valid_selectors = Vec::with_capacity(100);
    for a in b'0'..=b'9' {
        for b in b'0'..=b'9' {
            if policy.matches(a, b) {
                valid_selectors.push([a, b]);
            }
        }
    }
    if valid_selectors.is_empty() {
        return Err(WasmError::from(leynet_core::Error::Configuration));
    }

    let mut code = Zeroizing::new([0u8; CODE]);
    let count = valid_selectors.len() as u16;
    let bound = (256u16 / count) * count;
    let chosen = loop {
        let n = u16::from(random_byte()?);
        if n < bound {
            break valid_selectors[usize::from(n % count)];
        }
    };
    code[0] = chosen[0];
    code[1] = chosen[1];

    // Six uniformly random secret digits via rejection sampling.
    for digit in &mut code[2..] {
        loop {
            let n = random_byte()?;
            if n < 250 {
                *digit = b'0' + (n % 10);
                break;
            }
        }
    }
    Ok(code)
}

/// Selector parity string accepted in JSON configuration.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParityArg {
    #[default]
    Any,
    Odd,
    Even,
}

impl From<ParityArg> for SelectorParity {
    fn from(value: ParityArg) -> Self {
        match value {
            ParityArg::Any => Self::Any,
            ParityArg::Odd => Self::Odd,
            ParityArg::Even => Self::Even,
        }
    }
}

/// JSON configuration for creating a [`WasmOfferer`].
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OffererConfig {
    /// Local 32-byte X25519 static public key as 64 hex chars.
    pub local_public_key_hex: String,
    /// Optional 8-byte `app_domain` as 16 hex chars (defaults to `[0; 8]`).
    #[serde(default)]
    pub app_domain_hex: Option<String>,
    /// Opaque application pairing purpose byte (`0..=255`, default `0`).
    #[serde(default)]
    pub purpose: u8,
    /// Optional minimum first selector digit (`"0"`..=`"9"`).
    #[serde(default)]
    pub min_tens: Option<String>,
    /// Optional maximum first selector digit (`"0"`..=`"9"`).
    #[serde(default)]
    pub max_tens: Option<String>,
    /// Optional parity constraint on the second selector digit.
    #[serde(default)]
    pub parity: ParityArg,
    /// Optional explicit 8-digit code (primarily for deterministic tests).
    #[serde(default)]
    pub code: Option<String>,
}

/// JSON configuration for creating a [`WasmJoiner`].
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinerConfig {
    /// Local 32-byte X25519 static public key as 64 hex chars.
    pub local_public_key_hex: String,
    /// Optional 8-byte `app_domain` as 16 hex chars (defaults to `[0; 8]`).
    #[serde(default)]
    pub app_domain_hex: Option<String>,
    /// Opaque application pairing purpose byte (`0..=255`, default `0`).
    #[serde(default)]
    pub purpose: u8,
    /// Exact 8-digit pairing code.
    pub code: String,
}

/// Result returned after one step of [`WasmOfferer`] or [`WasmJoiner`].
#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PairingStep {
    /// Switch reserved a 2-digit public slot; `code` reflects the assigned 8 digits.
    Reserved {
        /// Updated 8-digit code (with switch-assigned first two digits).
        #[serde(serialize_with = "crate::serde_zeroizing::serialize")]
        code: Zeroizing<String>,
    },
    /// Switch acknowledged fixed `ROLE_OFFERER` or `ROLE_JOINER` registration.
    Registered,
    /// Switch matched both legs (Offerer now waits for `b"LNJ1"`).
    Matched,
    /// Caller must send `outbound_hex` as a binary WebSocket message on `/v1/meet`.
    Send {
        /// Hex-encoded binary message to send immediately.
        outbound_hex: String,
        /// `true` when this step also reflects switch match notification `[2]`.
        matched: bool,
    },
    /// Offerer verified joiner's SPAKE2 proof; call `confirm()` after approving/persisting
    /// to obtain the final 32-byte `offerer_proof`.
    Verified {
        /// Verified remote peer contact card (`lyn1-<64hex>`).
        peer_card: String,
        /// Verified remote peer 8-byte ID (16 hex chars).
        peer_id: String,
        /// Verified remote peer 32-byte public key (64 hex chars).
        peer_public_key_hex: String,
        /// 16-byte derived session secret (32 hex chars, zeroized on drop).
        #[serde(serialize_with = "crate::serde_zeroizing::serialize")]
        app_secret_hex: Zeroizing<String>,
    },
    /// Joiner verified offerer's final confirmation proof; pairing succeeded.
    Complete {
        /// Verified remote peer contact card (`lyn1-<64hex>`).
        peer_card: String,
        /// Verified remote peer 8-byte ID (16 hex chars).
        peer_id: String,
        /// Verified remote peer 32-byte public key (64 hex chars).
        peer_public_key_hex: String,
        /// 16-byte derived session secret (32 hex chars, zeroized on drop).
        #[serde(serialize_with = "crate::serde_zeroizing::serialize")]
        app_secret_hex: Zeroizing<String>,
    },
}

enum OffererState {
    Reserving,
    WaitingMatch,
    AwaitingMagic,
    AwaitingJoinerResponse(Box<Exchange>),
    AwaitingConfirm {
        proof: Zeroizing<[u8; PROOF]>,
        refusal: [u8; PROOF],
    },
    Confirmed,
    Failed,
}

/// Sans-I/O SPAKE2 + `LNR1` pairing state machine for the Offerer role.
pub struct WasmOfferer {
    app_domain: [u8; 8],
    purpose: u8,
    policy: SelectorPolicy,
    local_public_key: [u8; 32],
    code: Zeroizing<[u8; CODE]>,
    attempts: u8,
    state: OffererState,
}

fn parse_single_digit(opt: Option<&str>, default: u8) -> WasmResult<u8> {
    match opt {
        None => Ok(default),
        Some(s) => {
            let bytes = s.as_bytes();
            if bytes.len() == 1 && bytes[0].is_ascii_digit() {
                Ok(bytes[0])
            } else {
                Err(WasmError::invalid_arg(
                    "selector digit bound must be a single ASCII digit '0'..'9'",
                ))
            }
        }
    }
}

impl WasmOfferer {
    /// Construct a new offerer from JSON configuration.
    pub fn from_config(cfg: OffererConfig) -> WasmResult<Self> {
        let local_public_key = decode_public_key_hex(&cfg.local_public_key_hex)?;
        let app_domain = match cfg.app_domain_hex.as_deref() {
            Some(h) => decode_app_domain_hex(h)?,
            None => [0u8; 8],
        };
        let min_tens = parse_single_digit(cfg.min_tens.as_deref(), b'0')?;
        let max_tens = parse_single_digit(cfg.max_tens.as_deref(), b'9')?;
        let policy = SelectorPolicy::new(min_tens, max_tens, cfg.parity.into())?;
        let code = match cfg.code.as_deref() {
            Some(c) => {
                let parsed = Zeroizing::new(validate_digits(c)?);
                if !policy.matches(parsed[0], parsed[1]) {
                    return Err(WasmError::from(leynet_core::Error::Configuration));
                }
                parsed
            }
            None => generate_pairing_code(policy)?,
        };
        Ok(Self {
            app_domain,
            purpose: cfg.purpose,
            policy,
            local_public_key,
            code,
            attempts: 1,
            state: OffererState::Reserving,
        })
    }

    /// Construct a new offerer directly from Rust types.
    pub fn new(
        local_public_key: [u8; 32],
        app_domain: [u8; 8],
        purpose: u8,
        policy: SelectorPolicy,
    ) -> WasmResult<Self> {
        validate_public_key(&local_public_key)?;
        let code = generate_pairing_code(policy)?;
        Ok(Self {
            app_domain,
            purpose,
            policy,
            local_public_key,
            code,
            attempts: 1,
            state: OffererState::Reserving,
        })
    }

    /// Current 8-digit pairing code (updates its first 2 digits after switch reservation).
    pub fn code_string(&self) -> WasmResult<Zeroizing<String>> {
        let s = String::from_utf8(self.code.to_vec())
            .map_err(|_| WasmError::from(leynet_core::Error::State))?;
        Ok(Zeroizing::new(s))
    }

    /// Build the 48-byte `LNR1` `ROLE_RESERVE` registration frame.
    pub fn reserve_registration_frame(&self) -> WasmResult<[u8; REGISTRATION_LEN]> {
        let room = reserve_room(&self.code, self.policy)?;
        let reg = Registration {
            kind: KIND_RENDEZVOUS,
            role: ROLE_RESERVE,
            purpose: self.purpose,
            app_domain: self.app_domain,
            room,
        };
        Ok(reg.encode()?)
    }

    /// Build the 48-byte `LNR1` `ROLE_OFFERER` fixed-slot registration frame.
    pub fn fixed_registration_frame(&self) -> WasmResult<[u8; REGISTRATION_LEN]> {
        let room = join_room(&self.code)?;
        let reg = Registration {
            kind: KIND_RENDEZVOUS,
            role: ROLE_OFFERER,
            purpose: self.purpose,
            app_domain: self.app_domain,
            room,
        };
        Ok(reg.encode()?)
    }

    /// Reset to `WaitingMatch` for a retry attempt using the same code (up to
    /// [`MAX_OFFER_ATTEMPTS`] attempts total) and return a fresh `ROLE_OFFERER`
    /// registration frame.
    pub fn reset_for_retry(&mut self) -> WasmResult<[u8; REGISTRATION_LEN]> {
        if matches!(self.state, OffererState::Confirmed) {
            return Err(WasmError::from(leynet_core::Error::State));
        }
        if self.attempts >= MAX_OFFER_ATTEMPTS {
            self.state = OffererState::Failed;
            return Err(WasmError::from(leynet_core::Error::CodeExpired));
        }
        self.attempts = self.attempts.saturating_add(1);
        self.state = OffererState::WaitingMatch;
        self.fixed_registration_frame()
    }

    /// Feed one binary message received from the `/v1/meet` switch WebSocket.
    pub fn step(&mut self, msg: &[u8]) -> WasmResult<PairingStep> {
        let prev = std::mem::replace(&mut self.state, OffererState::Failed);
        match prev {
            OffererState::Reserving => {
                if msg == [0, 0, 0] {
                    return Err(WasmError::capacity("meeting point selector pool is full"));
                }
                if msg == [1] {
                    // Caller registered with ROLE_OFFERER directly instead of ROLE_RESERVE.
                    self.state = OffererState::WaitingMatch;
                    return Ok(PairingStep::Registered);
                }
                if msg.len() == 3 && msg[0] == 1 && self.policy.matches(msg[1], msg[2]) {
                    self.code[0] = msg[1];
                    self.code[1] = msg[2];
                    self.state = OffererState::WaitingMatch;
                    return Ok(PairingStep::Reserved {
                        code: self.code_string()?,
                    });
                }
                Err(WasmError::from(leynet_core::Error::Packet))
            }
            OffererState::WaitingMatch => {
                if msg == [1] {
                    self.state = OffererState::WaitingMatch;
                    return Ok(PairingStep::Registered);
                }
                if msg == [2] {
                    self.state = OffererState::AwaitingMagic;
                    return Ok(PairingStep::Matched);
                }
                Err(WasmError::from(leynet_core::Error::Packet))
            }
            OffererState::AwaitingMagic => {
                if msg != JOIN_MAGIC {
                    return Err(WasmError::from(leynet_core::Error::Packet));
                }
                let (exchange, hello) = Exchange::start(
                    Role::Offerer,
                    &self.code,
                    &self.local_public_key,
                    self.purpose,
                )?;
                self.state = OffererState::AwaitingJoinerResponse(Box::new(exchange));
                Ok(PairingStep::Send {
                    outbound_hex: hex::encode(hello),
                    matched: false,
                })
            }
            OffererState::AwaitingJoinerResponse(exchange) => {
                if msg.len() != HELLO + PROOF {
                    return Err(WasmError::from(leynet_core::Error::Packet));
                }
                let hello: &[u8; HELLO] = msg[..HELLO]
                    .try_into()
                    .map_err(|_| WasmError::from(leynet_core::Error::Packet))?;
                let joiner_proof: &[u8; PROOF] = msg[HELLO..]
                    .try_into()
                    .map_err(|_| WasmError::from(leynet_core::Error::Packet))?;
                let (confirmation, offerer_proof) = exchange.finish(hello)?;
                let refusal = confirmation.refusal();
                // Verify joiner's proof FIRST before releasing offerer's proof (spec §6).
                let (peer_pk, app_secret) = confirmation.verify(joiner_proof)?;
                validate_public_key(&peer_pk)?;
                self.state = OffererState::AwaitingConfirm {
                    proof: Zeroizing::new(offerer_proof),
                    refusal,
                };
                Ok(PairingStep::Verified {
                    peer_card: format_contact_card(&peer_pk),
                    peer_id: Id::of_public_key(&peer_pk).text(),
                    peer_public_key_hex: hex::encode(peer_pk),
                    app_secret_hex: Zeroizing::new(hex::encode(app_secret.as_slice())),
                })
            }
            waiting @ OffererState::AwaitingConfirm { .. } => {
                // Keep state intact so caller can still confirm.
                self.state = waiting;
                Err(WasmError::from(leynet_core::Error::State))
            }
            OffererState::Confirmed | OffererState::Failed => {
                Err(WasmError::from(leynet_core::Error::State))
            }
        }
    }

    /// Release the final 32-byte `offerer_proof` to send to the joiner after the
    /// application has approved/persisted the verified peer.
    pub fn confirm(&mut self) -> WasmResult<[u8; PROOF]> {
        let prev = std::mem::replace(&mut self.state, OffererState::Failed);
        match prev {
            OffererState::AwaitingConfirm { proof, .. } => {
                self.state = OffererState::Confirmed;
                Ok(*proof)
            }
            other => {
                self.state = other;
                Err(WasmError::from(leynet_core::Error::State))
            }
        }
    }

    /// The 32 bytes for a verified joiner that the application does not want. It
    /// would take its code for a wrong one otherwise.
    pub fn refuse(&mut self) -> WasmResult<[u8; PROOF]> {
        let OffererState::AwaitingConfirm { refusal, .. } = &self.state else {
            return Err(WasmError::from(leynet_core::Error::State));
        };
        let refusal = *refusal;
        self.state = OffererState::Failed;
        Ok(refusal)
    }
}

enum JoinerState {
    WaitingRegistered,
    WaitingMatch,
    AwaitingOffererHello,
    AwaitingOffererProof(Box<Confirmation>),
    Complete,
    Failed,
}

/// Sans-I/O SPAKE2 + `LNR1` pairing state machine for the Joiner role.
pub struct WasmJoiner {
    app_domain: [u8; 8],
    purpose: u8,
    local_public_key: [u8; 32],
    code: Zeroizing<[u8; CODE]>,
    state: JoinerState,
}

impl WasmJoiner {
    /// Construct a new joiner from JSON configuration.
    pub fn from_config(cfg: JoinerConfig) -> WasmResult<Self> {
        let local_public_key = decode_public_key_hex(&cfg.local_public_key_hex)?;
        let app_domain = match cfg.app_domain_hex.as_deref() {
            Some(h) => decode_app_domain_hex(h)?,
            None => [0u8; 8],
        };
        let code = Zeroizing::new(validate_digits(&cfg.code)?);
        Ok(Self {
            app_domain,
            purpose: cfg.purpose,
            local_public_key,
            code,
            state: JoinerState::WaitingRegistered,
        })
    }

    /// Construct a new joiner directly from Rust types.
    pub fn new(
        local_public_key: [u8; 32],
        app_domain: [u8; 8],
        purpose: u8,
        code: [u8; CODE],
    ) -> WasmResult<Self> {
        validate_public_key(&local_public_key)?;
        if !code.iter().all(u8::is_ascii_digit) {
            return Err(WasmError::from(leynet_core::Error::WrongCode));
        }
        Ok(Self {
            app_domain,
            purpose,
            local_public_key,
            code: Zeroizing::new(code),
            state: JoinerState::WaitingRegistered,
        })
    }

    /// Build the 48-byte `LNR1` `ROLE_JOINER` registration frame.
    pub fn registration_frame(&self) -> WasmResult<[u8; REGISTRATION_LEN]> {
        let room = join_room(&self.code)?;
        let reg = Registration {
            kind: KIND_RENDEZVOUS,
            role: ROLE_JOINER,
            purpose: self.purpose,
            app_domain: self.app_domain,
            room,
        };
        Ok(reg.encode()?)
    }

    /// Feed one binary message received from the `/v1/meet` switch WebSocket.
    pub fn step(&mut self, msg: &[u8]) -> WasmResult<PairingStep> {
        let prev = std::mem::replace(&mut self.state, JoinerState::Failed);
        match prev {
            JoinerState::WaitingRegistered => {
                if msg == [1] {
                    self.state = JoinerState::WaitingMatch;
                    return Ok(PairingStep::Registered);
                }
                if msg == [2] {
                    self.state = JoinerState::AwaitingOffererHello;
                    return Ok(PairingStep::Send {
                        outbound_hex: hex::encode(JOIN_MAGIC),
                        matched: true,
                    });
                }
                Err(WasmError::from(leynet_core::Error::Packet))
            }
            JoinerState::WaitingMatch => {
                if msg == [2] {
                    self.state = JoinerState::AwaitingOffererHello;
                    return Ok(PairingStep::Send {
                        outbound_hex: hex::encode(JOIN_MAGIC),
                        matched: true,
                    });
                }
                Err(WasmError::from(leynet_core::Error::Packet))
            }
            JoinerState::AwaitingOffererHello => {
                if msg.len() != HELLO {
                    return Err(WasmError::from(leynet_core::Error::Packet));
                }
                let offerer_hello: &[u8; HELLO] = msg
                    .try_into()
                    .map_err(|_| WasmError::from(leynet_core::Error::Packet))?;
                let (exchange, joiner_hello) = Exchange::start(
                    Role::Joiner,
                    &self.code,
                    &self.local_public_key,
                    self.purpose,
                )?;
                let (confirmation, joiner_proof) = exchange.finish(offerer_hello)?;
                let mut out = Vec::with_capacity(HELLO + PROOF);
                out.extend_from_slice(&joiner_hello);
                out.extend_from_slice(&joiner_proof);
                self.state = JoinerState::AwaitingOffererProof(Box::new(confirmation));
                Ok(PairingStep::Send {
                    outbound_hex: hex::encode(out),
                    matched: false,
                })
            }
            JoinerState::AwaitingOffererProof(confirmation) => {
                if msg.len() != PROOF {
                    return Err(WasmError::from(leynet_core::Error::WrongCode));
                }
                let proof: &[u8; PROOF] = msg
                    .try_into()
                    .map_err(|_| WasmError::from(leynet_core::Error::WrongCode))?;
                let (peer_pk, app_secret) = confirmation.verify(proof).map_err(|e| {
                    WasmError::from(match e {
                        leynet_core::Error::Declined => e,
                        _ => leynet_core::Error::WrongCode,
                    })
                })?;
                validate_public_key(&peer_pk)?;
                self.state = JoinerState::Complete;
                Ok(PairingStep::Complete {
                    peer_card: format_contact_card(&peer_pk),
                    peer_id: Id::of_public_key(&peer_pk).text(),
                    peer_public_key_hex: hex::encode(peer_pk),
                    app_secret_hex: Zeroizing::new(hex::encode(app_secret.as_slice())),
                })
            }
            JoinerState::Complete | JoinerState::Failed => {
                Err(WasmError::from(leynet_core::Error::State))
            }
        }
    }
}
