//! Authenticated Noise KK mesh (`LNM1`), bilateral `/v1/meet` data-channel
//! registration (`LNR1`), and reliable ordered `LNC1` channel session driver
//! for WebAssembly hosts (browsers, Node.js, Deno, Bun, Cloudflare Workers).
//! The channels of the native application API are in [`crate::named`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

use leynet_core::Instant;
use leynet_core::channel::{
    AppScope, ChannelFrameRef, ChannelProfile, ChannelResetInfo, ChannelSession, ChannelStepEvent,
    FrameKind, MAX_WINDOW, routed,
};
use leynet_core::config::{AddressPlan, MeshConfig, PortPlan, app_domain_from_namespace};
use leynet_core::identity::{Id, Identity, parse_contact_card};
use leynet_core::mesh::{
    Access, Contact, DATAGRAM, Datagram, DirectoryState, Mesh, ReceivedAction, Status,
    packet_addressed_to, packet_destination,
};
use leynet_core::rendezvous::{KIND_DATA, ROLE_JOINER, ROLE_OFFERER, Registration};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::clock::instant_from_ms;
use crate::error::{AbiErrorCode, WasmError, WasmResult};
use crate::identity::{decode_app_domain_hex, decode_secret_hex};
use crate::named::NamedChannels;

/// Maximum contacts held by a single `WasmMesh` instance.
pub const MAX_WASM_CONTACTS: usize = 1024;
/// Maximum simultaneous channels held by a single `WasmMesh` instance.
pub const MAX_WASM_CHANNELS: usize = 128;
/// Maximum queued outbound encrypted `LNM1` datagrams before backpressure rejects.
pub const MAX_OUTBOUND_DATAGRAMS: usize = 2048;
/// Maximum queued completed inbound `LNC1` messages before backpressure rejects.
pub const MAX_INBOUND_MESSAGES: usize = MAX_WINDOW as usize;
/// Maximum permitted single `LNC1` channel message size in `WasmMesh` (1 MiB).
pub const MAX_CHANNEL_MESSAGE_BYTES: usize = 1024 * 1024;
/// Default `LNC1` maximum message size (256 KiB).
pub const DEFAULT_MAX_MESSAGE_BYTES: usize = 256 * 1024;
/// Default `LNC1` initial receive credit window (frames).
pub const DEFAULT_INITIAL_CREDIT: u16 = 64;
/// Default `LNC1` outbound fragment queue capacity.
pub const DEFAULT_MAX_OUTBOUND_QUEUE: usize = 512;
/// Default `LNC1` retransmit interval in milliseconds.
pub const DEFAULT_RETRANSMIT_INTERVAL_MS: u64 = 250;
/// Default `LNC1` maximum retransmits before stall.
pub const DEFAULT_MAX_RETRANSMITS: u8 = 12;

const STATE_FORMAT_VERSION: u32 = 1;

/// Serializable channel profile overrides.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelProfileConfig {
    /// Maximum reassembled message size in bytes (`1..=1_048_576`).
    #[serde(default = "default_max_message_bytes")]
    pub max_message_bytes: usize,
    /// Receiver-advertised credit window in frames (`1..=1024`).
    #[serde(default = "default_initial_credit")]
    pub initial_credit: u16,
    /// Maximum queued unsent fragments (`1..=4096`).
    #[serde(default = "default_max_outbound_queue")]
    pub max_outbound_queue: usize,
    /// Initial retransmit interval in milliseconds (`50..=30_000`).
    #[serde(default = "default_retransmit_interval_ms")]
    pub retransmit_interval_ms: u64,
    /// Maximum retransmit attempts (`1..=64`).
    #[serde(default = "default_max_retransmits")]
    pub max_retransmits: u8,
}

const fn default_max_message_bytes() -> usize {
    DEFAULT_MAX_MESSAGE_BYTES
}

const fn default_initial_credit() -> u16 {
    DEFAULT_INITIAL_CREDIT
}

const fn default_max_outbound_queue() -> usize {
    DEFAULT_MAX_OUTBOUND_QUEUE
}

const fn default_retransmit_interval_ms() -> u64 {
    DEFAULT_RETRANSMIT_INTERVAL_MS
}

const fn default_max_retransmits() -> u8 {
    DEFAULT_MAX_RETRANSMITS
}

impl Default for ChannelProfileConfig {
    fn default() -> Self {
        Self {
            max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES,
            initial_credit: DEFAULT_INITIAL_CREDIT,
            max_outbound_queue: DEFAULT_MAX_OUTBOUND_QUEUE,
            retransmit_interval_ms: DEFAULT_RETRANSMIT_INTERVAL_MS,
            max_retransmits: DEFAULT_MAX_RETRANSMITS,
        }
    }
}

impl ChannelProfileConfig {
    /// Validate bounds and convert into a [`ChannelProfile`].
    pub fn to_profile(self) -> WasmResult<ChannelProfile> {
        if self.max_message_bytes == 0 || self.max_message_bytes > MAX_CHANNEL_MESSAGE_BYTES {
            return Err(WasmError::invalid_arg(
                "max_message_bytes must be within 1..=1048576",
            ));
        }
        if !(1..=MAX_WINDOW).contains(&self.initial_credit) {
            return Err(WasmError::invalid_arg(
                "initial_credit must be within 1..=1024",
            ));
        }
        if self.max_outbound_queue == 0 || self.max_outbound_queue > 4096 {
            return Err(WasmError::invalid_arg(
                "max_outbound_queue must be within 1..=4096",
            ));
        }
        if !(50..=30_000).contains(&self.retransmit_interval_ms) {
            return Err(WasmError::invalid_arg(
                "retransmit_interval_ms must be within 50..=30000",
            ));
        }
        if self.max_retransmits == 0 || self.max_retransmits > 64 {
            return Err(WasmError::invalid_arg(
                "max_retransmits must be within 1..=64",
            ));
        }
        Ok(ChannelProfile {
            max_message_bytes: self.max_message_bytes,
            initial_credit: self.initial_credit,
            max_outbound_queue: self.max_outbound_queue,
            retransmit_interval: Duration::from_millis(self.retransmit_interval_ms),
            max_retransmits: self.max_retransmits,
        })
    }
}

/// Contact entry accepted when creating/updating a [`WasmMesh`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasmContactInput {
    /// Human-readable display label (1..=64 non-control characters).
    pub name: String,
    /// Pinned `lyn1-<64hex>` public contact card.
    pub card: String,
    /// Base access mode (`"full"`, `"services"`, or `"packets"`).
    #[serde(default)]
    pub access: Access,
}

/// JSON configuration for creating a [`WasmMesh`].
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshCreateConfig {
    /// 64-char hex X25519 secret key.
    pub secret_hex: String,
    /// Optional human-readable app namespace (hashed with SHA-256 to 8 bytes).
    #[serde(default)]
    pub app_namespace: Option<String>,
    /// Optional explicit 16-char hex 8-byte `app_domain` (mutually exclusive with `app_namespace`).
    #[serde(default)]
    pub app_domain_hex: Option<String>,
    /// Optional initial contact roster.
    #[serde(default)]
    pub contacts: Vec<WasmContactInput>,
    /// Optional custom virtual `AddressPlan`.
    #[serde(default)]
    pub address_plan: Option<AddressPlan>,
    /// Optional default profile for auto-accepted inbound `LNC1` channels.
    #[serde(default)]
    pub default_channel_profile: Option<ChannelProfileConfig>,
}

/// JSON configuration for opening an outbound `LNC1` channel.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenChannelConfig {
    /// Target peer 16-char hex ID.
    pub peer_id: String,
    /// Non-zero `AppScope` tag (`1..=255`).
    pub scope: u8,
    /// Non-zero logical `LNC1` channel ID.
    pub channel_id: u32,
    /// Optional profile overrides.
    #[serde(flatten)]
    pub profile: ChannelProfileConfig,
}

/// Persisted JSON snapshot for [`WasmMesh::export_state_json`] / [`WasmMesh::import_state_json`].
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedMeshState {
    /// State format version (`1`).
    pub format_version: u32,
    /// Optional 64-char hex secret key (present when exported with `include_secret = true`).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::serde_zeroizing::option"
    )]
    pub secret_hex: Option<Zeroizing<String>>,
    /// Public contact card (`lyn1-<64hex>`).
    pub card: String,
    /// 16-char hex local peer ID.
    pub id: String,
    /// 16-char hex 8-byte `app_domain`.
    pub app_domain_hex: String,
    /// Validated `AddressPlan`.
    pub address_plan: AddressPlan,
    /// Default `LNC1` channel profile.
    pub default_channel_profile: ChannelProfileConfig,
    /// Pinned contacts.
    pub contacts: Vec<WasmContactInput>,
    /// Managed owner pin. The live directory is acquired again after import.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_owner: Option<String>,
    /// Explicitly granted `AppScope` tags keyed by peer ID hex.
    #[serde(default)]
    pub app_scopes: BTreeMap<String, Vec<u8>>,
}

/// Bilateral `/v1/meet` `LNR1` `KIND_DATA` registration frame metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DataRegistrationInfo {
    /// Target peer 16-char hex ID.
    pub peer_id: String,
    /// Wire role (`1` = `ROLE_OFFERER` when `local_id < peer_id`, `0` = `ROLE_JOINER` otherwise).
    pub role: u8,
    /// `true` when this peer has the numerically lower ID and registers as Offerer/Host.
    pub is_offerer: bool,
    /// 64-char hex 32-byte bilateral room label.
    pub room_hex: String,
    /// 96-char hex 48-byte `LNR1` binary registration frame ready to send on `/v1/meet`.
    pub frame_hex: String,
}

/// One outbound encrypted `LNM1` datagram destined for `peer_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundDatagram {
    /// Target peer identifier extracted from the outer `LNM1` header.
    pub peer_id: Id,
    /// Complete encrypted `LNM1` wire frame (`53..=1690` bytes).
    pub bytes: Vec<u8>,
}

/// One complete inbound application message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundChannelMessage {
    /// Authenticated sender peer ID.
    pub peer_id: Id,
    /// Authorized `AppScope`. None for a named channel.
    pub scope: Option<AppScope>,
    /// Logical `LNC1` channel ID, or the number of a named channel.
    pub channel_id: u32,
    /// Logical message stream ID.
    pub stream_id: u32,
    /// Whether the sender marked the message as a non-idempotent mutation.
    pub is_mutation: bool,
    /// Reassembled message payload bytes.
    pub payload: Vec<u8>,
    /// Unix time in milliseconds at which an update expires, or zero.
    pub expires_ms: u64,
}

/// In-flight stream summary included in [`MeshEvent::ChannelReset`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResetStreamInfo {
    /// Logical stream ID that was in flight during path reset.
    pub stream_id: u32,
    /// Whether the stream carried a non-idempotent mutation (must not be auto-replayed).
    pub is_mutation: bool,
}

/// Structured protocol events produced by [`WasmMesh::ingest_datagram`] and [`WasmMesh::tick`].
///
/// Scope 0 stands for a named channel, with its number as the channel ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MeshEvent {
    /// Remote peer opened an `LNC1` channel, or a named channel is ready. That
    /// happens again after the path or the peer's end changed.
    ChannelOpened {
        peer_id: String,
        scope: u8,
        channel_id: u32,
        path_revision: u64,
    },
    /// Remote peer cancelled a logical stream on an `LNC1` channel.
    StreamCancelled {
        peer_id: String,
        scope: u8,
        channel_id: u32,
        stream_id: u32,
    },
    /// An `LNC1` channel closed cleanly.
    ChannelClosed {
        peer_id: String,
        scope: u8,
        channel_id: u32,
    },
    /// Remote peer sent an `LNC1` error and closed the channel.
    ChannelRemoteError {
        peer_id: String,
        scope: u8,
        channel_id: u32,
        code: u16,
        detail: String,
    },
    /// Underlying `path_revision` changed; channel was fenced and torn down.
    ChannelReset {
        peer_id: String,
        scope: u8,
        channel_id: u32,
        old_revision: u64,
        new_revision: u64,
        inflight_streams: Vec<ResetStreamInfo>,
    },
    /// Retransmit budget expired and the `LNC1` channel stalled.
    ChannelStalled {
        peer_id: String,
        scope: u8,
        channel_id: u32,
    },
    /// A channel ended here for this reason, a machine-readable error code.
    /// `delivery_uncertain` means that sent messages may not have arrived, and
    /// `packet` that the peer sent a message over the limit of this side.
    ChannelFailed {
        peer_id: String,
        scope: u8,
        channel_id: u32,
        error: &'static str,
    },
    /// How many more messages of a named channel have arrived, oldest first.
    MessagesDelivered {
        peer_id: String,
        scope: u8,
        channel_id: u32,
        count: usize,
    },
}

/// Summary returned by [`WasmMesh::ingest_datagram`] and [`WasmMesh::tick`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StepSummary {
    /// Total pending outbound encrypted `LNM1` datagrams currently queued for draining.
    pub outbound_count: usize,
    /// Total completed inbound `LNC1` messages currently queued for receiving.
    pub inbound_messages: usize,
    /// Events produced during this step.
    pub events: Vec<MeshEvent>,
    /// Managed rooms to hold while the owner is offline, reported on ticks.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meeting_peers: Option<Vec<String>>,
}

/// State of a managed member's authenticated directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ManagedDirectory {
    /// No authenticated directory is available.
    Missing,
    /// The owner is connected and has published the directory.
    Current,
    /// The owner is away and the directory remains valid for this time.
    Offline {
        /// Milliseconds until the directory expires.
        remaining_ms: u64,
    },
}

/// Summary returned by [`WasmMesh::status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MeshStatusJson {
    /// Local peer 16-char hex ID.
    pub id: String,
    /// Local `lyn1-<64hex>` contact card.
    pub card: String,
    /// Local 16-char hex `app_domain`.
    pub app_domain_hex: String,
    /// Per-peer live status entries.
    pub peers: Vec<Status>,
    /// The pinned managed owner, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub managed_owner: Option<String>,
    /// State of the directory published by this owner.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub directory: Option<ManagedDirectory>,
}

/// Summary returned by [`WasmMesh::send_message`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SendMessageSummary {
    /// Number of fragments currently queued awaiting credit/congestion window.
    pub frames_queued: usize,
    /// Number of fragments currently in flight awaiting ACK.
    pub inflight: usize,
    /// Total pending outbound encrypted `LNM1` datagrams queued for draining.
    pub outbound_count: usize,
}

/// Summary returned by [`WasmMesh::open_channel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpenChannelSummary {
    /// Target peer 16-char hex ID.
    pub peer_id: String,
    /// `AppScope` wire tag, or zero for a named channel.
    pub scope: u8,
    /// Logical `LNC1` channel ID, or the number of a named channel.
    pub channel_id: u32,
    /// Bound monotonic `path_revision`.
    pub path_revision: u64,
    /// Total pending outbound encrypted `LNM1` datagrams queued for draining.
    pub outbound_count: usize,
}

type ChannelKey = (Id, AppScope, u32);

struct ManagedChannel {
    session: ChannelSession,
    retransmit_interval: Duration,
    max_retransmits: u8,
    /// Cached initiator `OPEN` frame bytes until peer acknowledges or sends data.
    pending_open: Option<PendingOpen>,
    grant: Option<Grant>,
}

/// New credit for a peer that may have used up all it had. Such a peer sends
/// nothing that would be acknowledged, so this is repeated until data arrives.
pub(crate) struct Grant {
    due: Instant,
    wait: Duration,
    left: u8,
}

impl Grant {
    const FIRST: Duration = Duration::from_millis(250);
    const LONGEST: Duration = Duration::from_secs(5);
    /// Only a live path counts, so that many never get lost in a row.
    const REPEATS: u8 = 12;

    pub(crate) fn new(now: Instant) -> Self {
        Self {
            due: now,
            wait: Self::FIRST,
            left: Self::REPEATS,
        }
    }

    /// Whether to send the credit now. The last time ends the grant.
    pub(crate) fn take_due(grant: &mut Option<Self>, now: Instant) -> bool {
        let Some(current) = grant.as_mut().filter(|grant| now >= grant.due) else {
            return false;
        };
        current.due = now + current.wait;
        current.wait = (current.wait * 2).min(Self::LONGEST);
        current.left -= 1;
        if current.left == 0 {
            *grant = None;
        }
        true
    }
}

struct PendingOpen {
    frame: Vec<u8>,
    last_sent: Instant,
    retransmits: u8,
}

/// Sans-I/O WebAssembly mesh and reliable `LNC1` channel controller.
pub struct WasmMesh {
    secret: Zeroizing<[u8; 32]>,
    identity_card: String,
    pub(crate) identity_id: Id,
    config: MeshConfig,
    default_profile_cfg: ChannelProfileConfig,
    default_profile: ChannelProfile,
    contacts: BTreeMap<Id, WasmContactInput>,
    managed_owner: Option<Id>,
    channel_members: BTreeSet<Id>,
    /// What the application granted. The mesh also holds the scopes of the
    /// named channels that are open.
    app_scopes: BTreeMap<Id, BTreeSet<AppScope>>,
    pub(crate) mesh: Mesh,
    channels: BTreeMap<ChannelKey, ManagedChannel>,
    pub(crate) named: NamedChannels,
    pub(crate) pending_outbound: VecDeque<OutboundDatagram>,
    pub(crate) inbound_messages: VecDeque<InboundChannelMessage>,
    rx_body: Vec<u8>,
    ack_buf: Vec<u8>,
    pub(crate) wire_buf: Box<[u8; DATAGRAM]>,
    ready_seqs: Vec<(u32, usize)>,
}

impl WasmMesh {
    /// Create a new [`WasmMesh`] from JSON configuration.
    pub fn from_config(cfg: MeshCreateConfig) -> WasmResult<Self> {
        if cfg.app_namespace.is_some() && cfg.app_domain_hex.is_some() {
            return Err(WasmError::invalid_arg(
                "specify at most one of app_namespace or app_domain_hex",
            ));
        }
        let secret = decode_secret_hex(&cfg.secret_hex)?;
        let app_domain = match (cfg.app_namespace.as_deref(), cfg.app_domain_hex.as_deref()) {
            (Some(ns), None) => {
                if ns.is_empty() || ns.len() > crate::identity::MAX_NAMESPACE_LEN {
                    return Err(WasmError::invalid_arg(
                        "app_namespace must be between 1 and 512 bytes",
                    ));
                }
                app_domain_from_namespace(ns)
            }
            (None, Some(hex_str)) => decode_app_domain_hex(hex_str)?,
            (None, None) => [0u8; 8],
            (Some(_), Some(_)) => {
                return Err(WasmError::invalid_arg(
                    "specify at most one of app_namespace or app_domain_hex",
                ));
            }
        };
        let address_plan = cfg.address_plan.unwrap_or_default();
        let default_profile_cfg = cfg.default_channel_profile.unwrap_or_default();
        Self::new(
            *secret,
            app_domain,
            cfg.contacts,
            address_plan,
            default_profile_cfg,
        )
    }

    /// Create a new [`WasmMesh`] directly from Rust types.
    pub fn new(
        secret: [u8; 32],
        app_domain: [u8; 8],
        contacts: Vec<WasmContactInput>,
        address_plan: AddressPlan,
        default_profile_cfg: ChannelProfileConfig,
    ) -> WasmResult<Self> {
        if contacts.len() > MAX_WASM_CONTACTS {
            return Err(WasmError::capacity("contact limit exceeded"));
        }
        let default_profile = default_profile_cfg.to_profile()?;
        let secret_buf = Zeroizing::new(secret);
        let identity = Identity::from_secret(*secret_buf)?;
        let identity_card = identity.contact();
        let identity_id = identity.id;

        let config = MeshConfig {
            address_plan,
            port_plan: PortPlan::default(),
            app_domain,
            relay: false,
            local_discovery: false,
            offline_window: Duration::ZERO,
        };
        config.validate()?;

        let mut contact_map = BTreeMap::new();
        for item in contacts {
            let normalized = normalize_contact_input(item)?;
            let pk = parse_contact_card(&normalized.card)?;
            let peer_id = Id::of_public_key(&pk);
            if peer_id == identity_id {
                return Err(WasmError::from(leynet_core::Error::Configuration));
            }
            if contact_map.insert(peer_id, normalized).is_some() {
                return Err(WasmError::from(leynet_core::Error::Configuration));
            }
        }

        let mesh = build_core_mesh(*secret_buf, &config, &contact_map, &BTreeMap::new())?;

        Ok(Self {
            secret: secret_buf,
            identity_card,
            identity_id,
            config,
            default_profile_cfg,
            default_profile,
            contacts: contact_map,
            managed_owner: None,
            channel_members: BTreeSet::new(),
            app_scopes: BTreeMap::new(),
            mesh,
            channels: BTreeMap::new(),
            named: NamedChannels::default(),
            pending_outbound: VecDeque::new(),
            inbound_messages: VecDeque::new(),
            rx_body: Vec::with_capacity(DATAGRAM),
            ack_buf: Vec::with_capacity(leynet_core::channel::HEADER_LEN + 128),
            wire_buf: Box::new([0u8; DATAGRAM]),
            ready_seqs: Vec::with_capacity(64),
        })
    }

    /// Restore a [`WasmMesh`] from a previously exported [`ExportedMeshState`] JSON string.
    ///
    /// The state MUST contain `secret_hex` (exported with `include_secret = true`).
    pub fn import_state_json(json: &str) -> WasmResult<Self> {
        let state: ExportedMeshState = serde_json::from_str(json)
            .map_err(|_| WasmError::invalid_arg("invalid mesh state JSON"))?;
        if state.format_version != STATE_FORMAT_VERSION {
            return Err(WasmError::new(
                AbiErrorCode::Configuration,
                "configuration",
                "unsupported mesh state format_version",
            ));
        }
        let secret_hex = state
            .secret_hex
            .as_deref()
            .ok_or_else(|| WasmError::invalid_arg("imported mesh state requires secret_hex"))?;
        let secret = decode_secret_hex(secret_hex)?;
        let app_domain = decode_app_domain_hex(&state.app_domain_hex)?;

        let mut mesh = Self::new(
            *secret,
            app_domain,
            state.contacts,
            state.address_plan,
            state.default_channel_profile,
        )?;
        if mesh.identity_card != state.card || mesh.identity_id.text() != state.id {
            return Err(WasmError::from(leynet_core::Error::Configuration));
        }
        if let Some(owner) = state.managed_owner {
            let id = Id::parse(&owner)?;
            mesh.mesh.set_managed_member(id)?;
            mesh.managed_owner = Some(id);
        }
        for (peer_hex, scopes) in state.app_scopes {
            let peer_id = Id::parse(&peer_hex)?;
            for raw_scope in scopes {
                let scope = AppScope::from_wire_tag(raw_scope)?;
                mesh.grant_app_scope(peer_id, scope)?;
            }
        }
        Ok(mesh)
    }

    /// Export this mesh's roster and configuration as JSON (optionally including
    /// the private key in a zeroized buffer).
    pub fn export_state_json(&self, include_secret: bool) -> WasmResult<Zeroizing<String>> {
        let app_scopes = self
            .app_scopes
            .iter()
            .filter(|_| self.managed_owner.is_none())
            .map(|(id, scopes)| {
                (
                    id.text(),
                    scopes
                        .iter()
                        .map(|scope| scope.wire_tag())
                        .collect::<Vec<_>>(),
                )
            })
            .collect();
        let state = ExportedMeshState {
            format_version: STATE_FORMAT_VERSION,
            secret_hex: include_secret.then(|| Zeroizing::new(hex::encode(self.secret.as_slice()))),
            card: self.identity_card.clone(),
            id: self.identity_id.text(),
            app_domain_hex: hex::encode(self.config.app_domain),
            address_plan: self.config.address_plan.clone(),
            default_channel_profile: self.default_profile_cfg,
            contacts: self.contacts.values().cloned().collect(),
            managed_owner: self.managed_owner.map(|id| id.text()),
            app_scopes,
        };
        let encoded = serde_json::to_string(&state)
            .map_err(|_| WasmError::internal("failed to serialize mesh state"))?;
        Ok(Zeroizing::new(encoded))
    }

    /// Local 8-byte peer identifier.
    pub const fn id(&self) -> Id {
        self.identity_id
    }

    /// Local `lyn1-<64hex>` contact card.
    pub fn card(&self) -> &str {
        &self.identity_card
    }

    /// Active 8-byte `app_domain`.
    pub const fn app_domain(&self) -> [u8; 8] {
        self.config.app_domain
    }

    /// Enter a managed network by pinning an authenticated owner on a fresh mesh.
    pub fn pin_owner(&mut self, input: WasmContactInput) -> WasmResult<Id> {
        if !self.contacts.is_empty() || self.managed_owner.is_some() {
            return Err(WasmError::from(leynet_core::Error::Denied));
        }
        let mut owner = normalize_contact_input(input)?;
        owner.access = Access::Services;
        let id = Id::of_public_key(&parse_contact_card(&owner.card)?);
        let contacts = BTreeMap::from([(id, owner)]);
        let mut mesh = build_core_mesh(*self.secret, &self.config, &contacts, &BTreeMap::new())?;
        mesh.set_managed_member(id)?;
        self.mesh = mesh;
        self.contacts = contacts;
        self.managed_owner = Some(id);
        Ok(id)
    }

    /// Add or update a pinned contact in the roster in place without disrupting
    /// live Noise sessions or open `LNC1` channels for other peers.
    pub fn add_contact(&mut self, input: WasmContactInput) -> WasmResult<Id> {
        if self.managed_owner.is_some() {
            return Err(WasmError::from(leynet_core::Error::Denied));
        }
        let normalized = normalize_contact_input(input)?;
        let pk = parse_contact_card(&normalized.card)?;
        let peer_id = Id::of_public_key(&pk);
        if peer_id == self.identity_id {
            return Err(WasmError::from(leynet_core::Error::Configuration));
        }
        if self.contacts.get(&peer_id) == Some(&normalized) {
            return Ok(peer_id);
        }
        if !self.contacts.contains_key(&peer_id) && self.contacts.len() >= MAX_WASM_CONTACTS {
            return Err(WasmError::capacity("contact limit exceeded"));
        }

        let switch_marker = self.config.port_plan.switch_marker();
        self.mesh.upsert_contact(Contact {
            name: normalized.name.clone(),
            card: normalized.card.clone(),
            access: normalized.access,
            automatic: false,
            endpoint: Some(switch_marker),
            via: None,
            meet: None,
        })?;
        self.contacts.insert(peer_id, normalized);
        Ok(peer_id)
    }

    /// Remove a contact from the roster in place, revoking its app scopes and
    /// closing its channels without disrupting other peers.
    pub fn remove_contact(&mut self, peer_id: Id) -> WasmResult<bool> {
        if self.managed_owner.is_some() {
            return Err(WasmError::from(leynet_core::Error::Denied));
        }
        if !self.contacts.contains_key(&peer_id) {
            return Ok(false);
        }
        let removed = self.mesh.remove_contact(peer_id)?;
        if !removed {
            return Ok(false);
        }
        self.contacts.remove(&peer_id);
        self.app_scopes.remove(&peer_id);
        self.channels.retain(|&(id, _, _), _| id != peer_id);
        self.forget_named(peer_id);
        self.pending_outbound.retain(|d| d.peer_id != peer_id);
        self.inbound_messages.retain(|m| m.peer_id != peer_id);
        Ok(true)
    }

    /// Compute the bilateral `/v1/meet` `LNR1` `KIND_DATA` registration frame
    /// for a pinned peer contact.
    ///
    /// Polarity matches `leynet-host` and `specs/leynet-v1.md` §7.2: the peer
    /// with numerically lower [`Id`] registers as `ROLE_OFFERER` (`1`); the peer
    /// with higher [`Id`] registers as `ROLE_JOINER` (`0`).
    pub fn data_registration(&self, peer_id: Id) -> WasmResult<DataRegistrationInfo> {
        let room = self.mesh.meeting_room(peer_id)?;
        let is_offerer = self.identity_id < peer_id;
        let role = if is_offerer {
            ROLE_OFFERER
        } else {
            ROLE_JOINER
        };
        let reg = Registration {
            kind: KIND_DATA,
            role,
            purpose: 0,
            app_domain: self.config.app_domain,
            room: *room,
        };
        let frame = reg.encode()?;
        Ok(DataRegistrationInfo {
            peer_id: peer_id.text(),
            role,
            is_offerer,
            room_hex: hex::encode(room.as_slice()),
            frame_hex: hex::encode(frame),
        })
    }

    /// Grant an explicit non-zero [`AppScope`] for `peer_id`.
    pub fn grant_app_scope(&mut self, peer_id: Id, scope: AppScope) -> WasmResult<()> {
        self.grant_channel_scope(peer_id, scope)?;
        self.app_scopes.entry(peer_id).or_default().insert(scope);
        Ok(())
    }

    /// Pin a scope only for a managed member with service access. The core
    /// separately requires a current directory before any frame can use it.
    pub(crate) fn grant_channel_scope(&mut self, peer: Id, scope: AppScope) -> WasmResult<()> {
        if self.managed_owner.is_some() && !self.mesh.peer_access(peer).is_some_and(Access::service)
        {
            return Err(WasmError::from(leynet_core::Error::Denied));
        }
        self.mesh.grant_app_scope(peer, scope)?;
        if self.managed_owner.is_some() {
            self.channel_members.insert(peer);
        }
        Ok(())
    }

    fn prune_channel_members(&mut self, now: Instant, events: &mut Vec<MeshEvent>) {
        let authorized = self.mesh.is_authorized(now);
        let mut members = std::mem::take(&mut self.channel_members);
        members.retain(|peer| {
            if authorized && self.mesh.peer_access(*peer).is_some_and(Access::service) {
                return true;
            }
            if let Some(scopes) = self.app_scopes.remove(peer) {
                for scope in scopes {
                    self.mesh.revoke_app_scope(*peer, scope);
                }
            }
            self.channels.retain(|&(id, scope, channel_id), _| {
                if id != *peer {
                    return true;
                }
                events.push(MeshEvent::ChannelFailed {
                    peer_id: id.text(),
                    scope: scope.wire_tag(),
                    channel_id,
                    error: leynet_core::Error::Denied.code(),
                });
                false
            });
            self.revoke_named(*peer, events);
            self.inbound_messages
                .retain(|message| message.peer_id != *peer);
            self.pending_outbound.clear();
            false
        });
        self.channel_members = members;
    }

    /// Whether the application granted `scope` to `peer_id`. A scope that only a
    /// named channel holds is not open to raw channels.
    pub(crate) fn granted(&self, peer_id: Id, scope: AppScope) -> bool {
        self.app_scopes
            .get(&peer_id)
            .is_some_and(|scopes| scopes.contains(&scope))
    }

    /// Whether raw channels to `peer_id` use `scope`.
    pub(crate) fn has_raw_channel(&self, peer_id: Id, scope: AppScope) -> bool {
        self.channels
            .range((peer_id, scope, 0)..=(peer_id, scope, u32::MAX))
            .next()
            .is_some()
    }

    pub(crate) fn check_channel_limit(&self) -> WasmResult<()> {
        if self.channels.len() + self.named.len() >= MAX_WASM_CHANNELS {
            return Err(WasmError::capacity("channel limit exceeded"));
        }
        Ok(())
    }

    /// Revoke an [`AppScope`] for `peer_id`. Named channels keep theirs.
    pub fn revoke_app_scope(&mut self, peer_id: Id, scope: AppScope) {
        if !self.named.uses(peer_id, scope) {
            self.mesh.revoke_app_scope(peer_id, scope);
        }
        if let Some(scopes) = self.app_scopes.get_mut(&peer_id) {
            scopes.remove(&scope);
            if scopes.is_empty() {
                self.app_scopes.remove(&peer_id);
            }
        }
        self.channels
            .retain(|&(id, sc, _), _| !(id == peer_id && sc == scope));
        self.inbound_messages
            .retain(|m| !(m.peer_id == peer_id && m.scope == Some(scope)));
    }

    /// Return current peer statuses at `now_ms`.
    pub fn status(&self, now_ms: u64) -> MeshStatusJson {
        let now = instant_from_ms(now_ms);
        let peers = self.mesh.status(now);
        MeshStatusJson {
            id: self.identity_id.text(),
            card: self.identity_card.clone(),
            app_domain_hex: hex::encode(self.config.app_domain),
            peers,
            managed_owner: self.managed_owner.map(|id| id.text()),
            directory: self
                .managed_owner
                .map(|_| match self.mesh.directory_state(now) {
                    DirectoryState::Missing => ManagedDirectory::Missing,
                    DirectoryState::Current => ManagedDirectory::Current,
                    DirectoryState::Offline { remaining } => ManagedDirectory::Offline {
                        remaining_ms: remaining.as_millis() as u64,
                    },
                }),
        }
    }

    /// Whether `peer_id` currently has a live Noise KK bidirectional session.
    pub fn is_peer_live(&self, peer_id: Id, now_ms: u64) -> bool {
        self.mesh.is_peer_live(peer_id, instant_from_ms(now_ms))
    }

    /// Effective monotonic `path_revision` for `peer_id`.
    pub fn effective_path_revision(&self, peer_id: Id) -> Option<u64> {
        self.mesh.peer_path_revision(peer_id)
    }

    /// Ingest one incoming encrypted `LNM1` datagram from `/v1/meet` or WebRTC.
    ///
    /// When `expected_peer` is `Some(peer)`, validates the outer `LNM1` header
    /// matches `from == peer && to == self.id()` before decrypting.
    pub fn ingest_datagram(
        &mut self,
        expected_peer: Option<Id>,
        bytes: &[u8],
        now_ms: u64,
    ) -> WasmResult<StepSummary> {
        if bytes.len() > DATAGRAM {
            return Err(WasmError::from(leynet_core::Error::Packet));
        }
        if let Some(peer) = expected_peer
            && !packet_addressed_to(peer, self.identity_id, bytes)
        {
            return Err(WasmError::from(leynet_core::Error::Denied));
        }
        let now = instant_from_ms(now_ms);
        let switch_marker = self.config.port_plan.switch_marker();
        let is_handshake_response = bytes.len() > 36 && bytes[36] == 1;
        let mut rx_body = std::mem::take(&mut self.rx_body);
        let step_result = (|| -> WasmResult<Vec<MeshEvent>> {
            let action = self
                .mesh
                .receive_into(switch_marker, bytes, now, &mut rx_body)?;
            let mut events = Vec::new();
            if !matches!(action, ReceivedAction::Channel { .. }) {
                self.prune_channel_members(now, &mut events);
            }

            match action {
                ReceivedAction::Send(datagram) => {
                    self.queue_datagram(datagram);
                }
                ReceivedAction::Introduce(first, second) => {
                    self.queue_datagram(first);
                    self.queue_datagram(second);
                }
                ReceivedAction::Channel {
                    from,
                    scope,
                    path_revision,
                } => {
                    if rx_body.starts_with(routed::PREFIX) {
                        self.receive_named(
                            (from, scope),
                            path_revision,
                            &rx_body,
                            now_ms,
                            &mut events,
                        )?;
                    } else {
                        self.handle_inbound_channel_frame(
                            from,
                            scope,
                            path_revision,
                            &rx_body,
                            now,
                            &mut events,
                        )?;
                    }
                }
                ReceivedAction::None
                | ReceivedAction::PathSample { .. }
                | ReceivedAction::Frame(_)
                | ReceivedAction::Service { .. } => {}
            }

            // Immediately emit the confirming heartbeat after accepting a Noise KK
            // handshake response so handshakes settle in 1 RTT without waiting for
            // the next periodic tick timer.
            if is_handshake_response {
                for datagram in self.mesh.tick(now) {
                    self.queue_datagram(datagram);
                }
            }

            Ok(events)
        })();
        rx_body.zeroize();
        rx_body.clear();
        self.rx_body = rx_body;
        let events = step_result?;

        Ok(StepSummary {
            outbound_count: self.pending_outbound.len(),
            inbound_messages: self.inbound_messages.len(),
            events,
            meeting_peers: None,
        })
    }

    /// Drive Noise KK timers, keepalives, `LNC1` path-revision fencing, `OPEN`
    /// retries, and frame retransmissions at `now_ms`.
    pub fn tick(&mut self, now_ms: u64) -> WasmResult<StepSummary> {
        let now = instant_from_ms(now_ms);
        let mut events = Vec::new();

        let output = self.mesh.tick(now);
        self.prune_channel_members(now, &mut events);
        for datagram in output {
            self.queue_datagram(datagram);
        }

        let keys: Vec<ChannelKey> = self.channels.keys().copied().collect();
        let mut remove_keys: Vec<ChannelKey> = Vec::new();

        for key in keys {
            let (peer_id, scope, channel_id) = key;
            let Some(current_rev) = self.effective_path_revision(peer_id) else {
                remove_keys.push(key);
                continue;
            };
            let peer_live = self.mesh.is_peer_live(peer_id, now);
            let Some(ch) = self.channels.get_mut(&key) else {
                continue;
            };

            if let Some(reset) = ch.session.on_path_revision(current_rev) {
                events.push(reset_to_event(peer_id, scope, channel_id, reset));
                remove_keys.push(key);
                continue;
            }
            if !ch.session.is_active() {
                remove_keys.push(key);
                continue;
            }
            // What does not fit now is still due in the next tick.
            if !peer_live || self.pending_outbound.len() >= MAX_OUTBOUND_DATAGRAMS {
                continue;
            }

            if let Some(open) = ch.pending_open.as_mut()
                && now.saturating_duration_since(open.last_sent) >= ch.retransmit_interval
            {
                if open.retransmits >= ch.max_retransmits {
                    events.push(MeshEvent::ChannelStalled {
                        peer_id: peer_id.text(),
                        scope: scope.wire_tag(),
                        channel_id,
                    });
                    remove_keys.push(key);
                    continue;
                }
                open.retransmits = open.retransmits.saturating_add(1);
                open.last_sent = now;
                queue_frame(
                    &mut self.mesh,
                    &mut self.wire_buf,
                    &mut self.pending_outbound,
                    (peer_id, scope),
                    &open.frame,
                    now,
                );
            }

            self.ready_seqs.clear();
            match ch.session.poll_retransmit_seqs(now, &mut self.ready_seqs) {
                Ok(_) => {
                    for &(seq, _) in &self.ready_seqs {
                        if let Some(frame) = ch.session.take_for_transmit(seq, now) {
                            queue_frame(
                                &mut self.mesh,
                                &mut self.wire_buf,
                                &mut self.pending_outbound,
                                (peer_id, scope),
                                frame,
                                now,
                            );
                        }
                    }
                }
                Err(leynet_core::Error::Unavailable) => {
                    events.push(MeshEvent::ChannelStalled {
                        peer_id: peer_id.text(),
                        scope: scope.wire_tag(),
                        channel_id,
                    });
                    remove_keys.push(key);
                }
                Err(_) => {}
            }
            self.repeat_grant(key, now)?;
        }

        for key in remove_keys {
            self.channels.remove(&key);
        }
        self.tick_named(now, &mut events);

        Ok(StepSummary {
            outbound_count: self.pending_outbound.len(),
            inbound_messages: self.inbound_messages.len(),
            events,
            meeting_peers: self.managed_owner.map(|_| {
                self.mesh
                    .meeting_peers(now)
                    .into_iter()
                    .take(4)
                    .map(|id| id.text())
                    .collect()
            }),
        })
    }

    /// Open a reliable ordered `LNC1` channel with CUBIC congestion control and
    /// enqueue the initial `OPEN` frame.
    pub fn open_channel(
        &mut self,
        peer_id: Id,
        scope: AppScope,
        channel_id: u32,
        profile_cfg: ChannelProfileConfig,
        now_ms: u64,
    ) -> WasmResult<OpenChannelSummary> {
        if channel_id == 0 {
            return Err(WasmError::invalid_arg("channel_id must be non-zero"));
        }
        let now = instant_from_ms(now_ms);
        self.check_send(peer_id, scope, now)?;
        let key = (peer_id, scope, channel_id);
        if self.channels.contains_key(&key) || self.named.uses(peer_id, scope) {
            return Err(WasmError::from(leynet_core::Error::State));
        }
        self.check_channel_limit()?;
        let profile = profile_cfg.to_profile()?;
        let path_revision = self
            .effective_path_revision(peer_id)
            .ok_or_else(|| WasmError::from(leynet_core::Error::NoRoute))?;

        let mut session = ChannelSession::new(peer_id, scope, path_revision, channel_id, profile)?
            .with_congestion_control();
        let open_frame = session.open_frame()?;
        queue_frame(
            &mut self.mesh,
            &mut self.wire_buf,
            &mut self.pending_outbound,
            (peer_id, scope),
            &open_frame,
            now,
        );

        self.channels.insert(
            key,
            ManagedChannel {
                session,
                retransmit_interval: profile.retransmit_interval,
                max_retransmits: profile.max_retransmits,
                pending_open: Some(PendingOpen {
                    frame: open_frame,
                    last_sent: now,
                    retransmits: 0,
                }),
                grant: None,
            },
        );

        Ok(OpenChannelSummary {
            peer_id: peer_id.text(),
            scope: scope.wire_tag(),
            channel_id,
            path_revision,
            outbound_count: self.pending_outbound.len(),
        })
    }

    /// Send a reliable ordered message on an open `LNC1` channel.
    #[allow(clippy::too_many_arguments)]
    pub fn send_message(
        &mut self,
        peer_id: Id,
        scope: AppScope,
        channel_id: u32,
        stream_id: u32,
        payload: &[u8],
        is_mutation: bool,
        now_ms: u64,
    ) -> WasmResult<SendMessageSummary> {
        if payload.len() > MAX_CHANNEL_MESSAGE_BYTES {
            return Err(WasmError::from(leynet_core::Error::Packet));
        }
        let key = (peer_id, scope, channel_id);
        let now = instant_from_ms(now_ms);
        let current_rev = self
            .effective_path_revision(peer_id)
            .ok_or_else(|| WasmError::from(leynet_core::Error::NoRoute))?;

        let ch = self
            .channels
            .get(&key)
            .ok_or_else(|| WasmError::from(leynet_core::Error::State))?;
        if ch.session.path_revision() != current_rev {
            // The next tick reports the reset to everyone who waits.
            return Err(WasmError::from(leynet_core::Error::State));
        }
        self.check_send(peer_id, scope, now)?;
        let ch = self
            .channels
            .get_mut(&key)
            .ok_or_else(|| WasmError::from(leynet_core::Error::State))?;
        self.ready_seqs.clear();
        ch.session.enqueue_message_seqs(
            stream_id,
            payload,
            is_mutation,
            now,
            &mut self.ready_seqs,
        )?;
        let frames_queued = ch.session.queued_count();
        let inflight = ch.session.inflight_count();

        for &(seq, _) in &self.ready_seqs {
            if let Some(frame) = ch.session.take_for_transmit(seq, now) {
                queue_frame(
                    &mut self.mesh,
                    &mut self.wire_buf,
                    &mut self.pending_outbound,
                    (peer_id, scope),
                    frame,
                    now,
                );
            }
        }

        Ok(SendMessageSummary {
            frames_queued,
            inflight,
            outbound_count: self.pending_outbound.len(),
        })
    }

    /// Pop the next complete ordered inbound `LNC1` message, if any.
    pub fn recv_message(&mut self) -> Option<InboundChannelMessage> {
        self.inbound_messages.pop_front()
    }

    /// Say how many frames of a channel's messages the application has not read
    /// yet. They use up the window, so that the peer waits for a slow reader.
    pub fn set_channel_unread(
        &mut self,
        peer_id: Id,
        scope: AppScope,
        channel_id: u32,
        frames: usize,
        now_ms: u64,
    ) -> WasmResult<()> {
        let ch = self
            .channels
            .get_mut(&(peer_id, scope, channel_id))
            .ok_or_else(|| WasmError::from(leynet_core::Error::State))?;
        let before = ch.session.advertised_credit();
        ch.session.set_unread(frames);
        if ch.session.advertised_credit() > before {
            let now = instant_from_ms(now_ms);
            ch.grant = Some(Grant::new(now));
            self.repeat_grant((peer_id, scope, channel_id), now)?;
        }
        Ok(())
    }

    fn repeat_grant(&mut self, key: ChannelKey, now: Instant) -> WasmResult<()> {
        let Some(ch) = self.channels.get_mut(&key) else {
            return Ok(());
        };
        if !Grant::take_due(&mut ch.grant, now) {
            return Ok(());
        }
        ch.session.build_ack_frame_into(&mut self.ack_buf)?;
        queue_frame(
            &mut self.mesh,
            &mut self.wire_buf,
            &mut self.pending_outbound,
            (key.0, key.1),
            &self.ack_buf,
            now,
        );
        Ok(())
    }

    /// Gracefully close an `LNC1` channel and queue its `CLOSE` frame.
    pub fn close_channel(
        &mut self,
        peer_id: Id,
        scope: AppScope,
        channel_id: u32,
        now_ms: u64,
    ) -> WasmResult<usize> {
        let key = (peer_id, scope, channel_id);
        let Some(mut ch) = self.channels.remove(&key) else {
            return Ok(self.pending_outbound.len());
        };
        let now = instant_from_ms(now_ms);
        if let Ok(close_frame) = ch.session.close_frame() {
            queue_frame(
                &mut self.mesh,
                &mut self.wire_buf,
                &mut self.pending_outbound,
                (peer_id, scope),
                &close_frame,
                now,
            );
        }
        Ok(self.pending_outbound.len())
    }

    /// Explicitly reset a peer's transport path at `now_ms`, advancing its
    /// `path_revision` and fencing all active channels for that peer.
    pub fn reset_peer_path(&mut self, peer_id: Id, now_ms: u64) -> Vec<MeshEvent> {
        let now = instant_from_ms(now_ms);
        self.mesh.reset_peer_path_at(peer_id, now);
        let new_rev = self.effective_path_revision(peer_id).unwrap_or(0);
        let mut events = Vec::new();
        self.prune_channel_members(now, &mut events);
        let keys: Vec<ChannelKey> = self
            .channels
            .keys()
            .copied()
            .filter(|&(id, _, _)| id == peer_id)
            .collect();
        for key in keys {
            if let Some(mut ch) = self.channels.remove(&key)
                && let Some(reset) = ch.session.on_path_revision(new_rev)
            {
                events.push(reset_to_event(key.0, key.1, key.2, reset));
            }
        }
        self.tick_named(now, &mut events);
        events
    }

    /// Emit `BYE` frames for all connected peers and reset sessions cleanly.
    pub fn farewell(&mut self, now_ms: u64) -> WasmResult<usize> {
        let now = instant_from_ms(now_ms);
        self.close_all_named(now_ms);
        for datagram in self.mesh.farewell(now) {
            self.queue_datagram(datagram);
        }
        self.channels.clear();
        Ok(self.pending_outbound.len())
    }

    /// Drain all pending outbound encrypted `LNM1` datagrams.
    pub fn drain_outbound(&mut self) -> Vec<OutboundDatagram> {
        self.pending_outbound.drain(..).collect()
    }

    fn queue_datagram(&mut self, Datagram(address, bytes): Datagram) {
        // Managed UDP probes have no browser route. Only the mesh's designated
        // meeting datagrams can travel on a WebSocket leg.
        if self.managed_owner.is_none() || address == self.config.port_plan.switch_marker() {
            queue_packet(&mut self.pending_outbound, bytes);
        }
    }

    /// Number of currently queued outbound datagrams.
    pub fn pending_outbound_len(&self) -> usize {
        self.pending_outbound.len()
    }

    /// Why nothing can be sent now. A session repeats what it accepted until it
    /// arrives, so an error after that would make the caller send it twice.
    pub(crate) fn check_send(&self, peer_id: Id, scope: AppScope, now: Instant) -> WasmResult<()> {
        self.mesh.check_channel(peer_id, scope, now)?;
        if self.pending_outbound.len() >= MAX_OUTBOUND_DATAGRAMS {
            return Err(WasmError::capacity("outbound datagram queue is full"));
        }
        Ok(())
    }

    fn handle_inbound_channel_frame(
        &mut self,
        from: Id,
        scope: AppScope,
        path_revision: u64,
        body: &[u8],
        now: Instant,
        events: &mut Vec<MeshEvent>,
    ) -> WasmResult<()> {
        let frame = ChannelFrameRef::decode(body)?;
        let kind = frame.kind;
        let channel_id = frame.channel_id;
        let key = (from, scope, channel_id);

        if !self.channels.contains_key(&key) {
            if kind != FrameKind::Open {
                return Err(WasmError::from(leynet_core::Error::State));
            }
            if !self.granted(from, scope) || self.named.uses(from, scope) {
                return Err(WasmError::from(leynet_core::Error::Denied));
            }
            self.check_channel_limit()?;
            let session =
                ChannelSession::new(from, scope, path_revision, channel_id, self.default_profile)?
                    .with_congestion_control();
            self.channels.insert(
                key,
                ManagedChannel {
                    session,
                    retransmit_interval: self.default_profile.retransmit_interval,
                    max_retransmits: self.default_profile.max_retransmits,
                    pending_open: None,
                    grant: None,
                },
            );
        }

        let is_ack_or_data = matches!(kind, FrameKind::Ack | FrameKind::Data);
        self.ready_seqs.clear();
        let ch = self
            .channels
            .get_mut(&key)
            .ok_or_else(|| WasmError::from(leynet_core::Error::State))?;
        if is_ack_or_data {
            ch.pending_open = None;
        }
        // The session confirms what it accepts, so refuse first what there is no
        // room for. The peer sends it again.
        let room = MAX_INBOUND_MESSAGES.saturating_sub(self.inbound_messages.len());
        if kind == FrameKind::Data && !ch.session.can_receive(&frame, room) {
            return Err(WasmError::capacity("inbound channel message queue is full"));
        }
        let received =
            ch.session
                .receive_frame_step(frame, path_revision, now, &mut self.ready_seqs);
        let step = match received {
            Ok(step) => step,
            Err(error) if ch.session.is_active() => return Err(error.into()),
            Err(error) => {
                // What came cannot be taken, like a message over the limit. The
                // session has ended, so both sides need to hear of it.
                let (code, detail) = match error {
                    leynet_core::Error::Capacity => (2, "too many unfinished messages"),
                    _ => (1, "a message is longer than the receiver allows"),
                };
                if let Ok(frame) = ch.session.error_frame(code, detail) {
                    queue_frame(
                        &mut self.mesh,
                        &mut self.wire_buf,
                        &mut self.pending_outbound,
                        (from, scope),
                        &frame,
                        now,
                    );
                }
                self.channels.remove(&key);
                events.push(MeshEvent::ChannelFailed {
                    peer_id: from.text(),
                    scope: scope.wire_tag(),
                    channel_id,
                    error: error.code(),
                });
                return Ok(());
            }
        };

        match step {
            ChannelStepEvent::Opened => {
                ch.session.build_ack_frame_into(&mut self.ack_buf)?;
                queue_frame(
                    &mut self.mesh,
                    &mut self.wire_buf,
                    &mut self.pending_outbound,
                    (from, scope),
                    &self.ack_buf,
                    now,
                );
                events.push(MeshEvent::ChannelOpened {
                    peer_id: from.text(),
                    scope: scope.wire_tag(),
                    channel_id,
                    path_revision,
                });
            }
            ChannelStepEvent::Data { messages } => {
                // The acknowledgement below also carries the credit.
                ch.grant = None;
                for msg in messages {
                    self.inbound_messages.push_back(InboundChannelMessage {
                        peer_id: from,
                        scope: Some(scope),
                        channel_id,
                        stream_id: msg.stream_id,
                        is_mutation: msg.is_mutation,
                        payload: msg.payload,
                        expires_ms: 0,
                    });
                }
                ch.session.build_ack_frame_into(&mut self.ack_buf)?;
                queue_frame(
                    &mut self.mesh,
                    &mut self.wire_buf,
                    &mut self.pending_outbound,
                    (from, scope),
                    &self.ack_buf,
                    now,
                );
            }
            ChannelStepEvent::Acked => {
                for &(seq, _) in &self.ready_seqs {
                    if let Some(out_frame) = ch.session.take_for_transmit(seq, now) {
                        queue_frame(
                            &mut self.mesh,
                            &mut self.wire_buf,
                            &mut self.pending_outbound,
                            (from, scope),
                            out_frame,
                            now,
                        );
                    }
                }
            }
            ChannelStepEvent::StreamCancelled { stream_id } => {
                events.push(MeshEvent::StreamCancelled {
                    peer_id: from.text(),
                    scope: scope.wire_tag(),
                    channel_id,
                    stream_id,
                });
            }
            ChannelStepEvent::Closed => {
                self.channels.remove(&key);
                events.push(MeshEvent::ChannelClosed {
                    peer_id: from.text(),
                    scope: scope.wire_tag(),
                    channel_id,
                });
            }
            ChannelStepEvent::RemoteError { code, detail } => {
                self.channels.remove(&key);
                events.push(MeshEvent::ChannelRemoteError {
                    peer_id: from.text(),
                    scope: scope.wire_tag(),
                    channel_id,
                    code,
                    detail,
                });
            }
            ChannelStepEvent::ChannelReset(reset) => {
                self.channels.remove(&key);
                events.push(reset_to_event(from, scope, channel_id, reset));
            }
        }
        Ok(())
    }
}

/// A full queue loses a packet, as a network does. Whatever matters is repeated.
fn queue_packet(pending: &mut VecDeque<OutboundDatagram>, bytes: Vec<u8>) {
    if pending.len() < MAX_OUTBOUND_DATAGRAMS
        && let Ok(peer_id) = packet_destination(&bytes)
    {
        pending.push_back(OutboundDatagram { peer_id, bytes });
    }
}

/// Like [`queue_packet`], for a frame that a session repeats until it arrives.
pub(crate) fn queue_frame(
    mesh: &mut Mesh,
    wire_buf: &mut [u8; DATAGRAM],
    pending: &mut VecDeque<OutboundDatagram>,
    (peer_id, scope): (Id, AppScope),
    frame: &[u8],
    now: Instant,
) {
    if pending.len() < MAX_OUTBOUND_DATAGRAMS
        && let Ok((_, _, len)) = mesh.send_channel_frame_into(peer_id, scope, frame, now, wire_buf)
    {
        queue_packet(pending, wire_buf[..len].to_vec());
    }
}

fn normalize_contact_input(input: WasmContactInput) -> WasmResult<WasmContactInput> {
    let trimmed_name = input.name.trim();
    if trimmed_name.is_empty()
        || trimmed_name.len() > 64
        || trimmed_name.chars().any(char::is_control)
    {
        return Err(WasmError::from(leynet_core::Error::Configuration));
    }
    let validated = crate::identity::validate_contact_card(&input.card)?;
    Ok(WasmContactInput {
        name: trimmed_name.to_owned(),
        card: validated.card,
        access: input.access,
    })
}

fn build_core_mesh(
    secret: [u8; 32],
    config: &MeshConfig,
    contacts: &BTreeMap<Id, WasmContactInput>,
    app_scopes: &BTreeMap<Id, BTreeSet<AppScope>>,
) -> WasmResult<Mesh> {
    let identity = Identity::from_secret(secret)?;
    let switch_marker = config.port_plan.switch_marker();
    let core_contacts: Vec<Contact> = contacts
        .values()
        .map(|c| Contact {
            name: c.name.clone(),
            card: c.card.clone(),
            access: c.access,
            automatic: false,
            endpoint: Some(switch_marker),
            via: None,
            meet: None,
        })
        .collect();
    let mut mesh = Mesh::new(identity, core_contacts, config.clone())?;
    for (&peer_id, scopes) in app_scopes {
        for &scope in scopes {
            mesh.grant_app_scope(peer_id, scope)?;
        }
    }
    Ok(mesh)
}

fn reset_to_event(
    peer_id: Id,
    scope: AppScope,
    channel_id: u32,
    reset: ChannelResetInfo,
) -> MeshEvent {
    MeshEvent::ChannelReset {
        peer_id: peer_id.text(),
        scope: scope.wire_tag(),
        channel_id,
        old_revision: reset.old_revision,
        new_revision: reset.new_revision,
        inflight_streams: reset
            .inflight_streams
            .into_iter()
            .map(|s| ResetStreamInfo {
                stream_id: s.stream_id,
                is_mutation: s.is_mutation,
            })
            .collect(),
    }
}
