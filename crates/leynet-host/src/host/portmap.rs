//! Optional bounded LAN gateway port mapping (PCP RFC 6887, NAT-PMP RFC 6886,
//! and UPnP-IGD) to establish direct UDP paths through consumer routers.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::str::FromStr;
use std::time::{Duration, Instant};

use crate::platform::{LocalIpProvider, RouteTableIpProvider};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{Instant as TokioInstant, timeout, timeout_at};

const PCP_NATPMP_PORT: u16 = 5351;
const SSDP_MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
const SSDP_PORT: u16 = 1900;

const PCP_VERSION: u8 = 2;
const PCP_OPCODE_MAP: u8 = 1;
const PCP_OPCODE_MAP_RESPONSE: u8 = 0x81;
const PCP_RESULT_SUCCESS: u8 = 0;
const PCP_PROTOCOL_UDP: u8 = 17;
const PCP_MAP_LEN: usize = 60;
const PCP_MAX_PACKET_LEN: usize = 1100;

const NATPMP_VERSION: u8 = 0;
const NATPMP_OPCODE_EXTERNAL_ADDR: u8 = 0;
const NATPMP_OPCODE_MAP_UDP: u8 = 1;
const NATPMP_OPCODE_EXTERNAL_ADDR_RESPONSE: u8 = 128;
const NATPMP_OPCODE_MAP_UDP_RESPONSE: u8 = 129;
const NATPMP_RESULT_SUCCESS: u16 = 0;
const NATPMP_EXTERNAL_RESPONSE_LEN: usize = 12;
const NATPMP_MAP_RESPONSE_LEN: usize = 16;

const DEFAULT_LEASE_SECS: u32 = 300;
const MIN_LEASE_SECS: u32 = 60;
const MAX_LEASE_SECS: u32 = 3600;
const MIN_RENEW_LEAD: Duration = Duration::from_secs(30);

const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_millis(1_000);
const MIN_PROBE_TIMEOUT: Duration = Duration::from_millis(50);
const MAX_PROBE_TIMEOUT: Duration = Duration::from_millis(1_500);
const MAX_RELEASE_UDP_WAIT: Duration = Duration::from_millis(200);

const MAX_SSDP_PACKETS: usize = 32;
const MAX_SSDP_PACKET_BYTES: usize = 4096;
const MAX_URL_LEN: usize = 512;
const MAX_HTTP_HEADER_BYTES: usize = 8 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 64 * 1024;
const MAX_CHUNKED_RAW_BYTES: usize = MAX_HTTP_BODY_BYTES + 8 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 128;

const UPNP_WANIP_V2: &str = "urn:schemas-upnp-org:service:WANIPConnection:2";
const UPNP_WANIP_V1: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";
const UPNP_WANPPP_V1: &str = "urn:schemas-upnp-org:service:WANPPPConnection:1";

/// Active external UDP mapping leased from a LAN gateway.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lease {
    pub external: SocketAddrV4,
    pub protocol: Protocol,
    pub gateway: Ipv4Addr,
    pub expires_at: Instant,
    pub lifetime: Duration,
}

/// Port-mapping protocol that produced a [`Lease`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Pcp,
    NatPmp,
    UpnpIgd,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pcp => f.write_str("PCP"),
            Self::NatPmp => f.write_str("NAT-PMP"),
            Self::UpnpIgd => f.write_str("UPnP-IGD"),
        }
    }
}

/// Result of a bounded, non-persistent LAN gateway port-mapping probe.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GatewayProbe {
    pub local_ipv4: Option<Ipv4Addr>,
    pub gateway: Option<Ipv4Addr>,
    pub protocol: Option<Protocol>,
    pub external: Option<SocketAddrV4>,
}

/// Detect the default LAN IPv4 gateway and perform a bounded PCP/NAT-PMP/UPnP
/// reachability probe on an ephemeral UDP port, releasing any temporary test
/// lease before returning.
pub async fn probe_gateway(probe_timeout: Duration) -> GatewayProbe {
    let clamped = probe_timeout.clamp(MIN_PROBE_TIMEOUT, MAX_PROBE_TIMEOUT);
    let Some(local_ipv4) = RouteTableIpProvider.local_ipv4() else {
        return GatewayProbe::default();
    };
    let gateway = detect_gateway_ipv4(local_ipv4).await;
    let Ok(ephemeral) = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).await else {
        return GatewayProbe {
            local_ipv4: Some(local_ipv4),
            gateway,
            protocol: None,
            external: None,
        };
    };
    let Ok(SocketAddr::V4(bound)) = ephemeral.local_addr() else {
        return GatewayProbe {
            local_ipv4: Some(local_ipv4),
            gateway,
            protocol: None,
            external: None,
        };
    };
    let mut mapper = PortMapper::new(bound.port()).with_probe_timeout(clamped);
    let lease = mapper.poll(Instant::now(), Some(local_ipv4)).await;
    if lease.is_some() {
        mapper.release().await;
    }
    drop(ephemeral);
    GatewayProbe {
        local_ipv4: Some(local_ipv4),
        gateway: lease.map(|l| l.gateway).or(gateway),
        protocol: lease.map(|l| l.protocol),
        external: lease.map(|l| l.external),
    }
}

/// Deterministic variant of [`probe_gateway`] pinned to explicit gateway
/// endpoints, releasing any temporary lease immediately.
pub async fn probe_gateway_with_endpoints(
    local_ipv4: Ipv4Addr,
    gateway_pcp_natpmp: SocketAddrV4,
    ssdp_target: Option<SocketAddrV4>,
    probe_timeout: Duration,
) -> GatewayProbe {
    let clamped = probe_timeout.clamp(MIN_PROBE_TIMEOUT, MAX_PROBE_TIMEOUT);
    let gateway = *gateway_pcp_natpmp.ip();
    let bind_ip = if gateway.is_loopback() {
        Ipv4Addr::LOCALHOST
    } else {
        Ipv4Addr::UNSPECIFIED
    };
    let Ok(ephemeral) = UdpSocket::bind(SocketAddrV4::new(bind_ip, 0)).await else {
        return GatewayProbe {
            local_ipv4: Some(local_ipv4),
            gateway: Some(gateway),
            protocol: None,
            external: None,
        };
    };
    let Ok(SocketAddr::V4(bound)) = ephemeral.local_addr() else {
        return GatewayProbe {
            local_ipv4: Some(local_ipv4),
            gateway: Some(gateway),
            protocol: None,
            external: None,
        };
    };
    let mut mapper = PortMapper::with_endpoints(bound.port(), gateway_pcp_natpmp, ssdp_target)
        .with_probe_timeout(clamped);
    let lease = mapper.poll(Instant::now(), Some(local_ipv4)).await;
    if lease.is_some() {
        mapper.release().await;
    }
    drop(ephemeral);
    GatewayProbe {
        local_ipv4: Some(local_ipv4),
        gateway: Some(lease.map_or(gateway, |l| l.gateway)),
        protocol: lease.map(|l| l.protocol),
        external: lease.map(|l| l.external),
    }
}

/// Exercise every untrusted gateway parser in this module for fuzzing.
#[doc(hidden)]
pub fn fuzz_parsers(bytes: &[u8]) {
    let mut nonce = [0u8; 12];
    if let Some(prefix) = bytes.get(..12) {
        nonce.copy_from_slice(prefix);
    }
    let port = bytes
        .get(..2)
        .and_then(|s| s.try_into().ok())
        .map(u16::from_be_bytes)
        .unwrap_or(51820);

    let _ = parse_pcp_map_response(bytes, nonce, port);
    if bytes.len() >= 12 {
        let _ = parse_pcp_map_response(&bytes[12..], nonce, port);
    }
    let _ = parse_natpmp_external_response(bytes);
    let _ = parse_natpmp_map_response(bytes, port);
    let _ = parse_http_response_headers(bytes, MAX_HTTP_BODY_BYTES);
    let _ = parse_upnp_description(bytes);
    let _ = parse_soap_external_ip(bytes);
    let _ = soap_has_fault(bytes);

    let gateway = Ipv4Addr::new(192, 168, 1, 1);
    let base = HttpEndpoint {
        host: gateway,
        port: 5000,
        path: "/rootDesc.xml".into(),
    };
    if let Some(loc) = parse_ssdp_location(bytes) {
        let _ = parse_and_validate_http_url(loc, gateway, gateway, false);
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        let _ = parse_and_validate_http_url(text, gateway, gateway, false);
        let _ = resolve_control_endpoint(&base, Some(text), text, gateway, false);
        let _ = resolve_control_endpoint(&base, None, text, gateway, false);
        let _ = parse_proc_net_route(text);
        let _ = parse_macos_route_output(text);
        let _ = parse_windows_route_output(text, Ipv4Addr::new(192, 168, 1, 42));
    }
}

#[derive(Clone, Copy, Debug)]
struct OverrideEndpoints {
    pcp_natpmp: SocketAddrV4,
    ssdp: Option<SocketAddrV4>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct HttpEndpoint {
    host: Ipv4Addr,
    port: u16,
    path: String,
}

enum ActiveProtocolState {
    Pcp {
        gateway_addr: SocketAddrV4,
        local_ipv4: Ipv4Addr,
        nonce: [u8; 12],
    },
    NatPmp {
        gateway_addr: SocketAddrV4,
    },
    UpnpIgd {
        control: HttpEndpoint,
        service_type: &'static str,
        external_port: u16,
    },
}

struct ActiveLease {
    lease: Lease,
    renew_at: Instant,
    protocol_state: ActiveProtocolState,
}

#[derive(Default)]
struct State {
    local_ipv4: Option<Ipv4Addr>,
    lease: Option<ActiveLease>,
    last_protocol: Option<Protocol>,
    failures: u32,
    next_retry: Option<Instant>,
}

/// Bounded asynchronous port-mapping state machine for one local UDP port.
pub struct PortMapper {
    local_port: u16,
    override_endpoints: Option<OverrideEndpoints>,
    probe_timeout: Duration,
    state: State,
}

impl PortMapper {
    /// Create a mapper for `local_port` using automatic LAN gateway detection.
    pub fn new(local_port: u16) -> Self {
        Self {
            local_port,
            override_endpoints: None,
            probe_timeout: DEFAULT_PROBE_TIMEOUT,
            state: State::default(),
        }
    }

    /// Create a mapper pinned to explicit gateway PCP/NAT-PMP and optional SSDP
    /// endpoints. Loopback gateways are permitted only through this constructor.
    pub fn with_endpoints(
        local_port: u16,
        gateway_pcp_natpmp: SocketAddrV4,
        ssdp_target: Option<SocketAddrV4>,
    ) -> Self {
        Self {
            local_port,
            override_endpoints: Some(OverrideEndpoints {
                pcp_natpmp: gateway_pcp_natpmp,
                ssdp: ssdp_target,
            }),
            probe_timeout: DEFAULT_PROBE_TIMEOUT,
            state: State::default(),
        }
    }

    /// Override the per-probe socket timeout, clamped to `50ms..=1500ms`.
    pub fn with_probe_timeout(mut self, timeout_duration: Duration) -> Self {
        self.probe_timeout = timeout_duration.clamp(MIN_PROBE_TIMEOUT, MAX_PROBE_TIMEOUT);
        self
    }

    /// Poll the mapping state machine, returning an active [`Lease`] when one
    /// is cached or freshly acquired/renewed.
    pub async fn poll(&mut self, now: Instant, local_ipv4: Option<Ipv4Addr>) -> Option<Lease> {
        if self.local_port == 0 {
            return None;
        }
        let Some(local_v4) = local_ipv4 else {
            self.state.local_ipv4 = None;
            self.state.lease = None;
            self.state.failures = 0;
            self.state.next_retry = None;
            return None;
        };

        if self.state.local_ipv4 != Some(local_v4) {
            self.state.local_ipv4 = Some(local_v4);
            self.state.lease = None;
            self.state.last_protocol = None;
            self.state.failures = 0;
            self.state.next_retry = None;
        }

        if let Some(active) = &self.state.lease {
            if now < active.renew_at {
                return Some(active.lease);
            }
            if now >= active.lease.expires_at {
                self.state.lease = None;
            }
        }

        if self.state.next_retry.is_some_and(|retry| now < retry) {
            return self
                .state
                .lease
                .as_ref()
                .filter(|active| now < active.lease.expires_at)
                .map(|active| active.lease);
        }

        let Some(targets) = self.resolve_targets(local_v4).await else {
            self.record_failure(now);
            return self
                .state
                .lease
                .as_ref()
                .filter(|active| now < active.lease.expires_at)
                .map(|active| active.lease);
        };

        let existing_pcp_nonce = match self.state.lease.as_ref().map(|a| &a.protocol_state) {
            Some(ActiveProtocolState::Pcp { nonce, .. }) => Some(*nonce),
            _ => None,
        };
        let existing_upnp = match self.state.lease.as_ref().map(|a| &a.protocol_state) {
            Some(ActiveProtocolState::UpnpIgd {
                control,
                service_type,
                ..
            }) => Some((control.clone(), *service_type)),
            _ => None,
        };

        for protocol in protocol_order(self.state.last_protocol) {
            let acquired = match protocol {
                Protocol::Pcp => {
                    probe_pcp(
                        targets.pcp_natpmp,
                        local_v4,
                        self.local_port,
                        existing_pcp_nonce,
                        self.probe_timeout,
                    )
                    .await
                }
                Protocol::NatPmp => {
                    probe_natpmp(targets.pcp_natpmp, self.local_port, self.probe_timeout).await
                }
                Protocol::UpnpIgd => match targets.ssdp {
                    Some(ssdp_target) => {
                        probe_upnp(
                            targets.gateway,
                            ssdp_target,
                            local_v4,
                            self.local_port,
                            targets.allow_loopback,
                            existing_upnp.as_ref(),
                            self.probe_timeout,
                        )
                        .await
                    }
                    None => None,
                },
            };

            if let Some(outcome) = acquired {
                let lease = Lease {
                    external: outcome.external,
                    protocol,
                    gateway: targets.gateway,
                    expires_at: now + outcome.lifetime,
                    lifetime: outcome.lifetime,
                };
                let renew_at = compute_renew_at(now, outcome.lifetime);
                self.state.lease = Some(ActiveLease {
                    lease,
                    renew_at,
                    protocol_state: outcome.protocol_state,
                });
                self.state.last_protocol = Some(protocol);
                self.state.failures = 0;
                self.state.next_retry = None;
                return Some(lease);
            }
        }

        self.record_failure(now);
        self.state
            .lease
            .as_ref()
            .filter(|active| now < active.lease.expires_at)
            .map(|active| active.lease)
    }

    /// Best-effort release of any currently active port mapping.
    pub async fn release(&mut self) {
        self.state.failures = 0;
        self.state.next_retry = None;
        let Some(active) = self.state.lease.take() else {
            return;
        };
        let udp_wait = self.probe_timeout.min(MAX_RELEASE_UDP_WAIT);
        match active.protocol_state {
            ActiveProtocolState::Pcp {
                gateway_addr,
                local_ipv4,
                nonce,
            } => {
                release_pcp(gateway_addr, local_ipv4, self.local_port, nonce, udp_wait).await;
            }
            ActiveProtocolState::NatPmp { gateway_addr } => {
                release_natpmp(gateway_addr, self.local_port, udp_wait).await;
            }
            ActiveProtocolState::UpnpIgd {
                control,
                service_type,
                external_port,
            } => {
                let _ = soap_delete_port_mapping(
                    &control,
                    service_type,
                    external_port,
                    self.probe_timeout,
                )
                .await;
            }
        }
    }

    fn record_failure(&mut self, now: Instant) {
        self.state.failures = self.state.failures.saturating_add(1);
        self.state.next_retry = Some(now + retry_backoff(self.state.failures));
    }

    async fn resolve_targets(&self, local_ipv4: Ipv4Addr) -> Option<ResolvedTargets> {
        if let Some(ov) = self.override_endpoints {
            let gateway = *ov.pcp_natpmp.ip();
            let allow_loopback = gateway.is_loopback();
            if !is_allowed_gateway_ip(gateway, allow_loopback) {
                return None;
            }
            return Some(ResolvedTargets {
                gateway,
                pcp_natpmp: ov.pcp_natpmp,
                ssdp: ov.ssdp,
                allow_loopback,
            });
        }

        let gateway = detect_gateway_ipv4(local_ipv4).await?;
        if !is_allowed_gateway_ip(gateway, false) {
            return None;
        }
        Some(ResolvedTargets {
            gateway,
            pcp_natpmp: SocketAddrV4::new(gateway, PCP_NATPMP_PORT),
            ssdp: Some(SocketAddrV4::new(SSDP_MULTICAST_ADDR, SSDP_PORT)),
            allow_loopback: false,
        })
    }
}

struct ResolvedTargets {
    gateway: Ipv4Addr,
    pcp_natpmp: SocketAddrV4,
    ssdp: Option<SocketAddrV4>,
    allow_loopback: bool,
}

struct ProbeOutcome {
    external: SocketAddrV4,
    lifetime: Duration,
    protocol_state: ActiveProtocolState,
}

fn protocol_order(preferred: Option<Protocol>) -> [Protocol; 3] {
    match preferred {
        Some(Protocol::Pcp) | None => [Protocol::Pcp, Protocol::NatPmp, Protocol::UpnpIgd],
        Some(Protocol::NatPmp) => [Protocol::NatPmp, Protocol::Pcp, Protocol::UpnpIgd],
        Some(Protocol::UpnpIgd) => [Protocol::UpnpIgd, Protocol::Pcp, Protocol::NatPmp],
    }
}

fn retry_backoff(failures: u32) -> Duration {
    match failures {
        0 | 1 => Duration::from_secs(30),
        2 => Duration::from_secs(60),
        3 => Duration::from_secs(180),
        _ => Duration::from_secs(300),
    }
}

fn clamp_lifetime(secs: u32) -> Duration {
    Duration::from_secs(u64::from(secs.clamp(MIN_LEASE_SECS, MAX_LEASE_SECS)))
}

fn compute_renew_at(now: Instant, lifetime: Duration) -> Instant {
    let expires_at = now + lifetime;
    let lead = (lifetime / 2).max(MIN_RENEW_LEAD);
    expires_at.checked_sub(lead).unwrap_or(now)
}

fn is_valid_external_ipv4(ip: Ipv4Addr) -> bool {
    let first = ip.octets()[0];
    !(ip.is_unspecified()
        || first == 0
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_link_local()
        || first >= 240)
}

fn is_allowed_gateway_ip(ip: Ipv4Addr, allow_loopback: bool) -> bool {
    ip.is_private() || (allow_loopback && ip.is_loopback())
}

// ---------------------------------------------------------------------------
// Default IPv4 gateway detection
// ---------------------------------------------------------------------------

async fn detect_gateway_ipv4(local_ipv4: Ipv4Addr) -> Option<Ipv4Addr> {
    #[cfg(target_os = "linux")]
    if let Some(gw) = detect_linux_gateway().await
        && gw != local_ipv4
    {
        return Some(gw);
    }

    #[cfg(target_os = "macos")]
    if let Some(gw) = detect_macos_gateway().await
        && gw != local_ipv4
    {
        return Some(gw);
    }

    #[cfg(target_os = "windows")]
    if let Some(gw) = detect_windows_gateway(local_ipv4).await
        && gw != local_ipv4
    {
        return Some(gw);
    }

    fallback_gateway(local_ipv4)
}

fn fallback_gateway(local_ipv4: Ipv4Addr) -> Option<Ipv4Addr> {
    if !local_ipv4.is_private() {
        return None;
    }
    let [a, b, c, d] = local_ipv4.octets();
    if d == 1 {
        return None;
    }
    Some(Ipv4Addr::new(a, b, c, 1))
}

#[cfg(target_os = "linux")]
async fn detect_linux_gateway() -> Option<Ipv4Addr> {
    let file = tokio::fs::File::open("/proc/net/route").await.ok()?;
    let mut limited = file.take(MAX_HTTP_BODY_BYTES as u64);
    let mut bytes = Vec::new();
    limited.read_to_end(&mut bytes).await.ok()?;
    let content = std::str::from_utf8(&bytes).ok()?;
    parse_proc_net_route(content)
}

fn parse_proc_net_route(content: &str) -> Option<Ipv4Addr> {
    const RTF_UP_GATEWAY: u32 = 0x0003;
    let mut best: Option<(u32, Ipv4Addr)> = None;
    for line in content.lines().skip(1) {
        let mut cols = line.split_ascii_whitespace();
        let (
            Some(_iface),
            Some(dest),
            Some(gw_hex),
            Some(flags_hex),
            Some(_refcnt),
            Some(_use),
            Some(metric_str),
            Some(mask),
        ) = (
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
        )
        else {
            continue;
        };
        if dest != "00000000" || mask != "00000000" || gw_hex.len() != 8 {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(flags_hex, 16) else {
            continue;
        };
        if (flags & RTF_UP_GATEWAY) != RTF_UP_GATEWAY {
            continue;
        }
        let Ok(raw) = u32::from_str_radix(gw_hex, 16) else {
            continue;
        };
        let ip = Ipv4Addr::from(raw.to_le_bytes());
        if !ip.is_private() {
            continue;
        }
        let metric = metric_str.parse::<u32>().unwrap_or(u32::MAX);
        if best.is_none_or(|(best_metric, _)| metric < best_metric) {
            best = Some((metric, ip));
        }
    }
    best.map(|(_, ip)| ip)
}

#[cfg(target_os = "macos")]
async fn detect_macos_gateway() -> Option<Ipv4Addr> {
    use std::io::Read;
    use std::process::{Command, Stdio};

    let task = tokio::task::spawn_blocking(|| {
        let mut child = Command::new("/sbin/route")
            .args(["-n", "get", "default"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let deadline = Instant::now() + Duration::from_millis(500);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    if !status.success() {
                        return None;
                    }
                    let mut stdout = child.stdout.take()?;
                    let mut buf = Vec::new();
                    let _ = stdout.by_ref().take(8192).read_to_end(&mut buf);
                    let text = std::str::from_utf8(&buf).ok()?;
                    return parse_macos_route_output(text);
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return None;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
        }
    });

    timeout(Duration::from_millis(550), task).await.ok()?.ok()?
}

fn parse_macos_route_output(output: &str) -> Option<Ipv4Addr> {
    for line in output.lines() {
        if let Some(rest) = line.trim().strip_prefix("gateway:") {
            let candidate = rest.trim();
            if let Ok(ip) = Ipv4Addr::from_str(candidate)
                && ip.is_private()
            {
                return Some(ip);
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
async fn detect_windows_gateway(local_ipv4: Ipv4Addr) -> Option<Ipv4Addr> {
    use std::io::Read;
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const MAX_ROUTE_OUTPUT_BYTES: u64 = 64 * 1024;

    let task = tokio::task::spawn_blocking(move || {
        let route_bin = std::env::var_os("SystemRoot")
            .map(|root| PathBuf::from(root).join("System32").join("route.exe"))
            .filter(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from("route.exe"));
        let mut child = Command::new(route_bin)
            .args(["print", "-4", "0.0.0.0"])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let mut stdout = child.stdout.take()?;
        let reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout
                .by_ref()
                .take(MAX_ROUTE_OUTPUT_BYTES)
                .read_to_end(&mut buf);
            buf
        });
        let deadline = Instant::now() + Duration::from_millis(500);
        let ok = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status.success(),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break false;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break false;
                }
            }
        };
        let buf = reader.join().ok()?;
        if !ok {
            return None;
        }
        // `route.exe` uses the active OEM code page for localized headings; lossy
        // decoding keeps every ASCII IPv4 route row intact on any Windows locale.
        let text = String::from_utf8_lossy(&buf);
        parse_windows_route_output(&text, local_ipv4)
    });

    timeout(Duration::from_millis(550), task).await.ok()?.ok()?
}

fn parse_windows_route_output(output: &str, local_ipv4: Ipv4Addr) -> Option<Ipv4Addr> {
    let mut best_for_iface: Option<(u32, Ipv4Addr)> = None;
    let mut best_any: Option<(u32, Ipv4Addr)> = None;

    for line in output.lines() {
        let mut cols = line.split_ascii_whitespace();
        let (Some(dest), Some(mask), Some(gw_str), Some(iface_str), Some(metric_str), None) = (
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
        ) else {
            continue;
        };
        if dest != "0.0.0.0" || mask != "0.0.0.0" {
            continue;
        }
        let Ok(gw) = Ipv4Addr::from_str(gw_str) else {
            continue;
        };
        let Ok(iface) = Ipv4Addr::from_str(iface_str) else {
            continue;
        };
        let Ok(metric) = metric_str.parse::<u32>() else {
            continue;
        };
        if !gw.is_private() || gw == iface || gw == local_ipv4 {
            continue;
        }
        if iface == local_ipv4 && best_for_iface.is_none_or(|(best_metric, _)| metric < best_metric)
        {
            best_for_iface = Some((metric, gw));
        }
        if best_any.is_none_or(|(best_metric, _)| metric < best_metric) {
            best_any = Some((metric, gw));
        }
    }

    best_for_iface.or(best_any).map(|(_, ip)| ip)
}

// ---------------------------------------------------------------------------
// RFC 6887 PCP v2
// ---------------------------------------------------------------------------

fn encode_pcp_map_request(
    local_ipv4: Ipv4Addr,
    local_port: u16,
    suggested_external_port: u16,
    lifetime_secs: u32,
    nonce: [u8; 12],
) -> [u8; PCP_MAP_LEN] {
    let mut pkt = [0u8; PCP_MAP_LEN];
    pkt[0] = PCP_VERSION;
    pkt[1] = PCP_OPCODE_MAP;
    pkt[4..8].copy_from_slice(&lifetime_secs.to_be_bytes());
    pkt[8..24].copy_from_slice(&local_ipv4.to_ipv6_mapped().octets());
    pkt[24..36].copy_from_slice(&nonce);
    pkt[36] = PCP_PROTOCOL_UDP;
    pkt[40..42].copy_from_slice(&local_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&suggested_external_port.to_be_bytes());
    pkt[44..60].copy_from_slice(&Ipv4Addr::UNSPECIFIED.to_ipv6_mapped().octets());
    pkt
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParsedMapping {
    external: SocketAddrV4,
    lifetime: Duration,
}

fn parse_pcp_map_response(
    buf: &[u8],
    expected_nonce: [u8; 12],
    expected_local_port: u16,
) -> Option<ParsedMapping> {
    if buf.len() < PCP_MAP_LEN || buf.len() > PCP_MAX_PACKET_LEN || !buf.len().is_multiple_of(4) {
        return None;
    }
    if buf[0] != PCP_VERSION || buf[1] != PCP_OPCODE_MAP_RESPONSE || buf[3] != PCP_RESULT_SUCCESS {
        return None;
    }
    let lifetime_bytes: [u8; 4] = buf.get(4..8)?.try_into().ok()?;
    let lifetime_secs = u32::from_be_bytes(lifetime_bytes);
    if lifetime_secs == 0 {
        return None;
    }
    if buf.get(24..36)? != expected_nonce.as_slice() {
        return None;
    }
    if *buf.get(36)? != PCP_PROTOCOL_UDP {
        return None;
    }
    let internal_port = u16::from_be_bytes(buf.get(40..42)?.try_into().ok()?);
    if internal_port != expected_local_port {
        return None;
    }
    let external_port = u16::from_be_bytes(buf.get(42..44)?.try_into().ok()?);
    if external_port == 0 {
        return None;
    }
    let ext_ip_bytes: [u8; 16] = buf.get(44..60)?.try_into().ok()?;
    let ext_ip = Ipv6Addr::from(ext_ip_bytes).to_ipv4_mapped()?;
    if !is_valid_external_ipv4(ext_ip) {
        return None;
    }
    Some(ParsedMapping {
        external: SocketAddrV4::new(ext_ip, external_port),
        lifetime: clamp_lifetime(lifetime_secs),
    })
}

async fn bind_connected_udp(target: SocketAddrV4) -> Option<UdpSocket> {
    let bind_ip = if target.ip().is_loopback() {
        Ipv4Addr::LOCALHOST
    } else {
        Ipv4Addr::UNSPECIFIED
    };
    let socket = UdpSocket::bind(SocketAddrV4::new(bind_ip, 0)).await.ok()?;
    socket.connect(target).await.ok()?;
    Some(socket)
}

async fn probe_pcp(
    gateway_addr: SocketAddrV4,
    local_ipv4: Ipv4Addr,
    local_port: u16,
    existing_nonce: Option<[u8; 12]>,
    probe_timeout: Duration,
) -> Option<ProbeOutcome> {
    let nonce = match existing_nonce {
        Some(n) => n,
        None => crate::random::<12>().ok()?,
    };
    let socket = bind_connected_udp(gateway_addr).await?;
    let request = encode_pcp_map_request(
        local_ipv4,
        local_port,
        local_port,
        DEFAULT_LEASE_SECS,
        nonce,
    );
    timeout(probe_timeout, socket.send(&request))
        .await
        .ok()?
        .ok()?;
    let mut buf = [0u8; PCP_MAX_PACKET_LEN + 4];
    let n = timeout(probe_timeout, socket.recv(&mut buf))
        .await
        .ok()?
        .ok()?;
    let parsed = parse_pcp_map_response(buf.get(..n)?, nonce, local_port)?;
    Some(ProbeOutcome {
        external: parsed.external,
        lifetime: parsed.lifetime,
        protocol_state: ActiveProtocolState::Pcp {
            gateway_addr,
            local_ipv4,
            nonce,
        },
    })
}

async fn release_pcp(
    gateway_addr: SocketAddrV4,
    local_ipv4: Ipv4Addr,
    local_port: u16,
    nonce: [u8; 12],
    wait: Duration,
) {
    let Some(socket) = bind_connected_udp(gateway_addr).await else {
        return;
    };
    let request = encode_pcp_map_request(local_ipv4, local_port, 0, 0, nonce);
    if timeout(wait, socket.send(&request)).await.is_err() {
        return;
    }
    let mut buf = [0u8; PCP_MAX_PACKET_LEN];
    let _ = timeout(wait, socket.recv(&mut buf)).await;
}

// ---------------------------------------------------------------------------
// RFC 6886 NAT-PMP
// ---------------------------------------------------------------------------

fn encode_natpmp_external_request() -> [u8; 2] {
    [NATPMP_VERSION, NATPMP_OPCODE_EXTERNAL_ADDR]
}

fn parse_natpmp_external_response(buf: &[u8]) -> Option<Ipv4Addr> {
    if buf.len() != NATPMP_EXTERNAL_RESPONSE_LEN {
        return None;
    }
    if buf[0] != NATPMP_VERSION || buf[1] != NATPMP_OPCODE_EXTERNAL_ADDR_RESPONSE {
        return None;
    }
    let result = u16::from_be_bytes(buf.get(2..4)?.try_into().ok()?);
    if result != NATPMP_RESULT_SUCCESS {
        return None;
    }
    let ip_bytes: [u8; 4] = buf.get(8..12)?.try_into().ok()?;
    let ip = Ipv4Addr::from(ip_bytes);
    is_valid_external_ipv4(ip).then_some(ip)
}

fn encode_natpmp_map_request(
    local_port: u16,
    suggested_external_port: u16,
    lifetime_secs: u32,
) -> [u8; 12] {
    let mut pkt = [0u8; 12];
    pkt[0] = NATPMP_VERSION;
    pkt[1] = NATPMP_OPCODE_MAP_UDP;
    pkt[4..6].copy_from_slice(&local_port.to_be_bytes());
    pkt[6..8].copy_from_slice(&suggested_external_port.to_be_bytes());
    pkt[8..12].copy_from_slice(&lifetime_secs.to_be_bytes());
    pkt
}

fn parse_natpmp_map_response(buf: &[u8], expected_local_port: u16) -> Option<(u16, Duration)> {
    if buf.len() != NATPMP_MAP_RESPONSE_LEN {
        return None;
    }
    if buf[0] != NATPMP_VERSION || buf[1] != NATPMP_OPCODE_MAP_UDP_RESPONSE {
        return None;
    }
    let result = u16::from_be_bytes(buf.get(2..4)?.try_into().ok()?);
    if result != NATPMP_RESULT_SUCCESS {
        return None;
    }
    let internal_port = u16::from_be_bytes(buf.get(8..10)?.try_into().ok()?);
    if internal_port != expected_local_port {
        return None;
    }
    let external_port = u16::from_be_bytes(buf.get(10..12)?.try_into().ok()?);
    if external_port == 0 {
        return None;
    }
    let lifetime_secs = u32::from_be_bytes(buf.get(12..16)?.try_into().ok()?);
    if lifetime_secs == 0 {
        return None;
    }
    Some((external_port, clamp_lifetime(lifetime_secs)))
}

async fn probe_natpmp(
    gateway_addr: SocketAddrV4,
    local_port: u16,
    probe_timeout: Duration,
) -> Option<ProbeOutcome> {
    let socket = bind_connected_udp(gateway_addr).await?;
    let deadline = TokioInstant::now() + probe_timeout;

    let ext_req = encode_natpmp_external_request();
    timeout_at(deadline, socket.send(&ext_req))
        .await
        .ok()?
        .ok()?;
    let mut buf = [0u8; 64];
    let n = timeout_at(deadline, socket.recv(&mut buf))
        .await
        .ok()?
        .ok()?;
    let external_ip = parse_natpmp_external_response(buf.get(..n)?)?;

    let map_req = encode_natpmp_map_request(local_port, local_port, DEFAULT_LEASE_SECS);
    timeout_at(deadline, socket.send(&map_req))
        .await
        .ok()?
        .ok()?;
    let n = timeout_at(deadline, socket.recv(&mut buf))
        .await
        .ok()?
        .ok()?;
    let (external_port, lifetime) = parse_natpmp_map_response(buf.get(..n)?, local_port)?;

    Some(ProbeOutcome {
        external: SocketAddrV4::new(external_ip, external_port),
        lifetime,
        protocol_state: ActiveProtocolState::NatPmp { gateway_addr },
    })
}

async fn release_natpmp(gateway_addr: SocketAddrV4, local_port: u16, wait: Duration) {
    let Some(socket) = bind_connected_udp(gateway_addr).await else {
        return;
    };
    let req = encode_natpmp_map_request(local_port, 0, 0);
    if timeout(wait, socket.send(&req)).await.is_err() {
        return;
    }
    let mut buf = [0u8; 64];
    let _ = timeout(wait, socket.recv(&mut buf)).await;
}

// ---------------------------------------------------------------------------
// UPnP-IGD (SSDP M-SEARCH + bounded XML/SOAP)
// ---------------------------------------------------------------------------

const SSDP_MSEARCH_REQUEST: &[u8] = concat!(
    "M-SEARCH * HTTP/1.1\r\n",
    "HOST: 239.255.255.250:1900\r\n",
    "MAN: \"ssdp:discover\"\r\n",
    "MX: 1\r\n",
    "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n",
    "\r\n",
)
.as_bytes();

async fn probe_upnp(
    expected_gateway: Ipv4Addr,
    ssdp_target: SocketAddrV4,
    local_ipv4: Ipv4Addr,
    local_port: u16,
    allow_loopback: bool,
    existing: Option<&(HttpEndpoint, &'static str)>,
    probe_timeout: Duration,
) -> Option<ProbeOutcome> {
    if let Some((control, service_type)) = existing
        && let Some(outcome) = upnp_map_and_fetch_ip(
            control.clone(),
            service_type,
            local_ipv4,
            local_port,
            probe_timeout,
        )
        .await
    {
        return Some(outcome);
    }

    let location = ssdp_discover(
        expected_gateway,
        ssdp_target,
        local_ipv4,
        allow_loopback,
        probe_timeout,
    )
    .await?;

    let xml = http_get(&location, probe_timeout).await?;
    let service = parse_upnp_description(&xml)?;
    let control = resolve_control_endpoint(
        &location,
        service.url_base.as_deref(),
        &service.control_url,
        expected_gateway,
        allow_loopback,
    )?;

    upnp_map_and_fetch_ip(
        control,
        service.service_type,
        local_ipv4,
        local_port,
        probe_timeout,
    )
    .await
}

async fn upnp_map_and_fetch_ip(
    control: HttpEndpoint,
    service_type: &'static str,
    local_ipv4: Ipv4Addr,
    local_port: u16,
    probe_timeout: Duration,
) -> Option<ProbeOutcome> {
    soap_add_port_mapping(
        &control,
        service_type,
        local_ipv4,
        local_port,
        DEFAULT_LEASE_SECS,
        probe_timeout,
    )
    .await?;

    let Some(external_ip) = soap_get_external_ip(&control, service_type, probe_timeout).await
    else {
        let _ = soap_delete_port_mapping(&control, service_type, local_port, probe_timeout).await;
        return None;
    };

    Some(ProbeOutcome {
        external: SocketAddrV4::new(external_ip, local_port),
        lifetime: clamp_lifetime(DEFAULT_LEASE_SECS),
        protocol_state: ActiveProtocolState::UpnpIgd {
            control,
            service_type,
            external_port: local_port,
        },
    })
}

async fn ssdp_discover(
    expected_gateway: Ipv4Addr,
    ssdp_target: SocketAddrV4,
    local_ipv4: Ipv4Addr,
    allow_loopback: bool,
    probe_timeout: Duration,
) -> Option<HttpEndpoint> {
    let socket = if ssdp_target.ip().is_loopback() {
        UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .await
            .ok()?
    } else {
        match UdpSocket::bind(SocketAddrV4::new(local_ipv4, 0)).await {
            Ok(sock) => sock,
            Err(_) => UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
                .await
                .ok()?,
        }
    };
    if ssdp_target.ip().is_multicast() {
        let _ = socket.set_multicast_ttl_v4(2);
    }

    let deadline = TokioInstant::now() + probe_timeout;
    timeout_at(deadline, socket.send_to(SSDP_MSEARCH_REQUEST, ssdp_target))
        .await
        .ok()?
        .ok()?;

    let mut buf = [0u8; MAX_SSDP_PACKET_BYTES];
    for _ in 0..MAX_SSDP_PACKETS {
        let Ok(Ok((n, source))) = timeout_at(deadline, socket.recv_from(&mut buf)).await else {
            break;
        };
        let SocketAddr::V4(src_v4) = source else {
            continue;
        };
        let Some(location_raw) = parse_ssdp_location(buf.get(..n)?) else {
            continue;
        };
        if let Some(endpoint) = parse_and_validate_http_url(
            location_raw,
            expected_gateway,
            *src_v4.ip(),
            allow_loopback,
        ) {
            return Some(endpoint);
        }
    }
    None
}

fn parse_ssdp_location(packet: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(packet).ok()?;
    let mut lines = text.split('\n');
    let status_line = lines.next()?.trim_end_matches('\r');
    if !is_http_200_status(status_line) {
        return None;
    }
    for raw_line in lines {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("location") {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn parse_and_validate_http_url(
    url: &str,
    expected_gateway: Ipv4Addr,
    source_ip: Ipv4Addr,
    allow_loopback: bool,
) -> Option<HttpEndpoint> {
    if url.is_empty() || url.len() > MAX_URL_LEN {
        return None;
    }
    if !url.is_ascii() || url.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'#') {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") {
        return None;
    }

    let (authority, path) = match rest.find('/') {
        Some(idx) => {
            let (auth, path) = rest.split_at_checked(idx)?;
            (auth, path)
        }
        None => (rest, "/"),
    };

    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('?')
        || authority.contains('[')
        || authority.contains(']')
    {
        return None;
    }

    let (host_str, port) = match authority.split_once(':') {
        Some((h, p)) => {
            if p.is_empty() || p.contains(':') {
                return None;
            }
            let port = p.parse::<u16>().ok()?;
            if port == 0 {
                return None;
            }
            (h, port)
        }
        None => (authority, 80),
    };

    let host = Ipv4Addr::from_str(host_str).ok()?;
    if host != source_ip || host != expected_gateway {
        return None;
    }
    if !is_allowed_gateway_ip(host, allow_loopback) {
        return None;
    }
    if !is_valid_http_path(path) {
        return None;
    }

    Some(HttpEndpoint {
        host,
        port,
        path: path.to_owned(),
    })
}

fn is_valid_http_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_URL_LEN
        && path.starts_with('/')
        && path
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'#')
}

fn resolve_control_endpoint(
    description_endpoint: &HttpEndpoint,
    url_base: Option<&str>,
    control_url: &str,
    expected_gateway: Ipv4Addr,
    allow_loopback: bool,
) -> Option<HttpEndpoint> {
    let control_trimmed = control_url.trim();
    if control_trimmed.is_empty() || control_trimmed.len() > MAX_URL_LEN {
        return None;
    }

    let base = match url_base.map(str::trim).filter(|s| !s.is_empty()) {
        Some(base_raw) => parse_and_validate_http_url(
            base_raw,
            expected_gateway,
            expected_gateway,
            allow_loopback,
        )?,
        None => description_endpoint.clone(),
    };

    if control_trimmed.contains("://") {
        return parse_and_validate_http_url(
            control_trimmed,
            expected_gateway,
            expected_gateway,
            allow_loopback,
        );
    }

    let path = if control_trimmed.starts_with('/') {
        control_trimmed.to_owned()
    } else {
        let dir = match base.path.rfind('/') {
            Some(idx) => base.path.get(..=idx)?,
            None => "/",
        };
        format!("{dir}{control_trimmed}")
    };

    if !is_valid_http_path(&path) {
        return None;
    }

    Some(HttpEndpoint {
        host: base.host,
        port: base.port,
        path,
    })
}

async fn http_get(endpoint: &HttpEndpoint, probe_timeout: Duration) -> Option<Vec<u8>> {
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\nUser-Agent: LeyNet/1\r\n\r\n",
        endpoint.path, endpoint.host, endpoint.port
    );
    http_exchange(endpoint, request.as_bytes(), probe_timeout).await
}

async fn soap_request(
    endpoint: &HttpEndpoint,
    service_type: &'static str,
    action: &'static str,
    body: &str,
    probe_timeout: Duration,
) -> Option<Vec<u8>> {
    let request = format!(
        "POST {} HTTP/1.1\r\n\
         Host: {}:{}\r\n\
         Content-Type: text/xml; charset=\"utf-8\"\r\n\
         SOAPACTION: \"{}#{}\"\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {}",
        endpoint.path,
        endpoint.host,
        endpoint.port,
        service_type,
        action,
        body.len(),
        body
    );
    let response = http_exchange(endpoint, request.as_bytes(), probe_timeout).await?;
    if soap_has_fault(&response) {
        return None;
    }
    Some(response)
}

async fn soap_add_port_mapping(
    endpoint: &HttpEndpoint,
    service_type: &'static str,
    local_ipv4: Ipv4Addr,
    local_port: u16,
    lease_secs: u32,
    probe_timeout: Duration,
) -> Option<()> {
    let body = format!(
        "<?xml version=\"1.0\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body>\
         <u:AddPortMapping xmlns:u=\"{service_type}\">\
         <NewRemoteHost></NewRemoteHost>\
         <NewExternalPort>{local_port}</NewExternalPort>\
         <NewProtocol>UDP</NewProtocol>\
         <NewInternalPort>{local_port}</NewInternalPort>\
         <NewInternalClient>{local_ipv4}</NewInternalClient>\
         <NewEnabled>1</NewEnabled>\
         <NewPortMappingDescription>LeyNet</NewPortMappingDescription>\
         <NewLeaseDuration>{lease_secs}</NewLeaseDuration>\
         </u:AddPortMapping>\
         </s:Body>\
         </s:Envelope>"
    );
    let _ = soap_request(
        endpoint,
        service_type,
        "AddPortMapping",
        &body,
        probe_timeout,
    )
    .await?;
    Some(())
}

async fn soap_get_external_ip(
    endpoint: &HttpEndpoint,
    service_type: &'static str,
    probe_timeout: Duration,
) -> Option<Ipv4Addr> {
    let body = format!(
        "<?xml version=\"1.0\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body>\
         <u:GetExternalIPAddress xmlns:u=\"{service_type}\"/>\
         </s:Body>\
         </s:Envelope>"
    );
    let response = soap_request(
        endpoint,
        service_type,
        "GetExternalIPAddress",
        &body,
        probe_timeout,
    )
    .await?;
    parse_soap_external_ip(&response)
}

async fn soap_delete_port_mapping(
    endpoint: &HttpEndpoint,
    service_type: &'static str,
    external_port: u16,
    probe_timeout: Duration,
) -> Option<()> {
    let body = format!(
        "<?xml version=\"1.0\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body>\
         <u:DeletePortMapping xmlns:u=\"{service_type}\">\
         <NewRemoteHost></NewRemoteHost>\
         <NewExternalPort>{external_port}</NewExternalPort>\
         <NewProtocol>UDP</NewProtocol>\
         </u:DeletePortMapping>\
         </s:Body>\
         </s:Envelope>"
    );
    let _ = soap_request(
        endpoint,
        service_type,
        "DeletePortMapping",
        &body,
        probe_timeout,
    )
    .await?;
    Some(())
}

async fn http_exchange(
    endpoint: &HttpEndpoint,
    request: &[u8],
    probe_timeout: Duration,
) -> Option<Vec<u8>> {
    let deadline = TokioInstant::now() + probe_timeout;
    let addr = SocketAddrV4::new(endpoint.host, endpoint.port);
    let mut stream = timeout_at(deadline, TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    timeout_at(deadline, stream.write_all(request))
        .await
        .ok()?
        .ok()?;
    timeout_at(deadline, stream.flush()).await.ok()?.ok()?;
    read_bounded_http_response(&mut stream, deadline, MAX_HTTP_BODY_BYTES).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyFraming {
    ContentLength(usize),
    Chunked,
    UntilEof,
}

fn is_http_200_status(status_line: &str) -> bool {
    let Some(rest) = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
    else {
        return false;
    };
    let rest = rest.trim_start_matches(' ');
    matches!(
        rest.as_bytes(),
        [b'2', b'0', b'0'] | [b'2', b'0', b'0', b' ' | b'\t', ..]
    )
}

fn parse_http_response_headers(header_bytes: &[u8], max_body: usize) -> Option<BodyFraming> {
    let text = std::str::from_utf8(header_bytes).ok()?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next()?;
    if !is_http_200_status(status_line) {
        return None;
    }

    let mut content_length: Option<usize> = None;
    let mut chunked = false;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':')?;
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            let parsed = value.parse::<usize>().ok()?;
            if parsed > max_body {
                return None;
            }
            if let Some(prev) = content_length
                && prev != parsed
            {
                return None;
            }
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
            {
                chunked = true;
            } else {
                return None;
            }
        }
    }

    match (chunked, content_length) {
        (true, Some(_)) => None,
        (true, None) => Some(BodyFraming::Chunked),
        (false, Some(len)) => Some(BodyFraming::ContentLength(len)),
        (false, None) => Some(BodyFraming::UntilEof),
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn read_bounded_http_response<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    deadline: TokioInstant,
    max_body: usize,
) -> Option<Vec<u8>> {
    let mut header_buf = Vec::new();
    let mut chunk = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_header_end(&header_buf) {
            break pos;
        }
        if header_buf.len() >= MAX_HTTP_HEADER_BYTES {
            return None;
        }
        let n = timeout_at(deadline, reader.read(&mut chunk))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
        header_buf.extend_from_slice(chunk.get(..n)?);
        if find_header_end(&header_buf).is_none() && header_buf.len() > MAX_HTTP_HEADER_BYTES {
            return None;
        }
    };

    if header_end > MAX_HTTP_HEADER_BYTES {
        return None;
    }
    let framing = parse_http_response_headers(header_buf.get(..header_end)?, max_body)?;
    let remainder = header_buf.get(header_end + 4..)?;

    match framing {
        BodyFraming::ContentLength(expected) => {
            if remainder.len() > expected {
                return Some(remainder.get(..expected)?.to_vec());
            }
            let mut body = Vec::with_capacity(expected);
            body.extend_from_slice(remainder);
            while body.len() < expected {
                let remaining = expected - body.len();
                let to_read = remaining.min(chunk.len());
                let n = timeout_at(deadline, reader.read(chunk.get_mut(..to_read)?))
                    .await
                    .ok()?
                    .ok()?;
                if n == 0 {
                    return None;
                }
                body.extend_from_slice(chunk.get(..n)?);
            }
            Some(body)
        }
        BodyFraming::UntilEof => {
            if remainder.len() > max_body {
                return None;
            }
            let mut body = remainder.to_vec();
            loop {
                let n = timeout_at(deadline, reader.read(&mut chunk))
                    .await
                    .ok()?
                    .ok()?;
                if n == 0 {
                    return Some(body);
                }
                if body.len().checked_add(n)? > max_body {
                    return None;
                }
                body.extend_from_slice(chunk.get(..n)?);
            }
        }
        BodyFraming::Chunked => {
            read_bounded_chunked_body(reader, remainder, deadline, max_body).await
        }
    }
}

async fn read_bounded_chunked_body<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    initial: &[u8],
    deadline: TokioInstant,
    max_body: usize,
) -> Option<Vec<u8>> {
    let mut raw = initial.to_vec();
    let mut raw_total = raw.len();
    if raw_total > MAX_CHUNKED_RAW_BYTES {
        return None;
    }
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];

    loop {
        let crlf = loop {
            if let Some(pos) = raw.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if raw.len() > MAX_CHUNK_LINE_BYTES {
                return None;
            }
            let n = timeout_at(deadline, reader.read(&mut buf))
                .await
                .ok()?
                .ok()?;
            if n == 0 {
                return None;
            }
            raw_total = raw_total.checked_add(n)?;
            if raw_total > MAX_CHUNKED_RAW_BYTES {
                return None;
            }
            raw.extend_from_slice(buf.get(..n)?);
        };

        if crlf > MAX_CHUNK_LINE_BYTES {
            return None;
        }
        let size_line = std::str::from_utf8(raw.get(..crlf)?).ok()?;
        let size_hex = size_line.split(';').next()?.trim();
        if size_hex.is_empty() || size_hex.len() > 8 {
            return None;
        }
        let chunk_size = usize::from_str_radix(size_hex, 16).ok()?;
        if out.len().checked_add(chunk_size)? > max_body {
            return None;
        }

        raw.drain(..crlf + 2);
        if chunk_size == 0 {
            return Some(out);
        }

        let needed = chunk_size.checked_add(2)?;
        while raw.len() < needed {
            let n = timeout_at(deadline, reader.read(&mut buf))
                .await
                .ok()?
                .ok()?;
            if n == 0 {
                return None;
            }
            raw_total = raw_total.checked_add(n)?;
            if raw_total > MAX_CHUNKED_RAW_BYTES {
                return None;
            }
            raw.extend_from_slice(buf.get(..n)?);
        }

        if raw.get(chunk_size..needed)? != b"\r\n" {
            return None;
        }
        out.extend_from_slice(raw.get(..chunk_size)?);
        raw.drain(..needed);
    }
}

// ---------------------------------------------------------------------------
// Minimal fail-closed XML scanner for UPnP-IGD description & SOAP
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct UpnpServiceInfo {
    url_base: Option<String>,
    service_type: &'static str,
    control_url: String,
}

#[derive(Debug, PartialEq, Eq)]
enum XmlToken<'a> {
    Start(&'a str),
    End(&'a str),
    Empty(&'a str),
    Text(&'a str),
}

fn tokenize_xml(input: &str) -> Option<Vec<XmlToken<'_>>> {
    let mut tokens = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let rest = input.get(i..)?;
        if rest.starts_with("<!--") {
            let close = rest.get(4..)?.find("-->")?;
            i = i.checked_add(4 + close + 3)?;
            continue;
        }
        if rest.starts_with("<![CDATA[") {
            let close = rest.get(9..)?.find("]]>")?;
            let text = rest.get(9..9 + close)?;
            if !text.is_empty() {
                tokens.push(XmlToken::Text(text));
            }
            i = i.checked_add(9 + close + 3)?;
            continue;
        }
        if bytes.get(i) == Some(&b'<') {
            let tag_end = find_xml_tag_end(rest)?;
            let inner = rest.get(1..tag_end)?.trim();
            i = i.checked_add(tag_end + 1)?;
            if inner.is_empty() || inner.starts_with('?') || inner.starts_with('!') {
                continue;
            }
            if let Some(closing) = inner.strip_prefix('/') {
                let name = extract_xml_local_name(closing.trim())?;
                tokens.push(XmlToken::End(name));
            } else if let Some(empty) = inner.strip_suffix('/') {
                let name = extract_xml_local_name(empty.trim())?;
                tokens.push(XmlToken::Empty(name));
            } else {
                let name = extract_xml_local_name(inner)?;
                tokens.push(XmlToken::Start(name));
            }
        } else {
            let next_lt = rest.find('<').unwrap_or(rest.len());
            let text = rest.get(..next_lt)?;
            if !text.is_empty() {
                tokens.push(XmlToken::Text(text));
            }
            i = i.checked_add(next_lt)?;
        }
    }

    Some(tokens)
}

fn find_xml_tag_end(rest: &str) -> Option<usize> {
    let bytes = rest.as_bytes();
    let mut quote: Option<u8> = None;
    for (idx, &b) in bytes.iter().enumerate().skip(1) {
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            return Some(idx);
        }
    }
    None
}

fn extract_xml_local_name(raw: &str) -> Option<&str> {
    let end = raw
        .find(|c: char| c.is_ascii_whitespace() || c == '/')
        .unwrap_or(raw.len());
    let full = raw.get(..end)?;
    if full.is_empty() {
        return None;
    }
    let local = match full.rfind(':') {
        Some(colon) => full.get(colon + 1..)?,
        None => full,
    };
    (!local.is_empty()).then_some(local)
}

fn unescape_xml(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        if let Some(before) = rest.get(..amp) {
            out.push_str(before);
        }
        let Some(after_amp) = rest.get(amp + 1..) else {
            break;
        };
        if let Some(semi) = after_amp.find(';')
            && let Some(entity) = after_amp.get(..semi)
        {
            match entity {
                "amp" => out.push('&'),
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                _ => {
                    out.push('&');
                    out.push_str(entity);
                    out.push(';');
                }
            }
            rest = after_amp.get(semi + 1..).unwrap_or("");
        } else {
            out.push('&');
            rest = after_amp;
        }
    }
    out.push_str(rest);
    out
}

fn match_igd_service_type(raw: &str) -> Option<(u8, &'static str)> {
    match raw.trim() {
        UPNP_WANIP_V2 => Some((3, UPNP_WANIP_V2)),
        UPNP_WANIP_V1 => Some((2, UPNP_WANIP_V1)),
        UPNP_WANPPP_V1 => Some((1, UPNP_WANPPP_V1)),
        _ => None,
    }
}

fn parse_upnp_description(xml: &[u8]) -> Option<UpnpServiceInfo> {
    if xml.len() > MAX_HTTP_BODY_BYTES {
        return None;
    }
    let text = std::str::from_utf8(xml).ok()?;
    let tokens = tokenize_xml(text)?;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Capture {
        None,
        UrlBase,
        ServiceType,
        ControlUrl,
    }

    let mut url_base: Option<String> = None;
    let mut in_service = false;
    let mut capture = Capture::None;
    let mut buf = String::new();
    let mut current_service_type: Option<(u8, &'static str)> = None;
    let mut current_control_url: Option<String> = None;
    let mut best: Option<(u8, &'static str, String)> = None;

    for token in tokens {
        match token {
            XmlToken::Start(name) => {
                if name.eq_ignore_ascii_case("service") {
                    in_service = true;
                    current_service_type = None;
                    current_control_url = None;
                    capture = Capture::None;
                } else if !in_service && name.eq_ignore_ascii_case("urlbase") && url_base.is_none()
                {
                    capture = Capture::UrlBase;
                    buf.clear();
                } else if in_service && name.eq_ignore_ascii_case("servicetype") {
                    capture = Capture::ServiceType;
                    buf.clear();
                } else if in_service && name.eq_ignore_ascii_case("controlurl") {
                    capture = Capture::ControlUrl;
                    buf.clear();
                } else {
                    capture = Capture::None;
                }
            }
            XmlToken::Text(t) => {
                if capture != Capture::None {
                    buf.push_str(t);
                }
            }
            XmlToken::End(name) => {
                if name.eq_ignore_ascii_case("urlbase") && capture == Capture::UrlBase {
                    let val = unescape_xml(buf.trim());
                    if !val.is_empty() {
                        url_base = Some(val);
                    }
                    capture = Capture::None;
                } else if name.eq_ignore_ascii_case("servicetype")
                    && capture == Capture::ServiceType
                {
                    let val = unescape_xml(buf.trim());
                    current_service_type = match_igd_service_type(&val);
                    capture = Capture::None;
                } else if name.eq_ignore_ascii_case("controlurl") && capture == Capture::ControlUrl
                {
                    let val = unescape_xml(buf.trim());
                    if !val.is_empty() {
                        current_control_url = Some(val);
                    }
                    capture = Capture::None;
                } else if name.eq_ignore_ascii_case("service") && in_service {
                    if let (Some((prio, st)), Some(ctrl)) =
                        (current_service_type.take(), current_control_url.take())
                        && best.as_ref().is_none_or(|(bp, _, _)| prio > *bp)
                    {
                        best = Some((prio, st, ctrl));
                    }
                    in_service = false;
                    capture = Capture::None;
                }
            }
            XmlToken::Empty(_) => {}
        }
    }

    let (_, service_type, control_url) = best?;
    Some(UpnpServiceInfo {
        url_base,
        service_type,
        control_url,
    })
}

fn soap_has_fault(xml: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(xml) else {
        return true;
    };
    let Some(tokens) = tokenize_xml(text) else {
        return true;
    };
    tokens.into_iter().any(|tok| match tok {
        XmlToken::Start(name) | XmlToken::Empty(name) => name.eq_ignore_ascii_case("fault"),
        XmlToken::End(_) | XmlToken::Text(_) => false,
    })
}

fn parse_soap_external_ip(xml: &[u8]) -> Option<Ipv4Addr> {
    if xml.len() > MAX_HTTP_BODY_BYTES {
        return None;
    }
    let text = std::str::from_utf8(xml).ok()?;
    let tokens = tokenize_xml(text)?;
    let mut capturing = false;
    let mut value = String::new();

    for token in tokens {
        match token {
            XmlToken::Start(name) | XmlToken::Empty(name) if name.eq_ignore_ascii_case("fault") => {
                return None;
            }
            XmlToken::Start(name) if name.eq_ignore_ascii_case("newexternalipaddress") => {
                capturing = true;
                value.clear();
            }
            XmlToken::Text(t) if capturing => {
                value.push_str(t);
            }
            XmlToken::End(name)
                if capturing && name.eq_ignore_ascii_case("newexternalipaddress") =>
            {
                let ip = Ipv4Addr::from_str(value.trim()).ok()?;
                return is_valid_external_ipv4(ip).then_some(ip);
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_pcp_response(
        nonce: [u8; 12],
        internal_port: u16,
        external_port: u16,
        lifetime: u32,
        external_ip: [u8; 16],
    ) -> [u8; PCP_MAP_LEN] {
        let mut resp = [0u8; PCP_MAP_LEN];
        resp[0] = PCP_VERSION;
        resp[1] = PCP_OPCODE_MAP_RESPONSE;
        resp[3] = PCP_RESULT_SUCCESS;
        resp[4..8].copy_from_slice(&lifetime.to_be_bytes());
        resp[24..36].copy_from_slice(&nonce);
        resp[36] = PCP_PROTOCOL_UDP;
        resp[40..42].copy_from_slice(&internal_port.to_be_bytes());
        resp[42..44].copy_from_slice(&external_port.to_be_bytes());
        resp[44..60].copy_from_slice(&external_ip);
        resp
    }

    #[test]
    fn pcp_encode_decode_valid_and_clamped() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 42);
        let nonce = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let req = encode_pcp_map_request(local_ip, 51820, 51820, 300, nonce);
        assert_eq!(req.len(), 60);
        assert_eq!(req[0], 2);
        assert_eq!(req[1], 1);
        assert_eq!(&req[2..4], &[0, 0]);
        assert_eq!(u32::from_be_bytes(req[4..8].try_into().unwrap()), 300);
        assert_eq!(&req[8..24], &local_ip.to_ipv6_mapped().octets());
        assert_eq!(&req[24..36], &nonce);
        assert_eq!(req[36], 17);
        assert_eq!(&req[37..40], &[0, 0, 0]);
        assert_eq!(u16::from_be_bytes(req[40..42].try_into().unwrap()), 51820);
        assert_eq!(u16::from_be_bytes(req[42..44].try_into().unwrap()), 51820);
        assert_eq!(
            &req[44..60],
            &Ipv4Addr::UNSPECIFIED.to_ipv6_mapped().octets()
        );

        let ext_ip = Ipv4Addr::new(203, 0, 113, 10);
        let resp = valid_pcp_response(nonce, 51820, 40000, 240, ext_ip.to_ipv6_mapped().octets());
        let parsed = parse_pcp_map_response(&resp, nonce, 51820).expect("valid PCP response");
        assert_eq!(parsed.external, SocketAddrV4::new(ext_ip, 40000));
        assert_eq!(parsed.lifetime, Duration::from_secs(240));

        // Lifetime clamped to 60..=3600
        let short = valid_pcp_response(nonce, 51820, 40000, 10, ext_ip.to_ipv6_mapped().octets());
        assert_eq!(
            parse_pcp_map_response(&short, nonce, 51820)
                .unwrap()
                .lifetime,
            Duration::from_secs(60)
        );
        let long = valid_pcp_response(
            nonce,
            51820,
            40000,
            86_400,
            ext_ip.to_ipv6_mapped().octets(),
        );
        assert_eq!(
            parse_pcp_map_response(&long, nonce, 51820)
                .unwrap()
                .lifetime,
            Duration::from_secs(3600)
        );
    }

    #[test]
    fn pcp_decode_rejects_malformed_and_bogus_ips() {
        let nonce = [7u8; 12];
        let ext_ip = Ipv4Addr::new(203, 0, 113, 10).to_ipv6_mapped().octets();
        let base = valid_pcp_response(nonce, 51820, 51820, 300, ext_ip);

        // Too short or non-4-byte-aligned
        assert!(parse_pcp_map_response(&[0u8; 59], nonce, 51820).is_none());
        let mut misaligned = base.to_vec();
        misaligned.push(0);
        assert!(parse_pcp_map_response(&misaligned, nonce, 51820).is_none());

        // Wrong version
        let mut bad_ver = base;
        bad_ver[0] = 1;
        assert!(parse_pcp_map_response(&bad_ver, nonce, 51820).is_none());

        // Wrong opcode
        let mut bad_op = base;
        bad_op[1] = 0x01;
        assert!(parse_pcp_map_response(&bad_op, nonce, 51820).is_none());

        // Non-zero result code (e.g. UNSUPP_VERSION = 1)
        let mut err_res = base;
        err_res[3] = 1;
        assert!(parse_pcp_map_response(&err_res, nonce, 51820).is_none());

        // Wrong nonce
        let bad_nonce = valid_pcp_response([8u8; 12], 51820, 51820, 300, ext_ip);
        assert!(parse_pcp_map_response(&bad_nonce, nonce, 51820).is_none());

        // Wrong protocol (TCP=6)
        let mut bad_proto = base;
        bad_proto[36] = 6;
        assert!(parse_pcp_map_response(&bad_proto, nonce, 51820).is_none());

        // Wrong internal port
        let bad_int = valid_pcp_response(nonce, 9999, 51820, 300, ext_ip);
        assert!(parse_pcp_map_response(&bad_int, nonce, 51820).is_none());

        // Zero external port or zero lifetime
        let zero_port = valid_pcp_response(nonce, 51820, 0, 300, ext_ip);
        assert!(parse_pcp_map_response(&zero_port, nonce, 51820).is_none());
        let zero_life = valid_pcp_response(nonce, 51820, 51820, 0, ext_ip);
        assert!(parse_pcp_map_response(&zero_life, nonce, 51820).is_none());

        // Bogus IPs: 0.0.0.0, 127.0.0.1, 169.254.1.1, 224.0.0.1, 255.255.255.255, non-mapped IPv6
        for bogus in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(169, 254, 1, 1),
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::BROADCAST,
        ] {
            let resp =
                valid_pcp_response(nonce, 51820, 51820, 300, bogus.to_ipv6_mapped().octets());
            assert!(
                parse_pcp_map_response(&resp, nonce, 51820).is_none(),
                "expected {bogus} to be rejected"
            );
        }
        let pure_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets();
        let resp = valid_pcp_response(nonce, 51820, 51820, 300, pure_v6);
        assert!(parse_pcp_map_response(&resp, nonce, 51820).is_none());
    }

    #[test]
    fn natpmp_encode_decode() {
        assert_eq!(encode_natpmp_external_request(), [0, 0]);
        let mut ext_resp = [0u8; 12];
        ext_resp[0] = 0;
        ext_resp[1] = 128;
        ext_resp[8..12].copy_from_slice(&[203, 0, 113, 25]);
        assert_eq!(
            parse_natpmp_external_response(&ext_resp),
            Some(Ipv4Addr::new(203, 0, 113, 25))
        );

        // Non-zero result rejected
        ext_resp[3] = 2;
        assert!(parse_natpmp_external_response(&ext_resp).is_none());

        // Loopback external IP rejected
        ext_resp[3] = 0;
        ext_resp[8..12].copy_from_slice(&[127, 0, 0, 1]);
        assert!(parse_natpmp_external_response(&ext_resp).is_none());

        let map_req = encode_natpmp_map_request(51820, 51820, 300);
        assert_eq!(map_req[0], 0);
        assert_eq!(map_req[1], 1);
        assert_eq!(u16::from_be_bytes(map_req[4..6].try_into().unwrap()), 51820);
        assert_eq!(u16::from_be_bytes(map_req[6..8].try_into().unwrap()), 51820);
        assert_eq!(u32::from_be_bytes(map_req[8..12].try_into().unwrap()), 300);

        let mut map_resp = [0u8; 16];
        map_resp[0] = 0;
        map_resp[1] = 129;
        map_resp[8..10].copy_from_slice(&51820u16.to_be_bytes());
        map_resp[10..12].copy_from_slice(&60000u16.to_be_bytes());
        map_resp[12..16].copy_from_slice(&180u32.to_be_bytes());
        assert_eq!(
            parse_natpmp_map_response(&map_resp, 51820),
            Some((60000, Duration::from_secs(180)))
        );

        // Mismatched internal port rejected
        assert!(parse_natpmp_map_response(&map_resp, 51821).is_none());
        // Truncated rejected
        assert!(parse_natpmp_map_response(&map_resp[..15], 51820).is_none());
    }

    #[test]
    fn ssdp_and_ssrf_url_validation() {
        let ssdp = b"HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nlocation: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n";
        let loc = parse_ssdp_location(ssdp).expect("location header");
        assert_eq!(loc, "http://192.168.1.1:5000/rootDesc.xml");

        let gw = Ipv4Addr::new(192, 168, 1, 1);
        let parsed = parse_and_validate_http_url(loc, gw, gw, false).expect("valid gateway URL");
        assert_eq!(parsed.host, gw);
        assert_eq!(parsed.port, 5000);
        assert_eq!(parsed.path, "/rootDesc.xml");

        // Reject HTTPS
        assert!(
            parse_and_validate_http_url("https://192.168.1.1:5000/rootDesc.xml", gw, gw, false)
                .is_none()
        );
        // Reject mismatched host vs gateway/source
        assert!(
            parse_and_validate_http_url("http://192.168.1.2:5000/rootDesc.xml", gw, gw, false)
                .is_none()
        );
        assert!(
            parse_and_validate_http_url(
                "http://192.168.1.1:5000/rootDesc.xml",
                gw,
                Ipv4Addr::new(192, 168, 1, 99),
                false
            )
            .is_none()
        );
        // Reject public/external IP
        let pub_ip = Ipv4Addr::new(203, 0, 113, 1);
        assert!(
            parse_and_validate_http_url("http://203.0.113.1:80/desc.xml", pub_ip, pub_ip, false)
                .is_none()
        );
        assert!(
            parse_and_validate_http_url("http://203.0.113.1:80/desc.xml", pub_ip, pub_ip, true)
                .is_none()
        );
        // Reject hostname (no DNS)
        assert!(
            parse_and_validate_http_url("http://router.local/desc.xml", gw, gw, false).is_none()
        );
        // Reject userinfo SSRF trick
        assert!(
            parse_and_validate_http_url("http://192.168.1.1@10.0.0.1/desc.xml", gw, gw, false)
                .is_none()
        );
        // Reject loopback unless explicitly enabled
        assert!(
            parse_and_validate_http_url(
                "http://127.0.0.1:8080/desc.xml",
                Ipv4Addr::LOCALHOST,
                Ipv4Addr::LOCALHOST,
                false
            )
            .is_none()
        );
        assert!(
            parse_and_validate_http_url(
                "http://127.0.0.1:8080/desc.xml",
                Ipv4Addr::LOCALHOST,
                Ipv4Addr::LOCALHOST,
                true
            )
            .is_some()
        );
        // Reject CRLF injection in path
        assert!(
            parse_and_validate_http_url(
                "http://192.168.1.1:5000/a\r\nX-Injected: 1",
                gw,
                gw,
                false
            )
            .is_none()
        );
    }

    #[test]
    fn upnp_xml_and_soap_parsing() {
        let xml = br#"<?xml version="1.0"?>
        <root xmlns="urn:schemas-upnp-org:device-1-0">
          <!-- <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType><controlURL>/commented</controlURL></service> -->
          <device>
            <serviceList>
              <service>
                <serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType>
                <controlURL>/ctl/CmnIfCfg</controlURL>
              </service>
              <service>
                <serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>
                <controlURL>/ctl/PPPConn</controlURL>
              </service>
              <service>
                <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
                <controlURL>/ctl/IPConn?a=1&amp;b=2</controlURL>
              </service>
            </serviceList>
          </device>
        </root>"#;

        let service = parse_upnp_description(xml).expect("WANIPConnection:1 parsed");
        assert_eq!(service.service_type, UPNP_WANIP_V1);
        assert_eq!(service.control_url, "/ctl/IPConn?a=1&b=2");

        // Oversized >64 KiB XML rejected fail-closed
        let huge = vec![b' '; MAX_HTTP_BODY_BYTES + 1];
        assert!(parse_upnp_description(&huge).is_none());

        // Malicious external controlURL rejected by resolve_control_endpoint
        let gw = Ipv4Addr::new(192, 168, 1, 1);
        let desc = HttpEndpoint {
            host: gw,
            port: 5000,
            path: "/desc.xml".into(),
        };
        assert!(
            resolve_control_endpoint(&desc, None, "http://203.0.113.5:80/ctl", gw, false).is_none()
        );
        assert!(
            resolve_control_endpoint(&desc, Some("http://203.0.113.5:80/"), "/ctl", gw, false)
                .is_none()
        );
        let resolved =
            resolve_control_endpoint(&desc, None, "ctl/IPConn", gw, false).expect("relative path");
        assert_eq!(resolved.path, "/ctl/IPConn");

        // SOAP external IP extraction
        let soap_ok = br#"<?xml version="1.0"?>
        <s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
          <s:Body>
            <u:GetExternalIPAddressResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">
              <NewExternalIPAddress>203.0.113.77</NewExternalIPAddress>
            </u:GetExternalIPAddressResponse>
          </s:Body>
        </s:Envelope>"#;
        assert_eq!(
            parse_soap_external_ip(soap_ok),
            Some(Ipv4Addr::new(203, 0, 113, 77))
        );

        let soap_bogus = br#"<s:Envelope><s:Body><NewExternalIPAddress>0.0.0.0</NewExternalIPAddress></s:Body></s:Envelope>"#;
        assert!(parse_soap_external_ip(soap_bogus).is_none());

        let soap_fault = br#"<s:Envelope><s:Body><s:Fault><faultcode>s:Client</faultcode></s:Fault></s:Body></s:Envelope>"#;
        assert!(soap_has_fault(soap_fault));
        assert!(parse_soap_external_ip(soap_fault).is_none());
    }

    #[tokio::test]
    async fn bounded_http_reader_enforces_limits_and_rejects_redirects() {
        let deadline = TokioInstant::now() + Duration::from_secs(2);

        // Redirect rejected
        let redirect = b"HTTP/1.1 302 Found\r\nLocation: http://192.168.1.1/other\r\n\r\n";
        let mut cursor = std::io::Cursor::new(redirect.as_slice());
        assert!(
            read_bounded_http_response(&mut cursor, deadline, MAX_HTTP_BODY_BYTES)
                .await
                .is_none()
        );

        // Content-Length > 64 KiB rejected before body allocation
        let oversized = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_HTTP_BODY_BYTES + 1
        );
        let mut cursor = std::io::Cursor::new(oversized.as_bytes());
        assert!(
            read_bounded_http_response(&mut cursor, deadline, MAX_HTTP_BODY_BYTES)
                .await
                .is_none()
        );

        // Chunked response decoded cleanly
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let mut cursor = std::io::Cursor::new(chunked.as_slice());
        let body = read_bounded_http_response(&mut cursor, deadline, MAX_HTTP_BODY_BYTES)
            .await
            .expect("chunked body");
        assert_eq!(body, b"hello world");
    }

    #[test]
    fn route_table_parsers_and_backoff() {
        let linux_route = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
eth0\t00000000\t0102A8C0\t0003\t0\t0\t200\t00000000\t0\t0\t0
wlan0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
wlan0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";
        assert_eq!(
            parse_proc_net_route(linux_route),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );

        let macos_route = "\
   route to: default
destination: default
       mask: default
    gateway: 10.0.20.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
";
        assert_eq!(
            parse_macos_route_output(macos_route),
            Some(Ipv4Addr::new(10, 0, 20, 1))
        );
        assert_eq!(parse_macos_route_output("    gateway: link#4\n"), None);

        let windows_route = "\
===========================================================================
IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0          On-link    192.168.1.42      5
          0.0.0.0          0.0.0.0      203.0.113.1    192.168.1.42     10
          0.0.0.0          0.0.0.0      192.168.1.254  192.168.1.42     35
          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.42     25
          0.0.0.0          0.0.0.0         10.0.0.1      10.0.0.50     15
===========================================================================
Persistent Routes:
  Network Address          Netmask  Gateway Address  Metric
          0.0.0.0          0.0.0.0     192.168.99.1       1
===========================================================================
";
        // Prefers lowest-metric private active route matching local_ipv4, ignoring
        // On-link, public gateways, and 4-column Persistent Routes.
        assert_eq!(
            parse_windows_route_output(windows_route, Ipv4Addr::new(192, 168, 1, 42)),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
        // Falls back to lowest-metric active default route when local_ipv4 is absent.
        assert_eq!(
            parse_windows_route_output(windows_route, Ipv4Addr::new(172, 16, 0, 9)),
            Some(Ipv4Addr::new(10, 0, 0, 1))
        );
        // Localized German headings and multi-word On-link still parse cleanly.
        let german_route = "\
Aktive Routen:
     Netzwerkziel    Netzwerkmaske          Gateway    Schnittstelle Metrik
          0.0.0.0          0.0.0.0   Auf Verbindung    10.42.0.10      5
          0.0.0.0          0.0.0.0       10.42.0.254   10.42.0.10     20
Ständige Routen:
  Netzwerkadresse          Netzmaske  Gatewayadresse  Metrik
          0.0.0.0          0.0.0.0       10.99.0.1       1
";
        assert_eq!(
            parse_windows_route_output(german_route, Ipv4Addr::new(10, 42, 0, 10)),
            Some(Ipv4Addr::new(10, 42, 0, 254))
        );
        // Persistent-only or self-gateway rows return None.
        assert_eq!(
            parse_windows_route_output(
                "0.0.0.0 0.0.0.0 192.168.1.1 1\n0.0.0.0 0.0.0.0 192.168.1.42 192.168.1.42 10\n",
                Ipv4Addr::new(192, 168, 1, 42)
            ),
            None
        );

        assert_eq!(
            fallback_gateway(Ipv4Addr::new(192, 168, 50, 12)),
            Some(Ipv4Addr::new(192, 168, 50, 1))
        );
        assert_eq!(fallback_gateway(Ipv4Addr::new(192, 168, 50, 1)), None);
        assert_eq!(fallback_gateway(Ipv4Addr::new(203, 0, 113, 12)), None);

        assert_eq!(retry_backoff(1), Duration::from_secs(30));
        assert_eq!(retry_backoff(2), Duration::from_secs(60));
        assert_eq!(retry_backoff(3), Duration::from_secs(180));
        assert_eq!(retry_backoff(4), Duration::from_secs(300));
        assert_eq!(retry_backoff(10), Duration::from_secs(300));

        let t0 = Instant::now();
        assert_eq!(
            compute_renew_at(t0, Duration::from_secs(300)),
            t0 + Duration::from_secs(150)
        );
        assert_eq!(
            compute_renew_at(t0, Duration::from_secs(60)),
            t0 + Duration::from_secs(30)
        );
    }

    #[tokio::test]
    async fn probe_gateway_discovers_protocol_and_releases_lease() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = match server.local_addr().unwrap() {
            SocketAddr::V4(v4) => v4,
            SocketAddr::V6(_) => unreachable!(),
        };
        let ext_ip = Ipv4Addr::new(198, 51, 100, 42);

        let released = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let released_bg = released.clone();
        let responder = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            for _ in 0..2 {
                let Ok(Ok((n, src))) =
                    timeout(Duration::from_secs(2), server.recv_from(&mut buf)).await
                else {
                    break;
                };
                if n == PCP_MAP_LEN && buf[0] == PCP_VERSION && buf[1] == PCP_OPCODE_MAP {
                    let lifetime = u32::from_be_bytes(buf[4..8].try_into().unwrap());
                    let nonce: [u8; 12] = buf[24..36].try_into().unwrap();
                    let internal_port = u16::from_be_bytes(buf[40..42].try_into().unwrap());
                    if lifetime == 0 {
                        released_bg.store(true, std::sync::atomic::Ordering::SeqCst);
                        let resp = valid_pcp_response(
                            nonce,
                            internal_port,
                            0,
                            0,
                            ext_ip.to_ipv6_mapped().octets(),
                        );
                        let _ = server.send_to(&resp, src).await;
                    } else {
                        let resp = valid_pcp_response(
                            nonce,
                            internal_port,
                            45001,
                            300,
                            ext_ip.to_ipv6_mapped().octets(),
                        );
                        let _ = server.send_to(&resp, src).await;
                    }
                }
            }
        });

        let probe = probe_gateway_with_endpoints(
            Ipv4Addr::new(192, 168, 1, 55),
            addr,
            None,
            Duration::from_millis(500),
        )
        .await;
        let _ = responder.await;

        assert_eq!(probe.gateway, Some(Ipv4Addr::LOCALHOST));
        assert_eq!(probe.protocol, Some(Protocol::Pcp));
        assert_eq!(probe.external, Some(SocketAddrV4::new(ext_ip, 45001)));
        assert_eq!(Protocol::Pcp.to_string(), "PCP");
        assert_eq!(Protocol::NatPmp.to_string(), "NAT-PMP");
        assert_eq!(Protocol::UpnpIgd.to_string(), "UPnP-IGD");
        assert!(
            released.load(std::sync::atomic::Ordering::SeqCst),
            "probe_gateway must release its temporary test lease"
        );
    }

    #[test]
    fn fuzz_parsers_handles_adversarial_inputs_without_panicking() {
        let samples: &[&[u8]] = &[
            b"",
            b"\x02\x81\x00\x00",
            &[0xff; 1200],
            b"HTTP/1.1 200 OK\r\nLocation: http://192.168.1.1:5000/desc.xml\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n",
            b"<!-- unterminated",
            b"<![CDATA[unterminated",
            b"<s:Envelope><s:Body><u:Fault/></s:Body></s:Envelope>",
            b"gateway: 192.168.1.1\n",
        ];
        for sample in samples {
            fuzz_parsers(sample);
        }
    }
}
