//! Zero-root RFC 1928 SOCKS5 proxy sharing and forwarding (`--share-proxy`, `--socks`).

use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use leynet_host::{Error, Peer, identity::Id, mesh::Status};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::Instant;

use crate::node::{NAMES, Node};
use crate::{Failure, Result, tunnel};

const SOCKS_VERSION: u8 = 0x05;
const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_NO_ACCEPTABLE: u8 = 0xFF;

const CMD_CONNECT: u8 = 0x01;
const RSV_ZERO: u8 = 0x00;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

const REP_SUCCEEDED: u8 = 0x00;
const REP_GENERAL_FAILURE: u8 = 0x01;
const REP_NOT_ALLOWED: u8 = 0x02;
const REP_NETWORK_UNREACHABLE: u8 = 0x03;
const REP_HOST_UNREACHABLE: u8 = 0x04;
const REP_CONNECTION_REFUSED: u8 = 0x05;
const REP_TTL_EXPIRED: u8 = 0x06;
const REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;
const REP_ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;

const STREAM_CHANNEL: &str = "leynet.socks";
const MAX_SOCKS_RPC: usize = 1024;
/// Local connections. Those that go on to a device have a lower limit.
const MAX_CONCURRENT_CONNECTIONS: usize = 256;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const RPC_CALL_TIMEOUT: Duration = Duration::from_secs(20);
const SERVICE_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const PEER_ONLINE_TIMEOUT: Duration = Duration::from_secs(10);
const UNSPECIFIED_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

/// Destination egress policy enforced by `--share-proxy`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum ProxyEgress {
    /// Allow public internet and private LAN hosts; block loopback, link-local /
    /// cloud metadata (`169.254.0.0/16`, `fe80::/10` and the clouds' addresses
    /// in private ranges), unspecified, and multicast.
    #[default]
    Lan,
    /// Allow globally routable public internet hosts only (also blocks RFC 1918,
    /// CGNAT `100.64.0.0/10`, and IPv6 ULA `fc00::/7`).
    Internet,
    /// Allow all valid destinations, including loopback (explicit opt-in).
    Any,
}

/// Where some clouds give out the credentials and settings of a machine, outside of
/// the link-local ranges: Alibaba Cloud, Azure, Amazon and Google.
const CLOUD_METADATA: [IpAddr; 4] = [
    IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
    IpAddr::V4(Ipv4Addr::new(168, 63, 129, 16)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)),
    IpAddr::V6(Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254)),
];

/// Whether an address belongs to this device or to one in the same network. With IPv6,
/// all of them can have public ones, and only the router keeps the internet out.
fn is_next_door(to: SocketAddr) -> bool {
    let IpAddr::V6(there) = to.ip().to_canonical() else {
        return false;
    };
    // This sends nothing. It only asks the system from which address it would.
    let from = std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))
        .and_then(|socket| socket.connect(to).and(socket.local_addr()));
    match from.map(|from| from.ip()) {
        Ok(IpAddr::V6(here)) => in_one_network(here, there),
        // It leads nowhere from here.
        _ => false,
    }
}

/// The first half of an address names the network.
fn in_one_network(one: Ipv6Addr, other: Ipv6Addr) -> bool {
    one.segments()[..4] == other.segments()[..4]
}

impl ProxyEgress {
    pub const fn as_cli_str(self) -> &'static str {
        match self {
            Self::Lan => "lan",
            Self::Internet => "internet",
            Self::Any => "any",
        }
    }

    /// Those of the addresses of a name that may be dialed.
    fn among(self, mut resolved: Vec<SocketAddr>) -> Vec<SocketAddr> {
        resolved.retain(|address| {
            self.permits(address.ip()) && (self != Self::Internet || !is_next_door(*address))
        });
        resolved
    }

    /// Fail-closed check applied to every resolved destination IP before dialing.
    pub fn permits(self, ip: IpAddr) -> bool {
        if self == Self::Any {
            return true;
        }
        let ip = ip.to_canonical();
        if CLOUD_METADATA.contains(&ip) {
            return false;
        }
        match ip {
            IpAddr::V4(v4) => {
                let [a, b, c, _] = v4.octets();
                if a == 0
                    || a >= 224
                    || v4.is_loopback()
                    || v4.is_unspecified()
                    || v4.is_link_local()
                    || v4.is_multicast()
                    || v4.is_broadcast()
                    || v4.is_documentation()
                    || (a == 198 && (b == 18 || b == 19))
                    || [a, b, c] == [192, 0, 0]
                    || [a, b, c] == [192, 88, 99]
                {
                    return false;
                }
                if self == Self::Internet
                    && (v4.is_private() || (a == 100 && (64..128).contains(&b)))
                {
                    return false;
                }
                true
            }
            IpAddr::V6(v6) => {
                // Fail-closed IPv6 allowlist: permit only IANA Global Unicast
                // (2000::/3) minus special-purpose sub-blocks, plus Unique
                // Local (fc00::/7) under `Lan`. Automatically blocks loopback,
                // unspecified, link/site-local, multicast, local NAT64
                // (64:ff9b:1::/48), deprecated IPv4-compatible (::/96),
                // IPv4-translated SIIT (::ffff:0:0:0/96), discard (100::/64),
                // and all unallocated reserved prefixes.
                let segs = v6.segments();
                if segs[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                    // The only way to an IPv4 host from a network without IPv4.
                    // It leads to the address at its end, which is a public one
                    // by its standard (RFC 6052).
                    let [.., a, b, c, d] = v6.octets();
                    return Self::Internet.permits(Ipv4Addr::new(a, b, c, d).into());
                }
                let is_ula = (segs[0] & 0xfe00) == 0xfc00;
                if is_ula {
                    return self == Self::Lan;
                }
                let is_global_unicast = (segs[0] & 0xe000) == 0x2000;
                if !is_global_unicast {
                    return false;
                }
                let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000;
                let is_benchmark = segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000;
                let is_orchid = segs[0] == 0x2001 && (segs[1] & 0xfff0) == 0x0010;
                let is_orchid_v2 = segs[0] == 0x2001 && (segs[1] & 0xfff0) == 0x0020;
                let is_doc = (segs[0] == 0x2001 && segs[1] == 0x0db8)
                    || (segs[0] == 0x3fff && segs[1] <= 0x0fff);
                let is_6to4 = segs[0] == 0x2002;
                !(is_teredo || is_benchmark || is_orchid || is_orchid_v2 || is_doc || is_6to4)
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SocksForward {
    listen: SocketAddr,
    peer: String,
}

impl SocksForward {
    pub fn listen(&self) -> SocketAddr {
        self.listen
    }
    pub fn peer(&self) -> &str {
        &self.peer
    }
}

impl FromStr for SocksForward {
    type Err = String;
    fn from_str(text: &str) -> std::result::Result<Self, String> {
        const FORM: &str = "use [ADDRESS:]PORT=DEVICE";
        let (listen, peer) = text.split_once('=').ok_or(FORM)?;
        let listen = listen
            .parse::<u16>()
            .map(|port| SocketAddr::from(([127, 0, 0, 1], port)))
            .or_else(|_| listen.parse())
            .map_err(|_| FORM)?;
        if peer.is_empty() {
            return Err(FORM.into());
        }
        Ok(Self {
            listen,
            peer: peer.to_owned(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
struct SocksConnect {
    host: String,
    port: u16,
    stream: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "status", deny_unknown_fields)]
enum SocksReply {
    Connected { bind_ip: IpAddr, bind_port: u16 },
    Failed { code: u8, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SocksTarget {
    host: String,
    port: u16,
}

#[derive(Debug)]
enum HandshakeError {
    InvalidProtocol,
    Reply(u8),
    Io,
}

impl From<std::io::Error> for HandshakeError {
    fn from(_: std::io::Error) -> Self {
        Self::Io
    }
}

enum RemoteConnectError {
    Reply(u8),
    PeerError(u8, Failure),
}

fn socks_service_name(peer_id: &str) -> String {
    format!("leynet.socks.v1.{peer_id}")
}

fn valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 255 {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    !host.bytes().any(|b| {
        b == 0
            || b < 0x20
            || b == 0x7f
            || b.is_ascii_whitespace()
            || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'@' | b':' | b'[' | b']')
    }) && !host.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn io_error_to_reply_code(kind: ErrorKind) -> u8 {
    match kind {
        ErrorKind::ConnectionRefused => REP_CONNECTION_REFUSED,
        ErrorKind::NetworkUnreachable => REP_NETWORK_UNREACHABLE,
        ErrorKind::HostUnreachable => REP_HOST_UNREACHABLE,
        ErrorKind::TimedOut => REP_TTL_EXPIRED,
        _ => REP_GENERAL_FAILURE,
    }
}

fn encode_reply(code: u8, bind: SocketAddr) -> Vec<u8> {
    match bind {
        SocketAddr::V4(v4) => {
            let mut buf = Vec::with_capacity(10);
            buf.extend_from_slice(&[SOCKS_VERSION, code, RSV_ZERO, ATYP_IPV4]);
            buf.extend_from_slice(&v4.ip().octets());
            buf.extend_from_slice(&v4.port().to_be_bytes());
            buf
        }
        SocketAddr::V6(v6) => {
            let mut buf = Vec::with_capacity(22);
            buf.extend_from_slice(&[SOCKS_VERSION, code, RSV_ZERO, ATYP_IPV6]);
            buf.extend_from_slice(&v6.ip().octets());
            buf.extend_from_slice(&v6.port().to_be_bytes());
            buf
        }
    }
}

async fn write_reply<W: AsyncWrite + Unpin>(
    writer: &mut W,
    code: u8,
    bind: SocketAddr,
) -> std::io::Result<()> {
    let bytes = encode_reply(code, bind);
    writer.write_all(&bytes).await?;
    writer.flush().await
}

async fn read_greeting<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> std::result::Result<(), HandshakeError> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    let ver = head[0];
    let nmethods = head[1];
    if ver != SOCKS_VERSION {
        return Err(HandshakeError::InvalidProtocol);
    }
    if nmethods == 0 {
        let _ = stream
            .write_all(&[SOCKS_VERSION, METHOD_NO_ACCEPTABLE])
            .await;
        let _ = stream.flush().await;
        return Err(HandshakeError::InvalidProtocol);
    }

    let mut methods = [0u8; 255];
    let count = usize::from(nmethods);
    stream.read_exact(&mut methods[..count]).await?;
    if !methods[..count].contains(&METHOD_NO_AUTH) {
        let _ = stream
            .write_all(&[SOCKS_VERSION, METHOD_NO_ACCEPTABLE])
            .await;
        let _ = stream.flush().await;
        return Err(HandshakeError::InvalidProtocol);
    }

    stream.write_all(&[SOCKS_VERSION, METHOD_NO_AUTH]).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_request<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> std::result::Result<SocksTarget, HandshakeError> {
    let mut head = [0u8; 4];
    reader.read_exact(&mut head).await?;
    let ver = head[0];
    let cmd = head[1];
    let rsv = head[2];
    let atyp = head[3];

    if ver != SOCKS_VERSION {
        return Err(HandshakeError::InvalidProtocol);
    }
    if rsv != RSV_ZERO {
        return Err(HandshakeError::Reply(REP_GENERAL_FAILURE));
    }

    let host = match atyp {
        ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            reader.read_exact(&mut octets).await?;
            Ipv4Addr::from(octets).to_string()
        }
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            reader.read_exact(&mut octets).await?;
            Ipv6Addr::from(octets).to_string()
        }
        ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            reader.read_exact(&mut len_buf).await?;
            let len = usize::from(len_buf[0]);
            if len == 0 {
                return Err(HandshakeError::Reply(REP_GENERAL_FAILURE));
            }
            let mut raw = [0u8; 255];
            reader.read_exact(&mut raw[..len]).await?;
            let text = std::str::from_utf8(&raw[..len])
                .map_err(|_| HandshakeError::Reply(REP_GENERAL_FAILURE))?;
            if !valid_host(text) {
                return Err(HandshakeError::Reply(REP_GENERAL_FAILURE));
            }
            text.to_owned()
        }
        _ => {
            if cmd != CMD_CONNECT {
                return Err(HandshakeError::Reply(REP_COMMAND_NOT_SUPPORTED));
            }
            return Err(HandshakeError::Reply(REP_ADDRESS_TYPE_NOT_SUPPORTED));
        }
    };

    let mut port_buf = [0u8; 2];
    reader.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);

    if cmd != CMD_CONNECT {
        return Err(HandshakeError::Reply(REP_COMMAND_NOT_SUPPORTED));
    }
    if port == 0 {
        return Err(HandshakeError::Reply(REP_GENERAL_FAILURE));
    }

    Ok(SocksTarget { host, port })
}

async fn socks5_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> std::result::Result<SocksTarget, HandshakeError> {
    read_greeting(stream).await?;
    read_request(stream).await
}

fn decode_connect(body: &[u8]) -> std::result::Result<SocksConnect, (u8, &'static str)> {
    if body.len() > MAX_SOCKS_RPC {
        return Err((REP_GENERAL_FAILURE, "SOCKS request too large."));
    }
    let req: SocksConnect = serde_json::from_slice(body)
        .map_err(|_| (REP_GENERAL_FAILURE, "Invalid SOCKS request."))?;
    if !valid_host(&req.host) || req.port == 0 || req.stream == 0 {
        return Err((REP_GENERAL_FAILURE, "Invalid SOCKS target or stream."));
    }
    Ok(req)
}

fn decode_reply(body: &[u8]) -> Result<SocksReply> {
    if body.len() > MAX_SOCKS_RPC {
        return Err(Error::Packet.into());
    }
    Ok(serde_json::from_slice(body)?)
}

fn random_stream_id() -> Result<u32> {
    let mut id = [0u8; 4];
    getrandom::fill(&mut id).map_err(|_| Error::Entropy)?;
    Ok(u32::from_be_bytes(id) | 1)
}

async fn send_socks_reply(request: leynet_host::Request, reply: &SocksReply) -> bool {
    match serde_json::to_vec(reply) {
        Ok(data) => request.respond(data).await.is_ok(),
        Err(_) => false,
    }
}

async fn wait_peer_online(peer: &Peer, limit: Duration) -> Result<bool> {
    let end = Instant::now() + limit;
    while !peer.status()?.online {
        if Instant::now() >= end {
            return Ok(false);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(true)
}

async fn ask_remote_connect(
    node: &Node,
    peer: &Peer,
    status: &Status,
    req: &SocksConnect,
) -> std::result::Result<SocketAddr, RemoteConnectError> {
    match wait_peer_online(peer, PEER_ONLINE_TIMEOUT).await {
        Ok(true) => {}
        Ok(false) => {
            return Err(RemoteConnectError::PeerError(
                REP_HOST_UNREACHABLE,
                Failure::Message(format!("{} is not connected.", status.name)),
            ));
        }
        Err(e) => return Err(RemoteConnectError::PeerError(REP_GENERAL_FAILURE, e)),
    }

    let payload = serde_json::to_vec(req)
        .map_err(|e| RemoteConnectError::PeerError(REP_GENERAL_FAILURE, e.into()))?;
    let service_name = socks_service_name(&status.id);
    let failed = |e: Error| RemoteConnectError::PeerError(REP_GENERAL_FAILURE, e.into());
    let caller = node
        .caller(&service_name)
        .map_err(|e| RemoteConnectError::PeerError(REP_GENERAL_FAILURE, e))?;
    let _turn = tokio::time::timeout(RPC_CALL_TIMEOUT, caller.turns.acquire())
        .await
        .map_err(|_| failed(Error::Expired))?
        .map_err(|_| failed(Error::State))?;

    for attempt in 0..2u8 {
        let (client, reused) = {
            let mut guard = caller.client.lock().await;
            if let Some(client) = guard.as_ref() {
                (client.clone(), true)
            } else {
                let connect_end = Instant::now() + SERVICE_CONNECT_TIMEOUT;
                let fresh = loop {
                    match tokio::time::timeout_at(connect_end, peer.service_client(&service_name))
                        .await
                    {
                        Ok(Ok(client)) => break Ok(client),
                        Ok(Err(Error::Denied)) => {
                            break Err(RemoteConnectError::Reply(REP_NOT_ALLOWED));
                        }
                        Ok(Err(e)) => {
                            let failure = Failure::Network(e);
                            if failure.passing() && Instant::now() < connect_end {
                                tokio::time::sleep(Duration::from_millis(200)).await;
                                continue;
                            }
                            break Err(RemoteConnectError::PeerError(REP_GENERAL_FAILURE, failure));
                        }
                        Err(_) => {
                            break Err(RemoteConnectError::PeerError(
                                REP_NOT_ALLOWED,
                                Failure::Message(format!(
                                    "{} refused or is not sharing a SOCKS5 proxy.",
                                    status.name
                                )),
                            ));
                        }
                    }
                }?;
                *guard = Some(fresh.clone());
                (fresh, false)
            }
        };

        let call_result = async {
            let mut responses = client.call(&payload, RPC_CALL_TIMEOUT).await?;
            let data = responses.next().await?.ok_or(Error::Packet)?;
            while responses.next().await?.is_some() {}
            decode_reply(&data)
        }
        .await;

        match call_result {
            Ok(SocksReply::Connected { bind_ip, bind_port }) => {
                return Ok(SocketAddr::new(bind_ip, bind_port));
            }
            Ok(SocksReply::Failed { code, reason }) => {
                return Err(match code {
                    REP_SUCCEEDED => RemoteConnectError::Reply(REP_GENERAL_FAILURE),
                    // The program only learns that it is not allowed. Say why here.
                    REP_NOT_ALLOWED => {
                        let reason = reason.chars().filter(|c| !c.is_control()).take(200);
                        RemoteConnectError::PeerError(code, Failure::Message(reason.collect()))
                    }
                    code => RemoteConnectError::Reply(code),
                });
            }
            Err(e) if reused && attempt == 0 && e.passing() => {
                caller.client.lock().await.take();
            }
            Err(Failure::Network(Error::Denied)) => {
                return Err(RemoteConnectError::Reply(REP_NOT_ALLOWED));
            }
            Err(e) => {
                return Err(RemoteConnectError::PeerError(REP_GENERAL_FAILURE, e));
            }
        }
    }

    Err(RemoteConnectError::Reply(REP_GENERAL_FAILURE))
}

async fn handle_client(node: Arc<Node>, peer_name: &str, mut socket: TcpStream) -> Result<()> {
    let _ = socket.set_nodelay(true);
    let target = match tokio::time::timeout(HANDSHAKE_TIMEOUT, socks5_handshake(&mut socket)).await
    {
        Ok(Ok(target)) => target,
        Ok(Err(HandshakeError::Reply(code))) => {
            let _ = write_reply(&mut socket, code, UNSPECIFIED_ADDR).await;
            let _ = socket.shutdown().await;
            return Ok(());
        }
        Ok(Err(HandshakeError::InvalidProtocol | HandshakeError::Io)) | Err(_) => {
            let _ = socket.shutdown().await;
            return Ok(());
        }
    };

    let (peer, status) = match node.find_soon(peer_name, NAMES).await {
        Ok(found) => found,
        Err(e) => {
            let _ = write_reply(&mut socket, REP_HOST_UNREACHABLE, UNSPECIFIED_ADDR).await;
            let _ = socket.shutdown().await;
            return Err(e);
        }
    };

    let _tunnel = match node.tunnel(&peer).await {
        Ok(tunnel) => tunnel,
        Err(e) => {
            let _ = write_reply(&mut socket, REP_GENERAL_FAILURE, UNSPECIFIED_ADDR).await;
            let _ = socket.shutdown().await;
            return Err(e);
        }
    };

    let stream = match random_stream_id() {
        Ok(id) => id,
        Err(e) => {
            let _ = write_reply(&mut socket, REP_GENERAL_FAILURE, UNSPECIFIED_ADDR).await;
            let _ = socket.shutdown().await;
            return Err(e);
        }
    };

    let req = SocksConnect {
        host: target.host,
        port: target.port,
        stream,
    };

    let bind_addr = match ask_remote_connect(&node, &peer, &status, &req).await {
        Ok(bind_addr) => bind_addr,
        Err(RemoteConnectError::Reply(code)) => {
            let _ = write_reply(&mut socket, code, UNSPECIFIED_ADDR).await;
            let _ = socket.shutdown().await;
            return Ok(());
        }
        Err(RemoteConnectError::PeerError(code, err)) => {
            let _ = write_reply(&mut socket, code, UNSPECIFIED_ADDR).await;
            let _ = socket.shutdown().await;
            return Err(err);
        }
    };

    if write_reply(&mut socket, REP_SUCCEEDED, bind_addr)
        .await
        .is_err()
    {
        return Ok(());
    }

    let _ = tunnel::run_tcp(peer, STREAM_CHANNEL, stream, socket, &[], node.left()).await;
    Ok(())
}

pub async fn serve(node: Arc<Node>, allowed: BTreeSet<Id>, egress: ProxyEgress) -> Result<()> {
    let own = loop {
        let snapshot = node.snapshot()?;
        if snapshot.owner.is_some() {
            break snapshot.id;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };

    let services = node.net.serve(&socks_service_name(&own));
    let mut services = if allowed.is_empty() {
        services.allow_members()
    } else {
        services.allow(allowed.iter().copied())
    };
    let allowed = Arc::new(allowed);

    loop {
        let request = match services.accept().await {
            Ok(request) => request,
            Err(_) => {
                node.net.snapshot()?;
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        let allowed = allowed.clone();
        let node = node.clone();
        tokio::spawn(async move {
            let peer = request.peer().clone();
            node.grants.wait_known(&node.net, peer.id()).await;
            let refused = if allowed.is_empty() || allowed.contains(&peer.id()) {
                let check = node.grants.check(peer.id(), "proxy");
                check.err().map(|e| e.to_string())
            } else {
                Some("This device is not allowed to use the proxy.".into())
            };
            if let Some(reason) = refused {
                let code = REP_NOT_ALLOWED;
                let _ = send_socks_reply(request, &SocksReply::Failed { code, reason }).await;
                return;
            }

            let connect = match decode_connect(&request.body) {
                Ok(connect) => connect,
                Err((code, reason)) => {
                    let _ = send_socks_reply(
                        request,
                        &SocksReply::Failed {
                            code,
                            reason: reason.into(),
                        },
                    )
                    .await;
                    return;
                }
            };

            let Ok(_tunnel) = node.tunnels.accept(peer.id()).await else {
                let _ = send_socks_reply(
                    request,
                    &SocksReply::Failed {
                        code: REP_GENERAL_FAILURE,
                        reason: "Proxy connection limit reached.".into(),
                    },
                )
                .await;
                return;
            };

            // Resolve once and dial only the SocketAddrs that passed the check, so
            // that DNS rebinding cannot bypass the policy in between.
            let deadline = Instant::now() + CONNECT_TIMEOUT;
            let resolved: Vec<SocketAddr> = match connect.host.parse::<IpAddr>() {
                Ok(ip) => vec![SocketAddr::new(ip, connect.port)],
                Err(_) => match tokio::time::timeout_at(
                    deadline,
                    tokio::net::lookup_host((connect.host.as_str(), connect.port)),
                )
                .await
                {
                    Ok(Ok(addrs)) => addrs.collect(),
                    Ok(Err(err)) => {
                        let _ = send_socks_reply(
                            request,
                            &SocksReply::Failed {
                                code: io_error_to_reply_code(err.kind()),
                                reason: "Target host lookup failed.".into(),
                            },
                        )
                        .await;
                        return;
                    }
                    Err(_) => {
                        let _ = send_socks_reply(
                            request,
                            &SocksReply::Failed {
                                code: REP_TTL_EXPIRED,
                                reason: "Target lookup timed out.".into(),
                            },
                        )
                        .await;
                        return;
                    }
                },
            };
            if resolved.is_empty() {
                let _ = send_socks_reply(
                    request,
                    &SocksReply::Failed {
                        code: REP_HOST_UNREACHABLE,
                        reason: "Target host resolved to no addresses.".into(),
                    },
                )
                .await;
                return;
            }
            // Exactly these are dialed, so a blocked one next to them does no harm.
            let permitted = egress.among(resolved);
            if permitted.is_empty() {
                let _ = send_socks_reply(
                    request,
                    &SocksReply::Failed {
                        code: REP_NOT_ALLOWED,
                        reason: "Destination address is blocked by proxy egress policy.".into(),
                    },
                )
                .await;
                return;
            }

            let tcp =
                match tokio::time::timeout_at(deadline, TcpStream::connect(&permitted[..])).await {
                    Ok(Ok(tcp)) => tcp,
                    Ok(Err(err)) => {
                        let _ = send_socks_reply(
                            request,
                            &SocksReply::Failed {
                                code: io_error_to_reply_code(err.kind()),
                                reason: "Target connection failed.".into(),
                            },
                        )
                        .await;
                        return;
                    }
                    Err(_) => {
                        let _ = send_socks_reply(
                            request,
                            &SocksReply::Failed {
                                code: REP_TTL_EXPIRED,
                                reason: "Target connection timed out.".into(),
                            },
                        )
                        .await;
                        return;
                    }
                };

            let _ = tcp.set_nodelay(true);
            let (bind_ip, bind_port) = tcp
                .local_addr()
                .map(|addr| (addr.ip(), addr.port()))
                .unwrap_or((IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));

            let delivered =
                send_socks_reply(request, &SocksReply::Connected { bind_ip, bind_port }).await;
            if !delivered {
                return;
            }

            let over = node.grants.ended(peer.id(), "proxy");
            let stream = connect.stream;
            let _ = tunnel::run_tcp(peer.clone(), STREAM_CHANNEL, stream, tcp, &[], over).await;
        });
    }
}

pub async fn forward(node: Arc<Node>, listener: TcpListener, forward: SocksForward) -> Result<()> {
    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));

    loop {
        let socket = match listener.accept().await {
            Ok((socket, _)) => socket,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            drop(socket);
            continue;
        };
        let node = node.clone();
        let peer_name = forward.peer().to_owned();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = handle_client(node, &peer_name, socket).await {
                eprintln!("socks ({peer_name}): {e}");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socks_forward_from_str_parses_valid_and_rejects_invalid() {
        let port_only: SocksForward = "1080=home".parse().unwrap();
        assert_eq!(port_only.listen(), SocketAddr::from(([127, 0, 0, 1], 1080)));
        assert_eq!(port_only.peer(), "home");

        let v4: SocksForward = "127.0.0.1:9050=owner".parse().unwrap();
        assert_eq!(v4.listen(), SocketAddr::from(([127, 0, 0, 1], 9050)));
        assert_eq!(v4.peer(), "owner");

        let v6: SocksForward = "[::1]:1081=laptop".parse().unwrap();
        assert_eq!(
            v6.listen(),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 1081)
        );
        assert_eq!(v6.peer(), "laptop");

        for bad in [
            "1080",
            "1080=",
            "=home",
            "70000=home",
            "not-an-ip:1080=home",
        ] {
            assert!(bad.parse::<SocksForward>().is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn greeting_accepts_no_auth_and_rejects_malformed() {
        // Accepts NO_AUTH when listed alongside other methods.
        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(&[0x05, 0x02, 0x02, 0x00]).await.unwrap();
        assert!(read_greeting(&mut server).await.is_ok());
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00]);

        // Missing NO_AUTH replies [0x05, 0xFF].
        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(&[0x05, 0x02, 0x01, 0x02]).await.unwrap();
        assert!(matches!(
            read_greeting(&mut server).await,
            Err(HandshakeError::InvalidProtocol)
        ));
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0xFF]);

        // Zero methods replies [0x05, 0xFF].
        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(&[0x05, 0x00]).await.unwrap();
        assert!(matches!(
            read_greeting(&mut server).await,
            Err(HandshakeError::InvalidProtocol)
        ));
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0xFF]);

        // Wrong version fails closed without accepting.
        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(&[0x04, 0x01, 0x00]).await.unwrap();
        assert!(matches!(
            read_greeting(&mut server).await,
            Err(HandshakeError::InvalidProtocol)
        ));
    }

    #[tokio::test]
    async fn request_parsing_handles_ipv4_ipv6_domain_and_rejections() {
        // IPv4 CONNECT
        let mut req: &[u8] = &[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x1F, 0x90];
        assert_eq!(
            read_request(&mut req).await.unwrap(),
            SocksTarget {
                host: "127.0.0.1".into(),
                port: 8080,
            }
        );

        // IPv6 CONNECT
        let v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let mut v6_bytes = vec![0x05, 0x01, 0x00, 0x04];
        v6_bytes.extend_from_slice(&v6.octets());
        v6_bytes.extend_from_slice(&443u16.to_be_bytes());
        let mut slice = v6_bytes.as_slice();
        assert_eq!(
            read_request(&mut slice).await.unwrap(),
            SocksTarget {
                host: "2001:db8::1".into(),
                port: 443,
            }
        );

        // Domain CONNECT
        let domain = b"example.com";
        let mut dom_bytes = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
        dom_bytes.extend_from_slice(domain);
        dom_bytes.extend_from_slice(&80u16.to_be_bytes());
        let mut slice = dom_bytes.as_slice();
        assert_eq!(
            read_request(&mut slice).await.unwrap(),
            SocksTarget {
                host: "example.com".into(),
                port: 80,
            }
        );

        // Unsupported BIND command -> 0x07
        let mut bind_req: &[u8] = &[0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50];
        assert!(matches!(
            read_request(&mut bind_req).await,
            Err(HandshakeError::Reply(REP_COMMAND_NOT_SUPPORTED))
        ));

        // Unsupported UDP ASSOCIATE -> 0x07
        let mut udp_req: &[u8] = &[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0x00, 0x00];
        assert!(matches!(
            read_request(&mut udp_req).await,
            Err(HandshakeError::Reply(REP_COMMAND_NOT_SUPPORTED))
        ));

        // Zero port -> 0x01
        let mut zero_port: &[u8] = &[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x00];
        assert!(matches!(
            read_request(&mut zero_port).await,
            Err(HandshakeError::Reply(REP_GENERAL_FAILURE))
        ));

        // Invalid ATYP -> 0x08
        let mut bad_atyp: &[u8] = &[0x05, 0x01, 0x00, 0x09, 0, 0, 0, 0, 0x00, 0x50];
        assert!(matches!(
            read_request(&mut bad_atyp).await,
            Err(HandshakeError::Reply(REP_ADDRESS_TYPE_NOT_SUPPORTED))
        ));

        // Nonzero RSV -> 0x01
        let mut bad_rsv: &[u8] = &[0x05, 0x01, 0x01, 0x01, 127, 0, 0, 1, 0x00, 0x50];
        assert!(matches!(
            read_request(&mut bad_rsv).await,
            Err(HandshakeError::Reply(REP_GENERAL_FAILURE))
        ));

        // Wrong version -> InvalidProtocol
        let mut bad_ver: &[u8] = &[0x04, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50];
        assert!(matches!(
            read_request(&mut bad_ver).await,
            Err(HandshakeError::InvalidProtocol)
        ));

        // Domain with NUL byte -> 0x01
        let mut nul_dom: &[u8] = &[0x05, 0x01, 0x00, 0x03, 4, b'a', 0, b'b', b'c', 0x00, 0x50];
        assert!(matches!(
            read_request(&mut nul_dom).await,
            Err(HandshakeError::Reply(REP_GENERAL_FAILURE))
        ));

        // Empty domain -> 0x01
        let mut empty_dom: &[u8] = &[0x05, 0x01, 0x00, 0x03, 0, 0x00, 0x50];
        assert!(matches!(
            read_request(&mut empty_dom).await,
            Err(HandshakeError::Reply(REP_GENERAL_FAILURE))
        ));
    }

    #[test]
    fn reply_encoding_and_error_kind_mapping() {
        let v4 = encode_reply(REP_SUCCEEDED, SocketAddr::from(([127, 0, 0, 1], 43210)));
        assert_eq!(v4, vec![0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0xA8, 0xCA]);

        let v6 = encode_reply(
            REP_SUCCEEDED,
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8443),
        );
        let mut expected_v6 = vec![0x05, 0x00, 0x00, 0x04];
        expected_v6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        expected_v6.extend_from_slice(&8443u16.to_be_bytes());
        assert_eq!(v6, expected_v6);

        let err = encode_reply(REP_CONNECTION_REFUSED, UNSPECIFIED_ADDR);
        assert_eq!(err, vec![0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);

        assert_eq!(
            io_error_to_reply_code(ErrorKind::ConnectionRefused),
            REP_CONNECTION_REFUSED
        );
        assert_eq!(
            io_error_to_reply_code(ErrorKind::NetworkUnreachable),
            REP_NETWORK_UNREACHABLE
        );
        assert_eq!(
            io_error_to_reply_code(ErrorKind::HostUnreachable),
            REP_HOST_UNREACHABLE
        );
        assert_eq!(io_error_to_reply_code(ErrorKind::TimedOut), REP_TTL_EXPIRED);
        assert_eq!(
            io_error_to_reply_code(ErrorKind::BrokenPipe),
            REP_GENERAL_FAILURE
        );
    }

    #[test]
    fn rpc_validation_enforces_bounds_and_host_checks() {
        let valid = serde_json::to_vec(&SocksConnect {
            host: "localhost".into(),
            port: 8080,
            stream: 3,
        })
        .unwrap();
        assert!(decode_connect(&valid).is_ok());

        let v6 = serde_json::to_vec(&SocksConnect {
            host: "::1".into(),
            port: 8080,
            stream: 3,
        })
        .unwrap();
        assert!(decode_connect(&v6).is_ok());

        // Oversized
        assert!(decode_connect(&vec![b' '; MAX_SOCKS_RPC + 1]).is_err());
        assert!(decode_reply(&vec![b' '; MAX_SOCKS_RPC + 1]).is_err());

        // Zero port / zero stream / bad host
        for bad in [
            SocksConnect {
                host: "localhost".into(),
                port: 0,
                stream: 1,
            },
            SocksConnect {
                host: "localhost".into(),
                port: 80,
                stream: 0,
            },
            SocksConnect {
                host: String::new(),
                port: 80,
                stream: 1,
            },
            SocksConnect {
                host: "a\nb".into(),
                port: 80,
                stream: 1,
            },
            SocksConnect {
                host: "a".repeat(256),
                port: 80,
                stream: 1,
            },
        ] {
            let raw = serde_json::to_vec(&bad).unwrap();
            assert!(decode_connect(&raw).is_err(), "{bad:?}");
        }

        // Unknown fields rejected
        let extra = br#"{"host":"localhost","port":80,"stream":1,"extra":2}"#;
        assert!(decode_connect(extra).is_err());
        let extra_reply =
            br#"{"status":"connected","bind_ip":"127.0.0.1","bind_port":80,"extra":1}"#;
        assert!(decode_reply(extra_reply).is_err());

        let reply = serde_json::to_vec(&SocksReply::Connected {
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            bind_port: 12345,
        })
        .unwrap();
        assert_eq!(
            decode_reply(&reply).unwrap(),
            SocksReply::Connected {
                bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                bind_port: 12345,
            }
        );
    }

    /// A name can have addresses that may not be dialed next to one that may. On a
    /// network without IPv4 that is every host without IPv6: the name server there
    /// adds an address that leads through a gateway.
    #[test]
    fn only_the_permitted_addresses_of_a_name_are_dialed() {
        let among = |egress: ProxyEgress, addresses: &[&str]| -> Vec<String> {
            let resolved = addresses
                .iter()
                .map(|a| SocketAddr::new(a.parse().unwrap(), 443));
            let left = egress.among(resolved.collect());
            left.iter().map(|a| a.ip().to_string()).collect()
        };
        for egress in [ProxyEgress::Lan, ProxyEgress::Internet] {
            // example.com with DNS64.
            let both = ["64:ff9b::5db8:d822", "93.184.216.34"];
            assert_eq!(
                among(egress, &both),
                ["64:ff9b::5db8:d822", "93.184.216.34"]
            );
            // The local kind of such a gateway can lead anywhere.
            let local = ["64:ff9b:1::5db8:d822", "93.184.216.34", "127.0.0.1", "::1"];
            assert_eq!(among(egress, &local), ["93.184.216.34"]);
            // What may not be dialed directly may not be through the gateway either,
            // and private addresses have no place there at all.
            for hidden in [
                "64:ff9b::7f00:1",
                "64:ff9b::a9fe:a9fe",
                "64:ff9b::a83f:8110",
                "64:ff9b::a00:1",
                "64:ff9b::c0a8:101",
                "64:ff9b::6464:64c8",
                "64:ff9b::",
                "64:ff9b::ffff:ffff",
                "64:ff9b::1:808:808",
            ] {
                assert!(among(egress, &[hidden]).is_empty(), "{hidden}");
            }
            assert!(among(egress, &["127.0.0.1", "::1", "169.254.169.254"]).is_empty());
        }
        let mixed = ["10.0.0.1", "1.1.1.1", "fd00::1"];
        assert_eq!(among(ProxyEgress::Lan, &mixed), mixed);
        assert_eq!(among(ProxyEgress::Internet, &mixed), ["1.1.1.1"]);

        // A neighbor can have a public address. What this device has itself is one.
        let address = |text: &str| text.parse::<Ipv6Addr>().unwrap();
        let here = address("2a02:8106:1:2:3::4");
        assert!(in_one_network(here, address("2a02:8106:1:2:ffff::1")));
        assert!(!in_one_network(here, address("2a02:8106:1:3:3::4")));
        assert!(is_next_door("[::1]:80".parse().unwrap()));
        assert!(!is_next_door("127.0.0.1:80".parse().unwrap()));
    }

    #[test]
    fn proxy_egress_blocks_loopback_metadata_mapped_and_private_ranges() {
        let parse = |s: &str| s.parse::<IpAddr>().unwrap();
        // Default Lan policy blocks loopback, cloud metadata, unspecified,
        // multicast, NAT64, 6to4, Teredo, and IPv4-mapped bypasses.
        for blocked in [
            "127.0.0.1",
            "127.255.255.254",
            "0.0.0.0",
            "0.1.2.3",
            "169.254.169.254",
            "100.100.100.200",
            "::ffff:100.100.100.200",
            "168.63.129.16",
            "fd00:ec2::254",
            "fd20:ce::254",
            "224.0.0.1",
            "255.255.255.255",
            "240.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "198.18.0.1",
            "::1",
            "::",
            "::127.0.0.1",
            "::169.254.169.254",
            "::ffff:0:127.0.0.1",
            "100::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "2001:db8::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "3fff::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::7f00:1",
            "64:ff9b:1::7f00:1",
            "2002:7f00:1::1",
            "2001::1",
        ] {
            assert!(
                !ProxyEgress::Lan.permits(parse(blocked)),
                "Lan must block {blocked}"
            );
            assert!(
                !ProxyEgress::Internet.permits(parse(blocked)),
                "Internet must block {blocked}"
            );
            assert!(
                ProxyEgress::Any.permits(parse(blocked)),
                "Any must allow {blocked}"
            );
        }
        // RFC 1918 / CGNAT / ULA allowed in Lan, blocked in Internet.
        for private in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "100.100.100.201",
            "fd00:ec2::253",
            "::ffff:10.0.0.1",
            "fc00::1",
            "fd4c:4559:1::1",
        ] {
            assert!(
                ProxyEgress::Lan.permits(parse(private)),
                "Lan must allow {private}"
            );
            assert!(
                !ProxyEgress::Internet.permits(parse(private)),
                "Internet must block {private}"
            );
        }
        // Public routable unicast allowed by all policies.
        for public in ["1.1.1.1", "93.184.216.34", "2606:4700:4700::1111"] {
            assert!(ProxyEgress::Lan.permits(parse(public)));
            assert!(ProxyEgress::Internet.permits(parse(public)));
            assert!(ProxyEgress::Any.permits(parse(public)));
        }
    }
}
