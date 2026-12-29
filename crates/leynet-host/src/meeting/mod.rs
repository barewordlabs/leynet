//! Optional `/v1/meet` WebSocket switch (`LNR1`).
//!
//! Both peers dial outbound. No names, credentials, roster, location, or
//! chosen forwarding destinations are accepted here. Multiple applications may
//! safely share one switch via distinct 8-byte `app_domain` namespaces.

use crate::network::Network;
mod limits;
mod pass;
mod purse;
mod reflect;
mod stream;
mod switch;

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use std::time::{Duration, Instant};

use leynet_core::config::DEFAULT_SWITCH_WS_PORT;
use leynet_core::join::CODE;
use leynet_core::mesh::DATAGRAM;
use leynet_core::pass::MeetingPass;
use leynet_core::rendezvous::{
    KIND_DATA, KIND_RENDEZVOUS, PATH, ROLE_JOINER, ROLE_OFFERER, ROLE_RESERVE, Registration,
    SelectorPolicy, is_path, join_room, path, refusal, reserve_room, validate_endpoint,
};
use leynet_core::{Error, Result};
use tungstenite::handshake::server::{Callback, ErrorResponse, Request, Response};
use tungstenite::protocol::WebSocketConfig;
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{Message, WebSocket};

pub use data::{Probe, probe};
pub use limits::{Limits, Traffic};
pub use pass::{PassIssuer, Passes, holder_of};
pub use reflect::Reflector;
#[cfg(test)]
pub(crate) use stream::Stream;
pub use switch::Switch;

/// `LNQ1`. With this a switch asks a matched data leg whether its device is still
/// there. The device sends it back.
pub(crate) const QUESTION: [u8; 8] = *b"LNQ1\0\0\0\0";

/// What a device uses to get into a meeting point.
#[derive(Clone, Default)]
pub(crate) struct Entry {
    pub network: Network,
    pub pass: Option<MeetingPass>,
}

/// Whether a valid endpoint can receive a pass over TLS or loopback.
/// This does not establish that the operator accepts the pass.
pub fn can_send_pass(endpoint: &str) -> bool {
    validate_endpoint(endpoint).is_ok()
        && endpoint
            .parse::<SocketAddr>()
            .map_or(true, |address| address.ip().is_loopback())
}

impl Entry {
    /// The pass, unless others could read it on the way. A meeting point without a host
    /// name has no TLS.
    fn pass_for(&self, endpoint: &str) -> Option<&MeetingPass> {
        self.pass.as_ref().filter(|_| can_send_pass(endpoint))
    }
}

impl From<Network> for Entry {
    fn from(network: Network) -> Self {
        Self {
            network,
            pass: None,
        }
    }
}

/// The address to ask for. A meeting point with a host name can run as several
/// instances, and picks one by the door.
fn url(scheme: &str, endpoint: &str, door: Option<u8>) -> String {
    let path = match door {
        Some(door) if scheme == "wss" => path(door),
        _ => PATH.into(),
    };
    format!("{scheme}://{endpoint}{path}")
}

pub const DEFAULT_PORT: u16 = DEFAULT_SWITCH_WS_PORT;
pub const MEET_PATH: &str = PATH;

fn config() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(4096)
        .write_buffer_size(0)
        .max_write_buffer_size(32768)
        .max_frame_size(Some(DATAGRAM))
        .max_message_size(Some(DATAGRAM))
}

fn temporary(err: &tungstenite::Error) -> bool {
    matches!(
        err,
        tungstenite::Error::Io(e)
            if matches!(
                e.kind(),
                ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
            )
    )
}

fn frame<S: Read + Write>(s: &mut WebSocket<S>) -> Result<Option<Vec<u8>>> {
    match s.read() {
        Ok(Message::Binary(data)) => Ok(Some(data.to_vec())),
        Ok(Message::Ping(_) | Message::Pong(_)) => Ok(None),
        Err(e) if temporary(&e) => Ok(None),
        _ => Err(Error::CodeUnavailable),
    }
}

/// Meeting points that this process hosts, each with a loopback address for the
/// same switch. A firewall can block or delay the public address, even for
/// this device's own connections.
static HOSTED: std::sync::Mutex<Vec<(SocketAddr, SocketAddr)>> = std::sync::Mutex::new(Vec::new());

fn nearest(address: SocketAddr) -> SocketAddr {
    let Ok(hosted) = HOSTED.lock() else {
        return address;
    };
    let own = |ip| std::net::UdpSocket::bind(SocketAddr::new(ip, 0)).is_ok();
    hosted
        .iter()
        .find(|(public, _)| {
            *public == address
                || public.ip().is_unspecified()
                    && public.port() == address.port()
                    && own(address.ip())
        })
        .map_or(address, |(_, door)| *door)
}

/// Whether a meeting point at this address answers in time.
async fn answers(address: SocketAddr, within: Duration) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let ask = async {
        let mut socket = tokio::net::TcpStream::connect(address).await?;
        // Not a valid registration, so the switch ends the connection.
        socket
            .write_all(b"GET / HTTP/1.1\r\nHost: leynet\r\n\r\n")
            .await?;
        socket.read(&mut [0; 1]).await
    };
    tokio::time::timeout(within, ask)
        .await
        .is_ok_and(|answer| answer.is_ok())
}

fn dial(endpoint: &str, network: &Network) -> Result<(TcpStream, &'static str)> {
    validate_endpoint(endpoint)?;
    let (addresses, scheme) = if let Ok(addr) = endpoint.parse::<SocketAddr>() {
        // An externally managed network decides about its own routes.
        let addr = match network.0 {
            None => nearest(addr),
            Some(_) => addr,
        };
        (vec![addr], "ws")
    } else {
        let mut addresses: Vec<_> = network
            .resolve(endpoint, 443)
            .map_err(|_| Error::Meeting)?
            .into_iter()
            .take(8)
            .collect();
        if let Some(first) = addresses.first()
            && let Some(other) = addresses
                .iter()
                .position(|addr| addr.is_ipv4() != first.is_ipv4())
        {
            addresses.swap(1, other);
        }
        (addresses, "wss")
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(7);
    let mut connected = None;
    for (i, addr) in addresses.iter().enumerate() {
        network.check()?;
        if scheme == "wss" {
            // Probe routing through the same generation-bound provider. A
            // connected UDP socket checks the interface without sending data.
            let any = if addr.is_ipv4() {
                SocketAddr::from(([0; 4], 0))
            } else {
                SocketAddr::from(([0; 8], 0))
            };
            match network.udp(any) {
                Ok(socket) if socket.connect(addr).is_ok() => {}
                Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    return Err(Error::Meeting);
                }
                _ => continue,
            }
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let timeout = if i + 1 == addresses.len() {
            remaining
        } else {
            remaining.min(Duration::from_millis(1500))
        };
        match network.tcp(*addr, timeout) {
            Ok(tcp) => {
                connected = Some(tcp);
                break;
            }
            Err(Error::Io(e)) if e.kind() != std::io::ErrorKind::PermissionDenied => continue,
            Err(_) => return Err(Error::Meeting),
        }
    }
    network.check()?;
    let tcp = connected.ok_or(Error::Meeting)?;
    tcp.set_nodelay(true)?;
    tcp.set_write_timeout(Some(Duration::from_secs(8)))?;
    tcp.set_read_timeout(Some(Duration::from_secs(8)))?;
    Ok((tcp, scheme))
}

fn tls_config() -> Result<rustls::ClientConfig> {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| Error::Meeting)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(tls)
}

pub(crate) mod data;
/// Process-wide reactor used by the host and blocking native bindings.
pub fn runtime() -> Result<&'static tokio::runtime::Runtime> {
    data::runtime()
}
pub struct Wire(WebSocket<MaybeTlsStream<TcpStream>>, Network);

impl Wire {
    fn tcp(&self) -> Result<&TcpStream> {
        match self.0.get_ref() {
            MaybeTlsStream::Plain(s) => Ok(s),
            MaybeTlsStream::Rustls(s) => Ok(&s.sock),
            _ => Err(Error::Meeting),
        }
    }

    /// Register one side of a bilateral `KIND_DATA` channel (`LNR1`).
    pub fn register_data(
        endpoint: &str,
        app_domain: [u8; 8],
        offerer: bool,
        room: &[u8; 32],
    ) -> Result<Self> {
        Self::register_data_on(endpoint, app_domain, offerer, room, Entry::default())
    }

    pub(crate) fn register_data_on(
        endpoint: &str,
        app_domain: [u8; 8],
        offerer: bool,
        room: &[u8; 32],
        entry: Entry,
    ) -> Result<Self> {
        let reg = Registration {
            kind: KIND_DATA,
            role: if offerer { ROLE_OFFERER } else { ROLE_JOINER },
            purpose: 0,
            app_domain,
            room: *room,
        };
        let mut connection = Self::open(endpoint, &reg, entry)?;
        if connection.next::<1>(Duration::from_secs(6))? != [1] {
            return Err(Error::CodeUnavailable);
        }
        Ok(connection)
    }

    /// Register an offerer or joiner on a fixed 2-digit rendezvous room (`LNR1`).
    pub fn register_rendezvous(
        endpoint: &str,
        app_domain: [u8; 8],
        purpose: u8,
        offerer: bool,
        code: &[u8; CODE],
    ) -> Result<Self> {
        Self::register_rendezvous_on(
            endpoint,
            app_domain,
            purpose,
            offerer,
            code,
            Entry::default(),
        )
    }

    pub(crate) fn register_rendezvous_on(
        endpoint: &str,
        app_domain: [u8; 8],
        purpose: u8,
        offerer: bool,
        code: &[u8; CODE],
        entry: Entry,
    ) -> Result<Self> {
        let reg = Registration {
            kind: KIND_RENDEZVOUS,
            role: if offerer { ROLE_OFFERER } else { ROLE_JOINER },
            purpose,
            app_domain,
            room: join_room(code)?,
        };
        let mut connection = Self::open(endpoint, &reg, entry)?;
        if connection.next::<1>(Duration::from_secs(6))? != [1] {
            return Err(Error::CodeUnavailable);
        }
        Ok(connection)
    }

    /// Reserve an unoccupied 2-digit public selector matching `policy` inside
    /// `(app_domain, purpose)` before displaying the join code. Secret digits
    /// never cross the registration boundary.
    pub fn reserve(
        endpoint: &str,
        app_domain: [u8; 8],
        purpose: u8,
        policy: SelectorPolicy,
        code: &mut [u8; CODE],
    ) -> Result<Self> {
        Self::reserve_on(
            endpoint,
            app_domain,
            purpose,
            policy,
            code,
            Entry::default(),
        )
    }

    pub(crate) fn reserve_on(
        endpoint: &str,
        app_domain: [u8; 8],
        purpose: u8,
        policy: SelectorPolicy,
        code: &mut [u8; CODE],
        entry: Entry,
    ) -> Result<Self> {
        let reg = Registration {
            kind: KIND_RENDEZVOUS,
            role: ROLE_RESERVE,
            purpose,
            app_domain,
            room: reserve_room(code, policy)?,
        };
        let mut connection = Self::open(endpoint, &reg, entry)?;
        let [result, a, b] = connection.next::<3>(Duration::from_secs(6))?;
        if result == 0 {
            return Err(Error::Capacity);
        }
        if result != 1 || !policy.matches(a, b) {
            return Err(Error::Packet);
        }
        code[..2].copy_from_slice(&[a, b]);
        Ok(connection)
    }

    /// Open a `/v1/meet` WebSocket connection and send an arbitrary initial
    /// binary frame (used by high-level registration methods and conformance
    /// tests).
    pub fn open_raw(endpoint: &str, initial_frame: &[u8]) -> Result<Self> {
        Self::connect(endpoint, None, initial_frame, Network::default())
    }

    fn open(endpoint: &str, reg: &Registration, entry: Entry) -> Result<Self> {
        let frame = reg.encode_with(entry.pass_for(endpoint))?;
        Self::connect(endpoint, Some(reg.door()), &frame, entry.network)
    }

    fn connect(
        endpoint: &str,
        door: Option<u8>,
        initial_frame: &[u8],
        network: Network,
    ) -> Result<Self> {
        let (tcp, scheme) = dial(endpoint, &network)?;
        let tls = tls_config()?;
        let (ws, _) = tungstenite::client_tls_with_config(
            url(scheme, endpoint, door),
            tcp,
            Some(config()),
            Some(tungstenite::Connector::Rustls(Arc::new(tls))),
        )
        .map_err(|_| Error::Meeting)?;
        let mut connection = Self(ws, network);
        connection.send(initial_frame.to_vec())?;
        Ok(connection)
    }

    pub fn send(&mut self, data: Vec<u8>) -> Result<()> {
        self.1.check()?;
        self.0
            .send(Message::Binary(data.into()))
            .map_err(|_| Error::CodeUnavailable)
    }

    pub fn next<const N: usize>(&mut self, timeout: Duration) -> Result<[u8; N]> {
        let until = Instant::now() + timeout;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Error::CodeUnavailable);
            }
            self.tcp()?.set_read_timeout(Some(left))?;
            if let Some(bytes) = self.read_data()? {
                return bytes
                    .try_into()
                    .map_err(|bytes: Vec<u8>| refusal(&bytes).unwrap_or(Error::Packet));
            }
        }
    }

    pub fn next_vec(&mut self, timeout: Duration) -> Result<Vec<u8>> {
        let until = Instant::now() + timeout;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Error::CodeUnavailable);
            }
            self.tcp()?.set_read_timeout(Some(left))?;
            if let Some(bytes) = self.read_data()? {
                return Ok(bytes);
            }
        }
    }

    pub fn matched(&mut self, end: Instant, stop: &AtomicBool) -> Result<()> {
        self.tcp()?
            .set_read_timeout(Some(Duration::from_millis(300)))?;
        let mut ping = Instant::now();
        while !stop.load(Ordering::Acquire) && Instant::now() < end {
            if self.poll_match(&mut ping)? {
                return Ok(());
            }
        }
        Err(Error::CodeExpired)
    }

    pub(crate) fn poll_match(&mut self, ping: &mut Instant) -> Result<bool> {
        if let Some(bytes) = self.read_data()? {
            return if bytes == [2] {
                Ok(true)
            } else {
                Err(refusal(&bytes).unwrap_or(Error::Packet))
            };
        }
        if ping.elapsed() >= Duration::from_secs(20) {
            self.1.check()?;
            self.0
                .send(Message::Ping(Default::default()))
                .map_err(|_| Error::Meeting)?;
            *ping = Instant::now();
        }
        Ok(false)
    }

    pub fn read_data(&mut self) -> Result<Option<Vec<u8>>> {
        self.1.check()?;
        let result = frame(&mut self.0)?;
        self.1.check()?;
        Ok(result)
    }

    pub fn fast(&self) -> Result<()> {
        self.tcp()?
            .set_read_timeout(Some(Duration::from_millis(12)))?;
        Ok(())
    }
}

struct MeetingUpgrade;

impl Callback for MeetingUpgrade {
    fn on_request(
        self,
        req: &Request,
        reply: Response,
    ) -> std::result::Result<Response, ErrorResponse> {
        if !req
            .uri()
            .path_and_query()
            .is_some_and(|u| is_path(u.as_str()))
            || req.headers().contains_key("origin")
        {
            let mut error = ErrorResponse::new(None);
            *error.status_mut() = tungstenite::http::StatusCode::NOT_FOUND;
            return Err(error);
        }
        Ok(reply)
    }
}

/// Serve a local or self-hosted `/v1/meet` switch with the specified `Limits`.
pub fn serve_with_limits(listener: TcpListener, limits: Limits, stop: &AtomicBool) -> Result<()> {
    if tokio::runtime::Handle::try_current().is_ok() {
        return Err(Error::State);
    }
    data::runtime()?.block_on(async {
        let switch = Switch::new(limits)?;
        tokio::select! {
            result = switch.serve(listener, None, crate::Fence::default()) => result,
            () = async {
                while !stop.load(Ordering::Acquire) {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            } => Ok(()),
        }
    })
}

/// LAN and managed listeners share registration, pairing, and limits.
pub fn serve(listener: TcpListener, stop: &AtomicBool) -> Result<()> {
    serve_with_limits(listener, Limits::default(), stop)
}

pub struct Server {
    address: SocketAddr,
    door: Option<SocketAddr>,
    task: tokio::task::JoinHandle<Result<()>>,
}

impl Server {
    pub fn bind(address: SocketAddr) -> Result<Self> {
        Self::bind_with_limits(address, Limits::default())
    }

    pub fn bind_with_limits(address: SocketAddr, limits: Limits) -> Result<Self> {
        Self::bind_with(address, Switch::new(limits)?)
    }

    /// Runs a switch with settings of its own, such as [`Switch::with_passes`].
    pub fn bind_with(address: SocketAddr, switch: Switch) -> Result<Self> {
        let listener = TcpListener::bind(address)?;
        let address = listener.local_addr()?;
        // The public address still works without this.
        let inner = match address.ip().is_loopback() {
            true => None,
            false => TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).ok(),
        };
        let door = inner.as_ref().and_then(|l| l.local_addr().ok());
        let task = data::runtime()?.spawn(async move {
            let private = async {
                if let Some(inner) = inner {
                    let _ = switch.serve(inner, None, crate::Fence::default()).await;
                }
                std::future::pending::<Result<()>>().await
            };
            tokio::select! {
                result = switch.serve(listener, None, crate::Fence::default()) => result,
                result = private => result,
            }
        });
        if let Some(door) = door
            && let Ok(mut hosted) = HOSTED.lock()
        {
            hosted.push((address, door));
        }
        Ok(Self {
            address,
            door,
            task,
        })
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Whether the public address answers this device in time. macOS applies
    /// its firewall to that connection too, so `false` usually means that other
    /// devices cannot connect. Elsewhere only the other device can tell.
    pub async fn reachable(&self, within: Duration) -> bool {
        use crate::{LocalIpProvider, RouteTableIpProvider};
        let mut address = self.address;
        if address.ip().is_unspecified() {
            match RouteTableIpProvider.local_ipv4() {
                Some(ip) => address.set_ip(ip.into()),
                None => return false,
            }
        }
        answers(address, within).await
    }

    /// Await the actual listener drop, including on the shared native runtime.
    /// Aborting alone only schedules cancellation on a reactor worker.
    pub async fn shutdown(mut self) -> Result<()> {
        self.task.abort();
        match (&mut self.task).await {
            Ok(result) => result,
            Err(error) if error.is_cancelled() => Ok(()),
            Err(_) => Err(Error::State),
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(door) = self.door
            && let Ok(mut hosted) = HOSTED.lock()
        {
            hosted.retain(|(_, other)| *other != door);
        }
        self.task.abort();
        // A profile may immediately bind the same listener after shutdown.
        // Wait only outside the shared reactor.
        if let Ok(rt) = data::runtime()
            && tokio::runtime::Handle::try_current()
                .ok()
                .is_none_or(|h| h.id() != rt.handle().id())
        {
            let deadline = Instant::now() + Duration::from_secs(1);
            while !self.task.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

#[cfg(test)]
mod reservation_tests {
    use super::*;
    use leynet_core::config::app_domain_from_namespace;
    use leynet_core::rendezvous::SelectorParity;

    #[test]
    fn only_a_meeting_point_with_a_host_name_gets_a_door() {
        let meet = |scheme, endpoint| url(scheme, endpoint, Some(0xa7));
        assert_eq!(
            meet("wss", "meet.example.com"),
            "wss://meet.example.com/v1/meet/a7"
        );
        assert_eq!(meet("ws", "10.0.0.5:1"), "ws://10.0.0.5:1/v1/meet");
        assert_eq!(url("wss", "a.example", None), "wss://a.example/v1/meet");
    }

    #[test]
    fn nobody_else_can_read_a_pass_on_its_way() -> Result<()> {
        let pass = PassIssuer::from_secret(&[1; 32])?.issue([7; 16], 1)?;
        let entry = Entry {
            pass: Some(pass),
            ..Entry::default()
        };
        for safe in ["meet.example.com", "127.0.0.1:48774", "[::1]:48774"] {
            assert!(entry.pass_for(safe).is_some(), "{safe}");
        }
        for open in ["192.168.1.20:48774", "10.0.0.5:1", "169.254.1.1:1"] {
            assert!(entry.pass_for(open).is_none(), "{open}");
        }
        Ok(())
    }

    #[test]
    fn a_device_hears_why_it_cannot_get_in() -> Result<()> {
        let issuer = PassIssuer::from_secret(&[1; 32])?;
        let passes = Passes::new([issuer.public_key()], [])?;
        let switch = Switch::with_passes(Limits::default(), Some(passes))?;
        let server = Server::bind_with(([127, 0, 0, 1], 0).into(), switch)?;
        let ep = server.address().to_string();
        let entry = |until| {
            Ok::<_, Error>(Entry {
                pass: Some(issuer.issue(holder_of("one"), until)?),
                ..Entry::default()
            })
        };
        let policy = SelectorPolicy::unrestricted();
        let reserve = |entry| Wire::reserve_on(&ep, [1; 8], 2, policy, &mut [b'1'; 8], entry);
        let (none, over, good) = (Entry::default(), entry(1)?, entry(1 << 40)?);
        assert!(matches!(reserve(none.clone()), Err(Error::PassMissing)));
        assert!(matches!(reserve(over.clone()), Err(Error::PassRefused)));
        let _offer = reserve(good.clone())?;

        let room = [7; 32];
        let enter = |first, entry| Wire::register_data_on(&ep, [1; 8], first, &room, entry);
        let (stop, soon) = (AtomicBool::new(false), Duration::from_secs(20));
        let mut one = enter(true, none.clone())?;
        assert!(matches!(
            enter(false, none.clone()),
            Err(Error::PassMissing)
        ));
        let told = one.matched(Instant::now() + soon, &stop);
        assert!(matches!(told, Err(Error::PassMissing)), "{told:?}");
        assert!(matches!(enter(false, over), Err(Error::PassRefused)));
        let mut one = enter(true, none)?;
        let mut other = enter(false, good)?;
        one.matched(Instant::now() + soon, &stop)?;
        other.matched(Instant::now() + soon, &stop)
    }

    /// The owner of a local network reaches its own meeting point whatever a
    /// firewall does with the public address.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_host_reaches_its_own_meeting_point_over_loopback() -> Result<()> {
        use crate::{LocalIpProvider, RouteTableIpProvider};
        let patience = Duration::from_secs(20);
        // Accepts and stays silent, as a firewall that holds connections does.
        let silent = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))?;
        assert!(!answers(silent.local_addr()?, Duration::from_millis(200)).await);
        let local = Server::bind(([127, 0, 0, 1], 0).into())?;
        assert!(local.door.is_none() && local.reachable(patience).await);
        assert_eq!(nearest(local.address()), local.address());

        let Some(ip) = RouteTableIpProvider.local_ipv4() else {
            return Ok(());
        };
        for bind in [ip, std::net::Ipv4Addr::UNSPECIFIED] {
            let server = Server::bind((bind, 0).into())?;
            let public = SocketAddr::from((ip, server.address().port()));
            let endpoint = public.to_string();
            let (socket, scheme) = dial(&endpoint, &Network::default())?;
            assert_eq!((socket.peer_addr().ok(), scheme), (server.door, "ws"));
            let other = SocketAddr::from(([198, 51, 100, 1], public.port()));
            assert_eq!(nearest(other), other, "another device's address");
            // Both ways lead to the same switch.
            let room = [7; 32];
            let _offer = Wire::register_data(&endpoint, [1; 8], true, &room)?;
            let door = server.door.ok_or(Error::State)?.to_string();
            let mut answer = Wire::register_data(&door, [1; 8], false, &room)?;
            answer.matched(Instant::now() + patience, &AtomicBool::new(false))?;
            server.shutdown().await?;
            assert_eq!(nearest(public), public);
        }
        Ok(())
    }

    #[test]
    fn concurrent_issuers_respect_policy_and_isolate_app_domains() -> Result<()> {
        let server = Server::bind(([127, 0, 0, 1], 0).into())?;
        let ep = server.address().to_string();
        let app_a = app_domain_from_namespace("app-a.example/v1");
        let app_b = app_domain_from_namespace("app-b.example/v1");
        let policy = SelectorPolicy::new(b'0', b'4', SelectorParity::Odd)?;

        let mut clients = Vec::new();
        let mut slots = std::collections::BTreeSet::new();
        // 0..=4 tens with odd ones => exactly 25 slots.
        for _ in 0..25 {
            let mut code = *b"01123456";
            clients.push(Wire::reserve(&ep, app_a, 0, policy, &mut code)?);
            assert_eq!(&code[2..], b"123456");
            assert!(policy.matches(code[0], code[1]));
            assert!(slots.insert((code[0], code[1])));
        }
        let mut extra = *b"01123456";
        assert!(matches!(
            Wire::reserve(&ep, app_a, 0, policy, &mut extra),
            Err(Error::Capacity)
        ));

        // Different app_domain on the same switch has its own fresh 25-slot pool.
        let mut other_app_code = *b"01999999";
        let _other = Wire::reserve(&ep, app_b, 0, policy, &mut other_app_code)?;
        assert_eq!(&other_app_code[..2], b"01");

        // Different purpose under app_a also has its own fresh pool.
        let mut other_purpose_code = *b"01888888";
        let _other_p = Wire::reserve(&ep, app_a, 1, policy, &mut other_purpose_code)?;
        assert_eq!(&other_purpose_code[..2], b"01");
        Ok(())
    }
}
