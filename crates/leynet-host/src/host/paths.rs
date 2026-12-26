//! Managed direct-UDP path hint worker: polls `LocalIpProvider` for LAN hints
//! and optionally runs RFC 8489 STUN Binding on the exact UDP socket carrying
//! peer traffic.

use std::future::Future;
use std::net::{SocketAddr, SocketAddrV4, UdpSocket};
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use leynet_core::Result;
use leynet_core::mesh::{DATAGRAM, MAGIC};
use leynet_core::stun::{
    binding_request as stun_request, encode_ipv4_hint, parse_xor_mapped_ipv4 as stun_mapped,
};

use super::channels::{Arrivals, Channels, Event};
use super::portmap::{Lease, PortMapper};
use crate::network::Trouble;

/// A question to the router, which holds the mapper until it is answered.
type Mapping = Pin<Box<dyn Future<Output = (PortMapper, Option<Lease>)> + Send>>;

/// The result of a look-up. Pending while there is none, so that a loop can
/// wait for packets and look-ups together.
async fn finished<F: Future + Unpin>(slot: &mut Option<F>) -> F::Output {
    let result = match slot {
        Some(lookup) => lookup.await,
        None => std::future::pending().await,
    };
    *slot = None;
    result
}

/// Whether peers in other networks can use this address. They ignore all others.
fn reachable(address: SocketAddrV4) -> bool {
    let ip = address.ip();
    let [a, b, c, _] = ip.octets();
    let shared = a == 100 && (64..128).contains(&b);
    let special = a == 0
        || a >= 224
        || (a == 198 && (b == 18 || b == 19))
        || [a, b, c] == [192, 0, 0]
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation();
    address.port() >= 1024 && !ip.is_private() && !shared && !special
}

/// The address for peers in other networks. A port that the router keeps open
/// is best. But its address means nothing if another router comes after it, as
/// with many mobile and fiber providers. Only the STUN server sees the last one.
fn public(lease: Option<Lease>, seen: Option<[u8; 6]>) -> [u8; 6] {
    let open = lease
        .map(|lease| lease.external)
        .filter(|address| reachable(*address))
        .map(|address| encode_ipv4_hint(*address.ip(), address.port()));
    match (open, seen) {
        (Some(open), Some(seen)) if open[..4] != seen[..4] => seen,
        (open, seen) => open.or(seen).unwrap_or_default(),
    }
}

impl Channels {
    pub(super) fn direct(&mut self, socket: UdpSocket, ipv6: Option<UdpSocket>) -> Result<()> {
        socket.set_nonblocking(true)?;
        if let Some(ipv6) = &ipv6 {
            ipv6.set_nonblocking(true)?;
        }
        let runtime = crate::meeting::data::runtime()?;
        let (socket, ipv6) = {
            let _enter = runtime.enter();
            let ipv6 = ipv6.map(tokio::net::UdpSocket::from_std).transpose()?;
            (tokio::net::UdpSocket::from_std(socket)?, ipv6)
        };
        let port = socket.local_addr()?.port();
        let port_ipv6 = match &ipv6 {
            Some(ipv6) => Some(ipv6.local_addr()?.port()),
            None => None,
        };
        let fence = self.fence.clone();
        let switch_marker = self.switch_marker;
        let network = self.network.clone();
        let ip_provider = self.local_ip_provider.clone();
        let moved = self.moved.clone();
        let (tx, stop, stopped, stun) = (
            self.tx.clone(),
            self.stop.clone(),
            self.stopped.clone(),
            self.stun.clone(),
        );
        let mut mapper = (self.port_mapping && network.0.is_none()).then(|| PortMapper::new(port));
        #[cfg(test)]
        if let Some(router) = self.router {
            mapper = Some(PortMapper::with_endpoints(port, router, None));
        }
        self.direct_task = Some(runtime.spawn(async move {
            let mut buffer = [0u8; DATAGRAM + 1];
            let mut buffer_ipv6 = [0u8; DATAGRAM + 1];
            let mut arrivals = Arrivals::default();
            let mut next = Instant::now();
            let mut refresh = next;
            let mut server = None;
            let mut resolve = next;
            let mut pending = None;
            let mut hints = [0u8; 12];
            // What the router and the STUN server say, for as long as it lasts.
            let mut lease: Option<Lease> = None;
            let mut seen: Option<([u8; 6], Instant)> = None;
            let mut global = None;
            let mut reported = ([0u8; 12], None);
            let mut home = None;
            let mut trouble = Trouble::default();
            // DNS and routers can take seconds to answer. Peers' packets must
            // not wait for that, so look-ups only ever run beside this loop.
            let mut located = false;
            let mut locating = None;
            let mut resolving = None;
            let mut mapping: Option<Mapping> = None;
            let mut mapped = [0u8; 6];
            let mut housekeep = tokio::time::interval(Duration::from_millis(500));
            housekeep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            const DIRECT_BATCH: usize = 16;
            while !stop.load(Ordering::Acquire) && fence.valid() && network.valid() {
                let now = Instant::now();
                lease = lease.filter(|lease| now < lease.expires_at);
                seen = seen.filter(|(_, until)| now < *until);
                hints[6..].copy_from_slice(&public(lease, seen.map(|(hint, _)| hint)));
                if now >= next && locating.is_none() {
                    next = now + Duration::from_secs(3);
                    let local = network.clone();
                    let provider = ip_provider.clone();
                    locating = Some(tokio::task::spawn_blocking(move || {
                        let (ip, ipv6) = match &local.0 {
                            Some(net) => (net.local_ipv4(), net.local_ipv6()),
                            None => (provider.local_ipv4(), provider.local_ipv6()),
                        };
                        let lan = ip.map(|ip| encode_ipv4_hint(ip, port));
                        (ip, lan.unwrap_or_default(), ipv6.zip(port_ipv6))
                    }));
                }
                if let Some(ref resolver) = stun
                    && located
                    && now >= refresh
                {
                    if now >= resolve && resolving.is_none() {
                        resolve = now + Duration::from_secs(15);
                        let dns = network.clone();
                        let resolver = resolver.clone();
                        resolving = Some(tokio::task::spawn_blocking(move || {
                            resolver.rsplit_once(':').and_then(|(host, port)| {
                                dns.resolve(host, port.parse().ok()?)
                                    .ok()?
                                    .into_iter()
                                    .find(SocketAddr::is_ipv4)
                            })
                        }));
                    }
                    if let Some(addr) = server {
                        refresh =
                            now + Duration::from_secs(if hints[6..] == [0; 6] { 6 } else { 18 });
                        if let Ok(nonce) = crate::random::<12>()
                            && !stop.load(Ordering::Acquire)
                            && fence.valid()
                            && network.valid()
                            && socket.send_to(&stun_request(nonce), addr).await.is_ok()
                        {
                            pending = Some((addr, nonce, now + Duration::from_secs(5)));
                        }
                    }
                }
                if (hints, global) != reported
                    && tx.try_send(Event::Addresses(hints, global)).is_ok()
                {
                    reported = (hints, global);
                }
                let next_ipv6 = async {
                    match &ipv6 {
                        Some(ipv6) => ipv6.recv_from(&mut buffer_ipv6).await,
                        None => std::future::pending().await,
                    }
                };
                let (result, over_ipv6) = tokio::select! {
                    result = socket.recv_from(&mut buffer) => (result, false),
                    result = next_ipv6 => (result, true),
                    found = finished(&mut locating) => {
                        let Ok((local_v4, lan, address)) = found else {
                            break;
                        };
                        located = true;
                        global = address;
                        if hints[..6] != lan {
                            hints[..6].copy_from_slice(&lan);
                            (lease, seen, pending) = (None, None, None);
                            refresh = Instant::now();
                        }
                        // Connections from the last address can look alive for
                        // long. Without any address there is nothing to try.
                        if let Some(ip) = local_v4
                            && home.replace(ip).is_some_and(|last| last != ip)
                        {
                            let _ = moved.send(());
                        }
                        if let Some(mut asking) = mapper.take() {
                            mapping = Some(Box::pin(async move {
                                let lease = asking.poll(Instant::now(), local_v4).await;
                                (asking, lease)
                            }));
                            mapped = lan;
                        }
                        continue;
                    }
                    found = finished(&mut resolving) => {
                        server = found.ok().flatten();
                        if server.is_some() {
                            resolve = Instant::now() + Duration::from_secs(180);
                        }
                        continue;
                    }
                    (answered, open) = finished(&mut mapping) => {
                        mapper = Some(answered);
                        // An answer for an address this device has left is stale.
                        lease = open.filter(|_| hints[..6] == mapped);
                        continue;
                    }
                    () = stopped.notified() => continue,
                    _ = housekeep.tick() => continue,
                };
                let mut handle_datagram =
                    |n: usize, source: SocketAddr, over_v6: bool, bytes: &[u8]| {
                        // A dual-stack socket also reports IPv4. That has its own.
                        if over_v6 && source.ip().to_canonical().is_ipv4() {
                            return;
                        }
                        if n <= DATAGRAM && source != switch_marker {
                            if bytes.starts_with(MAGIC) {
                                let _ = tx.try_send(Event::Direct(source, arrivals.keep(bytes)));
                            } else if let Some((addr, nonce, until)) = pending
                                && addr == source
                                && Instant::now() < until
                                && let Some(observed) = stun_mapped(bytes, nonce)
                            {
                                pending = None;
                                seen = Some((observed, Instant::now() + Duration::from_secs(50)));
                            }
                        }
                    };
                match result {
                    Ok((n, source)) => {
                        trouble.over();
                        let bytes = if over_ipv6 {
                            &buffer_ipv6[..n]
                        } else {
                            &buffer[..n]
                        };
                        handle_datagram(n, source, over_ipv6, bytes);
                        // Drain already-queued datagrams in one batch before
                        // re-entering tokio::select!.
                        for _ in 1..DIRECT_BATCH {
                            let next_pkt = if over_ipv6 {
                                match &ipv6 {
                                    Some(sock) => sock.try_recv_from(&mut buffer_ipv6),
                                    None => break,
                                }
                            } else {
                                socket.try_recv_from(&mut buffer)
                            };
                            match next_pkt {
                                Ok((n, source)) => {
                                    let bytes = if over_ipv6 {
                                        &buffer_ipv6[..n]
                                    } else {
                                        &buffer[..n]
                                    };
                                    handle_datagram(n, source, over_ipv6, bytes);
                                }
                                Err(_) => break,
                            }
                        }
                    }
                    Err(e) => {
                        if trouble.pause(&e) {
                            tokio::time::sleep(Duration::from_millis(200)).await;
                        }
                    }
                }
            }
            drop((socket, ipv6, tx));
            if let Some(asking) = mapping {
                mapper = Some(asking.await.0);
            }
            if let Some(mut port_mapper) = mapper {
                port_mapper.release().await;
            }
        }));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, TcpStream};
    use std::sync::{Arc, Mutex, mpsc};

    use super::*;
    use crate::{Fence, HostConfig, LeaseStart, NetworkIo};
    use leynet_core::identity::Identity;

    /// Answers DNS only once the test says so.
    struct SlowDns {
        asked: mpsc::Sender<()>,
        answer: Mutex<mpsc::Receiver<SocketAddr>>,
    }

    impl NetworkIo for SlowDns {
        fn valid(&self) -> bool {
            true
        }
        fn resolve(&self, _: &str, _: u16) -> std::io::Result<Vec<SocketAddr>> {
            let _ = self.asked.send(());
            let answer = self.answer.lock().unwrap().recv();
            answer.map(|addr| vec![addr]).map_err(std::io::Error::other)
        }
        fn bind_udp(&self, local: SocketAddr) -> std::io::Result<UdpSocket> {
            UdpSocket::bind(local)
        }
        fn connect_tcp(&self, _: SocketAddr, _: Duration) -> std::io::Result<TcpStream> {
            Err(std::io::ErrorKind::Unsupported.into())
        }
        fn local_ipv4(&self) -> Option<Ipv4Addr> {
            Some(Ipv4Addr::new(192, 168, 7, 7))
        }
    }

    #[tokio::test]
    async fn packets_arrive_while_dns_is_slow() -> Result<()> {
        let (asked, was_asked) = mpsc::channel();
        let (answer, answers) = mpsc::channel();
        let stun = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let config = HostConfig {
            network: Some(Arc::new(SlowDns {
                asked,
                answer: Mutex::new(answers),
            })),
            stun: Some(format!("stun.example:{}", stun.local_addr()?.port())),
            ..Default::default()
        };
        let fence = Fence::leased(LeaseStart::now(), Duration::from_secs(60));
        let id = Identity::generate()?.into();
        let (mut channels, mut inbox) = Channels::start(&id, &[], "meet.example", &config, fence)?;
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let address = socket.local_addr()?;
        channels.direct(socket, None)?;
        tokio::task::spawn_blocking(move || was_asked.recv_timeout(Duration::from_secs(10)))
            .await
            .map_err(|_| leynet_core::Error::State)?
            .map_err(|_| leynet_core::Error::Expired)?;

        // DNS has not answered, and will not until the peer's packet is here.
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let packet = [&MAGIC[..], b"from a peer"].concat();
        peer.send_to(&packet, address).await?;
        let wait = Duration::from_secs(10);
        loop {
            match tokio::time::timeout(wait, inbox.recv()).await {
                Ok(Some(Event::Direct(from, bytes))) => {
                    assert_eq!((from, &bytes[..]), (peer.local_addr()?, &packet[..]));
                    break;
                }
                Ok(Some(_)) => {}
                _ => panic!("a slow look-up held up a packet"),
            }
        }

        // The late answer still counts.
        let _ = answer.send(stun.local_addr()?);
        let mut request = [0; 64];
        let (n, from) = tokio::time::timeout(wait, stun.recv_from(&mut request))
            .await
            .map_err(|_| leynet_core::Error::Expired)??;
        assert!(n >= 20 && from == address);
        Ok(())
    }

    /// A router that speaks PCP and reports each lifetime that it is asked for.
    async fn router(
        external: Ipv4Addr,
        asked: tokio::sync::mpsc::UnboundedSender<u32>,
    ) -> Result<SocketAddrV4> {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let SocketAddr::V4(address) = socket.local_addr()? else {
            return Err(leynet_core::Error::Configuration);
        };
        tokio::spawn(async move {
            let mut request = [0; 1200];
            while let Ok((60, from)) = socket.recv_from(&mut request).await {
                let lifetime = u32::from_be_bytes([request[4], request[5], request[6], request[7]]);
                let _ = asked.send(lifetime);
                let mut reply = [0; 60];
                reply.copy_from_slice(&request[..60]);
                reply[1] = 0x81;
                reply[2..4].fill(0);
                reply[4..8].copy_from_slice(&lifetime.min(180).to_be_bytes());
                reply[8..24].fill(0);
                reply[42..44].copy_from_slice(&40_000u16.to_be_bytes());
                reply[44..60].copy_from_slice(&external.to_ipv6_mapped().octets());
                let _ = socket.send_to(&reply, from).await;
            }
        });
        Ok(address)
    }

    #[tokio::test]
    async fn stopping_closes_the_port_on_the_router() -> Result<()> {
        let (asked, mut requests) = tokio::sync::mpsc::unbounded_channel();
        let address = router(Ipv4Addr::new(8, 8, 8, 8), asked).await?;
        let config = HostConfig {
            stun: Some(String::new()),
            ..Default::default()
        };
        let fence = Fence::leased(LeaseStart::now(), Duration::from_secs(60));
        let id = Identity::generate()?.into();
        let (mut channels, mut inbox) = Channels::start(&id, &[], "meet.example", &config, fence)?;
        channels.router = Some(address);
        channels.direct(UdpSocket::bind("127.0.0.1:0")?, None)?;
        let wait = Duration::from_secs(10);
        let mapped = async {
            loop {
                if let Some(Event::Addresses(hints, _)) = inbox.recv().await
                    && hints[6..] == [8, 8, 8, 8, 156, 64]
                {
                    break;
                }
            }
        };
        assert!(tokio::time::timeout(wait, mapped).await.is_ok());
        assert!(requests.recv().await.is_some_and(|lifetime| lifetime > 0));
        drop(channels);
        let last = tokio::time::timeout(wait, requests.recv()).await;
        assert_eq!(last, Ok(Some(0)));
        Ok(())
    }

    #[test]
    fn peers_get_an_address_that_works_for_them() {
        let lease = |ip: [u8; 4], port| {
            Some(Lease {
                external: SocketAddrV4::new(ip.into(), port),
                protocol: super::super::portmap::Protocol::Pcp,
                gateway: Ipv4Addr::new(192, 168, 7, 1),
                expires_at: Instant::now(),
                lifetime: Duration::ZERO,
            })
        };
        let hint = |ip: [u8; 4], port| encode_ipv4_hint(ip.into(), port);
        let seen = hint([8, 8, 4, 4], 40_001);
        assert_eq!(public(None, None), [0; 6]);
        assert_eq!(public(None, Some(seen)), seen);
        // The router's own port is open for everybody.
        let open = hint([8, 8, 4, 4], 40_000);
        assert_eq!(public(lease([8, 8, 4, 4], 40_000), None), open);
        assert_eq!(public(lease([8, 8, 4, 4], 40_000), Some(seen)), open);
        // Another router comes after this one, and nobody reaches it.
        assert_eq!(public(lease([9, 9, 9, 9], 40_000), Some(seen)), seen);
        for inner in [
            [100, 64, 1, 1],
            [100, 127, 255, 1],
            [10, 0, 0, 2],
            [192, 168, 1, 2],
            [172, 16, 0, 2],
            [192, 0, 0, 2],
            [198, 18, 0, 1],
        ] {
            assert_eq!(public(lease(inner, 40_000), Some(seen)), seen);
            assert_eq!(public(lease(inner, 40_000), None), [0; 6]);
        }
    }

    #[tokio::test]
    async fn a_router_behind_another_one_does_not_hide_the_public_address() -> Result<()> {
        let (asked, mut requests) = tokio::sync::mpsc::unbounded_channel();
        let address = router(Ipv4Addr::new(100, 64, 1, 1), asked).await?;
        let stun = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let config = HostConfig {
            stun: Some(format!("127.0.0.1:{}", stun.local_addr()?.port())),
            ..Default::default()
        };
        let outside = SocketAddrV4::new(Ipv4Addr::new(8, 8, 4, 4), 40_001);
        tokio::spawn(async move {
            // The router answers first, as it does in reality.
            let first = requests.recv().await;
            let mut request = [0; 64];
            while let (Some(_), Ok((n, from))) = (first, stun.recv_from(&mut request).await) {
                if let Some(answer) = leynet_core::stun::binding_response(&request[..n], outside) {
                    let _ = stun.send_to(&answer, from).await;
                }
            }
        });
        let fence = Fence::leased(LeaseStart::now(), Duration::from_secs(60));
        let id = Identity::generate()?.into();
        let (mut channels, mut inbox) = Channels::start(&id, &[], "meet.example", &config, fence)?;
        channels.router = Some(address);
        channels.direct(UdpSocket::bind("127.0.0.1:0")?, None)?;
        let expected = encode_ipv4_hint(*outside.ip(), outside.port());
        let told = async {
            while let Some(event) = inbox.recv().await {
                if let Event::Addresses(hints, _) = event {
                    assert!(hints[6..] == [0; 6] || hints[6..] == expected, "{hints:?}");
                    if hints[6..] == expected {
                        return true;
                    }
                }
            }
            false
        };
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(20), told).await,
            Ok(true)
        );
        Ok(())
    }

    /// Finds another address each time, and none at all in between.
    #[derive(Default)]
    struct Moving(std::sync::atomic::AtomicU8);

    impl crate::LocalIpProvider for Moving {
        fn local_ipv4(&self) -> Option<Ipv4Addr> {
            let n = self.0.fetch_add(1, Ordering::Relaxed);
            n.is_multiple_of(2)
                .then(|| Ipv4Addr::new(192, 168, 7, 100 + n))
        }
    }

    #[tokio::test]
    async fn another_address_wakes_the_relay_connections() -> Result<()> {
        let config = HostConfig {
            stun: Some(String::new()),
            local_ip_provider: Arc::new(Moving::default()),
            ..Default::default()
        };
        let fence = Fence::leased(LeaseStart::now(), Duration::from_secs(60));
        let id = Identity::generate()?.into();
        let (mut channels, mut inbox) = Channels::start(&id, &[], "meet.example", &config, fence)?;
        let mut moved = channels.moved.subscribe();
        channels.direct(UdpSocket::bind("127.0.0.1:0")?, None)?;
        // The first address is no change, and neither is losing it.
        for last in [100, 0] {
            let Some(Event::Addresses(hints, _)) = inbox.recv().await else {
                return Err(leynet_core::Error::State);
            };
            assert_eq!(hints[3], last);
            assert!(moved.has_changed().is_ok_and(|changed| !changed));
        }
        let changed = tokio::time::timeout(Duration::from_secs(30), moved.changed()).await;
        assert!(matches!(changed, Ok(Ok(()))));
        Ok(())
    }
}
