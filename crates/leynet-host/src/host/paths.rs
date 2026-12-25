//! Managed direct-UDP path hint worker: polls `LocalIpProvider` for LAN hints
//! and optionally runs RFC 8489 STUN Binding on the exact UDP socket carrying
//! peer traffic.

use std::future::Future;
use std::net::{SocketAddr, UdpSocket};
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
            let mut global = None;
            let mut reported = ([0u8; 12], None);
            let mut expire = next;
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
                if now >= expire {
                    hints[6..].fill(0);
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
                            hints[6..].fill(0);
                            pending = None;
                            refresh = Instant::now();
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
                    (answered, lease) = finished(&mut mapping) => {
                        mapper = Some(answered);
                        // An answer for an address this device has left is stale.
                        if let Some(lease) = lease.filter(|_| hints[..6] == mapped) {
                            hints[6..].copy_from_slice(&encode_ipv4_hint(
                                *lease.external.ip(),
                                lease.external.port(),
                            ));
                            expire = lease.expires_at;
                        }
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
                                hints[6..].copy_from_slice(&observed);
                                expire = Instant::now() + Duration::from_secs(50);
                            }
                        }
                    };
                match result {
                    Ok((n, source)) => {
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
                    Err(e)
                        if !matches!(
                            e.kind(),
                            std::io::ErrorKind::Interrupted
                                | std::io::ErrorKind::WouldBlock
                                | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                    _ => {}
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
    async fn router(asked: tokio::sync::mpsc::UnboundedSender<u32>) -> Result<SocketAddr> {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let address = socket.local_addr()?;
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
                reply[44..60].copy_from_slice(&Ipv4Addr::new(8, 8, 8, 8).to_ipv6_mapped().octets());
                let _ = socket.send_to(&reply, from).await;
            }
        });
        Ok(address)
    }

    #[tokio::test]
    async fn stopping_closes_the_port_on_the_router() -> Result<()> {
        let (asked, mut requests) = tokio::sync::mpsc::unbounded_channel();
        let SocketAddr::V4(address) = router(asked).await? else {
            return Err(leynet_core::Error::Configuration);
        };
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
}
