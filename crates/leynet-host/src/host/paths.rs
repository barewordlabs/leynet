//! Managed direct-UDP path hint worker: polls `LocalIpProvider` for LAN hints
//! and optionally runs RFC 8489 STUN Binding on the exact UDP socket carrying
//! peer traffic.

use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::Ordering;

use std::time::{Duration, Instant};

use leynet_core::Result;
use leynet_core::mesh::{DATAGRAM, MAGIC};
use leynet_core::stun::{
    binding_request as stun_request, encode_ipv4_hint, parse_xor_mapped_ipv4 as stun_mapped,
};

use super::channels::{Channels, Event};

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
        let (tx, stop, stun, port_mapping) = (
            self.tx.clone(),
            self.stop.clone(),
            self.stun.clone(),
            self.port_mapping,
        );
        self.direct_task = Some(runtime.spawn(async move {
            let mut buffer = [0u8; DATAGRAM + 1];
            let mut buffer_ipv6 = [0u8; DATAGRAM + 1];
            let mut next = Instant::now();
            let mut refresh = next;
            let mut server = None;
            let mut resolve = next;
            let mut pending = None;
            let mut hints = [0u8; 12];
            let mut global = None;
            let mut reported = ([0u8; 12], None);
            let mut expire = next;
            let mut mapper = (port_mapping && network.0.is_none())
                .then(|| super::portmap::PortMapper::new(port));
            while !stop.load(Ordering::Acquire) && fence.valid() && network.valid() {
                let now = Instant::now();
                if now >= next {
                    next = now + Duration::from_secs(3);
                    let local = network.clone();
                    let provider = ip_provider.clone();
                    let Ok((local_v4, lan, address)) = tokio::task::spawn_blocking(move || {
                        let (ip, ipv6) = match &local.0 {
                            Some(net) => (net.local_ipv4(), net.local_ipv6()),
                            None => (provider.local_ipv4(), provider.local_ipv6()),
                        };
                        let lan = ip.map(|ip| encode_ipv4_hint(ip, port));
                        (ip, lan.unwrap_or_default(), ipv6.zip(port_ipv6))
                    })
                    .await
                    else {
                        break;
                    };
                    global = address;
                    if hints[..6] != lan {
                        hints[..6].copy_from_slice(&lan);
                        hints[6..].fill(0);
                        pending = None;
                        refresh = now;
                    }
                    if let Some(ref mut port_mapper) = mapper
                        && let Some(lease) = port_mapper.poll(now, local_v4).await
                    {
                        hints[6..].copy_from_slice(&encode_ipv4_hint(
                            *lease.external.ip(),
                            lease.external.port(),
                        ));
                        expire = lease.expires_at;
                    }
                    if let Some(ref resolver) = stun
                        && now >= refresh
                    {
                        if now >= resolve {
                            let dns = network.clone();
                            let resolver = resolver.clone();
                            server = tokio::task::spawn_blocking(move || {
                                resolver.rsplit_once(':').and_then(|(host, port)| {
                                    dns.resolve(host, port.parse().ok()?)
                                        .ok()?
                                        .into_iter()
                                        .find(SocketAddr::is_ipv4)
                                })
                            })
                            .await
                            .ok()
                            .flatten();
                            resolve =
                                now + Duration::from_secs(if server.is_some() { 180 } else { 15 });
                        }
                        refresh =
                            now + Duration::from_secs(if hints[6..] == [0; 6] { 6 } else { 18 });
                        if let Some(addr) = server
                            && let Ok(nonce) = crate::random::<12>()
                            && !stop.load(Ordering::Acquire)
                            && fence.valid()
                            && network.valid()
                            && socket.send_to(&stun_request(nonce), addr).await.is_ok()
                        {
                            pending = Some((addr, nonce, now + Duration::from_secs(5)));
                        }
                    }
                    if now >= expire {
                        hints[6..].fill(0);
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
                    () = tokio::time::sleep(Duration::from_millis(500)) => continue,
                };
                match result {
                    // A dual-stack socket also reports IPv4. That has its own.
                    Ok((_, source)) if over_ipv6 && source.ip().to_canonical().is_ipv4() => {}
                    Ok((n, source)) if n <= DATAGRAM && source != switch_marker => {
                        let bytes = match over_ipv6 {
                            true => &buffer_ipv6[..n],
                            false => &buffer[..n],
                        };
                        if bytes.starts_with(MAGIC) {
                            let _ = tx.try_send(Event::Direct(source, bytes.to_vec()));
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
            if let Some(ref mut port_mapper) = mapper {
                port_mapper.release().await;
            }
        }));
        Ok(())
    }
}
