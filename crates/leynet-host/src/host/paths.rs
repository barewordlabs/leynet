//! Managed direct-UDP path hint worker: polls `LocalIpProvider` for LAN hints
//! and optionally runs RFC 8489 STUN Binding on the exact UDP socket carrying
//! peer traffic.

use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

use leynet_core::Result;
use leynet_core::mesh::{DATAGRAM, MAGIC};
use leynet_core::stun::{
    binding_request as stun_request, encode_ipv4_hint, parse_xor_mapped_ipv4 as stun_mapped,
};

use super::channels::{Channels, Event};

impl Channels {
    pub(super) fn direct(&self, socket: UdpSocket) -> Result<()> {
        socket.set_read_timeout(Some(Duration::from_millis(500)))?;
        let port = socket.local_addr()?.port();
        let fence = self.fence.clone();
        let switch_marker = self.switch_marker;
        let network = self.network.clone();
        let ip_provider = self.local_ip_provider.clone();
        let (tx, stop, stun) = (self.tx.clone(), self.stop.clone(), self.stun.clone());
        thread::Builder::new()
            .name("leynet-peer-udp".into())
            .spawn(move || {
                let mut buffer = [0u8; DATAGRAM + 1];
                let mut next = Instant::now();
                let mut refresh = next;
                let mut server = None;
                let mut resolve = next;
                let mut pending = None;
                let mut hints = [0u8; 12];
                let mut reported = [0u8; 12];
                let mut expire = next;
                while !stop.load(Ordering::Acquire) && fence.valid() && network.valid() {
                    let now = Instant::now();
                    if now >= next {
                        next = now + Duration::from_secs(3);
                        let lan = match &network.0 {
                            Some(net) => net.local_ipv4(),
                            None => ip_provider.local_ipv4(),
                        }
                        .map(|ip| encode_ipv4_hint(ip, port))
                        .unwrap_or_default();
                        if hints[..6] != lan {
                            hints[..6].copy_from_slice(&lan);
                            hints[6..].fill(0);
                            pending = None;
                            refresh = now;
                        }
                        if let Some(ref resolver) = stun
                            && now >= refresh
                        {
                            if now >= resolve {
                                server = resolver.rsplit_once(':').and_then(|(host, port)| {
                                    network
                                        .resolve(host, port.parse().ok()?)
                                        .ok()?
                                        .into_iter()
                                        .find(SocketAddr::is_ipv4)
                                });
                                resolve = now
                                    + Duration::from_secs(if server.is_some() { 180 } else { 15 });
                            }
                            refresh = now
                                + Duration::from_secs(if hints[6..] == [0; 6] { 6 } else { 18 });
                            if let Some(addr) = server
                                && let Ok(nonce) = crate::random::<12>()
                                && !stop.load(Ordering::Acquire)
                                && fence.valid()
                                && network.valid()
                                && socket.send_to(&stun_request(nonce), addr).is_ok()
                            {
                                pending = Some((addr, nonce, now + Duration::from_secs(5)));
                            }
                        }
                        if now >= expire {
                            hints[6..].fill(0);
                        }
                    }
                    if hints != reported && tx.try_send(Event::Addresses(hints)).is_ok() {
                        reported = hints;
                    }
                    match socket.recv_from(&mut buffer) {
                        Ok((n, source)) if n <= DATAGRAM && source != switch_marker => {
                            let bytes = &buffer[..n];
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
                            thread::sleep(Duration::from_millis(200));
                        }
                        _ => {}
                    }
                }
            })?;
        Ok(())
    }
}
