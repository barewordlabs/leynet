//! Bounded `LNS1` PSK service gateway forwarding.

use super::*;

#[cfg(feature = "psk-gateway")]
pub(super) struct PendingPsk {
    pub(super) peer: Id,
    pub(super) revision: u64,
    pub(super) expected: psk_rpc::ExpectedReply,
    pub(super) reply: mpsc::SyncSender<Vec<u8>>,
}

#[cfg(feature = "psk-gateway")]
enum Destination {
    Lan(UdpSocket),
    Transport(Box<dyn ServiceTransport>),
}

#[cfg(feature = "psk-gateway")]
impl Destination {
    pub(super) fn send(&mut self, bytes: &[u8]) -> Result<()> {
        match self {
            Self::Lan(s) => {
                s.send(bytes)?;
                Ok(())
            }
            Self::Transport(t) => t.send(bytes),
        }
    }

    fn try_recv(&mut self) -> Result<Option<Vec<u8>>> {
        match self {
            Self::Lan(s) => {
                let mut buf = [0u8; psk_rpc::MAX + 1];
                match s.recv(&mut buf) {
                    Ok(n) => Ok(Some(buf[..n].to_vec())),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                        ) =>
                    {
                        Ok(None)
                    }
                    Err(e) => Err(e.into()),
                }
            }
            Self::Transport(t) => t.try_recv(),
        }
    }
}

/// Bounded `LNS1` service gateway forwarding only valid-sized `LNS1` frames to
/// one owner-configured local/LAN target or in-process [`ServiceTransport`].
#[cfg(feature = "psk-gateway")]
pub(super) struct Gateway {
    dest: Destination,
    max_body: usize,
    pending: BTreeMap<[u8; 8], (Id, Instant)>,
}

#[cfg(feature = "psk-gateway")]
impl Gateway {
    pub(super) fn lan(to: SocketAddr, max_body: usize) -> Result<Self> {
        leynet_core::mesh::validate_endpoint(to)?;
        let ip = to.ip().to_canonical();
        if !matches!(
            ip,
            std::net::IpAddr::V4(ip) if ip.is_private() || ip.is_link_local() || ip.is_loopback()
        ) {
            return Err(Error::Configuration);
        }
        let socket = UdpSocket::bind("0.0.0.0:0")?;
        socket.connect(to)?;
        socket.set_nonblocking(true)?;
        Ok(Self {
            dest: Destination::Lan(socket),
            max_body,
            pending: BTreeMap::new(),
        })
    }

    pub(super) fn transport(transport: Box<dyn ServiceTransport>, max_body: usize) -> Self {
        Self {
            dest: Destination::Transport(transport),
            max_body,
            pending: BTreeMap::new(),
        }
    }

    pub(super) fn send(&mut self, from: Id, bytes: &[u8], now: Instant) -> Result<()> {
        self.pending.retain(|_, (_, expiry)| now < *expiry);
        let (id, kind, data) = psk_rpc::parse(bytes)?;
        match kind {
            0 if data.len() == 48 && self.pending.len() < 8 && !self.pending.contains_key(&id) => {
                self.pending
                    .insert(id, (from, now + Duration::from_secs(12)));
            }
            2 if data.len() <= 16 + self.max_body
                && self.pending.get(&id).is_some_and(|(peer, _)| *peer == from) => {}
            _ => return Err(Error::Denied),
        }
        if let Err(err) = self.dest.send(bytes) {
            if kind == 0 {
                self.pending.remove(&id);
            }
            return Err(err);
        }
        Ok(())
    }

    pub(super) fn poll(&mut self, core: &mut Core, now: Instant) {
        for _ in 0..8 {
            let Ok(Some(bytes)) = self.dest.try_recv() else {
                break;
            };
            let Ok((id, kind, _)) = psk_rpc::parse(&bytes) else {
                continue;
            };
            let Some(&(peer, expires)) = self.pending.get(&id) else {
                continue;
            };
            if now >= expires || !matches!(kind, 1 | 3) {
                continue;
            }
            if kind == 3 {
                self.pending.remove(&id);
            }
            if let Ok(response) = core.node.seal_service_reply(peer, &bytes, now) {
                let _ = core.send(response);
            }
        }
    }
}
