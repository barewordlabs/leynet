//! Socket policy for an externally managed network generation.
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use socket2::SockRef;

use crate::{Error, Result};

/// Best-effort UDP socket buffer sizing. macOS defaults `SO_SNDBUF` to 9 KiB
/// (`net.inet.udp.maxdgram`), which overflows immediately on paced bursts and
/// collapses direct-path throughput; Linux/Windows also benefit from >=1 MiB
/// receive buffers under bursty high-BDP traffic.
pub(crate) fn tune_udp_buffers(socket: &UdpSocket) {
    let sock = SockRef::from(socket);
    // Step down cleanly when the OS caps per-socket buffers (`rmem_max`,
    // `kern.ipc.maxsockbuf`, or sandboxed limits).
    const RCV_TARGETS: [usize; 5] = [4 << 20, 2 << 20, 1 << 20, 512 << 10, 256 << 10];
    const SND_TARGETS: [usize; 5] = [2 << 20, 1 << 20, 512 << 10, 256 << 10, 64 << 10];
    if sock.recv_buffer_size().unwrap_or(0) < RCV_TARGETS[0] {
        for size in RCV_TARGETS {
            if sock.set_recv_buffer_size(size).is_ok() {
                break;
            }
        }
    }
    if sock.send_buffer_size().unwrap_or(0) < SND_TARGETS[0] {
        for size in SND_TARGETS {
            if sock.set_send_buffer_size(size).is_ok() {
                break;
            }
        }
    }
}

/// A single externally validated network generation. Implementations must
/// scope DNS and bind sockets before connect or send. Invalidation is final.
/// A failed operation is never retried using the system network.
pub trait NetworkIo: Send + Sync {
    fn valid(&self) -> bool;
    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>>;
    fn bind_udp(&self, local: SocketAddr) -> io::Result<UdpSocket>;
    fn connect_tcp(&self, remote: SocketAddr, timeout: Duration) -> io::Result<TcpStream>;
    fn local_ipv4(&self) -> Option<Ipv4Addr>;
    /// A global IPv6 address on this network, for direct paths over IPv6.
    fn local_ipv6(&self) -> Option<Ipv6Addr> {
        None
    }
}

#[derive(Clone, Default)]
pub(crate) struct Network(pub Option<Arc<dyn NetworkIo>>);

impl Network {
    pub fn valid(&self) -> bool {
        self.0.as_ref().is_none_or(|net| net.valid())
    }

    pub fn check(&self) -> Result<()> {
        if self.valid() {
            Ok(())
        } else {
            Err(Error::Unavailable)
        }
    }

    pub fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        self.check()?;
        let result = match &self.0 {
            Some(net) => net.resolve(host, port)?,
            None => (host, port).to_socket_addrs()?.collect(),
        };
        self.check()?;
        if result.iter().any(|addr| addr.port() != port) {
            return Err(Error::Denied);
        }
        Ok(result)
    }

    pub fn udp(&self, local: SocketAddr) -> Result<UdpSocket> {
        self.check()?;
        let socket = match &self.0 {
            Some(net) => net.bind_udp(local)?,
            None => UdpSocket::bind(local)?,
        };
        tune_udp_buffers(&socket);
        self.check()?;
        Ok(socket)
    }

    pub fn tcp(&self, remote: SocketAddr, timeout: Duration) -> Result<TcpStream> {
        self.check()?;
        let stream = match &self.0 {
            Some(net) => net.connect_tcp(remote, timeout)?,
            None => TcpStream::connect_timeout(&remote, timeout)?,
        };
        self.check()?;
        Ok(stream)
    }
}
