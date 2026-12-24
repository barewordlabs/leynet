//! Platform-neutral runtime seams for LAN IP discovery, L2/L3 packet devices,
//! and in-process `LNS1` service transports.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

#[cfg(any(feature = "tun", feature = "psk-gateway"))]
use leynet_core::Error;
use leynet_core::Result;
use leynet_core::mesh::Layer;

/// Supplies the local LAN IPv4 candidate hint for managed direct-UDP upgrades
/// (`PATHS`). Desktop/server hosts default to [`RouteTableIpProvider`]; mobile
/// or multi-homed hosts inject their own interface-aware implementation.
pub trait LocalIpProvider: Send + Sync {
    fn local_ipv4(&self) -> Option<Ipv4Addr>;
    /// A global IPv6 address of this device, for direct paths over IPv6.
    fn local_ipv6(&self) -> Option<Ipv6Addr> {
        None
    }
}

/// Default route-table probe (`UdpSocket::connect` to a documentation address,
/// sending zero packets). Works across macOS, Linux, and Windows.
#[derive(Debug, Default, Clone, Copy)]
pub struct RouteTableIpProvider;

impl LocalIpProvider for RouteTableIpProvider {
    fn local_ipv4(&self) -> Option<Ipv4Addr> {
        let route = UdpSocket::bind("0.0.0.0:0").ok()?;
        route.connect("192.0.2.1:9").ok()?;
        match route.local_addr().ok()? {
            SocketAddr::V4(addr) => Some(*addr.ip()),
            SocketAddr::V6(_) => None,
        }
    }
    fn local_ipv6(&self) -> Option<Ipv6Addr> {
        let route = UdpSocket::bind("[::]:0").ok()?;
        route.connect("[2001:db8::1]:9").ok()?;
        match route.local_addr().ok()? {
            SocketAddr::V6(addr) => Some(*addr.ip()),
            SocketAddr::V4(_) => None,
        }
    }
}

/// Pluggable nonblocking L2/L3 virtual packet interface (`TUN`/`TAP`, mobile
/// packet tunnel bridge, or in-memory test device).
pub trait PacketDevice: Send {
    fn layer(&self) -> Layer;
    fn name(&self) -> &str;
    fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>>;
    fn write(&mut self, frame: &[u8]) -> Result<()>;
}

/// OS virtual interface backed by the `tun` crate (`tun` feature).
///
/// Never escalates privileges, modifies DNS, installs default routes, or
/// bridges physical interfaces.
#[cfg(feature = "tun")]
pub struct TunPacketDevice {
    layer: Layer,
    name: String,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    device: tun::Device,
    #[cfg(target_os = "windows")]
    writer: tun::Writer,
    #[cfg(target_os = "windows")]
    rx: std::sync::mpsc::Receiver<Vec<u8>>,
}

#[cfg(feature = "tun")]
impl TunPacketDevice {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn open(
        id: leynet_core::identity::Id,
        plan: &leynet_core::config::AddressPlan,
        layer: Layer,
    ) -> Result<Self> {
        use tun::AbstractDevice;

        plan.validate()?;
        let mut config = tun::Configuration::default();
        match layer {
            Layer::Ethernet => {
                if !cfg!(target_os = "linux") {
                    return Err(Error::Interface);
                }
                // Linux TAP stays down until the operator sets the virtual MAC
                // and attaches the interface explicitly.
                config.layer(tun::Layer::L2).mtu(1500);
            }
            Layer::Ip => {
                let ip = plan.ipv4_of(id);
                config
                    .layer(tun::Layer::L3)
                    .address(ip)
                    .netmask((255, 255, 0, 0))
                    .mtu(leynet_core::mesh::MTU as u16)
                    .up();
                #[cfg(target_os = "macos")]
                config.destination(ip);
            }
        }
        let device = tun::create(&config).map_err(|_| Error::Interface)?;
        device.set_nonblock()?;
        let name = device.tun_name().map_err(|_| Error::Interface)?;
        Ok(Self {
            layer,
            name,
            device,
        })
    }

    #[cfg(target_os = "windows")]
    pub fn open(
        id: leynet_core::identity::Id,
        plan: &leynet_core::config::AddressPlan,
        layer: Layer,
    ) -> Result<Self> {
        use std::io::Read;
        use tun::AbstractDevice;

        plan.validate()?;
        if layer != Layer::Ip {
            return Err(Error::Interface);
        }
        let ip = plan.ipv4_of(id);
        let mut config = tun::Configuration::default();
        config
            .layer(tun::Layer::L3)
            .address(ip)
            .netmask((255, 255, 0, 0))
            .mtu(leynet_core::mesh::MTU as u16)
            .up();
        let device = tun::create(&config).map_err(|_| Error::Interface)?;
        let name = device.tun_name().map_err(|_| Error::Interface)?;
        let (mut reader, writer) = device.split();
        let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(64);
        std::thread::Builder::new()
            .name("leynet-tun-rx".into())
            .spawn(move || {
                let mut buf = vec![0u8; leynet_core::mesh::MTU + 64];
                while let Ok(n) = reader.read(&mut buf) {
                    if n == 0 {
                        continue;
                    }
                    if let Err(std::sync::mpsc::TrySendError::Disconnected(_)) =
                        tx.try_send(buf[..n].to_vec())
                    {
                        break;
                    }
                }
            })
            .map_err(|_| Error::Interface)?;
        Ok(Self {
            layer,
            name,
            writer,
            rx,
        })
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    pub fn open(
        _: leynet_core::identity::Id,
        _: &leynet_core::config::AddressPlan,
        _: Layer,
    ) -> Result<Self> {
        Err(Error::Interface)
    }
}

#[cfg(feature = "tun")]
impl PacketDevice for TunPacketDevice {
    fn layer(&self) -> Layer {
        self.layer
    }

    fn name(&self) -> &str {
        &self.name
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>> {
        match self.device.recv(buf) {
            Ok(n) if n > 0 => Ok(Some(n)),
            Ok(_) => Ok(None),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) =>
            {
                Ok(None)
            }
            Err(_) => Err(Error::Interface),
        }
    }

    #[cfg(target_os = "windows")]
    fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>> {
        match self.rx.try_recv() {
            Ok(pkt) => {
                if pkt.len() > buf.len() {
                    return Err(Error::Packet);
                }
                buf[..pkt.len()].copy_from_slice(&pkt);
                Ok(Some(pkt.len()))
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => Ok(None),
            Err(std::sync::mpsc::TryRecvError::Disconnected) => Err(Error::Interface),
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    fn read(&mut self, _: &mut [u8]) -> Result<Option<usize>> {
        Err(Error::Interface)
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn write(&mut self, frame: &[u8]) -> Result<()> {
        if self.device.send(frame)? != frame.len() {
            return Err(Error::Interface);
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    fn write(&mut self, frame: &[u8]) -> Result<()> {
        use std::io::Write;
        if self.writer.write(frame)? != frame.len() {
            return Err(Error::Interface);
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    fn write(&mut self, _: &[u8]) -> Result<()> {
        Err(Error::Interface)
    }
}

/// Framed nonblocking bidirectional transport for forwarding `LNS1` service
/// datagrams between the LeyNet worker and a local/in-process responder.
#[cfg(feature = "psk-gateway")]
pub trait ServiceTransport: Send {
    fn send(&mut self, bytes: &[u8]) -> Result<()>;
    fn try_recv(&mut self) -> Result<Option<Vec<u8>>>;
}

/// Application side of a cross-platform bounded in-process `LNS1` service
/// channel created by [`in_process_service_channel`].
#[cfg(feature = "psk-gateway")]
pub struct LocalServiceEndpoint {
    tx: std::sync::mpsc::SyncSender<Vec<u8>>,
    rx: std::sync::mpsc::Receiver<Vec<u8>>,
}

#[cfg(feature = "psk-gateway")]
impl LocalServiceEndpoint {
    pub fn send(&self, bytes: Vec<u8>) -> Result<()> {
        self.tx.try_send(bytes).map_err(|e| match e {
            std::sync::mpsc::TrySendError::Full(_) => Error::Capacity,
            std::sync::mpsc::TrySendError::Disconnected(_) => Error::Unavailable,
        })
    }

    pub fn try_recv(&self) -> Result<Option<Vec<u8>>> {
        match self.rx.try_recv() {
            Ok(bytes) => Ok(Some(bytes)),
            Err(std::sync::mpsc::TryRecvError::Empty) => Ok(None),
            Err(std::sync::mpsc::TryRecvError::Disconnected) => Err(Error::Unavailable),
        }
    }

    pub fn recv_timeout(
        &self,
        timeout: std::time::Duration,
    ) -> std::result::Result<Vec<u8>, std::sync::mpsc::RecvTimeoutError> {
        self.rx.recv_timeout(timeout)
    }
}

#[cfg(feature = "psk-gateway")]
struct WorkerServiceChannel {
    tx: std::sync::mpsc::SyncSender<Vec<u8>>,
    rx: std::sync::mpsc::Receiver<Vec<u8>>,
}

#[cfg(feature = "psk-gateway")]
impl ServiceTransport for WorkerServiceChannel {
    fn send(&mut self, bytes: &[u8]) -> Result<()> {
        self.tx.try_send(bytes.to_vec()).map_err(|e| match e {
            std::sync::mpsc::TrySendError::Full(_) => Error::Capacity,
            std::sync::mpsc::TrySendError::Disconnected(_) => Error::Unavailable,
        })
    }

    fn try_recv(&mut self) -> Result<Option<Vec<u8>>> {
        match self.rx.try_recv() {
            Ok(bytes) => Ok(Some(bytes)),
            Err(std::sync::mpsc::TryRecvError::Empty) => Ok(None),
            Err(std::sync::mpsc::TryRecvError::Disconnected) => Err(Error::Unavailable),
        }
    }
}

/// Create a cross-platform, nonblocking, bounded in-process `LNS1` service
/// channel pair (worker transport + application responder endpoint).
#[cfg(feature = "psk-gateway")]
pub fn in_process_service_channel(
    capacity: usize,
) -> (Box<dyn ServiceTransport>, LocalServiceEndpoint) {
    let cap = capacity.clamp(4, 256);
    let (to_app_tx, to_app_rx) = std::sync::mpsc::sync_channel(cap);
    let (to_worker_tx, to_worker_rx) = std::sync::mpsc::sync_channel(cap);
    (
        Box::new(WorkerServiceChannel {
            tx: to_app_tx,
            rx: to_worker_rx,
        }),
        LocalServiceEndpoint {
            tx: to_worker_tx,
            rx: to_app_rx,
        },
    )
}
