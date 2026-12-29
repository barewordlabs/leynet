//! Exercise real kernel devices only in a disposable network namespace.
#![cfg(all(target_os = "linux", feature = "tun"))]

use leynet_host::{
    PacketDevice, TunPacketDevice, config::AddressPlan, identity::Identity, mesh::Layer,
};
use std::{
    net::UdpSocket,
    path::Path,
    time::{Duration, Instant},
};

#[test]
#[ignore = "requires isolated Linux network namespace with /dev/net/tun and NET_ADMIN"]
fn native_device_lifecycle() -> Result<(), Box<dyn std::error::Error>> {
    // A test must never add an interface to an ordinary workstation.
    let interfaces = Path::new("/sys/class/net");
    assert!(std::fs::read_dir(interfaces)?.all(|e| e.is_ok_and(|e| e.file_name() == "lo")));
    let plan = AddressPlan::default();
    let id = Identity::generate()?.id;
    for layer in [Layer::Ethernet, Layer::Ip, Layer::Ip] {
        let mut device = TunPacketDevice::open(id, &plan, layer)?;
        assert_eq!(device.layer(), layer);
        let interface = interfaces.join(device.name());
        assert!(interface.is_dir());
        if layer == Layer::Ethernet {
            assert_eq!(
                std::fs::read_to_string(interface.join("operstate"))?.trim(),
                "down"
            );
        } else {
            let local = plan.ipv4_of(id);
            let mut other = local.octets();
            other[3] = if other[3] == 42 { 43 } else { 42 };
            let socket = UdpSocket::bind((local, 0))?;
            let bytes = b"local packet device";
            socket.send_to(bytes, (std::net::Ipv4Addr::from(other), 49000))?;
            let mut frame = [0; 2048];
            let end = Instant::now() + Duration::from_secs(2);
            loop {
                if let Some(len) = device.read(&mut frame)?
                    && len >= 28
                    && frame[0] >> 4 == 4
                    && frame[9] == 17
                {
                    assert_eq!(frame[12..16], local.octets());
                    assert_eq!(frame[16..20], other);
                    assert_eq!(&frame[28..len], bytes);
                    break;
                }
                assert!(Instant::now() < end, "no UDP delivery from the kernel");
                std::thread::yield_now();
            }
        }
        drop(device);
        assert!(!interface.exists());
    }
    Ok(())
}
