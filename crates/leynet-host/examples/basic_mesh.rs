//! Minimal two-peer LeyNet encrypted packet exchange over loopback UDP with a
//! caller-supplied `AddressPlan` and `app_domain`.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

use leynet_host::config::{AddressPlan, PortPlan, app_domain_from_namespace};
use leynet_host::identity::Identity;
use leynet_host::mesh::{Access, Contact, Layer};
use leynet_host::{Error, Host, HostConfig, Options, Result};

fn free_udp_port() -> Result<u16> {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    Ok(sock.local_addr()?.port())
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> Result<bool>) -> Result<()> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred()? {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(25));
    }
    Err(Error::Unavailable)
}

fn main() -> Result<()> {
    let port_a = free_udp_port()?;
    let port_b = free_udp_port()?;

    let cfg = HostConfig {
        address_plan: AddressPlan {
            ipv4_prefix: [10, 245],
            ipv6_prefix: [0xfd, 0x4c, 0x45, 0x59, 0x00, 0x02, 0x00, 0x00],
            mac_prefix: [0x02, 0x4e],
            excluded_ipv4: Vec::new(),
        },
        port_plan: PortPlan {
            mesh_udp: 49272,
            switch_ws: 49274,
        },
        app_domain: app_domain_from_namespace("example.org/basic-mesh/v1"),
        ..Default::default()
    };

    let id_a = Identity::generate()?;
    let id_b = Identity::generate()?;

    let mut alice = Host::with_config(
        *id_a.storage_key(),
        vec![Contact {
            name: "Bob".into(),
            card: id_b.contact(),
            endpoint: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, port_b))),
            access: Access::Full,
            via: None,
            meet: None,
            automatic: false,
        }],
        cfg.clone(),
    )?;
    let mut bob = Host::with_config(
        *id_b.storage_key(),
        vec![Contact {
            name: "Alice".into(),
            card: id_a.contact(),
            endpoint: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, port_a))),
            access: Access::Full,
            via: None,
            meet: None,
            automatic: false,
        }],
        cfg,
    )?;

    alice.start(Options {
        port: port_a,
        ..Default::default()
    })?;
    bob.start(Options {
        port: port_b,
        ..Default::default()
    })?;

    wait_until(Duration::from_secs(5), || {
        Ok(alice.snapshot()?.peers.iter().all(|p| p.online)
            && bob.snapshot()?.peers.iter().all(|p| p.online))
    })?;

    let src: Ipv4Addr = alice
        .snapshot()?
        .address
        .parse()
        .map_err(|_| Error::State)?;
    let dst: Ipv4Addr = bob.snapshot()?.address.parse().map_err(|_| Error::State)?;
    let mut packet = [0u8; 64];
    let total_len = packet.len() as u16;
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&total_len.to_be_bytes());
    packet[12..16].copy_from_slice(&src.octets());
    packet[16..20].copy_from_slice(&dst.octets());
    packet[20..29].copy_from_slice(b"leynet-v1");

    alice.inject(Layer::Ip, &packet)?;
    let mut received = None;
    wait_until(Duration::from_secs(5), || {
        if let Some((Layer::Ip, bytes)) = bob.read()? {
            received = Some(bytes);
            return Ok(true);
        }
        Ok(false)
    })?;

    assert_eq!(received.as_deref(), Some(packet.as_slice()));
    println!("Delivered {} encrypted bytes over loopback.", packet.len());

    alice.stop();
    bob.stop();
    Ok(())
}
