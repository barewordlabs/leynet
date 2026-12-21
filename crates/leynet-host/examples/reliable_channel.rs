//! Reliable ordered `LNC1` application channel (`AppScope`) over `leynet-host`.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

use leynet_host::channel::{AppScope, ChannelEvent, ChannelProfile, ChannelSession};
use leynet_host::config::app_domain_from_namespace;
use leynet_host::identity::Identity;
use leynet_host::mesh::{Access, Contact};
use leynet_host::{ChannelInbound, Error, Host, HostConfig, Options, Result};

fn free_udp_port() -> Result<u16> {
    Ok(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?
        .local_addr()?
        .port())
}

fn main() -> Result<()> {
    let port_a = free_udp_port()?;
    let port_b = free_udp_port()?;
    let scope = AppScope::try_new(7).ok_or(Error::Configuration)?;

    let cfg = HostConfig {
        app_domain: app_domain_from_namespace("example.org/reliable-channel/v1"),
        ..Default::default()
    };

    let id_a = Identity::generate()?;
    let id_b = Identity::generate()?;

    let mut client = Host::with_config(
        *id_a.storage_key(),
        vec![Contact {
            name: "Server".into(),
            card: id_b.contact(),
            endpoint: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, port_b))),
            access: Access::Full,
            via: None,
            meet: None,
            automatic: false,
        }],
        cfg.clone(),
    )?;
    let mut server = Host::with_config(
        *id_b.storage_key(),
        vec![Contact {
            name: "Client".into(),
            card: id_a.contact(),
            endpoint: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, port_a))),
            access: Access::Full,
            via: None,
            meet: None,
            automatic: false,
        }],
        cfg,
    )?;

    client.start(Options {
        port: port_a,
        ..Default::default()
    })?;
    server.start(Options {
        port: port_b,
        ..Default::default()
    })?;

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if client.snapshot()?.peers.iter().all(|p| p.online)
            && server.snapshot()?.peers.iter().all(|p| p.online)
        {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }

    client.grant_app_scope(id_b.id, scope)?;
    server.grant_app_scope(id_a.id, scope)?;

    let ch_client = client.open_channel(id_b.id, scope)?;
    let ch_server = server.open_channel(id_a.id, scope)?;

    let profile = ChannelProfile {
        max_message_bytes: 64 * 1024,
        initial_credit: 16,
        max_outbound_queue: 32,
        retransmit_interval: Duration::from_millis(200),
        max_retransmits: 10,
    };
    let mut sess_client =
        ChannelSession::new(id_b.id, scope, ch_client.path_revision(), 1, profile)?;
    let mut sess_server =
        ChannelSession::new(id_a.id, scope, ch_server.path_revision(), 1, profile)?;

    // Client sends OPEN; server responds with OPEN_ACK; client consumes OPEN_ACK.
    ch_client.send_frame(&sess_client.open_frame()?)?;
    let ChannelInbound::Frame {
        body,
        path_revision,
    } = ch_server
        .recv_timeout(Duration::from_secs(5))
        .map_err(|_| Error::Unavailable)?
    else {
        return Err(Error::State);
    };
    if let ChannelEvent::Opened { ack_frame } =
        sess_server.receive_frame(&body, path_revision, Instant::now())?
    {
        ch_server.send_frame(&ack_frame)?;
    }
    let ChannelInbound::Frame {
        body,
        path_revision,
    } = ch_client
        .recv_timeout(Duration::from_secs(5))
        .map_err(|_| Error::Unavailable)?
    else {
        return Err(Error::State);
    };
    let _ = sess_client.receive_frame(&body, path_revision, Instant::now())?;

    let payload = b"hello over LNC1 reliable ordered channel";
    for frame in sess_client.send_message(1, payload, true, Instant::now())? {
        ch_client.send_frame(&frame)?;
    }

    let received = loop {
        let ChannelInbound::Frame {
            body,
            path_revision,
        } = ch_server
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| Error::Unavailable)?
        else {
            return Err(Error::State);
        };
        match sess_server.receive_frame(&body, path_revision, Instant::now())? {
            ChannelEvent::Messages {
                mut messages,
                ack_frame,
            } => {
                ch_server.send_frame(&ack_frame)?;
                if let Some(msg) = messages.pop() {
                    break msg.payload;
                }
            }
            ChannelEvent::AckOnly { ack_frame } => ch_server.send_frame(&ack_frame)?,
            _ => {}
        }
    };

    assert_eq!(received.as_slice(), payload);
    println!("Verified ordered channel delivery.");

    drop(ch_client);
    drop(ch_server);
    client.stop();
    server.stop();
    Ok(())
}
