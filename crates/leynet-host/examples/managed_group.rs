//! Managed group enrollment via SPAKE2 short-code (`LNJ1`) over a local
//! `/v1/meet` switch (`LNR1`), followed by an in-process `LNS1` PSK RPC call
//! over `in_process_service_channel`.

use std::thread;
use std::time::{Duration, Instant};

use leynet_host::config::app_domain_from_namespace;
use leynet_host::identity::Identity;
use leynet_host::meeting::Server;
use leynet_host::mesh::Access;
use leynet_host::psk_rpc::{Key, Received, Responder};
use leynet_host::rendezvous::SelectorPolicy;
use leynet_host::{Error, Host, HostConfig, Options, Result, in_process_service_channel};
use zeroize::Zeroizing;

const PURPOSE_ENROLL: u8 = 2;
const SERVICE_CONTEXT: &[u8] = b"example.org/demo-service/v1";

fn main() -> Result<()> {
    let server = Server::bind(([127, 0, 0, 1], 0).into())?;
    let endpoint = server.address().to_string();
    let cfg = HostConfig {
        app_domain: app_domain_from_namespace("example.org/managed-group/v1"),
        ..Default::default()
    };

    let mut owner = Host::with_config(*Identity::generate()?.storage_key(), vec![], cfg.clone())?;
    let (_, join_code) = owner.create_managed_network(
        "Demo Team".into(),
        endpoint.clone(),
        Access::Services,
        PURPOSE_ENROLL,
        SelectorPolicy::unrestricted(),
        |_| Ok(()),
    )?;

    let join_ep = endpoint.clone();
    let join_cfg = cfg.clone();
    let joiner = thread::spawn(move || {
        let mut member = Host::with_config(*Identity::generate()?.storage_key(), vec![], join_cfg)?;
        member.join_managed_network(join_ep, join_code, PURPOSE_ENROLL, "Demo Team", |_| Ok(()))?;
        Ok::<_, Error>(member)
    });

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (_, done) = owner.poll_member_invite(|_| Ok(()))?;
        if done {
            break;
        }
        if Instant::now() >= deadline {
            return Err(Error::Unavailable);
        }
        thread::sleep(Duration::from_millis(50));
    }

    let mut member = joiner.join().map_err(|_| Error::State)??;
    owner.start(Options {
        port: 0,
        ..Default::default()
    })?;
    member.start(Options {
        port: 0,
        ..Default::default()
    })?;

    let member_id = member.local_id()?;
    let owner_id = owner.local_id()?;
    while Instant::now() < deadline {
        if owner
            .snapshot()?
            .peers
            .iter()
            .any(|p| p.id == member_id.text() && p.online)
            && member
                .snapshot()?
                .peers
                .iter()
                .any(|p| p.id == owner_id.text() && p.online)
        {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }

    // Attach a cross-platform in-process LNS1 responder on the member host.
    let mut secret = Zeroizing::new([0u8; 16]);
    getrandom::fill(secret.as_mut()).map_err(|_| Error::Entropy)?;
    let requester_key = Key::derive(secret.as_ref(), SERVICE_CONTEXT)?;
    let (worker_transport, app_endpoint) = in_process_service_channel(32);
    member.attach_service_transport(owner_id, Some(*secret), worker_transport)?;

    // Wait for the member's signed service advertisement to arrive at the owner.
    while Instant::now() < deadline {
        if owner
            .snapshot()?
            .peers
            .iter()
            .any(|p| p.id == member_id.text() && p.gateway)
        {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }

    let responder_thread = thread::spawn(move || -> Result<()> {
        let key = Key::derive(secret.as_ref(), SERVICE_CONTEXT)?;
        let mut responder = Responder::new(key, 1024)?;
        let addr: std::net::SocketAddr = ([127, 0, 0, 1], 0).into();
        for _ in 0..2 {
            let packet = app_endpoint
                .recv_timeout(Duration::from_secs(5))
                .map_err(|_| Error::Unavailable)?;
            let reply = match responder.receive(addr, &packet, Instant::now())? {
                Received::Handshake(bytes) => bytes,
                Received::Operation(op) => {
                    let mut out = b"pong:".to_vec();
                    out.extend_from_slice(op.body());
                    op.respond(&out)?
                }
            };
            app_endpoint.send(reply)?;
        }
        Ok(())
    });

    let rev = owner.path_revision(member_id)?;
    let reply = owner.exchange_psk(member_id, &requester_key, b"ping", rev)?;
    responder_thread.join().map_err(|_| Error::State)??;

    assert_eq!(reply.as_slice(), b"pong:ping");
    println!("Enrolled a member and verified the service reply.");

    owner.stop();
    member.stop();
    Ok(())
}
