//! Outbound WebSocket data-channel manager (`LNR1` `KIND_DATA`).
//!
//! Only the first hop travels through a meeting point. Every record is
//! authenticated end-to-end by Noise (`LNM1`). No application command is
//! retried on disconnect; reconnects emit `Event::Reset(peer)` so `path_revision`
//! advances and fences stale operations.

use super::{HostConfig, HostPolicy};
use crate::network::Network;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

use leynet_core::identity::{Id, Identity};
use leynet_core::mesh::{Contact, contact_id, packet_addressed_to, packet_destination};
use leynet_core::{Error, Result};

use crate::Fence;
use crate::meeting::Wire;
use crate::platform::LocalIpProvider;

pub(super) struct Channels {
    pub(super) fence: Fence,
    pub(super) network: Network,
    policy: HostPolicy,
    pub(super) relay_tx: Arc<AtomicU64>,
    pub(super) scope_closed: Arc<AtomicBool>,
    pub(super) tx: SyncSender<Event>,
    pub(super) stun: Option<String>,
    pub(super) local_ip_provider: Arc<dyn LocalIpProvider>,
    pub(super) switch_marker: SocketAddr,
    app_domain: [u8; 8],
    meeting: String,
    pub(super) stop: Arc<AtomicBool>,
    outgoing: BTreeMap<Id, Channel>,
}

pub(super) enum Traffic {
    Control,
    Scope,
    Ip(u64),
}

impl Traffic {
    fn permitted(&self, policy: HostPolicy, closed: &AtomicBool) -> bool {
        match self {
            Self::Control => true,
            Self::Scope => !closed.load(Ordering::Acquire),
            Self::Ip(_) => policy.permits_ip(false),
        }
    }
}

struct Channel {
    send: SyncSender<(Vec<u8>, Traffic)>,
    online: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
}

impl Drop for Channel {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

pub(super) enum Event {
    Reset(Id),
    Direct(SocketAddr, Vec<u8>),
    Addresses([u8; 12]),
    Packet(Vec<u8>),
}

pub(super) type Inbox = Receiver<Event>;

impl Channels {
    pub fn start(
        id: &Identity,
        contacts: &[Contact],
        meeting: &str,
        config: &HostConfig,
        fence: Fence,
    ) -> Result<(Self, Inbox)> {
        let (tx, rx) = mpsc::sync_channel(128);
        let mut channels = Self {
            fence,
            stop: Arc::new(AtomicBool::new(false)),
            outgoing: BTreeMap::new(),
            tx,
            meeting: meeting.to_owned(),
            app_domain: config.app_domain,
            switch_marker: config.port_plan.switch_marker(),
            stun: config.stun.clone(),
            local_ip_provider: config.local_ip_provider.clone(),
            network: Network(config.network.clone()),
            policy: config.policy,
            relay_tx: Arc::new(AtomicU64::new(0)),
            scope_closed: Arc::new(AtomicBool::new(false)),
        };
        channels.update(id, contacts)?;
        Ok((channels, rx))
    }

    // Stage new legs before replacing anything. Dropping an uncommitted
    // channel stops only its own task. Existing connections never resubscribe.
    pub fn update(&mut self, id: &Identity, contacts: &[Contact]) -> Result<()> {
        let mut added = BTreeMap::new();
        for contact in contacts {
            let peer = contact_id(contact).ok_or(Error::Configuration)?;
            if self.outgoing.contains_key(&peer) {
                continue;
            }
            let label = id.channel_room(&contact.card, self.app_domain)?;
            let host = id.id < peer;
            let endpoint = self.meeting.clone();
            let app_domain = self.app_domain;
            let stop = Arc::new(AtomicBool::new(false));
            let to_host = self.tx.clone();
            let (send, receive) = mpsc::sync_channel(64);
            let online = Arc::new(AtomicBool::new(false));
            added.insert(
                peer,
                Channel {
                    send,
                    online: online.clone(),
                    stop: stop.clone(),
                },
            );
            let local = id.id;
            let fence = self.fence.clone();
            let network = self.network.clone();
            let policy = self.policy;
            let relay_tx = self.relay_tx.clone();
            let scope_closed = self.scope_closed.clone();
            thread::Builder::new()
                .name("leynet-channel".into())
                .spawn(move || {
                    let mut delay = 1u32;
                    while !stop.load(Ordering::Acquire) && fence.valid() && network.valid() {
                        let run = || -> Result<()> {
                            let mut s = Wire::register_data_on(
                                &endpoint,
                                app_domain,
                                host,
                                &label,
                                network.clone(),
                            )?;
                            s.matched(Instant::now() + Duration::from_secs(40), &stop)?;
                            if !fence.valid() || stop.load(Ordering::Acquire) {
                                return Err(Error::State);
                            }
                            s.fast()?;
                            while receive.try_recv().is_ok() {}
                            online.store(true, Ordering::Release);
                            to_host
                                .send(Event::Reset(peer))
                                .map_err(|_| Error::Unavailable)?;
                            let mut last = Instant::now();
                            while !stop.load(Ordering::Acquire)
                                && fence.valid()
                                && last.elapsed() < Duration::from_secs(48)
                            {
                                for (packet, traffic) in receive.try_iter().take(32) {
                                    if !fence.valid() || stop.load(Ordering::Acquire) {
                                        return Err(Error::State);
                                    }
                                    if !traffic.permitted(policy, &scope_closed) {
                                        continue;
                                    }
                                    s.send(packet)?;
                                    if let Traffic::Ip(bytes) = traffic {
                                        relay_tx.fetch_add(bytes, Ordering::Relaxed);
                                    }
                                }
                                if let Some(packet) = s.read_data()? {
                                    if !packet_addressed_to(peer, local, &packet) {
                                        return Err(Error::Denied);
                                    }
                                    last = Instant::now();
                                    let _ = to_host.try_send(Event::Packet(packet));
                                }
                            }
                            Ok(())
                        };
                        let started = Instant::now();
                        let _ = run();
                        let paired = online.swap(false, Ordering::AcqRel);
                        if paired && to_host.send(Event::Reset(peer)).is_err() {
                            return;
                        }
                        if paired || started.elapsed() > Duration::from_secs(10) {
                            delay = 1;
                        }
                        while receive.try_recv().is_ok() {}
                        let spread =
                            crate::random::<1>().map_or(0, |b| u32::from(b[0]) % (delay * 4 + 1));
                        for _ in 0..delay * 10 + spread {
                            if stop.load(Ordering::Acquire) {
                                return;
                            }
                            thread::sleep(Duration::from_millis(100));
                        }
                        delay = (delay * 2).min(8);
                    }
                })?;
        }
        self.outgoing
            .retain(|peer, _| contacts.iter().any(|c| contact_id(c) == Some(*peer)));
        self.outgoing.append(&mut added);
        Ok(())
    }

    pub fn send(&self, bytes: Vec<u8>, traffic: Traffic) -> Result<()> {
        if !traffic.permitted(self.policy, &self.scope_closed) {
            return Err(Error::Denied);
        }
        let id = packet_destination(&bytes)?;
        let channel = self.outgoing.get(&id).ok_or(Error::Denied)?;
        if !channel.online.load(Ordering::Acquire) {
            return Err(Error::Unavailable);
        }
        channel
            .send
            .try_send((bytes, traffic))
            .map_err(|_| Error::Capacity)
    }
}

impl Drop for Channels {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}
