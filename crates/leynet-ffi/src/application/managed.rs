//! Additive bindings over the application runtime. Calls are blocking, except
//! the bounded carrier queues which never wait for peer IO.
use super::*;
use leynet_host::{BroadcastClient, DatagramCarrier, Multipath, PathQuality};
use std::{collections::VecDeque, sync::Arc};

/// # Safety
/// Live network, NUL-terminated operation key. Never asserts non-delivery.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_recovery_abandon(
    n: *const LeyNetNetwork,
    key: *const c_char,
) -> Status {
    unsafe { status((|| run(network(n)?.recovery().abandon(read_c_str(key)?)))()) }
}
/// # Safety
/// Live next-epoch subscriber, NUL-terminated key and writable position.
/// Zero on success means a definitive non-commit in the previous epoch.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_reconcile_previous(
    s: *const LeyNetSubscriber,
    key: *const c_char,
    out: *mut u64,
) -> Status {
    unsafe {
        output(out, || {
            Ok(run(s
                .as_ref()
                .ok_or(Status::InvalidArgument)?
                .0
                .reconcile_previous(read_c_str(key)?))?
            .unwrap_or(0))
        })
    }
}
/// # Safety
/// Live later-epoch subscriber, NUL-terminated key and writable position.
/// Zero on success means a definitive non-commit in the specified epoch.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_reconcile_epoch(
    s: *const LeyNetSubscriber,
    key: *const c_char,
    epoch: u64,
    out: *mut u64,
) -> Status {
    unsafe {
        output(out, || {
            Ok(run(s
                .as_ref()
                .ok_or(Status::InvalidArgument)?
                .0
                .reconcile_epoch(read_c_str(key)?, epoch))?
            .unwrap_or(0))
        })
    }
}
/// # Safety
/// Live managed network. Scalar policy values are copied for use by workers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_path_preferences(
    n: *const LeyNetNetwork,
    allowed: u8,
    metered: u8,
    low_power: u8,
    history: u32,
    primary: u32,
    carrier: u32,
    direct: u32,
) -> Status {
    if low_power > 1 {
        return Status::InvalidArgument;
    }
    unsafe {
        status((|| {
            Ok(
                network(n)?.set_path_preferences(leynet_host::PathPreferences {
                    allowed,
                    metered,
                    low_power: low_power == 1,
                    history: history as usize,
                    costs: [primary, carrier, direct],
                })?,
            )
        })())
    }
}
/// # Safety
/// Live network and writable JSON output. Release with leynet_string_free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_unresolved(
    n: *const LeyNetNetwork,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            let jobs = run(network(n)?.recovery().unresolved())?;
            into_c_string(serde_json::to_string(&jobs).map_err(|_| Status::Internal)?)
        })
    }
}
/// # Safety
/// Live network and NUL-terminated account and peer ID.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_bind_device(
    n: *const LeyNetNetwork,
    account: *const c_char,
    id: *const c_char,
    delegate: bool,
) -> Status {
    unsafe {
        status((|| {
            run(network(n)?.bind_device(
                read_c_str(account)?,
                Id::parse(read_c_str(id)?)?,
                delegate,
            ))
        })())
    }
}
/// # Safety
/// Live approval and writable ID output. Previous is null or a NUL-terminated ID.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_approval_delegated(
    a: *const LeyNetApproval,
    threshold: u8,
    previous: *const c_char,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            let old = if previous.is_null() {
                None
            } else {
                Some(Id::parse(read_c_str(previous)?)?)
            };
            let pending = a
                .as_ref()
                .ok_or(Status::InvalidArgument)?
                .0
                .lock()
                .map_err(|_| Status::State)?
                .take()
                .ok_or(Status::State)?;
            into_c_string(run(pending.delegated(threshold.into(), old))?.id().text())
        })
    }
}
/// # Safety
/// Live network and NUL-terminated owner and independently verified candidate card.
/// Previous is null for enrollment or the exact device ID to retire.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_vote(
    n: *const LeyNetNetwork,
    owner: *const c_char,
    card: *const c_char,
    access: u8,
    previous: *const c_char,
    timeout_ms: u32,
) -> Status {
    unsafe {
        status((|| {
            let old = if previous.is_null() {
                None
            } else {
                Some(Id::parse(read_c_str(previous)?)?)
            };
            let peer = network(n)?.peer(Id::parse(read_c_str(owner)?)?)?;
            let key = parse_contact_card(read_c_str(card)?)?;
            let role = parse_access(access)?;
            run(async {
                tokio::time::timeout(
                    Duration::from_millis(timeout_ms.into()),
                    peer.review_trust(|r| async move {
                        r.candidate.public_key == key
                            && r.candidate.access == role
                            && r.replacement_for == old
                    }),
                )
                .await
                .map_err(|_| Error::Expired)?
            })
        })())
    }
}

struct Serving {
    log: leynet_host::Broadcast,
    task: tokio::task::JoinHandle<leynet_host::Result<()>>,
}
impl Serving {
    fn start(log: leynet_host::Broadcast) -> Call<Self> {
        let service = log.clone();
        let task = leynet_host::meeting::runtime()?.spawn(async move { service.run().await });
        Ok(Self { log, task })
    }
}
pub struct LeyNetTopic {
    active: Mutex<Option<Serving>>,
    limit: usize,
}

pub(super) fn members(list: &str, limit: usize) -> Call<Vec<Id>> {
    if list.len() > 17 * limit || list.split(',').count() > limit {
        return Err(Status::Capacity);
    }
    let ids = list
        .split(',')
        .map(Id::parse)
        .collect::<leynet_host::Result<Vec<_>>>()?;
    if ids.iter().collect::<std::collections::BTreeSet<_>>().len() != ids.len() {
        return Err(Status::InvalidArgument);
    }
    Ok(ids)
}

/// # Safety
/// Live topic and writable JSON output. Release it with leynet_string_free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_topic_lag(t: *const LeyNetTopic, out: *mut *mut c_char) -> Status {
    unsafe {
        output(out, || {
            let topic = t.as_ref().ok_or(Status::InvalidArgument)?;
            let guard = topic.active.lock().map_err(|_| Status::State)?;
            let active = guard.as_ref().ok_or(Status::State)?;
            let (position, readers) = active.log.lag()?;
            if !readers.is_empty() && active.task.is_finished() {
                return Err(Status::State);
            }
            let lag = readers
                .into_iter()
                .map(|(id, n)| (id.text(), n))
                .collect::<std::collections::BTreeMap<_, _>>();
            into_c_string(
                serde_json::json!({"epoch":active.log.epoch(), "position":position, "lag":lag})
                    .to_string(),
            )
        })
    }
}

/// # Safety
/// Live drained topic, NUL-terminated IDs and writable epoch. Quiesce writers first.
/// After an error check lag, reopening the authoritative store if stopped.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_topic_advance(
    t: *const LeyNetTopic,
    ids: *const c_char,
    out: *mut u64,
) -> Status {
    unsafe {
        leynet_topic_advance_with_history(t, ids, leynet_host::DEFAULT_RECEIPT_DEPTH as u32, out)
    }
}
/// # Safety
/// Live drained topic, NUL-terminated IDs and writable epoch. Quiesce writers first.
/// After an error check lag, reopening the authoritative store if stopped.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_topic_advance_with_history(
    t: *const LeyNetTopic,
    ids: *const c_char,
    depth: u32,
    out: *mut u64,
) -> Status {
    unsafe {
        output(out, || {
            let topic = t.as_ref().ok_or(Status::InvalidArgument)?;
            let ids = members(read_c_str(ids)?, topic.limit)?;
            let mut guard = topic.active.lock().map_err(|_| Status::State)?;
            let active = guard.as_ref().ok_or(Status::State)?;
            let log = run(active.log.advance_with_history(ids, depth as usize))?;
            let epoch = log.epoch();
            let next = Serving::start(log)?;
            if let Some(old) = guard.replace(next) {
                old.task.abort();
            }
            Ok(epoch)
        })
    }
}

/// # Safety
/// Live topic and a NUL-terminated reader ID. Waives that reader's unread rows.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_topic_evict(t: *const LeyNetTopic, id: *const c_char) -> Status {
    unsafe {
        status((|| {
            let topic = t.as_ref().ok_or(Status::InvalidArgument)?;
            let guard = topic.active.lock().map_err(|_| Status::State)?;
            run(guard
                .as_ref()
                .ok_or(Status::State)?
                .log
                .evict(Id::parse(read_c_str(id)?)?))
        })())
    }
}

pub struct LeyNetSubscriber(BroadcastClient);
/// # Safety
/// Live network, NUL-terminated comma-separated IDs, topic and private directory, writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_topic_start(
    n: *const LeyNetNetwork,
    ids: *const c_char,
    name: *const c_char,
    epoch: u64,
    dir: *const c_char,
    out: *mut *mut LeyNetTopic,
) -> Status {
    unsafe {
        output(out, || {
            let net = network(n)?;
            let limit = net.resource_budget().channels;
            let ids = members(read_c_str(ids)?, limit)?;
            let topic = run(net.broadcast_at(
                read_c_str(name)?,
                epoch,
                ids,
                FileStorage::open_broadcast(read_c_str(dir)?)?,
            ))?;
            Ok(Box::into_raw(Box::new(LeyNetTopic {
                active: Mutex::new(Some(Serving::start(topic)?)),
                limit,
            })))
        })
    }
}
/// # Safety
/// Free once after use.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_topic_free(handle: *mut LeyNetTopic) {
    if !handle.is_null() {
        let topic = unsafe { Box::from_raw(handle) };
        if let Some(active) = topic.active.into_inner().unwrap_or_else(|e| e.into_inner()) {
            active.task.abort();
        }
    }
}
/// # Safety
/// Live network, NUL-terminated owner ID and topic, writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_subscribe(
    n: *const LeyNetNetwork,
    id: *const c_char,
    name: *const c_char,
    epoch: u64,
    out: *mut *mut LeyNetSubscriber,
) -> Status {
    unsafe {
        output(out, || {
            let peer = network(n)?.peer(Id::parse(read_c_str(id)?)?)?;
            let client = run(peer.broadcast_client_at(read_c_str(name)?, epoch))?;
            Ok(Box::into_raw(Box::new(LeyNetSubscriber(client))))
        })
    }
}
/// # Safety
/// Live client, NUL-terminated writer key, len readable bytes, writable position.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_publish(
    s: *const LeyNetSubscriber,
    key: *const c_char,
    data: *const u8,
    len: usize,
    out: *mut u64,
) -> Status {
    if len > 60 * 1024 || len > 0 && data.is_null() {
        return Status::InvalidArgument;
    }
    unsafe {
        output(out, || {
            let bytes = if len == 0 {
                &[]
            } else {
                slice::from_raw_parts(data, len)
            };
            run(s
                .as_ref()
                .ok_or(Status::InvalidArgument)?
                .0
                .send(read_c_str(key)?, bytes))
        })
    }
}
/// # Safety
/// Live client and five distinct writable outputs. Free author with
/// leynet_string_free and payload with leynet_bytes_free on success.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_publication_next(
    s: *const LeyNetSubscriber,
    pos: *mut u64,
    author: *mut *mut c_char,
    seq: *mut u64,
    data: *mut *mut u8,
    len: *mut usize,
) -> Status {
    if pos.is_null() || author.is_null() || seq.is_null() || data.is_null() || len.is_null() {
        return Status::InvalidArgument;
    }
    unsafe {
        status((|| {
            let row =
                run(s.as_ref().ok_or(Status::InvalidArgument)?.0.next())?.ok_or(Status::Empty)?;
            author.write(into_c_string(row.author.text())?);
            pos.write(row.position);
            seq.write(row.sequence);
            len.write(row.payload.len());
            data.write(if row.payload.is_empty() {
                ptr::null_mut()
            } else {
                Box::into_raw(row.payload.into_boxed_slice()).cast()
            });
            Ok(())
        })())
    }
}
/// # Safety
/// Pass a live subscriber.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_acknowledge(s: *const LeyNetSubscriber, pos: u64) -> Status {
    unsafe {
        status((|| {
            run(s
                .as_ref()
                .ok_or(Status::InvalidArgument)?
                .0
                .acknowledge(pos))
        })())
    }
}
/// # Safety
/// Free once after all calls finish.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_subscriber_free(s: *mut LeyNetSubscriber) {
    if !s.is_null() {
        drop(unsafe { Box::from_raw(s) })
    }
}

#[derive(Default)]
struct Port {
    incoming: Mutex<VecDeque<Vec<u8>>>,
    outgoing: Mutex<VecDeque<Vec<u8>>>,
}
fn push(queue: &Mutex<VecDeque<Vec<u8>>>, packet: Vec<u8>) -> leynet_host::Result<()> {
    let mut q = queue.lock().map_err(|_| Error::State)?;
    if q.len() >= 64 {
        return Err(Error::Capacity);
    }
    q.push_back(packet);
    Ok(())
}
// Only the public transport owns its queues. Releasing an older handle
// cannot detach a replacement, and a released link refuses new sends.
struct AttachedPort(std::sync::Weak<Port>);
impl DatagramCarrier for AttachedPort {
    fn try_receive(&self) -> Option<Vec<u8>> {
        self.0.upgrade()?.incoming.lock().ok()?.pop_front()
    }
    fn try_send(&self, _: SocketAddr, packet: Vec<u8>) -> leynet_host::Result<()> {
        let port = self.0.upgrade().ok_or(Error::NoRoute)?;
        push(&port.outgoing, packet)
    }
}
pub struct LeyNetTransport {
    ports: Vec<Arc<Port>>,
    paths: Arc<Multipath>,
}
/// # Safety
/// Live network and writable output. Install up to eight managed links.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_transport(
    n: *const LeyNetNetwork,
    count: u8,
    out: *mut *mut LeyNetTransport,
) -> Status {
    unsafe {
        output(out, || {
            if !(1..=8).contains(&count) {
                return Err(Status::InvalidArgument);
            }
            let ports = (0..count)
                .map(|_| Arc::new(Port::default()))
                .collect::<Vec<_>>();
            let paths = Arc::new(Multipath::new(
                ports
                    .iter()
                    .map(|p| Arc::new(AttachedPort(Arc::downgrade(p))) as Arc<dyn DatagramCarrier>)
                    .collect(),
            )?);
            network(n)?.set_transport(Some(paths.clone()))?;
            Ok(Box::into_raw(Box::new(LeyNetTransport { ports, paths })))
        })
    }
}
/// # Safety
/// Live transport. MTU includes the full encrypted packet.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_path(
    t: *const LeyNetTransport,
    index: u8,
    mtu: u16,
    rtt_ms: u32,
    loss: u16,
    metered: bool,
) -> Status {
    unsafe {
        status((|| {
            Ok(t.as_ref().ok_or(Status::InvalidArgument)?.paths.update(
                index.into(),
                PathQuality {
                    mtu: mtu.into(),
                    rtt: Duration::from_millis(rtt_ms.into()),
                    loss_per_mille: loss,
                    metered,
                },
            )?)
        })())
    }
}
/// # Safety
/// Live transport and len readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_ingest(
    t: *const LeyNetTransport,
    index: u8,
    data: *const u8,
    len: usize,
) -> Status {
    if data.is_null() || len > leynet_host::mesh::DATAGRAM {
        return Status::InvalidArgument;
    }
    unsafe {
        status((|| {
            let port = t
                .as_ref()
                .and_then(|v| v.ports.get(index as usize))
                .ok_or(Status::InvalidArgument)?;
            let packet = slice::from_raw_parts(data, len);
            if !leynet_host::mesh::framed(packet) {
                return Err(Status::Packet);
            }
            Ok(push(&port.incoming, packet.to_vec())?)
        })())
    }
}
/// # Safety
/// Live transport and distinct outputs. Free as for leynet_publication_next.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_egress(
    t: *const LeyNetTransport,
    index: u8,
    peer: *mut *mut c_char,
    data: *mut *mut u8,
    len: *mut usize,
) -> Status {
    if peer.is_null() || data.is_null() || len.is_null() {
        return Status::InvalidArgument;
    }
    unsafe {
        status((|| {
            let port = t
                .as_ref()
                .and_then(|v| v.ports.get(index as usize))
                .ok_or(Status::InvalidArgument)?;
            let packet = port
                .outgoing
                .lock()
                .map_err(|_| Status::State)?
                .pop_front()
                .ok_or(Status::Empty)?;
            peer.write(into_c_string(
                leynet_host::mesh::packet_destination(&packet)?.text(),
            )?);
            len.write(packet.len());
            data.write(Box::into_raw(packet.into_boxed_slice()).cast());
            Ok(())
        })())
    }
}
/// # Safety
/// Free once after all queue calls finish.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_transport_free(t: *mut LeyNetTransport) {
    if !t.is_null() {
        drop(unsafe { Box::from_raw(t) })
    }
}
/// # Safety
/// Live network. Zero restores the normal pacing cap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_rate_limit(n: *const LeyNetNetwork, rate: u32) -> Status {
    unsafe { status((|| Ok(network(n)?.set_rate_limit(rate)?))()) }
}

/// # Safety
/// Live network and NUL-terminated account ID. Release JSON with leynet_string_free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_devices(
    n: *const LeyNetNetwork,
    account: *const c_char,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            let ids = network(n)?
                .devices(read_c_str(account)?)?
                .iter()
                .map(|id| id.text())
                .collect::<Vec<_>>();
            into_c_string(serde_json::to_string(&ids).map_err(|_| Status::Internal)?)
        })
    }
}
/// # Safety
/// Live network and NUL-terminated comma-separated pairs of IDs. Empty isolates members.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_interests(n: *const LeyNetNetwork, list: *const c_char) -> Status {
    unsafe {
        status((|| {
            let mut graph = leynet_host::Interests::default();
            let list = read_c_str(list)?;
            if list.len() > 34 * leynet_host::mesh::LIMIT * 8 {
                return Err(Status::Capacity);
            }
            if !list.is_empty() {
                let mut ids = list.split(',');
                while let Some(first) = ids.next() {
                    graph.connect(
                        Id::parse(first)?,
                        Id::parse(ids.next().ok_or(Status::InvalidArgument)?)?,
                    )?;
                }
            }
            run(network(n)?.set_interests(graph))
        })())
    }
}

/// # Safety
/// Live network, NUL-terminated key, IDs and name, and len readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_recovery_stage(
    n: *const LeyNetNetwork,
    key: *const c_char,
    ids: *const c_char,
    name: *const c_char,
    data: *const u8,
    len: usize,
) -> Status {
    if len > leynet_host::MAX_MESSAGE || (len > 0 && data.is_null()) {
        return Status::InvalidArgument;
    }
    unsafe {
        status((|| {
            let net = network(n)?;
            let ids = members(read_c_str(ids)?, leynet_host::GroupJob::MAX_RECIPIENTS)?;
            let bytes = if len == 0 {
                &[]
            } else {
                slice::from_raw_parts(data, len)
            };
            run(net
                .recovery()
                .stage(read_c_str(key)?, read_c_str(name)?, ids, bytes))
            .map(drop)
        })())
    }
}

/// # Safety
/// Live network, NUL-terminated key, optional group, and writable JSON output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_recovery_deliver(
    n: *const LeyNetNetwork,
    key: *const c_char,
    g: *const LeyNetGroup,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            let mut job = run(network(n)?.recovery().publication(read_c_str(key)?))?;
            if let Some(group) = g.as_ref() {
                job = run(job.deliver(&group.0))?;
            }
            into_c_string(serde_json::to_string(&job.receipt()).map_err(|_| Status::Internal)?)
        })
    }
}

/// # Safety
/// Live network, NUL-terminated key and peer ID and a confirmed outcome.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_recovery_reconcile(
    n: *const LeyNetNetwork,
    key: *const c_char,
    id: *const c_char,
    received: u8,
) -> Status {
    if received > 1 {
        return Status::InvalidArgument;
    }
    unsafe {
        status((|| {
            let job = run(network(n)?.recovery().publication(read_c_str(key)?))?;
            run(job.reconcile(Id::parse(read_c_str(id)?)?, received == 1)).map(drop)
        })())
    }
}

/// # Safety
/// Live network and NUL-terminated key of a completed job.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_recovery_retire(
    n: *const LeyNetNetwork,
    key: *const c_char,
) -> Status {
    unsafe { status((|| run(network(n)?.recovery().retire(read_c_str(key)?)))()) }
}

/// # Safety
/// Live network and writable string output. Release with leynet_string_free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_pressure(n: *const LeyNetNetwork, out: *mut *mut c_char) -> Status {
    unsafe {
        output(out, || {
            into_c_string(
                serde_json::to_string(&network(n)?.pressure()?).map_err(|_| Status::Internal)?,
            )
        })
    }
}
/// # Safety
/// Live network and writable string output. Release with leynet_string_free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_contact_card(
    n: *const LeyNetNetwork,
    out: *mut *mut c_char,
) -> Status {
    unsafe { output(out, || into_c_string(network(n)?.contact_card()?)) }
}
/// # Safety
/// Live network, NUL-terminated account and writable ID. Release with leynet_string_free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_account_peer(
    n: *const LeyNetNetwork,
    account: *const c_char,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            into_c_string(network(n)?.account_peer(read_c_str(account)?)?.id().text())
        })
    }
}
/// # Safety
/// Live persistent network and NUL-terminated successor ID. Success closes the network.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_retire_owner(n: *const LeyNetNetwork, id: *const c_char) -> Status {
    unsafe {
        status((|| {
            run(network(n)?.retire_owner(Id::parse(read_c_str(id)?)?))
        })())
    }
}
/// # Safety
/// Live network and NUL-terminated trusted retired profile directory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_assume_ownership(
    n: *const LeyNetNetwork,
    dir: *const c_char,
) -> Status {
    unsafe {
        status((|| {
            run(network(n)?.assume_ownership(FileStorage::open(read_c_str(dir)?)?))
        })())
    }
}
/// # Safety
/// Live network, NUL-terminated previous owner ID and independently verified new card.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_follow_owner(
    n: *const LeyNetNetwork,
    previous: *const c_char,
    card: *const c_char,
) -> Status {
    unsafe {
        status((|| {
            run(network(n)?.follow_owner(Id::parse(read_c_str(previous)?)?, read_c_str(card)?))
        })())
    }
}

pub struct LeyNetListener(tokio::sync::Mutex<leynet_host::Listener>);

/// # Safety
/// Supply a live network, valid name, comma-separated roster IDs and writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_listener_open(
    n: *const LeyNetNetwork,
    name: *const c_char,
    ids: *const c_char,
    out: *mut *mut LeyNetListener,
) -> Status {
    unsafe {
        output(out, || {
            let net = network(n)?;
            let name = read_c_str(name)?;
            let ids = members(read_c_str(ids)?, net.resource_budget().channels)?;
            let listener = net.listen(name).allow(ids);
            listener.validate()?;
            Ok(Box::into_raw(Box::new(LeyNetListener(
                tokio::sync::Mutex::new(listener),
            ))))
        })
    }
}

/// # Safety
/// One caller per live listener. Output is untouched on failure or timeout.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_listener_accept(
    listener: *const LeyNetListener,
    wait: bool,
    timeout_ms: u32,
    out: *mut *mut LeyNetMessages,
) -> Status {
    unsafe {
        output(out, || {
            let mut listener = listener
                .as_ref()
                .ok_or(Status::InvalidArgument)?
                .0
                .try_lock()
                .map_err(|_| Status::State)?;
            let ch = run(async {
                Ok(
                    tokio::time::timeout(Duration::from_millis(timeout_ms.into()), async {
                        if wait {
                            listener.accept_when_ready().await
                        } else {
                            listener.accept().await
                        }
                    })
                    .await
                    .ok(),
                )
            })?
            .ok_or(Status::Timeout)??;
            Ok(Box::into_raw(Box::new(LeyNetMessages(ch))))
        })
    }
}

/// # Safety
/// Free once after outstanding calls finish. Null is allowed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_listener_free(listener: *mut LeyNetListener) {
    if !listener.is_null() {
        unsafe { drop(Box::from_raw(listener)) };
    }
}

/// # Safety
/// Supply a live channel and a writable string output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_messages_peer(
    ch: *const LeyNetMessages,
    out: *mut *mut c_char,
) -> Status {
    unsafe { output(out, || into_c_string(channel(ch)?.peer().id().text())) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn released_link_refuses_new_traffic() {
        let port = Arc::new(Port::default());
        let attached = AttachedPort(Arc::downgrade(&port));
        let address = SocketAddr::from(([127, 0, 0, 1], 42));
        attached.try_send(address, vec![1]).unwrap();
        assert_eq!(port.outgoing.lock().unwrap().pop_front(), Some(vec![1]));
        drop(port);
        assert!(matches!(
            attached.try_send(address, vec![2]),
            Err(Error::NoRoute)
        ));
        assert!(attached.try_receive().is_none());
    }
}
