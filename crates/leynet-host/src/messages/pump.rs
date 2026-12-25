//! Per-channel background pump driving framing, pacing, retries, and receipts.

use super::*;

pub(super) struct Pump {
    pub(super) observation_id: u64,
    pub(super) kind: ChannelKind,
    pub(super) settings: Settings,
    pub(super) flow: Arc<Flow>,
    pub(super) latest: Arc<AtomicU64>,
    pub(super) epoch: u64,
    pub(super) replacement: Arc<StdMutex<Option<Delivery>>>,
    pub(super) spare_payloads: Arc<StdMutex<Vec<Vec<u8>>>>,
    pub(super) binding: Binding,
    pub(super) peer: Peer,
    pub(super) writes: mpsc::Receiver<Write>,
    pub(super) delivery: mpsc::Sender<Delivery>,
    pub(super) stats: Arc<StdMutex<ChannelStats>>,
    pub(super) ready: Option<oneshot::Sender<Result<()>>>,
    pub(super) pending: VecDeque<Pending>,
    pub(super) paced: VecDeque<(u32, usize)>,
    pub(super) pace: crate::application::Pace,
    pub(super) quit: oneshot::Receiver<()>,
}

impl Pump {
    fn record(&self, cause: &'static str, guidance: &'static str) {
        self.peer
            .network
            .runtime
            .observe(Some(self.observation_id), cause, guidance);
    }
    pub(super) fn event(&self, state: ChannelState) {
        let rt = &self.peer.network.runtime;
        match state {
            ChannelState::Reconnecting => {
                self.record("reconnecting", "Wait for a new authenticated path.")
            }
            ChannelState::Denied => self.record("denied", "Check membership and channel policy."),
            ChannelState::Unavailable => {
                self.record("unavailable", "Check peer reachability and path health.")
            }
            ChannelState::DeliveryUncertain => self.record(
                "delivery_uncertain",
                "Reconcile the operation before retrying.",
            ),
            ChannelState::Ready => self.record("ready", "Channel negotiation completed."),
            _ => {}
        }
        if rt.events.receiver_count() != 0 {
            rt.signal(NetworkEvent::Channel {
                peer: self.peer.id.text(),
                kind: self.kind,
                route: hex::encode(self.binding.route),
                state,
            });
        }
    }
    async fn acquire_peer(
        observation_id: u64,
        peer: &Peer,
        binding: &Binding,
    ) -> Result<(ChannelHandle, Exchange, u64)> {
        loop {
            let epoch = peer.network.runtime.generation();
            if peer.network.runtime.suspended.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
            let status = peer.status()?;
            match status.state {
                PeerState::Incompatible => return Err(Error::Denied),
                PeerState::Online => {
                    if status
                        .negotiated
                        .and_then(|s| s.version(Protocol::Channel))
                        .is_none()
                    {
                        return Err(Error::Denied);
                    }
                    let handle =
                        peer.network
                            .channel(peer.id, binding.scope, Some(binding.route))?;
                    peer.network.runtime.observe(
                        Some(observation_id),
                        if status.relayed {
                            "relay_path"
                        } else {
                            "direct_path"
                        },
                        "Authenticated route selected during channel setup.",
                    );
                    return Ok((handle, Exchange::new(binding.route)?, epoch));
                }
                _ => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    }
    pub(super) async fn run(&mut self) -> Result<()> {
        self.event(ChannelState::Opening);
        let mut changes = self.peer.network.runtime.changes.subscribe();
        let deadline = tokio::time::Instant::now() + OPEN_LIMIT;
        loop {
            // A passive open can outlive multiple policy changes. Keep its
            // initial admission revocable until it has a bound channel.
            if self.ready.is_some()
                && !self.peer.network.runtime.permits(self.peer.id, self.kind)?
            {
                return Err(Error::Denied);
            }
            let window = self.peer.network.resource_budget().channel_window;
            let (mut handle, mut wire, epoch) = tokio::select! {
                _=changes.changed(), if self.ready.is_some()=>continue,
                _=&mut self.quit=>return Ok(()),
                result=Self::acquire_peer(self.observation_id,&self.peer,&self.binding)=>result?,
                _=tokio::time::sleep_until(deadline),if self.ready.is_some()&&!self.settings.passive=>return Err(Error::Unavailable),
            };
            if !self.peer.network.runtime.policy.allow_channel(
                self.peer.id,
                &self.binding.name,
                self.kind,
            ) {
                return Err(Error::Denied);
            }
            let mut driver = Driver::new(
                handle.local_id(),
                handle.peer(),
                handle.path_revision(),
                self.binding.clone(),
                window,
            );
            self.epoch = epoch;
            self.paced.clear();
            let mut scheduled = None;
            let mut passive = self.settings.passive && !self.settings.probe && self.ready.is_some();
            let mut received_seq = 0;
            let mut sent_seq = 0u64;
            let mut ack_buf = Vec::with_capacity(leynet_core::channel::HEADER_LEN + 128);
            let mut seq_buf: Vec<(u32, usize)> = Vec::with_capacity(64);
            let mut msg_buf: Vec<Message> = Vec::with_capacity(16);
            let mut routed_buf = [0u8; crate::channel::routed::MAX_ENCODED_PACKET];
            let mut wire_buf = [0u8; crate::mesh::DATAGRAM];
            let mut timer = tokio::time::interval(Duration::from_millis(50));
            timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                let current = handle.current();
                if epoch != self.peer.network.runtime.generation() || !current? {
                    if !self.pending.is_empty()
                        || self.kind == ChannelKind::Rpc && self.ready.is_none()
                    {
                        return Err(Error::State);
                    }
                    let mut stats = self.stats.lock().map_err(|_| Error::State)?;
                    stats.ready = false;
                    stats.reconnects += 1;
                    stats.state = ChannelState::Reconnecting;
                    self.event(stats.state);

                    break;
                }
                let now = tokio::time::Instant::now().into_std();
                if !driver.ready
                    && !self.settings.passive
                    && self.ready.is_some()
                    && tokio::time::Instant::now() >= deadline
                {
                    return Err(Error::Unavailable);
                }
                if self.pending.front().is_some_and(|p| now >= p.deadline) {
                    return Err(Error::Unavailable);
                }
                if handle.take_moved()
                    && let Some(session) = &mut driver.session
                {
                    session.path_moved(now);
                    timer.reset_immediately();
                }
                // Limit work per wake so one busy channel cannot monopolize the worker.
                let mut more = false;
                let mut deferred_ack = false;
                for i in 0..BURST {
                    match handle.recv_timeout(Duration::ZERO) {
                        Ok(ChannelInbound::Frame {
                            path_revision,
                            body,
                        }) => {
                            more = i + 1 == BURST;
                            passive = false;
                            let body = handle.body(body);
                            let was_established = wire.established();
                            let body = match wire.receive(&body, now)? {
                                Event::Ignore => continue,
                                // Every call went with the channel. Other kinds
                                // wait for the peer to open it again.
                                Event::Unknown => {
                                    if self.kind == ChannelKind::Rpc && self.ready.is_none() {
                                        return Err(Error::State);
                                    }
                                    continue;
                                }
                                Event::Frame(bytes) => bytes,
                                Event::Reply(reply) => {
                                    self.send_wire(&handle, &reply, &mut wire_buf)?;
                                    continue;
                                }
                                Event::Established(reply) => {
                                    if was_established {
                                        deferred_ack = false;
                                        if !self.pending.is_empty()
                                            || self.kind == ChannelKind::Rpc && self.ready.is_none()
                                        {
                                            return Err(Error::State);
                                        }
                                        driver = Driver::new(
                                            handle.local_id(),
                                            handle.peer(),
                                            handle.path_revision(),
                                            self.binding.clone(),
                                            window,
                                        );
                                        self.paced.clear();
                                        scheduled = None;
                                        received_seq = 0;
                                        sent_seq = 0;

                                        let mut stats =
                                            self.stats.lock().map_err(|_| Error::State)?;
                                        stats.state = ChannelState::Reconnecting;
                                        self.event(stats.state);
                                        stats.ready = false;
                                        stats.reconnects += 1;
                                    }
                                    self.send_wire(&handle, &reply, &mut wire_buf)?;
                                    continue;
                                }
                            };
                            if body.starts_with(b"LND1") {
                                if !self.kind.unreliable() {
                                    return Err(Error::Packet);
                                }
                                let d = Datagram::decode(body)?;
                                if !driver.remote_bound
                                    || (self.kind != ChannelKind::Datagram
                                        && d.sequence <= received_seq)
                                    || (d.expires_ms != 0
                                        && d.expires_ms <= self.peer.network.runtime.unix_ms()?)
                                {
                                    self.stats.lock().map_err(|_| Error::State)?.dropped += 1;
                                    continue;
                                }
                                received_seq = d.sequence;
                                self.deliver(
                                    &handle,
                                    Message {
                                        stream_id: 1,
                                        payload: d.payload.to_vec(),
                                    },
                                    d.expires_ms,
                                    None,
                                )?;
                                continue;
                            }
                            let frame = ChannelFrameRef::decode(body)?;
                            if frame.kind == FrameKind::Data
                                && driver.remote_bound
                                && !driver.session.as_ref().is_some_and(|s| {
                                    s.can_receive(&frame, self.delivery.capacity())
                                })
                            {
                                self.stats.lock().map_err(|_| Error::State)?.backpressure += 1;
                                continue;
                            }
                            let active = driver.ready;
                            let kind = frame.kind;
                            let channel_id = frame.channel_id;
                            let ack_seq = frame.ack_seq;
                            let repairs = driver
                                .session
                                .as_ref()
                                .map_or(0, ChannelSession::fast_retransmits);
                            seq_buf.clear();
                            msg_buf.clear();
                            let needs_ack = match driver.input(
                                frame,
                                path_revision,
                                now,
                                &mut seq_buf,
                                &mut msg_buf,
                            ) {
                                Err(Error::Unavailable) if kind == FrameKind::Close => {
                                    // Only echo a validated CLOSE for this channel incarnation.
                                    // A closing pump consumes the response without echoing it.
                                    if let Some(session) = &mut driver.session
                                        && let Ok(reply) = session.close_frame()
                                    {
                                        let _ = self.send_inner(
                                            &handle,
                                            &wire,
                                            &reply,
                                            &mut routed_buf,
                                            &mut wire_buf,
                                        );
                                    }
                                    return Err(Error::Unavailable);
                                }
                                result => result?,
                            };
                            if driver
                                .session
                                .as_ref()
                                .is_some_and(|s| s.fast_retransmits() > repairs)
                            {
                                let repaired = driver
                                    .session
                                    .as_ref()
                                    .map_or(0, |s| s.fast_retransmits() - repairs);
                                self.flow.feedback(None);
                                let mut stats = self.stats.lock().map_err(|_| Error::State)?;
                                stats.fast_retransmitted_frames += repaired;
                                stats.retransmitted_frames += repaired;
                                self.record("sack_repair","A gap was repaired before timeout. Check reordering if frequent.");
                            }
                            if self.kind.unreliable() && !msg_buf.is_empty() {
                                return Err(Error::Packet);
                            }
                            // Within one bounded drain the newest cumulative/SACK
                            // supersedes earlier ACKs. Never defer the binding or
                            // a message-completion ACK past a local delivery.
                            if active && kind == FrameKind::Data && needs_ack && seq_buf.is_empty()
                            {
                                if msg_buf.is_empty() {
                                    deferred_ack = true;
                                    continue;
                                }
                                deferred_ack = false;
                            }
                            self.emit(
                                &handle,
                                &wire,
                                &mut driver,
                                needs_ack,
                                None,
                                &mut seq_buf,
                                &mut msg_buf,
                                &mut ack_buf,
                                &mut routed_buf,
                                &mut wire_buf,
                                now,
                            )?;
                            if kind == FrameKind::Ack
                                && driver
                                    .session
                                    .as_ref()
                                    .is_some_and(|s| s.channel_id() == channel_id)
                            {
                                while self.pending.front().is_some_and(|p| p.last <= ack_seq) {
                                    let p = self.pending.pop_front().ok_or(Error::State)?;
                                    self.flow.feedback(Some((
                                        p.len,
                                        driver
                                            .session
                                            .as_ref()
                                            .and_then(ChannelSession::smoothed_rtt),
                                    )));
                                    self.completed(p.len, p.done)?;
                                }
                            }
                        }
                        Ok(ChannelInbound::PathReset { .. }) => break,
                        Err(RecvTimeoutError::Timeout) => break,
                        Err(RecvTimeoutError::Disconnected)
                            if epoch != self.peer.network.runtime.generation() =>
                        {
                            break;
                        }
                        Err(RecvTimeoutError::Disconnected) => return Err(Error::State),
                    }
                }
                if deferred_ack && let Some(session) = &driver.session {
                    session.build_ack_frame_into(&mut ack_buf)?;
                    self.send_inner(&handle, &wire, &ack_buf, &mut routed_buf, &mut wire_buf)?;
                }
                {
                    let mut s = self.stats.lock().map_err(|_| Error::State)?;
                    if driver.ready && !s.ready {
                        self.event(ChannelState::Ready);
                    }
                    s.ready = driver.ready;
                    if s.ready {
                        s.state = ChannelState::Ready;
                    }
                    s.path_revision = driver.revision;
                    (
                        s.peer_window_bytes,
                        s.delivered_bytes_per_second,
                        s.pacing_bytes_per_second,
                    ) = self.flow.metrics()?;
                    s.pacing_queue = self.paced.len();
                    if let Some(session) = &driver.session {
                        s.smoothed_rtt_us =
                            session.smoothed_rtt().map(|rtt| rtt.as_micros() as u64);
                        s.retransmit_ms = session.retransmit_timeout().as_millis() as u64;
                        s.congestion_window = session.congestion_window().unwrap_or_default();
                        s.inflight_frames = session.inflight_count();
                        s.queued_frames = session.queued_count();
                        if let Some(rate) = session.pacing_rate() {
                            s.pacing_bytes_per_second = s.pacing_bytes_per_second.min(rate as u32);
                        }
                    }
                }
                if driver.ready && self.ready.is_some() {
                    if !self.peer.network.runtime.permits(self.peer.id, self.kind)?
                        || !self.peer.network.runtime.policy.allow_channel(
                            self.peer.id,
                            &self.binding.name,
                            self.kind,
                        )
                    {
                        return Err(Error::Denied);
                    }
                    if let Some(ready) = self.ready.take() {
                        let _ = ready.send(Ok(()));
                    }
                }
                if more {
                    handle.signal.notify_one();
                    tokio::task::yield_now().await;
                }
                if scheduled.is_none()
                    && let Some(&(_, frame_len)) = self.paced.front()
                {
                    scheduled = Some(self.schedule(&driver, frame_len)?);
                }
                let at = scheduled.unwrap_or_else(tokio::time::Instant::now);
                tokio::select! {
                    biased;
                    _ = &mut self.quit => {
                        if let Some(session) = &mut driver.session
                            && let Ok(frame) = session.close_frame()
                        {
                            let sent = self.send_inner(
                                &handle,
                                &wire,
                                &frame,
                                &mut routed_buf,
                                &mut wire_buf,
                            );
                            // A local socket flush alone cannot prevent a disconnect
                            // overtaking the final ACK in the peer's worker queue.
                            if sent.is_ok() && driver.ready && self.peer.network.last_handle() {
                                let _ = tokio::time::timeout(
                                    Duration::from_secs(2),
                                    Self::await_close(&mut handle, &mut wire, session.channel_id())
                                ).await;
                            }
                        }
                        let drain = handle.drain_relay();
                        drop(handle);
                        if let Some(drain) = drain {
                            let _ = tokio::time::timeout(Duration::from_secs(2), drain).await;
                        }
                        return Ok(());
                    }
                    _=changes.changed(), if self.ready.is_some() => {
                        if !self.peer.network.runtime.permits(self.peer.id, self.kind)? {
                            return Err(Error::Denied);
                        }
                    }
                    _=timer.tick()=>{
                        if passive{continue}
                        let tick_now = tokio::time::Instant::now().into_std();
                        if let Some(hello)=wire.poll_binding(tick_now,driver.ready){self.send_wire(&handle,&hello,&mut wire_buf)?;}
                        if !wire.established(){continue}
                        if !self.paced.is_empty(){continue}
                        if self.pending.is_empty() && let Ok(mut pool) = self.spare_payloads.lock() {
                            pool.clear();
                            pool.shrink_to_fit();
                        }
                        let before=driver.retries;
                        let mut open_frame = None;
                        seq_buf.clear();
                        msg_buf.clear();
                        driver.tick(tick_now, &mut open_frame, &mut seq_buf)?;
                        if driver.retries>before && driver.ready{self.flow.feedback(None);self.record("retransmit_timeout","Inspect loss and delay on the current path.");}
                        self.stats.lock().map_err(|_|Error::State)?.retransmitted_frames+=driver.retries-before;
                        self.emit(&handle,&wire,&mut driver,false,open_frame,&mut seq_buf,&mut msg_buf,&mut ack_buf,&mut routed_buf,&mut wire_buf,tick_now)?;
                    }
                    _=async{if at>tokio::time::Instant::now(){tokio::time::sleep_until(at).await}},if scheduled.is_some()=>{
                        // Amortize pump bookkeeping over a bounded burst. Each frame
                        // still reserves its own pace slot and checks the live path.
                        for _ in 0..BURST {
                            let (seq, _) = self.paced.pop_front().ok_or(Error::State)?;
                            scheduled=None;
                            let send_now = tokio::time::Instant::now().into_std();
                            if let Some(frame) = driver.session.as_mut().ok_or(Error::State)?.take_for_transmit(seq, send_now) {
                                self.send_inner(&handle, &wire, frame, &mut routed_buf, &mut wire_buf)?;
                            }
                            let Some(&(_, next_len)) = self.paced.front() else {break};
                            let due=self.schedule(&driver,next_len)?;
                            scheduled=Some(due);
                            if due>tokio::time::Instant::now(){break}
                        }
                        if scheduled.is_some(){tokio::task::yield_now().await;}
                    }
                    write=self.writes.recv(), if driver.ready && self.pending.len()<self.writes.max_capacity()=>{
                        let Some(write)=write else{return Ok(())};
                        self.write(&handle,&wire,&mut driver,&mut sent_seq,&mut seq_buf,&mut msg_buf,&mut ack_buf,&mut routed_buf,&mut wire_buf,write)?;
                    }
                    _=handle.signal.notified()=>{}
                }
            }
        }
    }

    // During final teardown process no further data and never infer a
    // delivery receipt from CLOSE. A missing response is bounded by the caller.
    async fn await_close(handle: &mut ChannelHandle, wire: &mut Exchange, id: u32) {
        loop {
            for _ in 0..16 {
                match handle.recv_timeout(Duration::ZERO) {
                    Ok(ChannelInbound::Frame {
                        body,
                        path_revision,
                    }) if path_revision == handle.path_revision() => {
                        let now = tokio::time::Instant::now().into_std();
                        if let Ok(Event::Frame(bytes)) = wire.receive(&body, now)
                            && let Ok(frame) = ChannelFrameRef::decode(bytes)
                            && frame.channel_id == id
                            && frame.kind == FrameKind::Close
                        {
                            return;
                        }
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        handle.signal.notified().await;
                        break;
                    }
                    _ => return,
                }
            }
            tokio::task::yield_now().await;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn write(
        &mut self,
        handle: &ChannelHandle,
        wire: &Exchange,
        driver: &mut Driver,
        sent_seq: &mut u64,
        seq_buf: &mut Vec<(u32, usize)>,
        msg_buf: &mut Vec<Message>,
        ack_buf: &mut Vec<u8>,
        routed_buf: &mut [u8; crate::channel::routed::MAX_ENCODED_PACKET],
        wire_buf: &mut [u8; crate::mesh::DATAGRAM],
        write: Write,
    ) -> Result<()> {
        if write.withdraw && write.done.is_closed() {
            return Ok(());
        }
        if self.kind == ChannelKind::Latest && self.latest.load(Ordering::Acquire) != write.ticket {
            let _ = write.done.send(Err(Error::Superseded));
            return Ok(());
        }
        if write.expires != 0 && write.expires <= self.peer.network.runtime.unix_ms()? {
            let _ = write.done.send(Err(Error::Expired));
            return Ok(());
        }
        if let Some(state) = &write.state
            && state
                .compare_exchange(WAITING, SUBMITTED, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            self.recycle_payload(write.message.payload);
            return Ok(());
        }
        let len = write.message.payload.len() as u64;
        if self.kind.unreliable() {
            *sent_seq = sent_seq.checked_add(1).ok_or(Error::State)?;
            let mut dgram_buf = [0u8; 20 + crate::channel::MAX_FRAME_PAYLOAD];
            let dgram_len = Datagram {
                sequence: *sent_seq,
                expires_ms: write.expires,
                payload: &write.message.payload,
            }
            .encode_to_slice(&mut dgram_buf)?;
            self.recycle_payload(write.message.payload);
            let routed_len = wire.encode_frame_into(&dgram_buf[..dgram_len], routed_buf)?;
            match handle.send_prioritized_into(&routed_buf[..routed_len], None, wire_buf) {
                Ok(()) => self.completed(len, write.done)?,
                Err(e) => {
                    self.stats.lock().map_err(|_| Error::State)?.dropped += 1;
                    let _ = write.done.send(Err(e));
                }
            }
        } else {
            let now = tokio::time::Instant::now().into_std();
            seq_buf.clear();
            msg_buf.clear();
            driver.send(&write.message, now, seq_buf)?;
            self.recycle_payload(write.message.payload);
            let last = driver.session.as_ref().ok_or(Error::State)?.last_sequence();
            self.pending.push_back(Pending {
                last,
                len,
                deadline: now + OPEN_LIMIT,
                done: write.done,
                _permit: write.permit,
            });
            self.emit(
                handle, wire, driver, false, None, seq_buf, msg_buf, ack_buf, routed_buf, wire_buf,
                now,
            )?;
        }

        Ok(())
    }

    fn recycle_payload(&self, mut payload: Vec<u8>) {
        if payload.capacity() > 0
            && payload.capacity() <= MAX_MESSAGE * 2
            && let Ok(mut pool) = self.spare_payloads.lock()
            && pool.len() < 2
        {
            payload.clear();
            pool.push(payload);
        }
    }

    fn completed(&self, len: u64, done: oneshot::Sender<Result<()>>) -> Result<()> {
        let mut stats = self.stats.lock().map_err(|_| Error::State)?;
        stats.sent += 1;
        stats.bytes_sent += len;
        let _ = done.send(Ok(()));
        Ok(())
    }
    fn deliver(
        &self,
        handle: &ChannelHandle,
        message: Message,
        expires: u64,
        permit: Option<mpsc::Permit<'_, Delivery>>,
    ) -> Result<()> {
        let mut stats = self.stats.lock().map_err(|_| Error::State)?;
        let len = message.payload.len() as u64;
        let item = Delivery {
            epoch: self.epoch,
            expires,
            revision: handle.path_revision(),
            generation: stats.reconnects,
            message,
        };
        if let Some(slot) = permit {
            slot.send(item);
            stats.unread_messages += 1;
        } else if self.kind == ChannelKind::Latest && stats.unread_messages > 0 {
            *self.replacement.lock().map_err(|_| Error::State)? = Some(item);
            stats.dropped += 1;
        } else if self.delivery.try_send(item).is_ok() {
            stats.unread_messages += 1;
        } else if self.kind.unreliable() {
            stats.dropped += 1;
            return Ok(());
        } else {
            return Err(Error::Capacity);
        }
        stats.bytes_received += len;
        stats.received += 1;
        Ok(())
    }
    // The peer's rate limit and this channel's congestion window both apply.
    fn schedule(&mut self, driver: &Driver, bytes: usize) -> Result<tokio::time::Instant> {
        let at = self.flow.schedule(bytes)?;
        let rate = driver
            .session
            .as_ref()
            .and_then(ChannelSession::pacing_rate);
        Ok(rate.map_or(at, |rate| {
            at.max(self.pace.reserve(tokio::time::Instant::now(), bytes, rate))
        }))
    }
    #[allow(clippy::too_many_arguments)]
    fn emit(
        &mut self,
        handle: &ChannelHandle,
        wire: &Exchange,
        driver: &mut Driver,
        needs_ack: bool,
        open_frame: Option<Vec<u8>>,
        seq_buf: &mut Vec<(u32, usize)>,
        msg_buf: &mut Vec<Message>,
        ack_buf: &mut Vec<u8>,
        routed_buf: &mut [u8; crate::channel::routed::MAX_ENCODED_PACKET],
        wire_buf: &mut [u8; crate::mesh::DATAGRAM],
        now: Instant,
    ) -> Result<()> {
        // Reserve capacity before acknowledging. Enqueue the completion
        // ACK before waking a reader that might immediately shut down.
        let reserved = if msg_buf.is_empty() {
            None
        } else {
            Some(
                self.delivery
                    .try_reserve_many(msg_buf.len())
                    .map_err(|_| Error::Capacity)?,
            )
        };
        if let Some(open) = open_frame {
            self.send_inner(handle, wire, &open, routed_buf, wire_buf)?;
        }
        if needs_ack && let Some(session) = &driver.session {
            session.build_ack_frame_into(ack_buf)?;
            self.send_inner(handle, wire, ack_buf, routed_buf, wire_buf)?;
        }
        for (seq, len) in seq_buf.drain(..) {
            if self.ready.is_none() {
                self.paced.push_back((seq, len));
            } else if let Some(session) = &mut driver.session
                && let Some(frame) = session.take_for_transmit(seq, now)
            {
                self.send_inner(handle, wire, frame, routed_buf, wire_buf)?;
            }
        }
        if let Some(permits) = reserved {
            for (slot, msg) in permits.zip(msg_buf.drain(..)) {
                self.deliver(handle, msg, 0, Some(slot))?;
            }
        }
        Ok(())
    }

    fn send_inner(
        &self,
        handle: &ChannelHandle,
        wire: &Exchange,
        frame: &[u8],
        routed_buf: &mut [u8; crate::channel::routed::MAX_ENCODED_PACKET],
        wire_buf: &mut [u8; crate::mesh::DATAGRAM],
    ) -> Result<()> {
        let priority =
            (frame.get(5) == Some(&(FrameKind::Data as u8))).then_some(self.settings.priority);
        let n = wire.encode_frame_into(frame, routed_buf)?;
        self.send_class(handle, &routed_buf[..n], priority, wire_buf)
    }
    fn send_wire(
        &self,
        handle: &ChannelHandle,
        bytes: &[u8],
        wire_buf: &mut [u8; crate::mesh::DATAGRAM],
    ) -> Result<()> {
        self.send_class(handle, bytes, None, wire_buf)
    }
    fn send_class(
        &self,
        handle: &ChannelHandle,
        bytes: &[u8],
        priority: Option<crate::Priority>,
        wire_buf: &mut [u8; crate::mesh::DATAGRAM],
    ) -> Result<()> {
        match handle.send_prioritized_into(bytes, priority, wire_buf) {
            Ok(()) => {}
            // A full datagram queue is loss. LNC1 still owns the unacknowledged frame.
            Err(Error::Capacity | Error::Unavailable | Error::NoRoute) => {
                self.stats.lock().map_err(|_| Error::State)?.backpressure += 1;
            }
            Err(e) => return Err(e),
        }
        Ok(())
    }
}
