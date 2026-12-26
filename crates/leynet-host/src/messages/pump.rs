//! Per-channel background pump driving framing, pacing, retries, and receipts.

use super::*;

pub(super) struct Pump {
    pub(super) observation_id: u64,
    pub(super) kind: ChannelKind,
    pub(super) settings: Settings,
    pub(super) flow: Arc<Flow>,
    pub(super) open: Arc<AtomicBool>,
    pub(super) latest: Arc<AtomicU64>,
    pub(super) epoch: u64,
    pub(super) replacement: Arc<StdMutex<Option<Delivery>>>,
    pub(super) spare_payloads: Arc<StdMutex<Vec<Vec<u8>>>>,
    pub(super) binding: Binding,
    pub(super) peer: Peer,
    /// Messages that wait for the next path. They go before all in `writes`.
    pub(super) held: VecDeque<Write>,
    pub(super) writes: mpsc::Receiver<Write>,
    pub(super) delivery: mpsc::Sender<Delivery>,
    pub(super) stats: Arc<StdMutex<ChannelStats>>,
    pub(super) ready: Option<oneshot::Sender<Result<()>>>,
    pub(super) pending: VecDeque<Pending>,
    pub(super) paced: VecDeque<(u32, usize)>,
    pub(super) pace: crate::application::Pace,
    pub(super) quit: oneshot::Receiver<()>,
}

/// Room for one packet, in its envelope and sealed for the wire.
struct Buffers {
    packet: [u8; crate::channel::routed::MAX_ENCODED_PACKET],
    wire: [u8; crate::mesh::DATAGRAM],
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
                route: hex::encode(self.binding.route()),
                state,
            });
        }
    }
    async fn acquire_peer(
        observation_id: u64,
        peer: &Peer,
        binding: &Binding,
    ) -> Result<(ChannelHandle, u64)> {
        let rt = &peer.network.runtime;
        let mut taken: Option<tokio::time::Instant> = None;
        loop {
            let epoch = rt.generation();
            if !rt.suspended.load(Ordering::Acquire) {
                match Self::find_peer(observation_id, peer, binding) {
                    Ok(Some(handle)) => return Ok((handle, epoch)),
                    Ok(None) => {}
                    // The network can have stopped or started anew in between.
                    Err(_) if epoch != rt.generation() => {}
                    Err(Error::State) => {
                        let now = tokio::time::Instant::now();
                        if now >= *taken.get_or_insert(now) + ENDING {
                            return Err(Error::State);
                        }
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    fn find_peer(
        observation_id: u64,
        peer: &Peer,
        binding: &Binding,
    ) -> Result<Option<ChannelHandle>> {
        let status = match peer.status() {
            Err(Error::NoRoute) if peer.network.roster_unknown()? => return Ok(None),
            status => status?,
        };
        match status.state {
            PeerState::Incompatible => return Err(Error::Denied),
            PeerState::Online => {}
            _ => return Ok(None),
        }
        let agreed = status.negotiated.and_then(|s| s.version(Protocol::Channel));
        // Opening the route also grants its scope, so this has to come first.
        if agreed.is_none() || !status.access.service() {
            return Err(Error::Denied);
        }
        let handle = peer
            .network
            .channel(peer.id, binding.scope(), Some(binding.route()))?;
        peer.network.runtime.observe(
            Some(observation_id),
            if status.relayed {
                "relay_path"
            } else {
                "direct_path"
            },
            "Authenticated route selected during channel setup.",
        );
        Ok(Some(handle))
    }
    /// Whether a message without acknowledgement may have arrived.
    pub(super) fn uncertain(&self) -> bool {
        self.pending.iter().any(|p| p.first.is_none())
    }
    /// No call survives a change of the path or of the peer's end.
    fn has_calls(&self) -> bool {
        self.kind == ChannelKind::Rpc && self.ready.is_none()
    }
    /// Get ready for another path, or for a peer that opened its end anew. Returns
    /// whether the channel can go on. What has not left yet goes out again then.
    fn start_over(&mut self) -> bool {
        self.open.store(false, Ordering::Release);
        if self.uncertain() || self.has_calls() {
            return false;
        }
        self.paced.clear();
        while let Some(pending) = self.pending.pop_back() {
            self.hold(pending.write);
        }
        true
    }
    /// Put back a message that nothing has left of.
    fn hold(&mut self, mut write: Write) {
        write.permit.park();
        if let Some(state) = &write.state {
            // Fails if its time has run out. Then nobody sends it any more.
            let _ = state.compare_exchange(SUBMITTED, WAITING, Ordering::AcqRel, Ordering::Acquire);
        }
        self.held.push_front(write);
    }
    /// The next message for a channel that is `open`, or else one to hold.
    async fn next_write(
        open: bool,
        held: &mut VecDeque<Write>,
        writes: &mut mpsc::Receiver<Write>,
    ) -> Option<Write> {
        if open && let Some(write) = held.pop_front() {
            return Some(write);
        }
        writes.recv().await
    }
    /// Whether there is room for one more message.
    fn takes_writes(&self, open: bool) -> bool {
        let most = self.writes.max_capacity();
        match open {
            true => self.pending.len() < most,
            // Those that were under way, and as many from the queue.
            false => self.held.len() < 2 * most,
        }
    }
    pub(super) fn into_writes(self) -> mpsc::Receiver<Write> {
        self.writes
    }
    /// Whether the path or the network of this channel is another one now.
    fn path_ended(&self, handle: &ChannelHandle) -> Result<bool> {
        // In this order. A network that restarts says so before its paths end.
        let current = handle.current();
        Ok(self.epoch != self.peer.network.runtime.generation() || !current?)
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
            let (mut handle, epoch) = tokio::select! {
                _=changes.changed(), if self.ready.is_some()=>continue,
                _=&mut self.quit=>return Ok(()),
                result=Self::acquire_peer(self.observation_id,&self.peer,&self.binding)=>result?,
                _=tokio::time::sleep_until(deadline),if self.ready.is_some()&&!self.settings.passive=>return Err(Error::Unavailable),
            };
            if !self.peer.network.runtime.policy.allow_channel(
                self.peer.id,
                self.binding.name(),
                self.kind,
            ) {
                return Err(Error::Denied);
            }
            let mut channel = Channel::new(
                handle.local_id(),
                handle.peer(),
                handle.path_revision(),
                self.binding.clone(),
                window,
                self.settings.passive && !self.settings.probe && self.ready.is_some(),
            )?;
            self.epoch = epoch;
            self.paced.clear();
            let mut scheduled = None;
            let mut out = Output {
                frames: Vec::with_capacity(64),
                messages: Vec::with_capacity(16),
            };
            let mut buffers = Buffers {
                packet: [0; crate::channel::routed::MAX_ENCODED_PACKET],
                wire: [0; crate::mesh::DATAGRAM],
            };
            let mut timer = tokio::time::interval(Duration::from_millis(50));
            timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            'path: loop {
                if self.path_ended(&handle)? {
                    if self.last_words(&mut handle, &mut channel, &mut out)? {
                        return Err(Error::Unavailable);
                    }
                    if !self.start_over() {
                        return Err(Error::State);
                    }
                    let mut stats = self.stats.lock().map_err(|_| Error::State)?;
                    stats.ready = false;
                    stats.waiting_writes = self.held.len();
                    stats.reconnects += 1;
                    stats.state = ChannelState::Reconnecting;
                    self.event(stats.state);

                    break;
                }
                let now = tokio::time::Instant::now().into_std();
                if !channel.ready()
                    && !self.settings.passive
                    && self.ready.is_some()
                    && tokio::time::Instant::now() >= deadline
                {
                    return Err(Error::Unavailable);
                }
                if channel.overdue(now) {
                    return Err(Error::Unavailable);
                }
                if handle.take_moved() && channel.session().is_some() {
                    channel.path_moved(now);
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
                            let body = handle.body(body);
                            let active = channel.ready();
                            let repairs = channel
                                .session()
                                .map_or(0, ChannelSession::fast_retransmits);
                            let step = channel.receive(
                                &body,
                                path_revision,
                                now,
                                || self.peer.network.runtime.unix_ms(),
                                self.delivery.capacity(),
                                &mut out,
                            )?;
                            let (kind, acknowledge, delivered) = match step {
                                Step::Ignored => continue,
                                // Every call went with the channel. Other kinds
                                // wait for the peer to open it again.
                                Step::Unknown => {
                                    if self.has_calls() {
                                        return Err(Error::State);
                                    }
                                    continue;
                                }
                                Step::Reply(reply) => {
                                    self.send(&handle, &reply, None, &mut buffers.wire)?;
                                    continue;
                                }
                                Step::Paired(reply) => {
                                    self.send(&handle, &reply, None, &mut buffers.wire)?;
                                    // The opening is next, and must not wait for
                                    // the timer.
                                    timer.reset_immediately();
                                    continue;
                                }
                                Step::Restarted { reply, .. } => {
                                    deferred_ack = false;
                                    if !self.start_over() {
                                        return Err(Error::State);
                                    }
                                    scheduled = None;
                                    {
                                        let mut stats =
                                            self.stats.lock().map_err(|_| Error::State)?;
                                        stats.state = ChannelState::Reconnecting;
                                        self.event(stats.state);
                                        stats.ready = false;
                                        stats.reconnects += 1;
                                    }
                                    self.send(&handle, &reply, None, &mut buffers.wire)?;
                                    continue;
                                }
                                Step::Full => {
                                    self.stats.lock().map_err(|_| Error::State)?.backpressure += 1;
                                    continue;
                                }
                                Step::Dropped => {
                                    self.stats.lock().map_err(|_| Error::State)?.dropped += 1;
                                    continue;
                                }
                                Step::Update(update) => {
                                    let message = Message {
                                        stream_id: 1,
                                        payload: update.payload.to_vec(),
                                    };
                                    self.deliver(&handle, message, update.expires_ms, None)?;
                                    continue;
                                }
                                // A closing pump consumes the response without echoing it.
                                Step::Closed(reply) => {
                                    if let Some(reply) = reply {
                                        let _ = self.send(&handle, &reply, None, &mut buffers.wire);
                                    }
                                    return Err(Error::Unavailable);
                                }
                                Step::Frame {
                                    kind,
                                    acknowledge,
                                    delivered,
                                } => (kind, acknowledge, delivered),
                            };
                            let repaired = channel
                                .session()
                                .map_or(0, ChannelSession::fast_retransmits)
                                .saturating_sub(repairs);
                            if repaired > 0 {
                                self.flow.feedback(None);
                                let mut stats = self.stats.lock().map_err(|_| Error::State)?;
                                stats.fast_retransmitted_frames += repaired;
                                stats.retransmitted_frames += repaired;
                                self.record("sack_repair","A gap was repaired before timeout. Check reordering if frequent.");
                            }
                            // Within one bounded drain the newest cumulative/SACK
                            // supersedes earlier ACKs. Never defer the binding or
                            // a message-completion ACK past a local delivery.
                            if active
                                && kind == FrameKind::Data
                                && acknowledge
                                && out.frames.is_empty()
                            {
                                if out.messages.is_empty() {
                                    deferred_ack = true;
                                    continue;
                                }
                                deferred_ack = false;
                            }
                            self.emit(
                                &handle,
                                &mut channel,
                                acknowledge,
                                &mut out,
                                &mut buffers,
                                now,
                            )?;
                            self.confirm(&channel, delivered)?;
                        }
                        Ok(ChannelInbound::PathReset { .. }) => break,
                        Err(RecvTimeoutError::Timeout) => break,
                        // The path or the network changed after the check above,
                        // which decides whether this channel can go on.
                        Err(RecvTimeoutError::Disconnected) => continue 'path,
                    }
                }
                if deferred_ack {
                    self.acknowledge(&handle, &mut channel, &mut buffers)?;
                }
                {
                    let mut s = self.stats.lock().map_err(|_| Error::State)?;
                    if channel.ready() && !s.ready {
                        self.event(ChannelState::Ready);
                    }
                    s.ready = channel.ready();
                    self.open.store(s.ready, Ordering::Release);
                    s.waiting_writes = self.held.len();
                    if s.ready {
                        s.state = ChannelState::Ready;
                    }
                    s.path_revision = channel.revision();
                    (
                        s.peer_window_bytes,
                        s.delivered_bytes_per_second,
                        s.pacing_bytes_per_second,
                    ) = self.flow.metrics()?;
                    s.pacing_queue = self.paced.len();
                    if let Some(session) = channel.session() {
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
                if channel.ready() && self.ready.is_some() {
                    if !self.peer.network.runtime.permits(self.peer.id, self.kind)?
                        || !self.peer.network.runtime.policy.allow_channel(
                            self.peer.id,
                            self.binding.name(),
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
                    scheduled = Some(self.schedule(&channel, frame_len)?);
                }
                let at = scheduled.unwrap_or_else(tokio::time::Instant::now);
                tokio::select! {
                    biased;
                    _ = &mut self.quit => {
                        if let Ok(length) = channel.close_into(&mut buffers.packet) {
                            let goodbye = &buffers.packet[..length];
                            let sent = self.send(&handle, goodbye, None, &mut buffers.wire);
                            // A local socket flush alone cannot prevent a disconnect
                            // overtaking the final ACK in the peer's worker queue.
                            if sent.is_ok() && channel.ready() && self.peer.network.last_handle() {
                                let _ = tokio::time::timeout(
                                    Duration::from_secs(2),
                                    Self::await_close(&mut handle, &mut channel)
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
                        let tick_now = tokio::time::Instant::now().into_std();
                        if let Some(hello)=channel.probe(tick_now){self.send(&handle,&hello,None,&mut buffers.wire)?;}
                        if !channel.paired(){continue}
                        if !self.paced.is_empty(){continue}
                        if self.pending.is_empty() && let Ok(mut pool) = self.spare_payloads.lock() {
                            pool.clear();
                            pool.shrink_to_fit();
                        }
                        let before=channel.retries();
                        let open=channel.tick(tick_now,&mut out)?;
                        let repeated=channel.retries()-before;
                        if repeated>0 && channel.ready(){self.flow.feedback(None);self.record("retransmit_timeout","Inspect loss and delay on the current path.");}
                        self.stats.lock().map_err(|_|Error::State)?.retransmitted_frames+=repeated;
                        if let Some(open)=open{self.send(&handle,&open,None,&mut buffers.wire)?;}
                        self.emit(&handle,&mut channel,false,&mut out,&mut buffers,tick_now)?;
                    }
                    _=async{if at>tokio::time::Instant::now(){tokio::time::sleep_until(at).await}},if scheduled.is_some()=>{
                        // Amortize pump bookkeeping over a bounded burst. Each frame
                        // still reserves its own pace slot and checks the live path.
                        for _ in 0..BURST {
                            let (seq, _) = self.paced.pop_front().ok_or(Error::State)?;
                            scheduled=None;
                            let send_now = tokio::time::Instant::now().into_std();
                            self.transmit(&handle, &mut channel, seq, &mut buffers, send_now)?;
                            let Some(&(_, next_len)) = self.paced.front() else {break};
                            let due=self.schedule(&channel,next_len)?;
                            scheduled=Some(due);
                            if due>tokio::time::Instant::now(){break}
                        }
                        if scheduled.is_some(){tokio::task::yield_now().await;}
                    }
                    write=Self::next_write(channel.ready(),&mut self.held,&mut self.writes), if self.takes_writes(channel.ready())=>{
                        let Some(mut write)=write else{return Ok(())};
                        if channel.ready(){
                            // The path can have ended since the check above. Then
                            // this takes the next one instead of getting lost.
                            self.held.push_front(write);
                            if !self.path_ended(&handle)? && let Some(write)=self.held.pop_front(){
                                self.write(&handle,&mut channel,&mut out,&mut buffers,write)?;
                            }
                        }else{
                            // Other channels can use the window until the peer is back.
                            write.permit.park();
                            self.held.push_back(write);
                        }
                    }
                    _=handle.signal.notified()=>{}
                }
            }
        }
    }

    /// Take what arrived before the path changed. Receipts in it still count, and
    /// so does a goodbye. A peer that leaves sends that right before the path ends.
    /// Returns whether there was one.
    fn last_words(
        &mut self,
        handle: &mut ChannelHandle,
        channel: &mut Channel,
        out: &mut Output,
    ) -> Result<bool> {
        let now = tokio::time::Instant::now().into_std();
        while let Some(ChannelInbound::Frame {
            path_revision,
            body,
        }) = handle.arrived_before()
        {
            if path_revision != channel.revision() {
                break;
            }
            let body = handle.body(body);
            let unix_ms = || self.peer.network.runtime.unix_ms();
            // No room for messages, because no receipt for them would arrive.
            match channel.receive(&body, path_revision, now, unix_ms, 0, out)? {
                Step::Closed(_) => return Ok(true),
                Step::Frame { delivered, .. } => self.confirm(channel, delivered)?,
                _ => {}
            }
        }
        Ok(false)
    }

    /// The oldest messages under way have arrived.
    fn confirm(&mut self, channel: &Channel, delivered: usize) -> Result<()> {
        for _ in 0..delivered {
            let p = self.pending.pop_front().ok_or(Error::State)?;
            let rtt = channel.session().and_then(ChannelSession::smoothed_rtt);
            self.flow.feedback(Some((p.len, rtt)));
            self.completed(p.len, p.write.done)?;
        }
        Ok(())
    }

    // During final teardown process no further data and never infer a
    // delivery receipt from CLOSE. A missing response is bounded by the caller.
    async fn await_close(handle: &mut ChannelHandle, channel: &mut Channel) {
        loop {
            for _ in 0..16 {
                match handle.recv_timeout(Duration::ZERO) {
                    Ok(ChannelInbound::Frame {
                        body,
                        path_revision,
                    }) if path_revision == handle.path_revision() => {
                        if channel.closes(&body, tokio::time::Instant::now().into_std()) {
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

    fn write(
        &mut self,
        handle: &ChannelHandle,
        channel: &mut Channel,
        out: &mut Output,
        buffers: &mut Buffers,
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
            let payload = &write.message.payload;
            let length = channel.update_into(payload, write.expires, &mut buffers.packet)?;
            let packet = &buffers.packet[..length];
            match handle.send_prioritized_into(packet, None, &mut buffers.wire) {
                Err(Error::State) if self.path_ended(handle)? => self.hold(write),
                result => {
                    self.recycle_payload(write.message.payload);
                    if let Err(e) = result {
                        self.stats.lock().map_err(|_| Error::State)?.dropped += 1;
                        let _ = write.done.send(Err(e));
                    } else {
                        self.completed(len, write.done)?;
                    }
                }
            }
        } else {
            let now = tokio::time::Instant::now().into_std();
            let last = channel.session().map_or(0, ChannelSession::last_sequence);
            let Message { stream_id, payload } = &write.message;
            channel.send(*stream_id, payload, now, out)?;
            self.pending.push_back(Pending {
                len,
                first: Some(last.saturating_add(1)),
                write,
            });
            self.emit(handle, channel, false, out, buffers, now)?;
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

    /// A frame has left this device. From its first one on, a message may arrive.
    fn departed(&mut self, sequence: u32) {
        let first = Some(sequence);
        if let Some(pending) = self.pending.iter_mut().find(|p| p.first == first) {
            pending.first = None;
            let payload = std::mem::take(&mut pending.write.message.payload);
            self.recycle_payload(payload);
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
    fn schedule(&mut self, channel: &Channel, bytes: usize) -> Result<tokio::time::Instant> {
        let at = self.flow.schedule(bytes)?;
        let rate = channel.session().and_then(ChannelSession::pacing_rate);
        Ok(rate.map_or(at, |rate| {
            at.max(self.pace.reserve(tokio::time::Instant::now(), bytes, rate))
        }))
    }
    fn emit(
        &mut self,
        handle: &ChannelHandle,
        channel: &mut Channel,
        acknowledge: bool,
        out: &mut Output,
        buffers: &mut Buffers,
        now: Instant,
    ) -> Result<()> {
        {
            // Reserve capacity before acknowledging. Enqueue the completion
            // ACK before waking a reader that might immediately shut down.
            let reserved = if out.messages.is_empty() {
                None
            } else {
                Some(
                    self.delivery
                        .try_reserve_many(out.messages.len())
                        .map_err(|_| Error::Capacity)?,
                )
            };
            if acknowledge {
                self.acknowledge(handle, channel, buffers)?;
            }
            if let Some(permits) = reserved {
                for (slot, msg) in permits.zip(out.messages.drain(..)) {
                    self.deliver(handle, msg, 0, Some(slot))?;
                }
            }
        }
        for (seq, len) in out.frames.drain(..) {
            if self.ready.is_none() {
                self.paced.push_back((seq, len));
            } else {
                self.transmit(handle, channel, seq, buffers, now)?;
            }
        }
        Ok(())
    }

    fn acknowledge(
        &self,
        handle: &ChannelHandle,
        channel: &mut Channel,
        buffers: &mut Buffers,
    ) -> Result<()> {
        let length = channel.acknowledge_into(&mut buffers.packet)?;
        self.send(handle, &buffers.packet[..length], None, &mut buffers.wire)
            .map(drop)
    }
    fn transmit(
        &mut self,
        handle: &ChannelHandle,
        channel: &mut Channel,
        sequence: u32,
        buffers: &mut Buffers,
        now: Instant,
    ) -> Result<()> {
        let Some(length) = channel.transmit_into(sequence, now, &mut buffers.packet)? else {
            return Ok(());
        };
        let priority = Some(self.settings.priority);
        let packet = &buffers.packet[..length];
        if self.send(handle, packet, priority, &mut buffers.wire)? {
            self.departed(sequence);
        }
        Ok(())
    }
    /// Returns whether the packet has left this device.
    fn send(
        &self,
        handle: &ChannelHandle,
        packet: &[u8],
        priority: Option<crate::Priority>,
        wire: &mut [u8; crate::mesh::DATAGRAM],
    ) -> Result<bool> {
        match handle.send_prioritized_into(packet, priority, wire) {
            Ok(()) => Ok(true),
            // A full datagram queue is loss. LNC1 still owns the unacknowledged frame.
            Err(Error::Capacity | Error::Unavailable | Error::NoRoute) => {
                self.stats.lock().map_err(|_| Error::State)?.backpressure += 1;
                Ok(false)
            }
            // The pump notices that next, and first takes what arrived before.
            Err(Error::State) if self.path_ended(handle)? => Ok(false),
            Err(e) => Err(e),
        }
    }
}
