//! A development-only virtual UDP network driving real host workers and
//! application handles. Use a paused Tokio current-thread runtime.
use super::*;
mod scenario;
use crate::mesh::Contact;
use leynet_core::simulation::Network;
pub use leynet_core::simulation::{Link, Stats, minimize};
pub use scenario::{Action, Outcome, Scenario, ScenarioTrace};

struct VirtualPort {
    sender: usize,
    addresses: Arc<Vec<SocketAddr>>,
    wire: Arc<Mutex<Wire>>,
}
impl crate::DatagramCarrier for VirtualPort {
    fn try_send(&self, to: SocketAddr, bytes: Vec<u8>) -> Result<()> {
        let dest = self
            .addresses
            .binary_search(&to)
            .map_err(|_| Error::NoRoute)?;
        self.wire
            .lock()
            .map_err(|_| Error::State)?
            .send(self.sender, dest, bytes)?;
        Ok(())
    }
}
/// Explicitly approved full mesh using caller-supplied disposable identities.
/// Packet contents use production entropy. The seed controls network decisions.
pub struct Lab {
    nodes: Vec<LeyNet>,
    addresses: Arc<Vec<SocketAddr>>,
    wire: Arc<Mutex<Wire>>,
    elapsed: Duration,
    next_tick: Duration,
}

// The lab materializes every directed pair, independently of the wire budget.
const MAX_LAB_NODES: usize = 1024;
impl Lab {
    pub fn new(keys: Vec<Identity>, seed: u64) -> Result<Self> {
        if !(2..=MAX_LAB_NODES).contains(&keys.len()) {
            return Err(Error::Configuration);
        }
        let wire = Arc::new(Mutex::new(Wire::new(keys.len(), seed)?));
        let addresses: Arc<Vec<SocketAddr>> = Arc::new(
            (0..keys.len())
                .map(|i| ([192, 0, 2, 1], 48772 + i as u16).into())
                .collect(),
        );
        let mut nodes = vec![];
        for (sender, key) in keys.iter().enumerate() {
            let contacts = keys
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != sender)
                .map(|(i, remote)| Contact {
                    name: format!("Peer {i}"),
                    card: remote.contact(),
                    endpoint: Some(addresses[i]),
                    via: None,
                    meet: None,
                    automatic: false,
                    access: Access::Full,
                })
                .collect();
            let mut node = LeyNet::builder()
                .identity(Identity::from_secret(*key.storage_key())?)
                .namespace("simulation")
                .carrier(
                    contacts,
                    Arc::new(VirtualPort {
                        sender,
                        addresses: addresses.clone(),
                        wire: wire.clone(),
                    }),
                )
                .restore()?;
            node.runtime = Runtime::simulated()?;
            nodes.push(node);
        }
        Ok(Self {
            nodes,
            addresses,
            wire,
            elapsed: Duration::ZERO,
            next_tick: Duration::ZERO,
        })
    }
    pub fn host(&self, n: usize) -> Result<LeyNet> {
        self.nodes.get(n).cloned().ok_or(Error::Configuration)
    }
    pub fn peer(&self, from: usize, to: usize) -> Result<Peer> {
        let id = self.host(to)?.lock()?.host.local_id()?;
        self.host(from)?.peer(id)
    }
    fn wire(&self) -> Result<MutexGuard<'_, Wire>> {
        self.wire.lock().map_err(|_| Error::State)
    }
    pub fn link(&self, from: usize, to: usize, link: Link) -> Result<()> {
        self.wire()?.link(from, to, link)
    }
    /// Limit serialized bytes per second and the pending bytes in one direction.
    pub fn bandwidth(
        &self,
        from: usize,
        to: usize,
        bytes_per_second: u64,
        queue_bytes: u64,
    ) -> Result<()> {
        self.wire()?
            .bandwidth(from, to, bytes_per_second, queue_bytes)
    }
    pub fn partition(&self, left: &[usize], right: &[usize]) -> Result<()> {
        self.wire()?.partition(left, right)
    }
    /// Reinitialize only this endpoint. Neighbors learn the change over the wire.
    pub fn rebind(&self, n: usize) -> Result<()> {
        let node = self.host(n)?;
        self.wire()?.disconnect(n);
        for (i, other) in self.nodes.iter().enumerate() {
            if i != n {
                let peer = other.lock()?.host.local_id()?;
                node.lock()?.host.simulated_reset(peer)?;
            }
        }
        Ok(())
    }
    /// Discard queued datagrams and invalidate both ends of every path to n.
    /// Existing application handles see the same revision change as on a rebind.
    pub fn reset(&self, n: usize) -> Result<()> {
        let node = self.host(n)?;
        let id = node.lock()?.host.local_id()?;
        self.rebind(n)?;
        for (i, other) in self.nodes.iter().enumerate() {
            if i != n {
                other.lock()?.host.simulated_reset(id)?;
            }
        }
        Ok(())
    }
    pub fn heal(&self) -> Result<()> {
        self.wire()?.reset_links();
        Ok(())
    }
    /// Export only traffic sizes and virtual network decisions, never datagram contents.
    pub fn trace(&self) -> Result<Trace> {
        let wire = self.wire()?;
        if wire.overflow {
            return Err(Error::Capacity);
        }
        Ok(Trace {
            format_version: 1,
            nodes: self.nodes.len(),
            seed: wire.seed,
            events: wire.events.clone(),
            expected: wire.stats(),
        })
    }
    pub fn stats(&self) -> Result<Stats> {
        Ok(self.wire()?.stats())
    }
    pub async fn advance(&mut self, delta: Duration) -> Result<()> {
        let end = self.elapsed.checked_add(delta).ok_or(Error::Capacity)?;
        while self.elapsed < end {
            if self.elapsed >= self.next_tick {
                for node in &self.nodes {
                    if !node.runtime.suspended.load(Ordering::Acquire) {
                        node.drive(None)?;
                    }
                }
                self.next_tick = self.elapsed + Duration::from_millis(200);
            }
            let step = (end - self.elapsed).min(Duration::from_millis(10));
            self.elapsed += step;
            self.wire()?.advance(step)?;
            // A paused clock only reaches a timer once every task is idle and no
            // blocking work is left. Jumping there instead would let virtual
            // deadlines pass while a real disk is still writing.
            tokio::time::advance(Duration::ZERO).await;
            tokio::time::sleep(step).await;
            // Dequeue before entering a host. It can synchronously enqueue a reply.
            for _ in 0..4096 {
                let Some(item) = self.wire()?.pop() else {
                    break;
                };
                let destination = &self.nodes[item.to];
                if !destination.runtime.suspended.load(Ordering::Acquire) {
                    destination.drive(Some((self.addresses[item.from], item.payload)))?;
                }
            }
            tokio::task::yield_now().await;
        }
        Ok(())
    }
}

const TRACE_LIMIT: usize = 65536;
#[derive(Clone, serde::Serialize, serde::Deserialize)]
enum Step {
    Link(usize, usize, Link),
    Bandwidth(usize, usize, u64, u64),
    Partition(Vec<usize>, Vec<usize>),
    Disconnect(usize),
    Heal,
    Advance(Duration),
    Send(usize, usize, usize, bool),
    Delivered(usize, usize, Duration, usize),
}
/// Portable fixture for deterministic replay of the transport scheduler.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trace {
    format_version: u8,
    nodes: usize,
    seed: u64,
    events: Vec<Step>,
    expected: Stats,
}
impl Trace {
    pub fn replay(&self) -> Result<Stats> {
        if self.format_version != 1
            || !(2..=MAX_LAB_NODES).contains(&self.nodes)
            || self.events.len() > TRACE_LIMIT
        {
            return Err(Error::Configuration);
        }
        let mut wire = Network::new(self.nodes, 4096, self.seed)?;
        let padding = [0u8; 65536];
        for step in &self.events {
            match *step {
                Step::Link(a, b, l) => wire.link(a, b, l)?,
                Step::Bandwidth(a, b, r, q) => wire.bandwidth(a, b, r, q)?,
                Step::Partition(ref left, ref right) if left.len() + right.len() <= self.nodes => {
                    wire.partition(left, right)?
                }
                Step::Disconnect(i) if i < self.nodes => wire.disconnect(i),
                Step::Heal => wire.reset_links(),
                Step::Advance(d) => wire.advance(d)?,
                Step::Send(a, b, len, success) if len <= padding.len() => {
                    let sent = match wire.send(a, b, &padding[..len]) {
                        Ok(()) => true,
                        Err(Error::Capacity) => false,
                        Err(e) => return Err(e),
                    };
                    if sent != success {
                        return Err(Error::State);
                    }
                }
                Step::Delivered(a, b, at, len) => {
                    let d = wire.pop().ok_or(Error::State)?;
                    if (a, b, at, len) != (d.from, d.to, d.at, d.payload.len()) {
                        return Err(Error::State);
                    }
                }
                _ => return Err(Error::Configuration),
            }
        }
        if wire.stats() != self.expected {
            return Err(Error::State);
        }
        Ok(wire.stats())
    }
}
struct Wire {
    net: Network<Vec<u8>>,
    seed: u64,
    events: Vec<Step>,
    overflow: bool,
}
impl Wire {
    fn new(nodes: usize, seed: u64) -> Result<Self> {
        Ok(Self {
            net: Network::new(nodes, 4096, seed)?,
            seed,
            events: vec![],
            overflow: false,
        })
    }
    fn record(&mut self, event: Step) {
        if self.events.len() < TRACE_LIMIT {
            self.events.push(event)
        } else {
            self.overflow = true
        }
    }
    fn stats(&self) -> Stats {
        self.net.stats()
    }
    fn send(&mut self, a: usize, b: usize, bytes: Vec<u8>) -> Result<()> {
        let len = bytes.len();
        let result = self.net.send(a, b, bytes);
        self.record(Step::Send(a, b, len, result.is_ok()));
        result
    }
    fn pop(&mut self) -> Option<leynet_core::simulation::Delivery<Vec<u8>>> {
        let d = self.net.pop()?;
        self.record(Step::Delivered(d.from, d.to, d.at, d.payload.len()));
        Some(d)
    }
    fn link(&mut self, a: usize, b: usize, l: Link) -> Result<()> {
        self.net.link(a, b, l)?;
        self.record(Step::Link(a, b, l));
        Ok(())
    }
    fn bandwidth(&mut self, a: usize, b: usize, r: u64, q: u64) -> Result<()> {
        self.net.bandwidth(a, b, r, q)?;
        self.record(Step::Bandwidth(a, b, r, q));
        Ok(())
    }
    fn partition(&mut self, l: &[usize], r: &[usize]) -> Result<()> {
        if l.len().saturating_add(r.len()) > MAX_LAB_NODES {
            return Err(Error::Capacity);
        }
        self.net.partition(l, r)?;
        self.record(Step::Partition(l.to_vec(), r.to_vec()));
        Ok(())
    }
    fn disconnect(&mut self, n: usize) {
        self.net.disconnect(n);
        self.record(Step::Disconnect(n))
    }
    fn reset_links(&mut self) {
        self.net.reset_links();
        self.record(Step::Heal)
    }
    fn advance(&mut self, d: Duration) -> Result<()> {
        self.net.advance(d)?;
        self.record(Step::Advance(d));
        Ok(())
    }
}

impl Lab {
    /// Drive the production operation and the virtual wire together. Dropping
    /// the future at the deadline also cancels any unadmitted work it owns.
    pub async fn run_until<T>(
        &mut self,
        budget: Duration,
        operation: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let end = self.elapsed.checked_add(budget).ok_or(Error::Capacity)?;
        tokio::pin!(operation);
        loop {
            tokio::select! {
                biased;
                result=&mut operation=>return result,
                _=tokio::task::yield_now()=>{}
            }
            if self.elapsed >= end {
                return Err(Error::Expired);
            }
            self.advance((end - self.elapsed).min(Duration::from_millis(10)))
                .await?;
        }
    }
}

/// Select the boundary at which a single persistence call loses power.
#[derive(Clone, Copy)]
pub enum WriteFault {
    BeforeCommit,
    AfterCommit,
}

/// Shared controller for a real store in a deterministic scenario. Faults
/// count both checkpoints and incremental writes. Reads are unaffected.
#[derive(Clone, Default)]
pub struct StorageFaults(Arc<Mutex<StoragePlan>>);
#[derive(Default)]
struct StoragePlan {
    capacity: Option<usize>,
    fault: Option<(usize, WriteFault)>,
    directory: bool,
}
impl StorageFaults {
    pub fn wrap(&self, store: impl Storage) -> impl Storage {
        Injected {
            control: self.clone(),
            store,
        }
    }
    pub fn capacity(&self, limit: Option<usize>) -> Result<()> {
        self.0.lock().map_err(|_| Error::State)?.capacity = limit;
        Ok(())
    }
    /// Refuse to save the owner's directory until told otherwise. Kept apart
    /// from [`Self::interrupt`], because that save happens in the background.
    pub fn refuse_directory(&self, refuse: bool) -> Result<()> {
        self.0.lock().map_err(|_| Error::State)?.directory = refuse;
        Ok(())
    }
    /// Skip this many writes, then interrupt the next one exactly once.
    pub fn interrupt(&self, skip: usize, fault: WriteFault) -> Result<()> {
        self.0.lock().map_err(|_| Error::State)?.fault = Some((skip, fault));
        Ok(())
    }
}
struct Injected<S> {
    control: StorageFaults,
    store: S,
}
impl<S: Storage> Injected<S> {
    fn write(&mut self, f: impl FnOnce(&mut S) -> Result<()>) -> Result<()> {
        let fault = {
            let mut plan = self.control.0.lock().map_err(|_| Error::State)?;
            match &mut plan.fault {
                None => None,
                Some((0, _)) => plan.fault.take().map(|(_, f)| f),
                Some((n, _)) => {
                    *n -= 1;
                    None
                }
            }
        };
        if matches!(fault, Some(WriteFault::BeforeCommit)) {
            return Err(Error::Unavailable);
        }
        f(&mut self.store)?;
        if matches!(fault, Some(WriteFault::AfterCommit)) {
            return Err(Error::DeliveryUncertain);
        }
        Ok(())
    }
}
impl<S: Storage> Storage for Injected<S> {
    fn load(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.store.load()
    }
    fn payloads(&mut self) -> Option<&mut dyn PayloadStore> {
        self.store.payloads()
    }
    fn keeps_directory(&self) -> bool {
        self.store.keeps_directory()
    }
    fn load_directory(&mut self) -> Result<Option<Vec<u8>>> {
        self.store.load_directory()
    }
    fn save_directory(&mut self, data: &[u8]) -> Result<()> {
        if self.control.0.lock().map_err(|_| Error::State)?.directory {
            return Err(Error::Capacity);
        }
        self.store.save_directory(data)
    }
    fn supports_succession(&self) -> bool {
        self.store.supports_succession()
    }
    fn incremental(&self) -> bool {
        self.store.incremental()
    }
    fn capacity(&self) -> usize {
        self.control
            .0
            .lock()
            .map(|p| p.capacity.unwrap_or(usize::MAX).min(self.store.capacity()))
            .unwrap_or(0)
    }
    fn commit(&mut self, data: &[u8]) -> Result<()> {
        if data.len() > self.capacity() {
            return Err(Error::Capacity);
        }
        self.write(|s| s.commit(data))
    }
    fn append_record(&mut self, data: &[u8]) -> Result<()> {
        self.write(|s| s.append_record(data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MAX_MESSAGE;

    /// Ends the first device's path while its channel handles the next receipt.
    #[derive(Default)]
    struct Interrupt(Mutex<Option<(LeyNet, Id)>>);
    impl Scheduler for Interrupt {
        fn adjust(&self, sample: FlowSample, recommended: FlowLimits) -> FlowLimits {
            if !sample.lost
                && let Some((node, peer)) = self.0.lock().unwrap().take()
            {
                node.lock().unwrap().host.simulated_reset(peer).unwrap();
            }
            recommended
        }
    }

    struct Ends {
        lab: Lab,
        interrupt: Arc<Interrupt>,
        near: MessageChannel,
        far: MessageChannel,
    }
    impl Ends {
        async fn new() -> Result<Self> {
            let keys = [61, 62].map(|seed| Identity::from_secret([seed; 32]));
            let mut lab = Lab::new(keys.into_iter().collect::<Result<_>>()?, 7)?;
            let interrupt = Arc::new(Interrupt::default());
            let scheduler = Some(interrupt.clone() as Arc<dyn Scheduler>);
            lab.nodes[0].runtime = Runtime::new(None, scheduler, DeploymentProfile::default());
            let (a, b) = (lab.peer(0, 1)?, lab.peer(1, 0)?);
            let open =
                async { tokio::try_join!(a.channel("notes").open(), b.channel("notes").open()) };
            let (near, far) = lab.run_until(Duration::from_secs(5), open).await?;
            Ok(Self {
                lab,
                interrupt,
                near,
                far,
            })
        }
        fn arm(&self) -> Result<()> {
            let peer = self.lab.peer(0, 1)?.id();
            *self.interrupt.0.lock().unwrap() = Some((self.lab.host(0)?, peer));
            Ok(())
        }
        fn went_off(&self) -> bool {
            self.interrupt.0.lock().unwrap().is_none()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn receipts_count_although_the_path_ends_between_them() -> Result<()> {
        let mut ends = Ends::new().await?;
        // Both receipts are there when the first one is handled.
        let (one, two) = (ends.near.queue(b"1").await?, ends.near.queue(b"2").await?);
        ends.arm()?;
        let delivered = async { tokio::try_join!(one.delivered(), two.delivered()) };
        let limit = Duration::from_secs(5);
        ends.lab.run_until(limit, delivered).await?;
        assert!(ends.went_off());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_goodbye_counts_although_the_path_ends_before_it_is_read() -> Result<()> {
        let mut ends = Ends::new().await?;
        ends.arm()?;
        let (near, far) = (&ends.near, ends.far);
        let leaving = async {
            let last = near.queue(b"last").await?;
            far.receive().await?;
            far.close().await;
            last.delivered().await?;
            // Without the goodbye it would wait until the device comes back.
            Ok(near.receive().await)
        };
        let end = ends.lab.run_until(Duration::from_secs(20), leaving).await?;
        assert!(matches!(end, Err(Error::Unavailable)), "{end:?}");
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_channel_goes_on_although_its_path_ends_before_an_acknowledgement() -> Result<()>
    {
        let mut ends = Ends::new().await?;
        // Slow enough that parts of a message and the receipt for another one
        // arrive together.
        ends.lab.bandwidth(1, 0, 325_000, 65536)?;
        let _large = ends.far.queue(vec![7; MAX_MESSAGE]).await?;
        let small = ends.near.queue(b"small").await?;
        ends.arm()?;
        let limit = Duration::from_secs(5);
        ends.lab.run_until(limit, small.delivered()).await?;
        assert!(ends.went_off());

        // The other end does not know what became of its large message.
        let peer = ends.lab.peer(1, 0)?;
        let near = &ends.near;
        let again = async {
            let far = loop {
                match peer.channel("notes").open().await {
                    Err(Error::State) => tokio::time::sleep(Duration::from_millis(100)).await,
                    opened => break opened?,
                }
            };
            far.send(b"back").await?;
            near.receive().await
        };
        let heard = ends.lab.run_until(Duration::from_secs(30), again).await?;
        assert_eq!(heard, b"back");
        Ok(())
    }
}
