use super::{Member, Roster, allocations, number};
use futures_util::{StreamExt, TryStreamExt, stream::FuturesUnordered};
use leynet_host::{Error, MAX_MESSAGE, MessageChannel, Peer, Result};
use serde::Serialize;
use std::{
    ops::Range,
    time::{Duration, Instant},
};
use tokio::time::timeout;

const WINDOW: u64 = 4;
const DIRECTORY_WAIT: Duration = Duration::from_secs(90);
const TRANSFER_WAIT: Duration = Duration::from_secs(300);

#[derive(Clone, Copy)]
pub(super) struct Config {
    pub members: usize,
    pairs: usize,
    messages: u64,
    bytes: usize,
}

impl Config {
    pub(super) fn parse(mut args: impl Iterator<Item = String>) -> Result<Self> {
        let members = number(args.next(), 34)?;
        let pairs = number(args.next(), members / 2)?;
        let messages = number(args.next(), 64)?;
        let bytes = number(args.next(), MAX_MESSAGE as u64)?;
        if !(4..=256).contains(&members)
            || !(2..=members / 2).contains(&pairs)
            || !(2..=1 << 20).contains(&messages)
            || !(8..=MAX_MESSAGE as u64).contains(&bytes)
            || args.next().is_some()
        {
            return Err(Error::Configuration);
        }
        Ok(Self {
            members: members as usize,
            pairs: pairs as usize,
            messages,
            bytes: bytes as usize,
        })
    }
}

struct Pair {
    number: usize,
    left: Peer,
    right: Peer,
    tx: MessageChannel,
    rx: MessageChannel,
    message: Vec<u8>,
}

impl Pair {
    async fn open(left: &Member, right: &Member, number: usize, template: &[u8]) -> Result<Self> {
        let to_right = left.1.peer(right.0)?;
        let to_left = right.1.peer(left.0)?;
        let (tx, rx) = tokio::try_join!(
            to_right.channel("documents").reliable().ordered().open(),
            to_left.channel("documents").reliable().ordered().open(),
        )?;
        Ok(Self {
            number,
            left: to_left,
            right: to_right,
            tx,
            rx,
            message: template.to_vec(),
        })
    }

    fn direct(&self) -> Result<bool> {
        let left = self.left.status()?;
        let right = self.right.status()?;
        if !left.online || !right.online {
            return Err(Error::Unavailable);
        }
        Ok(!left.relayed && !right.relayed)
    }

    async fn transfer(&mut self, sequences: Range<u64>, template: &[u8]) -> Result<()> {
        let mut start = sequences.start;
        while start < sequences.end {
            let end = (start + WINDOW).min(sequences.end);
            let send = async {
                let mut last = None;
                for sequence in start..end {
                    self.message[..8].copy_from_slice(&tag(self.number, sequence));
                    last = Some(self.tx.queue(&self.message).await?);
                }
                last.ok_or(Error::State)?.delivered().await
            };
            let receive = async {
                for sequence in start..end {
                    let message = self.rx.receive().await?;
                    if !matches_message(&message, template, tag(self.number, sequence)) {
                        return Err(Error::Packet);
                    }
                }
                Ok(())
            };
            tokio::try_join!(send, receive)?;
            start = end;
        }
        Ok(())
    }
}

fn tag(pair: usize, sequence: u64) -> [u8; 8] {
    ((pair as u64) << 32 | sequence).to_be_bytes()
}

fn matches_message(message: &[u8], template: &[u8], tag: [u8; 8]) -> bool {
    message.get(..8) == Some(&tag) && message[8..] == template[8..]
}

async fn directory(roster: &Roster) -> Result<()> {
    let nodes = || std::iter::once(&roster.owner).chain(&roster.members);
    let mut expected: Vec<_> = nodes().map(|(id, _)| id.text()).collect();
    expected.sort_unstable();
    timeout(DIRECTORY_WAIT, async {
        loop {
            let mut current = true;
            for (_, node) in nodes() {
                let mut snap = node.snapshot()?;
                if snap.peers.len() != expected.len() - 1 {
                    current = false;
                    break;
                }
                snap.peers.sort_unstable_by(|a, b| a.id.cmp(&b.id));
                let others = expected.iter().filter(|id| id.as_str() != snap.id);
                if !snap.peers.iter().map(|p| &p.id).eq(others) {
                    current = false;
                    break;
                }
            }
            if current {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .map_err(|_| Error::Unavailable)?
}

#[derive(Serialize)]
struct Transfer {
    seconds: f64,
    verified_messages: u64,
    verified_bytes: u64,
    mib_per_second: f64,
    allocations: Option<u64>,
    allocated_bytes: Option<u64>,
    direct_pairs_before: usize,
    direct_pairs_after: usize,
}

fn direct_pairs(pairs: &[Pair]) -> Result<usize> {
    pairs
        .iter()
        .try_fold(0, |count, pair| Ok(count + usize::from(pair.direct()?)))
}

async fn transfers(
    pairs: &mut [Pair],
    sequences: Range<u64>,
    template: &[u8],
    measuring: bool,
) -> Result<Transfer> {
    let verified_messages = pairs.len() as u64 * (sequences.end - sequences.start);
    let verified_bytes = verified_messages * template.len() as u64;
    let direct_pairs_before = direct_pairs(pairs)?;
    let mut work: FuturesUnordered<_> = pairs
        .iter_mut()
        .map(|pair| {
            let sequences = sequences.clone();
            async move {
                pair.transfer(sequences, template)
                    .await
                    .inspect_err(|error| {
                        eprintln!("Active pair {} transfer failed: {error}", pair.number)
                    })
            }
        })
        .collect();

    allocations::set_counting(measuring);
    let started = Instant::now();
    let result = timeout(TRANSFER_WAIT, async {
        while let Some(result) = work.next().await {
            result?;
        }
        Ok::<(), Error>(())
    })
    .await;
    let seconds = started.elapsed().as_secs_f64();
    allocations::set_counting(false);
    let [allocations, allocated_bytes] = allocations::take_counts();
    result.map_err(|_| Error::Unavailable)??;
    drop(work);
    Ok(Transfer {
        seconds,
        verified_messages,
        verified_bytes,
        mib_per_second: verified_bytes as f64 / 1048576.0 / seconds,
        allocations: measuring.then_some(allocations),
        allocated_bytes: measuring.then_some(allocated_bytes),
        direct_pairs_after: direct_pairs(pairs)?,
        direct_pairs_before,
    })
}

#[derive(Serialize)]
pub(super) struct Report {
    members: usize,
    pairs: usize,
    message_bytes: usize,
    window_messages: u64,
    directory_seconds: f64,
    open_seconds: f64,
    initial_transfer: Transfer,
    revocation_seconds: f64,
    replacement_seconds: f64,
    recovery_transfer: Transfer,
    revoked_pair_rejected: bool,
    revoked_sender_outcome: &'static str,
    continued_pairs: usize,
}

pub(super) async fn exercise(
    roster: &mut Roster,
    config: Config,
    measuring: bool,
) -> Result<Report> {
    let started = Instant::now();
    directory(roster)
        .await
        .inspect_err(|_| eprintln!("Active roster directory did not converge."))?;
    let directory_seconds = started.elapsed().as_secs_f64();

    let template: Vec<_> = (0..config.bytes).map(|i| (i ^ (i >> 7)) as u8).collect();
    let started = Instant::now();
    let opening: FuturesUnordered<_> = (0..config.pairs)
        .map(|number| {
            let left = &roster.members[number];
            let right = &roster.members[config.members - 1 - number];
            Pair::open(left, right, number, &template)
        })
        .collect();
    let mut pairs: Vec<Pair> = timeout(DIRECTORY_WAIT, opening.try_collect())
        .await
        .map_err(|_| Error::Unavailable)
        .and_then(|result| result)
        .inspect_err(|_| eprintln!("Active roster did not open every pair."))?;
    let open_seconds = started.elapsed().as_secs_f64();

    let initial_transfer = transfers(&mut pairs, 0..config.messages, &template, measuring)
        .await
        .inspect_err(|_| eprintln!("Active roster initial transfer failed."))?;

    let started = Instant::now();
    let revoked = roster.members.pop().ok_or(Error::State)?;
    let revoked_index = pairs
        .iter()
        .position(|pair| pair.number == 0)
        .ok_or(Error::State)?;
    let revoked_pair = pairs.swap_remove(revoked_index);
    roster.owner.1.revoke(revoked.0).await?;
    directory(roster)
        .await
        .inspect_err(|_| eprintln!("Active roster did not converge after revocation."))?;
    if !roster.owner.1.revoked()?.contains(&revoked.0)
        || !matches!(roster.members[0].1.peer(revoked.0), Err(Error::NoRoute))
    {
        return Err(Error::Denied);
    }
    let surviving = async {
        let (send, receive) =
            tokio::join!(revoked_pair.tx.send(b"revoked"), revoked_pair.tx.receive(),);
        if send.is_ok() || receive.is_ok() {
            return Err(Error::Denied);
        }
        Ok(started.elapsed().as_secs_f64())
    };
    let removed = async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        match revoked_pair
            .rx
            .send_with_deadline(b"revoked", deadline)
            .await
        {
            Ok(()) => Err(Error::Denied),
            Err(error) => Ok(error.code()),
        }
    };
    let (revocation_seconds, revoked_sender_outcome) = timeout(DIRECTORY_WAIT, async {
        tokio::try_join!(surviving, removed)
    })
    .await
    .map_err(|_| Error::Unavailable)??;
    drop(revoked_pair);
    revoked.1.shutdown().await?;

    let started = Instant::now();
    roster.enroll().await?;
    directory(roster)
        .await
        .inspect_err(|_| eprintln!("Active roster did not converge after replacement."))?;
    let replacement = Pair::open(
        &roster.members[0],
        roster.members.last().ok_or(Error::State)?,
        0,
        &template,
    );
    pairs.push(
        timeout(DIRECTORY_WAIT, replacement)
            .await
            .map_err(|_| Error::Unavailable)??,
    );
    let replacement_seconds = started.elapsed().as_secs_f64();

    let recovery_transfer = transfers(
        &mut pairs,
        config.messages..config.messages + WINDOW,
        &template,
        measuring,
    )
    .await
    .inspect_err(|_| eprintln!("Active roster recovery transfer failed."))?;

    Ok(Report {
        members: config.members,
        pairs: config.pairs,
        message_bytes: config.bytes,
        window_messages: WINDOW,
        directory_seconds,
        open_seconds,
        initial_transfer,
        revocation_seconds,
        replacement_seconds,
        recovery_transfer,
        revoked_pair_rejected: true,
        revoked_sender_outcome,
        continued_pairs: pairs.len() - 1,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_arguments_bound_the_work() {
        let parse = |args: &[&str]| Config::parse(args.iter().map(|s| (*s).to_owned()));
        let defaults = parse(&[]).unwrap();
        assert_eq!((defaults.members, defaults.pairs), (34, 17));
        let maximum = parse(&["256", "128", "1048576", "65536"]).unwrap();
        assert_eq!((maximum.members, maximum.pairs), (256, 128));
        for args in [
            &["3"][..],
            &["4", "1"],
            &["4", "3"],
            &["4", "2", "1"],
            &["4", "2", "5", "7"],
            &["4", "2", "5", "65537"],
            &["4", "2", "5", "8", "extra"],
        ] {
            assert!(matches!(parse(args), Err(Error::Configuration)));
        }
    }

    #[test]
    fn exact_validation_rejects_other_pairs_and_sequences() {
        let template = [18; 9];
        let mut message = template;
        let expected = tag(2, 4);
        message[..8].copy_from_slice(&expected);
        assert!(matches_message(&message, &template, expected));
        assert!(!matches_message(&message, &template, tag(3, 4)));
        assert!(!matches_message(&message, &template, tag(2, 5)));
        assert!(!matches_message(&message[..8], &template, expected));
        message[8] ^= 1;
        assert!(!matches_message(&message, &template, expected));
    }

    #[tokio::test]
    async fn active_pairs_verify_bytes_and_recover() -> Result<()> {
        let server = super::super::meeting_server()?;
        let config = Config::parse(["4", "2", "5", "4097"].into_iter().map(str::to_owned))?;
        let mut roster = Roster::new(
            server.address().to_string(),
            config.members,
            Instant::now(),
            false,
        )
        .await?;
        let report = exercise(&mut roster, config, false).await?;
        assert_eq!(report.initial_transfer.verified_messages, 10);
        assert_eq!(report.initial_transfer.verified_bytes, 10 * 4097);
        assert_eq!(report.recovery_transfer.verified_messages, 8);
        assert_eq!(report.recovery_transfer.verified_bytes, 8 * 4097);
        assert_eq!(report.initial_transfer.allocations, None);
        assert_eq!(report.recovery_transfer.allocated_bytes, None);
        assert!(report.revoked_pair_rejected);
        assert_eq!(report.continued_pairs, 1);
        roster.shutdown().await
    }
}
