//! Short-code SPAKE2 rendezvous (`LNJ1`) over a `/v1/meet` switch (`LNR1`).
//!
//! Applications supply an opaque `purpose: u8`, a `SelectorPolicy`, and their
//! `app_domain`. Confirming a [`Pairing`] transmits the offerer's 32-byte
//! proof only after the caller has durably recorded the peer or opened the
//! target session.

use crate::network::Network;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;

use std::time::{Duration, Instant};

use leynet_core::identity::Identity;
use leynet_core::join::{CODE, Exchange, Role};
use leynet_core::pass::MeetingPass;
use leynet_core::rendezvous::{JOIN_MAGIC, SelectorPolicy};
use leynet_core::{Error, Result};
use zeroize::Zeroizing;

use crate::meeting::data::needs_pass;
use crate::meeting::{Entry, Wire};

const STEP: Duration = Duration::from_secs(9);
/// How long a joiner waits for the answer. A person may have to give it. The
/// meeting point ends the whole exchange after 26 s.
const ANSWER: Duration = Duration::from_secs(24);
/// How long that person has.
pub(crate) const APPROVAL: Duration = Duration::from_secs(20);
pub const DEFAULT_INVITE_TTL: Duration = Duration::from_secs(180);

/// Parameters describing one short-code invitation offer.
#[derive(Debug, Clone)]
pub struct InviteSpec {
    /// Application-defined opaque purpose byte (`0..=255`).
    pub purpose: u8,
    /// Public 2-digit selector policy enforced by the switch on `ROLE_RESERVE`.
    pub selector_policy: SelectorPolicy,
    /// Meeting-point endpoint (`host` or private/loopback `ip:port`), or empty
    /// to bind an automatic local switch on `port_plan.switch_ws`.
    pub meeting: String,
    /// Total invitation lifetime (`5..=300 s`, defaults to `180 s`).
    pub ttl: Duration,
}

impl InviteSpec {
    pub fn new(purpose: u8, meeting: impl Into<String>) -> Self {
        Self {
            purpose,
            selector_policy: SelectorPolicy::unrestricted(),
            meeting: meeting.into(),
            ttl: DEFAULT_INVITE_TTL,
        }
    }

    pub fn with_policy(mut self, policy: SelectorPolicy) -> Self {
        self.selector_policy = policy;
        self
    }

    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }
}

/// Completed SPAKE2 pairing awaiting final offerer confirmation (`confirm()`).
pub struct Pairing {
    pub peer: [u8; 32],
    pub app_secret: Zeroizing<[u8; 16]>,
    pending: Option<Answer>,
}

/// The two last messages that an offerer can send. It sends one of them.
struct Answer {
    wire: Wire,
    proof: [u8; 32],
    refusal: [u8; 32],
}

impl Pairing {
    /// Transmit the final 32-byte offerer confirmation proof. Call only after
    /// durable persistence or session setup has succeeded.
    pub fn confirm(&mut self) -> Result<()> {
        if let Some(mut answer) = self.pending.take() {
            answer.wire.send(answer.proof.to_vec())?;
        }
        Ok(())
    }
}

/// Whoever drops it without a confirmation does not want the other device. That one
/// has to hear so, or it would take its code for a wrong one.
impl Drop for Pairing {
    fn drop(&mut self) {
        if let Some(mut answer) = self.pending.take() {
            let _ = answer.wire.send(answer.refusal.to_vec());
        }
    }
}

fn generate_code(policy: SelectorPolicy) -> Result<Zeroizing<[u8; CODE]>> {
    let mut valid_selectors = Vec::with_capacity(100);
    for a in b'0'..=b'9' {
        for b in b'0'..=b'9' {
            if policy.matches(a, b) {
                valid_selectors.push([a, b]);
            }
        }
    }
    if valid_selectors.is_empty() {
        return Err(Error::Configuration);
    }

    let mut code = Zeroizing::new([0u8; CODE]);
    // Uniformly choose starting selector from valid policy slots.
    let count = valid_selectors.len() as u16;
    let bound = (256u16 / count) * count;
    let chosen = loop {
        let [n] = crate::random()?;
        if u16::from(n) < bound {
            break valid_selectors[usize::from(u16::from(n) % count)];
        }
    };
    code[0] = chosen[0];
    code[1] = chosen[1];

    // Six uniformly random secret digits (never sent during reservation).
    for digit in &mut code[2..] {
        loop {
            let [n] = crate::random()?;
            if n < 250 {
                *digit = b'0' + n % 10;
                break;
            }
        }
    }
    Ok(code)
}

fn receive_offerer(
    mut wire: Wire,
    code: &[u8; CODE],
    purpose: u8,
    public_key: [u8; 32],
) -> Result<Pairing> {
    if wire.next::<4>(STEP)? != *JOIN_MAGIC {
        return Err(Error::Packet);
    }
    let (exchange, hello) = Exchange::start(Role::Offerer, code, &public_key, purpose)?;
    wire.send(hello.to_vec())?;
    let response = wire.next::<98>(STEP)?;
    let (confirmation, proof) =
        exchange.finish(response[..66].try_into().map_err(|_| Error::Packet)?)?;
    let refusal = confirmation.refusal();
    let (peer, app_secret) =
        confirmation.verify(response[66..].try_into().map_err(|_| Error::Packet)?)?;
    Ok(Pairing {
        peer,
        app_secret,
        pending: Some(Answer {
            wire,
            proof,
            refusal,
        }),
    })
}

/// Claim an active short-code invitation as the joiner.
pub fn claim_invite(
    endpoint: &str,
    app_domain: [u8; 8],
    code: String,
    purpose: u8,
    local_public_key: [u8; 32],
) -> Result<Pairing> {
    claim_invite_on(
        endpoint,
        app_domain,
        code,
        purpose,
        local_public_key,
        Network::default(),
    )
}

pub(crate) fn claim_invite_on(
    endpoint: &str,
    app_domain: [u8; 8],
    code: String,
    purpose: u8,
    local_public_key: [u8; 32],
    network: Network,
) -> Result<Pairing> {
    let text = Zeroizing::new(code);
    let code: &[u8; CODE] = text.as_bytes().try_into().map_err(|_| Error::WrongCode)?;
    if !code.iter().all(u8::is_ascii_digit) {
        return Err(Error::WrongCode);
    }
    // Whoever enters a code needs no pass.
    let entry = network.into();
    let mut wire = Wire::register_rendezvous_on(endpoint, app_domain, purpose, false, code, entry)?;
    wire.matched(Instant::now() + STEP, &AtomicBool::new(false))?;
    wire.send(JOIN_MAGIC.to_vec())?;
    let input = wire.next::<66>(STEP)?;
    let (exchange, hello) = Exchange::start(Role::Joiner, code, &local_public_key, purpose)?;
    let (confirmation, proof) = exchange.finish(&input)?;
    wire.send([hello.as_slice(), &proof].concat())?;
    // With a wrong code the other device leaves at once.
    let asked = Instant::now();
    let answer = wire.next::<32>(ANSWER).map_err(|_| {
        if asked.elapsed() < ANSWER {
            Error::WrongCode
        } else {
            Error::Declined
        }
    })?;
    let (peer, app_secret) = confirmation.verify(&answer).map_err(|e| match e {
        Error::Declined => e,
        _ => Error::WrongCode,
    })?;
    Ok(Pairing {
        peer,
        app_secret,
        pending: None,
    })
}

struct Pending {
    stop: Arc<AtomicBool>,
    ready: crate::waiting::Mutex<mpsc::Receiver<Result<Pairing>>>,
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

/// Active background short-code offerer holding one reserved selector on a
/// `/v1/meet` switch (at most 3 attempts within `ttl`).
pub struct Invitation<K = Identity> {
    endpoint: String,
    purpose: u8,
    identity: K,
    end: Instant,
    pending: Pending,
}

impl Invitation {
    /// Some meeting points only serve those with a `pass`. See
    /// [`HostConfig::meeting_pass`](crate::HostConfig::meeting_pass).
    pub fn start(
        endpoint: String,
        app_domain: [u8; 8],
        purpose: u8,
        policy: SelectorPolicy,
        identity: Identity,
        ttl: Duration,
        pass: Option<MeetingPass>,
    ) -> Result<(Self, String)> {
        Self::start_on(
            endpoint,
            app_domain,
            purpose,
            policy,
            (identity.public_key(), identity),
            ttl,
            Entry {
                pass,
                ..Entry::default()
            },
        )
    }
}

impl<K> Invitation<K> {
    pub(crate) fn start_on(
        endpoint: String,
        app_domain: [u8; 8],
        purpose: u8,
        policy: SelectorPolicy,
        (key, identity): ([u8; 32], K),
        ttl: Duration,
        entry: Entry,
    ) -> Result<(Self, String)> {
        if !(Duration::from_secs(5)..=Duration::from_secs(300)).contains(&ttl) {
            return Err(Error::Configuration);
        }
        let mut code = generate_code(policy)?;
        let mut wire = Wire::reserve_on(
            &endpoint,
            app_domain,
            purpose,
            policy,
            &mut code,
            entry.clone(),
        )?;
        let text = String::from_utf8(code.to_vec()).map_err(|_| Error::Entropy)?;
        let stop = Arc::new(AtomicBool::new(false));
        let end = Instant::now() + ttl;
        let (tx, ready) = mpsc::sync_channel(1);
        let flag = stop.clone();
        let server = endpoint.clone();
        crate::meeting::data::runtime()?.spawn(async move {
            // The digits stay the same, so a lost connection only needs a new one.
            // Losing it costs no attempt, because nobody could try the code.
            let rejoin = || async {
                loop {
                    if flag.load(Ordering::Acquire) || Instant::now() >= end {
                        return Err(Error::CodeExpired);
                    }
                    let (server, secret, entry) = (server.clone(), code.clone(), entry.clone());
                    let joined = tokio::task::spawn_blocking(move || {
                        Wire::register_rendezvous_on(
                            &server, app_domain, purpose, true, &secret, entry,
                        )
                    });
                    match joined.await.map_err(|_| Error::State)? {
                        Ok(wire) => return Ok(wire),
                        Err(e) if needs_pass(&e) => return Err(e),
                        Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
                    }
                }
            };
            let result = async {
                for attempt in 0..3 {
                    let mut ping = Instant::now();
                    loop {
                        if flag.load(Ordering::Acquire) || Instant::now() >= end {
                            return Err(Error::CodeExpired);
                        }
                        let polled = tokio::task::spawn_blocking(move || {
                            wire.fast()?;
                            let matched = wire.poll_match(&mut ping)?;
                            Ok::<_, Error>((wire, matched, ping))
                        });
                        let Ok((next, matched, pinged)) = polled.await.map_err(|_| Error::State)?
                        else {
                            wire = rejoin().await?;
                            ping = Instant::now();
                            continue;
                        };
                        (wire, ping) = (next, pinged);
                        if matched {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(30)).await;
                    }
                    let secret = code.clone();
                    if let Ok(pair) = tokio::task::spawn_blocking(move || {
                        receive_offerer(wire, &secret, purpose, key)
                    })
                    .await
                    .map_err(|_| Error::State)?
                    {
                        if Instant::now() >= end || flag.load(Ordering::Acquire) {
                            return Err(Error::CodeExpired);
                        }
                        return Ok(pair);
                    }
                    if attempt == 2 || Instant::now() >= end || flag.load(Ordering::Acquire) {
                        return Err(Error::CodeExpired);
                    }
                    wire = rejoin().await?;
                }
                Err(Error::CodeExpired)
            }
            .await;
            let _ = tx.send(result);
        });
        Ok((
            Self {
                endpoint,
                purpose,
                identity,
                end,
                pending: Pending {
                    stop,
                    ready: crate::waiting::Mutex::new(ready),
                },
            },
            text,
        ))
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn purpose(&self) -> u8 {
        self.purpose
    }

    pub fn identity(&self) -> &K {
        &self.identity
    }

    pub fn expired(&self) -> bool {
        Instant::now() >= self.end
    }

    pub fn poll(&self) -> Result<Option<Pairing>> {
        if self.expired() {
            return Err(Error::CodeExpired);
        }
        let guard = self.pending.ready.lock().map_err(|_| Error::State)?;
        match guard.try_recv() {
            Ok(result) => result.map(Some),
            Err(mpsc::TryRecvError::Empty) => Ok(None),
            Err(_) => Err(Error::CodeExpired),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::meeting::Server;

    /// A phone changes from Wi-Fi to mobile data while somebody types the code.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_code_outlives_a_lost_connection_to_the_meeting_point() -> Result<()> {
        let server = Server::bind(([127, 0, 0, 1], 0).into())?;
        let address = server.address();
        let (owner, guest) = (Identity::generate()?, Identity::generate()?);
        let (owner_key, guest_key) = (owner.public_key(), guest.public_key());
        let (invitation, code) = tokio::task::spawn_blocking(move || {
            Invitation::start(
                address.to_string(),
                [0; 8],
                2,
                SelectorPolicy::unrestricted(),
                owner,
                Duration::from_secs(60),
                None,
            )
        })
        .await
        .map_err(|_| Error::State)??;
        server.shutdown().await?;
        let server = Server::bind(address)?;
        let claim = tokio::task::spawn_blocking(move || {
            let end = Instant::now() + Duration::from_secs(20);
            loop {
                let endpoint = address.to_string();
                match claim_invite(&endpoint, [0; 8], code.clone(), 2, guest_key) {
                    Err(_) if Instant::now() < end => {
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    result => return result,
                }
            }
        });
        let end = Instant::now() + Duration::from_secs(25);
        let mut pairing = loop {
            if let Some(pairing) = invitation.poll()? {
                break pairing;
            }
            assert!(Instant::now() < end);
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        assert_eq!(pairing.peer, guest_key);
        tokio::task::spawn_blocking(move || pairing.confirm())
            .await
            .map_err(|_| Error::State)??;
        assert_eq!(claim.await.map_err(|_| Error::State)??.peer, owner_key);
        server.shutdown().await
    }
}
