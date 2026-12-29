//! One active data plane per service. A standby holds no live peer sockets.
//! Renewal runs separately from potentially blocking user invitations.

use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use leynet_host::meeting::{Passes, Reflector, Switch};
use leynet_host::{Fence, Host};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

use crate::config::{Config, ReloadableCertResolver, Service};
use crate::control::{Active, Monitor};
use crate::identity::{Owner, Vault};
use crate::owner::{Resident, TopicPlan};
use crate::store::{Grant, State, Store};
use crate::{Failure, Result};

enum Prepared {
    Owner(Vault, Owner, Option<Box<TopicPlan>>),
    Relay(
        Switch,
        Option<(Arc<rustls::ServerConfig>, Arc<ReloadableCertResolver>)>,
    ),
}

fn prepare(cfg: &Config, state: &State) -> Result<Prepared> {
    if !state.enabled {
        return Err(Failure::Missing);
    }
    match &cfg.service {
        Service::Owner { gateway, .. } => {
            let vault = Vault::open(cfg)?;
            let owner = vault.unseal(state)?;
            let topics = TopicPlan::prepare(&vault, &owner, &cfg.service)?.map(Box::new);
            let host_cfg = cfg.service.owner_host_config()?;
            let _host = Host::resident(
                *owner.key,
                owner.profiles.clone(),
                host_cfg,
                Fence::default(),
            )?;
            if gateway.is_some_and(|s| {
                s.port() == 0
                    || !matches!(
                        s.ip().to_canonical(),
                        std::net::IpAddr::V4(ip) if ip.is_private() || ip.is_link_local() || ip.is_loopback()
                    )
            }) {
                return Err(Failure::Config);
            }
            Ok(Prepared::Owner(vault, owner, topics))
        }
        Service::Relay {
            tls,
            limits,
            pass_keys,
            blocked_holders,
            ..
        } => Ok(Prepared::Relay(
            Switch::with_passes(*limits, Passes::from_text(pass_keys, blocked_holders)?)?,
            tls.as_ref().map(|p| p.build()).transpose()?,
        )),
    }
}

pub async fn check(cfg: &Config) -> Result<()> {
    cfg.socket()?;
    #[cfg(windows)]
    let _directory = crate::windows::directory(&cfg.run_dir)?;
    let db = Store::connect(cfg).await?;
    prepare(cfg, &db.load().await?)?;
    Ok(())
}

struct Process {
    task: JoinHandle<Result<()>>,
    drain: Option<Switch>,
}

fn start(
    cfg: &Config,
    prepared: Prepared,
    grant: &Grant,
    db: Arc<Store>,
    monitor: Arc<Monitor>,
) -> Result<Process> {
    let fence = grant.fence.clone();
    let (task, initialized, drain, admin, traffic, tls_resolver) = match prepared {
        Prepared::Owner(vault, profile, topics) => {
            let owner = Resident::prepare(
                profile,
                vault,
                &cfg.service,
                topics.map(|plan| *plan),
                fence.clone(),
                db,
                monitor.clone(),
            )?;
            let initialized = owner.topic_readiness();
            let (tx, rx) = mpsc::channel(8);
            (
                tokio::task::spawn_blocking(move || owner.run(rx)),
                initialized,
                None,
                Some(tx),
                None,
                None,
            )
        }
        Prepared::Relay(switch, tls) => {
            let Service::Relay {
                listen,
                stun_listen,
                ..
            } = cfg.service
            else {
                return Err(Failure::Config);
            };
            let listener = TcpListener::bind(listen)?;
            let reflector = stun_listen.map(Reflector::bind).transpose()?;
            let traffic = switch.traffic();
            let (guard, runner) = (fence.clone(), switch.clone());
            let (tls_cfg, tls_resolver) = match tls {
                Some((cfg, resolver)) => {
                    // A standby can wait for longer than its certificate lasts,
                    // and nothing tells it of a new one.
                    monitor.refresh(&resolver);
                    (Some(cfg), Some(resolver))
                }
                None => (None, None),
            };
            (
                tokio::spawn(async move {
                    if let Some(reflector) = reflector {
                        // Ends with the same fence as the switch.
                        tokio::spawn(reflector.serve(guard.clone()));
                    }
                    Ok(runner.serve(listener, tls_cfg, guard).await?)
                }),
                None,
                Some(switch),
                None,
                Some(traffic),
                tls_resolver,
            )
        }
    };
    #[cfg(not(unix))]
    drop(tls_resolver);
    monitor.publish(Some(Active {
        fence,
        initialized,
        admin,
        traffic,
        #[cfg(unix)]
        tls: tls_resolver,
    }))?;
    monitor.acquisitions.fetch_add(1, Relaxed);
    tracing::info!(
        event = "active",
        role = cfg.role(),
        epoch = grant.epoch,
        revision = monitor.revision.load(Relaxed)
    );
    Ok(Process { task, drain })
}

async fn lead(
    cfg: &Config,
    mut process: Process,
    grant: Grant,
    db: &Store,
    monitor: &Monitor,
    stop: &mut watch::Receiver<bool>,
) -> Result<()> {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tick.tick().await;
    let reason = loop {
        tokio::select! {
            _ = stop.changed() => break Ok(()),
            _ = tick.tick() => if let Err(e) = db.renew(&grant).await { break Err(e) },
            result = &mut process.task => break Err(match result {
                Ok(Err(error @ (Failure::Topics | Failure::Full))) => error,
                _ => Failure::Fenced,
            }),
        }
    };
    monitor.publish(None)?;
    let shutting_down = reason.is_ok();
    if shutting_down && let Some(switch) = process.drain {
        switch.drain();
        // Withdraw readiness before closing existing connections. Total
        // drain is shorter than the client's reconnect/idle window.
        for _ in 0..20 {
            if switch.traffic().connected.load(Relaxed) == 0 || !grant.fence.valid() {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
    }
    grant.fence.revoke();
    monitor.members.store(0, Relaxed);
    monitor.online.store(0, Relaxed);
    tracing::info!(event = "inactive", role = cfg.role(), epoch = grant.epoch);
    if !process.task.is_finished()
        && timeout(Duration::from_secs(2), &mut process.task)
            .await
            .is_err()
    {
        process.task.abort();
        return Err(Failure::Fenced);
    }
    // Only expedite a clean, quiesced handoff. On loss the backend
    // provides a safety interval before another process can take over.
    if shutting_down {
        db.release(&grant).await?
    }
    reason
}

async fn compete(
    cfg: &Config,
    monitor: &Arc<Monitor>,
    stop: &mut watch::Receiver<bool>,
) -> Result<()> {
    let db = Arc::new(Store::serving(cfg).await?);
    #[cfg(feature = "raft")]
    {
        *monitor.store.lock().map_err(|_| Failure::Fenced)? = Arc::downgrade(&db);
    }
    let mut state = db.load().await?;
    let mut prepared = prepare(cfg, &state)?;
    tracing::info!(event = "standby", role = cfg.role());
    while !*stop.borrow() {
        monitor.epoch.store(state.epoch, Relaxed);
        monitor.revision.store(state.revision, Relaxed);
        if let Some(grant) = db.acquire(&state).await? {
            if *stop.borrow() {
                db.release(&grant).await?;
                return Ok(());
            }
            monitor.epoch.store(grant.epoch, Relaxed);
            let service = start(cfg, prepared, &grant, db.clone(), monitor.clone())?;
            return lead(cfg, service, grant, &db, monitor, stop).await;
        }
        tokio::select! {
            _ = stop.changed() => return Ok(()),
            _ = sleep(Duration::from_secs(1)) => (),
        }
        let next = db.load().await?;
        if !next.enabled || next.sealed != state.sealed || next.revision != state.revision {
            prepared = prepare(cfg, &next)?;
        }
        state = next;
    }
    Ok(())
}

fn retryable(error: &Failure) -> bool {
    #[cfg(feature = "postgres")]
    if matches!(error, Failure::Database) {
        return true;
    }
    matches!(error, Failure::Fenced)
}

pub async fn run(
    cfg: Arc<Config>,
    monitor: Arc<Monitor>,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let mut failures = 0u32;
    while !*stop.borrow() {
        let result = compete(&cfg, &monitor, &mut stop).await;
        monitor.publish(None)?;
        match result {
            Ok(()) => return Ok(()),
            Err(e) if retryable(&e) => {
                monitor.errors.fetch_add(1, Relaxed);
                failures = failures.saturating_add(1);
                if failures.is_power_of_two() {
                    tracing::warn!(event = "waiting_for_lease", failures, reason = %e);
                }
                if *stop.borrow() {
                    return Ok(());
                }
                tokio::select! {
                    _ = stop.changed() => return Ok(()),
                    _ = sleep(Duration::from_secs(1)) => (),
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    /// One value in the encoding of certificates.
    fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
        let body = parts.concat();
        let size = u16::try_from(body.len()).unwrap().to_be_bytes();
        let head = match size {
            [0, n] if n < 0x80 => vec![tag, n],
            [0, n] => vec![tag, 0x81, n],
            [high, low] => vec![tag, 0x82, high, low],
        };
        [head, body].concat()
    }

    fn pem(what: &str, data: &[u8]) -> String {
        const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut text = format!("-----BEGIN {what}-----\n");
        for line in data.chunks(48) {
            for three in line.chunks(3) {
                let at = |n: usize| u32::from(three.get(n).copied().unwrap_or(0));
                let bits = at(0) << 16 | at(1) << 8 | at(2);
                for n in 0..4 {
                    let digit = (bits >> (18 - 6 * n) & 63) as usize;
                    let used = n <= three.len();
                    text.push(if used { DIGITS[digit].into() } else { '=' });
                }
            }
            text.push('\n');
        }
        text + &format!("-----END {what}-----\n")
    }

    /// A new certificate and its key. The openssl program must not make them here:
    /// while a program starts, it holds the locks that other tests just gave up.
    fn make(name: &str) -> [String; 2] {
        use aws_lc_rs::{rand::SystemRandom, signature::*};
        const EC_KEY: &[u8] = &[6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1];
        const P256: &[u8] = &[6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];
        const ECDSA_SHA256: &[u8] = &[6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2];
        const COMMON_NAME: &[u8] = &[6, 3, 0x55, 4, 3];
        const OTHER_NAMES: &[u8] = &[6, 3, 0x55, 0x1d, 0x11];
        let (random, kind) = (SystemRandom::new(), &ECDSA_P256_SHA256_ASN1_SIGNING);
        let private = EcdsaKeyPair::generate_pkcs8(kind, &random).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(kind, private.as_ref()).unwrap();
        let algorithm = der(0x30, &[ECDSA_SHA256]);
        let common = der(0x30, &[COMMON_NAME, &der(0x0c, &[name.as_bytes()])]);
        let subject = der(0x30, &[&der(0x31, &[&common])]);
        let (from, to) = (b"260101000000Z", b"490101000000Z");
        let valid = der(0x30, &[&der(0x17, &[from]), &der(0x17, &[to])]);
        let point = der(3, &[&[0], key.public_key().as_ref()]);
        let public = der(0x30, &[&der(0x30, &[EC_KEY, P256]), &point]);
        let names = der(0x30, &[&der(0x82, &[name.as_bytes()])]);
        let names = der(0x30, &[OTHER_NAMES, &der(4, &[&names])]);
        let content = der(
            0x30,
            &[
                // Version 3, number 1.
                &[0xa0, 3, 2, 1, 2, 2, 1, 1],
                &algorithm,
                &subject,
                &valid,
                &subject,
                &public,
                &der(0xa3, &[&der(0x30, &[&names])]),
            ],
        );
        let signature = key.sign(&random, &content).unwrap();
        let signature = der(3, &[&[0], signature.as_ref()]);
        let certificate = der(0x30, &[&content, &algorithm, &signature]);
        [
            pem("CERTIFICATE", &certificate),
            pem("PRIVATE KEY", private.as_ref()),
        ]
    }

    fn install(folder: &Path, pair: [&str; 2]) -> Result<()> {
        for (name, text) in ["relay.crt", "relay.key"].into_iter().zip(pair) {
            let path = folder.join(name);
            std::fs::write(&path, text)?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    /// The certificate that a relay uses once it takes over, if the files change
    /// from `old` to `now` while it is a standby.
    async fn after_waiting(old: [&str; 2], now: [&str; 2]) -> Result<(Vec<u8>, u64)> {
        let tmp = tempfile::tempdir()?;
        let folder = tmp.path();
        std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700))?;
        install(folder, old)?;
        let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
        let file = folder.join("relay.json");
        let tls = serde_json::json!({
            "certificate": folder.join("relay.crt"),
            "private_key": folder.join("relay.key"),
        });
        let config = serde_json::json!({
            "cluster": "one",
            "run_dir": folder,
            "health": "127.0.0.1:9111",
            "service": {"role": "relay", "listen": format!("127.0.0.1:{port}"), "tls": tls},
        });
        std::fs::write(&file, config.to_string())?;
        let cfg = Config::read(&file)?;
        let db = Arc::new(Store::connect(&cfg).await?);
        db.insert(&[], true).await?;
        let state = db.load().await?;
        let prepared = prepare(&cfg, &state)?;
        let Prepared::Relay(_, Some((_, certificate))) = &prepared else {
            return Err(Failure::Tls);
        };
        let certificate = certificate.clone();

        install(folder, now)?;
        let monitor = Arc::new(Monitor::default());
        let grant = db.acquire(&state).await?.ok_or(Failure::Fenced)?;
        let process = start(&cfg, prepared, &grant, db.clone(), monitor.clone())?;
        process.task.abort();
        Ok((certificate.certificate(), monitor.errors.load(Relaxed)))
    }

    #[tokio::test]
    async fn a_standby_takes_over_with_the_certificate_of_that_moment() -> Result<()> {
        let made = ["old", "new"].map(make);
        let [old, new] = made
            .each_ref()
            .map(|pair| pair.each_ref().map(String::as_str));
        let [before, after] = [old, new].map(|[certificate, _]| {
            let certificate = CertificateDer::from_pem_slice(certificate.as_bytes());
            certificate.unwrap().to_vec()
        });
        assert_eq!(after_waiting(old, new).await?, (after, 0));
        // A renewal that is not complete, and one that left nothing to read.
        let half = [new[0], old[1]];
        assert_eq!(after_waiting(old, half).await?, (before.clone(), 1));
        assert_eq!(after_waiting(old, ["", ""]).await?, (before, 1));
        Ok(())
    }
}
