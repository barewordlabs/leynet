//! One active data plane per service. A standby holds no live peer sockets.
//! Renewal runs separately from potentially blocking user invitations.

use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use leynet_host::meeting::{Reflector, Switch};
use leynet_host::{Fence, Host};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

use crate::config::{Config, ReloadableCertResolver, Service};
use crate::control::{Active, Monitor};
use crate::identity::{Owner, Vault};
use crate::owner::Resident;
use crate::store::{Grant, State, Store};
use crate::{Failure, Result};

enum Prepared {
    Owner(Vault, Owner),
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
            Ok(Prepared::Owner(vault, owner))
        }
        Service::Relay { tls, limits, .. } => Ok(Prepared::Relay(
            Switch::new(*limits)?,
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
    let (task, drain, admin, traffic, tls_resolver) = match prepared {
        Prepared::Owner(vault, profile) => {
            let owner = Resident::prepare(
                profile,
                vault,
                &cfg.service,
                fence.clone(),
                db,
                monitor.clone(),
            )?;
            let (tx, rx) = mpsc::channel(8);
            (
                tokio::task::spawn_blocking(move || owner.run(rx)),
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
                Some((cfg, resolver)) => (Some(cfg), Some(resolver)),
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
            _ = &mut process.task => break Err(Failure::Fenced),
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
