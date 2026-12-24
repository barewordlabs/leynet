//! PostgreSQL serializes lease changes and grants. Read only a complete
//! committed generation. Never retry an ambiguous admission or revocation.

use std::sync::Arc;
use std::time::Duration;

use super::{Grant, State};
use leynet_host::{Fence, LeaseStart};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tokio::time::timeout;
use tokio_postgres::config::SslMode;
use tokio_postgres::{Client, Row};
use tokio_postgres_rustls::MakeRustlsConnect;

use crate::config::{Config, private_file};
use crate::{Failure, Result};

const DATABASE_TIMEOUT: Duration = Duration::from_secs(2);
// The DB owns eight seconds. Start the shorter service grant *before*
// submitting SQL, so a late response can never extend the local deadline.
const LOCAL_GRANT: Duration = Duration::from_secs(5);

pub struct Store {
    client: Client,
    cluster: String,
    role: &'static str,
}

async fn bounded<T>(
    op: impl Future<Output = std::result::Result<T, tokio_postgres::Error>>,
) -> Result<T> {
    timeout(DATABASE_TIMEOUT, op)
        .await
        .map_err(|_| Failure::Database)?
        .map_err(|_| Failure::Database)
}

impl Store {
    pub async fn connect(cfg: &Config) -> Result<Self> {
        let db = cfg.database.as_ref().ok_or(Failure::Config)?;
        let mut config = tokio_postgres::Config::new();
        config
            .host(&db.host)
            .port(db.port)
            .user(&db.user)
            .dbname(&db.name)
            .application_name("leynetd")
            .options("-c statement_timeout=1800 -c lock_timeout=1000 -c search_path=pg_catalog")
            .connect_timeout(DATABASE_TIMEOUT);
        if let Some(path) = &db.password_file {
            let password = private_file(path, 4096)?;
            let trimmed = password
                .strip_suffix(b"\r\n")
                .or_else(|| password.strip_suffix(b"\n"))
                .unwrap_or(&password);
            config.password(trimmed);
        }
        let mut roots = rustls::RootCertStore::empty();
        if db.host.starts_with('/') {
            if db.ca_file.is_some() {
                return Err(Failure::Config);
            }
            config.ssl_mode(SslMode::Disable);
        } else {
            config.ssl_mode(SslMode::Require);
            if let Some(file) = &db.ca_file {
                for cert in CertificateDer::pem_file_iter(file).map_err(|_| Failure::Tls)? {
                    roots
                        .add(cert.map_err(|_| Failure::Tls)?)
                        .map_err(|_| Failure::Tls)?;
                }
                if roots.is_empty() {
                    return Err(Failure::Tls);
                }
            } else {
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            }
        }
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| Failure::Tls)?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let (client, connection) = bounded(config.connect(MakeRustlsConnect::new(tls))).await?;
        tokio::spawn(async move {
            if connection.await.is_err() {
                tracing::warn!(event = "database_disconnected");
            }
        });
        Ok(Self {
            client,
            cluster: cfg.cluster.clone(),
            role: cfg.role(),
        })
    }

    pub async fn insert(&self, sealed: &[u8], enabled: bool) -> Result<()> {
        let changed = bounded(self.client.execute(
            "INSERT INTO leynet.instances (cluster,role,sealed,enabled,format_version) VALUES ($1,$2,$3,$4,1)
             ON CONFLICT (cluster,role) DO NOTHING",
            &[&self.cluster, &self.role, &sealed, &enabled],
        ))
        .await?;
        if changed != 1 {
            return Err(Failure::Conflict);
        }
        Ok(())
    }

    pub async fn load(&self) -> Result<State> {
        let row: Row = bounded(self.client.query_opt(
            "SELECT epoch,revision,sealed,enabled,format_version FROM leynet.instances WHERE cluster=$1 AND role=$2",
            &[&self.cluster, &self.role],
        ))
        .await?
        .ok_or(Failure::Missing)?;
        if row.try_get::<_, i16>(4).map_err(|_| Failure::Database)? != 1 {
            return Err(Failure::Database);
        }
        let state = State {
            epoch: row.try_get(0).map_err(|_| Failure::Database)?,
            revision: row.try_get(1).map_err(|_| Failure::Database)?,
            sealed: row.try_get(2).map_err(|_| Failure::Database)?,
            enabled: row.try_get(3).map_err(|_| Failure::Database)?,
        };
        state.validate(self.role)?;
        Ok(state)
    }

    pub async fn activate(&self, state: &State) -> Result<()> {
        let changed = bounded(self.client.execute(
            "UPDATE leynet.instances SET enabled=true WHERE cluster=$1 AND role=$2 AND format_version=1 AND NOT enabled
             AND sealed=$3 AND epoch=0 AND revision=0",
            &[&self.cluster, &self.role, &state.sealed],
        ))
        .await?;
        if changed != 1 {
            return Err(Failure::Conflict);
        }
        Ok(())
    }

    pub async fn acquire(&self, state: &State) -> Result<Option<Grant>> {
        let start = LeaseStart::now();
        let row = bounded(self.client.query_opt(
            "UPDATE leynet.instances SET epoch=epoch+1,expires=clock_timestamp()+interval '8 seconds'
             WHERE cluster=$1 AND role=$2 AND format_version=1 AND epoch=$3 AND revision=$4 AND enabled
             AND expires<=clock_timestamp() RETURNING epoch",
            &[&self.cluster, &self.role, &state.epoch, &state.revision],
        ))
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let epoch = row.try_get(0).map_err(|_| Failure::Database)?;
        let fence = Fence::leased(start, LOCAL_GRANT);
        if !fence.valid() {
            return Err(Failure::Fenced);
        }
        Ok(Some(Grant { epoch, fence }))
    }

    pub async fn renew(&self, grant: &Grant) -> Result<()> {
        if !grant.fence.valid() {
            return Err(Failure::Fenced);
        }
        let start = LeaseStart::now();
        let changed = bounded(self.client.execute(
            "UPDATE leynet.instances SET expires=clock_timestamp()+interval '8 seconds'
             WHERE cluster=$1 AND role=$2 AND format_version=1 AND epoch=$3 AND enabled AND expires>clock_timestamp()",
            &[&self.cluster, &self.role, &grant.epoch],
        ))
        .await?;
        if changed != 1 || !grant.fence.renew(start) {
            return Err(Failure::Fenced);
        }
        Ok(())
    }

    pub async fn save(&self, epoch: i64, revision: i64, sealed: &[u8]) -> Result<()> {
        let changed = bounded(self.client.execute(
            "UPDATE leynet.instances SET revision=revision+1,sealed=$5
             WHERE cluster=$1 AND role=$2 AND format_version=1 AND epoch=$3 AND revision=$4 AND enabled AND expires>clock_timestamp()",
            &[&self.cluster, &self.role, &epoch, &revision, &sealed],
        ))
        .await?;
        if changed != 1 {
            return Err(Failure::Fenced);
        }
        Ok(())
    }

    pub async fn release(&self, grant: &Grant) -> Result<()> {
        grant.fence.revoke();
        bounded(self.client.execute(
            "UPDATE leynet.instances SET expires='-infinity' WHERE cluster=$1 AND role=$2 AND format_version=1 AND epoch=$3",
            &[&self.cluster, &self.role, &grant.epoch],
        ))
        .await?;
        Ok(())
    }
}
