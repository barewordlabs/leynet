//! Operational controls shared by Rust and the native bindings.
use super::*;
use serde::Serialize;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct NetworkConditions {
    /// Increase on an interface change. Older notifications are rejected.
    pub generation: u64,
    pub metered: u8,
    pub low_battery: bool,
    pub thermal_pressure: bool,
    pub background: bool,
    /// Background, normal, interactive. Zero inherits the scheduler.
    pub weights: [u8; 3],
    /// Bit i permits opening channel kind i, subject to the original policy.
    pub channel_kinds: u8,
}
impl Default for NetworkConditions {
    fn default() -> Self {
        Self {
            generation: 0,
            metered: 0,
            low_battery: false,
            thermal_pressure: false,
            background: false,
            weights: [0; 3],
            channel_kinds: u8::MAX,
        }
    }
}
impl NetworkConditions {
    pub(super) fn paths(self, mut base: crate::PathPreferences) -> crate::PathPreferences {
        base.metered |= self.metered;
        base.low_power |= self.low_battery || self.thermal_pressure || self.background;
        if self.thermal_pressure {
            base.history = base.history.min(32);
        } else if self.background || self.low_battery {
            base.history = base.history.min(64);
        }
        base
    }
    pub(super) fn ceiling(self, manual: u32, budget: ResourceBudget) -> u32 {
        let part = budget.sustained_bytes_per_second;
        let maximum = if self.thermal_pressure {
            part / 8
        } else if self.background && self.low_battery {
            part / 4
        } else if self.background || self.low_battery {
            part / 2
        } else {
            budget.bytes_per_second
        };
        let cap = if manual == 0 { maximum } else { manual };
        cap.min(maximum.max(16384))
    }
    pub(super) fn scheduler(self) -> u32 {
        let [bg, normal, interactive] = self.weights;
        u32::from_le_bytes([bg, normal, interactive, self.channel_kinds])
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Jobs,
    JobLeases,
    ProfileBytes,
    Archive,
    WriterStreams,
    Channels,
    PeerChannels,
    WriteTickets,
    InFlightBytes,
    TopicRows,
    TopicBytes,
    ReaderLag,
    PathHistory,
}
#[derive(Debug, Serialize)]
pub struct ResourceUse {
    pub resource: ResourceKind,
    pub peer: Option<String>,
    pub topic: Option<String>,
    pub used: usize,
    pub limit: usize,
    pub saturated: bool,
    pub action: &'static str,
}
impl ResourceUse {
    pub(super) fn new(
        resource: ResourceKind,
        peer: Option<String>,
        topic: Option<String>,
        used: usize,
        limit: usize,
        action: &'static str,
    ) -> Self {
        Self {
            resource,
            peer,
            topic,
            used,
            limit,
            saturated: limit != 0 && used >= limit,
            action,
        }
    }
}

impl LeyNet {
    /// Apply a platform signal without replacing existing transports or weakening policy.
    pub fn set_conditions(&self, conditions: NetworkConditions) -> Result<()> {
        if conditions.metered > 7 || conditions.weights.iter().any(|&n| n > 16) {
            return Err(Error::Configuration);
        }
        let mut s = self.lock()?;
        if conditions.generation < s.conditions.generation {
            return Err(Error::Superseded);
        }
        if conditions == s.conditions {
            return Ok(());
        }
        if s.carrier.is_some() || s.host.config().policy != crate::HostPolicy::Standard {
            return Err(Error::Denied);
        }
        let changed = conditions.generation != s.conditions.generation;
        let preferences = conditions.paths(s.preferences);
        if changed || preferences != s.host.preferences {
            s.host.set_path_preferences(preferences)?;
        }
        self.runtime
            .apply_conditions(conditions, s.manual_rate, changed)?;
        let reopened = s.conditions.channel_kinds & 1 == 0 && conditions.channel_kinds & 1 != 0;
        s.conditions = conditions;
        if changed || reopened {
            self.runtime.wake_recovery();
        }
        self.runtime.changes.send_replace(());
        drop(s);
        self.runtime.record(
            "conditions_changed",
            "Inspect effective rate, path limits and peer pressure after a platform change.",
        );
        Ok(())
    }
    /// Detailed report for a local administrator. Contains peer IDs and topic names.
    /// Collect locks in separate stages so topic processing never waits on itself.
    pub async fn resources(&self) -> Result<Vec<ResourceUse>> {
        let net = self.clone();
        blocking(move || {
            use ResourceKind::*;
            let pressure = net.pressure()?;
            let (topics, mut rows) = {
                let s = net.lock()?;
                let logs = s
                    .broadcasts
                    .iter()
                    .filter_map(|(name, l)| l.upgrade().map(|l| (name.clone(), l)))
                    .collect::<Vec<_>>();
                (logs, s.store.resource_rows(&s.busy)?)
            };
            let global = |resource, used, limit, action| {
                ResourceUse::new(resource, None, None, used, limit, action)
            };
            rows.extend([
                global(
                    Channels,
                    pressure.active_channels,
                    pressure.channel_limit,
                    "Close idle channels or wait for outstanding opens.",
                ),
                global(
                    PathHistory,
                    pressure.paths.tracked,
                    pressure.paths.limit,
                    "Cold measurements are evicted automatically.",
                ),
            ]);
            net.runtime.flow_resources(&mut rows)?;
            for (name, log) in topics {
                log.lock()
                    .map_err(|_| Error::State)?
                    .resources(&name, &mut rows)?;
            }
            Ok(rows)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_restricted_device_leaves_the_pace_to_a_fixed_rate() {
        const MIB: u32 = 1024 * 1024;
        let plain = NetworkConditions::default();
        let with = |background, low_battery, thermal_pressure| NetworkConditions {
            background,
            low_battery,
            thermal_pressure,
            ..plain
        };
        for (profile, sustained) in [
            (DeploymentProfile::Constrained, 1),
            (DeploymentProfile::Mobile, 8),
            (DeploymentProfile::Desktop, 64),
            (DeploymentProfile::Server, 128),
        ] {
            let budget = profile.budget();
            let ceiling = |c: NetworkConditions, manual| c.ceiling(manual, budget);
            assert_eq!(ceiling(plain, 0), budget.bytes_per_second);
            assert_eq!(ceiling(with(true, false, false), 0), sustained * MIB / 2);
            assert_eq!(ceiling(with(false, true, false), 0), sustained * MIB / 2);
            assert_eq!(ceiling(with(true, true, false), 0), sustained * MIB / 4);
            assert_eq!(ceiling(with(true, true, true), 0), sustained * MIB / 8);
            // A manual limit can only lower the rate.
            assert_eq!(ceiling(plain, 20_000), 20_000);
            assert_eq!(ceiling(with(false, false, true), 20_000), 20_000);
            assert_eq!(
                ceiling(with(false, false, true), u32::MAX),
                sustained * MIB / 8
            );
            assert!(budget.bytes_per_second >= budget.sustained_bytes_per_second);
        }
        // A gigabit network carries about 110 MiB/s.
        for fast in [DeploymentProfile::Mobile, DeploymentProfile::Desktop] {
            assert!(fast.budget().bytes_per_second > 110 * MIB);
        }
    }
}
