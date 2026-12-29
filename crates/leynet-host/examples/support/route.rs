struct NoLan;
impl leynet_host::LocalIpProvider for NoLan {
    fn local_ipv4(&self) -> Option<std::net::Ipv4Addr> {
        None
    }
}

pub fn config(relay_only: bool) -> leynet_host::HostConfig {
    let mut config = leynet_host::HostConfig::default();
    if relay_only {
        config.local_ip_provider = std::sync::Arc::new(NoLan);
        // None enables automatic reflection when the meeting is a hostname.
        config.stun = Some(String::new());
    }
    config
}
