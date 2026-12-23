//! Integration tests for bounded LAN gateway port mapping (PCP RFC 6887,
//! NAT-PMP RFC 6886, and UPnP-IGD) against local mock UDP/TCP gateways.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use leynet_host::host::portmap::{PortMapper, Protocol};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Mutex;

#[tokio::test]
async fn pcp_acquire_cache_renew_and_release() {
    let server = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind mock PCP server");
    let server_addr = match server.local_addr().expect("local_addr") {
        std::net::SocketAddr::V4(v4) => v4,
        std::net::SocketAddr::V6(_) => panic!("expected IPv4 socket"),
    };

    let local_ip = Ipv4Addr::new(192, 168, 1, 50);
    let local_port: u16 = 51820;
    let mapped_ext_ip = Ipv4Addr::new(203, 0, 113, 10);
    let mapped_ext_port: u16 = 44556;
    let granted_lifetime: u32 = 180;

    let requests: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let req_log = requests.clone();

    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 1200];
        // Expect 3 packets: acquire, renew, release.
        for _ in 0..3 {
            let Ok((n, peer)) = server.recv_from(&mut buf).await else {
                break;
            };
            let pkt = buf[..n].to_vec();
            req_log.lock().await.push(pkt.clone());
            assert_eq!(pkt.len(), 60, "PCP MAP request must be 60 bytes");
            assert_eq!(pkt[0], 2, "PCP version 2");
            assert_eq!(pkt[1], 1, "PCP MAP opcode");
            assert_eq!(&pkt[8..24], &local_ip.to_ipv6_mapped().octets());
            assert_eq!(pkt[36], 17, "UDP protocol");
            assert_eq!(
                u16::from_be_bytes(pkt[40..42].try_into().unwrap()),
                local_port
            );
            assert_eq!(
                &pkt[44..60],
                &Ipv4Addr::UNSPECIFIED.to_ipv6_mapped().octets()
            );

            let req_lifetime = u32::from_be_bytes(pkt[4..8].try_into().unwrap());
            let mut resp = [0u8; 60];
            resp[0] = 2;
            resp[1] = 0x81;
            resp[3] = 0; // SUCCESS
            let resp_lifetime = if req_lifetime == 0 {
                0
            } else {
                granted_lifetime
            };
            resp[4..8].copy_from_slice(&resp_lifetime.to_be_bytes());
            resp[8..12].copy_from_slice(&42u32.to_be_bytes()); // epoch
            resp[24..36].copy_from_slice(&pkt[24..36]); // echo nonce
            resp[36] = 17;
            resp[40..42].copy_from_slice(&local_port.to_be_bytes());
            let resp_ext_port = if req_lifetime == 0 {
                0
            } else {
                mapped_ext_port
            };
            resp[42..44].copy_from_slice(&resp_ext_port.to_be_bytes());
            resp[44..60].copy_from_slice(&mapped_ext_ip.to_ipv6_mapped().octets());
            let _ = server.send_to(&resp, peer).await;
        }
    });

    let mut mapper = PortMapper::with_endpoints(local_port, server_addr, None)
        .with_probe_timeout(Duration::from_millis(400));

    let t0 = Instant::now();
    let lease1 = mapper
        .poll(t0, Some(local_ip))
        .await
        .expect("PCP lease acquired");
    assert_eq!(lease1.protocol, Protocol::Pcp);
    assert_eq!(
        lease1.external,
        SocketAddrV4::new(mapped_ext_ip, mapped_ext_port)
    );
    assert_eq!(lease1.gateway, Ipv4Addr::LOCALHOST);
    assert_eq!(lease1.lifetime, Duration::from_secs(180));
    assert_eq!(lease1.expires_at, t0 + Duration::from_secs(180));
    assert_eq!(requests.lock().await.len(), 1);

    // Before renew_at (t0 + 90s): returns cached lease with zero network I/O.
    let lease_cached = mapper
        .poll(t0 + Duration::from_secs(45), Some(local_ip))
        .await
        .expect("cached PCP lease");
    assert_eq!(lease_cached, lease1);
    assert_eq!(requests.lock().await.len(), 1);

    // After renew_at (t0 + 90s): renews with the same 12-byte mapping nonce.
    let t_renew = t0 + Duration::from_secs(95);
    let lease2 = mapper
        .poll(t_renew, Some(local_ip))
        .await
        .expect("renewed PCP lease");
    assert_eq!(lease2.protocol, Protocol::Pcp);
    assert_eq!(lease2.expires_at, t_renew + Duration::from_secs(180));
    assert_eq!(requests.lock().await.len(), 2);

    // Release sends lifetime=0 with the same 12-byte mapping nonce.
    mapper.release().await;
    // Second release is a no-op.
    mapper.release().await;

    server_task.await.expect("mock PCP server exited cleanly");

    let recorded = requests.lock().await;
    assert_eq!(recorded.len(), 3);
    let acquire_nonce = &recorded[0][24..36];
    let renew_nonce = &recorded[1][24..36];
    let release_nonce = &recorded[2][24..36];
    assert_eq!(acquire_nonce, renew_nonce);
    assert_eq!(acquire_nonce, release_nonce);
    assert_eq!(
        u32::from_be_bytes(recorded[0][4..8].try_into().unwrap()),
        300
    );
    assert_eq!(
        u32::from_be_bytes(recorded[2][4..8].try_into().unwrap()),
        0,
        "PCP release must send lifetime = 0"
    );
    assert_eq!(
        u16::from_be_bytes(recorded[2][42..44].try_into().unwrap()),
        0,
        "PCP release must send suggested_external_port = 0"
    );
}

#[tokio::test]
async fn natpmp_fallback_on_pcp_unsupported_version_and_release() {
    let server = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind mock NAT-PMP server");
    let server_addr = match server.local_addr().expect("local_addr") {
        std::net::SocketAddr::V4(v4) => v4,
        std::net::SocketAddr::V6(_) => panic!("expected IPv4 socket"),
    };

    let local_ip = Ipv4Addr::new(192, 168, 10, 22);
    let local_port: u16 = 52000;
    let ext_ip = Ipv4Addr::new(203, 0, 113, 20);
    let ext_port: u16 = 52001;

    let pcp_hits = Arc::new(AtomicUsize::new(0));
    let natpmp_ext_hits = Arc::new(AtomicUsize::new(0));
    let natpmp_map_hits = Arc::new(AtomicUsize::new(0));
    let natpmp_release_hits = Arc::new(AtomicUsize::new(0));

    let pcp_hits_s = pcp_hits.clone();
    let natpmp_ext_s = natpmp_ext_hits.clone();
    let natpmp_map_s = natpmp_map_hits.clone();
    let natpmp_rel_s = natpmp_release_hits.clone();

    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 1200];
        // Expect: 1 PCP (UNSUPP_VERSION) + 2 NAT-PMP (acquire) + 2 NAT-PMP (renew) + 1 NAT-PMP (release) = 6 packets.
        for _ in 0..6 {
            let Ok((n, peer)) = server.recv_from(&mut buf).await else {
                break;
            };
            let pkt = &buf[..n];
            match pkt[0] {
                2 => {
                    // PCP v2 request -> reply with UNSUPP_VERSION (result code 1).
                    pcp_hits_s.fetch_add(1, Ordering::SeqCst);
                    let mut err = [0u8; 24];
                    err[0] = 2;
                    err[1] = 0x81;
                    err[3] = 1; // UNSUPP_VERSION
                    let _ = server.send_to(&err, peer).await;
                }
                0 if pkt.len() == 2 && pkt[1] == 0 => {
                    // NAT-PMP external address request.
                    natpmp_ext_s.fetch_add(1, Ordering::SeqCst);
                    let mut resp = [0u8; 12];
                    resp[0] = 0;
                    resp[1] = 128;
                    resp[2..4].copy_from_slice(&0u16.to_be_bytes());
                    resp[4..8].copy_from_slice(&100u32.to_be_bytes());
                    resp[8..12].copy_from_slice(&ext_ip.octets());
                    let _ = server.send_to(&resp, peer).await;
                }
                0 if pkt.len() == 12 && pkt[1] == 1 => {
                    // NAT-PMP UDP mapping request.
                    let int_port = u16::from_be_bytes(pkt[4..6].try_into().unwrap());
                    let req_ext_port = u16::from_be_bytes(pkt[6..8].try_into().unwrap());
                    let lifetime = u32::from_be_bytes(pkt[8..12].try_into().unwrap());
                    assert_eq!(int_port, local_port);

                    let mut resp = [0u8; 16];
                    resp[0] = 0;
                    resp[1] = 129;
                    resp[2..4].copy_from_slice(&0u16.to_be_bytes());
                    resp[4..8].copy_from_slice(&101u32.to_be_bytes());
                    resp[8..10].copy_from_slice(&int_port.to_be_bytes());
                    if lifetime == 0 {
                        assert_eq!(req_ext_port, 0);
                        natpmp_rel_s.fetch_add(1, Ordering::SeqCst);
                        resp[10..12].copy_from_slice(&0u16.to_be_bytes());
                        resp[12..16].copy_from_slice(&0u32.to_be_bytes());
                    } else {
                        natpmp_map_s.fetch_add(1, Ordering::SeqCst);
                        resp[10..12].copy_from_slice(&ext_port.to_be_bytes());
                        resp[12..16].copy_from_slice(&240u32.to_be_bytes());
                    }
                    let _ = server.send_to(&resp, peer).await;
                }
                other => panic!("unexpected packet version {other} len {n}"),
            }
        }
    });

    let mut mapper = PortMapper::with_endpoints(local_port, server_addr, None)
        .with_probe_timeout(Duration::from_millis(400));

    let t0 = Instant::now();
    let lease = mapper
        .poll(t0, Some(local_ip))
        .await
        .expect("NAT-PMP fallback lease");
    assert_eq!(lease.protocol, Protocol::NatPmp);
    assert_eq!(lease.external, SocketAddrV4::new(ext_ip, ext_port));
    assert_eq!(lease.lifetime, Duration::from_secs(240));
    assert_eq!(pcp_hits.load(Ordering::SeqCst), 1);
    assert_eq!(natpmp_ext_hits.load(Ordering::SeqCst), 1);
    assert_eq!(natpmp_map_hits.load(Ordering::SeqCst), 1);

    // Renewal prefers last working protocol (NAT-PMP) directly without re-probing PCP.
    let lease2 = mapper
        .poll(t0 + Duration::from_secs(125), Some(local_ip))
        .await
        .expect("NAT-PMP renewal");
    assert_eq!(lease2.protocol, Protocol::NatPmp);
    assert_eq!(pcp_hits.load(Ordering::SeqCst), 1);
    assert_eq!(natpmp_ext_hits.load(Ordering::SeqCst), 2);
    assert_eq!(natpmp_map_hits.load(Ordering::SeqCst), 2);

    mapper.release().await;
    server_task
        .await
        .expect("mock NAT-PMP server exited cleanly");
    assert_eq!(natpmp_release_hits.load(Ordering::SeqCst), 1);
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> String {
    let mut data = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).await.expect("read http header");
        assert!(n > 0, "unexpected EOF before HTTP headers");
        data.extend_from_slice(&chunk[..n]);
        if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let headers_str = std::str::from_utf8(&data[..header_end]).expect("utf8 headers");
    let content_length = headers_str
        .lines()
        .find_map(|line| {
            let (name, val) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| val.trim().parse::<usize>().expect("valid content-length"))
        })
        .unwrap_or(0);
    let total = header_end + 4 + content_length;
    while data.len() < total {
        let n = stream.read(&mut chunk).await.expect("read http body");
        assert!(n > 0, "unexpected EOF before HTTP body");
        data.extend_from_slice(&chunk[..n]);
    }
    String::from_utf8(data).expect("utf8 request")
}

#[tokio::test]
async fn upnp_igd_fallback_and_release() {
    // Silent UDP socket: PCP and NAT-PMP both time out and fall back to UPnP-IGD.
    let silent_udp = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind silent UDP");
    let silent_addr = match silent_udp.local_addr().expect("local_addr") {
        std::net::SocketAddr::V4(v4) => v4,
        std::net::SocketAddr::V6(_) => panic!("expected IPv4"),
    };

    // Mock HTTP UPnP-IGD server on 127.0.0.1:0.
    let http_listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind mock HTTP server");
    let http_port = http_listener.local_addr().expect("http local_addr").port();

    // Mock SSDP responder on 127.0.0.1:0.
    let ssdp_socket = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind mock SSDP socket");
    let ssdp_addr = match ssdp_socket.local_addr().expect("ssdp local_addr") {
        std::net::SocketAddr::V4(v4) => v4,
        std::net::SocketAddr::V6(_) => panic!("expected IPv4"),
    };

    let local_ip = Ipv4Addr::new(192, 168, 77, 15);
    let local_port: u16 = 53123;
    let ext_ip = Ipv4Addr::new(203, 0, 113, 30);

    let ssdp_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let (n, peer) = ssdp_socket
            .recv_from(&mut buf)
            .await
            .expect("recv M-SEARCH");
        let req = std::str::from_utf8(&buf[..n]).expect("utf8 SSDP");
        assert!(req.starts_with("M-SEARCH * HTTP/1.1\r\n"));
        assert!(req.contains("InternetGatewayDevice:1"));
        let reply = format!(
            "HTTP/1.1 200 OK\r\n\
             ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
             LOCATION: http://127.0.0.1:{http_port}/desc.xml\r\n\
             \r\n"
        );
        ssdp_socket
            .send_to(reply.as_bytes(), peer)
            .await
            .expect("send SSDP reply");
    });

    let soap_actions: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let soap_actions_s = soap_actions.clone();

    let http_task = tokio::spawn(async move {
        // Expect 4 HTTP exchanges: GET /desc.xml, AddPortMapping, GetExternalIPAddress, DeletePortMapping.
        for _ in 0..4 {
            let (mut stream, _) = http_listener.accept().await.expect("accept HTTP");
            let req = read_http_request(&mut stream).await;

            let body = if req.starts_with("GET /desc.xml ") {
                r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <deviceList>
      <device>
        <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
        <deviceList>
          <device>
            <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
            <serviceList>
              <service>
                <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
                <controlURL>/ctl/IPConn</controlURL>
              </service>
            </serviceList>
          </device>
        </deviceList>
      </device>
    </deviceList>
  </device>
</root>"#
                    .to_owned()
            } else if req.starts_with("POST /ctl/IPConn ") && req.contains("#AddPortMapping\"") {
                assert!(req.contains("<NewProtocol>UDP</NewProtocol>"));
                assert!(req.contains(&format!("<NewInternalPort>{local_port}</NewInternalPort>")));
                assert!(req.contains(&format!("<NewExternalPort>{local_port}</NewExternalPort>")));
                assert!(req.contains(&format!(
                    "<NewInternalClient>{local_ip}</NewInternalClient>"
                )));
                assert!(req.contains("<NewLeaseDuration>300</NewLeaseDuration>"));
                assert!(
                    req.contains("<NewPortMappingDescription>LeyNet</NewPortMappingDescription>")
                );
                soap_actions_s.lock().await.push("AddPortMapping".into());
                r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:AddPortMappingResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"/></s:Body></s:Envelope>"#.to_owned()
            } else if req.starts_with("POST /ctl/IPConn ")
                && req.contains("#GetExternalIPAddress\"")
            {
                soap_actions_s
                    .lock()
                    .await
                    .push("GetExternalIPAddress".into());
                format!(
                    r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetExternalIPAddressResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewExternalIPAddress>{ext_ip}</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>"#
                )
            } else if req.starts_with("POST /ctl/IPConn ") && req.contains("#DeletePortMapping\"") {
                assert!(req.contains("<NewProtocol>UDP</NewProtocol>"));
                assert!(req.contains(&format!("<NewExternalPort>{local_port}</NewExternalPort>")));
                soap_actions_s.lock().await.push("DeletePortMapping".into());
                r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:DeletePortMappingResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"/></s:Body></s:Envelope>"#.to_owned()
            } else {
                panic!("unexpected HTTP request:\n{req}");
            };

            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream
                .write_all(response.as_bytes())
                .await
                .expect("write HTTP response");
        }
    });

    let mut mapper = PortMapper::with_endpoints(local_port, silent_addr, Some(ssdp_addr))
        .with_probe_timeout(Duration::from_millis(150));

    let t0 = Instant::now();
    let lease = mapper
        .poll(t0, Some(local_ip))
        .await
        .expect("UPnP-IGD fallback lease");
    assert_eq!(lease.protocol, Protocol::UpnpIgd);
    assert_eq!(lease.external, SocketAddrV4::new(ext_ip, local_port));
    assert_eq!(lease.gateway, Ipv4Addr::LOCALHOST);
    assert_eq!(lease.lifetime, Duration::from_secs(300));

    // Cached before renew_at: no extra HTTP requests.
    let cached = mapper
        .poll(t0 + Duration::from_secs(60), Some(local_ip))
        .await
        .expect("cached UPnP lease");
    assert_eq!(cached, lease);

    mapper.release().await;

    ssdp_task.await.expect("SSDP task completed");
    http_task.await.expect("HTTP task completed");
    drop(silent_udp);

    assert_eq!(
        *soap_actions.lock().await,
        vec![
            "AddPortMapping".to_owned(),
            "GetExternalIPAddress".to_owned(),
            "DeletePortMapping".to_owned(),
        ]
    );
}

#[tokio::test]
async fn upnp_ssrf_mismatched_location_is_rejected_and_backs_off() {
    let silent_udp = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind silent UDP");
    let silent_addr = match silent_udp.local_addr().expect("local_addr") {
        std::net::SocketAddr::V4(v4) => v4,
        std::net::SocketAddr::V6(_) => panic!("expected IPv4"),
    };

    // Mock HTTP listener that MUST NEVER receive any connection.
    let http_listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind canary HTTP listener");
    let http_port = http_listener.local_addr().expect("http local_addr").port();
    let http_hits = Arc::new(AtomicUsize::new(0));
    let http_hits_s = http_hits.clone();
    let canary_task = tokio::spawn(async move {
        if let Ok((_stream, _)) = http_listener.accept().await {
            http_hits_s.fetch_add(1, Ordering::SeqCst);
        }
    });

    // Mock SSDP responder replies with mismatched LOCATION host (SSRF attempt).
    let ssdp_socket = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind mock SSDP");
    let ssdp_addr = match ssdp_socket.local_addr().expect("ssdp local_addr") {
        std::net::SocketAddr::V4(v4) => v4,
        std::net::SocketAddr::V6(_) => panic!("expected IPv4"),
    };
    let ssdp_hits = Arc::new(AtomicUsize::new(0));
    let ssdp_hits_s = ssdp_hits.clone();

    let ssdp_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        if let Ok((_, peer)) = ssdp_socket.recv_from(&mut buf).await {
            ssdp_hits_s.fetch_add(1, Ordering::SeqCst);
            let malicious = format!(
                "HTTP/1.1 200 OK\r\n\
                 ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
                 LOCATION: http://127.0.0.2:{http_port}/desc.xml\r\n\
                 \r\n"
            );
            let _ = ssdp_socket.send_to(malicious.as_bytes(), peer).await;
        }
    });

    let local_ip = Ipv4Addr::new(192, 168, 1, 88);
    let mut mapper = PortMapper::with_endpoints(54000, silent_addr, Some(ssdp_addr))
        .with_probe_timeout(Duration::from_millis(120));

    let t0 = Instant::now();
    assert!(mapper.poll(t0, Some(local_ip)).await.is_none());
    assert_eq!(ssdp_hits.load(Ordering::SeqCst), 1);
    assert_eq!(http_hits.load(Ordering::SeqCst), 0);

    // Within 30s backoff window: immediately returns None without probing again.
    let start = Instant::now();
    assert!(
        mapper
            .poll(t0 + Duration::from_secs(10), Some(local_ip))
            .await
            .is_none()
    );
    assert!(
        start.elapsed() < Duration::from_millis(50),
        "backoff poll should return immediately without network I/O"
    );
    assert_eq!(ssdp_hits.load(Ordering::SeqCst), 1);
    assert_eq!(http_hits.load(Ordering::SeqCst), 0);

    canary_task.abort();
    let _ = ssdp_task.await;
    drop(silent_udp);
}

#[tokio::test]
async fn local_ipv4_change_invalidates_lease_and_reprobes() {
    let server = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind mock PCP server");
    let server_addr = match server.local_addr().expect("local_addr") {
        std::net::SocketAddr::V4(v4) => v4,
        std::net::SocketAddr::V6(_) => panic!("expected IPv4"),
    };

    let local_port: u16 = 55111;
    let ip_a = Ipv4Addr::new(192, 168, 1, 10);
    let ip_b = Ipv4Addr::new(10, 0, 5, 20);
    let ext_a = Ipv4Addr::new(203, 0, 113, 41);
    let ext_b = Ipv4Addr::new(203, 0, 113, 42);

    let seen_clients: Arc<Mutex<Vec<Ipv4Addr>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_s = seen_clients.clone();

    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 1200];
        for ext_ip in [ext_a, ext_b] {
            let (n, peer) = server.recv_from(&mut buf).await.expect("recv PCP");
            let pkt = &buf[..n];
            let client_v6 = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[8..24]).unwrap());
            let client_v4 = client_v6.to_ipv4_mapped().expect("mapped ipv4");
            seen_s.lock().await.push(client_v4);

            let mut resp = [0u8; 60];
            resp[0] = 2;
            resp[1] = 0x81;
            resp[3] = 0;
            resp[4..8].copy_from_slice(&300u32.to_be_bytes());
            resp[24..36].copy_from_slice(&pkt[24..36]);
            resp[36] = 17;
            resp[40..42].copy_from_slice(&local_port.to_be_bytes());
            resp[42..44].copy_from_slice(&local_port.to_be_bytes());
            resp[44..60].copy_from_slice(&ext_ip.to_ipv6_mapped().octets());
            let _ = server.send_to(&resp, peer).await;
        }
    });

    let mut mapper = PortMapper::with_endpoints(local_port, server_addr, None)
        .with_probe_timeout(Duration::from_millis(300));

    let t0 = Instant::now();
    let lease_a = mapper.poll(t0, Some(ip_a)).await.expect("lease A");
    assert_eq!(*lease_a.external.ip(), ext_a);

    // Only 5s later, local_ipv4 changes -> cached lease invalidated, immediate re-probe!
    let lease_b = mapper
        .poll(t0 + Duration::from_secs(5), Some(ip_b))
        .await
        .expect("lease B");
    assert_eq!(*lease_b.external.ip(), ext_b);

    server_task.await.expect("server completed");
    assert_eq!(*seen_clients.lock().await, vec![ip_a, ip_b]);
}
