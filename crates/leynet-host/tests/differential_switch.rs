//! Differential conformance suite driving BOTH:
//! 1. Rust `leynet_host::meeting::Switch` (live loopback WebSocket server)
//! 2. Cloudflare Worker `infra/cloudflare/src/switch.mjs` (`MeetingSwitchCore`)
//!
//! Executes identical 48-byte `LNR1`, 4-step `LNJ1`, and `LNM1` frame sequences
//! against both implementations and asserts byte-for-byte identical protocol
//! responses, isolation, wrap-around, and rejection decisions.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use leynet_host::Result;
use leynet_host::config::app_domain_from_namespace;
use leynet_host::meeting::{Limits, Server, Wire};
use leynet_host::rendezvous::{
    JOIN_MAGIC, KIND_DATA, KIND_RENDEZVOUS, ROLE_JOINER, ROLE_OFFERER, ROLE_RESERVE, Registration,
    SelectorParity, SelectorPolicy, join_room, reserve_room,
};
use serde_json::{Value, json};

#[derive(Clone)]
enum Op {
    Connect {
        client: &'static str,
    },
    Send {
        client: &'static str,
        bytes: Vec<u8>,
    },
    Drain {
        client: &'static str,
    },
    Close {
        client: &'static str,
    },
}

#[derive(Debug, PartialEq, Eq)]
struct DrainOutcome {
    frames: Vec<Vec<u8>>,
    closed: bool,
}

fn run_cloudflare(limits: Limits, ops: &[Op]) -> Vec<Option<DrainOutcome>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let runner = manifest_dir.join("../../infra/cloudflare/test/differential_runner.mjs");
    assert!(runner.exists(), "missing runner at {}", runner.display());

    let json_ops: Vec<Value> = ops
        .iter()
        .map(|op| match op {
            Op::Connect { client } => json!({ "type": "connect", "client": client }),
            Op::Send { client, bytes } => {
                json!({ "type": "send", "client": client, "hex": hex::encode(bytes) })
            }
            Op::Drain { client } => json!({ "type": "drain", "client": client }),
            Op::Close { client } => json!({ "type": "close", "client": client }),
        })
        .collect();

    let payload = json!({
        "limits": {
            "connections": limits.connections,
            "handshakes": limits.handshakes,
            "perSource": limits.per_source,
            "attemptsPerMinute": limits.attempts_per_minute,
            "offersPerSource": limits.offers_per_source,
            "bytesPerSecond": limits.bytes_per_second,
        },
        "ops": json_ops,
    });

    let mut child = Command::new("node")
        .arg(&runner)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("node must be installed for differential switch verification");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "cloudflare differential runner failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: Value = serde_json::from_slice(&output.stdout).unwrap();
    let results = parsed["results"].as_array().unwrap();
    ops.iter()
        .zip(results.iter())
        .map(|(op, res)| match op {
            Op::Drain { .. } => {
                let frames = res["frames"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|h| hex::decode(h.as_str().unwrap()).unwrap())
                    .collect();
                Some(DrainOutcome {
                    frames,
                    closed: res["closed"].as_bool().unwrap(),
                })
            }
            _ => None,
        })
        .collect()
}

fn run_rust(limits: Limits, ops: &[Op]) -> Result<Vec<Option<DrainOutcome>>> {
    let server = Server::bind_with_limits(([127, 0, 0, 1], 0).into(), limits)?;
    let ep = server.address().to_string();
    let mut wires: BTreeMap<&'static str, Option<Wire>> = BTreeMap::new();
    let mut outcomes = Vec::with_capacity(ops.len());

    for op in ops {
        match op {
            Op::Connect { client } => {
                wires.insert(client, None);
                outcomes.push(None);
            }
            Op::Send { client, bytes } => {
                let slot = wires.get_mut(client).expect("connected client");
                if let Some(wire) = slot.as_mut() {
                    let _ = wire.send(bytes.clone());
                } else {
                    match Wire::open_raw(&ep, bytes) {
                        Ok(w) => *slot = Some(w),
                        Err(_) => *slot = None,
                    }
                }
                // Give async server a brief tick to process frame and update peer.
                std::thread::sleep(Duration::from_millis(15));
                outcomes.push(None);
            }
            Op::Close { client } => {
                wires.remove(client);
                std::thread::sleep(Duration::from_millis(15));
                outcomes.push(None);
            }
            Op::Drain { client } => {
                let mut frames = Vec::new();
                let mut closed = false;
                if let Some(Some(wire)) = wires.get_mut(client) {
                    loop {
                        match wire.next_vec(Duration::from_millis(60)) {
                            Ok(msg) => frames.push(msg),
                            Err(leynet_host::Error::CodeUnavailable) => {
                                // Distinguish idle timeout vs peer close by probing read_data once.
                                let _ = wire.fast();
                                match wire.read_data() {
                                    Ok(Some(msg)) => frames.push(msg),
                                    Ok(None) => break,
                                    Err(_) => {
                                        closed = true;
                                        break;
                                    }
                                }
                            }
                            Err(_) => {
                                closed = true;
                                break;
                            }
                        }
                    }
                } else {
                    closed = true;
                }
                outcomes.push(Some(DrainOutcome { frames, closed }));
            }
        }
    }
    Ok(outcomes)
}

fn lnm1_dummy(from: u8, to: u8, kind: u8, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    out[..4].copy_from_slice(b"LNM1");
    out[4..12].fill(from);
    out[12..20].fill(to);
    out[36] = kind;
    out
}

fn assert_parity(name: &str, limits: Limits, ops: &[Op]) -> Result<()> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let runner = manifest_dir.join("../../infra/cloudflare/test/differential_runner.mjs");
    if !runner.exists() && !manifest_dir.join("../../Cargo.toml").exists() {
        let _ = run_rust(limits, ops)?;
        return Ok(());
    }
    let cf = run_cloudflare(limits, ops);
    let rs = run_rust(limits, ops)?;
    assert_eq!(cf.len(), rs.len(), "{name}: outcome count mismatch");
    for (i, (c, r)) in cf.iter().zip(rs.iter()).enumerate() {
        assert_eq!(
            c, r,
            "{name}: divergence at op #{i}\n  cloudflare: {c:?}\n  rust:       {r:?}"
        );
    }
    Ok(())
}

#[test]
fn differential_multi_app_data_matching_forwarding_and_same_side_replacement() -> Result<()> {
    let app_a = app_domain_from_namespace("diff-a.example/v1");
    let app_b = app_domain_from_namespace("diff-b.example/v1");
    let room = [0x42u8; 32];

    let reg = |role, domain| {
        Registration {
            kind: KIND_DATA,
            role,
            purpose: 0,
            app_domain: domain,
            room,
        }
        .encode()
        .unwrap()
        .to_vec()
    };

    let p_ab = lnm1_dummy(0x11, 0x22, 2, 128);
    let p_ba = lnm1_dummy(0x22, 0x11, 1, 96);
    let bad_self = lnm1_dummy(0x99, 0x99, 0, 64);

    let ops = vec![
        Op::Connect { client: "a_host" },
        Op::Connect {
            client: "a_lost_host",
        },
        Op::Connect { client: "b_joiner" },
        Op::Connect { client: "a_joiner" },
        // App A host registers -> [1]
        Op::Send {
            client: "a_lost_host",
            bytes: reg(ROLE_OFFERER, app_a),
        },
        Op::Drain {
            client: "a_lost_host",
        },
        // The same device registers again, and its first leg closes
        Op::Send {
            client: "a_host",
            bytes: reg(ROLE_OFFERER, app_a),
        },
        Op::Drain { client: "a_host" },
        Op::Drain {
            client: "a_lost_host",
        },
        // App B joiner with same room bytes waits in App B's own pool -> [1], no cross-match
        Op::Send {
            client: "b_joiner",
            bytes: reg(ROLE_JOINER, app_b),
        },
        Op::Drain { client: "b_joiner" },
        // App A joiner matches App A host -> newcomer gets [1],[2]; host gets [2]
        Op::Send {
            client: "a_joiner",
            bytes: reg(ROLE_JOINER, app_a),
        },
        Op::Drain { client: "a_joiner" },
        Op::Drain { client: "a_host" },
        // Duplex LNM1 forwarding
        Op::Send {
            client: "a_host",
            bytes: p_ab,
        },
        Op::Send {
            client: "a_joiner",
            bytes: p_ba,
        },
        Op::Drain { client: "a_joiner" },
        Op::Drain { client: "a_host" },
        // Invalid LNM1 (from == to) tears down both legs of App A, leaving App B untouched
        Op::Send {
            client: "a_host",
            bytes: bad_self,
        },
        Op::Drain { client: "a_host" },
        Op::Drain { client: "a_joiner" },
        Op::Drain { client: "b_joiner" },
    ];

    assert_parity("multi_app_data", Limits::default(), &ops)
}

#[test]
fn differential_echo_returns_to_its_sender_on_matched_data_legs_only() -> Result<()> {
    let app = app_domain_from_namespace("diff-echo.example/v1");
    let reg = |role, room: [u8; 32], kind| {
        let registration = Registration {
            kind,
            role,
            purpose: 0,
            app_domain: app,
            room,
        };
        registration.encode().unwrap().to_vec()
    };
    let send = |client, bytes: Vec<u8>| Op::Send { client, bytes };
    let drain = |client| Op::Drain { client };
    let before = lnm1_dummy(0x11, 0x22, 2, 128);
    let after = lnm1_dummy(0x11, 0x22, 2, 53);
    let mut ops = vec![];

    // Echoes keep the order with frames, and the other side sees only those.
    for (host, guest, wrong) in [("a", "b", 7), ("c", "d", 9), ("e", "f", 0)] {
        let room = [wrong as u8 + 1; 32];
        ops.extend([host, guest].map(|client| Op::Connect { client }));
        ops.extend([
            send(host, reg(ROLE_OFFERER, room, KIND_DATA)),
            send(guest, reg(ROLE_JOINER, room, KIND_DATA)),
            drain(host),
            drain(guest),
            send(host, before.clone()),
            send(host, b"LNM1echo".to_vec()),
            send(host, after.clone()),
            send(guest, vec![0; 8]),
            send(host, vec![255; 8]),
            drain(host),
            drain(guest),
            // Any other length is no echo.
            send(guest, vec![1; wrong]),
            drain(host),
            drain(guest),
        ]);
    }

    // Nobody gets one before there is a pair, or while it exchanges a code.
    let alone = "alone";
    ops.extend([
        Op::Connect { client: alone },
        send(alone, reg(ROLE_OFFERER, [77; 32], KIND_DATA)),
        send(alone, vec![1; 8]),
        drain(alone),
        Op::Connect { client: "offers" },
        Op::Connect { client: "joins" },
        send(
            "offers",
            reg(ROLE_OFFERER, join_room(b"42000000")?, KIND_RENDEZVOUS),
        ),
        send(
            "joins",
            reg(ROLE_JOINER, join_room(b"42000000")?, KIND_RENDEZVOUS),
        ),
        send("joins", vec![1; 8]),
        drain("offers"),
        drain("joins"),
    ]);
    assert_parity("echo", Limits::default(), &ops)
}

#[test]
fn differential_reserve_wraparound_exhaustion_and_four_step_lnj1_exchange() -> Result<()> {
    let app_a = app_domain_from_namespace("diff-join-a.example/v1");
    let app_b = app_domain_from_namespace("diff-join-b.example/v1");
    // Tiny policy: tens = '7'..='7', parity = Odd => exactly 5 slots (71, 73, 75, 77, 79).
    let policy = SelectorPolicy::new(b'7', b'7', SelectorParity::Odd)?;
    let purpose = 9u8;

    let reserve_frame = |domain, code: &[u8; 8]| {
        Registration {
            kind: KIND_RENDEZVOUS,
            role: ROLE_RESERVE,
            purpose,
            app_domain: domain,
            room: reserve_room(code, policy).unwrap(),
        }
        .encode()
        .unwrap()
        .to_vec()
    };
    let join_frame = |domain, code: &[u8; 8]| {
        Registration {
            kind: KIND_RENDEZVOUS,
            role: ROLE_JOINER,
            purpose,
            app_domain: domain,
            room: join_room(code).unwrap(),
        }
        .encode()
        .unwrap()
        .to_vec()
    };

    let mut step1 = vec![0x22u8; 66];
    step1[0] = purpose;
    let step2 = vec![0x33u8; 98];
    let step3 = vec![0x44u8; 32];

    let ops = vec![
        // Joiner before offerer is rejected immediately.
        Op::Connect { client: "early" },
        Op::Send {
            client: "early",
            bytes: join_frame(app_a, b"77000000"),
        },
        Op::Drain { client: "early" },
        // Fill all 5 valid slots starting at 77 (77, 79, 71, 73, 75).
        Op::Connect { client: "h1" },
        Op::Send {
            client: "h1",
            bytes: reserve_frame(app_a, b"77000001"),
        },
        Op::Drain { client: "h1" },
        Op::Connect { client: "h2" },
        Op::Send {
            client: "h2",
            bytes: reserve_frame(app_a, b"77000002"),
        },
        Op::Drain { client: "h2" },
        Op::Connect { client: "h3" },
        Op::Send {
            client: "h3",
            bytes: reserve_frame(app_a, b"77000003"),
        },
        Op::Drain { client: "h3" },
        Op::Connect { client: "h4" },
        Op::Send {
            client: "h4",
            bytes: reserve_frame(app_a, b"77000004"),
        },
        Op::Drain { client: "h4" },
        Op::Connect { client: "h5" },
        Op::Send {
            client: "h5",
            bytes: reserve_frame(app_a, b"77000005"),
        },
        Op::Drain { client: "h5" },
        // 6th reservation receives [0, 0, 0] and closes.
        Op::Connect { client: "h6_full" },
        Op::Send {
            client: "h6_full",
            bytes: reserve_frame(app_a, b"77000006"),
        },
        Op::Drain { client: "h6_full" },
        // App B reserves 77 in its own isolated pool without interference.
        Op::Connect { client: "b_host" },
        Op::Send {
            client: "b_host",
            bytes: reserve_frame(app_b, b"77000007"),
        },
        Op::Drain { client: "b_host" },
        // Joiner matches h1 on slot 77 and completes the 4-step LNJ1 exchange.
        Op::Connect { client: "g1" },
        Op::Send {
            client: "g1",
            bytes: join_frame(app_a, b"77000001"),
        },
        Op::Drain { client: "g1" },
        Op::Drain { client: "h1" },
        Op::Send {
            client: "g1",
            bytes: JOIN_MAGIC.to_vec(),
        },
        Op::Drain { client: "h1" },
        Op::Send {
            client: "h1",
            bytes: step1,
        },
        Op::Drain { client: "g1" },
        Op::Send {
            client: "g1",
            bytes: step2,
        },
        Op::Drain { client: "h1" },
        Op::Send {
            client: "h1",
            bytes: step3,
        },
        Op::Drain { client: "g1" },
        Op::Drain { client: "h1" },
        // Cleanup held sockets.
        Op::Close { client: "h2" },
        Op::Close { client: "h3" },
        Op::Close { client: "h4" },
        Op::Close { client: "h5" },
        Op::Close { client: "b_host" },
    ];

    assert_parity("reserve_and_lnj1", Limits::default(), &ops)
}

#[test]
fn differential_rejects_malformed_registrations_and_wrong_purpose_step1() -> Result<()> {
    let app_a = app_domain_from_namespace("diff-bad.example/v1");
    let mut bad_magic = Registration {
        kind: KIND_DATA,
        role: ROLE_OFFERER,
        purpose: 0,
        app_domain: app_a,
        room: [0x11; 32],
    }
    .encode()
    .unwrap()
    .to_vec();
    bad_magic[0] = b'X';

    let mut bad_zero_room = Registration {
        kind: KIND_DATA,
        role: ROLE_OFFERER,
        purpose: 0,
        app_domain: app_a,
        room: [0x11; 32],
    }
    .encode()
    .unwrap()
    .to_vec();
    bad_zero_room[16..48].fill(0);

    let host_reg = Registration {
        kind: KIND_RENDEZVOUS,
        role: ROLE_RESERVE,
        purpose: 5,
        app_domain: app_a,
        room: reserve_room(b"12000000", SelectorPolicy::unrestricted())?,
    }
    .encode()
    .unwrap()
    .to_vec();
    let guest_reg = Registration {
        kind: KIND_RENDEZVOUS,
        role: ROLE_JOINER,
        purpose: 5,
        app_domain: app_a,
        room: join_room(b"12000000")?,
    }
    .encode()
    .unwrap()
    .to_vec();
    let mut wrong_purpose_step1 = vec![0xaa; 66];
    wrong_purpose_step1[0] = 6; // Expected purpose 5

    let ops = vec![
        Op::Connect { client: "bad1" },
        Op::Send {
            client: "bad1",
            bytes: bad_magic,
        },
        Op::Drain { client: "bad1" },
        Op::Connect { client: "bad2" },
        Op::Send {
            client: "bad2",
            bytes: bad_zero_room,
        },
        Op::Drain { client: "bad2" },
        Op::Connect { client: "h" },
        Op::Connect { client: "g" },
        Op::Send {
            client: "h",
            bytes: host_reg,
        },
        Op::Drain { client: "h" },
        Op::Send {
            client: "g",
            bytes: guest_reg,
        },
        Op::Drain { client: "g" },
        Op::Drain { client: "h" },
        Op::Send {
            client: "g",
            bytes: JOIN_MAGIC.to_vec(),
        },
        Op::Drain { client: "h" },
        Op::Send {
            client: "h",
            bytes: wrong_purpose_step1,
        },
        Op::Drain { client: "h" },
        Op::Drain { client: "g" },
    ];

    assert_parity("malformed_and_wrong_purpose", Limits::default(), &ops)
}
