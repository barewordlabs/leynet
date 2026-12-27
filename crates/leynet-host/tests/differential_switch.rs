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
use std::time::{Duration, Instant};

use leynet_host::Result;
use leynet_host::config::app_domain_from_namespace;
use leynet_host::meeting::{Limits, PassIssuer, Passes, Server, Switch, Wire, holder_of};
use leynet_host::pass::MeetingPass;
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
    /// Both clocks go on by this much, one of them in reality.
    Wait {
        ms: u64,
    },
}

#[derive(Debug, PartialEq, Eq)]
struct DrainOutcome {
    frames: Vec<Vec<u8>>,
    closed: bool,
}

fn run_cloudflare(
    limits: Limits,
    issuer: Option<&PassIssuer>,
    ops: &[Op],
) -> Vec<Option<DrainOutcome>> {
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
            Op::Wait { ms } => json!({ "type": "wait", "ms": ms }),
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
            "perPass": limits.per_pass,
            "relayAllowance": limits.relay_allowance,
            "relayAllowancePerSecond": limits.relay_allowance_per_second,
        },
        "passKeys": issuer.map(|i| hex::encode(i.public_key())).as_slice(),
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

#[derive(Default)]
struct Client {
    wire: Option<Wire>,
    seen: Vec<Vec<u8>>,
    closed: bool,
}

impl Client {
    /// Takes what has arrived. This also answers the pings of the switch.
    fn read(&mut self) {
        while let Some(wire) = &mut self.wire {
            let _ = wire.fast();
            match wire.read_data() {
                Ok(Some(message)) => self.seen.push(message),
                Ok(None) => break,
                Err(_) => (self.wire, self.closed) = (None, true),
            }
        }
    }
}

/// Lets nobody look dead. That takes a while with many clients.
fn read_all(clients: &mut BTreeMap<&'static str, Client>, last: &mut Instant) {
    if last.elapsed() > Duration::from_secs(1) {
        clients.values_mut().for_each(Client::read);
        *last = Instant::now();
    }
}

/// The Worker answers at once, and this switch when the system lets it. So each
/// drain goes on until it has seen what is expected, or for 10 s at most.
fn run_rust(
    limits: Limits,
    issuer: Option<&PassIssuer>,
    ops: &[Op],
    expected: Option<&[Option<DrainOutcome>]>,
) -> Result<Vec<Option<DrainOutcome>>> {
    let passes = issuer.map(|i| Passes::new([i.public_key()], []));
    let switch = Switch::with_passes(limits, passes.transpose()?)?;
    let server = Server::bind_with(([127, 0, 0, 1], 0).into(), switch)?;
    let ep = server.address().to_string();
    let mut clients: BTreeMap<&'static str, Client> = BTreeMap::new();
    let mut outcomes = Vec::with_capacity(ops.len());
    let step = Duration::from_millis(15);
    let mut read = Instant::now();

    for (i, op) in ops.iter().enumerate() {
        read_all(&mut clients, &mut read);
        let mut outcome = None;
        match op {
            Op::Connect { client } => {
                clients.insert(client, Client::default());
            }
            Op::Send { client, bytes } => {
                let client = clients.get_mut(client).expect("connected client");
                if let Some(wire) = &mut client.wire {
                    let _ = wire.send(bytes.clone());
                } else if !client.closed {
                    client.wire = Wire::open_raw(&ep, bytes).ok();
                    client.closed = client.wire.is_none();
                }
                // Give async server a brief tick to process frame and update peer.
                std::thread::sleep(step);
            }
            Op::Close { client } => {
                clients.remove(client);
                std::thread::sleep(step);
            }
            Op::Wait { ms } => {
                let end = Instant::now() + Duration::from_millis(*ms);
                while Instant::now() < end {
                    read_all(&mut clients, &mut read);
                    std::thread::sleep(step);
                }
            }
            Op::Drain { client } => {
                let expected = expected.and_then(|all| all[i].as_ref());
                let end = Instant::now() + Duration::from_secs(10);
                // Then look once more for anything that should not be there.
                let mut last = false;
                let name = client;
                let client = loop {
                    let client = clients.get_mut(name).expect("connected client");
                    client.read();
                    if last {
                        break client;
                    }
                    last = expected.is_none_or(|e| {
                        client.closed == e.closed && client.seen.len() >= e.frames.len()
                    }) || Instant::now() >= end;
                    std::thread::sleep(step);
                    read_all(&mut clients, &mut read);
                };
                outcome = Some(DrainOutcome {
                    frames: std::mem::take(&mut client.seen),
                    closed: client.closed,
                });
            }
        }
        outcomes.push(outcome);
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
    assert_parity_with(name, limits, None, ops)
}

/// The same for a meeting point that only serves those with a pass of this issuer.
fn assert_parity_with(
    name: &str,
    limits: Limits,
    issuer: Option<&PassIssuer>,
    ops: &[Op],
) -> Result<()> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let runner = manifest_dir.join("../../infra/cloudflare/test/differential_runner.mjs");
    if !runner.exists() && !manifest_dir.join("../../Cargo.toml").exists() {
        let _ = run_rust(limits, issuer, ops, None)?;
        return Ok(());
    }
    let cf = run_cloudflare(limits, issuer, ops);
    let rs = run_rust(limits, issuer, ops, Some(&cf))?;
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

/// A device that registers again has lost its connection or runs twice. So the switch
/// asks the older one whether it is still there.
#[test]
fn differential_a_device_that_registers_again_is_asked_about_its_pair() -> Result<()> {
    let app = app_domain_from_namespace("diff-again.example/v1");
    let question = b"LNQ1\0\0\0\0".to_vec();
    let send = |client, bytes: Vec<u8>| Op::Send { client, bytes };
    let drain = |client| Op::Drain { client };
    let register = |client, role, room| {
        let registration = Registration {
            kind: KIND_DATA,
            role,
            purpose: 0,
            app_domain: app,
            room: [room; 32],
        };
        let bytes = registration.encode().unwrap().to_vec();
        [Op::Connect { client }, send(client, bytes), drain(client)]
    };
    let frame = |n: usize| lnm1_dummy(0x11, 0x22, 2, 100 + n);
    let mut ops: Vec<Op> = vec![];

    // The older one sends the question back, or anything else, or nothing.
    let rooms = [
        (["a1", "b1", "c1"], Some(question.clone())),
        (["a2", "b2", "c2"], Some(frame(2))),
        (["a3", "b3", "c3"], Some(vec![9; 8])),
        (["a4", "b4", "c4"], None),
    ];
    for (room, ([host, guest, again], answer)) in (1..).zip(rooms.clone()) {
        ops.extend(register(host, ROLE_OFFERER, room));
        ops.extend(register(guest, ROLE_JOINER, room));
        ops.extend([drain(host), send(host, frame(1)), drain(guest)]);
        ops.extend(register(again, ROLE_OFFERER, room));
        ops.push(drain(host));
        ops.extend(answer.map(|answer| send(host, answer)));
        ops.extend([drain(host), drain(guest)]);
    }
    // Both devices run twice, and then three times.
    let pairs = [["a5", "b5"], ["c5", "d5"], ["e5", "f5"]];
    for (n, new) in pairs.into_iter().enumerate() {
        for (side, role) in [ROLE_OFFERER, ROLE_JOINER].into_iter().enumerate() {
            ops.extend(register(new[side], role, 5));
            for older in &pairs[..n] {
                ops.extend([drain(older[side]), send(older[side], question.clone())]);
            }
        }
        ops.push(drain(new[0]));
    }

    ops.push(Op::Wait { ms: 3_001 });
    for (clients, answer) in rooms {
        ops.extend(clients.map(drain));
        let [host, guest, _] = clients;
        if answer.is_some() {
            ops.extend([send(host, frame(3)), drain(guest)]);
            ops.extend([send(guest, frame(4)), drain(host)]);
        }
    }
    for [host, guest] in pairs {
        ops.extend([send(host, frame(5)), drain(guest)]);
        ops.extend([send(guest, frame(6)), drain(host)]);
    }
    // The peer of the one that is gone returns to the new one.
    ops.extend(register("d4", ROLE_JOINER, 4));
    ops.extend([drain("c4"), send("c4", frame(7)), drain("d4")]);
    assert_parity("registers_again", Limits::default(), &ops)
}

/// Whoever is not to speak next ends the exchange by leaving or by speaking.
#[test]
fn differential_an_exchange_ends_when_the_side_that_waits_leaves_or_speaks() -> Result<()> {
    let app = app_domain_from_namespace("diff-leaves.example/v1");
    let send = |client, bytes: Vec<u8>| Op::Send { client, bytes };
    let drain = |client| Op::Drain { client };
    let steps = [JOIN_MAGIC.to_vec(), vec![0; 66], vec![4; 98], vec![5; 32]];
    let mut ops = vec![];
    let names = [
        ["h0", "g0"],
        ["h1", "g1"],
        ["h2", "g2"],
        ["h3", "g3"],
        ["h4", "g4"],
        ["h5", "g5"],
        ["h6", "g6"],
        ["h7", "g7"],
    ];
    for (n, [host, guest]) in names.into_iter().enumerate() {
        let (done, leaves) = (n / 2, n % 2 == 0);
        let code = format!("{}0000000", n + 1);
        for (client, role) in [(host, ROLE_OFFERER), (guest, ROLE_JOINER)] {
            let registration = Registration {
                kind: KIND_RENDEZVOUS,
                role,
                purpose: 0,
                app_domain: app,
                room: join_room(code.as_bytes().try_into().unwrap())?,
            };
            let bytes = registration.encode()?.to_vec();
            ops.extend([Op::Connect { client }, send(client, bytes), drain(client)]);
        }
        ops.push(drain(host));
        let (mut speaks, mut waits) = (guest, host);
        for step in &steps[..done] {
            ops.extend([send(speaks, step.clone()), drain(waits)]);
            (speaks, waits) = (waits, speaks);
        }
        ops.push(match leaves {
            true => Op::Close { client: waits },
            false => send(waits, steps[done].clone()),
        });
        ops.push(drain(speaks));
    }
    assert_parity("leaves_or_speaks", Limits::default(), &ops)
}

#[test]
fn differential_passes_decide_who_gets_in() -> Result<()> {
    const LATER: u64 = 1 << 40;
    let app = app_domain_from_namespace("diff-pass.example/v1");
    let [ours, other] = [1, 2].map(|n| PassIssuer::from_secret(&[n; 32]));
    let (ours, other) = (ours?, other?);
    let good = ours.issue(holder_of("one"), LATER)?;
    let bad = [
        ours.issue(holder_of("one"), 1)?,
        other.issue(holder_of("one"), LATER)?,
    ];
    let enter = |client, registration: Registration, pass: Option<&MeetingPass>| {
        let bytes = registration.encode_with(pass).unwrap().to_vec();
        [
            Op::Connect { client },
            Op::Send { client, bytes },
            Op::Drain { client },
        ]
    };
    let data = |role, room| Registration {
        kind: KIND_DATA,
        role,
        purpose: 0,
        app_domain: app,
        room: [room; 32],
    };
    let code = |role, room| Registration {
        kind: KIND_RENDEZVOUS,
        role,
        purpose: 4,
        app_domain: app,
        room,
    };
    let send = |client, bytes: Vec<u8>| Op::Send { client, bytes };
    let drain = |client| Op::Drain { client };
    let limits = Limits {
        connections: 32,
        handshakes: 32,
        per_source: 32,
        per_pass: 6,
        ..Limits::default()
    };
    let mut ops: Vec<Op> = vec![];

    // One pass is enough, on either side. Then both can talk.
    for (room, [a, b], passes) in [
        (1, ["a1", "b1"], [Some(&good), None]),
        (2, ["a2", "b2"], [None, Some(&good)]),
        (3, ["a3", "b3"], [Some(&good), Some(&good)]),
    ] {
        ops.extend(enter(a, data(ROLE_OFFERER, room), passes[0]));
        ops.extend(enter(b, data(ROLE_JOINER, room), passes[1]));
        ops.extend([drain(a), send(b, lnm1_dummy(1, 2, 2, 80)), drain(a)]);
    }
    // Without any, both hear why. A bad one is worse than none.
    ops.extend(enter("a4", data(ROLE_OFFERER, 4), None));
    ops.extend(enter("b4", data(ROLE_JOINER, 4), None));
    ops.push(drain("a4"));
    for (client, pass) in ["a5", "b5"].into_iter().zip(&bad) {
        ops.extend(enter(client, data(ROLE_JOINER, 5), Some(pass)));
    }
    // Whoever offers a code needs one.
    let policy = SelectorPolicy::unrestricted();
    let reserve = code(ROLE_RESERVE, reserve_room(b"42123456", policy)?);
    ops.extend(enter("a6", reserve, None));
    ops.extend(enter(
        "b6",
        code(ROLE_OFFERER, join_room(b"42123456")?),
        None,
    ));
    ops.extend(enter("c6", reserve, Some(&good)));
    ops.extend(enter(
        "d6",
        code(ROLE_JOINER, join_room(b"42123456")?),
        None,
    ));
    ops.push(drain("c6"));
    // Six connections have this pass by now: 1 + 1 + 2 for data, and one for the code.
    ops.extend(enter("a7", data(ROLE_OFFERER, 7), Some(&good)));
    ops.extend(enter("b7", data(ROLE_OFFERER, 8), Some(&good)));
    ops.push(Op::Close { client: "a7" });
    ops.extend(enter("c7", data(ROLE_OFFERER, 8), Some(&good)));
    // A quarter of all connections can wait without one.
    let strangers = ["s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9"];
    for (room, client) in (20..).zip(strangers) {
        ops.extend(enter(client, data(ROLE_OFFERER, room), None));
    }
    // What is no pass ends the connection without a word.
    let whole = data(ROLE_JOINER, 9).encode_with(Some(&good))?;
    for (client, length) in [("x1", 47), ("x2", 49), ("x3", 139)] {
        let bytes = whole[..length].to_vec();
        ops.extend([Op::Connect { client }, send(client, bytes), drain(client)]);
    }
    assert_parity_with("passes", limits, Some(&ours), &ops)?;

    // Whoever asks for none takes no notice of them, not even of bad ones.
    let mut open: Vec<Op> = vec![];
    for (room, pass) in (1..).zip([Some(&good), Some(&bad[0]), Some(&bad[1]), None]) {
        let [a, b] = [["a1", "b1"], ["a2", "b2"], ["a3", "b3"], ["a4", "b4"]][room as usize - 1];
        open.extend(enter(a, data(ROLE_OFFERER, room), pass));
        open.extend(enter(b, data(ROLE_JOINER, room), None));
        open.push(drain(a));
    }
    assert_parity("passes_ignored", Limits::default(), &open)
}

#[test]
fn differential_an_allowance_drops_the_same_messages() -> Result<()> {
    let app = app_domain_from_namespace("diff-allowance.example/v1");
    let limits = Limits {
        relay_allowance: 262_144,
        // So little that it makes no difference while this runs.
        relay_allowance_per_second: 1024,
        ..Limits::default()
    };
    let mut ops: Vec<Op> = vec![];
    for (client, role) in [("a", ROLE_OFFERER), ("b", ROLE_JOINER)] {
        let registration = Registration {
            kind: KIND_DATA,
            role,
            purpose: 0,
            app_domain: app,
            room: [7; 32],
        };
        let bytes = registration.encode()?.to_vec();
        ops.extend([
            Op::Connect { client },
            Op::Send { client, bytes },
            Op::Drain { client },
        ]);
    }
    ops.push(Op::Drain { client: "a" });
    // 155 of these fit. A small one goes through even after that.
    for _ in 0..180 {
        ops.push(Op::Send {
            client: "a",
            bytes: lnm1_dummy(1, 2, 2, 1690),
        });
    }
    let small = lnm1_dummy(1, 2, 2, 80);
    ops.push(Op::Send {
        client: "a",
        bytes: small.clone(),
    });
    ops.push(Op::Drain { client: "b" });
    let cf = run_cloudflare(limits, None, &ops);
    let rs = run_rust(limits, None, &ops, Some(&cf))?;
    let arrived = |all: &[Option<DrainOutcome>]| {
        let last = all.last().and_then(Option::as_ref).unwrap();
        assert!(!last.closed);
        assert_eq!(last.frames.last(), Some(&small));
        last.frames.len()
    };
    let (cf, rs) = (arrived(&cf), arrived(&rs));
    // The time that this takes is worth a few more for the switch with a real clock.
    assert_eq!(cf, 156);
    assert!((cf..cf + 20).contains(&rs), "{rs}");
    Ok(())
}
