# Independent WAN qualification

Use [`check-wan.py`](../infra/scripts/check-wan.py) with the release build of
the [`field` example](../crates/leynet-host/examples/field.rs). Python 3.11
or later runs the harness. The WAN endpoint command supports macOS and Linux.
On macOS, use a field executable signed for the participating host's local
network access.

## Set up the sites

Choose two physical machines on independently routed networks, such as a
home connection and a mobile hotspot at a second site. Use separate public
egress IPs of the same IP family. IPv6 sites must use different /64 prefixes.
Use their normal uplinks for both the witness and LeyNet traffic. Verify the
topology locally before attesting it. Two containers, two VMs on a single
machine, two addresses on the same network, and two VPN exits on the same
machine are unsuitable.

Use a meeting point you already operate and that both hosts can reach. Use
an external hostname with TLS, and make its STUN listener reachable for a
direct-path trial. The field example uses the stored meeting hostname and
the default STUN server for that hostname. For a protected meeting point
that requires an owner pass on reconnection, use a separate test meeting
point. The field example has no pass input.

Provision a disposable two-peer application network with private per-site
stores, the same namespace, and separate software identities. You can use
the [application pairing API](application-api.md#pair-once) with
`FileStorage`, or provision CLI homes for this trial. For CLI homes use
`leynet.cli` as the field namespace, `$SITE_HOME/network` as the store, and
the corresponding `$SITE_HOME/identity.key` as the raw identity input.

On the sender, after setting `SITE_HOME` to a new directory and `MEETING`
to your existing meeting hostname, start enrollment in a private terminal.
Pass the one-time code to the receiver over your usual private operator
channel.

```sh
leynet --home "$SITE_HOME" create --meeting "$MEETING"
leynet --home "$SITE_HOME" invite
```

On the receiver, set `SITE_HOME` to a different, new directory. Start
`leynet --home "$SITE_HOME" join` and give it the invitation on standard
input. Complete approval at the sender and let both provisioning commands
exit before opening their stores with field. Keep both stores and keys local
with owner-only permissions. Give field only a disposable software key in
its 32-byte raw representation. Use the key from its own store's
enrollment, as the underlying network profile is identity-bound.

Choose an existing HTTPS endpoint you operate or have explicit authorization
to use as the egress witness. It should answer `GET` with status 200 and the socket client's
public IP as plain ASCII, ignoring client-supplied forwarding headers and
disabling caching. It should be outside both endpoint networks and reachable
over the same address family from both. The harness uses normal TLS
certificate verification, connects directly, follows zero redirects, and
sends no identity, credential, or payload to the witness.

## Run a WAN trial

Set `SENDER_EGRESS` and `RECEIVER_EGRESS` to the expected public IPs seen by
the witness, and `WITNESS_URL` to your authorized HTTPS endpoint. Make a new
plan per trial. Select throughput, p99, and duration before launching either
endpoint. This example requires at least 1 verified MiB/s, at most 250 ms p99
echo, and two minutes of application traffic, ending on a direct path.

```sh
python3 -B infra/scripts/check-wan.py plan --independent-sites \
  --sender-egress "$SENDER_EGRESS" --receiver-egress "$RECEIVER_EGRESS" \
  --witness-url "$WITNESS_URL" --route direct --seconds 120 \
  --min-mib 1 --p99-ms 250 --plan trial.json
```

Share the private plan with both operators. Start the receiver first and
start the sender promptly afterward. Set `FIELD` to the executable installed
on each site. The commands below assume CLI provisioning. Use your own
application namespace and credential input if you paired through the API.

```sh
python3 -B infra/scripts/check-wan.py endpoint receive --plan trial.json \
  --field "$FIELD" --namespace leynet.cli --store "$SITE_HOME/network" \
  --artifact receiver.json < "$SITE_HOME/identity.key"
```

```sh
python3 -B infra/scripts/check-wan.py endpoint send --plan trial.json \
  --field "$FIELD" --namespace leynet.cli --store "$SITE_HOME/network" \
  --artifact sender.json < "$SITE_HOME/identity.key"
```

Field gets the key directly on its standard input. Each endpoint completes
its own egress check before and after the trial and creates its artifact
only after field exits successfully. The harness bounds the field process
to the planned duration plus 135 seconds for setup and shutdown. An
interruption, missing return report, incorrect egress, or unhealthy field
process fails the run. Keep the artifact exchange between the two
trusted operators.

Collect both artifacts and verify them offline against the original plan.

```sh
python3 -B infra/scripts/check-wan.py verify --plan trial.json \
  --sender sender.json --receiver receiver.json --receipt wan-receipt.json
```

For a relay trial, make a fresh plan with `--route relay`. Each endpoint
sets field's relay-only mode, which disables local and STUN discovery. Both
endpoints must report a relayed path at completion.

### Evidence and limits

The receiver compares all 64 KiB payloads byte for byte, including the
sequence stamp, and the peers confirm the exact final count. The harness
checks that the message and byte counts agree, each side confirmed delivery,
both endpoints report the expected final route, neither reconnected, and the
sender meets the planned duration, throughput and echo p99. The sender
measures echo round trips during bulk transfer, rounded down to whole
milliseconds. With under 100 echoes, the p99 is the slowest sample. A final
direct route does not establish that the whole trial used a direct path.

The offline verifier requires two artifacts bound to the same private plan
with distinct run-scoped machine tokens. The token source is the platform
UUID on macOS and the installation and kernel boot identifiers on Linux.
Distinct public egress commitments, two witness matches on each endpoint,
and the operator's topology attestation establish the evidence recorded for
the trial. The witness checks HTTPS egress at the two sample times. It
cannot attest LeyNet's path or the physical location of an endpoint.
The verifier relies on honest operators and trusted machines and does
not authenticate third-party claims or detect deliberately forged evidence.

The receipt records the tested executable's SHA-256 at each site and the
workload limits and measurements. It omits machine tokens, witness details,
network addresses, private paths, namespaces, payloads, keys and join codes.
The plan contains the witness URL and run-scoped commitments to public IPs.
Keep the plan private since those commitments can be tested against known
addresses. Endpoint artifacts include run-scoped machine tokens and no
raw identifiers. Use fresh output paths for every trial. A verification
failure creates no receipt.

## Local functional control

This exercises paired field processes on one machine with a fresh temporary
store per process and an in-process meeting point on loopback. It needs no
witness, pre-enrollment, remote host or service.

```sh
python3 -B infra/scripts/check-wan.py loopback --field "$FIELD" \
  --seconds 3 --receipt loopback-receipt.json
```

The receipt records `kind: loopback` and can verify the two-process workload.
WAN verification requires the WAN endpoint artifacts and plan above.
