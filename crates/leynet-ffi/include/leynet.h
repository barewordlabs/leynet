#ifndef LEYNET_H
#define LEYNET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum LeyNetStatus {
    LEYNET_OK = 0,
    LEYNET_INVALID_ARGUMENT = 1,
    LEYNET_CONFIGURATION = 2,
    LEYNET_AUTHENTICATION = 3,
    LEYNET_UNAVAILABLE = 4,
    LEYNET_STATE = 5,
    LEYNET_DENIED = 6,
    LEYNET_CAPACITY = 7,
    LEYNET_NO_ROUTE = 8,
    LEYNET_PACKET = 9,
    LEYNET_TIMEOUT = 10,
    LEYNET_EMPTY = 11,
    LEYNET_IO = 12,
    LEYNET_INTERNAL = 13,
    LEYNET_DELIVERY_UNCERTAIN = 14,
    LEYNET_EXPIRED = 15,
    LEYNET_CANCELLED = 16,
    LEYNET_SUPERSEDED = 17
} LeyNetStatus;

typedef struct LeyNetHost LeyNetHost;
typedef struct LeyNetChannel LeyNetChannel;

/* Two layers share this library.
 *
 * leynet_network_* and the handles it opens are the application interface:
 * pairing, channels, files, services, topics and recovery. Start here.
 * leynet_host_* and leynet_channel_* are the lower-level interface for
 * programs that own their packets, such as a VPN extension.
 *
 * Every call in the application interface blocks. Use separate threads for
 * opposite ends. No handle may be freed during a call. Strings are UTF-8.
 * Free invitation strings with leynet_code_free, other strings with
 * leynet_string_free and buffers with leynet_bytes_free(data, len). A failed
 * call leaves its outputs untouched.
 *
 * Options structures start with size. Zero the structure, set size to its
 * sizeof, then set the fields you need. Zero always selects the default. A
 * library refuses a size it does not know.
 *
 * Timeouts are in milliseconds. Only leynet_messages_open, leynet_messages_send
 * and leynet_messages_flush take 0 for no limit. For all others it is no time at
 * all: those that wait for something to arrive look once whether it is there,
 * and those that ask another device fail. */
typedef struct LeyNetNetwork LeyNetNetwork;
typedef struct LeyNetMessages LeyNetMessages;
/* Opaque static X25519 slots. The table is copied. retain/release own the
 * context across all worker lifetimes, including after network_free. All
 * callbacks must be thread safe, bounded and non-reentrant. salt16 is NULL
 * for the root. Return true only after writing exactly 32 bytes. Never
 * retain argument buffers. agree must check the selected public key and
 * return the raw X25519 result, never the private key. Set hardware only if
 * you verified that the keys cannot leave the device. */
typedef struct LeyNetKeyStore {
    size_t size;
    void *context;
    void (*retain)(void *);
    void (*release)(void *);
    bool (*public_key)(void *, const uint8_t *salt16, uint8_t *out32);
    bool (*agree)(void *, const uint8_t *salt16, const uint8_t *public32,
                  const uint8_t *peer32, uint8_t *out32);
    bool hardware;
} LeyNetKeyStore;
/* Exercise root and 0..7 existing distinct profile salts twice without
 * networking. Supply count consecutive 16-byte salts or NULL for zero.
 * This checks key operations and mapping, not device provenance. */
LeyNetStatus leynet_key_store_check(const LeyNetKeyStore *, const uint8_t *salts, size_t count);
/* Application extensions. Copy the table, retain once and release after the
 * last worker. Callbacks must be thread safe, bounded and non-reentrant.
 * For custom storage supply both load and commit and a NULL directory. Hold
 * exclusive ownership for the whole lifetime. load(NULL,0) returns length,
 * 0 for absent or -1 for error. The second call fills exactly that length.
 * Commit must atomically replace the record. Never retain buffer pointers.
 * allow is an optional additional channel restriction, called on new opens.
 * The directory pair is optional and follows the same rules. It keeps a
 * member's copy of the owner's directory, at most 4 MiB, so that the member
 * can restart while the owner is away. Losing that copy is harmless. */
typedef struct LeyNetExtensions {
    size_t size;
    void *context;
    void (*retain)(void *);
    void (*release)(void *);
    int64_t (*load)(void *, uint8_t *out, size_t capacity);
    bool (*commit)(void *, const uint8_t *data, size_t length);
    bool (*allow)(void *, const char *peer, const char *name, uint8_t kind);
    int64_t (*load_directory)(void *, uint8_t *out, size_t capacity);
    bool (*commit_directory)(void *, const uint8_t *data, size_t length);
} LeyNetExtensions;
/* Externally scoped network generation (e.g. iOS NEPacketTunnelProvider or
 * Android VpnService). Copy the table, retain once, and release after the last
 * worker. resolve writes newline-separated "ip:port" UTF-8 entries into out_buf
 * and returns the length (or -1 on error). bind_udp and connect_tcp return an
 * owned OS socket handle (fd on Unix, SOCKET on Windows), or -1 on error;
 * ownership transfers to LeyNet on success. local_ipv4/6 are optional. */
typedef struct LeyNetNetworkIo {
    size_t size;
    void *context;
    void (*retain)(void *);
    void (*release)(void *);
    bool (*valid)(void *);
    int64_t (*resolve)(void *, const char *host, uint16_t port, char *out_buf, size_t capacity);
    intptr_t (*bind_udp)(void *, const char *local_addr);
    intptr_t (*connect_tcp)(void *, const char *remote_addr, uint32_t timeout_ms);
    int64_t (*local_ipv4)(void *, char *out_buf, size_t capacity);
    int64_t (*local_ipv6)(void *, char *out_buf, size_t capacity);
} LeyNetNetworkIo;
enum { LEYNET_DESKTOP, LEYNET_CONSTRAINED, LEYNET_MOBILE, LEYNET_SERVER };
typedef struct LeyNetOptions {
    size_t size;
    const uint8_t *secret32;     /* exactly one of secret32 and keys */
    const LeyNetKeyStore *keys;
    const char *app_namespace;   /* required, for example com.example.app */
    const char *directory;       /* private folder, or NULL to keep nothing */
    const char *meeting;         /* host:port or URL, or NULL to host on loopback */
    const char *config_json;     /* same settings as leynet_host_create */
    const LeyNetExtensions *extensions;
    const LeyNetNetworkIo *network_io; /* optional interface-scoped socket provider */
    uint8_t profile;             /* resource budget, LEYNET_DESKTOP by default */
    bool wrapped;                /* secret32 is stored encrypted by a platform key */
    uint8_t require_protection;  /* refuse weaker keys with LEYNET_DENIED */
} LeyNetOptions;
/* Who can get at the key, weakest first. HARDWARE is the store's statement.
 * leynet_network_health reports the level in use. */
enum { LEYNET_KEY_SOFTWARE, LEYNET_KEY_WRAPPED, LEYNET_KEY_DELEGATED, LEYNET_KEY_HARDWARE };
LeyNetStatus leynet_network_create(const LeyNetOptions *, LeyNetNetwork **out);

typedef struct LeyNetApproval LeyNetApproval;
typedef struct LeyNetGroup LeyNetGroup;
typedef struct LeyNetTopic LeyNetTopic;
typedef struct LeyNetSubscriber LeyNetSubscriber;
typedef struct LeyNetTransport LeyNetTransport;

/* Local administrative reports include peer IDs, topic names and operation keys.
 * Release JSON with leynet_string_free. Limits 0..128, zero disables auto-archive. */
/* Kinds 0..7 are messages, service, stream, file, datagram, sequenced,
 * latest and RPC. Limits apply to new opens and live pacing. 255/0 resets.
 * resume_safe accepts 1..300000 ms. Read each outcome before acting. */
/* How the network is doing, for people and for code. JSON has state, summary,
 * devices, online, relayed, offline {window_seconds, remaining_seconds,
 * restart, saved_seconds_ago}, key_protection and notices [{code, title, detail}], most
 * important first. Decide by state and code. The words can change. */
LeyNetStatus leynet_network_health(const LeyNetNetwork *, char **out_json);
LeyNetStatus leynet_network_connectivity(const LeyNetNetwork *, const char *peer, uint8_t kind, char **out_json);
LeyNetStatus leynet_network_peer_limits(const LeyNetNetwork *, const char *peer, uint8_t channel_kinds, uint32_t bytes_per_second);
LeyNetStatus leynet_network_resume_safe(const LeyNetNetwork *, uint32_t timeout_ms, char **out_json);
/* Subscribe before the first pass. One waiter per cursor. Wait returns OK
 * for a new hint or timer expiry, EMPTY at shutdown and CANCELLED after
 * cancellation. Hints coalesce. Cancel may race wait and is permanent.
 * Join the waiter before freeing. The watch does not retain the network.
 * With a timeout of 0 wait returns at once. */
typedef struct LeyNetRecoveryWatch LeyNetRecoveryWatch;
LeyNetStatus leynet_recovery_watch(const LeyNetNetwork *, LeyNetRecoveryWatch **out);
LeyNetStatus leynet_recovery_wait(const LeyNetRecoveryWatch *, uint32_t timeout_ms);
void leynet_recovery_cancel(const LeyNetRecoveryWatch *);
void leynet_recovery_watch_free(LeyNetRecoveryWatch *);
/* Capture the generation before an external scan. Validation does not grant trust. */
LeyNetStatus leynet_network_discovery_generation(const LeyNetNetwork *, uint64_t *out);
LeyNetStatus leynet_network_validate_discovery(const LeyNetNetwork *, uint64_t generation, const char *devices_json);
LeyNetStatus leynet_network_inventory(const LeyNetNetwork *, char **out_json);
LeyNetStatus leynet_network_resources(const LeyNetNetwork *, char **out_json);
LeyNetStatus leynet_recovery_archive(const LeyNetNetwork *, const char *key);
LeyNetStatus leynet_network_archive_limit(const LeyNetNetwork *, uint32_t limit);
/* Flags 1 battery saver, 2 thermal pressure, 4 background. Weights 0 inherit
 * or 1..16. Channel kind bit mask applies to new opens, 255 allows all. */
LeyNetStatus leynet_network_conditions(const LeyNetNetwork *, uint64_t generation, uint8_t metered,
    uint8_t flags, uint8_t background, uint8_t normal, uint8_t interactive, uint8_t channel_kinds);
LeyNetStatus leynet_network_pressure(const LeyNetNetwork *, char **out_json);
LeyNetStatus leynet_network_contact_card(const LeyNetNetwork *, char **out_card);
LeyNetStatus leynet_network_account_peer(const LeyNetNetwork *, const char *account, char **out_id);
/* Drain and close topics first. Retirement permanently fences a persistent
 * profile. Import ONLY an administrator-controlled retired store. */
LeyNetStatus leynet_network_retire_owner(const LeyNetNetwork *, const char *successor);
LeyNetStatus leynet_network_assume_ownership(const LeyNetNetwork *, const char *trusted_directory);
LeyNetStatus leynet_network_follow_owner(const LeyNetNetwork *, const char *previous, const char *verified_card);
LeyNetStatus leynet_network_unresolved(const LeyNetNetwork *, char **jobs_json);
LeyNetStatus leynet_network_bind_device(const LeyNetNetwork *, const char *account, const char *id, bool delegate);
/* Waits for the owner's request and answers it. Needs a timeout above 0. */
LeyNetStatus leynet_network_vote(const LeyNetNetwork *, const char *owner, const char *card, uint8_t access, const char *previous, uint32_t timeout_ms);
LeyNetStatus leynet_topic_start(const LeyNetNetwork *, const char *peer_ids, const char *name, uint64_t epoch, const char *directory, LeyNetTopic **out);
/* Quiesce all publishers and drain readers before advancing membership.
 * If lag returns STATE, reopen the authoritative storage before serving. */
LeyNetStatus leynet_topic_lag(const LeyNetTopic *, char **lag_json);
/* Works while the reader is away. */
LeyNetStatus leynet_topic_evict(const LeyNetTopic *, const char *reader);
/* Retain the receipts of depth prior epochs, 1..32. 0 selects 8. */
LeyNetStatus leynet_topic_advance(const LeyNetTopic *, const char *peer_ids, uint32_t depth, uint64_t *epoch);
void leynet_topic_free(LeyNetTopic *);
/* Every subscriber call asks the owner and gives up after 30 seconds. next
 * returns EMPTY at once when there is nothing new. If publish got no answer,
 * repeat it with the same writer and data. */
LeyNetStatus leynet_subscriber_open(const LeyNetNetwork *, const char *owner, const char *name, uint64_t epoch, LeyNetSubscriber **out);
LeyNetStatus leynet_subscriber_publish(const LeyNetSubscriber *, const char *writer, const uint8_t *data, size_t len, uint64_t *position);
LeyNetStatus leynet_subscriber_next(const LeyNetSubscriber *, uint64_t *position, char **author, uint64_t *sequence, uint8_t **data, size_t *len);
LeyNetStatus leynet_subscriber_acknowledge(const LeyNetSubscriber *, uint64_t position);
void leynet_subscriber_free(LeyNetSubscriber *);
LeyNetStatus leynet_transport_open(const LeyNetNetwork *, uint8_t count, LeyNetTransport **out);
LeyNetStatus leynet_transport_path(const LeyNetTransport *, uint8_t index, uint16_t mtu, uint32_t rtt_ms, uint16_t loss_per_mille, bool metered);
LeyNetStatus leynet_transport_ingest(const LeyNetTransport *, uint8_t index, const uint8_t *data, size_t len);
LeyNetStatus leynet_transport_egress(const LeyNetTransport *, uint8_t index, char **peer, uint8_t **data, size_t *len);
void leynet_transport_free(LeyNetTransport *);
/* Copy a complete policy atomically. Masks use bits primary=1, carrier=2,
   direct=4. History 16..4096, low_power 0/1, costs in microseconds.
   Application data and probes only. Reapply after an interface change.
   Shared handles require external lifetime synchronization with free. */
LeyNetStatus leynet_network_path_preferences(const LeyNetNetwork *, uint8_t allowed, uint8_t metered, uint8_t low_power, uint32_t history, uint32_t primary, uint32_t carrier, uint32_t direct);
LeyNetStatus leynet_network_rate_limit(const LeyNetNetwork *, uint32_t bytes_per_second);
LeyNetStatus leynet_network_set_on_demand(const LeyNetNetwork *, uint8_t enabled);
LeyNetStatus leynet_network_revoke(const LeyNetNetwork *, const char *peer_id);
LeyNetStatus leynet_network_allow_reenrollment(const LeyNetNetwork *, const char *peer_id);
LeyNetStatus leynet_network_revoked(const LeyNetNetwork *, char **out_json);
LeyNetStatus leynet_network_diagnostics(const LeyNetNetwork *, char **out_json);
/* Fixed membership, comma-separated peer IDs. Inspect each receipt even on
 * LEYNET_OK. Release all JSON results with leynet_string_free. open gives up on
 * a member after 30 seconds. send waits for members that are away without a
 * limit. */
LeyNetStatus leynet_group_open(const LeyNetNetwork *, const char *peer_ids, const char *name, LeyNetGroup **out);
LeyNetStatus leynet_group_send(const LeyNetGroup *, const uint8_t *bytes, size_t len, char **receipt_json);
/* Ends the group for good. leynet_group_send, and leynet_recovery_deliver with
 * this group, return CANCELLED, those that wait and those that begin later. May
 * run concurrently with them and more than once. There is no receipt then,
 * although some members can have the message already: check with each before you
 * send it again. A stored publication lists all members it was on the way to as
 * uncertain, also those that have it. Settle each with leynet_recovery_reconcile.
 * Wait for all calls before you free the group. */
LeyNetStatus leynet_group_cancel(const LeyNetGroup *);
void leynet_group_free(LeyNetGroup *);
/* Alternative to accept. Review the public card, confirm within 12s or free to decline.
 * Free the approval after either decision. A pending result may be reconciled or forgotten. */
LeyNetStatus leynet_network_review(const LeyNetNetwork *, char **card, uint8_t *access, LeyNetApproval **out);
/* previous is NULL, or the device this one replaces. threshold 0 confirms as
 * the owner. 1..16 also waits for that many votes from leynet_network_vote, but
 * not beyond those 12s. Then it waits up to 15s for the new device to connect,
 * and returns DELIVERY_UNCERTAIN if it does not. See leynet_network_pending. */
LeyNetStatus leynet_approval_confirm(const LeyNetApproval *, uint8_t threshold, const char *previous, char **peer_id);
void leynet_approval_free(LeyNetApproval *);
LeyNetStatus leynet_network_pending(const LeyNetNetwork *, char **out_json);
/* Waits until a pending device has connected. A timeout of 0 checks once. */
LeyNetStatus leynet_network_reconcile(const LeyNetNetwork *, const char *peer_id, uint32_t timeout_ms);
/* Access values are 0 for full, 1 for services and 2 for packets. */
LeyNetStatus leynet_network_set_member(const LeyNetNetwork *, const char *peer_id,
    const char *name, uint8_t access);
LeyNetStatus leynet_network_invite(const LeyNetNetwork *, uint8_t access, char **out_code);
void leynet_code_free(char *code);
LeyNetStatus leynet_network_accept(const LeyNetNetwork *, char **out_peer_id);
LeyNetStatus leynet_network_cancel_invite(const LeyNetNetwork *);
LeyNetStatus leynet_network_pair(const LeyNetNetwork *, const char *code, char **out_peer_id);
LeyNetStatus leynet_network_forget(const LeyNetNetwork *, const char *peer_id);
LeyNetStatus leynet_network_snapshot(const LeyNetNetwork *, char **out_json);
LeyNetStatus leynet_network_inject(const LeyNetNetwork *, uint8_t layer, const uint8_t *data, size_t len);
LeyNetStatus leynet_network_read(const LeyNetNetwork *, uint8_t *layer, uint8_t **data, size_t *len);
enum { LEYNET_ORDERED, LEYNET_DATAGRAM, LEYNET_SEQUENCED, LEYNET_LATEST };
enum { LEYNET_NORMAL, LEYNET_BACKGROUND, LEYNET_INTERACTIVE };
/* Both ends open the same name. Either may open first. A passive end only
 * answers, and also learns about an interruption without sending. */
typedef struct LeyNetChannelOptions {
    size_t size;
    const char *peer;            /* required */
    const char *name;            /* required */
    uint32_t stream;             /* nonzero opens an independent ordered stream */
    uint32_t ttl_ms;             /* drop older messages, for unordered modes */
    uint32_t timeout_ms;         /* 0 waits without a limit for the other end */
    uint8_t mode;                /* LEYNET_ORDERED by default */
    uint8_t priority;            /* LEYNET_NORMAL by default */
    bool service;                /* allow a peer limited to services */
    bool passive;
} LeyNetChannelOptions;
LeyNetStatus leynet_messages_open(const LeyNetNetwork *, const LeyNetChannelOptions *, LeyNetMessages **out);
/* Returns once the peer has the message, or once an unordered one is sent.
 * stream is 1..16 and shares the channel's order. Use 1 unless you need more.
 * A timeout of 0 waits without a limit. */
LeyNetStatus leynet_messages_send(const LeyNetMessages *, uint32_t stream, const uint8_t *data, size_t len, uint32_t timeout_ms);
/* Send many messages from one thread without waiting a round trip for each.
 * queue returns once the channel has room and reports an earlier failure if
 * there was one. flush returns once the peer has every queued message. Flush
 * before freeing. After TIMEOUT flush again. A timeout of 0 waits without a
 * limit. */
LeyNetStatus leynet_messages_queue(const LeyNetMessages *, uint32_t stream, const uint8_t *data, size_t len);
LeyNetStatus leynet_messages_flush(const LeyNetMessages *, uint32_t timeout_ms);
/* A timeout of 0 polls. */
LeyNetStatus leynet_messages_receive(const LeyNetMessages *, uint32_t timeout_ms,
    uint32_t *stream, uint8_t **data, size_t *len);
LeyNetStatus leynet_messages_stats(const LeyNetMessages *, char **out_json);
/* Ends the channel for good. send, queue, flush and receive return CANCELLED,
 * those that wait and those that begin later. May run concurrently with them and
 * more than once. A message that was queued or had begun to leave can still
 * arrive. The peer hears of the end when you free the handle. Wait for all calls
 * before that. */
LeyNetStatus leynet_messages_cancel(const LeyNetMessages *);
/* Free event and progress JSON with leynet_string_free.
 * One cursor per observer, starting at open. On CAPACITY refresh the
 * snapshot and continue. After the shutdown event next returns STATE.
 * Free only when idle. A timeout of 0 polls. */
typedef struct LeyNetEvents LeyNetEvents;
LeyNetStatus leynet_events_open(const LeyNetNetwork *, LeyNetEvents **out);
LeyNetStatus leynet_events_next(const LeyNetEvents *, uint32_t timeout_ms, char **out_json);
void leynet_events_free(LeyNetEvents *);
enum { LEYNET_SUSPEND, LEYNET_RESUME, LEYNET_REBIND };
LeyNetStatus leynet_network_lifecycle(const LeyNetNetwork *, uint8_t operation);
/* Replace the managed network generation after an interface change.
 * On failure the network remains suspended. */
LeyNetStatus leynet_network_migrate(const LeyNetNetwork *, const LeyNetNetworkIo *);
enum { LEYNET_CODE, LEYNET_LINK, LEYNET_SVG, LEYNET_QR_UNICODE };
LeyNetStatus leynet_code_format(const char *code, uint8_t format, char **out_secret);
/* The device that owns this network. Returns LEYNET_EMPTY (and sets out_peer_id
 * to NULL) when this device owns the network or has not joined one. Free with
 * leynet_string_free. */
LeyNetStatus leynet_network_owner(const LeyNetNetwork *, char **out_peer_id);
/* Reusable listener for peer_ids, or for every present and future member when
 * peer_ids is NULL. Waiting devices use no channel. Open one listener per
 * name. One accept at a time. wait=true waits through temporary pauses and
 * capacity pressure. Timeout keeps it armed. A timeout of 0 polls.
 * Keep the network alive. Finish calls before freeing the listener. */
typedef struct LeyNetListener LeyNetListener;
LeyNetStatus leynet_listener_open(const LeyNetNetwork *, const char *name, const char *peer_ids, LeyNetListener **out);
LeyNetStatus leynet_listener_accept(const LeyNetListener *, bool wait, uint32_t timeout_ms, LeyNetMessages **out);
void leynet_listener_free(LeyNetListener *);
LeyNetStatus leynet_messages_peer(const LeyNetMessages *, char **out_peer_id);
typedef struct LeyNetTransferReceipt {
    uint64_t bytes;
    uint64_t resumed_from;
    uint8_t sha256[32];
} LeyNetTransferReceipt;
/* A transfer handle controls and observes one run from another thread. */
typedef struct LeyNetTransfer LeyNetTransfer;
enum { LEYNET_TRANSFER_PAUSE, LEYNET_TRANSFER_RESUME, LEYNET_TRANSFER_CANCEL };
LeyNetTransfer *leynet_transfer_create(void);
LeyNetStatus leynet_transfer_command(const LeyNetTransfer *, uint8_t operation);
LeyNetStatus leynet_transfer_progress(const LeyNetTransfer *, char **out_json);
/* Both ends run a transfer with the same name. Without a key the transfer runs
 * once, and running it again resumes the partial file. With a key the network
 * records it, so it survives a restart. To continue recorded work, supply only
 * its key and original path. Receive inside a folder the application owns. */
typedef struct LeyNetTransferOptions {
    size_t size;
    const char *peer;
    const char *name;
    const char *path;            /* required, a local file */
    const char *key;             /* or NULL */
    uint64_t limit;              /* largest file to receive, in bytes */
    bool receive;
    uint8_t attempts;            /* with a key: 1..10, 0 selects 3 */
    bool reconcile;              /* with a key: settle an uncertain result */
} LeyNetTransferOptions;
/* Returns after the verified receipt or a failure. The transfer may be NULL. */
LeyNetStatus leynet_transfer_run(const LeyNetTransfer *, const LeyNetNetwork *,
    const LeyNetTransferOptions *, LeyNetTransferReceipt *out);
/* A NULL group only inspects the receipt. leynet_network_inventory lists live and
 * archived work, writer fences and leases. Check can_retire, can_abandon and
 * can_archive before changing a record. These flags are snapshots. */
LeyNetStatus leynet_recovery_stage(const LeyNetNetwork *, const char *key, const char *peer_ids, const char *name, const uint8_t *data, size_t len);
LeyNetStatus leynet_recovery_deliver(const LeyNetNetwork *, const char *key, const LeyNetGroup *, char **receipt_json);
LeyNetStatus leynet_recovery_reconcile(const LeyNetNetwork *, const char *key, const char *peer_id, uint8_t received);
/* Destructive local discard. A pending writer generation is sealed.
   No cancellation, redirection or assertion about remote delivery. */
LeyNetStatus leynet_recovery_abandon(const LeyNetNetwork *, const char *key);
/* Use a later epoch of the same topic and pass the original one.
 * OK with position zero proves non-commit. Any error leaves it unknown. */
LeyNetStatus leynet_subscriber_reconcile(const LeyNetSubscriber *, const char *key, uint64_t original_epoch, uint64_t *position);
LeyNetStatus leynet_recovery_retire(const LeyNetNetwork *, const char *key);
void leynet_transfer_free(LeyNetTransfer *);
/* Discovery hints are untrusted. Verify the full device card independently.
 * discover listens for the whole timeout, which has to be above 0. */
LeyNetStatus leynet_network_announce(const LeyNetNetwork *, const char *name, const char *destination);
LeyNetStatus leynet_network_discover(const LeyNetNetwork *, const char *bind_address, uint32_t timeout_ms, char **out_json);
LeyNetStatus leynet_network_pair_verified(const LeyNetNetwork *, const char *code, const char *device_json, char **peer_id);
/* Keep the service alive until its calls finish. One operation at a time per call.
 * next returns the request once on a server and successive replies on a client.
 * An OK zero-length chunk is distinct from EMPTY (end). Free payloads with leynet_bytes_free.
 * Freeing an unfinished call cancels it on the client or fails it on the server.
 * open, call, submit and commit need a timeout above 0. The one of a call covers
 * its replies too. */
typedef struct LeyNetService LeyNetService;
typedef struct LeyNetCall LeyNetCall;
LeyNetStatus leynet_service_open(const LeyNetNetwork *, const char *peer_id, const char *name,
    bool listen, uint32_t timeout_ms, LeyNetService **out);
LeyNetStatus leynet_service_call(const LeyNetService *, const uint8_t *, size_t, uint32_t timeout_ms, LeyNetCall **out);
/* Sequential command for a cooperating durable reducer. Free the JSON with leynet_string_free. */
LeyNetStatus leynet_network_devices(const LeyNetNetwork *, const char *account, char **ids_json);
LeyNetStatus leynet_network_interests(const LeyNetNetwork *, const char *comma_separated_pairs);
LeyNetStatus leynet_service_submit(const LeyNetService *, const char *writer, const uint8_t *data,
                                    size_t len, uint32_t timeout_ms, char **receipt_json);
LeyNetStatus leynet_service_commit(const LeyNetService *, uint64_t sequence, const uint8_t *data,
    size_t len, uint32_t timeout_ms, char **receipt_json);
/* Accept requests from allowed IDs (comma separated), or all eligible members
 * including later joins when peer_ids is NULL. Accept to drive new opens. A
 * timeout of 0 polls.
 * Read the caller before begin/reply. Free its ID with leynet_string_free. */
LeyNetStatus leynet_serve(const LeyNetNetwork *, const char *name, const char *peer_ids, LeyNetService **out);
LeyNetStatus leynet_call_peer(const LeyNetCall *, char **out);
LeyNetStatus leynet_service_accept(const LeyNetService *, uint32_t timeout_ms, LeyNetCall **out);
LeyNetStatus leynet_call_next(const LeyNetCall *, uint8_t **data, size_t *len);
/* Waits while the caller does not read. That ends with the time limit of its call,
 * which only the caller's device knows and enforces. leynet_call_cancel ends it
 * here. If the caller is gone it fails within 30s. */
LeyNetStatus leynet_call_reply(const LeyNetCall *, const uint8_t *data, size_t len, bool finish);
/* Answer leynet_service_submit and leynet_service_commit durably. Instead of
 * next, call begin with a private directory for this service and peer. OK gives
 * the stored state and the new command. Compute the next state without outside
 * effects and commit it, which stores it before it replies. EMPTY means that
 * this command was applied before and has been answered. Free both buffers with
 * leynet_bytes_free. Freeing the call instead of committing applies nothing. */
LeyNetStatus leynet_call_begin(const LeyNetCall *, const char *directory, uint8_t **state, size_t *state_len,
    uint8_t **command, size_t *command_len);
LeyNetStatus leynet_call_commit(const LeyNetCall *, const uint8_t *state, size_t len);
/* May run concurrently with next or reply. Wait for all calls before freeing. */
LeyNetStatus leynet_call_cancel(const LeyNetCall *);
void leynet_call_free(LeyNetCall *);
void leynet_service_free(LeyNetService *);
void leynet_messages_free(LeyNetMessages *);
/* Gracefully flush and stop the network without freeing the handle. Calls that
 * still wait on it end with an error. Wait for them before leynet_network_free.
 * Idempotent; subsequent leynet_network_free returns immediately. */
LeyNetStatus leynet_network_shutdown(const LeyNetNetwork *);
void leynet_network_free(LeyNetNetwork *);

typedef bool (*LeyNetPacketCallback)(void *user_data, const uint8_t *data, size_t len);

const char *leynet_version(void);
/* For a runtime in which only one thread can run callbacks, such as JavaScript.
 * LeyNet may hold a lock during a callback. If that thread then waits for the
 * same lock in another call, neither side could go on. So whenever the calling
 * thread waits inside LeyNet, it calls `serve` again and again. `serve` runs the
 * callbacks that are asked for and returns true within a few milliseconds. If it
 * returns false, LeyNet stops waiting and the call fails with LEYNET_STATE. Do
 * that for a call from inside a callback, which may wait for the callback itself.
 * NULL ends it. Not needed where callbacks run on any thread. */
void leynet_thread_serve(bool (*serve)(void *context), void *context);
/* Static ASCII name for a LeyNetStatus code (e.g. "ok", "configuration"), or
 * "unknown" for an unrecognized value. Never freed. */
const char *leynet_status_name(LeyNetStatus status);
/* Redacted explanation of the last failure on this thread, or "" after
 * LEYNET_OK or LEYNET_EMPTY. Never contains keys, codes or payloads.
 * Valid until the next leynet_* call on the same thread; do not free. */
const char *leynet_last_error(void);
void leynet_string_free(char *ptr);
void leynet_bytes_free(uint8_t *ptr, size_t len);
LeyNetStatus leynet_contact_validate(const char *card);

/* Optional config_json field "offline_window_seconds": how long members keep
 * working after losing this owner, at most 30 days. Defaults to 0 for a host
 * and to 86400 for an application network. A removed member that cannot reach the
 * owner keeps access to other members that cannot reach it for up to that long.
 * Persist leynet_host_profiles_json output verbatim for profiles_json. */
LeyNetStatus leynet_host_create(
    const uint8_t *secret_32,
    const char *config_json,
    const char *profiles_json,
    LeyNetHost **out_host
);
void leynet_host_free(LeyNetHost *host);

LeyNetStatus leynet_host_snapshot_json(LeyNetHost *host, char **out_json);
LeyNetStatus leynet_host_profiles_json(LeyNetHost *host, char **out_json);
LeyNetStatus leynet_host_start(LeyNetHost *host, const char *options_json);
LeyNetStatus leynet_host_stop(LeyNetHost *host);

LeyNetStatus leynet_host_trust_contact(
    LeyNetHost *host,
    const char *contact_json,
    char **out_profiles_json
);
LeyNetStatus leynet_host_forget_peer(
    LeyNetHost *host,
    const char *peer_id_hex,
    char **out_profiles_json
);
LeyNetStatus leynet_host_nearby(
    LeyNetHost *host,
    const char *peer_id_hex,
    const char *endpoint_or_null
);

LeyNetStatus leynet_host_inject(
    LeyNetHost *host,
    uint8_t layer,
    const uint8_t *data,
    size_t len
);
LeyNetStatus leynet_host_attach_ip_callback(
    LeyNetHost *host,
    LeyNetPacketCallback callback,
    void *user_data
);
LeyNetStatus leynet_host_read_packet(
    LeyNetHost *host,
    uint8_t *out_layer,
    uint8_t **out_data,
    size_t *out_len
);

LeyNetStatus leynet_host_grant_scope(
    LeyNetHost *host,
    const char *peer_id_hex,
    uint8_t scope_tag
);
LeyNetStatus leynet_host_revoke_scope(
    LeyNetHost *host,
    const char *peer_id_hex,
    uint8_t scope_tag
);
LeyNetStatus leynet_host_open_channel(
    LeyNetHost *host,
    const char *peer_id_hex,
    uint8_t scope_tag,
    LeyNetChannel **out_channel
);

uint64_t leynet_channel_path_revision(const LeyNetChannel *channel);
LeyNetStatus leynet_channel_send(
    LeyNetChannel *channel,
    const uint8_t *frame,
    size_t len
);
/* A timeout of 0 polls. */
LeyNetStatus leynet_channel_recv(
    LeyNetChannel *channel,
    uint32_t timeout_ms,
    bool *out_is_reset,
    uint64_t *out_path_revision,
    uint8_t **out_data,
    size_t *out_len
);
void leynet_channel_free(LeyNetChannel *channel);

#ifdef __cplusplus
}
#endif

#endif /* LEYNET_H */
