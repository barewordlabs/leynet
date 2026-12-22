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

/* Blocking high-level interface. Use independent threads for opposite ends.
 * Both parties open the same name. No handle may be freed during a call.
 * NULL directory selects ephemeral storage. NULL meeting hosts on loopback.
 * Free invitation strings with leynet_code_free and other strings with
 * leynet_string_free. Free received buffers with leynet_bytes_free. */
typedef struct LeyNetNetwork LeyNetNetwork;
typedef struct LeyNetMessages LeyNetMessages;
LeyNetStatus leynet_network_create(const uint8_t *secret32, const char *app_namespace,
    const char *directory, const char *meeting, LeyNetNetwork **out);
/* Same JSON settings as leynet_host_create. Named channels always require negotiation. */
LeyNetStatus leynet_network_create_configured(const uint8_t *secret32, const char *app_namespace,
    const char *directory, const char *meeting, const char *config_json, LeyNetNetwork **out);
enum { LEYNET_CONSTRAINED, LEYNET_MOBILE, LEYNET_DESKTOP, LEYNET_SERVER };
LeyNetStatus leynet_network_create_profile(const uint8_t *secret32, const char *app_namespace,
    const char *directory, const char *meeting, const char *config_json, uint8_t profile, LeyNetNetwork **out);
/* Opaque static X25519 slots. The table is copied. retain/release own the
 * context across all worker lifetimes, including after network_free. All
 * callbacks must be thread safe, bounded and non-reentrant. salt16 is NULL
 * for the root. Return true only after writing exactly 32 bytes. Never
 * retain argument buffers. agree must check the selected public key and
 * return the raw X25519 result, never the private key. */
typedef struct LeyNetKeyStore {
    void *context;
    void (*retain)(void *);
    void (*release)(void *);
    bool (*public_key)(void *, const uint8_t *salt16, uint8_t *out32);
    bool (*agree)(void *, const uint8_t *salt16, const uint8_t *public32,
                  const uint8_t *peer32, uint8_t *out32);
} LeyNetKeyStore;
/* Exercise root and 0..7 existing distinct profile salts twice without
 * networking. Supply count consecutive 16-byte salts or NULL for zero.
 * This checks key operations and mapping, not device provenance. */
LeyNetStatus leynet_key_store_check(const LeyNetKeyStore *, const uint8_t *salts, size_t count);
LeyNetStatus leynet_network_create_hardware(const LeyNetKeyStore *store, const char *app_namespace,
    const char *directory, const char *meeting, const char *config_json, uint8_t profile, LeyNetNetwork **out);
/* Application extensions. Copy the table, retain once and release after the
 * last worker. Callbacks must be thread safe, bounded and non-reentrant.
 * For custom storage supply both load and commit and a NULL directory. Hold
 * exclusive ownership for the whole lifetime. load(NULL,0) returns length,
 * 0 for absent or -1 for error. The second call fills exactly that length.
 * Commit must atomically replace the record. Never retain buffer pointers.
 * allow is an optional additional channel restriction, called on new opens.
 * Supply exactly one identity (key or keys). */
typedef struct LeyNetExtensions {
    void *context;
    void (*retain)(void *);
    void (*release)(void *);
    int64_t (*load)(void *, uint8_t *out, size_t capacity);
    bool (*commit)(void *, const uint8_t *data, size_t length);
    bool (*allow)(void *, const char *peer, const char *name, uint8_t kind);
} LeyNetExtensions;
LeyNetStatus leynet_network_create_extended(const uint8_t *key, const LeyNetKeyStore *keys,
    const char *app_namespace, const char *directory, const char *meeting, const char *config_json,
    uint8_t profile, const LeyNetExtensions *extensions, LeyNetNetwork **out);

typedef struct LeyNetApproval LeyNetApproval;
typedef struct LeyNetGroup LeyNetGroup;
typedef struct LeyNetTopic LeyNetTopic;
typedef struct LeyNetSubscriber LeyNetSubscriber;
typedef struct LeyNetTransport LeyNetTransport;

/* Additive managed APIs. Strings are UTF-8. Release allocated output strings
 * with leynet_string_free and buffers with leynet_bytes_free(data, len).
 * EMPTY leaves outputs untouched. Finish calls before freeing a handle. */
/* Local administrative reports include peer IDs, topic names and operation keys.
 * Release JSON with leynet_string_free. Limits 0..128, zero disables auto-archive. */
/* Kinds 0..7 are messages, service, stream, file, datagram, sequenced,
 * latest and RPC. Limits apply to new opens and live pacing. 255/0 resets.
 * resume_safe accepts 1..300000 ms. Read each outcome before acting. */
LeyNetStatus leynet_connectivity(const LeyNetNetwork *, const char *peer, uint8_t kind, char **out_json);
LeyNetStatus leynet_peer_limits(const LeyNetNetwork *, const char *peer, uint8_t channel_kinds, uint32_t bytes_per_second);
LeyNetStatus leynet_resume_safe(const LeyNetNetwork *, uint32_t timeout_ms, char **out_json);
/* Subscribe before the first pass. One waiter per cursor. Wait returns OK
 * for a new hint or timer expiry, EMPTY at shutdown and CANCELLED after
 * cancellation. Hints coalesce. Cancel may race wait and is permanent.
 * Join the waiter before freeing. The watch does not retain the network. */
typedef struct LeyNetRecoveryWatch LeyNetRecoveryWatch;
LeyNetStatus leynet_recovery_watch(const LeyNetNetwork *, LeyNetRecoveryWatch **out);
LeyNetStatus leynet_recovery_wait(const LeyNetRecoveryWatch *, uint32_t timeout_ms);
void leynet_recovery_cancel(const LeyNetRecoveryWatch *);
void leynet_recovery_watch_free(LeyNetRecoveryWatch *);
/* Capture the generation before an external scan. Validation does not grant trust. */
LeyNetStatus leynet_discovery_generation(const LeyNetNetwork *, uint64_t *out);
LeyNetStatus leynet_validate_discovery(const LeyNetNetwork *, uint64_t generation, const char *devices_json);
LeyNetStatus leynet_inventory(const LeyNetNetwork *, char **out_json);
LeyNetStatus leynet_resources(const LeyNetNetwork *, char **out_json);
LeyNetStatus leynet_recovery_archive(const LeyNetNetwork *, const char *key);
LeyNetStatus leynet_archive_limit(const LeyNetNetwork *, uint32_t limit);
/* Flags 1 battery saver, 2 thermal pressure, 4 background. Weights 0 inherit
 * or 1..16. Channel kind bit mask applies to new opens, 255 allows all. */
LeyNetStatus leynet_conditions(const LeyNetNetwork *, uint64_t generation, uint8_t metered,
    uint8_t flags, uint8_t background, uint8_t normal, uint8_t interactive, uint8_t channel_kinds);
LeyNetStatus leynet_pressure(const LeyNetNetwork *, char **out_json);
LeyNetStatus leynet_contact_card(const LeyNetNetwork *, char **out_card);
LeyNetStatus leynet_account_peer(const LeyNetNetwork *, const char *account, char **out_id);
/* Drain and close topics first. Retirement permanently fences a persistent
 * profile. Import ONLY an administrator-controlled retired store. */
LeyNetStatus leynet_retire_owner(const LeyNetNetwork *, const char *successor);
LeyNetStatus leynet_assume_ownership(const LeyNetNetwork *, const char *trusted_directory);
LeyNetStatus leynet_follow_owner(const LeyNetNetwork *, const char *previous, const char *verified_card);
LeyNetStatus leynet_unresolved(const LeyNetNetwork *, char **jobs_json);
LeyNetStatus leynet_bind_device(const LeyNetNetwork *, const char *account, const char *id, bool delegate);
LeyNetStatus leynet_approval_delegated(const LeyNetApproval *, uint8_t threshold, const char *previous, char **id);
LeyNetStatus leynet_vote(const LeyNetNetwork *, const char *owner, const char *card, uint8_t access, const char *previous, uint32_t timeout_ms);
LeyNetStatus leynet_topic_start(const LeyNetNetwork *, const char *peer_ids, const char *name, uint64_t epoch, const char *directory, LeyNetTopic **out);
/* Quiesce all publishers and drain readers before advancing membership.
 * If lag returns STATE, reopen the authoritative storage before serving. */
LeyNetStatus leynet_topic_lag(const LeyNetTopic *, char **lag_json);
LeyNetStatus leynet_topic_evict(const LeyNetTopic *, const char *reader);
/* Retain 1..32 prior epochs, default 8. */
LeyNetStatus leynet_topic_advance_with_history(const LeyNetTopic *, const char *peer_ids, uint32_t depth, uint64_t *epoch);
LeyNetStatus leynet_topic_advance(const LeyNetTopic *, const char *peer_ids, uint64_t *epoch);
void leynet_topic_free(LeyNetTopic *);
LeyNetStatus leynet_subscribe(const LeyNetNetwork *, const char *owner, const char *name, uint64_t epoch, LeyNetSubscriber **out);
LeyNetStatus leynet_publish(const LeyNetSubscriber *, const char *writer, const uint8_t *data, size_t len, uint64_t *position);
LeyNetStatus leynet_publication_next(const LeyNetSubscriber *, uint64_t *position, char **author, uint64_t *sequence, uint8_t **data, size_t *len);
LeyNetStatus leynet_acknowledge(const LeyNetSubscriber *, uint64_t position);
void leynet_subscriber_free(LeyNetSubscriber *);
LeyNetStatus leynet_transport(const LeyNetNetwork *, uint8_t count, LeyNetTransport **out);
LeyNetStatus leynet_path(const LeyNetTransport *, uint8_t index, uint16_t mtu, uint32_t rtt_ms, uint16_t loss_per_mille, bool metered);
LeyNetStatus leynet_ingest(const LeyNetTransport *, uint8_t index, const uint8_t *data, size_t len);
LeyNetStatus leynet_egress(const LeyNetTransport *, uint8_t index, char **peer, uint8_t **data, size_t *len);
void leynet_transport_free(LeyNetTransport *);
/* Copy a complete policy atomically. Masks use bits primary=1, carrier=2,
   direct=4. History 16..4096, low_power 0/1, costs in microseconds.
   Application data and probes only. Reapply after an interface change.
   Shared handles require external lifetime synchronization with free. */
LeyNetStatus leynet_path_preferences(const LeyNetNetwork *, uint8_t allowed, uint8_t metered, uint8_t low_power, uint32_t history, uint32_t primary, uint32_t carrier, uint32_t direct);
LeyNetStatus leynet_rate_limit(const LeyNetNetwork *, uint32_t bytes_per_second);
LeyNetStatus leynet_approval_replace(const LeyNetApproval *, const char *previous, char **peer_id);
LeyNetStatus leynet_network_set_on_demand(const LeyNetNetwork *, uint8_t enabled);
LeyNetStatus leynet_network_revoke(const LeyNetNetwork *, const char *peer_id);
LeyNetStatus leynet_network_allow_reenrollment(const LeyNetNetwork *, const char *peer_id);
LeyNetStatus leynet_network_revoked(const LeyNetNetwork *, char **out_json);
LeyNetStatus leynet_network_diagnostics(const LeyNetNetwork *, char **out_json);
/* Fixed membership, comma-separated peer IDs. Inspect each receipt even on
 * LEYNET_OK. Release all JSON results with leynet_string_free. */
LeyNetStatus leynet_group_open(const LeyNetNetwork *, const char *peer_ids, const char *name, LeyNetGroup **out);
LeyNetStatus leynet_group_send(const LeyNetGroup *, const uint8_t *bytes, size_t len, char **receipt_json);
void leynet_group_free(LeyNetGroup *);
LeyNetStatus leynet_publication_stage(const LeyNetNetwork *, const char *peer_ids, const char *name, const uint8_t *bytes, size_t len, const char *directory);
/* A NULL group only reads the journal. A live group submits pending entries. */
LeyNetStatus leynet_publication_deliver(const LeyNetGroup *, const char *directory, char **receipt_json);
LeyNetStatus leynet_publication_reconcile(const char *directory, const char *peer_id, uint8_t received);
/* Alternative to accept. Review the public card, confirm within 12s or free to decline.
 * Free the approval after either decision. A pending result may be reconciled or forgotten. */
LeyNetStatus leynet_network_review(const LeyNetNetwork *, char **card, uint8_t *access, LeyNetApproval **out);
LeyNetStatus leynet_approval_confirm(const LeyNetApproval *, char **peer_id);
void leynet_approval_free(LeyNetApproval *);
LeyNetStatus leynet_network_pending(const LeyNetNetwork *, char **out_json);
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
LeyNetStatus leynet_messages_open(const LeyNetNetwork *, const char *peer_id,
    const char *name, bool service, LeyNetMessages **out);
/* Independent stream. Both endpoints select the same nonzero stream.
 * Use the usual message send/receive/stats/free functions on the result. */
LeyNetStatus leynet_stream_open(const LeyNetNetwork *, const char *peer_id,
    const char *name, uint32_t stream, LeyNetMessages **out);
typedef struct LeyNetTransferReceipt {
    uint64_t bytes;
    uint64_t resumed_from;
    uint8_t sha256[32];
} LeyNetTransferReceipt;
/* Local UTF-8 paths only. Receive inside an application-owned directory.
 * Both calls block until receipt or failure. Retry using the same arguments. */
LeyNetStatus leynet_send_file(const LeyNetNetwork *, const char *peer_id,
    const char *name, const char *source, LeyNetTransferReceipt *out);
LeyNetStatus leynet_receive_file(const LeyNetNetwork *, const char *peer_id,
    const char *name, const char *destination, uint64_t limit, LeyNetTransferReceipt *out);
LeyNetStatus leynet_messages_send(const LeyNetMessages *, uint32_t stream, const uint8_t *data, size_t len);
LeyNetStatus leynet_messages_receive(const LeyNetMessages *, uint32_t timeout_ms,
    uint32_t *stream, uint8_t **data, size_t *len);
LeyNetStatus leynet_messages_stats(const LeyNetMessages *, char **out_json);
/* Free event and progress JSON with leynet_string_free.
 * One cursor per observer, starting at open. On CAPACITY refresh the
 * snapshot and continue. After the shutdown event next returns STATE.
 * Free only when idle. leynet_network_event keeps its shared cursor. */
typedef struct LeyNetEvents LeyNetEvents;
LeyNetStatus leynet_events_open(const LeyNetNetwork *, LeyNetEvents **out);
LeyNetStatus leynet_events_next(const LeyNetEvents *, uint32_t timeout_ms, char **out_json);
void leynet_events_free(LeyNetEvents *);
LeyNetStatus leynet_network_event(const LeyNetNetwork *, uint32_t timeout_ms, char **out_json);
enum { LEYNET_SUSPEND, LEYNET_RESUME, LEYNET_REBIND };
LeyNetStatus leynet_network_lifecycle(const LeyNetNetwork *, uint8_t operation);
enum { LEYNET_CODE, LEYNET_LINK, LEYNET_SVG };
LeyNetStatus leynet_code_format(const char *code, uint8_t format, char **out_secret);
enum { LEYNET_ORDERED, LEYNET_DATAGRAM, LEYNET_SEQUENCED, LEYNET_LATEST };
enum { LEYNET_BACKGROUND, LEYNET_NORMAL, LEYNET_INTERACTIVE };
LeyNetStatus leynet_messages_connect(const LeyNetNetwork *, const char *peer_id, const char *name,
    uint8_t mode, uint8_t priority, uint32_t ttl_ms, bool passive, uint32_t timeout_ms, LeyNetMessages **out);
/* Reusable allowlisted listener. One accept at a time. wait=true waits
 * through temporary pauses and capacity pressure. Timeout keeps it armed.
 * Keep the network alive. Finish calls before freeing the listener. */
typedef struct LeyNetListener LeyNetListener;
LeyNetStatus leynet_listener_open(const LeyNetNetwork *, const char *name, const char *peer_ids, LeyNetListener **out);
LeyNetStatus leynet_listener_accept(const LeyNetListener *, bool wait, uint32_t timeout_ms, LeyNetMessages **out);
void leynet_listener_free(LeyNetListener *);
LeyNetStatus leynet_messages_peer(const LeyNetMessages *, char **out_peer_id);
LeyNetStatus leynet_messages_send_with_timeout(const LeyNetMessages *, const uint8_t *data, size_t len, uint32_t timeout_ms);
typedef struct LeyNetTransfer LeyNetTransfer;
enum { LEYNET_TRANSFER_PAUSE, LEYNET_TRANSFER_RESUME, LEYNET_TRANSFER_CANCEL };
LeyNetTransfer *leynet_transfer_create(void);
LeyNetStatus leynet_transfer_command(const LeyNetTransfer *, uint8_t operation);
LeyNetStatus leynet_transfer_progress(const LeyNetTransfer *, char **out_json);
LeyNetStatus leynet_transfer_file(const LeyNetTransfer *, const LeyNetNetwork *, const char *peer_id,
    const char *name, const char *path, bool receive, uint64_t limit, LeyNetTransferReceipt *out);
LeyNetStatus leynet_transfer_job(const LeyNetTransfer *, const LeyNetNetwork *, const char *peer_id,
    const char *name, const char *path, bool receive, uint64_t limit, const char *directory,
    uint8_t attempts, bool reconcile, LeyNetTransferReceipt *out);
/* A NULL group only inspects the receipt. leynet_inventory lists live and
 * archived work, writer fences and leases. Check can_retire, can_abandon and
 * can_archive before changing a record. These flags are snapshots. */
LeyNetStatus leynet_recovery_transfer(const LeyNetTransfer *, const LeyNetNetwork *, const char *peer_id,
    const char *name, const char *path, bool receive, uint64_t limit, const char *key,
    uint8_t attempts, bool reconcile, LeyNetTransferReceipt *out);
/* Select an existing transfer by key. Require its original authorized path. */
LeyNetStatus leynet_recovery_reopen_transfer(const LeyNetTransfer *, const LeyNetNetwork *,
    const char *key, const char *path, uint8_t attempts, bool reconcile, LeyNetTransferReceipt *out);
LeyNetStatus leynet_recovery_stage(const LeyNetNetwork *, const char *key, const char *peer_ids, const char *name, const uint8_t *data, size_t len);
LeyNetStatus leynet_recovery_deliver(const LeyNetNetwork *, const char *key, const LeyNetGroup *, char **receipt_json);
LeyNetStatus leynet_recovery_reconcile(const LeyNetNetwork *, const char *key, const char *peer_id, uint8_t received);
/* Destructive local discard. A pending writer generation is sealed.
   No cancellation, redirection or assertion about remote delivery. */
LeyNetStatus leynet_recovery_abandon(const LeyNetNetwork *, const char *key);
/* Use a later epoch of the same topic. Pass the original epoch to
 * reconcile_epoch. reconcile_previous checks the immediate predecessor.
 * OK with position zero proves non-commit. Any error leaves it unknown. */
LeyNetStatus leynet_reconcile_epoch(const LeyNetSubscriber *, const char *key, uint64_t original_epoch, uint64_t *position);
LeyNetStatus leynet_reconcile_previous(const LeyNetSubscriber *, const char *key, uint64_t *position);
LeyNetStatus leynet_recovery_retire(const LeyNetNetwork *, const char *key);
void leynet_transfer_free(LeyNetTransfer *);
/* Discovery hints are untrusted. Verify the full device card independently. */
LeyNetStatus leynet_network_announce(const LeyNetNetwork *, const char *name, const char *destination);
LeyNetStatus leynet_network_discover(const LeyNetNetwork *, const char *bind_address, uint32_t timeout_ms, char **out_json);
LeyNetStatus leynet_network_pair_verified(const LeyNetNetwork *, const char *code, const char *device_json, char **peer_id);
/* Keep the service alive until its calls finish. One operation at a time per call.
 * next returns the request once on a server and successive replies on a client.
 * An OK zero-length chunk is distinct from EMPTY (end). Free payloads with leynet_bytes_free.
 * Freeing an unfinished call cancels it on the client or fails it on the server. */
typedef struct LeyNetService LeyNetService;
typedef struct LeyNetCall LeyNetCall;
LeyNetStatus leynet_service_open(const LeyNetNetwork *, const char *peer_id, const char *name,
    bool listen, uint32_t timeout_ms, LeyNetService **out);
LeyNetStatus leynet_service_call(const LeyNetService *, const uint8_t *, size_t, uint32_t timeout_ms, LeyNetCall **out);
/* Sequential command for a cooperating durable reducer. Free the JSON with leynet_string_free. */
LeyNetStatus leynet_devices(const LeyNetNetwork *, const char *account, char **ids_json);
LeyNetStatus leynet_interests(const LeyNetNetwork *, const char *comma_separated_pairs);
LeyNetStatus leynet_service_submit(const LeyNetService *, const char *writer, const uint8_t *data,
                                    size_t len, uint32_t timeout_ms, char **receipt_json);
LeyNetStatus leynet_service_commit(const LeyNetService *, uint64_t sequence, const uint8_t *data,
    size_t len, uint32_t timeout_ms, char **receipt_json);
LeyNetStatus leynet_service_accept(const LeyNetService *, uint32_t timeout_ms, LeyNetCall **out);
LeyNetStatus leynet_call_next(const LeyNetCall *, uint8_t **data, size_t *len);
LeyNetStatus leynet_call_reply(const LeyNetCall *, const uint8_t *data, size_t len, bool finish);
/* May run concurrently with next or reply. Wait for all calls before freeing. */
LeyNetStatus leynet_call_cancel(const LeyNetCall *);
void leynet_call_free(LeyNetCall *);
void leynet_service_free(LeyNetService *);
void leynet_messages_free(LeyNetMessages *);
void leynet_network_free(LeyNetNetwork *);

typedef bool (*LeyNetPacketCallback)(void *user_data, const uint8_t *data, size_t len);

const char *leynet_version(void);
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
