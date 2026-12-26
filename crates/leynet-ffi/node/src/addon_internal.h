/*
 * Internal shared types and declarations for LeyNet's modular Node-API addon:
 *   - addon_runtime.c   : worker thread pool, callback mailbox, HandleBox, JS arg helpers
 *   - addon_callbacks.c : CallbackBridge for KeyStore, Extensions & NetworkIo objects
 *   - addon_sync.c      : synchronous lightweight N-API ops + leynet_host_* / leynet_channel_*
 *   - addon_async.c     : async worker execution & Promise completion engine
 *   - addon.c           : async N-API entrypoints and NAPI_MODULE registration
 */

#ifndef LEYNET_NODE_ADDON_INTERNAL_H
#define LEYNET_NODE_ADDON_INTERNAL_H

#ifndef NAPI_VERSION
#define NAPI_VERSION 8
#endif

#if !defined(_WIN32) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE /* dladdr */
#endif

#include <node_api.h>
#include "leynet.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
typedef CRITICAL_SECTION LnMutex;
typedef CONDITION_VARIABLE LnCond;
typedef DWORD LnThread;
static inline LnThread ln_this_thread(void) { return GetCurrentThreadId(); }
static inline bool ln_same_thread(LnThread a, LnThread b) { return a == b; }
static inline void ln_mutex_init(LnMutex *m) { InitializeCriticalSection(m); }
static inline void ln_mutex_destroy(LnMutex *m) { DeleteCriticalSection(m); }
static inline void ln_mutex_lock(LnMutex *m) { EnterCriticalSection(m); }
static inline void ln_mutex_unlock(LnMutex *m) { LeaveCriticalSection(m); }
static inline void ln_cond_init(LnCond *c) { InitializeConditionVariable(c); }
static inline void ln_cond_destroy(LnCond *c) { (void)c; }
static inline void ln_cond_wait(LnCond *c, LnMutex *m) { SleepConditionVariableCS(c, m, INFINITE); }
static inline void ln_cond_signal(LnCond *c) { WakeConditionVariable(c); }
static inline void ln_cond_wait_for(LnCond *c, LnMutex *m, unsigned ms) {
    SleepConditionVariableCS(c, m, ms);
}
static inline uint64_t ln_clock_ms(void) { return GetTickCount64(); }
#else
#include <dlfcn.h>
#include <pthread.h>
#include <time.h>
typedef pthread_mutex_t LnMutex;
typedef pthread_cond_t LnCond;
typedef pthread_t LnThread;
static inline LnThread ln_this_thread(void) { return pthread_self(); }
static inline bool ln_same_thread(LnThread a, LnThread b) { return pthread_equal(a, b) != 0; }
static inline void ln_mutex_init(LnMutex *m) { pthread_mutex_init(m, NULL); }
static inline void ln_mutex_destroy(LnMutex *m) { pthread_mutex_destroy(m); }
static inline void ln_mutex_lock(LnMutex *m) { pthread_mutex_lock(m); }
static inline void ln_mutex_unlock(LnMutex *m) { pthread_mutex_unlock(m); }
static inline void ln_cond_init(LnCond *c) { pthread_cond_init(c, NULL); }
static inline void ln_cond_destroy(LnCond *c) { pthread_cond_destroy(c); }
static inline void ln_cond_wait(LnCond *c, LnMutex *m) { pthread_cond_wait(c, m); }
static inline void ln_cond_signal(LnCond *c) { pthread_cond_signal(c); }
static inline void ln_cond_wait_for(LnCond *c, LnMutex *m, unsigned ms) {
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += (time_t)(ms / 1000);
    until.tv_nsec += (long)(ms % 1000) * 1000000L;
    if (until.tv_nsec >= 1000000000L) {
        until.tv_sec += 1;
        until.tv_nsec -= 1000000000L;
    }
    pthread_cond_timedwait(c, m, &until);
}
static inline uint64_t ln_clock_ms(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000 + (uint64_t)now.tv_nsec / 1000000;
}
#endif

#ifdef _MSC_VER
#define LN_THREAD_LOCAL __declspec(thread)
#else
#define LN_THREAD_LOCAL _Thread_local
#endif

#define LEYNET_DETAIL_CAP 384

/* ------------------------------------------------------------------------- */
/* Shared worker pool, mailbox, handle box, and callback bridge types        */
/* ------------------------------------------------------------------------- */

typedef struct CallbackAsk {
    struct CallbackAsk *next;
    napi_threadsafe_function_call_js call;
    void *bridge;
    void *request;
} CallbackAsk;

typedef struct {
    LnMutex mu;
    int refs;
    bool closed;
    LnCond asked;
    CallbackAsk *first;
    CallbackAsk *last;
    LnThread thread; /* The only one that may use `env`. */
    napi_env env;
    napi_threadsafe_function tsfn;
    int pending; /* Accessed strictly on the JS thread. */
} Mailbox;

/*
 * What all callback bridges have in common. LeyNet can need one for longer than
 * its environment lives: a worker thread ends while its network is still open.
 * So `tsfn` is only used under `mu` and while `open` is set, and the memory stays
 * until both LeyNet and Node.js are done with it.
 */
#define BRIDGE_FUNCTIONS 6

typedef struct {
    Mailbox *mailbox;
    LnMutex mu;
    int64_t holders; /* LeyNet, and the call that created the bridge. */
    bool open;
    bool finalized; /* Node.js will not use the bridge again. */
    napi_threadsafe_function tsfn;
    napi_ref object; /* `this` for its functions. */
    napi_ref functions[BRIDGE_FUNCTIONS]; /* NULL if the object has none. */
    void (*wipe)(void *bridge); /* Can be NULL. */
} CallbackBridge;

typedef struct Job {
    struct Job *next;
    Mailbox *mailbox; /* NULL for a job that nobody waits for. */
    void (*run)(struct Job *job);
    void (*done)(napi_env env, struct Job *job);
    void (*abort)(struct Job *job);
    bool ends_others; /* Must not wait behind the calls that it ends. */
} Job;

typedef enum {
    HANDLE_NETWORK = 1,
    HANDLE_CHANNEL = 2,
    HANDLE_LISTENER = 3,
    HANDLE_SERVICE = 4,
    HANDLE_CALL = 5,
    HANDLE_EVENTS = 6,
    HANDLE_GROUP = 7,
    HANDLE_TOPIC = 8,
    HANDLE_SUBSCRIBER = 9,
    HANDLE_APPROVAL = 10,
    HANDLE_RECOVERY_WATCH = 11,
    HANDLE_TRANSFER = 12,
    HANDLE_TRANSPORT = 13,
    HANDLE_HOST = 14,
    HANDLE_RAW_CHANNEL = 15
} HandleKind;

typedef void (*HandleFreeFn)(void *);

typedef struct {
    LnMutex mu;
    HandleKind kind;
    void *ptr;
    HandleFreeFn free_fn;
    int active_ops;
    bool closed;
    bool finalized;
    bool async_free;
} HandleBox;

typedef struct JsKeyStoreBridge JsKeyStoreBridge;
typedef struct JsExtensionsBridge JsExtensionsBridge;
typedef struct JsNetworkIoBridge JsNetworkIoBridge;

typedef enum {
    OP_NETWORK_OPEN = 1,
    OP_KEY_STORE_CHECK,
    OP_NETWORK_INVITE,
    OP_NETWORK_ACCEPT,
    OP_NETWORK_PAIR,
    OP_NETWORK_SET_MEMBER,
    OP_NETWORK_REVOKE,
    OP_NETWORK_FORGET,
    OP_NETWORK_LIFECYCLE,
    OP_NETWORK_MIGRATE,
    OP_NETWORK_SHUTDOWN,
    OP_CHANNEL_OPEN,
    OP_CHANNEL_SEND,
    OP_CHANNEL_QUEUE,
    OP_CHANNEL_FLUSH,
    OP_CHANNEL_RECEIVE,
    OP_LISTENER_ACCEPT,
    OP_TRANSFER_RUN,
    OP_SERVICE_OPEN,
    OP_SERVE_OPEN,
    OP_SERVICE_CALL,
    OP_SERVICE_ACCEPT,
    OP_CALL_NEXT,
    OP_CALL_REPLY,
    OP_EVENTS_NEXT,
    OP_NETWORK_REVIEW,
    OP_APPROVAL_CONFIRM,
    OP_NETWORK_RECONCILE,
    OP_NETWORK_VOTE,
    OP_NETWORK_RETIRE_OWNER,
    OP_NETWORK_ASSUME_OWNERSHIP,
    OP_NETWORK_FOLLOW_OWNER,
    OP_NETWORK_RESUME_SAFE,
    OP_NETWORK_DISCOVER,
    OP_NETWORK_PAIR_VERIFIED,
    OP_GROUP_OPEN,
    OP_GROUP_SEND,
    OP_TOPIC_START,
    OP_TOPIC_EVICT,
    OP_TOPIC_ADVANCE,
    OP_SUBSCRIBER_OPEN,
    OP_SUBSCRIBER_PUBLISH,
    OP_SUBSCRIBER_NEXT,
    OP_SUBSCRIBER_ACKNOWLEDGE,
    OP_SUBSCRIBER_RECONCILE,
    OP_RECOVERY_WAIT,
    OP_RECOVERY_DELIVER,
    OP_SERVICE_SUBMIT,
    OP_SERVICE_COMMIT,
    OP_CALL_BEGIN,
    OP_CALL_COMMIT,
    OP_NETWORK_HEALTH,
    OP_NETWORK_CANCEL_INVITE,
    OP_NETWORK_UNRESOLVED,
    OP_NETWORK_INVENTORY,
    OP_NETWORK_RESOURCES,
    OP_NETWORK_ALLOW_REENROLLMENT,
    OP_NETWORK_BIND_DEVICE,
    OP_NETWORK_INTERESTS,
    OP_NETWORK_ARCHIVE_LIMIT,
    OP_NETWORK_ANNOUNCE,
    OP_RECOVERY_STAGE,
    OP_RECOVERY_RECONCILE,
    OP_RECOVERY_ABANDON,
    OP_RECOVERY_RETIRE,
    OP_RECOVERY_ARCHIVE,
    OP_RAW_CHANNEL_RECV
} AsyncOpKind;

typedef struct {
    Job job; /* First, so that a Job pointer is an AsyncWorkData pointer. */
    AsyncOpKind op;
    napi_deferred deferred;

    HandleBox *box;
    void *raw_ptr;
    HandleBox *box2;
    void *raw_ptr2;

    char *str1;
    char *str2;
    char *str3;
    char *str4;
    bool str1_is_secret;
    bool in_bytes_is_secret;
    uint8_t *in_bytes;
    size_t in_len;
    JsKeyStoreBridge *ks_bridge;
    JsExtensionsBridge *ext_bridge;
    JsNetworkIoBridge *io_bridge;

    uint8_t u8_a;
    uint8_t u8_b;
    uint8_t u8_c;
    uint32_t u32_a;
    uint32_t u32_b;
    uint32_t u32_c;
    uint64_t u64_a;
    bool bool_a;
    bool bool_b;

    LeyNetStatus status;
    char detail[LEYNET_DETAIL_CAP];
    char *out_str;
    bool out_str_is_secret;
    uint8_t *out_bytes;
    size_t out_len;
    uint8_t *out_bytes2;
    size_t out_len2;
    uint8_t out_u8;
    uint32_t out_stream;
    uint64_t out_u64;
    uint64_t out_u64_b;
    void *out_handle;
    HandleKind out_handle_kind;
    HandleFreeFn out_handle_free;
    LeyNetTransferReceipt out_receipt;
} AsyncWorkData;

/* ------------------------------------------------------------------------- */
/* addon_runtime.c exports                                                   */
/* ------------------------------------------------------------------------- */

extern LnMutex g_cb_count_mu;
extern int32_t g_active_cb_bridges;

void secure_zero(void *ptr, size_t len);
void capture_last_error(LeyNetStatus status, char detail[LEYNET_DETAIL_CAP]);
napi_value create_leynet_error(napi_env env, LeyNetStatus status, const char *detail);
napi_value throw_leynet_error(napi_env env, LeyNetStatus status, const char *detail);
napi_value throw_last_leynet_error(napi_env env, LeyNetStatus status);

void mailbox_unref(Mailbox *m);
Mailbox *mailbox_of(napi_env env);
void deliver_callbacks(napi_env env, napi_value cb, void *context, void *data);
bool ask_javascript(CallbackBridge *b, CallbackAsk *ask);
bool submit_job(napi_env env, Job *job);
bool open_mailbox(napi_env env);

void free_on_worker(napi_env env, void *ptr, HandleFreeFn free_fn);
void free_network_ptr(void *p);
void free_channel_ptr(void *p);
void free_listener_ptr(void *p);
void free_service_ptr(void *p);
void free_call_ptr(void *p);
void free_events_ptr(void *p);
void free_group_ptr(void *p);
void free_topic_ptr(void *p);
void free_subscriber_ptr(void *p);
void free_approval_ptr(void *p);
void free_recovery_watch_ptr(void *p);
void free_transfer_ptr(void *p);
void free_transport_ptr(void *p);
void free_host_ptr(void *p);
void free_raw_channel_ptr(void *p);

void close_handle_box(napi_env env, HandleBox *box);
void release_handle_op(napi_env env, HandleBox *box);
napi_value wrap_handle_ex(
    napi_env env, HandleKind kind, void *ptr, HandleFreeFn free_fn, bool async_free
);
napi_value wrap_handle(napi_env env, HandleKind kind, void *ptr, HandleFreeFn free_fn);
bool unwrap_handle(
    napi_env env, napi_value val, HandleKind expected_kind, bool require_open, HandleBox **out_box
);

bool is_null_or_undefined(napi_env env, napi_value val);
bool dup_js_string(
    napi_env env, napi_value val, bool allow_null, const char *field_name, char **out_str
);
bool get_js_u8(
    napi_env env, napi_value val, bool allow_undefined, uint8_t default_val,
    const char *field_name, uint8_t *out_val
);
bool get_js_u16(
    napi_env env, napi_value val, bool allow_undefined, uint16_t default_val,
    const char *field_name, uint16_t *out_val
);
bool get_js_u32(
    napi_env env, napi_value val, bool allow_undefined, uint32_t default_val,
    const char *field_name, uint32_t *out_val
);
bool get_js_u64(
    napi_env env, napi_value val, bool allow_undefined, uint64_t default_val,
    const char *field_name, uint64_t *out_val
);
bool get_js_bool(
    napi_env env, napi_value val, bool allow_undefined, bool default_val,
    const char *field_name, bool *out_val
);
bool borrow_js_bytes(
    napi_env env, napi_value val, bool allow_null, const char *field_name,
    const uint8_t **out_ptr, size_t *out_len
);
bool copy_js_bytes(
    napi_env env, napi_value val, bool allow_null, const char *field_name,
    uint8_t **out_copy, size_t *out_len
);
napi_value make_js_buffer_from_leynet(napi_env env, uint8_t *data, size_t len);
bool get_prop(napi_env env, napi_value obj, const char *key, napi_value *out);

/* ------------------------------------------------------------------------- */
/* addon_callbacks.c exports                                                 */
/* ------------------------------------------------------------------------- */

napi_value fn_active_callback_count(napi_env env, napi_callback_info info);
void bridge_release(void *ctx);
bool create_js_key_store_bridge(napi_env env, napi_value obj, JsKeyStoreBridge **out_bridge);
void fill_key_store_table(JsKeyStoreBridge *b, LeyNetKeyStore *table);
bool create_js_extensions_bridge(napi_env env, napi_value obj, JsExtensionsBridge **out_bridge);
void fill_extensions_table(JsExtensionsBridge *b, LeyNetExtensions *table);
bool create_js_network_io_bridge(napi_env env, napi_value obj, JsNetworkIoBridge **out_bridge);
void fill_network_io_table(JsNetworkIoBridge *b, LeyNetNetworkIo *table);

/* ------------------------------------------------------------------------- */
/* addon_async.c exports                                                     */
/* ------------------------------------------------------------------------- */

void free_async_inputs(AsyncWorkData *w);
napi_value queue_async_op2(napi_env env, AsyncWorkData *w, HandleBox *box, HandleBox *box2);
napi_value queue_async_op(napi_env env, AsyncWorkData *w, HandleBox *box);
AsyncWorkData *alloc_work(napi_env env, AsyncOpKind op);

/* ------------------------------------------------------------------------- */
/* addon_sync.c N-API handlers                                               */
/* ------------------------------------------------------------------------- */

napi_value fn_version(napi_env env, napi_callback_info info);
napi_value fn_status_name(napi_env env, napi_callback_info info);
napi_value fn_code_format(napi_env env, napi_callback_info info);
napi_value fn_network_create(napi_env env, napi_callback_info info);
napi_value fn_network_owner(napi_env env, napi_callback_info info);
napi_value fn_network_snapshot(napi_env env, napi_callback_info info);
napi_value fn_network_diagnostics(napi_env env, napi_callback_info info);
napi_value fn_network_pressure(napi_env env, napi_callback_info info);
napi_value fn_network_contact_card(napi_env env, napi_callback_info info);
napi_value fn_network_free(napi_env env, napi_callback_info info);
napi_value fn_channel_peer(napi_env env, napi_callback_info info);
napi_value fn_channel_stats(napi_env env, napi_callback_info info);
napi_value fn_channel_free(napi_env env, napi_callback_info info);
napi_value fn_listener_open(napi_env env, napi_callback_info info);
napi_value fn_listener_free(napi_env env, napi_callback_info info);
napi_value fn_service_free(napi_env env, napi_callback_info info);
napi_value fn_call_peer(napi_env env, napi_callback_info info);
napi_value fn_call_cancel(napi_env env, napi_callback_info info);
napi_value fn_call_free(napi_env env, napi_callback_info info);
napi_value fn_events_open(napi_env env, napi_callback_info info);
napi_value fn_events_free(napi_env env, napi_callback_info info);
napi_value fn_contact_validate(napi_env env, napi_callback_info info);
napi_value fn_network_revoked(napi_env env, napi_callback_info info);
napi_value fn_network_pending(napi_env env, napi_callback_info info);
napi_value fn_network_account_peer(napi_env env, napi_callback_info info);
napi_value fn_network_devices(napi_env env, napi_callback_info info);
napi_value fn_network_connectivity(napi_env env, napi_callback_info info);
napi_value fn_network_peer_limits(napi_env env, napi_callback_info info);
napi_value fn_network_rate_limit(napi_env env, napi_callback_info info);
napi_value fn_network_set_on_demand(napi_env env, napi_callback_info info);
napi_value fn_network_path_preferences(napi_env env, napi_callback_info info);
napi_value fn_network_conditions(napi_env env, napi_callback_info info);
napi_value fn_network_discovery_generation(napi_env env, napi_callback_info info);
napi_value fn_network_validate_discovery(napi_env env, napi_callback_info info);
napi_value fn_network_inject(napi_env env, napi_callback_info info);
napi_value fn_network_read(napi_env env, napi_callback_info info);
napi_value fn_group_free(napi_env env, napi_callback_info info);
napi_value fn_topic_lag(napi_env env, napi_callback_info info);
napi_value fn_topic_free(napi_env env, napi_callback_info info);
napi_value fn_subscriber_free(napi_env env, napi_callback_info info);
napi_value fn_approval_free(napi_env env, napi_callback_info info);
napi_value fn_recovery_watch_open(napi_env env, napi_callback_info info);
napi_value fn_recovery_watch_cancel(napi_env env, napi_callback_info info);
napi_value fn_recovery_watch_free(napi_env env, napi_callback_info info);
napi_value fn_transfer_create(napi_env env, napi_callback_info info);
napi_value fn_transfer_command(napi_env env, napi_callback_info info);
napi_value fn_transfer_progress(napi_env env, napi_callback_info info);
napi_value fn_transfer_free(napi_env env, napi_callback_info info);
napi_value fn_transport_open(napi_env env, napi_callback_info info);
napi_value fn_transport_path(napi_env env, napi_callback_info info);
napi_value fn_transport_ingest(napi_env env, napi_callback_info info);
napi_value fn_transport_egress(napi_env env, napi_callback_info info);
napi_value fn_transport_free(napi_env env, napi_callback_info info);

/* Lower-level packet-owning host & raw LNC1 channel N-API handlers */
napi_value fn_host_create(napi_env env, napi_callback_info info);
napi_value fn_host_free(napi_env env, napi_callback_info info);
napi_value fn_host_profiles_json(napi_env env, napi_callback_info info);
napi_value fn_host_snapshot_json(napi_env env, napi_callback_info info);
napi_value fn_host_start(napi_env env, napi_callback_info info);
napi_value fn_host_stop(napi_env env, napi_callback_info info);
napi_value fn_host_trust_contact(napi_env env, napi_callback_info info);
napi_value fn_host_forget_peer(napi_env env, napi_callback_info info);
napi_value fn_host_nearby(napi_env env, napi_callback_info info);
napi_value fn_host_inject(napi_env env, napi_callback_info info);
napi_value fn_host_read_packet(napi_env env, napi_callback_info info);
napi_value fn_host_grant_scope(napi_env env, napi_callback_info info);
napi_value fn_host_revoke_scope(napi_env env, napi_callback_info info);
napi_value fn_host_open_channel(napi_env env, napi_callback_info info);
napi_value fn_raw_channel_path_revision(napi_env env, napi_callback_info info);
napi_value fn_raw_channel_send(napi_env env, napi_callback_info info);
napi_value fn_raw_channel_free(napi_env env, napi_callback_info info);

#endif /* LEYNET_NODE_ADDON_INTERNAL_H */
