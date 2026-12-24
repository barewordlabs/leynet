/*
 * Zero-dependency C Node-API (NAPI_VERSION 8) native addon for LeyNet's
 * application C ABI (`crates/leynet-ffi/include/leynet.h`).
 *
 * Design invariants:
 * - Blocking LeyNet operations run off the JS event loop on this addon's own
 *   threads. libuv has four by default and shares them with `fs` and `dns`, so
 *   a few calls that wait for a message would stop everything else.
 * - `leynet_last_error()` is read immediately on the failing thread and
 *   surfaced on JS Error objects via `.status`, `.statusName`, and `.detail`.
 * - Every native handle is wrapped in a type-tagged `HandleBox` with
 *   in-flight operation accounting so explicit `close()` + GC finalization
 *   can never double-free or free a handle while an async call is running.
 * - Secret buffers (`secret32`, invitation codes) are explicitly wiped with
 *   `secure_zero()` before release; invitation outputs are freed with
 *   `leynet_code_free()`.
 */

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
static void ln_mutex_init(LnMutex *m) { InitializeCriticalSection(m); }
static void ln_mutex_destroy(LnMutex *m) { DeleteCriticalSection(m); }
static void ln_mutex_lock(LnMutex *m) { EnterCriticalSection(m); }
static void ln_mutex_unlock(LnMutex *m) { LeaveCriticalSection(m); }
static void ln_cond_init(LnCond *c) { InitializeConditionVariable(c); }
static void ln_cond_destroy(LnCond *c) { (void)c; }
static void ln_cond_wait(LnCond *c, LnMutex *m) { SleepConditionVariableCS(c, m, INFINITE); }
static void ln_cond_signal(LnCond *c) { WakeConditionVariable(c); }
static void ln_cond_wait_for(LnCond *c, LnMutex *m, unsigned seconds) {
    SleepConditionVariableCS(c, m, seconds * 1000);
}
#else
#include <dlfcn.h>
#include <pthread.h>
#include <time.h>
typedef pthread_mutex_t LnMutex;
typedef pthread_cond_t LnCond;
static void ln_mutex_init(LnMutex *m) { pthread_mutex_init(m, NULL); }
static void ln_mutex_destroy(LnMutex *m) { pthread_mutex_destroy(m); }
static void ln_mutex_lock(LnMutex *m) { pthread_mutex_lock(m); }
static void ln_mutex_unlock(LnMutex *m) { pthread_mutex_unlock(m); }
static void ln_cond_init(LnCond *c) { pthread_cond_init(c, NULL); }
static void ln_cond_destroy(LnCond *c) { pthread_cond_destroy(c); }
static void ln_cond_wait(LnCond *c, LnMutex *m) { pthread_cond_wait(c, m); }
static void ln_cond_signal(LnCond *c) { pthread_cond_signal(c); }
static void ln_cond_wait_for(LnCond *c, LnMutex *m, unsigned seconds) {
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += (time_t)seconds;
    pthread_cond_timedwait(c, m, &until);
}
#endif

#define LEYNET_DETAIL_CAP 384

/* ------------------------------------------------------------------------- */
/* Memory & error helpers                                                    */
/* ------------------------------------------------------------------------- */

static void secure_zero(void *ptr, size_t len) {
    if (ptr == NULL || len == 0) {
        return;
    }
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

static void capture_last_error(LeyNetStatus status, char detail[LEYNET_DETAIL_CAP]) {
    detail[0] = '\0';
    if (status == LEYNET_OK || status == LEYNET_EMPTY) {
        return;
    }
    const char *raw = leynet_last_error();
    if (raw != NULL && raw[0] != '\0') {
        size_t n = strlen(raw);
        if (n >= LEYNET_DETAIL_CAP) {
            n = LEYNET_DETAIL_CAP - 1;
        }
        memcpy(detail, raw, n);
        detail[n] = '\0';
    }
}

static napi_value create_leynet_error(napi_env env, LeyNetStatus status, const char *detail) {
    const char *status_name = leynet_status_name(status);
    if (status_name == NULL) {
        status_name = "unknown";
    }
    if (detail == NULL) {
        detail = "";
    }

    char message[512];
    if (detail[0] != '\0') {
        snprintf(
            message,
            sizeof(message),
            "LeyNet error [%s (%d)]: %s",
            status_name,
            (int)status,
            detail
        );
    } else {
        snprintf(
            message,
            sizeof(message),
            "LeyNet error [%s (%d)]",
            status_name,
            (int)status
        );
    }

    napi_value code_val = NULL;
    napi_value msg_val = NULL;
    napi_value err_obj = NULL;
    napi_create_string_utf8(env, status_name, NAPI_AUTO_LENGTH, &code_val);
    napi_create_string_utf8(env, message, NAPI_AUTO_LENGTH, &msg_val);
    napi_create_error(env, code_val, msg_val, &err_obj);

    napi_value status_val = NULL;
    napi_value name_val = NULL;
    napi_value detail_val = NULL;
    napi_create_int32(env, (int32_t)status, &status_val);
    napi_create_string_utf8(env, status_name, NAPI_AUTO_LENGTH, &name_val);
    napi_create_string_utf8(env, detail, NAPI_AUTO_LENGTH, &detail_val);

    napi_set_named_property(env, err_obj, "status", status_val);
    napi_set_named_property(env, err_obj, "statusName", name_val);
    napi_set_named_property(env, err_obj, "detail", detail_val);
    return err_obj;
}

static napi_value throw_leynet_error(napi_env env, LeyNetStatus status, const char *detail) {
    napi_value err = create_leynet_error(env, status, detail);
    napi_throw(env, err);
    return NULL;
}

static napi_value throw_last_leynet_error(napi_env env, LeyNetStatus status) {
    char detail[LEYNET_DETAIL_CAP];
    capture_last_error(status, detail);
    return throw_leynet_error(env, status, detail);
}

/* ------------------------------------------------------------------------- */
/* Worker threads                                                            */
/* ------------------------------------------------------------------------- */

/*
 * One pool for the process. It starts a thread whenever a job would otherwise
 * wait for another one, and drops threads that stay idle. Past the limit, jobs
 * wait in order.
 */
#define POOL_MAX_THREADS 1024
#define POOL_IDLE_SECONDS 10
#define POOL_STACK_BYTES (4u * 1024u * 1024u)

/*
 * Carries finished jobs back to the JS thread of one environment. Closing it
 * when the environment ends keeps late jobs away from a dead event loop.
 */
typedef struct {
    LnMutex mu;
    int refs;
    bool closed;
    napi_threadsafe_function tsfn;
    int pending; /* Accessed strictly on the JS thread. */
} Mailbox;

typedef struct Job {
    struct Job *next;
    Mailbox *mailbox; /* NULL for a job that nobody waits for. */
    void (*run)(struct Job *job);
    /* On the JS thread. Owns the job. */
    void (*done)(napi_env env, struct Job *job);
    /* Called if the JS environment ended before `done` could run. Owns the job. */
    void (*abort)(struct Job *job);
} Job;

static LnMutex g_cb_count_mu;
static int32_t g_active_cb_bridges = 0;

static struct {
    LnMutex mu;
    LnCond work;
    Job *head;
    Job *tail;
    int queued;
    int idle;
    int threads;
} g_pool;

static void mailbox_unref(Mailbox *m) {
    ln_mutex_lock(&m->mu);
    bool last = --m->refs == 0;
    ln_mutex_unlock(&m->mu);
    if (last) {
        ln_mutex_destroy(&m->mu);
        free(m);
    }
}

static void mailbox_deliver(napi_env env, napi_value cb, void *context, void *data) {
    (void)cb;
    Mailbox *m = (Mailbox *)context;
    Job *job = (Job *)data;
    if (env == NULL) {
        if (job != NULL && job->abort != NULL) {
            job->abort(job);
        }
        mailbox_unref(m);
        return;
    }
    if (--m->pending == 0) {
        napi_unref_threadsafe_function(env, m->tsfn);
    }
    job->done(env, job);
    mailbox_unref(m);
}

static void mailbox_close(void *data) {
    Mailbox *m = (Mailbox *)data;
    ln_mutex_lock(&m->mu);
    m->closed = true;
    ln_mutex_unlock(&m->mu);
    mailbox_unref(m);
}

static void pool_run(Job *job) {
    Mailbox *m = job->mailbox;
    job->run(job); /* Frees a job without a mailbox. */
    if (m == NULL) {
        return;
    }
    ln_mutex_lock(&m->mu);
    bool sent = !m->closed &&
                napi_call_threadsafe_function(m->tsfn, job, napi_tsfn_nonblocking) == napi_ok;
    ln_mutex_unlock(&m->mu);
    if (!sent) {
        /* The environment ended first; release native inputs/outputs without touching V8. */
        if (job->abort != NULL) {
            job->abort(job);
        }
        mailbox_unref(m);
    }
}

#ifdef _WIN32
static DWORD WINAPI pool_thread(LPVOID unused) {
#else
static void *pool_thread(void *unused) {
#endif
    (void)unused;
    ln_mutex_lock(&g_pool.mu);
    for (;;) {
        if (g_pool.head == NULL) {
            g_pool.idle++;
            ln_cond_wait_for(&g_pool.work, &g_pool.mu, POOL_IDLE_SECONDS);
            g_pool.idle--;
            if (g_pool.head == NULL) {
                break;
            }
        }
        Job *job = g_pool.head;
        g_pool.head = job->next;
        if (g_pool.head == NULL) {
            g_pool.tail = NULL;
        }
        g_pool.queued--;
        ln_mutex_unlock(&g_pool.mu);
        pool_run(job);
        ln_mutex_lock(&g_pool.mu);
    }
    g_pool.threads--;
    ln_mutex_unlock(&g_pool.mu);
    return 0;
}

static bool pool_spawn(void) {
#ifdef _WIN32
    HANDLE h = CreateThread(
        NULL, POOL_STACK_BYTES, pool_thread, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL
    );
    if (h == NULL) {
        return false;
    }
    CloseHandle(h);
    return true;
#else
    pthread_t tid;
    pthread_attr_t attr;
    if (pthread_attr_init(&attr) != 0) {
        return false;
    }
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, POOL_STACK_BYTES);
    int rc = pthread_create(&tid, &attr, pool_thread, NULL);
    pthread_attr_destroy(&attr);
    return rc == 0;
#endif
}

/* False if no thread can ever run the job. It still belongs to the caller. */
static bool pool_submit(Job *job) {
    job->next = NULL;
    ln_mutex_lock(&g_pool.mu);
    if (g_pool.queued + 1 > g_pool.idle && g_pool.threads < POOL_MAX_THREADS && pool_spawn()) {
        g_pool.threads++;
    }
    bool accepted = g_pool.threads > 0;
    if (accepted) {
        if (g_pool.tail == NULL) {
            g_pool.head = job;
        } else {
            g_pool.tail->next = job;
        }
        g_pool.tail = job;
        g_pool.queued++;
        ln_cond_signal(&g_pool.work);
    }
    ln_mutex_unlock(&g_pool.mu);
    return accepted;
}

/* Run a job and then its `done`, and keep the event loop alive until then. */
static bool submit_job(napi_env env, Job *job) {
    Mailbox *m = NULL;
    if (napi_get_instance_data(env, (void **)&m) != napi_ok || m == NULL) {
        return false;
    }
    ln_mutex_lock(&m->mu);
    bool open = !m->closed;
    if (open) {
        m->refs++;
    }
    ln_mutex_unlock(&m->mu);
    if (!open) {
        return false;
    }
    job->mailbox = m;
    /* First, so that the job cannot finish before it counts. */
    if (m->pending++ == 0) {
        napi_ref_threadsafe_function(env, m->tsfn);
    }
    if (pool_submit(job)) {
        return true;
    }
    if (--m->pending == 0) {
        napi_unref_threadsafe_function(env, m->tsfn);
    }
    mailbox_unref(m);
    return false;
}

/* A worker thread's exit can unload addons. This one still has threads. */
static void pool_init(void) {
    ln_mutex_init(&g_pool.mu);
    ln_cond_init(&g_pool.work);
    ln_mutex_init(&g_cb_count_mu);
#ifdef _WIN32
    HMODULE self = NULL;
    GetModuleHandleExW(
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
        (LPCWSTR)(void *)&g_pool,
        &self
    );
#else
    Dl_info info;
    if (dladdr((void *)&g_pool, &info) != 0 && info.dli_fname != NULL) {
        (void)dlopen(info.dli_fname, RTLD_LAZY | RTLD_NOLOAD | RTLD_NODELETE);
    }
#endif
}

#ifdef _WIN32
static INIT_ONCE g_pool_once = INIT_ONCE_STATIC_INIT;
static BOOL CALLBACK pool_init_once(PINIT_ONCE once, PVOID param, PVOID *context) {
    (void)once;
    (void)param;
    (void)context;
    pool_init();
    return TRUE;
}
#else
static pthread_once_t g_pool_once = PTHREAD_ONCE_INIT;
#endif

static bool open_mailbox(napi_env env) {
#ifdef _WIN32
    InitOnceExecuteOnce(&g_pool_once, pool_init_once, NULL, NULL);
#else
    pthread_once(&g_pool_once, pool_init);
#endif
    Mailbox *m = (Mailbox *)calloc(1, sizeof(Mailbox));
    if (m == NULL) {
        return false;
    }
    ln_mutex_init(&m->mu);
    m->refs = 1;
    napi_value name = NULL;
    if (napi_create_string_utf8(env, "leynet", NAPI_AUTO_LENGTH, &name) != napi_ok ||
        napi_create_threadsafe_function(
            env, NULL, NULL, name, 0, 1, NULL, NULL, m, mailbox_deliver, &m->tsfn
        ) != napi_ok) {
        mailbox_unref(m);
        return false;
    }
    napi_unref_threadsafe_function(env, m->tsfn);
    /* Hooks run in reverse order, so this one runs before the function's own. */
    return napi_add_env_cleanup_hook(env, mailbox_close, m) == napi_ok &&
           napi_set_instance_data(env, m, NULL, NULL) == napi_ok;
}

/* ------------------------------------------------------------------------- */
/* Type-tagged handle box with async op accounting and double-free guard     */
/* ------------------------------------------------------------------------- */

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
    HANDLE_TRANSPORT = 13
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
    bool async_free; /* Run free_fn on a worker thread to avoid blocking JS or callback deadlock. */
} HandleBox;

typedef struct {
    Job job; /* First, so that a Job pointer is a FreeJob pointer. */
    void *ptr;
    HandleFreeFn free_fn;
} FreeJob;

static void free_job_run(Job *job) {
    FreeJob *f = (FreeJob *)job;
    f->free_fn(f->ptr);
    if (job->mailbox == NULL) {
        free(f);
    }
}

static void free_job_done(napi_env env, Job *job) {
    (void)env;
    free(job);
}

static void free_job_abort(Job *job) {
    free(job);
}

/*
 * Free a handle on a worker thread. With `env`, the process stays alive until
 * that is done. Without it, this is safe inside a finalizer.
 */
static void free_on_worker(napi_env env, void *ptr, HandleFreeFn free_fn) {
    if (ptr == NULL || free_fn == NULL) {
        return;
    }
    FreeJob *f = (FreeJob *)calloc(1, sizeof(FreeJob));
    if (f != NULL) {
        f->job.run = free_job_run;
        f->job.done = free_job_done;
        f->job.abort = free_job_abort;
        f->ptr = ptr;
        f->free_fn = free_fn;
        if (env != NULL && submit_job(env, &f->job)) {
            return;
        }
        f->job.mailbox = NULL;
        if (pool_submit(&f->job)) {
            return;
        }
        free(f);
    }
    free_fn(ptr);
}

static void free_network_ptr(void *p) { leynet_network_free((LeyNetNetwork *)p); }
static void free_channel_ptr(void *p) { leynet_messages_free((LeyNetMessages *)p); }
static void free_listener_ptr(void *p) { leynet_listener_free((LeyNetListener *)p); }
static void free_service_ptr(void *p) { leynet_service_free((LeyNetService *)p); }
static void free_call_ptr(void *p) { leynet_call_free((LeyNetCall *)p); }
static void free_events_ptr(void *p) { leynet_events_free((LeyNetEvents *)p); }
static void free_group_ptr(void *p) { leynet_group_free((LeyNetGroup *)p); }
static void free_topic_ptr(void *p) { leynet_topic_free((LeyNetTopic *)p); }
static void free_subscriber_ptr(void *p) { leynet_subscriber_free((LeyNetSubscriber *)p); }
static void free_approval_ptr(void *p) { leynet_approval_free((LeyNetApproval *)p); }
static void free_recovery_watch_ptr(void *p) { leynet_recovery_watch_free((LeyNetRecoveryWatch *)p); }
static void free_transfer_ptr(void *p) { leynet_transfer_free((LeyNetTransfer *)p); }
static void free_transport_ptr(void *p) { leynet_transport_free((LeyNetTransport *)p); }

static void close_handle_box(napi_env env, HandleBox *box) {
    if (box == NULL) {
        return;
    }
    void *to_free = NULL;
    HandleFreeFn free_fn = NULL;
    bool async_free = false;
    ln_mutex_lock(&box->mu);
    box->closed = true;
    if (box->active_ops == 0 && box->ptr != NULL) {
        to_free = box->ptr;
        box->ptr = NULL;
        free_fn = box->free_fn;
        async_free = box->async_free;
    }
    ln_mutex_unlock(&box->mu);
    if (to_free != NULL && free_fn != NULL) {
        if (async_free) {
            free_on_worker(env, to_free, free_fn);
        } else {
            free_fn(to_free);
        }
    }
}

static void release_handle_op(napi_env env, HandleBox *box) {
    if (box == NULL) {
        return;
    }
    void *to_free = NULL;
    HandleFreeFn free_fn = NULL;
    bool async_free = false;
    bool destroy_box = false;
    ln_mutex_lock(&box->mu);
    box->active_ops--;
    if (box->active_ops == 0) {
        if (box->closed && box->ptr != NULL) {
            to_free = box->ptr;
            box->ptr = NULL;
            free_fn = box->free_fn;
            async_free = box->async_free;
        }
        if (box->finalized) {
            destroy_box = true;
        }
    }
    ln_mutex_unlock(&box->mu);
    if (to_free != NULL && free_fn != NULL) {
        if (async_free) {
            free_on_worker(env, to_free, free_fn);
        } else {
            free_fn(to_free);
        }
    }
    if (destroy_box) {
        ln_mutex_destroy(&box->mu);
        free(box);
    }
}

static void finalize_handle_box(napi_env env, void *data, void *hint) {
    (void)env;
    (void)hint;
    HandleBox *box = (HandleBox *)data;
    if (box == NULL) {
        return;
    }
    void *to_free = NULL;
    HandleFreeFn free_fn = NULL;
    bool async_free = false;
    bool destroy_box = false;
    ln_mutex_lock(&box->mu);
    box->closed = true;
    box->finalized = true;
    if (box->active_ops == 0) {
        if (box->ptr != NULL) {
            to_free = box->ptr;
            box->ptr = NULL;
            free_fn = box->free_fn;
            async_free = box->async_free;
        }
        destroy_box = true;
    }
    ln_mutex_unlock(&box->mu);
    if (to_free != NULL && free_fn != NULL) {
        if (async_free) {
            /* Never touch V8 allocations or block the GC thread while JS callbacks may run. */
            free_on_worker(NULL, to_free, free_fn);
        } else {
            free_fn(to_free);
        }
    }
    if (destroy_box) {
        ln_mutex_destroy(&box->mu);
        free(box);
    }
}

static napi_value wrap_handle_ex(
    napi_env env,
    HandleKind kind,
    void *ptr,
    HandleFreeFn free_fn,
    bool async_free
) {
    if (ptr == NULL) {
        return throw_leynet_error(env, LEYNET_INTERNAL, "Native library returned a null handle.");
    }
    HandleBox *box = (HandleBox *)calloc(1, sizeof(HandleBox));
    if (box == NULL) {
        if (async_free) {
            free_on_worker(NULL, ptr, free_fn);
        } else {
            free_fn(ptr);
        }
        return throw_leynet_error(env, LEYNET_INTERNAL, "Out of memory allocating handle box.");
    }
    ln_mutex_init(&box->mu);
    box->kind = kind;
    box->ptr = ptr;
    box->free_fn = free_fn;
    box->async_free = async_free;

    napi_value external = NULL;
    napi_status st = napi_create_external(env, box, finalize_handle_box, NULL, &external);
    if (st != napi_ok) {
        ln_mutex_destroy(&box->mu);
        free(box);
        if (async_free) {
            free_on_worker(NULL, ptr, free_fn);
        } else {
            free_fn(ptr);
        }
        return throw_leynet_error(env, LEYNET_INTERNAL, "Failed to create native external handle.");
    }
    return external;
}

static napi_value wrap_handle(napi_env env, HandleKind kind, void *ptr, HandleFreeFn free_fn) {
    return wrap_handle_ex(env, kind, ptr, free_fn, false);
}

static bool unwrap_handle(
    napi_env env,
    napi_value val,
    HandleKind expected_kind,
    bool require_open,
    HandleBox **out_box
) {
    napi_valuetype vtype = napi_undefined;
    if (napi_typeof(env, val, &vtype) != napi_ok || vtype != napi_external) {
        throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "Expected a native LeyNet handle.");
        return false;
    }
    void *data = NULL;
    if (napi_get_value_external(env, val, &data) != napi_ok || data == NULL) {
        throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "Invalid native LeyNet handle.");
        return false;
    }
    HandleBox *box = (HandleBox *)data;
    if (box->kind != expected_kind) {
        throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "Native handle type mismatch.");
        return false;
    }
    ln_mutex_lock(&box->mu);
    bool is_open = !box->closed && box->ptr != NULL;
    ln_mutex_unlock(&box->mu);
    if (require_open && !is_open) {
        throw_leynet_error(env, LEYNET_STATE, "Handle is closed.");
        return false;
    }
    *out_box = box;
    return true;
}

/* ------------------------------------------------------------------------- */
/* JS argument extraction helpers                                            */
/* ------------------------------------------------------------------------- */

static bool is_null_or_undefined(napi_env env, napi_value val) {
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, val, &t) != napi_ok) {
        return true;
    }
    return t == napi_null || t == napi_undefined;
}

static bool dup_js_string(
    napi_env env,
    napi_value val,
    bool allow_null,
    const char *field_name,
    char **out_str
) {
    *out_str = NULL;
    if (allow_null && is_null_or_undefined(env, val)) {
        return true;
    }
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, val, &t) != napi_ok || t != napi_string) {
        char msg[128];
        snprintf(msg, sizeof(msg), "%s must be a string.", field_name);
        throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, msg);
        return false;
    }
    size_t len = 0;
    if (napi_get_value_string_utf8(env, val, NULL, 0, &len) != napi_ok) {
        throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "Failed to measure string length.");
        return false;
    }
    char *buf = (char *)malloc(len + 1);
    if (buf == NULL) {
        throw_leynet_error(env, LEYNET_INTERNAL, "Out of memory duplicating string.");
        return false;
    }
    size_t copied = 0;
    if (napi_get_value_string_utf8(env, val, buf, len + 1, &copied) != napi_ok) {
        free(buf);
        throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "Failed to read UTF-8 string.");
        return false;
    }
    buf[copied] = '\0';
    if (memchr(buf, '\0', copied) != NULL) {
        secure_zero(buf, copied);
        free(buf);
        char msg[128];
        snprintf(msg, sizeof(msg), "%s must not contain embedded NUL bytes.", field_name);
        throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, msg);
        return false;
    }
    *out_str = buf;
    return true;
}

static bool get_js_u8(
    napi_env env,
    napi_value val,
    bool allow_undefined,
    uint8_t default_val,
    const char *field_name,
    uint8_t *out_val
) {
    if (allow_undefined && is_null_or_undefined(env, val)) {
        *out_val = default_val;
        return true;
    }
    napi_valuetype t = napi_undefined;
    double d = 0.0;
    if (napi_typeof(env, val, &t) != napi_ok || t != napi_number ||
        napi_get_value_double(env, val, &d) != napi_ok ||
        !(d >= 0.0 && d <= 255.0) || (double)(uint8_t)d != d) {
        char msg[128];
        snprintf(msg, sizeof(msg), "%s must be an integer in 0..255.", field_name);
        throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, msg);
        return false;
    }
    *out_val = (uint8_t)d;
    return true;
}

static bool get_js_u16(
    napi_env env,
    napi_value val,
    bool allow_undefined,
    uint16_t default_val,
    const char *field_name,
    uint16_t *out_val
) {
    if (allow_undefined && is_null_or_undefined(env, val)) {
        *out_val = default_val;
        return true;
    }
    napi_valuetype t = napi_undefined;
    double d = 0.0;
    if (napi_typeof(env, val, &t) != napi_ok || t != napi_number ||
        napi_get_value_double(env, val, &d) != napi_ok ||
        !(d >= 0.0 && d <= 65535.0) || (double)(uint16_t)d != d) {
        char msg[128];
        snprintf(msg, sizeof(msg), "%s must be an integer in 0..65535.", field_name);
        throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, msg);
        return false;
    }
    *out_val = (uint16_t)d;
    return true;
}

static bool get_js_u32(
    napi_env env,
    napi_value val,
    bool allow_undefined,
    uint32_t default_val,
    const char *field_name,
    uint32_t *out_val
) {
    if (allow_undefined && is_null_or_undefined(env, val)) {
        *out_val = default_val;
        return true;
    }
    napi_valuetype t = napi_undefined;
    double d = 0.0;
    if (napi_typeof(env, val, &t) != napi_ok || t != napi_number ||
        napi_get_value_double(env, val, &d) != napi_ok ||
        !(d >= 0.0 && d <= 4294967295.0) || (double)(uint32_t)d != d) {
        char msg[128];
        snprintf(msg, sizeof(msg), "%s must be an unsigned 32-bit integer.", field_name);
        throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, msg);
        return false;
    }
    *out_val = (uint32_t)d;
    return true;
}

static bool get_js_u64(
    napi_env env,
    napi_value val,
    bool allow_undefined,
    uint64_t default_val,
    const char *field_name,
    uint64_t *out_val
) {
    if (allow_undefined && is_null_or_undefined(env, val)) {
        *out_val = default_val;
        return true;
    }
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, val, &t) != napi_ok) {
        throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "Invalid numeric argument.");
        return false;
    }
    if (t == napi_bigint) {
        bool lossless = false;
        uint64_t v = 0;
        if (napi_get_value_bigint_uint64(env, val, &v, &lossless) != napi_ok || !lossless) {
            char msg[128];
            snprintf(msg, sizeof(msg), "%s must be a non-negative 64-bit integer.", field_name);
            throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, msg);
            return false;
        }
        *out_val = v;
        return true;
    }
    if (t == napi_number) {
        double d = 0.0;
        if (napi_get_value_double(env, val, &d) != napi_ok ||
            !(d >= 0.0 && d <= 9007199254740991.0) || (double)(uint64_t)d != d) {
            char msg[128];
            snprintf(msg, sizeof(msg), "%s must be a non-negative safe integer.", field_name);
            throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, msg);
            return false;
        }
        *out_val = (uint64_t)d;
        return true;
    }
    char msg[128];
    snprintf(msg, sizeof(msg), "%s must be an unsigned integer or bigint.", field_name);
    throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, msg);
    return false;
}

static bool get_js_bool(
    napi_env env,
    napi_value val,
    bool allow_undefined,
    bool default_val,
    const char *field_name,
    bool *out_val
) {
    if (allow_undefined && is_null_or_undefined(env, val)) {
        *out_val = default_val;
        return true;
    }
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, val, &t) != napi_ok || t != napi_boolean ||
        napi_get_value_bool(env, val, out_val) != napi_ok) {
        char msg[128];
        snprintf(msg, sizeof(msg), "%s must be a boolean.", field_name);
        throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, msg);
        return false;
    }
    return true;
}

static bool borrow_js_bytes(
    napi_env env,
    napi_value val,
    bool allow_null,
    const char *field_name,
    const uint8_t **out_ptr,
    size_t *out_len
) {
    *out_ptr = NULL;
    *out_len = 0;
    if (allow_null && is_null_or_undefined(env, val)) {
        return true;
    }
    bool is_buf = false;
    if (napi_is_buffer(env, val, &is_buf) == napi_ok && is_buf) {
        void *data = NULL;
        size_t len = 0;
        if (napi_get_buffer_info(env, val, &data, &len) != napi_ok) {
            throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "Failed to read Buffer.");
            return false;
        }
        *out_ptr = (const uint8_t *)data;
        *out_len = len;
        return true;
    }
    bool is_ta = false;
    if (napi_is_typedarray(env, val, &is_ta) == napi_ok && is_ta) {
        napi_typedarray_type ta_type;
        size_t length = 0;
        void *data = NULL;
        napi_value ab = NULL;
        size_t offset = 0;
        if (napi_get_typedarray_info(env, val, &ta_type, &length, &data, &ab, &offset) != napi_ok) {
            throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "Failed to read TypedArray.");
            return false;
        }
        if (ta_type != napi_uint8_array && ta_type != napi_uint8_clamped_array) {
            char msg[128];
            snprintf(msg, sizeof(msg), "%s must be a Uint8Array or Buffer.", field_name);
            throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, msg);
            return false;
        }
        *out_ptr = (const uint8_t *)data;
        *out_len = length;
        return true;
    }
    char msg[128];
    snprintf(msg, sizeof(msg), "%s must be a Uint8Array or Buffer.", field_name);
    throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, msg);
    return false;
}

static bool copy_js_bytes(
    napi_env env,
    napi_value val,
    bool allow_null,
    const char *field_name,
    uint8_t **out_copy,
    size_t *out_len
) {
    *out_copy = NULL;
    *out_len = 0;
    const uint8_t *src = NULL;
    size_t len = 0;
    if (!borrow_js_bytes(env, val, allow_null, field_name, &src, &len)) {
        return false;
    }
    if (len == 0) {
        return true;
    }
    uint8_t *copy = (uint8_t *)malloc(len);
    if (copy == NULL) {
        throw_leynet_error(env, LEYNET_INTERNAL, "Out of memory copying payload.");
        return false;
    }
    memcpy(copy, src, len);
    *out_copy = copy;
    *out_len = len;
    return true;
}

static napi_value make_js_buffer_from_leynet(napi_env env, uint8_t *data, size_t len) {
    napi_value buf = NULL;
    napi_status st;
    if (data == NULL || len == 0) {
        st = napi_create_buffer(env, 0, NULL, &buf);
    } else {
        st = napi_create_buffer_copy(env, len, data, NULL, &buf);
    }
    if (data != NULL) {
        leynet_bytes_free(data, len);
    }
    if (st != napi_ok) {
        return NULL;
    }
    return buf;
}

static bool get_prop(napi_env env, napi_value obj, const char *key, napi_value *out) {
    return napi_get_named_property(env, obj, key, out) == napi_ok;
}

/* ------------------------------------------------------------------------- */
/* Synchronous lightweight operations                                        */
/* ------------------------------------------------------------------------- */

static napi_value fn_version(napi_env env, napi_callback_info info) {
    (void)info;
    const char *ver = leynet_version();
    napi_value result = NULL;
    napi_create_string_utf8(env, ver ? ver : "", NAPI_AUTO_LENGTH, &result);
    return result;
}

static napi_value fn_status_name(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc < 1) {
        return throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "statusName requires 1 argument.");
    }
    int32_t code = 0;
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, argv[0], &t) != napi_ok || t != napi_number ||
        napi_get_value_int32(env, argv[0], &code) != napi_ok) {
        return throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "status must be an integer.");
    }
    const char *name = leynet_status_name((LeyNetStatus)code);
    napi_value result = NULL;
    napi_create_string_utf8(env, name ? name : "unknown", NAPI_AUTO_LENGTH, &result);
    return result;
}

static napi_value fn_code_format(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc < 2) {
        return throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "codeFormat requires (code, format).");
    }

    char *code = NULL;
    uint8_t fmt = 0;
    if (!dup_js_string(env, argv[0], false, "code", &code)) {
        return NULL;
    }
    if (!get_js_u8(env, argv[1], false, 0, "format", &fmt)) {
        secure_zero(code, strlen(code));
        free(code);
        return NULL;
    }

    char *out_secret = NULL;
    LeyNetStatus status = leynet_code_format(code, fmt, &out_secret);
    secure_zero(code, strlen(code));
    free(code);

    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }

    napi_value result = NULL;
    napi_status nst = napi_create_string_utf8(env, out_secret ? out_secret : "", NAPI_AUTO_LENGTH, &result);
    leynet_code_free(out_secret);
    if (nst != napi_ok) {
        return throw_leynet_error(env, LEYNET_INTERNAL, "Failed to create formatted string.");
    }
    return result;
}

static napi_value fn_network_create(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc < 1) {
        return throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "networkCreate requires an options object.");
    }
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, argv[0], &t) != napi_ok || t != napi_object) {
        return throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "options must be an object.");
    }

    napi_value v_secret = NULL, v_ns = NULL, v_dir = NULL, v_meeting = NULL;
    napi_value v_config = NULL, v_profile = NULL, v_wrapped = NULL, v_req = NULL;
    get_prop(env, argv[0], "secret32", &v_secret);
    get_prop(env, argv[0], "namespace", &v_ns);
    get_prop(env, argv[0], "directory", &v_dir);
    get_prop(env, argv[0], "meeting", &v_meeting);
    get_prop(env, argv[0], "configJson", &v_config);
    get_prop(env, argv[0], "profile", &v_profile);
    get_prop(env, argv[0], "wrapped", &v_wrapped);
    get_prop(env, argv[0], "requireProtection", &v_req);

    const uint8_t *secret_src = NULL;
    size_t secret_len = 0;
    if (!borrow_js_bytes(env, v_secret, false, "secret32", &secret_src, &secret_len)) {
        return NULL;
    }
    if (secret_len != 32) {
        return throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "secret32 must be exactly 32 bytes.");
    }

    char *ns = NULL, *dir = NULL, *meeting = NULL, *config_json = NULL;
    uint8_t profile = 0, req_prot = 0;
    bool wrapped = false;
    bool ok = dup_js_string(env, v_ns, false, "namespace", &ns) &&
              dup_js_string(env, v_dir, true, "directory", &dir) &&
              dup_js_string(env, v_meeting, true, "meeting", &meeting) &&
              dup_js_string(env, v_config, true, "configJson", &config_json) &&
              get_js_u8(env, v_profile, true, 0, "profile", &profile) &&
              get_js_bool(env, v_wrapped, true, false, "wrapped", &wrapped) &&
              get_js_u8(env, v_req, true, 0, "requireProtection", &req_prot);
    if (!ok) {
        free(ns);
        free(dir);
        free(meeting);
        free(config_json);
        return NULL;
    }

    uint8_t secret_copy[32];
    memcpy(secret_copy, secret_src, 32);

    LeyNetOptions opts;
    memset(&opts, 0, sizeof(opts));
    opts.size = sizeof(opts);
    opts.secret32 = secret_copy;
    opts.app_namespace = ns;
    opts.directory = dir;
    opts.meeting = meeting;
    opts.config_json = config_json;
    opts.profile = profile;
    opts.wrapped = wrapped;
    opts.require_protection = req_prot;

    LeyNetNetwork *net = NULL;
    LeyNetStatus status = leynet_network_create(&opts, &net);

    secure_zero(secret_copy, sizeof(secret_copy));
    free(ns);
    free(dir);
    free(meeting);
    free(config_json);

    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    return wrap_handle_ex(env, HANDLE_NETWORK, net, free_network_ptr, true);
}

static napi_value fn_network_owner(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    char *peer_id = NULL;
    LeyNetStatus status = leynet_network_owner((const LeyNetNetwork *)box->ptr, &peer_id);
    if (status == LEYNET_EMPTY) {
        napi_value null_val = NULL;
        napi_get_null(env, &null_val);
        return null_val;
    }
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value result = NULL;
    napi_status nst = napi_create_string_utf8(env, peer_id ? peer_id : "", NAPI_AUTO_LENGTH, &result);
    leynet_string_free(peer_id);
    if (nst != napi_ok) {
        return throw_leynet_error(env, LEYNET_INTERNAL, "Failed to allocate owner peer ID string.");
    }
    return result;
}

typedef LeyNetStatus (*NetStringQueryFn)(const LeyNetNetwork *, char **);

static napi_value run_net_string_query(
    napi_env env,
    napi_callback_info info,
    NetStringQueryFn query_fn
) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    char *out = NULL;
    LeyNetStatus status = query_fn((const LeyNetNetwork *)box->ptr, &out);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value result = NULL;
    napi_status nst = napi_create_string_utf8(env, out ? out : "", NAPI_AUTO_LENGTH, &result);
    leynet_string_free(out);
    if (nst != napi_ok) {
        return throw_leynet_error(env, LEYNET_INTERNAL, "Failed to create string result.");
    }
    return result;
}

static napi_value fn_network_snapshot(napi_env env, napi_callback_info info) {
    return run_net_string_query(env, info, leynet_network_snapshot);
}

static napi_value fn_network_diagnostics(napi_env env, napi_callback_info info) {
    return run_net_string_query(env, info, leynet_network_diagnostics);
}

static napi_value fn_network_pressure(napi_env env, napi_callback_info info) {
    return run_net_string_query(env, info, leynet_network_pressure);
}

static napi_value fn_network_contact_card(napi_env env, napi_callback_info info) {
    return run_net_string_query(env, info, leynet_network_contact_card);
}

static napi_value free_handle_impl(napi_env env, napi_callback_info info, HandleKind expected_kind) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], expected_kind, false, &box)) {
        return NULL;
    }
    close_handle_box(env, box);
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

static napi_value fn_network_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_NETWORK);
}

static napi_value fn_channel_peer(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_CHANNEL, true, &box)) {
        return NULL;
    }
    char *peer_id = NULL;
    LeyNetStatus status = leynet_messages_peer((const LeyNetMessages *)box->ptr, &peer_id);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value result = NULL;
    napi_status nst = napi_create_string_utf8(env, peer_id ? peer_id : "", NAPI_AUTO_LENGTH, &result);
    leynet_string_free(peer_id);
    if (nst != napi_ok) {
        return throw_leynet_error(env, LEYNET_INTERNAL, "Failed to allocate peer string.");
    }
    return result;
}

static napi_value fn_channel_stats(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_CHANNEL, true, &box)) {
        return NULL;
    }
    char *stats = NULL;
    LeyNetStatus status = leynet_messages_stats((const LeyNetMessages *)box->ptr, &stats);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value result = NULL;
    napi_status nst = napi_create_string_utf8(env, stats ? stats : "", NAPI_AUTO_LENGTH, &result);
    leynet_string_free(stats);
    if (nst != napi_ok) {
        return throw_leynet_error(env, LEYNET_INTERNAL, "Failed to allocate stats string.");
    }
    return result;
}

static napi_value fn_channel_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_CHANNEL);
}

static napi_value fn_listener_open(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    char *name = NULL;
    char *peer_ids = NULL;
    if (!dup_js_string(env, argv[1], false, "name", &name)) {
        return NULL;
    }
    if (argc >= 3 && !dup_js_string(env, argv[2], true, "peerIds", &peer_ids)) {
        free(name);
        return NULL;
    }

    LeyNetListener *listener = NULL;
    LeyNetStatus status = leynet_listener_open(
        (const LeyNetNetwork *)box->ptr,
        name,
        peer_ids,
        &listener
    );
    free(name);
    free(peer_ids);

    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    return wrap_handle(env, HANDLE_LISTENER, listener, free_listener_ptr);
}

static napi_value fn_listener_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_LISTENER);
}

static napi_value fn_service_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_SERVICE);
}

static napi_value fn_call_peer(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_CALL, true, &box)) {
        return NULL;
    }
    char *peer_id = NULL;
    LeyNetStatus status = leynet_call_peer((const LeyNetCall *)box->ptr, &peer_id);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value result = NULL;
    napi_status nst = napi_create_string_utf8(env, peer_id ? peer_id : "", NAPI_AUTO_LENGTH, &result);
    leynet_string_free(peer_id);
    if (nst != napi_ok) {
        return throw_leynet_error(env, LEYNET_INTERNAL, "Failed to allocate caller string.");
    }
    return result;
}

static napi_value fn_call_cancel(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_CALL, true, &box)) {
        return NULL;
    }
    LeyNetStatus status = leynet_call_cancel((const LeyNetCall *)box->ptr);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

static napi_value fn_call_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_CALL);
}

static napi_value fn_events_open(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    LeyNetEvents *events = NULL;
    LeyNetStatus status = leynet_events_open((const LeyNetNetwork *)box->ptr, &events);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    return wrap_handle(env, HANDLE_EVENTS, events, free_events_ptr);
}

static napi_value fn_events_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_EVENTS);
}

static napi_value fn_contact_validate(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc < 1) {
        return throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "contactValidate requires 1 argument.");
    }
    char *card = NULL;
    if (!dup_js_string(env, argv[0], false, "card", &card)) {
        return NULL;
    }
    LeyNetStatus status = leynet_contact_validate(card);
    free(card);
    napi_value out = NULL;
    napi_get_boolean(env, status == LEYNET_OK, &out);
    return out;
}

static napi_value fn_network_revoked(napi_env env, napi_callback_info info) {
    return run_net_string_query(env, info, leynet_network_revoked);
}

static napi_value fn_network_pending(napi_env env, napi_callback_info info) {
    return run_net_string_query(env, info, leynet_network_pending);
}

static napi_value fn_network_account_peer(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    char *account = NULL;
    if (!dup_js_string(env, argv[1], false, "account", &account)) {
        return NULL;
    }
    char *out = NULL;
    LeyNetStatus status = leynet_network_account_peer((const LeyNetNetwork *)box->ptr, account, &out);
    free(account);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value result = NULL;
    napi_status nst = napi_create_string_utf8(env, out ? out : "", NAPI_AUTO_LENGTH, &result);
    leynet_string_free(out);
    if (nst != napi_ok) {
        return throw_leynet_error(env, LEYNET_INTERNAL, "Failed to create peer ID string.");
    }
    return result;
}

static napi_value fn_network_devices(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    char *account = NULL;
    if (!dup_js_string(env, argv[1], false, "account", &account)) {
        return NULL;
    }
    char *out = NULL;
    LeyNetStatus status = leynet_network_devices((const LeyNetNetwork *)box->ptr, account, &out);
    free(account);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value result = NULL;
    napi_status nst = napi_create_string_utf8(env, out ? out : "", NAPI_AUTO_LENGTH, &result);
    leynet_string_free(out);
    if (nst != napi_ok) {
        return throw_leynet_error(env, LEYNET_INTERNAL, "Failed to create devices string.");
    }
    return result;
}

static napi_value fn_network_connectivity(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    char *peer = NULL;
    uint8_t kind = 0;
    if (!dup_js_string(env, argv[1], false, "peerId", &peer)) {
        return NULL;
    }
    if (argc >= 3 && !get_js_u8(env, argv[2], true, 0, "kind", &kind)) {
        free(peer);
        return NULL;
    }
    char *out = NULL;
    LeyNetStatus status = leynet_network_connectivity((const LeyNetNetwork *)box->ptr, peer, kind, &out);
    free(peer);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value result = NULL;
    napi_status nst = napi_create_string_utf8(env, out ? out : "", NAPI_AUTO_LENGTH, &result);
    leynet_string_free(out);
    if (nst != napi_ok) {
        return throw_leynet_error(env, LEYNET_INTERNAL, "Failed to create connectivity JSON.");
    }
    return result;
}

static napi_value fn_network_peer_limits(napi_env env, napi_callback_info info) {
    size_t argc = 4;
    napi_value argv[4];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 4 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    char *peer = NULL;
    uint8_t kinds = 255;
    uint32_t bps = 0;
    if (!dup_js_string(env, argv[1], false, "peerId", &peer) ||
        !get_js_u8(env, argv[2], true, 255, "channelKinds", &kinds) ||
        !get_js_u32(env, argv[3], true, 0, "bytesPerSecond", &bps)) {
        free(peer);
        return NULL;
    }
    LeyNetStatus status = leynet_network_peer_limits((const LeyNetNetwork *)box->ptr, peer, kinds, bps);
    free(peer);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

static napi_value fn_network_rate_limit(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    uint32_t bps = 0;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box) ||
        !get_js_u32(env, argv[1], false, 0, "bytesPerSecond", &bps)) {
        return NULL;
    }
    LeyNetStatus status = leynet_network_rate_limit((const LeyNetNetwork *)box->ptr, bps);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

static napi_value fn_network_set_on_demand(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    bool enabled = false;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box) ||
        !get_js_bool(env, argv[1], false, false, "enabled", &enabled)) {
        return NULL;
    }
    LeyNetStatus status = leynet_network_set_on_demand((const LeyNetNetwork *)box->ptr, enabled ? 1 : 0);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

static napi_value fn_network_path_preferences(napi_env env, napi_callback_info info) {
    size_t argc = 8;
    napi_value argv[8];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 8 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    uint8_t allowed = 7, metered = 0;
    bool low_power = false;
    uint32_t history = 256, primary = 0, carrier = 0, direct = 0;
    if (!get_js_u8(env, argv[1], true, 7, "allowed", &allowed) ||
        !get_js_u8(env, argv[2], true, 0, "metered", &metered) ||
        !get_js_bool(env, argv[3], true, false, "lowPower", &low_power) ||
        !get_js_u32(env, argv[4], true, 256, "history", &history) ||
        !get_js_u32(env, argv[5], true, 0, "primary", &primary) ||
        !get_js_u32(env, argv[6], true, 0, "carrier", &carrier) ||
        !get_js_u32(env, argv[7], true, 0, "direct", &direct)) {
        return NULL;
    }
    LeyNetStatus status = leynet_network_path_preferences(
        (const LeyNetNetwork *)box->ptr,
        allowed,
        metered,
        low_power ? 1 : 0,
        history,
        primary,
        carrier,
        direct
    );
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

static napi_value fn_network_conditions(napi_env env, napi_callback_info info) {
    size_t argc = 8;
    napi_value argv[8];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 8 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    uint64_t generation = 0;
    uint8_t metered = 0, flags = 0, bg = 0, normal = 0, interactive = 0, kinds = 255;
    if (!get_js_u64(env, argv[1], false, 0, "generation", &generation) ||
        !get_js_u8(env, argv[2], true, 0, "metered", &metered) ||
        !get_js_u8(env, argv[3], true, 0, "flags", &flags) ||
        !get_js_u8(env, argv[4], true, 0, "background", &bg) ||
        !get_js_u8(env, argv[5], true, 0, "normal", &normal) ||
        !get_js_u8(env, argv[6], true, 0, "interactive", &interactive) ||
        !get_js_u8(env, argv[7], true, 255, "channelKinds", &kinds)) {
        return NULL;
    }
    LeyNetStatus status = leynet_network_conditions(
        (const LeyNetNetwork *)box->ptr, generation, metered, flags, bg, normal, interactive, kinds
    );
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

static napi_value fn_network_discovery_generation(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    uint64_t gen = 0;
    LeyNetStatus status = leynet_network_discovery_generation((const LeyNetNetwork *)box->ptr, &gen);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value out = NULL;
    napi_create_double(env, (double)gen, &out);
    return out;
}

static napi_value fn_network_validate_discovery(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 3 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    uint64_t gen = 0;
    char *devices_json = NULL;
    if (!get_js_u64(env, argv[1], false, 0, "generation", &gen) ||
        !dup_js_string(env, argv[2], false, "devicesJson", &devices_json)) {
        return NULL;
    }
    LeyNetStatus status = leynet_network_validate_discovery(
        (const LeyNetNetwork *)box->ptr, gen, devices_json
    );
    free(devices_json);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

static napi_value fn_network_inject(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    uint8_t layer = 0;
    const uint8_t *data = NULL;
    size_t len = 0;
    if (argc < 3 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box) ||
        !get_js_u8(env, argv[1], false, 0, "layer", &layer) ||
        !borrow_js_bytes(env, argv[2], false, "data", &data, &len)) {
        return NULL;
    }
    LeyNetStatus status = leynet_network_inject((const LeyNetNetwork *)box->ptr, layer, data, len);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

static napi_value fn_network_read(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    uint8_t layer = 0;
    uint8_t *data = NULL;
    size_t len = 0;
    LeyNetStatus status = leynet_network_read((const LeyNetNetwork *)box->ptr, &layer, &data, &len);
    if (status == LEYNET_EMPTY) {
        napi_value null_val = NULL;
        napi_get_null(env, &null_val);
        return null_val;
    }
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value buf = make_js_buffer_from_leynet(env, data, len);
    napi_value obj = NULL;
    if (buf == NULL || napi_create_object(env, &obj) != napi_ok) {
        return throw_leynet_error(env, LEYNET_INTERNAL, "Failed to marshal packet.");
    }
    napi_value v_layer = NULL;
    napi_create_uint32(env, layer, &v_layer);
    napi_set_named_property(env, obj, "layer", v_layer);
    napi_set_named_property(env, obj, "data", buf);
    return obj;
}

static napi_value fn_group_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_GROUP);
}

static napi_value fn_topic_lag(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_TOPIC, true, &box)) {
        return NULL;
    }
    char *out = NULL;
    LeyNetStatus status = leynet_topic_lag((const LeyNetTopic *)box->ptr, &out);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value result = NULL;
    napi_status nst = napi_create_string_utf8(env, out ? out : "", NAPI_AUTO_LENGTH, &result);
    leynet_string_free(out);
    if (nst != napi_ok) {
        return throw_leynet_error(env, LEYNET_INTERNAL, "Failed to allocate lag JSON.");
    }
    return result;
}

static napi_value fn_topic_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_TOPIC);
}

static napi_value fn_subscriber_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_SUBSCRIBER);
}

static napi_value fn_approval_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_APPROVAL);
}

static napi_value fn_recovery_watch_open(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    LeyNetRecoveryWatch *watch = NULL;
    LeyNetStatus status = leynet_recovery_watch((const LeyNetNetwork *)box->ptr, &watch);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    return wrap_handle(env, HANDLE_RECOVERY_WATCH, watch, free_recovery_watch_ptr);
}

static napi_value fn_recovery_watch_cancel(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_RECOVERY_WATCH, true, &box)) {
        return NULL;
    }
    leynet_recovery_cancel((const LeyNetRecoveryWatch *)box->ptr);
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

static napi_value fn_recovery_watch_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_RECOVERY_WATCH);
}

static napi_value fn_transfer_create(napi_env env, napi_callback_info info) {
    (void)info;
    LeyNetTransfer *t = leynet_transfer_create();
    return wrap_handle(env, HANDLE_TRANSFER, t, free_transfer_ptr);
}

static napi_value fn_transfer_command(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    uint8_t op = 0;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_TRANSFER, true, &box) ||
        !get_js_u8(env, argv[1], false, 0, "operation", &op)) {
        return NULL;
    }
    LeyNetStatus status = leynet_transfer_command((const LeyNetTransfer *)box->ptr, op);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

static napi_value fn_transfer_progress(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_TRANSFER, true, &box)) {
        return NULL;
    }
    char *out = NULL;
    LeyNetStatus status = leynet_transfer_progress((const LeyNetTransfer *)box->ptr, &out);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value result = NULL;
    napi_status nst = napi_create_string_utf8(env, out ? out : "", NAPI_AUTO_LENGTH, &result);
    leynet_string_free(out);
    if (nst != napi_ok) {
        return throw_leynet_error(env, LEYNET_INTERNAL, "Failed to allocate progress JSON.");
    }
    return result;
}

static napi_value fn_transfer_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_TRANSFER);
}

static napi_value fn_transport_open(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    uint8_t count = 0;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box) ||
        !get_js_u8(env, argv[1], false, 0, "count", &count)) {
        return NULL;
    }
    LeyNetTransport *tr = NULL;
    LeyNetStatus status = leynet_transport_open((const LeyNetNetwork *)box->ptr, count, &tr);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    return wrap_handle(env, HANDLE_TRANSPORT, tr, free_transport_ptr);
}

static napi_value fn_transport_path(napi_env env, napi_callback_info info) {
    size_t argc = 6;
    napi_value argv[6];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    uint8_t index = 0;
    uint16_t mtu = 0, loss = 0;
    uint32_t rtt_ms = 0;
    bool metered = false;
    if (argc < 6 || !unwrap_handle(env, argv[0], HANDLE_TRANSPORT, true, &box) ||
        !get_js_u8(env, argv[1], false, 0, "index", &index) ||
        !get_js_u16(env, argv[2], false, 0, "mtu", &mtu) ||
        !get_js_u32(env, argv[3], false, 0, "rttMs", &rtt_ms) ||
        !get_js_u16(env, argv[4], true, 0, "lossPerMille", &loss) ||
        !get_js_bool(env, argv[5], true, false, "metered", &metered)) {
        return NULL;
    }
    LeyNetStatus status = leynet_transport_path(
        (const LeyNetTransport *)box->ptr, index, mtu, rtt_ms, loss, metered
    );
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

static napi_value fn_transport_ingest(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    uint8_t index = 0;
    const uint8_t *data = NULL;
    size_t len = 0;
    if (argc < 3 || !unwrap_handle(env, argv[0], HANDLE_TRANSPORT, true, &box) ||
        !get_js_u8(env, argv[1], false, 0, "index", &index) ||
        !borrow_js_bytes(env, argv[2], false, "data", &data, &len)) {
        return NULL;
    }
    LeyNetStatus status = leynet_transport_ingest((const LeyNetTransport *)box->ptr, index, data, len);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

static napi_value fn_transport_egress(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    uint8_t index = 0;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_TRANSPORT, true, &box) ||
        !get_js_u8(env, argv[1], false, 0, "index", &index)) {
        return NULL;
    }
    char *peer = NULL;
    uint8_t *data = NULL;
    size_t len = 0;
    LeyNetStatus status = leynet_transport_egress(
        (const LeyNetTransport *)box->ptr, index, &peer, &data, &len
    );
    if (status == LEYNET_EMPTY) {
        napi_value null_val = NULL;
        napi_get_null(env, &null_val);
        return null_val;
    }
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value v_peer = NULL;
    napi_status nst = napi_create_string_utf8(env, peer ? peer : "", NAPI_AUTO_LENGTH, &v_peer);
    leynet_string_free(peer);
    napi_value buf = make_js_buffer_from_leynet(env, data, len);
    napi_value obj = NULL;
    if (nst != napi_ok || buf == NULL || napi_create_object(env, &obj) != napi_ok) {
        return throw_leynet_error(env, LEYNET_INTERNAL, "Failed to marshal egress datagram.");
    }
    napi_set_named_property(env, obj, "peer", v_peer);
    napi_set_named_property(env, obj, "data", buf);
    return obj;
}

static napi_value fn_transport_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_TRANSPORT);
}

/* ------------------------------------------------------------------------- */
/* Thread-safe JS callback bridges (`LeyNetKeyStore` & `LeyNetExtensions`)   */
/* ------------------------------------------------------------------------- */

static void cb_bridge_count_delta(int32_t delta) {
    ln_mutex_lock(&g_cb_count_mu);
    g_active_cb_bridges += delta;
    ln_mutex_unlock(&g_cb_count_mu);
}

static napi_value fn_active_callback_count(napi_env env, napi_callback_info info) {
    (void)info;
    ln_mutex_lock(&g_cb_count_mu);
    int32_t count = g_active_cb_bridges;
    ln_mutex_unlock(&g_cb_count_mu);
    napi_value out = NULL;
    napi_create_int32(env, count, &out);
    return out;
}

static bool extract_js_bytes_nothrow(
    napi_env env,
    napi_value val,
    const uint8_t **out_ptr,
    size_t *out_len
) {
    *out_ptr = NULL;
    *out_len = 0;
    bool is_buf = false;
    if (napi_is_buffer(env, val, &is_buf) == napi_ok && is_buf) {
        void *data = NULL;
        size_t len = 0;
        if (napi_get_buffer_info(env, val, &data, &len) == napi_ok) {
            *out_ptr = (const uint8_t *)data;
            *out_len = len;
            return true;
        }
        return false;
    }
    bool is_ta = false;
    if (napi_is_typedarray(env, val, &is_ta) == napi_ok && is_ta) {
        napi_typedarray_type ta_type;
        size_t ta_len = 0;
        void *data = NULL;
        if (napi_get_typedarray_info(env, val, &ta_type, &ta_len, &data, NULL, NULL) == napi_ok &&
            (ta_type == napi_uint8_array || ta_type == napi_uint8_clamped_array)) {
            *out_ptr = (const uint8_t *)data;
            *out_len = ta_len;
            return true;
        }
    }
    return false;
}

typedef struct {
    LnMutex mu;
    int refcount;
    napi_threadsafe_function tsfn;
    napi_ref pub_ref;
    napi_ref agree_ref;
    bool hardware;
} JsKeyStoreBridge;

typedef struct {
    LnMutex mu;
    LnCond cv;
    bool done;
    bool ok;
    int kind; /* 0 = public_key, 1 = agree */
    bool has_salt;
    uint8_t salt16[16];
    uint8_t public32[32];
    uint8_t peer32[32];
    uint8_t out32[32];
} KsCallReq;

static void ks_tsfn_finalize(napi_env env, void *finalize_data, void *finalize_hint) {
    (void)finalize_hint;
    JsKeyStoreBridge *b = (JsKeyStoreBridge *)finalize_data;
    if (b == NULL) {
        return;
    }
    if (env != NULL) {
        if (b->pub_ref != NULL) {
            napi_delete_reference(env, b->pub_ref);
            b->pub_ref = NULL;
        }
        if (b->agree_ref != NULL) {
            napi_delete_reference(env, b->agree_ref);
            b->agree_ref = NULL;
        }
    }
    ln_mutex_destroy(&b->mu);
    free(b);
    cb_bridge_count_delta(-1);
}

static void ks_call_js(napi_env env, napi_value js_cb, void *context, void *data) {
    (void)js_cb;
    JsKeyStoreBridge *b = (JsKeyStoreBridge *)context;
    KsCallReq *req = (KsCallReq *)data;
    if (req == NULL) {
        return;
    }
    bool ok = false;
    if (env != NULL && b != NULL) {
        napi_value global = NULL;
        napi_value fn = NULL;
        napi_ref target_ref = (req->kind == 0) ? b->pub_ref : b->agree_ref;
        if (target_ref != NULL &&
            napi_get_global(env, &global) == napi_ok &&
            napi_get_reference_value(env, target_ref, &fn) == napi_ok) {
            napi_value args[3];
            size_t argc = 0;
            bool args_ok = true;
            if (req->has_salt) {
                args_ok = (napi_create_buffer_copy(env, 16, req->salt16, NULL, &args[0]) == napi_ok);
            } else {
                args_ok = (napi_get_null(env, &args[0]) == napi_ok);
            }
            if (args_ok && req->kind == 0) {
                argc = 1;
            } else if (args_ok && req->kind == 1) {
                args_ok =
                    (napi_create_buffer_copy(env, 32, req->public32, NULL, &args[1]) == napi_ok) &&
                    (napi_create_buffer_copy(env, 32, req->peer32, NULL, &args[2]) == napi_ok);
                argc = 3;
            }
            if (args_ok) {
                napi_value ret = NULL;
                napi_status cst = napi_call_function(env, global, fn, argc, args, &ret);
                if (cst != napi_ok) {
                    bool has_exc = false;
                    if (napi_is_exception_pending(env, &has_exc) == napi_ok && has_exc) {
                        napi_value ignored = NULL;
                        napi_get_and_clear_last_exception(env, &ignored);
                    }
                } else {
                    const uint8_t *raw = NULL;
                    size_t raw_len = 0;
                    if (extract_js_bytes_nothrow(env, ret, &raw, &raw_len) &&
                        raw != NULL && raw_len == 32) {
                        memcpy(req->out32, raw, 32);
                        ok = true;
                    }
                }
            }
        }
    }
    ln_mutex_lock(&req->mu);
    req->ok = ok;
    req->done = true;
    ln_cond_signal(&req->cv);
    ln_mutex_unlock(&req->mu);
}

static void ks_retain(void *ctx) {
    JsKeyStoreBridge *b = (JsKeyStoreBridge *)ctx;
    if (b == NULL) {
        return;
    }
    ln_mutex_lock(&b->mu);
    b->refcount++;
    ln_mutex_unlock(&b->mu);
}

static void ks_release(void *ctx) {
    JsKeyStoreBridge *b = (JsKeyStoreBridge *)ctx;
    if (b == NULL) {
        return;
    }
    ln_mutex_lock(&b->mu);
    b->refcount--;
    bool drop = (b->refcount <= 0);
    ln_mutex_unlock(&b->mu);
    if (drop) {
        napi_release_threadsafe_function(b->tsfn, napi_tsfn_release);
    }
}

static bool ks_dispatch(JsKeyStoreBridge *b, KsCallReq *req, uint8_t *out32) {
    if (b == NULL || out32 == NULL) {
        return false;
    }
    ln_mutex_init(&req->mu);
    ln_cond_init(&req->cv);
    req->done = false;
    req->ok = false;

    napi_status st = napi_call_threadsafe_function(b->tsfn, req, napi_tsfn_blocking);
    if (st != napi_ok) {
        ln_cond_destroy(&req->cv);
        ln_mutex_destroy(&req->mu);
        return false;
    }

    ln_mutex_lock(&req->mu);
    while (!req->done) {
        ln_cond_wait(&req->cv, &req->mu);
    }
    bool ok = req->ok;
    ln_mutex_unlock(&req->mu);

    if (ok) {
        memcpy(out32, req->out32, 32);
    }
    secure_zero(req->out32, sizeof(req->out32));
    ln_cond_destroy(&req->cv);
    ln_mutex_destroy(&req->mu);
    return ok;
}

static bool ks_public_key_cb(void *ctx, const uint8_t *salt16, uint8_t *out32) {
    JsKeyStoreBridge *b = (JsKeyStoreBridge *)ctx;
    KsCallReq req;
    memset(&req, 0, sizeof(req));
    req.kind = 0;
    if (salt16 != NULL) {
        req.has_salt = true;
        memcpy(req.salt16, salt16, 16);
    }
    return ks_dispatch(b, &req, out32);
}

static bool ks_agree_cb(
    void *ctx,
    const uint8_t *salt16,
    const uint8_t *public32,
    const uint8_t *peer32,
    uint8_t *out32
) {
    if (public32 == NULL || peer32 == NULL) {
        return false;
    }
    JsKeyStoreBridge *b = (JsKeyStoreBridge *)ctx;
    KsCallReq req;
    memset(&req, 0, sizeof(req));
    req.kind = 1;
    if (salt16 != NULL) {
        req.has_salt = true;
        memcpy(req.salt16, salt16, 16);
    }
    memcpy(req.public32, public32, 32);
    memcpy(req.peer32, peer32, 32);
    return ks_dispatch(b, &req, out32);
}

static bool create_js_key_store_bridge(
    napi_env env,
    napi_value obj,
    JsKeyStoreBridge **out_bridge
) {
    *out_bridge = NULL;
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, obj, &t) != napi_ok || t != napi_object) {
        throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "keyStore must be an object.");
        return false;
    }
    napi_value v_pub = NULL, v_agree = NULL, v_hw = NULL;
    get_prop(env, obj, "publicKey", &v_pub);
    get_prop(env, obj, "agree", &v_agree);
    get_prop(env, obj, "hardware", &v_hw);

    napi_valuetype tp = napi_undefined, ta = napi_undefined;
    if (napi_typeof(env, v_pub, &tp) != napi_ok || tp != napi_function ||
        napi_typeof(env, v_agree, &ta) != napi_ok || ta != napi_function) {
        throw_leynet_error(
            env,
            LEYNET_INVALID_ARGUMENT,
            "keyStore requires publicKey and agree functions."
        );
        return false;
    }
    bool hardware = false;
    if (!get_js_bool(env, v_hw, true, false, "keyStore.hardware", &hardware)) {
        return false;
    }

    JsKeyStoreBridge *b = (JsKeyStoreBridge *)calloc(1, sizeof(JsKeyStoreBridge));
    if (b == NULL) {
        throw_leynet_error(env, LEYNET_INTERNAL, "Out of memory allocating KeyStore bridge.");
        return false;
    }
    ln_mutex_init(&b->mu);
    b->refcount = 1;
    b->hardware = hardware;

    napi_value rname = NULL;
    napi_create_string_utf8(env, "leynet:keyStore", NAPI_AUTO_LENGTH, &rname);
    if (napi_create_reference(env, v_pub, 1, &b->pub_ref) != napi_ok ||
        napi_create_reference(env, v_agree, 1, &b->agree_ref) != napi_ok ||
        napi_create_threadsafe_function(
            env, NULL, NULL, rname, 0, 1, b, ks_tsfn_finalize, b, ks_call_js, &b->tsfn
        ) != napi_ok) {
        if (b->pub_ref != NULL) napi_delete_reference(env, b->pub_ref);
        if (b->agree_ref != NULL) napi_delete_reference(env, b->agree_ref);
        ln_mutex_destroy(&b->mu);
        free(b);
        throw_leynet_error(env, LEYNET_INTERNAL, "Failed to create KeyStore threadsafe callback.");
        return false;
    }
    napi_unref_threadsafe_function(env, b->tsfn);
    cb_bridge_count_delta(1);
    *out_bridge = b;
    return true;
}

static void fill_key_store_table(JsKeyStoreBridge *b, LeyNetKeyStore *table) {
    memset(table, 0, sizeof(*table));
    table->context = b;
    table->retain = ks_retain;
    table->release = ks_release;
    table->public_key = ks_public_key_cb;
    table->agree = ks_agree_cb;
    table->hardware = b->hardware;
}

/* Extensions bridge */

typedef enum {
    EXT_OP_LOAD = 1,
    EXT_OP_COMMIT = 2,
    EXT_OP_ALLOW = 3,
    EXT_OP_LOAD_DIR = 4,
    EXT_OP_COMMIT_DIR = 5
} ExtCallKind;

typedef struct {
    LnMutex mu;
    int refcount;
    napi_threadsafe_function tsfn;
    napi_ref load_ref;
    napi_ref commit_ref;
    napi_ref allow_ref;
    napi_ref load_dir_ref;
    napi_ref commit_dir_ref;
    bool has_storage;
    bool has_allow;
    bool has_dir;
    uint8_t *pending_load;
    size_t pending_load_len;
    uint8_t *pending_dir;
    size_t pending_dir_len;
} JsExtensionsBridge;

typedef struct {
    LnMutex mu;
    LnCond cv;
    bool done;
    bool ok;
    ExtCallKind kind;
    const uint8_t *in_bytes;
    size_t in_len;
    const char *peer;
    const char *name;
    uint8_t channel_kind;
    uint8_t *out_bytes;
    size_t out_len;
    bool out_bool;
} ExtCallReq;

static void ext_tsfn_finalize(napi_env env, void *finalize_data, void *finalize_hint) {
    (void)finalize_hint;
    JsExtensionsBridge *b = (JsExtensionsBridge *)finalize_data;
    if (b == NULL) {
        return;
    }
    if (env != NULL) {
        if (b->load_ref != NULL) napi_delete_reference(env, b->load_ref);
        if (b->commit_ref != NULL) napi_delete_reference(env, b->commit_ref);
        if (b->allow_ref != NULL) napi_delete_reference(env, b->allow_ref);
        if (b->load_dir_ref != NULL) napi_delete_reference(env, b->load_dir_ref);
        if (b->commit_dir_ref != NULL) napi_delete_reference(env, b->commit_dir_ref);
    }
    if (b->pending_load != NULL) {
        secure_zero(b->pending_load, b->pending_load_len);
        free(b->pending_load);
    }
    if (b->pending_dir != NULL) {
        secure_zero(b->pending_dir, b->pending_dir_len);
        free(b->pending_dir);
    }
    ln_mutex_destroy(&b->mu);
    free(b);
    cb_bridge_count_delta(-1);
}

static void ext_call_js(napi_env env, napi_value js_cb, void *context, void *data) {
    (void)js_cb;
    JsExtensionsBridge *b = (JsExtensionsBridge *)context;
    ExtCallReq *req = (ExtCallReq *)data;
    if (req == NULL) {
        return;
    }
    bool ok = false;
    if (env != NULL && b != NULL) {
        napi_value global = NULL;
        napi_value fn = NULL;
        napi_ref target_ref = NULL;
        switch (req->kind) {
            case EXT_OP_LOAD: target_ref = b->load_ref; break;
            case EXT_OP_COMMIT: target_ref = b->commit_ref; break;
            case EXT_OP_ALLOW: target_ref = b->allow_ref; break;
            case EXT_OP_LOAD_DIR: target_ref = b->load_dir_ref; break;
            case EXT_OP_COMMIT_DIR: target_ref = b->commit_dir_ref; break;
        }
        if (target_ref != NULL &&
            napi_get_global(env, &global) == napi_ok &&
            napi_get_reference_value(env, target_ref, &fn) == napi_ok) {
            napi_value args[3];
            size_t argc = 0;
            bool args_ok = true;
            if (req->kind == EXT_OP_COMMIT || req->kind == EXT_OP_COMMIT_DIR) {
                argc = 1;
                if (req->in_len > 0 && req->in_bytes != NULL) {
                    args_ok = (napi_create_buffer_copy(env, req->in_len, req->in_bytes, NULL, &args[0]) == napi_ok);
                } else {
                    args_ok = (napi_create_buffer(env, 0, NULL, &args[0]) == napi_ok);
                }
            } else if (req->kind == EXT_OP_ALLOW) {
                argc = 3;
                args_ok =
                    (napi_create_string_utf8(env, req->peer ? req->peer : "", NAPI_AUTO_LENGTH, &args[0]) == napi_ok) &&
                    (napi_create_string_utf8(env, req->name ? req->name : "", NAPI_AUTO_LENGTH, &args[1]) == napi_ok) &&
                    (napi_create_uint32(env, req->channel_kind, &args[2]) == napi_ok);
            }
            if (args_ok) {
                napi_value ret = NULL;
                napi_status cst = napi_call_function(env, global, fn, argc, args, &ret);
                if (cst != napi_ok) {
                    bool has_exc = false;
                    if (napi_is_exception_pending(env, &has_exc) == napi_ok && has_exc) {
                        napi_value ignored = NULL;
                        napi_get_and_clear_last_exception(env, &ignored);
                    }
                } else if (req->kind == EXT_OP_LOAD || req->kind == EXT_OP_LOAD_DIR) {
                    if (is_null_or_undefined(env, ret)) {
                        req->out_bytes = NULL;
                        req->out_len = 0;
                        ok = true;
                    } else {
                        const uint8_t *raw = NULL;
                        size_t raw_len = 0;
                        if (extract_js_bytes_nothrow(env, ret, &raw, &raw_len)) {
                            if (raw_len == 0) {
                                req->out_bytes = NULL;
                                req->out_len = 0;
                                ok = true;
                            } else {
                                uint8_t *copy = (uint8_t *)malloc(raw_len);
                                if (copy != NULL) {
                                    memcpy(copy, raw, raw_len);
                                    req->out_bytes = copy;
                                    req->out_len = raw_len;
                                    ok = true;
                                }
                            }
                        }
                    }
                } else {
                    napi_valuetype rt = napi_undefined;
                    if (napi_typeof(env, ret, &rt) == napi_ok && rt == napi_boolean) {
                        bool bv = false;
                        if (napi_get_value_bool(env, ret, &bv) == napi_ok) {
                            req->out_bool = bv;
                            ok = true;
                        }
                    }
                }
            }
        }
    }
    ln_mutex_lock(&req->mu);
    req->ok = ok;
    req->done = true;
    ln_cond_signal(&req->cv);
    ln_mutex_unlock(&req->mu);
}

static void ext_retain(void *ctx) {
    JsExtensionsBridge *b = (JsExtensionsBridge *)ctx;
    if (b == NULL) {
        return;
    }
    ln_mutex_lock(&b->mu);
    b->refcount++;
    ln_mutex_unlock(&b->mu);
}

static void ext_release(void *ctx) {
    JsExtensionsBridge *b = (JsExtensionsBridge *)ctx;
    if (b == NULL) {
        return;
    }
    ln_mutex_lock(&b->mu);
    b->refcount--;
    bool drop = (b->refcount <= 0);
    ln_mutex_unlock(&b->mu);
    if (drop) {
        napi_release_threadsafe_function(b->tsfn, napi_tsfn_release);
    }
}

static bool ext_dispatch(JsExtensionsBridge *b, ExtCallReq *req) {
    if (b == NULL) {
        return false;
    }
    ln_mutex_init(&req->mu);
    ln_cond_init(&req->cv);
    req->done = false;
    req->ok = false;
    napi_status st = napi_call_threadsafe_function(b->tsfn, req, napi_tsfn_blocking);
    if (st != napi_ok) {
        ln_cond_destroy(&req->cv);
        ln_mutex_destroy(&req->mu);
        return false;
    }
    ln_mutex_lock(&req->mu);
    while (!req->done) {
        ln_cond_wait(&req->cv, &req->mu);
    }
    bool ok = req->ok;
    ln_mutex_unlock(&req->mu);
    ln_cond_destroy(&req->cv);
    ln_mutex_destroy(&req->mu);
    return ok;
}

static int64_t ext_read_impl(
    JsExtensionsBridge *b,
    bool directory,
    uint8_t *out,
    size_t capacity
) {
    if (b == NULL) {
        return -1;
    }
    if (out == NULL || capacity == 0) {
        ExtCallReq req;
        memset(&req, 0, sizeof(req));
        req.kind = directory ? EXT_OP_LOAD_DIR : EXT_OP_LOAD;
        if (!ext_dispatch(b, &req)) {
            if (req.out_bytes != NULL) {
                secure_zero(req.out_bytes, req.out_len);
                free(req.out_bytes);
            }
            return -1;
        }
        ln_mutex_lock(&b->mu);
        uint8_t **slot = directory ? &b->pending_dir : &b->pending_load;
        size_t *slot_len = directory ? &b->pending_dir_len : &b->pending_load_len;
        if (*slot != NULL) {
            secure_zero(*slot, *slot_len);
            free(*slot);
        }
        *slot = req.out_bytes;
        *slot_len = req.out_len;
        ln_mutex_unlock(&b->mu);
        return (int64_t)req.out_len;
    }

    ln_mutex_lock(&b->mu);
    uint8_t **slot = directory ? &b->pending_dir : &b->pending_load;
    size_t *slot_len = directory ? &b->pending_dir_len : &b->pending_load_len;
    uint8_t *cached = *slot;
    size_t cached_len = *slot_len;
    *slot = NULL;
    *slot_len = 0;
    ln_mutex_unlock(&b->mu);

    if (cached == NULL) {
        ExtCallReq req;
        memset(&req, 0, sizeof(req));
        req.kind = directory ? EXT_OP_LOAD_DIR : EXT_OP_LOAD;
        if (!ext_dispatch(b, &req)) {
            if (req.out_bytes != NULL) {
                secure_zero(req.out_bytes, req.out_len);
                free(req.out_bytes);
            }
            return -1;
        }
        cached = req.out_bytes;
        cached_len = req.out_len;
    }

    if (cached_len == 0) {
        free(cached);
        return 0;
    }
    if (cached_len > capacity) {
        secure_zero(cached, cached_len);
        free(cached);
        return -1;
    }
    memcpy(out, cached, cached_len);
    secure_zero(cached, cached_len);
    free(cached);
    return (int64_t)cached_len;
}

static int64_t ext_load_cb(void *ctx, uint8_t *out, size_t capacity) {
    return ext_read_impl((JsExtensionsBridge *)ctx, false, out, capacity);
}

static int64_t ext_load_dir_cb(void *ctx, uint8_t *out, size_t capacity) {
    return ext_read_impl((JsExtensionsBridge *)ctx, true, out, capacity);
}

static bool ext_commit_cb(void *ctx, const uint8_t *data, size_t length) {
    ExtCallReq req;
    memset(&req, 0, sizeof(req));
    req.kind = EXT_OP_COMMIT;
    req.in_bytes = data;
    req.in_len = length;
    return ext_dispatch((JsExtensionsBridge *)ctx, &req) && req.out_bool;
}

static bool ext_commit_dir_cb(void *ctx, const uint8_t *data, size_t length) {
    ExtCallReq req;
    memset(&req, 0, sizeof(req));
    req.kind = EXT_OP_COMMIT_DIR;
    req.in_bytes = data;
    req.in_len = length;
    return ext_dispatch((JsExtensionsBridge *)ctx, &req) && req.out_bool;
}

static bool ext_allow_cb(void *ctx, const char *peer, const char *name, uint8_t kind) {
    ExtCallReq req;
    memset(&req, 0, sizeof(req));
    req.kind = EXT_OP_ALLOW;
    req.peer = peer;
    req.name = name;
    req.channel_kind = kind;
    return ext_dispatch((JsExtensionsBridge *)ctx, &req) && req.out_bool;
}

static bool optional_js_fn(
    napi_env env,
    napi_value obj,
    const char *prop,
    napi_value *out_fn,
    bool *present
) {
    *out_fn = NULL;
    *present = false;
    napi_value v = NULL;
    get_prop(env, obj, prop, &v);
    if (is_null_or_undefined(env, v)) {
        return true;
    }
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, v, &t) != napi_ok || t != napi_function) {
        char msg[128];
        snprintf(msg, sizeof(msg), "extensions.%s must be a function.", prop);
        throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, msg);
        return false;
    }
    *out_fn = v;
    *present = true;
    return true;
}

static bool create_js_extensions_bridge(
    napi_env env,
    napi_value obj,
    JsExtensionsBridge **out_bridge
) {
    *out_bridge = NULL;
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, obj, &t) != napi_ok || t != napi_object) {
        throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "extensions must be an object.");
        return false;
    }
    napi_value v_load = NULL, v_commit = NULL, v_allow = NULL;
    napi_value v_load_dir = NULL, v_commit_dir = NULL;
    bool has_load = false, has_commit = false, has_allow = false;
    bool has_load_dir = false, has_commit_dir = false;
    if (!optional_js_fn(env, obj, "load", &v_load, &has_load) ||
        !optional_js_fn(env, obj, "commit", &v_commit, &has_commit) ||
        !optional_js_fn(env, obj, "allow", &v_allow, &has_allow) ||
        !optional_js_fn(env, obj, "loadDirectory", &v_load_dir, &has_load_dir) ||
        !optional_js_fn(env, obj, "commitDirectory", &v_commit_dir, &has_commit_dir)) {
        return false;
    }
    if (has_load != has_commit) {
        throw_leynet_error(
            env,
            LEYNET_INVALID_ARGUMENT,
            "extensions.load and extensions.commit must both be provided or both omitted."
        );
        return false;
    }
    if (has_load_dir != has_commit_dir) {
        throw_leynet_error(
            env,
            LEYNET_INVALID_ARGUMENT,
            "extensions.loadDirectory and extensions.commitDirectory must both be provided or both omitted."
        );
        return false;
    }
    if (has_load_dir && !has_load) {
        throw_leynet_error(
            env,
            LEYNET_INVALID_ARGUMENT,
            "extensions.loadDirectory/commitDirectory require extensions.load/commit."
        );
        return false;
    }

    JsExtensionsBridge *b = (JsExtensionsBridge *)calloc(1, sizeof(JsExtensionsBridge));
    if (b == NULL) {
        throw_leynet_error(env, LEYNET_INTERNAL, "Out of memory allocating Extensions bridge.");
        return false;
    }
    ln_mutex_init(&b->mu);
    b->refcount = 1;
    b->has_storage = has_load;
    b->has_allow = has_allow;
    b->has_dir = has_load_dir;

    bool ref_ok = true;
    if (has_load) {
        ref_ok = ref_ok && (napi_create_reference(env, v_load, 1, &b->load_ref) == napi_ok);
        ref_ok = ref_ok && (napi_create_reference(env, v_commit, 1, &b->commit_ref) == napi_ok);
    }
    if (has_allow) {
        ref_ok = ref_ok && (napi_create_reference(env, v_allow, 1, &b->allow_ref) == napi_ok);
    }
    if (has_load_dir) {
        ref_ok = ref_ok && (napi_create_reference(env, v_load_dir, 1, &b->load_dir_ref) == napi_ok);
        ref_ok = ref_ok && (napi_create_reference(env, v_commit_dir, 1, &b->commit_dir_ref) == napi_ok);
    }
    napi_value rname = NULL;
    napi_create_string_utf8(env, "leynet:extensions", NAPI_AUTO_LENGTH, &rname);
    if (!ref_ok ||
        napi_create_threadsafe_function(
            env, NULL, NULL, rname, 0, 1, b, ext_tsfn_finalize, b, ext_call_js, &b->tsfn
        ) != napi_ok) {
        if (b->load_ref != NULL) napi_delete_reference(env, b->load_ref);
        if (b->commit_ref != NULL) napi_delete_reference(env, b->commit_ref);
        if (b->allow_ref != NULL) napi_delete_reference(env, b->allow_ref);
        if (b->load_dir_ref != NULL) napi_delete_reference(env, b->load_dir_ref);
        if (b->commit_dir_ref != NULL) napi_delete_reference(env, b->commit_dir_ref);
        ln_mutex_destroy(&b->mu);
        free(b);
        throw_leynet_error(env, LEYNET_INTERNAL, "Failed to create Extensions threadsafe callback.");
        return false;
    }
    napi_unref_threadsafe_function(env, b->tsfn);
    cb_bridge_count_delta(1);
    *out_bridge = b;
    return true;
}

static void fill_extensions_table(JsExtensionsBridge *b, LeyNetExtensions *table) {
    memset(table, 0, sizeof(*table));
    table->context = b;
    table->retain = ext_retain;
    table->release = ext_release;
    if (b->has_storage) {
        table->load = ext_load_cb;
        table->commit = ext_commit_cb;
    }
    if (b->has_allow) {
        table->allow = ext_allow_cb;
    }
    if (b->has_dir) {
        table->load_directory = ext_load_dir_cb;
        table->commit_directory = ext_commit_dir_cb;
    }
}

/* ------------------------------------------------------------------------- */
/* Non-blocking async Promise operations                                     */
/* ------------------------------------------------------------------------- */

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
    OP_RECOVERY_ARCHIVE
} AsyncOpKind;

typedef struct {
    Job job; /* First, so that a Job pointer is an AsyncWorkData pointer. */
    AsyncOpKind op;
    napi_deferred deferred;

    HandleBox *box;
    void *raw_ptr;
    HandleBox *box2;
    void *raw_ptr2;

    /* Owned heap inputs (freed in complete) */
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

    /* Scalar inputs */
    uint8_t u8_a;
    uint8_t u8_b;
    uint8_t u8_c;
    uint32_t u32_a;
    uint32_t u32_b;
    uint32_t u32_c;
    uint64_t u64_a;
    bool bool_a;
    bool bool_b;

    /* Outputs produced on worker thread */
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

static void free_async_inputs(AsyncWorkData *w) {
    if (w->str1 != NULL) {
        if (w->str1_is_secret) {
            secure_zero(w->str1, strlen(w->str1));
        }
        free(w->str1);
        w->str1 = NULL;
    }
    free(w->str2);
    w->str2 = NULL;
    free(w->str3);
    w->str3 = NULL;
    free(w->str4);
    w->str4 = NULL;
    if (w->in_bytes != NULL) {
        if (w->in_bytes_is_secret) {
            secure_zero(w->in_bytes, w->in_len);
        }
        free(w->in_bytes);
        w->in_bytes = NULL;
    }
    w->in_len = 0;
    if (w->ks_bridge != NULL) {
        ks_release(w->ks_bridge);
        w->ks_bridge = NULL;
    }
    if (w->ext_bridge != NULL) {
        ext_release(w->ext_bridge);
        w->ext_bridge = NULL;
    }
}

static void discard_async_outputs(AsyncWorkData *w, bool async_free_handle) {
    if (w->out_str != NULL) {
        if (w->out_str_is_secret) {
            leynet_code_free(w->out_str);
        } else {
            leynet_string_free(w->out_str);
        }
        w->out_str = NULL;
    }
    if (w->out_bytes != NULL) {
        leynet_bytes_free(w->out_bytes, w->out_len);
        w->out_bytes = NULL;
        w->out_len = 0;
    }
    if (w->out_bytes2 != NULL) {
        leynet_bytes_free(w->out_bytes2, w->out_len2);
        w->out_bytes2 = NULL;
        w->out_len2 = 0;
    }
    if (w->out_handle != NULL && w->out_handle_free != NULL) {
        void *h = w->out_handle;
        HandleFreeFn fn = w->out_handle_free;
        w->out_handle = NULL;
        if (async_free_handle) {
            free_on_worker(NULL, h, fn);
        } else {
            fn(h);
        }
    }
}

static void async_execute(Job *job) {
    AsyncWorkData *w = (AsyncWorkData *)job;
    w->status = LEYNET_INTERNAL;
    w->detail[0] = '\0';

    switch (w->op) {
        case OP_NETWORK_OPEN: {
            LeyNetOptions opts;
            memset(&opts, 0, sizeof(opts));
            opts.size = sizeof(opts);
            opts.secret32 = (w->ks_bridge == NULL) ? w->in_bytes : NULL;
            LeyNetKeyStore ks_table;
            if (w->ks_bridge != NULL) {
                fill_key_store_table(w->ks_bridge, &ks_table);
                opts.keys = &ks_table;
            }
            LeyNetExtensions ext_table;
            if (w->ext_bridge != NULL) {
                fill_extensions_table(w->ext_bridge, &ext_table);
                opts.extensions = &ext_table;
            }
            opts.app_namespace = w->str1;
            opts.directory = w->str2;
            opts.meeting = w->str3;
            opts.config_json = w->str4;
            opts.profile = w->u8_a;
            opts.wrapped = w->bool_a;
            opts.require_protection = w->u8_b;

            LeyNetNetwork *net = NULL;
            w->status = leynet_network_create(&opts, &net);
            if (w->status == LEYNET_OK) {
                w->out_handle = net;
                w->out_handle_kind = HANDLE_NETWORK;
                w->out_handle_free = free_network_ptr;
            }
            break;
        }

        case OP_KEY_STORE_CHECK: {
            LeyNetKeyStore ks_table;
            fill_key_store_table(w->ks_bridge, &ks_table);
            w->status = leynet_key_store_check(
                &ks_table,
                (w->u32_a > 0) ? w->in_bytes : NULL,
                (size_t)w->u32_a
            );
            break;
        }

        case OP_NETWORK_INVITE:
            w->out_str_is_secret = true;
            w->status = leynet_network_invite(
                (const LeyNetNetwork *)w->raw_ptr,
                w->u8_a,
                &w->out_str
            );
            break;

        case OP_NETWORK_ACCEPT:
            w->status = leynet_network_accept((const LeyNetNetwork *)w->raw_ptr, &w->out_str);
            break;

        case OP_NETWORK_PAIR:
            w->status = leynet_network_pair(
                (const LeyNetNetwork *)w->raw_ptr,
                w->str1,
                &w->out_str
            );
            break;

        case OP_NETWORK_SET_MEMBER:
            w->status = leynet_network_set_member(
                (const LeyNetNetwork *)w->raw_ptr,
                w->str1,
                w->str2,
                w->u8_a
            );
            break;

        case OP_NETWORK_REVOKE:
            w->status = leynet_network_revoke((const LeyNetNetwork *)w->raw_ptr, w->str1);
            break;

        case OP_NETWORK_FORGET:
            w->status = leynet_network_forget((const LeyNetNetwork *)w->raw_ptr, w->str1);
            break;

        case OP_NETWORK_LIFECYCLE:
            w->status = leynet_network_lifecycle((const LeyNetNetwork *)w->raw_ptr, w->u8_a);
            break;

        case OP_NETWORK_SHUTDOWN:
            w->status = leynet_network_shutdown((const LeyNetNetwork *)w->raw_ptr);
            break;

        case OP_CHANNEL_OPEN: {
            LeyNetChannelOptions opts;
            memset(&opts, 0, sizeof(opts));
            opts.size = sizeof(opts);
            opts.peer = w->str1;
            opts.name = w->str2;
            opts.stream = w->u32_a;
            opts.ttl_ms = w->u32_b;
            opts.timeout_ms = w->u32_c;
            opts.mode = w->u8_a;
            opts.priority = w->u8_b;
            opts.service = w->bool_a;
            opts.passive = w->bool_b;
            LeyNetMessages *ch = NULL;
            w->status = leynet_messages_open((const LeyNetNetwork *)w->raw_ptr, &opts, &ch);
            if (w->status == LEYNET_OK) {
                w->out_handle = ch;
                w->out_handle_kind = HANDLE_CHANNEL;
                w->out_handle_free = free_channel_ptr;
            }
            break;
        }

        case OP_CHANNEL_SEND:
            w->status = leynet_messages_send(
                (const LeyNetMessages *)w->raw_ptr,
                w->u32_a,
                w->in_bytes,
                w->in_len,
                w->u32_b
            );
            break;

        case OP_CHANNEL_QUEUE:
            w->status = leynet_messages_queue(
                (const LeyNetMessages *)w->raw_ptr,
                w->u32_a,
                w->in_bytes,
                w->in_len
            );
            break;

        case OP_CHANNEL_FLUSH:
            w->status = leynet_messages_flush((const LeyNetMessages *)w->raw_ptr, w->u32_a);
            break;

        case OP_CHANNEL_RECEIVE:
            w->status = leynet_messages_receive(
                (const LeyNetMessages *)w->raw_ptr,
                w->u32_a,
                &w->out_stream,
                &w->out_bytes,
                &w->out_len
            );
            break;

        case OP_LISTENER_ACCEPT: {
            LeyNetMessages *ch = NULL;
            w->status = leynet_listener_accept(
                (const LeyNetListener *)w->raw_ptr,
                w->bool_a,
                w->u32_a,
                &ch
            );
            if (w->status == LEYNET_OK) {
                w->out_handle = ch;
                w->out_handle_kind = HANDLE_CHANNEL;
                w->out_handle_free = free_channel_ptr;
            }
            break;
        }

        case OP_TRANSFER_RUN: {
            LeyNetTransferOptions opts;
            memset(&opts, 0, sizeof(opts));
            opts.size = sizeof(opts);
            opts.peer = w->str1;
            opts.name = w->str2;
            opts.path = w->str3;
            opts.key = w->str4;
            opts.limit = w->u64_a;
            opts.receive = w->bool_a;
            opts.attempts = w->u8_a;
            opts.reconcile = w->bool_b;
            memset(&w->out_receipt, 0, sizeof(w->out_receipt));
            w->status = leynet_transfer_run(
                (const LeyNetTransfer *)w->raw_ptr2,
                (const LeyNetNetwork *)w->raw_ptr,
                &opts,
                &w->out_receipt
            );
            break;
        }

        case OP_SERVICE_OPEN: {
            LeyNetService *svc = NULL;
            w->status = leynet_service_open(
                (const LeyNetNetwork *)w->raw_ptr,
                w->str1,
                w->str2,
                w->bool_a,
                w->u32_a,
                &svc
            );
            if (w->status == LEYNET_OK) {
                w->out_handle = svc;
                w->out_handle_kind = HANDLE_SERVICE;
                w->out_handle_free = free_service_ptr;
            }
            break;
        }

        case OP_SERVE_OPEN: {
            LeyNetService *svc = NULL;
            w->status = leynet_serve(
                (const LeyNetNetwork *)w->raw_ptr,
                w->str1,
                w->str2,
                &svc
            );
            if (w->status == LEYNET_OK) {
                w->out_handle = svc;
                w->out_handle_kind = HANDLE_SERVICE;
                w->out_handle_free = free_service_ptr;
            }
            break;
        }

        case OP_SERVICE_CALL: {
            LeyNetCall *call = NULL;
            w->status = leynet_service_call(
                (const LeyNetService *)w->raw_ptr,
                w->in_bytes,
                w->in_len,
                w->u32_a,
                &call
            );
            if (w->status == LEYNET_OK) {
                w->out_handle = call;
                w->out_handle_kind = HANDLE_CALL;
                w->out_handle_free = free_call_ptr;
            }
            break;
        }

        case OP_SERVICE_ACCEPT: {
            LeyNetCall *call = NULL;
            w->status = leynet_service_accept(
                (const LeyNetService *)w->raw_ptr,
                w->u32_a,
                &call
            );
            if (w->status == LEYNET_OK) {
                w->out_handle = call;
                w->out_handle_kind = HANDLE_CALL;
                w->out_handle_free = free_call_ptr;
            }
            break;
        }

        case OP_CALL_NEXT:
            w->status = leynet_call_next(
                (const LeyNetCall *)w->raw_ptr,
                &w->out_bytes,
                &w->out_len
            );
            break;

        case OP_CALL_REPLY:
            w->status = leynet_call_reply(
                (const LeyNetCall *)w->raw_ptr,
                w->in_bytes,
                w->in_len,
                w->bool_a
            );
            break;

        case OP_EVENTS_NEXT:
            w->status = leynet_events_next(
                (const LeyNetEvents *)w->raw_ptr,
                w->u32_a,
                &w->out_str
            );
            break;

        case OP_NETWORK_REVIEW: {
            LeyNetApproval *approval = NULL;
            w->status = leynet_network_review(
                (const LeyNetNetwork *)w->raw_ptr,
                &w->out_str,
                &w->out_u8,
                &approval
            );
            if (w->status == LEYNET_OK) {
                w->out_handle = approval;
                w->out_handle_kind = HANDLE_APPROVAL;
                w->out_handle_free = free_approval_ptr;
            }
            break;
        }

        case OP_APPROVAL_CONFIRM:
            w->status = leynet_approval_confirm(
                (const LeyNetApproval *)w->raw_ptr,
                w->u8_a,
                w->str1,
                &w->out_str
            );
            break;

        case OP_NETWORK_RECONCILE:
            w->status = leynet_network_reconcile(
                (const LeyNetNetwork *)w->raw_ptr,
                w->str1,
                w->u32_a
            );
            break;

        case OP_NETWORK_VOTE:
            w->status = leynet_network_vote(
                (const LeyNetNetwork *)w->raw_ptr,
                w->str1,
                w->str2,
                w->u8_a,
                w->str3,
                w->u32_a
            );
            break;

        case OP_NETWORK_RETIRE_OWNER:
            w->status = leynet_network_retire_owner((const LeyNetNetwork *)w->raw_ptr, w->str1);
            break;

        case OP_NETWORK_ASSUME_OWNERSHIP:
            w->status = leynet_network_assume_ownership((const LeyNetNetwork *)w->raw_ptr, w->str1);
            break;

        case OP_NETWORK_FOLLOW_OWNER:
            w->status = leynet_network_follow_owner(
                (const LeyNetNetwork *)w->raw_ptr, w->str1, w->str2
            );
            break;

        case OP_NETWORK_RESUME_SAFE:
            w->status = leynet_network_resume_safe(
                (const LeyNetNetwork *)w->raw_ptr, w->u32_a, &w->out_str
            );
            break;

        case OP_NETWORK_DISCOVER:
            w->status = leynet_network_discover(
                (const LeyNetNetwork *)w->raw_ptr, w->str1, w->u32_a, &w->out_str
            );
            break;

        case OP_NETWORK_PAIR_VERIFIED:
            w->status = leynet_network_pair_verified(
                (const LeyNetNetwork *)w->raw_ptr, w->str1, w->str2, &w->out_str
            );
            break;

        case OP_GROUP_OPEN: {
            LeyNetGroup *grp = NULL;
            w->status = leynet_group_open(
                (const LeyNetNetwork *)w->raw_ptr, w->str1, w->str2, &grp
            );
            if (w->status == LEYNET_OK) {
                w->out_handle = grp;
                w->out_handle_kind = HANDLE_GROUP;
                w->out_handle_free = free_group_ptr;
            }
            break;
        }

        case OP_GROUP_SEND:
            w->status = leynet_group_send(
                (const LeyNetGroup *)w->raw_ptr, w->in_bytes, w->in_len, &w->out_str
            );
            break;

        case OP_TOPIC_START: {
            LeyNetTopic *topic = NULL;
            w->status = leynet_topic_start(
                (const LeyNetNetwork *)w->raw_ptr,
                w->str1,
                w->str2,
                w->u64_a,
                w->str3,
                &topic
            );
            if (w->status == LEYNET_OK) {
                w->out_handle = topic;
                w->out_handle_kind = HANDLE_TOPIC;
                w->out_handle_free = free_topic_ptr;
            }
            break;
        }

        case OP_TOPIC_EVICT:
            w->status = leynet_topic_evict((const LeyNetTopic *)w->raw_ptr, w->str1);
            break;

        case OP_TOPIC_ADVANCE:
            w->status = leynet_topic_advance(
                (const LeyNetTopic *)w->raw_ptr, w->str1, w->u32_a, &w->out_u64
            );
            break;

        case OP_SUBSCRIBER_OPEN: {
            LeyNetSubscriber *sub = NULL;
            w->status = leynet_subscriber_open(
                (const LeyNetNetwork *)w->raw_ptr,
                w->str1,
                w->str2,
                w->u64_a,
                &sub
            );
            if (w->status == LEYNET_OK) {
                w->out_handle = sub;
                w->out_handle_kind = HANDLE_SUBSCRIBER;
                w->out_handle_free = free_subscriber_ptr;
            }
            break;
        }

        case OP_SUBSCRIBER_PUBLISH:
            w->status = leynet_subscriber_publish(
                (const LeyNetSubscriber *)w->raw_ptr,
                w->str1,
                w->in_bytes,
                w->in_len,
                &w->out_u64
            );
            break;

        case OP_SUBSCRIBER_NEXT:
            w->status = leynet_subscriber_next(
                (const LeyNetSubscriber *)w->raw_ptr,
                &w->out_u64,
                &w->out_str,
                &w->out_u64_b,
                &w->out_bytes,
                &w->out_len
            );
            break;

        case OP_SUBSCRIBER_ACKNOWLEDGE:
            w->status = leynet_subscriber_acknowledge(
                (const LeyNetSubscriber *)w->raw_ptr, w->u64_a
            );
            break;

        case OP_SUBSCRIBER_RECONCILE:
            w->status = leynet_subscriber_reconcile(
                (const LeyNetSubscriber *)w->raw_ptr, w->str1, w->u64_a, &w->out_u64
            );
            break;

        case OP_RECOVERY_WAIT:
            w->status = leynet_recovery_wait((const LeyNetRecoveryWatch *)w->raw_ptr, w->u32_a);
            break;

        case OP_RECOVERY_DELIVER:
            w->status = leynet_recovery_deliver(
                (const LeyNetNetwork *)w->raw_ptr,
                w->str1,
                (const LeyNetGroup *)w->raw_ptr2,
                &w->out_str
            );
            break;

        case OP_SERVICE_SUBMIT:
            w->status = leynet_service_submit(
                (const LeyNetService *)w->raw_ptr,
                w->str1,
                w->in_bytes,
                w->in_len,
                w->u32_a,
                &w->out_str
            );
            break;

        case OP_SERVICE_COMMIT:
            w->status = leynet_service_commit(
                (const LeyNetService *)w->raw_ptr,
                w->u64_a,
                w->in_bytes,
                w->in_len,
                w->u32_a,
                &w->out_str
            );
            break;

        case OP_CALL_BEGIN:
            w->status = leynet_call_begin(
                (const LeyNetCall *)w->raw_ptr,
                w->str1,
                &w->out_bytes,
                &w->out_len,
                &w->out_bytes2,
                &w->out_len2
            );
            break;

        case OP_CALL_COMMIT:
            w->status = leynet_call_commit(
                (const LeyNetCall *)w->raw_ptr, w->in_bytes, w->in_len
            );
            break;

        case OP_NETWORK_HEALTH:
            w->status = leynet_network_health((const LeyNetNetwork *)w->raw_ptr, &w->out_str);
            break;

        case OP_NETWORK_CANCEL_INVITE:
            w->status = leynet_network_cancel_invite((const LeyNetNetwork *)w->raw_ptr);
            break;

        case OP_NETWORK_UNRESOLVED:
            w->status = leynet_network_unresolved((const LeyNetNetwork *)w->raw_ptr, &w->out_str);
            break;

        case OP_NETWORK_INVENTORY:
            w->status = leynet_network_inventory((const LeyNetNetwork *)w->raw_ptr, &w->out_str);
            break;

        case OP_NETWORK_RESOURCES:
            w->status = leynet_network_resources((const LeyNetNetwork *)w->raw_ptr, &w->out_str);
            break;

        case OP_NETWORK_ALLOW_REENROLLMENT:
            w->status = leynet_network_allow_reenrollment(
                (const LeyNetNetwork *)w->raw_ptr, w->str1
            );
            break;

        case OP_NETWORK_BIND_DEVICE:
            w->status = leynet_network_bind_device(
                (const LeyNetNetwork *)w->raw_ptr, w->str1, w->str2, w->bool_a
            );
            break;

        case OP_NETWORK_INTERESTS:
            w->status = leynet_network_interests((const LeyNetNetwork *)w->raw_ptr, w->str1);
            break;

        case OP_NETWORK_ARCHIVE_LIMIT:
            w->status = leynet_network_archive_limit((const LeyNetNetwork *)w->raw_ptr, w->u32_a);
            break;

        case OP_NETWORK_ANNOUNCE:
            w->status = leynet_network_announce(
                (const LeyNetNetwork *)w->raw_ptr, w->str1, w->str2
            );
            break;

        case OP_RECOVERY_STAGE:
            w->status = leynet_recovery_stage(
                (const LeyNetNetwork *)w->raw_ptr,
                w->str1,
                w->str2,
                w->str3,
                w->in_bytes,
                w->in_len
            );
            break;

        case OP_RECOVERY_RECONCILE:
            w->status = leynet_recovery_reconcile(
                (const LeyNetNetwork *)w->raw_ptr, w->str1, w->str2, w->bool_a ? 1 : 0
            );
            break;

        case OP_RECOVERY_ABANDON:
            w->status = leynet_recovery_abandon((const LeyNetNetwork *)w->raw_ptr, w->str1);
            break;

        case OP_RECOVERY_RETIRE:
            w->status = leynet_recovery_retire((const LeyNetNetwork *)w->raw_ptr, w->str1);
            break;

        case OP_RECOVERY_ARCHIVE:
            w->status = leynet_recovery_archive((const LeyNetNetwork *)w->raw_ptr, w->str1);
            break;
    }

    capture_last_error(w->status, w->detail);
}

static napi_value build_transfer_receipt_js(napi_env env, const LeyNetTransferReceipt *r) {
    napi_value obj = NULL;
    if (napi_create_object(env, &obj) != napi_ok) {
        return NULL;
    }

    napi_value v_bytes = NULL;
    napi_value v_resumed = NULL;
    napi_value v_sha = NULL;
    napi_value v_hex = NULL;

    napi_create_double(env, (double)r->bytes, &v_bytes);
    napi_create_double(env, (double)r->resumed_from, &v_resumed);
    if (napi_create_buffer_copy(env, 32, r->sha256, NULL, &v_sha) != napi_ok) {
        return NULL;
    }

    static const char hex_digits[] = "0123456789abcdef";
    char hex_buf[65];
    for (size_t i = 0; i < 32; i++) {
        hex_buf[i * 2] = hex_digits[(r->sha256[i] >> 4) & 0x0f];
        hex_buf[i * 2 + 1] = hex_digits[r->sha256[i] & 0x0f];
    }
    hex_buf[64] = '\0';
    napi_create_string_utf8(env, hex_buf, 64, &v_hex);

    napi_set_named_property(env, obj, "bytes", v_bytes);
    napi_set_named_property(env, obj, "resumedFrom", v_resumed);
    napi_set_named_property(env, obj, "sha256", v_sha);
    napi_set_named_property(env, obj, "sha256Hex", v_hex);
    return obj;
}

static void async_complete(napi_env env, Job *job) {
    AsyncWorkData *w = (AsyncWorkData *)job;
    bool network_has_callbacks = (w->ks_bridge != NULL || w->ext_bridge != NULL);
    free_async_inputs(w);
    release_handle_op(env, w->box);
    release_handle_op(env, w->box2);

    if ((w->op == OP_CALL_NEXT || w->op == OP_SUBSCRIBER_NEXT || w->op == OP_CALL_BEGIN) &&
        w->status == LEYNET_EMPTY) {
        discard_async_outputs(w, network_has_callbacks);
        napi_value null_val = NULL;
        napi_get_null(env, &null_val);
        napi_resolve_deferred(env, w->deferred, null_val);
        free(w);
        return;
    }

    if (w->op == OP_RECOVERY_WAIT && w->status == LEYNET_EMPTY) {
        discard_async_outputs(w, network_has_callbacks);
        napi_value false_val = NULL;
        napi_get_boolean(env, false, &false_val);
        napi_resolve_deferred(env, w->deferred, false_val);
        free(w);
        return;
    }

    if (w->status != LEYNET_OK) {
        discard_async_outputs(w, network_has_callbacks);
        napi_value err = create_leynet_error(env, w->status, w->detail);
        napi_reject_deferred(env, w->deferred, err);
        free(w);
        return;
    }

    napi_value result = NULL;
    bool ok = true;

    switch (w->op) {
        case OP_NETWORK_INVITE:
        case OP_NETWORK_ACCEPT:
        case OP_NETWORK_PAIR:
        case OP_EVENTS_NEXT:
        case OP_APPROVAL_CONFIRM:
        case OP_NETWORK_RESUME_SAFE:
        case OP_NETWORK_DISCOVER:
        case OP_NETWORK_PAIR_VERIFIED:
        case OP_GROUP_SEND:
        case OP_RECOVERY_DELIVER:
        case OP_SERVICE_SUBMIT:
        case OP_SERVICE_COMMIT:
        case OP_NETWORK_HEALTH:
        case OP_NETWORK_UNRESOLVED:
        case OP_NETWORK_INVENTORY:
        case OP_NETWORK_RESOURCES: {
            napi_status nst = napi_create_string_utf8(
                env,
                w->out_str ? w->out_str : "",
                NAPI_AUTO_LENGTH,
                &result
            );
            if (w->out_str_is_secret) {
                leynet_code_free(w->out_str);
            } else {
                leynet_string_free(w->out_str);
            }
            w->out_str = NULL;
            ok = (nst == napi_ok);
            break;
        }

        case OP_KEY_STORE_CHECK:
        case OP_NETWORK_SET_MEMBER:
        case OP_NETWORK_REVOKE:
        case OP_NETWORK_FORGET:
        case OP_NETWORK_LIFECYCLE:
        case OP_NETWORK_SHUTDOWN:
        case OP_CHANNEL_SEND:
        case OP_CHANNEL_QUEUE:
        case OP_CHANNEL_FLUSH:
        case OP_CALL_REPLY:
        case OP_NETWORK_RECONCILE:
        case OP_NETWORK_VOTE:
        case OP_NETWORK_RETIRE_OWNER:
        case OP_NETWORK_ASSUME_OWNERSHIP:
        case OP_NETWORK_FOLLOW_OWNER:
        case OP_TOPIC_EVICT:
        case OP_SUBSCRIBER_ACKNOWLEDGE:
        case OP_CALL_COMMIT:
        case OP_NETWORK_CANCEL_INVITE:
        case OP_NETWORK_ALLOW_REENROLLMENT:
        case OP_NETWORK_BIND_DEVICE:
        case OP_NETWORK_INTERESTS:
        case OP_NETWORK_ARCHIVE_LIMIT:
        case OP_NETWORK_ANNOUNCE:
        case OP_RECOVERY_STAGE:
        case OP_RECOVERY_RECONCILE:
        case OP_RECOVERY_ABANDON:
        case OP_RECOVERY_RETIRE:
        case OP_RECOVERY_ARCHIVE:
            napi_get_undefined(env, &result);
            break;

        case OP_NETWORK_OPEN: {
            void *h = w->out_handle;
            w->out_handle = NULL;
            result = wrap_handle_ex(
                env,
                w->out_handle_kind,
                h,
                w->out_handle_free,
                true
            );
            ok = (result != NULL);
            break;
        }

        case OP_CHANNEL_OPEN:
        case OP_LISTENER_ACCEPT: {
            void *h = w->out_handle;
            w->out_handle = NULL;
            result = wrap_handle_ex(env, w->out_handle_kind, h, w->out_handle_free, true);
            ok = (result != NULL);
            break;
        }

        case OP_SERVICE_OPEN:
        case OP_SERVE_OPEN:
        case OP_SERVICE_CALL:
        case OP_SERVICE_ACCEPT:
        case OP_GROUP_OPEN:
        case OP_TOPIC_START:
        case OP_SUBSCRIBER_OPEN: {
            void *h = w->out_handle;
            w->out_handle = NULL;
            result = wrap_handle(env, w->out_handle_kind, h, w->out_handle_free);
            ok = (result != NULL);
            break;
        }

        case OP_NETWORK_REVIEW: {
            void *h = w->out_handle;
            w->out_handle = NULL;
            napi_value handle = wrap_handle(env, w->out_handle_kind, h, w->out_handle_free);
            napi_value v_card = NULL;
            napi_status nst = napi_create_string_utf8(
                env, w->out_str ? w->out_str : "", NAPI_AUTO_LENGTH, &v_card
            );
            leynet_string_free(w->out_str);
            w->out_str = NULL;
            napi_value v_access = NULL;
            napi_create_uint32(env, w->out_u8, &v_access);
            if (handle == NULL || nst != napi_ok || napi_create_object(env, &result) != napi_ok) {
                ok = false;
                break;
            }
            napi_set_named_property(env, result, "card", v_card);
            napi_set_named_property(env, result, "access", v_access);
            napi_set_named_property(env, result, "handle", handle);
            break;
        }

        case OP_TOPIC_ADVANCE:
        case OP_SUBSCRIBER_PUBLISH:
        case OP_SUBSCRIBER_RECONCILE:
            ok = (napi_create_double(env, (double)w->out_u64, &result) == napi_ok);
            break;

        case OP_SUBSCRIBER_NEXT: {
            napi_value v_author = NULL;
            napi_status nst = napi_create_string_utf8(
                env, w->out_str ? w->out_str : "", NAPI_AUTO_LENGTH, &v_author
            );
            leynet_string_free(w->out_str);
            w->out_str = NULL;
            napi_value buf = make_js_buffer_from_leynet(env, w->out_bytes, w->out_len);
            w->out_bytes = NULL;
            w->out_len = 0;
            if (nst != napi_ok || buf == NULL || napi_create_object(env, &result) != napi_ok) {
                ok = false;
                break;
            }
            napi_value v_pos = NULL, v_seq = NULL;
            napi_create_double(env, (double)w->out_u64, &v_pos);
            napi_create_double(env, (double)w->out_u64_b, &v_seq);
            napi_set_named_property(env, result, "position", v_pos);
            napi_set_named_property(env, result, "author", v_author);
            napi_set_named_property(env, result, "sequence", v_seq);
            napi_set_named_property(env, result, "data", buf);
            break;
        }

        case OP_RECOVERY_WAIT:
            ok = (napi_get_boolean(env, true, &result) == napi_ok);
            break;

        case OP_CALL_BEGIN: {
            napi_value v_state = make_js_buffer_from_leynet(env, w->out_bytes, w->out_len);
            w->out_bytes = NULL;
            w->out_len = 0;
            napi_value v_cmd = make_js_buffer_from_leynet(env, w->out_bytes2, w->out_len2);
            w->out_bytes2 = NULL;
            w->out_len2 = 0;
            if (v_state == NULL || v_cmd == NULL || napi_create_object(env, &result) != napi_ok) {
                ok = false;
                break;
            }
            napi_set_named_property(env, result, "state", v_state);
            napi_set_named_property(env, result, "command", v_cmd);
            break;
        }

        case OP_CHANNEL_RECEIVE: {
            napi_value buf = make_js_buffer_from_leynet(env, w->out_bytes, w->out_len);
            w->out_bytes = NULL;
            w->out_len = 0;
            if (buf == NULL || napi_create_object(env, &result) != napi_ok) {
                ok = false;
                break;
            }
            napi_value v_stream = NULL;
            napi_create_uint32(env, w->out_stream, &v_stream);
            napi_set_named_property(env, result, "stream", v_stream);
            napi_set_named_property(env, result, "data", buf);
            break;
        }

        case OP_CALL_NEXT:
            result = make_js_buffer_from_leynet(env, w->out_bytes, w->out_len);
            w->out_bytes = NULL;
            w->out_len = 0;
            ok = (result != NULL);
            break;

        case OP_TRANSFER_RUN:
            result = build_transfer_receipt_js(env, &w->out_receipt);
            ok = (result != NULL);
            break;
    }

    if (ok) {
        napi_resolve_deferred(env, w->deferred, result);
    } else {
        discard_async_outputs(w, network_has_callbacks);
        bool has_exc = false;
        if (napi_is_exception_pending(env, &has_exc) == napi_ok && has_exc) {
            napi_value exc = NULL;
            napi_get_and_clear_last_exception(env, &exc);
            napi_reject_deferred(env, w->deferred, exc);
        } else {
            napi_value err = create_leynet_error(env, LEYNET_INTERNAL, "Failed to marshal async result.");
            napi_reject_deferred(env, w->deferred, err);
        }
    }

    free(w);
}

static void async_abort(Job *job) {
    AsyncWorkData *w = (AsyncWorkData *)job;
    free_async_inputs(w);
    discard_async_outputs(w, true);
    release_handle_op(NULL, w->box);
    release_handle_op(NULL, w->box2);
    free(w);
}

static napi_value queue_async_op2(
    napi_env env,
    AsyncWorkData *w,
    HandleBox *box,
    HandleBox *box2
) {
    napi_value promise = NULL;
    if (napi_create_promise(env, &w->deferred, &promise) != napi_ok) {
        free_async_inputs(w);
        free(w);
        return throw_leynet_error(env, LEYNET_INTERNAL, "Failed to create JS Promise.");
    }

    w->box = box;
    if (box != NULL) {
        ln_mutex_lock(&box->mu);
        w->raw_ptr = box->ptr;
        box->active_ops++;
        ln_mutex_unlock(&box->mu);
    }
    if (box2 != NULL) {
        w->box2 = box2;
        ln_mutex_lock(&box2->mu);
        w->raw_ptr2 = box2->ptr;
        box2->active_ops++;
        ln_mutex_unlock(&box2->mu);
    }

    w->job.run = async_execute;
    w->job.done = async_complete;
    w->job.abort = async_abort;
    if (!submit_job(env, &w->job)) {
        release_handle_op(env, box);
        release_handle_op(env, box2);
        free_async_inputs(w);
        napi_value err = create_leynet_error(env, LEYNET_INTERNAL, "Could not start a worker thread.");
        napi_reject_deferred(env, w->deferred, err);
        free(w);
    }
    return promise;
}

static napi_value queue_async_op(napi_env env, AsyncWorkData *w, HandleBox *box) {
    return queue_async_op2(env, w, box, NULL);
}

static AsyncWorkData *alloc_work(napi_env env, AsyncOpKind op) {
    AsyncWorkData *w = (AsyncWorkData *)calloc(1, sizeof(AsyncWorkData));
    if (w == NULL) {
        throw_leynet_error(env, LEYNET_INTERNAL, "Out of memory allocating async work.");
        return NULL;
    }
    w->op = op;
    return w;
}

/* ------------------------------------------------------------------------- */
/* Async N-API entrypoints                                                   */
/* ------------------------------------------------------------------------- */

static napi_value fn_network_invite(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    uint8_t access = 1; /* LEYNET services default */
    if (argc >= 2 && !get_js_u8(env, argv[1], true, 1, "access", &access)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_NETWORK_INVITE);
    if (!w) return NULL;
    w->u8_a = access;
    return queue_async_op(env, w, box);
}

static napi_value fn_network_accept(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_NETWORK_ACCEPT);
    if (!w) return NULL;
    return queue_async_op(env, w, box);
}

static napi_value fn_network_pair(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_NETWORK_PAIR);
    if (!w) return NULL;
    w->str1_is_secret = true;
    if (!dup_js_string(env, argv[1], false, "code", &w->str1)) {
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_network_set_member(napi_env env, napi_callback_info info) {
    size_t argc = 4;
    napi_value argv[4];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 4 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_NETWORK_SET_MEMBER);
    if (!w) return NULL;
    if (!dup_js_string(env, argv[1], false, "peerId", &w->str1) ||
        !dup_js_string(env, argv[2], false, "name", &w->str2) ||
        !get_js_u8(env, argv[3], false, 0, "access", &w->u8_a)) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_network_revoke(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_NETWORK_REVOKE);
    if (!w) return NULL;
    if (!dup_js_string(env, argv[1], false, "peerId", &w->str1)) {
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_network_forget(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_NETWORK_FORGET);
    if (!w) return NULL;
    if (!dup_js_string(env, argv[1], false, "peerId", &w->str1)) {
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_network_lifecycle(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    uint8_t op = 0;
    if (!get_js_u8(env, argv[1], false, 0, "operation", &op)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_NETWORK_LIFECYCLE);
    if (!w) return NULL;
    w->u8_a = op;
    return queue_async_op(env, w, box);
}

static napi_value fn_network_shutdown(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_NETWORK_SHUTDOWN);
    if (!w) return NULL;
    return queue_async_op(env, w, box);
}

static napi_value fn_channel_open(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, argv[1], &t) != napi_ok || t != napi_object) {
        return throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "channel options must be an object.");
    }

    AsyncWorkData *w = alloc_work(env, OP_CHANNEL_OPEN);
    if (!w) return NULL;

    napi_value v_peer = NULL, v_name = NULL, v_stream = NULL, v_ttl = NULL;
    napi_value v_timeout = NULL, v_mode = NULL, v_priority = NULL, v_service = NULL, v_passive = NULL;
    get_prop(env, argv[1], "peer", &v_peer);
    get_prop(env, argv[1], "name", &v_name);
    get_prop(env, argv[1], "stream", &v_stream);
    get_prop(env, argv[1], "ttlMs", &v_ttl);
    get_prop(env, argv[1], "timeoutMs", &v_timeout);
    get_prop(env, argv[1], "mode", &v_mode);
    get_prop(env, argv[1], "priority", &v_priority);
    get_prop(env, argv[1], "service", &v_service);
    get_prop(env, argv[1], "passive", &v_passive);

    bool ok = dup_js_string(env, v_peer, false, "peer", &w->str1) &&
              dup_js_string(env, v_name, false, "name", &w->str2) &&
              get_js_u32(env, v_stream, true, 0, "stream", &w->u32_a) &&
              get_js_u32(env, v_ttl, true, 0, "ttlMs", &w->u32_b) &&
              get_js_u32(env, v_timeout, true, 30000, "timeoutMs", &w->u32_c) &&
              get_js_u8(env, v_mode, true, 0, "mode", &w->u8_a) &&
              get_js_u8(env, v_priority, true, 0, "priority", &w->u8_b) &&
              get_js_bool(env, v_service, true, false, "service", &w->bool_a) &&
              get_js_bool(env, v_passive, true, false, "passive", &w->bool_b);
    if (!ok) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_channel_send(napi_env env, napi_callback_info info) {
    size_t argc = 4;
    napi_value argv[4];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_CHANNEL, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_CHANNEL_SEND);
    if (!w) return NULL;
    w->u32_a = 1;
    w->u32_b = 0;
    bool ok = copy_js_bytes(env, argv[1], false, "data", &w->in_bytes, &w->in_len);
    if (ok && argc >= 3) ok = get_js_u32(env, argv[2], true, 1, "stream", &w->u32_a);
    if (ok && argc >= 4) ok = get_js_u32(env, argv[3], true, 0, "timeoutMs", &w->u32_b);
    if (!ok) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_channel_queue(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_CHANNEL, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_CHANNEL_QUEUE);
    if (!w) return NULL;
    w->u32_a = 1;
    bool ok = copy_js_bytes(env, argv[1], false, "data", &w->in_bytes, &w->in_len);
    if (ok && argc >= 3) ok = get_js_u32(env, argv[2], true, 1, "stream", &w->u32_a);
    if (!ok) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_channel_flush(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_CHANNEL, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_CHANNEL_FLUSH);
    if (!w) return NULL;
    w->u32_a = 0;
    if (argc >= 2 && !get_js_u32(env, argv[1], true, 0, "timeoutMs", &w->u32_a)) {
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_channel_receive(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_CHANNEL, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_CHANNEL_RECEIVE);
    if (!w) return NULL;
    w->u32_a = 30000;
    if (argc >= 2 && !get_js_u32(env, argv[1], true, 30000, "timeoutMs", &w->u32_a)) {
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_listener_accept(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_LISTENER, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_LISTENER_ACCEPT);
    if (!w) return NULL;
    w->bool_a = true;
    w->u32_a = 30000;
    bool ok = true;
    if (argc >= 2) ok = get_js_bool(env, argv[1], true, true, "wait", &w->bool_a);
    if (ok && argc >= 3) ok = get_js_u32(env, argv[2], true, 30000, "timeoutMs", &w->u32_a);
    if (!ok) {
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_transfer_run(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, argv[1], &t) != napi_ok || t != napi_object) {
        return throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "transfer options must be an object.");
    }

    AsyncWorkData *w = alloc_work(env, OP_TRANSFER_RUN);
    if (!w) return NULL;

    napi_value v_peer = NULL, v_name = NULL, v_path = NULL, v_key = NULL;
    napi_value v_limit = NULL, v_receive = NULL, v_attempts = NULL, v_reconcile = NULL, v_control = NULL;
    get_prop(env, argv[1], "peer", &v_peer);
    get_prop(env, argv[1], "name", &v_name);
    get_prop(env, argv[1], "path", &v_path);
    get_prop(env, argv[1], "key", &v_key);
    get_prop(env, argv[1], "limit", &v_limit);
    get_prop(env, argv[1], "receive", &v_receive);
    get_prop(env, argv[1], "attempts", &v_attempts);
    get_prop(env, argv[1], "reconcile", &v_reconcile);
    get_prop(env, argv[1], "control", &v_control);

    HandleBox *ctrl_box = NULL;
    if (!is_null_or_undefined(env, v_control)) {
        if (!unwrap_handle(env, v_control, HANDLE_TRANSFER, true, &ctrl_box)) {
            free(w);
            return NULL;
        }
    }

    bool ok = dup_js_string(env, v_peer, true, "peer", &w->str1) &&
              dup_js_string(env, v_name, true, "name", &w->str2) &&
              dup_js_string(env, v_path, false, "path", &w->str3) &&
              dup_js_string(env, v_key, true, "key", &w->str4) &&
              get_js_u64(env, v_limit, true, 0, "limit", &w->u64_a) &&
              get_js_bool(env, v_receive, true, false, "receive", &w->bool_a) &&
              get_js_u8(env, v_attempts, true, 0, "attempts", &w->u8_a) &&
              get_js_bool(env, v_reconcile, true, false, "reconcile", &w->bool_b);
    if (!ok) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op2(env, w, box, ctrl_box);
}

static napi_value fn_service_open(napi_env env, napi_callback_info info) {
    size_t argc = 5;
    napi_value argv[5];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 3 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_SERVICE_OPEN);
    if (!w) return NULL;
    w->bool_a = false;
    w->u32_a = 30000;
    bool ok = dup_js_string(env, argv[1], false, "peerId", &w->str1) &&
              dup_js_string(env, argv[2], false, "name", &w->str2);
    if (ok && argc >= 4) ok = get_js_bool(env, argv[3], true, false, "listen", &w->bool_a);
    if (ok && argc >= 5) ok = get_js_u32(env, argv[4], true, 30000, "timeoutMs", &w->u32_a);
    if (!ok) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_serve_open(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_SERVE_OPEN);
    if (!w) return NULL;
    bool ok = dup_js_string(env, argv[1], false, "name", &w->str1);
    if (ok && argc >= 3) ok = dup_js_string(env, argv[2], true, "peerIds", &w->str2);
    if (!ok) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_service_call(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_SERVICE, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_SERVICE_CALL);
    if (!w) return NULL;
    w->u32_a = 30000;
    bool ok = copy_js_bytes(env, argv[1], false, "data", &w->in_bytes, &w->in_len);
    if (ok && argc >= 3) ok = get_js_u32(env, argv[2], true, 30000, "timeoutMs", &w->u32_a);
    if (!ok) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_service_accept(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_SERVICE, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_SERVICE_ACCEPT);
    if (!w) return NULL;
    w->u32_a = 30000;
    if (argc >= 2 && !get_js_u32(env, argv[1], true, 30000, "timeoutMs", &w->u32_a)) {
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_call_next(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_CALL, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_CALL_NEXT);
    if (!w) return NULL;
    return queue_async_op(env, w, box);
}

static napi_value fn_call_reply(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 3 || !unwrap_handle(env, argv[0], HANDLE_CALL, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_CALL_REPLY);
    if (!w) return NULL;
    bool ok = copy_js_bytes(env, argv[1], true, "data", &w->in_bytes, &w->in_len) &&
              get_js_bool(env, argv[2], false, false, "finish", &w->bool_a);
    if (!ok) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_events_next(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_EVENTS, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_EVENTS_NEXT);
    if (!w) return NULL;
    w->u32_a = 1000;
    if (argc >= 2 && !get_js_u32(env, argv[1], true, 1000, "timeoutMs", &w->u32_a)) {
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_network_review(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_NETWORK_REVIEW);
    if (!w) return NULL;
    return queue_async_op(env, w, box);
}

static napi_value fn_approval_confirm(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_APPROVAL, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_APPROVAL_CONFIRM);
    if (!w) return NULL;
    bool ok = true;
    if (argc >= 2) ok = get_js_u8(env, argv[1], true, 0, "threshold", &w->u8_a);
    if (ok && argc >= 3) ok = dup_js_string(env, argv[2], true, "previous", &w->str1);
    if (!ok) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_network_reconcile(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_NETWORK_RECONCILE);
    if (!w) return NULL;
    w->u32_a = 10000;
    bool ok = dup_js_string(env, argv[1], false, "peerId", &w->str1);
    if (ok && argc >= 3) ok = get_js_u32(env, argv[2], true, 10000, "timeoutMs", &w->u32_a);
    if (!ok) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_network_vote(napi_env env, napi_callback_info info) {
    size_t argc = 6;
    napi_value argv[6];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 4 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_NETWORK_VOTE);
    if (!w) return NULL;
    w->u32_a = 30000;
    bool ok = dup_js_string(env, argv[1], false, "owner", &w->str1) &&
              dup_js_string(env, argv[2], false, "card", &w->str2) &&
              get_js_u8(env, argv[3], false, 0, "access", &w->u8_a);
    if (ok && argc >= 5) ok = dup_js_string(env, argv[4], true, "previous", &w->str3);
    if (ok && argc >= 6) ok = get_js_u32(env, argv[5], true, 30000, "timeoutMs", &w->u32_a);
    if (!ok) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_network_retire_owner(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_NETWORK_RETIRE_OWNER);
    if (!w) return NULL;
    if (!dup_js_string(env, argv[1], false, "successor", &w->str1)) {
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_network_assume_ownership(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_NETWORK_ASSUME_OWNERSHIP);
    if (!w) return NULL;
    if (!dup_js_string(env, argv[1], false, "trustedDirectory", &w->str1)) {
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_network_follow_owner(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 3 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_NETWORK_FOLLOW_OWNER);
    if (!w) return NULL;
    if (!dup_js_string(env, argv[1], false, "previous", &w->str1) ||
        !dup_js_string(env, argv[2], false, "verifiedCard", &w->str2)) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_network_resume_safe(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_NETWORK_RESUME_SAFE);
    if (!w) return NULL;
    w->u32_a = 10000;
    if (argc >= 2 && !get_js_u32(env, argv[1], true, 10000, "timeoutMs", &w->u32_a)) {
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_network_discover(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_NETWORK_DISCOVER);
    if (!w) return NULL;
    w->u32_a = 1000;
    bool ok = dup_js_string(env, argv[1], false, "bindAddress", &w->str1);
    if (ok && argc >= 3) ok = get_js_u32(env, argv[2], true, 1000, "timeoutMs", &w->u32_a);
    if (!ok) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_network_pair_verified(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 3 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_NETWORK_PAIR_VERIFIED);
    if (!w) return NULL;
    w->str1_is_secret = true;
    if (!dup_js_string(env, argv[1], false, "code", &w->str1) ||
        !dup_js_string(env, argv[2], false, "deviceJson", &w->str2)) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_group_open(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 3 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_GROUP_OPEN);
    if (!w) return NULL;
    if (!dup_js_string(env, argv[1], false, "peerIds", &w->str1) ||
        !dup_js_string(env, argv[2], false, "name", &w->str2)) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_group_send(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_GROUP, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_GROUP_SEND);
    if (!w) return NULL;
    if (!copy_js_bytes(env, argv[1], false, "data", &w->in_bytes, &w->in_len)) {
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_topic_start(napi_env env, napi_callback_info info) {
    size_t argc = 5;
    napi_value argv[5];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 5 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_TOPIC_START);
    if (!w) return NULL;
    if (!dup_js_string(env, argv[1], false, "peerIds", &w->str1) ||
        !dup_js_string(env, argv[2], false, "name", &w->str2) ||
        !get_js_u64(env, argv[3], false, 0, "epoch", &w->u64_a) ||
        !dup_js_string(env, argv[4], false, "directory", &w->str3)) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_topic_evict(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_TOPIC, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_TOPIC_EVICT);
    if (!w) return NULL;
    if (!dup_js_string(env, argv[1], false, "reader", &w->str1)) {
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_topic_advance(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_TOPIC, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_TOPIC_ADVANCE);
    if (!w) return NULL;
    bool ok = dup_js_string(env, argv[1], false, "peerIds", &w->str1);
    if (ok && argc >= 3) ok = get_js_u32(env, argv[2], true, 0, "depth", &w->u32_a);
    if (!ok) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_subscriber_open(napi_env env, napi_callback_info info) {
    size_t argc = 4;
    napi_value argv[4];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 4 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_SUBSCRIBER_OPEN);
    if (!w) return NULL;
    if (!dup_js_string(env, argv[1], false, "owner", &w->str1) ||
        !dup_js_string(env, argv[2], false, "name", &w->str2) ||
        !get_js_u64(env, argv[3], false, 0, "epoch", &w->u64_a)) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_subscriber_publish(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 3 || !unwrap_handle(env, argv[0], HANDLE_SUBSCRIBER, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_SUBSCRIBER_PUBLISH);
    if (!w) return NULL;
    if (!dup_js_string(env, argv[1], false, "writer", &w->str1) ||
        !copy_js_bytes(env, argv[2], false, "data", &w->in_bytes, &w->in_len)) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_subscriber_next(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_SUBSCRIBER, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_SUBSCRIBER_NEXT);
    if (!w) return NULL;
    return queue_async_op(env, w, box);
}

static napi_value fn_subscriber_acknowledge(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_SUBSCRIBER, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_SUBSCRIBER_ACKNOWLEDGE);
    if (!w) return NULL;
    if (!get_js_u64(env, argv[1], false, 0, "position", &w->u64_a)) {
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_subscriber_reconcile(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 3 || !unwrap_handle(env, argv[0], HANDLE_SUBSCRIBER, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_SUBSCRIBER_RECONCILE);
    if (!w) return NULL;
    if (!dup_js_string(env, argv[1], false, "key", &w->str1) ||
        !get_js_u64(env, argv[2], false, 0, "originalEpoch", &w->u64_a)) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_recovery_wait(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_RECOVERY_WATCH, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_RECOVERY_WAIT);
    if (!w) return NULL;
    w->u32_a = 1000;
    if (argc >= 2 && !get_js_u32(env, argv[1], true, 1000, "timeoutMs", &w->u32_a)) {
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_recovery_deliver(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    HandleBox *grp_box = NULL;
    if (argc >= 3 && !is_null_or_undefined(env, argv[2])) {
        if (!unwrap_handle(env, argv[2], HANDLE_GROUP, true, &grp_box)) {
            return NULL;
        }
    }
    AsyncWorkData *w = alloc_work(env, OP_RECOVERY_DELIVER);
    if (!w) return NULL;
    if (!dup_js_string(env, argv[1], false, "key", &w->str1)) {
        free(w);
        return NULL;
    }
    return queue_async_op2(env, w, box, grp_box);
}

static napi_value fn_service_submit(napi_env env, napi_callback_info info) {
    size_t argc = 4;
    napi_value argv[4];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 3 || !unwrap_handle(env, argv[0], HANDLE_SERVICE, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_SERVICE_SUBMIT);
    if (!w) return NULL;
    w->u32_a = 30000;
    bool ok = dup_js_string(env, argv[1], false, "writer", &w->str1) &&
              copy_js_bytes(env, argv[2], false, "data", &w->in_bytes, &w->in_len);
    if (ok && argc >= 4) ok = get_js_u32(env, argv[3], true, 30000, "timeoutMs", &w->u32_a);
    if (!ok) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_service_commit(napi_env env, napi_callback_info info) {
    size_t argc = 4;
    napi_value argv[4];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 3 || !unwrap_handle(env, argv[0], HANDLE_SERVICE, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_SERVICE_COMMIT);
    if (!w) return NULL;
    w->u32_a = 30000;
    bool ok = get_js_u64(env, argv[1], false, 0, "sequence", &w->u64_a) &&
              copy_js_bytes(env, argv[2], false, "data", &w->in_bytes, &w->in_len);
    if (ok && argc >= 4) ok = get_js_u32(env, argv[3], true, 30000, "timeoutMs", &w->u32_a);
    if (!ok) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_call_begin(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_CALL, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_CALL_BEGIN);
    if (!w) return NULL;
    if (!dup_js_string(env, argv[1], false, "directory", &w->str1)) {
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_call_commit(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_CALL, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_CALL_COMMIT);
    if (!w) return NULL;
    if (!copy_js_bytes(env, argv[1], false, "state", &w->in_bytes, &w->in_len)) {
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value queue_net_noarg_async(
    napi_env env,
    napi_callback_info info,
    AsyncOpKind op
) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, op);
    if (!w) return NULL;
    return queue_async_op(env, w, box);
}

static napi_value queue_net_str1_async(
    napi_env env,
    napi_callback_info info,
    AsyncOpKind op,
    const char *arg_name
) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, op);
    if (!w) return NULL;
    if (!dup_js_string(env, argv[1], false, arg_name, &w->str1)) {
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_network_health(napi_env env, napi_callback_info info) {
    return queue_net_noarg_async(env, info, OP_NETWORK_HEALTH);
}

static napi_value fn_network_cancel_invite(napi_env env, napi_callback_info info) {
    return queue_net_noarg_async(env, info, OP_NETWORK_CANCEL_INVITE);
}

static napi_value fn_network_unresolved(napi_env env, napi_callback_info info) {
    return queue_net_noarg_async(env, info, OP_NETWORK_UNRESOLVED);
}

static napi_value fn_network_inventory(napi_env env, napi_callback_info info) {
    return queue_net_noarg_async(env, info, OP_NETWORK_INVENTORY);
}

static napi_value fn_network_resources(napi_env env, napi_callback_info info) {
    return queue_net_noarg_async(env, info, OP_NETWORK_RESOURCES);
}

static napi_value fn_network_allow_reenrollment(napi_env env, napi_callback_info info) {
    return queue_net_str1_async(
        env, info, OP_NETWORK_ALLOW_REENROLLMENT, "peerId");
}

static napi_value fn_network_bind_device(napi_env env, napi_callback_info info) {
    size_t argc = 4;
    napi_value argv[4];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 3 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_NETWORK_BIND_DEVICE);
    if (!w) return NULL;
    bool ok = dup_js_string(env, argv[1], false, "account", &w->str1) &&
              dup_js_string(env, argv[2], false, "peerId", &w->str2);
    if (ok && argc >= 4) {
        ok = get_js_bool(env, argv[3], true, false, "delegate", &w->bool_a);
    }
    if (!ok) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_network_interests(napi_env env, napi_callback_info info) {
    return queue_net_str1_async(
        env, info, OP_NETWORK_INTERESTS, "pairs");
}

static napi_value fn_network_archive_limit(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    uint32_t limit = 0;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box) ||
        !get_js_u32(env, argv[1], false, 0, "limit", &limit)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_NETWORK_ARCHIVE_LIMIT);
    if (!w) return NULL;
    w->u32_a = limit;
    return queue_async_op(env, w, box);
}

static napi_value fn_network_announce(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 3 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_NETWORK_ANNOUNCE);
    if (!w) return NULL;
    if (!dup_js_string(env, argv[1], false, "name", &w->str1) ||
        !dup_js_string(env, argv[2], false, "destination", &w->str2)) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_recovery_stage(napi_env env, napi_callback_info info) {
    size_t argc = 5;
    napi_value argv[5];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 5 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_RECOVERY_STAGE);
    if (!w) return NULL;
    bool ok = dup_js_string(env, argv[1], false, "key", &w->str1) &&
              dup_js_string(env, argv[2], false, "peerIds", &w->str2) &&
              dup_js_string(env, argv[3], false, "name", &w->str3) &&
              copy_js_bytes(env, argv[4], false, "data", &w->in_bytes, &w->in_len);
    if (!ok) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_recovery_reconcile(napi_env env, napi_callback_info info) {
    size_t argc = 4;
    napi_value argv[4];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 4 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_RECOVERY_RECONCILE);
    if (!w) return NULL;
    bool ok = dup_js_string(env, argv[1], false, "key", &w->str1) &&
              dup_js_string(env, argv[2], false, "peerId", &w->str2) &&
              get_js_bool(env, argv[3], false, false, "received", &w->bool_a);
    if (!ok) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, box);
}

static napi_value fn_recovery_abandon(napi_env env, napi_callback_info info) {
    return queue_net_str1_async(env, info, OP_RECOVERY_ABANDON, "key");
}

static napi_value fn_recovery_retire(napi_env env, napi_callback_info info) {
    return queue_net_str1_async(env, info, OP_RECOVERY_RETIRE, "key");
}

static napi_value fn_recovery_archive(napi_env env, napi_callback_info info) {
    return queue_net_str1_async(env, info, OP_RECOVERY_ARCHIVE, "key");
}

static napi_value fn_network_open_async(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc < 1) {
        return throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "networkOpen requires an options object.");
    }
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, argv[0], &t) != napi_ok || t != napi_object) {
        return throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "options must be an object.");
    }

    napi_value v_secret = NULL, v_ks = NULL, v_ext = NULL, v_ns = NULL;
    napi_value v_dir = NULL, v_meeting = NULL, v_config = NULL;
    napi_value v_profile = NULL, v_wrapped = NULL, v_req = NULL;
    get_prop(env, argv[0], "secret32", &v_secret);
    get_prop(env, argv[0], "keyStore", &v_ks);
    get_prop(env, argv[0], "extensions", &v_ext);
    get_prop(env, argv[0], "namespace", &v_ns);
    get_prop(env, argv[0], "directory", &v_dir);
    get_prop(env, argv[0], "meeting", &v_meeting);
    get_prop(env, argv[0], "configJson", &v_config);
    get_prop(env, argv[0], "profile", &v_profile);
    get_prop(env, argv[0], "wrapped", &v_wrapped);
    get_prop(env, argv[0], "requireProtection", &v_req);

    bool has_secret = !is_null_or_undefined(env, v_secret);
    bool has_ks = !is_null_or_undefined(env, v_ks);
    bool has_ext = !is_null_or_undefined(env, v_ext);
    if (has_secret == has_ks) {
        return throw_leynet_error(
            env, LEYNET_INVALID_ARGUMENT, "Supply exactly one of secret32 or keyStore."
        );
    }

    AsyncWorkData *w = alloc_work(env, OP_NETWORK_OPEN);
    if (w == NULL) {
        return NULL;
    }

    bool ok = dup_js_string(env, v_ns, false, "namespace", &w->str1) &&
              dup_js_string(env, v_dir, true, "directory", &w->str2) &&
              dup_js_string(env, v_meeting, true, "meeting", &w->str3) &&
              dup_js_string(env, v_config, true, "configJson", &w->str4) &&
              get_js_u8(env, v_profile, true, 0, "profile", &w->u8_a) &&
              get_js_bool(env, v_wrapped, true, false, "wrapped", &w->bool_a) &&
              get_js_u8(env, v_req, true, 0, "requireProtection", &w->u8_b);

    if (ok && has_secret) {
        ok = copy_js_bytes(env, v_secret, false, "secret32", &w->in_bytes, &w->in_len);
        w->in_bytes_is_secret = true;
        if (ok && w->in_len != 32) {
            throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "secret32 must be exactly 32 bytes.");
            ok = false;
        }
    }
    if (ok && has_ks) {
        ok = create_js_key_store_bridge(env, v_ks, &w->ks_bridge);
    }
    if (ok && has_ext) {
        ok = create_js_extensions_bridge(env, v_ext, &w->ext_bridge);
    }
    if (!ok) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, NULL);
}

static napi_value fn_key_store_check_async(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc < 1) {
        return throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "keyStoreCheck requires a keyStore.");
    }
    AsyncWorkData *w = alloc_work(env, OP_KEY_STORE_CHECK);
    if (w == NULL) {
        return NULL;
    }
    if (!create_js_key_store_bridge(env, argv[0], &w->ks_bridge)) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    if (argc >= 2 && !is_null_or_undefined(env, argv[1])) {
        bool is_arr = false;
        if (napi_is_array(env, argv[1], &is_arr) != napi_ok || !is_arr) {
            free_async_inputs(w);
            free(w);
            return throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "salts must be an array of 16-byte Uint8Arrays.");
        }
        uint32_t count = 0;
        napi_get_array_length(env, argv[1], &count);
        if (count > 7) {
            free_async_inputs(w);
            free(w);
            return throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "At most 7 profile salts are allowed.");
        }
        if (count > 0) {
            w->in_bytes = (uint8_t *)malloc((size_t)count * 16);
            if (w->in_bytes == NULL) {
                free_async_inputs(w);
                free(w);
                return throw_leynet_error(env, LEYNET_INTERNAL, "Out of memory allocating salts buffer.");
            }
            w->in_len = (size_t)count * 16;
            w->u32_a = count;
            for (uint32_t i = 0; i < count; i++) {
                napi_value elem = NULL;
                const uint8_t *raw = NULL;
                size_t raw_len = 0;
                if (napi_get_element(env, argv[1], i, &elem) != napi_ok ||
                    !borrow_js_bytes(env, elem, false, "salt", &raw, &raw_len)) {
                    free_async_inputs(w);
                    free(w);
                    return NULL;
                }
                if (raw_len != 16) {
                    free_async_inputs(w);
                    free(w);
                    return throw_leynet_error(
                        env, LEYNET_INVALID_ARGUMENT, "Each key store salt must be exactly 16 bytes."
                    );
                }
                memcpy(w->in_bytes + (size_t)i * 16, raw, 16);
            }
        }
    }
    return queue_async_op(env, w, NULL);
}

/* ------------------------------------------------------------------------- */
/* Module registration                                                       */
/* ------------------------------------------------------------------------- */

static napi_value init_module(napi_env env, napi_value exports) {
    if (!open_mailbox(env)) {
        return throw_leynet_error(env, LEYNET_INTERNAL, "Could not prepare worker threads.");
    }
    const napi_property_descriptor props[] = {
        /* Synchronous lightweight ops */
        {"version", NULL, fn_version, NULL, NULL, NULL, napi_default, NULL},
        {"activeCallbackCount", NULL, fn_active_callback_count, NULL, NULL, NULL, napi_default, NULL},
        {"statusName", NULL, fn_status_name, NULL, NULL, NULL, napi_default, NULL},
        {"codeFormat", NULL, fn_code_format, NULL, NULL, NULL, napi_default, NULL},
        {"networkCreate", NULL, fn_network_create, NULL, NULL, NULL, napi_default, NULL},
        {"networkOwner", NULL, fn_network_owner, NULL, NULL, NULL, napi_default, NULL},
        {"networkSnapshot", NULL, fn_network_snapshot, NULL, NULL, NULL, napi_default, NULL},
        {"networkDiagnostics", NULL, fn_network_diagnostics, NULL, NULL, NULL, napi_default, NULL},
        {"networkPressure", NULL, fn_network_pressure, NULL, NULL, NULL, napi_default, NULL},
        {"networkContactCard", NULL, fn_network_contact_card, NULL, NULL, NULL, napi_default, NULL},
        {"networkFree", NULL, fn_network_free, NULL, NULL, NULL, napi_default, NULL},
        {"channelPeer", NULL, fn_channel_peer, NULL, NULL, NULL, napi_default, NULL},
        {"channelStats", NULL, fn_channel_stats, NULL, NULL, NULL, napi_default, NULL},
        {"channelFree", NULL, fn_channel_free, NULL, NULL, NULL, napi_default, NULL},
        {"listenerOpen", NULL, fn_listener_open, NULL, NULL, NULL, napi_default, NULL},
        {"listenerFree", NULL, fn_listener_free, NULL, NULL, NULL, napi_default, NULL},
        {"serviceFree", NULL, fn_service_free, NULL, NULL, NULL, napi_default, NULL},
        {"callPeer", NULL, fn_call_peer, NULL, NULL, NULL, napi_default, NULL},
        {"callCancel", NULL, fn_call_cancel, NULL, NULL, NULL, napi_default, NULL},
        {"callFree", NULL, fn_call_free, NULL, NULL, NULL, napi_default, NULL},
        {"eventsOpen", NULL, fn_events_open, NULL, NULL, NULL, napi_default, NULL},
        {"eventsFree", NULL, fn_events_free, NULL, NULL, NULL, napi_default, NULL},
        {"contactValidate", NULL, fn_contact_validate, NULL, NULL, NULL, napi_default, NULL},
        {"networkRevoked", NULL, fn_network_revoked, NULL, NULL, NULL, napi_default, NULL},
        {"networkPending", NULL, fn_network_pending, NULL, NULL, NULL, napi_default, NULL},
        {"networkAccountPeer", NULL, fn_network_account_peer, NULL, NULL, NULL, napi_default, NULL},
        {"networkDevices", NULL, fn_network_devices, NULL, NULL, NULL, napi_default, NULL},
        {"networkConnectivity", NULL, fn_network_connectivity, NULL, NULL, NULL, napi_default, NULL},
        {"networkPeerLimits", NULL, fn_network_peer_limits, NULL, NULL, NULL, napi_default, NULL},
        {"networkRateLimit", NULL, fn_network_rate_limit, NULL, NULL, NULL, napi_default, NULL},
        {"networkSetOnDemand", NULL, fn_network_set_on_demand, NULL, NULL, NULL, napi_default, NULL},
        {"networkPathPreferences", NULL, fn_network_path_preferences, NULL, NULL, NULL, napi_default, NULL},
        {"networkConditions", NULL, fn_network_conditions, NULL, NULL, NULL, napi_default, NULL},
        {"networkDiscoveryGeneration", NULL, fn_network_discovery_generation, NULL, NULL, NULL, napi_default, NULL},
        {"networkValidateDiscovery", NULL, fn_network_validate_discovery, NULL, NULL, NULL, napi_default, NULL},
        {"networkInject", NULL, fn_network_inject, NULL, NULL, NULL, napi_default, NULL},
        {"networkRead", NULL, fn_network_read, NULL, NULL, NULL, napi_default, NULL},
        {"groupFree", NULL, fn_group_free, NULL, NULL, NULL, napi_default, NULL},
        {"topicLag", NULL, fn_topic_lag, NULL, NULL, NULL, napi_default, NULL},
        {"topicFree", NULL, fn_topic_free, NULL, NULL, NULL, napi_default, NULL},
        {"subscriberFree", NULL, fn_subscriber_free, NULL, NULL, NULL, napi_default, NULL},
        {"approvalFree", NULL, fn_approval_free, NULL, NULL, NULL, napi_default, NULL},
        {"recoveryWatchOpen", NULL, fn_recovery_watch_open, NULL, NULL, NULL, napi_default, NULL},
        {"recoveryWatchCancel", NULL, fn_recovery_watch_cancel, NULL, NULL, NULL, napi_default, NULL},
        {"recoveryWatchFree", NULL, fn_recovery_watch_free, NULL, NULL, NULL, napi_default, NULL},
        {"transferCreate", NULL, fn_transfer_create, NULL, NULL, NULL, napi_default, NULL},
        {"transferCommand", NULL, fn_transfer_command, NULL, NULL, NULL, napi_default, NULL},
        {"transferProgress", NULL, fn_transfer_progress, NULL, NULL, NULL, napi_default, NULL},
        {"transferFree", NULL, fn_transfer_free, NULL, NULL, NULL, napi_default, NULL},
        {"transportOpen", NULL, fn_transport_open, NULL, NULL, NULL, napi_default, NULL},
        {"transportPath", NULL, fn_transport_path, NULL, NULL, NULL, napi_default, NULL},
        {"transportIngest", NULL, fn_transport_ingest, NULL, NULL, NULL, napi_default, NULL},
        {"transportEgress", NULL, fn_transport_egress, NULL, NULL, NULL, napi_default, NULL},
        {"transportFree", NULL, fn_transport_free, NULL, NULL, NULL, napi_default, NULL},

        /* Non-blocking async Promise ops (worker threads) */
        {"networkOpen", NULL, fn_network_open_async, NULL, NULL, NULL, napi_default, NULL},
        {"keyStoreCheck", NULL, fn_key_store_check_async, NULL, NULL, NULL, napi_default, NULL},
        {"networkHealth", NULL, fn_network_health, NULL, NULL, NULL, napi_default, NULL},
        {"networkCancelInvite", NULL, fn_network_cancel_invite, NULL, NULL, NULL, napi_default, NULL},
        {"networkUnresolved", NULL, fn_network_unresolved, NULL, NULL, NULL, napi_default, NULL},
        {"networkInventory", NULL, fn_network_inventory, NULL, NULL, NULL, napi_default, NULL},
        {"networkResources", NULL, fn_network_resources, NULL, NULL, NULL, napi_default, NULL},
        {"networkAllowReenrollment", NULL, fn_network_allow_reenrollment, NULL, NULL, NULL, napi_default, NULL},
        {"networkBindDevice", NULL, fn_network_bind_device, NULL, NULL, NULL, napi_default, NULL},
        {"networkInterests", NULL, fn_network_interests, NULL, NULL, NULL, napi_default, NULL},
        {"networkArchiveLimit", NULL, fn_network_archive_limit, NULL, NULL, NULL, napi_default, NULL},
        {"networkAnnounce", NULL, fn_network_announce, NULL, NULL, NULL, napi_default, NULL},
        {"groupOpen", NULL, fn_group_open, NULL, NULL, NULL, napi_default, NULL},
        {"topicEvict", NULL, fn_topic_evict, NULL, NULL, NULL, napi_default, NULL},
        {"subscriberAcknowledge", NULL, fn_subscriber_acknowledge, NULL, NULL, NULL, napi_default, NULL},
        {"recoveryStage", NULL, fn_recovery_stage, NULL, NULL, NULL, napi_default, NULL},
        {"recoveryReconcile", NULL, fn_recovery_reconcile, NULL, NULL, NULL, napi_default, NULL},
        {"recoveryAbandon", NULL, fn_recovery_abandon, NULL, NULL, NULL, napi_default, NULL},
        {"recoveryRetire", NULL, fn_recovery_retire, NULL, NULL, NULL, napi_default, NULL},
        {"recoveryArchive", NULL, fn_recovery_archive, NULL, NULL, NULL, napi_default, NULL},
        {"networkInvite", NULL, fn_network_invite, NULL, NULL, NULL, napi_default, NULL},
        {"networkAccept", NULL, fn_network_accept, NULL, NULL, NULL, napi_default, NULL},
        {"networkPair", NULL, fn_network_pair, NULL, NULL, NULL, napi_default, NULL},
        {"networkSetMember", NULL, fn_network_set_member, NULL, NULL, NULL, napi_default, NULL},
        {"networkRevoke", NULL, fn_network_revoke, NULL, NULL, NULL, napi_default, NULL},
        {"networkForget", NULL, fn_network_forget, NULL, NULL, NULL, napi_default, NULL},
        {"networkLifecycle", NULL, fn_network_lifecycle, NULL, NULL, NULL, napi_default, NULL},
        {"networkShutdown", NULL, fn_network_shutdown, NULL, NULL, NULL, napi_default, NULL},
        {"channelOpen", NULL, fn_channel_open, NULL, NULL, NULL, napi_default, NULL},
        {"channelSend", NULL, fn_channel_send, NULL, NULL, NULL, napi_default, NULL},
        {"channelQueue", NULL, fn_channel_queue, NULL, NULL, NULL, napi_default, NULL},
        {"channelFlush", NULL, fn_channel_flush, NULL, NULL, NULL, napi_default, NULL},
        {"channelReceive", NULL, fn_channel_receive, NULL, NULL, NULL, napi_default, NULL},
        {"listenerAccept", NULL, fn_listener_accept, NULL, NULL, NULL, napi_default, NULL},
        {"transferRun", NULL, fn_transfer_run, NULL, NULL, NULL, napi_default, NULL},
        {"serviceOpen", NULL, fn_service_open, NULL, NULL, NULL, napi_default, NULL},
        {"serveOpen", NULL, fn_serve_open, NULL, NULL, NULL, napi_default, NULL},
        {"serviceCall", NULL, fn_service_call, NULL, NULL, NULL, napi_default, NULL},
        {"serviceAccept", NULL, fn_service_accept, NULL, NULL, NULL, napi_default, NULL},
        {"callNext", NULL, fn_call_next, NULL, NULL, NULL, napi_default, NULL},
        {"callReply", NULL, fn_call_reply, NULL, NULL, NULL, napi_default, NULL},
        {"eventsNext", NULL, fn_events_next, NULL, NULL, NULL, napi_default, NULL},
        {"networkReview", NULL, fn_network_review, NULL, NULL, NULL, napi_default, NULL},
        {"approvalConfirm", NULL, fn_approval_confirm, NULL, NULL, NULL, napi_default, NULL},
        {"networkReconcile", NULL, fn_network_reconcile, NULL, NULL, NULL, napi_default, NULL},
        {"networkVote", NULL, fn_network_vote, NULL, NULL, NULL, napi_default, NULL},
        {"networkRetireOwner", NULL, fn_network_retire_owner, NULL, NULL, NULL, napi_default, NULL},
        {"networkAssumeOwnership", NULL, fn_network_assume_ownership, NULL, NULL, NULL, napi_default, NULL},
        {"networkFollowOwner", NULL, fn_network_follow_owner, NULL, NULL, NULL, napi_default, NULL},
        {"networkResumeSafe", NULL, fn_network_resume_safe, NULL, NULL, NULL, napi_default, NULL},
        {"networkDiscover", NULL, fn_network_discover, NULL, NULL, NULL, napi_default, NULL},
        {"networkPairVerified", NULL, fn_network_pair_verified, NULL, NULL, NULL, napi_default, NULL},
        {"groupSend", NULL, fn_group_send, NULL, NULL, NULL, napi_default, NULL},
        {"topicStart", NULL, fn_topic_start, NULL, NULL, NULL, napi_default, NULL},
        {"topicAdvance", NULL, fn_topic_advance, NULL, NULL, NULL, napi_default, NULL},
        {"subscriberOpen", NULL, fn_subscriber_open, NULL, NULL, NULL, napi_default, NULL},
        {"subscriberPublish", NULL, fn_subscriber_publish, NULL, NULL, NULL, napi_default, NULL},
        {"subscriberNext", NULL, fn_subscriber_next, NULL, NULL, NULL, napi_default, NULL},
        {"subscriberReconcile", NULL, fn_subscriber_reconcile, NULL, NULL, NULL, napi_default, NULL},
        {"recoveryWait", NULL, fn_recovery_wait, NULL, NULL, NULL, napi_default, NULL},
        {"recoveryDeliver", NULL, fn_recovery_deliver, NULL, NULL, NULL, napi_default, NULL},
        {"serviceSubmit", NULL, fn_service_submit, NULL, NULL, NULL, napi_default, NULL},
        {"serviceCommit", NULL, fn_service_commit, NULL, NULL, NULL, napi_default, NULL},
        {"callBegin", NULL, fn_call_begin, NULL, NULL, NULL, napi_default, NULL},
        {"callCommit", NULL, fn_call_commit, NULL, NULL, NULL, napi_default, NULL},
    };

    napi_define_properties(env, exports, sizeof(props) / sizeof(props[0]), props);
    return exports;
}

NAPI_MODULE(leynet_node, init_module)
