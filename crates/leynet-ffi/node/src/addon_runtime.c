#include "addon_internal.h"

/* Garbage collection is running on this thread. It must not call JavaScript. */
static LN_THREAD_LOCAL bool t_collecting = false;

/*
 * How many callbacks are running on this thread, and since when the newest one
 * waits inside LeyNet. What it waits for can be waiting for this very callback,
 * so such a wait ends.
 */
#define CALLBACK_PATIENCE_MS 5000
static LN_THREAD_LOCAL int t_callbacks = 0;
static LN_THREAD_LOCAL uint64_t t_waits_since = 0;
static LN_THREAD_LOCAL bool t_gave_up = false;

/* ------------------------------------------------------------------------- */
/* Memory & error helpers                                                    */
/* ------------------------------------------------------------------------- */

void secure_zero(void *ptr, size_t len) {
    if (ptr == NULL || len == 0) {
        return;
    }
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

void capture_last_error(LeyNetStatus status, char detail[LEYNET_DETAIL_CAP]) {
    detail[0] = '\0';
    if (status == LEYNET_OK || status == LEYNET_EMPTY) {
        return;
    }
    const char *raw = leynet_last_error();
    if (t_gave_up) {
        t_gave_up = false;
        raw = "LeyNet waits for this callback. Call it after the callback has returned.";
    }
    if (raw != NULL && raw[0] != '\0') {
        size_t n = strlen(raw);
        if (n >= LEYNET_DETAIL_CAP) {
            n = LEYNET_DETAIL_CAP - 1;
        }
        memcpy(detail, raw, n);
        detail[n] = '\0';
    }
}

napi_value create_leynet_error(napi_env env, LeyNetStatus status, const char *detail) {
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

napi_value throw_leynet_error(napi_env env, LeyNetStatus status, const char *detail) {
    napi_value err = create_leynet_error(env, status, detail);
    napi_throw(env, err);
    return NULL;
}

napi_value throw_last_leynet_error(napi_env env, LeyNetStatus status) {
    char detail[LEYNET_DETAIL_CAP];
    capture_last_error(status, detail);
    return throw_leynet_error(env, status, detail);
}

/* ------------------------------------------------------------------------- */
/* Worker threads                                                            */
/* ------------------------------------------------------------------------- */

/*
 * Pools for the process. One starts a thread whenever a job would otherwise wait
 * for another one, and drops threads that stay idle. Past its limit, jobs wait in
 * order. Jobs that end others have a pool of their own. They get through even
 * when calls that wait have taken all threads of the first.
 */
#define POOL_MAX_THREADS 1024
#define STOP_POOL_MAX_THREADS 8
#define POOL_IDLE_MS 10000u
#define POOL_STACK_BYTES (4u * 1024u * 1024u)

LnMutex g_cb_count_mu;
int32_t g_active_cb_bridges = 0;

typedef struct {
    LnMutex mu;
    LnCond work;
    Job *head;
    Job *tail;
    int queued;
    int idle;
    int threads;
    int max_threads;
} Pool;

static Pool g_pool;
static Pool g_stop_pool;

static void mailbox_ref(Mailbox *m) {
    ln_mutex_lock(&m->mu);
    m->refs++;
    ln_mutex_unlock(&m->mu);
}

void mailbox_unref(Mailbox *m) {
    ln_mutex_lock(&m->mu);
    bool last = --m->refs == 0;
    ln_mutex_unlock(&m->mu);
    if (last) {
        ln_cond_destroy(&m->asked);
        ln_mutex_destroy(&m->mu);
        free(m);
    }
}

/* The mailbox of this environment, with a reference for the caller. */
Mailbox *mailbox_of(napi_env env) {
    Mailbox *m = NULL;
    if (napi_get_instance_data(env, (void **)&m) != napi_ok || m == NULL) {
        return NULL;
    }
    mailbox_ref(m);
    return m;
}

/* On the JS thread. Without `env` the answer is a failure. */
static void run_callback(napi_env env, CallbackAsk *ask) {
    uint64_t before = t_waits_since;
    t_waits_since = 0;
    t_callbacks++;
    ask->call(env, NULL, ask->bridge, ask->request); /* `ask` can be gone now. */
    t_callbacks--;
    t_waits_since = before;
    t_gave_up = false;
}

/* Answers the oldest request. */
static bool answer_callback(napi_env env, Mailbox *m) {
    ln_mutex_lock(&m->mu);
    CallbackAsk *ask = m->first;
    if (ask != NULL) {
        m->first = ask->next;
        if (m->first == NULL) {
            m->last = NULL;
        }
    }
    ln_mutex_unlock(&m->mu);
    if (ask == NULL) {
        return false;
    }
    run_callback(env, ask);
    return true;
}

/* From the event loop. An earlier call may have answered this one already. */
void deliver_callbacks(napi_env env, napi_value cb, void *context, void *data) {
    (void)cb;
    (void)context;
    Mailbox *m = (Mailbox *)data;
    while (answer_callback(env, m)) {
    }
    mailbox_unref(m);
}

/* Makes the event loop answer. False if the environment is ending. */
static bool wake_javascript(CallbackBridge *b) {
    /* Node.js can deliver this after everyone else is done with the mailbox. */
    mailbox_ref(b->mailbox);
    ln_mutex_lock(&b->mu);
    bool sent = b->open &&
                napi_call_threadsafe_function(b->tsfn, b->mailbox, napi_tsfn_nonblocking) == napi_ok;
    if (!sent) {
        /* A refusal also takes the function away from this bridge. */
        b->open = false;
    }
    ln_mutex_unlock(&b->mu);
    if (!sent) {
        mailbox_unref(b->mailbox);
    }
    return sent;
}

/* From a synchronous call that waits for a lock. False gives up. */
static bool serve_callbacks(void *context) {
    Mailbox *m = (Mailbox *)context;
    if (t_callbacks > 0) {
        uint64_t now = ln_clock_ms();
        if (t_waits_since == 0) {
            t_waits_since = now;
        } else if (now - t_waits_since > CALLBACK_PATIENCE_MS) {
            t_gave_up = true;
            return false;
        }
    }
    ln_mutex_lock(&m->mu);
    if (m->first == NULL || t_collecting) {
        ln_cond_wait_for(&m->asked, &m->mu, 1);
    }
    bool ask = m->first != NULL && !t_collecting;
    ln_mutex_unlock(&m->mu);
    napi_handle_scope scope = NULL;
    if (ask && napi_open_handle_scope(m->env, &scope) == napi_ok) {
        answer_callback(m->env, m);
        napi_close_handle_scope(m->env, scope);
    }
    return true;
}

/* LeyNet asks during a call from JavaScript. Nobody else could answer that. */
static bool answer_myself(Mailbox *m, CallbackAsk *ask) {
    ln_mutex_lock(&m->mu);
    bool open = !m->closed;
    ln_mutex_unlock(&m->mu);
    napi_handle_scope scope = NULL;
    if (!open || t_collecting || napi_open_handle_scope(m->env, &scope) != napi_ok) {
        return false;
    }
    run_callback(m->env, ask);
    napi_close_handle_scope(m->env, scope);
    return true;
}

/* True if the JS thread will answer `ask`, or has done so. */
bool ask_javascript(CallbackBridge *b, CallbackAsk *ask) {
    Mailbox *m = b->mailbox;
    if (ln_same_thread(m->thread, ln_this_thread())) {
        return answer_myself(m, ask);
    }
    ask->next = NULL;
    ln_mutex_lock(&m->mu);
    if (m->last == NULL) {
        m->first = ask;
    } else {
        m->last->next = ask;
    }
    m->last = ask;
    ln_cond_signal(&m->asked);
    ln_mutex_unlock(&m->mu);
    if (wake_javascript(b)) {
        return true;
    }
    /* Withdraw, unless an answer is on its way. */
    bool withdrawn = false;
    ln_mutex_lock(&m->mu);
    CallbackAsk *before = NULL;
    for (CallbackAsk *at = m->first; at != NULL; before = at, at = at->next) {
        if (at == ask) {
            if (before == NULL) {
                m->first = at->next;
            } else {
                before->next = at->next;
            }
            if (m->last == at) {
                m->last = before;
            }
            withdrawn = true;
            break;
        }
    }
    ln_mutex_unlock(&m->mu);
    return !withdrawn;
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
    leynet_thread_serve(NULL, NULL);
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
static DWORD WINAPI pool_thread(LPVOID context) {
#else
static void *pool_thread(void *context) {
#endif
    Pool *pool = (Pool *)context;
    ln_mutex_lock(&pool->mu);
    for (;;) {
        if (pool->head == NULL) {
            pool->idle++;
            ln_cond_wait_for(&pool->work, &pool->mu, POOL_IDLE_MS);
            pool->idle--;
            if (pool->head == NULL) {
                break;
            }
        }
        Job *job = pool->head;
        pool->head = job->next;
        if (pool->head == NULL) {
            pool->tail = NULL;
        }
        pool->queued--;
        ln_mutex_unlock(&pool->mu);
        pool_run(job);
        ln_mutex_lock(&pool->mu);
    }
    pool->threads--;
    ln_mutex_unlock(&pool->mu);
    return 0;
}

static bool pool_spawn(Pool *pool) {
#ifdef _WIN32
    HANDLE h = CreateThread(
        NULL, POOL_STACK_BYTES, pool_thread, pool, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL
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
    int rc = pthread_create(&tid, &attr, pool_thread, pool);
    pthread_attr_destroy(&attr);
    return rc == 0;
#endif
}

/* False if no thread can ever run the job. It still belongs to the caller. */
static bool pool_submit(Job *job) {
    Pool *pool = job->ends_others ? &g_stop_pool : &g_pool;
    job->next = NULL;
    ln_mutex_lock(&pool->mu);
    if (pool->queued + 1 > pool->idle && pool->threads < pool->max_threads && pool_spawn(pool)) {
        pool->threads++;
    }
    bool accepted = pool->threads > 0;
    if (accepted) {
        if (pool->tail == NULL) {
            pool->head = job;
        } else {
            pool->tail->next = job;
        }
        pool->tail = job;
        pool->queued++;
        ln_cond_signal(&pool->work);
    }
    ln_mutex_unlock(&pool->mu);
    return accepted;
}

/* Run a job and then its `done`, and keep the event loop alive until then. */
bool submit_job(napi_env env, Job *job) {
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
    g_pool.max_threads = POOL_MAX_THREADS;
    ln_mutex_init(&g_stop_pool.mu);
    ln_cond_init(&g_stop_pool.work);
    g_stop_pool.max_threads = STOP_POOL_MAX_THREADS;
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

bool open_mailbox(napi_env env) {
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
    ln_cond_init(&m->asked);
    m->thread = ln_this_thread();
    m->env = env;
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
    if (napi_add_env_cleanup_hook(env, mailbox_close, m) != napi_ok ||
        napi_set_instance_data(env, m, NULL, NULL) != napi_ok) {
        return false;
    }
    leynet_thread_serve(serve_callbacks, m);
    return true;
}

/* ------------------------------------------------------------------------- */
/* Type-tagged handle box with async op accounting and double-free guard     */
/* ------------------------------------------------------------------------- */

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
void free_on_worker(napi_env env, void *ptr, HandleFreeFn free_fn) {
    if (ptr == NULL || free_fn == NULL) {
        return;
    }
    FreeJob *f = (FreeJob *)calloc(1, sizeof(FreeJob));
    if (f != NULL) {
        f->job.run = free_job_run;
        f->job.done = free_job_done;
        f->job.abort = free_job_abort;
        f->job.ends_others = free_fn == free_network_ptr;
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

void free_network_ptr(void *p) { leynet_network_free((LeyNetNetwork *)p); }
void free_channel_ptr(void *p) { leynet_messages_free((LeyNetMessages *)p); }
void free_listener_ptr(void *p) { leynet_listener_free((LeyNetListener *)p); }
void free_service_ptr(void *p) { leynet_service_free((LeyNetService *)p); }
void free_call_ptr(void *p) { leynet_call_free((LeyNetCall *)p); }
void free_events_ptr(void *p) { leynet_events_free((LeyNetEvents *)p); }
void free_group_ptr(void *p) { leynet_group_free((LeyNetGroup *)p); }
void free_topic_ptr(void *p) { leynet_topic_free((LeyNetTopic *)p); }
void free_subscriber_ptr(void *p) { leynet_subscriber_free((LeyNetSubscriber *)p); }
void free_approval_ptr(void *p) { leynet_approval_free((LeyNetApproval *)p); }
void free_recovery_watch_ptr(void *p) { leynet_recovery_watch_free((LeyNetRecoveryWatch *)p); }
void free_transfer_ptr(void *p) { leynet_transfer_free((LeyNetTransfer *)p); }
void free_transport_ptr(void *p) { leynet_transport_free((LeyNetTransport *)p); }
void free_host_ptr(void *p) { leynet_host_free((LeyNetHost *)p); }
void free_raw_channel_ptr(void *p) { leynet_channel_free((LeyNetChannel *)p); }

typedef struct {
    Job job; /* First, so that a Job pointer is a CloseJob pointer. */
    HandleBox *box; /* The job counts as one of its `active_ops`. */
} CloseJob;

static void interrupt_done(napi_env env, Job *job) {
    HandleBox *box = ((CloseJob *)job)->box;
    free(job);
    release_handle_op(env, box);
}

static void interrupt_abort(Job *job) {
    interrupt_done(NULL, job);
}

static void interrupt_run(Job *job) {
    HandleBox *box = ((CloseJob *)job)->box;
    switch (box->kind) {
        case HANDLE_NETWORK:
            (void)leynet_network_shutdown((const LeyNetNetwork *)box->ptr);
            break;
        case HANDLE_CHANNEL:
            (void)leynet_messages_cancel((const LeyNetMessages *)box->ptr);
            break;
        case HANDLE_GROUP:
            (void)leynet_group_cancel((const LeyNetGroup *)box->ptr);
            break;
        case HANDLE_CALL:
            (void)leynet_call_cancel((const LeyNetCall *)box->ptr);
            break;
        case HANDLE_RECOVERY_WATCH:
            leynet_recovery_cancel((const LeyNetRecoveryWatch *)box->ptr);
            break;
        default:
            break;
    }
    if (job->mailbox == NULL) {
        interrupt_abort(job);
    }
}

/*
 * Whether calls use this handle, besides `own` ones, that only an interruption
 * ends. An invitation can take minutes, and a channel, a group, a call or a watch
 * can wait without a limit. Calls on other kinds end by themselves, after half a
 * minute if they take no time limit. `mu` is held.
 */
static bool needs_interrupt(const HandleBox *box, int own) {
    return box->active_ops > own &&
           (box->kind == HANDLE_NETWORK || box->kind == HANDLE_CHANNEL ||
            box->kind == HANDLE_GROUP || box->kind == HANDLE_CALL ||
            box->kind == HANDLE_RECOVERY_WATCH);
}

/*
 * End the calls that wait on a closed handle, so that none is left pending. On a
 * worker thread, because a network takes a moment to say goodbye. This uses up
 * one of the `active_ops`, which the caller has to add. `env` as in
 * free_on_worker.
 */
static void interrupt_calls(napi_env env, HandleBox *box) {
    CloseJob *c = (CloseJob *)calloc(1, sizeof(CloseJob));
    if (c == NULL) {
        release_handle_op(env, box);
        return;
    }
    c->job.run = interrupt_run;
    c->job.done = interrupt_done;
    c->job.abort = interrupt_abort;
    c->job.ends_others = true;
    c->box = box;
    if (env != NULL && submit_job(env, &c->job)) {
        return;
    }
    c->job.mailbox = NULL;
    if (!pool_submit(&c->job)) {
        interrupt_done(env, &c->job);
    }
}

static void close_job_run(Job *job) {
    (void)job;
}

static void close_job_done(napi_env env, Job *job) {
    HandleBox *box = ((CloseJob *)job)->box;
    free(job);
    ln_mutex_lock(&box->mu);
    bool interrupt = needs_interrupt(box, 1);
    ln_mutex_unlock(&box->mu);
    if (interrupt) {
        interrupt_calls(env, box);
    } else {
        release_handle_op(env, box);
    }
}

static void close_job_abort(Job *job) {
    close_job_done(NULL, job);
}

/*
 * A callback can close what the call that asked for it still uses. The event
 * loop frees it, when that call has returned. At worst the garbage collector
 * does.
 */
static void close_later(napi_env env, HandleBox *box) {
    CloseJob *c = (CloseJob *)calloc(1, sizeof(CloseJob));
    ln_mutex_lock(&box->mu);
    box->closed = true;
    if (c != NULL) {
        box->active_ops++;
    }
    ln_mutex_unlock(&box->mu);
    if (c == NULL) {
        return;
    }
    c->job.run = close_job_run;
    c->job.done = close_job_done;
    c->job.abort = close_job_abort;
    c->job.ends_others = true;
    c->box = box;
    if (!submit_job(env, &c->job)) {
        free(c);
        ln_mutex_lock(&box->mu);
        box->active_ops--;
        ln_mutex_unlock(&box->mu);
    }
}

void close_handle_box(napi_env env, HandleBox *box) {
    if (box == NULL) {
        return;
    }
    if (t_callbacks > 0) {
        close_later(env, box);
        return;
    }
    void *to_free = NULL;
    HandleFreeFn free_fn = NULL;
    bool async_free = false;
    ln_mutex_lock(&box->mu);
    bool interrupt = !box->closed && needs_interrupt(box, 0);
    if (interrupt) {
        box->active_ops++;
    }
    box->closed = true;
    if (box->active_ops == 0 && box->ptr != NULL) {
        to_free = box->ptr;
        box->ptr = NULL;
        free_fn = box->free_fn;
        async_free = box->async_free;
    }
    ln_mutex_unlock(&box->mu);
    if (interrupt) {
        interrupt_calls(env, box);
    }
    if (to_free != NULL && free_fn != NULL) {
        if (async_free) {
            free_on_worker(env, to_free, free_fn);
        } else {
            free_fn(to_free);
        }
    }
}

void release_handle_op(napi_env env, HandleBox *box) {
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

/*
 * Nobody has the handle any more. Its calls go on if that was the garbage
 * collector: their promises can still be in use. At the end of the environment
 * nobody waits for them, and a network must not stay online because of one.
 */
static void finalize_handle_box(napi_env env, void *data, void *hint) {
    (void)env;
    HandleBox *box = (HandleBox *)data;
    Mailbox *m = (Mailbox *)hint;
    ln_mutex_lock(&m->mu);
    bool ending = m->closed;
    ln_mutex_unlock(&m->mu);
    mailbox_unref(m);
    void *to_free = NULL;
    HandleFreeFn free_fn = NULL;
    bool destroy_box = false;
    ln_mutex_lock(&box->mu);
    bool interrupt = ending && !box->closed && needs_interrupt(box, 0);
    if (interrupt) {
        box->active_ops++;
    }
    box->closed = true;
    box->finalized = true;
    if (box->active_ops == 0) {
        if (box->ptr != NULL) {
            to_free = box->ptr;
            box->ptr = NULL;
            free_fn = box->free_fn;
        }
        destroy_box = true;
    }
    ln_mutex_unlock(&box->mu);
    if (to_free != NULL && free_fn != NULL) {
        /* LeyNet can need a callback for this. Garbage collection must not run one. */
        t_collecting = true;
        free_on_worker(NULL, to_free, free_fn);
        t_collecting = false;
    }
    if (interrupt) {
        interrupt_calls(NULL, box);
    }
    if (destroy_box) {
        ln_mutex_destroy(&box->mu);
        free(box);
    }
}

napi_value wrap_handle_ex(
    napi_env env,
    HandleKind kind,
    void *ptr,
    HandleFreeFn free_fn,
    bool async_free
) {
    if (ptr == NULL) {
        return throw_leynet_error(env, LEYNET_INTERNAL, "Native library returned a null handle.");
    }
    Mailbox *m = mailbox_of(env);
    HandleBox *box = m == NULL ? NULL : (HandleBox *)calloc(1, sizeof(HandleBox));
    if (box == NULL) {
        if (m != NULL) {
            mailbox_unref(m);
        }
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
    napi_status st = napi_create_external(env, box, finalize_handle_box, m, &external);
    if (st != napi_ok) {
        mailbox_unref(m);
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

napi_value wrap_handle(napi_env env, HandleKind kind, void *ptr, HandleFreeFn free_fn) {
    return wrap_handle_ex(env, kind, ptr, free_fn, false);
}

bool unwrap_handle(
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

bool is_null_or_undefined(napi_env env, napi_value val) {
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, val, &t) != napi_ok) {
        return true;
    }
    return t == napi_null || t == napi_undefined;
}

bool dup_js_string(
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

bool get_js_u8(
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

bool get_js_u16(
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

bool get_js_u32(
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

bool get_js_u64(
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

bool get_js_bool(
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

bool borrow_js_bytes(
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

bool copy_js_bytes(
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

napi_value make_js_buffer_from_leynet(napi_env env, uint8_t *data, size_t len) {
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

bool get_prop(napi_env env, napi_value obj, const char *key, napi_value *out) {
    return napi_get_named_property(env, obj, key, out) == napi_ok;
}

