#include "addon_internal.h"

/* ------------------------------------------------------------------------- */
/* Thread-safe JS callback bridges                                           */
/* ------------------------------------------------------------------------- */

static void cb_bridge_count_delta(int32_t delta) {
    ln_mutex_lock(&g_cb_count_mu);
    g_active_cb_bridges += delta;
    ln_mutex_unlock(&g_cb_count_mu);
}

napi_value fn_active_callback_count(napi_env env, napi_callback_info info) {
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

/* What a LeyNet thread waits for. Each kind adds its arguments and results. */
typedef struct {
    LnMutex mu;
    LnCond cv;
    bool done;
    bool ok;
} CallbackRequest;

static void bridge_delete_references(napi_env env, CallbackBridge *b) {
    if (b->object != NULL) {
        napi_delete_reference(env, b->object);
        b->object = NULL;
    }
    for (int i = 0; i < BRIDGE_FUNCTIONS; i++) {
        if (b->functions[i] != NULL) {
            napi_delete_reference(env, b->functions[i]);
            b->functions[i] = NULL;
        }
    }
}

static void bridge_free(CallbackBridge *b) {
    if (b->wipe != NULL) {
        b->wipe(b);
    }
    ln_mutex_destroy(&b->mu);
    mailbox_unref(b->mailbox);
    free(b);
}

/*
 * On the JS thread: LeyNet has let go of the bridge, or the environment ends. In
 * the second case LeyNet may go on using it, and every callback fails.
 */
static void bridge_finalize(napi_env env, void *data, void *hint) {
    (void)hint;
    CallbackBridge *b = (CallbackBridge *)data;
    if (env != NULL) {
        bridge_delete_references(env, b);
    }
    ln_mutex_lock(&b->mu);
    b->open = false;
    b->finalized = true;
    bool unused = b->holders == 0;
    ln_mutex_unlock(&b->mu);
    if (unused) {
        bridge_free(b);
        cb_bridge_count_delta(-1);
    }
}

static void bridge_retain(void *ctx) {
    CallbackBridge *b = (CallbackBridge *)ctx;
    if (b == NULL) {
        return;
    }
    ln_mutex_lock(&b->mu);
    b->holders++;
    ln_mutex_unlock(&b->mu);
}

void bridge_release(void *ctx) {
    CallbackBridge *b = (CallbackBridge *)ctx;
    if (b == NULL) {
        return;
    }
    ln_mutex_lock(&b->mu);
    bool last = --b->holders == 0;
    if (last && b->open) {
        /* Under `mu`, because the finalizer that follows waits for it. */
        b->open = false;
        napi_release_threadsafe_function(b->tsfn, napi_tsfn_release);
    }
    bool unused = last && b->finalized;
    ln_mutex_unlock(&b->mu);
    if (unused) {
        bridge_free(b);
        cb_bridge_count_delta(-1);
    }
}

/*
 * A bridge of `size` bytes that calls `functions` as methods of `object`. It
 * belongs to the caller until bridge_release. NULL after throwing.
 */
static void *bridge_create(
    napi_env env,
    size_t size,
    const char *name,
    napi_value object,
    const napi_value functions[BRIDGE_FUNCTIONS]
) {
    CallbackBridge *b = (CallbackBridge *)calloc(1, size);
    if (b == NULL) {
        throw_leynet_error(env, LEYNET_INTERNAL, "Out of memory allocating callbacks.");
        return NULL;
    }
    b->mailbox = mailbox_of(env);
    if (b->mailbox == NULL) {
        free(b);
        throw_leynet_error(env, LEYNET_STATE, "The JavaScript environment is ending.");
        return NULL;
    }
    ln_mutex_init(&b->mu);
    b->holders = 1;
    b->open = true;

    napi_value rname = NULL;
    bool ok = napi_create_string_utf8(env, name, NAPI_AUTO_LENGTH, &rname) == napi_ok &&
              napi_create_reference(env, object, 1, &b->object) == napi_ok;
    for (int i = 0; ok && i < BRIDGE_FUNCTIONS; i++) {
        ok = functions[i] == NULL ||
             napi_create_reference(env, functions[i], 1, &b->functions[i]) == napi_ok;
    }
    if (!ok ||
        napi_create_threadsafe_function(
            env, NULL, NULL, rname, 0, 1, b, bridge_finalize, NULL, deliver_callbacks, &b->tsfn
        ) != napi_ok) {
        bridge_delete_references(env, b);
        bridge_free(b);
        throw_leynet_error(env, LEYNET_INTERNAL, "Failed to create threadsafe callbacks.");
        return NULL;
    }
    napi_unref_threadsafe_function(env, b->tsfn);
    cb_bridge_count_delta(1);
    return b;
}

/* Blocks until the JS thread has answered. False if it fails, or cannot answer. */
static bool bridge_dispatch(
    CallbackBridge *b,
    napi_threadsafe_function_call_js call,
    CallbackRequest *req
) {
    ln_mutex_init(&req->mu);
    ln_cond_init(&req->cv);
    req->done = false;
    req->ok = false;
    bool ok = false;
    CallbackAsk ask = {.call = call, .bridge = b, .request = req};
    if (ask_javascript(b, &ask)) {
        ln_mutex_lock(&req->mu);
        while (!req->done) {
            ln_cond_wait(&req->cv, &req->mu);
        }
        ok = req->ok;
        ln_mutex_unlock(&req->mu);
    }
    ln_cond_destroy(&req->cv);
    ln_mutex_destroy(&req->mu);
    return ok;
}

/* On the JS thread. `req` can be gone afterwards. */
static void bridge_answer(CallbackRequest *req, bool ok) {
    ln_mutex_lock(&req->mu);
    req->ok = ok;
    req->done = true;
    ln_cond_signal(&req->cv);
    ln_mutex_unlock(&req->mu);
}

/* On the JS thread. NULL if there is no such function, or it throws. */
static napi_value bridge_call(
    napi_env env,
    CallbackBridge *b,
    int which,
    size_t argc,
    const napi_value *argv
) {
    napi_value object = NULL;
    napi_value fn = NULL;
    if (b->functions[which] == NULL ||
        napi_get_reference_value(env, b->object, &object) != napi_ok || object == NULL ||
        napi_get_reference_value(env, b->functions[which], &fn) != napi_ok || fn == NULL) {
        return NULL;
    }
    napi_value ret = NULL;
    if (napi_call_function(env, object, fn, argc, argv, &ret) == napi_ok) {
        return ret;
    }
    bool has_exc = false;
    if (napi_is_exception_pending(env, &has_exc) == napi_ok && has_exc) {
        napi_value ignored = NULL;
        napi_get_and_clear_last_exception(env, &ignored);
    }
    return NULL;
}

/* ------------------------------------------------------------------------- */
/* JsKeyStoreBridge (LeyNetKeyStore)                                         */
/* ------------------------------------------------------------------------- */

typedef enum {
    KS_PUBLIC_KEY = 0, /* Also the position in `functions`, as in the other kinds. */
    KS_AGREE
} KsCallKind;

struct JsKeyStoreBridge {
    CallbackBridge base; /* First, so that its address is that of the bridge. */
    bool hardware;
};

typedef struct {
    CallbackRequest base;
    KsCallKind kind;
    bool has_salt;
    uint8_t salt16[16];
    uint8_t public32[32];
    uint8_t peer32[32];
    uint8_t out32[32];
} KsCallReq;

static void ks_call_js(napi_env env, napi_value js_cb, void *context, void *data) {
    (void)js_cb;
    JsKeyStoreBridge *b = (JsKeyStoreBridge *)context;
    KsCallReq *req = (KsCallReq *)data;
    bool ok = false;
    if (env != NULL) {
        napi_value args[3];
        size_t argc = 1;
        bool args_ok = true;
        if (req->has_salt) {
            args_ok = (napi_create_buffer_copy(env, 16, req->salt16, NULL, &args[0]) == napi_ok);
        } else {
            args_ok = (napi_get_null(env, &args[0]) == napi_ok);
        }
        if (args_ok && req->kind == KS_AGREE) {
            args_ok =
                (napi_create_buffer_copy(env, 32, req->public32, NULL, &args[1]) == napi_ok) &&
                (napi_create_buffer_copy(env, 32, req->peer32, NULL, &args[2]) == napi_ok);
            argc = 3;
        }
        napi_value ret = args_ok ? bridge_call(env, &b->base, req->kind, argc, args) : NULL;
        const uint8_t *raw = NULL;
        size_t raw_len = 0;
        if (ret != NULL && extract_js_bytes_nothrow(env, ret, &raw, &raw_len) &&
            raw != NULL && raw_len == 32) {
            memcpy(req->out32, raw, 32);
            ok = true;
        }
    }
    bridge_answer(&req->base, ok);
}

static bool ks_dispatch(JsKeyStoreBridge *b, KsCallReq *req, uint8_t *out32) {
    if (b == NULL || out32 == NULL) {
        return false;
    }
    bool ok = bridge_dispatch(&b->base, ks_call_js, &req->base);
    if (ok) {
        memcpy(out32, req->out32, 32);
    }
    secure_zero(req->out32, sizeof(req->out32));
    return ok;
}

static bool ks_public_key_cb(void *ctx, const uint8_t *salt16, uint8_t *out32) {
    JsKeyStoreBridge *b = (JsKeyStoreBridge *)ctx;
    KsCallReq req;
    memset(&req, 0, sizeof(req));
    req.kind = KS_PUBLIC_KEY;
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
    req.kind = KS_AGREE;
    if (salt16 != NULL) {
        req.has_salt = true;
        memcpy(req.salt16, salt16, 16);
    }
    memcpy(req.public32, public32, 32);
    memcpy(req.peer32, peer32, 32);
    return ks_dispatch(b, &req, out32);
}

bool create_js_key_store_bridge(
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

    const napi_value functions[BRIDGE_FUNCTIONS] = {[KS_PUBLIC_KEY] = v_pub, [KS_AGREE] = v_agree};
    JsKeyStoreBridge *b = (JsKeyStoreBridge *)bridge_create(
        env, sizeof(JsKeyStoreBridge), "leynet:keyStore", obj, functions
    );
    if (b == NULL) {
        return false;
    }
    b->hardware = hardware;
    *out_bridge = b;
    return true;
}

void fill_key_store_table(JsKeyStoreBridge *b, LeyNetKeyStore *table) {
    memset(table, 0, sizeof(*table));
    table->size = sizeof(*table);
    table->context = b;
    table->retain = bridge_retain;
    table->release = bridge_release;
    table->public_key = ks_public_key_cb;
    table->agree = ks_agree_cb;
    table->hardware = b->hardware;
}

/* ------------------------------------------------------------------------- */
/* JsExtensionsBridge (LeyNetExtensions)                                     */
/* ------------------------------------------------------------------------- */

typedef enum {
    EXT_OP_LOAD = 0,
    EXT_OP_COMMIT,
    EXT_OP_ALLOW,
    EXT_OP_LOAD_DIR,
    EXT_OP_COMMIT_DIR
} ExtCallKind;

struct JsExtensionsBridge {
    CallbackBridge base;
    bool has_storage;
    bool has_allow;
    bool has_dir;
    uint8_t *pending_load;
    size_t pending_load_len;
    uint8_t *pending_dir;
    size_t pending_dir_len;
};

typedef struct {
    CallbackRequest base;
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

static void ext_wipe(void *bridge) {
    JsExtensionsBridge *b = (JsExtensionsBridge *)bridge;
    if (b->pending_load != NULL) {
        secure_zero(b->pending_load, b->pending_load_len);
        free(b->pending_load);
    }
    if (b->pending_dir != NULL) {
        secure_zero(b->pending_dir, b->pending_dir_len);
        free(b->pending_dir);
    }
}

static void ext_call_js(napi_env env, napi_value js_cb, void *context, void *data) {
    (void)js_cb;
    JsExtensionsBridge *b = (JsExtensionsBridge *)context;
    ExtCallReq *req = (ExtCallReq *)data;
    bool ok = false;
    if (env != NULL) {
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
        napi_value ret = args_ok ? bridge_call(env, &b->base, req->kind, argc, args) : NULL;
        if (ret == NULL) {
            /* Leave `ok` unset. */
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
    bridge_answer(&req->base, ok);
}

static bool ext_dispatch(JsExtensionsBridge *b, ExtCallReq *req) {
    return b != NULL && bridge_dispatch(&b->base, ext_call_js, &req->base);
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
        ln_mutex_lock(&b->base.mu);
        uint8_t **slot = directory ? &b->pending_dir : &b->pending_load;
        size_t *slot_len = directory ? &b->pending_dir_len : &b->pending_load_len;
        if (*slot != NULL) {
            secure_zero(*slot, *slot_len);
            free(*slot);
        }
        *slot = req.out_bytes;
        *slot_len = req.out_len;
        ln_mutex_unlock(&b->base.mu);
        return (int64_t)req.out_len;
    }

    ln_mutex_lock(&b->base.mu);
    uint8_t **slot = directory ? &b->pending_dir : &b->pending_load;
    size_t *slot_len = directory ? &b->pending_dir_len : &b->pending_load_len;
    uint8_t *cached = *slot;
    size_t cached_len = *slot_len;
    *slot = NULL;
    *slot_len = 0;
    ln_mutex_unlock(&b->base.mu);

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

bool create_js_extensions_bridge(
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

    const napi_value functions[BRIDGE_FUNCTIONS] = {
        [EXT_OP_LOAD] = v_load,
        [EXT_OP_COMMIT] = v_commit,
        [EXT_OP_ALLOW] = v_allow,
        [EXT_OP_LOAD_DIR] = v_load_dir,
        [EXT_OP_COMMIT_DIR] = v_commit_dir,
    };
    JsExtensionsBridge *b = (JsExtensionsBridge *)bridge_create(
        env, sizeof(JsExtensionsBridge), "leynet:extensions", obj, functions
    );
    if (b == NULL) {
        return false;
    }
    b->base.wipe = ext_wipe;
    b->has_storage = has_load;
    b->has_allow = has_allow;
    b->has_dir = has_load_dir;
    *out_bridge = b;
    return true;
}

void fill_extensions_table(JsExtensionsBridge *b, LeyNetExtensions *table) {
    memset(table, 0, sizeof(*table));
    table->size = sizeof(*table);
    table->context = b;
    table->retain = bridge_retain;
    table->release = bridge_release;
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
/* JsNetworkIoBridge (LeyNetNetworkIo)                                       */
/* ------------------------------------------------------------------------- */

struct JsNetworkIoBridge {
    CallbackBridge base;
    bool has_local_ipv4;
    bool has_local_ipv6;
};

typedef enum {
    NETIO_OP_VALID = 0,
    NETIO_OP_RESOLVE,
    NETIO_OP_BIND_UDP,
    NETIO_OP_CONNECT_TCP,
    NETIO_OP_LOCAL_IPV4,
    NETIO_OP_LOCAL_IPV6
} NetIoOpKind;

typedef struct {
    CallbackRequest base;
    NetIoOpKind kind;
    const char *str_arg;
    uint32_t u32_arg;
    char *out_buf;
    size_t out_cap;
    int64_t out_i64;
    intptr_t out_fd;
    bool out_bool;
} NetIoCallReq;

static bool write_js_utf8_to_buf(
    napi_env env,
    napi_value val,
    char *out_buf,
    size_t out_cap,
    size_t *out_written
) {
    *out_written = 0;
    napi_valuetype rt = napi_undefined;
    if (napi_typeof(env, val, &rt) != napi_ok || rt != napi_string) {
        return false;
    }
    size_t need = 0;
    if (napi_get_value_string_utf8(env, val, NULL, 0, &need) != napi_ok || need > out_cap) {
        return false;
    }
    if (need == 0) {
        return true;
    }
    char *tmp = (char *)malloc(need + 1);
    if (tmp == NULL) {
        return false;
    }
    size_t copied = 0;
    bool ok = (napi_get_value_string_utf8(env, val, tmp, need + 1, &copied) == napi_ok) &&
              copied <= out_cap;
    if (ok) {
        memcpy(out_buf, tmp, copied);
        *out_written = copied;
    }
    free(tmp);
    return ok;
}

static void netio_call_js(napi_env env, napi_value js_cb, void *context, void *data) {
    (void)js_cb;
    JsNetworkIoBridge *b = (JsNetworkIoBridge *)context;
    NetIoCallReq *req = (NetIoCallReq *)data;
    bool ok = false;
    if (env != NULL) {
        napi_value args[2];
        size_t argc = 0;
        bool args_ok = true;
        if (req->kind == NETIO_OP_RESOLVE || req->kind == NETIO_OP_CONNECT_TCP) {
            argc = 2;
            args_ok =
                (napi_create_string_utf8(env, req->str_arg ? req->str_arg : "", NAPI_AUTO_LENGTH, &args[0]) == napi_ok) &&
                (napi_create_uint32(env, req->u32_arg, &args[1]) == napi_ok);
        } else if (req->kind == NETIO_OP_BIND_UDP) {
            argc = 1;
            args_ok = (napi_create_string_utf8(env, req->str_arg ? req->str_arg : "", NAPI_AUTO_LENGTH, &args[0]) == napi_ok);
        }
        napi_value ret = args_ok ? bridge_call(env, &b->base, req->kind, argc, args) : NULL;
        if (ret == NULL) {
            /* Leave `ok` unset. */
        } else if (req->kind == NETIO_OP_VALID) {
            napi_valuetype rt = napi_undefined;
            bool bv = false;
            if (napi_typeof(env, ret, &rt) == napi_ok && rt == napi_boolean &&
                napi_get_value_bool(env, ret, &bv) == napi_ok) {
                req->out_bool = bv;
                ok = true;
            }
        } else if (req->kind == NETIO_OP_BIND_UDP || req->kind == NETIO_OP_CONNECT_TCP) {
            napi_valuetype rt = napi_undefined;
            int64_t fd = -1;
            if (napi_typeof(env, ret, &rt) == napi_ok && rt == napi_number &&
                napi_get_value_int64(env, ret, &fd) == napi_ok) {
                req->out_fd = (intptr_t)fd;
                ok = true;
            }
        } else if (req->kind == NETIO_OP_LOCAL_IPV4 || req->kind == NETIO_OP_LOCAL_IPV6) {
            if (is_null_or_undefined(env, ret)) {
                req->out_i64 = 0;
                ok = true;
            } else {
                size_t written = 0;
                if (write_js_utf8_to_buf(env, ret, req->out_buf, req->out_cap, &written)) {
                    req->out_i64 = (int64_t)written;
                    ok = true;
                }
            }
        } else if (req->kind == NETIO_OP_RESOLVE) {
            bool is_arr = false;
            if (napi_is_array(env, ret, &is_arr) == napi_ok && is_arr) {
                uint32_t len = 0;
                if (napi_get_array_length(env, ret, &len) == napi_ok) {
                    size_t pos = 0;
                    bool all_ok = true;
                    for (uint32_t i = 0; i < len; i++) {
                        napi_value elem = NULL;
                        if (napi_get_element(env, ret, i, &elem) != napi_ok) {
                            all_ok = false;
                            break;
                        }
                        if (i > 0) {
                            if (pos >= req->out_cap) {
                                all_ok = false;
                                break;
                            }
                            req->out_buf[pos++] = '\n';
                        }
                        size_t w = 0;
                        if (!write_js_utf8_to_buf(
                                env, elem, req->out_buf + pos, req->out_cap - pos, &w
                            )) {
                            all_ok = false;
                            break;
                        }
                        pos += w;
                    }
                    if (all_ok) {
                        req->out_i64 = (int64_t)pos;
                        ok = true;
                    }
                }
            } else {
                size_t written = 0;
                if (write_js_utf8_to_buf(env, ret, req->out_buf, req->out_cap, &written)) {
                    req->out_i64 = (int64_t)written;
                    ok = true;
                }
            }
        }
    }
    bridge_answer(&req->base, ok);
}

static bool netio_dispatch(JsNetworkIoBridge *b, NetIoCallReq *req) {
    return b != NULL && bridge_dispatch(&b->base, netio_call_js, &req->base);
}

static bool netio_valid_cb(void *ctx) {
    NetIoCallReq req;
    memset(&req, 0, sizeof(req));
    req.kind = NETIO_OP_VALID;
    return netio_dispatch((JsNetworkIoBridge *)ctx, &req) && req.out_bool;
}

static int64_t netio_resolve_cb(
    void *ctx,
    const char *host,
    uint16_t port,
    char *out_buf,
    size_t capacity
) {
    NetIoCallReq req;
    memset(&req, 0, sizeof(req));
    req.kind = NETIO_OP_RESOLVE;
    req.str_arg = host;
    req.u32_arg = port;
    req.out_buf = out_buf;
    req.out_cap = capacity;
    req.out_i64 = -1;
    if (!netio_dispatch((JsNetworkIoBridge *)ctx, &req)) {
        return -1;
    }
    return req.out_i64;
}

static intptr_t netio_bind_udp_cb(void *ctx, const char *local_addr) {
    NetIoCallReq req;
    memset(&req, 0, sizeof(req));
    req.kind = NETIO_OP_BIND_UDP;
    req.str_arg = local_addr;
    req.out_fd = -1;
    if (!netio_dispatch((JsNetworkIoBridge *)ctx, &req)) {
        return -1;
    }
    return req.out_fd;
}

static intptr_t netio_connect_tcp_cb(void *ctx, const char *remote_addr, uint32_t timeout_ms) {
    NetIoCallReq req;
    memset(&req, 0, sizeof(req));
    req.kind = NETIO_OP_CONNECT_TCP;
    req.str_arg = remote_addr;
    req.u32_arg = timeout_ms;
    req.out_fd = -1;
    if (!netio_dispatch((JsNetworkIoBridge *)ctx, &req)) {
        return -1;
    }
    return req.out_fd;
}

static int64_t netio_local_ipv4_cb(void *ctx, char *out_buf, size_t capacity) {
    NetIoCallReq req;
    memset(&req, 0, sizeof(req));
    req.kind = NETIO_OP_LOCAL_IPV4;
    req.out_buf = out_buf;
    req.out_cap = capacity;
    if (!netio_dispatch((JsNetworkIoBridge *)ctx, &req)) {
        return 0;
    }
    return req.out_i64;
}

static int64_t netio_local_ipv6_cb(void *ctx, char *out_buf, size_t capacity) {
    NetIoCallReq req;
    memset(&req, 0, sizeof(req));
    req.kind = NETIO_OP_LOCAL_IPV6;
    req.out_buf = out_buf;
    req.out_cap = capacity;
    if (!netio_dispatch((JsNetworkIoBridge *)ctx, &req)) {
        return 0;
    }
    return req.out_i64;
}

static bool require_netio_fn(
    napi_env env,
    napi_value obj,
    const char *prop,
    bool required,
    napi_value *out_fn,
    bool *present
) {
    *out_fn = NULL;
    *present = false;
    napi_value v = NULL;
    get_prop(env, obj, prop, &v);
    if (is_null_or_undefined(env, v)) {
        if (required) {
            char msg[128];
            snprintf(msg, sizeof(msg), "networkIo.%s must be a function.", prop);
            throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, msg);
            return false;
        }
        return true;
    }
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, v, &t) != napi_ok || t != napi_function) {
        char msg[128];
        snprintf(msg, sizeof(msg), "networkIo.%s must be a function.", prop);
        throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, msg);
        return false;
    }
    *out_fn = v;
    *present = true;
    return true;
}

bool create_js_network_io_bridge(
    napi_env env,
    napi_value obj,
    JsNetworkIoBridge **out_bridge
) {
    *out_bridge = NULL;
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, obj, &t) != napi_ok || t != napi_object) {
        throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "networkIo must be an object.");
        return false;
    }
    napi_value v_valid = NULL, v_resolve = NULL, v_udp = NULL, v_tcp = NULL;
    napi_value v_v4 = NULL, v_v6 = NULL;
    bool has_valid = false, has_resolve = false, has_udp = false, has_tcp = false;
    bool has_v4 = false, has_v6 = false;
    if (!require_netio_fn(env, obj, "valid", true, &v_valid, &has_valid) ||
        !require_netio_fn(env, obj, "resolve", true, &v_resolve, &has_resolve) ||
        !require_netio_fn(env, obj, "bindUdp", true, &v_udp, &has_udp) ||
        !require_netio_fn(env, obj, "connectTcp", true, &v_tcp, &has_tcp) ||
        !require_netio_fn(env, obj, "localIpv4", false, &v_v4, &has_v4) ||
        !require_netio_fn(env, obj, "localIpv6", false, &v_v6, &has_v6)) {
        return false;
    }
    const napi_value functions[BRIDGE_FUNCTIONS] = {
        [NETIO_OP_VALID] = v_valid,
        [NETIO_OP_RESOLVE] = v_resolve,
        [NETIO_OP_BIND_UDP] = v_udp,
        [NETIO_OP_CONNECT_TCP] = v_tcp,
        [NETIO_OP_LOCAL_IPV4] = v_v4,
        [NETIO_OP_LOCAL_IPV6] = v_v6,
    };
    JsNetworkIoBridge *b = (JsNetworkIoBridge *)bridge_create(
        env, sizeof(JsNetworkIoBridge), "leynet:network_io", obj, functions
    );
    if (b == NULL) {
        return false;
    }
    b->has_local_ipv4 = has_v4;
    b->has_local_ipv6 = has_v6;
    *out_bridge = b;
    return true;
}

void fill_network_io_table(JsNetworkIoBridge *b, LeyNetNetworkIo *table) {
    memset(table, 0, sizeof(*table));
    table->size = sizeof(*table);
    table->context = b;
    table->retain = bridge_retain;
    table->release = bridge_release;
    table->valid = netio_valid_cb;
    table->resolve = netio_resolve_cb;
    table->bind_udp = netio_bind_udp_cb;
    table->connect_tcp = netio_connect_tcp_cb;
    if (b->has_local_ipv4) {
        table->local_ipv4 = netio_local_ipv4_cb;
    }
    if (b->has_local_ipv6) {
        table->local_ipv6 = netio_local_ipv6_cb;
    }
}

