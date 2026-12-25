#include "addon_internal.h"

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

    napi_value v_secret = NULL, v_ks = NULL, v_ext = NULL, v_io = NULL, v_ns = NULL;
    napi_value v_dir = NULL, v_meeting = NULL, v_config = NULL;
    napi_value v_profile = NULL, v_wrapped = NULL, v_req = NULL;
    get_prop(env, argv[0], "secret32", &v_secret);
    get_prop(env, argv[0], "keyStore", &v_ks);
    get_prop(env, argv[0], "extensions", &v_ext);
    get_prop(env, argv[0], "networkIo", &v_io);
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
    bool has_io = !is_null_or_undefined(env, v_io);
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
    if (ok && has_io) {
        ok = create_js_network_io_bridge(env, v_io, &w->io_bridge);
    }
    if (!ok) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    return queue_async_op(env, w, NULL);
}

static napi_value fn_network_migrate(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_NETWORK, true, &box)) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_NETWORK_MIGRATE);
    if (w == NULL) {
        return NULL;
    }
    if (!create_js_network_io_bridge(env, argv[1], &w->io_bridge)) {
        free_async_inputs(w);
        free(w);
        return NULL;
    }
    ln_mutex_lock(&box->mu);
    box->async_free = true;
    ln_mutex_unlock(&box->mu);
    return queue_async_op(env, w, box);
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

static napi_value fn_raw_channel_recv(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    uint32_t timeout_ms = 30000;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_RAW_CHANNEL, true, &box) ||
        (argc >= 2 && !get_js_u32(env, argv[1], true, 30000, "timeoutMs", &timeout_ms))) {
        return NULL;
    }
    AsyncWorkData *w = alloc_work(env, OP_RAW_CHANNEL_RECV);
    if (!w) return NULL;
    w->u32_a = timeout_ms;
    return queue_async_op(env, w, box);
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
        {"hostCreate", NULL, fn_host_create, NULL, NULL, NULL, napi_default, NULL},
        {"hostFree", NULL, fn_host_free, NULL, NULL, NULL, napi_default, NULL},
        {"hostProfilesJson", NULL, fn_host_profiles_json, NULL, NULL, NULL, napi_default, NULL},
        {"hostSnapshotJson", NULL, fn_host_snapshot_json, NULL, NULL, NULL, napi_default, NULL},
        {"hostStart", NULL, fn_host_start, NULL, NULL, NULL, napi_default, NULL},
        {"hostStop", NULL, fn_host_stop, NULL, NULL, NULL, napi_default, NULL},
        {"hostTrustContact", NULL, fn_host_trust_contact, NULL, NULL, NULL, napi_default, NULL},
        {"hostForgetPeer", NULL, fn_host_forget_peer, NULL, NULL, NULL, napi_default, NULL},
        {"hostNearby", NULL, fn_host_nearby, NULL, NULL, NULL, napi_default, NULL},
        {"hostInject", NULL, fn_host_inject, NULL, NULL, NULL, napi_default, NULL},
        {"hostReadPacket", NULL, fn_host_read_packet, NULL, NULL, NULL, napi_default, NULL},
        {"hostGrantScope", NULL, fn_host_grant_scope, NULL, NULL, NULL, napi_default, NULL},
        {"hostRevokeScope", NULL, fn_host_revoke_scope, NULL, NULL, NULL, napi_default, NULL},
        {"hostOpenChannel", NULL, fn_host_open_channel, NULL, NULL, NULL, napi_default, NULL},
        {"rawChannelPathRevision", NULL, fn_raw_channel_path_revision, NULL, NULL, NULL, napi_default, NULL},
        {"rawChannelSend", NULL, fn_raw_channel_send, NULL, NULL, NULL, napi_default, NULL},
        {"rawChannelFree", NULL, fn_raw_channel_free, NULL, NULL, NULL, napi_default, NULL},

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
        {"networkMigrate", NULL, fn_network_migrate, NULL, NULL, NULL, napi_default, NULL},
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
        {"rawChannelRecv", NULL, fn_raw_channel_recv, NULL, NULL, NULL, napi_default, NULL},
    };

    napi_define_properties(env, exports, sizeof(props) / sizeof(props[0]), props);
    return exports;
}

NAPI_MODULE(leynet_node, init_module)
