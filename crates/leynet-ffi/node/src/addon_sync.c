#include "addon_internal.h"

/* ------------------------------------------------------------------------- */
/* Synchronous lightweight operations                                        */
/* ------------------------------------------------------------------------- */

napi_value fn_version(napi_env env, napi_callback_info info) {
    (void)info;
    const char *ver = leynet_version();
    napi_value result = NULL;
    napi_create_string_utf8(env, ver ? ver : "", NAPI_AUTO_LENGTH, &result);
    return result;
}

napi_value fn_status_name(napi_env env, napi_callback_info info) {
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

napi_value fn_code_format(napi_env env, napi_callback_info info) {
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

napi_value fn_network_create(napi_env env, napi_callback_info info) {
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

napi_value fn_network_owner(napi_env env, napi_callback_info info) {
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

napi_value fn_network_snapshot(napi_env env, napi_callback_info info) {
    return run_net_string_query(env, info, leynet_network_snapshot);
}

napi_value fn_network_diagnostics(napi_env env, napi_callback_info info) {
    return run_net_string_query(env, info, leynet_network_diagnostics);
}

napi_value fn_network_pressure(napi_env env, napi_callback_info info) {
    return run_net_string_query(env, info, leynet_network_pressure);
}

napi_value fn_network_contact_card(napi_env env, napi_callback_info info) {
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

napi_value fn_network_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_NETWORK);
}

napi_value fn_channel_peer(napi_env env, napi_callback_info info) {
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

napi_value fn_channel_stats(napi_env env, napi_callback_info info) {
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

napi_value fn_channel_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_CHANNEL);
}

napi_value fn_listener_open(napi_env env, napi_callback_info info) {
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

napi_value fn_listener_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_LISTENER);
}

napi_value fn_service_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_SERVICE);
}

napi_value fn_call_peer(napi_env env, napi_callback_info info) {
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

napi_value fn_call_cancel(napi_env env, napi_callback_info info) {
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

napi_value fn_call_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_CALL);
}

napi_value fn_events_open(napi_env env, napi_callback_info info) {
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

napi_value fn_events_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_EVENTS);
}

napi_value fn_contact_validate(napi_env env, napi_callback_info info) {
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

napi_value fn_network_revoked(napi_env env, napi_callback_info info) {
    return run_net_string_query(env, info, leynet_network_revoked);
}

napi_value fn_network_pending(napi_env env, napi_callback_info info) {
    return run_net_string_query(env, info, leynet_network_pending);
}

napi_value fn_network_account_peer(napi_env env, napi_callback_info info) {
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

napi_value fn_network_devices(napi_env env, napi_callback_info info) {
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

napi_value fn_network_connectivity(napi_env env, napi_callback_info info) {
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

napi_value fn_network_peer_limits(napi_env env, napi_callback_info info) {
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

napi_value fn_network_rate_limit(napi_env env, napi_callback_info info) {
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

napi_value fn_network_set_on_demand(napi_env env, napi_callback_info info) {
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

napi_value fn_network_path_preferences(napi_env env, napi_callback_info info) {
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

napi_value fn_network_conditions(napi_env env, napi_callback_info info) {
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

napi_value fn_network_discovery_generation(napi_env env, napi_callback_info info) {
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

napi_value fn_network_validate_discovery(napi_env env, napi_callback_info info) {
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

napi_value fn_network_inject(napi_env env, napi_callback_info info) {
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

napi_value fn_network_read(napi_env env, napi_callback_info info) {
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

napi_value fn_group_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_GROUP);
}

napi_value fn_topic_lag(napi_env env, napi_callback_info info) {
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

napi_value fn_topic_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_TOPIC);
}

napi_value fn_subscriber_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_SUBSCRIBER);
}

napi_value fn_approval_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_APPROVAL);
}

napi_value fn_recovery_watch_open(napi_env env, napi_callback_info info) {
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

napi_value fn_recovery_watch_cancel(napi_env env, napi_callback_info info) {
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

napi_value fn_recovery_watch_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_RECOVERY_WATCH);
}

napi_value fn_transfer_create(napi_env env, napi_callback_info info) {
    (void)info;
    LeyNetTransfer *t = leynet_transfer_create();
    return wrap_handle(env, HANDLE_TRANSFER, t, free_transfer_ptr);
}

napi_value fn_transfer_command(napi_env env, napi_callback_info info) {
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

napi_value fn_transfer_progress(napi_env env, napi_callback_info info) {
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

napi_value fn_transfer_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_TRANSFER);
}

napi_value fn_transport_open(napi_env env, napi_callback_info info) {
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

napi_value fn_transport_path(napi_env env, napi_callback_info info) {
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

napi_value fn_transport_ingest(napi_env env, napi_callback_info info) {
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

napi_value fn_transport_egress(napi_env env, napi_callback_info info) {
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

napi_value fn_transport_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_TRANSPORT);
}

/* ------------------------------------------------------------------------- */
/* Lower-level packet-owning host (`leynet_host_*`) & raw `LNC1` channels    */
/* ------------------------------------------------------------------------- */

napi_value fn_host_create(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc < 1) {
        return throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "hostCreate requires secret32.");
    }
    const uint8_t *secret = NULL;
    size_t secret_len = 0;
    if (!borrow_js_bytes(env, argv[0], false, "secret32", &secret, &secret_len)) {
        return NULL;
    }
    if (secret_len != 32) {
        return throw_leynet_error(env, LEYNET_INVALID_ARGUMENT, "secret32 must be exactly 32 bytes.");
    }
    char *config_json = NULL;
    char *profiles_json = NULL;
    if ((argc >= 2 && !dup_js_string(env, argv[1], true, "configJson", &config_json)) ||
        (argc >= 3 && !dup_js_string(env, argv[2], true, "profilesJson", &profiles_json))) {
        free(config_json);
        free(profiles_json);
        return NULL;
    }

    uint8_t secret_copy[32];
    memcpy(secret_copy, secret, 32);
    LeyNetHost *host = NULL;
    LeyNetStatus status = leynet_host_create(secret_copy, config_json, profiles_json, &host);
    secure_zero(secret_copy, sizeof(secret_copy));
    free(config_json);
    free(profiles_json);

    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    return wrap_handle(env, HANDLE_HOST, host, free_host_ptr);
}

napi_value fn_host_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_HOST);
}

napi_value fn_host_profiles_json(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_HOST, true, &box)) {
        return NULL;
    }
    char *json = NULL;
    LeyNetStatus status = leynet_host_profiles_json((LeyNetHost *)box->ptr, &json);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value out = NULL;
    napi_status nst = napi_create_string_utf8(env, json ? json : "", NAPI_AUTO_LENGTH, &out);
    leynet_string_free(json);
    return nst == napi_ok ? out : throw_leynet_error(env, LEYNET_INTERNAL, "Failed to marshal profiles.");
}

napi_value fn_host_snapshot_json(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_HOST, true, &box)) {
        return NULL;
    }
    char *json = NULL;
    LeyNetStatus status = leynet_host_snapshot_json((LeyNetHost *)box->ptr, &json);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value out = NULL;
    napi_status nst = napi_create_string_utf8(env, json ? json : "", NAPI_AUTO_LENGTH, &out);
    leynet_string_free(json);
    return nst == napi_ok ? out : throw_leynet_error(env, LEYNET_INTERNAL, "Failed to marshal snapshot.");
}

napi_value fn_host_start(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    char *options_json = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_HOST, true, &box) ||
        (argc >= 2 && !dup_js_string(env, argv[1], true, "optionsJson", &options_json))) {
        free(options_json);
        return NULL;
    }
    LeyNetStatus status = leynet_host_start((LeyNetHost *)box->ptr, options_json);
    free(options_json);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

napi_value fn_host_stop(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_HOST, true, &box)) {
        return NULL;
    }
    LeyNetStatus status = leynet_host_stop((LeyNetHost *)box->ptr);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

napi_value fn_host_trust_contact(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    char *contact_json = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_HOST, true, &box) ||
        !dup_js_string(env, argv[1], false, "contactJson", &contact_json)) {
        free(contact_json);
        return NULL;
    }
    char *profiles = NULL;
    LeyNetStatus status = leynet_host_trust_contact((LeyNetHost *)box->ptr, contact_json, &profiles);
    free(contact_json);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value out = NULL;
    napi_status nst = napi_create_string_utf8(env, profiles ? profiles : "", NAPI_AUTO_LENGTH, &out);
    leynet_string_free(profiles);
    return nst == napi_ok ? out : throw_leynet_error(env, LEYNET_INTERNAL, "Failed to marshal profiles.");
}

napi_value fn_host_forget_peer(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    char *peer_id = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_HOST, true, &box) ||
        !dup_js_string(env, argv[1], false, "peerId", &peer_id)) {
        free(peer_id);
        return NULL;
    }
    char *profiles = NULL;
    LeyNetStatus status = leynet_host_forget_peer((LeyNetHost *)box->ptr, peer_id, &profiles);
    free(peer_id);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value out = NULL;
    napi_status nst = napi_create_string_utf8(env, profiles ? profiles : "", NAPI_AUTO_LENGTH, &out);
    leynet_string_free(profiles);
    return nst == napi_ok ? out : throw_leynet_error(env, LEYNET_INTERNAL, "Failed to marshal profiles.");
}

napi_value fn_host_nearby(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    char *peer_id = NULL;
    char *endpoint = NULL;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_HOST, true, &box) ||
        !dup_js_string(env, argv[1], false, "peerId", &peer_id) ||
        (argc >= 3 && !dup_js_string(env, argv[2], true, "endpoint", &endpoint))) {
        free(peer_id);
        free(endpoint);
        return NULL;
    }
    LeyNetStatus status = leynet_host_nearby((LeyNetHost *)box->ptr, peer_id, endpoint);
    free(peer_id);
    free(endpoint);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

napi_value fn_host_inject(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    uint8_t layer = 0;
    const uint8_t *data = NULL;
    size_t len = 0;
    if (argc < 3 || !unwrap_handle(env, argv[0], HANDLE_HOST, true, &box) ||
        !get_js_u8(env, argv[1], false, 0, "layer", &layer) ||
        !borrow_js_bytes(env, argv[2], false, "data", &data, &len)) {
        return NULL;
    }
    LeyNetStatus status = leynet_host_inject((LeyNetHost *)box->ptr, layer, data, len);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

napi_value fn_host_read_packet(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_HOST, true, &box)) {
        return NULL;
    }
    uint8_t layer = 0;
    uint8_t *data = NULL;
    size_t len = 0;
    LeyNetStatus status = leynet_host_read_packet((LeyNetHost *)box->ptr, &layer, &data, &len);
    if (status == LEYNET_EMPTY) {
        napi_value null_val = NULL;
        napi_get_null(env, &null_val);
        return null_val;
    }
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value v_layer = NULL;
    napi_create_uint32(env, layer, &v_layer);
    napi_value buf = make_js_buffer_from_leynet(env, data, len);
    napi_value obj = NULL;
    if (buf == NULL || napi_create_object(env, &obj) != napi_ok) {
        return throw_leynet_error(env, LEYNET_INTERNAL, "Failed to marshal host packet.");
    }
    napi_set_named_property(env, obj, "layer", v_layer);
    napi_set_named_property(env, obj, "data", buf);
    return obj;
}

napi_value fn_host_grant_scope(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    char *peer_id = NULL;
    uint8_t scope = 0;
    if (argc < 3 || !unwrap_handle(env, argv[0], HANDLE_HOST, true, &box) ||
        !dup_js_string(env, argv[1], false, "peerId", &peer_id) ||
        !get_js_u8(env, argv[2], false, 0, "scope", &scope)) {
        free(peer_id);
        return NULL;
    }
    LeyNetStatus status = leynet_host_grant_scope((LeyNetHost *)box->ptr, peer_id, scope);
    free(peer_id);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

napi_value fn_host_revoke_scope(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    char *peer_id = NULL;
    uint8_t scope = 0;
    if (argc < 3 || !unwrap_handle(env, argv[0], HANDLE_HOST, true, &box) ||
        !dup_js_string(env, argv[1], false, "peerId", &peer_id) ||
        !get_js_u8(env, argv[2], false, 0, "scope", &scope)) {
        free(peer_id);
        return NULL;
    }
    LeyNetStatus status = leynet_host_revoke_scope((LeyNetHost *)box->ptr, peer_id, scope);
    free(peer_id);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

napi_value fn_host_open_channel(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    char *peer_id = NULL;
    uint8_t scope = 0;
    if (argc < 3 || !unwrap_handle(env, argv[0], HANDLE_HOST, true, &box) ||
        !dup_js_string(env, argv[1], false, "peerId", &peer_id) ||
        !get_js_u8(env, argv[2], false, 0, "scope", &scope)) {
        free(peer_id);
        return NULL;
    }
    LeyNetChannel *ch = NULL;
    LeyNetStatus status = leynet_host_open_channel((LeyNetHost *)box->ptr, peer_id, scope, &ch);
    free(peer_id);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    return wrap_handle(env, HANDLE_RAW_CHANNEL, ch, free_raw_channel_ptr);
}

napi_value fn_raw_channel_path_revision(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    if (argc < 1 || !unwrap_handle(env, argv[0], HANDLE_RAW_CHANNEL, true, &box)) {
        return NULL;
    }
    uint64_t rev = leynet_channel_path_revision((const LeyNetChannel *)box->ptr);
    napi_value out = NULL;
    napi_create_double(env, (double)rev, &out);
    return out;
}

napi_value fn_raw_channel_send(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    HandleBox *box = NULL;
    const uint8_t *frame = NULL;
    size_t len = 0;
    if (argc < 2 || !unwrap_handle(env, argv[0], HANDLE_RAW_CHANNEL, true, &box) ||
        !borrow_js_bytes(env, argv[1], false, "frame", &frame, &len)) {
        return NULL;
    }
    LeyNetStatus status = leynet_channel_send((LeyNetChannel *)box->ptr, frame, len);
    if (status != LEYNET_OK) {
        return throw_last_leynet_error(env, status);
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

napi_value fn_raw_channel_free(napi_env env, napi_callback_info info) {
    return free_handle_impl(env, info, HANDLE_RAW_CHANNEL);
}

