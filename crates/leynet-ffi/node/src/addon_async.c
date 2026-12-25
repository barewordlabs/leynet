#include "addon_internal.h"

void free_async_inputs(AsyncWorkData *w) {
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
    if (w->io_bridge != NULL) {
        netio_release(w->io_bridge);
        w->io_bridge = NULL;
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
            LeyNetNetworkIo io_table;
            if (w->io_bridge != NULL) {
                fill_network_io_table(w->io_bridge, &io_table);
                opts.network_io = &io_table;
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

        case OP_NETWORK_MIGRATE: {
            LeyNetNetworkIo io_table;
            fill_network_io_table(w->io_bridge, &io_table);
            w->status = leynet_network_migrate((const LeyNetNetwork *)w->raw_ptr, &io_table);
            break;
        }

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

        case OP_RAW_CHANNEL_RECV: {
            bool is_reset = false;
            w->status = leynet_channel_recv(
                (LeyNetChannel *)w->raw_ptr,
                w->u32_a,
                &is_reset,
                &w->out_u64,
                &w->out_bytes,
                &w->out_len
            );
            w->out_u8 = is_reset ? 1 : 0;
            break;
        }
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
    bool network_has_callbacks =
        (w->ks_bridge != NULL || w->ext_bridge != NULL || w->io_bridge != NULL);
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
        case OP_NETWORK_MIGRATE:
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

        case OP_RAW_CHANNEL_RECV: {
            napi_value buf = make_js_buffer_from_leynet(env, w->out_bytes, w->out_len);
            w->out_bytes = NULL;
            w->out_len = 0;
            if (buf == NULL || napi_create_object(env, &result) != napi_ok) {
                ok = false;
                break;
            }
            napi_value v_reset = NULL, v_rev = NULL;
            napi_get_boolean(env, w->out_u8 != 0, &v_reset);
            napi_create_double(env, (double)w->out_u64, &v_rev);
            napi_set_named_property(env, result, "isReset", v_reset);
            napi_set_named_property(env, result, "pathRevision", v_rev);
            napi_set_named_property(env, result, "data", buf);
            break;
        }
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

napi_value queue_async_op2(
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

napi_value queue_async_op(napi_env env, AsyncWorkData *w, HandleBox *box) {
    return queue_async_op2(env, w, box, NULL);
}

AsyncWorkData *alloc_work(napi_env env, AsyncOpKind op) {
    AsyncWorkData *w = (AsyncWorkData *)calloc(1, sizeof(AsyncWorkData));
    if (w == NULL) {
        throw_leynet_error(env, LEYNET_INTERNAL, "Out of memory allocating async work.");
        return NULL;
    }
    w->op = op;
    return w;
}

