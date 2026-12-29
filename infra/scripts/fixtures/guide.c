// Run the SDK's first C example against the public library, including failures.
#include "leynet.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>

enum stage { CREATE, PAIR, OPEN, SEND, EMPTY, WRONG_STREAM, REJECTED, SHUTDOWN, SUCCESS };
static enum stage scenario;
static unsigned peers, channels, shutdowns, networks, replies;
static pthread_mutex_t receiver_ready = PTHREAD_MUTEX_INITIALIZER;

static void check_status(const char *operation, LeyNetStatus status) {
    if (status != LEYNET_OK)
        fprintf(stderr, "guide scenario %d %s returned %d\n", scenario, operation, status);
    assert(status == LEYNET_OK);
}

// A locally rejected operation has no peer acknowledgment. Keep the sender
// alive through the receiver's preceding successful operation in those cases.
static void await_receiver(void) {
    assert(!pthread_mutex_lock(&receiver_ready));
    assert(!pthread_mutex_unlock(&receiver_ready));
}

static LeyNetStatus open_checked(const LeyNetNetwork *n, const LeyNetChannelOptions *options,
                                 LeyNetMessages **out) {
    LeyNetChannelOptions copy = *options;
    if (scenario == OPEN) {
        await_receiver();
        copy.size = 0;
    }
    LeyNetStatus status = leynet_messages_open(n, &copy, out);
    if (scenario == SEND && status == LEYNET_OK) await_receiver();
    return status;
}

static LeyNetStatus shutdown_checked(const LeyNetNetwork *n) {
    ++shutdowns;
    assert(leynet_network_shutdown(n) == LEYNET_OK);
    return scenario >= SEND && scenario != SUCCESS ? LEYNET_TIMEOUT : LEYNET_OK;
}

#define leynet_messages_open open_checked
#define leynet_network_shutdown shutdown_checked
#define leynet_string_free(p) (++peers, leynet_string_free(p))
#define leynet_bytes_free(p, n) (++replies, leynet_bytes_free(p, n))
#define leynet_messages_free(c) (++channels, leynet_messages_free(c))
#define leynet_network_free(n) (++networks, leynet_network_free(n))
#include "send_document.h"
#undef leynet_messages_open
#undef leynet_network_shutdown
#undef leynet_string_free
#undef leynet_bytes_free
#undef leynet_messages_free
#undef leynet_network_free

static const uint8_t document[] = {0, 4, 5, 0, 6};

static void *send_one(void *invitation) {
    uint8_t key[32] = {1, 2, (uint8_t)scenario};
    LeyNetStatus status = send_document(scenario == CREATE ? NULL : key, NULL, NULL,
        invitation, scenario == SEND ? NULL : document, sizeof document);
    switch (scenario) {
        case SUCCESS: assert(status == LEYNET_OK); break;
        case SHUTDOWN: assert(status == LEYNET_TIMEOUT); break;
        case OPEN:
        case SEND: assert(status == LEYNET_INVALID_ARGUMENT); break;
        case EMPTY:
        case WRONG_STREAM:
        case REJECTED: assert(status == LEYNET_PACKET); break;
        default: assert(status != LEYNET_OK);
    }
    assert(peers == (scenario >= OPEN) && channels == (scenario >= SEND));
    assert(networks == (scenario >= PAIR) && shutdowns == networks);
    assert(replies == (scenario > SEND));
    return NULL;
}

int main(void) {
    for (scenario = CREATE; scenario <= SUCCESS; ++scenario) {
        peers = channels = shutdowns = networks = replies = 0;
        if (scenario <= PAIR) {
            send_one("invalid");
            continue;
        }
        uint8_t key[32] = {7, 8, (uint8_t)scenario};
        LeyNetOptions opts = {.size = sizeof opts, .secret32 = key,
            .app_namespace = "com.example.workspace"};
        LeyNetNetwork *owner = NULL;
        char *code = NULL, *id = NULL;
        assert(leynet_network_create(&opts, &owner) == LEYNET_OK);
        assert(leynet_network_invite(owner, 1, &code) == LEYNET_OK);
        pthread_t thread;
        if (scenario == OPEN || scenario == SEND) assert(!pthread_mutex_lock(&receiver_ready));
        assert(!pthread_create(&thread, NULL, send_one, code));
        check_status("accept", leynet_network_accept(owner, &id));
        if (scenario != OPEN) {
            LeyNetChannelOptions opts = {.size = sizeof opts, .peer = id,
                .name = "documents", .passive = true, .timeout_ms = 15000};
            LeyNetMessages *in = NULL;
            check_status("passive open", leynet_messages_open(owner, &opts, &in));
            if (scenario == SEND) {
                assert(!pthread_mutex_unlock(&receiver_ready));
            } else {
                uint32_t stream;
                uint8_t *bytes = NULL;
                size_t len;
                check_status("receive", leynet_messages_receive(in, 15000, &stream, &bytes, &len));
                assert(stream == 1 && len == sizeof document && !memcmp(bytes, document, len));
                leynet_bytes_free(bytes, len);
                uint8_t receipt = scenario == REJECTED ? 0 : 1;
                check_status("receipt", leynet_messages_send(in, scenario == WRONG_STREAM ? 2 : 1,
                                                            &receipt, scenario == EMPTY ? 0 : 1, 15000));
            }
            assert(!pthread_join(thread, NULL));
            leynet_messages_free(in);
        } else {
            assert(!pthread_mutex_unlock(&receiver_ready));
            assert(!pthread_join(thread, NULL));
        }
        leynet_string_free(id);
        leynet_code_free(code);
        assert(leynet_network_shutdown(owner) == LEYNET_OK);
        leynet_network_free(owner);
    }
}
