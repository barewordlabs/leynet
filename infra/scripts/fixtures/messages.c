// A client compiled against the installed public header with no Rust glue.
#include "leynet.h"
#include <assert.h>
#include <pthread.h>
#include <poll.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>

static LeyNetStatus create(const uint8_t *key, const char *domain, const char *directory, LeyNetNetwork **out) {
    LeyNetOptions options = {.size = sizeof options, .secret32 = key, .app_namespace = domain, .directory = directory};
    return leynet_network_create(&options, out);
}

struct client {
    LeyNetNetwork *network;
    char *code;
    char *id;
    LeyNetMessages *channel;
    LeyNetService *client;
};

static LeyNetTransport *attach(LeyNetNetwork *network) {
    LeyNetTransport *carrier = NULL;
    assert(leynet_transport_open(network, 2, &carrier) == LEYNET_OK);
    assert(leynet_transport_path(carrier, 0, 1344, 1, 0, false) == LEYNET_OK);
    assert(leynet_transport_path(carrier, 1, 1344, 100, 0, true) == LEYNET_OK);
    assert(leynet_transport_path(carrier, 2, 1344, 1, 0, false) != LEYNET_OK);
    assert(leynet_transport_ingest(carrier, 0, (const uint8_t *)"invalid", 7) == LEYNET_PACKET);
    return carrier;
}

static unsigned forward(LeyNetTransport *from, LeyNetTransport *to, const char *expected) {
    unsigned seen = 0;
    for (uint8_t link = 0; link < 2; ++link) {
        char *peer = NULL;
        uint8_t *packet = NULL;
        size_t len = 0;
        LeyNetStatus result = leynet_transport_egress(from, link, &peer, &packet, &len);
        if (result == LEYNET_EMPTY) {
            assert(!peer && !packet && !len);
            continue;
        }
        assert(result == LEYNET_OK && !strcmp(expected, peer));
        assert(leynet_transport_ingest(to, link, packet, len) == LEYNET_OK);
        seen |= 1u << link;
        leynet_bytes_free(packet, len);
        leynet_string_free(peer);
    }
    return seen;
}

static LeyNetStatus open_channel(struct client *peer, uint32_t stream, bool passive) {
    LeyNetChannelOptions options = {.size = sizeof options, .peer = peer->id, .name = "documents",
        .stream = stream, .passive = passive, .timeout_ms = 30000};
    return leynet_messages_open(peer->network, &options, &peer->channel);
}

static void *join(void *arg) {
    struct client *peer = arg;
    assert(leynet_network_pair(peer->network, peer->code, &peer->id) == LEYNET_OK);
    assert(open_channel(peer, 0, false) == LEYNET_OK);
    return NULL;
}

static void *blocked_chunk(void *arg) {
    assert(leynet_call_reply(arg, NULL, 0, false) == LEYNET_CANCELLED);
    return NULL;
}

static void *open_client(void *arg) {
    struct client *p = arg;
    assert(leynet_service_open(p->network, p->id, "chunks", false, 15000, &p->client) == LEYNET_OK);
    return NULL;
}

static void *independent(void *arg) {
    struct client *peer = arg;
    assert(open_channel(peer, 70000, false) == LEYNET_OK);
    return NULL;
}

// Share the invitation with the other process over an inherited pipe only.
static int exchange_file(int fd, const char *destination) {
    struct client owner = {0};
    uint8_t key[32];
    memset(key, 84, sizeof key);
    assert(fd > 2);
    assert(create(key, "com.example.interop", NULL, &owner.network) == LEYNET_OK);
    assert(leynet_network_invite(owner.network, 1, &owner.code) == LEYNET_OK);
    size_t size = strlen(owner.code);
    assert(write(fd, owner.code, size) == (ssize_t)size);
    assert(close(fd) == 0);
    leynet_code_free(owner.code);
    assert(leynet_network_accept(owner.network, &owner.id) == LEYNET_OK);
    LeyNetTransferReceipt received, returned;
    LeyNetTransferOptions file = {.size = sizeof file, .peer = owner.id, .name = "upload", .path = destination,
        .receive = true, .limit = 1048576};
    assert(leynet_transfer_run(NULL, owner.network, &file, &received) == LEYNET_OK);
    file.receive = false;
    assert(leynet_transfer_run(NULL, owner.network, &file, &returned) == LEYNET_INVALID_ARGUMENT); // stray limit
    file.name = "return";
    file.limit = 0;
    assert(leynet_transfer_run(NULL, owner.network, &file, &returned) == LEYNET_OK);
    assert(received.bytes == returned.bytes && received.bytes > 65536);
    assert(received.resumed_from == 0 && returned.resumed_from == 0);
    assert(!memcmp(received.sha256, returned.sha256, sizeof received.sha256));
    leynet_string_free(owner.id);
    leynet_network_free(owner.network);
    return 0;
}

static void independent_event_lag(void) {
    uint8_t key[32] = {87};
    LeyNetNetwork *net = NULL;
    LeyNetEvents *fast = NULL, *slow = NULL;
    assert(create(key, "com.example.observers", NULL, &net) == LEYNET_OK);
    assert(leynet_events_open(net, &fast) == LEYNET_OK);
    assert(leynet_events_open(net, &slow) == LEYNET_OK);
    char *event = NULL;
    assert(leynet_events_next(slow, 1, &event) == LEYNET_TIMEOUT && event == NULL);
    for (int i = 0; i < 258; ++i) {
        assert(leynet_network_lifecycle(net, i % 2 ? LEYNET_RESUME : LEYNET_SUSPEND) == LEYNET_OK);
        assert(leynet_events_next(fast, 1000, &event) == LEYNET_OK);
        assert(strstr(event, i % 2 ? "resumed" : "suspended"));
        leynet_string_free(event);
    }
    event = NULL;
    assert(leynet_events_next(slow, 1000, &event) == LEYNET_CAPACITY && event == NULL);
    assert(leynet_events_next(slow, 1000, &event) == LEYNET_OK && strstr(event, "suspended"));
    leynet_string_free(event);
    leynet_events_free(slow);
    leynet_network_free(net);
    assert(leynet_events_next(fast, 1000, &event) == LEYNET_OK && strstr(event, "shutdown"));
    leynet_string_free(event);
    leynet_events_free(fast);
}

struct profile_adapter {
    unsigned references;
    int64_t length;
};

static void retain_store(void *ctx) {
    ++((struct profile_adapter *)ctx)->references;
}
static void release_store(void *ctx) {
    struct profile_adapter *store = ctx;
    assert(store->references == 1);
    --store->references;
}
static int64_t read_store(void *ctx, uint8_t *buf, size_t size) {
    struct profile_adapter *store = ctx;
    assert(store->references == 1);
    if (!buf) return store->length;
    assert(size == 9);
    return 8; // A failed second read must never become an empty profile.
}
static bool reject_write(void *ctx, const uint8_t *data, size_t length) {
    assert(ctx && data && length);
    return false;
}

struct io_adapter {
    unsigned references;
    bool ok;
};

static void retain_io(void *ctx) { ++((struct io_adapter *)ctx)->references; }
static void release_io(void *ctx) {
    struct io_adapter *io = ctx;
    assert(io->references > 0);
    --io->references;
}
static bool valid_io(void *ctx) { return ((struct io_adapter *)ctx)->ok; }
static int64_t resolve_io(void *ctx, const char *host, uint16_t port, char *out, size_t cap) {
    (void)ctx; (void)host; (void)port; (void)out; (void)cap;
    return -1;
}
static intptr_t bind_udp_io(void *ctx, const char *addr) { (void)ctx; (void)addr; return -1; }
static intptr_t connect_tcp_io(void *ctx, const char *addr, uint32_t ms) {
    (void)ctx; (void)addr; (void)ms;
    return -1;
}
static int64_t local_ipv4_io(void *ctx, char *out, size_t cap) {
    (void)ctx;
    const char *ip = "127.0.0.1";
    size_t n = strlen(ip);
    if (n > cap) return -1;
    memcpy(out, ip, n);
    return (int64_t)n;
}

static void check_adapters(void) {
    uint8_t key[32] = {21};
    struct profile_adapter store = {0, INT64_MAX};
    LeyNetExtensions hooks = {.size = sizeof hooks, .context = &store, .retain = retain_store, .release = release_store,
        .load = read_store, .commit = reject_write};
    LeyNetOptions options = {.size = sizeof options, .secret32 = key, .app_namespace = "com.example.c",
        .extensions = &hooks};
    LeyNetNetwork *net = NULL;
    hooks.size = 0;
    assert(leynet_network_create(&options, &net) == LEYNET_INVALID_ARGUMENT);
    assert(!net && store.references == 0);
    hooks.size = sizeof hooks;
    assert(leynet_network_create(&options, &net) == LEYNET_CAPACITY);
    assert(!net && store.references == 0);
    store.length = 9;
    assert(leynet_network_create(&options, &net) == LEYNET_UNAVAILABLE);
    assert(!net && store.references == 0);
    hooks.commit = NULL;
    assert(leynet_network_create(&options, &net) == LEYNET_INVALID_ARGUMENT);
    hooks.commit = reject_write;
    hooks.load_directory = read_store; // needs commit_directory
    assert(leynet_network_create(&options, &net) == LEYNET_INVALID_ARGUMENT);
    options.extensions = NULL;
    struct io_adapter io1 = {0, true}, io2 = {0, true};
    LeyNetNetworkIo table1 = {.size = sizeof table1, .context = &io1, .retain = retain_io, .release = release_io,
        .valid = valid_io, .resolve = resolve_io, .bind_udp = bind_udp_io, .connect_tcp = connect_tcp_io,
        .local_ipv4 = local_ipv4_io};
    LeyNetNetworkIo table2 = table1;
    table2.context = &io2;
    LeyNetNetworkIo bad_io = table1;
    bad_io.bind_udp = NULL;
    options.network_io = &bad_io;
    assert(leynet_network_create(&options, &net) == LEYNET_INVALID_ARGUMENT);
    assert(!net && io1.references == 0);
    options.network_io = &table1;
    options.config_json = "{\"local_discovery\":false}";
    assert(leynet_network_create(&options, &net) == LEYNET_OK);
    assert(net && io1.references == 1);
    assert(leynet_network_migrate(net, &table2) == LEYNET_OK);
    assert(io1.references == 0 && io2.references == 1);
    leynet_network_free(net);
    net = NULL;
    assert(io2.references == 0);
    options.network_io = NULL;
    options.config_json = NULL;
    options.size -= sizeof(void *); // a header this library does not know
    assert(leynet_network_create(&options, &net) == LEYNET_INVALID_ARGUMENT);
    options.size = sizeof options;
    options.secret32 = NULL;
    assert(leynet_network_create(&options, &net) == LEYNET_INVALID_ARGUMENT);
    assert(!net && store.references == 0);
}

int main(int argc, char **argv) {
    if (argc == 3) return exchange_file(atoi(argv[1]), argv[2]);
    assert(argc == 1);
    check_adapters();
    independent_event_lag();
    uint8_t key[32] = {0};
    struct client owner = {0}, guest = {0};
    memset(key, 7, sizeof key);
    LeyNetOptions options = {.size = sizeof options, .secret32 = key, .app_namespace = "com.example.c",
        .config_json = "{\"app_namespace\":\"wrong\"}"};
    assert(leynet_network_create(&options, &owner.network) == LEYNET_CONFIGURATION);
    assert(strcmp(leynet_status_name(LEYNET_CONFIGURATION), "configuration") == 0);
    assert(strcmp(leynet_status_name((LeyNetStatus)999), "unknown") == 0);
    assert(strstr(leynet_last_error(), "app_namespace") != NULL);
    options.config_json = "{\"local_discovery\":false}";
    assert(leynet_network_create(&options, &owner.network) == LEYNET_OK);
    assert(leynet_last_error()[0] == '\0');
    LeyNetEvents *events = NULL;
    assert(leynet_events_open(owner.network, &events) == LEYNET_OK);
    memset(key, 8, sizeof key);
    assert(create(key, "com.example.c", NULL, &guest.network) == LEYNET_OK);
    LeyNetTransport *left = attach(owner.network);
    LeyNetTransport *right = attach(guest.network);
    assert(leynet_network_invite(owner.network, 1, &guest.code) == LEYNET_OK);
    char *qr_unicode = NULL;
    assert(leynet_code_format(guest.code, LEYNET_QR_UNICODE, &qr_unicode) == LEYNET_OK && qr_unicode != NULL);
    assert(strlen(qr_unicode) > 0);
    leynet_code_free(qr_unicode);
    pthread_t other;
    assert(pthread_create(&other, NULL, join, &guest) == 0);
    assert(leynet_network_accept(owner.network, &owner.id) == LEYNET_OK);
    assert(open_channel(&owner, 0, true) == LEYNET_OK);
    char *event = NULL;
    assert(leynet_events_next(events, 1000, &event) == LEYNET_OK);
    assert(strstr(event, "paired") && strstr(event, owner.id));
    leynet_string_free(event);
    leynet_events_free(events);
    assert(pthread_join(other, NULL) == 0);
    leynet_code_free(guest.code);
    char *owner_id = NULL;
    assert(leynet_network_owner(owner.network, &owner_id) == LEYNET_EMPTY && owner_id == NULL);
    assert(leynet_network_owner(guest.network, &owner_id) == LEYNET_OK && !strcmp(owner_id, guest.id));
    leynet_string_free(owner_id);
    char *jobs = NULL;
    assert(leynet_network_unresolved(owner.network, &jobs) == LEYNET_OK && !strcmp(jobs, "[]"));
    leynet_string_free(jobs);
    assert(leynet_network_rate_limit(owner.network, 1) == LEYNET_CONFIGURATION);
    assert(leynet_network_bind_device(owner.network, "editor", owner.id, true) == LEYNET_OK);
    char *devices = NULL;
    assert(leynet_network_devices(owner.network, "editor", &devices) == LEYNET_OK);
    assert(strstr(devices, owner.id));
    leynet_string_free(devices);
    assert(leynet_network_interests(owner.network, "") == LEYNET_OK);
    unsigned seen = 0;
    for (int attempt = 0; attempt < 800 && seen != 15; ++attempt) {
        seen |= forward(left, right, owner.id);
        seen |= forward(right, left, guest.id) << 2;
        poll(NULL, 0, 10);
    }
    assert(seen == 15);
    // Withdraw both carriers. The existing channel must keep working.
    leynet_transport_free(left);
    leynet_transport_free(right);
    uint8_t data[65536];
    for (size_t n = 0; n < sizeof data; ++n) data[n] = (uint8_t)(n % 239);
    uint32_t stream;
    size_t len;
    uint8_t *received;
    assert(leynet_messages_receive(owner.channel, 5, &stream, &received, &len) == LEYNET_TIMEOUT);
    assert(leynet_messages_send(guest.channel, 11, data, sizeof data, 0) == LEYNET_OK);
    assert(leynet_messages_receive(owner.channel, 5000, &stream, &received, &len) == LEYNET_OK);
    assert(stream == 11 && len == sizeof data && !memcmp(received, data, len));
    leynet_bytes_free(received, len);
    assert(leynet_messages_send(owner.channel, 1, NULL, 0, 5000) == LEYNET_OK);
    assert(leynet_messages_receive(guest.channel, 5000, &stream, &received, &len) == LEYNET_OK);
    assert(stream == 1 && len == 0 && received == NULL);
    leynet_bytes_free(received, len);
    // Queue ahead of the reader, then confirm everything at once.
    for (uint32_t n = 0; n < 8; ++n)
        assert(leynet_messages_queue(guest.channel, 1, (uint8_t *)&n, sizeof n) == LEYNET_OK);
    assert(leynet_messages_queue(guest.channel, 0, data, 1) == LEYNET_PACKET);
    for (uint32_t n = 0; n < 8; ++n) {
        assert(leynet_messages_receive(owner.channel, 5000, &stream, &received, &len) == LEYNET_OK);
        assert(len == sizeof n && !memcmp(received, &n, len));
        leynet_bytes_free(received, len);
    }
    assert(leynet_messages_flush(guest.channel, 5000) == LEYNET_OK);
    assert(leynet_messages_flush(guest.channel, 0) == LEYNET_OK);
    assert(leynet_network_set_member(owner.network, owner.id, "Editor", 1) == LEYNET_OK);
    char *snapshot;
    assert(leynet_network_snapshot(owner.network, &snapshot) == LEYNET_OK);
    assert(strstr(snapshot, "Editor"));
    leynet_string_free(snapshot);
    leynet_messages_free(owner.channel);
    leynet_messages_free(guest.channel);
    assert(pthread_create(&other, NULL, independent, &guest) == 0);
    assert(open_channel(&owner, 70000, false) == LEYNET_OK);
    assert(pthread_join(other, NULL) == 0);
    assert(leynet_messages_send(owner.channel, 1, data, 1031, 0) == LEYNET_OK);
    assert(leynet_messages_receive(guest.channel, 5000, &stream, &received, &len) == LEYNET_OK);
    assert(len == 1031 && !memcmp(received, data, len));
    leynet_bytes_free(received, len);
    leynet_messages_free(owner.channel);
    leynet_messages_free(guest.channel);
    assert(pthread_create(&other, NULL, open_client, &guest) == 0);
    LeyNetService *server;
    assert(leynet_service_open(owner.network, owner.id, "chunks", true, 15000, &server) == LEYNET_OK);
    assert(pthread_join(other, NULL) == 0);
    for (uint8_t n = 7; n <= 16; n++) {
        LeyNetCall *call, *request;
        assert(leynet_service_call(guest.client, &n, 1, 15000, &call) == LEYNET_OK);
        assert(leynet_service_accept(server, 15000, &request) == LEYNET_OK);
        for (uint8_t i = 0; i < n; i++) assert(leynet_call_reply(request, &i, 1, false) == LEYNET_OK);
        assert(leynet_call_reply(request, NULL, 0, true) == LEYNET_OK);
        for (uint8_t i = 0; i < n; i++) {
            assert(leynet_call_next(call, &received, &len) == LEYNET_OK);
            assert(len == 1 && *received == i);
            leynet_bytes_free(received, len);
        }
        assert(leynet_call_next(call, &received, &len) == LEYNET_EMPTY);
        leynet_call_free(request);
        leynet_call_free(call);
    }
    LeyNetCall *pending, *blocked;
    assert(leynet_service_call(guest.client, NULL, 0, 15000, &pending) == LEYNET_OK);
    assert(leynet_service_accept(server, 15000, &blocked) == LEYNET_OK);
    for (size_t i = 0; i < 16; ++i)
        assert(leynet_call_reply(blocked, NULL, 0, false) == LEYNET_OK);
    assert(pthread_create(&other, NULL, blocked_chunk, blocked) == 0);
    assert(leynet_call_cancel(pending) == LEYNET_OK);
    assert(leynet_call_next(pending, &received, &len) == LEYNET_CANCELLED);
    assert(pthread_join(other, NULL) == 0);
    leynet_call_free(blocked);
    leynet_call_free(pending);
    leynet_service_free(server);
    leynet_service_free(guest.client);
    leynet_string_free(owner.id);
    leynet_string_free(guest.id);
    assert(leynet_network_shutdown(guest.network) == LEYNET_OK);
    assert(leynet_network_shutdown(guest.network) == LEYNET_OK);
    assert(leynet_last_error()[0] == '\0');
    leynet_network_free(guest.network);
    assert(leynet_network_shutdown(owner.network) == LEYNET_OK);
    leynet_network_free(owner.network);
    return 0;
}
