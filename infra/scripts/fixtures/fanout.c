// Measure one safe recovery pass via the public ABI. Check every payload
// and the exact per-recipient receipt before reporting any timing.
#define _POSIX_C_SOURCE 200809L
#include "leynet.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "fanout failed at line %d\n", __LINE__); exit(1); } } while (0)

static LeyNetStatus create(const uint8_t *key, const char *domain, const char *directory, LeyNetNetwork **out) {
    LeyNetOptions options = {.size = sizeof options, .secret32 = key, .app_namespace = domain, .directory = directory};
    return leynet_network_create(&options, out);
}
#ifdef CONSTRAINED
enum { PEERS = 9, SIZE = 8192, ROUNDS = 2, PROFILE = LEYNET_CONSTRAINED };
#else
enum { PEERS = 3, SIZE = 8192, ROUNDS = 5, PROFILE = LEYNET_DESKTOP };
#endif
static atomic_uint commits, refs;
static uint8_t payload[SIZE];
static uint8_t *profile;
static size_t length;
// The host serializes profile operations for this single network.
static void retain(void *ctx) { (void)ctx; ++refs; }
static void release(void *ctx) { (void)ctx; --refs; }
static int64_t load(void *ctx, uint8_t *out, size_t cap) {
    (void)ctx;
    CHECK(refs == 1);
    if (out) {
        CHECK(cap == length);
        memcpy(out, profile, length);
    }
    return (int64_t)length;
}
static bool commit(void *ctx, const uint8_t *bytes, size_t n) {
    (void)ctx;
    CHECK(refs == 1 && n > 0);
    uint8_t *copy = malloc(n);
    CHECK(copy);
    memcpy(copy, bytes, n);
    free(profile);
    profile = copy;
    length = n;
    ++commits;
    return true;
}

struct endpoint {
    LeyNetNetwork *net;
    char *code, *remote, *local;
    const char *name;
    pthread_t thread;
};

static void *pair(void *arg) {
    struct endpoint *e = arg;
    CHECK(leynet_network_pair(e->net, e->code, &e->remote) == LEYNET_OK);
    return NULL;
}
static void *receive(void *arg) {
    struct endpoint *e = arg;
    LeyNetMessages *rx = NULL;
    LeyNetChannelOptions options = {.size = sizeof options, .peer = e->remote, .name = e->name,
        .passive = true, .timeout_ms = 15000};
    CHECK(leynet_messages_open(e->net, &options, &rx) == LEYNET_OK);
    uint8_t *data = NULL;
    size_t n = 0;
    uint32_t stream = 0;
    CHECK(leynet_messages_receive(rx, 15000, &stream, &data, &n) == LEYNET_OK);
    CHECK(n == SIZE && memcmp(data, payload, SIZE) == 0);
    leynet_bytes_free(data, n);
    leynet_messages_free(rx);
    return NULL;
}
static double milliseconds(void) {
    struct timespec ts;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

int main(void) {
    const char *domain = "org.example.recovery";
    uint8_t key[32];
    memset(key, 61, sizeof key);
    LeyNetNetwork *owner = NULL;
    LeyNetExtensions hooks = {.size = sizeof hooks, .retain = retain, .release = release, .load = load, .commit = commit};
    LeyNetOptions options = {.size = sizeof options, .secret32 = key, .app_namespace = domain,
        .extensions = &hooks, .profile = PROFILE};
    CHECK(leynet_network_create(&options, &owner) == LEYNET_OK);
    struct endpoint peers[PEERS] = {0};
    char ids[PEERS * 17] = {0};
    for (int i = 0; i < PEERS; ++i) {
        struct endpoint *e = &peers[i];
        memset(key, 64 + i, sizeof key);
        CHECK(create(key, domain, NULL, &e->net) == LEYNET_OK);
        CHECK(leynet_network_invite(owner, 1, &e->code) == LEYNET_OK);
        CHECK(pthread_create(&e->thread, NULL, pair, e) == 0);
        CHECK(leynet_network_accept(owner, &e->local) == LEYNET_OK);
        CHECK(pthread_join(e->thread, NULL) == 0);
        leynet_code_free(e->code);
        CHECK(strlen(e->local) == 16);
        if (i) ids[17*i-1] = ',';
        memcpy(ids+17*i, e->local, 16);
    }
#ifdef CONSTRAINED
    LeyNetGroup *live = NULL;
    CHECK(leynet_group_open(owner, ids, "too-many", &live) == LEYNET_CAPACITY && !live);
#endif
    LeyNetRecoveryWatch *watch = NULL;
    CHECK(leynet_recovery_watch(owner, &watch) == LEYNET_OK);
    for (int round = 0; round < ROUNDS; ++round) {
        char name[32];
        snprintf(name, sizeof name, "batch-%d", round);
        for (int i = 0; i < SIZE; ++i) payload[i] = (uint8_t)(round+i);
        CHECK(leynet_recovery_stage(owner, name, ids, name, payload, SIZE) == LEYNET_OK);
        CHECK(leynet_recovery_wait(watch, 60000) == LEYNET_OK);
        for (int i = 0; i < PEERS; ++i) {
            peers[i].name = name;
            CHECK(pthread_create(&peers[i].thread, NULL, receive, &peers[i]) == 0);
        }
        char *report = NULL, *receipt = NULL;
        commits = 0;
        double start = milliseconds();
        CHECK(leynet_network_resume_safe(owner, 12000, &report) == LEYNET_OK);
        double elapsed = milliseconds() - start;
        unsigned writes = commits;
        CHECK(leynet_recovery_deliver(owner, name, NULL, &receipt) == LEYNET_OK);
        for (int i = 0; i < PEERS; ++i) {
            char identity[64];
            snprintf(identity, sizeof identity, "\"%s\":\"acknowledged\"", peers[i].local);
            CHECK(strstr(receipt, identity));
            CHECK(pthread_join(peers[i].thread, NULL) == 0);
        }
        leynet_string_free(report);
        leynet_string_free(receipt);
        CHECK(leynet_recovery_retire(owner, name) == LEYNET_OK);
        printf("{\"peers\":%d,\"verified_bytes\":%d,\"commits\":%u,\"ms\":%.3f}\n",
               PEERS, SIZE * PEERS, writes, elapsed);
    }
    for (int i = 0; i < PEERS; ++i) {
        leynet_string_free(peers[i].local);
        leynet_string_free(peers[i].remote);
        leynet_network_free(peers[i].net);
    }
    leynet_network_free(owner);
    CHECK(leynet_recovery_wait(watch, 60000) == LEYNET_EMPTY);
    leynet_recovery_cancel(watch);
    CHECK(leynet_recovery_wait(watch, 60000) == LEYNET_CANCELLED);
    leynet_recovery_watch_free(watch);
    free(profile);
    return 0;
}
