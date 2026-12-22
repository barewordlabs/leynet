// Paired public API measurement. Both writers use the same sequencer.
// Assertions cover structure and correctness. Wall time is diagnostic only.
#define _POSIX_C_SOURCE 200809L
#include "leynet.h"
#include <assert.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

static LeyNetStatus create(const uint8_t *key, const char *domain, const char *directory, LeyNetNetwork **out) {
    LeyNetOptions options = {.size = sizeof options, .secret32 = key, .app_namespace = domain, .directory = directory};
    return leynet_network_create(&options, out);
}

enum { samples = 12, jobs = 12, payload = 32768 };
struct writer {
    LeyNetNetwork *network;
    LeyNetSubscriber *client;
    char *code, *owner, *id;
    char path[4096];
    double time[samples];
};

static void *pair(void *arg) {
    struct writer *w = arg;
    assert(leynet_network_pair(w->network, w->code, &w->owner) == LEYNET_OK);
    return NULL;
}

static double millis(void) {
    struct timespec t;
    assert(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return t.tv_sec * 1000.0 + t.tv_nsec / 1000000.0;
}

static int compare(const void *left, const void *right) {
    double a = *(const double *)left, b = *(const double *)right;
    return (a > b) - (a < b);
}

static void stage(struct writer *w) {
    uint8_t data[payload] = {0};
    for (int j = 0; j < jobs; ++j) {
        char key[32];
        snprintf(key, sizeof key, "job-%d", j);
        data[0] = (uint8_t)j;
        assert(leynet_recovery_stage(w->network, key, w->owner, "offline", data, sizeof data) == LEYNET_OK);
    }
}

int main(int argc, char **argv) {
    assert(argc == 2 && strlen(argv[1]) < 4000);
    struct writer writers[2] = {0};
    uint8_t key[32] = {41};
    LeyNetNetwork *owner = NULL;
    assert(create(key, "com.example.isolation", NULL, &owner) == LEYNET_OK);
    for (int i = 0; i < 2; ++i) {
        struct writer *w = &writers[i];
        snprintf(w->path, sizeof w->path, "%s-%d", argv[1], i);
        key[0]++;
        assert(create(key, "com.example.isolation", w->path, &w->network) == LEYNET_OK);
        assert(leynet_network_invite(owner, 0, &w->code) == LEYNET_OK);
        pthread_t join;
        assert(pthread_create(&join, NULL, pair, w) == 0);
        assert(leynet_network_accept(owner, &w->id) == LEYNET_OK);
        assert(pthread_join(join, NULL) == 0);
        leynet_code_free(w->code);
    }
    char peers[128];
    snprintf(peers, sizeof peers, "%s,%s", writers[0].id, writers[1].id);
    LeyNetTopic *topic = NULL;
    assert(leynet_topic_start(owner, peers, "common", 0, argv[1], &topic) == LEYNET_OK);
    for (int i = 0; i < 2; ++i)
        assert(leynet_subscriber_open(writers[i].network, writers[i].owner, "common", 0, &writers[i].client) == LEYNET_OK);
    uint64_t high = 0;
    for (int phase = 0; phase < 3; ++phase) {
        if (phase) stage(&writers[2 - phase]);
        for (int r = 0; r <= samples; ++r) {
            for (int k = 0; k < 2; ++k) {
                struct writer *w = &writers[(k + r) % 2];
                uint8_t byte = 1;
                uint64_t pos = 0;
                double start = millis();
                assert(leynet_subscriber_publish(w->client, "edits", &byte, 1, &pos) == LEYNET_OK);
                double elapsed = millis() - start;
                if (r) w->time[r - 1] = elapsed;
                assert(pos == ++high);
                for (int i = 0; i < 2; ++i)
                    assert(leynet_subscriber_acknowledge(writers[i].client, pos) == LEYNET_OK);
            }
        }
        for (int i = 0; i < 2; ++i) {
            struct writer *w = &writers[i];
            char profile[4200];
            snprintf(profile, sizeof profile, "%s/network.json", w->path);
            struct stat meta;
            assert(stat(profile, &meta) == 0 && meta.st_size < 4096);
            qsort(w->time, samples, sizeof(double), compare);
            printf("phase %d writer %d median %.2f ms profile %" PRId64 " bytes\n",
                   phase, i, (w->time[5] + w->time[6]) / 2, (int64_t)meta.st_size);
            fflush(stdout);
        }
    }
    for (int i = 0; i < 2; ++i) {
        leynet_subscriber_free(writers[i].client);
        leynet_string_free(writers[i].owner);
        leynet_string_free(writers[i].id);
        leynet_network_free(writers[i].network);
    }
    leynet_topic_free(topic);
    leynet_network_free(owner);
    return 0;
}
