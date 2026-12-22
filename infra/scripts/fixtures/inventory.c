// Time repeated public inventory reads on fixed-size queued publications.
// Compile and link against the SDK under test. No private Rust entry points.
#define _POSIX_C_SOURCE 200809L
#include "leynet.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "failed at line %d\n", __LINE__); exit(1); } } while (0)

static LeyNetStatus create(const uint8_t *key, const char *domain, const char *directory, LeyNetNetwork **out) {
    LeyNetOptions options = {.size = sizeof options, .secret32 = key, .app_namespace = domain, .directory = directory};
    return leynet_network_create(&options, out);
}
enum { JOBS = 8, BYTES = 8192, READS = 51 };

struct joiner {
    LeyNetNetwork *guest;
    char *code;
};

static void *pair(void *arg) {
    struct joiner *joiner = arg;
    char *owner = NULL;
    CHECK(leynet_network_pair(joiner->guest, joiner->code, &owner) == LEYNET_OK);
    leynet_string_free(owner);
    return NULL;
}

static uint64_t now(void) {
    struct timespec t;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

static int compare(const void *left, const void *right) {
    uint64_t a = *(const uint64_t *)left, b = *(const uint64_t *)right;
    return (a > b) - (a < b);
}

int main(void) {
    LeyNetNetwork *owner = NULL;
    struct joiner joiner = {0};
    uint8_t key[32];
    memset(key, 32, sizeof key);
    CHECK(create(key, "com.example.inventory", NULL, &owner) == LEYNET_OK);
    memset(key, 33, sizeof key);
    CHECK(create(key, "com.example.inventory", NULL, &joiner.guest) == LEYNET_OK);
    CHECK(leynet_network_invite(owner, 1, &joiner.code) == LEYNET_OK);
    pthread_t worker;
    CHECK(pthread_create(&worker, NULL, pair, &joiner) == 0);
    char *guest = NULL;
    CHECK(leynet_network_accept(owner, &guest) == LEYNET_OK);
    CHECK(pthread_join(worker, NULL) == 0);
    leynet_code_free(joiner.code);
    uint8_t data[BYTES] = {0};
    for (int i = 0; i < JOBS; ++i) {
        char name[32];
        snprintf(name, sizeof name, "document-%d", i);
        data[0] = (uint8_t)i;
        CHECK(leynet_recovery_stage(owner, name, guest, "docs", data, sizeof data) == LEYNET_OK);
    }
    leynet_string_free(guest);
    char *first = NULL;
    CHECK(leynet_network_inventory(owner, &first) == LEYNET_OK);
    for (int i = 0; i < JOBS; ++i) {
        char name[32];
        snprintf(name, sizeof name, "\"document-%d\"", i);
        CHECK(strstr(first, name) != NULL);
    }
    uint64_t samples[READS];
    for (int i = 0; i < READS; ++i) {
        char *json = NULL;
        uint64_t start = now();
        CHECK(leynet_network_inventory(owner, &json) == LEYNET_OK);
        samples[i] = now() - start;
        CHECK(strcmp(json, first) == 0);
        leynet_string_free(json);
    }
    qsort(samples, READS, sizeof samples[0], compare);
    printf("jobs=%d bytes_per_job=%d reads=%d median_us=%.2f p95_us=%.2f\n",
           JOBS, BYTES, READS, samples[READS / 2] / 1000.0, samples[(95 * READS - 1) / 100] / 1000.0);
    leynet_string_free(first);
    leynet_network_free(joiner.guest);
    leynet_network_free(owner);
    return 0;
}
