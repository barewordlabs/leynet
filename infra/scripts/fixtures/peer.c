// Exercise the public ABI as two independent UDP hosts, one per process.
#define _POSIX_C_SOURCE 200809L
#include "leynet.h"
#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double seconds(void) {
    struct timespec t;
    assert(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return t.tv_sec + t.tv_nsec / 1e9;
}
static void pause_poll(void) {
    nanosleep(&(struct timespec){0, 200000}, NULL);
}

int main(int argc, char **argv) {
    assert(argc == 3 || argc == 9);
    uint8_t secret[32];
    memset(secret, atoi(argv[1]), sizeof secret); // Disposable fixture identities
    LeyNetHost *host = NULL;
    const char *config = argc == 9 && atoi(argv[8]) ? "{\"require_negotiation\":true}" : NULL;
    assert(leynet_host_create(secret, config, argv[2], &host) == LEYNET_OK);
    char *view = NULL;
    if (argc == 3) {
        assert(leynet_host_snapshot_json(host, &view) == LEYNET_OK);
        puts(view);
        leynet_string_free(view);
        assert(leynet_host_profiles_json(host, &view) == LEYNET_OK);
        puts(view);
        leynet_string_free(view);
        leynet_host_free(host);
        return 0;
    }
    assert(leynet_host_start(host, argv[3]) == LEYNET_OK);
    double limit = seconds() + 20;
    while (true) {
        assert(seconds() < limit);
        assert(leynet_host_snapshot_json(host, &view) == LEYNET_OK);
        bool online = strstr(view, "\"online\":true") != NULL;
        // Strict pairs use the current libraries on both ends.
        if (online && config) assert(strstr(view, "\"negotiated\":[4,4,0,0,0,0]"));
        leynet_string_free(view);
        if (online) break;
        pause_poll();
    }
    const int sender = atoi(argv[6]);
    const int count = atoi(argv[7]);
    for (int n = 0; n < count; ++n) {
        uint8_t frame[1024] = {0x45,0,4,0};
        assert(inet_pton(AF_INET, argv[4], frame + 12) == 1);
        assert(inet_pton(AF_INET, argv[5], frame + 16) == 1);
        uint32_t seq = htonl(n);
        memcpy(frame + 20, &seq, 4);
        double start = seconds();
        if (sender) assert(leynet_host_inject(host, 0, frame, sizeof frame) == LEYNET_OK);
        if (sender) {
            assert(inet_pton(AF_INET, argv[5], frame + 12) == 1);
            assert(inet_pton(AF_INET, argv[4], frame + 16) == 1);
        }
        uint8_t layer, *data = NULL;
        size_t len;
        LeyNetStatus result;
        while ((result = leynet_host_read_packet(host, &layer, &data, &len)) == LEYNET_EMPTY) {
            assert(seconds() - start < 12);
            pause_poll();
        }
        assert(result == LEYNET_OK && layer == 0 && len == sizeof frame);
        assert(memcmp(frame, data, len) == 0);
        leynet_bytes_free(data, len);
        if (!sender) {
            assert(inet_pton(AF_INET, argv[5], frame + 12) == 1);
            assert(inet_pton(AF_INET, argv[4], frame + 16) == 1);
            assert(leynet_host_inject(host, 0, frame, sizeof frame) == LEYNET_OK);
        }
        else printf("%.3f\n", (seconds()-start)*1000);
    }
    if (!sender) nanosleep(&(struct timespec){0, 200000000}, NULL);
    assert(leynet_host_stop(host) == LEYNET_OK);
    leynet_host_free(host);
}
