// Drive the public ABI through more generations than the live job limit.
#include "leynet.h"
#include <assert.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LeyNetStatus create(const uint8_t *key, const char *domain, const char *directory, LeyNetNetwork **out) {
    LeyNetOptions options = {.size = sizeof options, .secret32 = key, .app_namespace = domain, .directory = directory};
    return leynet_network_create(&options, out);
}

struct member {
    LeyNetNetwork *network;
    char *code, *owner;
};

static void *pair(void *arg) {
    struct member *member = arg;
    assert(leynet_network_pair(member->network, member->code, &member->owner) == LEYNET_OK);
    return NULL;
}

int main(int argc, char **argv) {
    assert(argc == 3);
    uint64_t count = strtoull(argv[2], NULL, 10);
    char previous[4096], successor[4096];
    assert(strlen(argv[1]) < sizeof previous - 16);
    snprintf(previous, sizeof previous, "%s-previous", argv[1]);
    snprintf(successor, sizeof successor, "%s-successor", argv[1]);
    uint8_t first[32] = {51}, second[32] = {70};
    struct member guest = {0};
    LeyNetNetwork *owner = NULL;
    assert(create(first, "com.example.generations", previous, &owner) == LEYNET_OK);
    assert(create(second, "com.example.generations", successor, &guest.network) == LEYNET_OK);
    assert(leynet_network_invite(owner, 0, &guest.code) == LEYNET_OK);
    char *peer = NULL;
    pthread_t join;
    assert(pthread_create(&join, NULL, pair, &guest) == 0);
    assert(leynet_network_accept(owner, &peer) == LEYNET_OK);
    assert(pthread_join(join, NULL) == 0);
    leynet_code_free(guest.code);
    LeyNetTopic *topic = NULL;
    assert(leynet_topic_start(owner, peer, "documents", 0, argv[1], &topic) == LEYNET_OK);
    uint64_t epoch = 0;
    assert(leynet_topic_advance(topic, "0000000000000000", 0, &epoch) == LEYNET_NO_ROUTE);
    char *lag = NULL;
    assert(leynet_topic_lag(topic, &lag) == LEYNET_OK && strstr(lag, peer));
    leynet_string_free(lag);
    for (uint64_t i = 0; i < count; ++i) {
        LeyNetSubscriber *sub = NULL;
        assert(leynet_subscriber_open(guest.network, guest.owner, "documents", epoch, &sub) == LEYNET_OK);
        char key[48];
        snprintf(key, sizeof key, "writer-%" PRIu64, i);
        uint64_t pos = 0, seq = 0;
        uint8_t body = (uint8_t)i, *data = NULL;
        size_t len = 0;
        char *author = NULL;
        assert(leynet_subscriber_publish(sub, key, &body, 1, &pos) == LEYNET_OK && pos == 1);
        assert(leynet_subscriber_next(sub, &pos, &author, &seq, &data, &len) == LEYNET_OK);
        assert(pos == 1 && seq == 1 && len == 1 && data[0] == body && !strcmp(author, peer));
        leynet_string_free(author);
        leynet_bytes_free(data, len);
        assert(leynet_subscriber_acknowledge(sub, pos) == LEYNET_OK);
        if (i == 0) {
            for (uint64_t n = 2; n <= 257; ++n)
                assert(leynet_subscriber_publish(sub, key, &body, 1, &pos) == LEYNET_OK && pos == n);
            assert(leynet_subscriber_publish(sub, key, &body, 1, &pos) == LEYNET_CAPACITY);
            char *pending = NULL;
            assert(leynet_network_unresolved(guest.network, &pending) == LEYNET_OK && !strcmp(pending, "[]"));
            leynet_string_free(pending);
            for (uint64_t n = 2; n <= 257; ++n)
                assert(leynet_subscriber_acknowledge(sub, n) == LEYNET_OK);
        }
        leynet_subscriber_free(sub);
        assert(leynet_topic_advance(topic, peer, 0, &epoch) == LEYNET_OK && epoch == i + 1);
        if (epoch % 128 == 0) {
            printf("Completed %" PRIu64 " generations\n", epoch);
            fflush(stdout);
        }
    }
    char *usage = NULL, *jobs = NULL;
    assert(leynet_network_pressure(guest.network, &usage) == LEYNET_OK);
    assert(strstr(usage, "\"writer_streams\":1") && strstr(usage, "\"jobs\":0"));
    assert(leynet_network_unresolved(guest.network, &jobs) == LEYNET_OK && !strcmp(jobs, "[]"));
    leynet_string_free(usage);
    leynet_string_free(jobs);
    assert(leynet_topic_evict(topic, peer) == LEYNET_OK);
    assert(leynet_topic_lag(topic, &lag) == LEYNET_OK && !strstr(lag, peer));
    leynet_string_free(lag);
    leynet_topic_free(topic);

    // Reproduce capacity pressure entirely through the public API.
    uint8_t retired_key[32] = {101};
    struct member retired = {0};
    char *leaving = NULL;
    assert(create(retired_key, "com.example.generations", NULL, &retired.network) == LEYNET_OK);
    assert(leynet_network_invite(owner, 1, &retired.code) == LEYNET_OK);
    assert(pthread_create(&join, NULL, pair, &retired) == 0);
    assert(leynet_network_accept(owner, &leaving) == LEYNET_OK);
    assert(pthread_join(join, NULL) == 0);
    leynet_code_free(retired.code);
    for (int i = 0; i < 128; ++i) {
        char key[32];
        snprintf(key, sizeof key, "terminal-%d", i);
        assert(leynet_recovery_stage(owner, key, leaving, "draft", first, 1) == LEYNET_OK);
    }
    assert(leynet_network_revoke(owner, leaving) == LEYNET_OK);
    leynet_string_free(leaving);
    leynet_string_free(retired.owner);
    leynet_network_free(retired.network);
    assert(leynet_network_inventory(owner, &jobs) == LEYNET_OK && strstr(jobs, "\"reclaimable\":128"));
    leynet_string_free(jobs);
    assert(leynet_network_resources(owner, &usage) == LEYNET_OK && strstr(usage, "\"saturated\":true"));
    leynet_string_free(usage);
    assert(leynet_recovery_stage(owner, "more", peer, "draft", first, 1) == LEYNET_OK);
    assert(leynet_network_inventory(owner, &jobs) == LEYNET_OK && strstr(jobs, "\"state\":\"archived\""));
    leynet_string_free(jobs);
    assert(leynet_recovery_abandon(owner, "more") == LEYNET_OK);

    // Transfer administration without moving either private identity.
    struct member third = {0};
    uint8_t third_key[32] = {99};
    char *reader = NULL, *card = NULL, *resolved = NULL;
    assert(create(third_key, "com.example.generations", NULL, &third.network) == LEYNET_OK);
    assert(leynet_network_invite(owner, 1, &third.code) == LEYNET_OK);
    assert(pthread_create(&join, NULL, pair, &third) == 0);
    assert(leynet_network_accept(owner, &reader) == LEYNET_OK);
    assert(pthread_join(join, NULL) == 0);
    leynet_code_free(third.code);
    assert(leynet_network_bind_device(owner, "reader", reader, false) == LEYNET_OK);
    assert(leynet_network_contact_card(guest.network, &card) == LEYNET_OK);
    assert(leynet_network_retire_owner(owner, reader) == LEYNET_DENIED);
    assert(leynet_network_retire_owner(owner, peer) == LEYNET_OK);
    assert(leynet_network_assume_ownership(guest.network, previous) == LEYNET_OK);
    assert(leynet_recovery_stage(third.network, "late", third.owner, "queued", third_key, 1) == LEYNET_OK);
    assert(leynet_network_follow_owner(third.network, third.owner, card) == LEYNET_OK);
    assert(leynet_recovery_retire(third.network, "late") == LEYNET_OK);
    assert(leynet_network_account_peer(guest.network, "reader", &resolved) == LEYNET_OK);
    assert(!strcmp(resolved, reader));
    leynet_string_free(card);
    leynet_string_free(resolved);
    leynet_string_free(reader);
    leynet_string_free(third.owner);
    leynet_network_free(third.network);
    leynet_string_free(peer);
    leynet_string_free(guest.owner);
    LeyNetEvents *one = NULL, *two = NULL;
    assert(leynet_events_open(guest.network, &one) == LEYNET_OK);
    assert(leynet_events_open(guest.network, &two) == LEYNET_OK);
    leynet_network_free(guest.network);
    LeyNetEvents *cursors[] = { one, two };
    for (int i = 0; i < 2; ++i) {
        char *json = NULL;
        assert(leynet_events_next(cursors[i], 1000, &json) == LEYNET_OK && strstr(json, "shutdown"));
        leynet_string_free(json);
        assert(leynet_events_next(cursors[i], 1000, &json) == LEYNET_STATE);
        leynet_events_free(cursors[i]);
    }
    leynet_network_free(owner);
    return 0;
}
