#ifndef LEYNET_H
#define LEYNET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum LeyNetStatus {
    LEYNET_OK = 0,
    LEYNET_INVALID_ARGUMENT = 1,
    LEYNET_CONFIGURATION = 2,
    LEYNET_AUTHENTICATION = 3,
    LEYNET_UNAVAILABLE = 4,
    LEYNET_STATE = 5,
    LEYNET_DENIED = 6,
    LEYNET_CAPACITY = 7,
    LEYNET_NO_ROUTE = 8,
    LEYNET_PACKET = 9,
    LEYNET_TIMEOUT = 10,
    LEYNET_EMPTY = 11,
    LEYNET_IO = 12,
    LEYNET_INTERNAL = 13
} LeyNetStatus;

typedef struct LeyNetHost LeyNetHost;
typedef struct LeyNetChannel LeyNetChannel;

typedef bool (*LeyNetPacketCallback)(void *user_data, const uint8_t *data, size_t len);

const char *leynet_version(void);
void leynet_string_free(char *ptr);
void leynet_bytes_free(uint8_t *ptr, size_t len);
LeyNetStatus leynet_contact_validate(const char *card);

LeyNetStatus leynet_host_create(
    const uint8_t *secret_32,
    const char *config_json,
    const char *profiles_json,
    LeyNetHost **out_host
);
void leynet_host_free(LeyNetHost *host);

LeyNetStatus leynet_host_snapshot_json(LeyNetHost *host, char **out_json);
LeyNetStatus leynet_host_profiles_json(LeyNetHost *host, char **out_json);
LeyNetStatus leynet_host_start(LeyNetHost *host, const char *options_json);
LeyNetStatus leynet_host_stop(LeyNetHost *host);

LeyNetStatus leynet_host_trust_contact(
    LeyNetHost *host,
    const char *contact_json,
    char **out_profiles_json
);
LeyNetStatus leynet_host_forget_peer(
    LeyNetHost *host,
    const char *peer_id_hex,
    char **out_profiles_json
);
LeyNetStatus leynet_host_nearby(
    LeyNetHost *host,
    const char *peer_id_hex,
    const char *endpoint_or_null
);

LeyNetStatus leynet_host_inject(
    LeyNetHost *host,
    uint8_t layer,
    const uint8_t *data,
    size_t len
);
LeyNetStatus leynet_host_attach_ip_callback(
    LeyNetHost *host,
    LeyNetPacketCallback callback,
    void *user_data
);
LeyNetStatus leynet_host_read_packet(
    LeyNetHost *host,
    uint8_t *out_layer,
    uint8_t **out_data,
    size_t *out_len
);

LeyNetStatus leynet_host_grant_scope(
    LeyNetHost *host,
    const char *peer_id_hex,
    uint8_t scope_tag
);
LeyNetStatus leynet_host_revoke_scope(
    LeyNetHost *host,
    const char *peer_id_hex,
    uint8_t scope_tag
);
LeyNetStatus leynet_host_open_channel(
    LeyNetHost *host,
    const char *peer_id_hex,
    uint8_t scope_tag,
    LeyNetChannel **out_channel
);

uint64_t leynet_channel_path_revision(const LeyNetChannel *channel);
LeyNetStatus leynet_channel_send(
    LeyNetChannel *channel,
    const uint8_t *frame,
    size_t len
);
LeyNetStatus leynet_channel_recv(
    LeyNetChannel *channel,
    uint32_t timeout_ms,
    bool *out_is_reset,
    uint64_t *out_path_revision,
    uint8_t **out_data,
    size_t *out_len
);
void leynet_channel_free(LeyNetChannel *channel);

#ifdef __cplusplus
}
#endif

#endif /* LEYNET_H */
