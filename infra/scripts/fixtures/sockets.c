/* What an application's own native code does for `networkIo` in Node.js: it opens
 * a socket on the network of its choice and hands over the descriptor. */
#define _GNU_SOURCE
#define NAPI_VERSION 8
#include <node_api.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static bool parse(char *text, struct sockaddr_in *out) {
    char *colon = strrchr(text, ':');
    if (colon == NULL) {
        return false;
    }
    *colon = '\0';
    memset(out, 0, sizeof(*out));
    out->sin_family = AF_INET;
    out->sin_port = htons((uint16_t)atoi(colon + 1));
    return inet_pton(AF_INET, text, &out->sin_addr) == 1;
}

static napi_value open_socket(napi_env env, napi_callback_info info, int type) {
    size_t argc = 1, len = 0;
    napi_value argv[1], result = NULL;
    char text[64] = {0};
    struct sockaddr_in at;
    int fd = -1;
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) == napi_ok && argc == 1 &&
        napi_get_value_string_utf8(env, argv[0], text, sizeof(text), &len) == napi_ok &&
        parse(text, &at)) {
        fd = socket(AF_INET, type, 0);
        const struct sockaddr *address = (const struct sockaddr *)&at;
        int failed = type == SOCK_DGRAM ? bind(fd, address, sizeof(at))
                                        : connect(fd, address, sizeof(at));
        if (fd >= 0 && failed != 0) {
            close(fd);
            fd = -1;
        }
    }
    napi_create_int32(env, fd, &result);
    return result;
}

static napi_value udp(napi_env env, napi_callback_info info) {
    return open_socket(env, info, SOCK_DGRAM);
}

static napi_value tcp(napi_env env, napi_callback_info info) {
    return open_socket(env, info, SOCK_STREAM);
}

static napi_value init(napi_env env, napi_value exports) {
    napi_value f = NULL;
    napi_create_function(env, "udp", NAPI_AUTO_LENGTH, udp, NULL, &f);
    napi_set_named_property(env, exports, "udp", f);
    napi_create_function(env, "tcp", NAPI_AUTO_LENGTH, tcp, NULL, &f);
    napi_set_named_property(env, exports, "tcp", f);
    return exports;
}
NAPI_MODULE(sockets, init)
