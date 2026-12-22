// Test double for the token API. Private operations use OpenSSL in memory.
// No device, credentials or provisioned identity are consulted.
#include <p11-kit/pkcs11.h>
#include "leynet_pkcs11.h"
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <time.h>

static LeyNetStatus create_software(const uint8_t *key, const char *domain, const char *directory, LeyNetNetwork **out) {
    LeyNetOptions options = {.size = sizeof options, .secret32 = key, .app_namespace = domain, .directory = directory};
    return leynet_network_create(&options, out);
}

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static EVP_PKEY *keys[2];
static atomic_uint refs;
static unsigned active, derived, destroyed;
static bool truncated, session_only, extractable, software, discard, fail_destroy;
static uint8_t value[32];

static CK_RV info(CK_SESSION_HANDLE s, CK_SESSION_INFO_PTR i) {
    assert(s == 1);
    i->slotID = 2;
    return CKR_OK;
}
static CK_RV mechanism(CK_SLOT_ID id, CK_MECHANISM_TYPE type, CK_MECHANISM_INFO_PTR m) {
    assert(id == 2 && type == CKM_ECDH1_DERIVE);
    m->flags = CKF_DERIVE | (software ? 0 : CKF_HW);
    return CKR_OK;
}
static CK_RV attrs(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h, CK_ATTRIBUTE_PTR a, CK_ULONG count) {
    assert(s == 1);
    for (; count; ++a, --count) {
        if (h == 4) {
            assert(a->type == CKA_VALUE && a->ulValueLen == sizeof value);
            memcpy(a->pValue, value, sizeof value);
            continue;
        }
        assert(h == 3 && a->type != CKA_VALUE);
        switch (a->type) {
            case CKA_CLASS: *(CK_OBJECT_CLASS *)a->pValue = CKO_PRIVATE_KEY; break;
            case CKA_KEY_TYPE: *(CK_KEY_TYPE *)a->pValue = CKK_EC_MONTGOMERY; break;
            case CKA_SENSITIVE:
                *(CK_BBOOL *)a->pValue = CK_TRUE;
                if (truncated) a->ulValueLen = 0;
                break;
            case CKA_TOKEN: *(CK_BBOOL *)a->pValue = !session_only; break;
            case CKA_EXTRACTABLE: *(CK_BBOOL *)a->pValue = extractable; break;
            default: *(CK_BBOOL *)a->pValue = CK_TRUE;
        }
    }
    return CKR_OK;
}
static CK_RV derive(CK_SESSION_HANDLE s, CK_MECHANISM_PTR m, CK_OBJECT_HANDLE key,
                    CK_ATTRIBUTE_PTR a, CK_ULONG n, CK_OBJECT_HANDLE_PTR out) {
    assert(s == 1 && key == 3 && n == 7 && m->mechanism == CKM_ECDH1_DERIVE);
    assert(a[3].type == CKA_TOKEN && !*(CK_BBOOL *)a[3].pValue);
    CK_ECDH1_DERIVE_PARAMS *p = m->pParameter;
    assert(p->kdf == CKD_NULL && p->ulPublicDataLen == 32);
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, p->pPublicData, 32);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(keys[active], NULL);
    size_t size = 32;
    assert(ctx && peer && EVP_PKEY_derive_init(ctx) == 1 && EVP_PKEY_derive_set_peer(ctx, peer) == 1);
    assert(EVP_PKEY_derive(ctx, value, &size) == 1 && size == 32);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer);
    *out = 4;
    ++derived;
    return CKR_OK;
}
static CK_RV destroy(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h) {
    assert(s == 1 && h == 4);
    OPENSSL_cleanse(value, sizeof value);
    ++destroyed;
    return fail_destroy ? CKR_DEVICE_ERROR : CKR_OK;
}

static void retain(void *p) { assert(p); ++refs; }
static void release(void *p) { assert(p); --refs; }
static bool resolve(void *p, const uint8_t *salt, LeyNetSlot *slot) {
    static CK_FUNCTION_LIST f = {
        .C_GetSessionInfo = info, .C_GetMechanismInfo = mechanism,
        .C_GetAttributeValue = attrs, .C_DeriveKey = derive, .C_DestroyObject = destroy
    };
    assert(p && refs);
    pthread_mutex_lock(&lock);
    active = salt != NULL;
    slot->module = &f;
    slot->session = 1;
    slot->key = 3;
    size_t n = 32;
    assert(EVP_PKEY_get_raw_public_key(keys[active], slot->public_key, &n) == 1 && n == 32);
    return true;
}
static void finish(void *p, LeyNetSlot *slot, bool drop) {
    assert(p && slot->session == 1);
    discard |= drop;
    pthread_mutex_unlock(&lock);
}

static LeyNetStatus open_channel(LeyNetNetwork *network, const char *peer, LeyNetMessages **out) {
    LeyNetChannelOptions options = {.size = sizeof options, .peer = peer, .name = "documents"};
    return leynet_messages_open(network, &options, out);
}
static LeyNetNetwork *guest;
static char *code;
static void *pair(void *arg) {
    (void)arg;
    char *id = NULL;
    LeyNetMessages *tx = NULL;
    assert(leynet_network_pair(guest, code, &id) == LEYNET_OK);
    assert(open_channel(guest, id, &tx) == LEYNET_OK);
    assert(leynet_messages_send(tx, 1, (const uint8_t *)"test", 4, 0) == LEYNET_OK);
    leynet_string_free(id);
    leynet_messages_free(tx);
    return NULL;
}
static LeyNetStatus create(void) {
    static LeyNetPkcs11 token = {retain, release, resolve, finish};
    LeyNetKeyStore table = leynet_pkcs11_store(&token);
    LeyNetOptions options = {.size = sizeof options, .keys = &table, .app_namespace = "org.example.token"};
    return leynet_network_create(&options, &guest);
}
int main(void) {
    keys[0] = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    keys[1] = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    assert(keys[0] && keys[1]);
    software = true;
    assert(create() != LEYNET_OK && refs == 0 && !derived);
    software = false;
    extractable = true;
    assert(create() != LEYNET_OK && refs == 0 && !derived);
    extractable = false;
    fail_destroy = true;
    assert(create() != LEYNET_OK && refs == 0 && discard && destroyed == 1);
    fail_destroy = false;
    LeyNetPkcs11 device = {retain, release, resolve, finish};
    LeyNetKeyStore table = leynet_pkcs11_store(&device);
    uint8_t salts[32] = {1};
    truncated = true;
    assert(leynet_key_store_check(&table, salts, 1) != LEYNET_OK && !refs);
    truncated = false;
    session_only = true;
    assert(leynet_key_store_check(&table, salts, 1) != LEYNET_OK && !refs);
    session_only = false;
    assert(leynet_key_store_check(&table, salts, 1) == LEYNET_OK && !refs);
    // This fixture deliberately aliases every non-root salt to one key.
    assert(leynet_key_store_check(&table, salts, 2) == LEYNET_CONFIGURATION && !refs);
    assert(leynet_key_store_check(&table, salts, 8) == LEYNET_CAPACITY && !refs);
    assert(create() == LEYNET_OK && refs == 1);
    LeyNetNetwork *owner = NULL;
    uint8_t local[32] = {33};
    assert(create_software(local, "org.example.token", NULL, &owner) == LEYNET_OK);
    assert(leynet_network_invite(owner, 0, &code) == LEYNET_OK);
    pthread_t t;
    assert(pthread_create(&t, NULL, pair, NULL) == 0);
    char *id = NULL;
    assert(leynet_network_accept(owner, &id) == LEYNET_OK);
    LeyNetMessages *rx = NULL;
    assert(open_channel(owner, id, &rx) == LEYNET_OK);
    uint32_t stream;
    uint8_t *data;
    size_t n;
    assert(leynet_messages_receive(rx, 10000, &stream, &data, &n) == LEYNET_OK);
    assert(stream == 1 && n == 4 && !memcmp(data, "test", 4));
    leynet_bytes_free(data, n);
    assert(pthread_join(t, NULL) == 0);
    leynet_code_free(code);
    leynet_string_free(id);
    leynet_messages_free(rx);
    leynet_network_free(guest);
    leynet_network_free(owner);
    for (int i = 0; i < 300 && refs; ++i) nanosleep(&(struct timespec){0, 10000000}, NULL);
    assert(refs == 0 && derived == destroyed && derived > 4);
    EVP_PKEY_free(keys[0]);
    EVP_PKEY_free(keys[1]);
    return 0;
}
