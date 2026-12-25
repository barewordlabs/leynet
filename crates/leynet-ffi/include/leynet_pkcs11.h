#ifndef LEYNET_PKCS11_H
#define LEYNET_PKCS11_H
/* Include your PKCS #11 v3 header before this file. The application owns
 * module initialization, login, token selection, and durable slot mapping.
 * resolve leases an exclusive authenticated session for this operation.
 * finish returns it, or closes it if discard is true. */
#include "leynet.h"
#include <string.h>

typedef struct LeyNetSlot {
    CK_FUNCTION_LIST_PTR module;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE key;
    uint8_t public_key[32];
} LeyNetSlot;

typedef struct LeyNetPkcs11 {
    void (*retain)(void *);
    void (*release)(void *);
    bool (*resolve)(void *, const uint8_t *salt16, LeyNetSlot *);
    void (*finish)(void *, LeyNetSlot *, bool discard);
} LeyNetPkcs11;

static inline bool leynet_slot_check(LeyNetSlot *slot) {
    CK_FUNCTION_LIST_PTR f = slot->module;
    CK_SESSION_INFO session = {0};
    CK_MECHANISM_INFO mechanism = {0};
    CK_OBJECT_CLASS kind = 0;
    CK_KEY_TYPE type = 0;
    CK_BBOOL token = 0, private_key = 0, local = 0, sensitive = 0, always = 0, extractable = 1, never = 0, derive = 0;
#define LN_ATTR(name, var) { CKA_##name, &(var), sizeof(var) }
    CK_ATTRIBUTE attrs[] = {
        LN_ATTR(CLASS, kind), LN_ATTR(KEY_TYPE, type), LN_ATTR(LOCAL, local),
        LN_ATTR(SENSITIVE, sensitive), LN_ATTR(ALWAYS_SENSITIVE, always),
        LN_ATTR(EXTRACTABLE, extractable), LN_ATTR(NEVER_EXTRACTABLE, never),
        LN_ATTR(DERIVE, derive), LN_ATTR(TOKEN, token), LN_ATTR(PRIVATE, private_key)
    };
    if (slot->session == CK_INVALID_HANDLE || slot->key == CK_INVALID_HANDLE ||
        !f || !f->C_GetSessionInfo || !f->C_GetMechanismInfo || !f->C_GetAttributeValue ||
        !f->C_DeriveKey || !f->C_DestroyObject ||
        f->C_GetSessionInfo(slot->session, &session) != CKR_OK ||
        f->C_GetMechanismInfo(session.slotID, CKM_ECDH1_DERIVE, &mechanism) != CKR_OK ||
        (mechanism.flags & (CKF_HW | CKF_DERIVE)) != (CKF_HW | CKF_DERIVE) ||
        f->C_GetAttributeValue(slot->session, slot->key, attrs, sizeof(attrs)/sizeof(*attrs)) != CKR_OK)
        return false;
    for (size_t i = 0; i < sizeof(attrs)/sizeof(*attrs); ++i) {
        size_t size = i == 0 ? sizeof(kind) : i == 1 ? sizeof(type) : sizeof(CK_BBOOL);
        if (attrs[i].ulValueLen != size) return false;
    }
    return kind == CKO_PRIVATE_KEY && type == CKK_EC_MONTGOMERY &&
        token == CK_TRUE && private_key == CK_TRUE && local == CK_TRUE &&
        sensitive == CK_TRUE && always == CK_TRUE && extractable == CK_FALSE &&
        never == CK_TRUE && derive == CK_TRUE;
}

static inline bool leynet_slot_public(void *ctx, const uint8_t *salt, uint8_t *out) {
    LeyNetPkcs11 *p = (LeyNetPkcs11 *)ctx;
    LeyNetSlot slot = {0};
    if (!out || !p || !p->resolve || !p->finish || !p->resolve(ctx, salt, &slot)) return false;
    bool ok = leynet_slot_check(&slot);
    if (ok) memcpy(out, slot.public_key, 32);
    p->finish(ctx, &slot, false);
    return ok;
}

static inline bool leynet_slot_agree(void *ctx, const uint8_t *salt, const uint8_t *public_key,
                                     const uint8_t *peer, uint8_t *out) {
    LeyNetPkcs11 *p = (LeyNetPkcs11 *)ctx;
    LeyNetSlot slot = {0};
    if (!out) return false;
    memset(out, 0, 32);
    if (!p || !public_key || !peer || !p->resolve || !p->finish || !p->resolve(ctx, salt, &slot)) return false;
    CK_OBJECT_CLASS kind = CKO_SECRET_KEY;
    CK_KEY_TYPE type = CKK_GENERIC_SECRET;
    CK_BBOOL no = CK_FALSE, yes = CK_TRUE;
    CK_ULONG size = 32;
    /* Only the transient agreement result is readable. */
    CK_ATTRIBUTE attrs[] = {
        LN_ATTR(CLASS, kind), LN_ATTR(KEY_TYPE, type), LN_ATTR(VALUE_LEN, size),
        LN_ATTR(TOKEN, no), LN_ATTR(PRIVATE, yes), LN_ATTR(SENSITIVE, no), LN_ATTR(EXTRACTABLE, yes)
    };
#undef LN_ATTR
    CK_BYTE remote[32];
    memcpy(remote, peer, 32);
    CK_ECDH1_DERIVE_PARAMS params = {CKD_NULL, 0, NULL, sizeof(remote), remote};
    CK_MECHANISM mechanism = {CKM_ECDH1_DERIVE, &params, sizeof(params)};
    CK_OBJECT_HANDLE secret = CK_INVALID_HANDLE;
    bool ok = false, discard = false;
    if (!memcmp(public_key, slot.public_key, 32) && leynet_slot_check(&slot) &&
        slot.module->C_DeriveKey(slot.session, &mechanism, slot.key, attrs,
                                  sizeof(attrs)/sizeof(*attrs), &secret) == CKR_OK) {
        if (secret == CK_INVALID_HANDLE || secret == slot.key) {
            discard = true;
        } else {
            CK_ATTRIBUTE value = {CKA_VALUE, out, 32};
            ok = slot.module->C_GetAttributeValue(slot.session, secret, &value, 1) == CKR_OK &&
                 value.ulValueLen == 32;
            discard = slot.module->C_DestroyObject(slot.session, secret) != CKR_OK;
        }
    }
    p->finish(ctx, &slot, discard);
    if (discard || !ok) {
        volatile uint8_t *wipe = out;
        for (size_t i = 0; i < 32; ++i) wipe[i] = 0;
        return false;
    }
    return true;
}

static inline LeyNetKeyStore leynet_pkcs11_store(LeyNetPkcs11 *p) {
    if (!p) {
        LeyNetKeyStore empty = {0};
        return empty;
    }
    LeyNetKeyStore keys = {
        sizeof(LeyNetKeyStore), p, p->retain, p->release, leynet_slot_public, leynet_slot_agree, true
    };
    return keys;
}
#endif
