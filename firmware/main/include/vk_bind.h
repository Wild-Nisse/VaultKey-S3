#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "sdkconfig.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Device binding: mixes a secret held by this device into a password- or PIN-derived key, so a
 * copy of the flash cannot be attacked on another computer.
 *
 * The values are stored on flash (vault header version, FIDO2 metadata), so never renumber them.
 */
typedef enum {
    VK_BIND_NONE = 1,       /* Password only: backups, and vaults made without binding */
    VK_BIND_SOFTWARE = 2,   /* Secret kept in NVS. For development: it is readable from a flash copy */
    VK_BIND_EFUSE = 3,      /* Secret in a read-protected eFuse block, used by the HMAC peripheral */
    /*
     * The same secrets with new labels. The chip cannot refuse older signed firmware, but older
     * firmware only knows the first labels, so it cannot test passwords or PINs against these.
     * The try counters are authenticated from this generation on.
     */
    VK_BIND_SOFTWARE_V2 = 4,
    VK_BIND_EFUSE_V2 = 5,
} vk_bind_kind_t;

/* What new vaults and PINs use in this build */
#if defined(CONFIG_VAULTKEY_BINDING_EFUSE)
#define VK_BIND_CURRENT VK_BIND_EFUSE_V2
#elif defined(CONFIG_VAULTKEY_BINDING_SOFTWARE)
#define VK_BIND_CURRENT VK_BIND_SOFTWARE_V2
#else
#define VK_BIND_CURRENT VK_BIND_NONE
#endif

/* Key purposes. They keep the keys apart. The second generation puts VK_BIND_V2_PREFIX in front. */
#define VK_BIND_LABEL_VAULT "VK-bind-vault-v1"
#define VK_BIND_LABEL_PIN   "VK-bind-pin-v1"
#define VK_BIND_LABEL_TRIES "VK-bind-tries-v1"
#define VK_BIND_V2_PREFIX   "g2:"

/* True if something bound this way always has authenticated try counters */
static inline bool vk_bind_has_tries(vk_bind_kind_t kind)
{
    return kind == VK_BIND_SOFTWARE_V2 || kind == VK_BIND_EFUSE_V2;
}

/* True if this build should replace the binding. Never moves from the eFuse to the software secret. */
static inline bool vk_bind_is_outdated(vk_bind_kind_t kind)
{
    return kind < VK_BIND_CURRENT && !(kind == VK_BIND_EFUSE && VK_BIND_CURRENT == VK_BIND_SOFTWARE_V2);
}

/*
 * Prepares the device secret for VK_BIND_CURRENT. Creates the software secret if there is none.
 * Never writes eFuses: without a usable key it returns ESP_ERR_NOT_FOUND.
 */
esp_err_t vk_bind_prepare(void);

/*
 * Replaces key with HMAC-SHA256(device secret, label || key). Leaves it alone for VK_BIND_NONE.
 * Returns ESP_ERR_NOT_FOUND if this device does not hold the secret. key is zeroized on error.
 */
esp_err_t vk_bind_apply(vk_bind_kind_t kind, const char *label, uint8_t key[32]);

#ifdef __cplusplus
}
#endif
