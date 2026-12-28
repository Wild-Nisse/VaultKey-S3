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
} vk_bind_kind_t;

/* What new vaults and PINs use in this build */
#if defined(CONFIG_VAULTKEY_BINDING_EFUSE)
#define VK_BIND_CURRENT VK_BIND_EFUSE
#elif defined(CONFIG_VAULTKEY_BINDING_SOFTWARE)
#define VK_BIND_CURRENT VK_BIND_SOFTWARE
#else
#define VK_BIND_CURRENT VK_BIND_NONE
#endif

/* Key purposes. They keep the vault key and the PIN key apart. */
#define VK_BIND_LABEL_VAULT "VK-bind-vault-v1"
#define VK_BIND_LABEL_PIN   "VK-bind-pin-v1"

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
