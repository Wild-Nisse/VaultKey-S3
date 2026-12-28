#pragma once

#include "nvs.h"
#include "sdkconfig.h"

/* In dual-boot builds VaultKey's security counters live in their own partition,
 * so the other firmware's use (or erase) of the default "nvs" cannot reset them. */
#ifdef CONFIG_VAULTKEY_DUALBOOT
#define VK_NVS_PARTITION "vk_nvs"
#else
#define VK_NVS_PARTITION "nvs"
#endif

static inline esp_err_t vk_nvs_open(const char *ns, nvs_open_mode_t mode, nvs_handle_t *out)
{
    return nvs_open_from_partition(VK_NVS_PARTITION, ns, mode, out);
}
