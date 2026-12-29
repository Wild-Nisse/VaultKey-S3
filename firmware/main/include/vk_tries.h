#pragma once

#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Counters that limit password and PIN guessing. Each one is stored with a MAC made with the device
 * secret, so rewriting the flash over USB cannot forge one. Deleting one is still possible: callers
 * must treat a missing counter as "no tries left" when the thing it protects is bound to the device.
 * Someone who can read the flash chip directly can still put back an older record.
 *
 * Without device binding the MAC is only a checksum.
 */

/* ESP_ERR_NOT_FOUND if the counter is missing or was not written by this device */
esp_err_t vk_tries_load(const char *name, uint32_t *out_val);
esp_err_t vk_tries_save(const char *name, uint32_t val);

#ifdef __cplusplus
}
#endif
