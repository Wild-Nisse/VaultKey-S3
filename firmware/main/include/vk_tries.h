#pragma once

#include <stdint.h>
#include "esp_err.h"
#include "vk_protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Counters that limit password and PIN guessing. Each one belongs to the random salt of the vault
 * header or PIN slot it protects, and is stored with a MAC made with the device secret. Someone who
 * can write the flash over USB can therefore neither forge one nor use one that this device made for
 * another vault or PIN. Deleting one is still possible: callers must treat a missing counter as "no
 * tries left" when the thing it protects is bound to the device. Someone who can read the flash chip
 * directly can still put back an older record.
 *
 * A new salt needs a new counter. Save it before the salt goes to flash, and erase the old one after
 * that, so that cutting the power never leaves a counter missing.
 *
 * Without device binding the MAC is only a checksum.
 */

/* kind is one letter that tells counters with the same salt apart */
/* ESP_ERR_NOT_FOUND if the counter is missing or was not written by this device for this salt */
esp_err_t vk_tries_load(char kind, const uint8_t salt[VK_SALT_LEN], uint32_t *out_val);
esp_err_t vk_tries_save(char kind, const uint8_t salt[VK_SALT_LEN], uint32_t val);
void vk_tries_erase(char kind, const uint8_t salt[VK_SALT_LEN]);

#ifdef __cplusplus
}
#endif
