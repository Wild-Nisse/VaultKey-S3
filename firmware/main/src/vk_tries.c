#include "vk_tries.h"
#include "vk_bind.h"
#include "vk_crypto.h"

#include "esp_log.h"
#include "nvs.h"

#include <string.h>

static const char *TAG = "vk_tries";

#define VK_TRIES_NVS_NS     "vk_tries"
#define VK_TRIES_MAX_NAME   15  /* NVS key limit */

typedef struct __attribute__((packed)) {
    uint32_t val;
    uint8_t mac[32];
} vk_tries_rec_t;

static esp_err_t make_mac(const char *name, uint32_t val, uint8_t out[32])
{
    uint8_t msg[VK_TRIES_MAX_NAME + 1 + sizeof(val)] = {0}; /* The name is zero-padded */
    size_t len = strlen(name);
    if (len > VK_TRIES_MAX_NAME) {
        return ESP_ERR_INVALID_ARG;
    }
    memcpy(msg, name, len);
    memcpy(msg + VK_TRIES_MAX_NAME + 1, &val, sizeof(val));
    esp_err_t err = vk_crypto_sha256(msg, sizeof(msg), out);
    return (err == ESP_OK) ? vk_bind_apply(VK_BIND_CURRENT, VK_BIND_LABEL_TRIES, out) : err;
}

esp_err_t vk_tries_load(const char *name, uint32_t *out_val)
{
    nvs_handle_t h;
    if (nvs_open(VK_TRIES_NVS_NS, NVS_READONLY, &h) != ESP_OK) {
        return ESP_ERR_NOT_FOUND;
    }
    vk_tries_rec_t rec;
    size_t len = sizeof(rec);
    esp_err_t err = nvs_get_blob(h, name, &rec, &len);
    nvs_close(h);
    if (err != ESP_OK || len != sizeof(rec)) {
        return ESP_ERR_NOT_FOUND;
    }
    uint8_t mac[32];
    if (make_mac(name, rec.val, mac) != ESP_OK || !vk_crypto_ct_equal(mac, rec.mac, sizeof(mac))) {
        ESP_LOGE(TAG, "Counter '%s' was not written by this device", name);
        return ESP_ERR_NOT_FOUND;
    }
    *out_val = rec.val;
    return ESP_OK;
}

esp_err_t vk_tries_save(const char *name, uint32_t val)
{
    vk_tries_rec_t rec = {.val = val};
    esp_err_t err = vk_bind_prepare();
    if (err == ESP_OK) {
        err = make_mac(name, val, rec.mac);
    }
    nvs_handle_t h;
    if (err == ESP_OK) {
        err = nvs_open(VK_TRIES_NVS_NS, NVS_READWRITE, &h);
    }
    if (err != ESP_OK) {
        return err;
    }
    err = nvs_set_blob(h, name, &rec, sizeof(rec));
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return err;
}
