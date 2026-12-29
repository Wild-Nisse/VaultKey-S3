#include "vk_tries.h"
#include "vk_bind.h"
#include "vk_crypto.h"

#include "esp_log.h"
#include "nvs.h"

#include <stdio.h>
#include <string.h>

static const char *TAG = "vk_tries";

#define VK_TRIES_NVS_NS     "vk_tries"
#define VK_TRIES_NAME_LEN   14  /* Kind, 6 bytes of the salt in hex, terminator */

typedef struct __attribute__((packed)) {
    uint32_t val;
    uint8_t mac[32];
} vk_tries_rec_t;

/* Only finds the record. The MAC covers the whole salt. */
static void make_name(char kind, const uint8_t salt[VK_SALT_LEN], char out[VK_TRIES_NAME_LEN])
{
    snprintf(out, VK_TRIES_NAME_LEN, "%c%02x%02x%02x%02x%02x%02x", kind,
             salt[0], salt[1], salt[2], salt[3], salt[4], salt[5]);
}

static esp_err_t make_mac(char kind, const uint8_t salt[VK_SALT_LEN], uint32_t val, uint8_t out[32])
{
    uint8_t msg[1 + VK_SALT_LEN + sizeof(val)];
    msg[0] = (uint8_t)kind;
    memcpy(msg + 1, salt, VK_SALT_LEN);
    memcpy(msg + 1 + VK_SALT_LEN, &val, sizeof(val));
    esp_err_t err = vk_crypto_sha256(msg, sizeof(msg), out);
    return (err == ESP_OK) ? vk_bind_apply(VK_BIND_CURRENT, VK_BIND_LABEL_TRIES, out) : err;
}

esp_err_t vk_tries_load(char kind, const uint8_t salt[VK_SALT_LEN], uint32_t *out_val)
{
    char name[VK_TRIES_NAME_LEN];
    make_name(kind, salt, name);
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
    if (make_mac(kind, salt, rec.val, mac) != ESP_OK || !vk_crypto_ct_equal(mac, rec.mac, sizeof(mac))) {
        ESP_LOGE(TAG, "Counter '%s' was not written by this device", name);
        return ESP_ERR_NOT_FOUND;
    }
    *out_val = rec.val;
    return ESP_OK;
}

esp_err_t vk_tries_save(char kind, const uint8_t salt[VK_SALT_LEN], uint32_t val)
{
    char name[VK_TRIES_NAME_LEN];
    make_name(kind, salt, name);
    vk_tries_rec_t rec = {.val = val};
    esp_err_t err = vk_bind_prepare();
    if (err == ESP_OK) {
        err = make_mac(kind, salt, val, rec.mac);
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

void vk_tries_erase(char kind, const uint8_t salt[VK_SALT_LEN])
{
    char name[VK_TRIES_NAME_LEN];
    make_name(kind, salt, name);
    nvs_handle_t h;
    if (nvs_open(VK_TRIES_NVS_NS, NVS_READWRITE, &h) == ESP_OK) {
        if (nvs_erase_key(h, name) == ESP_OK) {
            nvs_commit(h);
        }
        nvs_close(h);
    }
}
