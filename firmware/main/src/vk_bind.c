#include "vk_bind.h"
#include "vk_crypto.h"

#include "esp_efuse.h"
#include "esp_hmac.h"
#include "esp_log.h"
#include "nvs.h"

#include <string.h>

static const char *TAG = "vk_bind";

#define VK_BIND_NVS_NS      "vk_dev"
#define VK_BIND_NVS_KEY     "bind_sw"
#define VK_BIND_SECRET_LEN  32
#define VK_BIND_MAX_LABEL   32

static esp_err_t load_software_secret(uint8_t out[VK_BIND_SECRET_LEN])
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(VK_BIND_NVS_NS, NVS_READONLY, &h);
    if (err != ESP_OK) {
        return (err == ESP_ERR_NVS_NOT_FOUND) ? ESP_ERR_NOT_FOUND : err;
    }
    size_t len = VK_BIND_SECRET_LEN;
    err = nvs_get_blob(h, VK_BIND_NVS_KEY, out, &len);
    nvs_close(h);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        return ESP_ERR_NOT_FOUND;
    }
    return (err == ESP_OK && len != VK_BIND_SECRET_LEN) ? ESP_ERR_INVALID_SIZE : err;
}

static __attribute__((unused)) esp_err_t create_software_secret(void)
{
    uint8_t secret[VK_BIND_SECRET_LEN];
    vk_crypto_random(secret, sizeof(secret));
    nvs_handle_t h;
    esp_err_t err = nvs_open(VK_BIND_NVS_NS, NVS_READWRITE, &h);
    if (err == ESP_OK) {
        err = nvs_set_blob(h, VK_BIND_NVS_KEY, secret, sizeof(secret));
        if (err == ESP_OK) {
            err = nvs_commit(h);
        }
        nvs_close(h);
    }
    vk_crypto_zeroize(secret, sizeof(secret));
    return err;
}

/* Accept only a key that software cannot read back; otherwise a flash-and-dump attack still works */
static esp_err_t find_efuse_key(hmac_key_id_t *out_id)
{
    esp_efuse_block_t block;
    if (!esp_efuse_find_purpose(ESP_EFUSE_KEY_PURPOSE_HMAC_UP, &block)) {
        return ESP_ERR_NOT_FOUND;
    }
    if (!esp_efuse_get_key_dis_read(block)) {
        ESP_LOGE(TAG, "HMAC key in eFuse block %d is not read-protected; refusing to use it", (int)block);
        return ESP_ERR_NOT_FOUND;
    }
    *out_id = (hmac_key_id_t)(block - EFUSE_BLK_KEY0);
    return ESP_OK;
}

esp_err_t vk_bind_prepare(void)
{
#if defined(CONFIG_VAULTKEY_BINDING_EFUSE)
    hmac_key_id_t id;
    return find_efuse_key(&id);
#elif defined(CONFIG_VAULTKEY_BINDING_SOFTWARE)
    uint8_t secret[VK_BIND_SECRET_LEN];
    esp_err_t err = load_software_secret(secret);
    vk_crypto_zeroize(secret, sizeof(secret));
    if (err == ESP_ERR_NOT_FOUND) {
        ESP_LOGW(TAG, "Creating the software device secret (development only: readable from flash)");
        err = create_software_secret();
    }
    return err;
#else
    return ESP_OK;
#endif
}

esp_err_t vk_bind_apply(vk_bind_kind_t kind, const char *label, uint8_t key[32])
{
    if (kind == VK_BIND_NONE) {
        return ESP_OK;
    }

    uint8_t msg[VK_BIND_MAX_LABEL + 32];
    uint8_t out[32];
    const char *prefix = vk_bind_has_tries(kind) ? VK_BIND_V2_PREFIX : "";
    const size_t prefix_len = strlen(prefix);
    const size_t label_len = prefix_len + strlen(label);
    esp_err_t err = (label_len <= VK_BIND_MAX_LABEL) ? ESP_OK : ESP_ERR_INVALID_ARG;
    if (err == ESP_OK) {
        memcpy(msg, prefix, prefix_len);
        memcpy(msg + prefix_len, label, label_len - prefix_len);
        memcpy(msg + label_len, key, 32);
        if (kind == VK_BIND_SOFTWARE || kind == VK_BIND_SOFTWARE_V2) {
            uint8_t secret[VK_BIND_SECRET_LEN];
            err = load_software_secret(secret);
            if (err == ESP_OK) {
                err = vk_crypto_hmac_sha256(secret, sizeof(secret), msg, label_len + 32, out);
            }
            vk_crypto_zeroize(secret, sizeof(secret));
        } else if (kind == VK_BIND_EFUSE || kind == VK_BIND_EFUSE_V2) {
            hmac_key_id_t id;
            err = find_efuse_key(&id);
            if (err == ESP_OK) {
                err = esp_hmac_calculate(id, msg, label_len + 32, out);
            }
        } else {
            err = ESP_ERR_NOT_SUPPORTED;
        }
    }

    if (err == ESP_OK) {
        memcpy(key, out, 32);
    } else {
        ESP_LOGE(TAG, "Device secret unavailable (kind=%d, err=%d)", (int)kind, (int)err);
        vk_crypto_zeroize(key, 32);
    }
    vk_crypto_zeroize(msg, sizeof(msg));
    vk_crypto_zeroize(out, sizeof(out));
    return err;
}
