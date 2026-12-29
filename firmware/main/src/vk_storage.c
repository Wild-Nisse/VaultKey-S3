#include "vk_storage.h"
#include "vk_bind.h"
#include "vk_crypto.h"
#include "vk_fido_store.h"
#include "vk_totp.h"
#include "vk_tries.h"
#include "vk_cmd_handler.h"
#include "board_config.h"

#include "cJSON.h"
#include "esp_heap_caps.h"
#include "esp_littlefs.h"
#include "esp_log.h"
#include "esp_partition.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "nvs.h"
#include "nvs_flash.h"

#include <assert.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *TAG = "vk_storage";

#define VK_LFS_MOUNT_PATH       "/vault"
#define VK_LFS_PART_LABEL       "vault"
#define VK_HDR_PATH             "/vault/header.bin"
#define VK_HDR_TMP_PATH         "/vault/header.tmp"
#define VK_ENT_PATH             "/vault/entries.bin"
#define VK_ENT_TMP_PATH         "/vault/entries.tmp"

#define VK_NVS_NS               "vk_sec"
#define VK_NVS_KEY_FAIL_CNT     "fail_cnt"  /* Older firmware. Now in vk_tries, per transport. */
#define VK_NVS_KEY_WIPE         "wipe"

#define VK_HDR_MAGIC            "VKVH"
#define VK_ENT_MAGIC            "VKVE"
#define VK_BAK_MAGIC            "VKBK"
#define VK_FORMAT_VERSION       1u  /* Entries and backup container */
#define VK_KDF_ITERS_MIN        (VK_KDF_ITERATIONS / 10u)
#define VK_KDF_ITERS_MAX        (VK_KDF_ITERATIONS * 2u)
#define VK_WIPE_AFTER_FAILS     ((uint32_t)CONFIG_VAULTKEY_WIPE_AFTER_FAILS)
#define VK_WIPE_RESTART_US      500000ULL
#define VK_FAILS_IF_MISSING     10u /* Enough for the longest delay */
#define VK_IMPORT_PENDING_US    ((int64_t)VK_AUTO_LOCK_TIMEOUT_SEC * 1000000LL)

typedef struct __attribute__((packed)) {
    uint8_t magic[4];
    uint32_t version;       /* vk_bind_kind_t. Authenticated, and always VK_BIND_NONE in a backup */
    uint32_t kdf_iterations;
    uint8_t salt[VK_SALT_LEN];
    uint8_t nonce[VK_GCM_NONCE_LEN];
    uint8_t wrapped_vek[VK_VEK_LEN];
    uint8_t gcm_tag[VK_GCM_TAG_LEN];
} vk_vault_header_t;

typedef struct __attribute__((packed)) {
    uint8_t magic[4];
    uint32_t version;
    uint32_t next_id;
    uint8_t nonce[VK_GCM_NONCE_LEN];
    uint32_t cipher_len;
} vk_entries_prefix_t;

typedef struct {
    uint32_t id;
    char title[VK_MAX_TITLE_LEN];
    char user[VK_MAX_USER_LEN];
    char pass[VK_MAX_PASS_LEN];
    char domain[VK_MAX_DOMAIN_LEN];
    char pkg[VK_MAX_PKG_LEN];
    char tag[VK_MAX_TAG_LEN];
    bool pinned;
    char totp_secret[VK_MAX_TOTP_B32_LEN];
    uint8_t totp_digits;
    uint16_t totp_period;
} vk_entry_full_t;

/* Sensitive unlocked VEK strictly resides in internal SRAM */
static uint8_t s_vek[VK_VEK_LEN];
static vk_lock_state_t s_lock_state = VK_LOCK_STATE_UNINIT;
static bool s_session_unlocked[VK_TRANSPORT_COUNT];
static int s_export_owner = -1;
static int s_import_owner = -1;
static uint32_t s_entry_count = 0;
/* Wrong passwords in a row. Counted per transport, so nobody nearby can lock out the USB port. */
static uint32_t s_fails[VK_TRANSPORT_COUNT];
static int64_t s_blocked_until_us[VK_TRANSPORT_COUNT];
static uint8_t s_hdr_salt[VK_SALT_LEN]; /* Of the header on flash. The counters belong to it. */
static bool s_wiping = false;

static SemaphoreHandle_t s_mutex = NULL;
static esp_timer_handle_t s_autolock_timer = NULL;

/* PSRAM staging buffers for encrypted vault backup export/import */
static uint8_t *s_export_buf = NULL;
static uint32_t s_export_len = 0;

static uint8_t *s_import_buf = NULL;
static uint32_t s_import_total_size = 0;
static uint32_t s_import_received = 0;
static uint8_t s_import_expected_sha256[32];
/* With device binding, a complete backup waits here until its own password unlocks it */
static bool s_import_pending = false;
static int64_t s_import_deadline_us = 0;
/* Received and checked, but not approved with a touch yet */
static bool s_import_complete = false;

/*
 * The VEK wrapped with the password alone, for backups. It is made while the password is at hand and
 * must stay in RAM: on flash it would allow password guessing without the device.
 */
static vk_vault_header_t s_backup_hdr;
static bool s_backup_hdr_valid = false;

static void *vk_alloc_staging(size_t size)
{
    void *ptr = heap_caps_malloc(size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!ptr) {
        ptr = heap_caps_malloc(size, MALLOC_CAP_8BIT);
    }
    return ptr;
}

static bool vk_is_valid_transport(vk_transport_id_t transport)
{
    return transport >= 0 && transport < VK_TRANSPORT_COUNT;
}

static bool vk_any_session_unlocked_locked(void)
{
    for (int i = 0; i < VK_TRANSPORT_COUNT; i++) {
        if (s_session_unlocked[i]) {
            return true;
        }
    }
    return false;
}

static bool vk_session_has_access_locked(vk_transport_id_t transport)
{
    return s_lock_state == VK_LOCK_STATE_UNLOCKED
        && vk_is_valid_transport(transport)
        && s_session_unlocked[transport];
}

static void vk_free_export_buf(void)
{
    if (s_export_buf) {
        free(s_export_buf);
        s_export_buf = NULL;
    }
    s_export_len = 0;
    s_export_owner = -1;
}

static void vk_free_import_buf(void)
{
    if (s_import_buf) {
        free(s_import_buf);
        s_import_buf = NULL;
    }
    s_import_pending = false;
    s_import_complete = false;
    s_import_total_size = 0;
    s_import_received = 0;
    s_import_owner = -1;
    vk_crypto_zeroize(s_import_expected_sha256, sizeof(s_import_expected_sha256));
}

static bool vk_import_pending_for_locked(vk_transport_id_t transport)
{
    if (s_import_pending && esp_timer_get_time() > s_import_deadline_us) {
        ESP_LOGW(TAG, "Restore dropped: nobody entered the password of the backup");
        vk_free_import_buf();
    }
    return s_import_pending && s_import_owner == (int)transport;
}

static void vk_lock_all_locked(void)
{
    vk_crypto_zeroize(s_vek, sizeof(s_vek));
    vk_crypto_zeroize(&s_backup_hdr, sizeof(s_backup_hdr));
    s_backup_hdr_valid = false;
    memset(s_session_unlocked, 0, sizeof(s_session_unlocked));
    vk_fido_store_on_vault_locked();
    vk_free_export_buf();
    vk_free_import_buf();
    if (s_autolock_timer) {
        esp_timer_stop(s_autolock_timer);
    }
    if (s_lock_state == VK_LOCK_STATE_UNLOCKED) {
        s_lock_state = VK_LOCK_STATE_LOCKED;
    }
}

static bool vk_wipe_limit_reached(uint32_t fails)
{
    const uint32_t limit = VK_WIPE_AFTER_FAILS;
    return limit > 0 && fails >= limit;
}

static uint32_t vk_delay_sec_for_fails(uint32_t fails)
{
    if (fails <= 3) {
        return 0;
    }
    if (fails == 4) {
        return 5;
    }
    if (fails == 5) {
        return 15;
    }
    return 60;
}

static esp_err_t vk_nvs_load_u32(const char *key, uint32_t *out_val)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(VK_NVS_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }
    uint32_t val = 0;
    err = nvs_get_u32(h, key, &val);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        val = 0;
        err = ESP_OK;
    }
    nvs_close(h);
    *out_val = val;
    return err;
}

static esp_err_t vk_nvs_save_u32(const char *key, uint32_t val)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(VK_NVS_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }
    err = nvs_set_u32(h, key, val);
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return err;
}

static char vk_fails_kind(vk_transport_id_t transport)
{
    return (transport == VK_TRANSPORT_USB) ? 'u' : 'b';
}

/* Loads the counters. hdr is the vault header, or NULL without a vault. */
static void vk_load_fails(const vk_vault_header_t *hdr)
{
    memset(s_hdr_salt, 0, sizeof(s_hdr_salt));
    if (hdr) {
        memcpy(s_hdr_salt, hdr->salt, sizeof(s_hdr_salt));
    }
    for (int t = 0; t < VK_TRANSPORT_COUNT; t++) {
        s_fails[t] = 0;
        if (hdr && vk_tries_load(vk_fails_kind((vk_transport_id_t)t), s_hdr_salt, &s_fails[t]) != ESP_OK) {
            if (vk_bind_has_tries((vk_bind_kind_t)hdr->version)) {
                /* Someone removed it. Do not give the tries back. */
                ESP_LOGW(TAG, "Wrong-password counter %d is missing; using the longest delay", t);
                s_fails[t] = VK_FAILS_IF_MISSING;
                if (VK_WIPE_AFTER_FAILS > 0) {
                    s_fails[t] = VK_WIPE_AFTER_FAILS - 1;
                }
            } else {
                vk_nvs_load_u32(VK_NVS_KEY_FAIL_CNT, &s_fails[t]);
            }
        }
        uint32_t delay = vk_delay_sec_for_fails(s_fails[t]);
        s_blocked_until_us[t] = (delay > 0) ? esp_timer_get_time() + (int64_t)delay * 1000000LL : 0;
    }
}

/* Counts a try before the password is checked, so cutting the power does not give it back */
static esp_err_t vk_count_try_locked(vk_transport_id_t transport)
{
    if (s_fails[transport] < UINT32_MAX) {
        s_fails[transport]++;
    }
    return vk_tries_save(vk_fails_kind(transport), s_hdr_salt, s_fails[transport]);
}

static void vk_clear_fails_locked(void)
{
    for (int t = 0; t < VK_TRANSPORT_COUNT; t++) {
        s_fails[t] = 0;
        s_blocked_until_us[t] = 0;
        vk_tries_save(vk_fails_kind((vk_transport_id_t)t), s_hdr_salt, 0);
    }
}

/* Starts the delay after a wrong password and returns it in seconds */
static uint32_t vk_start_delay_locked(vk_transport_id_t transport)
{
    uint32_t delay = vk_delay_sec_for_fails(s_fails[transport]);
    s_blocked_until_us[transport] = (delay > 0) ? esp_timer_get_time() + (int64_t)delay * 1000000LL : 0;
    return delay;
}

/* Seconds left to wait, or 0 */
static uint32_t vk_delay_left_locked(vk_transport_id_t transport)
{
    int64_t left_us = s_blocked_until_us[transport] - esp_timer_get_time();
    return (left_us > 0) ? (uint32_t)((left_us + 999999LL) / 1000000LL) : 0;
}

static bool vk_file_exists(const char *path)
{
    struct stat st;
    return (stat(path, &st) == 0);
}

static esp_err_t vk_read_file_all(const char *path, uint8_t **out_buf, size_t *out_len, bool use_psram)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        return ESP_ERR_NOT_FOUND;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return ESP_FAIL;
    }
    long fsize = ftell(f);
    if (fsize < 0 || fsize > VK_MAX_BACKUP_SIZE) {
        fclose(f);
        return ESP_ERR_INVALID_SIZE;
    }
    rewind(f);

    uint8_t *buf = use_psram ? vk_alloc_staging((size_t)fsize + 1) : malloc((size_t)fsize + 1);
    if (!buf) {
        fclose(f);
        return ESP_ERR_NO_MEM;
    }

    size_t n = (fsize > 0) ? fread(buf, 1, (size_t)fsize, f) : 0;
    fclose(f);
    if (n != (size_t)fsize) {
        free(buf);
        return ESP_FAIL;
    }
    buf[n] = '\0';
    *out_buf = buf;
    *out_len = n;
    return ESP_OK;
}

static esp_err_t vk_write_file_atomic(const char *tmp_path, const char *dst_path, const uint8_t *data, size_t len)
{
    FILE *f = fopen(tmp_path, "wb");
    if (!f) {
        return ESP_FAIL;
    }
    size_t written = (len > 0) ? fwrite(data, 1, len, f) : 0;
    if (written != len || fflush(f) != 0 || fsync(fileno(f)) != 0) {
        fclose(f);
        unlink(tmp_path);
        return ESP_FAIL;
    }
    fclose(f);
    if (rename(tmp_path, dst_path) != 0) {
        unlink(tmp_path);
        return ESP_FAIL;
    }
    return ESP_OK;
}

static void vk_reset_autolock_timer_locked(void)
{
    if (!s_autolock_timer) {
        return;
    }
    esp_timer_stop(s_autolock_timer);
    if (s_lock_state == VK_LOCK_STATE_UNLOCKED) {
        uint64_t us = (uint64_t)VK_AUTO_LOCK_TIMEOUT_SEC * 1000000ULL;
        esp_timer_start_once(s_autolock_timer, us);
    }
}

static void vk_autolock_cb(void *arg)
{
    (void)arg;
    ESP_LOGI(TAG, "Auto-lock timer expired; zeroizing VEK");
    vk_storage_lock();
    vk_cmd_notify_lock_changed();
}

static esp_err_t vk_load_header(vk_vault_header_t *out_hdr)
{
    FILE *f = fopen(VK_HDR_PATH, "rb");
    if (!f) {
        return ESP_ERR_NOT_FOUND;
    }
    size_t n = fread(out_hdr, 1, sizeof(*out_hdr), f);
    fclose(f);
    if (n != sizeof(*out_hdr)) {
        return ESP_ERR_INVALID_SIZE;
    }
    if (memcmp(out_hdr->magic, VK_HDR_MAGIC, 4) != 0 ||
        out_hdr->version < VK_BIND_NONE || out_hdr->version > VK_BIND_EFUSE_V2 ||
        out_hdr->kdf_iterations < VK_KDF_ITERS_MIN || out_hdr->kdf_iterations > VK_KDF_ITERS_MAX) {
        return ESP_ERR_INVALID_RESPONSE;
    }
    return ESP_OK;
}

/*
 * Opens a header. ESP_ERR_NOT_FOUND means this device lacks the secret the header is tied to, not a
 * wrong password.
 */
static esp_err_t vk_open_header(const vk_vault_header_t *hdr, const char *password, uint8_t out_vek[VK_VEK_LEN])
{
    uint8_t kek[32];
    esp_err_t err = vk_crypto_pbkdf2_sha256(password, strlen(password), hdr->salt, sizeof(hdr->salt),
                                            hdr->kdf_iterations, kek, sizeof(kek));
    if (err == ESP_OK) {
        err = vk_bind_apply((vk_bind_kind_t)hdr->version, VK_BIND_LABEL_VAULT, kek);
    }
    if (err == ESP_OK) {
        err = vk_crypto_gcm_decrypt(kek, hdr->nonce, (const uint8_t *)hdr, 12,
                                    hdr->wrapped_vek, VK_VEK_LEN, hdr->gcm_tag, out_vek);
    }
    vk_crypto_zeroize(kek, sizeof(kek));
    if (err != ESP_OK) {
        vk_crypto_zeroize(out_vek, VK_VEK_LEN);
    }
    return err;
}

/* Wraps a VEK under a password with a fresh salt and nonce */
static esp_err_t vk_seal_header(vk_bind_kind_t kind, const char *password, const uint8_t vek[VK_VEK_LEN],
                                vk_vault_header_t *out_hdr)
{
    memset(out_hdr, 0, sizeof(*out_hdr));
    memcpy(out_hdr->magic, VK_HDR_MAGIC, 4);
    out_hdr->version = (uint32_t)kind;
    out_hdr->kdf_iterations = VK_KDF_ITERATIONS;
    vk_crypto_random(out_hdr->salt, sizeof(out_hdr->salt));
    vk_crypto_random(out_hdr->nonce, sizeof(out_hdr->nonce));

    uint8_t kek[32];
    esp_err_t err = vk_crypto_pbkdf2_sha256(password, strlen(password), out_hdr->salt, sizeof(out_hdr->salt),
                                            out_hdr->kdf_iterations, kek, sizeof(kek));
    if (err == ESP_OK) {
        err = vk_bind_apply(kind, VK_BIND_LABEL_VAULT, kek);
    }
    if (err == ESP_OK) {
        err = vk_crypto_gcm_encrypt(kek, out_hdr->nonce, (const uint8_t *)out_hdr, 12,
                                    vek, VK_VEK_LEN, out_hdr->wrapped_vek, out_hdr->gcm_tag);
    }
    vk_crypto_zeroize(kek, sizeof(kek));
    return err;
}

/* Seals with this build's binding and replaces the header on flash */
static esp_err_t vk_store_vault_header(const char *password, const uint8_t vek[VK_VEK_LEN])
{
    vk_vault_header_t hdr;
    esp_err_t err = vk_bind_prepare();
    if (err == ESP_OK) {
        err = vk_seal_header(VK_BIND_CURRENT, password, vek, &hdr);
    }
    for (int t = 0; t < VK_TRANSPORT_COUNT && err == ESP_OK; t++) {
        err = vk_tries_save(vk_fails_kind((vk_transport_id_t)t), hdr.salt, s_fails[t]);
    }
    if (err == ESP_OK) {
        err = vk_write_file_atomic(VK_HDR_TMP_PATH, VK_HDR_PATH, (const uint8_t *)&hdr, sizeof(hdr));
    }
    if (err == ESP_OK) {
        for (int t = 0; t < VK_TRANSPORT_COUNT; t++) {
            vk_tries_erase(vk_fails_kind((vk_transport_id_t)t), s_hdr_salt);
        }
        memcpy(s_hdr_salt, hdr.salt, sizeof(s_hdr_salt));
    }
    return err;
}

/* Call with the password that opens s_vek. Without it, only exporting a backup fails. */
static void vk_prepare_backup_header_locked(const char *password)
{
    if (VK_BIND_CURRENT != VK_BIND_NONE) {
        s_backup_hdr_valid = vk_seal_header(VK_BIND_NONE, password, s_vek, &s_backup_hdr) == ESP_OK;
    }
}

/* True if the encrypted entries belong to this VEK */
static bool vk_entries_match_vek(const uint8_t *ent, size_t ent_len, const uint8_t vek[VK_VEK_LEN])
{
    vk_entries_prefix_t pfx;
    memcpy(&pfx, ent, sizeof(pfx));
    if (memcmp(pfx.magic, VK_ENT_MAGIC, 4) != 0 || pfx.version != VK_FORMAT_VERSION ||
        pfx.cipher_len != ent_len - sizeof(pfx) - VK_GCM_TAG_LEN) {
        return false;
    }
    uint8_t *plain = vk_alloc_staging(pfx.cipher_len + 1);
    if (!plain) {
        return false;
    }
    const uint8_t *cipher = ent + sizeof(pfx);
    esp_err_t err = vk_crypto_gcm_decrypt(vek, pfx.nonce, ent, 12, cipher, pfx.cipher_len,
                                          cipher + pfx.cipher_len, plain);
    vk_crypto_zeroize(plain, pfx.cipher_len + 1);
    free(plain);
    return err == ESP_OK;
}

static esp_err_t vk_load_entries_locked(vk_entry_full_t **out_arr, size_t *out_count, uint32_t *out_next_id)
{
    uint8_t *raw = NULL;
    size_t raw_len = 0;
    esp_err_t err = vk_read_file_all(VK_ENT_PATH, &raw, &raw_len, true);
    if (err != ESP_OK) {
        return err;
    }

    if (raw_len < sizeof(vk_entries_prefix_t) + VK_GCM_TAG_LEN) {
        vk_crypto_zeroize(raw, raw_len);
        free(raw);
        return ESP_ERR_INVALID_SIZE;
    }

    vk_entries_prefix_t pfx;
    memcpy(&pfx, raw, sizeof(pfx));
    if (memcmp(pfx.magic, VK_ENT_MAGIC, 4) != 0 || pfx.version != VK_FORMAT_VERSION) {
        vk_crypto_zeroize(raw, raw_len);
        free(raw);
        return ESP_ERR_INVALID_RESPONSE;
    }
    if (sizeof(pfx) + (size_t)pfx.cipher_len + VK_GCM_TAG_LEN != raw_len) {
        vk_crypto_zeroize(raw, raw_len);
        free(raw);
        return ESP_ERR_INVALID_SIZE;
    }

    uint8_t *plain = vk_alloc_staging(pfx.cipher_len + 1);
    if (!plain) {
        vk_crypto_zeroize(raw, raw_len);
        free(raw);
        return ESP_ERR_NO_MEM;
    }

    const uint8_t *cipher = raw + sizeof(pfx);
    const uint8_t *tag = cipher + pfx.cipher_len;
    err = vk_crypto_gcm_decrypt(
        s_vek, pfx.nonce,
        raw, 12, /* AAD = magic + version + next_id */
        cipher, pfx.cipher_len,
        tag, plain
    );
    free(raw);

    if (err != ESP_OK) {
        vk_crypto_zeroize(plain, pfx.cipher_len + 1);
        free(plain);
        return err;
    }
    plain[pfx.cipher_len] = '\0';

    cJSON *root = cJSON_ParseWithLength((const char *)plain, pfx.cipher_len);
    vk_crypto_zeroize(plain, pfx.cipher_len + 1);
    free(plain);

    if (!root || !cJSON_IsArray(root)) {
        if (root) {
            cJSON_Delete(root);
        }
        return ESP_ERR_INVALID_RESPONSE;
    }

    int count = cJSON_GetArraySize(root);
    if (count < 0 || count > VK_MAX_ENTRIES) {
        cJSON_Delete(root);
        return ESP_ERR_INVALID_SIZE;
    }

    vk_entry_full_t *arr = NULL;
    if (count > 0) {
        arr = vk_alloc_staging((size_t)count * sizeof(vk_entry_full_t));
        if (!arr) {
            cJSON_Delete(root);
            return ESP_ERR_NO_MEM;
        }
        memset(arr, 0, (size_t)count * sizeof(vk_entry_full_t));
    }

    for (int i = 0; i < count; i++) {
        cJSON *item = cJSON_GetArrayItem(root, i);
        if (!cJSON_IsObject(item)) {
            continue;
        }
        cJSON *jid = cJSON_GetObjectItem(item, "id");
        cJSON *jtitle = cJSON_GetObjectItem(item, "title");
        cJSON *juser = cJSON_GetObjectItem(item, "user");
        cJSON *jpass = cJSON_GetObjectItem(item, "pass");
        cJSON *jdomain = cJSON_GetObjectItem(item, "domain");
        cJSON *jpkg = cJSON_GetObjectItem(item, "pkg");
        cJSON *jtag = cJSON_GetObjectItem(item, "tag");
        cJSON *jpinned = cJSON_GetObjectItem(item, "pinned");
        cJSON *jtotp = cJSON_GetObjectItem(item, "totp");
        cJSON *jdigits = cJSON_GetObjectItem(item, "digits");
        cJSON *jperiod = cJSON_GetObjectItem(item, "period");

        arr[i].id = cJSON_IsNumber(jid) ? (uint32_t)jid->valuedouble : 0;
        if (cJSON_IsString(jtitle))  snprintf(arr[i].title, sizeof(arr[i].title), "%s", jtitle->valuestring);
        if (cJSON_IsString(juser))   snprintf(arr[i].user, sizeof(arr[i].user), "%s", juser->valuestring);
        if (cJSON_IsString(jpass))   snprintf(arr[i].pass, sizeof(arr[i].pass), "%s", jpass->valuestring);
        if (cJSON_IsString(jdomain)) snprintf(arr[i].domain, sizeof(arr[i].domain), "%s", jdomain->valuestring);
        if (cJSON_IsString(jpkg))    snprintf(arr[i].pkg, sizeof(arr[i].pkg), "%s", jpkg->valuestring);
        if (cJSON_IsString(jtag))    snprintf(arr[i].tag, sizeof(arr[i].tag), "%s", jtag->valuestring);
        arr[i].pinned = cJSON_IsBool(jpinned) ? cJSON_IsTrue(jpinned) : false;
        if (cJSON_IsString(jtotp))   snprintf(arr[i].totp_secret, sizeof(arr[i].totp_secret), "%s", jtotp->valuestring);
        arr[i].totp_digits = cJSON_IsNumber(jdigits) ? (uint8_t)jdigits->valueint : 6;
        arr[i].totp_period = cJSON_IsNumber(jperiod) ? (uint16_t)jperiod->valueint : 30;
    }

    cJSON_Delete(root);
    *out_arr = arr;
    *out_count = (size_t)count;
    *out_next_id = pfx.next_id;
    s_entry_count = (uint32_t)count;
    return ESP_OK;
}

static esp_err_t vk_save_entries_locked(const vk_entry_full_t *arr, size_t count, uint32_t next_id)
{
    cJSON *root = cJSON_CreateArray();
    if (!root) {
        return ESP_ERR_NO_MEM;
    }

    for (size_t i = 0; i < count; i++) {
        cJSON *item = cJSON_CreateObject();
        if (!item) {
            cJSON_Delete(root);
            return ESP_ERR_NO_MEM;
        }
        cJSON_AddNumberToObject(item, "id", (double)arr[i].id);
        cJSON_AddStringToObject(item, "title", arr[i].title);
        cJSON_AddStringToObject(item, "user", arr[i].user);
        cJSON_AddStringToObject(item, "pass", arr[i].pass);
        cJSON_AddStringToObject(item, "domain", arr[i].domain);
        cJSON_AddStringToObject(item, "pkg", arr[i].pkg);
        cJSON_AddStringToObject(item, "tag", arr[i].tag);
        cJSON_AddBoolToObject(item, "pinned", arr[i].pinned);
        cJSON_AddStringToObject(item, "totp", arr[i].totp_secret);
        cJSON_AddNumberToObject(item, "digits", arr[i].totp_digits);
        cJSON_AddNumberToObject(item, "period", arr[i].totp_period);
        cJSON_AddItemToArray(root, item);
    }

    char *json_str = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!json_str) {
        return ESP_ERR_NO_MEM;
    }

    size_t plain_len = strlen(json_str);
    vk_entries_prefix_t pfx = {0};
    memcpy(pfx.magic, VK_ENT_MAGIC, 4);
    pfx.version = VK_FORMAT_VERSION;
    pfx.next_id = next_id;
    vk_crypto_random(pfx.nonce, sizeof(pfx.nonce));
    pfx.cipher_len = (uint32_t)plain_len;

    size_t total_len = sizeof(pfx) + plain_len + VK_GCM_TAG_LEN;
    uint8_t *blob = vk_alloc_staging(total_len);
    if (!blob) {
        vk_crypto_zeroize(json_str, plain_len);
        cJSON_free(json_str);
        return ESP_ERR_NO_MEM;
    }

    memcpy(blob, &pfx, sizeof(pfx));
    uint8_t *cipher = blob + sizeof(pfx);
    uint8_t *tag = cipher + plain_len;

    esp_err_t err = vk_crypto_gcm_encrypt(
        s_vek, pfx.nonce,
        blob, 12,
        (const uint8_t *)json_str, plain_len,
        cipher, tag
    );
    vk_crypto_zeroize(json_str, plain_len);
    cJSON_free(json_str);

    if (err == ESP_OK) {
        err = vk_write_file_atomic(VK_ENT_TMP_PATH, VK_ENT_PATH, blob, total_len);
    }
    free(blob);
    if (err == ESP_OK) {
        s_entry_count = (uint32_t)count;
    }
    return err;
}

static void vk_free_entries_array(vk_entry_full_t *arr, size_t count)
{
    if (arr) {
        vk_crypto_zeroize(arr, count * sizeof(vk_entry_full_t));
        free(arr);
    }
}

typedef struct {
    const uint8_t *hdr;
    const uint8_t *ent;
    size_t ent_len;
    const uint8_t *fmeta;
    size_t fmeta_len;
    const uint8_t *fpk;
    size_t fpk_len;
} vk_backup_t;

/* Takes a length-prefixed block. Empty blocks give NULL. */
static bool vk_take_block(const uint8_t **p, size_t *left, const uint8_t **out, size_t *out_len)
{
    if (*left < 4) {
        return false;
    }
    uint32_t len = vk_read_u32_le(*p);
    if (len > *left - 4) {
        return false;
    }
    *out = (len > 0) ? *p + 4 : NULL;
    *out_len = len;
    *p += 4 + len;
    *left -= 4 + len;
    return true;
}

/* Checks the structure of a backup and points into it */
static bool vk_parse_backup(const uint8_t *buf, size_t len, vk_backup_t *out)
{
    memset(out, 0, sizeof(*out));
    if (len < 8 || memcmp(buf, VK_BAK_MAGIC, 4) != 0) {
        return false;
    }
    const uint16_t ver = vk_read_u16_le(buf + 4);
    const uint8_t *p = buf + 8;
    size_t left = len - 8;
    size_t hdr_len = 0;
    if ((ver != 1u && ver != 2u) ||
        !vk_take_block(&p, &left, &out->hdr, &hdr_len) ||
        !vk_take_block(&p, &left, &out->ent, &out->ent_len) ||
        (ver == 2u && (!vk_take_block(&p, &left, &out->fmeta, &out->fmeta_len) ||
                       !vk_take_block(&p, &left, &out->fpk, &out->fpk_len))) ||
        left != 0) {
        return false;
    }
    if (hdr_len != sizeof(vk_vault_header_t) || memcmp(out->hdr, VK_HDR_MAGIC, 4) != 0 ||
        out->ent_len < sizeof(vk_entries_prefix_t) + VK_GCM_TAG_LEN || memcmp(out->ent, VK_ENT_MAGIC, 4) != 0) {
        return false;
    }
    /* A backup is never tied to a device. Refuse a header copied from another device's flash. */
    vk_vault_header_t hdr;
    memcpy(&hdr, out->hdr, sizeof(hdr));
    if (hdr.version != VK_BIND_NONE) {
        return false;
    }
    /* A huge number of rounds would freeze the device for hours */
    if (hdr.kdf_iterations < VK_KDF_ITERS_MIN || hdr.kdf_iterations > VK_KDF_ITERS_MAX) {
        return false;
    }
    return (!out->fmeta && !out->fpk) ||
           vk_fido_store_backup_valid(out->fmeta, out->fmeta_len, out->fpk, out->fpk_len);
}

/* Replaces the vault. With a password and its VEK, checks the entries and binds the header first. */
static vk_status_t vk_commit_backup_locked(const vk_backup_t *b, const char *password, const uint8_t *vek)
{
    if (password && !vk_entries_match_vek(b->ent, b->ent_len, vek)) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }
    esp_err_t err = password ? vk_store_vault_header(password, vek)
                             : vk_write_file_atomic(VK_HDR_TMP_PATH, VK_HDR_PATH, b->hdr, sizeof(vk_vault_header_t));
    if (err == ESP_OK) {
        err = vk_write_file_atomic(VK_ENT_TMP_PATH, VK_ENT_PATH, b->ent, b->ent_len);
    }
    if (err == ESP_OK && b->fmeta) {
        /* Without them the device keeps its own. The next unlock checks if the vault still opens them. */
        err = vk_fido_store_restore_backup_blobs(b->fmeta, b->fmeta_len, b->fpk, b->fpk_len);
    }
    return (err == ESP_OK) ? VK_STATUS_OK : VK_STATUS_ERR_STORAGE;
}

static void vk_restart_cb(void *arg)
{
    (void)arg;
    esp_restart();
}

/*
 * The erase itself runs at the next start, before anything opens the vault. The flag is saved
 * first and goes last, so cutting the power only postpones it.
 */
static void vk_start_wipe_locked(void)
{
    ESP_LOGE(TAG, "Too many wrong master passwords over USB; erasing the device");
    s_wiping = true;
    vk_lock_all_locked();
    if (vk_nvs_save_u32(VK_NVS_KEY_WIPE, 1) != ESP_OK) {
        ESP_LOGE(TAG, "Could not save the wipe flag");
    }
    /* Leave time for the reply to go out */
    esp_timer_create_args_t args = {
        .callback = vk_restart_cb,
        .name = "vk_wipe",
    };
    esp_timer_handle_t timer = NULL;
    if (esp_timer_create(&args, &timer) != ESP_OK || esp_timer_start_once(timer, VK_WIPE_RESTART_US) != ESP_OK) {
        esp_restart();
    }
}

static void vk_finish_wipe(void)
{
    ESP_LOGW(TAG, "Erasing the vault, passkeys and settings");
    const esp_partition_t *part = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_ANY,
                                                           VK_LFS_PART_LABEL);
    assert(part);
    ESP_ERROR_CHECK(esp_partition_erase_range(part, 0, part->size));
    ESP_ERROR_CHECK(nvs_flash_deinit());
    ESP_ERROR_CHECK(nvs_flash_erase());
    ESP_ERROR_CHECK(nvs_flash_init());
}

esp_err_t vk_storage_init(void)
{
    s_mutex = xSemaphoreCreateMutex();
    if (!s_mutex) {
        return ESP_ERR_NO_MEM;
    }

    esp_timer_create_args_t timer_args = {
        .callback = vk_autolock_cb,
        .name = "vk_autolock",
    };
    ESP_ERROR_CHECK(esp_timer_create(&timer_args, &s_autolock_timer));

    uint32_t wipe = 0;
    ESP_ERROR_CHECK(vk_nvs_load_u32(VK_NVS_KEY_WIPE, &wipe));
    if (wipe != 0) {
        vk_finish_wipe();
    }
    esp_vfs_littlefs_conf_t lfs_conf = {
        .base_path = VK_LFS_MOUNT_PATH,
        .partition_label = VK_LFS_PART_LABEL,
        .format_if_mount_failed = true,
        .dont_mount = false,
    };
    ESP_ERROR_CHECK(esp_vfs_littlefs_register(&lfs_conf));

    size_t total = 0, used = 0;
    if (esp_littlefs_info(VK_LFS_PART_LABEL, &total, &used) == ESP_OK) {
        ESP_LOGI(TAG, "LittleFS mounted: total=%u bytes, used=%u bytes", (unsigned)total, (unsigned)used);
    }

    vk_vault_header_t hdr;
    if (vk_load_header(&hdr) == ESP_OK && vk_file_exists(VK_ENT_PATH)) {
        s_lock_state = VK_LOCK_STATE_LOCKED;
        vk_load_fails(&hdr);
    } else {
        s_lock_state = VK_LOCK_STATE_UNINIT;
        vk_load_fails(NULL);
    }
    vk_crypto_zeroize(&hdr, sizeof(hdr));
    ESP_LOGI(TAG, "Vault state initialized: %d", (int)s_lock_state);
    return ESP_OK;
}

vk_lock_state_t vk_storage_get_lock_state(void)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    vk_lock_state_t st = s_lock_state;
    xSemaphoreGive(s_mutex);
    return st;
}

vk_lock_state_t vk_storage_get_lock_state_for(vk_transport_id_t transport)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    vk_lock_state_t st = s_lock_state;
    if (vk_import_pending_for_locked(transport)) {
        st = VK_LOCK_STATE_LOCKED; /* Waiting for the password of the backup */
    } else if (st == VK_LOCK_STATE_UNLOCKED && (!vk_is_valid_transport(transport) || !s_session_unlocked[transport])) {
        st = VK_LOCK_STATE_LOCKED;
    }
    xSemaphoreGive(s_mutex);
    return st;
}

bool vk_storage_is_unlocked_for(vk_transport_id_t transport)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    bool ok = vk_session_has_access_locked(transport);
    xSemaphoreGive(s_mutex);
    return ok;
}

bool vk_storage_copy_vek_if_unlocked(uint8_t out_vek[VK_VEK_LEN])
{
    if (!out_vek) return false;
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    bool ok = (s_lock_state == VK_LOCK_STATE_UNLOCKED);
    if (ok) {
        memcpy(out_vek, s_vek, VK_VEK_LEN);
    }
    xSemaphoreGive(s_mutex);
    return ok;
}

uint32_t vk_storage_get_entry_count(void)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    uint32_t cnt = s_entry_count;
    xSemaphoreGive(s_mutex);
    return cnt;
}

uint32_t vk_storage_get_entry_count_for(vk_transport_id_t transport)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    uint32_t cnt = vk_session_has_access_locked(transport) ? s_entry_count : 0;
    xSemaphoreGive(s_mutex);
    return cnt;
}

void vk_storage_touch_activity(void)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    vk_reset_autolock_timer_locked();
    xSemaphoreGive(s_mutex);
}

vk_status_t vk_storage_init_vault(vk_transport_id_t transport, const char *password)
{
    if (!vk_is_valid_transport(transport) || !password || strlen(password) == 0) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (s_lock_state != VK_LOCK_STATE_UNINIT) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    vk_free_import_buf();
    vk_crypto_random(s_vek, sizeof(s_vek));
    esp_err_t err = vk_store_vault_header(password, s_vek);
    if (err == ESP_OK) {
        err = vk_save_entries_locked(NULL, 0, 1);
    }

    if (err != ESP_OK) {
        vk_crypto_zeroize(s_vek, sizeof(s_vek));
        s_lock_state = VK_LOCK_STATE_UNINIT;
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    vk_clear_fails_locked();
    memset(s_session_unlocked, 0, sizeof(s_session_unlocked));
    s_session_unlocked[transport] = true;
    s_lock_state = VK_LOCK_STATE_UNLOCKED;
    vk_fido_store_on_vault_unlocked(s_vek);
    vk_prepare_backup_header_locked(password);
    vk_reset_autolock_timer_locked();

    xSemaphoreGive(s_mutex);
    return VK_STATUS_OK;
}

vk_status_t vk_storage_unlock(vk_transport_id_t transport, const char *password, uint32_t *out_retry_after_sec)
{
    if (out_retry_after_sec) {
        *out_retry_after_sec = 0;
    }
    if (!vk_is_valid_transport(transport) || !password) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    int64_t unlock_start_us = esp_timer_get_time();
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    const bool restoring = vk_import_pending_for_locked(transport);
    if ((s_lock_state == VK_LOCK_STATE_UNINIT && !restoring) || s_wiping) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    uint32_t rem = vk_delay_left_locked(transport);
    if (rem > 0) {
        if (out_retry_after_sec) {
            *out_retry_after_sec = rem;
        }
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_RATE_LIMIT;
    }

    if (transport == VK_TRANSPORT_BLE && vk_wipe_limit_reached(s_fails[VK_TRANSPORT_BLE])) {
        ESP_LOGW(TAG, "Bluetooth unlock refused until an unlock over USB succeeds");
        if (out_retry_after_sec) {
            *out_retry_after_sec = vk_delay_sec_for_fails(UINT32_MAX);
        }
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_RATE_LIMIT;
    }

    vk_vault_header_t hdr;
    vk_backup_t backup;
    if (restoring) {
        vk_parse_backup(s_import_buf, s_import_total_size, &backup); /* Checked when it arrived */
        memcpy(&hdr, backup.hdr, sizeof(hdr));
    } else if (vk_load_header(&hdr) != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    /* Persist incremented fail counter BEFORE checking password (PROTOCOL.md Section 3.2) */
    if (vk_count_try_locked(transport) != ESP_OK) {
        vk_crypto_zeroize(&hdr, sizeof(hdr));
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    uint8_t candidate_vek[VK_VEK_LEN];
    int64_t kdf_start_us = esp_timer_get_time();
    esp_err_t err = vk_open_header(&hdr, password, candidate_vek);
    int64_t kdf_ms = (esp_timer_get_time() - kdf_start_us) / 1000LL;
    uint32_t kdf_iters = hdr.kdf_iterations;
    uint32_t hdr_version = hdr.version;
    vk_crypto_zeroize(&hdr, sizeof(hdr));

    if (err == ESP_ERR_NOT_FOUND) {
        /* The device secret is missing, so no password can work: do not count this as a wrong one */
        s_fails[transport]--;
        vk_tries_save(vk_fails_kind(transport), s_hdr_salt, s_fails[transport]);
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }
    if (err != ESP_OK) {
        vk_crypto_zeroize(candidate_vek, sizeof(candidate_vek));
        uint32_t delay = vk_start_delay_locked(transport);
        if (out_retry_after_sec) {
            *out_retry_after_sec = delay;
        }
        ESP_LOGW(TAG, "Unlock failed (transport=%d, kdf=%lld ms, fails=%u, delay=%us)",
                 (int)transport, (long long)kdf_ms, (unsigned)s_fails[transport], (unsigned)delay);
        if (transport == VK_TRANSPORT_USB && vk_wipe_limit_reached(s_fails[transport])) {
            vk_start_wipe_locked();
        }
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_BAD_PASS;
    }

    if (restoring) {
        vk_status_t st = vk_commit_backup_locked(&backup, password, candidate_vek);
        vk_free_import_buf();
        if (st != VK_STATUS_OK) {
            vk_crypto_zeroize(candidate_vek, sizeof(candidate_vek));
            xSemaphoreGive(s_mutex);
            return st;
        }
        vk_lock_all_locked(); /* Sessions that had the old vault open must not get this one */
        hdr_version = VK_BIND_CURRENT;
        ESP_LOGI(TAG, "Backup restored");
    } else {
        vk_free_import_buf(); /* The owner is here: drop any restore someone else has waiting */
    }

    memcpy(s_vek, candidate_vek, VK_VEK_LEN);
    vk_crypto_zeroize(candidate_vek, sizeof(candidate_vek));

    vk_clear_fails_locked();
    if (vk_bind_is_outdated((vk_bind_kind_t)hdr_version)) {
        /* The old header still works if this fails, so carry on and try again next time */
        esp_err_t berr = vk_store_vault_header(password, s_vek);
        ESP_LOGI(TAG, "Vault binding %u -> %d: %s", (unsigned)hdr_version, (int)VK_BIND_CURRENT,
                 (berr == ESP_OK) ? "done" : "failed");
    }
    s_session_unlocked[transport] = true;
    s_lock_state = VK_LOCK_STATE_UNLOCKED;
    vk_fido_store_on_vault_unlocked(s_vek);
    vk_prepare_backup_header_locked(password);

    /* Populate entry count cache cleanly */
    vk_entry_full_t *arr = NULL;
    size_t cnt = 0;
    uint32_t next_id = 1;
    if (vk_load_entries_locked(&arr, &cnt, &next_id) == ESP_OK) {
        vk_free_entries_array(arr, cnt);
    }
    vk_reset_autolock_timer_locked();

    ESP_LOGI(TAG, "Unlock succeeded on transport=%d (PBKDF2 %u iters: %lld ms, total: %lld ms)",
             (int)transport, (unsigned)kdf_iters, (long long)kdf_ms,
             (long long)((esp_timer_get_time() - unlock_start_us) / 1000LL));
    xSemaphoreGive(s_mutex);
    return VK_STATUS_OK;
}

vk_status_t vk_storage_lock_for(vk_transport_id_t transport)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (s_lock_state == VK_LOCK_STATE_UNLOCKED) {
        if (!vk_session_has_access_locked(transport)) {
            xSemaphoreGive(s_mutex);
            return VK_STATUS_ERR_LOCKED;
        }
        vk_lock_all_locked();
    }
    /* No-op when already LOCKED/UNINIT so a PIN-unlocked USB FIDO_KEY stays intact */
    xSemaphoreGive(s_mutex);
    return VK_STATUS_OK;
}

vk_status_t vk_storage_change_master_password(vk_transport_id_t transport,
                                              const char *current_password,
                                              const char *new_password,
                                              uint32_t *out_retry_after_sec)
{
    if (out_retry_after_sec) {
        *out_retry_after_sec = 0;
    }
    if (!current_password || !new_password || strlen(new_password) < 8) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!vk_session_has_access_locked(transport)) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }

    uint32_t rem = vk_delay_left_locked(transport);
    if (rem > 0) {
        if (out_retry_after_sec) {
            *out_retry_after_sec = rem;
        }
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_RATE_LIMIT;
    }

    vk_vault_header_t hdr;
    if (vk_load_header(&hdr) != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    /* Persist incremented fail counter BEFORE verifying current password */
    if (vk_count_try_locked(transport) != ESP_OK) {
        vk_crypto_zeroize(&hdr, sizeof(hdr));
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    uint8_t check_vek[VK_VEK_LEN];
    esp_err_t err = vk_open_header(&hdr, current_password, check_vek);
    vk_crypto_zeroize(&hdr, sizeof(hdr));

    if (err != ESP_OK || !vk_crypto_ct_equal(check_vek, s_vek, VK_VEK_LEN)) {
        vk_crypto_zeroize(check_vek, sizeof(check_vek));
        uint32_t delay = vk_start_delay_locked(transport);
        if (out_retry_after_sec) {
            *out_retry_after_sec = delay;
        }
        ESP_LOGW(TAG, "Master password change denied (fails=%u, delay=%us)",
                 (unsigned)s_fails[transport], (unsigned)delay);
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_BAD_PASS;
    }
    vk_crypto_zeroize(check_vek, sizeof(check_vek));

    /* Re-wrap existing in-RAM VEK with a fresh random 16-byte salt & nonce (entries/passkeys untouched) */
    err = vk_store_vault_header(new_password, s_vek);
    if (err != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    vk_clear_fails_locked();
    vk_prepare_backup_header_locked(new_password);
    vk_reset_autolock_timer_locked();
    ESP_LOGI(TAG, "Master password updated atomically (VEK re-wrapped)");
    xSemaphoreGive(s_mutex);
    return VK_STATUS_OK;
}

vk_status_t vk_storage_verify_master_password(vk_transport_id_t transport,
                                              const char *password,
                                              uint32_t *out_retry_after_sec)
{
    if (out_retry_after_sec) {
        *out_retry_after_sec = 0;
    }
    if (!password || strlen(password) == 0) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!vk_session_has_access_locked(transport)) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }

    uint32_t rem = vk_delay_left_locked(transport);
    if (rem > 0) {
        if (out_retry_after_sec) {
            *out_retry_after_sec = rem;
        }
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_RATE_LIMIT;
    }

    vk_vault_header_t hdr;
    if (vk_load_header(&hdr) != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    /* Persist incremented fail counter BEFORE checking password (brute-force protection) */
    if (vk_count_try_locked(transport) != ESP_OK) {
        vk_crypto_zeroize(&hdr, sizeof(hdr));
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    uint8_t check_vek[VK_VEK_LEN];
    esp_err_t err = vk_open_header(&hdr, password, check_vek);
    vk_crypto_zeroize(&hdr, sizeof(hdr));

    if (err != ESP_OK || !vk_crypto_ct_equal(check_vek, s_vek, VK_VEK_LEN)) {
        vk_crypto_zeroize(check_vek, sizeof(check_vek));
        uint32_t delay = vk_start_delay_locked(transport);
        if (out_retry_after_sec) {
            *out_retry_after_sec = delay;
        }
        ESP_LOGW(TAG, "Master password verify denied (fails=%u, delay=%us)",
                 (unsigned)s_fails[transport], (unsigned)delay);
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_BAD_PASS;
    }

    vk_crypto_zeroize(check_vek, sizeof(check_vek));
    vk_clear_fails_locked();
    vk_reset_autolock_timer_locked();
    xSemaphoreGive(s_mutex);
    return VK_STATUS_OK;
}

void vk_storage_lock(void)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    vk_lock_all_locked();
    xSemaphoreGive(s_mutex);
}

void vk_storage_on_session_closed(vk_transport_id_t transport)
{
    if (!vk_is_valid_transport(transport)) {
        return;
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (s_export_owner == (int)transport) {
        vk_free_export_buf();
    }
    if (s_import_owner == (int)transport) {
        vk_free_import_buf();
    }
    bool was_owner = s_session_unlocked[transport];
    s_session_unlocked[transport] = false;
    if (was_owner && !vk_any_session_unlocked_locked()) {
        ESP_LOGI(TAG, "Owning session closed (transport=%d); locking vault and zeroizing VEK",
                 (int)transport);
        vk_lock_all_locked();
    }
    xSemaphoreGive(s_mutex);
}

vk_status_t vk_storage_list_entries(vk_transport_id_t transport, vk_entry_meta_t *out_list, size_t max_items, size_t *out_count)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!vk_session_has_access_locked(transport)) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }

    vk_entry_full_t *arr = NULL;
    size_t cnt = 0;
    uint32_t next_id = 1;
    esp_err_t err = vk_load_entries_locked(&arr, &cnt, &next_id);
    if (err != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    size_t copy_cnt = (cnt < max_items) ? cnt : max_items;
    for (size_t i = 0; i < copy_cnt; i++) {
        out_list[i].id = arr[i].id;
        snprintf(out_list[i].title, sizeof(out_list[i].title), "%s", arr[i].title);
        snprintf(out_list[i].user, sizeof(out_list[i].user), "%s", arr[i].user);
        snprintf(out_list[i].domain, sizeof(out_list[i].domain), "%s", arr[i].domain);
        snprintf(out_list[i].pkg, sizeof(out_list[i].pkg), "%s", arr[i].pkg);
        snprintf(out_list[i].tag, sizeof(out_list[i].tag), "%s", arr[i].tag);
        out_list[i].pinned = arr[i].pinned;
        out_list[i].has_totp = (arr[i].totp_secret[0] != '\0');
        out_list[i].totp_digits = arr[i].totp_digits;
        out_list[i].totp_period = arr[i].totp_period;
    }
    *out_count = copy_cnt;

    vk_free_entries_array(arr, cnt);
    vk_reset_autolock_timer_locked();
    xSemaphoreGive(s_mutex);
    return VK_STATUS_OK;
}

vk_status_t vk_storage_get_entry(vk_transport_id_t transport, uint32_t id, vk_entry_public_t *out_entry)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!vk_session_has_access_locked(transport)) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }

    vk_entry_full_t *arr = NULL;
    size_t cnt = 0;
    uint32_t next_id = 1;
    if (vk_load_entries_locked(&arr, &cnt, &next_id) != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    vk_status_t status = VK_STATUS_ERR_NOT_FOUND;
    for (size_t i = 0; i < cnt; i++) {
        if (arr[i].id == id) {
            memset(out_entry, 0, sizeof(*out_entry));
            out_entry->meta.id = arr[i].id;
            snprintf(out_entry->meta.title, sizeof(out_entry->meta.title), "%s", arr[i].title);
            snprintf(out_entry->meta.user, sizeof(out_entry->meta.user), "%s", arr[i].user);
            snprintf(out_entry->meta.domain, sizeof(out_entry->meta.domain), "%s", arr[i].domain);
            snprintf(out_entry->meta.pkg, sizeof(out_entry->meta.pkg), "%s", arr[i].pkg);
            snprintf(out_entry->meta.tag, sizeof(out_entry->meta.tag), "%s", arr[i].tag);
            out_entry->meta.pinned = arr[i].pinned;
            out_entry->meta.has_totp = (arr[i].totp_secret[0] != '\0');
            out_entry->meta.totp_digits = arr[i].totp_digits;
            out_entry->meta.totp_period = arr[i].totp_period;
            snprintf(out_entry->pass, sizeof(out_entry->pass), "%s", arr[i].pass);
            status = VK_STATUS_OK;
            break;
        }
    }

    vk_free_entries_array(arr, cnt);
    vk_reset_autolock_timer_locked();
    xSemaphoreGive(s_mutex);
    return status;
}

vk_status_t vk_storage_upsert_entry(vk_transport_id_t transport, const vk_entry_upsert_t *req, uint32_t *out_id)
{
    if (!req) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }
    if (req->has_totp_field && req->totp_secret[0] != '\0' && !vk_totp_validate_base32(req->totp_secret)) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!vk_session_has_access_locked(transport)) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }

    vk_entry_full_t *arr = NULL;
    size_t cnt = 0;
    uint32_t next_id = 1;
    if (vk_load_entries_locked(&arr, &cnt, &next_id) != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    uint32_t assigned_id = req->id;
    int target_idx = -1;
    if (req->id != 0) {
        for (size_t i = 0; i < cnt; i++) {
            if (arr[i].id == req->id) {
                target_idx = (int)i;
                break;
            }
        }
        if (target_idx < 0) {
            vk_free_entries_array(arr, cnt);
            xSemaphoreGive(s_mutex);
            return VK_STATUS_ERR_NOT_FOUND;
        }
    } else {
        if (cnt >= VK_MAX_ENTRIES) {
            vk_free_entries_array(arr, cnt);
            xSemaphoreGive(s_mutex);
            return VK_STATUS_ERR_STORAGE;
        }
        vk_entry_full_t *expanded = vk_alloc_staging((cnt + 1) * sizeof(vk_entry_full_t));
        if (!expanded) {
            vk_free_entries_array(arr, cnt);
            xSemaphoreGive(s_mutex);
            return VK_STATUS_ERR_STORAGE;
        }
        if (arr && cnt > 0) {
            memcpy(expanded, arr, cnt * sizeof(vk_entry_full_t));
            vk_free_entries_array(arr, cnt);
        }
        arr = expanded;
        memset(&arr[cnt], 0, sizeof(vk_entry_full_t));
        assigned_id = next_id++;
        target_idx = (int)cnt;
        cnt++;
    }

    vk_entry_full_t *dst = &arr[target_idx];
    dst->id = assigned_id;
    snprintf(dst->title, sizeof(dst->title), "%s", req->title);
    snprintf(dst->user, sizeof(dst->user), "%s", req->user);
    snprintf(dst->pass, sizeof(dst->pass), "%s", req->pass);
    snprintf(dst->domain, sizeof(dst->domain), "%s", req->domain);
    snprintf(dst->pkg, sizeof(dst->pkg), "%s", req->pkg);
    if (req->has_tag_field) {
        snprintf(dst->tag, sizeof(dst->tag), "%s", req->tag);
    }
    if (req->has_pinned_field) {
        dst->pinned = req->pinned;
    }
    if (req->has_totp_field) {
        snprintf(dst->totp_secret, sizeof(dst->totp_secret), "%s", req->totp_secret);
    }
    dst->totp_digits = (req->totp_digits == 8) ? 8 : 6;
    dst->totp_period = (req->totp_period > 0) ? req->totp_period : 30;

    esp_err_t err = vk_save_entries_locked(arr, cnt, next_id);
    vk_free_entries_array(arr, cnt);
    if (err != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    if (out_id) {
        *out_id = assigned_id;
    }
    vk_reset_autolock_timer_locked();
    xSemaphoreGive(s_mutex);
    return VK_STATUS_OK;
}

vk_status_t vk_storage_delete_entry(vk_transport_id_t transport, uint32_t id)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!vk_session_has_access_locked(transport)) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }

    vk_entry_full_t *arr = NULL;
    size_t cnt = 0;
    uint32_t next_id = 1;
    if (vk_load_entries_locked(&arr, &cnt, &next_id) != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    int found = -1;
    for (size_t i = 0; i < cnt; i++) {
        if (arr[i].id == id) {
            found = (int)i;
            break;
        }
    }
    if (found < 0) {
        vk_free_entries_array(arr, cnt);
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_NOT_FOUND;
    }

    vk_crypto_zeroize(&arr[found], sizeof(vk_entry_full_t));
    if ((size_t)found < cnt - 1) {
        memmove(&arr[found], &arr[found + 1], (cnt - 1 - (size_t)found) * sizeof(vk_entry_full_t));
    }
    cnt--;

    esp_err_t err = vk_save_entries_locked(arr, cnt, next_id);
    vk_free_entries_array(arr, cnt);
    vk_reset_autolock_timer_locked();
    xSemaphoreGive(s_mutex);
    return (err == ESP_OK) ? VK_STATUS_OK : VK_STATUS_ERR_STORAGE;
}

vk_status_t vk_storage_get_totp_code(vk_transport_id_t transport, uint32_t id, char *out_code, size_t code_buf_len, uint32_t *out_remaining_sec)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!vk_session_has_access_locked(transport)) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }

    vk_entry_full_t *arr = NULL;
    size_t cnt = 0;
    uint32_t next_id = 1;
    if (vk_load_entries_locked(&arr, &cnt, &next_id) != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    vk_status_t status = VK_STATUS_ERR_NOT_FOUND;
    for (size_t i = 0; i < cnt; i++) {
        if (arr[i].id == id) {
            if (arr[i].totp_secret[0] == '\0') {
                status = VK_STATUS_ERR_NOT_FOUND;
            } else {
                status = vk_totp_compute(
                    arr[i].totp_secret,
                    arr[i].totp_digits,
                    arr[i].totp_period,
                    out_code, code_buf_len,
                    out_remaining_sec
                );
            }
            break;
        }
    }

    vk_free_entries_array(arr, cnt);
    vk_reset_autolock_timer_locked();
    xSemaphoreGive(s_mutex);
    return status;
}

vk_status_t vk_storage_get_autotype_strings(vk_transport_id_t transport, uint32_t id,
                                            char *out_user, size_t user_len,
                                            char *out_pass, size_t pass_len,
                                            bool *out_has_totp)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!vk_session_has_access_locked(transport)) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }

    vk_entry_full_t *arr = NULL;
    size_t cnt = 0;
    uint32_t next_id = 1;
    if (vk_load_entries_locked(&arr, &cnt, &next_id) != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    vk_status_t status = VK_STATUS_ERR_NOT_FOUND;
    for (size_t i = 0; i < cnt; i++) {
        if (arr[i].id == id) {
            if (out_user && user_len > 0) snprintf(out_user, user_len, "%s", arr[i].user);
            if (out_pass && pass_len > 0) snprintf(out_pass, pass_len, "%s", arr[i].pass);
            if (out_has_totp) *out_has_totp = (arr[i].totp_secret[0] != '\0');
            status = VK_STATUS_OK;
            break;
        }
    }

    vk_free_entries_array(arr, cnt);
    vk_reset_autolock_timer_locked();
    xSemaphoreGive(s_mutex);
    return status;
}

vk_status_t vk_storage_export_begin(vk_transport_id_t transport, uint32_t *out_total_size, char out_sha256_hex[65])
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!vk_session_has_access_locked(transport)) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }

    vk_free_export_buf();

    /* The header on flash only opens on this device, so a backup gets the password-only one */
    const bool bound = VK_BIND_CURRENT != VK_BIND_NONE;
    if (bound && !s_backup_hdr_valid) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    uint8_t *hdr = NULL, *ent = NULL;
    size_t hdr_len = 0, ent_len = 0;
    if (vk_read_file_all(VK_HDR_PATH, &hdr, &hdr_len, true) != ESP_OK ||
        vk_read_file_all(VK_ENT_PATH, &ent, &ent_len, true) != ESP_OK) {
        if (hdr) free(hdr);
        if (ent) free(ent);
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    if (bound) {
        if (hdr_len != sizeof(s_backup_hdr)) {
            free(hdr);
            free(ent);
            xSemaphoreGive(s_mutex);
            return VK_STATUS_ERR_STORAGE;
        }
        memcpy(hdr, &s_backup_hdr, sizeof(s_backup_hdr));
    }

    uint8_t *fmeta = NULL, *fpk = NULL;
    size_t fmeta_len = 0, fpk_len = 0;
    if (vk_fido_store_read_backup_blobs(s_vek, bound, &fmeta, &fmeta_len, &fpk, &fpk_len) != ESP_OK) {
        /*
         * The password could not open the passkeys in this backup. If only the PIN can, it must be
         * used once with the vault unlocked.
         */
        ESP_LOGW(TAG, "Backup refused: the vault cannot open the passkeys");
        free(hdr);
        free(ent);
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_NOT_FOUND;
    }

    /*
     * Snapshot format:
     * - v1: "VKBK"(4) + ver=1(2) + rsv(2) + hdr_len(4) + hdr + ent_len(4) + ent
     * - v2: v1 + fido_meta_len(4) + fido_meta + passkeys_len(4) + passkeys
     */
    bool use_v2 = (fmeta != NULL && fmeta_len > 0) || (fpk != NULL && fpk_len > 0);
    size_t total = 16 + hdr_len + ent_len + (use_v2 ? (8 + fmeta_len + fpk_len) : 0);
    if (total > VK_MAX_BACKUP_SIZE) {
        free(hdr);
        free(ent);
        if (fmeta) free(fmeta);
        if (fpk) free(fpk);
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    uint8_t *snap = vk_alloc_staging(total);
    if (!snap) {
        free(hdr);
        free(ent);
        if (fmeta) free(fmeta);
        if (fpk) free(fpk);
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    memcpy(snap, VK_BAK_MAGIC, 4);
    vk_write_u16_le(snap + 4, use_v2 ? 2u : VK_FORMAT_VERSION);
    vk_write_u16_le(snap + 6, 0);
    vk_write_u32_le(snap + 8, (uint32_t)hdr_len);
    memcpy(snap + 12, hdr, hdr_len);
    vk_write_u32_le(snap + 12 + hdr_len, (uint32_t)ent_len);
    memcpy(snap + 16 + hdr_len, ent, ent_len);
    if (use_v2) {
        size_t pos = 16 + hdr_len + ent_len;
        vk_write_u32_le(snap + pos, (uint32_t)fmeta_len);
        pos += 4;
        if (fmeta && fmeta_len > 0) {
            memcpy(snap + pos, fmeta, fmeta_len);
            pos += fmeta_len;
        }
        vk_write_u32_le(snap + pos, (uint32_t)fpk_len);
        pos += 4;
        if (fpk && fpk_len > 0) {
            memcpy(snap + pos, fpk, fpk_len);
        }
    }

    free(hdr);
    free(ent);
    if (fmeta) free(fmeta);
    if (fpk) free(fpk);

    uint8_t hash[32];
    if (vk_crypto_sha256(snap, total, hash) != ESP_OK) {
        free(snap);
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    for (int i = 0; i < 32; i++) {
        snprintf(&out_sha256_hex[i * 2], 3, "%02x", hash[i]);
    }
    out_sha256_hex[64] = '\0';

    s_export_buf = snap;
    s_export_len = (uint32_t)total;
    s_export_owner = (int)transport;
    *out_total_size = s_export_len;

    vk_reset_autolock_timer_locked();
    xSemaphoreGive(s_mutex);
    return VK_STATUS_OK;
}

vk_status_t vk_storage_export_chunk(vk_transport_id_t transport, uint32_t offset, uint8_t *out_buf, size_t max_len, size_t *out_len)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!vk_session_has_access_locked(transport)) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }
    if (!s_export_buf || s_export_owner != (int)transport || offset >= s_export_len) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    uint32_t avail = s_export_len - offset;
    size_t copy_len = (avail < max_len) ? avail : max_len;
    if (copy_len > VK_BACKUP_CHUNK_SIZE) {
        copy_len = VK_BACKUP_CHUNK_SIZE;
    }
    memcpy(out_buf, s_export_buf + offset, copy_len);
    *out_len = copy_len;

    vk_reset_autolock_timer_locked();
    xSemaphoreGive(s_mutex);
    return VK_STATUS_OK;
}

static bool vk_parse_hex_sha256(const char *hex, uint8_t out[32])
{
    if (!hex || strlen(hex) != 64) {
        return false;
    }
    for (int i = 0; i < 32; i++) {
        unsigned int byte_val = 0;
        char hi = hex[i * 2];
        char lo = hex[i * 2 + 1];
        if (!isxdigit((unsigned char)hi) || !isxdigit((unsigned char)lo)) {
            return false;
        }
        char pair[3] = {hi, lo, '\0'};
        byte_val = (unsigned int)strtoul(pair, NULL, 16);
        out[i] = (uint8_t)byte_val;
    }
    return true;
}

/*
 * Locked vaults cannot be overwritten over BLE. Unlocked vaults accept import only
 * from the owning session. Uninitialized vaults allow either transport; the caller
 * enforces physical confirmation before commit.
 */
static bool vk_import_allowed_locked(vk_transport_id_t transport)
{
    switch (s_lock_state) {
    case VK_LOCK_STATE_UNLOCKED:
        return vk_session_has_access_locked(transport);
    case VK_LOCK_STATE_LOCKED:
        return transport == VK_TRANSPORT_USB;
    default:
        return true;
    }
}

vk_status_t vk_storage_import_begin(vk_transport_id_t transport, uint32_t total_size, const char *sha256_hex)
{
    uint8_t expected[32];
    if (!vk_is_valid_transport(transport) ||
        total_size < 16 + sizeof(vk_vault_header_t) || total_size > VK_MAX_BACKUP_SIZE ||
        !vk_parse_hex_sha256(sha256_hex, expected)) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!vk_import_allowed_locked(transport)) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }
    vk_import_pending_for_locked(transport); /* Drops a waiting restore that has expired */
    if (s_import_buf && s_import_owner != (int)transport) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }
    vk_free_import_buf();

    s_import_buf = vk_alloc_staging(total_size);
    if (!s_import_buf) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    s_import_total_size = total_size;
    s_import_received = 0;
    s_import_owner = (int)transport;
    memcpy(s_import_expected_sha256, expected, 32);

    xSemaphoreGive(s_mutex);
    return VK_STATUS_OK;
}

vk_status_t vk_storage_import_chunk(vk_transport_id_t transport, uint32_t offset, const uint8_t *data, size_t data_len, bool *out_completed)
{
    if (out_completed) {
        *out_completed = false;
    }
    if (!vk_is_valid_transport(transport)) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!vk_import_allowed_locked(transport)) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }
    if (!s_import_buf || s_import_pending || s_import_complete || s_import_owner != (int)transport) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_BAD_FORMAT;
    }
    if (!data || data_len == 0 || offset != s_import_received || data_len > s_import_total_size - offset) {
        vk_free_import_buf();
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    memcpy(s_import_buf + offset, data, data_len);
    s_import_received += (uint32_t)data_len;

    if (s_import_received < s_import_total_size) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_OK;
    }

    /* Final chunk received: verify SHA-256 and structure before caller waits for BOOT confirmation */
    uint8_t actual_sha[32];
    esp_err_t err = vk_crypto_sha256(s_import_buf, s_import_total_size, actual_sha);
    if (err != ESP_OK || !vk_crypto_ct_equal(actual_sha, s_import_expected_sha256, 32)) {
        vk_free_import_buf();
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    vk_backup_t backup;
    if (!vk_parse_backup(s_import_buf, s_import_total_size, &backup)) {
        vk_free_import_buf();
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    s_import_complete = true;
    if (out_completed) {
        *out_completed = true;
    }
    xSemaphoreGive(s_mutex);
    return VK_STATUS_OK;
}

vk_status_t vk_storage_import_confirm(vk_transport_id_t transport, bool touched)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!s_import_complete || s_import_owner != (int)transport) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_BAD_FORMAT;
    }
    if (!touched || !vk_import_allowed_locked(transport)) {
        vk_free_import_buf();
        xSemaphoreGive(s_mutex);
        return touched ? VK_STATUS_ERR_LOCKED : VK_STATUS_ERR_TOUCH_TMO;
    }

    if (VK_BIND_CURRENT != VK_BIND_NONE) {
        /*
         * Writing the password-only header to flash would leave a copy that can be attacked without
         * the device. Keep the backup in RAM until this session unlocks it, then store it bound.
         */
        uint8_t *buf = s_import_buf;
        s_import_buf = NULL; /* Locking drops the import buffer, but this one is still needed */
        const uint32_t total_size = s_import_total_size;
        vk_lock_all_locked();
        s_import_buf = buf;
        s_import_total_size = total_size;
        s_import_received = total_size;
        s_import_owner = (int)transport;
        s_import_pending = true;
        s_import_deadline_us = esp_timer_get_time() + VK_IMPORT_PENDING_US;
    } else {
        vk_backup_t backup;
        vk_parse_backup(s_import_buf, s_import_total_size, &backup); /* Checked when it arrived */
        vk_vault_header_t hdr;
        const bool same_vault = vk_load_header(&hdr) == ESP_OK && memcmp(&hdr, backup.hdr, sizeof(hdr)) == 0;
        vk_status_t st = vk_commit_backup_locked(&backup, NULL, NULL);
        vk_free_import_buf();
        if (st != VK_STATUS_OK) {
            xSemaphoreGive(s_mutex);
            return st;
        }
        /* Restoring the vault that is already here must not give back its password tries */
        if (!same_vault) {
            if (vk_load_header(&hdr) == ESP_OK) {
                memcpy(s_hdr_salt, hdr.salt, sizeof(s_hdr_salt));
            }
            vk_clear_fails_locked();
        }
        vk_lock_all_locked();
        s_lock_state = VK_LOCK_STATE_LOCKED;
    }
    xSemaphoreGive(s_mutex);
    return VK_STATUS_OK;
}
