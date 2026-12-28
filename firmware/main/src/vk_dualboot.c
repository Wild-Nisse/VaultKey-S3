#include "vk_dualboot.h"
#include "sdkconfig.h"

#ifdef CONFIG_VAULTKEY_DUALBOOT
#include "vk_storage.h"

#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "vk_dualboot";

void vk_dualboot_switch(void)
{
    vk_storage_lock();
    const esp_partition_t *other = esp_ota_get_next_update_partition(NULL);
    /* esp_ota_set_boot_partition() verifies the image before selecting it. */
    esp_err_t err = other ? esp_ota_set_boot_partition(other) : ESP_ERR_NOT_FOUND;
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "No bootable firmware in the other slot: %s", esp_err_to_name(err));
        return;
    }
    ESP_LOGI(TAG, "Restarting into %s", other->label);
    esp_restart();
}

#if CONFIG_VAULTKEY_DUALBOOT_SELFTEST_SEC > 0
static void selftest_task(void *arg)
{
    (void)arg;
    vTaskDelay(pdMS_TO_TICKS(CONFIG_VAULTKEY_DUALBOOT_SELFTEST_SEC * 1000));
    vk_dualboot_switch();
    vTaskDelete(NULL);
}
#endif

void vk_dualboot_start_selftest(void)
{
#if CONFIG_VAULTKEY_DUALBOOT_SELFTEST_SEC > 0
    xTaskCreate(selftest_task, "vk_selftest", 6144, NULL, 3, NULL);
#endif
}
#endif
