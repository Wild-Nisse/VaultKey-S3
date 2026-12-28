#pragma once

#include <stdbool.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Optional capacitive pad used only to confirm a pending request (never to lock). */
esp_err_t vk_touch_pad_init(void);

/* Raw state: true while a finger is on the pad. False if the pad is unavailable. */
bool vk_touch_pad_is_touched(void);

#ifdef __cplusplus
}
#endif
