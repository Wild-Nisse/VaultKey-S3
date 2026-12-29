#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Recognizes "three short taps, then hold for 3 seconds and let go". The pad must be untouched
 * before the first tap, and the hold must end in time, so a key that bounces around in a pocket or
 * comes to rest on its pad does not match.
 */
typedef enum {
    VK_GESTURE_NONE = 0,
    VK_GESTURE_LET_GO,  /* Held long enough: tell the user to let go */
    VK_GESTURE_DONE,    /* Returned once */
} vk_gesture_result_t;

typedef struct {
    bool touched;
    bool rejected;      /* Wait for the pad to stay untouched before starting over */
    uint8_t taps;
    uint32_t ms;        /* Time since touched last changed */
} vk_gesture_t;

void vk_gesture_reset(vk_gesture_t *g);
vk_gesture_result_t vk_gesture_step(vk_gesture_t *g, bool touched, uint32_t elapsed_ms);

#ifdef __cplusplus
}
#endif
