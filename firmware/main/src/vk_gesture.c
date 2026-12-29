#include "vk_gesture.h"

#define TAPS            3u
#define TAP_MIN_MS      40u
#define TAP_MAX_MS      600u
#define GAP_MIN_MS      60u
#define GAP_MAX_MS      800u
#define IDLE_MS         1000u
#define HOLD_MIN_MS     3000u
#define HOLD_MAX_MS     6000u

void vk_gesture_reset(vk_gesture_t *g)
{
    g->raw = false;
    g->touched = false;
    g->rejected = true;
    g->taps = 0;
    g->ms = 0;
}

vk_gesture_result_t vk_gesture_step(vk_gesture_t *g, bool touched, uint32_t elapsed_ms)
{
    vk_gesture_result_t result = VK_GESTURE_NONE;

    const bool sample = touched;
    if (sample != g->raw) {
        touched = g->touched; /* One odd sample changes nothing */
    }
    g->raw = sample;

    if (touched != g->touched) {
        if (touched) {
            /* A gap ended. Before the first tap, any length from IDLE_MS is fine. */
            if (g->taps > 0 && g->ms < GAP_MIN_MS) {
                g->rejected = true;
            }
        } else if (!g->rejected) {
            if (g->taps < TAPS) {
                if (g->ms >= TAP_MIN_MS && g->ms <= TAP_MAX_MS) {
                    g->taps++;
                } else {
                    g->rejected = true;
                }
            } else {
                if (g->ms >= HOLD_MIN_MS && g->ms <= HOLD_MAX_MS) {
                    result = VK_GESTURE_DONE;
                }
                g->rejected = true;
            }
        }
        g->touched = touched;
        g->ms = 0;
    }

    if (g->ms < UINT32_MAX - elapsed_ms) {
        g->ms += elapsed_ms;
    }

    if (!touched) {
        if (g->ms >= IDLE_MS) {
            g->rejected = false;
            g->taps = 0;
        } else if (g->taps > 0 && g->ms > GAP_MAX_MS) {
            g->rejected = true;
        }
    } else if (!g->rejected && g->taps == TAPS && g->ms >= HOLD_MIN_MS && g->ms <= HOLD_MAX_MS) {
        result = VK_GESTURE_LET_GO;
    }
    return result;
}

#define RELEASED_MS     100u

bool vk_confirm_step(vk_confirm_t *c, bool touched, uint32_t hold_ms, uint32_t elapsed_ms)
{
    if (!touched) {
        c->released_ms += elapsed_ms;
        c->touched_ms = 0;
    } else if (c->released_ms >= RELEASED_MS) {
        c->touched_ms += elapsed_ms;
    } else {
        c->released_ms = 0;
    }
    return c->touched_ms >= hold_ms;
}
