#pragma once

/* Lock the vault, select the other firmware's app slot and restart.
 * Returns only if there is no valid app to switch to. */
void vk_dualboot_switch(void);

/* Self-test builds only: switch automatically after a fixed delay. */
void vk_dualboot_start_selftest(void);
