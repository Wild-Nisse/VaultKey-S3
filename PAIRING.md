# Pairing your phone over Bluetooth

This applies to firmware built with `CONFIG_VAULTKEY_BLE_PAIRING` (part of `sdkconfig.secure`). Such a key talks to one paired phone only, and Bluetooth scans do not show it until a phone is paired. The USB cable always works without pairing.

"Touch" means the touch pad. On a key without one, use the `BOOT` button.

## Pair a phone

1. Power the key from a computer or charger, **not from the phone**.
2. Leave the touch pad alone for 2 seconds.
3. **Tap, tap, tap, then touch and hold.**
4. After about 3 seconds the LED **flickers fast**. Let go right away.
5. The LED now **blinks slowly**. You have 60 seconds.
6. In the app, tap **Scan for Dongles**, choose your key, and accept Android's pairing request.

The blinking stops when the phone is paired. From then on, just connect in the app.

## Switch to another phone

Do the same with the new phone. The old phone stops working as soon as the new one is paired. Your vault and passkeys stay on the key.

## What the LED tells you

| LED | Meaning | What to do |
|---|---|---|
| Flickers fast | The tap sequence worked | Let go within 3 seconds |
| Blinks slowly | Ready to pair | Connect in the app |
| On, with a short gap every second | A backup is about to replace the vault | Hold for 2 seconds to allow it, or do nothing to refuse |

## If it does not work

| Problem | Try this |
|---|---|
| The LED never flickers | Wait 2 seconds and try again. Tap a little slower: short touches, less than a second apart. |
| It flickered, but does not blink slowly | You held on too long. Start again and let go when it flickers. |
| The app does not find the key | Check that the LED still blinks slowly. If not, do the sequence again. |
| This phone was paired before and no longer connects | Remove the key in Android's Bluetooth settings, then pair again. |
| The current phone is refused while the LED blinks | This is normal: only a new phone can pair then. Wait until the blinking stops. |
| Nothing helps | Connect with the USB cable. It needs no pairing. |
