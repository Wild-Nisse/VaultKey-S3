# VaultKey-S3 Firmware (ESP-IDF)

ESP-IDF firmware for the **ESP32-S3 SuperMini (`ESP32-S3FH4R2`)** hardware password manager, TOTP authenticator, and FIDO2/CTAP2.0 Passkey security key implementing `../PROTOCOL.md` byte-for-byte.

## Hardware Defaults (`board_config.h` / `Kconfig.projbuild`)
- **MCU:** `ESP32-S3FH4R2` (4 MB QSPI Flash, 2 MB Quad PSRAM, no eFuse locking by default)
- **USB-OTG Pins:** `GPIO 19` (`D-`), `GPIO 20` (`D+`) (`CONFIG_ESP_CONSOLE_SECONDARY_NONE=y` avoids USB-Serial-JTAG conflicts)
- **BOOT Button:** `GPIO 0` (active-low; short press confirms FIDO2 User Presence or opt-in Auto-Type, 3 s hold locks the vault immediately)
- **Onboard LED:** `GPIO 48` (WS2812 RGB by default; configurable via `idf.py menuconfig -> VaultKey-S3 Board & Security Configuration` for single-color GPIO LEDs)

## Partition Layout (`partitions.csv`)
| Partition | Type / SubType | Offset | Size | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `nvs` | `data / nvs` | `0x9000` | `24 KB` | NimBLE state, rate-limit counters, FIDO2 PIN retry policy |
| `phy_init` | `data / phy` | `0xF000` | `4 KB` | BLE PHY calibration |
| `factory` | `app / factory` | `0x10000` | `2.94 MB` | Single factory firmware (no OTA) |
| `vault` | `data / spiffs` | `0x300000` | `1.00 MB` | LittleFS encrypted vault & Passkeys |

## Build & Flash (ESP-IDF v6.1.1)
```bash
cd firmware
idf.py set-target esp32s3
idf.py build
idf.py -p <PORT> flash monitor
```

### Seeed Studio XIAO ESP32-S3
`sdkconfig.xiao_esp32s3` holds the overrides for this board (8 MB Flash, Octal PSRAM, active-low LED on `GPIO 21`). Build it in its own directory so it does not reuse another board's `sdkconfig`:
```bash
idf.py -B build/xiao -D SDKCONFIG=build/xiao/sdkconfig -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.xiao_esp32s3" build
idf.py -B build/xiao -p <PORT> flash
```
To enter the bootloader, hold the small `BOOT` button while plugging in USB. The partition table is unchanged, so the upper 4 MB of Flash stays unused.

### Choosing a security level
Everything here is optional. A normal build has none of it, and **only level 3 and 4 change the chip permanently**. The firmware never does that itself.

| Level | Build with | Adds | Permanent |
|---|---|---|---|
| 1. Normal | the default | Encrypted vault, protected by the master password. A restore needs a tap on `BOOT` | No |
| 2. Pairing and restore hold | `CONFIG_VAULTKEY_BLE_PAIRING=y`, `CONFIG_BT_NIMBLE_SM_LEGACY=n`, `CONFIG_VAULTKEY_RESTORE_CONFIRM=y` | Only your paired phone can connect over Bluetooth, and a restore needs a 2-second hold instead of a tap | No |
| 3. Secret in the chip | `sdkconfig.secure` and `CONFIG_VAULTKEY_BINDING_EFUSE=y` | A copy of the flash cannot be attacked on another computer | **Yes:** uses one eFuse key slot |
| 4. Secure Boot | level 3 and `sdkconfig.secureboot` | Only firmware signed with your key starts | **Yes:** lose the signing key and the device can never be updated again |

Level 2 is a good choice for most people. Levels 3 and 4 are for a device that could be stolen by someone with technical skills. Together they stop such a person from loading their own firmware to guess the password.

### Hardened vault (`sdkconfig.secure`)
Add it after the board file, for example `-D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.xiao_esp32s3;sdkconfig.secure"`. It ties the vault and the FIDO2 PIN to the device, and can erase the device after too many wrong master passwords (off by default).

- **As shipped it gives no extra protection against a flash copy.** It uses a software secret stored in NVS, so everything can be tested without changing the chip. For real protection, use `CONFIG_VAULTKEY_BINDING_EFUSE=y` with a read-protected `HMAC_UP` eFuse key. The firmware never burns eFuses.
- **The eFuse key alone does not stop someone who has the device.** They can load their own firmware and use the key to test passwords. That needs Secure Boot as well.
- **Start with a fresh vault after moving to the eFuse key.** Erase the `vault` and `nvs` partitions first: flash can still hold old copies that open with the password alone. Changing the password or PIN does not help against those copies.
- **Erasing `nvs` makes a software-bound vault unreadable.** Only a backup brings it back.
- Try counters live in flash with a MAC, so they cannot be forged or reset over USB. Someone who can read and write the flash chip directly can still put back an older copy, so use a long master password and PIN.
- **Restoring a backup needs a 2-second hold** on the touch pad or `BOOT` when the upload finishes. The LED stays on with a short gap every second.
- **Bluetooth only accepts a paired phone.** To pair, tap the touch pad or `BOOT` three times, hold it for about 3 seconds until the LED flickers, let go, and connect from the app within a minute. The new phone replaces the old one. Step-by-step guide: [PAIRING.md](../PAIRING.md).

## Security & USB Composite Summary
- **Session Tunnel:** Constant-time RFC 7748 `X25519` + `HKDF-SHA256` (`"VaultKey-Session-v1"`) + `AES-256-GCM` with monotonic directional nonces (`direction_prefix (4B LE) || msg_counter (8B LE)`).
- **Vault at Rest:** Hardware-midstate `PBKDF2-HMAC-SHA256` (100,000 iterations) wraps a random 256-bit `VEK` in internal SRAM (zeroized on lock, timeout, disconnect, or 3 s `BOOT` hold). Up to 256 encrypted logins and 64 discoverable Passkeys.
- **USB Composite Endpoints:** `EP0` (Control) + `EP1 IN` (Boot HID Keyboard) + `EP2 IN/OUT` (Vendor Bulk `0xFF/0x56/0x01`) + `EP3 IN/OUT` (FIDO2 CTAPHID `0xF1D0`, 64-byte Interrupt).

### Secure Boot (optional, permanent)

`sdkconfig.secureboot` makes the chip start only firmware signed with your own RSA-3072 key. Add it last, together with `CONFIG_VAULTKEY_BINDING_EFUSE=y`. The build is unsigned: sign `bootloader.bin` and `vaultkey_s3.bin` with `espsecure sign-data --version 2`.

- The firmware never burns eFuses itself. `tools/secure-boot/burn.sh` does it step by step, after asking you to type a confirmation, and expects the vault secret in key slot 0.
- **Burn the vault secret first.** Secure Boot locks `RD_DIS`, so no key can be read-protected afterwards.
- **Older signed firmware stays installable.** New vaults use a binding that older versions cannot use, so going back does not help to guess the password or PIN. Flash can still hold an older copy of the vault header: after updating from a version without this, erase the `vault` partition and restore a backup.
- **Losing the signing key ends all updates**, and signing a weaker build lets anyone with the device install it.
- Flash writes still work after the switch to secure download mode; reading flash over USB, running code from RAM and changing eFuses with `espefuse` do not.
- In secure download mode, update with `esptool --chip esp32s3 --no-stub write-flash --flash-mode keep --flash-freq keep --flash-size 8MB 0x10000 <signed app>`, using your board's flash size. With `--flash-size keep` the chip refuses to write.
- **Write the app in pieces**, for example 128 KB each. The bootloader starts a 9-second watchdog that `esptool` cannot turn off in this mode, so it can cut off one long write. The device then does not start until the whole app is written; the vault is not affected. Repeat any piece that fails.
