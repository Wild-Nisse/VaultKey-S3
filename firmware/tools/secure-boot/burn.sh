#!/bin/bash
# PERMANENT: turns on Secure Boot. Needs C (espefuse connection options) and D (public key digest file).
# Slot 0 must already hold the vault secret (HMAC_UP); the digest goes into slot 1. Stops at the first surprise.
set -o pipefail; EF="${ESPEFUSE:-espefuse} --chip esp32s3 $C"
chk(){ $EF summary --format json 2>/dev/null | python3 -I "$(dirname $0)/check.py" $1 $D || { echo "STOP at: $1"; exit 4; }; }
run(){ $EF --do-not-confirm "$@" 2>&1 | grep -E 'BURN|Success|rror' ; [ ${PIPESTATUS[0]} = 0 ] || { echo "STOP: $1 failed"; exit 5; }; }
[ -n "$C" ] && [ -s "$D" ] || { echo "Set C (connection options) and D (public key digest file). Nothing changed."; exit 2; }
chk before
cat <<'WARN'

THIS CANNOT BE UNDONE. After this, the chip:
  - starts only firmware signed with your key, forever. Lose the key and it can never be updated.
  - refuses a different signing key, forever, even if yours is stolen.
  - no longer allows debugging, reading the flash over USB or further eFuse changes.
The device works without this. It is optional. Try it on a spare board first.

WARN
printf 'Type BURN FOREVER to continue: '; read -r answer
[ "$answer" = "BURN FOREVER" ] || { echo "Stopped. Nothing changed."; exit 1; }
run burn-key BLOCK_KEY1 $D SECURE_BOOT_DIGEST0;                          chk digest
run burn-efuse SECURE_BOOT_KEY_REVOKE1 1 SECURE_BOOT_KEY_REVOKE2 1 DIS_DIRECT_BOOT 1 DIS_PAD_JTAG 1 DIS_USB_JTAG 1 SOFT_DIS_JTAG 7; chk locks
run burn-efuse SECURE_BOOT_EN 1;                                         chk enabled
run write-protect-efuse RD_DIS;                                          chk rddis
[ -n "$NO_DL" ] || { run burn-efuse ENABLE_SECURITY_DOWNLOAD 1; echo "secure download mode on"; }
