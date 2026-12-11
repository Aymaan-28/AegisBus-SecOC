#pragma once
/* Copy to aegis_secrets.h and replace with a fresh random 128-bit key.
 * Use the SAME newly generated key in the ESP32 ECU and UNO Q gateway copies.
 * Remove AEGIS_MASTER_KEY_IS_PLACEHOLDER after provisioning.
 */
#define AEGIS_MASTER_KEY_IS_PLACEHOLDER 1
#define AEGIS_MASTER_KEY_BYTES { \
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, \
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00  \
}
