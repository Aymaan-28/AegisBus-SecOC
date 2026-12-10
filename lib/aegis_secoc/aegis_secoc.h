#ifndef AEGIS_SECOC_H
#define AEGIS_SECOC_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AEGIS_NUM_CHANNELS           4u
#define AEGIS_CAN_ID_STEERING        0x100u
#define AEGIS_CAN_ID_THROTTLE        0x101u
#define AEGIS_CAN_ID_BRAKE           0x102u
#define AEGIS_CAN_ID_BMS             0x110u

#define AEGIS_CAN_ID_RESYNC_CHALL    0x7E0u
#define AEGIS_CAN_ID_RESYNC_RESP_FV  0x7E1u
#define AEGIS_CAN_ID_RESYNC_RESP_KE  0x7E6u
#define AEGIS_CAN_ID_RESYNC_RESP_MAC 0x7E2u
#define AEGIS_CAN_ID_REKEY_CMD       0x7E3u
#define AEGIS_CAN_ID_REKEY_MAC       0x7E4u
#define AEGIS_CAN_ID_REKEY_ACK       0x7E5u
#define AEGIS_CAN_ID_SPOOF_UNAUTH    0x200u

typedef enum {
    AEGIS_PROFILE_1 = 1,
    AEGIS_PROFILE_3 = 3
} aegis_profile_t;

typedef enum {
    AEGIS_OK                  = 0,
    AEGIS_ERR_INVALID_ARG     = -1,
    AEGIS_ERR_REPLAY_EXACT    = -2,
    AEGIS_ERR_WINDOW_EXCEEDED = -3,
    AEGIS_ERR_MAC_FAIL        = -4,
    AEGIS_ERR_NON_MONOTONIC   = -5
} aegis_status_t;

/* Hardware AES-128 ECB single-block hook (NULL = SW AES, non-NULL = STM32U585 HW AES) */
typedef void (*aegis_aes128_fn)(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);

typedef struct {
    uint8_t         raw_key[16];
    uint8_t         round_keys[176];
    uint8_t         k1[16];
    uint8_t         k2[16];
    aegis_aes128_fn hw_encrypt;
} aegis_cmac_ctx_t;

typedef struct {
    uint16_t         data_id;
    aegis_profile_t  profile;
    uint8_t          max_window;
    uint32_t         key_epoch;
    uint8_t          key_salt[4];
    uint64_t         last_fv;
    aegis_cmac_ctx_t master_ctx;
    aegis_cmac_ctx_t secoc_key_ctx;
    aegis_cmac_ctx_t resync_key_ctx;
} aegis_secoc_ctx_t;

typedef struct {
    uint64_t expected_fv_base;
    uint64_t candidate_fv;
    uint8_t  wire_fv_frag;
    uint8_t  delta;
} aegis_verify_info_t;

void aegis_cmac_init(aegis_cmac_ctx_t *ctx, const uint8_t key[16]);
void aegis_cmac_set_backend(aegis_cmac_ctx_t *ctx, aegis_aes128_fn fn);
void aegis_cmac_compute(const aegis_cmac_ctx_t *ctx, const uint8_t *msg, size_t len, uint8_t mac_out[16]);
bool aegis_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);

static inline uint64_t aegis_make_fv(uint32_t boot_epoch, uint32_t msg_counter) {
    return (((uint64_t)boot_epoch) << 32) | (uint64_t)msg_counter;
}

aegis_status_t aegis_secoc_init(aegis_secoc_ctx_t *ctx,
                                uint16_t data_id,
                                aegis_profile_t profile,
                                uint8_t max_window,
                                uint32_t initial_boot_epoch,
                                const uint8_t master_key[16]);

/* Live runtime switch between SW AES (NULL) and STM32U585 HW AES! */
void aegis_secoc_set_aes_backend(aegis_secoc_ctx_t *ctx, aegis_aes128_fn fn);

aegis_status_t aegis_secoc_set_key_epoch(aegis_secoc_ctx_t *ctx,
                                         uint32_t new_key_epoch,
                                         const uint8_t salt[4]);

aegis_status_t aegis_secoc_build_frame(aegis_secoc_ctx_t *ctx,
                                       const uint8_t payload[4],
                                       uint8_t frame_out[8]);

aegis_status_t aegis_secoc_verify_frame(aegis_secoc_ctx_t *ctx,
                                        const uint8_t frame_in[8],
                                        uint8_t payload_out[4],
                                        aegis_verify_info_t *info_out);

aegis_status_t aegis_resync_build_response(const aegis_secoc_ctx_t *ctx,
                                           const uint8_t challenge_nonce[8],
                                           uint8_t resp_fv_frame[8],
                                           uint8_t resp_ke_frame[8],
                                           uint8_t resp_mac_frame[8]);

aegis_status_t aegis_resync_verify_response(aegis_secoc_ctx_t *ctx,
                                            const uint8_t challenge_nonce[8],
                                            const uint8_t resp_fv_frame[8],
                                            const uint8_t resp_ke_frame[8],
                                            const uint8_t resp_mac_frame[8],
                                            uint64_t *new_fv_out,
                                            uint32_t *peer_ke_out,
                                            uint8_t   peer_salt_out[4]);

void aegis_rekey_compute_mac(const aegis_cmac_ctx_t *resync_key_ctx,
                             uint16_t tag_id,
                             uint32_t new_key_epoch,
                             const uint8_t salt[4],
                             uint8_t mac8_out[8]);

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_SECOC_H */