#include <stdio.h>
#include <string.h>
#include <assert.h>
#include "aegis_secoc.h"

static const uint8_t MASTER_KEY[16] = {
    0x10,0x21,0x32,0x43,0x54,0x65,0x76,0x87,
    0x98,0xa9,0xba,0xcb,0xdc,0xed,0xfe,0x0f
};

static void test_rfc4493_vectors(void) {
    const uint8_t key[16] = {
        0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,
        0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
    };
    const uint8_t msg[64] = {
        0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a,
        0xae,0x2d,0x8a,0x57,0x1e,0x03,0xac,0x9c,0x9e,0xb7,0x6f,0xac,0x45,0xaf,0x8e,0x51,
        0x30,0xc8,0x1c,0x46,0xa3,0x5c,0xe4,0x11,0xe5,0xfb,0xc1,0x19,0x1a,0x0a,0x52,0xef,
        0xf6,0x9f,0x24,0x45,0xdf,0x4f,0x9b,0x17,0xad,0x2b,0x41,0x7b,0xe6,0x6c,0x37,0x10
    };
    const uint8_t exp0[16]  = {0xbb,0x1d,0x69,0x29,0xe9,0x59,0x37,0x28,0x7f,0xa3,0x7d,0x12,0x9b,0x75,0x67,0x46};
    const uint8_t exp16[16] = {0x07,0x0a,0x16,0xb4,0x6b,0x4d,0x41,0x44,0xf7,0x9b,0xdd,0x9d,0xd0,0x4a,0x28,0x7c};
    const uint8_t exp40[16] = {0xdf,0xa6,0x67,0x47,0xde,0x9a,0xe6,0x30,0x30,0xca,0x32,0x61,0x14,0x97,0xc8,0x27};
    const uint8_t exp64[16] = {0x51,0xf0,0xbe,0xbf,0x7e,0x3b,0x9d,0x92,0xfc,0x49,0x74,0x17,0x79,0x36,0x3c,0xfe};

    aegis_cmac_ctx_t ctx;
    uint8_t mac[16];
    aegis_cmac_init(&ctx, key);

    aegis_cmac_compute(&ctx, msg, 0u,  mac); assert(aegis_ct_equal(mac, exp0,  16u));
    aegis_cmac_compute(&ctx, msg, 16u, mac); assert(aegis_ct_equal(mac, exp16, 16u));
    aegis_cmac_compute(&ctx, msg, 40u, mac); assert(aegis_ct_equal(mac, exp40, 16u));
    aegis_cmac_compute(&ctx, msg, 64u, mac); assert(aegis_ct_equal(mac, exp64, 16u));
}

static void test_window_and_bitflips(aegis_profile_t prof, uint8_t win) {
    aegis_secoc_ctx_t tx, rx, other_rx;
    assert(aegis_secoc_init(&tx, AEGIS_CAN_ID_THROTTLE, prof, 0u, 1u, MASTER_KEY) == AEGIS_OK);
    assert(aegis_secoc_init(&rx, AEGIS_CAN_ID_THROTTLE, prof, 0u, 1u, MASTER_KEY) == AEGIS_OK);
    assert(aegis_secoc_init(&other_rx, AEGIS_CAN_ID_BRAKE, prof, 0u, 1u, MASTER_KEY) == AEGIS_OK);

    /* Invalid max_window caps */
    assert(aegis_secoc_init(&tx, AEGIS_CAN_ID_THROTTLE, AEGIS_PROFILE_3, 8u, 1u, MASTER_KEY) == AEGIS_ERR_INVALID_ARG);
    assert(aegis_secoc_init(&tx, AEGIS_CAN_ID_THROTTLE, AEGIS_PROFILE_1, 128u, 1u, MASTER_KEY) == AEGIS_ERR_INVALID_ARG);
    assert(aegis_secoc_init(&tx, AEGIS_CAN_ID_THROTTLE, prof, 0u, 1u, MASTER_KEY) == AEGIS_OK);

    uint8_t payload[4] = {0x01, 0xA0, 0x01, 0x00}, frame[8], out[4];
    aegis_verify_info_t info;

    /* Valid round-trip + exact replay */
    assert(aegis_secoc_build_frame(&tx, payload, frame) == AEGIS_OK);
    assert(aegis_secoc_verify_frame(&rx, frame, out, &info) == AEGIS_OK);
    assert(memcmp(payload, out, 4u) == 0);
    assert(aegis_secoc_verify_frame(&rx, frame, out, &info) == AEGIS_ERR_REPLAY_EXACT);

    /* Cross-channel reflection fails */
    assert(aegis_secoc_verify_frame(&other_rx, frame, out, &info) == AEGIS_ERR_MAC_FAIL);

    /* All 64 single-bit flips on next frame rejected */
    assert(aegis_secoc_build_frame(&tx, payload, frame) == AEGIS_OK);
    for (int b = 0; b < 64; b++) {
        uint8_t bad[8];
        memcpy(bad, frame, 8u);
        bad[b / 8] ^= (uint8_t)(1u << (b % 8));
        assert(aegis_secoc_verify_frame(&rx, bad, out, &info) != AEGIS_OK);
    }
    assert(aegis_secoc_verify_frame(&rx, frame, out, &info) == AEGIS_OK);

    /* W-1 lost frames succeed, W lost frames exceed window */
    for (uint8_t i = 0; i < (uint8_t)(win - 1u); i++) {
        assert(aegis_secoc_build_frame(&tx, payload, frame) == AEGIS_OK);
    }
    assert(aegis_secoc_build_frame(&tx, payload, frame) == AEGIS_OK);
    assert(aegis_secoc_verify_frame(&rx, frame, out, &info) == AEGIS_OK);

    for (uint8_t i = 0; i < win; i++) {
        assert(aegis_secoc_build_frame(&tx, payload, frame) == AEGIS_OK);
    }
    assert(aegis_secoc_build_frame(&tx, payload, frame) == AEGIS_OK);
    assert(aegis_secoc_verify_frame(&rx, frame, out, &info) == AEGIS_ERR_WINDOW_EXCEEDED);
}

static void test_resync_and_rekey(void) {
    aegis_secoc_ctx_t tx, rx;
    assert(aegis_secoc_init(&tx, AEGIS_CAN_ID_THROTTLE, AEGIS_PROFILE_1, 0u, 1u, MASTER_KEY) == AEGIS_OK);
    assert(aegis_secoc_init(&rx, AEGIS_CAN_ID_THROTTLE, AEGIS_PROFILE_1, 0u, 0u, MASTER_KEY) == AEGIS_OK);

    const uint8_t salt[4] = {0xAA, 0xBB, 0xCC, 0xDD};
    assert(aegis_secoc_set_key_epoch(&tx, 2u, salt) == AEGIS_OK);
    assert(aegis_secoc_set_key_epoch(&tx, 1u, salt) == AEGIS_ERR_NON_MONOTONIC);

    uint8_t payload[4] = {0x02, 0x58, 0x01, 0x00}, frame[8], out[4];
    assert(aegis_secoc_build_frame(&tx, payload, frame) == AEGIS_OK);

    uint8_t nonce[8] = {1,2,3,4,5,6,7,8}, rfv[8], rke[8], rmac[8];
    assert(aegis_resync_build_response(&tx, nonce, rfv, rke, rmac) == AEGIS_OK);

    /* Wrong nonce rejected */
    uint8_t bad_nonce[8] = {9,2,3,4,5,6,7,8};
    uint64_t new_fv = 0; uint32_t p_ke = 0; uint8_t p_salt[4] = {0};
    assert(aegis_resync_verify_response(&rx, bad_nonce, rfv, rke, rmac, &new_fv, &p_ke, p_salt) == AEGIS_ERR_MAC_FAIL);

    /* Valid resync syncs FV and KeyEpoch */
    assert(aegis_resync_verify_response(&rx, nonce, rfv, rke, rmac, &new_fv, &p_ke, p_salt) == AEGIS_OK);
    assert(p_ke == 2u && memcmp(p_salt, salt, 4u) == 0);
    assert(aegis_secoc_set_key_epoch(&rx, p_ke, p_salt) == AEGIS_OK);

    assert(aegis_secoc_build_frame(&tx, payload, frame) == AEGIS_OK);
    assert(aegis_secoc_verify_frame(&rx, frame, out, NULL) == AEGIS_OK);
}

int main(void) {
    test_rfc4493_vectors();
    test_window_and_bitflips(AEGIS_PROFILE_1, 15u);
    test_window_and_bitflips(AEGIS_PROFILE_3, 7u);
    test_resync_and_rekey();
    puts("ALL AEGISBUS-SECOC HOST TESTS PASSED");
    return 0;
}