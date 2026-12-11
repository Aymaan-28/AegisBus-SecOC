#include "aegis_secoc.h"
#include <string.h>

static void put_be16(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)(v >> 8);
    dst[1] = (uint8_t)(v & 0xFFu);
}

static void put_be32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)((v >> 24) & 0xFFu);
    dst[1] = (uint8_t)((v >> 16) & 0xFFu);
    dst[2] = (uint8_t)((v >>  8) & 0xFFu);
    dst[3] = (uint8_t)(v & 0xFFu);
}

static uint32_t get_be32(const uint8_t *src) {
    return ((uint32_t)src[0] << 24) | ((uint32_t)src[1] << 16) |
           ((uint32_t)src[2] << 8)  |  (uint32_t)src[3];
}

static void put_be64(uint8_t *dst, uint64_t v) {
    for (int i = 7; i >= 0; i--) dst[7 - i] = (uint8_t)((v >> (i * 8)) & 0xFFu);
}

static uint64_t get_be64(const uint8_t *src) {
    uint64_t v = 0;
    for (unsigned i = 0; i < 8; i++) v = (v << 8) | (uint64_t)src[i];
    return v;
}

static void compute_secoc_mac(const aegis_secoc_ctx_t *ctx,
                              const uint8_t payload[4],
                              uint64_t full_fv,
                              uint8_t mac_out[16]) {
    uint8_t buf[14];
    put_be16(&buf[0], ctx->data_id);
    memcpy(&buf[2], payload, 4);
    put_be64(&buf[6], full_fv);
    aegis_cmac_compute(&ctx->secoc_key_ctx, buf, sizeof(buf), mac_out);
}

static void derive_channel_session_key(aegis_secoc_ctx_t *ctx, uint32_t key_epoch, const uint8_t salt[4]) {
    aegis_aes128_fn saved_fn = ctx->secoc_key_ctx.hw_encrypt;
    uint8_t label[16] = {'A','E','G','I','S','K', 0,0, 0,0,0,0, 0,0,0,0};
    put_be16(&label[6],  ctx->data_id);
    put_be32(&label[8],  key_epoch);
    memcpy(&label[12],   salt, 4);

    uint8_t k_secoc[16];
    aegis_cmac_compute(&ctx->master_ctx, label, sizeof(label), k_secoc);
    aegis_cmac_init(&ctx->secoc_key_ctx, k_secoc);
    ctx->secoc_key_ctx.hw_encrypt = saved_fn;
    ctx->key_epoch = key_epoch;
    memcpy(ctx->key_salt, salt, 4);
}

aegis_status_t aegis_secoc_init(aegis_secoc_ctx_t *ctx,
                                uint16_t data_id,
                                aegis_profile_t profile,
                                uint8_t max_window,
                                uint32_t initial_boot_epoch,
                                const uint8_t master_key[16]) {
    if (!ctx || !master_key) return AEGIS_ERR_INVALID_ARG;
    if (profile == AEGIS_PROFILE_1) {
        if (max_window == 0u) max_window = 15u;
        if (max_window > 127u) return AEGIS_ERR_INVALID_ARG;
    } else if (profile == AEGIS_PROFILE_3) {
        if (max_window == 0u) max_window = 7u;
        if (max_window > 7u) return AEGIS_ERR_INVALID_ARG;
    } else {
        return AEGIS_ERR_INVALID_ARG;
    }

    ctx->data_id    = data_id;
    ctx->profile    = profile;
    ctx->max_window = max_window;
    ctx->last_fv    = aegis_make_fv(initial_boot_epoch, 0u);

    aegis_cmac_init(&ctx->master_ctx, master_key);

    static const uint8_t label_resync[16] = "AEGIS_RESYNC_V4\x01";
    uint8_t k_resync[16];
    aegis_cmac_compute(&ctx->master_ctx, label_resync, sizeof(label_resync), k_resync);
    aegis_cmac_init(&ctx->resync_key_ctx, k_resync);

    static const uint8_t zero_salt[4] = {0, 0, 0, 0};
    derive_channel_session_key(ctx, 1u, zero_salt);
    return AEGIS_OK;
}

aegis_status_t aegis_secoc_set_key_epoch(aegis_secoc_ctx_t *ctx,
                                         uint32_t new_key_epoch,
                                         const uint8_t salt[4]) {
    if (!ctx || !salt || new_key_epoch == 0u) return AEGIS_ERR_INVALID_ARG;
    if (new_key_epoch < ctx->key_epoch) return AEGIS_ERR_NON_MONOTONIC;
    derive_channel_session_key(ctx, new_key_epoch, salt);
    return AEGIS_OK;
}

aegis_status_t aegis_secoc_build_frame(aegis_secoc_ctx_t *ctx,
                                       const uint8_t payload[4],
                                       uint8_t frame_out[8]) {
    if (!ctx || !payload || !frame_out) return AEGIS_ERR_INVALID_ARG;

    ctx->last_fv += 1u;
    uint8_t mac[16];
    compute_secoc_mac(ctx, payload, ctx->last_fv, mac);
    memcpy(&frame_out[0], payload, 4);

    if (ctx->profile == AEGIS_PROFILE_1) {
        frame_out[4] = (uint8_t)(ctx->last_fv & 0xFFu);
        frame_out[5] = mac[0];
        frame_out[6] = mac[1];
        frame_out[7] = mac[2];
    } else {
        uint8_t fv4 = (uint8_t)(ctx->last_fv & 0x0Fu);
        frame_out[4] = (uint8_t)(((uint32_t)fv4 << 4) | (((uint32_t)mac[0] >> 4) & 0x0Fu));
        frame_out[5] = (uint8_t)(((mac[0] & 0x0Fu) << 4) | ((mac[1] >> 4) & 0x0Fu));
        frame_out[6] = (uint8_t)(((mac[1] & 0x0Fu) << 4) | ((mac[2] >> 4) & 0x0Fu));
        frame_out[7] = (uint8_t)(((mac[2] & 0x0Fu) << 4) | ((mac[3] >> 4) & 0x0Fu));
    }
    return AEGIS_OK;
}

aegis_status_t aegis_secoc_verify_frame(aegis_secoc_ctx_t *ctx,
                                        const uint8_t frame_in[8],
                                        uint8_t payload_out[4],
                                        aegis_verify_info_t *info_out) {
    if (!ctx || !frame_in) return AEGIS_ERR_INVALID_ARG;

    const uint8_t *payload = &frame_in[0];
    uint8_t wire_frag = (ctx->profile == AEGIS_PROFILE_1) ? frame_in[4] : (uint8_t)((frame_in[4] >> 4) & 0x0Fu);
    uint8_t mask      = (ctx->profile == AEGIS_PROFILE_1) ? 0xFFu : 0x0Fu;

    uint8_t last_frag = (uint8_t)(ctx->last_fv & mask);
    uint8_t delta     = (uint8_t)((wire_frag - last_frag) & mask);

    if (info_out) {
        info_out->expected_fv_base = ctx->last_fv;
        info_out->wire_fv_frag     = wire_frag;
        info_out->delta            = delta;
        info_out->candidate_fv     = ctx->last_fv + (uint64_t)delta;
    }

    if (delta == 0u)             return AEGIS_ERR_REPLAY_EXACT;
    if (delta > ctx->max_window) return AEGIS_ERR_WINDOW_EXCEEDED;

    uint64_t candidate_fv = ctx->last_fv + (uint64_t)delta;
    uint8_t computed_mac[16];
    compute_secoc_mac(ctx, payload, candidate_fv, computed_mac);

    bool mac_ok;
    if (ctx->profile == AEGIS_PROFILE_1) {
        mac_ok = aegis_ct_equal(&frame_in[5], computed_mac, 3u);
    } else {
        uint8_t rx_mac[4], exp_mac[4];
        rx_mac[0]  = (uint8_t)(((frame_in[4] & 0x0Fu) << 4) | ((frame_in[5] >> 4) & 0x0Fu));
        rx_mac[1]  = (uint8_t)(((frame_in[5] & 0x0Fu) << 4) | ((frame_in[6] >> 4) & 0x0Fu));
        rx_mac[2]  = (uint8_t)(((frame_in[6] & 0x0Fu) << 4) | ((frame_in[7] >> 4) & 0x0Fu));
        rx_mac[3]  = (uint8_t)((frame_in[7] & 0x0Fu) << 4);
        exp_mac[0] = computed_mac[0];
        exp_mac[1] = computed_mac[1];
        exp_mac[2] = computed_mac[2];
        exp_mac[3] = (uint8_t)(computed_mac[3] & 0xF0u);
        mac_ok = aegis_ct_equal(rx_mac, exp_mac, 4u);
    }

    if (!mac_ok) return AEGIS_ERR_MAC_FAIL;

    ctx->last_fv = candidate_fv;
    if (payload_out) memcpy(payload_out, payload, 4);
    return AEGIS_OK;
}

/* Authenticated Resync MAC Input (26 bytes):
 * Tag(2B) || ChallengeNonce(8B) || FullFV_64(8B) || KeyEpoch_32(4B) || KeySalt(4B) */
static void compute_resync_mac(const aegis_secoc_ctx_t *ctx,
                               const uint8_t challenge_nonce[8],
                               uint64_t full_fv,
                               uint32_t key_epoch,
                               const uint8_t salt[4],
                               uint8_t mac_out[16]) {
    uint8_t buf[26];
    put_be16(&buf[0], AEGIS_CAN_ID_RESYNC_RESP_MAC);
    memcpy(&buf[2], challenge_nonce, 8);
    put_be64(&buf[10], full_fv);
    put_be32(&buf[18], key_epoch);
    memcpy(&buf[22], salt, 4);
    aegis_cmac_compute(&ctx->resync_key_ctx, buf, sizeof(buf), mac_out);
}

aegis_status_t aegis_resync_build_response(const aegis_secoc_ctx_t *ctx,
                                           const uint8_t challenge_nonce[8],
                                           uint8_t resp_fv_frame[8],
                                           uint8_t resp_ke_frame[8],
                                           uint8_t resp_mac_frame[8]) {
    if (!ctx || !challenge_nonce || !resp_fv_frame || !resp_ke_frame || !resp_mac_frame) {
        return AEGIS_ERR_INVALID_ARG;
    }
    uint8_t full_mac[16];
    put_be64(resp_fv_frame, ctx->last_fv);
    put_be32(&resp_ke_frame[0], ctx->key_epoch);
    memcpy(&resp_ke_frame[4], ctx->key_salt, 4);
    compute_resync_mac(ctx, challenge_nonce, ctx->last_fv, ctx->key_epoch, ctx->key_salt, full_mac);
    memcpy(resp_mac_frame, full_mac, 8);
    return AEGIS_OK;
}

aegis_status_t aegis_resync_verify_response(aegis_secoc_ctx_t *ctx,
                                            const uint8_t challenge_nonce[8],
                                            const uint8_t resp_fv_frame[8],
                                            const uint8_t resp_ke_frame[8],
                                            const uint8_t resp_mac_frame[8],
                                            uint64_t *new_fv_out,
                                            uint32_t *peer_ke_out,
                                            uint8_t   peer_salt_out[4]) {
    if (!ctx || !challenge_nonce || !resp_fv_frame || !resp_ke_frame || !resp_mac_frame) {
        return AEGIS_ERR_INVALID_ARG;
    }
    uint64_t proposed_fv = get_be64(resp_fv_frame);
    uint32_t peer_ke     = get_be32(&resp_ke_frame[0]);
    const uint8_t *salt  = &resp_ke_frame[4];

    if (proposed_fv < ctx->last_fv) return AEGIS_ERR_NON_MONOTONIC;
    if (peer_ke < ctx->key_epoch)   return AEGIS_ERR_NON_MONOTONIC;

    uint8_t expected_mac[16];
    compute_resync_mac(ctx, challenge_nonce, proposed_fv, peer_ke, salt, expected_mac);
    if (!aegis_ct_equal(resp_mac_frame, expected_mac, 8u)) return AEGIS_ERR_MAC_FAIL;

    ctx->last_fv = proposed_fv;
    if (new_fv_out)    *new_fv_out = proposed_fv;
    if (peer_ke_out)   *peer_ke_out = peer_ke;
    if (peer_salt_out) memcpy(peer_salt_out, salt, 4);
    return AEGIS_OK;
}

void aegis_rekey_compute_mac(const aegis_cmac_ctx_t *resync_key_ctx,
                             uint16_t tag_id,
                             uint32_t new_key_epoch,
                             const uint8_t salt[4],
                             uint8_t mac8_out[8]) {
    uint8_t buf[10];
    put_be16(&buf[0], tag_id);
    put_be32(&buf[2], new_key_epoch);
    memcpy(&buf[6], salt, 4);
    uint8_t full[16];
    aegis_cmac_compute(resync_key_ctx, buf, sizeof(buf), full);
    memcpy(mac8_out, full, 8);
}
void aegis_secoc_set_aes_backend(aegis_secoc_ctx_t *ctx, aegis_aes128_fn fn) {
    if (!ctx) return;
    ctx->master_ctx.hw_encrypt     = fn;
    ctx->secoc_key_ctx.hw_encrypt  = fn;
    ctx->resync_key_ctx.hw_encrypt = fn;
}