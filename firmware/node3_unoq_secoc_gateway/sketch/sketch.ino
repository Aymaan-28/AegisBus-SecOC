#include <Arduino.h>
#include <CAN.h>
#include <Arduino_LED_Matrix.h>
#include <Arduino_RouterBridge.h>
#include <zephyr/kernel.h>
#include <zephyr/random/random.h>
#include <stm32u585xx.h>
#include <stdio.h>
#include <string.h>
#include "aegis_secoc.h"
#include "aegis_secrets.h"

#define ACTUATOR_PWM_PIN 6
#define LAT_BUF_SIZE     512

enum MatrixState { MX_NONE = 0, MX_PASS, MX_ATTACK, MX_RESYNC, MX_FAILSAFE };

struct LatBucket {
    uint32_t samples[LAT_BUF_SIZE];
    uint32_t count;
    uint32_t min_ns;
    uint32_t max_ns;
    uint64_t sum_ns;
};

struct ChannelRuntime {
    uint16_t          can_id;
    const char       *name;
    aegis_secoc_ctx_t ctx;
    uint32_t          last_valid_ms;
    uint32_t          last_resync_tx_ms;
    uint32_t          desync_start_ms;
    bool              saw_fail_since_ok;
    bool              has_valid_rx;
    uint32_t          consec_failures;
    uint32_t          consec_valid;
    bool              faulted;
};

struct Stats {
    uint32_t total_rx;
    uint32_t valid_ok;
    uint32_t err_replay_exact;
    uint32_t err_window;
    uint32_t err_mac_fail;
    uint32_t err_unauth_id;
    uint32_t resync_triggered;
    uint32_t resync_succeeded;
    uint32_t rekey_count;
    uint32_t last_resync_ms;
    uint32_t frames_this_sec;
    float    bus_load_pct;
    int16_t  steer_d10;
    uint16_t throttle;
    uint16_t brake;
    uint16_t bms_v10;
    uint8_t  bms_temp;
    LatBucket lat_pass;
    LatBucket lat_mac_fail;
    LatBucket lat_fastpath;
};

#ifndef AEGIS_MASTER_KEY_BYTES
#error "Create aegis_secrets.h from aegis_secrets.example.h and provision a fresh 16-byte key."
#endif
#ifdef AEGIS_MASTER_KEY_IS_PLACEHOLDER
#error "Replace the example placeholder key before building firmware."
#endif
static const uint8_t MASTER_KEY[16] = AEGIS_MASTER_KEY_BYTES;

/* =========================================================================
 * STM32U585 HARDWARE AES-128 SILICON ENGINE (Activated on-demand via 'H')
 * ========================================================================= */
static uint8_t hw_aes_loaded_key[16] = {0};
static bool    hw_aes_key_valid      = false;
static bool    hw_aes_inited         = false;
static bool    hw_aes_self_tested    = false;
static bool    use_hw_aes            = false;

static inline uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
}

static inline void store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)(v & 0xFFu);
}

void stm32u5_hw_aes_init() {
    RCC->AHB2ENR1 |= RCC_AHB2ENR1_AESEN;
    volatile uint32_t dummy = RCC->AHB2ENR1; /* Mandatory 2-cycle RCC delay per RM0456! */
    (void)dummy;
    __DSB();
    AES->CR = AES_CR_IPRST;
    __DSB();
    AES->CR = 0;
    uint32_t guard = 20000;
    while ((AES->SR & AES_SR_BUSY) && --guard) {}
    hw_aes_key_valid = false;
    hw_aes_inited    = true;
}

void stm32u5_hw_aes128_encrypt(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]) {
    if (!hw_aes_key_valid || memcmp(hw_aes_loaded_key, key, 16) != 0) {
        AES->CR &= ~AES_CR_EN;
        uint32_t g1 = 10000;
        while ((AES->SR & AES_SR_BUSY) && --g1) {}
        AES->CR    = 0;
        AES->KEYR3 = load_be32(&key[0]);
        AES->KEYR2 = load_be32(&key[4]);
        AES->KEYR1 = load_be32(&key[8]);
        AES->KEYR0 = load_be32(&key[12]);
        uint32_t g2 = 10000;
        while (!(AES->SR & AES_SR_KEYVALID) && --g2) {}
        AES->CR |= AES_CR_EN;
        memcpy(hw_aes_loaded_key, key, 16);
        hw_aes_key_valid = true;
    }

    AES->DINR = load_be32(&in[0]);
    AES->DINR = load_be32(&in[4]);
    AES->DINR = load_be32(&in[8]);
    AES->DINR = load_be32(&in[12]);

    uint32_t g3 = 10000;
    while (!(AES->SR & AES_SR_CCF) && --g3) {}

    store_be32(&out[0],  AES->DOUTR);
    store_be32(&out[4],  AES->DOUTR);
    store_be32(&out[8],  AES->DOUTR);
    store_be32(&out[12], AES->DOUTR);
    AES->ICR = AES_ICR_CCF;
}

bool run_nist_cmac_post(aegis_aes128_fn backend) {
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
    aegis_cmac_set_backend(&ctx, backend);

    bool ok = true;
    aegis_cmac_compute(&ctx, msg, 0,  mac); ok &= aegis_ct_equal(mac, exp0,  16);
    aegis_cmac_compute(&ctx, msg, 16, mac); ok &= aegis_ct_equal(mac, exp16, 16);
    aegis_cmac_compute(&ctx, msg, 40, mac); ok &= aegis_ct_equal(mac, exp40, 16);
    aegis_cmac_compute(&ctx, msg, 64, mac); ok &= aegis_ct_equal(mac, exp64, 16);
    return ok;
}

/* =========================================================================
 * LED MATRIX, BRIDGE & GATEWAY STATE
 * ========================================================================= */
Arduino_LED_Matrix matrix;
static uint8_t ICON_PASS[104] = {
    0,0,0,0,0,0,0,0,0,0,0,0,0,  0,0,0,0,0,0,0,0,0,0,7,0,0,
    0,0,0,0,0,0,0,0,0,7,7,0,0,  0,0,7,0,0,0,0,0,7,7,0,0,0,
    0,0,7,7,0,0,0,7,7,0,0,0,0,  0,0,0,7,7,0,7,7,0,0,0,0,0,
    0,0,0,0,7,7,7,0,0,0,0,0,0,  0,0,0,0,0,7,0,0,0,0,0,0,0
};
static uint8_t ICON_ATTACK[104] = {
    7,0,0,0,0,0,0,0,0,0,0,0,7,  0,0,0,7,0,0,0,0,0,7,0,0,0,
    0,0,0,0,7,0,0,0,7,0,0,0,0,  0,0,0,0,0,7,0,7,0,0,0,0,0,
    0,0,0,0,0,0,7,0,0,0,0,0,0,  0,0,0,0,0,7,0,7,0,0,0,0,0,
    0,0,0,0,7,0,0,0,7,0,0,0,0,  7,0,0,7,0,0,0,0,0,7,0,0,7
};
static uint8_t ICON_RESYNC[104] = {
    0,0,0,0,0,0,0,0,0,0,0,0,0,  0,0,0,7,0,0,0,0,0,7,0,0,0,
    0,0,7,0,0,0,0,0,0,0,7,0,0,  0,7,7,7,7,7,7,7,7,7,7,7,0,
    0,7,7,7,7,7,7,7,7,7,7,7,0,  0,0,7,0,0,0,0,0,0,0,7,0,0,
    0,0,0,7,0,0,0,0,0,7,0,0,0,  0,0,0,0,0,0,0,0,0,0,0,0,0
};
static uint8_t ICON_FAILSAFE[104] = {
    7,7,7,7,7,7,7,7,7,7,7,7,7,  7,0,0,0,0,7,7,7,0,0,0,0,7,
    7,0,0,0,0,7,7,7,0,0,0,0,7,  7,0,0,0,0,7,7,7,0,0,0,0,7,
    7,0,0,0,0,0,7,0,0,0,0,0,7,  7,0,0,0,0,0,0,0,0,0,0,0,7,
    7,0,0,0,0,0,7,0,0,0,0,0,7,  7,7,7,7,7,7,7,7,7,7,7,7,7
};

MatrixState current_mx_state  = MX_NONE;
uint32_t attack_icon_until_ms = 0;

bool bridge_ready = false;
volatile char pending_bridge_cmd = 0;

ChannelRuntime channels[AEGIS_NUM_CHANNELS];
aegis_profile_t current_profile = AEGIS_PROFILE_1;
bool atomic_verify_mode = true;
uint32_t current_key_epoch = 1;
uint8_t  current_key_salt[4] = {0, 0, 0, 0};
uint32_t resync_start_cyc = 0;
uint32_t last_unauth_emit_ms = 0;

const uint32_t RESYNC_SILENT_MS      = 600;
const uint32_t RESYNC_COOLDOWN_MS    = 1800;
const uint32_t HANDSHAKE_TIMEOUT     = 300;
const uint32_t FAILSAFE_LIMIT        = 35;
const uint32_t RECOVERY_VALID_FRAMES = 5;
const uint32_t THROTTLE_TIMEOUT_MS   = 250;

bool     failsafe_locked = false;
uint32_t ids_win_ms = 0, ids_fails_sec = 0, ids_flood_alerts = 0;
uint32_t last_auto_rekey_ms = 0;
uint32_t last_drop_emit_ms = 0;
uint32_t last_summary_ms = 0, last_busload_ms = 0;

bool     resync_pending  = false;
uint32_t resync_start_ms = 0;
uint8_t  resync_ch_idx   = 0;
uint8_t  pending_nonce[8] = {0};
uint8_t  resp_fv_buf[8]   = {0};
uint8_t  resp_ke_buf[8]   = {0};
bool     got_resp_fv      = false;
bool     got_resp_ke      = false;

bool     rekey_pending     = false;
uint32_t rekey_tx_ms       = 0;
uint8_t  rekey_retries     = 0;
uint32_t pending_key_epoch = 0;
uint8_t  pending_salt[4]   = {0};

Stats stats;

void log_msg(const char *s) {
    Monitor.println(s);
}

void update_matrix_state(enum MatrixState st) {
    if (st == current_mx_state) return;
    current_mx_state = st;
    if      (st == MX_PASS)     matrix.draw(ICON_PASS);
    else if (st == MX_ATTACK)   matrix.draw(ICON_ATTACK);
    else if (st == MX_RESYNC)   matrix.draw(ICON_RESYNC);
    else if (st == MX_FAILSAFE) matrix.draw(ICON_FAILSAFE);
}

void bucket_reset(struct LatBucket *b) { b->count = 0; b->min_ns = 0xFFFFFFFFu; b->max_ns = 0; b->sum_ns = 0; }
void bucket_add(struct LatBucket *b, uint32_t ns) {
    if (ns < b->min_ns) b->min_ns = ns;
    if (ns > b->max_ns) b->max_ns = ns;
    b->sum_ns += ns;
    b->samples[b->count % LAT_BUF_SIZE] = ns;
    b->count++;
}

uint32_t bucket_pct_ns(const struct LatBucket *b, uint32_t pct) {
    if (b->count == 0) return 0;
    uint32_t n = (b->count < LAT_BUF_SIZE) ? b->count : LAT_BUF_SIZE;
    uint32_t tmp[LAT_BUF_SIZE];
    memcpy(tmp, b->samples, n * sizeof(uint32_t));
    for (uint32_t i = 1; i < n; i++) {
        uint32_t key = tmp[i];
        int32_t j = (int32_t)i - 1;
        while (j >= 0 && tmp[j] > key) { tmp[j + 1] = tmp[j]; j--; }
        tmp[j + 1] = key;
    }
    uint32_t idx = (n * pct) / 100u;
    if (idx >= n) idx = n - 1u;
    return tmp[idx];
}

void reset_stats() {
    /* A telemetry reset must never clear an active channel fault or safety latch. */
    memset(&stats, 0, sizeof(stats));
    bucket_reset(&stats.lat_pass);
    bucket_reset(&stats.lat_mac_fail);
    bucket_reset(&stats.lat_fastpath);
    ids_flood_alerts = 0;
}

void apply_aes_backend_all_channels() {
    aegis_aes128_fn fn = (use_hw_aes && hw_aes_self_tested) ? stm32u5_hw_aes128_encrypt : NULL;
    for (int i = 0; i < (int)AEGIS_NUM_CHANNELS; i++) {
        aegis_secoc_set_aes_backend(&channels[i].ctx, fn);
    }
}

void init_channels(bool reset_key_state) {
    static const uint16_t ids[AEGIS_NUM_CHANNELS]   = {AEGIS_CAN_ID_STEERING, AEGIS_CAN_ID_THROTTLE, AEGIS_CAN_ID_BRAKE, AEGIS_CAN_ID_BMS};
    static const char    *names[AEGIS_NUM_CHANNELS] = {"STEERING", "THROTTLE", "BRAKE", "BMS"};

    if (reset_key_state) {
        current_key_epoch = 1;
        memset(current_key_salt, 0, sizeof(current_key_salt));
    }
    uint32_t now = millis();
    for (int i = 0; i < (int)AEGIS_NUM_CHANNELS; i++) {
        /* Profile changes rebuild the context but must not rewind the receiver FV. */
        uint64_t retained_fv = reset_key_state ? 0u : channels[i].ctx.last_fv;
        channels[i].can_id = ids[i];
        channels[i].name = names[i];
        if (reset_key_state) {
            channels[i].last_valid_ms = now;
            channels[i].last_resync_tx_ms = 0;
            channels[i].desync_start_ms = 0;
            channels[i].saw_fail_since_ok = false;
            channels[i].has_valid_rx = false;
            channels[i].consec_failures = 0;
            channels[i].consec_valid = 0;
            channels[i].faulted = false;
        }
        aegis_secoc_init(&channels[i].ctx, ids[i], current_profile, 0, 0u, MASTER_KEY);
        aegis_secoc_set_key_epoch(&channels[i].ctx, current_key_epoch, current_key_salt);
        if (!reset_key_state) channels[i].ctx.last_fv = retained_fv;
    }
    if (reset_key_state) failsafe_locked = false;
    apply_aes_backend_all_channels();
}

bool any_channel_faulted() {
    for (int i = 0; i < (int)AEGIS_NUM_CHANNELS; i++) {
        if (channels[i].faulted) return true;
    }
    return false;
}

/* Compact JSON (< 190 bytes!) so RouterBridge MsgPack NEVER overflows! */
void emit_soc_event(const char *type, uint16_t can_id, const char *ch_name, const char *reason, uint32_t lat_ns, uint8_t frag, uint8_t delta) {
    if (!bridge_ready) return;
    char buf[190];
    snprintf(buf, sizeof(buf),
             "{\"t\":\"%s\",\"id\":\"0x%03X\",\"ch\":\"%s\",\"rs\":\"%s\",\"lu\":%.2f,\"fg\":%u,\"dl\":%u}",
             type, can_id, ch_name, reason, lat_ns / 1000.0f, frag, delta);
    Bridge.notify("soc_msg", String(buf));
}

void emit_soc_summary() {
    if (!bridge_ready) return;
    uint32_t p50 = bucket_pct_ns(&stats.lat_pass, 50);
    uint32_t p99 = bucket_pct_ns(&stats.lat_pass, 99);
    uint32_t fp  = stats.lat_fastpath.count ? (uint32_t)(stats.lat_fastpath.sum_ns / stats.lat_fastpath.count) : 0;
    char buf[210];
    snprintf(buf, sizeof(buf),
             "{\"t\":\"S\",\"p\":%d,\"a\":%d,\"h\":%d,\"k\":%lu,\"ok\":%lu,\"rp\":%lu,\"wn\":%lu,\"mc\":%lu,\"ui\":%lu,\"ro\":%lu,\"rk\":%lu,\"fl\":%lu,\"fs\":%d,\"bl\":%.1f,\"p50\":%.2f,\"p99\":%.2f,\"fp\":%.2f,\"st\":%d,\"th\":%u,\"br\":%u,\"v\":%u,\"tp\":%u}",
             (int)current_profile, atomic_verify_mode ? 1 : 0, use_hw_aes ? 1 : 0, (unsigned long)current_key_epoch,
             (unsigned long)stats.valid_ok, (unsigned long)stats.err_replay_exact, (unsigned long)stats.err_window,
             (unsigned long)stats.err_mac_fail, (unsigned long)stats.err_unauth_id, (unsigned long)stats.resync_succeeded,
             (unsigned long)stats.rekey_count, (unsigned long)ids_flood_alerts, failsafe_locked ? 1 : 0,
             stats.bus_load_pct, p50 / 1000.0f, p99 / 1000.0f, fp / 1000.0f,
             (int)stats.steer_d10, stats.throttle, stats.brake, stats.bms_v10, stats.bms_temp);
    Bridge.notify("soc_msg", String(buf));
}

void send_resync_challenge(uint8_t ch_idx) {
    pending_nonce[0] = ch_idx;
    if (sys_csrand_get(&pending_nonce[1], 7) != 0) {
        log_msg("[RESYNC] TRNG unavailable; challenge not sent");
        return;
    }
    CanMsg chall(CanStandardId(AEGIS_CAN_ID_RESYNC_CHALL), 8, pending_nonce);
    resync_start_cyc = k_cycle_get_32();
    CAN.write(chall);
    resync_pending  = true;
    resync_start_ms = millis();
    resync_ch_idx   = ch_idx;
    got_resp_fv     = false;
    got_resp_ke     = false;
    channels[ch_idx].last_resync_tx_ms = resync_start_ms;
    stats.resync_triggered++;
    if (!failsafe_locked) update_matrix_state(MX_RESYNC);
}

void transmit_rekey_frames() {
    uint8_t cmd_frame[8] = {
        (uint8_t)(pending_key_epoch >> 24), (uint8_t)(pending_key_epoch >> 16),
        (uint8_t)(pending_key_epoch >> 8),  (uint8_t)(pending_key_epoch & 0xFF),
        pending_salt[0], pending_salt[1], pending_salt[2], pending_salt[3]
    };
    uint8_t mac_frame[8];
    aegis_rekey_compute_mac(&channels[0].ctx.resync_key_ctx, AEGIS_CAN_ID_REKEY_MAC,
                            pending_key_epoch, pending_salt, mac_frame);
    CanMsg f1(CanStandardId(AEGIS_CAN_ID_REKEY_CMD), 8, cmd_frame);
    CanMsg f2(CanStandardId(AEGIS_CAN_ID_REKEY_MAC), 8, mac_frame);
    CAN.write(f1);
    delay(2);
    CAN.write(f2);
    rekey_tx_ms = millis();
}

void initiate_live_rekey() {
    if (rekey_pending) return;
    if (current_key_epoch == UINT32_MAX) {
        log_msg("[REKEY] KeyEpoch exhausted; refusing wrap-around");
        return;
    }
    pending_key_epoch = current_key_epoch + 1u;
    if (sys_csrand_get(pending_salt, sizeof(pending_salt)) != 0) {
        log_msg("[REKEY] TRNG unavailable; key rotation not started");
        return;
    }
    rekey_pending = true;
    rekey_retries = 0;
    transmit_rekey_frames();
    if (!failsafe_locked) update_matrix_state(MX_RESYNC);
}

int find_channel(uint16_t id) {
    for (int i = 0; i < (int)AEGIS_NUM_CHANNELS; i++) {
        if (channels[i].can_id == id) return i;
    }
    return -1;
}

bool on_bridge_cmd(String cmd) {
    if (cmd.length() > 0) pending_bridge_cmd = cmd.charAt(0);
    return true;
}

void enable_hw_aes_on_demand() {
    if (!hw_aes_inited) {
        log_msg("[HW-AES] Initializing STM32U585 AES peripheral...");
        stm32u5_hw_aes_init();
        hw_aes_self_tested = run_nist_cmac_post(stm32u5_hw_aes128_encrypt);
        log_msg(hw_aes_self_tested ? "[HW-AES] NIST SP 800-38B (RFC 4493): 4/4 PASSED!"
                                   : "[HW-AES] NIST check FAILED -> staying on SW AES!");
    }
    if (hw_aes_self_tested) {
        use_hw_aes = true;
        apply_aes_backend_all_channels();
        reset_stats();
        log_msg("[HW-AES] ACTIVE! Measuring STM32U585 Silicon Latency...");
    }
}

void process_command(char c) {
    if      (c == 'z') { reset_stats(); log_msg("[CMD] Stats Reset"); }
    else if (c == '1') { current_profile = AEGIS_PROFILE_1; init_channels(false); reset_stats(); log_msg("[CMD] Profile 1 (gateway; match ECU profile)"); }
    else if (c == '3') { current_profile = AEGIS_PROFILE_3; init_channels(false); reset_stats(); log_msg("[CMD] Profile 3 (gateway; match ECU profile)"); }
    else if (c == 'A') { atomic_verify_mode = true;  reset_stats(); log_msg("[CMD] ATOMIC IRQ-Lock ON"); }
    else if (c == 'R') { atomic_verify_mode = false; reset_stats(); log_msg("[CMD] PREEMPTIBLE RTOS"); }
    else if (c == 'H') { enable_hw_aes_on_demand(); }
    else if (c == 'W') { use_hw_aes = false; apply_aes_backend_all_channels(); reset_stats(); log_msg("[CMD] SW AES-128 Active"); }
    else if (c == 'K') { initiate_live_rekey(); log_msg("[CMD] Live REKEY triggered!"); }
}

void setup() {
    pinMode(LED_BUILTIN, OUTPUT);
    pinMode(ACTUATOR_PWM_PIN, OUTPUT);
    analogWrite(ACTUATOR_PWM_PIN, 0);

    /* 1. Start Bridge & App Lab Monitor FIRST (never blocked by HW registers!) */
    bridge_ready = Bridge.begin();
    Monitor.begin(115200);
    delay(300);

    log_msg("\n*** AEGISBUS-SECOC v5.1: UNO Q DUAL-PROCESSOR APPLIANCE ***");
    if (bridge_ready) {
        Bridge.provide("aegis_cmd", on_bridge_cmd);
        log_msg("[BRIDGE] RouterBridge to Debian Linux READY!");
    } else {
        log_msg("[BRIDGE] Warning: Bridge.begin() returned false");
    }

    /* 2. Boot NIST Self-Test on SW AES (always safe) */
    bool sw_ok = run_nist_cmac_post(NULL);
    log_msg(sw_ok ? "[POST] SW AES-128-CMAC (NIST RFC 4493): 4/4 PASSED!" : "[POST] SW AES FAILED!");

    /* 3. LED Matrix */
    matrix.begin();
    matrix.setGrayscaleBits(3);
    matrix.clear();
    update_matrix_state(MX_RESYNC);

    /* 4. CAN Bus @ 500 kbps */
    reset_stats();
    init_channels(true);
    if (CAN.begin(CanBitRate::BR_500k)) {
        log_msg("[CAN] FDCAN1 @ 500 kbps READY! Click 'HW AES Silicon' in Web UI to test HW AES!");
    } else {
        log_msg("[CAN] ERROR: CAN.begin failed!");
    }

    ids_win_ms = last_summary_ms = last_busload_ms = millis();
  enable_hw_aes_on_demand();
}

void loop() {
    while (Monitor.available()) process_command((char)Monitor.read());
    if (pending_bridge_cmd != 0) {
        char bc = pending_bridge_cmd;
        pending_bridge_cmd = 0;
        process_command(bc);
    }

    uint32_t now = millis();

    if (resync_pending && (now - resync_start_ms >= HANDSHAKE_TIMEOUT)) {
        resync_pending = false; got_resp_fv = false; got_resp_ke = false;
    }
    if (rekey_pending && (now - rekey_tx_ms >= HANDSHAKE_TIMEOUT)) {
        if (rekey_retries < 2) { rekey_retries++; transmit_rekey_frames(); }
        else { rekey_pending = false; emit_soc_event("DROP", AEGIS_CAN_ID_REKEY_ACK, "ALL", "REKEY_TIMEOUT", 0, 0, 0); }
    }

    if (now - ids_win_ms >= 1000) { ids_win_ms = now; ids_fails_sec = 0; }
    if (now - last_busload_ms >= 500) {
        stats.bus_load_pct = (stats.frames_this_sec / 2000.0f) * 100.0f;
        stats.frames_this_sec = 0;
        last_busload_ms = now;
    }

    while (CAN.available()) {
        CanMsg const msg = CAN.read();
        uint32_t t0_id = k_cycle_get_32();
        uint32_t raw_id = (uint32_t)msg.id;
        bool is_std_id = ((raw_id & ~0x7FFu) == 0u);
        uint16_t id = (uint16_t)(raw_id & 0x7FFu);
        stats.total_rx++;
        stats.frames_this_sec++;
        if (!is_std_id) {
            uint32_t id_dt_ns = k_cyc_to_ns_near32(k_cycle_get_32() - t0_id);
            stats.err_unauth_id++;
            attack_icon_until_ms = millis() + 600;
            if (!failsafe_locked) update_matrix_state(MX_ATTACK);
            uint32_t rx_ms = millis();
            if (rx_ms - last_unauth_emit_ms >= 250u) {
                last_unauth_emit_ms = rx_ms;
                emit_soc_event("DROP", id, "EXT_ID", "UNAUTH_EXT_ID", id_dt_ns, 0, 0);
            }
            continue;
        }

        if (id == AEGIS_CAN_ID_REKEY_ACK && rekey_pending && msg.data_length == 8) {
            uint8_t exp_ack[8];
            aegis_rekey_compute_mac(&channels[0].ctx.resync_key_ctx, AEGIS_CAN_ID_REKEY_ACK,
                                    pending_key_epoch, pending_salt, exp_ack);
            if (aegis_ct_equal(msg.data, exp_ack, 8)) {
                rekey_pending = false;
                for (int i = 0; i < (int)AEGIS_NUM_CHANNELS; i++) {
                    aegis_secoc_set_key_epoch(&channels[i].ctx, pending_key_epoch, pending_salt);
                }
                current_key_epoch = pending_key_epoch;
                memcpy(current_key_salt, pending_salt, sizeof(current_key_salt));
                stats.rekey_count++;
                update_matrix_state(failsafe_locked ? MX_FAILSAFE : MX_PASS);
                emit_soc_event("REKEY_OK", id, "ALL", "KEYS_ROTATED", 0, 0, 0);
            }
            continue;
        }

        if (id == AEGIS_CAN_ID_RESYNC_RESP_FV && resync_pending && msg.data_length == 8) {
            memcpy(resp_fv_buf, msg.data, 8); got_resp_fv = true; continue;
        }
        if (id == AEGIS_CAN_ID_RESYNC_RESP_KE && resync_pending && msg.data_length == 8) {
            memcpy(resp_ke_buf, msg.data, 8); got_resp_ke = true; continue;
        }
        if (id == AEGIS_CAN_ID_RESYNC_RESP_MAC && resync_pending && got_resp_fv && got_resp_ke && msg.data_length == 8) {
            ChannelRuntime &ch = channels[resync_ch_idx];
            uint64_t new_fv = 0; uint32_t peer_ke = 0; uint8_t peer_salt[4] = {0};
            aegis_status_t rst = aegis_resync_verify_response(&ch.ctx, pending_nonce,
                                                              resp_fv_buf, resp_ke_buf, msg.data,
                                                              &new_fv, &peer_ke, peer_salt);
            resync_pending = false; got_resp_fv = false; got_resp_ke = false;
            if (rst == AEGIS_OK) {
                uint32_t resync_rtt_ns = k_cyc_to_ns_near32(k_cycle_get_32() - resync_start_cyc);
                if (peer_ke >= current_key_epoch) {
                    for (int i = 0; i < (int)AEGIS_NUM_CHANNELS; i++) {
                        aegis_secoc_set_key_epoch(&channels[i].ctx, peer_ke, peer_salt);
                    }
                    current_key_epoch = peer_ke;
                    memcpy(current_key_salt, peer_salt, sizeof(current_key_salt));
                }
                stats.resync_succeeded++;
                uint32_t outage_start_ms = ch.desync_start_ms ? ch.desync_start_ms : ch.last_valid_ms;
                stats.last_resync_ms = millis() - outage_start_ms;
                ch.desync_start_ms = 0;
                ch.last_valid_ms = millis();
                ch.has_valid_rx = true;
                ch.saw_fail_since_ok = false;
                ch.consec_failures = 0;
                ch.consec_valid = 0;
                /* Keep a fault latched until five authenticated application frames arrive. */
                failsafe_locked = any_channel_faulted();
                update_matrix_state(failsafe_locked ? MX_FAILSAFE : MX_PASS);
                emit_soc_event("RESYNC_OK", ch.can_id, ch.name, "AUTH_FV_KEY_SYNCED", resync_rtt_ns, 0, 0);
            }
            continue;
        }

        int ch_idx = find_channel(id);
        uint32_t id_dt_ns = k_cyc_to_ns_near32(k_cycle_get_32() - t0_id);
        if (ch_idx < 0 || msg.data_length != 8) {
            stats.err_unauth_id++;
            attack_icon_until_ms = millis() + 600;
            if (!failsafe_locked) update_matrix_state(MX_ATTACK);
            uint32_t rx_ms = millis();
            if (rx_ms - last_unauth_emit_ms >= 250u) {
                last_unauth_emit_ms = rx_ms;
                emit_soc_event("DROP", id, "UNKNOWN", "UNAUTH_ID", id_dt_ns, 0, 0);
            }
            continue;
        }

        ChannelRuntime &ch = channels[ch_idx];
        uint32_t rx_ms = millis();
        uint8_t payload[4];
        aegis_verify_info_t info;
        aegis_status_t st;
        uint32_t dt_ns;

        if (atomic_verify_mode) {
            unsigned int key = irq_lock();
            uint32_t t0 = k_cycle_get_32();
            st    = aegis_secoc_verify_frame(&ch.ctx, msg.data, payload, &info);
            dt_ns = k_cyc_to_ns_near32(k_cycle_get_32() - t0);
            irq_unlock(key);
        } else {
            uint32_t t0 = k_cycle_get_32();
            st    = aegis_secoc_verify_frame(&ch.ctx, msg.data, payload, &info);
            dt_ns = k_cyc_to_ns_near32(k_cycle_get_32() - t0);
        }

        if (st == AEGIS_OK) {
            stats.valid_ok++;
            bucket_add(&stats.lat_pass, dt_ns);
            ch.last_valid_ms = rx_ms;
            ch.has_valid_rx = true;
            ch.desync_start_ms = 0;
            ch.saw_fail_since_ok = false;
            ch.consec_failures = 0;
            if (ch.faulted) {
                ch.consec_valid++;
                if (ch.consec_valid >= RECOVERY_VALID_FRAMES) {
                    ch.faulted = false;
                    ch.consec_valid = 0;
                }
            } else ch.consec_valid = 0;
            failsafe_locked = any_channel_faulted();

            if      (ch_idx == 0) stats.steer_d10 = (int16_t)(((uint16_t)payload[0] << 8) | payload[1]);
            else if (ch_idx == 1) {
                stats.throttle = ((uint16_t)payload[0] << 8) | payload[1];
                if (!failsafe_locked) {
                    int pwm_val = (int)(stats.throttle * 255UL / 1000UL);
                    if (pwm_val > 255) pwm_val = 255;
                    analogWrite(ACTUATOR_PWM_PIN, pwm_val);
                } else analogWrite(ACTUATOR_PWM_PIN, 0);
            }
            else if (ch_idx == 2) stats.brake = ((uint16_t)payload[0] << 8) | payload[1];
            else if (ch_idx == 3) { stats.bms_v10 = ((uint16_t)payload[0] << 8) | payload[1]; stats.bms_temp = payload[2]; }

            static bool hb = false; hb = !hb; digitalWrite(LED_BUILTIN, hb);
            if (rx_ms >= attack_icon_until_ms && !resync_pending && !rekey_pending && !failsafe_locked) update_matrix_state(MX_PASS);
        } else {
            if (!ch.saw_fail_since_ok) { ch.saw_fail_since_ok = true; ch.desync_start_ms = rx_ms; }
            ch.consec_valid = 0;
            ch.consec_failures++;
            ids_fails_sec++;
            attack_icon_until_ms = rx_ms + 700;

            if (ch.consec_failures >= FAILSAFE_LIMIT && !ch.faulted) {
                ch.faulted = true;
                failsafe_locked = true;
                analogWrite(ACTUATOR_PWM_PIN, 0);
                digitalWrite(LED_BUILTIN, LOW);
                update_matrix_state(MX_FAILSAFE);
                emit_soc_event("FAILSAFE", ch.can_id, ch.name, "PWM_LOCKED_ZERO", dt_ns, info.wire_fv_frag, info.delta);
            } else if (!failsafe_locked && !resync_pending) update_matrix_state(MX_ATTACK);
  
            if (ids_fails_sec == 6 && (rx_ms - ch.last_valid_ms < RESYNC_SILENT_MS)) {
                ids_flood_alerts++;
                emit_soc_event("IDS_ALERT", ch.can_id, ch.name, "FLOOD_RESYNC_SUPPRESSED", dt_ns, info.wire_fv_frag, info.delta);
              if ((ids_flood_alerts % 3 == 0) && (rx_ms - last_auto_rekey_ms >= 15000)) {
                  last_auto_rekey_ms = rx_ms;
                  initiate_live_rekey();
              }
            }

            bool can_emit_drop = (rx_ms - last_drop_emit_ms >= 250);
            if (st == AEGIS_ERR_REPLAY_EXACT) {
                stats.err_replay_exact++; bucket_add(&stats.lat_fastpath, dt_ns);
            if (can_emit_drop) { last_drop_emit_ms = rx_ms; emit_soc_event("DROP", ch.can_id, ch.name, "REPLAY_EXACT", dt_ns, info.wire_fv_frag, info.delta); }
            } 
            else if (st == AEGIS_ERR_WINDOW_EXCEEDED) {
                stats.err_window++; bucket_add(&stats.lat_fastpath, dt_ns);
            if (can_emit_drop) { last_drop_emit_ms = rx_ms; emit_soc_event("DROP", ch.can_id, ch.name, "WINDOW_EXCEEDED", dt_ns, info.wire_fv_frag, info.delta); }
            } 
            else if (st == AEGIS_ERR_MAC_FAIL) {
                stats.err_mac_fail++; bucket_add(&stats.lat_mac_fail, dt_ns);
            if (can_emit_drop) { last_drop_emit_ms = rx_ms; emit_soc_event("DROP", ch.can_id, ch.name, "MAC_FAIL", dt_ns, info.wire_fv_frag, info.delta); }
            }
        }
    }

    now = millis();
    ChannelRuntime &throttle_ch = channels[1];
    if (throttle_ch.has_valid_rx && !throttle_ch.faulted &&
        (now - throttle_ch.last_valid_ms >= THROTTLE_TIMEOUT_MS)) {
        throttle_ch.faulted = true;
        throttle_ch.consec_valid = 0;
        throttle_ch.consec_failures = FAILSAFE_LIMIT;
        throttle_ch.saw_fail_since_ok = true;
        throttle_ch.desync_start_ms = throttle_ch.last_valid_ms;
        failsafe_locked = true;
        stats.throttle = 0;
        analogWrite(ACTUATOR_PWM_PIN, 0);
        digitalWrite(LED_BUILTIN, LOW);
        update_matrix_state(MX_FAILSAFE);
        emit_soc_event("FAILSAFE", AEGIS_CAN_ID_THROTTLE, "THROTTLE", "COMM_TIMEOUT_PWM_ZERO", 0, 0, 0);
    }
    if (!resync_pending && !rekey_pending) {
        for (int i = 0; i < (int)AEGIS_NUM_CHANNELS; i++) {
            ChannelRuntime &ch = channels[i];
            if (ch.has_valid_rx &&
                (now - ch.last_valid_ms >= RESYNC_SILENT_MS) &&
                (now - ch.last_resync_tx_ms >= RESYNC_COOLDOWN_MS)) {
                if (!ch.saw_fail_since_ok) {
                    ch.saw_fail_since_ok = true;
                    ch.desync_start_ms = ch.last_valid_ms;
                }
                send_resync_challenge((uint8_t)i);
                break;
            }
        }
    }

    /* Push compact 180-byte summary @ 2 Hz (every 500 ms) over RouterBridge */
    if (now - last_summary_ms >= 500) {
        last_summary_ms = now;
        emit_soc_summary();
    }
}