#include <Arduino.h>
#include <Preferences.h>
#include <math.h>
#include "driver/twai.h"
#include "aegis_secoc.h"
#include "aegis_secrets.h"

#define CAN_TX_PIN GPIO_NUM_21
#define CAN_RX_PIN GPIO_NUM_22

#ifndef AEGIS_MASTER_KEY_BYTES
#error "Create aegis_secrets.h from aegis_secrets.example.h and provision a fresh 16-byte key."
#endif
#ifdef AEGIS_MASTER_KEY_IS_PLACEHOLDER
#error "Replace the example placeholder key before building firmware."
#endif
static const uint8_t MASTER_KEY[16] = AEGIS_MASTER_KEY_BYTES;

static const uint16_t CH_IDS[AEGIS_NUM_CHANNELS] = {
    AEGIS_CAN_ID_STEERING, AEGIS_CAN_ID_THROTTLE, AEGIS_CAN_ID_BRAKE, AEGIS_CAN_ID_BMS
};

Preferences prefs;
aegis_secoc_ctx_t ch_tx[AEGIS_NUM_CHANNELS];

aegis_profile_t current_profile = AEGIS_PROFILE_1;
uint32_t boot_epoch   = 1;
uint32_t key_epoch    = 1;
uint8_t  key_salt[4]  = {0, 0, 0, 0};
bool     stream_on    = true;

uint8_t  last_steer_frame[8]    = {0};
uint8_t  last_throttle_frame[8] = {0};
uint8_t  old_throttle_frame[8]  = {0};
bool     has_old_throttle       = false;
uint32_t tick_count             = 0;
uint32_t last_ecu_ms            = 0;

bool     rekey_cmd_rx      = false;
uint32_t rekey_cmd_ms      = 0;
uint32_t last_resync_resp_ms[AEGIS_NUM_CHANNELS] = {0};
uint32_t pending_key_epoch = 0;
uint8_t  pending_salt[4]   = {0};

bool send_can_frame(uint32_t id, const uint8_t data[8]) {
    twai_status_info_t st;
    if (twai_get_status_info(&st) == ESP_OK) {
        if (st.state == TWAI_STATE_BUS_OFF)    { twai_initiate_recovery(); return false; }
        if (st.state == TWAI_STATE_STOPPED)    { twai_start();             return false; }
        if (st.state == TWAI_STATE_RECOVERING) { return false; }
    }
    twai_message_t msg = {};
    msg.identifier       = id;
    msg.data_length_code = 8;
    memcpy(msg.data, data, 8);
    return (twai_transmit(&msg, pdMS_TO_TICKS(15)) == ESP_OK);
}

void save_key_epoch_nvs() {
    prefs.begin("aegis", false);
    prefs.putUInt("ke", key_epoch);
    prefs.putBytes("ksalt", key_salt, 4);
    prefs.end();
}

void init_all_channels(bool increment_boot_epoch) {
    prefs.begin("aegis", false);
    if (increment_boot_epoch) {
        boot_epoch = prefs.getUInt("epoch", 0) + 1;
        prefs.putUInt("epoch", boot_epoch);
    } else {
        boot_epoch = prefs.getUInt("epoch", 1);
    }
    /* Restore persisted KeyEpoch & Salt across reboots -> ZERO key mismatch! */
    key_epoch = prefs.getUInt("ke", 1);
    if (prefs.getBytesLength("ksalt") == 4) {
        prefs.getBytes("ksalt", key_salt, 4);
    } else {
        memset(key_salt, 0, 4);
    }
    prefs.end();

    for (int i = 0; i < (int)AEGIS_NUM_CHANNELS; i++) {
        aegis_secoc_init(&ch_tx[i], CH_IDS[i], current_profile, 0, boot_epoch, MASTER_KEY);
        aegis_secoc_set_key_epoch(&ch_tx[i], key_epoch, key_salt);
    }
    Serial.printf("[ESP32] 4-Channel Simulator v4.1 | P%d | BootEpoch=%lu | KeyEpoch=%lu\n",
                  (int)current_profile, (unsigned long)boot_epoch, (unsigned long)key_epoch);
}

void handle_incoming_can() {
    if (rekey_cmd_rx && (millis() - rekey_cmd_ms > 500u)) rekey_cmd_rx = false;

    twai_message_t rx;
    while (twai_receive(&rx, 0) == ESP_OK) {
        if (rx.extd) continue;

        if (rx.identifier == AEGIS_CAN_ID_RESYNC_CHALL && rx.data_length_code == 8) {
            uint8_t idx = rx.data[0];
            uint32_t now_ms = millis();
            if (idx < AEGIS_NUM_CHANNELS && (now_ms - last_resync_resp_ms[idx] >= 250u)) {
                uint8_t resp_fv[8], resp_ke[8], resp_mac[8];
                if (aegis_resync_build_response(&ch_tx[idx], rx.data, resp_fv, resp_ke, resp_mac) == AEGIS_OK) {
                    last_resync_resp_ms[idx] = now_ms;
                    send_can_frame(AEGIS_CAN_ID_RESYNC_RESP_FV, resp_fv);
                    delayMicroseconds(300);
                    send_can_frame(AEGIS_CAN_ID_RESYNC_RESP_KE, resp_ke);
                    delayMicroseconds(300);
                    send_can_frame(AEGIS_CAN_ID_RESYNC_RESP_MAC, resp_mac);
                }
            }
        } else if (rx.identifier == AEGIS_CAN_ID_REKEY_CMD && rx.data_length_code == 8) {
            pending_key_epoch = ((uint32_t)rx.data[0] << 24) | ((uint32_t)rx.data[1] << 16) |
                                ((uint32_t)rx.data[2] << 8) | (uint32_t)rx.data[3];
            memcpy(pending_salt, &rx.data[4], 4);
            rekey_cmd_rx = true;
            rekey_cmd_ms = millis();
        } else if (rx.identifier == AEGIS_CAN_ID_REKEY_MAC && rekey_cmd_rx && rx.data_length_code == 8) {
            if (millis() - rekey_cmd_ms > 500u) {
                rekey_cmd_rx = false;
                continue;
            }
            uint8_t exp_mac[8];
            aegis_rekey_compute_mac(&ch_tx[0].resync_key_ctx, AEGIS_CAN_ID_REKEY_MAC,
                                    pending_key_epoch, pending_salt, exp_mac);
            if (!aegis_ct_equal(rx.data, exp_mac, 8)) continue;

            rekey_cmd_rx = false;
            bool is_new = pending_key_epoch > key_epoch;
            bool is_retry = (pending_key_epoch == key_epoch && memcmp(pending_salt, key_salt, 4) == 0);
            if (is_new || is_retry) {
                if (is_new) {
                    key_epoch = pending_key_epoch;
                    memcpy(key_salt, pending_salt, 4);
                    for (int i = 0; i < (int)AEGIS_NUM_CHANNELS; i++) {
                        aegis_secoc_set_key_epoch(&ch_tx[i], key_epoch, key_salt);
                    }
                    save_key_epoch_nvs();
                    Serial.printf("[REKEY] Persisted all channels -> KeyEpoch=%lu\n", (unsigned long)key_epoch);
                }
                uint8_t ack_mac[8];
                aegis_rekey_compute_mac(&ch_tx[0].resync_key_ctx, AEGIS_CAN_ID_REKEY_ACK,
                                        key_epoch, key_salt, ack_mac);
                send_can_frame(AEGIS_CAN_ID_REKEY_ACK, ack_mac);
            }
        }
    }
}

void send_ecu_cycle() {
    tick_count++;
    float t = tick_count * 0.08f;
    uint8_t frame[8];

    int16_t steer_d10 = (int16_t)(sinf(t * 0.7f) * 450.0f);
    uint8_t p_steer[4] = {(uint8_t)(steer_d10 >> 8), (uint8_t)(steer_d10 & 0xFF), 0x01, 0x00};
    aegis_secoc_build_frame(&ch_tx[0], p_steer, frame);
    send_can_frame(AEGIS_CAN_ID_STEERING, frame);
    memcpy(last_steer_frame, frame, 8);

    uint16_t thr = (uint16_t)(425.0f + sinf(t * 0.45f) * 325.0f);
    uint8_t p_thr[4] = {(uint8_t)(thr >> 8), (uint8_t)(thr & 0xFF), 0x01, 0x00};
    aegis_secoc_build_frame(&ch_tx[1], p_thr, frame);
    send_can_frame(AEGIS_CAN_ID_THROTTLE, frame);
    memcpy(last_throttle_frame, frame, 8);
    if (tick_count == 20) { memcpy(old_throttle_frame, frame, 8); has_old_throttle = true; }

    uint16_t brk = (thr < 250) ? (uint16_t)((250 - thr) * 3 / 10) : 0;
    uint8_t p_brk[4] = {(uint8_t)(brk >> 8), (uint8_t)(brk & 0xFF), 0x01, 0x00};
    aegis_secoc_build_frame(&ch_tx[2], p_brk, frame);
    send_can_frame(AEGIS_CAN_ID_BRAKE, frame);

    if (tick_count % 5 == 0) {
        uint16_t mv10 = 478u + ((tick_count / 5u) % 7u);
        uint8_t temp_c = 31 + ((tick_count / 20) % 4);
        uint8_t p_bms[4] = {(uint8_t)(mv10 >> 8), (uint8_t)(mv10 & 0xFF), temp_c, 0x95};
        aegis_secoc_build_frame(&ch_tx[3], p_bms, frame);
        send_can_frame(AEGIS_CAN_ID_BMS, frame);
    }
}

void smart_delay_ms(uint32_t ms) {
    uint32_t s = millis();
    while (millis() - s < ms) { handle_incoming_can(); delay(1); }
}

void run_automated_benchmark() {
    uint8_t saved_pre_reboot[8] = {0};
    for (int i = 0; i < 120; i++) {
        send_ecu_cycle();
        if (i == 30) memcpy(saved_pre_reboot, last_throttle_frame, 8);
        smart_delay_ms(30);
    }
    for (int i = 0; i < 40; i++) {
        uint8_t bad[8], payload[4] = {0x03, 0xE8, 0xFF, 0x01};
        aegis_secoc_build_frame(&ch_tx[1], payload, bad);
        bad[0] ^= 0x01u;
        send_can_frame(AEGIS_CAN_ID_THROTTLE, bad);
        smart_delay_ms(6);
        send_can_frame(AEGIS_CAN_ID_BRAKE, last_steer_frame);
        smart_delay_ms(6);
        send_ecu_cycle();
        smart_delay_ms(18);
    }
    uint8_t sp[8] = {0xDE,0xAD,0xBE,0xEF,1,2,3,4};
    for (int i = 0; i < 40; i++) {
        send_can_frame(AEGIS_CAN_ID_SPOOF_UNAUTH, sp);
        smart_delay_ms(4);
        send_can_frame(AEGIS_CAN_ID_THROTTLE, last_throttle_frame);
        smart_delay_ms(4);
        send_can_frame(AEGIS_CAN_ID_THROTTLE, saved_pre_reboot);
        smart_delay_ms(4);
    }
    ch_tx[1].last_fv += 10u;
    for (int i = 0; i < 40; i++) { send_ecu_cycle(); smart_delay_ms(30); }
    ch_tx[1].last_fv += 25u;
    for (int i = 0; i < 40; i++) { send_ecu_cycle(); smart_delay_ms(30); }
    uint8_t flood[8] = {0x03, 0xE8, 0xAA, 0x55, 0, 0x11, 0x22, 0x33};
    for (int i = 0; i < 50; i++) {
        for (int j = 0; j < 6; j++) {
            flood[4] = (uint8_t)((i * 6 + j) & 0xFF);
            send_can_frame(AEGIS_CAN_ID_THROTTLE, flood);
            smart_delay_ms(2);
        }
        send_ecu_cycle();
        smart_delay_ms(12);
    }
    init_all_channels(true);
    for (int i = 0; i < 45; i++) { send_ecu_cycle(); smart_delay_ms(30); }
    for (int i = 0; i < 10; i++) { send_can_frame(AEGIS_CAN_ID_THROTTLE, saved_pre_reboot); smart_delay_ms(10); }
}

void setup() {
    Serial.begin(115200);
    delay(800);
    twai_general_config_t g = TWAI_GENERAL_CONFIG_DEFAULT(CAN_TX_PIN, CAN_RX_PIN, TWAI_MODE_NORMAL);
    twai_timing_config_t  t = TWAI_TIMING_CONFIG_500KBITS();
    twai_filter_config_t  f = TWAI_FILTER_CONFIG_ACCEPT_ALL();
    twai_driver_install(&g, &t, &f);
    twai_start();
    init_all_channels(true);
}

void handle_serial() {
    while (Serial.available()) {
        char cmd = (char)Serial.read();
        if (cmd == 't') {
            uint8_t payload[4] = {0x03, 0xE8, 0x01, 0x00}, bad[8];
            aegis_secoc_build_frame(&ch_tx[1], payload, bad);
            bad[1] ^= 0x01u;
            send_can_frame(AEGIS_CAN_ID_THROTTLE, bad);
        } else if (cmd == 'c') {
            send_can_frame(AEGIS_CAN_ID_BRAKE, last_steer_frame);
        } else if (cmd == 's') {
            uint8_t fake[8] = {0xDE,0xAD,0xBE,0xEF,1,2,3,4};
            send_can_frame(AEGIS_CAN_ID_SPOOF_UNAUTH, fake);
        } else if (cmd == 'r') {
            send_can_frame(AEGIS_CAN_ID_THROTTLE, last_throttle_frame);
            delay(4);
            if (has_old_throttle) send_can_frame(AEGIS_CAN_ID_THROTTLE, old_throttle_frame);
        } else if (cmd == 'm') {
            ch_tx[1].last_fv += 10u;
        } else if (cmd == 'd') {
            ch_tx[1].last_fv += 25u;
        } else if (cmd == 'f') {
            uint8_t junk[8] = {0x03, 0xE8, 0xFF, 0xFF, 0, 0xAA, 0x55, 0xFF};
            for (int i = 0; i < 250; i++) {
                junk[4] = (uint8_t)(i & 0xFF);
                send_can_frame(AEGIS_CAN_ID_THROTTLE, junk);
                smart_delay_ms(2);
                if (i % 10 == 0) send_ecu_cycle();
            }
        } else if (cmd == 'b') {
            init_all_channels(true); /* Reboot WITH KeyEpoch preserved in NVS! */
        } else if (cmd == '1') {
            current_profile = AEGIS_PROFILE_1; init_all_channels(true);
        } else if (cmd == '3') {
            current_profile = AEGIS_PROFILE_3; init_all_channels(true);
        } else if (cmd == 'x') {
            run_automated_benchmark();
        } else if (cmd == 'a') {
            stream_on = !stream_on;
        }
    }
}

void loop() {
    handle_incoming_can();
    handle_serial();
    uint32_t now = millis();
    if (stream_on && (now - last_ecu_ms >= 40)) {
        last_ecu_ms = now;
        send_ecu_cycle();
    }
}