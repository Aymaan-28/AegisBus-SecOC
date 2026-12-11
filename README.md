# AegisBus-SecOC: Hardware-Accelerated AUTOSAR SecOC Fieldbus Gateway

**A SecOC-style message-authentication and freshness-verification prototype, epoch-based session-key rotation, and dual-processor telemetry for Classical CAN 2.0B (500 kbps) on a physical 3-node heterogeneous testbed.**

![enter image description here](https://user49982.na.imgto.link/public/20261210/dbac855cd04613d90b3f01e9-fig1-wcet-silicon-progression.avif)

## Problem & Engineering Motivation
Classical CAN 2.0B networks inside vehicles, autonomous mobile robots (AMRs), drones, and industrial machinery lack native message authentication and replay protection, yet constrain every frame to **8 bytes** under hard real-time timing budgets. Automotive cybersecurity frameworks such as **UNECE R155** and **ISO/SAE 21434**, together with product-security legislation such as the **EU Cyber Resilience Act (CRA)**, establish cybersecurity engineering and risk-management obligations. They do not prescribe one universal cryptographic frame format; AUTOSAR SecOC is one standardized mechanism for message authenticity and freshness.

**AegisBus-SecOC** implements a prototype **SecOC-style Profile 1 / Profile 3 frame format** in zero-dependency C99, accelerated directly on **STM32U585 hardware AES-128 silicon** (`7.63 µs` median / `7.70 µs` p99 WCET) and isolated from a **Qualcomm Debian Linux** Wi-Fi SOC console via `Arduino_RouterBridge`.

---
## 3-Node Physical Testbed Architecture

```text
               60 Ω Terminated Classical CAN 2.0B Bus (500 kbps)
   CANH ═════════════════════════════════════════════════════════════ CANH
   CANL ═════════════════════════════════════════════════════════════ CANL
   GND  ───────────────────────────────────────────────────────────── GND
           │                          │                          │
     [SN65HVD230 #1]            [SN65HVD230 #2]            [SN65HVD230 #3]
     (120 Ω End Node)          (Terminator Removed)        (120 Ω End Node)
           │                          │                          │
   ┌───────┴────────┐         ┌───────┴────────┐         ┌───────┴────────────────┐
   │    NODE 1      │         │    NODE 2      │         │        NODE 3          │
   │ ESP32-WROOM-32 │         │ STM32F103C8T6  │         │    Arduino Uno Q       │
   │ (Xtensa LX6)   │         │ (Cortex-M3)    │         │ ┌────────────────────┐ │
   │                │         │                │         │ │ STM32U585 (M33)    │ │
   │ 4-Channel ECU  │         │ Black-Box      │         │ │ - Zephyr RTOS      │─┼─► Pin D6 Real PWM
   │ Simulator:     │         │ Physical       │         │ │ - Bare-Metal HW AES│ │   (Verified Throttle
   │ 0x100 Steering │         │ Attacker:      │         │ │ - HW TRNG CSRAND   │ │    or 0% Fail-Safe)
   │ 0x101 Throttle │         │ - Bare-metal   │         │ │ - 8x13 LED Matrix  │ │
   │ 0x102 Brake    │         │   bxCAN PB8/9  │         │ └─────────┬──────────┘ │
   │ 0x110 BMS      │         │ - Zero keys!   │         │    RouterBridge RPC    │
   │ - NVS Flash    │         │ - Sniffs wire  │         │ ┌─────────┴──────────┐ │
   │   BootEpoch &  │         │ - L2 Flood DoS │         │ │ Qualcomm Debian    │ │
   │   KeyEpoch     │         │   (0x000/0x101)│         │ │ Linux Wi-Fi SOC    │ │
   └────────────────┘         └────────────────┘         │ │ (SSE + 3D HIL UI)  │ │
                                                         │ └────────────────────┘ │
                                                         └────────────────────────┘
```                                                        

### Key Cryptographic & Real-Time Mechanisms

- **AUTOSAR SecOC Wire Formats (8-Byte Classical CAN):**
    
    - **Profile 1:** `4B Payload || 8-bit FV || 24-bit CMAC` ($W_{\max}=15$, $P_{\text{forge}}=2^{-24}$)
        
    - **Profile 3 (JASPAR):** `4B Payload || 4-bit FV || 28-bit CMAC` ($W_{\max}=7$, $P_{\text{forge}}=2^{-28}$, MSB-first nibble packed)
        
- **Zero-Extra-Block 64-Bit Freshness (`BootEpoch_32 || MsgCounter_32`):**
    
    - MAC Input = `DataID(2B BE) || Payload(4B) || FullFV_64(8B BE)` = **14 bytes** $\rightarrow$ fits inside **1 single AES-128 block** (zero extra AES cost over 32-bit FV).
        
    - `BootEpoch` & `KeyEpoch` persisted in ESP32 NVS Flash (written only on boot/rekey $\rightarrow$ zero Flash wear).
        
- **Bare-Metal STM32U585 Silicon Crypto & Boot POST:**
    
    - Directly drives RM0456 `AES` peripheral (`RCC_AHB2ENR1_AESEN`, `AES->KEYR3..0`, `AES->DINR/DOUTR`, `AES->ICR`) and Zephyr Hardware TRNG (`sys_csrand_get`).
        
    - Runs **all 4 official NIST SP 800-38B / RFC 4493 AES-128-CMAC test vectors** (0B, 16B, 40B, 64B) at startup on both SW and HW backends.
        
- **Rate-Limited Resynchronization & Epoch-Based Key Rotation (`REKEY`):**
    
    - The gateway initiates the authenticated response exchange after a channel has lacked a valid message for 600 ms. The challenge/response identifiers are `0x7E0`, `0x7E1`, `0x7E6`, and `0x7E2`; the authenticated response uses a 64-bit tag, a 300 ms handshake timeout, and a 1.8 s retry cooldown. The ESP32 responder rate-limits replies per channel.
    
    - Key rotation uses a fresh hardware-TRNG salt and idempotent retries (`0x7E3`/`0x7E4`/`0x7E5`). It rotates derived per-channel keys, but does **not** change the probability of guessing a truncated MAC on an individual attempt and does not protect against compromise of the master key.
        

## Silicon Timing Benchmarks and Projected Load (STM32U585 @ 160 MHz)

|**Configuration**|**CMAC p50 (µs)**|**CMAC p99 (µs)**|**Max WCET (µs)**|**Fast-Path Reject (µs)**|**Projected CPU at assumed 4,000 fps**|
|---|---|---|---|---|---|
|**SW-AES + Preemptible RTOS**|47.64|132.51|134.38|0.76 (max 75.39)|53.75% (WCET)|
|**SW-AES + Atomic `irq_lock()` (P1)**|41.99|41.99|41.99|0.76 (max 0.79)|16.80%|
|**SW-AES + Atomic `irq_lock()` (P3)**|42.28|42.28|42.31|0.76 (max 0.76)|16.92%|
|**STM32U585 HW-AES + Preemptible RTOS**|8.88|9.51|—|0.82|3.80%|
|**STM32U585 HW-AES + Atomic `irq_lock()`**|**7.63**|**7.70**|**7.70**|**0.82**|**3.08%**|

### Key Empirical Findings

1. **17.21× lower p99 across the compared configurations:** Preemptible SW-AES p99 of `132.51 µs` versus atomic HW-AES p99 of `7.70 µs` gives `17.21×`; max-to-max is `17.45×`. Both scheduling mode and AES backend change in this comparison. Under atomic scheduling in both cases, SW-AES (`41.99 µs`) versus HW-AES (`7.70 µs`) gives `5.45×` lower p99 verification time.
    
2. **Valid/invalid timing observation:** The recorded `CMAC_PASS` (`41.99 µs`) and `CMAC_FAIL` (`41.98 µs`) measurements differ by about `10 ns`, near the measurement floor. This is not a side-channel evaluation or proof of constant-time software AES; the software AES uses a table-based S-box.
    
3. **Profile 1 versus Profile 3 exposure:** The available mixed tamper-and-flood capture recorded 280 Profile 3 versus 119 Profile 1 `MAC_FAIL` events (`2.35×` in that capture). A blind uniform random-fragment model predicts freshness-window pass probabilities of `7/16 = 43.75%` versus `15/256 = 5.86%` (`7.47×` ratio). The measured count ratio is not the same as that theoretical probability ratio. A wire-sniffing adaptive attacker is a stronger model than a blind random injector.
## 4-Tier Defense-in-Depth Waterfall & Archived Attack Trace

The table below summarizes the retained pre-hardening capture from the Qualcomm Debian Linux SOC stream. Its event counts and timings are historical observations, not post-fix validation of this branch.

|**Defense Tier / Event**|**Trigger Condition**|**Measured Latency (µs)**|**Cyber-Physical Action**|
|---|---|---|---|
|**Tier 0: `UNAUTH_ID`**|Unknown standard ID or extended CAN ID|**Cycle-timed prefilter; no CMAC**|Dropped before cryptographic verification; telemetry rate-limited|
|**Tier 1: `REPLAY_EXACT`**|Duplicate freshness ($\Delta = 0$)|**`0.81 µs`**|Rejected before AES invocation|
|**Tier 1: `WINDOW_EXCEEDED`**|Stale ($\Delta < 0$) or jump ($\Delta > W_{\max}$)|**`0.82 µs`**|Rejected before AES invocation|
|**Tier 2: `MAC_FAIL` (HW-AES)**|Forged payload/tag inside window ($1 \le \Delta \le W$)|**`7.65 – 8.12 µs`**|Bare-metal STM32U585 AES-128-CMAC rejection|
|**Tier 2: `MAC_FAIL` (SW-AES)**|Forged payload/tag inside window ($1 \le \Delta \le W$)|**`41.17 – 41.46 µs`**|Table-based C99 AES-128-CMAC rejection; no side-channel claim|
|**Tier 3: `RESYNC_OK`**|Authenticated 3-response challenge/response|**RTT pending corrected hardware measurement**|Restores receiver freshness and session-key state|
|**`RESYNC_OUTAGE`**|Fault onset to authenticated recovery|**Separate from challenge-response RTT**|Record independently in a new hardware capture|
|**`IDS_ALERT`**|Burst `MAC_FAIL` / `WINDOW_EXCEEDED` storm|**`0.82 – 41.46 µs`**|`FLOOD_RESYNC_SUPPRESSED` (invalid-frame storms do not directly trigger resync; bus arbitration DoS remains possible)|
|**`FAILSAFE`**|35 consecutive invalid frames on a protected channel, or 250 ms without a previously observed valid throttle frame|**Detection/event latency to be remeasured**|Latches throttle-simulator PWM on `D6` to zero; not a validated brake-actuator strategy|
|**`REKEY_OK`**|Hardware TRNG `0x7E3`/`0x7E4`/`0x7E5` rotation|**Non-blocking**|`KEYS_ROTATED` across all 4 ECU IDs mid-attack|


## Security hardening and local setup

### Provision a fresh master key before flashing

The previous firmware master key was committed to the public repository and must be treated as compromised. It has been removed from the current source files in this branch, but remains accessible in the repository's Git history. **Do not reuse it.** Generate a new random 16-byte key and provision the same value out-of-band to the ESP32 ECU and UNO Q gateway. For example, use `openssl rand -hex 16` and convert the 32 hex digits into 16 `0xNN` bytes.

Copy `firmware/node1_esp32_vehicle_ecu/aegis_secrets.example.h` to `aegis_secrets.h` in the same directory, and do the same for `firmware/node3_unoq_secoc_gateway/sketch/`. Put the same fresh key in both files and remove the `AEGIS_MASTER_KEY_IS_PLACEHOLDER` define. The real files are excluded by `.gitignore`; never commit or share them. Firmware builds intentionally fail while the placeholder marker remains. This is source-level secret separation, not a hardware secure-element implementation. Removing the key from the current source does not erase it from old commits; a history rewrite would be a separate repository-maintenance action.

### Dashboard exposure

The Python dashboard binds to `127.0.0.1:8080` by default. To expose it on a LAN, configure `AEGIS_HTTP_HOST=0.0.0.0`, `AEGIS_DASHBOARD_USER`, and `AEGIS_DASHBOARD_PASSWORD`. LAN binding without both credentials is refused. State-changing commands use `POST /api/cmd` and an allowlist. The response confirms that a command was forwarded to RouterBridge, not that the hardware completed it.

HTTP Basic authentication over plain HTTP does not encrypt credentials or telemetry. Use LAN exposure only on a trusted isolated network or through a VPN/TLS-protected tunnel. The event log rotates at 2 MiB to `aegis_forensic_events.jsonl.1`.

### Fail-safe scope

The gateway tracks failures per channel and requires five consecutive authenticated application frames before clearing a channel fault. A statistics reset does not clear an active failsafe. Loss of a previously observed throttle channel for 250 ms also latches the throttle-simulator `D6` PWM output to zero. Zero PWM must not be assumed to be a safe state for a physical brake or other actuator without a separate hazard analysis.

### Measurement caveat

The earlier sub-millisecond resynchronization values are withdrawn: the old code derived them from a millisecond outage timer and emitted the number as microseconds. The revised firmware measures challenge-to-final-authenticated-response RTT from the hardware cycle counter. Report this separately from total desynchronization outage after a new on-hardware capture. The `3.08%` CPU figure is an analytical projection (`7.70 µs × 4,000 verifications/s`), not a measurement at 100% physical CAN bus saturation.

The event capture retained in `benchmarks/aegis_forensic_events.jsonl` predates the hardening revision. It is historical evidence, not post-fix validation. The Blue Pill attacker firmware is not modified in this revision. Its current `bad[4] += 1` mutation does not advance the Profile 3 high-nibble freshness fragment; do not use that attack stage as a valid Profile 3 freshness-fragment test. The ECU and gateway profile selections must be changed together before comparing profiles. The ESP32 profile can be selected through its serial interface; the gateway profile command does not remotely reconfigure the ESP32.


### Host regression tests

From the repository root, run the pure-C SecOC tests with a host compiler:

```sh
gcc -std=c99 -O2 -Wall -Wextra -Wpedantic -Wconversion \
    -fsanitize=address,undefined \
    -Ilib/aegis_secoc \
    tests/test_aegis_secoc.c \
    lib/aegis_secoc/aegis_aes128.c \
    lib/aegis_secoc/aegis_secoc.c \
    -o test_aegis && ./test_aegis
```

This host suite validates RFC 4493 CMAC vectors, both profile window limits, round-trip verification, replay rejection, cross-channel reflection rejection, single-bit mutation rejection, freshness-window boundaries, and authenticated resynchronization/key-epoch handling. It does not replace ESP32/UNO Q firmware builds or physical CAN testing.
