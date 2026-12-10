# AegisBus-SecOC: Hardware-Accelerated AUTOSAR SecOC Fieldbus Gateway

**Real-time replay-resilient cryptographic authentication, autonomous key ratcheting, and dual-processor telemetry for Classical CAN 2.0B (500 kbps) on a physical 3-node heterogeneous testbed.**

![enter image description here](https://user49982.na.imgto.link/public/20261210/dbac855cd04613d90b3f01e9-fig1-wcet-silicon-progression.avif)

## Problem & Engineering Motivation
Classical CAN 2.0B networks inside vehicles, autonomous mobile robots (AMRs), drones, and industrial machinery lack native message authentication and replay protection, yet constrain every frame to **8 bytes** under hard real-time timing budgets. Standards such as **UNECE R155**, **ISO/SAE 21434**, and the **EU Cyber Resilience Act (CRA)** mandate cryptographic integrity without breaking deterministic actuator control.

**AegisBus-SecOC** implements **AUTOSAR SecOC Profile 1 & Profile 3 (JASPAR)** in zero-dependency C99, accelerated directly on **STM32U585 hardware AES-128 silicon** (`7.63 µs` median / `7.70 µs` p99 WCET) and isolated from a **Qualcomm Debian Linux** Wi-Fi SOC console via `Arduino_RouterBridge`.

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
        
- **Control-Plane DoS Immunity & Autonomous Key Rotation (`REKEY`):**
    
    - Triggers 3-frame authenticated Challenge-Response Resync (`0x7E0`/`0x7E1`/`0x7E6`/`0x7E2`, 64-bit MAC, 300 ms deadlock-proof timeout) **only on sustained absence of valid frames**, preventing low-rate attackers from forcing resync loops.
        
    - Automatically ratchets all 4 per-ID session keys via Hardware TRNG `REKEY` (`0x7E3`/`0x7E4`/`0x7E5`, 3× idempotent retry) upon sustained flood detection—closing the ~35-minute 24-bit MAC brute-force window on 500 kbps buses.
        

## Measured Silicon Benchmarks (STM32U585 @ 160 MHz, Hardware Cycle Counter)

|**Configuration**|**CMAC p50 (µs)**|**CMAC p99 (µs)**|**Max WCET (µs)**|**Fast-Path Reject (µs)**|**CPU @ 100% Bus Flood (4,000 fps)**|
|---|---|---|---|---|---|
|**SW-AES + Preemptible RTOS**|47.64|132.51|134.38|0.76 (max 75.39)|53.75% (WCET)|
|**SW-AES + Atomic `irq_lock()` (P1)**|41.99|41.99|41.99|0.76 (max 0.79)|16.80%|
|**SW-AES + Atomic `irq_lock()` (P3)**|42.28|42.28|42.31|0.76 (max 0.76)|16.92%|
|**STM32U585 HW-AES + Preemptible RTOS**|8.88|9.51|—|0.82|3.80%|
|**STM32U585 HW-AES + Atomic `irq_lock()`**|**7.63**|**7.70**|**7.70**|**0.82**|**3.08%**|

### Key Empirical Findings

1. **17.4× Tighter Worst-Case Execution Time:** Eliminating Zephyr/LED-matrix ISR preemption via atomic `irq_lock()` + enabling STM32U585 hardware AES reduced p99 WCET from `132.51 µs` to **`7.70 µs`** (70 ns jitter across `n = 12,025` verified frames).
    
2. **Constant-Time Side-Channel Verification:** `CMAC_PASS` (`41.99 µs`) vs. `CMAC_FAIL` (`41.98 µs`) differed by `10 ns` (within measurement floor).
    
3. **AUTOSAR Profile 3 Flood-DoS Trade-Off:** Under identical 6-phase attack suites, Profile 3 (`4-bit FV, W=7`) leaked **2.35× more flood frames** into full AES verification than Profile 1 (`280` vs. `119` `MAC_FAIL`s), matching theoretical random window hit probability (`7/16 = 43.8%` vs. `15/256 = 5.9%`).
## 4-Tier Defense-in-Depth Waterfall & Live Attack Trace

Captured directly from the Qualcomm Debian Linux SOC stream (`100 s` continuous 3-node attack run with live runtime hot-switching between **HW-AES $\leftrightarrow$ SW-AES** and **Profile 1 $\leftrightarrow$ Profile 3**):

|**Defense Tier / Event**|**Trigger Condition**|**Measured Latency (µs)**|**Cyber-Physical Action**|
|---|---|---|---|
|**Tier 0: `UNAUTH_ID`**|Non-whitelisted CAN ID (`0x000` flood, `0x200` spoof)|**`0.00 µs`**|Dropped immediately; 0 crypto cycles spent|
|**Tier 1: `REPLAY_EXACT`**|Duplicate freshness ($\Delta = 0$)|**`0.81 µs`**|Rejected before AES invocation|
|**Tier 1: `WINDOW_EXCEEDED`**|Stale ($\Delta < 0$) or jump ($\Delta > W_{\max}$)|**`0.82 µs`**|Rejected before AES invocation|
|**Tier 2: `MAC_FAIL` (HW-AES)**|Forged payload/tag inside window ($1 \le \Delta \le W$)|**`7.65 – 8.12 µs`**|Bare-metal STM32U585 AES-128-CMAC rejection|
|**Tier 2: `MAC_FAIL` (SW-AES)**|Forged payload/tag inside window ($1 \le \Delta \le W$)|**`41.17 – 41.46 µs`**|Constant-time C99 AES-128-CMAC rejection|
|**Tier 3: `RESYNC_OK` (Nominal)**|3-frame `0x7E0`/`0x7E1`/`0x7E2` 64-bit challenge|**`499 – 624 µs`**|Restores `BootEpoch \| MsgCounter` & session keys|
|**Tier 3: `RESYNC_OK` (Flooded)**|3-frame resync under active `0x000` wire flood|**`1,707 – 1,807 µs`**|3× arbitration queuing delay; 0 timeouts (`< 300 ms`)|
|**`IDS_ALERT`**|Burst `MAC_FAIL` / `WINDOW_EXCEEDED` storm|**`0.82 – 41.46 µs`**|`FLOOD_RESYNC_SUPPRESSED` (Control-Plane DoS blocked)|
|**`FAILSAFE`**|Sustained verification loss on `0x102 BRAKE`|**`0.82 – 41.46 µs`**|`PWM_LOCKED_ZERO` hardware pin `D6` safe-state latch|
|**`REKEY_OK`**|Hardware TRNG `0x7E3`/`0x7E4`/`0x7E5` rotation|**Non-blocking**|`KEYS_ROTATED` across all 4 ECU IDs mid-attack|
