# Benchmark evidence

`aegis_forensic_events.jsonl` is the retained larger capture from the previous repository revision. The two smaller files removed in this branch were verified as subsets of that capture. The retained capture predates the hardening changes in this branch; do not use its event counts as validation of the updated firmware.

After provisioning a fresh root key and flashing all three nodes, run the hardware test sequence again. Store each new run separately with its firmware commit, profile, AES backend, attack phase, start/end timestamps, frame counts, and raw cycle-counter measurements.

The updated firmware measures resynchronization challenge-response RTT from the gateway hardware cycle counter. Record total desynchronization outage duration separately from this RTT.
