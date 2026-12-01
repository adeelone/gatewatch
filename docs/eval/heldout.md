Seeds: heldout (100-119, 20 runs of 14 simulated days). Simulator 4132a454a733, commit e9c53ac.
All data is simulated.

| Rule | Episodes | Precision | Recall | Evasion recall | False alerts/day | TTD p50 (s) | TTD p95 (s) | Cross-fires |
|---|---|---|---|---|---|---|---|---|
| credential_stuffing | 60 | 1.00 | 1.00 | 1.00 | 0.00 | 99 | 184 | 0 |
| impossible_travel | 60 | 0.54 | 0.67 | 0.00 | 0.25 | 0 | 0 | 84 |
| mfa_fatigue | 60 | 0.75 | 0.67 | 0.00 | 0.08 | 194 | 209 | 0 |
| password_spraying | 60 | 0.93 | 1.00 | 1.00 | 0.17 | 1574 | 2962 | 280 |
| takeover_export | 60 | 0.92 | 1.00 | 1.00 | 0.02 | 1613 | 8820 | 0 |
| naive_baseline | 120 | 0.55 | 0.67 | 0.50 | 0.57 | 48 | 254 | 0 |

Recall by variant (fast is what the rule was built for; slow and spread are evasions):

| Rule | fast | slow | spread |
|---|---|---|---|
| credential_stuffing | 1.00 | 1.00 | 1.00 |
| impossible_travel | 1.00 | 0.00 | n/a |
| mfa_fatigue | 1.00 | 0.00 | n/a |
| password_spraying | 1.00 | 1.00 | 1.00 |
| takeover_export | 1.00 | 1.00 | n/a |
| naive_baseline | 1.00 | 0.50 | 0.50 |

