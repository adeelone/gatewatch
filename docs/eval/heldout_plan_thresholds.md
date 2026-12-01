Seeds: heldout (100-119, 20 runs of 14 simulated days). Simulator 4132a454a733, commit e9c53ac.
All data is simulated.

| Rule | Episodes | Precision | Recall | Evasion recall | False alerts/day | TTD p50 (s) | TTD p95 (s) | Cross-fires |
|---|---|---|---|---|---|---|---|---|
| credential_stuffing | 60 | 1.00 | 0.45 | 0.17 | 0.00 | 55 | 59 | 0 |
| impossible_travel | 60 | 0.02 | 0.67 | 0.00 | 12.42 | 0 | 0 | 103 |
| mfa_fatigue | 60 | 0.02 | 0.67 | 0.00 | 11.09 | 111 | 122 | 0 |
| password_spraying | 60 | 0.69 | 0.33 | 0.00 | 0.16 | 536 | 561 | 280 |
| takeover_export | 60 | 0.89 | 0.67 | 0.00 | 0.02 | 1385 | 1792 | 0 |
| naive_baseline | 120 | 0.55 | 0.67 | 0.50 | 0.57 | 48 | 254 | 0 |

Recall by variant (fast is what the rule was built for; slow and spread are evasions):

| Rule | fast | slow | spread |
|---|---|---|---|
| credential_stuffing | 1.00 | 0.00 | 0.35 |
| impossible_travel | 1.00 | 0.00 | n/a |
| mfa_fatigue | 1.00 | 0.00 | n/a |
| password_spraying | 1.00 | 0.00 | 0.00 |
| takeover_export | 1.00 | 0.00 | n/a |
| naive_baseline | 1.00 | 0.50 | 0.50 |

