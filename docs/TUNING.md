# Tuning log (seeds 1-20 only)

Every candidate tried, scored on the tuning seeds. Held-out seeds were not used.

Selection: highest recall with precision >= 0.8 and <= 0.5 false alerts/day; fallback (nothing qualified): highest precision x recall.


## credential_stuffing

| params | recall | evasion recall | precision | false alerts/day |
|---|---|---|---|---|
| `{'min_failures': 20, 'min_accounts': 15, 'group_by_asn': True}` | 0.48 | 0.23 | 1.00 | 0.00 |
| `{'min_failures': 20, 'min_accounts': 15, 'group_by_asn': False}` | 0.33 | 0.00 | 1.00 | 0.00 |
| `{'min_failures': 20, 'min_accounts': 8, 'group_by_asn': True}` | 0.48 | 0.23 | 1.00 | 0.00 |
| `{'min_failures': 20, 'min_accounts': 8, 'group_by_asn': False}` | 0.33 | 0.00 | 1.00 | 0.00 |
| `{'min_failures': 20, 'min_accounts': 10, 'group_by_asn': True}` | 0.48 | 0.23 | 1.00 | 0.00 |
| `{'min_failures': 20, 'min_accounts': 10, 'group_by_asn': False}` | 0.33 | 0.00 | 1.00 | 0.00 |
| `{'min_failures': 20, 'min_accounts': 20, 'group_by_asn': True}` | 0.48 | 0.23 | 1.00 | 0.00 |
| `{'min_failures': 20, 'min_accounts': 20, 'group_by_asn': False}` | 0.33 | 0.00 | 1.00 | 0.00 |
| `{'min_failures': 10, 'min_accounts': 8, 'group_by_asn': True}` **(chosen)** | 1.00 | 1.00 | 1.00 | 0.00 |
| `{'min_failures': 10, 'min_accounts': 8, 'group_by_asn': False}` | 1.00 | 1.00 | 1.00 | 0.00 |
| `{'min_failures': 10, 'min_accounts': 10, 'group_by_asn': True}` | 1.00 | 1.00 | 1.00 | 0.00 |
| `{'min_failures': 10, 'min_accounts': 10, 'group_by_asn': False}` | 1.00 | 1.00 | 1.00 | 0.00 |
| `{'min_failures': 15, 'min_accounts': 15, 'group_by_asn': True}` | 1.00 | 1.00 | 1.00 | 0.00 |
| `{'min_failures': 15, 'min_accounts': 15, 'group_by_asn': False}` | 1.00 | 1.00 | 1.00 | 0.00 |
| `{'min_failures': 15, 'min_accounts': 8, 'group_by_asn': True}` | 1.00 | 1.00 | 1.00 | 0.00 |
| `{'min_failures': 15, 'min_accounts': 8, 'group_by_asn': False}` | 1.00 | 1.00 | 1.00 | 0.00 |
| `{'min_failures': 15, 'min_accounts': 10, 'group_by_asn': True}` | 1.00 | 1.00 | 1.00 | 0.00 |
| `{'min_failures': 15, 'min_accounts': 10, 'group_by_asn': False}` | 1.00 | 1.00 | 1.00 | 0.00 |
| `{'min_failures': 30, 'min_accounts': 15, 'group_by_asn': True}` | 0.48 | 0.23 | 1.00 | 0.00 |
| `{'min_failures': 30, 'min_accounts': 15, 'group_by_asn': False}` | 0.33 | 0.00 | 1.00 | 0.00 |
| `{'min_failures': 30, 'min_accounts': 8, 'group_by_asn': True}` | 0.48 | 0.23 | 1.00 | 0.00 |
| `{'min_failures': 30, 'min_accounts': 8, 'group_by_asn': False}` | 0.33 | 0.00 | 1.00 | 0.00 |
| `{'min_failures': 30, 'min_accounts': 10, 'group_by_asn': True}` | 0.48 | 0.23 | 1.00 | 0.00 |
| `{'min_failures': 30, 'min_accounts': 10, 'group_by_asn': False}` | 0.33 | 0.00 | 1.00 | 0.00 |
| `{'min_failures': 30, 'min_accounts': 20, 'group_by_asn': True}` | 0.48 | 0.23 | 1.00 | 0.00 |
| `{'min_failures': 30, 'min_accounts': 20, 'group_by_asn': False}` | 0.33 | 0.00 | 1.00 | 0.00 |

## password_spraying

| params | recall | evasion recall | precision | false alerts/day |
|---|---|---|---|---|
| `{'min_accounts': 10, 'window_seconds': 3600}` | 0.33 | 0.00 | 0.81 | 0.08 |
| `{'min_accounts': 10, 'window_seconds': 1800}` | 0.33 | 0.00 | 0.87 | 0.05 |
| `{'min_accounts': 10, 'window_seconds': 7200}` | 0.67 | 0.50 | 0.94 | 0.08 |
| `{'min_accounts': 6, 'window_seconds': 3600}` | 1.00 | 1.00 | 0.94 | 0.15 |
| `{'min_accounts': 6, 'window_seconds': 1800}` | 0.67 | 0.50 | 0.92 | 0.10 |
| `{'min_accounts': 6, 'window_seconds': 7200}` | 1.00 | 1.00 | 0.94 | 0.15 |
| `{'min_accounts': 8, 'window_seconds': 3600}` **(chosen)** | 1.00 | 1.00 | 0.96 | 0.09 |
| `{'min_accounts': 8, 'window_seconds': 1800}` | 0.67 | 0.50 | 0.94 | 0.07 |
| `{'min_accounts': 8, 'window_seconds': 7200}` | 1.00 | 1.00 | 0.96 | 0.09 |
| `{'min_accounts': 15, 'window_seconds': 3600}` | 0.33 | 0.00 | 0.90 | 0.04 |
| `{'min_accounts': 15, 'window_seconds': 1800}` | 0.33 | 0.00 | 0.98 | 0.01 |
| `{'min_accounts': 15, 'window_seconds': 7200}` | 0.67 | 0.50 | 0.97 | 0.04 |
| `{'min_accounts': 20, 'window_seconds': 3600}` | 0.33 | 0.00 | 1.00 | 0.00 |
| `{'min_accounts': 20, 'window_seconds': 1800}` | 0.33 | 0.00 | 1.00 | 0.00 |
| `{'min_accounts': 20, 'window_seconds': 7200}` | 0.33 | 0.00 | 1.00 | 0.00 |
| `{'min_accounts': 30, 'window_seconds': 3600}` | 0.33 | 0.00 | 1.00 | 0.00 |
| `{'min_accounts': 30, 'window_seconds': 1800}` | 0.32 | 0.00 | 1.00 | 0.00 |
| `{'min_accounts': 30, 'window_seconds': 7200}` | 0.33 | 0.00 | 1.00 | 0.00 |

## impossible_travel

| params | recall | evasion recall | precision | false alerts/day |
|---|---|---|---|---|
| `{'ignore_asns': [], 'min_distance_km': 500, 'min_speed_kmh': 900}` | 0.67 | 0.00 | 0.02 | 12.75 |
| `{'ignore_asns': [], 'min_distance_km': 500, 'min_speed_kmh': 700}` | 0.67 | 0.00 | 0.02 | 13.83 |
| `{'ignore_asns': [], 'min_distance_km': 500, 'min_speed_kmh': 1200}` | 0.67 | 0.00 | 0.02 | 12.24 |
| `{'ignore_asns': [], 'min_distance_km': 300, 'min_speed_kmh': 900}` | 0.67 | 0.00 | 0.02 | 12.76 |
| `{'ignore_asns': [], 'min_distance_km': 300, 'min_speed_kmh': 700}` | 0.67 | 0.00 | 0.02 | 13.84 |
| `{'ignore_asns': [], 'min_distance_km': 300, 'min_speed_kmh': 1200}` | 0.67 | 0.00 | 0.02 | 12.24 |
| `{'ignore_asns': [], 'min_distance_km': 1000, 'min_speed_kmh': 900}` | 0.67 | 0.00 | 0.02 | 12.68 |
| `{'ignore_asns': [], 'min_distance_km': 1000, 'min_speed_kmh': 700}` | 0.67 | 0.00 | 0.02 | 13.76 |
| `{'ignore_asns': [], 'min_distance_km': 1000, 'min_speed_kmh': 1200}` | 0.67 | 0.00 | 0.02 | 12.17 |
| `{'ignore_asns': [4200099001, 4200099002, 4200099003, 4200099004], 'min_distance_km': 500, 'min_speed_kmh': 900}` | 0.67 | 0.00 | 0.46 | 0.33 |
| `{'ignore_asns': [4200099001, 4200099002, 4200099003, 4200099004], 'min_distance_km': 500, 'min_speed_kmh': 700}` | 0.67 | 0.00 | 0.41 | 0.40 |
| `{'ignore_asns': [4200099001, 4200099002, 4200099003, 4200099004], 'min_distance_km': 500, 'min_speed_kmh': 1200}` | 0.67 | 0.00 | 0.53 | 0.25 |
| `{'ignore_asns': [4200099001, 4200099002, 4200099003, 4200099004], 'min_distance_km': 300, 'min_speed_kmh': 900}` | 0.67 | 0.00 | 0.46 | 0.33 |
| `{'ignore_asns': [4200099001, 4200099002, 4200099003, 4200099004], 'min_distance_km': 300, 'min_speed_kmh': 700}` | 0.67 | 0.00 | 0.41 | 0.40 |
| `{'ignore_asns': [4200099001, 4200099002, 4200099003, 4200099004], 'min_distance_km': 300, 'min_speed_kmh': 1200}` | 0.67 | 0.00 | 0.53 | 0.25 |
| `{'ignore_asns': [4200099001, 4200099002, 4200099003, 4200099004], 'min_distance_km': 1000, 'min_speed_kmh': 900}` | 0.67 | 0.00 | 0.46 | 0.33 |
| `{'ignore_asns': [4200099001, 4200099002, 4200099003, 4200099004], 'min_distance_km': 1000, 'min_speed_kmh': 700}` | 0.67 | 0.00 | 0.41 | 0.40 |
| `{'ignore_asns': [4200099001, 4200099002, 4200099003, 4200099004], 'min_distance_km': 1000, 'min_speed_kmh': 1200}` **(chosen)** | 0.67 | 0.00 | 0.53 | 0.25 |

## mfa_fatigue

| params | recall | evasion recall | precision | false alerts/day |
|---|---|---|---|---|
| `{'min_prompts': 5, 'window_seconds': 600}` | 0.68 | 0.05 | 0.02 | 11.79 |
| `{'min_prompts': 5, 'window_seconds': 300}` | 0.68 | 0.05 | 0.02 | 11.75 |
| `{'min_prompts': 5, 'window_seconds': 900}` | 1.00 | 1.00 | 0.04 | 11.82 |
| `{'min_prompts': 4, 'window_seconds': 600}` | 1.00 | 1.00 | 0.02 | 17.18 |
| `{'min_prompts': 4, 'window_seconds': 300}` | 0.68 | 0.05 | 0.01 | 17.16 |
| `{'min_prompts': 4, 'window_seconds': 900}` | 1.00 | 1.00 | 0.02 | 17.19 |
| `{'min_prompts': 6, 'window_seconds': 600}` | 0.68 | 0.05 | 0.04 | 5.77 |
| `{'min_prompts': 6, 'window_seconds': 300}` | 0.67 | 0.00 | 0.04 | 5.68 |
| `{'min_prompts': 6, 'window_seconds': 900}` | 0.98 | 0.95 | 0.06 | 5.90 |
| `{'min_prompts': 7, 'window_seconds': 600}` | 0.68 | 0.05 | 0.43 | 0.29 |
| `{'min_prompts': 7, 'window_seconds': 300}` | 0.67 | 0.00 | 0.59 | 0.15 |
| `{'min_prompts': 7, 'window_seconds': 900}` | 0.68 | 0.05 | 0.34 | 0.44 |
| `{'min_prompts': 8, 'window_seconds': 600}` | 0.67 | 0.00 | 0.47 | 0.25 |
| `{'min_prompts': 8, 'window_seconds': 300}` **(chosen)** | 0.67 | 0.00 | 0.64 | 0.12 |
| `{'min_prompts': 8, 'window_seconds': 900}` | 0.68 | 0.05 | 0.38 | 0.37 |

## takeover_export

| params | recall | evasion recall | precision | false alerts/day |
|---|---|---|---|---|
| `{'min_export_bytes': 52428800, 'change_within_seconds': 1800, 'export_within_seconds': 3600}` | 0.67 | 0.00 | 0.85 | 0.03 |
| `{'min_export_bytes': 52428800, 'change_within_seconds': 1800, 'export_within_seconds': 1800}` | 0.67 | 0.00 | 0.89 | 0.02 |
| `{'min_export_bytes': 52428800, 'change_within_seconds': 1800, 'export_within_seconds': 7200}` | 0.67 | 0.00 | 0.85 | 0.03 |
| `{'min_export_bytes': 52428800, 'change_within_seconds': 900, 'export_within_seconds': 3600}` | 0.67 | 0.00 | 0.91 | 0.01 |
| `{'min_export_bytes': 52428800, 'change_within_seconds': 900, 'export_within_seconds': 1800}` | 0.67 | 0.00 | 0.91 | 0.01 |
| `{'min_export_bytes': 52428800, 'change_within_seconds': 900, 'export_within_seconds': 7200}` | 0.67 | 0.00 | 0.91 | 0.01 |
| `{'min_export_bytes': 52428800, 'change_within_seconds': 3600, 'export_within_seconds': 3600}` | 0.67 | 0.00 | 0.85 | 0.03 |
| `{'min_export_bytes': 52428800, 'change_within_seconds': 3600, 'export_within_seconds': 1800}` | 0.67 | 0.00 | 0.89 | 0.02 |
| `{'min_export_bytes': 52428800, 'change_within_seconds': 3600, 'export_within_seconds': 7200}` | 1.00 | 1.00 | 0.90 | 0.03 |
| `{'min_export_bytes': 20971520, 'change_within_seconds': 1800, 'export_within_seconds': 3600}` | 0.67 | 0.00 | 0.85 | 0.03 |
| `{'min_export_bytes': 20971520, 'change_within_seconds': 1800, 'export_within_seconds': 1800}` | 0.67 | 0.00 | 0.89 | 0.02 |
| `{'min_export_bytes': 20971520, 'change_within_seconds': 1800, 'export_within_seconds': 7200}` | 0.67 | 0.00 | 0.85 | 0.03 |
| `{'min_export_bytes': 20971520, 'change_within_seconds': 900, 'export_within_seconds': 3600}` | 0.67 | 0.00 | 0.91 | 0.01 |
| `{'min_export_bytes': 20971520, 'change_within_seconds': 900, 'export_within_seconds': 1800}` | 0.67 | 0.00 | 0.91 | 0.01 |
| `{'min_export_bytes': 20971520, 'change_within_seconds': 900, 'export_within_seconds': 7200}` | 0.67 | 0.00 | 0.91 | 0.01 |
| `{'min_export_bytes': 20971520, 'change_within_seconds': 3600, 'export_within_seconds': 3600}` | 0.67 | 0.00 | 0.85 | 0.03 |
| `{'min_export_bytes': 20971520, 'change_within_seconds': 3600, 'export_within_seconds': 1800}` | 0.67 | 0.00 | 0.89 | 0.02 |
| `{'min_export_bytes': 20971520, 'change_within_seconds': 3600, 'export_within_seconds': 7200}` | 1.00 | 1.00 | 0.90 | 0.03 |
| `{'min_export_bytes': 104857600, 'change_within_seconds': 1800, 'export_within_seconds': 3600}` | 0.67 | 0.00 | 0.87 | 0.02 |
| `{'min_export_bytes': 104857600, 'change_within_seconds': 1800, 'export_within_seconds': 1800}` | 0.67 | 0.00 | 0.91 | 0.01 |
| `{'min_export_bytes': 104857600, 'change_within_seconds': 1800, 'export_within_seconds': 7200}` | 0.67 | 0.00 | 0.87 | 0.02 |
| `{'min_export_bytes': 104857600, 'change_within_seconds': 900, 'export_within_seconds': 3600}` | 0.67 | 0.00 | 0.93 | 0.01 |
| `{'min_export_bytes': 104857600, 'change_within_seconds': 900, 'export_within_seconds': 1800}` | 0.67 | 0.00 | 0.93 | 0.01 |
| `{'min_export_bytes': 104857600, 'change_within_seconds': 900, 'export_within_seconds': 7200}` | 0.67 | 0.00 | 0.93 | 0.01 |
| `{'min_export_bytes': 104857600, 'change_within_seconds': 3600, 'export_within_seconds': 3600}` | 0.67 | 0.00 | 0.87 | 0.02 |
| `{'min_export_bytes': 104857600, 'change_within_seconds': 3600, 'export_within_seconds': 1800}` | 0.67 | 0.00 | 0.91 | 0.01 |
| `{'min_export_bytes': 104857600, 'change_within_seconds': 3600, 'export_within_seconds': 7200}` **(chosen)** | 1.00 | 1.00 | 0.91 | 0.02 |
