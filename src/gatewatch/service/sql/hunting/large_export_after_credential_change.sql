-- Exports over 50 MB within two hours after a password or MFA change by the same user.
SELECT e.user_key, c.ts AS change_ts, e.ts AS export_ts, e.bytes_out
FROM events e
JOIN events c
  ON c.user_key = e.user_key
 AND c.event_type IN ('password_change', 'mfa_change')
 AND e.ts BETWEEN c.ts AND c.ts + interval '2 hours'
WHERE e.event_type = 'data_export' AND e.bytes_out >= 52428800
ORDER BY e.ts DESC
LIMIT 50;
