-- Accounts that saw failed logins from 5 or more distinct IPs in the last day of data
-- (the shape of a distributed attack that per-IP rules miss).
SELECT user_key, count(DISTINCT src_ip) AS ips, count(*) AS failures
FROM events
WHERE event_type = 'login_attempt' AND outcome = 'failure'
  AND ts > (SELECT max(ts) FROM events) - interval '24 hours'
GROUP BY user_key
HAVING count(DISTINCT src_ip) >= 5
ORDER BY ips DESC, user_key
LIMIT 50;
