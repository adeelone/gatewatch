-- Which source IPs failed the most logins in the last hour of data, and against how many accounts?
SELECT src_ip, count(*) AS failures, count(DISTINCT user_key) AS accounts
FROM events
WHERE event_type = 'login_attempt' AND outcome = 'failure'
  AND ts > (SELECT max(ts) FROM events) - interval '1 hour'
GROUP BY src_ip
ORDER BY failures DESC, src_ip
LIMIT 20;
