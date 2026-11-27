-- name: GetUserEntitlements :one
SELECT
    plan_code,
    status,
    scheduled_change_action,
    current_period_end,
    max_apps,
    max_devices,
    monthly_alerts,
    alerts_used,
    max_connections,
    alert_history_days
FROM billing_subscriptions
WHERE user_id = CAST(sqlc.arg(user_id) AS text)::uuid;

-- name: ConsumeAlertUsage :one
WITH consumed AS (
    UPDATE billing_subscriptions
    SET
        alerts_used = alerts_used + sqlc.arg(amount),
        updated_at = clock_timestamp()
    WHERE user_id = CAST(sqlc.arg(user_id) AS text)::uuid
      AND current_period_end = sqlc.arg(period_end)
      AND monthly_alerts = sqlc.arg(alert_limit)
      AND status IN ('active', 'trialing', 'past_due', 'canceled')
      AND current_period_end > clock_timestamp()
      AND alerts_used + sqlc.arg(amount) <= monthly_alerts
    RETURNING user_id
)
SELECT EXISTS(SELECT 1 FROM consumed) AS consumed;
