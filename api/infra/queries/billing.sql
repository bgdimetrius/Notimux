-- name: GetBillingUser :one
SELECT
    replace(u.id::text, '-', '') AS user_id,
    COALESCE(c.paddle_customer_id, '')::text AS paddle_customer_id,
    COALESCE(s.paddle_subscription_id, '')::text AS paddle_subscription_id,
    COALESCE(s.status, '')::text AS subscription_status
FROM users AS u
LEFT JOIN billing_customers AS c ON c.user_id = u.id
LEFT JOIN billing_subscriptions AS s ON s.user_id = u.id
WHERE u.id = CAST(sqlc.arg(user_id) AS text)::uuid;

-- name: GetBillingUserByPaddleCustomer :one
SELECT
    replace(u.id::text, '-', '') AS user_id,
    c.paddle_customer_id,
    COALESCE(s.paddle_subscription_id, '')::text AS paddle_subscription_id,
    COALESCE(s.status, '')::text AS subscription_status
FROM billing_customers AS c
JOIN users AS u ON u.id = c.user_id
LEFT JOIN billing_subscriptions AS s ON s.user_id = u.id
WHERE c.paddle_customer_id = sqlc.arg(paddle_customer_id);

-- name: GetBillingSummary :one
SELECT
    plan_code,
    billing_interval,
    status,
    scheduled_change_action,
    current_period_start,
    current_period_end,
    price,
    currency,
    max_apps,
    max_devices,
    monthly_alerts,
    alerts_used,
    max_connections,
    alert_history_days
FROM billing_subscriptions
WHERE user_id = CAST(sqlc.arg(user_id) AS text)::uuid;

-- name: GetBillingTransactions :many
SELECT
    paddle_transaction_id,
    invoice_number,
    amount,
    currency,
    status,
    created_at
FROM billing_transactions
WHERE user_id = CAST(sqlc.arg(user_id) AS text)::uuid
ORDER BY created_at DESC, paddle_transaction_id DESC
LIMIT sqlc.arg(limit_count);

-- name: BillingTransactionOwned :one
SELECT EXISTS (
    SELECT 1
    FROM billing_transactions
    WHERE user_id = CAST(sqlc.arg(user_id) AS text)::uuid
      AND paddle_transaction_id = sqlc.arg(paddle_transaction_id)
) AS owned;

-- name: SavePaddleCustomer :exec
INSERT INTO billing_customers (
    user_id,
    paddle_customer_id,
    updated_at
) VALUES (
    CAST(sqlc.arg(user_id) AS text)::uuid,
    sqlc.arg(paddle_customer_id),
    clock_timestamp()
)
ON CONFLICT (user_id) DO UPDATE SET
    paddle_customer_id = EXCLUDED.paddle_customer_id,
    updated_at = clock_timestamp();

-- name: InsertPaddleWebhookEvent :one
WITH inserted AS (
    INSERT INTO paddle_webhook_events (
        event_id,
        notification_id,
        event_type,
        occurred_at,
        payload
    ) VALUES (
        sqlc.arg(event_id),
        sqlc.arg(notification_id),
        sqlc.arg(event_type),
        sqlc.arg(occurred_at),
        sqlc.arg(payload)::jsonb
    )
    ON CONFLICT DO NOTHING
    RETURNING event_id
)
SELECT EXISTS(SELECT 1 FROM inserted) AS inserted;

-- name: GetPendingPaddleWebhookEvents :many
WITH candidates AS (
    SELECT event_id
    FROM paddle_webhook_events
    WHERE attempts < 10
      AND (
          (status IN ('pending', 'failed') AND next_attempt_at <= clock_timestamp())
          OR (status = 'processing' AND locked_at < clock_timestamp() - interval '5 minutes')
      )
    ORDER BY occurred_at, event_id
    FOR UPDATE SKIP LOCKED
    LIMIT sqlc.arg(limit_count)
),
claimed AS (
    UPDATE paddle_webhook_events AS e
    SET
        status = 'processing',
        attempts = e.attempts + 1,
        locked_at = clock_timestamp(),
        updated_at = clock_timestamp()
    FROM candidates AS c
    WHERE e.event_id = c.event_id
    RETURNING e.event_id, e.payload
)
SELECT event_id, payload
FROM claimed
ORDER BY event_id;

-- name: UpsertPaddleSubscription :exec
INSERT INTO billing_subscriptions (
    user_id,
    paddle_subscription_id,
    paddle_customer_id,
    paddle_price_id,
    paddle_product_id,
    plan_code,
    billing_interval,
    status,
    scheduled_change_action,
    current_period_start,
    current_period_end,
    price,
    currency,
    max_apps,
    max_devices,
    monthly_alerts,
    alerts_used,
    max_connections,
    alert_history_days,
    paddle_event_id,
    paddle_event_occurred_at,
    updated_at
) VALUES (
    CAST(sqlc.arg(user_id) AS text)::uuid,
    sqlc.arg(paddle_subscription_id),
    sqlc.arg(paddle_customer_id),
    sqlc.arg(paddle_price_id),
    sqlc.arg(paddle_product_id),
    sqlc.arg(plan_code),
    sqlc.arg(billing_interval),
    sqlc.arg(status),
    sqlc.arg(scheduled_change_action),
    sqlc.arg(current_period_start),
    sqlc.arg(current_period_end),
    sqlc.arg(price),
    sqlc.arg(currency),
    sqlc.arg(max_apps),
    sqlc.arg(max_devices),
    sqlc.arg(monthly_alerts),
    0,
    sqlc.arg(max_connections),
    sqlc.arg(alert_history_days),
    sqlc.arg(paddle_event_id),
    sqlc.arg(paddle_event_occurred_at),
    clock_timestamp()
)
ON CONFLICT (user_id) DO UPDATE SET
    paddle_subscription_id = EXCLUDED.paddle_subscription_id,
    paddle_customer_id = EXCLUDED.paddle_customer_id,
    paddle_price_id = EXCLUDED.paddle_price_id,
    paddle_product_id = EXCLUDED.paddle_product_id,
    plan_code = EXCLUDED.plan_code,
    billing_interval = EXCLUDED.billing_interval,
    status = EXCLUDED.status,
    scheduled_change_action = EXCLUDED.scheduled_change_action,
    current_period_start = EXCLUDED.current_period_start,
    current_period_end = EXCLUDED.current_period_end,
    price = EXCLUDED.price,
    currency = EXCLUDED.currency,
    max_apps = EXCLUDED.max_apps,
    max_devices = EXCLUDED.max_devices,
    monthly_alerts = EXCLUDED.monthly_alerts,
    alerts_used = CASE
        WHEN billing_subscriptions.current_period_start = EXCLUDED.current_period_start
         AND billing_subscriptions.current_period_end = EXCLUDED.current_period_end
        THEN LEAST(billing_subscriptions.alerts_used, EXCLUDED.monthly_alerts)
        ELSE 0
    END,
    max_connections = EXCLUDED.max_connections,
    alert_history_days = EXCLUDED.alert_history_days,
    paddle_event_id = EXCLUDED.paddle_event_id,
    paddle_event_occurred_at = EXCLUDED.paddle_event_occurred_at,
    updated_at = clock_timestamp()
WHERE (billing_subscriptions.paddle_event_occurred_at, billing_subscriptions.paddle_event_id)
    < (EXCLUDED.paddle_event_occurred_at, EXCLUDED.paddle_event_id);

-- name: UpsertPaddleTransaction :exec
INSERT INTO billing_transactions (
    paddle_transaction_id,
    user_id,
    paddle_customer_id,
    paddle_subscription_id,
    invoice_number,
    amount,
    currency,
    status,
    paddle_event_id,
    paddle_event_occurred_at,
    created_at,
    updated_at
) VALUES (
    sqlc.arg(paddle_transaction_id),
    CAST(sqlc.arg(user_id) AS text)::uuid,
    sqlc.arg(paddle_customer_id),
    sqlc.arg(paddle_subscription_id),
    sqlc.arg(invoice_number),
    sqlc.arg(amount),
    sqlc.arg(currency),
    sqlc.arg(status),
    sqlc.arg(paddle_event_id),
    sqlc.arg(paddle_event_occurred_at),
    sqlc.arg(paddle_event_occurred_at),
    clock_timestamp()
)
ON CONFLICT (paddle_transaction_id) DO UPDATE SET
    user_id = EXCLUDED.user_id,
    paddle_customer_id = EXCLUDED.paddle_customer_id,
    paddle_subscription_id = EXCLUDED.paddle_subscription_id,
    invoice_number = EXCLUDED.invoice_number,
    amount = EXCLUDED.amount,
    currency = EXCLUDED.currency,
    status = EXCLUDED.status,
    paddle_event_id = EXCLUDED.paddle_event_id,
    paddle_event_occurred_at = EXCLUDED.paddle_event_occurred_at,
    updated_at = clock_timestamp()
WHERE (billing_transactions.paddle_event_occurred_at, billing_transactions.paddle_event_id)
    < (EXCLUDED.paddle_event_occurred_at, EXCLUDED.paddle_event_id);

-- name: MarkPaddleWebhookEventProcessed :exec
UPDATE paddle_webhook_events
SET
    status = 'processed',
    processed_at = sqlc.arg(processed_at),
    locked_at = NULL,
    last_error = '',
    updated_at = clock_timestamp()
WHERE event_id = sqlc.arg(event_id)
  AND status = 'processing';

-- name: MarkPaddleWebhookEventFailed :exec
UPDATE paddle_webhook_events
SET
    status = CASE WHEN attempts >= 10 THEN 'dead' ELSE 'failed' END,
    next_attempt_at = clock_timestamp() + interval '30 seconds' * attempts,
    locked_at = NULL,
    last_error = left(sqlc.arg(last_error), 4000),
    updated_at = clock_timestamp()
WHERE event_id = sqlc.arg(event_id)
  AND status = 'processing';
