-- +goose Up
CREATE TYPE auth_provider AS ENUM (
    'email',
    'google',
    'github'
);

CREATE TYPE purpose AS ENUM (
    'sign_up',
    'login',
    'password_reset'
);

CREATE TYPE user_picture AS ENUM (
    'picutre1',
    'picutre2',
    'picutre3'
);

CREATE TYPE app_picture AS ENUM (
    'picutre1',
    'picutre2',
    'picutre3'
);

CREATE TYPE device_picture AS ENUM (
    'picutre1',
    'picutre2',
    'picutre3'
);

CREATE TYPE os AS ENUM (
    'linux',
    'windows',
    'macos',
    'android',
    'ios'
);

CREATE TABLE users (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    email text NOT NULL UNIQUE,
    name text NOT NULL,
    picture user_picture NOT NULL,
    picture_path text NOT NULL,
    primary_provider auth_provider NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),

    CONSTRAINT users_email_valid CHECK (
        email = lower(btrim(email))
        AND char_length(email) BETWEEN 3 AND 320
        AND email ~ '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$'
    ),
    CONSTRAINT users_name_valid CHECK (
        name = btrim(name)
        AND char_length(name) BETWEEN 1 AND 100
    ),
    CONSTRAINT users_picture_path_valid CHECK (
        char_length(picture_path) BETWEEN 1 AND 2048
        AND picture_path = btrim(picture_path, '/ ')
        AND picture_path !~ '//'
        AND picture_path !~ '(^|/)\.{1,2}(/|$)'
        AND picture_path !~ '[[:cntrl:]]'
        AND position(chr(92) IN picture_path) = 0
    ),
    CONSTRAINT users_created_at_valid CHECK (
        created_at <= statement_timestamp()
    ),
    CONSTRAINT users_updated_at_valid CHECK (
        updated_at >= created_at
        AND updated_at <= statement_timestamp()
    )
);

CREATE TABLE auth_identities (
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider auth_provider NOT NULL,
    provider_user_id text NOT NULL,
    password_hash text,
    email_verified boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (provider, provider_user_id),

    CONSTRAINT provider_user_id_format CHECK (
        CASE provider
            WHEN 'google'::auth_provider THEN
                char_length(provider_user_id) BETWEEN 1 AND 255
                AND octet_length(provider_user_id) =
                    char_length(provider_user_id)
                AND provider_user_id !~ '[[:space:][:cntrl:]]'
            WHEN 'github'::auth_provider THEN
                provider_user_id ~ '^[1-9][0-9]{0,19}$'
            WHEN 'email'::auth_provider THEN
                provider_user_id ~
                    '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$'
            ELSE false
        END
    ),
    CONSTRAINT password_hash_format CHECK (
        CASE provider
            WHEN 'email'::auth_provider THEN
                password_hash IS NOT NULL
                AND password_hash ~ '^[0-9a-f]{64}\$[0-9a-f]{32}$'
            ELSE
                password_hash IS NULL
        END
    ),
    CONSTRAINT auth_identities_email_shape CHECK (
        (provider = 'email' AND password_hash IS NOT NULL)
        OR (provider <> 'email' AND password_hash IS NULL AND NOT email_verified)
    ),
    CONSTRAINT auth_identities_created_at_valid CHECK (
        created_at <= statement_timestamp()
    ),
    CONSTRAINT auth_identities_updated_at_valid CHECK (
        updated_at >= created_at
        AND updated_at <= statement_timestamp()
    )
);

CREATE INDEX auth_identities_user_id_idx ON auth_identities (user_id);

CREATE TABLE auth_email_challenges (
    email text NOT NULL,
    purpose purpose NOT NULL,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash text NOT NULL,
    expires_at timestamptz NOT NULL,
    attempts integer NOT NULL DEFAULT 0,
    max_attempts integer NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (email, purpose),

    CONSTRAINT auth_email_challenges_email_valid CHECK (
        email = lower(btrim(email))
        AND char_length(email) BETWEEN 3 AND 320
        AND email ~ '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$'
    ),
    CONSTRAINT auth_email_challenges_code_hash_format CHECK (
        code_hash ~ '^[0-9a-f]{64}$'
    ),
    CONSTRAINT auth_email_challenges_expiry_valid CHECK (
        isfinite(expires_at)
        AND expires_at > created_at
        AND expires_at <= created_at + interval '10 minutes'
    ),
    CONSTRAINT auth_email_challenges_attempts_valid CHECK (
        max_attempts = 5
        AND attempts BETWEEN 0 AND max_attempts
    ),
    CONSTRAINT auth_email_challenges_created_at_valid CHECK (
        created_at <= statement_timestamp()
    ),
    CONSTRAINT auth_email_challenges_updated_at_valid CHECK (
        updated_at >= created_at
        AND updated_at <= statement_timestamp()
    )
);

CREATE INDEX auth_email_challenges_expiry_idx ON auth_email_challenges (expires_at);

CREATE TABLE auth_api_tokens (
    id text NOT NULL DEFAULT gen_random_uuid()::text,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title text NOT NULL,
    token text NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (id),

    CONSTRAINT auth_api_tokens_id_format CHECK (
        id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
    ),
    CONSTRAINT auth_api_tokens_title_valid CHECK (
        title = btrim(title)
        AND char_length(title) BETWEEN 1 AND 100
        AND title !~ '[[:cntrl:]]'
    ),
    CONSTRAINT auth_api_tokens_token_valid CHECK (
        char_length(token) BETWEEN 80 AND 4096
        AND token ~ '^sk_[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$'
    ),
    CONSTRAINT auth_api_tokens_created_at_valid CHECK (
        isfinite(created_at)
        AND created_at <= clock_timestamp()
    )
);

CREATE INDEX auth_api_tokens_user_id_idx
    ON auth_api_tokens (user_id, created_at, id);

CREATE TABLE auth_sessions (
    id text PRIMARY KEY,
    user_id uuid NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    access_token_id text NOT NULL,
    expires_at timestamptz NOT NULL,
    refresh_expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),

    CONSTRAINT auth_sessions_access_token_id_format CHECK (
        access_token_id ~ '^[0-9a-f]{32}$'
    ),
    CONSTRAINT auth_sessions_expires_at_valid CHECK (
        expires_at > statement_timestamp()
    ),
    CONSTRAINT auth_sessions_refresh_expires_at_valid CHECK (
        refresh_expires_at > statement_timestamp()
        AND refresh_expires_at > created_at
        AND expires_at <= refresh_expires_at
    ),
    CONSTRAINT users_created_at_valid CHECK (
        created_at <= statement_timestamp()
    ),
    CONSTRAINT users_updated_at_valid CHECK (
        updated_at >= created_at
        AND updated_at <= statement_timestamp()
    )
);

CREATE INDEX auth_sessions_expiry_idx ON auth_sessions (expires_at);

CREATE TABLE auth_refresh_tokens (
    token_hash text PRIMARY KEY,
    session_id text NOT NULL REFERENCES auth_sessions(id) ON DELETE CASCADE,
    replaced_by_hash text,
    consumed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),

    CONSTRAINT auth_refresh_tokens_token_hash_format CHECK (
        token_hash ~ '^[0-9a-f]{64}$'
    ),
    CONSTRAINT auth_refresh_tokens_replacement_hash_valid CHECK (
        replaced_by_hash IS NULL
        OR (replaced_by_hash ~ '^[0-9a-f]{64}$' AND replaced_by_hash <> token_hash)
    ),
    CONSTRAINT auth_refresh_tokens_consumed_at_valid CHECK (
        consumed_at IS NULL
        OR (isfinite(consumed_at) AND consumed_at >= created_at)
    ),
    CONSTRAINT auth_refresh_tokens_rotation_state_valid CHECK (
        (consumed_at IS NULL) = (replaced_by_hash IS NULL)
    ),
    CONSTRAINT auth_refresh_tokens_created_at_valid CHECK (
        created_at <= statement_timestamp()
    )
);

CREATE INDEX auth_refresh_tokens_session_idx
    ON auth_refresh_tokens (session_id, created_at);

CREATE FUNCTION save_auth_session(
    p_session_id text,
    p_user_id text,
    p_refresh_hash text,
    p_access_token_id text,
    p_expires_at timestamptz,
    p_absolute_expires_at timestamptz
) RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
    -- A per-user transaction lock makes concurrent logins replace each other
    -- deterministically without mixing their refresh-token families.
    PERFORM pg_advisory_xact_lock(hashtextextended(p_user_id, 0));

    DELETE FROM auth_sessions
    WHERE user_id = p_user_id;

    INSERT INTO auth_sessions (
        id,
        user_id,
        access_token_id,
        expires_at,
        absolute_expires_at
    ) VALUES (
        p_session_id,
        p_user_id,
        p_access_token_id,
        p_expires_at,
        p_absolute_expires_at
    );

    INSERT INTO auth_refresh_tokens (token_hash, session_id)
    VALUES (p_refresh_hash, p_session_id);
END;
$$;

CREATE FUNCTION rotate_auth_session(
    p_session_id text,
    p_user_id text,
    p_old_refresh_hash text,
    p_new_refresh_hash text,
    p_access_token_id text,
    p_expires_at timestamptz,
    p_reuse_before timestamptz
) RETURNS text
LANGUAGE plpgsql
AS $$
DECLARE
    token_consumed_at timestamptz;
    session_absolute_expires_at timestamptz;
BEGIN
    SELECT
        token.consumed_at,
        auth_session.absolute_expires_at
    INTO
        token_consumed_at,
        session_absolute_expires_at
    FROM auth_sessions AS auth_session
    JOIN auth_refresh_tokens AS token ON token.session_id = auth_session.id
    WHERE auth_session.id = p_session_id
      AND auth_session.user_id = p_user_id
      AND token.token_hash = p_old_refresh_hash
      AND auth_session.expires_at > clock_timestamp()
      AND auth_session.absolute_expires_at > clock_timestamp()
    FOR UPDATE OF auth_session, token;

    IF NOT FOUND THEN
        RETURN 'invalid';
    END IF;

    IF token_consumed_at IS NOT NULL THEN
        IF token_consumed_at <= p_reuse_before THEN
            DELETE FROM auth_sessions
            WHERE id = p_session_id
              AND user_id = p_user_id;

            RETURN 'reused';
        END IF;

        RETURN 'stale';
    END IF;

    UPDATE auth_refresh_tokens
    SET
        consumed_at = clock_timestamp(),
        replaced_by_hash = p_new_refresh_hash
    WHERE token_hash = p_old_refresh_hash
      AND session_id = p_session_id;

    UPDATE auth_sessions
    SET
        access_token_id = p_access_token_id,
        expires_at = LEAST(p_expires_at, session_absolute_expires_at),
        updated_at = clock_timestamp()
    WHERE id = p_session_id
      AND user_id = p_user_id;

    INSERT INTO auth_refresh_tokens (token_hash, session_id)
    VALUES (p_new_refresh_hash, p_session_id);

    RETURN 'rotated';
END;
$$;

CREATE TABLE user_email_changes (
    user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    email text NOT NULL,
    code_hash text NOT NULL,
    expires_at timestamptz NOT NULL,
    attempts integer NOT NULL DEFAULT 0,
    max_attempts integer NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),

    CONSTRAINT user_email_changes_email_valid CHECK (
        email = lower(btrim(email))
        AND char_length(email) BETWEEN 3 AND 320
        AND email ~ '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$'
    ),
    CONSTRAINT user_email_changes_code_hash_format CHECK (
        code_hash ~ '^[0-9a-f]{64}$'
    ),
    CONSTRAINT user_email_changes_expiry_valid CHECK (
        isfinite(expires_at)
        AND expires_at > created_at
    ),
    CONSTRAINT user_email_changes_attempts_valid CHECK (
        max_attempts BETWEEN 1 AND 100
        AND attempts BETWEEN 0 AND max_attempts
    ),
    CONSTRAINT user_email_changes_created_at_valid CHECK (
        isfinite(created_at)
        AND created_at <= clock_timestamp()
    ),
    CONSTRAINT user_email_changes_updated_at_valid CHECK (
        isfinite(updated_at)
        AND updated_at >= created_at
        AND updated_at <= clock_timestamp()
    )
);

CREATE INDEX user_email_changes_expiry_idx ON user_email_changes (expires_at);

CREATE TABLE apps (
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    owner_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name text NOT NULL,
    picture app_picture NOT NULL,
    picture_path text NOT NULL,
    description text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (id),

    CONSTRAINT apps_owner_id_id_unique UNIQUE (owner_id, id),
    CONSTRAINT apps_name_valid CHECK (
        name = btrim(name)
        AND char_length(name) BETWEEN 1 AND 200
        AND name !~ '[[:cntrl:]]'
    ),
    CONSTRAINT apps_picture_path_valid CHECK (
        char_length(picture_path) BETWEEN 1 AND 2048
        AND picture_path = btrim(picture_path, '/ ')
        AND picture_path !~ '//'
        AND picture_path !~ '(^|/)\.{1,2}(/|$)'
        AND picture_path !~ '[[:cntrl:]]'
        AND position(chr(92) IN picture_path) = 0
    ),
    CONSTRAINT apps_description_valid CHECK (
        description = btrim(description)
        AND char_length(description) BETWEEN 1 AND 4000
        AND description !~ '[[:cntrl:]]'
    ),
    CONSTRAINT apps_created_at_valid CHECK (
        isfinite(created_at)
        AND created_at <= clock_timestamp()
    ),
    CONSTRAINT apps_updated_at_valid CHECK (
        isfinite(updated_at)
        AND updated_at >= created_at
        AND updated_at <= clock_timestamp()
    )
);

CREATE INDEX apps_owner_id_idx ON apps (owner_id, created_at, id);

CREATE TABLE devices (
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    owner_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name text NOT NULL,
    picture device_picture NOT NULL,
    picture_path text NOT NULL,
    description text NOT NULL,
    os os NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (id),

    CONSTRAINT devices_owner_id_id_unique UNIQUE (owner_id, id),
    CONSTRAINT devices_name_valid CHECK (
        name = btrim(name)
        AND char_length(name) BETWEEN 1 AND 200
        AND name !~ '[[:cntrl:]]'
    ),
    CONSTRAINT devices_picture_path_valid CHECK (
        char_length(picture_path) BETWEEN 1 AND 2048
        AND picture_path = btrim(picture_path, '/ ')
        AND picture_path !~ '//'
        AND picture_path !~ '(^|/)\.{1,2}(/|$)'
        AND picture_path !~ '[[:cntrl:]]'
        AND position(chr(92) IN picture_path) = 0
    ),
    CONSTRAINT devices_description_valid CHECK (
        description = btrim(description)
        AND char_length(description) BETWEEN 1 AND 4000
        AND description !~ '[[:cntrl:]]'
    ),
    CONSTRAINT devices_created_at_valid CHECK (
        isfinite(created_at)
        AND created_at <= clock_timestamp()
    ),
    CONSTRAINT devices_updated_at_valid CHECK (
        isfinite(updated_at)
        AND updated_at >= created_at
        AND updated_at <= clock_timestamp()
    )
);

CREATE INDEX devices_owner_id_idx ON devices (owner_id, created_at, id);

CREATE TABLE app_device_connections (
    owner_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    app_id uuid NOT NULL,
    device_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (app_id, device_id),
    CONSTRAINT app_device_connections_app_owner_fk
        FOREIGN KEY (owner_id, app_id) REFERENCES apps(owner_id, id) ON DELETE CASCADE,
    CONSTRAINT app_device_connections_device_owner_fk
        FOREIGN KEY (owner_id, device_id) REFERENCES devices(owner_id, id) ON DELETE CASCADE,
    CONSTRAINT app_device_connections_created_at_valid CHECK (
        isfinite(created_at)
        AND created_at <= clock_timestamp()
    )
);

CREATE INDEX app_device_connections_device_idx
    ON app_device_connections (owner_id, device_id, app_id);

CREATE TABLE billing_customers (
    user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    paddle_customer_id text NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),

    CONSTRAINT billing_customers_paddle_customer_id_format CHECK (
        paddle_customer_id ~ '^ctm_[a-z0-9]{26}$'
    ),
    CONSTRAINT billing_customers_created_at_valid CHECK (
        isfinite(created_at)
        AND created_at <= clock_timestamp()
    ),
    CONSTRAINT billing_customers_updated_at_valid CHECK (
        isfinite(updated_at)
        AND updated_at >= created_at
        AND updated_at <= clock_timestamp()
    )
);

CREATE TABLE billing_subscriptions (
    user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    paddle_subscription_id text NOT NULL UNIQUE,
    paddle_customer_id text NOT NULL REFERENCES billing_customers(paddle_customer_id),
    paddle_price_id text NOT NULL,
    paddle_product_id text NOT NULL,
    plan_code text NOT NULL,
    billing_interval text NOT NULL,
    status text NOT NULL,
    scheduled_change_action text NOT NULL DEFAULT '',
    current_period_start timestamptz NOT NULL,
    current_period_end timestamptz NOT NULL,
    price bigint NOT NULL,
    currency text NOT NULL,
    max_apps integer NOT NULL,
    max_devices integer NOT NULL,
    monthly_alerts bigint NOT NULL,
    alerts_used bigint NOT NULL DEFAULT 0,
    max_connections integer NOT NULL,
    alert_history_days integer NOT NULL,
    paddle_event_id text NOT NULL,
    paddle_event_occurred_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),

    CONSTRAINT billing_subscriptions_paddle_subscription_id_format CHECK (
        paddle_subscription_id ~ '^sub_[a-z0-9]{26}$'
    ),
    CONSTRAINT billing_subscriptions_paddle_customer_id_format CHECK (
        paddle_customer_id ~ '^ctm_[a-z0-9]{26}$'
    ),
    CONSTRAINT billing_subscriptions_paddle_price_id_format CHECK (
        paddle_price_id ~ '^pri_[a-z0-9]{26}$'
    ),
    CONSTRAINT billing_subscriptions_paddle_product_id_format CHECK (
        paddle_product_id ~ '^pro_[a-z0-9]{26}$'
    ),
    CONSTRAINT billing_subscriptions_plan_code_valid CHECK (
        plan_code ~ '^[a-z0-9][a-z0-9_-]{1,31}$'
    ),
    CONSTRAINT billing_subscriptions_interval_valid CHECK (
        billing_interval IN ('month', 'year')
    ),
    CONSTRAINT billing_subscriptions_status_valid CHECK (
        status IN ('active', 'trialing', 'past_due', 'paused', 'canceled')
    ),
    CONSTRAINT billing_subscriptions_scheduled_change_valid CHECK (
        scheduled_change_action IN ('', 'cancel', 'pause', 'resume')
    ),
    CONSTRAINT billing_subscriptions_period_valid CHECK (
        isfinite(current_period_start)
        AND isfinite(current_period_end)
        AND current_period_end > current_period_start
    ),
    CONSTRAINT billing_subscriptions_price_valid CHECK (
        price BETWEEN 0 AND 1000000000
    ),
    CONSTRAINT billing_subscriptions_currency_valid CHECK (
        currency ~ '^[A-Z]{3}$'
    ),
    CONSTRAINT billing_subscriptions_limits_valid CHECK (
        max_apps BETWEEN 0 AND 1000000
        AND max_devices BETWEEN 0 AND 1000000
        AND monthly_alerts BETWEEN 0 AND 1000000000
        AND alerts_used BETWEEN 0 AND monthly_alerts
        AND max_connections BETWEEN 0 AND 1000000
        AND alert_history_days BETWEEN 0 AND 1000000
    ),
    CONSTRAINT billing_subscriptions_paddle_event_id_format CHECK (
        paddle_event_id ~ '^evt_[a-z0-9]{26}$'
    ),
    CONSTRAINT billing_subscriptions_paddle_event_occurred_at_valid CHECK (
        isfinite(paddle_event_occurred_at)
        AND paddle_event_occurred_at <= clock_timestamp() + interval '24 hours'
    ),
    CONSTRAINT billing_subscriptions_created_at_valid CHECK (
        isfinite(created_at)
        AND created_at <= clock_timestamp()
    ),
    CONSTRAINT billing_subscriptions_updated_at_valid CHECK (
        isfinite(updated_at)
        AND updated_at >= created_at
        AND updated_at <= clock_timestamp()
    )
);

CREATE INDEX billing_subscriptions_customer_idx ON billing_subscriptions (paddle_customer_id);

CREATE TABLE billing_transactions (
    paddle_transaction_id text PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    paddle_customer_id text NOT NULL,
    paddle_subscription_id text NOT NULL DEFAULT '',
    invoice_number text NOT NULL DEFAULT '',
    amount bigint NOT NULL,
    currency text NOT NULL,
    status text NOT NULL,
    paddle_event_id text NOT NULL,
    paddle_event_occurred_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),

    CONSTRAINT billing_transactions_paddle_transaction_id_format CHECK (
        paddle_transaction_id ~ '^txn_[a-z0-9]{26}$'
    ),
    CONSTRAINT billing_transactions_paddle_customer_id_format CHECK (
        paddle_customer_id ~ '^ctm_[a-z0-9]{26}$'
    ),
    CONSTRAINT billing_transactions_paddle_subscription_id_format CHECK (
        paddle_subscription_id = ''
        OR paddle_subscription_id ~ '^sub_[a-z0-9]{26}$'
    ),
    CONSTRAINT billing_transactions_invoice_number_valid CHECK (
        invoice_number = btrim(invoice_number)
        AND char_length(invoice_number) <= 64
        AND invoice_number !~ '[[:cntrl:]]'
    ),
    CONSTRAINT billing_transactions_amount_valid CHECK (
        amount BETWEEN 0 AND 1000000000
    ),
    CONSTRAINT billing_transactions_currency_valid CHECK (
        currency ~ '^[A-Z]{3}$'
    ),
    CONSTRAINT billing_transactions_status_valid CHECK (
        status IN ('draft', 'ready', 'billed', 'paid', 'completed', 'canceled', 'past_due', 'payment_failed')
    ),
    CONSTRAINT billing_transactions_paddle_event_id_format CHECK (
        paddle_event_id ~ '^evt_[a-z0-9]{26}$'
    ),
    CONSTRAINT billing_transactions_paddle_event_occurred_at_valid CHECK (
        isfinite(paddle_event_occurred_at)
        AND paddle_event_occurred_at <= clock_timestamp() + interval '24 hours'
    ),
    CONSTRAINT billing_transactions_created_at_valid CHECK (
        isfinite(created_at)
        AND created_at <= paddle_event_occurred_at
    ),
    CONSTRAINT billing_transactions_updated_at_valid CHECK (
        isfinite(updated_at)
        AND updated_at <= clock_timestamp()
    )
);

CREATE INDEX billing_transactions_user_created_idx
    ON billing_transactions (user_id, created_at DESC, paddle_transaction_id DESC);

CREATE TABLE paddle_webhook_events (
    event_id text PRIMARY KEY,
    notification_id text NOT NULL UNIQUE,
    event_type text NOT NULL,
    occurred_at timestamptz NOT NULL,
    payload jsonb NOT NULL,
    status text NOT NULL DEFAULT 'pending',
    attempts integer NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    locked_at timestamptz,
    processed_at timestamptz,
    last_error text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),

    CONSTRAINT paddle_webhook_events_event_id_format CHECK (
        event_id ~ '^evt_[a-z0-9]{26}$'
    ),
    CONSTRAINT paddle_webhook_events_notification_id_format CHECK (
        notification_id ~ '^ntf_[a-z0-9]{26}$'
    ),
    CONSTRAINT paddle_webhook_events_event_type_valid CHECK (
        char_length(event_type) BETWEEN 3 AND 100
        AND event_type ~ '^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$'
    ),
    CONSTRAINT paddle_webhook_events_occurred_at_valid CHECK (
        isfinite(occurred_at)
        AND occurred_at <= created_at + interval '24 hours'
    ),
    CONSTRAINT paddle_webhook_events_payload_valid CHECK (
        jsonb_typeof(payload) = 'object'
    ),
    CONSTRAINT paddle_webhook_events_status_valid CHECK (
        status IN ('pending', 'processing', 'failed', 'processed', 'dead')
    ),
    CONSTRAINT paddle_webhook_events_attempts_valid CHECK (
        attempts BETWEEN 0 AND 10
    ),
    CONSTRAINT paddle_webhook_events_next_attempt_at_valid CHECK (
        isfinite(next_attempt_at)
    ),
    CONSTRAINT paddle_webhook_events_locked_at_valid CHECK (
        locked_at IS NULL
        OR (
            isfinite(locked_at)
            AND locked_at >= created_at
            AND locked_at <= clock_timestamp()
        )
    ),
    CONSTRAINT paddle_webhook_events_processed_at_valid CHECK (
        processed_at IS NULL
        OR (
            isfinite(processed_at)
            AND processed_at >= created_at
            AND processed_at <= clock_timestamp()
        )
    ),
    CONSTRAINT paddle_webhook_events_last_error_valid CHECK (
        char_length(last_error) <= 4000
    ),
    CONSTRAINT paddle_webhook_events_state_valid CHECK (
        CASE status
            WHEN 'pending' THEN
                attempts = 0
                AND locked_at IS NULL
                AND processed_at IS NULL
                AND last_error = ''
            WHEN 'processing' THEN
                attempts BETWEEN 1 AND 10
                AND locked_at IS NOT NULL
                AND processed_at IS NULL
            WHEN 'failed' THEN
                attempts BETWEEN 1 AND 9
                AND locked_at IS NULL
                AND processed_at IS NULL
                AND last_error <> ''
            WHEN 'processed' THEN
                attempts BETWEEN 1 AND 10
                AND locked_at IS NULL
                AND processed_at IS NOT NULL
                AND last_error = ''
            WHEN 'dead' THEN
                attempts = 10
                AND locked_at IS NULL
                AND processed_at IS NULL
                AND last_error <> ''
            ELSE false
        END
    ),
    CONSTRAINT paddle_webhook_events_created_at_valid CHECK (
        isfinite(created_at)
        AND created_at <= clock_timestamp()
    ),
    CONSTRAINT paddle_webhook_events_updated_at_valid CHECK (
        isfinite(updated_at)
        AND updated_at >= created_at
        AND updated_at <= clock_timestamp()
    )
);

CREATE INDEX paddle_webhook_events_work_idx
    ON paddle_webhook_events (next_attempt_at, occurred_at, event_id)
    WHERE status IN ('pending', 'failed');

CREATE INDEX paddle_webhook_events_stale_claim_idx
    ON paddle_webhook_events (locked_at, occurred_at, event_id)
    WHERE status = 'processing';

-- +goose Down
DROP TABLE IF EXISTS paddle_webhook_events;
DROP TABLE IF EXISTS billing_transactions;
DROP TABLE IF EXISTS billing_subscriptions;
DROP TABLE IF EXISTS billing_customers;
DROP TABLE IF EXISTS app_device_connections;
DROP TABLE IF EXISTS devices;
DROP TABLE IF EXISTS apps;
DROP TABLE IF EXISTS user_email_changes;
DROP FUNCTION IF EXISTS rotate_auth_session(text, text, text, text, text, timestamptz, timestamptz);
DROP FUNCTION IF EXISTS save_auth_session(text, text, text, text, timestamptz, timestamptz);
DROP TABLE IF EXISTS auth_refresh_tokens;
DROP TABLE IF EXISTS auth_sessions;
DROP TABLE IF EXISTS auth_api_tokens;
DROP TABLE IF EXISTS auth_email_challenges;
DROP TABLE IF EXISTS auth_identities;
DROP TABLE IF EXISTS users;
