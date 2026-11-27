-- name: FindProviderUser :one
SELECT
    replace(app_user.id::text, '-', '') AS id,
    app_user.email,
    app_user.name,
    app_user.picture::text AS picture,
    identity.provider::text AS provider,
    identity.provider_user_id
FROM auth_identities AS identity
JOIN users AS app_user ON app_user.id = identity.user_id
WHERE identity.provider = CAST(sqlc.arg(provider) AS text)::auth_provider
  AND identity.provider_user_id = sqlc.arg(provider_user_id);

-- The schema stores curated picture identifiers. Provider URLs and blank email
-- avatars therefore fall back to the first configured picture.
-- name: CreateProviderUser :one
WITH inserted_user AS (
    INSERT INTO users (
        id,
        email,
        name,
        picture,
        picture_path,
        primary_provider
    ) VALUES (
        CAST(sqlc.arg(user_id) AS text)::uuid,
        sqlc.arg(email),
        sqlc.arg(name),
        CASE CAST(sqlc.arg(picture) AS text)
            WHEN 'picutre1' THEN 'picutre1'::user_picture
            WHEN 'picutre2' THEN 'picutre2'::user_picture
            WHEN 'picutre3' THEN 'picutre3'::user_picture
            ELSE 'picutre1'::user_picture
        END,
        sqlc.arg(picture_path),
        CAST(sqlc.arg(provider) AS text)::auth_provider
    )
    RETURNING id
),
inserted_identity AS (
    INSERT INTO auth_identities (
        user_id,
        provider,
        provider_user_id,
        email_verified
    )
    SELECT
        id,
        CAST(sqlc.arg(provider) AS text)::auth_provider,
        sqlc.arg(provider_user_id),
        false
    FROM inserted_user
    RETURNING user_id
)
SELECT replace(user_id::text, '-', '') AS user_id
FROM inserted_identity;

-- name: CreateEmailUser :one
WITH inserted_user AS (
    INSERT INTO users (
        id,
        email,
        name,
        picture,
        picture_path,
        primary_provider
    ) VALUES (
        CAST(sqlc.arg(user_id) AS text)::uuid,
        sqlc.arg(email),
        sqlc.arg(name),
        CASE CAST(sqlc.arg(picture) AS text)
            WHEN 'picutre1' THEN 'picutre1'::user_picture
            WHEN 'picutre2' THEN 'picutre2'::user_picture
            WHEN 'picutre3' THEN 'picutre3'::user_picture
            ELSE 'picutre1'::user_picture
        END,
        sqlc.arg(picture_path),
        'email'
    )
    RETURNING id
),
inserted_identity AS (
    INSERT INTO auth_identities (
        user_id,
        provider,
        provider_user_id,
        password_hash,
        email_verified
    )
    SELECT
        id,
        'email',
        sqlc.arg(email),
        sqlc.arg(password_hash),
        false
    FROM inserted_user
    RETURNING user_id
)
SELECT replace(user_id::text, '-', '') AS user_id
FROM inserted_identity;

-- name: FindEmailCredentials :one
SELECT
    replace(app_user.id::text, '-', '') AS id,
    app_user.email,
    app_user.name,
    app_user.picture::text AS picture,
    identity.provider::text AS provider,
    identity.provider_user_id,
    COALESCE(identity.password_hash, '')::text AS password_hash,
    identity.email_verified
FROM auth_identities AS identity
JOIN users AS app_user ON app_user.id = identity.user_id
WHERE identity.provider = 'email'
  AND app_user.email = sqlc.arg(email);

-- name: SaveEmailChallenge :exec
INSERT INTO auth_email_challenges (
    email,
    purpose,
    user_id,
    code_hash,
    expires_at,
    attempts,
    max_attempts,
    created_at,
    updated_at
) VALUES (
    sqlc.arg(email),
    CAST(sqlc.arg(purpose) AS text)::purpose,
    CAST(sqlc.arg(user_id) AS text)::uuid,
    sqlc.arg(code_hash),
    sqlc.arg(expires_at),
    0,
    sqlc.arg(max_attempts),
    statement_timestamp(),
    statement_timestamp()
)
ON CONFLICT (email, purpose) DO UPDATE SET
    user_id = EXCLUDED.user_id,
    code_hash = EXCLUDED.code_hash,
    expires_at = EXCLUDED.expires_at,
    attempts = 0,
    max_attempts = EXCLUDED.max_attempts,
    updated_at = statement_timestamp();

-- name: ConsumeEmailChallenge :one
WITH attempted AS (
    UPDATE auth_email_challenges AS challenge
    SET
        attempts = CASE
            WHEN challenge.code_hash = sqlc.arg(code_hash)
                 AND challenge.expires_at > sqlc.arg(now_at)
            THEN challenge.max_attempts
            ELSE LEAST(challenge.attempts + 1, challenge.max_attempts)
        END,
        updated_at = statement_timestamp()
    WHERE challenge.email = sqlc.arg(email)
      AND challenge.purpose = CAST(sqlc.arg(purpose) AS text)::purpose
      AND challenge.attempts < challenge.max_attempts
      AND EXISTS (
          SELECT 1
          FROM auth_identities AS identity
          WHERE identity.user_id = challenge.user_id
            AND identity.provider = 'email'
      )
    RETURNING
        challenge.user_id,
        challenge.code_hash = sqlc.arg(code_hash)
            AND challenge.expires_at > sqlc.arg(now_at) AS consumed
),
verified AS (
    UPDATE auth_identities AS identity
    SET
        email_verified = true,
        updated_at = statement_timestamp()
    FROM attempted
    WHERE attempted.consumed
      AND identity.user_id = attempted.user_id
      AND identity.provider = 'email'
    RETURNING identity.user_id
)
SELECT
    COALESCE(
        (SELECT replace(user_id::text, '-', '') FROM verified),
        ''
    )::text AS user_id,
    EXISTS(SELECT 1 FROM verified) AS consumed;

-- A login replaces the previous per-user session and its refresh-token family.
-- The advisory lock serializes concurrent logins for the same user.
-- name: SaveSession :exec
WITH lock_row AS (
    SELECT pg_advisory_xact_lock(
        hashtextextended(CAST(sqlc.arg(user_id) AS text), 0)
    ) AS locked
),
deleted AS (
    DELETE FROM auth_sessions AS auth_session
    USING lock_row
    WHERE auth_session.user_id = CAST(sqlc.arg(user_id) AS text)::uuid
    RETURNING auth_session.id
),
inserted_session AS (
    INSERT INTO auth_sessions (
        id,
        user_id,
        access_token_id,
        expires_at,
        refresh_expires_at
    )
    SELECT
        sqlc.arg(session_id),
        CAST(sqlc.arg(user_id) AS text)::uuid,
        sqlc.arg(access_token_id),
        sqlc.arg(expires_at),
        sqlc.arg(absolute_expires_at)
    FROM lock_row
    WHERE (SELECT count(*) FROM deleted) >= 0
    RETURNING id
)
INSERT INTO auth_refresh_tokens (token_hash, session_id, created_at)
SELECT sqlc.arg(refresh_hash), id, statement_timestamp()
FROM inserted_session;

-- name: RotateSession :one
WITH target AS (
    SELECT
        auth_session.id AS matched_session_id,
        refresh_token.consumed_at,
        refresh_token.consumed_at <= sqlc.arg(reuse_before) AS reused
    FROM auth_sessions AS auth_session
    JOIN auth_refresh_tokens AS refresh_token
        ON refresh_token.session_id = auth_session.id
    WHERE auth_session.id = sqlc.arg(session_id)
      AND auth_session.user_id = CAST(sqlc.arg(user_id) AS text)::uuid
      AND refresh_token.token_hash = sqlc.arg(old_refresh_hash)
      AND auth_session.expires_at > clock_timestamp()
      AND auth_session.refresh_expires_at > clock_timestamp()
    FOR UPDATE OF auth_session, refresh_token
),
decision AS (
    SELECT CASE
        WHEN target.matched_session_id IS NULL THEN 'invalid'
        WHEN target.consumed_at IS NULL THEN 'rotated'
        WHEN target.reused THEN 'reused'
        ELSE 'stale'
    END::text AS status
    FROM (SELECT 1) AS singleton
    LEFT JOIN target ON true
),
revoked AS (
    DELETE FROM auth_sessions AS auth_session
    USING decision
    WHERE decision.status = 'reused'
      AND auth_session.id = sqlc.arg(session_id)
      AND auth_session.user_id = CAST(sqlc.arg(user_id) AS text)::uuid
    RETURNING auth_session.id
),
consumed AS (
    UPDATE auth_refresh_tokens AS refresh_token
    SET
        consumed_at = clock_timestamp(),
        replaced_by_hash = CAST(sqlc.arg(new_refresh_hash) AS text)
    FROM decision
    WHERE decision.status = 'rotated'
      AND refresh_token.token_hash = sqlc.arg(old_refresh_hash)
      AND refresh_token.session_id = sqlc.arg(session_id)
    RETURNING refresh_token.session_id
),
updated_session AS (
    UPDATE auth_sessions AS auth_session
    SET
        access_token_id = sqlc.arg(access_token_id),
        expires_at = LEAST(
            sqlc.arg(expires_at),
            auth_session.refresh_expires_at
        ),
        updated_at = statement_timestamp()
    FROM consumed
    WHERE auth_session.id = consumed.session_id
      AND auth_session.user_id = CAST(sqlc.arg(user_id) AS text)::uuid
    RETURNING auth_session.id
),
inserted_token AS (
    INSERT INTO auth_refresh_tokens (token_hash, session_id, created_at)
    SELECT CAST(sqlc.arg(new_refresh_hash) AS text), id, statement_timestamp()
    FROM updated_session
    RETURNING session_id
)
SELECT status
FROM decision
WHERE (SELECT count(*) FROM revoked) >= 0
  AND (SELECT count(*) FROM inserted_token) >= 0;

-- name: GetAccessTokenID :one
SELECT access_token_id
FROM auth_sessions
WHERE id = sqlc.arg(session_id)
  AND user_id = CAST(sqlc.arg(user_id) AS text)::uuid
  AND expires_at > clock_timestamp()
  AND refresh_expires_at > clock_timestamp();

-- name: DeleteSession :execrows
DELETE FROM auth_sessions
WHERE id = sqlc.arg(session_id)
  AND user_id = CAST(sqlc.arg(user_id) AS text)::uuid;

-- name: CreateApiToken :one
INSERT INTO auth_api_tokens (user_id, title, token)
VALUES (
    CAST(sqlc.arg(user_id) AS text)::uuid,
    sqlc.arg(title),
    sqlc.arg(token)
)
RETURNING id;

-- name: GetApiToken :one
SELECT token
FROM auth_api_tokens
WHERE id = sqlc.arg(id)
  AND user_id = CAST(sqlc.arg(user_id) AS text)::uuid;

-- name: FindApiTokenOwner :one
SELECT replace(user_id::text, '-', '') AS user_id
FROM auth_api_tokens
WHERE token = sqlc.arg(token);

-- name: DeleteApiToken :execrows
DELETE FROM auth_api_tokens
WHERE id = sqlc.arg(id)
  AND user_id = CAST(sqlc.arg(user_id) AS text)::uuid;
