-- name: ListUserIDs :many
SELECT replace(id::text, '-', '') AS id
FROM users
ORDER BY id;

-- name: GetUser :one
SELECT
    replace(id::text, '-', '') AS id,
    name,
    email,
    picture::text AS picture,
    primary_provider::text AS provider
FROM users
WHERE id = CAST(sqlc.arg(user_id) AS text)::uuid;

-- name: UpdateUser :exec
UPDATE users
SET
    name = COALESCE(CAST(sqlc.narg(name) AS text), name),
    picture = COALESCE(CAST(sqlc.narg(picture) AS text)::user_picture, picture),
    picture_path = COALESCE(CAST(sqlc.narg(picture_path) AS text), picture_path),
    updated_at = statement_timestamp()
WHERE id = CAST(sqlc.arg(user_id) AS text)::uuid;

-- name: IsEmailAvailable :one
SELECT NOT EXISTS (
    SELECT 1
    FROM users
    WHERE email = sqlc.arg(email)
      AND id <> CAST(sqlc.arg(user_id) AS text)::uuid
) AS available;

-- name: SaveEmailChange :exec
INSERT INTO user_email_changes (
    user_id,
    email,
    code_hash,
    expires_at,
    attempts,
    max_attempts,
    updated_at
) VALUES (
    CAST(sqlc.arg(user_id) AS text)::uuid,
    sqlc.arg(email),
    sqlc.arg(code_hash),
    sqlc.arg(expires_at),
    0,
    sqlc.arg(max_attempts),
    clock_timestamp()
)
ON CONFLICT (user_id) DO UPDATE SET
    email = EXCLUDED.email,
    code_hash = EXCLUDED.code_hash,
    expires_at = EXCLUDED.expires_at,
    attempts = 0,
    max_attempts = EXCLUDED.max_attempts,
    updated_at = clock_timestamp();

-- name: ConfirmEmailChange :one
WITH attempted AS (
    UPDATE user_email_changes AS challenge
    SET
        attempts = CASE
            WHEN challenge.email = sqlc.arg(email)
                 AND challenge.code_hash = sqlc.arg(code_hash)
                 AND challenge.expires_at > sqlc.arg(now)
            THEN challenge.max_attempts
            ELSE LEAST(challenge.attempts + 1, challenge.max_attempts)
        END,
        updated_at = clock_timestamp()
    WHERE challenge.user_id = CAST(sqlc.arg(user_id) AS text)::uuid
      AND challenge.attempts < challenge.max_attempts
    RETURNING
        challenge.email = sqlc.arg(email)
            AND challenge.code_hash = sqlc.arg(code_hash)
            AND challenge.expires_at > sqlc.arg(now) AS matched
),
changed AS (
    UPDATE users AS app_user
    SET
        email = sqlc.arg(email),
        updated_at = statement_timestamp()
    FROM attempted
    WHERE app_user.id = CAST(sqlc.arg(user_id) AS text)::uuid
      AND attempted.matched
      AND NOT EXISTS (
          SELECT 1
          FROM users AS conflicting_user
          WHERE conflicting_user.email = sqlc.arg(email)
            AND conflicting_user.id <> CAST(sqlc.arg(user_id) AS text)::uuid
      )
    RETURNING app_user.id
),
updated_email_identity AS (
    UPDATE auth_identities AS identity
    SET
        provider_user_id = sqlc.arg(email),
        updated_at = statement_timestamp()
    FROM changed
    WHERE identity.user_id = changed.id
      AND identity.provider = 'email'
    RETURNING identity.user_id
)
SELECT
    EXISTS(SELECT 1 FROM changed) AS confirmed,
    CASE
        WHEN EXISTS(SELECT 1 FROM attempted WHERE matched)
        THEN EXISTS(SELECT 1 FROM changed)
        ELSE true
    END AS available
WHERE (SELECT count(*) FROM updated_email_identity) >= 0;

-- name: DeleteUser :exec
DELETE FROM users
WHERE id = CAST(sqlc.arg(user_id) AS text)::uuid;
