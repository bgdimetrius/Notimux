-- name: ListAppIDs :many
SELECT id::text AS id
FROM apps
WHERE owner_id = CAST(sqlc.arg(user_id) AS text)::uuid
ORDER BY created_at, id;

-- name: CountApps :one
SELECT count(*)::integer AS app_count
FROM apps
WHERE owner_id = CAST(sqlc.arg(user_id) AS text)::uuid;

-- name: AppOwned :one
SELECT EXISTS (
    SELECT 1
    FROM apps
    WHERE owner_id = CAST(sqlc.arg(user_id) AS text)::uuid
      AND id = CAST(sqlc.arg(app_id) AS text)::uuid
) AS owned;

-- Creation and patching are separate queries because required create values
-- and nullable patch values cannot share one useful generated parameter type.
-- name: CreateApp :one
INSERT INTO apps (
    owner_id,
    name,
    picture,
    picture_path,
    description
) VALUES (
    CAST(sqlc.arg(user_id) AS text)::uuid,
    sqlc.arg(name),
    CAST(sqlc.arg(avatar) AS text)::app_picture,
    sqlc.arg(avatar_path),
    sqlc.arg(description)
)
RETURNING id::text AS id;

-- name: UpdateApp :exec
UPDATE apps
SET
    name = COALESCE(CAST(sqlc.narg(name) AS text), name),
    picture = COALESCE(CAST(sqlc.narg(avatar) AS text)::app_picture, picture),
    picture_path = COALESCE(CAST(sqlc.narg(avatar_path) AS text), picture_path),
    description = COALESCE(CAST(sqlc.narg(description) AS text), description),
    updated_at = clock_timestamp()
WHERE owner_id = CAST(sqlc.arg(user_id) AS text)::uuid
  AND id = CAST(sqlc.arg(app_id) AS text)::uuid;

-- name: GetApp :one
SELECT
    app.name AS appname,
    app.picture::text AS avatar,
    app.picture_path AS avatar_path,
    app.description,
    COALESCE(
        array_agg(connection.device_id::text ORDER BY connection.device_id)
            FILTER (WHERE connection.device_id IS NOT NULL),
        ARRAY[]::text[]
    )::text[] AS client_ids
FROM apps AS app
LEFT JOIN app_device_connections AS connection
    ON connection.owner_id = app.owner_id
   AND connection.app_id = app.id
WHERE app.owner_id = CAST(sqlc.arg(user_id) AS text)::uuid
  AND app.id = CAST(sqlc.arg(app_id) AS text)::uuid
GROUP BY app.id, app.name, app.picture, app.picture_path, app.description;

-- name: DeleteApp :exec
DELETE FROM apps
WHERE owner_id = CAST(sqlc.arg(user_id) AS text)::uuid
  AND id = CAST(sqlc.arg(app_id) AS text)::uuid;
