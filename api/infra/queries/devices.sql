-- name: GetDeviceIds :many
SELECT id::text AS id
FROM devices
WHERE owner_id = CAST(sqlc.arg(user_id) AS text)::uuid
ORDER BY created_at, id;

-- name: CountDevices :one
SELECT count(*)::integer AS device_count
FROM devices
WHERE owner_id = CAST(sqlc.arg(user_id) AS text)::uuid;

-- Creation and patching are separate queries because required create values
-- and nullable patch values cannot share one useful generated parameter type.
-- name: CreateDevice :one
INSERT INTO devices (
    owner_id,
    name,
    picture,
    picture_path,
    description,
    os
) VALUES (
    CAST(sqlc.arg(user_id) AS text)::uuid,
    sqlc.arg(name),
    CAST(sqlc.arg(picture) AS text)::device_picture,
    sqlc.arg(picture_path),
    sqlc.arg(description),
    CAST(sqlc.arg(os) AS text)::os
)
RETURNING id::text AS id;

-- name: UpdateDevice :exec
UPDATE devices
SET
    name = COALESCE(CAST(sqlc.narg(name) AS text), name),
    picture = COALESCE(CAST(sqlc.narg(picture) AS text)::device_picture, picture),
    picture_path = COALESCE(CAST(sqlc.narg(picture_path) AS text), picture_path),
    description = COALESCE(CAST(sqlc.narg(description) AS text), description),
    os = COALESCE(CAST(sqlc.narg(os) AS text)::os, os),
    updated_at = clock_timestamp()
WHERE owner_id = CAST(sqlc.arg(user_id) AS text)::uuid
  AND id = CAST(sqlc.arg(device_id) AS text)::uuid;

-- name: GetDevice :one
SELECT
    device.name,
    device.description,
    device.picture::text AS picture,
    device.picture_path,
    device.os::text AS os,
    COALESCE(
        array_agg(connection.app_id::text ORDER BY connection.app_id)
            FILTER (WHERE connection.app_id IS NOT NULL),
        ARRAY[]::text[]
    )::text[] AS connected_to
FROM devices AS device
LEFT JOIN app_device_connections AS connection
    ON connection.owner_id = device.owner_id
   AND connection.device_id = device.id
WHERE device.owner_id = CAST(sqlc.arg(user_id) AS text)::uuid
  AND device.id = CAST(sqlc.arg(device_id) AS text)::uuid
GROUP BY
    device.id,
    device.name,
    device.description,
    device.picture,
    device.picture_path,
    device.os;

-- name: DeleteDevice :exec
DELETE FROM devices
WHERE owner_id = CAST(sqlc.arg(user_id) AS text)::uuid
  AND id = CAST(sqlc.arg(device_id) AS text)::uuid;
