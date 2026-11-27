-- name: ConnectDeviceToApp :execrows
INSERT INTO app_device_connections (owner_id, app_id, device_id)
VALUES (
    CAST(sqlc.arg(user_id) AS text)::uuid,
    CAST(sqlc.arg(app_id) AS text)::uuid,
    CAST(sqlc.arg(device_id) AS text)::uuid
)
ON CONFLICT (app_id, device_id) DO NOTHING;

-- name: DisconnectDeviceFromApp :execrows
DELETE FROM app_device_connections
WHERE owner_id = CAST(sqlc.arg(user_id) AS text)::uuid
  AND app_id = CAST(sqlc.arg(app_id) AS text)::uuid
  AND device_id = CAST(sqlc.arg(device_id) AS text)::uuid;

-- name: DisconnectDeviceFromAllApps :execrows
DELETE FROM app_device_connections
WHERE owner_id = CAST(sqlc.arg(user_id) AS text)::uuid
  AND device_id = CAST(sqlc.arg(device_id) AS text)::uuid;
