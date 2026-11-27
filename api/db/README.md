# Database design

The API uses PostgreSQL and is configured for `sqlc` with the `pgx/v5`
runtime. The initial migration is intentionally reversible. Generated Go code
is not checked in; running the command below will place it in
`pkg/database/query`.

## Commands

Generate code from the schema and named queries:

```sh
go run github.com/sqlc-dev/sqlc/cmd/sqlc@v1.30.0 generate
```

Apply or roll back the Goose migration:

```sh
goose -dir infra/migrations postgres "$DATABASE_URL" up
goose -dir infra/migrations postgres "$DATABASE_URL" down
```

PostgreSQL 13 or newer is required for the built-in `gen_random_uuid()` used
for app and device identifiers.

## Persistence map

| API area | Tables | Query behavior |
| --- | --- | --- |
| Authentication | `users`, `auth_identities`, `auth_email_challenges`, `auth_sessions`, `auth_refresh_tokens` | Provider/user creation is one statement, refresh rotation retains consumed hashes for reuse detection, and one active session is retained per user. |
| User profile | `users`, `user_email_changes` | Partial profile updates use nullable `sqlc` arguments. Email confirmation consumes an attempt and changes the unique normalized email in one statement. |
| Apps | `apps` | All reads, writes, ownership checks, deletes, and counts are scoped by `owner_id`. Create and patch are deliberately separate operations. |
| Devices | `devices` | All operations are owner-scoped. Device PATCH requires the device ID and cannot silently create a new row. |
| App/device links | `app_device_connections` | Composite foreign keys prove that both ends have the same owner. Duplicate links are idempotent. |
| Billing | `billing_customers`, `billing_subscriptions`, `billing_transactions` | Paddle resources are upserted only when the incoming event ordering key is newer, so delayed webhooks cannot roll state back. Subscription rows contain the entitlement snapshot used by the API. |
| Webhook inbox | `paddle_webhook_events` | Insertion is idempotent by event and notification IDs. Fetching work atomically claims rows with `FOR UPDATE SKIP LOCKED`; stale claims are recoverable and failures back off before a ten-attempt dead-letter state. |
| Entitlements | `billing_subscriptions` | Alert consumption is a conditional atomic increment tied to the exact billing period and limit, preventing concurrent over-consumption. |

## Important invariants

- Email addresses must already be trimmed and lowercase. A unique constraint is
  the final authority for both sign-up and email change races.
- Authentication challenges are not physically deleted when consumed. Their
  attempt count is atomically exhausted, which gives the same one-time behavior
  while keeping the operation expressible as one concurrency-safe statement.
- Access and refresh tokens are single-session per user by design. A login
  starts a new session family, and refresh replaces the active access-token ID,
  immediately superseding older access tokens.
- Consumed refresh-token hashes are retained until their session family is
  removed. Reuse outside the short concurrency grace period deletes the family;
  unknown token hashes fail authentication without revoking a valid session.
- Sessions have a seven-day idle expiry and a 30-day absolute expiry. Refresh
  can extend the idle expiry but cannot extend the absolute expiry.
- Every app/device mutation includes the owner ID in its predicate. UUIDs are
  not treated as authorization.
- Billing event time plus event ID is the deterministic last-write-wins key.
  Replaying the same event is a no-op.
- A webhook worker claims rows before returning them. A worker that dies leaves
  a recoverable claim after five minutes; a failed event is retried up to ten
  times.
- Alert quota enforcement is atomic in SQL. App, device, and live WebSocket
  quota checks still happen in the service before insertion/connection; if the
  product requires a strict hard cap under simultaneous creates, those create
  flows should be wrapped in a serializable transaction or moved to a database
  counter reservation.

## Product decisions still represented as assumptions

- A user has no entitlements until a Paddle subscription webhook creates the
  subscription snapshot. If Notimux has a free tier, its limits and renewal
  policy need to be defined before a default entitlement row can be seeded.
- App and device queries now treat the picture identifier and its resolved path
  as separate values. The current Go request models still provide only the
  identifier, so the service needs an ID-to-path asset catalog before it can
  populate the generated `AvatarPath` and `PicturePath` query parameters.
- The in-memory role and message-type stores have no mutation or persistence
  contract in the current API, so no speculative role/type tables were added.
