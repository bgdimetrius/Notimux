//go:build integration

// Package testsupport provides isolated PostgreSQL fixtures for integration tests.
package testsupport

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
)

// UserID is a stable UUID-shaped identifier used by isolated integration fixtures.
const UserID = "00112233445566778899aabbccddeeff"

// StartPostgres starts an isolated PostgreSQL instance initialized by the production migration.
func StartPostgres(t *testing.T) *pgxpool.Pool {
	t.Helper()
	testcontainers.SkipIfProviderIsNotHealthy(t)

	initScript := migrationUpScript(t)
	ctx := context.Background()
	container, err := postgres.Run(ctx, "postgres:16-alpine",
		postgres.WithDatabase("notimux_test"),
		postgres.WithUsername("test"),
		postgres.WithPassword("test"),
		postgres.WithInitScripts(initScript),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	if err != nil {
		t.Fatalf("start PostgreSQL with production migration: %v", err)
	}
	t.Cleanup(func() { testcontainers.TerminateContainer(container) })

	dsn, err := container.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatalf("get PostgreSQL connection string: %v", err)
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect to PostgreSQL: %v", err)
	}
	if err = pool.Ping(ctx); err != nil {
		pool.Close()
		t.Fatalf("ping PostgreSQL: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func migrationUpScript(t *testing.T) string {
	t.Helper()
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve integration helper path")
	}
	migrationPath := filepath.Join(filepath.Dir(filename), "..", "..", "..", "infra", "migrations", "000001_initial.sql")
	contents, err := os.ReadFile(migrationPath)
	if err != nil {
		t.Fatalf("read production migration: %v", err)
	}
	up, _, found := strings.Cut(string(contents), "-- +goose Down")
	if !found {
		t.Fatal("production migration has no Goose down boundary")
	}
	path := filepath.Join(t.TempDir(), "000001_initial.up.sql")
	if err = os.WriteFile(path, []byte(up), 0o600); err != nil {
		t.Fatalf("write PostgreSQL init migration: %v", err)
	}
	return path
}

// SeedUser inserts a persisted user matching UserID.
func SeedUser(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	_, err := pool.Exec(context.Background(), `
		INSERT INTO users (id, email, name, picture, picture_path, primary_provider)
		VALUES (CAST($1 AS text)::uuid, 'reader@example.com', 'Reader', 'picutre1', 'assets/picutre1.png', 'email')
	`, UserID)
	if err != nil {
		t.Fatalf("seed integration user: %v", err)
	}
}

// SeedSubscription inserts an active entitlement snapshot for UserID.
func SeedSubscription(t *testing.T, pool *pgxpool.Pool, maxApps int, monthlyAlerts int64) {
	t.Helper()
	ctx := context.Background()
	_, err := pool.Exec(ctx, `
		INSERT INTO billing_customers (user_id, paddle_customer_id)
		VALUES (CAST($1 AS text)::uuid, 'ctm_' || repeat('a', 26))
	`, UserID)
	if err != nil {
		t.Fatalf("seed billing customer: %v", err)
	}
	_, err = pool.Exec(ctx, `
		INSERT INTO billing_subscriptions (
			user_id, paddle_subscription_id, paddle_customer_id, paddle_price_id,
			paddle_product_id, plan_code, billing_interval, status,
			current_period_start, current_period_end, price, currency,
			max_apps, max_devices, monthly_alerts, max_connections,
			alert_history_days, paddle_event_id, paddle_event_occurred_at
		) VALUES (
			CAST($1 AS text)::uuid, 'sub_' || repeat('b', 26),
			'ctm_' || repeat('a', 26), 'pri_' || repeat('c', 26),
			'pro_' || repeat('d', 26), 'test_plan', 'month', 'active',
			clock_timestamp() - interval '1 hour', clock_timestamp() + interval '1 hour',
			1000, 'USD', $2, 10, $3, 10, 30,
			'evt_' || repeat('e', 26), clock_timestamp() - interval '1 minute'
		)
	`, UserID, maxApps, monthlyAlerts)
	if err != nil {
		t.Fatalf("seed subscription: %v", err)
	}
}
