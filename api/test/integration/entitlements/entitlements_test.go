//go:build integration

package entitlements_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bgdimetrius/Notimux/internal/entitlements"
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bgdimetrius/Notimux/pkg/database/query"
	"github.com/bgdimetrius/Notimux/test/integration/testsupport"
	"go.uber.org/zap"
)

// TestEntitlementService verifies persisted allowances and atomic alert consumption through the real query layer and PostgreSQL.
func TestEntitlementService(t *testing.T) {
	pool := testsupport.StartPostgres(t)
	testsupport.SeedUser(t, pool)
	testsupport.SeedSubscription(t, pool, 2, 5)
	users := pkg.NewUserStore()
	users.Insert(testsupport.UserID)
	service := entitlements.NewService(query.New(pool), users, entitlements.DefaultValidator())
	now := time.Now()

	snapshot, err := service.Get(context.Background(), zap.NewNop(), testsupport.UserID, now)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if snapshot.PlanCode != "test_plan" || snapshot.Status != "active" || snapshot.MaxApps != 2 ||
		snapshot.MaxDevices != 10 || snapshot.MonthlyAlerts != 5 || snapshot.AlertsUsed != 0 ||
		snapshot.MaxConnections != 10 || snapshot.AlertHistoryDays != 30 {
		t.Fatalf("Get() = %#v; want seeded entitlement snapshot", snapshot)
	}
	if err = service.CanCreateApp(context.Background(), zap.NewNop(), testsupport.UserID, 1, now); err != nil {
		t.Fatalf("CanCreateApp() below allowance error = %v", err)
	}
	if err = service.CanCreateApp(context.Background(), zap.NewNop(), testsupport.UserID, 2, now); !errors.Is(err, entitlements.ErrAppLimit) {
		t.Fatalf("CanCreateApp() at allowance error = %v; want ErrAppLimit", err)
	}

	if err = service.ConsumeAlert(context.Background(), zap.NewNop(), testsupport.UserID, 3, now); err != nil {
		t.Fatalf("ConsumeAlert() within quota error = %v", err)
	}
	if err = service.ConsumeAlert(context.Background(), zap.NewNop(), testsupport.UserID, 3, now); !errors.Is(err, entitlements.ErrAlertLimit) {
		t.Fatalf("ConsumeAlert() beyond remaining quota error = %v; want ErrAlertLimit", err)
	}

	var alertsUsed int64
	if err = pool.QueryRow(context.Background(), `
		SELECT alerts_used
		FROM billing_subscriptions
		WHERE user_id = CAST($1 AS text)::uuid
	`, testsupport.UserID).Scan(&alertsUsed); err != nil {
		t.Fatalf("read consumed alert quota: %v", err)
	}
	if alertsUsed != 3 {
		t.Fatalf("persisted alerts used = %d; want 3", alertsUsed)
	}
}
