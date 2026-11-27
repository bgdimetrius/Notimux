package api

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bgdimetrius/Notimux/internal/entitlements"
	"github.com/bgdimetrius/Notimux/pkg"
	"go.uber.org/zap"
)

type entitlementStub struct {
	consumeErr    error
	consumeCalls  int
	consumeUserID string
	consumeAmount int64
}

func (stub *entitlementStub) Get(context.Context, *zap.Logger, string, time.Time) (*entitlements.Entitlements, error) {
	return nil, nil
}

func (stub *entitlementStub) CanCreateApp(context.Context, *zap.Logger, string, int, time.Time) error {
	return nil
}

func (stub *entitlementStub) CanCreateDevice(context.Context, *zap.Logger, string, int, time.Time) error {
	return nil
}

func (stub *entitlementStub) CanOpenConnection(context.Context, *zap.Logger, string, int, time.Time) error {
	return nil
}

func (stub *entitlementStub) ConsumeAlert(_ context.Context, _ *zap.Logger, userID string, amount int64, _ time.Time) error {
	stub.consumeCalls++
	stub.consumeUserID = userID
	stub.consumeAmount = amount
	return stub.consumeErr
}

// TestApiServiceSendAlert verifies quota consumption and recipient filtering for a valid alert.
func TestApiServiceSendAlert(t *testing.T) {
	const userID = "user-1"

	roles := pkg.NewRolesStore()
	roles.Add(userID, []string{"admin"})
	types := pkg.NewTypesStore()
	types.Add(userID, []string{"warning"})
	appIDs := pkg.NewAppIDsStore()
	appIDs.Add(userID, []string{"app-1"})
	users := pkg.NewUserStore()
	users.Insert(userID)
	clients := pkg.NewClientsStore()
	matching := pkg.NewClient(nil, "matching", []string{"admin"}, []string{"app-1"})
	nonmatching := pkg.NewClient(nil, "nonmatching", []string{"user"}, []string{"app-2"})
	clients.Add(userID, matching)
	clients.Add(userID, nonmatching)
	quota := &entitlementStub{}

	service := NewApiService(roles, types, appIDs, users, clients, quota, DefaultValidator())
	err := service.SendAlert(context.Background(), zap.NewNop(), userID, sendAlertReq{
		Roles:   []string{"admin"},
		AppId:   []string{"app-1"},
		Type:    "warning",
		Message: "deployment completed",
	})
	if err != nil {
		t.Fatalf("SendAlert() error = %v", err)
	}
	if quota.consumeCalls != 1 || quota.consumeUserID != userID || quota.consumeAmount != 1 {
		t.Fatalf("quota consumption = (%d, %q, %d); want (1, %q, 1)", quota.consumeCalls, quota.consumeUserID, quota.consumeAmount, userID)
	}
	select {
	case message := <-matching.Write:
		const expected = `{"type":"warning","message":"deployment completed"}`
		if string(message) != expected {
			t.Fatalf("matching client received %s; want %s", message, expected)
		}
	default:
		t.Fatal("matching client did not receive the alert")
	}
	select {
	case message := <-nonmatching.Write:
		t.Fatalf("nonmatching client received alert %q", message)
	default:
	}
}

// TestApiServiceSendAlertMapsQuotaFailures verifies public alert-limit classification and error propagation.
func TestApiServiceSendAlertMapsQuotaFailures(t *testing.T) {
	storageErr := errors.New("database unavailable")
	tests := []struct {
		name     string
		quotaErr error
		wantErr  error
	}{
		{name: "monthly limit", quotaErr: entitlements.ErrAlertLimit, wantErr: ErrAlertLimit},
		{name: "inactive plan", quotaErr: entitlements.ErrInactivePlan, wantErr: ErrAlertLimit},
		{name: "storage failure", quotaErr: storageErr, wantErr: storageErr},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			const userID = "user-1"
			roles := pkg.NewRolesStore()
			types := pkg.NewTypesStore()
			appIDs := pkg.NewAppIDsStore()
			users := pkg.NewUserStore()
			users.Insert(userID)
			quota := &entitlementStub{consumeErr: test.quotaErr}
			service := NewApiService(roles, types, appIDs, users, pkg.NewClientsStore(), quota, DefaultValidator())

			err := service.SendAlert(context.Background(), zap.NewNop(), userID, sendAlertReq{Message: "hello"})
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("SendAlert() error = %v; want error matching %v", err, test.wantErr)
			}
		})
	}
}
