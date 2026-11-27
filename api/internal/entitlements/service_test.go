package entitlements

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bgdimetrius/Notimux/pkg/database/query"
	"go.uber.org/zap"
)

type entitlementsDBStub struct {
	getRow        query.GetUserEntitlementsRow
	getErr        error
	consumeResult bool
	consumeErr    error
	consumeParams query.ConsumeAlertUsageParams
}

func (stub *entitlementsDBStub) GetUserEntitlements(context.Context, string) (query.GetUserEntitlementsRow, error) {
	return stub.getRow, stub.getErr
}

func (stub *entitlementsDBStub) ConsumeAlertUsage(_ context.Context, params query.ConsumeAlertUsageParams) (bool, error) {
	stub.consumeParams = params
	return stub.consumeResult, stub.consumeErr
}

func entitlementRow(periodEnd time.Time) query.GetUserEntitlementsRow {
	return query.GetUserEntitlementsRow{
		PlanCode:              "starter",
		Status:                "active",
		ScheduledChangeAction: "cancel",
		CurrentPeriodEnd:      periodEnd,
		MaxApps:               2,
		MaxDevices:            3,
		MonthlyAlerts:         10,
		AlertsUsed:            4,
		MaxConnections:        5,
		AlertHistoryDays:      30,
	}
}

func newEntitlementServiceForTest(db DbHandler, userID string) Service {
	users := pkg.NewUserStore()
	users.Insert(userID)
	return NewService(db, users, DefaultValidator())
}

// TestEntitlementServiceGet verifies the persisted quota snapshot is returned without losing fields.
func TestEntitlementServiceGet(t *testing.T) {
	const userID = "user-1"
	periodEnd := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	db := &entitlementsDBStub{getRow: entitlementRow(periodEnd)}
	service := newEntitlementServiceForTest(db, userID)

	got, err := service.Get(context.Background(), zap.NewNop(), userID, time.Now())
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	want := Entitlements{
		PlanCode:              "starter",
		Status:                "active",
		ScheduledChangeAction: "cancel",
		CurrentPeriodEnd:      periodEnd,
		MaxApps:               2,
		MaxDevices:            3,
		MonthlyAlerts:         10,
		AlertsUsed:            4,
		MaxConnections:        5,
		AlertHistoryDays:      30,
	}
	if *got != want {
		t.Fatalf("Get() = %#v; want %#v", *got, want)
	}
}

// TestEntitlementServiceGetClassifiesStorageFailure verifies repository errors retain their original and public classifications.
func TestEntitlementServiceGetClassifiesStorageFailure(t *testing.T) {
	storageErr := errors.New("database unavailable")
	service := newEntitlementServiceForTest(&entitlementsDBStub{getErr: storageErr}, "user-1")

	_, err := service.Get(context.Background(), zap.NewNop(), "user-1", time.Now())
	if !errors.Is(err, ErrDb) || !errors.Is(err, storageErr) {
		t.Fatalf("Get() error = %v; want ErrDb joined with storage failure", err)
	}
}

// TestEntitlementServiceResourceLimits verifies each resource is accepted below its allowance and rejected at the allowance.
func TestEntitlementServiceResourceLimits(t *testing.T) {
	periodEnd := time.Now().Add(time.Hour)
	tests := []struct {
		name     string
		below    int
		atLimit  int
		limitErr error
		check    func(Service, int) error
	}{
		{
			name: "applications", below: 1, atLimit: 2, limitErr: ErrAppLimit,
			check: func(service Service, count int) error {
				return service.CanCreateApp(context.Background(), zap.NewNop(), "user-1", count, time.Now())
			},
		},
		{
			name: "devices", below: 2, atLimit: 3, limitErr: ErrDeviceLimit,
			check: func(service Service, count int) error {
				return service.CanCreateDevice(context.Background(), zap.NewNop(), "user-1", count, time.Now())
			},
		},
		{
			name: "connections", below: 4, atLimit: 5, limitErr: ErrConnectionLimit,
			check: func(service Service, count int) error {
				return service.CanOpenConnection(context.Background(), zap.NewNop(), "user-1", count, time.Now())
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service := newEntitlementServiceForTest(&entitlementsDBStub{getRow: entitlementRow(periodEnd)}, "user-1")
			if err := test.check(service, test.below); err != nil {
				t.Fatalf("check below allowance error = %v", err)
			}
			if err := test.check(service, test.atLimit); !errors.Is(err, test.limitErr) {
				t.Fatalf("check at allowance error = %v; want %v", err, test.limitErr)
			}
		})
	}
}

// TestEntitlementServiceConsumeAlert verifies atomic quota parameters, limit rejection, and storage error classification.
func TestEntitlementServiceConsumeAlert(t *testing.T) {
	storageErr := errors.New("database unavailable")
	periodEnd := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	tests := []struct {
		name           string
		consumed       bool
		consumeErr     error
		wantErr        error
		wantStorageErr bool
	}{
		{name: "quota consumed", consumed: true},
		{name: "quota exceeded", wantErr: ErrAlertLimit},
		{name: "storage failure", consumeErr: storageErr, wantErr: ErrDb, wantStorageErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			db := &entitlementsDBStub{
				getRow: entitlementRow(periodEnd), consumeResult: test.consumed, consumeErr: test.consumeErr,
			}
			service := newEntitlementServiceForTest(db, "user-1")

			err := service.ConsumeAlert(context.Background(), zap.NewNop(), "user-1", 3, time.Now())
			if test.wantErr == nil && err != nil {
				t.Fatalf("ConsumeAlert() error = %v", err)
			}
			if test.wantErr != nil && !errors.Is(err, test.wantErr) {
				t.Fatalf("ConsumeAlert() error = %v; want %v", err, test.wantErr)
			}
			if test.wantStorageErr && !errors.Is(err, storageErr) {
				t.Fatalf("ConsumeAlert() error = %v; want underlying storage error", err)
			}
			want := query.ConsumeAlertUsageParams{
				UserID: "user-1", PeriodEnd: periodEnd, Amount: 3, AlertLimit: 10,
			}
			if db.consumeParams != want {
				t.Fatalf("ConsumeAlertUsage() params = %#v; want %#v", db.consumeParams, want)
			}
		})
	}
}
