package entitlements

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bgdimetrius/Notimux/pkg/database/query"
	"go.uber.org/zap"
)

// DefaultValidator returns the package's default entitlement and usage bounds.
func DefaultValidator() *Validator {
	return &Validator{
		MinUserIdLength: 1,
		MaxUserIdLength: 128,
		MinCount:        0,
		MaxCount:        1_000_000,
		MinAlertAmount:  1,
		MaxAlertAmount:  1_000_000,
		MinStatusLength: 3,
		MaxStatusLength: 32,
	}
}

func (es *entitlementService) validateCall(ctx context.Context, log *zap.Logger, userId string, now time.Time) {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	if length := len(strings.TrimSpace(userId)); length < es.val.MinUserIdLength || length > es.val.MaxUserIdLength {
		panic("userId param is invalid")
	}
	if now.IsZero() || now.Before(time.Unix(0, 0)) || now.After(time.Now().Add(time.Minute)) {
		panic("now param is invalid")
	}
	pkg.IsUserIdValidInM(es.userStore, userId, "userId is unknown")
}

func (v *Validator) validate() error {
	pkg.IsNil(v, "validator param is nil")
	if v.MinUserIdLength < 1 || v.MaxUserIdLength < v.MinUserIdLength ||
		v.MinCount < 0 || v.MaxCount < v.MinCount ||
		v.MinAlertAmount < 1 || v.MaxAlertAmount < v.MinAlertAmount ||
		v.MinStatusLength < 1 || v.MaxStatusLength < v.MinStatusLength {
		return ErrInvalidInput
	}
	return nil
}

// Get requires non-nil ctx and log, a userId whose trimmed byte length is within
// Validator's bounds and whose exact value is present in the user cache, and a
// non-zero now between the Unix epoch and one minute in the future. Violations panic.
func (es *entitlementService) Get(ctx context.Context, log *zap.Logger, userId string, now time.Time) (*Entitlements, error) {
	es.validateCall(ctx, log, userId, now)

	stored, err := es.db.GetUserEntitlements(ctx, userId)
	if err != nil {
		return nil, errors.Join(ErrDb, err)
	}

	return &Entitlements{
		PlanCode:              stored.PlanCode,
		Status:                stored.Status,
		ScheduledChangeAction: stored.ScheduledChangeAction,
		CurrentPeriodEnd:      stored.CurrentPeriodEnd,
		MaxApps:               int(stored.MaxApps),
		MaxDevices:            int(stored.MaxDevices),
		MonthlyAlerts:         stored.MonthlyAlerts,
		AlertsUsed:            stored.AlertsUsed,
		MaxConnections:        int(stored.MaxConnections),
		AlertHistoryDays:      int(stored.AlertHistoryDays),
	}, nil
}

// CanCreateApp applies Get's argument rules and requires currentCount to be within
// Validator's count bounds. Invalid trusted arguments panic; a valid count at or
// above the current allowance returns ErrAppLimit.
func (es *entitlementService) CanCreateApp(ctx context.Context, log *zap.Logger, userId string, currentCount int, now time.Time) error {
	es.validateCall(ctx, log, userId, now)
	if currentCount < es.val.MinCount || currentCount > es.val.MaxCount {
		panic("currentCount param is invalid")
	}

	entitlement, err := es.Get(ctx, log, userId, now)
	if err != nil {
		return err
	}
	if currentCount >= entitlement.MaxApps {
		return ErrAppLimit
	}
	return nil
}

// CanCreateDevice applies Get's argument rules and requires currentCount to be
// within Validator's count bounds. Invalid trusted arguments panic; a valid count
// at or above the current allowance returns ErrDeviceLimit.
func (es *entitlementService) CanCreateDevice(ctx context.Context, log *zap.Logger, userId string, currentCount int, now time.Time) error {
	es.validateCall(ctx, log, userId, now)
	if currentCount < es.val.MinCount || currentCount > es.val.MaxCount {
		panic("currentCount param is invalid")
	}

	entitlement, err := es.Get(ctx, log, userId, now)
	if err != nil {
		return err
	}
	if currentCount >= entitlement.MaxDevices {
		return ErrDeviceLimit
	}
	return nil
}

// CanOpenConnection applies Get's argument rules and requires currentCount to be
// within Validator's count bounds. Invalid trusted arguments panic; a valid count
// at or above the current allowance returns ErrConnectionLimit.
func (es *entitlementService) CanOpenConnection(ctx context.Context, log *zap.Logger, userId string, currentCount int, now time.Time) error {
	es.validateCall(ctx, log, userId, now)
	if currentCount < es.val.MinCount || currentCount > es.val.MaxCount {
		panic("currentCount param is invalid")
	}

	entitlement, err := es.Get(ctx, log, userId, now)
	if err != nil {
		return err
	}
	if currentCount >= entitlement.MaxConnections {
		return ErrConnectionLimit
	}
	return nil
}

// ConsumeAlert applies Get's argument rules and requires amount to be within
// Validator's positive alert-amount bounds. Invalid trusted arguments panic; an
// otherwise valid request that exceeds remaining quota returns ErrAlertLimit.
func (es *entitlementService) ConsumeAlert(ctx context.Context, log *zap.Logger, userId string, amount int64, now time.Time) error {
	es.validateCall(ctx, log, userId, now)
	if amount < es.val.MinAlertAmount || amount > es.val.MaxAlertAmount {
		panic("amount param is invalid")
	}

	entitlement, err := es.Get(ctx, log, userId, now)
	if err != nil {
		return err
	}
	if entitlement.AlertsUsed < 0 || entitlement.AlertsUsed > entitlement.MonthlyAlerts {
		return errors.Join(ErrDb, ErrInvalidInput)
	}
	consumed, err := es.db.ConsumeAlertUsage(ctx, query.ConsumeAlertUsageParams{
		UserID:     userId,
		PeriodEnd:  entitlement.CurrentPeriodEnd,
		Amount:     amount,
		AlertLimit: entitlement.MonthlyAlerts,
	})
	if err != nil {
		return errors.Join(ErrDb, err)
	}
	if !consumed {
		return ErrAlertLimit
	}
	return nil
}

// NewService requires non-nil db, userStore, and val values. val must define
// internally ordered bounds, positive user-ID and status minima, non-negative
// counts, and a positive alert-amount minimum; violations panic.
// DbHandler.ConsumeAlertUsage must check and increment usage atomically.
func NewService(db DbHandler, userStore *pkg.UserStore, val *Validator) Service {
	pkg.IsNil(db, "db param is nil")
	pkg.IsNil(userStore, "userStore param is nil")
	pkg.IsNil(val, "val param is nil")
	pkg.IsError(val.validate(), "val param is invalid")
	return &entitlementService{db: db, userStore: userStore, val: val}
}
