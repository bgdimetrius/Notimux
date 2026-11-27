// Package entitlements enforces subscription resource and usage limits.
package entitlements

import (
	"context"
	"errors"
	"time"

	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bgdimetrius/Notimux/pkg/database/query"
	"go.uber.org/zap"
)

// Sentinel errors classify entitlement state and quota failures.
var (
	ErrDb              = errors.New("db responded with an error")
	ErrInvalidInput    = errors.New("invalid entitlement input")
	ErrInactivePlan    = errors.New("billing plan is inactive")
	ErrAppLimit        = errors.New("app limit reached")
	ErrDeviceLimit     = errors.New("device limit reached")
	ErrAlertLimit      = errors.New("monthly alert limit reached")
	ErrConnectionLimit = errors.New("connection limit reached")
)

// Validator defines accepted identifier, count, status, and usage bounds.
// Treat the validator as immutable after service construction.
type Validator struct {
	MinUserIdLength int
	MaxUserIdLength int
	MinCount        int
	MaxCount        int
	MinAlertAmount  int64
	MaxAlertAmount  int64
	MinStatusLength int
	MaxStatusLength int
}

// Entitlements is the effective quota snapshot for a user's current billing period.
type Entitlements struct {
	PlanCode              string
	Status                string
	ScheduledChangeAction string
	CurrentPeriodEnd      time.Time
	MaxApps               int
	MaxDevices            int
	MonthlyAlerts         int64
	AlertsUsed            int64
	MaxConnections        int
	AlertHistoryDays      int
}

// DbHandler loads entitlement snapshots and atomically consumes alert quota.
// Every context must be non-nil. userID values are already validated and cached;
// ConsumeAlertUsage parameters must be applied atomically without reinterpretation.
type DbHandler interface {
	// GetUserEntitlements returns the persisted entitlement snapshot for userID.
	GetUserEntitlements(ctx context.Context, userID string) (query.GetUserEntitlementsRow, error)
	// ConsumeAlertUsage atomically consumes quota and reports whether the amount was accepted.
	ConsumeAlertUsage(ctx context.Context, params query.ConsumeAlertUsageParams) (bool, error)
}

// Service checks resource quotas and consumes metered alert usage.
type Service interface {
	// Get requires non-nil ctx and log, a userId whose trimmed byte length is within
	// Validator's bounds and whose exact value is cached, and a non-zero now between
	// the Unix epoch and one minute in the future. Violations panic.
	Get(ctx context.Context, log *zap.Logger, userId string, now time.Time) (*Entitlements, error)
	// CanCreateApp applies Get's argument rules and additionally requires currentCount
	// to be within Validator's configured count bounds; violations panic.
	CanCreateApp(ctx context.Context, log *zap.Logger, userId string, currentCount int, now time.Time) error
	// CanCreateDevice applies Get's argument rules and additionally requires
	// currentCount to be within Validator's configured count bounds; violations panic.
	CanCreateDevice(ctx context.Context, log *zap.Logger, userId string, currentCount int, now time.Time) error
	// CanOpenConnection applies Get's argument rules and additionally requires
	// currentCount to be within Validator's configured count bounds; violations panic.
	CanOpenConnection(ctx context.Context, log *zap.Logger, userId string, currentCount int, now time.Time) error
	// ConsumeAlert applies Get's argument rules and requires amount to be within
	// Validator's configured positive alert-amount bounds; violations panic.
	ConsumeAlert(ctx context.Context, log *zap.Logger, userId string, amount int64, now time.Time) error
}

type entitlementService struct {
	db        DbHandler
	userStore *pkg.UserStore
	val       *Validator
}
