package billing

import (
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/bgdimetrius/Notimux/pkg"
)

// DefaultValidator returns the package's default billing and provider-data bounds.
func DefaultValidator() *Validator {
	return &Validator{
		MinUserIdLength:           1,
		MaxUserIdLength:           128,
		MinPlanCodeLength:         2,
		MaxPlanCodeLength:         32,
		MinIntervalLength:         4,
		MaxIntervalLength:         8,
		MinPaddleIdLength:         5,
		MaxPaddleIdLength:         64,
		MinStatusLength:           3,
		MaxStatusLength:           32,
		MinCurrencyLength:         3,
		MaxCurrencyLength:         3,
		MinURLLength:              8,
		MaxURLLength:              2048,
		MinWebhookBodyLength:      2,
		MaxWebhookBodyLength:      1 << 20,
		MinWebhookSignatureLength: 10,
		MaxWebhookSignatureLength: 512,
		MinWebhookBatchSize:       1,
		MaxWebhookBatchSize:       100,
		MinPlans:                  1,
		MaxPlans:                  32,
		MinTransactions:           0,
		MaxTransactions:           100,
		MinMoneyAmount:            0,
		MaxMoneyAmount:            1_000_000_000,
		MinResourceLimit:          0,
		MaxResourceLimit:          1_000_000,
		MinAlertLimit:             0,
		MaxAlertLimit:             1_000_000_000,
	}
}

func (v *Validator) validate() error {
	if !validBounds(v.MinUserIdLength, v.MaxUserIdLength) ||
		!validBounds(v.MinPlanCodeLength, v.MaxPlanCodeLength) ||
		!validBounds(v.MinIntervalLength, v.MaxIntervalLength) ||
		!validBounds(v.MinPaddleIdLength, v.MaxPaddleIdLength) ||
		!validBounds(v.MinStatusLength, v.MaxStatusLength) ||
		!validBounds(v.MinCurrencyLength, v.MaxCurrencyLength) ||
		!validBounds(v.MinURLLength, v.MaxURLLength) ||
		!validBounds(v.MinWebhookBodyLength, v.MaxWebhookBodyLength) ||
		!validBounds(v.MinWebhookSignatureLength, v.MaxWebhookSignatureLength) ||
		!validBounds(v.MinWebhookBatchSize, v.MaxWebhookBatchSize) ||
		!validBounds(v.MinPlans, v.MaxPlans) ||
		!validBounds(v.MinTransactions, v.MaxTransactions) ||
		!validBounds(v.MinResourceLimit, v.MaxResourceLimit) ||
		v.MinMoneyAmount < 0 || v.MaxMoneyAmount < v.MinMoneyAmount ||
		v.MinAlertLimit < 0 || v.MaxAlertLimit < v.MinAlertLimit {
		return ErrInvalidInput
	}
	return nil
}

func (cfg Config) validate(val *Validator) error {
	pkg.IsNil(val, "val param is nil")
	pkg.IsError(val.validate(), "val param is invalid")

	if err := validateBoundedString(cfg.APIBaseURL, val.MinURLLength, val.MaxURLLength); err != nil {
		return err
	}
	if err := validateBoundedString(cfg.APIKey, val.MinPaddleIdLength, val.MaxURLLength); err != nil {
		return err
	}
	if err := validateBoundedString(cfg.WebhookSecret, val.MinPaddleIdLength, val.MaxURLLength); err != nil {
		return err
	}
	if err := validateBoundedString(cfg.SuccessURL, val.MinURLLength, val.MaxURLLength); err != nil {
		return err
	}
	if err := validateAbsoluteURL(cfg.APIBaseURL); err != nil {
		return ErrInvalidInput
	}
	if err := validateAbsoluteURL(cfg.SuccessURL); err != nil {
		return ErrInvalidInput
	}
	if cfg.WebhookTolerance < time.Second || cfg.WebhookTolerance > 10*time.Minute {
		return ErrInvalidInput
	}
	if cfg.HTTPTimeout < time.Second || cfg.HTTPTimeout > time.Minute {
		return ErrInvalidInput
	}
	return nil
}

func (p Plan) validate(val *Validator) error {
	pkg.IsNil(val, "val param is nil")
	pkg.IsError(val.validate(), "val param is invalid")

	if err := validateBoundedString(p.Code, val.MinPlanCodeLength, val.MaxPlanCodeLength); err != nil {
		return err
	}
	if err := validatePaddleId(p.MonthlyPriceId, "pri_", val); err != nil {
		return err
	}
	if err := validatePaddleId(p.AnnualPriceId, "pri_", val); err != nil {
		return err
	}
	if !validIntValue(p.MaxApps, val.MinResourceLimit, val.MaxResourceLimit) ||
		!validIntValue(p.MaxDevices, val.MinResourceLimit, val.MaxResourceLimit) ||
		!validIntValue(p.MaxConnections, val.MinResourceLimit, val.MaxResourceLimit) ||
		!validIntValue(p.AlertHistoryDays, val.MinResourceLimit, val.MaxResourceLimit) ||
		p.MonthlyAlerts < val.MinAlertLimit || p.MonthlyAlerts > val.MaxAlertLimit {
		return ErrInvalidInput
	}
	return nil
}

func (req createCheckoutReq) validate(catalog PlanCatalog, val *Validator) error {
	pkg.IsNil(catalog, "catalog param is nil")
	pkg.IsNil(val, "val param is nil")
	if err := validatePlanAndInterval(req.PlanCode, req.Interval, val); err != nil {
		return err
	}
	_, _, err := catalog.Resolve(req.PlanCode, req.Interval)
	return err
}

func (req changePlanReq) validate(catalog PlanCatalog, val *Validator) error {
	pkg.IsNil(catalog, "catalog param is nil")
	pkg.IsNil(val, "val param is nil")
	if err := validatePlanAndInterval(req.PlanCode, req.Interval, val); err != nil {
		return err
	}
	_, _, err := catalog.Resolve(req.PlanCode, req.Interval)
	return err
}

func (e webhookEnvelope) validate(val *Validator) error {
	pkg.IsNil(val, "val param is nil")
	pkg.IsError(val.validate(), "val param is invalid")

	if err := validatePaddleId(e.EventId, "evt_", val); err != nil {
		return errors.Join(ErrInvalidWebhook, err)
	}
	if err := validatePaddleId(e.NotificationId, "ntf_", val); err != nil {
		return errors.Join(ErrInvalidWebhook, err)
	}
	if e.OccurredAt.IsZero() || e.OccurredAt.Before(time.Unix(0, 0)) || e.OccurredAt.After(time.Now().Add(24*time.Hour)) {
		return ErrInvalidWebhook
	}
	if len(e.Data) < val.MinWebhookBodyLength || len(e.Data) > val.MaxWebhookBodyLength {
		return ErrInvalidWebhook
	}
	return nil
}

func validatePlanAndInterval(planCode, interval string, val *Validator) error {
	if err := validateBoundedString(planCode, val.MinPlanCodeLength, val.MaxPlanCodeLength); err != nil {
		return ErrInvalidPlan
	}
	if err := validateBoundedString(interval, val.MinIntervalLength, val.MaxIntervalLength); err != nil {
		return ErrInvalidInterval
	}
	if !slices.Contains([]string{IntervalMonth, IntervalYear}, interval) {
		return ErrInvalidInterval
	}
	return nil
}

func validatePaddleId(value, prefix string, val *Validator) error {
	if err := validateBoundedString(value, val.MinPaddleIdLength, val.MaxPaddleIdLength); err != nil {
		return err
	}
	if !strings.HasPrefix(value, prefix) {
		return ErrInvalidInput
	}
	return nil
}

func validateBoundedString(value string, minimum, maximum int) error {
	trimmed := strings.TrimSpace(value)
	if trimmed != value {
		return ErrInvalidInput
	}
	length := len(trimmed)
	if length < minimum || length > maximum {
		return ErrInvalidInput
	}
	return nil
}

func validBounds(minimum, maximum int) bool {
	return minimum >= 0 && maximum >= minimum
}

func validIntValue(value, minimum, maximum int) bool {
	return value >= minimum && value <= maximum
}

func validateAbsoluteURL(value string) error {
	parsed, err := url.ParseRequestURI(value)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return ErrInvalidInput
	}
	return nil
}
