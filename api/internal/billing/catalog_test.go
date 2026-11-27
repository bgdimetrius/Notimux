package billing

import (
	"errors"
	"net/http"
	"testing"
	"time"
)

func billingTestPlan() Plan {
	return Plan{
		Code:             "starter",
		MonthlyPriceId:   "pri_monthly_starter",
		AnnualPriceId:    "pri_annual_starter",
		MaxApps:          2,
		MaxDevices:       3,
		MonthlyAlerts:    100,
		MaxConnections:   4,
		AlertHistoryDays: 30,
	}
}

func billingTestConfig() Config {
	return Config{
		APIBaseURL:       "https://api.example.test",
		APIKey:           "test-api-key",
		WebhookSecret:    "test-webhook-secret",
		SuccessURL:       "https://app.example.test/billing/success",
		WebhookTolerance: 5 * time.Minute,
		HTTPTimeout:      5 * time.Second,
	}
}

// TestPlanCatalogResolve verifies case-insensitive plan lookup and exact interval-to-price mapping.
func TestPlanCatalogResolve(t *testing.T) {
	plan := billingTestPlan()
	catalog := NewPlanCatalog([]Plan{plan}, DefaultValidator())

	got, priceID, err := catalog.Resolve("STARTER", IntervalYear)
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	if got.Code != "starter" || priceID != plan.AnnualPriceId {
		t.Fatalf("Resolve() = %#v, %q; want canonical starter and %q", got, priceID, plan.AnnualPriceId)
	}

	got, interval, err := catalog.ResolvePrice(plan.MonthlyPriceId)
	if err != nil {
		t.Fatalf("ResolvePrice() error = %v", err)
	}
	if got.Code != "starter" || interval != IntervalMonth {
		t.Fatalf("ResolvePrice() = %#v, %q; want starter and %q", got, interval, IntervalMonth)
	}
}

// TestPlanCatalogRejectsUnknownAndPaddedSelections verifies public plan choices are not normalized beyond case.
func TestPlanCatalogRejectsUnknownAndPaddedSelections(t *testing.T) {
	catalog := NewPlanCatalog([]Plan{billingTestPlan()}, DefaultValidator())

	if _, _, err := catalog.Resolve(" starter ", IntervalMonth); !errors.Is(err, ErrInvalidPlan) {
		t.Fatalf("Resolve() padded error = %v; want ErrInvalidPlan", err)
	}
	if _, _, err := catalog.Resolve("missing", IntervalMonth); !errors.Is(err, ErrInvalidPlan) {
		t.Fatalf("Resolve() unknown error = %v; want ErrInvalidPlan", err)
	}
	if _, _, err := catalog.Resolve("starter", "monthly"); !errors.Is(err, ErrInvalidInterval) {
		t.Fatalf("Resolve() interval error = %v; want ErrInvalidInterval", err)
	}
}

// TestPaddleClientVerifyWebhook verifies exact-body HMAC validation and delivery-time tolerance.
func TestPaddleClientVerifyWebhook(t *testing.T) {
	cfg := billingTestConfig()
	client := NewPaddleClient(cfg, &http.Client{}, DefaultValidator())
	now := time.Now().UTC().Truncate(time.Second)
	body := []byte(`{"event_id":"evt_test"}`)
	signature := paddleSignature(cfg.WebhookSecret, body, now.Unix())

	if err := client.VerifyWebhook(body, signature, now); err != nil {
		t.Fatalf("VerifyWebhook() error = %v", err)
	}
	if err := client.VerifyWebhook([]byte(`{"event_id":"evt_other"}`), signature, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("VerifyWebhook() changed-body error = %v; want ErrInvalidSignature", err)
	}
	staleSignature := paddleSignature(cfg.WebhookSecret, body, now.Add(-cfg.WebhookTolerance-time.Second).Unix())
	if err := client.VerifyWebhook(body, staleSignature, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("VerifyWebhook() stale error = %v; want ErrInvalidSignature", err)
	}
}
