//go:build integration

package billing_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bgdimetrius/Notimux/internal/billing"
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bgdimetrius/Notimux/pkg/database/query"
	"github.com/bgdimetrius/Notimux/test/integration/testsupport"
	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"
	"go.uber.org/zap"
)

// TestPaddleWebhookRoute verifies exact-body signature validation and idempotent durable queue insertion in PostgreSQL.
func TestPaddleWebhookRoute(t *testing.T) {
	pool := testsupport.StartPostgres(t)
	validator := billing.DefaultValidator()
	cfg := billing.Config{
		APIBaseURL:       "https://api.example.test",
		APIKey:           "test-api-key",
		WebhookSecret:    "test-webhook-secret",
		SuccessURL:       "https://app.example.test/billing/success",
		WebhookTolerance: 5 * time.Minute,
		HTTPTimeout:      5 * time.Second,
	}
	catalog := billing.NewPlanCatalog([]billing.Plan{{
		Code: "starter", MonthlyPriceId: "pri_monthly_starter", AnnualPriceId: "pri_annual_starter",
		MaxApps: 2, MaxDevices: 3, MonthlyAlerts: 100, MaxConnections: 4, AlertHistoryDays: 30,
	}}, validator)
	paddle := billing.NewPaddleClient(cfg, &http.Client{}, validator)
	service := billing.NewBillingService(query.New(pool), paddle, catalog, pkg.NewUserStore(), cfg, validator)
	handler := billing.NewBillingHandler(service, catalog, validator)

	e := echo.New()
	e.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			c.Set(pkg.LoggerKey, zap.NewNop())
			return next(c)
		}
	})
	routeMiddleware := billing.DefaultRouteMiddleware(validator, rateLimitConfig())
	routeMiddleware.Authenticate = func(next echo.HandlerFunc) echo.HandlerFunc { return next }
	handler.RegisterRoutes(e, "", routeMiddleware)

	now := time.Now().UTC().Truncate(time.Second)
	body := fmt.Sprintf(
		`{"event_id":"evt_abcdefghijklmnopqrstuvwxyz","event_type":"subscription.created","occurred_at":%q,"notification_id":"ntf_abcdefghijklmnopqrstuvwxyz","data":{}}`,
		now.Format(time.RFC3339),
	)
	signature := paddleSignature(cfg.WebhookSecret, []byte(body), now.Unix())

	first := request(e, body, signature)
	if first.Code != http.StatusOK || !strings.Contains(first.Body.String(), `"queued":true`) {
		t.Fatalf("first webhook status/body = %d/%s; want queued delivery", first.Code, first.Body.String())
	}
	second := request(e, body, signature)
	if second.Code != http.StatusOK || !strings.Contains(second.Body.String(), `"queued":false`) {
		t.Fatalf("replayed webhook status/body = %d/%s; want acknowledged duplicate", second.Code, second.Body.String())
	}

	var count int
	if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM paddle_webhook_events WHERE event_id = $1`, "evt_abcdefghijklmnopqrstuvwxyz").Scan(&count); err != nil {
		t.Fatalf("count queued webhook events: %v", err)
	}
	if count != 1 {
		t.Fatalf("queued webhook count = %d; want 1", count)
	}
}

func request(e *echo.Echo, body, signature string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/billing/webhooks/paddle", strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	req.Header.Set("Paddle-Signature", signature)
	recorder := httptest.NewRecorder()
	e.ServeHTTP(recorder, req)
	return recorder
}

func paddleSignature(secret string, body []byte, timestamp int64) string {
	seconds := strconv.FormatInt(timestamp, 10)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(seconds + ":" + string(body)))
	return "ts=" + seconds + ";h1=" + hex.EncodeToString(mac.Sum(nil))
}

func rateLimitConfig() middleware.RateLimiterMemoryStoreConfig {
	return middleware.RateLimiterMemoryStoreConfig{Rate: 1000, Burst: 1000, ExpiresIn: time.Minute}
}
