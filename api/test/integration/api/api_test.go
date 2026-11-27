//go:build integration

package api_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	alertapi "github.com/bgdimetrius/Notimux/internal/api"
	"github.com/bgdimetrius/Notimux/internal/auth"
	"github.com/bgdimetrius/Notimux/internal/entitlements"
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bgdimetrius/Notimux/pkg/database/query"
	"github.com/bgdimetrius/Notimux/test/integration/testsupport"
	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"
	"go.uber.org/zap"
)

const integrationJWTSecret = "01234567890123456789012345678901"

type unusedEmailSender struct{}

func (*unusedEmailSender) SendConfirmationCode(context.Context, string, string, string) error {
	return nil
}

// TestAlertRoute verifies bearer authentication and atomic quota consumption through real services and PostgreSQL.
func TestAlertRoute(t *testing.T) {
	pool := testsupport.StartPostgres(t)
	testsupport.SeedUser(t, pool)
	testsupport.SeedSubscription(t, pool, 2, 1)
	db := query.New(pool)
	users := pkg.NewUserStore()
	users.Insert(testsupport.UserID)
	roles := pkg.NewRolesStore()
	roles.Add(testsupport.UserID, []string{"user"})
	types := pkg.NewTypesStore()
	types.Add(testsupport.UserID, []string{"warning"})
	appIDs := pkg.NewAppIDsStore()
	clients := pkg.NewClientsStore()
	t.Cleanup(clients.Close)

	authConfig := auth.Config{
		JWTSecret:          integrationJWTSecret,
		BaseURL:            "http://api.test",
		FrontendURL:        "http://frontend.test",
		GoogleClientID:     "google-client",
		GoogleClientSecret: "google-secret",
		GithubClientID:     "github-client",
		GithubClientSecret: "github-secret",
		DefaultPicture:     "picutre1",
		DefaultPicturePath: "assets/picutre1.png",
	}
	authService := auth.NewAuthService(db, &unusedEmailSender{}, users, roles, types, []string{"user"}, []string{"warning"}, authConfig)
	authHandler := auth.NewAuthHandler(authService, authConfig)
	_, apiToken, err := authService.NewApiToken(context.Background(), zap.NewNop(), testsupport.UserID, "Integration key")
	if err != nil {
		t.Fatalf("create API token: %v", err)
	}

	entitlementService := entitlements.NewService(db, users, entitlements.DefaultValidator())
	validator := alertapi.DefaultValidator()
	service := alertapi.NewApiService(roles, types, appIDs, users, clients, entitlementService, validator)
	handler := alertapi.NewApiHandler(roles, types, appIDs, service, validator)
	e := echo.New()
	e.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			c.Set(pkg.LoggerKey, zap.NewNop())
			return next(c)
		}
	})
	routeMiddleware := alertapi.DefaultRouteMiddleware(validator, rateLimitConfig())
	routeMiddleware.Authenticate = authHandler.AuthenticateAPI
	handler.RegisterRoutes(e, "v1", routeMiddleware)

	accepted := sendAlert(e, apiToken)
	if accepted.Code != http.StatusAccepted {
		t.Fatalf("first alert status = %d, body = %s; want %d", accepted.Code, accepted.Body.String(), http.StatusAccepted)
	}
	var used int64
	if err = pool.QueryRow(context.Background(), "SELECT alerts_used FROM billing_subscriptions WHERE user_id = CAST($1 AS text)::uuid", testsupport.UserID).Scan(&used); err != nil {
		t.Fatalf("read consumed alert quota: %v", err)
	}
	if used != 1 {
		t.Fatalf("alerts_used = %d; want 1", used)
	}

	exhausted := sendAlert(e, apiToken)
	if exhausted.Code != http.StatusTooManyRequests {
		t.Fatalf("second alert status = %d, body = %s; want %d", exhausted.Code, exhausted.Body.String(), http.StatusTooManyRequests)
	}
}

func sendAlert(e *echo.Echo, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/send-alert", strings.NewReader(`{"message":"hello"}`))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	req.Header.Set(echo.HeaderAuthorization, "Bearer "+token)
	recorder := httptest.NewRecorder()
	e.ServeHTTP(recorder, req)
	return recorder
}

func rateLimitConfig() middleware.RateLimiterMemoryStoreConfig {
	return middleware.RateLimiterMemoryStoreConfig{Rate: 1000, Burst: 1000, ExpiresIn: time.Minute}
}
