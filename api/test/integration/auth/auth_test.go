//go:build integration

package auth_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bgdimetrius/Notimux/internal/auth"
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bgdimetrius/Notimux/pkg/database/query"
	"github.com/bgdimetrius/Notimux/test/integration/testsupport"
	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

const integrationJWTSecret = "01234567890123456789012345678901"

type confirmationSender struct {
	email   string
	purpose string
	code    string
}

func (sender *confirmationSender) SendConfirmationCode(_ context.Context, email, purpose, code string) error {
	sender.email = email
	sender.purpose = purpose
	sender.code = code
	return nil
}

// TestEmailAuthenticationRoutes verifies signup confirmation, session persistence, and cookie issuance through PostgreSQL.
func TestEmailAuthenticationRoutes(t *testing.T) {
	pool := testsupport.StartPostgres(t)
	db := query.New(pool)
	email := &confirmationSender{}
	users := pkg.NewUserStore()
	roles := pkg.NewRolesStore()
	types := pkg.NewTypesStore()
	config := auth.Config{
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
	service := auth.NewAuthService(db, email, users, roles, types, []string{"user"}, []string{"warning"}, config)
	handler := auth.NewAuthHandler(service, config)

	observedCore, observedLogs := observer.New(zap.DebugLevel)
	e := echo.New()
	e.Use(requestLogger(zap.New(observedCore)))
	handler.RegisterRoutes(e, auth.DefaultRouteMiddleware(rateLimitConfig()))

	signup := request(e, http.MethodPost, "/auth/email/sign-up", `{"name":"Reader","email":"Reader@Example.COM","password":"correct horse battery staple"}`)
	if signup.Code != http.StatusAccepted {
		t.Fatalf("signup status = %d, body = %s; want %d", signup.Code, signup.Body.String(), http.StatusAccepted)
	}
	if email.email != "reader@example.com" || email.code == "" {
		t.Fatalf("confirmation delivery = (%q, %q); want normalized email and code", email.email, email.code)
	}

	confirmBody := fmt.Sprintf(`{"email":"reader@example.com","code":%s}`, email.code)
	confirmation := request(e, http.MethodPost, "/auth/email/sign-up/confirm", confirmBody)
	if confirmation.Code != http.StatusCreated {
		t.Fatalf("confirmation status = %d, body = %s, errors = %q; want %d", confirmation.Code, confirmation.Body.String(), observedErrors(observedLogs.All()), http.StatusCreated)
	}
	cookies := cookiesByName(confirmation.Result().Cookies())
	if cookies["access_token"] == nil || cookies["refresh_token"] == nil {
		t.Fatalf("confirmation cookies = %#v; want access and refresh cookies", cookies)
	}

	credentials, err := db.FindEmailCredentials(context.Background(), "reader@example.com")
	if err != nil {
		t.Fatalf("read confirmed credentials: %v", err)
	}
	if !credentials.EmailVerified || !users.Contains(credentials.ID) || !roles.Contains(credentials.ID, "user") || !types.Contains(credentials.ID, "warning") {
		t.Fatal("confirmed account was not verified and cached with default memberships")
	}
}

func request(e *echo.Echo, method, target, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	recorder := httptest.NewRecorder()
	e.ServeHTTP(recorder, req)
	return recorder
}

func requestLogger(log *zap.Logger) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			c.Set(pkg.LoggerKey, log)
			return next(c)
		}
	}
}

func rateLimitConfig() middleware.RateLimiterMemoryStoreConfig {
	return middleware.RateLimiterMemoryStoreConfig{Rate: 1000, Burst: 1000, ExpiresIn: time.Minute}
}

func cookiesByName(cookies []*http.Cookie) map[string]*http.Cookie {
	result := make(map[string]*http.Cookie, len(cookies))
	for _, cookie := range cookies {
		result[cookie.Name] = cookie
	}
	return result
}

func observedErrors(entries []observer.LoggedEntry) []string {
	errors := make([]string, 0)
	for _, entry := range entries {
		for _, field := range entry.Context {
			if field.Key != "error" {
				continue
			}
			if err, ok := field.Interface.(error); ok {
				errors = append(errors, err.Error())
			}
		}
	}
	return errors
}
