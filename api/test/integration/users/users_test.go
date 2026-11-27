//go:build integration

package users_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bgdimetrius/Notimux/internal/users"
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bgdimetrius/Notimux/pkg/database/query"
	emailpkg "github.com/bgdimetrius/Notimux/pkg/email"
	"github.com/bgdimetrius/Notimux/test/integration/testsupport"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"
	"go.uber.org/zap"
)

type emailCapture struct {
	destination string
	purpose     string
	code        string
}

func (capture *emailCapture) SendConfirmationCode(_ context.Context, destination, purpose, code string) error {
	capture.destination = destination
	capture.purpose = purpose
	capture.code = code
	return nil
}

// TestUserRoutes verifies profile reads, profile updates, confirmed email changes, and deletion through real HTTP, service, query, and PostgreSQL components.
func TestUserRoutes(t *testing.T) {
	pool := testsupport.StartPostgres(t)
	testsupport.SeedUser(t, pool)
	seedEmailIdentity(t, pool)
	db := query.New(pool)
	userStore := pkg.NewUserStore()
	userStore.Insert(testsupport.UserID)
	validator := &users.Validator{
		MaxNameLength: 100, MaxEmailLength: 320, MaxPictureLength: 32,
		PicturePaths: map[string]string{"picutre1": "assets/picutre1.png", "picutre2": "assets/picutre2.png"},
	}
	email := &emailCapture{}
	service := users.NewUsersService(db, email, userStore, validator, users.Config{
		EmailChangeSecret: "0123456789abcdef0123456789abcdef",
		EmailChangeTTL:    time.Hour,
		MaxCodeAttempts:   3,
	})
	handler := users.NewUsersHandler(service, validator)

	e := echo.New()
	e.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			c.Set(pkg.LoggerKey, zap.NewNop())
			return next(c)
		}
	})
	routeMiddleware := users.DefaultRouteMiddleware(validator, rateLimitConfig())
	routeMiddleware.Authenticate = authenticatedUser
	handler.RegisterRoutes(e, routeMiddleware)

	loaded := request(e, http.MethodGet, "/user/", "")
	if loaded.Code != http.StatusOK {
		t.Fatalf("get status = %d, body = %s; want %d", loaded.Code, loaded.Body.String(), http.StatusOK)
	}
	var profile struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Email    string `json:"email"`
		Picture  string `json:"picture"`
		Provider string `json:"provider"`
	}
	if err := json.Unmarshal(loaded.Body.Bytes(), &profile); err != nil {
		t.Fatalf("decode profile response: %v", err)
	}
	if profile.ID != testsupport.UserID || profile.Name != "Reader" || profile.Email != "reader@example.com" ||
		profile.Picture != "picutre1" || profile.Provider != "email" {
		t.Fatalf("profile response = %#v; want seeded user", profile)
	}

	changed := request(e, http.MethodPatch, "/user/", `{"name":"Updated Reader","picture":"picutre2"}`)
	if changed.Code != http.StatusNoContent {
		t.Fatalf("profile change status = %d, body = %s; want %d", changed.Code, changed.Body.String(), http.StatusNoContent)
	}
	var storedName, storedPicture, storedPicturePath string
	if err := pool.QueryRow(context.Background(), `
		SELECT name, picture::text, picture_path
		FROM users
		WHERE id = CAST($1 AS text)::uuid
	`, testsupport.UserID).Scan(&storedName, &storedPicture, &storedPicturePath); err != nil {
		t.Fatalf("read updated profile: %v", err)
	}
	if storedName != "Updated Reader" || storedPicture != "picutre2" || storedPicturePath != "assets/picutre2.png" {
		t.Fatalf("stored profile = (%q, %q, %q); want submitted values and resolved picture path", storedName, storedPicture, storedPicturePath)
	}

	requested := request(e, http.MethodPatch, "/user/", `{"email":"NEW@example.com"}`)
	if requested.Code != http.StatusAccepted || !strings.Contains(requested.Body.String(), `"email_confirmation_required"`) {
		t.Fatalf("email change status/body = %d/%s; want accepted confirmation workflow", requested.Code, requested.Body.String())
	}
	if email.destination != "new@example.com" || email.purpose != emailpkg.PurposeEmailChange || len(email.code) != 6 {
		t.Fatalf("captured email = (%q, %q, %q); want normalized six-digit email-change confirmation", email.destination, email.purpose, email.code)
	}

	confirmed := request(e, http.MethodPost, "/user/email/confirm", fmt.Sprintf(`{"email":"NEW@example.com","code":%q}`, email.code))
	if confirmed.Code != http.StatusNoContent {
		t.Fatalf("email confirmation status = %d, body = %s; want %d", confirmed.Code, confirmed.Body.String(), http.StatusNoContent)
	}
	var storedEmail, identityEmail string
	if err := pool.QueryRow(context.Background(), `
		SELECT app_user.email, identity.provider_user_id
		FROM users AS app_user
		JOIN auth_identities AS identity ON identity.user_id = app_user.id AND identity.provider = 'email'
		WHERE app_user.id = CAST($1 AS text)::uuid
	`, testsupport.UserID).Scan(&storedEmail, &identityEmail); err != nil {
		t.Fatalf("read confirmed email identity: %v", err)
	}
	if storedEmail != "new@example.com" || identityEmail != "new@example.com" {
		t.Fatalf("confirmed emails = (%q, %q); want normalized address in user and identity", storedEmail, identityEmail)
	}

	deleted := request(e, http.MethodDelete, "/user/", "")
	if deleted.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d, body = %s; want %d", deleted.Code, deleted.Body.String(), http.StatusNoContent)
	}
	var remaining int
	if err := pool.QueryRow(context.Background(), `
		SELECT count(*)
		FROM users
		WHERE id = CAST($1 AS text)::uuid
	`, testsupport.UserID).Scan(&remaining); err != nil {
		t.Fatalf("count deleted user: %v", err)
	}
	if remaining != 0 || userStore.Contains(testsupport.UserID) {
		t.Fatalf("deleted user state = (%d persisted, %t cached); want absent", remaining, userStore.Contains(testsupport.UserID))
	}
}

func seedEmailIdentity(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	passwordHash := strings.Repeat("a", 64) + "$" + strings.Repeat("b", 32)
	_, err := pool.Exec(context.Background(), `
		INSERT INTO auth_identities (user_id, provider, provider_user_id, password_hash, email_verified)
		VALUES (CAST($1 AS text)::uuid, 'email', 'reader@example.com', $2, true)
	`, testsupport.UserID, passwordHash)
	if err != nil {
		t.Fatalf("seed email identity: %v", err)
	}
}

func authenticatedUser(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c *echo.Context) error {
		c.Set(pkg.UserIdKey, testsupport.UserID)
		return next(c)
	}
}

func request(e *echo.Echo, method, target, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	}
	recorder := httptest.NewRecorder()
	e.ServeHTTP(recorder, req)
	return recorder
}

func rateLimitConfig() middleware.RateLimiterMemoryStoreConfig {
	return middleware.RateLimiterMemoryStoreConfig{Rate: 1000, Burst: 1000, ExpiresIn: time.Minute}
}
