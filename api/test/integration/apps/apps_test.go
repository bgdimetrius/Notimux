//go:build integration

package apps_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bgdimetrius/Notimux/internal/apps"
	"github.com/bgdimetrius/Notimux/internal/entitlements"
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bgdimetrius/Notimux/pkg/database/query"
	"github.com/bgdimetrius/Notimux/test/integration/testsupport"
	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"
	"go.uber.org/zap"
)

// TestApplicationRoutes verifies creation and retrieval through real handlers, services, caches, entitlements, and PostgreSQL.
func TestApplicationRoutes(t *testing.T) {
	pool := testsupport.StartPostgres(t)
	testsupport.SeedUser(t, pool)
	testsupport.SeedSubscription(t, pool, 2, 100)
	db := query.New(pool)
	users := pkg.NewUserStore()
	users.Insert(testsupport.UserID)
	appIDs := pkg.NewAppIDsStore()
	validator := &apps.Validator{
		AvatarPaths:          map[string]string{"picutre1": "assets/picutre1.png"},
		MaxAppNameLength:     200,
		MaxDescriptionLength: 4000,
		MaxAvatarLength:      32,
	}
	entitlementService := entitlements.NewService(db, users, entitlements.DefaultValidator())
	service := apps.NewAppsService(db, users, appIDs, validator)
	handler := apps.NewAppsHandler(db, service, entitlementService, appIDs, validator)

	e := echo.New()
	e.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			c.Set(pkg.LoggerKey, zap.NewNop())
			return next(c)
		}
	})
	routeMiddleware := apps.DefaultRouteMiddleware(validator, rateLimitConfig())
	routeMiddleware.Authenticate = authenticatedUser
	handler.RegisterRoutes(e, routeMiddleware)

	created := request(e, http.MethodPost, "/app/new", `{"app_name":"Status Dashboard","avatar":"picutre1","description":"Production alerts"}`)
	if created.Code != http.StatusCreated {
		t.Fatalf("create status = %d, body = %s; want %d", created.Code, created.Body.String(), http.StatusCreated)
	}
	var body struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if body.ID == "" || created.Header().Get(echo.HeaderLocation) != "/app/"+body.ID {
		t.Fatalf("create response ID/location = %q/%q; want matching application location", body.ID, created.Header().Get(echo.HeaderLocation))
	}
	if !appIDs.Contains(testsupport.UserID, body.ID) {
		t.Fatal("created application was not published to the application cache")
	}

	stored, err := db.GetApp(context.Background(), query.GetAppParams{UserID: testsupport.UserID, AppID: body.ID})
	if err != nil {
		t.Fatalf("read created application: %v", err)
	}
	if stored.Appname != "Status Dashboard" || stored.Avatar != "picutre1" || stored.AvatarPath != "assets/picutre1.png" || stored.Description != "Production alerts" {
		t.Fatalf("stored application = %#v; want submitted values and resolved avatar path", stored)
	}

	loaded := request(e, http.MethodGet, "/app/"+body.ID, "")
	if loaded.Code != http.StatusOK {
		t.Fatalf("get status = %d, body = %s; want %d", loaded.Code, loaded.Body.String(), http.StatusOK)
	}
}

func authenticatedUser(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c *echo.Context) error {
		c.Set(pkg.UserIdKey, testsupport.UserID)
		c.Set(pkg.RoleKey, pkg.UserRole)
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
