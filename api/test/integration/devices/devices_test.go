//go:build integration

package devices_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bgdimetrius/Notimux/internal/devices"
	"github.com/bgdimetrius/Notimux/internal/entitlements"
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bgdimetrius/Notimux/pkg/database/query"
	"github.com/bgdimetrius/Notimux/test/integration/testsupport"
	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"
	"go.uber.org/zap"
)

// TestDeviceRoutes verifies creation and retrieval through real handlers, services, entitlements, and PostgreSQL.
func TestDeviceRoutes(t *testing.T) {
	pool := testsupport.StartPostgres(t)
	testsupport.SeedUser(t, pool)
	testsupport.SeedSubscription(t, pool, 2, 100)
	db := query.New(pool)
	users := pkg.NewUserStore()
	users.Insert(testsupport.UserID)
	validator := &devices.Validator{
		MaxDeviceNameLength:  200,
		MaxDescriptionLength: 4000,
		MaxOSLength:          32,
		MaxPictureLength:     32,
		PicturePaths:         map[string]string{"picutre1": "assets/picutre1.png"},
		OSStore:              map[string]struct{}{"linux": {}},
	}
	entitlementService := entitlements.NewService(db, users, entitlements.DefaultValidator())
	service := devices.NewAuthService(db, users, validator)
	handler := devices.NewAuthHandler(db, service, entitlementService, validator)

	e := echo.New()
	e.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			c.Set(pkg.LoggerKey, zap.NewNop())
			return next(c)
		}
	})
	routeMiddleware := devices.DefaultRouteMiddleware(validator, rateLimitConfig())
	routeMiddleware.Authenticate = authenticatedUser
	handler.RegisterRoutes(e, routeMiddleware)

	created := request(e, http.MethodPost, "/device/new", `{"name":"Workstation","description":"Build host","picture_id":"picutre1","os":"linux"}`)
	if created.Code != http.StatusCreated {
		t.Fatalf("create status = %d, body = %s; want %d", created.Code, created.Body.String(), http.StatusCreated)
	}
	var body struct {
		DeviceID string `json:"device_id"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if body.DeviceID == "" {
		t.Fatal("create response has an empty device ID")
	}

	stored, err := db.GetDevice(context.Background(), query.GetDeviceParams{UserID: testsupport.UserID, DeviceID: body.DeviceID})
	if err != nil {
		t.Fatalf("read created device: %v", err)
	}
	if stored.Name != "Workstation" || stored.Description != "Build host" || stored.Picture != "picutre1" ||
		stored.PicturePath != "assets/picutre1.png" || stored.Os != "linux" {
		t.Fatalf("stored device = %#v; want submitted values and resolved picture path", stored)
	}

	loaded := request(e, http.MethodGet, "/device/"+body.DeviceID, "")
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
