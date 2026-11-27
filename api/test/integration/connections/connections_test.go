//go:build integration

package connections_test

import (
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bgdimetrius/Notimux/internal/connections"
	"github.com/bgdimetrius/Notimux/internal/entitlements"
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bgdimetrius/Notimux/pkg/database/query"
	"github.com/bgdimetrius/Notimux/test/integration/testsupport"
	"github.com/gorilla/websocket"
	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"
	"go.uber.org/zap"
)

// TestWebSocketRoute verifies a real upgrade is admitted by persisted entitlements and registered in the client store.
func TestWebSocketRoute(t *testing.T) {
	pool := testsupport.StartPostgres(t)
	testsupport.SeedUser(t, pool)
	testsupport.SeedSubscription(t, pool, 2, 100)
	db := query.New(pool)
	users := pkg.NewUserStore()
	users.Insert(testsupport.UserID)
	clients := pkg.NewClientsStore()
	t.Cleanup(clients.Close)
	entitlementService := entitlements.NewService(db, users, entitlements.DefaultValidator())
	handler := connections.NewHandler(clients, entitlementService, func(*http.Request) bool { return true })

	e := echo.New()
	e.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			c.Set(pkg.LoggerKey, zap.NewNop())
			return next(c)
		}
	})
	routeMiddleware := connections.DefaultRouteMiddleware(rateLimitConfig())
	routeMiddleware.Authenticate = authenticatedUser
	handler.RegisterRoutes(e, routeMiddleware)

	server := httptest.NewServer(e)
	t.Cleanup(server.Close)
	streamURL := "ws" + strings.TrimPrefix(server.URL, "http") + "/stream"
	ws, response, err := websocket.DefaultDialer.Dial(streamURL, nil)
	if err != nil {
		t.Fatalf("dial WebSocket: %v", err)
	}
	t.Cleanup(func() { _ = ws.Close() })
	if response.Header.Get("X-Client-Id") == "" {
		t.Fatal("upgrade response has no client ID")
	}

	deadline := time.Now().Add(2 * time.Second)
	for len(clients.Get(testsupport.UserID)) == 0 && time.Now().Before(deadline) {
		runtime.Gosched()
	}
	got := clients.Get(testsupport.UserID)
	if len(got) != 1 || got[0].Id != response.Header.Get("X-Client-Id") {
		t.Fatalf("registered clients = %#v; want one client matching upgrade header", got)
	}
}

func authenticatedUser(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c *echo.Context) error {
		c.Set(pkg.UserIdKey, testsupport.UserID)
		return next(c)
	}
}

func rateLimitConfig() middleware.RateLimiterMemoryStoreConfig {
	return middleware.RateLimiterMemoryStoreConfig{Rate: 1000, Burst: 1000, ExpiresIn: time.Minute}
}
