package connections

import (
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"
)

// ConnectionRateLimit returns an independent WebSocket connection-attempt limiter.
func ConnectionRateLimit(cfg middleware.RateLimiterMemoryStoreConfig) echo.MiddlewareFunc {
	store := middleware.NewRateLimiterMemoryStoreWithConfig(cfg)
	return middleware.RateLimiter(store)
}

// DefaultRouteMiddleware returns every route middleware owned by the connections package.
// Authenticate is intentionally left for the composition root to inject.
func DefaultRouteMiddleware(cfg middleware.RateLimiterMemoryStoreConfig) ConnectionsRouteMiddleware {
	return ConnectionsRouteMiddleware{
		RejectBody:          pkg.RejectBody,
		ConnectionRateLimit: ConnectionRateLimit(cfg),
	}
}

func (m ConnectionsRouteMiddleware) validate() {
	pkg.IsNil(m.RejectBody, "connections reject-body middleware is nil")
	pkg.IsNil(m.Authenticate, "connections authentication middleware is nil")
	pkg.IsNil(m.ConnectionRateLimit, "connections rate limiter is nil")
}
