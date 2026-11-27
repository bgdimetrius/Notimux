package api

import (
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"
)

// BodyLimit returns the aggregate alert-request limit derived from Validator.
func BodyLimit(val *Validator) echo.MiddlewareFunc {
	pkg.IsNil(val, "val param is nil")
	pkg.IsError(val.validate(), "val param is invalid")
	return middleware.BodyLimit(maxRequestBodyBytes(val))
}

// SendAlertRateLimit returns an independent alert-delivery limiter.
func SendAlertRateLimit(cfg middleware.RateLimiterMemoryStoreConfig) echo.MiddlewareFunc {
	store := middleware.NewRateLimiterMemoryStoreWithConfig(cfg)
	return middleware.RateLimiter(store)
}

// DefaultRouteMiddleware returns every route middleware owned by the API package.
// Authenticate is intentionally left for the composition root to inject.
func DefaultRouteMiddleware(val *Validator, cfg middleware.RateLimiterMemoryStoreConfig) APIRouteMiddleware {
	return APIRouteMiddleware{
		BodyLimit:          BodyLimit(val),
		RequireJSON:        pkg.RequireJSON,
		SendAlertRateLimit: SendAlertRateLimit(cfg),
	}
}

func maxRequestBodyBytes(val *Validator) int64 {
	return int64(val.MaxMessageLength + val.MaxFilterCount*(val.MaxRoleLength+val.MaxAppIdLength) + val.MaxTypeLength + 1024)
}

func (m APIRouteMiddleware) validate() {
	pkg.IsNil(m.BodyLimit, "API body limit middleware is nil")
	pkg.IsNil(m.RequireJSON, "API JSON middleware is nil")
	pkg.IsNil(m.Authenticate, "API authentication middleware is nil")
	pkg.IsNil(m.SendAlertRateLimit, "API send-alert rate limiter is nil")
}
