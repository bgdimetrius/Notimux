package apps

import (
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"
)

const requestBodyOverheadBytes = 1024

// BodyLimit returns a body limit derived from the accepted application fields.
func BodyLimit(val *Validator) echo.MiddlewareFunc {
	pkg.IsNil(val, "val param is nil")
	pkg.IsError(validateValidator(val), "val param is invalid")

	maxBytes := int64(val.MaxAppNameLength + val.MaxDescriptionLength + val.MaxAvatarLength + requestBodyOverheadBytes)
	return middleware.BodyLimit(maxBytes)
}

// CreationRateLimit returns an independent application-creation limiter.
func CreationRateLimit(cfg middleware.RateLimiterMemoryStoreConfig) echo.MiddlewareFunc {
	return rateLimit(cfg)
}

// MutationRateLimit returns an independent application-mutation limiter.
func MutationRateLimit(cfg middleware.RateLimiterMemoryStoreConfig) echo.MiddlewareFunc {
	return rateLimit(cfg)
}

// DefaultRouteMiddleware returns every route middleware owned by the apps package.
// Authenticate is intentionally left for the composition root to inject.
func DefaultRouteMiddleware(val *Validator, cfg middleware.RateLimiterMemoryStoreConfig) AppsRouteMiddleware {
	return AppsRouteMiddleware{
		BodyLimit:         BodyLimit(val),
		RequireJSON:       pkg.RequireJSON,
		RejectBody:        pkg.RejectBody,
		CreationRateLimit: CreationRateLimit(cfg),
		MutationRateLimit: MutationRateLimit(cfg),
	}
}

func rateLimit(cfg middleware.RateLimiterMemoryStoreConfig) echo.MiddlewareFunc {
	store := middleware.NewRateLimiterMemoryStoreWithConfig(cfg)
	return middleware.RateLimiter(store)
}

func (m AppsRouteMiddleware) validate() {
	pkg.IsNil(m.BodyLimit, "apps body limit middleware is nil")
	pkg.IsNil(m.RequireJSON, "apps JSON middleware is nil")
	pkg.IsNil(m.RejectBody, "apps reject-body middleware is nil")
	pkg.IsNil(m.Authenticate, "apps authentication middleware is nil")
	pkg.IsNil(m.CreationRateLimit, "apps creation rate limiter is nil")
	pkg.IsNil(m.MutationRateLimit, "apps mutation rate limiter is nil")
}
