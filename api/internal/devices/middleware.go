package devices

import (
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"
)

const requestBodyOverheadBytes = 1024

// BodyLimit returns a body limit derived from the accepted device fields.
func BodyLimit(val *Validator) echo.MiddlewareFunc {
	pkg.IsNil(val, "val param is nil")
	pkg.IsError(validateValidator(val), "val param is invalid")

	maxBytes := int64(val.MaxDeviceNameLength + val.MaxDescriptionLength + val.MaxOSLength + val.MaxPictureLength + requestBodyOverheadBytes)
	return middleware.BodyLimit(maxBytes)
}

// CreationRateLimit returns an independent device-creation limiter.
func CreationRateLimit(cfg middleware.RateLimiterMemoryStoreConfig) echo.MiddlewareFunc {
	return rateLimit(cfg)
}

// MutationRateLimit returns an independent device-mutation limiter.
func MutationRateLimit(cfg middleware.RateLimiterMemoryStoreConfig) echo.MiddlewareFunc {
	return rateLimit(cfg)
}

// DefaultRouteMiddleware returns every route middleware owned by the devices package.
// Authenticate is intentionally left for the composition root to inject.
func DefaultRouteMiddleware(val *Validator, cfg middleware.RateLimiterMemoryStoreConfig) DevicesRouteMiddleware {
	return DevicesRouteMiddleware{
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

func (m DevicesRouteMiddleware) validate() {
	pkg.IsNil(m.BodyLimit, "devices body limit middleware is nil")
	pkg.IsNil(m.RequireJSON, "devices JSON middleware is nil")
	pkg.IsNil(m.RejectBody, "devices reject-body middleware is nil")
	pkg.IsNil(m.Authenticate, "devices authentication middleware is nil")
	pkg.IsNil(m.CreationRateLimit, "devices creation rate limiter is nil")
	pkg.IsNil(m.MutationRateLimit, "devices mutation rate limiter is nil")
}
