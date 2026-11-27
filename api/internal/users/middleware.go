package users

import (
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"
)

const requestBodyOverheadBytes = 1024

// BodyLimit returns a body limit derived from the accepted user fields.
func BodyLimit(val *Validator) echo.MiddlewareFunc {
	pkg.IsNil(val, "val param is nil")
	pkg.IsError(validateValidator(val), "val param is invalid")

	maxBytes := int64(val.MaxNameLength + val.MaxEmailLength + val.MaxPictureLength + requestBodyOverheadBytes)
	return middleware.BodyLimit(maxBytes)
}

// ProfileChangeRateLimit returns an independent profile-mutation limiter.
func ProfileChangeRateLimit(cfg middleware.RateLimiterMemoryStoreConfig) echo.MiddlewareFunc {
	return rateLimit(cfg)
}

// EmailVerificationRateLimit returns an independent email-confirmation limiter.
func EmailVerificationRateLimit(cfg middleware.RateLimiterMemoryStoreConfig) echo.MiddlewareFunc {
	return rateLimit(cfg)
}

// AccountDeletionRateLimit returns an independent account-deletion limiter.
func AccountDeletionRateLimit(cfg middleware.RateLimiterMemoryStoreConfig) echo.MiddlewareFunc {
	return rateLimit(cfg)
}

// DefaultRouteMiddleware returns every route middleware owned by the users package.
// Authenticate is intentionally left for the composition root to inject.
func DefaultRouteMiddleware(val *Validator, cfg middleware.RateLimiterMemoryStoreConfig) UsersRouteMiddleware {
	return UsersRouteMiddleware{
		BodyLimit:                  BodyLimit(val),
		RequireJSON:                pkg.RequireJSON,
		RejectBody:                 pkg.RejectBody,
		ProfileChangeRateLimit:     ProfileChangeRateLimit(cfg),
		EmailVerificationRateLimit: EmailVerificationRateLimit(cfg),
		AccountDeletionRateLimit:   AccountDeletionRateLimit(cfg),
	}
}

func rateLimit(cfg middleware.RateLimiterMemoryStoreConfig) echo.MiddlewareFunc {
	store := middleware.NewRateLimiterMemoryStoreWithConfig(cfg)
	return middleware.RateLimiter(store)
}

func (m UsersRouteMiddleware) validate() {
	pkg.IsNil(m.BodyLimit, "users body limit middleware is nil")
	pkg.IsNil(m.RequireJSON, "users JSON middleware is nil")
	pkg.IsNil(m.RejectBody, "users reject-body middleware is nil")
	pkg.IsNil(m.Authenticate, "users authentication middleware is nil")
	pkg.IsNil(m.ProfileChangeRateLimit, "users profile-change rate limiter is nil")
	pkg.IsNil(m.EmailVerificationRateLimit, "users email-verification rate limiter is nil")
	pkg.IsNil(m.AccountDeletionRateLimit, "users account-deletion rate limiter is nil")
}
