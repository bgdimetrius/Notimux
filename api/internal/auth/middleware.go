package auth

import (
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"
)

// BodyLimit returns the authentication request-body size policy.
func BodyLimit() echo.MiddlewareFunc {
	return middleware.BodyLimit(MaxRequestBodyBytes)
}

// AccountCreationRateLimit returns an independent account-creation limiter.
func AccountCreationRateLimit(cfg middleware.RateLimiterMemoryStoreConfig) echo.MiddlewareFunc {
	return rateLimit(cfg)
}

// AuthenticationRateLimit returns an independent credential-attempt limiter.
func AuthenticationRateLimit(cfg middleware.RateLimiterMemoryStoreConfig) echo.MiddlewareFunc {
	return rateLimit(cfg)
}

// VerificationRateLimit returns an independent confirmation-attempt limiter.
func VerificationRateLimit(cfg middleware.RateLimiterMemoryStoreConfig) echo.MiddlewareFunc {
	return rateLimit(cfg)
}

// PasswordResetRateLimit returns an independent password-recovery limiter.
func PasswordResetRateLimit(cfg middleware.RateLimiterMemoryStoreConfig) echo.MiddlewareFunc {
	return rateLimit(cfg)
}

// RefreshRateLimit returns an independent session-refresh limiter.
func RefreshRateLimit(cfg middleware.RateLimiterMemoryStoreConfig) echo.MiddlewareFunc {
	return rateLimit(cfg)
}

// APIKeyCreationRateLimit returns an independent API-key creation limiter.
func APIKeyCreationRateLimit(cfg middleware.RateLimiterMemoryStoreConfig) echo.MiddlewareFunc {
	return rateLimit(cfg)
}

// ProviderLoginRateLimit returns an independent provider-login limiter.
func ProviderLoginRateLimit(cfg middleware.RateLimiterMemoryStoreConfig) echo.MiddlewareFunc {
	return rateLimit(cfg)
}

// DefaultRouteMiddleware returns the package-owned default auth route middleware.
func DefaultRouteMiddleware(cfg middleware.RateLimiterMemoryStoreConfig) AuthRouteMiddleware {
	return AuthRouteMiddleware{
		BodyLimit:                BodyLimit(),
		RequireJSON:              pkg.RequireJSON,
		RejectBody:               pkg.RejectBody,
		AccountCreationRateLimit: AccountCreationRateLimit(cfg),
		AuthenticationRateLimit:  AuthenticationRateLimit(cfg),
		VerificationRateLimit:    VerificationRateLimit(cfg),
		PasswordResetRateLimit:   PasswordResetRateLimit(cfg),
		RefreshRateLimit:         RefreshRateLimit(cfg),
		APIKeyCreationRateLimit:  APIKeyCreationRateLimit(cfg),
		ProviderLoginRateLimit:   ProviderLoginRateLimit(cfg),
	}
}

func rateLimit(cfg middleware.RateLimiterMemoryStoreConfig) echo.MiddlewareFunc {
	store := middleware.NewRateLimiterMemoryStoreWithConfig(cfg)
	return middleware.RateLimiter(store)
}

func (m AuthRouteMiddleware) validate() {
	pkg.IsNil(m.BodyLimit, "auth body limit middleware is nil")
	pkg.IsNil(m.RequireJSON, "auth JSON middleware is nil")
	pkg.IsNil(m.RejectBody, "auth reject-body middleware is nil")
	pkg.IsNil(m.AccountCreationRateLimit, "auth account-creation rate limiter is nil")
	pkg.IsNil(m.AuthenticationRateLimit, "auth authentication rate limiter is nil")
	pkg.IsNil(m.VerificationRateLimit, "auth verification rate limiter is nil")
	pkg.IsNil(m.PasswordResetRateLimit, "auth password-reset rate limiter is nil")
	pkg.IsNil(m.RefreshRateLimit, "auth refresh rate limiter is nil")
	pkg.IsNil(m.APIKeyCreationRateLimit, "auth API-key rate limiter is nil")
	pkg.IsNil(m.ProviderLoginRateLimit, "auth provider-login rate limiter is nil")
}
