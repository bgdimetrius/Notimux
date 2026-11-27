package billing

import (
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"
)

const actionBodyOverheadBytes = 128

// ActionBodyLimit returns the limit for checkout and subscription JSON bodies.
func ActionBodyLimit(val *Validator) echo.MiddlewareFunc {
	pkg.IsNil(val, "val param is nil")
	pkg.IsError(val.validate(), "val param is invalid")

	maxBytes := int64(val.MaxPlanCodeLength + val.MaxIntervalLength + actionBodyOverheadBytes)
	return middleware.BodyLimit(maxBytes)
}

// WebhookBodyLimit returns the configured Paddle webhook body limit.
func WebhookBodyLimit(val *Validator) echo.MiddlewareFunc {
	pkg.IsNil(val, "val param is nil")
	pkg.IsError(val.validate(), "val param is invalid")
	return middleware.BodyLimit(int64(val.MaxWebhookBodyLength))
}

// CheckoutRateLimit returns an independent checkout-creation limiter.
func CheckoutRateLimit(cfg middleware.RateLimiterMemoryStoreConfig) echo.MiddlewareFunc {
	return rateLimit(cfg)
}

// PortalRateLimit returns an independent billing-portal limiter.
func PortalRateLimit(cfg middleware.RateLimiterMemoryStoreConfig) echo.MiddlewareFunc {
	return rateLimit(cfg)
}

// SubscriptionRateLimit returns an independent subscription-mutation limiter.
func SubscriptionRateLimit(cfg middleware.RateLimiterMemoryStoreConfig) echo.MiddlewareFunc {
	return rateLimit(cfg)
}

// WebhookRateLimit returns an independent Paddle-webhook limiter.
func WebhookRateLimit(cfg middleware.RateLimiterMemoryStoreConfig) echo.MiddlewareFunc {
	return rateLimit(cfg)
}

// DefaultRouteMiddleware returns every route middleware owned by the billing package.
// Authenticate is intentionally left for the composition root to inject.
func DefaultRouteMiddleware(val *Validator, cfg middleware.RateLimiterMemoryStoreConfig) BillingRouteMiddleware {
	return BillingRouteMiddleware{
		ActionBodyLimit:       ActionBodyLimit(val),
		WebhookBodyLimit:      WebhookBodyLimit(val),
		RequireJSON:           pkg.RequireJSON,
		RejectBody:            pkg.RejectBody,
		CheckoutRateLimit:     CheckoutRateLimit(cfg),
		PortalRateLimit:       PortalRateLimit(cfg),
		SubscriptionRateLimit: SubscriptionRateLimit(cfg),
		WebhookRateLimit:      WebhookRateLimit(cfg),
	}
}

func rateLimit(cfg middleware.RateLimiterMemoryStoreConfig) echo.MiddlewareFunc {
	store := middleware.NewRateLimiterMemoryStoreWithConfig(cfg)
	return middleware.RateLimiter(store)
}

func (m BillingRouteMiddleware) validate() {
	pkg.IsNil(m.ActionBodyLimit, "billing action body limit middleware is nil")
	pkg.IsNil(m.WebhookBodyLimit, "billing webhook body limit middleware is nil")
	pkg.IsNil(m.RequireJSON, "billing JSON middleware is nil")
	pkg.IsNil(m.RejectBody, "billing reject-body middleware is nil")
	pkg.IsNil(m.Authenticate, "billing authentication middleware is nil")
	pkg.IsNil(m.CheckoutRateLimit, "billing checkout rate limiter is nil")
	pkg.IsNil(m.PortalRateLimit, "billing portal rate limiter is nil")
	pkg.IsNil(m.SubscriptionRateLimit, "billing subscription rate limiter is nil")
	pkg.IsNil(m.WebhookRateLimit, "billing webhook rate limiter is nil")
}
