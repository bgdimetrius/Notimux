package billing

import (
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bytedance/sonic"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
)

func handleHTTPError(c *echo.Context, err error) error {
	log := pkg.GetLogger(c)

	switch {
	case errors.Is(err, ErrInvalidJSON):
		log.Warn("unable to decode billing JSON", zap.Error(err))
		return echo.NewHTTPError(http.StatusBadRequest, pkg.InvalidInputErrStr)
	case errors.Is(err, ErrInvalidInput), errors.Is(err, ErrInvalidPlan), errors.Is(err, ErrInvalidInterval), errors.Is(err, ErrInvalidWebhook):
		log.Warn("unable to validate billing request", zap.Error(err))
		return echo.NewHTTPError(http.StatusUnprocessableEntity, pkg.UnprocessableContentErrStr)
	case errors.Is(err, ErrInvalidSignature):
		return echo.NewHTTPError(http.StatusUnauthorized, ErrInvalidSignature.Error())
	case errors.Is(err, ErrNoBillingAccount), errors.Is(err, ErrNoSubscription):
		return echo.NewHTTPError(http.StatusNotFound, err.Error())
	case errors.Is(err, ErrSubscriptionLocked):
		return echo.NewHTTPError(http.StatusConflict, err.Error())
	default:
		log.Error("billing request failed", zap.Error(err))
		return echo.NewHTTPError(http.StatusInternalServerError, pkg.InternalErrStr)
	}
}

// GetPlans requires c to contain a *zap.Logger under pkg.LoggerKey.
//
// @Summary List billing plans
// @Description Returns the configured public plan catalog and entitlement limits.
// @Tags Billing
// @Produce json
// @Success 200 {object} map[string][]Plan "Available plans"
// @Failure 422 {object} map[string]string "Invalid configured plan catalog"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /billing/plans [get]
func (bh *billingHandler) GetPlans(c *echo.Context) error {
	plans, err := bh.service.GetPlans(c.Request().Context(), pkg.GetLogger(c))
	if err != nil {
		return handleHTTPError(c, err)
	}
	return c.JSON(http.StatusOK, map[string][]Plan{"plans": plans})
}

// CreateCheckout requires c to contain a request logger and string user ID under
// pkg.LoggerKey and pkg.UserIdKey. The JSON body must select a configured plan
// with an interval of exactly "month" or "year".
//
// @Summary Create a checkout
// @Description Creates a Paddle checkout for the selected plan and billing interval.
// @Tags Billing
// @Accept json
// @Produce json
// @Security CookieAuth
// @Param request body createCheckoutReq true "Plan selection"
// @Success 201 {object} checkoutResp "Checkout created"
// @Failure 400 {object} map[string]string "Malformed JSON"
// @Failure 401 {object} map[string]string "Missing or invalid access token"
// @Failure 422 {object} map[string]string "Unknown plan or invalid interval"
// @Failure 429 {object} map[string]string "Rate limit exceeded"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /billing/checkout [post]
func (bh *billingHandler) CreateCheckout(c *echo.Context) error {
	var req createCheckoutReq
	err := sonic.ConfigDefault.NewDecoder(c.Request().Body).Decode(&req)
	if err != nil {
		return handleHTTPError(c, errors.Join(ErrInvalidJSON, err))
	}
	err = req.validate(bh.catalog, bh.val)
	if err != nil {
		return handleHTTPError(c, err)
	}
	userId := c.Get(pkg.UserIdKey).(string)
	response, err := bh.service.CreateCheckout(c.Request().Context(), pkg.GetLogger(c), userId, req)
	if err != nil {
		return handleHTTPError(c, err)
	}
	return c.JSON(http.StatusCreated, response)
}

// GetSummary requires c to contain a request logger and string user ID under
// pkg.LoggerKey and pkg.UserIdKey.
//
// @Summary Get the billing summary
// @Description Returns the authenticated user's subscription, usage, and entitlement summary.
// @Tags Billing
// @Produce json
// @Security CookieAuth
// @Success 200 {object} summaryResp "Billing summary"
// @Failure 401 {object} map[string]string "Missing or invalid access token"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /billing/summary [get]
func (bh *billingHandler) GetSummary(c *echo.Context) error {
	response, err := bh.service.GetSummary(c.Request().Context(), pkg.GetLogger(c), c.Get(pkg.UserIdKey).(string))
	if err != nil {
		return handleHTTPError(c, err)
	}
	return c.JSON(http.StatusOK, response)
}

// GetTransactions requires c to contain a request logger and string user ID under
// pkg.LoggerKey and pkg.UserIdKey.
//
// @Summary List billing transactions
// @Description Returns transactions belonging to the authenticated user's billing account.
// @Tags Billing
// @Produce json
// @Security CookieAuth
// @Success 200 {object} map[string][]transactionResp "Transactions"
// @Failure 401 {object} map[string]string "Missing or invalid access token"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /billing/transactions [get]
func (bh *billingHandler) GetTransactions(c *echo.Context) error {
	transactions, err := bh.service.GetTransactions(c.Request().Context(), pkg.GetLogger(c), c.Get(pkg.UserIdKey).(string))
	if err != nil {
		return handleHTTPError(c, err)
	}
	return c.JSON(http.StatusOK, map[string][]transactionResp{"transactions": transactions})
}

// GetInvoiceLink requires c to contain a request logger and string user ID plus a
// transaction_id route value within Validator's Paddle-ID bounds and prefixed "txn_".
//
// @Summary Get an invoice link
// @Description Returns a temporary invoice URL for a transaction owned by the authenticated user.
// @Tags Billing
// @Produce json
// @Security CookieAuth
// @Param transaction_id path string true "Paddle transaction ID" example(txn_01h00000000000000000000000)
// @Success 200 {object} invoiceLinkResp "Invoice URL"
// @Failure 401 {object} map[string]string "Missing or invalid access token"
// @Failure 404 {object} map[string]string "Billing account or transaction not found"
// @Failure 422 {object} map[string]string "Invalid transaction ID"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /billing/invoice/{transaction_id} [get]
func (bh *billingHandler) GetInvoiceLink(c *echo.Context) error {
	transactionId := c.Param("transaction_id")
	err := validatePaddleId(transactionId, "txn_", bh.val)
	if err != nil {
		return handleHTTPError(c, ErrInvalidInput)
	}
	response, err := bh.service.GetInvoiceLink(c.Request().Context(), pkg.GetLogger(c), c.Get(pkg.UserIdKey).(string), transactionId)
	if err != nil {
		return handleHTTPError(c, err)
	}
	return c.JSON(http.StatusOK, response)
}

// OpenPortal requires c to contain a request logger and string user ID under
// pkg.LoggerKey and pkg.UserIdKey.
//
// @Summary Open the billing portal
// @Description Creates a Paddle customer-portal session for the authenticated user.
// @Tags Billing
// @Produce json
// @Security CookieAuth
// @Success 201 {object} portalResp "Customer portal URL"
// @Failure 401 {object} map[string]string "Missing or invalid access token"
// @Failure 404 {object} map[string]string "Billing account not found"
// @Failure 429 {object} map[string]string "Rate limit exceeded"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /billing/portal [post]
func (bh *billingHandler) OpenPortal(c *echo.Context) error {
	response, err := bh.service.OpenPortal(c.Request().Context(), pkg.GetLogger(c), c.Get(pkg.UserIdKey).(string))
	if err != nil {
		return handleHTTPError(c, err)
	}
	return c.JSON(http.StatusCreated, response)
}

// ChangePlan has CreateCheckout's context and JSON plan-selection requirements.
//
// @Summary Change the subscription plan
// @Description Schedules or applies a change to the selected plan and billing interval.
// @Tags Billing
// @Accept json
// @Security CookieAuth
// @Param request body changePlanReq true "New plan selection"
// @Success 202 "Plan change accepted"
// @Failure 400 {object} map[string]string "Malformed JSON"
// @Failure 401 {object} map[string]string "Missing or invalid access token"
// @Failure 409 {object} map[string]string "Subscription cannot currently be changed"
// @Failure 422 {object} map[string]string "Unknown plan or invalid interval"
// @Failure 429 {object} map[string]string "Rate limit exceeded"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /billing/subscription/change [post]
func (bh *billingHandler) ChangePlan(c *echo.Context) error {
	var req changePlanReq
	err := sonic.ConfigDefault.NewDecoder(c.Request().Body).Decode(&req)
	if err != nil {
		return handleHTTPError(c, errors.Join(ErrInvalidJSON, err))
	}
	err = req.validate(bh.catalog, bh.val)
	if err != nil {
		return handleHTTPError(c, err)
	}
	err = bh.service.ChangePlan(c.Request().Context(), pkg.GetLogger(c), c.Get(pkg.UserIdKey).(string), req)
	if err != nil {
		return handleHTTPError(c, err)
	}
	return c.NoContent(http.StatusAccepted)
}

// CancelSubscription requires c to contain a request logger and string user ID
// under pkg.LoggerKey and pkg.UserIdKey.
//
// @Summary Cancel the subscription
// @Description Requests cancellation of the authenticated user's active subscription.
// @Tags Billing
// @Security CookieAuth
// @Success 202 "Cancellation accepted"
// @Failure 401 {object} map[string]string "Missing or invalid access token"
// @Failure 409 {object} map[string]string "Subscription cannot currently be changed"
// @Failure 429 {object} map[string]string "Rate limit exceeded"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /billing/subscription/cancel [post]
func (bh *billingHandler) CancelSubscription(c *echo.Context) error {
	err := bh.service.CancelSubscription(c.Request().Context(), pkg.GetLogger(c), c.Get(pkg.UserIdKey).(string))
	if err != nil {
		return handleHTTPError(c, err)
	}
	return c.NoContent(http.StatusAccepted)
}

// ReceivePaddleWebhook requires c to contain a request logger and a
// Paddle-Signature header within Validator's signature-length bounds. The body
// must fit Validator's webhook-body bounds enforced by the service.
//
// @Summary Receive a Paddle webhook
// @Description Verifies and queues an idempotent Paddle notification for asynchronous processing.
// @Tags Billing
// @Accept json
// @Produce json
// @Param Paddle-Signature header string true "Paddle webhook signature"
// @Param request body map[string]interface{} true "Paddle webhook payload"
// @Success 200 {object} map[string]bool "Receipt and queue status"
// @Failure 401 {object} map[string]string "Invalid Paddle signature"
// @Failure 422 {object} map[string]string "Malformed or invalid webhook payload"
// @Failure 429 {object} map[string]string "Rate limit exceeded"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /billing/webhooks/paddle [post]
func (bh *billingHandler) ReceivePaddleWebhook(c *echo.Context) error {
	signature := c.Request().Header.Get("Paddle-Signature")
	if len(signature) < bh.val.MinWebhookSignatureLength || len(signature) > bh.val.MaxWebhookSignatureLength {
		return handleHTTPError(c, ErrInvalidSignature)
	}
	rawBody, err := io.ReadAll(c.Request().Body)
	if err != nil {
		return handleHTTPError(c, err)
	}

	inserted, err := bh.service.ReceivePaddleWebhook(
		c.Request().Context(), pkg.GetLogger(c),
		rawBody, signature, time.Now(),
	)
	if err != nil {
		return handleHTTPError(c, err)
	}
	return c.JSON(http.StatusOK, map[string]bool{"received": true, "queued": inserted})
}

// BillingRouteMiddleware defines transport, authentication, and provider controls.
type BillingRouteMiddleware struct {
	ActionBodyLimit  echo.MiddlewareFunc
	WebhookBodyLimit echo.MiddlewareFunc
	RequireJSON      echo.MiddlewareFunc
	RejectBody       echo.MiddlewareFunc
	Authenticate     echo.MiddlewareFunc

	CheckoutRateLimit     echo.MiddlewareFunc
	PortalRateLimit       echo.MiddlewareFunc
	SubscriptionRateLimit echo.MiddlewareFunc
	WebhookRateLimit      echo.MiddlewareFunc
}

// RegisterRoutes requires a non-nil receiver, e, and middleware fields;
// violations panic. version is accepted but currently ignored.
func (bh *billingHandler) RegisterRoutes(e *echo.Echo, version string, m BillingRouteMiddleware) {
	pkg.IsNil(bh, "billing handler receiver is nil")
	pkg.IsNil(e, "e param is nil")
	m.validate()

	e.GET("/billing/plans", bh.GetPlans, m.RejectBody)
	e.POST("/billing/checkout", bh.CreateCheckout, m.ActionBodyLimit, m.RequireJSON, m.Authenticate, m.CheckoutRateLimit)
	e.GET("/billing/summary", bh.GetSummary, m.RejectBody, m.Authenticate)
	e.GET("/billing/transactions", bh.GetTransactions, m.RejectBody, m.Authenticate)
	e.GET("/billing/invoice/:transaction_id", bh.GetInvoiceLink, m.RejectBody, m.Authenticate)
	e.POST("/billing/portal", bh.OpenPortal, m.RejectBody, m.Authenticate, m.PortalRateLimit)
	e.POST("/billing/subscription/change", bh.ChangePlan, m.ActionBodyLimit, m.RequireJSON, m.Authenticate, m.SubscriptionRateLimit)
	e.POST("/billing/subscription/cancel", bh.CancelSubscription, m.RejectBody, m.Authenticate, m.SubscriptionRateLimit)
	e.POST("/billing/webhooks/paddle", bh.ReceivePaddleWebhook, m.WebhookBodyLimit, m.RequireJSON, m.WebhookRateLimit)
}

// NewBillingHandler requires non-nil service, catalog, and val values plus an
// internally ordered Validator; violations panic.
func NewBillingHandler(service BillingService, catalog PlanCatalog, val *Validator) BillingHandler {
	pkg.IsNil(service, "service param is nil")
	pkg.IsNil(catalog, "catalog param is nil")
	pkg.IsNil(val, "val param is nil")
	pkg.IsError(val.validate(), "val param is invalid")
	return &billingHandler{service: service, catalog: catalog, val: val}
}
