// Package billing integrates Paddle subscriptions with local plans and entitlements.
package billing

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/PaddleHQ/paddle-go-sdk/v5/pkg/paddlenotification"
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bgdimetrius/Notimux/pkg/database/query"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
)

// Billing intervals and subscription statuses mirror Paddle's lowercase wire
// values and are persisted verbatim.
const (
	IntervalMonth = "month"
	IntervalYear  = "year"

	StatusActive   = "active"
	StatusTrialing = "trialing"
	StatusPastDue  = "past_due"
	StatusPaused   = "paused"
	StatusCanceled = "canceled"
)

// Sentinel errors classify billing validation, provider, and persistence failures.
var (
	ErrDb                 = errors.New("db responded with an error")
	ErrPaddle             = errors.New("paddle responded with an error")
	ErrInvalidJSON        = errors.New("invalid json")
	ErrInvalidInput       = errors.New("invalid billing input")
	ErrInvalidPlan        = errors.New("unknown billing plan")
	ErrInvalidInterval    = errors.New("unknown billing interval")
	ErrInvalidWebhook     = errors.New("invalid paddle webhook")
	ErrInvalidSignature   = errors.New("invalid paddle webhook signature")
	ErrNoBillingAccount   = errors.New("billing account not found")
	ErrNoSubscription     = errors.New("subscription not found")
	ErrSubscriptionLocked = errors.New("subscription cannot be changed")
)

// Config defines the Paddle endpoint, credentials, checkout URL, and bounded
// network and webhook timing policy.
type Config struct {
	APIBaseURL       string
	APIKey           string
	WebhookSecret    string
	SuccessURL       string
	WebhookTolerance time.Duration
	HTTPTimeout      time.Duration
}

// Validator centralizes accepted bounds for billing inputs and provider payloads.
// String bounds are byte counts; money bounds use Paddle's integer amount unit.
// Treat the validator as immutable after constructing billing components.
type Validator struct {
	MinUserIdLength           int
	MaxUserIdLength           int
	MinPlanCodeLength         int
	MaxPlanCodeLength         int
	MinIntervalLength         int
	MaxIntervalLength         int
	MinPaddleIdLength         int
	MaxPaddleIdLength         int
	MinStatusLength           int
	MaxStatusLength           int
	MinCurrencyLength         int
	MaxCurrencyLength         int
	MinURLLength              int
	MaxURLLength              int
	MinWebhookBodyLength      int
	MaxWebhookBodyLength      int
	MinWebhookSignatureLength int
	MaxWebhookSignatureLength int
	MinWebhookBatchSize       int
	MaxWebhookBatchSize       int
	MinPlans                  int
	MaxPlans                  int
	MinTransactions           int
	MaxTransactions           int
	MinMoneyAmount            int64
	MaxMoneyAmount            int64
	MinResourceLimit          int
	MaxResourceLimit          int
	MinAlertLimit             int64
	MaxAlertLimit             int64
}

// Plan describes a sellable tier. Paddle price IDs are deliberately omitted from
// JSON responses while resource limits are safe to expose to clients.
type Plan struct {
	Code             string `json:"code"`
	MonthlyPriceId   string `json:"-"`
	AnnualPriceId    string `json:"-"`
	MaxApps          int    `json:"max_apps"`
	MaxDevices       int    `json:"max_devices"`
	MonthlyAlerts    int64  `json:"monthly_alerts"`
	MaxConnections   int    `json:"max_connections"`
	AlertHistoryDays int    `json:"alert_history_days"`
}

// PlanCatalog resolves public plan choices and Paddle price IDs to canonical plans.
type PlanCatalog interface {
	// Plans returns a snapshot whose order is unspecified.
	Plans() []Plan
	// Resolve requires a planCode without surrounding whitespace and within
	// Validator's byte bounds; matching is case-insensitive. interval must be
	// exactly IntervalMonth or IntervalYear.
	Resolve(planCode, interval string) (Plan, string, error)
	// ResolvePrice requires priceId to fit Validator's Paddle-ID byte bounds, start
	// with "pri_", and identify a configured catalog price.
	ResolvePrice(priceId string) (Plan, string, error)
}

// PaddleClient is the provider operations contract used by the billing service.
type PaddleClient interface {
	// CreateCheckout requires non-nil ctx; params requires a "pri_" price ID, a
	// user ID within Validator's byte bounds, and an absolute HTTP(S) success URL.
	// Invalid trusted arguments panic.
	CreateCheckout(ctx context.Context, params paddleCheckoutParams) (*paddleCheckout, error)
	// CreatePortalSession requires non-nil ctx and a customerId within Validator's
	// Paddle-ID bounds that starts with "ctm_"; violations panic.
	CreatePortalSession(ctx context.Context, customerId string) (string, error)
	// ChangeSubscription requires non-nil ctx, "sub_" and "pri_" identifiers within
	// Validator's bounds, and a lowercase configured subscription status.
	ChangeSubscription(ctx context.Context, subscriptionId, priceId, subscriptionStatus string) error
	// CancelSubscription requires non-nil ctx and a "sub_" subscriptionId within
	// Validator's Paddle-ID bounds; violations panic.
	CancelSubscription(ctx context.Context, subscriptionId string) error
	// GetInvoicePDF requires non-nil ctx and a "txn_" transactionId within
	// Validator's Paddle-ID bounds; violations panic.
	GetInvoicePDF(ctx context.Context, transactionId string) (string, error)
	// VerifyWebhook requires a non-nil rawBody and body/signature lengths within
	// Validator's bounds. now must be non-zero, no earlier than the Unix epoch, and
	// no more than one minute in the future; invalid trusted arguments panic.
	VerifyWebhook(rawBody []byte, signature string, now time.Time) error
}

// DbHandler is the billing persistence and webhook-queue contract. Every context
// must be non-nil. Parameter structs are passed without additional interface-level
// validation; implementations must enforce their persistence constraints via errors.
type DbHandler interface {
	// GetBillingUser returns provider identifiers and status for userID.
	GetBillingUser(ctx context.Context, userID string) (query.GetBillingUserRow, error)
	// GetBillingUserByPaddleCustomer returns the user associated with a provider customer.
	GetBillingUserByPaddleCustomer(ctx context.Context, paddleCustomerID string) (query.GetBillingUserByPaddleCustomerRow, error)
	// GetBillingSummary returns the current subscription and entitlement summary.
	GetBillingSummary(ctx context.Context, userID string) (query.GetBillingSummaryRow, error)
	// GetBillingTransactions returns the selected page of billing transactions.
	GetBillingTransactions(ctx context.Context, params query.GetBillingTransactionsParams) ([]query.GetBillingTransactionsRow, error)
	// BillingTransactionOwned reports whether a transaction belongs to the requested user.
	BillingTransactionOwned(ctx context.Context, params query.BillingTransactionOwnedParams) (bool, error)
	// SavePaddleCustomer associates a provider customer with a local user.
	SavePaddleCustomer(ctx context.Context, params query.SavePaddleCustomerParams) error
	// InsertPaddleWebhookEvent durably inserts an event and reports whether it was new.
	InsertPaddleWebhookEvent(ctx context.Context, params query.InsertPaddleWebhookEventParams) (bool, error)
	// GetPendingPaddleWebhookEvents returns up to limitCount pending events.
	GetPendingPaddleWebhookEvents(ctx context.Context, limitCount int32) ([]query.GetPendingPaddleWebhookEventsRow, error)
	// UpsertPaddleSubscription applies provider subscription state idempotently.
	UpsertPaddleSubscription(ctx context.Context, params query.UpsertPaddleSubscriptionParams) error
	// UpsertPaddleTransaction applies provider transaction state idempotently.
	UpsertPaddleTransaction(ctx context.Context, params query.UpsertPaddleTransactionParams) error
	// MarkPaddleWebhookEventProcessed records successful event processing.
	MarkPaddleWebhookEventProcessed(ctx context.Context, params query.MarkPaddleWebhookEventProcessedParams) error
	// MarkPaddleWebhookEventFailed records an event-processing failure for retry policy.
	MarkPaddleWebhookEventFailed(ctx context.Context, params query.MarkPaddleWebhookEventFailedParams) error
}

// BillingHandler exposes public plan and webhook routes plus authenticated account routes.
type BillingHandler interface {
	// RegisterRoutes requires a non-nil receiver, Echo instance, and middleware
	// fields; violations panic. version is currently ignored.
	RegisterRoutes(e *echo.Echo, version string, m BillingRouteMiddleware)
	// GetPlans requires c to contain a request logger under pkg.LoggerKey.
	GetPlans(c *echo.Context) error
	// CreateCheckout requires c to contain a request logger and string user ID. Its
	// JSON body must select a configured plan and exactly "month" or "year".
	CreateCheckout(c *echo.Context) error
	// GetSummary requires c to contain a request logger and string user ID.
	GetSummary(c *echo.Context) error
	// GetTransactions requires c to contain a request logger and string user ID.
	GetTransactions(c *echo.Context) error
	// GetInvoiceLink requires c to contain a request logger and string user ID plus
	// a "txn_" transaction_id route value within Validator's Paddle-ID bounds.
	GetInvoiceLink(c *echo.Context) error
	// OpenPortal requires c to contain a request logger and string user ID.
	OpenPortal(c *echo.Context) error
	// ChangePlan has CreateCheckout's context and JSON plan-selection requirements.
	ChangePlan(c *echo.Context) error
	// CancelSubscription requires c to contain a request logger and string user ID.
	CancelSubscription(c *echo.Context) error
	// ReceivePaddleWebhook requires c to contain a request logger and a
	// Paddle-Signature header within Validator's signature-length bounds.
	ReceivePaddleWebhook(c *echo.Context) error
}

// BillingService coordinates plan changes, provider calls, and idempotent webhook processing.
type BillingService interface {
	// GetPlans requires non-nil ctx and log and a non-nil service receiver;
	// violations panic.
	GetPlans(ctx context.Context, log *zap.Logger) ([]Plan, error)
	// CreateCheckout requires non-nil ctx and log, an unpadded userId within
	// Validator's bounds and present in the user cache, and a configured plan with
	// interval "month" or "year"; invalid trusted arguments panic.
	CreateCheckout(ctx context.Context, log *zap.Logger, userId string, req createCheckoutReq) (*checkoutResp, error)
	// GetSummary requires non-nil ctx and log plus an unpadded, bounded userId
	// present in the user cache; violations panic.
	GetSummary(ctx context.Context, log *zap.Logger, userId string) (*summaryResp, error)
	// GetTransactions applies GetSummary's argument rules.
	GetTransactions(ctx context.Context, log *zap.Logger, userId string) ([]transactionResp, error)
	// GetInvoiceLink applies GetSummary's rules and requires transactionId to fit
	// Validator's Paddle-ID bounds and start with "txn_"; violations panic.
	GetInvoiceLink(ctx context.Context, log *zap.Logger, userId, transactionId string) (*invoiceLinkResp, error)
	// OpenPortal applies GetSummary's argument rules.
	OpenPortal(ctx context.Context, log *zap.Logger, userId string) (*portalResp, error)
	// ChangePlan applies CreateCheckout's argument rules.
	ChangePlan(ctx context.Context, log *zap.Logger, userId string, req changePlanReq) error
	// CancelSubscription applies GetSummary's argument rules.
	CancelSubscription(ctx context.Context, log *zap.Logger, userId string) error
	// ReceivePaddleWebhook requires a non-nil receiver, ctx, log, and rawBody;
	// body and signature lengths must fit Validator. now must be between the Unix
	// epoch and one minute in the future. Invalid trusted arguments panic.
	ReceivePaddleWebhook(ctx context.Context, log *zap.Logger, rawBody []byte, signature string, now time.Time) (bool, error)
	// ProcessPendingWebhooks requires a non-nil receiver, ctx, and log and a limit
	// within Validator's webhook-batch bounds; violations panic.
	ProcessPendingWebhooks(ctx context.Context, log *zap.Logger, limit int) (int, error)
}

type billingHandler struct {
	service BillingService
	catalog PlanCatalog
	val     *Validator
}

type billingService struct {
	db        DbHandler
	paddle    PaddleClient
	catalog   PlanCatalog
	userStore *pkg.UserStore
	cfg       Config
	val       *Validator
}

type createCheckoutReq struct {
	PlanCode string `json:"plan"`
	Interval string `json:"interval"`
}

type changePlanReq struct {
	PlanCode string `json:"plan"`
	Interval string `json:"interval"`
}

type checkoutResp struct {
	TransactionId string `json:"transaction_id"`
	CheckoutURL   string `json:"checkout_url"`
}

type portalResp struct {
	URL string `json:"url"`
}

type transactionResp struct {
	TransactionId string    `json:"transaction_id"`
	InvoiceNumber string    `json:"invoice_number,omitempty"`
	Amount        int64     `json:"amount"`
	Currency      string    `json:"currency"`
	Status        string    `json:"status"`
	CreatedAt     time.Time `json:"created_at"`
}

type invoiceLinkResp struct {
	URL string `json:"url"`
}

type summaryResp struct {
	Plan                  string    `json:"plan"`
	Interval              string    `json:"interval"`
	Status                string    `json:"status"`
	ScheduledChangeAction string    `json:"scheduled_change_action,omitempty"`
	CurrentPeriodStart    time.Time `json:"current_period_start"`
	CurrentPeriodEnd      time.Time `json:"current_period_end"`
	Price                 int64     `json:"price"`
	Currency              string    `json:"currency"`
	MaxApps               int       `json:"max_apps"`
	MaxDevices            int       `json:"max_devices"`
	MonthlyAlerts         int64     `json:"monthly_alerts"`
	AlertsUsed            int64     `json:"alerts_used"`
	MaxConnections        int       `json:"max_connections"`
	AlertHistoryDays      int       `json:"alert_history_days"`
}

type paddleCheckoutParams struct {
	PriceId    string
	UserId     string
	SuccessURL string
}

type paddleCheckout struct {
	TransactionId string
	CheckoutURL   string
}

type webhookEnvelope struct {
	EventId        string                           `json:"event_id"`
	EventType      paddlenotification.EventTypeName `json:"event_type"`
	OccurredAt     time.Time                        `json:"occurred_at"`
	NotificationId string                           `json:"notification_id"`
	Data           json.RawMessage                  `json:"data"`
}

type subscriptionWebhookData struct {
	Id         string `json:"id"`
	CustomerId string `json:"customer_id"`
	Status     string `json:"status"`
	CustomData struct {
		UserId string `json:"user_id"`
	} `json:"custom_data"`
	Items []struct {
		Price struct {
			Id        string `json:"id"`
			ProductId string `json:"product_id"`
			UnitPrice struct {
				Amount       string `json:"amount"`
				CurrencyCode string `json:"currency_code"`
			} `json:"unit_price"`
		} `json:"price"`
	} `json:"items"`
	BillingCycle struct {
		Interval string `json:"interval"`
	} `json:"billing_cycle"`
	CurrentBillingPeriod struct {
		StartsAt time.Time `json:"starts_at"`
		EndsAt   time.Time `json:"ends_at"`
	} `json:"current_billing_period"`
	ScheduledChange *struct {
		Action string `json:"action"`
	} `json:"scheduled_change"`
}

type transactionWebhookData struct {
	Id             string `json:"id"`
	CustomerId     string `json:"customer_id"`
	SubscriptionId string `json:"subscription_id"`
	Status         string `json:"status"`
	CurrencyCode   string `json:"currency_code"`
	InvoiceNumber  string `json:"invoice_number"`
	CustomData     struct {
		UserId string `json:"user_id"`
	} `json:"custom_data"`
	Details struct {
		Totals struct {
			GrandTotal string `json:"grand_total"`
		} `json:"totals"`
	} `json:"details"`
}
